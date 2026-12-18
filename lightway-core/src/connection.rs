mod builders;
pub(crate) mod dplpmtud;
mod event;
pub(crate) mod expresslane;
mod fragment_map;
mod key_update;

use crate::tls::{IOCallbackResult, ProtocolVersion};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use dplpmtud::BASE_PLPMTU;
use rand::distr::{Distribution, StandardUniform};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::net::AddrParseError;
use std::num::{NonZeroU16, Wrapping};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use thiserror::Error;
use tracing::{debug, error, info, trace, warn};

use crate::context::ExpresslaneTickData;
use crate::{
    ExpresslaneCbData, Header, LightwayFeature, OutsideIOSendCallbackArg, TickType, TransportCaps,
    TransportError,
};
use crate::{
    IPV4_HEADER_SIZE, InsideIOSendCallbackArg, PluginResult, SessionId, TCP_HEADER_SIZE, Version,
    context::{ScheduleTickCb, ServerAuthArg, ServerAuthHandle, ServerAuthResult},
    encoding_request_states::EncodingRequestStates,
    metrics,
    packet_codec::{CodecStatus, PacketDecoderType, PacketEncoderType},
    plugin::PluginList,
    utils::{ipv4_is_tcp, tcp_clamp_mss},
    wire::{self, AuthMethod},
};

use crate::context::ip_pool::{ClientIpConfigArg, ServerIpPoolArg};
use crate::encapsulation::{Encapsulation, OutsidePacket, OutsidePacketError};
use crate::transport::{Poll, Transport};
use crate::utils::ipv4_is_valid_packet;
use crate::wire::{
    AuthSuccessWithConfigV4, EXPRESSLANE_KEY_SIZE, ExpresslaneError, ExpresslaneKey,
    ExpresslaneVersion,
};
pub use builders::{ClientConnectionBuilder, ConnectionBuilderError, ServerConnectionBuilder};
pub use event::Event;
use fragment_map::{FragmentMap, FragmentMapResult};

/// Maximum number of frames held in the pending send queue when the
/// outside I/O would block. It applies to frames without an inner TCP
/// packet.
///
/// ~96 KiB at a 1500 byte MTU, on top of the socket send buffer.
/// Enough to absorb line-rate bursts while a saturating transfer
/// ramps up without tail-drop, small enough to drain quickly and
/// avoid bufferbloat.
const MAX_PENDING_QUEUE_PACKETS: usize = 64;

/// Maximum number of retransmissions attempts for lightway frames
const MAX_RETRANSMISSION_ATTEMPTS: u8 = 5;

/// Maximum number of retransmissions attempts for each encoding request packet.
const ENCODING_REQUEST_PKT_MAX_RETRANSMISSION_ATTEMPTS: u8 = 5;

/// How early a connection tick can arrive and still not be stale. An
/// application timer that counts in whole milliseconds can fire up to
/// 1 ms before the deadline. A dropped tick is not scheduled again, so
/// the transport then gets no more ticks.
const TICK_TOLERANCE: Duration = Duration::from_millis(1);

/// Whether a GSO superpacket of `gso_segs` segments fits in a single
/// `sendmsg(UDP_SEGMENT)` batch. An aggregate with more segments than one
/// send may carry is put on the wire one datagram per segment instead of
/// being dropped.
#[cfg(target_os = "linux")]
fn gso_fits_one_batch(gso_segs: usize) -> bool {
    gso_segs <= crate::gso::MAX_GSO_SEGS
}

/// Connection state
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum State {
    /// Secure connection is being established.
    Connecting = 2,

    /// Secure connection is established
    LinkUp = 6,

    /// Connection is established, client is authenticating
    Authenticating = 5,
    // Configuring,
    /// Tunnel is online
    Online = 7,

    /// Disconnect is in progress
    Disconnecting = 4,

    /// Connection has been disconnected
    Disconnected = 1,
}

#[derive(Debug, Error)]
pub enum InvalidPacketError {
    /// Packet is not IPv4
    #[error("Invalid ipv4 packet")]
    InvalidIpv4Packet,

    /// Packet size greater than MAX_MTU
    #[error("Packet size greater than MAX_MTU")]
    InvalidPacketSize,

    /// GSO superpacket failed validation (bad virtio_net_hdr,
    /// per-segment build failure, etc.). The specific cause is
    /// reflected in the `gso_dropped_*` and `gso_build_segment_failed`
    /// metrics.
    #[error("Invalid GSO superpacket")]
    InvalidGsoPacket,
}

/// An error from an operation on a [`Connection`]
#[derive(Debug, Error)]
pub enum ConnectionError {
    /// The peer has disconnected
    #[error("Peer has disconnected: Goodbye")]
    Goodbye,

    /// Connection timed out
    #[error("TimedOut")]
    TimedOut,

    /// Connection already disconnected
    #[error("Disconnected")]
    Disconnected,

    /// User is not authorized / authentication failed
    #[error("Unauthorized")]
    Unauthorized,

    /// An invalid message for the connection state was received.
    #[error("Invalid State")]
    InvalidState,

    /// Operation is not valid for the connection's mode (client vs server)
    #[error("Invalid Connection Mode")]
    InvalidMode,

    /// Operation is not valid for the connection type (udp vs tcp)
    #[error("Invalid Connection Type")]
    InvalidConnectionType,

    /// Inside io is not configured
    #[error("Invalid Inside Io")]
    InvalidInsideIo,

    /// Failed to write to the outside socket
    #[error("Outside IO write error")]
    OutsideIoWriteError(std::io::Error),

    /// Message contained a rejected session id
    #[error("Rejected Session ID")]
    RejectedSessionID,

    /// Message contained an unknown session id
    #[error("Unknown Session ID")]
    UnknownSessionID,

    /// A message had invalid protocol version for this connection
    #[error("Invalid Protocol")]
    InvalidProtocolVersion,

    /// Connection failed authentication
    #[error("Access Denied")]
    AccessDenied,

    /// Server IP pool exhausted
    #[error("No IP address available for client")]
    NoAvailableClientIp,

    /// Failed to parse inside ip config
    #[error("Invalid inside IP config: {0}")]
    InvalidInsideIpConfig(#[from] AddrParseError),

    /// Inside packet is either not IPv4 or length greater than MAX_MTU
    #[error("Invalid inside packet: {0}")]
    InvalidInsidePacket(InvalidPacketError),

    /// The transport cannot carry the inside MTU in one packet
    #[error(
        "PMTUD required: inside MTU {inside_mtu} exceeds the transport's maximum frame payload {max_frame_payload}"
    )]
    PathMtuDiscoveryRequired {
        /// The inside MTU
        inside_mtu: usize,
        /// The largest frame payload the transport carries without PMTUD
        max_frame_payload: usize,
    },

    /// Plugin returns a reply packet
    #[error("Plugin dropped with a reply packet")]
    PluginDropWithReply(BytesMut),

    /// Plugin returns error
    #[error("Plugin error: {0}")]
    PluginError(Box<dyn std::error::Error + Sync + Send>),

    /// Packet parsing error occurred
    #[error("Packet Error: {0}")]
    PacketError(#[from] OutsidePacketError),

    /// A wire protocol error occurred
    #[error("Protocol Error: {0}")]
    WireError(#[from] wire::FromWireError),

    /// Failed to recombine fragmented data.
    #[error("Data Fragment Error: {0}")]
    DataFragmentError(#[from] fragment_map::FragmentMapError),

    /// The transport failed
    #[error("Transport Error: {0}")]
    Transport(#[from] TransportError),

    /// Expresslane version mismatch
    #[error("Expresslane version mismatch")]
    ExpresslaneVersionMismatch,

    /// Expresslane is degraded and disabled
    #[error("Expresslane is degraded")]
    ExpreslaneDegraded,

    /// Expresslane error occurred
    #[error("Expresslane Error: {0}")]
    ExpresslaneError(#[from] ExpresslaneError),

    /// The peer keeps sending undecryptable expresslane data while degraded
    #[error("Expresslane receive path stalled")]
    ExpresslaneReceiveStalled,

    /// Packet Codec does not exist
    #[error("Packet Codec Does Not Exist")]
    PacketCodecDoesNotExist,

    /// A Packet Codec error occurred
    #[error("Packet Codec error: {0}")]
    PacketCodecError(Box<dyn std::error::Error + Sync + Send>),
}

impl ConnectionError {
    /// Determine if a given error is fatal for a connection over a
    /// transport with `caps`.
    pub(crate) fn is_fatal(&self, caps: TransportCaps) -> bool {
        use ConnectionError::*;
        match self {
            // On a transport that is not lossy, every error ends the
            // connection. On a byte stream a bad frame
            // leaves the next frame boundary unknown. A lossy
            // transport carries one frame per packet, so a bad packet
            // can be skipped.
            _ if !caps.is_lossy() => true,
            Transport(e) => e.is_fatal(),
            TimedOut => true,
            Unauthorized => true,
            InvalidMode => true,
            InvalidConnectionType => true,
            NoAvailableClientIp => true,
            InvalidInsideIpConfig(_) => true,
            AccessDenied => true,
            Goodbye => true,
            PacketCodecDoesNotExist => true,
            PacketCodecError(_) => true,
            Disconnected => true,
            PathMtuDiscoveryRequired { .. } => true,
            ExpresslaneReceiveStalled => true,

            WireError(wire::FromWireError::UnknownFrameType) => false,
            WireError(wire::FromWireError::InsufficientData) => false,
            WireError(wire::FromWireError::InvalidExpressData) => false,
            WireError(wire::FromWireError::ReplayedExpressData) => false,
            WireError(wire::FromWireError::InvalidProtocolVersion(..)) => false,
            WireError(_) => true,

            InvalidProtocolVersion => false,
            InvalidState => false, // Can be due to out of order or repeated messages
            InvalidInsideIo => false, // Can be used for test only test control plane
            OutsideIoWriteError(_) => false,
            UnknownSessionID => false,
            InvalidInsidePacket(_) => false,
            RejectedSessionID => false,
            PluginDropWithReply(_) => false,
            PluginError(_) => false,
            PacketError(_) => false,
            DataFragmentError(_) => false,
            ExpresslaneVersionMismatch => false,
            ExpreslaneDegraded => false,
            ExpresslaneError(_) => false,
        }
    }
}

/// The expresslane crate reports a missing key as an error rather than
/// counting it, so the metric is raised here instead.
fn expresslane_encrypt_error(err: ExpresslaneError) -> ConnectionError {
    if matches!(err, ExpresslaneError::NoKey) {
        metrics::expresslane_encrypt_no_key();
    }
    err.into()
}

/// Map a decrypt failure onto the wire error [`ConnectionError::is_fatal`]
/// already classifies, raising the metric for the same reasons as above.
fn expresslane_decrypt_error(err: ExpresslaneError) -> wire::FromWireError {
    match err {
        ExpresslaneError::NoKey => {
            metrics::expresslane_decrypt_no_key();
            wire::FromWireError::InvalidExpressData
        }
        ExpresslaneError::Replayed => wire::FromWireError::ReplayedExpressData,
        ExpresslaneError::InsufficientData => wire::FromWireError::InsufficientData,
        err => {
            metrics::expresslane_decrypt_failed(&err);
            wire::FromWireError::InvalidExpressData
        }
    }
}

#[cfg(test)]
mod expresslane_error_mapping_tests {
    use super::*;

    const LOSSY: TransportCaps = TransportCaps {
        delivery: crate::Delivery::Datagram {
            wire_header: true,
            reliable_control: false,
        },
        supports_roaming: true,
    };

    /// Restates the classification independently of the code under test.
    /// Exhaustive on purpose: a new `ExpresslaneError` variant fails to compile
    /// here rather than silently inheriting the catch-all arm, which decides
    /// what [`ConnectionError::is_fatal`] sees.
    fn expected(err: &ExpresslaneError) -> wire::FromWireError {
        match err {
            ExpresslaneError::Replayed => wire::FromWireError::ReplayedExpressData,
            ExpresslaneError::InsufficientData => wire::FromWireError::InsufficientData,
            ExpresslaneError::NoKey
            | ExpresslaneError::AuthFailed
            | ExpresslaneError::EncryptFailed
            | ExpresslaneError::PayloadTooLarge
            | ExpresslaneError::NewCipherFailed
            | ExpresslaneError::SetKeyFailed
            | ExpresslaneError::BufferTooSmall => wire::FromWireError::InvalidExpressData,
        }
    }

    /// Keep in step with `expected`, which will not compile if a variant is
    /// added without a decision.
    fn all() -> Vec<ExpresslaneError> {
        vec![
            ExpresslaneError::NewCipherFailed,
            ExpresslaneError::SetKeyFailed,
            ExpresslaneError::NoKey,
            ExpresslaneError::EncryptFailed,
            ExpresslaneError::AuthFailed,
            ExpresslaneError::Replayed,
            ExpresslaneError::InsufficientData,
            ExpresslaneError::PayloadTooLarge,
            ExpresslaneError::BufferTooSmall,
        ]
    }

    #[test]
    fn decrypt_error_mapping_is_pinned() {
        assert!(matches!(
            expresslane_decrypt_error(ExpresslaneError::NoKey),
            wire::FromWireError::InvalidExpressData
        ));
        assert!(matches!(
            expresslane_decrypt_error(ExpresslaneError::Replayed),
            wire::FromWireError::ReplayedExpressData
        ));
        assert!(matches!(
            expresslane_decrypt_error(ExpresslaneError::InsufficientData),
            wire::FromWireError::InsufficientData
        ));
        assert!(matches!(
            expresslane_decrypt_error(ExpresslaneError::AuthFailed),
            wire::FromWireError::InvalidExpressData
        ));
    }

    /// A bad packet must never kill a datagram connection, so every decrypt
    /// failure has to land on a wire error `is_fatal` treats as transient.
    #[test]
    fn every_decrypt_error_is_classified_and_transient() {
        for err in all() {
            let want = expected(&err);
            let got = expresslane_decrypt_error(err);
            assert_eq!(
                std::mem::discriminant(&got),
                std::mem::discriminant(&want),
                "misclassified: got {got:?}, want {want:?}"
            );
            let err = ConnectionError::WireError(got);
            assert!(
                !err.is_fatal(LOSSY),
                "{err:?} would tear down the connection"
            );
        }
    }

    #[test]
    fn every_encrypt_error_is_transient() {
        for err in all() {
            let err = expresslane_encrypt_error(err);
            assert!(
                matches!(err, ConnectionError::ExpresslaneError(_)),
                "unexpected variant: {err:?}"
            );
            assert!(
                !err.is_fatal(LOSSY),
                "{err:?} would tear down the connection"
            );
        }
    }
}

#[cfg(test)]
mod is_fatal_tests {
    use super::*;

    const LOSSY: TransportCaps = TransportCaps {
        delivery: crate::Delivery::Datagram {
            wire_header: false,
            reliable_control: false,
        },
        supports_roaming: false,
    };

    const RELIABLE: TransportCaps = TransportCaps {
        delivery: crate::Delivery::Stream,
        supports_roaming: false,
    };

    #[test]
    fn a_bad_frame_is_fatal_only_on_a_non_lossy_transport() {
        let bad = ConnectionError::WireError(wire::FromWireError::UnknownFrameType);
        assert!(!bad.is_fatal(LOSSY));
        assert!(bad.is_fatal(RELIABLE));
    }

    #[test]
    fn the_transport_decides_whether_its_error_is_fatal_only_on_a_lossy_transport() {
        let transient = ConnectionError::Transport(TransportError::new(false, "transient"));
        let fatal = ConnectionError::Transport(TransportError::new(true, "fatal"));
        assert!(!transient.is_fatal(LOSSY));
        assert!(fatal.is_fatal(LOSSY));
        assert!(transient.is_fatal(RELIABLE));
        assert!(fatal.is_fatal(RELIABLE));
    }
}

/// Callbacks for this particular connection
pub trait EventCallback {
    /// Called when Lightway wishes to notify about an event
    fn event(&mut self, event: Event);
}

/// Convenience type to use as function arguments
///
/// Take care if calling [`Connection`] methods from within the
/// callback to avoid deadlock with any application lock you have
/// wrapped the connection in.
pub type EventCallbackArg = Box<dyn EventCallback + Send + Sync>;

/// Client vs Server state.
enum ConnectionMode<AppState> {
    Client {
        /// Authentication info to use
        auth_method: AuthMethod,
        /// Callback to notify about inside ip config
        ip_config_cb: ClientIpConfigArg<AppState>,
    },
    Server {
        /// Authentication oracle.
        auth: ServerAuthArg<AppState>,
        /// Set after successful authentication.
        auth_handle: Option<Box<dyn ServerAuthHandle + Sync + Send>>,
        ip_pool: ServerIpPoolArg<AppState>,
        key_update: key_update::State,
        /// `Some(_)` iff a session ID rotation is in progress.
        pending_session_id: Option<SessionId>,
    },
}

/// Tracks when [`Connection`] was last active
#[derive(Copy, Clone)]
pub struct ConnectionActivity {
    /// Last time traffic was received from the peer. A packet counts only once it decrypts.
    pub last_outside_data_received: Instant,

    /// When the last `wire::Frame::Data` from peer (going to inside
    /// path) was seen.
    pub last_data_traffic_from_peer: Instant,

    /// When a decoded packet was last delivered to the inside/TUN path.
    /// Unlike `last_outside_data_received`, control frames (ping/pong) never
    /// touch this, so it reflects real data-plane delivery.
    pub last_data_delivered_to_inside: Instant,
}

/// The result of an operation on a [`Connection`].
pub type ConnectionResult<T> = Result<T, ConnectionError>;
pub use expresslane::ExpresslaneState;

/// A lightway connection
pub struct Connection<AppState: Send = ()> {
    /// App specific state.
    ///
    /// If you want to recover a Sync/Send handle to the
    /// [`Connection`] in callbacks then it can be added here but be
    /// sure to use a weak handle (e.g. a `Weak<Connection>`) rather
    /// than a strong one (e.g. `Arc<Connection>`) to avoid a ref
    /// count loop.
    ///
    /// When doing so take care not to deadlock by calling methods on
    /// an already locked `Connection` object.
    app_state: AppState,

    /// Current state of the connection
    state: State,

    /// The transport under this connection
    transport: Box<dyn Transport>,
    encapsulation: Encapsulation,

    /// Capabilities of `transport`, read once at construction
    caps: TransportCaps,

    /// Client vs Server state.
    mode: ConnectionMode<AppState>,

    /// Random number generator
    rng: Arc<Mutex<dyn rand_core::CryptoRng + Send>>,

    /// The MTU for the outside path
    outside_mtu: usize,

    /// Session ID
    session_id: SessionId,

    /// Bytes received from outside after decryption. The is where we
    /// accumulate `Frame` data until we have one or more complete
    /// frames.
    receive_buf: BytesMut,

    /// Application provided trait to deliver the inside packet
    inside_io: Option<InsideIOSendCallbackArg<AppState>>,

    /// Application provided callback to schedule a tick
    schedule_tick_cb: ScheduleTickCb<AppState>,

    /// Application provided callback to notify events
    event_cb: Option<EventCallbackArg>,

    /// Inside plugins
    inside_plugins: PluginList,

    /// When the earliest scheduled tick is due. A tick that arrives more
    /// than [`TICK_TOLERANCE`] before this time is stale: a tick with an
    /// earlier deadline replaced it.
    tick_deadline: Option<Instant>,

    /// The interval that scheduled the tick at `tick_deadline`. A later
    /// interval that is not shorter gives a deadline that is not earlier.
    tick_deadline_interval: Duration,

    /// Connection activity stats
    activity: ConnectionActivity,

    /// When is next tick due (independent of
    /// `tick_deadline`, since application might be using
    /// [`Connection::tick_interval`] and [`Connection::tick`] instead)
    transport_tick_interval: Option<Duration>,

    /// Frames that wait while the outside IO blocks the encapsulation.
    /// They have not yet been handed to the transport.
    pending_queue: VecDeque<BytesMut>,

    /// Track partially constructed data fragments from [`wire::DataFrag`].
    fragment_map: once_cell::unsync::Lazy<FragmentMap, Box<dyn FnOnce() -> FragmentMap + Send>>,

    /// PMTU discovery state (lossy transports only)
    pmtud: Option<dplpmtud::Dplpmtud<AppState>>,

    /// Counter to use for `wire::DataFrag`
    fragment_counter: std::num::Wrapping<u16>,

    // Is the first outside packet received
    is_first_packet_received: bool,

    // Inside packet encoder
    inside_pkt_encoder: Option<PacketEncoderType>,

    // Inside packet decoder
    inside_pkt_decoder: Option<PacketDecoderType>,

    // Whether the server will accept inside packet encoding requests
    can_use_inside_pkt_encoding: bool,

    // States for encoding request
    encoding_request_states: EncodingRequestStates,

    // Expresslane state, config exchange, health monitoring, wire crypto, and callbacks
    expresslane: expresslane::Expresslane<AppState>,
}

/// Information about the new session being established with a new
/// connection.
struct NewConnectionArgs<AppState> {
    app_state: AppState,
    protocol_version: Version,
    transport: Box<dyn Transport>,
    outside_io: OutsideIOSendCallbackArg,
    session_id: SessionId,
    mode: ConnectionMode<AppState>,
    rng: Arc<Mutex<dyn rand_core::CryptoRng + Send>>,
    outside_mtu: usize,
    inside_io: Option<InsideIOSendCallbackArg<AppState>>,
    schedule_tick_cb: ScheduleTickCb<AppState>,
    event_cb: Option<EventCallbackArg>,
    inside_plugins: PluginList,
    outside_plugins: PluginList,
    max_fragment_map_entries: NonZeroU16,
    pmtud_timer: Option<dplpmtud::TimerArg<AppState>>,
    pmtud_base_mtu: Option<u16>,
    inside_pkt_codec: Option<(PacketEncoderType, PacketDecoderType)>,
    expresslane: bool,
    expresslane_cb: Option<expresslane::ExpresslaneCbType<AppState>>,
    expresslane_metrics: Option<expresslane::ExpresslaneMetricsType>,
    expresslane_keys_rotation_interval: std::time::Duration,
}

impl<AppState: Send> Connection<AppState> {
    /// Construct a new connection
    fn new(args: NewConnectionArgs<AppState>) -> ConnectionResult<Self> {
        let now = Instant::now();
        let max_fragment_map_entries = args.max_fragment_map_entries;
        let (inside_pkt_encoder, inside_pkt_decoder) = match args.inside_pkt_codec {
            Some(e) => (Some(e.0), Some(e.1)),
            None => (None, None),
        };
        let expresslane_state = match (&args.mode, args.expresslane) {
            (ConnectionMode::Client { .. }, true) => ExpresslaneState::Inactive,
            (ConnectionMode::Server { .. }, true) => ExpresslaneState::WaitingForClient,
            (_, false) => ExpresslaneState::Disabled,
        };
        let caps = args.transport.caps();
        // A PMTUD probe is a Ping. When nothing can lose it, every probe
        // size passes.
        let pmtud = match caps.delivery {
            crate::Delivery::Datagram {
                reliable_control: false,
                ..
            } => args.pmtud_timer.map(|t| {
                dplpmtud::Dplpmtud::new(
                    args.pmtud_base_mtu.unwrap_or(BASE_PLPMTU),
                    args.transport.max_frame_payload() as u16,
                    t,
                )
            }),
            _ => None,
        };
        let mut conn = Connection {
            app_state: args.app_state,
            state: State::Connecting,
            transport: args.transport,
            encapsulation: Encapsulation::new(
                caps,
                matches!(args.mode, ConnectionMode::Server { .. }),
                args.protocol_version,
                args.outside_mtu,
                args.outside_io,
                args.session_id,
                args.outside_plugins,
            ),
            caps,
            session_id: args.session_id,
            mode: args.mode,
            rng: args.rng,
            outside_mtu: args.outside_mtu,
            receive_buf: BytesMut::new(),
            inside_io: args.inside_io,
            schedule_tick_cb: args.schedule_tick_cb,
            event_cb: args.event_cb,
            inside_plugins: args.inside_plugins,
            tick_deadline: None,
            tick_deadline_interval: Duration::ZERO,
            activity: ConnectionActivity {
                last_data_traffic_from_peer: now,
                last_outside_data_received: now,
                last_data_delivered_to_inside: now,
            },
            transport_tick_interval: None,
            pending_queue: VecDeque::new(),
            fragment_map: once_cell::unsync::Lazy::new(Box::new(move || {
                metrics::connection_alloc_frag_map();
                FragmentMap::new(max_fragment_map_entries)
            })),
            pmtud,
            fragment_counter: Wrapping(0),
            is_first_packet_received: false,
            inside_pkt_encoder,
            inside_pkt_decoder,
            can_use_inside_pkt_encoding: false,
            encoding_request_states: EncodingRequestStates::default(),
            expresslane: expresslane::Expresslane::new(
                expresslane_state,
                args.expresslane_cb,
                args.expresslane_metrics,
                args.expresslane_keys_rotation_interval,
            ),
        };

        // This will very likely fail since negotiation always needs
        // more data than will be available. It's just about possible
        // it might succeed under test conditions.
        let res = conn.transport.handshake();
        match conn.send_records_after(res)? {
            Poll::Pending => {}
            Poll::Ready(_) => conn.set_state(State::LinkUp)?,
        }

        conn.update_tick_interval();

        Ok(conn)
    }

    /// Gets the application state for this [`Connection`].
    pub fn app_state(&self) -> &AppState {
        &self.app_state
    }

    /// Gets mutable application state for this [`Connection`].
    pub fn app_state_mut(&mut self) -> &mut AppState {
        &mut self.app_state
    }

    /// Sets inside_io
    pub fn inside_io(&mut self, inside_io: InsideIOSendCallbackArg<AppState>) {
        self.inside_io = Some(inside_io)
    }

    /// Capabilities of the transport under this connection.
    pub fn transport_caps(&self) -> TransportCaps {
        self.caps
    }

    /// Whether `err` ends this connection.
    pub fn is_fatal(&self, err: &ConnectionError) -> bool {
        err.is_fatal(self.caps)
    }

    /// Get the current session ID.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Get the current pending session ID, if any
    pub fn pending_session_id(&self) -> Option<SessionId> {
        use ConnectionMode::*;

        match self.mode {
            Client { .. } => None,
            Server {
                pending_session_id, ..
            } => pending_session_id,
        }
    }

    fn set_state(&mut self, new_state: State) -> ConnectionResult<()> {
        if self.state == new_state {
            return Ok(());
        };

        info!(state = ?new_state);

        self.state = new_state;

        self.event(Event::StateChanged(new_state));

        if matches!(new_state, State::Online) {
            debug!(curve = ?self.current_curve(), cipher = ?self.current_cipher(), "ONLINE");
            self.transport.online();

            // Set initial expresslane keys
            self.rotate_expresslane_key()?;

            // Start PMTU discovery
            self.drive_pmtud(|pmtud, state| pmtud.online(state))?;
        }

        if matches!(new_state, State::LinkUp)
            && let ConnectionMode::Client { auth_method, .. } = &self.mode
        {
            self.authenticate(auth_method.clone())?;
        };
        Ok(())
    }

    /// Get the current state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Get the current expresslane state.
    pub fn expresslane_state(&self) -> ExpresslaneState {
        self.expresslane.state
    }

    #[cfg(test)]
    pub(crate) fn age_expresslane_rx_stall(&mut self, by: Duration) {
        self.expresslane.rx_stall.age(by);
    }

    #[cfg(test)]
    pub(crate) fn age_expresslane_degrade(&mut self, by: Duration) {
        let at = self.expresslane.degrade_settled_at;
        self.expresslane.degrade_settled_at = at.and_then(|at| at.checked_sub(by));
    }

    /// Get the current connection activity statistics.
    pub fn activity(&self) -> ConnectionActivity {
        self.activity
    }

    /// Refresh activity timestamps from offloaded traffic that never reaches
    /// the userspace data path. The caller (the offload stats poller) decides
    /// when to call it from offload counter deltas.
    /// `rx` (peer -> us) bumps both the peer-data and outside-data
    /// timestamps; `tx` (us -> peer) refreshes only the outside-data timestamp
    /// so a download keeps the connection out of idle-eviction without marking
    /// the peer as actively sending. Also nudges the (self-gated) expresslane
    /// key rotation, since an offloaded data plane never drives it from the
    /// inside path.
    pub fn mark_offload_activity(&mut self, rx: bool, tx: bool) {
        let now = Instant::now();
        if rx {
            self.activity.last_data_traffic_from_peer = now;
            self.activity.last_outside_data_received = now;
            // Frames the offload engine decrypted never come through here.
            self.expresslane.rx_stall.decrypted();
        }
        if tx {
            self.activity.last_outside_data_received = now;
        }
        // Offload traffic consumes nonce budget under the current key; the
        // inside path that normally drives rotation never sees it.
        let _ = self.rotate_expresslane_key();
    }

    /// Query the TLS protocol version of this connection, only valid
    /// after [`State::LinkUp`] has been reached.
    pub fn tls_protocol_version(&mut self) -> ProtocolVersion {
        self.transport.protocol_version()
    }

    /// Query the lightway protocol version of this connection.
    ///
    /// Note: For a server connection this may change during
    /// connection establishment up until [`State::Online`] and in
    /// particular during authentication.
    pub fn tunnel_protocol_version(&self) -> Version {
        self.encapsulation.protocol_version()
    }

    /// Set the lightway protocol version of this connection.
    ///
    /// This may only be called on `ConnectionMode::Server` and only
    /// prior to reaching [`State::Online`].
    ///
    /// If called while in [`State::Online`] then `v` must be the same
    /// as the current tunnel protocol version.
    pub fn set_tunnel_protocol_version(&mut self, v: Version) -> ConnectionResult<()> {
        if !matches!(self.mode, ConnectionMode::Server { .. }) {
            error!(
                version = ?v, "Attempted to set tunnel protocol version on client"
            );
            return Err(ConnectionError::InvalidMode);
        }

        if matches!(self.state, State::Online) && self.tunnel_protocol_version() == v {
            return Ok(());
        }

        if !matches!(
            self.state,
            State::Connecting | State::LinkUp | State::Authenticating
        ) {
            error!(
                state = ?self.state,
                current_version = ?self.tunnel_protocol_version(),
                version = ?v, "Attempted to set tunnel protocol version in invalid state"
            );
            return Err(ConnectionError::InvalidState);
        }

        self.encapsulation.set_protocol_version(v);

        Ok(())
    }

    /// Query the address of this connection's peer
    pub fn peer_addr(&self) -> SocketAddr {
        self.encapsulation.peer_addr()
    }

    /// Set the address of this connection's peer
    pub fn set_peer_addr(&mut self, addr: SocketAddr) -> SocketAddr {
        let old = self.encapsulation.set_peer_addr(addr);
        if old != addr {
            self.publish_expresslane();
        }
        old
    }

    /// Get the negotiated cipher, only valid after [`State::LinkUp`]
    /// has been reached.
    pub fn current_cipher(&mut self) -> Option<String> {
        self.transport.current_cipher()
    }

    /// Get the negotiated curve, only valid after [`State::LinkUp`]
    /// has been reached.
    pub fn current_curve(&mut self) -> Option<String> {
        self.transport.current_curve()
    }

    /// Schedule a tick when the transport needs one earlier than the
    /// tick that is already due.
    fn update_tick_interval(&mut self) {
        self.transport_tick_interval = self.transport.tick_interval();
        let Some(interval) = self.transport_tick_interval else {
            return;
        };

        // The scheduled tick comes first, so do not read the clock. The
        // transport asks for a tick after each packet.
        if self.tick_deadline.is_some() && interval >= self.tick_deadline_interval {
            return;
        }

        let deadline = Instant::now() + interval;
        if self.tick_deadline.is_some_and(|due| due <= deadline) {
            return;
        }

        trace!("Scheduling tick for {:?}", interval);
        (self.schedule_tick_cb)(
            interval,
            &mut self.app_state,
            crate::TickType::ConnectionTick,
        );
        self.tick_deadline = Some(deadline);
        self.tick_deadline_interval = interval;
    }

    /// Returns the time the application should wait before calling
    /// [`Connection::tick`].
    ///
    /// Lightway uses D/TLS which needs to be able to resend certain
    /// messages if they are not received in time. As Lightway does not
    /// have its own threads or timers, it is up to the host application
    /// to tell Lightway when a certain amount of time has passed. Because
    /// D/TLS implements exponential back off, the amount of waiting time
    /// can change after every read.
    ///
    /// If in use this should be called after every read cycle and, if
    /// `Some(_)`, [`Connection::tick`] should be called that amount
    /// of time later.
    pub fn tick_interval(&self) -> Option<Duration> {
        self.transport_tick_interval
    }

    /// Inject a tick to the connection. See
    /// [`Connection::tick_interval`] for usage.
    pub fn tick(&mut self, tick_type: TickType) -> ConnectionResult<()> {
        match tick_type {
            TickType::ConnectionTick => self.connection_tick(),
            TickType::PktCodecTick(request_id) => self.codec_tick(request_id),
            TickType::ExpresslaneKeyShareTick(config) => self.expresslane_key_share_tick(config),
        }
    }

    /// Inject a tick to the connection. See
    /// [`Connection::tick_interval`] for usage.
    pub fn connection_tick(&mut self) -> ConnectionResult<()> {
        if self
            .tick_deadline
            .is_some_and(|due| Instant::now() + TICK_TOLERANCE < due)
        {
            trace!(session_id = ?self.session_id, "Ignoring stale connection tick");
            return Ok(());
        }
        self.tick_deadline = None;
        trace!(session_id = ?self.session_id, "Processing connection tick");

        match self.state {
            State::Authenticating
                if !matches!(
                    self.caps.delivery,
                    crate::Delivery::Datagram {
                        reliable_control: true,
                        ..
                    }
                ) =>
            {
                if let ConnectionMode::Client { auth_method, .. } = &self.mode {
                    self.authenticate(auth_method.clone())?; // Resend authentication request
                } else {
                    // Server should never be authenticating.
                    return Err(ConnectionError::InvalidMode);
                }
            }
            State::Disconnecting | State::Disconnected => {
                return Err(ConnectionError::Disconnected);
            }
            _ => {
                if self.has_timed_out() {
                    warn!(session_id = ?self.session_id, "transport timed out, disconnecting client");
                    let _ = self.disconnect();
                    return Err(ConnectionError::TimedOut);
                }
            }
        };

        self.update_tick_interval();

        Ok(())
    }

    /// Return true if this server connection's authentication has
    /// expired.
    ///
    /// Valid for server connections only.
    pub fn authentication_expired(&self) -> ConnectionResult<bool> {
        let ConnectionMode::Server { auth_handle, .. } = &self.mode else {
            return Err(ConnectionError::InvalidMode);
        };

        let Some(auth_handle) = auth_handle else {
            // Not yet authenticated, so not eligible to have expired
            return Ok(false);
        };

        Ok(auth_handle.expired())
    }

    /// Update TLS Session to use the new outside IO Callback
    pub fn set_outside_io(&mut self, new_io: OutsideIOSendCallbackArg) {
        self.encapsulation.set_outside_io(new_io);
        self.activity.last_data_delivered_to_inside = Instant::now();
    }

    /// Accept some data from outside and run an iteration of the I/O
    /// loop. Applications should call this whenever data becomes
    /// available.
    ///
    /// Return the count of valid lightway frames read
    /// In case of TCP, it is possible that each packet does not correspond
    /// to one lightway frame. So count can be 0.
    /// In case of UDP, it is almost always one frame per packet. With duplicated
    /// UDP packets, count can be 0.
    pub fn outside_data_received(&mut self, pkt: OutsidePacket) -> ConnectionResult<usize> {
        // Fatal error:
        // In case of protocol disconnection instead of explicit disconnect
        // from Application, notify application that connection is not alive
        if matches!(self.state, State::Disconnected) {
            return Err(ConnectionError::Disconnected);
        }

        if !self.is_first_packet_received && matches!(self.mode, ConnectionMode::Client { .. }) {
            self.event(Event::FirstPacketReceived);
            self.is_first_packet_received = true;
        }

        let (payload, hdr) = self.encapsulation.receive(pkt)?;

        self.process_new_outside_data(payload, hdr)
    }

    /// Process multiple outside packets.
    ///
    /// After a fatal per-packet error (see [`Connection::is_fatal`]),
    /// the function returns the error and processes no more packets.
    /// After any other error, the function logs it once and continues
    /// with the next packet.
    pub fn multiple_outside_data_received<'a>(
        &mut self,
        pkts: impl IntoIterator<Item = OutsidePacket<'a>>,
    ) -> ConnectionResult<usize> {
        let mut total = 0;
        for pkt in pkts {
            match self.outside_data_received(pkt) {
                Ok(n) => total += n,
                Err(e) if self.is_fatal(&e) => return Err(e),
                Err(e) => error!("Failed to process outside data: {e}"),
            }
        }
        Ok(total)
    }

    /// Consume data received from inside path and send it as
    /// outside data packet.
    /// The returned Poll value reflects the inside I/O requirements.
    pub fn inside_data_received(&mut self, pkt: &mut BytesMut) -> ConnectionResult<()> {
        use ConnectionError::InvalidInsidePacket;
        use InvalidPacketError::{InvalidIpv4Packet, InvalidPacketSize};

        // Fatal error:
        // In case of protocol disconnection instead of explicit disconnect
        // from Application, notify application that connection is not alive
        if matches!(self.state, State::Disconnected) {
            return Err(ConnectionError::Disconnected);
        }

        // Not a fatal error, Might be due to packet reordering
        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        let Some(inside_io) = &self.inside_io else {
            return Err(ConnectionError::InvalidState);
        };
        // Should not be larger than inside MTU.
        if pkt.len() > inside_io.mtu() {
            return Err(InvalidInsidePacket(InvalidPacketSize));
        }
        // If not ipv4 packet, return error
        if !ipv4_is_valid_packet(pkt.as_ref()) {
            return Err(InvalidInsidePacket(InvalidIpv4Packet));
        }

        // Rotate keys only when there is live traffic
        let _ = self.rotate_expresslane_key();

        // This should be enabled only for client for now.
        // But since we enable PMTU check only on client, there is no direct
        // check for client/server
        if let Some(pmtud) = self.pmtud.as_ref()
            && let Some((mps, _)) = pmtud.maximum_packet_sizes()
        {
            let tcp_mss = mps - (IPV4_HEADER_SIZE + TCP_HEADER_SIZE);
            tcp_clamp_mss(pkt.as_mut(), tcp_mss as _);
        }

        match self.inside_plugins.do_ingress(pkt) {
            PluginResult::Accept => {}
            PluginResult::Drop => {
                return Ok(());
            }
            PluginResult::DropWithReply(b) => {
                return Err(ConnectionError::PluginDropWithReply(b));
            }
            PluginResult::Error(e) => {
                return Err(ConnectionError::PluginError(e));
            }
        }

        if let Some(encoder) = &mut self.inside_pkt_encoder {
            let codec_state = encoder.store(pkt);
            match codec_state {
                Ok(CodecStatus::PacketAccepted) => Ok(()),
                Ok(CodecStatus::SkipPacket) => {
                    // The encoder does not accept the packet.
                    // Packet should not be encoded. Sending to outside directly.
                    self.send_to_outside(pkt, false)
                }
                Err(e) => Err(ConnectionError::PacketCodecError(e)),
            }
        } else {
            // If no packet encoder presents, directly send to outside
            self.send_to_outside(pkt, false)
        }
    }

    /// Process a GSO superpacket as a single packet through the pipeline.
    ///
    /// Unlike `inside_data_received`, this skips the MTU check (the
    /// superpacket is intentionally oversized) and `tcp_clamp_mss`
    /// (GSO packets are never SYN). Plugins and encoder see the whole
    /// superpacket as one packet.
    #[cfg(target_os = "linux")]
    pub fn inside_data_received_gso(
        &mut self,
        pkt: &mut BytesMut,
        hdr: &crate::gso::VirtioNetHdr,
    ) -> ConnectionResult<()> {
        use ConnectionError::InvalidInsidePacket;
        use InvalidPacketError::InvalidIpv4Packet;

        if matches!(self.state, State::Disconnected) {
            return Err(ConnectionError::Disconnected);
        }

        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        let Some(inside_io) = &self.inside_io else {
            return Err(ConnectionError::InvalidState);
        };
        let mtu = inside_io.mtu();

        // No MTU check — GSO superpacket is intentionally oversized
        if !ipv4_is_valid_packet(pkt.as_ref()) {
            return Err(InvalidInsidePacket(InvalidIpv4Packet));
        }

        let _ = self.rotate_expresslane_key();

        // No tcp_clamp_mss — GSO packets are never SYN

        // Plugins see the whole superpacket as one packet
        match self.inside_plugins.do_ingress(pkt) {
            PluginResult::Accept => {}
            PluginResult::Drop => {
                return Ok(());
            }
            PluginResult::DropWithReply(b) => {
                return Err(ConnectionError::PluginDropWithReply(b));
            }
            PluginResult::Error(e) => {
                return Err(ConnectionError::PluginError(e));
            }
        }

        // Encoder sees the whole superpacket
        if let Some(encoder) = &mut self.inside_pkt_encoder {
            let codec_state = encoder.store(pkt);
            match codec_state {
                Ok(CodecStatus::PacketAccepted) => return Ok(()),
                Ok(CodecStatus::SkipPacket) => {}
                Err(e) => return Err(ConnectionError::PacketCodecError(e)),
            }
        }

        self.send_to_outside_gso(pkt, hdr, mtu)
    }

    /// Split a GSO superpacket into segments, encrypt each, and send
    /// the entire wire buffer as one `sendmsg` with `UDP_SEGMENT`.
    ///
    /// `send_outside_data` sends each segment through
    /// `send_expresslane_data` or `send_frame_or_queue`, and the
    /// encapsulation coalesces it into the open batch.
    #[cfg(target_os = "linux")]
    fn send_to_outside_gso(
        &mut self,
        pkt: &mut BytesMut,
        hdr: &crate::gso::VirtioNetHdr,
        mtu: usize,
    ) -> ConnectionResult<()> {
        use crate::gso;

        // Parse the protocol header length from the packet itself. We
        // can't trust `hdr.hdr_len` — Linux's TUN puts `skb_headlen`
        // (~MTU for multi-segment aggregates) there, not the protocol
        // header length the virtio-net spec calls for.
        let hdr_len = match gso::calc_hdr_len(pkt.as_ref()) {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(
                    ?e,
                    pkt_len = pkt.len(),
                    "cannot parse hdr_len in superpacket, dropping"
                );
                crate::metrics::gso_dropped_invalid_hdr_len(e.metric_reason());
                return Err(ConnectionError::InvalidInsidePacket(
                    InvalidPacketError::InvalidGsoPacket,
                ));
            }
        };

        // Kernel-supplied gso_size of 0 would div-by-zero in
        // calc_gso_segs and produce a degenerate single segment in
        // build_segment. Treat as an invalid aggregate.
        if hdr.gso_size == 0 {
            tracing::warn!("invalid gso_size = 0 in superpacket, dropping");
            crate::metrics::gso_dropped_zero_gso_size();
            return Err(ConnectionError::InvalidInsidePacket(
                InvalidPacketError::InvalidGsoPacket,
            ));
        }

        let gso_segs = gso::calc_gso_segs(pkt.len(), hdr_len, hdr.gso_size as usize);
        if gso_segs == 0 {
            return Ok(());
        }

        // Per-segment MTU guard: when TUN_F_TSO4 is enabled the kernel
        // hands us GSO aggregates without enforcing per-segment MTU.
        // If anything upstream (TS-unaware MSS, missing MSS clamp, a
        // forwarding fastpath that skipped ip_finish_output_gso) put a
        // segment in here larger than the tunnel can carry, drop the
        // aggregate to avoid the build_segment slice overflow.
        let seg_size = hdr_len + hdr.gso_size as usize;
        if seg_size > mtu {
            tracing::warn!(
                hdr_len,
                gso_size = hdr.gso_size,
                mtu,
                "header-wrapped segment exceeds tunnel MTU, dropping"
            );
            crate::metrics::gso_dropped_oversized_segment();
            return Err(ConnectionError::InvalidInsidePacket(
                InvalidPacketError::InvalidGsoPacket,
            ));
        }

        // One reusable segment buffer. `build_segment` calls `clear()`
        // and then `extend_from_slice` to materialize the segment, so
        // we only need capacity here — no zero-init.
        let mut segment = BytesMut::with_capacity(mtu);

        // Can this aggregate travel as one `UDP_SEGMENT` batch? If not
        // (too many segments, or the socket latched GSO off after the
        // egress path rejected it), send one datagram per segment rather
        // than dropping it.
        let batched = gso_fits_one_batch(gso_segs) && self.encapsulation.gso_enabled();
        if !batched {
            crate::metrics::gso_batch_skipped();
            // Warn only for an oversized aggregate. The other reason — the
            // socket latched GSO off — already warns once when it
            // disengages, so don't repeat it here on every aggregate.
            if !gso_fits_one_batch(gso_segs) {
                tracing::warn!(
                    gso_segs,
                    MAX_GSO_SEGS = gso::MAX_GSO_SEGS,
                    "GSO batching skipped, sending segments individually"
                );
            }
        }

        // Open the GSO batch: the encapsulation coalesces the DTLS and
        // expresslane datagrams in place of sending each one.
        // Left closed on the fallback path, where `udp_send` passes each
        // segment straight to the socket.
        if batched {
            self.encapsulation.begin_batch();
        }

        let mut result = Ok(());

        for i in 0..gso_segs {
            if let Err(e) = gso::build_segment(hdr, hdr_len, pkt.as_ref(), i, &mut segment) {
                tracing::warn!(
                    ?e,
                    gso_idx = i,
                    csum_start = hdr.csum_start,
                    hdr_len,
                    "GSO build_segment header parse failed"
                );
                crate::metrics::gso_build_segment_failed(e.metric_reason());
                // Abort the whole batch — UDP_SEGMENT requires
                // uniform-stride segments, so we can't ship a partial
                // aggregate.
                result = Err(ConnectionError::InvalidInsidePacket(
                    InvalidPacketError::InvalidGsoPacket,
                ));
                break;
            }

            // Batched: `send_outside_data` coalesces into `gso_buf`.
            // Fallback: `send_to_outside`, which is the same call the
            // non-offload path makes for an individual packet.
            let sent = if batched {
                self.send_outside_data(&mut segment, false)
            } else {
                self.send_to_outside(&mut segment, false)
            };
            if let Err(e) = sent {
                result = Err(e);
                break;
            }
        }

        if result.is_ok() {
            self.activity.last_data_traffic_from_peer = Instant::now();
        }

        if batched {
            if result.is_ok() {
                self.encapsulation.end_batch();
            } else {
                self.encapsulation.discard_batch();
            }
        }

        result
    }

    /// Send a packet to the outside
    pub fn send_to_outside(
        &mut self,
        pkt: &mut BytesMut,
        is_encoded: bool,
    ) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        if let Some(pmtu) = &self.pmtud
            && let Some((data_mps, frag_mps)) = pmtu.maximum_packet_sizes()
            && pkt.len() > data_mps
        {
            self.send_fragmented_outside_data(pkt.clone().freeze(), frag_mps, is_encoded)
        } else {
            self.send_outside_data(pkt, is_encoded)
        }
    }

    fn send_outside_data(&mut self, data: &mut BytesMut, is_encoded: bool) -> ConnectionResult<()> {
        // If PMTUD is not active or the search has not completed then
        // we can only send up to the configured MTU.
        if self.caps.is_lossy()
            && data.len() > wire::Data::maximum_packet_size_for_plpmtu(self.outside_mtu)
        {
            return Err(ConnectionError::InvalidInsidePacket(
                InvalidPacketError::InvalidPacketSize,
            ));
        }

        if self.expresslane_ready() && !self.expresslane.send_offloaded {
            return self.send_expresslane_data(data, is_encoded);
        }

        let inside_pkt = wire::Data {
            data: Cow::Borrowed(data),
        };
        let msg = if is_encoded {
            wire::Frame::EncodedData(inside_pkt)
        } else {
            wire::Frame::Data(inside_pkt)
        };
        self.send_frame_or_queue(msg)
    }

    fn next_fragment_id(&mut self) -> u16 {
        self.fragment_counter += 1;
        self.fragment_counter.0
    }

    fn send_fragmented_outside_data(
        &mut self,
        mut data: Bytes,
        mps: usize,
        is_encoded: bool,
    ) -> ConnectionResult<()> {
        // NB: pkt.len() is checked vs MAX MTU by the caller so this
        // is currently redundant, but reflects what fragmentation can
        // actually handle.
        if data.len() > u16::MAX as usize {
            return Err(ConnectionError::InvalidInsidePacket(
                InvalidPacketError::InvalidPacketSize,
            ));
        }

        let id = self.next_fragment_id();
        let mut offset = 0;
        while !data.is_empty() {
            let frag = data.split_to(std::cmp::min(mps, data.len()));
            let frag = wire::DataFrag {
                id,
                offset,
                data: frag,
                more_fragments: !data.is_empty(),
            };

            let msg = if is_encoded {
                wire::Frame::EncodedDataFrag(frag)
            } else {
                wire::Frame::DataFrag(frag)
            };

            self.send_frame_or_queue(msg)?;
            offset += mps;
        }
        Ok(())
    }

    /// Send a keepalive packet to the peer.
    pub fn keepalive(&mut self) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            return Ok(());
        };

        // Calculate expresslane metrics if expresslane is ready
        let payload = self.encode_expresslane_metrics_payload();

        debug!(session = ?self.session_id, payload_len = payload.len(), "Sending ping");

        let ping = wire::Ping {
            id: wire::Ping::KEEPALIVE_ID,
            payload,
        };

        let msg = wire::Frame::Ping(ping);

        self.send_frame_or_queue(msg)
    }

    /// Disconnect this connection
    pub fn disconnect(&mut self) -> ConnectionResult<()> {
        // Return error if in the wrong state
        if matches!(self.state, State::Disconnecting | State::Disconnected) {
            return Err(ConnectionError::InvalidState);
        }

        // Before the handshake ends, there is no inside IP to free and
        // no frame can go out.
        if self.state == State::Connecting {
            self.transport.shutdown();
            let _ = self.send_records();
            return self.set_state(State::Disconnected);
        }

        self.set_state(State::Disconnecting)?;

        // Free the allocated IP to this connection
        if let ConnectionMode::Server { ip_pool, .. } = &self.mode {
            ip_pool.free(&mut self.app_state);
        }

        let msg = wire::Frame::Goodbye;

        // here, goodbye + shutdown are just a courtesy.
        let _ = self.send_frame_or_queue(msg);
        self.transport.shutdown();
        let _ = self.send_records();

        self.set_state(State::Disconnected)?;

        Ok(())
    }

    /// Send the records that the transport wrote during its last
    /// call. An error of that call comes before an error of the send.
    fn send_records_after<T>(&mut self, res: Result<T, TransportError>) -> ConnectionResult<T> {
        let sent = self.send_records();
        let t = res?;
        sent?;
        Ok(t)
    }

    /// Send every waiting record, and return the first error. A record
    /// left in the queue would go out with a later, unrelated send.
    fn send_records(&mut self) -> ConnectionResult<()> {
        let mut result = Ok(());
        while let Some(record) = self.transport.poll_transmit() {
            if let Err(e) = self.encapsulation.send(record)
                && result.is_ok()
            {
                result = Err(ConnectionError::OutsideIoWriteError(e));
            }
        }
        self.update_tick_interval();
        result
    }

    /// Check for a transport timeout. The transport writes its
    /// retransmits here. A retransmit that fails to send is lost like
    /// any other datagram, and the transport sends it again on its
    /// timer.
    fn has_timed_out(&mut self) -> bool {
        let timed_out = self.transport.has_timed_out();
        if let Err(e) = self.send_records() {
            warn!(session_id = ?self.session_id, error = %e, "retransmit failed");
        }
        timed_out
    }

    /// Generate an event
    fn event(&mut self, event: Event) {
        if let Some(cb) = &self.expresslane.cb {
            cb.event(self.session_id, &event, &self.app_state);
        }
        if let Some(event_cb) = &mut self.event_cb {
            debug!(?event, "event");
            event_cb.event(event);
        }
    }

    /// Try to send a frame.
    /// While the outside IO blocks the encapsulation, queue the frame
    /// inside `ConnectionState` and retry on the next call.
    ///
    /// The queue holds up to [`MAX_PENDING_QUEUE_PACKETS`] frames without
    /// an inner TCP packet (inner UDP, control frames). Nothing
    /// retransmits these frames, so a drop here loses them.
    ///
    /// For frames with an inner TCP packet, the queue holds at most one
    /// frame. It drops other frames, because inner TCP retransmits their
    /// payloads. Only a [`crate::Delivery::Stream`] encapsulation blocks, so
    /// only its frames wait.
    fn send_frame_or_queue(&mut self, frame: wire::Frame) -> ConnectionResult<()> {
        let inner_tcp = matches!(&frame, wire::Frame::Data(d) if ipv4_is_tcp(d.data.as_ref()));
        let queue_limit = if inner_tcp {
            1
        } else {
            MAX_PENDING_QUEUE_PACKETS
        };
        self.encapsulation
            .flush()
            .map_err(ConnectionError::OutsideIoWriteError)?;

        if self.pending_queue.len() < queue_limit {
            let mut buf = BytesMut::new();
            frame.append_to_wire(&mut buf);
            self.pending_queue.push_back(buf);
        }

        while !self.encapsulation.is_blocked()
            && let Some(mut head) = self.pending_queue.pop_front()
        {
            let res = self.transport.write(&mut head);
            self.send_records_after(res)?;
        }
        Ok(())
    }

    /// Start a session ID rotation, returning the pending session id.
    ///
    /// NOP if a rotation is already in progress, the existing pending
    /// session id is returned.
    ///
    /// This is a server side operation only.
    ///
    /// Once the rotation completes (i.e. traffic is observed from the
    /// client using the new session ID) then
    /// [`Event::SessionIdRotationAcknowledged`] will be fired.
    pub fn rotate_session_id(&mut self) -> ConnectionResult<SessionId> {
        use ConnectionMode::*;

        match self.mode {
            Client { .. } => Err(ConnectionError::InvalidMode),
            Server {
                pending_session_id: Some(pending_session_id),
                ..
            } => Ok(pending_session_id),
            Server {
                ref mut pending_session_id,
                ..
            } => {
                let new_session_id = StandardUniform.sample(&mut *self.rng.lock().unwrap());

                self.encapsulation.set_session_id(new_session_id);

                *pending_session_id = Some(new_session_id);

                self.event(Event::SessionIdRotationStarted {
                    old: self.session_id,
                    new: new_session_id,
                });

                // Announce the rotation: the keepalive ping is stamped
                // with the new session id and the pong reply echoes it
                // back, completing the rotation within one round trip
                // instead of waiting for organic client traffic
                let _ = self.keepalive();

                Ok(new_session_id)
            }
        }
    }

    fn handle_pmtud_action(&mut self, a: dplpmtud::Action) -> ConnectionResult<()> {
        match a {
            dplpmtud::Action::SendProbe { id, size } => {
                info!(id, "Sending PMTUD probe (id {id}, size {size})");

                let payload = BytesMut::zeroed(size as usize).freeze();
                let ping = wire::Ping { id, payload };

                let msg = wire::Frame::Ping(ping);

                self.encapsulation.enable_pmtud_probe();
                let res = self.send_frame_or_queue(msg);
                self.encapsulation.disable_pmtud_probe();
                res
            }
            dplpmtud::Action::None => Ok(()),
        }
    }

    /// Run one DPLPMTUD step, notify the application if the PMTUD status
    /// changed, then carry out the action the step requested.
    ///
    /// The notification precedes the send: the state machine has already
    /// moved on even if the probe cannot be sent, and the application must
    /// see the same status the connection now applies to its own traffic.
    fn drive_pmtud(
        &mut self,
        step: impl FnOnce(&mut dplpmtud::Dplpmtud<AppState>, &mut AppState) -> dplpmtud::Action,
    ) -> ConnectionResult<()> {
        let Some(pmtud) = self.pmtud.as_mut() else {
            return Ok(());
        };
        let before = pmtud.status();
        let action = step(pmtud, &mut self.app_state);
        let after = pmtud.status();
        if before != after {
            self.event(Event::PmtudStateChanged(after));
        }
        self.handle_pmtud_action(action)
    }

    /// Inject a tick to PMTUD (after timer started with
    /// [`crate::DplpmtudTimer::start`] expires).
    pub fn pmtud_tick(&mut self) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            return Ok(());
        };

        self.drive_pmtud(|pmtud, state| pmtud.tick(state))
    }

    /// Current path MTU discovery status, or `None` when PMTUD is not
    /// enabled on this connection (no timer was supplied via
    /// [`crate::ClientConnectionBuilder::with_pmtud_timer`], or the
    /// transport cannot lose a probe: a stream transport, or one with
    /// `reliable_control`).
    ///
    /// Changes are also delivered as [`Event::PmtudStateChanged`].
    pub fn pmtud_status(&self) -> Option<dplpmtud::Status> {
        self.pmtud.as_ref().map(|pmtud| pmtud.status())
    }

    /// Update the session id (only the one we wanted to rotate to) after the connection is validated.
    fn update_session_id(&mut self, session_id: Option<wire::SessionId>) {
        use ConnectionMode::*;

        let Some(session_id) = session_id else {
            return;
        };

        if session_id == wire::SessionId::EMPTY {
            return;
        }

        // No update required
        if session_id == self.session_id {
            return;
        }

        debug!(
            wire_session = ?session_id,
            current_session = ?self.session_id,
            "Received packet with different session ID"
        );

        match self.mode {
            Client { .. } => {
                self.session_id = session_id;
                self.encapsulation.set_session_id(session_id);
                self.publish_expresslane();
            }
            Server {
                ref mut pending_session_id,
                ..
            } => {
                match pending_session_id {
                    Some(new) if *new == session_id => {
                        let new = *new;
                        let old = std::mem::replace(&mut self.session_id, new);

                        *pending_session_id = None;

                        self.event(Event::SessionIdRotationAcknowledged { old, new });
                    }
                    // Session id in server is only used to look up the session if it was not found by client IP/Port, so a mismatch here won't affect anything.
                    _ => metrics::session_id_mismatch(),
                }
            }
        }
    }

    fn authenticate(&mut self, auth_method: AuthMethod) -> ConnectionResult<()> {
        assert!(matches!(self.state, State::LinkUp | State::Authenticating));
        self.set_state(State::Authenticating)?;

        let msg = wire::Frame::AuthRequest(wire::AuthRequest { auth_method });
        self.send_frame_or_queue(msg)
    }

    // Trigger a periodic key update for TLS/DTLS 1.3 server
    // connections.
    fn maybe_update_tls_keys(&mut self) -> ConnectionResult<()> {
        // Only for TLS/DTLS 1.3
        match self.tls_protocol_version() {
            ProtocolVersion::DtlsV1_3 | ProtocolVersion::TlsV1_3 => {}
            _ => return Ok(()),
        }

        // Only if a server
        let ConnectionMode::Server { key_update, .. } = &mut self.mode else {
            return Ok(());
        };

        // Is a key update required
        if !key_update.required() {
            return Ok(());
        }

        // It's time to update keys!
        info!(session = ?self.session_id, "Update TLS keys");
        let res = self.transport.key_update();
        self.send_records_after(res)?;
        self.event(Event::TlsKeysUpdateStart);
        Ok(())
    }

    fn process_new_outside_data(
        &mut self,
        buf: &mut BytesMut,
        hdr: Option<Header>,
    ) -> ConnectionResult<usize> {
        if let Some(hdr) = hdr
            && hdr.expresslane_data
        {
            // The consumer's replay window saw these; ours is cold and would take replays.
            if self.expresslane.recv_offloaded {
                return Ok(0);
            }
            let (data, is_encoded) = match self
                .expresslane
                .data
                .try_from_wire(buf, *hdr.session.as_bytes())
            {
                Ok(frame) => frame,
                Err(err) => {
                    self.expresslane_frame_rejected(&err)?;
                    return Err(expresslane_decrypt_error(err).into());
                }
            };

            self.expresslane.rx_stall.decrypted();
            self.activity.last_outside_data_received = Instant::now();
            self.update_session_id(Some(hdr.session));
            self.expresslane_data_while_degraded();
            self.handle_outside_data_bytes(data, is_encoded)?;
            return Ok(1);
        }

        self.transport.feed(&buf[..]);

        let frame_read_count_result = self.read_packet(hdr.map(|h| h.session));

        self.transport.packet_done();
        // A packet on a lossy transport holds whole frames, so bytes
        // left here are a bad or truncated frame. If kept, they cause
        // every later packet to fail.
        if self.caps.is_lossy() {
            self.receive_buf.clear();
        }

        frame_read_count_result
    }

    fn read_packet(&mut self, session: Option<SessionId>) -> ConnectionResult<usize> {
        match self.state {
            State::Connecting => {
                let res = self.transport.handshake();
                match self.send_records_after(res)? {
                    Poll::Pending => Ok(0),
                    Poll::Ready(_) => {
                        self.set_state(State::LinkUp)?;
                        self.handle_messages(session)
                    }
                }
            }

            State::LinkUp | State::Authenticating | State::Online => self.handle_messages(session),

            State::Disconnecting | State::Disconnected => Err(ConnectionError::InvalidState),
        }
    }

    /// Handle the frames of one received packet, adopting `session` once
    /// the packet proves authentic.
    fn handle_messages(&mut self, mut session: Option<SessionId>) -> ConnectionResult<usize> {
        let mut frames_read = 0;

        // Loop consuming frames until we either run out of data or
        // get an error.
        loop {
            let frame = match wire::Frame::try_from_wire(&mut self.receive_buf) {
                Ok(f) => f,
                Err(wire::FromWireError::InsufficientData) => {
                    // We've run out of data in `receive_buf`. Attempt to receive some more,
                    // if not return appropriate hint to the application.

                    // Ensure we will have room for a whole new frame.
                    self.receive_buf.reserve(self.outside_mtu);

                    let res = self.transport.read(&mut self.receive_buf);
                    let read = match self.send_records_after(res)? {
                        Poll::Pending => break,
                        Poll::Ready(n) => n,
                    };
                    // Plaintext came out of the packet's record, so it is not a
                    // replayed or corrupted one. Adopt the session id before
                    // handling the frames, so any reply to them carries it.
                    // The header itself is not authenticated.
                    if read > 0 {
                        self.activity.last_outside_data_received = Instant::now();
                        self.update_session_id(session.take());
                    }
                    continue;
                }
                Err(e) => return Err(e.into()),
            };

            frames_read += 1;
            match frame {
                wire::Frame::NoOp => {}
                wire::Frame::Ping(ping) => self.handle_ping(ping)?,
                wire::Frame::Pong(pong) => self.handle_pong(pong)?,
                wire::Frame::AuthRequest(auth_request) => {
                    self.handle_auth_request(auth_request)?;
                }
                wire::Frame::Data(data) => self.handle_outside_data_packet(data, false)?,
                wire::Frame::DataFrag(frag) => self.handle_outside_data_fragment(frag, false)?,
                wire::Frame::EncodedData(data) => self.handle_outside_data_packet(data, true)?,
                wire::Frame::EncodedDataFrag(frag) => {
                    self.handle_outside_data_fragment(frag, true)?
                }
                wire::Frame::AuthSuccessWithConfigV4(cfg) => self.handle_auth_response(cfg)?,
                wire::Frame::AuthFailure(_) => return Err(ConnectionError::Unauthorized),
                wire::Frame::Goodbye => return Err(ConnectionError::Goodbye),
                wire::Frame::ServerConfig(_) => warn!("Ignoring ServerConfig"),
                wire::Frame::EncodingRequest(er) => self.process_encoding_request_pkt(er)?,
                wire::Frame::EncodingResponse(er) => self.process_encoding_response_pkt(er)?,
                wire::Frame::ExpresslaneConfig(config) => self.handle_expresslane_config(config)?,
            };
        }

        self.maybe_update_tls_keys()?;
        if let ConnectionMode::Server { key_update, .. } = &mut self.mode {
            let pending = self.transport.key_update_pending();
            if !pending && key_update.complete() {
                self.event(Event::TlsKeysUpdateCompleted);
            }
        }

        Ok(frames_read)
    }

    fn handle_ping(&mut self, ping: wire::Ping) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        debug!(
            session = ?self.session_id,
            id = ping.id,
            payload_length = ping.payload.len(),
            "Received ping"
        );

        // Encode absolute expresslane counters for keepalive pongs if expresslane is ready
        let payload = if ping.id == wire::Ping::KEEPALIVE_ID {
            self.encode_expresslane_metrics_payload()
        } else {
            Default::default()
        };

        debug!(session = ?self.session_id(), id = ping.id, payload_len = payload.len(), "Sending pong");

        let pong = wire::Pong {
            id: ping.id,
            payload,
        };

        let msg = wire::Frame::Pong(pong);

        self.send_frame_or_queue(msg)
    }

    fn handle_pong(&mut self, pong: wire::Pong) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        debug!(
            id = pong.id,
            payload_len = pong.payload.len(),
            "Received pong"
        );

        if pong.id == wire::Ping::KEEPALIVE_ID {
            self.event(Event::KeepaliveReply);
            // The client checks; the server only reports its counters in
            // its pongs and pings only to announce a session id rotation.
            if matches!(self.mode, ConnectionMode::Client { .. }) {
                self.check_expresslane_health(&pong.payload)?;
            }
        }

        self.drive_pmtud(|pmtud, state| pmtud.pong_received(&pong, state))?;

        Ok(())
    }

    /// Count an expresslane frame that did not decrypt. A stall degrades
    /// expresslane; once degraded, it fails the connection.
    fn expresslane_frame_rejected(&mut self, err: &ExpresslaneError) -> ConnectionResult<()> {
        // Client only: a server finds the connection by session id from any
        // address, so anyone who saw the id could cause this.
        if !matches!(self.mode, ConnectionMode::Client { .. }) {
            return Ok(());
        }
        if !matches!(
            err,
            ExpresslaneError::Replayed | ExpresslaneError::AuthFailed
        ) {
            return Ok(());
        }
        // The replay check needs no key, but without a peer key nothing can stall.
        if self.expresslane.data.peer_key().is_invalid() {
            return Ok(());
        }
        if !self.expresslane.rx_stall.rejected(Instant::now()) {
            return Ok(());
        }

        if matches!(self.expresslane.state, ExpresslaneState::Degraded) {
            warn!("Peer keeps sending expresslane data that cannot be decrypted");
            return Err(ConnectionError::ExpresslaneReceiveStalled);
        }

        warn!("Expresslane receive path stalled, falling back to DTLS");
        self.set_expresslane_degraded();
        Ok(())
    }

    /// Packets a direction must send before its loss is judged. Fewer carry over.
    const MIN_PACKETS_FOR_LOSS_CHECK: u64 = 10;

    /// Check if packet drops exceed threshold
    fn has_packet_drops(sent: u64, received: u64) -> bool {
        const PACKET_LOSS_RATIO_THRESHOLD: f64 = 0.50; // 50%

        let packet_loss = sent.saturating_sub(received);
        let loss_ratio = packet_loss as f64 / sent as f64;
        loss_ratio > PACKET_LOSS_RATIO_THRESHOLD
    }

    /// Fold a judged window into a direction's strike counter, as a
    /// leaky bucket: a bad window adds one, a good window drains one.
    /// Draining rather than clearing is what stops an attacker from
    /// resetting the count with one clean window between drop bursts.
    /// `None` when too few packets were sent to judge.
    fn advance_strikes(strikes: u8, sent: u64, received: u64) -> Option<(u8, bool)> {
        if sent < Self::MIN_PACKETS_FOR_LOSS_CHECK {
            return None;
        }
        if !Self::has_packet_drops(sent, received) {
            return Some((strikes.saturating_sub(1), false));
        }
        let strikes = strikes.saturating_add(1);
        Some((strikes, strikes >= expresslane::EXPRESSLANE_DEGRADE_STRIKES))
    }

    /// Strikes, or none once they expired.
    fn unexpired_strikes(strikes: u8, last_bad: Option<Instant>, now: Instant) -> u8 {
        let expired = last_bad.is_some_and(|at| {
            now.saturating_duration_since(at) >= expresslane::EXPRESSLANE_STRIKES_EXPIRY
        });
        if expired { 0 } else { strikes }
    }

    /// Check expresslane health from keepalive pong payload
    ///  and disable if packet drops detected
    fn check_expresslane_health(&mut self, mut payload: &[u8]) -> ConnectionResult<()> {
        if !self.expresslane_ready() {
            return Ok(());
        }

        // An empty payload while we are ready means the peer had no stats reading
        // this window. Tolerated briefly; a peer that has stopped observing its
        // own health cannot be trusted to detect a dead path, so degrade.
        if payload.len() != 16 {
            self.expresslane.missing_peer_reports =
                self.expresslane.missing_peer_reports.saturating_add(1);
            if self.expresslane.missing_peer_reports >= expresslane::EXPRESSLANE_MISSING_STATS_LIMIT
            {
                warn!("Expresslane peer stopped reporting stats, falling back to DTLS");
                self.set_expresslane_degraded();
            }
            return Ok(());
        }
        self.expresslane.missing_peer_reports = 0;

        let total_peer_sent = payload.get_u64();
        let total_peer_recv = payload.get_u64();

        // A failed reading skips the window: committing anything here would poison
        // the next window's deltas. Tolerated briefly, then fail safe - a
        // connection that cannot observe its own health must not keep flying blind.
        let (current_sent, current_recv) = match self.expresslane.stats(self.session_id) {
            Ok(counters) => counters,
            Err(e) => {
                self.expresslane.missing_local_readings =
                    self.expresslane.missing_local_readings.saturating_add(1);
                if self.expresslane.missing_local_readings
                    >= expresslane::EXPRESSLANE_MISSING_STATS_LIMIT
                {
                    warn!(error = %e, "Expresslane stats unavailable, falling back to DTLS");
                    self.set_expresslane_degraded();
                }
                return Ok(());
            }
        };
        self.expresslane.missing_local_readings = 0;

        // Detect counter reset: cumulative stats should never decrease.
        // If they do, an external stats provider re-initialized its state
        // with fresh counters. Log for debugging but continue with the
        // health check — the underflow reads as loss, so a reset that
        // persists degrades to DTLS as a safe default.
        if total_peer_sent < self.expresslane.prev_peer_sent
            || total_peer_recv < self.expresslane.prev_peer_recv
        {
            warn!(
                total_peer_sent,
                total_peer_recv,
                prev_peer_sent = self.expresslane.prev_peer_sent,
                prev_peer_recv = self.expresslane.prev_peer_recv,
                "Peer expresslane counter reset detected"
            );
        }
        if current_sent < self.expresslane.last_snapshot_sent
            || current_recv < self.expresslane.last_snapshot_recv
        {
            warn!(
                current_sent,
                current_recv,
                last_snapshot_sent = self.expresslane.last_snapshot_sent,
                last_snapshot_recv = self.expresslane.last_snapshot_recv,
                "Local expresslane counter reset detected"
            );
        }

        // Deltas since each direction was last judged, maybe several keepalives ago.
        let my_sent_delta = current_sent.wrapping_sub(self.expresslane.last_snapshot_sent);
        let my_recv_delta = current_recv.wrapping_sub(self.expresslane.last_snapshot_recv);
        let peer_sent_delta = total_peer_sent.wrapping_sub(self.expresslane.prev_peer_sent);
        let peer_recv_delta = total_peer_recv.wrapping_sub(self.expresslane.prev_peer_recv);

        trace!(
            peer_sent_delta,
            my_recv_delta, my_sent_delta, peer_recv_delta, "Packet stats",
        );

        let now = Instant::now();

        // Inbound packet drops. Snapshots move only when a direction is judged.
        let strikes = Self::unexpired_strikes(
            self.expresslane.inbound_strikes,
            self.expresslane.inbound_last_bad,
            now,
        );
        if let Some((inbound_strikes, degrade)) =
            Self::advance_strikes(strikes, peer_sent_delta, my_recv_delta)
        {
            self.expresslane.prev_peer_sent = total_peer_sent;
            self.expresslane.last_snapshot_recv = current_recv;
            if inbound_strikes > strikes {
                self.expresslane.inbound_last_bad = Some(now);
            }
            self.expresslane.inbound_strikes = inbound_strikes;
            if degrade {
                warn!("Expresslane degraded (INBOUND): Falling back to DTLS");
                self.set_expresslane_degraded();
                return Ok(());
            }
        }

        // Outbound packet drops
        let strikes = Self::unexpired_strikes(
            self.expresslane.outbound_strikes,
            self.expresslane.outbound_last_bad,
            now,
        );
        if let Some((outbound_strikes, degrade)) =
            Self::advance_strikes(strikes, my_sent_delta, peer_recv_delta)
        {
            self.expresslane.last_snapshot_sent = current_sent;
            self.expresslane.prev_peer_recv = total_peer_recv;
            if outbound_strikes > strikes {
                self.expresslane.outbound_last_bad = Some(now);
            }
            self.expresslane.outbound_strikes = outbound_strikes;
            if degrade {
                warn!("Expresslane degraded (OUTBOUND): Falling back to DTLS");
                self.set_expresslane_degraded();
                return Ok(());
            }
        }

        Ok(())
    }

    fn send_auth_failure(&mut self) {
        let msg = wire::Frame::AuthFailure(wire::AuthFailure);

        let _ = self.send_frame_or_queue(msg);
        let _ = self.disconnect();
    }

    /// Attempts to retransmit the currently pending expresslane config packet
    fn expresslane_key_share_tick(
        &mut self,
        last_config: ExpresslaneTickData,
    ) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            // Abandoned, not outstanding: a retransmit that can no longer run
            // must not leave rotation_outstanding() latched for good.
            self.expresslane.resolved_config_counter = self.expresslane.config_counter;
            return Err(ConnectionError::InvalidState);
        }

        if !self.expresslane_supported() {
            // Same reasoning as the State::Online check above.
            self.expresslane.resolved_config_counter = self.expresslane.config_counter;
            return Err(ConnectionError::InvalidConnectionType);
        }
        let last_config = last_config.0;

        // Ignore retransmit calls for the stale (previous) requests.
        if last_config.counter != self.expresslane.config_counter {
            debug!(
                "Expresslane config stale retransmit {}",
                last_config.counter
            );
            return Ok(());
        }

        if matches!(self.expresslane.state, ExpresslaneState::Degraded) {
            return self.degrade_notice_tick(last_config);
        }

        // If self key is equal to last retransmit key, it means peer has
        // already acknowledged. We can ignore the tick
        if last_config.key == self.expresslane.data.self_key() {
            debug!("Expresslane config {} ack successful", last_config.counter);
            return Ok(());
        }

        if self.expresslane.retransmit_count >= MAX_RETRANSMISSION_ATTEMPTS {
            warn!("Expresslane config transmit timed out, setting expresslane to inactive");
            self.set_expresslane_state(ExpresslaneState::Inactive);
            // The stamp was taken before the outcome was known. Drop it so
            // recovery does not wait a whole rotation interval.
            self.expresslane.last_key_rotation = None;
            // Abandoned, not outstanding: the peer already timed out.
            self.expresslane.resolved_config_counter = self.expresslane.config_counter;
            self.expresslane.key_update_timed_out = true;
            return Ok(());
        }

        self.expresslane.retransmit_count += 1;
        debug!(
            "Expresslane config retransmitting {} ({} time)",
            last_config.counter, self.expresslane.retransmit_count
        );

        // Callback to schedule another re-transmission
        (self.schedule_tick_cb)(
            self.expresslane.retransmit_wait_time(),
            &mut self.app_state,
            TickType::ExpresslaneKeyShareTick(ExpresslaneTickData(last_config)),
        );

        let msg = wire::Frame::ExpresslaneConfig(last_config);
        self.send_frame_or_queue(msg)
    }

    /// Resend the degrade notice until acked; nothing else stops the peer.
    /// Any other pending key share ends here, as a degraded peer acks no key.
    fn degrade_notice_tick(&mut self, notice: wire::ExpresslaneConfig) -> ConnectionResult<()> {
        if !notice.is_degrade_notice() || !self.expresslane.rotation_outstanding() {
            return Ok(());
        }

        if self.expresslane.retransmit_count == MAX_RETRANSMISSION_ATTEMPTS {
            warn!("Expresslane degrade notice not acked, still resending it");
        }
        self.expresslane.retransmit_count = self.expresslane.retransmit_count.saturating_add(1);

        (self.schedule_tick_cb)(
            self.expresslane.degrade_notice_wait_time(),
            &mut self.app_state,
            TickType::ExpresslaneKeyShareTick(ExpresslaneTickData(notice)),
        );

        let msg = wire::Frame::ExpresslaneConfig(notice);
        self.send_frame_or_queue(msg)
    }

    /// Expresslane data decrypted while degraded: the peer still sends it.
    /// Tell it again once nothing from before can still be in flight.
    fn expresslane_data_while_degraded(&mut self) {
        let settling = self
            .expresslane
            .degrade_settled_at
            .is_some_and(|at| at.elapsed() < expresslane::EXPRESSLANE_DEGRADE_NOTICE_REPEAT_AFTER);
        if self.expresslane.state != ExpresslaneState::Degraded
            || self.expresslane.rotation_outstanding()
            || settling
        {
            return;
        }
        debug!("Peer still sends expresslane data after the degrade, telling it again");
        self.send_degrade_notice();
    }

    fn expresslane_supported(&self) -> bool {
        self.caps.has_wire_header()
            && self
                .tunnel_protocol_version()
                .ge(&Version::try_new(1, 3).unwrap_or(Version::MINIMUM))
            && !matches!(
                self.expresslane.state,
                ExpresslaneState::Disabled | ExpresslaneState::WaitingForClient
            )
    }

    fn expresslane_ready(&self) -> bool {
        self.expresslane_supported()
            && matches!(self.expresslane.state, ExpresslaneState::Active)
            && self.expresslane.data.has_valid_keys()
    }

    /// Set the expresslane state; if it changed, publish it and emit the event.
    fn set_expresslane_state(&mut self, new_state: ExpresslaneState) {
        if self.expresslane.state == new_state {
            return;
        }
        self.expresslane.state = new_state;
        if new_state == ExpresslaneState::Degraded {
            self.expresslane.degrade_settled_at = Some(Instant::now());
        }
        self.publish_expresslane();
        self.event(Event::ExpresslaneStateChanged(new_state));
    }

    /// Encode expresslane metrics as a binary payload.
    ///
    /// Encodes absolute cumulative counters: [packets_sent: u64, packets_received: u64].
    /// The receiving side computes per-interval deltas by comparing against
    /// the previous exchange's values.
    ///
    /// Returns an empty payload if expresslane is not ready.
    fn encode_expresslane_metrics_payload(&mut self) -> Bytes {
        if !self.expresslane_ready() {
            return Default::default();
        }

        // An empty payload tells the peer "no reading this window" - better than
        // zeros it would read as total loss.
        let Ok((current_sent, current_recv)) = self.expresslane.stats(self.session_id) else {
            return Default::default();
        };

        let mut buf = bytes::BytesMut::with_capacity(16);
        buf.put_u64(current_sent);
        buf.put_u64(current_recv);
        buf.freeze()
    }

    fn handle_expresslane_config(
        &mut self,
        config: wire::ExpresslaneConfig,
    ) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }
        let neg_version = wire::negotiate_version(config.version);
        if neg_version != self.expresslane.data.version() {
            info!(
                "Negotiated expresslane version: {:?} [max:{:?} peer:{:?}]",
                neg_version,
                ExpresslaneVersion::MAX,
                config.version,
            );
            if !self.expresslane.data.set_version(neg_version) {
                warn!("Ignoring expresslane version change, data already sent");
            }
        }

        // Expresslane is off on this side. Ack so the peer stops
        // retransmitting, but take no key or state change from it.
        if matches!(self.expresslane.state, ExpresslaneState::Disabled) {
            if !config.ack {
                debug!("Ignoring expresslane config from peer (expresslane disabled)");
                self.ack_expresslane_config(config);
            }
            return Ok(());
        }

        // Handle acknowledgement from peer
        if config.ack {
            if config.counter == self.expresslane.config_counter {
                // Peer acknowledged, can update local key now
                self.expresslane.data.promote_self_key();
                debug!("Updating expresslane self keys");
                self.expresslane.retransmit_count = 0;
                self.expresslane.resolved_config_counter = config.counter;
                self.expresslane.key_update_timed_out = false;
                if self.expresslane.state == ExpresslaneState::Degraded {
                    self.expresslane.degrade_settled_at = Some(Instant::now());
                }
                // Self key updated, expresslane may now be ready.
                self.expresslane_key_changed();
            }
            return Ok(());
        }

        // Dont allow to update the expresslane status, if expresslane is degraded
        // A key gets no ACK either, since peer should not enable expresslane
        if matches!(self.expresslane.state, ExpresslaneState::Degraded) {
            if config.is_degrade_notice() {
                // The peer resends until acked, and the first ack may be lost.
                self.ack_expresslane_config(config);
                // Or it still gets our expresslane: a consumer that did not stop gets another go.
                self.publish_expresslane();
            } else {
                debug!("Ignoring expresslane config from peer (expresslane degraded)");
            }
            return Ok(());
        }

        // Server starts in WaitingForClient. The client's first config
        // transitions the server to Pending, which enables
        // expresslane_supported() and allows the server to send its own key.
        if matches!(self.expresslane.state, ExpresslaneState::WaitingForClient) {
            self.set_expresslane_state(ExpresslaneState::Inactive);
        }

        if config.enabled {
            debug!("Peer has updated expresslane key");
            self.expresslane.data.update_peer_key(config.key)?;
            debug!("Updating expresslane peer keys");
            self.expresslane_key_changed();
        } else if config.is_degrade_notice() {
            // Degrade notice from `set_expresslane_degraded`. A failed key
            // update also sends enabled=false, but with a random key.
            debug!("Peer has degraded expresslane, setting state to Degraded");
            self.set_expresslane_state(ExpresslaneState::Degraded);
        } else {
            debug!("Peer has disabled expresslane, setting state to Inactive");
            self.set_expresslane_state(ExpresslaneState::Inactive);
        }

        self.ack_expresslane_config(config);

        // Send our own key share so the peer can set our peer key.
        // No-op if we already have a pending key.
        let _ = self.rotate_expresslane_key();

        Ok(())
    }

    /// Send acknowledgement with the negotiated version
    fn ack_expresslane_config(&mut self, mut config: wire::ExpresslaneConfig) {
        config.ack = true;
        config.version = self.expresslane.data.version();
        let msg = wire::Frame::ExpresslaneConfig(config);
        let _ = self.send_frame_or_queue(msg);
    }

    /// Rotate expresslane key, subject to the configured rotation interval.
    pub fn rotate_expresslane_key(&mut self) -> ConnectionResult<()> {
        let gate = self.expresslane.rotate_periodic_gate();
        self.rotate_expresslane_key_gated(gate).map(|_| ())
    }

    /// Rotate expresslane key regardless of the rotation interval.
    ///
    /// For a caller that knows the current key's budget is spent - an
    /// offload engine reporting [`crate::OffloadEvent::KeyRotationNeeded`] - where
    /// waiting for the interval would keep using a key past its limit.
    /// Prefer [`Self::rotate_expresslane_key`] for periodic rotation.
    ///
    /// A no-op while a config exchange from an earlier rotation is still
    /// outstanding: an offload engine that has not seen the counter reset
    /// will keep reporting the same session on every drain until the key
    /// actually changes, and restarting the exchange on every report would
    /// give it no chance to complete.
    /// `Ok(false)` means the guard suppressed the rotation and no key exchange
    /// was started - the caller has nothing to wait for and nothing to report.
    pub fn rotate_expresslane_key_now(&mut self) -> ConnectionResult<bool> {
        let gate = self.expresslane.rotate_now_gate();
        self.rotate_expresslane_key_gated(gate)
    }

    /// Rotate subject to an already-taken guard decision. The two public
    /// entry points differ only in which guard they consult. `Ok(false)` is a
    /// suppressed rotation, `Ok(true)` a started one.
    fn rotate_expresslane_key_gated(
        &mut self,
        gate: expresslane::RotateGate,
    ) -> ConnectionResult<bool> {
        if !self.expresslane_supported() {
            return Ok(false);
        }
        match gate {
            expresslane::RotateGate::Degraded => Err(ConnectionError::ExpreslaneDegraded),
            expresslane::RotateGate::Skip => Ok(false),
            expresslane::RotateGate::Proceed => self.rotate_expresslane_key_inner().map(|()| true),
        }
    }

    fn rotate_expresslane_key_inner(&mut self) -> ConnectionResult<()> {
        if !self.expresslane_supported() {
            return Ok(());
        }

        // Don't allow key rotation if expresslane is degraded
        if matches!(self.expresslane.state, ExpresslaneState::Degraded) {
            return Err(ConnectionError::ExpreslaneDegraded);
        }

        let key_bytes: [u8; EXPRESSLANE_KEY_SIZE] =
            StandardUniform.sample(&mut *self.rng.lock().unwrap());
        let key = ExpresslaneKey::from(key_bytes);
        // Do not update current encrpytion key. Just update self key and
        // share it with peer. Only after peer acknowledged, update it in
        // [`self::handle_expresslane_config`]
        //
        // If updating key failed, send disabled to peer
        let enabled = self.expresslane.data.update_next_self_key(key).is_ok();
        debug!("Updating expresslane next self keys: enabled={enabled}");

        // Outgoing version: if we have already negotiated a version
        // with the peer, use that. Otherwise advertise our local max
        let version = match self.expresslane.data.version() {
            ExpresslaneVersion::Unknown => ExpresslaneVersion::MAX,
            v => v,
        };

        self.expresslane.config_counter += 1;
        let config = wire::ExpresslaneConfig {
            enabled,
            key,
            version,
            ack: false,
            counter: self.expresslane.config_counter,
        };

        let msg = wire::Frame::ExpresslaneConfig(config);
        let _ = self.send_frame_or_queue(msg);

        self.expresslane.last_key_rotation = Some(Instant::now());
        self.expresslane.retransmit_count = 0;

        // Callback to schedule re-transmission if required
        (self.schedule_tick_cb)(
            self.expresslane.retransmit_wait_time(),
            &mut self.app_state,
            TickType::ExpresslaneKeyShareTick(ExpresslaneTickData(config)),
        );
        Ok(())
    }

    /// Mark expresslane as [Degraded](ExpresslaneState::Degraded) and notify the peer to also disable
    fn set_expresslane_degraded(&mut self) {
        self.set_expresslane_state(ExpresslaneState::Degraded);
        let _ = self
            .expresslane
            .data
            .update_next_self_key(ExpresslaneKey::INVALID);
        self.send_degrade_notice();
    }

    /// Tell the peer that expresslane is degraded, until it acks.
    fn send_degrade_notice(&mut self) {
        let key = ExpresslaneKey::INVALID;
        let version = match self.expresslane.data.version() {
            ExpresslaneVersion::Unknown => ExpresslaneVersion::MAX,
            v => v,
        };

        self.expresslane.config_counter += 1;
        let config = wire::ExpresslaneConfig {
            enabled: false,
            key,
            version,
            ack: false,
            counter: self.expresslane.config_counter,
        };

        let msg = wire::Frame::ExpresslaneConfig(config);
        let _ = self.send_frame_or_queue(msg);

        self.expresslane.retransmit_count = 0;

        // Callback to schedule re-transmission if required
        // reuses same retry logic as key rotation
        (self.schedule_tick_cb)(
            self.expresslane.retransmit_wait_time(),
            &mut self.app_state,
            TickType::ExpresslaneKeyShareTick(ExpresslaneTickData(config)),
        );
    }

    /// A key changed: publish it, as Active if both keys are now valid.
    fn expresslane_key_changed(&mut self) {
        // Never from Degraded, nor after a timed out key update until its next ack.
        if self.expresslane.data.has_valid_keys()
            && !matches!(
                self.expresslane.state,
                ExpresslaneState::Active | ExpresslaneState::Degraded
            )
            && !self.expresslane.key_update_timed_out
        {
            self.set_expresslane_state(ExpresslaneState::Active);
        } else {
            self.publish_expresslane();
        }
    }

    /// Hand the current keys and state to the consumer.
    fn publish_expresslane(&self) {
        if matches!(self.state, State::Disconnecting | State::Disconnected) {
            return;
        }
        if matches!(self.expresslane.state, ExpresslaneState::Disabled) {
            return;
        }
        if let Some(xp_config_cb) = &self.expresslane.cb {
            let self_key = self.expresslane.data.self_key();
            let peer_key = self.expresslane.data.peer_key();
            let data = ExpresslaneCbData {
                self_key,
                peer_key,
                peer_sockaddr: self.peer_addr(),
                version: self.expresslane.data.version(),
                state: self.expresslane.state,
            };
            xp_config_cb.update(self.session_id, data, &self.app_state);
        }
    }

    fn send_expresslane_data(
        &mut self,
        data: &mut BytesMut,
        is_encoded: bool,
    ) -> ConnectionResult<()> {
        // Generate random IV
        let iv: [u8; 12] = StandardUniform.sample(&mut *self.rng.lock().unwrap());

        let mut buf = BytesMut::new();
        // The same session id as in the Lightway Header: on the server,
        // the pending one during a rotation.
        let session_id = self.encapsulation.session_id();
        self.expresslane
            .data
            .append_to_wire(
                &mut buf,
                *session_id.as_bytes(),
                data.as_ref(),
                iv,
                is_encoded,
            )
            .map_err(expresslane_encrypt_error)?;
        self.activity.last_data_traffic_from_peer = Instant::now();

        self.encapsulation
            .send_expresslane(buf.as_ref())
            .map_err(ConnectionError::OutsideIoWriteError)
    }

    fn handle_auth_request(&mut self, auth_request: wire::AuthRequest) -> ConnectionResult<()> {
        let ConnectionMode::Server {
            auth,
            auth_handle,
            ip_pool,
            key_update,
            ..
        } = &mut self.mode
        else {
            return Err(ConnectionError::InvalidMode);
        };

        // Normally we would expect to be in `State::LinkUp` when
        // authenticating. However with aggressive connection mode we
        // may have seen the first request and therefore moved to
        // `State::Online` but the reply might have been lost,
        // therefore we also process auth requests while already in
        // `State::Online` so that the reply will be repeated.
        if !matches!(self.state, State::LinkUp | State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        let Some(ip_config) = ip_pool.alloc(&mut self.app_state) else {
            self.send_auth_failure();
            return Err(ConnectionError::NoAvailableClientIp);
        };

        let Some(inside_io) = self.inside_io.as_ref() else {
            self.send_auth_failure();
            return Err(ConnectionError::InvalidInsideIo);
        };

        match auth.authorize(&auth_request.auth_method, &mut self.app_state) {
            ServerAuthResult::Granted {
                tunnel_protocol_version,
                handle,
            } => {
                debug!(
                    "Setting tunnel protocol version : {:?}",
                    tunnel_protocol_version
                );
                key_update.online();

                let msg = wire::Frame::AuthSuccessWithConfigV4(wire::AuthSuccessWithConfigV4 {
                    local_ip: ip_config.client_ip.to_string(),
                    peer_ip: ip_config.server_ip.to_string(),
                    dns_ip: ip_config.dns_ip.to_string(),
                    mtu: format!("{}", inside_io.mtu()),
                    session: self.session_id,
                });

                if let Some(ref handle) = handle {
                    self.can_use_inside_pkt_encoding =
                        handle.features().contains(&LightwayFeature::InsidePktCodec);
                }

                *auth_handle = handle;

                self.send_frame_or_queue(msg)?;

                if let Some(v) = tunnel_protocol_version {
                    self.set_tunnel_protocol_version(v)?
                }

                self.set_state(State::Online)?;
                Ok(())
            }
            ServerAuthResult::Denied => {
                self.send_auth_failure();
                Err(ConnectionError::AccessDenied)
            }
        }
    }

    fn handle_auth_response(&mut self, cfg: AuthSuccessWithConfigV4) -> ConnectionResult<()> {
        info!(config = ?cfg, "Authentication succeeded");

        // Ignore the message if client is already online
        if matches!(self.state, State::Online) {
            return Ok(());
        }

        if let Ok(inside_mtu) = cfg.mtu.parse()
            && self.caps.is_lossy()
            && self.pmtud.is_some()
            && inside_mtu > self.transport.max_frame_payload()
        {
            return Err(ConnectionError::PathMtuDiscoveryRequired {
                inside_mtu,
                max_frame_payload: self.transport.max_frame_payload(),
            });
        }

        if let ConnectionMode::Client { ip_config_cb, .. } = &self.mode {
            let ip_config = cfg.try_into()?;
            ip_config_cb.ip_config(&mut self.app_state, ip_config);
        } else {
            // Server should never be authenticating.
            return Err(ConnectionError::InvalidMode);
        }

        // Set connection state to Online
        self.set_state(State::Online)?;

        Ok(())
    }

    fn handle_outside_data_bytes(
        &mut self,
        mut inside_bytes: BytesMut,
        is_encoded: bool,
    ) -> ConnectionResult<()> {
        if !is_encoded {
            return self.send_to_inside(inside_bytes);
        }

        let decoder = match &mut self.inside_pkt_decoder {
            Some(decoder) => decoder,
            None => {
                // No decoder exists to process the encoded packet
                return Err(ConnectionError::PacketCodecDoesNotExist);
            }
        };

        let decoder_state = decoder.store(&mut inside_bytes);
        match decoder_state {
            Ok(CodecStatus::PacketAccepted) => Ok(()),
            Ok(CodecStatus::SkipPacket) => {
                // The decoder does not accept the packet.
                // Packet should not be decoded. Sending to inside directly.
                self.send_to_inside(inside_bytes)
            }
            Err(e) => Err(ConnectionError::PacketCodecError(e)),
        }
    }

    /// Send a packet to the inside
    pub fn send_to_inside(&mut self, mut inside_pkt: BytesMut) -> ConnectionResult<()> {
        use ConnectionError::InvalidInsidePacket;
        use InvalidPacketError::InvalidIpv4Packet;

        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        if !ipv4_is_valid_packet(inside_pkt.as_ref()) {
            return Err(InvalidInsidePacket(InvalidIpv4Packet));
        }

        let Some(inside_io) = &self.inside_io else {
            return Err(InvalidInsidePacket(InvalidIpv4Packet));
        };

        match self.inside_plugins.do_egress(&mut inside_pkt) {
            PluginResult::Accept => {}
            PluginResult::Drop => {
                return Ok(());
            }
            PluginResult::DropWithReply(b) => {
                return Err(ConnectionError::PluginDropWithReply(b));
            }
            PluginResult::Error(e) => {
                return Err(ConnectionError::PluginError(e));
            }
        }

        self.activity.last_data_traffic_from_peer = Instant::now();
        self.activity.last_data_delivered_to_inside = Instant::now();
        match inside_io.send(inside_pkt, &mut self.app_state) {
            IOCallbackResult::Ok(_nr) => {}
            IOCallbackResult::Err(err) => {
                metrics::inside_io_send_failed(err);
            }
            IOCallbackResult::WouldBlock => {}
        }

        Ok(())
    }

    fn handle_outside_data_packet(
        &mut self,
        data: wire::Data,
        is_encoded: bool,
    ) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        // into_owned should be a NOP here since
        // `wire::Data::try_from_wire` produced a `Cow::Owned`
        // variant.
        self.handle_outside_data_bytes(data.data.into_owned(), is_encoded)
    }

    fn handle_outside_data_fragment(
        &mut self,
        frag: wire::DataFrag,
        is_encoded: bool,
    ) -> ConnectionResult<()> {
        if !matches!(self.state, State::Online) {
            return Err(ConnectionError::InvalidState);
        }

        match self.fragment_map.add_fragment(frag) {
            FragmentMapResult::Complete(data) => {
                self.handle_outside_data_bytes(data, is_encoded)?;
                Ok(())
            }
            FragmentMapResult::Incomplete => Ok(()),
            FragmentMapResult::Err(err) => Err(err.into()),
        }
    }

    /// Process an EncodingRequest packet (Server only)
    fn process_encoding_request_pkt(&mut self, er: wire::EncodingRequest) -> ConnectionResult<()> {
        let encoder = match self.inside_pkt_encoder.clone() {
            Some(encoder) => encoder,
            None => {
                debug!("Received EncodingRequest packet without an encoder.");
                return Ok(()); // No encoder. Ignoring the request.
            }
        };

        if !self.can_use_inside_pkt_encoding {
            warn!(
                "Received EncodingRequest packet while connection has no authorization to use inside packet encoding"
            );
            metrics::received_encoding_req_no_authorization();
            let msg = wire::Frame::EncodingResponse(wire::EncodingResponse {
                id: er.id,
                enable: false,
            });
            return self.send_frame_or_queue(msg);
        }

        if !matches!(self.state, State::Online) {
            warn!("Received EncodingRequest packet before state is Online");
            metrics::received_encoding_req_non_online();
            return Err(ConnectionError::InvalidState);
        }

        if !self.caps.is_lossy() {
            warn!("Received EncodingRequest packet on a transport that is not lossy.");
            metrics::received_encoding_req_with_tcp();
            return Err(ConnectionError::InvalidConnectionType);
        }

        if !matches!(self.mode, ConnectionMode::Server { .. }) {
            error!("Received EncodingRequest as a client");
            return Err(ConnectionError::InvalidMode);
        }

        // Stale request as it is older than the latest acknowledged encoding request.
        // Do nothing and return.
        if er.id < self.encoding_request_states.id_counter {
            debug!(
                "Client {:?}: received stale encode request. request: {}, current: {}",
                self.session_id, er.id, self.encoding_request_states.id_counter
            );
            return Ok(());
        }

        // Update the latest acknowledged packet's id
        self.encoding_request_states.id_counter = er.id;

        encoder.set_encoding_state(er.enable);
        debug!(
            "Client {:?}: EncodingRequest {} received. encoding state now: {}.",
            self.session_id,
            self.encoding_request_states.id_counter,
            encoder.get_encoding_state()
        );

        self.event(Event::EncodingStateChanged { enabled: er.enable });

        // Reply to the client.
        let msg = wire::Frame::EncodingResponse(wire::EncodingResponse {
            id: er.id,
            enable: er.enable,
        });
        self.send_frame_or_queue(msg)
    }

    /// Process an EncodingResponse packet (Client only)
    fn process_encoding_response_pkt(
        &mut self,
        te: wire::EncodingResponse,
    ) -> ConnectionResult<()> {
        let encoder = match &mut self.inside_pkt_encoder {
            Some(encoder) => encoder,
            None => {
                warn!("Received EncodingResponse packet even without an encoder.");
                return Err(ConnectionError::PacketCodecDoesNotExist);
            }
        };

        if !matches!(self.state, State::Online) {
            warn!("Received encoding request packet before state is Online");
            return Err(ConnectionError::InvalidState);
        }

        if !self.caps.is_lossy() {
            error!("Received Encoding response packet on a transport that is not lossy.");
            return Err(ConnectionError::InvalidConnectionType);
        }

        if !matches!(self.mode, ConnectionMode::Client { .. }) {
            warn!("Received an encoding response as a server");
            metrics::received_encoding_res_as_server();
            return Err(ConnectionError::InvalidMode);
        }

        // Latest encoding request is already acknowledged
        if self.encoding_request_states.pending_request_pkt.is_none() {
            debug!("response received when request already acknowledged");
            return Ok(());
        }

        if te.id != self.encoding_request_states.id_counter {
            debug!(
                "stale encoding response received. response id: {}, current id: {}",
                te.id, self.encoding_request_states.id_counter
            );
            return Ok(());
        }

        let new_setting = te.enable;

        encoder.set_encoding_state(new_setting);
        info!("inside packet encoding state is now set to {}", new_setting);

        self.event(Event::EncodingStateChanged {
            enabled: new_setting,
        });

        // Removes from pending pkt store such that it is no longer retransmitted
        self.encoding_request_states.pending_request_pkt = None;

        Ok(())
    }

    /// Get the current encoding state from the encoder
    pub fn is_encoding_enabled(&self) -> bool {
        self.inside_pkt_encoder
            .as_ref()
            .map(|encoder| encoder.get_encoding_state())
            .unwrap_or(false)
    }

    /// Create and send an encoding request to the server. (Client only)
    pub fn set_encoding(&mut self, enable: bool) -> ConnectionResult<()> {
        if self.inside_pkt_encoder.is_none() {
            return Err(ConnectionError::PacketCodecDoesNotExist);
        }

        if !matches!(self.state, State::Online) {
            error!("Attempting to send encoding request packet before state is Online");
            return Err(ConnectionError::InvalidState);
        }

        if !self.caps.is_lossy() {
            return Err(ConnectionError::InvalidConnectionType);
        }

        self.encoding_request_states.id_counter =
            self.encoding_request_states.id_counter.wrapping_add(1);
        let encoding_request = wire::EncodingRequest {
            id: self.encoding_request_states.id_counter,
            enable,
        };

        self.encoding_request_states.pending_request_pkt = Some(encoding_request.clone());
        self.encoding_request_states.retransmissions_counter = 0;

        let msg = wire::Frame::EncodingRequest(encoding_request);

        // Callback to schedule a re-transmission
        (self.schedule_tick_cb)(
            self.encoding_request_states.retransmit_wait_time(),
            &mut self.app_state,
            TickType::PktCodecTick(self.encoding_request_states.id_counter),
        );

        debug!(
            "Encoding Request {} created",
            self.encoding_request_states.id_counter
        );

        self.send_frame_or_queue(msg)
    }

    /// Data-plane stall guard for the inside packet codec. (Client only)
    ///
    /// When the codec is active but no decoded packet has reached the inside
    /// path within `timeout`, the codec is black-holing the data plane: control
    /// frames (keepalive) bypass the codec, so the tunnel still looks alive and
    /// neither keepalive nor the tracer can observe the failure. Request
    /// disabling the codec so traffic falls back to unencoded, rather than
    /// tearing the tunnel down.
    ///
    /// Returns `true` if a disable request was sent this call. A single stall
    /// episode sends one request: calls are suppressed while a request is
    /// pending and once encoding is off. `timeout == ZERO` disables the check.
    pub fn downgrade_inside_pkt_codec_if_stalled(
        &mut self,
        timeout: Duration,
    ) -> ConnectionResult<bool> {
        if timeout.is_zero() || !self.is_encoding_enabled() {
            return Ok(false);
        }
        // A codec change is already in flight; wait for it to resolve.
        if self.encoding_request_states.pending_request_pkt.is_some() {
            return Ok(false);
        }
        let stalled = Instant::now()
            .saturating_duration_since(self.activity.last_data_delivered_to_inside)
            > timeout;
        if !stalled {
            return Ok(false);
        }
        self.set_encoding(false)?;
        Ok(true)
    }

    /// Attempts to retransmit the currently pending encoding request packet. (Client only)
    pub fn codec_tick(&mut self, request_id: u64) -> ConnectionResult<()> {
        if self.inside_pkt_encoder.is_none() {
            return Err(ConnectionError::PacketCodecDoesNotExist);
        }

        if !matches!(self.state, State::Online) {
            warn!("Attempting to send encoding request packet before state is Online");
            return Err(ConnectionError::InvalidState);
        }

        if !self.caps.is_lossy() {
            return Err(ConnectionError::InvalidConnectionType);
        }

        if !matches!(self.mode, ConnectionMode::Client { .. }) {
            error!("Attempting to send an EncodingRequest as a server");
            return Err(ConnectionError::InvalidMode);
        }

        let pending_request_pkt = match &self.encoding_request_states.pending_request_pkt {
            Some(pkt) => pkt,
            None => {
                // Latest encoding request is already acknowledged/failed
                debug!(
                    "retransmit for {} cancelled as there is no pending pkt",
                    request_id
                );
                return Ok(());
            }
        };

        // Ignore retransmit calls for the stale requests.
        if request_id != self.encoding_request_states.id_counter {
            debug!(
                "retransmit request for stale request {} cancelled",
                request_id
            );
            return Ok(());
        }

        if self.encoding_request_states.retransmissions_counter
            >= ENCODING_REQUEST_PKT_MAX_RETRANSMISSION_ATTEMPTS
        {
            warn!("EncodingRequest retransmission max attempts reached");

            // Remove the pending packet
            self.encoding_request_states.pending_request_pkt = None;

            return Ok(());
        }

        self.encoding_request_states.retransmissions_counter += 1;

        debug!(
            "encoding request {} attempting retransmission no. {}",
            request_id, self.encoding_request_states.retransmissions_counter
        );

        // Callback to schedule another re-transmission
        (self.schedule_tick_cb)(
            self.encoding_request_states.retransmit_wait_time(),
            &mut self.app_state,
            TickType::PktCodecTick(self.encoding_request_states.id_counter),
        );

        let msg = wire::Frame::EncodingRequest(pending_request_pkt.clone());
        self.send_frame_or_queue(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    mod gso_batch_tests {
        use super::super::gso_fits_one_batch;

        /// An aggregate up to the segment cap is batched; one past it is
        /// not. Pins the boundary at `MAX_GSO_SEGS` inclusive so the
        /// aggregate is degraded to per-segment sends rather than dropped.
        #[test]
        fn batches_up_to_the_cap_inclusive() {
            assert!(gso_fits_one_batch(1));
            assert!(gso_fits_one_batch(crate::gso::MAX_GSO_SEGS));
            assert!(!gso_fits_one_batch(crate::gso::MAX_GSO_SEGS + 1));
            // 65535 / 536 -- the small-MSS peer case.
            assert!(!gso_fits_one_batch(122));
        }
    }

    /// `advance_strikes` ignores AppState; pick the simplest `Send` type.
    type Conn = Connection<()>;

    const BAD: (u64, u64) = (100, 0); // 100% loss
    const GOOD: (u64, u64) = (100, 100);
    const BELOW_MIN: (u64, u64) = (9, 0); // under MIN_PACKETS_FOR_LOSS_CHECK

    #[test]
    fn single_bad_window_does_not_degrade() {
        assert_eq!(Conn::advance_strikes(0, BAD.0, BAD.1), Some((1, false)));
    }

    #[test]
    fn consecutive_bad_windows_degrade() {
        let threshold = expresslane::EXPRESSLANE_DEGRADE_STRIKES;
        let mut strikes = 0;
        for window in 1..threshold {
            let degrade;
            (strikes, degrade) = Conn::advance_strikes(strikes, BAD.0, BAD.1).unwrap();
            assert_eq!((strikes, degrade), (window, false));
        }
        assert_eq!(
            Conn::advance_strikes(strikes, BAD.0, BAD.1),
            Some((threshold, true))
        );
    }

    #[test]
    fn good_window_drains_one_strike() {
        let (strikes, _) = Conn::advance_strikes(0, BAD.0, BAD.1).unwrap();
        let (strikes, _) = Conn::advance_strikes(strikes, BAD.0, BAD.1).unwrap();
        assert_eq!(strikes, 2);
        assert_eq!(
            Conn::advance_strikes(strikes, GOOD.0, GOOD.1),
            Some((1, false)),
            "a clean window drains one strike, it does not clear the bucket"
        );
    }

    #[test]
    fn drain_floors_at_zero() {
        assert_eq!(Conn::advance_strikes(0, GOOD.0, GOOD.1), Some((0, false)));
    }

    /// An attacker alternating (threshold - 1) bad windows with one clean
    /// window would evade a reset-on-good counter forever. Draining makes
    /// the bucket climb anyway.
    #[test]
    fn pulsed_drops_still_degrade() {
        let threshold = expresslane::EXPRESSLANE_DEGRADE_STRIKES;
        let mut strikes = 0;
        for _ in 0..10 {
            for _ in 0..threshold - 1 {
                let degrade;
                (strikes, degrade) = Conn::advance_strikes(strikes, BAD.0, BAD.1).unwrap();
                if degrade {
                    return;
                }
            }
            (strikes, _) = Conn::advance_strikes(strikes, GOOD.0, GOOD.1).unwrap();
        }
        panic!("pulsed drop pattern never degraded, bucket stuck at {strikes}");
    }

    #[test]
    fn a_window_with_too_few_packets_is_not_judged() {
        assert_eq!(Conn::advance_strikes(1, BELOW_MIN.0, BELOW_MIN.1), None);
        assert_eq!(Conn::advance_strikes(1, 0, 0), None);
    }

    #[test]
    fn the_smallest_window_that_is_judged() {
        let min = Conn::MIN_PACKETS_FOR_LOSS_CHECK;
        assert_eq!(Conn::advance_strikes(1, min, 0), Some((2, false)));
        assert_eq!(Conn::advance_strikes(1, min, min), Some((0, false)));
    }

    #[test]
    fn strikes_expire_after_a_while_without_a_bad_window() {
        let t0 = Instant::now();
        let expiry = expresslane::EXPRESSLANE_STRIKES_EXPIRY;
        assert_eq!(Conn::unexpired_strikes(2, None, t0 + expiry), 2);
        assert_eq!(Conn::unexpired_strikes(2, Some(t0), t0 + expiry / 2), 2);
        assert_eq!(Conn::unexpired_strikes(2, Some(t0), t0 + expiry), 0);
    }

    #[test]
    fn a_bad_window_after_expired_strikes_does_not_degrade() {
        let t0 = Instant::now();
        let (strikes, _) = Conn::advance_strikes(0, BAD.0, BAD.1).unwrap();
        let (strikes, _) = Conn::advance_strikes(strikes, BAD.0, BAD.1).unwrap();
        let later = t0 + expresslane::EXPRESSLANE_STRIKES_EXPIRY;
        let strikes = Conn::unexpired_strikes(strikes, Some(t0), later);
        assert_eq!(
            Conn::advance_strikes(strikes, BAD.0, BAD.1),
            Some((1, false))
        );
    }

    #[test]
    fn strikes_saturate_instead_of_wrapping() {
        assert_eq!(
            Conn::advance_strikes(u8::MAX, BAD.0, BAD.1),
            Some((u8::MAX, true))
        );
    }

    /// An FFI host must be able to name and inspect the tick payload; without
    /// it, dropping the tick silently loses retransmission and its timeout.
    #[test]
    fn tick_data_is_nameable_and_debuggable() {
        fn assert_traits<T: std::fmt::Debug + Clone>() {}
        assert_traits::<crate::ExpresslaneTickData>();
    }
}
