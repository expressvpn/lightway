//! The transport under a [`crate::Connection`].
//!
//! A transport owns the secure session. It turns Lightway frames into
//! records and records back into frames. It never touches the outside
//! IO: the connection takes the records and sends them.

#[cfg(any(test, feature = "test-utils"))]
pub mod mock;
pub(crate) mod tls;

use std::time::Duration;

use bytes::BytesMut;

use crate::KeyShare;
use crate::tls::ProtocolVersion;

/// Progress of a transport operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll<T> {
    /// The operation finished.
    Ready(T),
    /// The operation needs more outside I/O. Each method states what
    /// the connection does next.
    Pending,
}

/// Result of a transport operation that can need more outside I/O.
pub type PollResult<T> = Result<Poll<T>, TransportError>;

/// An error from the transport. The transport decides whether the
/// connection survives it.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct TransportError {
    fatal: bool,
    error: Box<dyn std::error::Error + Send + Sync>,
}

impl TransportError {
    /// Wrap an error. Set `fatal` when the error ends the connection.
    /// On a transport that is not lossy, every error ends the connection.
    pub fn new(fatal: bool, error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self {
            fatal,
            error: error.into(),
        }
    }

    /// Whether this error ends the connection.
    pub fn is_fatal(&self) -> bool {
        self.fatal
    }
}

/// How a transport delivers records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// In order, and never lost. When the outside path blocks, the
    /// connection queues the frames that nothing above retransmits
    /// (control and inner UDP).
    Stream,
    /// One Lightway frame travels per packet, and packets are
    /// independent. A packet can be lost or reordered, and nothing
    /// retransmits it, unless `reliable_control` is set.
    Datagram {
        /// Every packet starts with a [`crate::Header`] that carries the
        /// session id. Expresslane needs it: the header marks an
        /// expresslane record and carries the session id that its
        /// decryption uses.
        wire_header: bool,
        /// The transport retransmits every frame that does not carry
        /// inside packets. Thus a client tick during auth does not
        /// resend the auth request.
        reliable_control: bool,
    },
}

/// What a transport can and cannot do. The connection adapts its
/// encapsulation, queueing and error handling to these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportCaps {
    /// How the transport delivers records.
    pub delivery: Delivery,
    /// The connection survives a change of the local network, so a
    /// client probes the new path and does not reconnect.
    pub supports_roaming: bool,
}

impl TransportCaps {
    /// Whether a record can be lost: [`Delivery::Datagram`].
    pub fn is_lossy(&self) -> bool {
        matches!(self.delivery, Delivery::Datagram { .. })
    }

    /// Whether every packet starts with a [`crate::Header`].
    pub fn has_wire_header(&self) -> bool {
        matches!(
            self.delivery,
            Delivery::Datagram {
                wire_header: true,
                ..
            }
        )
    }
}

/// The transport under a connection.
///
/// Every method is synchronous. A method that needs the outside path
/// reports [`Poll::Pending`]. After each call, the connection takes
/// every record with [`Transport::poll_transmit`].
pub trait Transport: Send {
    /// Capabilities of this transport. The connection reads them once,
    /// when it is built.
    fn caps(&self) -> TransportCaps;

    /// Largest number of frame bytes one packet can carry. The
    /// connection reads this only on a datagram transport. It stays
    /// constant for the life of the transport.
    fn max_frame_payload(&self) -> usize;

    /// Drive the handshake. `Ready` once the secure link is up. On
    /// `Pending`, the connection calls it again after the next outside
    /// packet.
    fn handshake(&mut self) -> PollResult<()>;

    /// Hand one received record to the transport.
    fn feed(&mut self, buf: &[u8]);

    /// The connection calls this after it processes the current packet.
    /// A lossy transport drops what the session did not consume, because
    /// a record never spans packets.
    fn packet_done(&mut self);

    /// Read decrypted frame bytes into `into`. `Pending` once no bytes
    /// are left, until the next outside packet. On a datagram transport,
    /// the bytes of one packet hold only whole frames. The connection
    /// drops a partial frame at the end of each packet.
    fn read(&mut self, into: &mut BytesMut) -> PollResult<usize>;

    /// Encrypt one Lightway frame into records and consume it. The
    /// connection calls this only after the handshake is `Ready`.
    fn write(&mut self, frame: &mut BytesMut) -> Result<(), TransportError>;

    /// Take the next record to send, if any.
    fn poll_transmit(&mut self) -> Option<BytesMut>;

    /// Close the secure session.
    fn shutdown(&mut self);

    /// Start a key update. [`Poll::Pending`] still counts as started:
    /// the backend sends it on a later write.
    fn key_update(&mut self) -> PollResult<()>;

    /// Whether a key update is in flight.
    fn key_update_pending(&mut self) -> bool;

    /// Interval until the transport needs a tick, `None` when it
    /// needs no ticks. The connection asks each time it takes records
    /// from the transport, in every state. When the interval ends before
    /// the tick that is already due, the connection schedules a new
    /// tick.
    fn tick_interval(&mut self) -> Option<Duration>;

    /// The connection calls this on each tick. While a client
    /// authenticates, its tick resends the auth request instead, except
    /// with `reliable_control`. Retransmit here if necessary, and return
    /// true when the peer is lost.
    fn has_timed_out(&mut self) -> bool;

    /// Negotiated secure protocol version.
    fn protocol_version(&mut self) -> ProtocolVersion;

    /// Negotiated cipher, once the link is up.
    fn current_cipher(&mut self) -> Option<String>;

    /// Negotiated key exchange group, once the link is up.
    fn current_curve(&mut self) -> Option<String>;

    /// The connection calls this when it reaches
    /// [`crate::State::Online`], after auth.
    fn online(&mut self);
}

/// Handshake settings that only a client uses.
#[derive(Debug, Clone, Default)]
pub struct ClientTransportArgs {
    /// Domain name the peer's certificate must match.
    pub domain_name: Option<String>,
    /// Server name to announce in the handshake.
    pub sni: Option<String>,
    /// Key share to offer in the first handshake message.
    pub key_share: ClientKeyShare,
}

/// What a client offers in the `key_share` extension of its first
/// handshake message.
#[derive(Debug, Clone, Copy, Default)]
pub enum ClientKeyShare {
    /// Let the transport choose.
    #[default]
    Default,
    /// Offer a share for this post-quantum group.
    Group(KeyShare),
    /// Offer no share. The server picks the group in its reply.
    Empty,
}

/// Arguments that every factory needs to build one transport.
pub struct TransportArgs {
    /// Largest UDP payload of one outside packet: the outside MTU less
    /// the IP and UDP headers. A transport whose packets carry a wire
    /// header keeps room for it.
    pub max_udp_payload: usize,
}

/// Builds the transport for each client connection.
pub trait ClientTransportFactory: Send + Sync {
    /// Build a transport for a new connection to the server.
    fn connect(
        &self,
        args: TransportArgs,
        client: ClientTransportArgs,
    ) -> Result<Box<dyn Transport>, TransportError>;
}

/// Builds the transport for one accepted server connection. A builder
/// per connection lets a server hand over state that it created when it
/// accepted the peer.
pub type ServerTransportBuilder<'a> =
    Box<dyn FnOnce(TransportArgs) -> Result<Box<dyn Transport>, TransportError> + 'a>;
