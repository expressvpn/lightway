//! An in-memory transport for tests. A record is the frame itself,
//! with no encryption, so a test can drive the connection state
//! machine without a TLS backend.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;

use super::{
    ClientTransportArgs, ClientTransportFactory, Poll, PollResult, Transport, TransportArgs,
    TransportCaps, TransportError,
};
use crate::OutsideIOSendCallback;
use crate::tls::{IOCallbackResult, ProtocolVersion};

/// The queue of outside packets to one end of a [`MockOutsideIo::pair`].
pub type Inbox = Arc<Mutex<VecDeque<BytesMut>>>;

/// One end of an in-memory outside path.
pub struct MockOutsideIo {
    inbox: Inbox,
    peer_inbox: Inbox,
    blocked_sends: AtomicUsize,
}

impl MockOutsideIo {
    /// Two ends joined back to back.
    pub fn pair() -> (Arc<Self>, Arc<Self>) {
        let a: Inbox = Default::default();
        let b: Inbox = Default::default();
        (
            Arc::new(Self::new(a.clone(), b.clone())),
            Arc::new(Self::new(b, a)),
        )
    }

    fn new(inbox: Inbox, peer_inbox: Inbox) -> Self {
        Self {
            inbox,
            peer_inbox,
            blocked_sends: AtomicUsize::new(0),
        }
    }

    /// Outside packets sent by the peer and not yet delivered.
    pub fn inbox(&self) -> Inbox {
        self.inbox.clone()
    }

    /// Block the next `n` sends.
    pub fn block_sends(&self, n: usize) {
        self.blocked_sends.store(n, Ordering::SeqCst);
    }
}

impl OutsideIOSendCallback for MockOutsideIo {
    fn send(&self, buf: &[u8]) -> IOCallbackResult<usize> {
        let blocked = self
            .blocked_sends
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        if blocked.is_ok() {
            return IOCallbackResult::WouldBlock;
        }
        self.peer_inbox
            .lock()
            .unwrap()
            .push_back(BytesMut::from(buf));
        IOCallbackResult::Ok(buf.len())
    }

    fn send_gso(&self, _bufs: &[std::io::IoSlice<'_>], _gso_size: u16) -> IOCallbackResult<usize> {
        IOCallbackResult::Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    fn peer_addr(&self) -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }
}

/// The largest frame payload of a [`MockTransport`]. A mock record is
/// the frame itself, so a frame fills the largest record.
const MAX_FRAME_PAYLOAD: usize =
    crate::encapsulation::max_udp_payload(crate::MAX_OUTSIDE_MTU) - crate::wire::Header::WIRE_SIZE;

/// A transport whose record is the frame itself.
pub struct MockTransport {
    caps: TransportCaps,
    pending: BytesMut,
    records: VecDeque<BytesMut>,
    handshakes: VecDeque<PollResult<()>>,
    closed: Arc<AtomicBool>,
    tick_interval: Arc<Mutex<Option<Duration>>>,
    ticks: Arc<AtomicUsize>,
}

impl MockTransport {
    /// A transport that reports `caps`.
    pub fn new(caps: TransportCaps) -> Self {
        Self {
            caps,
            pending: BytesMut::new(),
            records: VecDeque::new(),
            handshakes: VecDeque::new(),
            closed: Default::default(),
            tick_interval: Default::default(),
            ticks: Default::default(),
        }
    }

    /// Whether `shutdown` ran on this transport.
    pub fn closed(&self) -> Arc<AtomicBool> {
        self.closed.clone()
    }

    /// The value of `tick_interval`. A test can change it at any time.
    pub fn tick_interval(&self) -> Arc<Mutex<Option<Duration>>> {
        self.tick_interval.clone()
    }

    /// How many ticks reached this transport.
    pub fn ticks(&self) -> Arc<AtomicUsize> {
        self.ticks.clone()
    }
}

impl Transport for MockTransport {
    fn caps(&self) -> TransportCaps {
        self.caps
    }

    fn max_frame_payload(&self) -> usize {
        MAX_FRAME_PAYLOAD
    }

    fn handshake(&mut self) -> PollResult<()> {
        self.handshakes.pop_front().unwrap_or(Ok(Poll::Ready(())))
    }

    fn feed(&mut self, buf: &[u8]) {
        self.pending.extend_from_slice(buf);
    }

    fn packet_done(&mut self) {
        if self.caps.is_lossy() {
            self.pending.clear();
        }
    }

    fn read(&mut self, into: &mut BytesMut) -> PollResult<usize> {
        if self.pending.is_empty() {
            return Ok(Poll::Pending);
        }
        let n = self.pending.len();
        into.extend_from_slice(&self.pending.split());
        Ok(Poll::Ready(n))
    }

    fn write(&mut self, frame: &mut BytesMut) -> Result<(), TransportError> {
        self.records.push_back(frame.split());
        Ok(())
    }

    fn poll_transmit(&mut self) -> Option<BytesMut> {
        self.records.pop_front()
    }

    fn shutdown(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    fn key_update(&mut self) -> PollResult<()> {
        Ok(Poll::Ready(()))
    }

    fn key_update_pending(&mut self) -> bool {
        false
    }

    fn tick_interval(&mut self) -> Option<Duration> {
        *self.tick_interval.lock().unwrap()
    }

    fn has_timed_out(&mut self) -> bool {
        self.ticks.fetch_add(1, Ordering::SeqCst);
        false
    }

    fn protocol_version(&mut self) -> ProtocolVersion {
        ProtocolVersion::Unknown
    }

    fn current_cipher(&mut self) -> Option<String> {
        None
    }

    fn current_curve(&mut self) -> Option<String> {
        None
    }

    fn online(&mut self) {}
}

/// Hands out one prepared transport, then fails.
pub struct MockFactory(Mutex<Option<MockTransport>>);

impl MockFactory {
    /// A factory that hands out `transport`.
    pub fn new(transport: MockTransport) -> Self {
        Self(Mutex::new(Some(transport)))
    }
}

impl ClientTransportFactory for MockFactory {
    fn connect(
        &self,
        _args: TransportArgs,
        _client: ClientTransportArgs,
    ) -> Result<Box<dyn Transport>, TransportError> {
        let transport = self
            .0
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| TransportError::new(true, "mock transport already taken"))?;
        Ok(Box::new(transport))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientContextBuilder, ClientIpConfig, CodecStatus, Connection, ConnectionError, Delivery,
        Event, EventCallback, ExpresslaneState, InsideIOSendCallback, InsideIpConfig,
        LightwayFeature, MAX_OUTSIDE_MTU, OutsidePacket, PacketCodecResult, PacketDecoder,
        PacketEncoder, ServerAuth, ServerAuthHandle, ServerAuthResult, ServerContextBuilder,
        ServerIpPool, State, TickType, Version, wire::AuthMethod,
    };
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};

    const LOSSY: TransportCaps = TransportCaps {
        delivery: Delivery::Datagram {
            wire_header: false,
            reliable_control: false,
        },
        supports_roaming: false,
    };

    const RELIABLE: TransportCaps = TransportCaps {
        delivery: Delivery::Stream,
        supports_roaming: false,
    };

    const WIRE_HEADER: TransportCaps = TransportCaps {
        delivery: Delivery::Datagram {
            wire_header: true,
            reliable_control: false,
        },
        supports_roaming: true,
    };

    const RELIABLE_CONTROL: TransportCaps = TransportCaps {
        delivery: Delivery::Datagram {
            wire_header: false,
            reliable_control: true,
        },
        supports_roaming: false,
    };

    struct Auth;

    impl ServerAuth<()> for Auth {
        fn authorize(&self, method: &AuthMethod, _state: &mut ()) -> ServerAuthResult {
            match method {
                AuthMethod::Token { .. } | AuthMethod::VersionedToken { .. } => {
                    ServerAuthResult::Granted {
                        handle: Some(Box::new(Handle)),
                        tunnel_protocol_version: None,
                    }
                }
                _ => ServerAuthResult::Denied,
            }
        }
    }

    #[derive(Debug)]
    struct Handle;

    impl ServerAuthHandle for Handle {
        fn expired(&self) -> bool {
            false
        }

        fn features(&self) -> HashSet<LightwayFeature> {
            HashSet::from([LightwayFeature::InsidePktCodec])
        }
    }

    struct Pool;

    impl ServerIpPool<()> for Pool {
        fn alloc(&self, _state: &mut ()) -> Option<InsideIpConfig> {
            Some(InsideIpConfig {
                client_ip: "10.125.0.2".parse().unwrap(),
                server_ip: "10.125.0.1".parse().unwrap(),
                dns_ip: "10.125.0.1".parse().unwrap(),
                mtu: None,
            })
        }

        fn free(&self, _state: &mut ()) {}
    }

    struct ClientIp;

    impl ClientIpConfig<()> for ClientIp {
        fn ip_config(&self, _state: &mut (), _config: InsideIpConfig) {}
    }

    #[derive(Default)]
    struct Tun(Mutex<Vec<BytesMut>>);

    impl InsideIOSendCallback<()> for Tun {
        fn send(&self, buf: BytesMut, _state: &mut ()) -> IOCallbackResult<usize> {
            let n = buf.len();
            self.0.lock().unwrap().push(buf);
            IOCallbackResult::Ok(n)
        }

        fn mtu(&self) -> usize {
            1350
        }

        fn if_index(&self) -> std::io::Result<u32> {
            Err(std::io::Error::other("none"))
        }

        fn name(&self) -> std::io::Result<String> {
            Err(std::io::Error::other("none"))
        }
    }

    #[derive(Default)]
    struct Events(Arc<Mutex<Vec<Event>>>);

    impl EventCallback for Events {
        fn event(&mut self, event: Event) {
            self.0.lock().unwrap().push(event);
        }
    }

    thread_local! {
        /// The connection ticks that this thread scheduled.
        static SCHEDULED: std::cell::RefCell<Vec<Duration>> = const {
            std::cell::RefCell::new(Vec::new())
        };
    }

    fn tick(d: Duration, _state: &mut (), t: TickType) {
        if matches!(t, TickType::ConnectionTick) {
            SCHEDULED.with_borrow_mut(|s| s.push(d));
        }
    }

    fn take_scheduled() -> Vec<Duration> {
        SCHEDULED.with_borrow_mut(std::mem::take)
    }

    /// Accepts every packet and never emits it.
    struct BlackHole(AtomicBool);

    impl PacketEncoder for BlackHole {
        fn store(&self, _data: &mut BytesMut) -> PacketCodecResult<CodecStatus> {
            if self.0.load(Ordering::SeqCst) {
                Ok(CodecStatus::PacketAccepted)
            } else {
                Ok(CodecStatus::SkipPacket)
            }
        }

        fn get_encoding_state(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }

        fn set_encoding_state(&self, enabled: bool) {
            self.0.store(enabled, Ordering::SeqCst)
        }
    }

    impl PacketDecoder for BlackHole {
        fn store(&self, _data: &mut BytesMut) -> PacketCodecResult<CodecStatus> {
            Ok(CodecStatus::SkipPacket)
        }
    }

    struct Pair {
        client: Connection<()>,
        server: Connection<()>,
        client_io: Arc<MockOutsideIo>,
        server_io: Arc<MockOutsideIo>,
        client_tun: Arc<Tun>,
        server_tun: Arc<Tun>,
        events: Arc<Mutex<Vec<Event>>>,
        client_tick_interval: Arc<Mutex<Option<Duration>>>,
        client_ticks: Arc<AtomicUsize>,
    }

    fn pair(caps: TransportCaps) -> Pair {
        pair_with(caps, None, 0, Vec::new())
    }

    /// `codecs` are the client and the server codecs. The first
    /// `blocked_sends` client sends block. The first server handshakes
    /// return `server_handshakes`.
    fn pair_with(
        caps: TransportCaps,
        codecs: Option<(Arc<BlackHole>, Arc<BlackHole>)>,
        blocked_sends: usize,
        server_handshakes: Vec<PollResult<()>>,
    ) -> Pair {
        build_pair(caps, codecs, blocked_sends, server_handshakes, false)
    }

    fn build_pair(
        caps: TransportCaps,
        codecs: Option<(Arc<BlackHole>, Arc<BlackHole>)>,
        blocked_sends: usize,
        server_handshakes: Vec<PollResult<()>>,
        expresslane: bool,
    ) -> Pair {
        let (client_io, server_io) = MockOutsideIo::pair();
        client_io.block_sends(blocked_sends);
        let client_tun = Arc::new(Tun::default());
        let server_tun = Arc::new(Tun::default());
        let events = Events::default();
        let log = events.0.clone();
        let codec = |c: Arc<BlackHole>| {
            (
                c.clone() as crate::PacketEncoderType,
                c as crate::PacketDecoderType,
            )
        };
        let (client_codec, server_codec) = match codecs {
            Some((c, s)) => (Some(codec(c)), Some(codec(s))),
            None => (None, None),
        };

        let client_transport = MockTransport::new(caps);
        let client_tick_interval = client_transport.tick_interval();
        let client_ticks = client_transport.ticks();
        let mut client_ctx = ClientContextBuilder::new(
            Arc::new(MockFactory::new(client_transport)),
            Some(client_tun.clone()),
            Arc::new(ClientIp),
            tick,
        )
        .build();
        // Set directly: the builder asks the CPU, which is mocked here.
        client_ctx.expresslane = expresslane;
        let client = client_ctx
            .start_connect(client_io.clone(), MAX_OUTSIDE_MTU)
            .unwrap()
            .with_auth_token("LET ME IN")
            .with_event_cb(Box::new(events))
            .with_inside_pkt_codec(client_codec)
            .connect(())
            .unwrap();

        let mut server_ctx =
            ServerContextBuilder::new(Arc::new(Auth), Arc::new(Pool), server_tun.clone(), tick)
                .build()
                .unwrap();
        server_ctx.expresslane = expresslane;
        let server = server_ctx
            .start_accept(Version::MAXIMUM, server_io.clone())
            .unwrap()
            .with_inside_pkt_codec(server_codec)
            .accept(
                (),
                Box::new(move |_| {
                    Ok(Box::new(MockTransport {
                        handshakes: server_handshakes.into(),
                        ..MockTransport::new(caps)
                    }))
                }),
            )
            .unwrap();

        Pair {
            client,
            server,
            client_io,
            server_io,
            client_tun,
            server_tun,
            events: log,
            client_tick_interval,
            client_ticks,
        }
    }

    fn deliver(conn: &mut Connection<()>, io: &MockOutsideIo) -> bool {
        let inbox = io.inbox();
        let mut moved = false;
        while let Some(mut buf) = inbox.lock().unwrap().pop_front() {
            conn.outside_data_received(OutsidePacket::Wire(&mut buf))
                .unwrap();
            moved = true;
        }
        moved
    }

    impl Pair {
        fn pump(&mut self) {
            loop {
                let a = deliver(&mut self.client, &self.client_io);
                let b = deliver(&mut self.server, &self.server_io);
                if !a && !b {
                    break;
                }
            }
        }

        fn pump_to_online(mut self) -> Self {
            self.pump();
            assert_eq!(self.client.state(), State::Online);
            assert_eq!(self.server.state(), State::Online);
            self
        }
    }

    #[test]
    fn handshake_and_auth_reach_online() {
        let p = pair(LOSSY).pump_to_online();
        let states: Vec<State> = p
            .events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                Event::StateChanged(s) => Some(*s),
                _ => None,
            })
            .collect();
        assert_eq!(
            states,
            [State::LinkUp, State::Authenticating, State::Online]
        );
    }

    #[test]
    fn keepalive_pong_fires_event() {
        let mut p = pair(LOSSY).pump_to_online();
        p.client.keepalive().unwrap();
        p.pump();
        let events = p.events.lock().unwrap();
        assert!(events.iter().any(|e| matches!(e, Event::KeepaliveReply)));
    }

    #[test]
    fn data_frames_cross_both_ways() {
        let mut p = pair(LOSSY).pump_to_online();
        let mut up = BytesMut::from(&b"\x40up"[..]);
        p.client.inside_data_received(&mut up).unwrap();
        p.pump();
        assert_eq!(&p.server_tun.0.lock().unwrap()[0][..], b"\x40up");

        let mut down = BytesMut::from(&b"\x40down"[..]);
        p.server.inside_data_received(&mut down).unwrap();
        p.pump();
        assert_eq!(&p.client_tun.0.lock().unwrap()[0][..], b"\x40down");
    }

    #[test]
    fn stalled_codec_is_downgraded() {
        let codecs = (
            Arc::new(BlackHole(AtomicBool::new(false))),
            Arc::new(BlackHole(AtomicBool::new(false))),
        );
        let mut p = pair_with(LOSSY, Some(codecs), 0, Vec::new()).pump_to_online();

        p.client.set_encoding(true).unwrap();
        p.pump();
        assert!(p.client.is_encoding_enabled());

        let mut up = BytesMut::from(&b"\x40up"[..]);
        p.client.inside_data_received(&mut up).unwrap();
        p.pump();
        assert!(p.server_tun.0.lock().unwrap().is_empty());

        let long = Duration::from_secs(3600);
        assert!(
            !p.client
                .downgrade_inside_pkt_codec_if_stalled(long)
                .unwrap()
        );
        let short = Duration::from_nanos(1);
        assert!(
            p.client
                .downgrade_inside_pkt_codec_if_stalled(short)
                .unwrap()
        );
        p.pump();
        assert!(!p.client.is_encoding_enabled());

        let mut up = BytesMut::from(&b"\x40up"[..]);
        p.client.inside_data_received(&mut up).unwrap();
        p.pump();
        assert_eq!(&p.server_tun.0.lock().unwrap()[0][..], b"\x40up");
    }

    #[test_case::test_case(&[0xEE, 1, 2, 3], true; "unknown frame type")]
    #[test_case::test_case(&[5, 0, 10, 1, 2], false; "truncated data frame")]
    fn a_lossy_connection_survives_a_bad_frame(bad: &[u8], fails: bool) {
        let mut p = pair(LOSSY).pump_to_online();
        let mut bad = BytesMut::from(bad);
        let result = p
            .server
            .outside_data_received(OutsidePacket::Wire(&mut bad));
        assert_eq!(result.is_err(), fails);
        if let Err(err) = result {
            assert!(!p.server.is_fatal(&err));
        }

        let mut up = BytesMut::from(&b"\x40up"[..]);
        p.client.inside_data_received(&mut up).unwrap();
        p.pump();
        assert_eq!(&p.server_tun.0.lock().unwrap()[0][..], b"\x40up");
    }

    #[test]
    fn a_lossy_connection_drops_a_packet_that_fails_the_handshake() {
        let handshakes = vec![
            Ok(Poll::Pending),
            Err(TransportError::new(false, "bad handshake packet")),
        ];
        let mut p = pair_with(LOSSY, None, 0, handshakes);
        let mut bad = BytesMut::from(&[0xEE, 1, 2, 3][..]);
        let err = p
            .server
            .outside_data_received(OutsidePacket::Wire(&mut bad))
            .unwrap_err();
        assert!(!p.server.is_fatal(&err));
        p.pump_to_online();
    }

    #[test]
    fn a_connecting_connection_disconnects() {
        let mut st = MockTransport::new(LOSSY);
        st.handshakes.push_back(Ok(Poll::Pending));
        let closed = st.closed();
        let (_, server_io) = MockOutsideIo::pair();
        let server_ctx = ServerContextBuilder::new(
            Arc::new(Auth),
            Arc::new(Pool),
            Arc::new(Tun::default()),
            tick,
        )
        .build()
        .unwrap();
        let mut server = server_ctx
            .start_accept(Version::MAXIMUM, server_io)
            .unwrap()
            .accept((), Box::new(move |_| Ok(Box::new(st))))
            .unwrap();
        assert_eq!(server.state(), State::Connecting);

        server.disconnect().unwrap();
        assert_eq!(server.state(), State::Disconnected);
        assert!(closed.load(Ordering::SeqCst));
    }

    #[test]
    fn control_frames_queue_behind_a_blocked_stream() {
        let mut p = pair_with(RELIABLE, None, 1, Vec::new());
        let server_inbox = p.server_io.inbox();
        assert!(
            server_inbox.lock().unwrap().is_empty(),
            "auth request went through a blocked send"
        );

        // The tick resends the auth request, and that send also
        // flushes the one that waited.
        p.client.tick(TickType::ConnectionTick).unwrap();
        assert_eq!(server_inbox.lock().unwrap().len(), 2);
        p.pump_to_online();
    }

    #[test]
    fn a_blocked_lossy_packet_is_dropped() {
        let mut p = pair_with(LOSSY, None, 1, Vec::new());
        let server_inbox = p.server_io.inbox();
        assert!(server_inbox.lock().unwrap().is_empty());

        // Only the resent auth request arrives.
        p.client.tick(TickType::ConnectionTick).unwrap();
        assert_eq!(server_inbox.lock().unwrap().len(), 1);
        p.pump_to_online();
    }

    #[test]
    fn an_online_transport_still_gets_ticks() {
        let mut p = pair(LOSSY).pump_to_online();
        take_scheduled();
        let interval = Duration::from_millis(1);
        *p.client_tick_interval.lock().unwrap() = Some(interval);

        p.client.keepalive().unwrap();
        assert_eq!(take_scheduled(), [interval]);

        std::thread::sleep(interval);
        p.client.tick(TickType::ConnectionTick).unwrap();
        assert_eq!(p.client_ticks.load(Ordering::SeqCst), 1);
        assert_eq!(take_scheduled(), [interval]);
    }

    #[test]
    fn a_shorter_interval_replaces_the_due_tick() {
        let mut p = pair(LOSSY).pump_to_online();
        take_scheduled();
        let long = Duration::from_secs(3600);
        let short = Duration::from_millis(1);

        *p.client_tick_interval.lock().unwrap() = Some(long);
        p.client.keepalive().unwrap();
        *p.client_tick_interval.lock().unwrap() = Some(short);
        p.client.keepalive().unwrap();
        assert_eq!(take_scheduled(), [long, short]);

        *p.client_tick_interval.lock().unwrap() = Some(long);
        std::thread::sleep(short);
        p.client.tick(TickType::ConnectionTick).unwrap();
        assert_eq!(p.client_ticks.load(Ordering::SeqCst), 1);

        // The tick of the first schedule arrives before the new deadline.
        p.client.tick(TickType::ConnectionTick).unwrap();
        assert_eq!(p.client_ticks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn an_interval_that_is_not_shorter_keeps_the_due_tick() {
        let mut p = pair(LOSSY).pump_to_online();
        take_scheduled();
        let interval = Duration::from_millis(1);

        *p.client_tick_interval.lock().unwrap() = Some(interval);
        p.client.keepalive().unwrap();
        p.client.keepalive().unwrap();
        *p.client_tick_interval.lock().unwrap() = Some(Duration::from_secs(3600));
        p.client.keepalive().unwrap();
        assert_eq!(take_scheduled(), [interval]);
    }

    #[test]
    fn a_tick_from_a_millisecond_timer_is_not_stale() {
        let mut p = pair(LOSSY).pump_to_online();
        take_scheduled();
        let interval = Duration::from_millis(10);
        *p.client_tick_interval.lock().unwrap() = Some(interval);
        p.client.keepalive().unwrap();
        assert_eq!(take_scheduled(), [interval]);

        // A timer with millisecond steps can fire up to 1 ms early.
        std::thread::sleep(interval - Duration::from_micros(500));
        p.client.tick(TickType::ConnectionTick).unwrap();
        assert_eq!(p.client_ticks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_tick_while_authenticating_reaches_a_reliable_control_transport() {
        let mut p = pair(RELIABLE_CONTROL);
        assert_eq!(p.client.state(), State::Authenticating);
        let server_inbox = p.server_io.inbox();
        assert_eq!(server_inbox.lock().unwrap().len(), 1);

        p.client.tick(TickType::ConnectionTick).unwrap();
        assert_eq!(server_inbox.lock().unwrap().len(), 1);
        assert_eq!(p.client_ticks.load(Ordering::SeqCst), 1);
        p.pump_to_online();
    }

    struct IdleTimer;

    impl crate::DplpmtudTimer<()> for IdleTimer {
        fn start(&self, _d: Duration, _state: &mut ()) {}
        fn stop(&self, _state: &mut ()) {}
    }

    fn client_with_pmtud(caps: TransportCaps) -> Connection<()> {
        let (client_io, _server_io) = MockOutsideIo::pair();
        ClientContextBuilder::new(
            Arc::new(MockFactory::new(MockTransport::new(caps))),
            Some(Arc::new(Tun::default())),
            Arc::new(ClientIp),
            tick,
        )
        .build()
        .start_connect(client_io, MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("LET ME IN")
        .with_pmtud_timer(Arc::new(IdleTimer))
        .connect(())
        .unwrap()
    }

    #[test]
    fn pmtud_runs_only_where_a_probe_can_be_lost() {
        assert!(client_with_pmtud(LOSSY).pmtud_status().is_some());
        assert!(client_with_pmtud(RELIABLE_CONTROL).pmtud_status().is_none());
    }

    #[test]
    fn a_session_id_rotation_reaches_the_client_in_the_wire_header() {
        let mut p = pair(WIRE_HEADER).pump_to_online();
        let new = p.server.rotate_session_id().unwrap();
        p.pump();
        assert_eq!(p.client.session_id(), new);

        // The next client packet carries the new id and ends the
        // rotation on the server.
        p.client.keepalive().unwrap();
        p.pump();
        assert_eq!(p.server.session_id(), new);
    }

    fn expresslane_pair() -> Pair {
        let p = build_pair(WIRE_HEADER, None, 0, Vec::new(), true).pump_to_online();
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Active);
        assert_eq!(p.server.expresslane_state(), ExpresslaneState::Active);
        p
    }

    impl Pair {
        /// A new downlink frame, taken off the path before the client sees it.
        fn downlink_expresslane_frame(&mut self) -> BytesMut {
            let mut down = BytesMut::from(&b"\x40down"[..]);
            self.server.inside_data_received(&mut down).unwrap();
            let frame = self.client_io.inbox().lock().unwrap().pop_front().unwrap();
            let hdr = crate::wire::Header::try_from_wire(&mut frame.clone()).unwrap();
            assert!(hdr.expresslane_data);
            frame
        }

        fn client_receives(&mut self, frame: &BytesMut) -> crate::ConnectionResult<usize> {
            self.client
                .outside_data_received(OutsidePacket::Wire(&mut frame.clone()))
        }
    }

    /// `frame` with an unseen counter, so it passes the replay check and fails the AEAD.
    fn forged(frame: &BytesMut) -> BytesMut {
        let mut forged = frame.clone();
        let counter = crate::wire::Header::WIRE_SIZE..crate::wire::Header::WIRE_SIZE + 8;
        forged[counter].copy_from_slice(&(u64::MAX / 2).to_be_bytes());
        forged
    }

    #[test_case::test_case(false; "replayed")]
    #[test_case::test_case(true; "forged")]
    fn a_rejected_expresslane_frame_is_not_outside_activity(forge: bool) {
        let mut p = expresslane_pair();
        let before = p.client.activity().last_outside_data_received;
        std::thread::sleep(Duration::from_millis(2));

        let frame = p.downlink_expresslane_frame();
        assert_eq!(p.client_receives(&frame).unwrap(), 1);
        let accepted = p.client.activity().last_outside_data_received;
        assert!(accepted > before);
        std::thread::sleep(Duration::from_millis(2));

        let rejected = if forge { forged(&frame) } else { frame };
        let err = p.client_receives(&rejected).unwrap_err();
        use crate::wire::FromWireError::{InvalidExpressData, ReplayedExpressData};
        assert!(match err {
            ConnectionError::WireError(InvalidExpressData) => forge,
            ConnectionError::WireError(ReplayedExpressData) => !forge,
            _ => false,
        });
        assert!(!p.client.is_fatal(&err));
        assert_eq!(p.client.activity().last_outside_data_received, accepted);

        p.client.keepalive().unwrap();
        p.pump();
        assert!(p.client.activity().last_outside_data_received > accepted);
    }

    use crate::connection::expresslane::{
        EXPRESSLANE_RX_STALL_MIN_FRAMES as STALL_FRAMES,
        EXPRESSLANE_RX_STALL_MIN_SECONDS as STALL_SECONDS,
    };

    fn rejects(conn: &mut Connection<()>, frame: &BytesMut, n: u32) {
        for _ in 0..n {
            let err = conn
                .outside_data_received(OutsidePacket::Wire(&mut frame.clone()))
                .unwrap_err();
            assert!(!conn.is_fatal(&err), "{err}");
        }
    }

    const SECOND: Duration = Duration::from_secs(1);

    /// Bring `conn` one rejected frame short of a stall.
    fn nearly_stalled(conn: &mut Connection<()>, frame: &BytesMut) {
        for _ in 1..STALL_SECONDS {
            rejects(conn, frame, 1);
            conn.age_expresslane_rx_stall(SECOND);
        }
        rejects(conn, frame, STALL_FRAMES - STALL_SECONDS);
    }

    fn expresslane_pair_with_replay() -> (Pair, BytesMut) {
        let mut p = expresslane_pair();
        let frame = p.downlink_expresslane_frame();
        p.client_receives(&frame).unwrap();
        (p, frame)
    }

    /// A config turning expresslane off; with the invalid key, a degrade notice.
    fn expresslane_off(session: crate::SessionId, key: crate::wire::ExpresslaneKey) -> BytesMut {
        let mut buf = BytesMut::new();
        crate::wire::Header {
            version: Version::MAXIMUM,
            aggressive_mode: false,
            expresslane_data: false,
            session,
        }
        .append_to_wire(&mut buf);
        crate::wire::Frame::ExpresslaneConfig(crate::wire::ExpresslaneConfig {
            version: crate::ExpresslaneVersion::MAX,
            enabled: false,
            ack: false,
            counter: u64::MAX,
            key,
        })
        .append_to_wire(&mut buf);
        buf
    }

    #[test_case::test_case(false; "replayed")]
    #[test_case::test_case(true; "forged")]
    fn a_stalled_expresslane_receive_path_degrades_an_active_client(forge: bool) {
        let (mut p, frame) = expresslane_pair_with_replay();
        let rejected = if forge { forged(&frame) } else { frame };

        nearly_stalled(&mut p.client, &rejected);
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Active);
        rejects(&mut p.client, &rejected, 1);
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Degraded);

        p.pump();
        assert_eq!(p.server.expresslane_state(), ExpresslaneState::Degraded);
        let delivered = p.client_tun.0.lock().unwrap().len();
        let mut down = BytesMut::from(&b"\x40down"[..]);
        p.server.inside_data_received(&mut down).unwrap();
        p.pump();
        assert_eq!(p.client_tun.0.lock().unwrap().len(), delivered + 1);
    }

    #[test]
    fn a_stall_while_expresslane_is_degraded_fails_the_client() {
        let (mut p, frame) = expresslane_pair_with_replay();
        let notice = expresslane_off(p.client.session_id(), crate::wire::ExpresslaneKey::INVALID);
        p.client_receives(&notice).unwrap();
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Degraded);

        nearly_stalled(&mut p.client, &frame);
        let err = p.client_receives(&frame).unwrap_err();
        assert!(matches!(err, ConnectionError::ExpresslaneReceiveStalled));
        assert!(p.client.is_fatal(&err));
    }

    #[test]
    fn a_stall_while_expresslane_is_inactive_degrades_it() {
        let (mut p, frame) = expresslane_pair_with_replay();
        let off = expresslane_off(p.client.session_id(), [1; 32].into());
        p.client_receives(&off).unwrap();
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Inactive);

        nearly_stalled(&mut p.client, &frame);
        rejects(&mut p.client, &frame, 1);
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Degraded);
    }

    #[test]
    fn a_peer_that_ignores_the_degrade_fails_the_client() {
        let (mut p, frame) = expresslane_pair_with_replay();
        nearly_stalled(&mut p.client, &frame);
        rejects(&mut p.client, &frame, 1);
        p.pump();
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Degraded);

        nearly_stalled(&mut p.client, &frame);
        let err = p.client_receives(&frame).unwrap_err();
        assert!(matches!(err, ConnectionError::ExpresslaneReceiveStalled));
    }

    #[test]
    fn a_burst_of_rejected_expresslane_frames_is_not_a_stall() {
        let (mut p, frame) = expresslane_pair_with_replay();

        rejects(&mut p.client, &frame, 10 * STALL_FRAMES);

        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Active);
    }

    #[test]
    fn a_few_rejected_expresslane_frames_are_not_a_stall() {
        let (mut p, frame) = expresslane_pair_with_replay();

        nearly_stalled(&mut p.client, &frame);

        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Active);
    }

    #[test]
    fn rejected_expresslane_frames_far_apart_degrade_a_client() {
        let (mut p, frame) = expresslane_pair_with_replay();

        for _ in 0..STALL_FRAMES - 1 {
            rejects(&mut p.client, &frame, 1);
            p.client.age_expresslane_rx_stall(Duration::from_secs(30));
        }
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Active);
        rejects(&mut p.client, &frame, 1);

        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Degraded);
    }

    #[test]
    fn a_decrypted_expresslane_frame_ends_a_run_of_rejected_ones() {
        let (mut p, frame) = expresslane_pair_with_replay();

        for _ in 0..2 * STALL_FRAMES {
            rejects(&mut p.client, &frame, 1);
            p.client.age_expresslane_rx_stall(SECOND);
            let good = p.downlink_expresslane_frame();
            p.client_receives(&good).unwrap();
        }
        rejects(&mut p.client, &frame, 1);

        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Active);
    }

    #[test]
    fn offloaded_receive_traffic_ends_a_run_of_rejected_frames() {
        let (mut p, frame) = expresslane_pair_with_replay();
        nearly_stalled(&mut p.client, &frame);

        p.client.mark_offload_activity(true, false);
        rejects(&mut p.client, &frame, 1);

        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Active);
    }

    /// Counter zero is a replay before any key lookup, so anyone can forge it.
    #[test]
    fn rejected_expresslane_frames_cannot_fail_a_client_without_a_peer_key() {
        let mut p = pair(WIRE_HEADER).pump_to_online();
        assert_eq!(p.client.expresslane_state(), ExpresslaneState::Disabled);
        let mut frame = BytesMut::new();
        crate::wire::Header {
            version: Version::MAXIMUM,
            aggressive_mode: false,
            expresslane_data: true,
            session: p.client.session_id(),
        }
        .append_to_wire(&mut frame);
        frame.extend_from_slice(&[0; 40]);

        nearly_stalled(&mut p.client, &frame);
        rejects(&mut p.client, &frame, 2 * STALL_FRAMES);
    }

    #[test]
    fn a_server_only_drops_rejected_expresslane_frames() {
        let mut p = expresslane_pair();
        let mut up = BytesMut::from(&b"\x40up"[..]);
        p.client.inside_data_received(&mut up).unwrap();
        let frame = p.server_io.inbox().lock().unwrap().pop_front().unwrap();
        p.server
            .outside_data_received(OutsidePacket::Wire(&mut frame.clone()))
            .unwrap();

        nearly_stalled(&mut p.server, &frame);
        rejects(&mut p.server, &frame, 2 * STALL_FRAMES);

        assert_eq!(p.server.expresslane_state(), ExpresslaneState::Active);
    }

    mod expresslane_fallback;
}
