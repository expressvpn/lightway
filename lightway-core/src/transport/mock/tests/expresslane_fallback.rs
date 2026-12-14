//! Expresslane to DTLS fallback: in every reachable pair of states, after any
//! event, data must flow both ways or the connection must end, in bounded time.

use super::*;
use crate::SessionId;
use crate::connection::expresslane::{
    EXPRESSLANE_DEGRADE_NOTICE_REPEAT_AFTER, ExpresslaneCb, ExpresslaneCbData, ExpresslaneCbType,
    ExpresslaneMetrics, ExpresslaneMetricsType, ExpresslanePacketStats, ExpresslaneStatsError,
};
use crate::wire::{ExpresslaneData, ExpresslaneKey, Frame, Header};
use ExpresslaneState::{Active, Degraded, Disabled, Inactive, WaitingForClient};
use test_case::test_matrix;

thread_local! {
    static KEY_SHARE_TIMERS: std::cell::RefCell<Vec<TickType>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}

fn schedule(_d: Duration, _state: &mut (), t: TickType) {
    if matches!(t, TickType::ExpresslaneKeyShareTick(_)) {
        KEY_SHARE_TIMERS.with_borrow_mut(|timers| timers.push(t));
    }
}

fn take_timers() -> Vec<TickType> {
    KEY_SHARE_TIMERS.with_borrow_mut(std::mem::take)
}

/// Datagrams in flight, with the destination downlink and the source uplink.
type Path = Arc<Mutex<VecDeque<(SocketAddr, BytesMut)>>>;

fn pop(path: &Path) -> Option<(SocketAddr, BytesMut)> {
    path.lock().unwrap().pop_front()
}

/// One end of the path. `addr` is the client's address, as this end knows it.
struct Link {
    path: Path,
    addr: Mutex<SocketAddr>,
}

impl OutsideIOSendCallback for Link {
    fn send(&self, buf: &[u8]) -> IOCallbackResult<usize> {
        let addr = *self.addr.lock().unwrap();
        self.path
            .lock()
            .unwrap()
            .push_back((addr, BytesMut::from(buf)));
        IOCallbackResult::Ok(buf.len())
    }

    fn send_gso(&self, _bufs: &[std::io::IoSlice<'_>], _gso_size: u16) -> IOCallbackResult<usize> {
        IOCallbackResult::Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    fn peer_addr(&self) -> SocketAddr {
        *self.addr.lock().unwrap()
    }

    fn set_peer_addr(&self, addr: SocketAddr) -> SocketAddr {
        std::mem::replace(&mut self.addr.lock().unwrap(), addr)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Dir {
    Up,
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Pkt {
    Expresslane,
    /// An expresslane config that is not an ack: a key or a degrade notice.
    Config,
    Ack,
    Other,
}

fn classify(datagram: &BytesMut) -> Pkt {
    let mut buf = datagram.clone();
    let hdr = Header::try_from_wire(&mut buf).unwrap();
    if hdr.expresslane_data {
        return Pkt::Expresslane;
    }
    match Frame::try_from_wire(&mut buf) {
        Ok(Frame::ExpresslaneConfig(config)) if config.ack => Pkt::Ack,
        Ok(Frame::ExpresslaneConfig(_)) => Pkt::Config,
        _ => Pkt::Other,
    }
}

type Lose = Box<dyn FnMut(Dir, Pkt) -> bool>;

fn nothing() -> Lose {
    Box::new(|_, _| false)
}

fn every(dir: Dir, pkt: Pkt) -> Lose {
    Box::new(move |d, p| d == dir && p == pkt)
}

fn first(dir: Dir, pkt: Pkt) -> Lose {
    let mut lost = false;
    Box::new(move |d, p| d == dir && p == pkt && !std::mem::replace(&mut lost, true))
}

/// A stats provider without a usable reading.
#[derive(Clone, Copy, Debug)]
enum Stats {
    Zero,
    Unavailable,
}

impl ExpresslaneMetrics for Stats {
    fn get_stats(&self, _: SessionId) -> Result<ExpresslanePacketStats, ExpresslaneStatsError> {
        match self {
            Stats::Zero => Ok(ExpresslanePacketStats::default()),
            Stats::Unavailable => Err(ExpresslaneStatsError::Unavailable),
        }
    }
}

struct EngineSession {
    crypto: ExpresslaneData,
    session_id: SessionId,
    peer: SocketAddr,
    sending: bool,
}

/// A server offload engine, as the callback allows. It sends while published
/// active with valid keys, and numbers a new session's frames from one.
/// Otherwise one that only sends drops its session, and one that receives
/// keeps receiving with the last keys it was given.
#[derive(Default)]
struct OffloadEngine {
    session: Mutex<Option<EngineSession>>,
    sessions_taken: AtomicUsize,
    offloads_send: bool,
    offloads_recv: bool,
    /// Stops it fails to make, and goes on sending through.
    failed_stops: AtomicUsize,
}

impl OffloadEngine {
    fn holds_session(&self) -> bool {
        self.session.lock().unwrap().is_some()
    }

    fn evict(&self) {
        *self.session.lock().unwrap() = None;
    }

    fn encrypt(&self, packet: &[u8]) -> Option<(SocketAddr, BytesMut)> {
        let session = self.session.lock().unwrap();
        let session = session.as_ref().filter(|s| s.sending)?;
        let mut buf = BytesMut::new();
        Header {
            version: Version::MAXIMUM,
            aggressive_mode: false,
            expresslane_data: true,
            session: session.session_id,
        }
        .append_to_wire(&mut buf);
        let mut iv = [0; 12];
        iv[..8].copy_from_slice(&session.crypto.packets_sent().to_be_bytes());
        session
            .crypto
            .append_to_wire(&mut buf, *session.session_id.as_bytes(), packet, iv, false)
            .unwrap();
        Some((session.peer, buf))
    }

    /// `None` leaves the datagram to the connection; `Some(None)` is rejected.
    fn decrypt(&self, datagram: &BytesMut) -> Option<Option<BytesMut>> {
        let session = self.session.lock().unwrap();
        let session = session.as_ref()?;
        let mut buf = datagram.clone();
        let hdr = Header::try_from_wire(&mut buf).unwrap();
        if !hdr.expresslane_data || hdr.session != session.session_id {
            return None;
        }
        let packet = session
            .crypto
            .try_from_wire(&mut buf, *hdr.session.as_bytes());
        Some(packet.ok().map(|(packet, _)| packet))
    }

    fn peer(&self) -> Option<SocketAddr> {
        self.session.lock().unwrap().as_ref().map(|s| s.peer)
    }
}

impl ExpresslaneCb<()> for OffloadEngine {
    fn update(&self, session_id: SessionId, data: ExpresslaneCbData, _: &()) {
        let mut session = self.session.lock().unwrap();
        let sending = data.state == Active;
        let keys = !data.self_key.is_invalid() && !data.peer_key.is_invalid();
        let fails = |n: usize| n.checked_sub(1);
        if !(sending && keys)
            && self
                .failed_stops
                .try_update(Ordering::SeqCst, Ordering::SeqCst, fails)
                .is_ok()
        {
            return;
        }
        if !self.offloads_recv && !(sending && keys) {
            *session = None;
            return;
        }
        if !keys {
            if let Some(session) = session.as_mut() {
                session.sending = false;
            }
            return;
        }
        let session = session.get_or_insert_with(|| {
            self.sessions_taken.fetch_add(1, Ordering::SeqCst);
            EngineSession {
                crypto: ExpresslaneData::new(data.version),
                session_id,
                peer: data.peer_sockaddr,
                sending,
            }
        });
        session.sending = sending;
        session.session_id = session_id;
        session.peer = data.peer_sockaddr;
        session.crypto.update_next_self_key(data.self_key).unwrap();
        session.crypto.promote_self_key();
        session.crypto.update_peer_key(data.peer_key).unwrap();
    }

    fn offloads_send(&self) -> bool {
        self.offloads_send
    }

    fn offloads_recv(&self) -> bool {
        self.offloads_recv
    }

    fn event(&self, _: SessionId, event: &Event, _: &()) {
        if let Event::SessionIdRotationAcknowledged { new, .. } = event
            && let Some(session) = self.session.lock().unwrap().as_mut()
        {
            session.session_id = *new;
        }
    }
}

impl ExpresslaneMetrics for OffloadEngine {
    fn get_stats(&self, _: SessionId) -> Result<ExpresslanePacketStats, ExpresslaneStatsError> {
        let session = self.session.lock().unwrap();
        let session = session
            .as_ref()
            .ok_or(ExpresslaneStatsError::UnknownSession)?;
        Ok(ExpresslanePacketStats {
            sent_packets: session.crypto.packets_sent(),
            received_packets: session.crypto.packets_received(),
            ..Default::default()
        })
    }
}

#[derive(Default)]
struct Setup {
    engine: bool,
    engine_offloads_send: bool,
    engine_offloads_recv: bool,
    client_off: bool,
    server_off: bool,
    client_stats: Option<Stats>,
    server_stats: Option<Stats>,
    client_consumer: Option<ExpresslaneCbType<()>>,
    /// Takes the place of the engine.
    server_consumer: Option<ExpresslaneCbType<()>>,
    lose: Option<Lose>,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Flows,
    Ended,
    Lost { up: bool, down: bool },
}

#[derive(Clone, Copy, Debug)]
enum Side {
    Client,
    Server,
}

/// Rounds of [`Fx::settle`]: enough for a key share to time out and a degrade.
const ROUNDS: usize = 8;

/// A client and a server with expresslane, and the path between them.
struct Fx {
    client: Connection<()>,
    server: Connection<()>,
    client_link: Arc<Link>,
    up: Path,
    down: Path,
    client_tun: Arc<Tun>,
    server_tun: Arc<Tun>,
    engine: Option<Arc<OffloadEngine>>,
    lose: Lose,
    client_timers: Vec<TickType>,
    server_timers: Vec<TickType>,
    ended: Option<String>,
    packets: u32,
}

impl Fx {
    fn new(setup: Setup) -> Self {
        let up: Path = Default::default();
        let down: Path = Default::default();
        let client_addr = "192.0.2.1:1000".parse().unwrap();
        let client_link = Arc::new(Link {
            path: up.clone(),
            addr: Mutex::new(client_addr),
        });
        let server_link = Arc::new(Link {
            path: down.clone(),
            addr: Mutex::new(client_addr),
        });
        let client_tun = Arc::new(Tun::default());
        let server_tun = Arc::new(Tun::default());
        let engine = setup.engine.then(|| {
            Arc::new(OffloadEngine {
                offloads_send: setup.engine_offloads_send,
                offloads_recv: setup.engine_offloads_recv,
                ..Default::default()
            })
        });
        let stats = |stats: Option<Stats>| stats.map(|s| Arc::new(s) as ExpresslaneMetricsType);

        let mut client_ctx = ClientContextBuilder::new(
            Arc::new(MockFactory::new(MockTransport::new(WIRE_HEADER))),
            Some(client_tun.clone()),
            Arc::new(ClientIp),
            schedule,
        )
        .build();
        // Set directly: the builder asks the CPU, which is mocked here.
        client_ctx.expresslane = !setup.client_off;
        client_ctx.expresslane_metrics = stats(setup.client_stats);
        client_ctx.expresslane_cb = setup.client_consumer;
        let client = client_ctx
            .start_connect(client_link.clone(), MAX_OUTSIDE_MTU)
            .unwrap()
            .with_auth_token("LET ME IN")
            .connect(())
            .unwrap();
        let client_timers = take_timers();

        let mut server_ctx =
            ServerContextBuilder::new(Arc::new(Auth), Arc::new(Pool), server_tun.clone(), schedule)
                .build()
                .unwrap();
        server_ctx.expresslane = !setup.server_off;
        server_ctx.expresslane_cb = match &engine {
            Some(engine) => Some(engine.clone() as ExpresslaneCbType<()>),
            None => setup.server_consumer,
        };
        server_ctx.expresslane_metrics = match &engine {
            Some(engine) => Some(engine.clone() as ExpresslaneMetricsType),
            None => stats(setup.server_stats),
        };
        let server = server_ctx
            .start_accept(Version::MAXIMUM, server_link)
            .unwrap()
            .accept(
                (),
                Box::new(|_| Ok(Box::new(MockTransport::new(WIRE_HEADER)))),
            )
            .unwrap();

        let mut fx = Self {
            client,
            server,
            client_link,
            up,
            down,
            client_tun,
            server_tun,
            engine,
            lose: setup.lose.unwrap_or_else(nothing),
            client_timers,
            server_timers: take_timers(),
            ended: None,
            packets: 0,
        };
        fx.pump();
        assert_eq!(fx.client.state(), State::Online);
        assert_eq!(fx.server.state(), State::Online);
        fx
    }

    fn active(engine: bool) -> Self {
        Self::active_with(Setup {
            engine,
            ..Default::default()
        })
    }

    fn active_with(setup: Setup) -> Self {
        let mut fx = Self::new(setup);
        assert_eq!(fx.states(), (Active, Active));
        for _ in 0..100 {
            assert!(fx.up() && fx.down());
        }
        fx
    }

    /// The pair in `states`, reached the way a connection reaches them.
    fn in_states(states: (ExpresslaneState, ExpresslaneState), engine: bool) -> Self {
        Self::in_states_with(
            states,
            Setup {
                engine,
                ..Default::default()
            },
        )
    }

    fn in_states_with(states: (ExpresslaneState, ExpresslaneState), setup: Setup) -> Self {
        let mut fx = match states {
            (Disabled, WaitingForClient) => Self::new(Setup {
                client_off: true,
                ..setup
            }),
            (Inactive, Disabled) => Self::new(Setup {
                server_off: true,
                ..setup
            }),
            // The client's first key never arrives.
            (Inactive, WaitingForClient) => Self::new(Setup {
                lose: Some(every(Dir::Up, Pkt::Config)),
                ..setup
            }),
            _ => Self::active_with(setup),
        };
        match states {
            (Inactive, Active) => fx.key_update_times_out(Side::Client),
            (Active, Inactive) => fx.key_update_times_out(Side::Server),
            (Inactive, Inactive) => {
                fx.lose = Box::new(|_, pkt| matches!(pkt, Pkt::Config | Pkt::Ack));
                fx.key_update(Side::Client);
                fx.key_update(Side::Server);
                fx.retransmits_run_out();
            }
            (Degraded, Degraded) => fx.client_degrades(),
            // No notice arrives, now or later, and the client acks no server key.
            (Degraded, Active) | (Degraded, Inactive) => {
                fx.lose = every(Dir::Up, Pkt::Config);
                fx.client_degrades();
                fx.retransmits_run_out();
                if states.1 == Inactive {
                    fx.key_update(Side::Server);
                    fx.retransmits_run_out();
                }
            }
            _ => fx.retransmits_run_out(),
        }
        if states.0 != Degraded || states.1 == Degraded {
            fx.lose = nothing();
        }
        assert_eq!(fx.states(), states);
        fx
    }

    fn states(&self) -> (ExpresslaneState, ExpresslaneState) {
        (
            self.client.expresslane_state(),
            self.server.expresslane_state(),
        )
    }

    fn on_client<R>(&mut self, f: impl FnOnce(&mut Connection<()>) -> R) -> R {
        let r = f(&mut self.client);
        self.client_timers.extend(take_timers());
        r
    }

    fn on_server<R>(&mut self, f: impl FnOnce(&mut Connection<()>) -> R) -> R {
        let r = f(&mut self.server);
        self.server_timers.extend(take_timers());
        r
    }

    fn client_receives(&mut self, datagram: &BytesMut) {
        if self.ended.is_some() {
            return;
        }
        let mut buf = datagram.clone();
        let res = self.on_client(|c| c.outside_data_received(OutsidePacket::Wire(&mut buf)));
        if let Err(err) = res
            && self.client.is_fatal(&err)
        {
            self.ended = Some(format!("client: {err}"));
        }
    }

    /// Route as a server does, by address then session id, and follow a roam.
    fn server_receives(&mut self, from: SocketAddr, datagram: &BytesMut) {
        let hdr = Header::try_from_wire(&mut datagram.clone()).unwrap();
        let known = hdr.session == self.server.session_id()
            || Some(hdr.session) == self.server.pending_session_id();
        if from != self.server.peer_addr() && !known {
            self.ended = Some("server: unknown session".into());
            return;
        }

        let engine = self.engine.as_ref().and_then(|e| e.decrypt(datagram));
        let authentic = match engine {
            Some(Some(packet)) => {
                self.server_tun.0.lock().unwrap().push(packet);
                self.on_server(|s| s.mark_offload_activity(true, false));
                true
            }
            Some(None) => false,
            None => {
                let mut buf = datagram.clone();
                let res =
                    self.on_server(|s| s.outside_data_received(OutsidePacket::Wire(&mut buf)));
                match res {
                    Ok(frames) => frames > 0,
                    Err(err) => {
                        if self.server.is_fatal(&err) {
                            self.ended = Some(format!("server: {err}"));
                        }
                        false
                    }
                }
            }
        };
        if authentic && from != self.server.peer_addr() {
            self.on_server(|s| {
                s.set_peer_addr(from);
                s.rotate_session_id().unwrap();
            });
        }
    }

    fn pump(&mut self) {
        loop {
            let mut moved = false;
            while let Some((from, datagram)) = pop(&self.up) {
                moved = true;
                if !(self.lose)(Dir::Up, classify(&datagram)) {
                    self.server_receives(from, &datagram);
                }
            }
            while let Some((to, datagram)) = pop(&self.down) {
                moved = true;
                let here = to == self.client_link.peer_addr();
                if here && !(self.lose)(Dir::Down, classify(&datagram)) {
                    self.client_receives(&datagram);
                }
            }
            if !moved {
                break;
            }
        }
    }

    fn packet(&mut self) -> BytesMut {
        self.packets += 1;
        BytesMut::from(format!("\x40{:08}", self.packets).as_bytes())
    }

    fn client_sends(&mut self, packet: &BytesMut) {
        if self.ended.is_none() {
            let _ = self.on_client(|c| c.inside_data_received(&mut packet.clone()));
        }
    }

    fn server_sends(&mut self, packet: &BytesMut) {
        match self.engine.as_ref().and_then(|e| e.encrypt(packet)) {
            Some(frame) => {
                self.down.lock().unwrap().push_back(frame);
                self.on_server(|s| s.mark_offload_activity(false, true));
            }
            None => self.connection_sends(packet),
        }
    }

    /// The server's connection sends, bypassing the engine.
    fn connection_sends(&mut self, packet: &BytesMut) {
        let _ = self.on_server(|s| s.inside_data_received(&mut packet.clone()));
    }

    fn up(&mut self) -> bool {
        let packet = self.packet();
        self.client_sends(&packet);
        self.pump();
        self.server_tun.0.lock().unwrap().contains(&packet)
    }

    fn down(&mut self) -> bool {
        let packet = self.packet();
        self.server_sends(&packet);
        self.pump();
        self.client_tun.0.lock().unwrap().contains(&packet)
    }

    fn outcome(&mut self) -> Outcome {
        let (up, down) = (self.up(), self.down());
        match (&self.ended, up && down) {
            (Some(_), _) => Outcome::Ended,
            (None, true) => Outcome::Flows,
            (None, false) => Outcome::Lost {
                up: !up,
                down: !down,
            },
        }
    }

    fn retransmit(&mut self) {
        for timer in std::mem::take(&mut self.client_timers) {
            let _ = self.on_client(|c| c.tick(timer));
        }
        for timer in std::mem::take(&mut self.server_timers) {
            let _ = self.on_server(|s| s.tick(timer));
        }
        self.pump();
    }

    /// Fire the key share timers as often as it takes a key share to time out.
    fn retransmits_run_out(&mut self) {
        for _ in 0..2 * ROUNDS {
            self.retransmit();
        }
        let notice = usize::from(self.client.expresslane_state() == Degraded);
        assert!(self.client_timers.len() <= notice && self.server_timers.is_empty());
    }

    fn key_update(&mut self, by: Side) {
        let _ = match by {
            Side::Client => self.on_client(|c| c.rotate_expresslane_key_now()),
            Side::Server => self.on_server(|s| s.rotate_expresslane_key_now()),
        };
        self.pump();
    }

    fn key_update_times_out(&mut self, by: Side) {
        self.lose = match by {
            Side::Client => every(Dir::Down, Pkt::Ack),
            Side::Server => every(Dir::Up, Pkt::Ack),
        };
        self.key_update(by);
        self.retransmits_run_out();
        self.lose = nothing();
    }

    fn keepalive(&mut self) {
        if self.ended.is_none() {
            let _ = self.on_client(|c| c.keepalive());
            self.pump();
        }
    }

    /// `burst` + 1 packets each way, spread over the stall seconds, then a retransmit.
    fn round(&mut self, burst: u32, keepalive: bool) {
        for sent in 0..=burst {
            self.up();
            self.down();
            if sent % (burst / STALL_SECONDS).max(1) == 0 {
                self.client.age_expresslane_rx_stall(SECOND);
            }
        }
        self.retransmit();
        if keepalive {
            self.keepalive();
        }
    }

    fn settle(&mut self, keepalive: bool) {
        for _ in 0..ROUNDS {
            self.round(STALL_FRAMES, keepalive);
        }
    }

    fn downlink_frame(&mut self) -> BytesMut {
        let packet = self.packet();
        self.server_sends(&packet);
        let (_, frame) = pop(&self.down).unwrap();
        assert_eq!(classify(&frame), Pkt::Expresslane);
        frame
    }

    /// Degrade the client by a stall, with copies of one downlink frame.
    fn client_degrades(&mut self) {
        let frame = self.downlink_frame();
        self.client_receives(&frame);
        for copy in 0..STALL_FRAMES {
            self.client_receives(&frame);
            if copy < STALL_SECONDS {
                self.client.age_expresslane_rx_stall(SECOND);
            }
        }
        assert_eq!(self.client.expresslane_state(), Degraded);
        self.pump();
    }

    fn roam(&mut self) {
        *self.client_link.addr.lock().unwrap() = "198.51.100.1:2000".parse().unwrap();
    }

    fn session_id_rotation(&mut self) {
        self.on_server(|s| s.rotate_session_id().unwrap());
        self.pump();
    }
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Nothing,
    Roam,
    SessionIdRotation,
    /// The ping that announces the new session id is lost.
    SilentSessionIdRotation,
    ClientKeyUpdate,
    ServerKeyUpdate,
}

const CHANGES: [Change; 6] = [
    Change::Nothing,
    Change::Roam,
    Change::SessionIdRotation,
    Change::SilentSessionIdRotation,
    Change::ClientKeyUpdate,
    Change::ServerKeyUpdate,
];

impl Fx {
    fn change(&mut self, change: Change) {
        match change {
            Change::Nothing => {}
            Change::Roam => self.roam(),
            Change::SessionIdRotation => self.session_id_rotation(),
            Change::SilentSessionIdRotation => {
                let lose = std::mem::replace(&mut self.lose, every(Dir::Down, Pkt::Other));
                self.session_id_rotation();
                self.lose = lose;
            }
            Change::ClientKeyUpdate => self.key_update(Side::Client),
            Change::ServerKeyUpdate => self.key_update(Side::Server),
        }
    }
}

#[test_matrix(
    [
        (Active, Active),
        (Inactive, Active),
        (Active, Inactive),
        (Inactive, Inactive),
        (Degraded, Active),
        (Degraded, Inactive),
        (Degraded, Degraded),
        (Inactive, WaitingForClient),
        (Inactive, Disabled),
        (Disabled, WaitingForClient)
    ],
    [false, true],
    [false, true]
)]
fn data_flows_in_every_state_after_every_change(
    states: (ExpresslaneState, ExpresslaneState),
    engine: bool,
    keepalive: bool,
) {
    for change in CHANGES {
        let mut fx = Fx::in_states(states, engine);
        fx.change(change);
        // An engine that takes the session again restarts its counter. See
        // `a_downlink_sender_that_restarts_its_counter_stalls_for_a_bounded_time`.
        if !engine {
            assert_eq!(fx.outcome(), Outcome::Flows, "{change:?}");
        }
        fx.settle(keepalive);
        assert_eq!(fx.outcome(), Outcome::Flows, "{change:?}");
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Loss {
    Nothing,
    FirstConfig,
    FirstAck,
    EveryConfig,
    EveryAck,
}

impl Loss {
    fn lose(self, config: Dir) -> Lose {
        let ack = match config {
            Dir::Up => Dir::Down,
            Dir::Down => Dir::Up,
        };
        match self {
            Loss::Nothing => nothing(),
            Loss::FirstConfig => first(config, Pkt::Config),
            Loss::FirstAck => first(ack, Pkt::Ack),
            Loss::EveryConfig => every(config, Pkt::Config),
            Loss::EveryAck => every(ack, Pkt::Ack),
        }
    }
}

#[test_matrix(
    [Side::Client, Side::Server],
    [Loss::Nothing, Loss::FirstConfig, Loss::FirstAck, Loss::EveryConfig, Loss::EveryAck],
    [false, true]
)]
fn data_flows_through_a_key_update(by: Side, loss: Loss, engine: bool) {
    let mut fx = Fx::active(engine);
    fx.lose = loss.lose(match by {
        Side::Client => Dir::Up,
        Side::Server => Dir::Down,
    });
    // The server goes inactive and the engine later takes the session again.
    let taken_again =
        engine && matches!(by, Side::Server) && matches!(loss, Loss::EveryConfig | Loss::EveryAck);

    fx.key_update(by);
    for _ in 0..ROUNDS {
        if !taken_again {
            assert_eq!(fx.outcome(), Outcome::Flows);
        }
        fx.retransmit();
    }
    fx.lose = nothing();
    fx.settle(false);
    assert_eq!(fx.outcome(), Outcome::Flows);
}

#[test_matrix(
    [Loss::Nothing, Loss::FirstConfig, Loss::FirstAck, Loss::EveryConfig, Loss::EveryAck],
    [false, true]
)]
fn data_flows_through_a_degrade(loss: Loss, engine: bool) {
    let mut fx = Fx::active(engine);
    fx.lose = loss.lose(Dir::Up);

    fx.client_degrades();
    for _ in 0..ROUNDS {
        assert_eq!(fx.outcome(), Outcome::Flows);
        fx.retransmit();
    }
    fx.lose = nothing();
    fx.settle(true);
    assert_eq!(fx.outcome(), Outcome::Flows);

    // Whatever was lost, the notice arrived and the client got its ack.
    assert_eq!(fx.states(), (Degraded, Degraded));
    assert!(fx.client_timers.is_empty());
}

/// After a timed out key update of `by`, its next one pushes out, at the
/// peer, the only key `by` had acked. `by` must not send under it.
fn key_update_after_one_that_timed_out(by: Side, engine: bool) -> Fx {
    let mut fx = Fx::active(engine);
    let (ack, peer) = match by {
        Side::Client => (Dir::Down, Side::Server),
        Side::Server => (Dir::Up, Side::Client),
    };
    fx.key_update_times_out(by);
    fx.lose = every(ack, Pkt::Ack);
    fx.key_update(peer);
    fx
}

#[test_matrix([Side::Client, Side::Server])]
fn data_flows_through_a_key_update_that_follows_a_timed_out_one(by: Side) {
    let mut fx = key_update_after_one_that_timed_out(by, false);

    for _ in 0..ROUNDS {
        assert_eq!(fx.outcome(), Outcome::Flows);
        fx.retransmit();
    }
    fx.lose = nothing();
    fx.settle(false);

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_eq!(fx.states(), (Active, Active));
}

/// The engine would send under the key that the client has pushed out.
#[test]
fn a_server_whose_key_update_timed_out_hands_the_engine_no_session_until_its_next_ack() {
    let mut fx = key_update_after_one_that_timed_out(Side::Server, true);
    let engine = fx.engine.clone().unwrap();

    assert_eq!(fx.states(), (Active, Inactive));
    assert!(!engine.holds_session());
    assert_eq!(fx.outcome(), Outcome::Flows);

    fx.lose = nothing();
    fx.retransmit();
    assert_eq!(fx.states(), (Active, Active));
    assert!(engine.holds_session());
}

/// A consumer that decrypts needs the peer key as soon as the peer has the ack.
#[test_matrix([Side::Client, Side::Server])]
fn a_peer_key_is_published_as_inactive_after_a_key_update_timed_out(by: Side) {
    #[derive(Default)]
    struct Keys(Mutex<Vec<(ExpresslaneState, ExpresslaneKey, ExpresslaneKey)>>);

    impl ExpresslaneCb<()> for Keys {
        fn update(&self, _: SessionId, data: ExpresslaneCbData, _: &()) {
            let publish = (data.state, data.self_key, data.peer_key);
            self.0.lock().unwrap().push(publish);
        }
    }

    let take = |keys: &Keys| std::mem::take(&mut *keys.0.lock().unwrap());
    let client = Arc::new(Keys::default());
    let server = Arc::new(Keys::default());
    let mut fx = Fx::active_with(Setup {
        client_consumer: Some(client.clone()),
        server_consumer: Some(server.clone()),
        ..Default::default()
    });
    let (own, other, ack, peer) = match by {
        Side::Client => (client, server, Dir::Down, Side::Server),
        Side::Server => (server, client, Dir::Up, Side::Client),
    };

    fx.key_update_times_out(by);
    let (state, self_key, old_key) = *take(&own).last().unwrap();
    assert_eq!(state, Inactive);
    take(&other);

    // A peer key update; the acks of the update `by` starts on it are lost.
    fx.lose = every(ack, Pkt::Ack);
    fx.key_update(peer);
    let new_key = take(&other).last().unwrap().1;
    assert!(new_key != old_key);
    assert_eq!(take(&own), [(Inactive, self_key, new_key)]);

    fx.lose = nothing();
    fx.retransmit();
    let acked = take(&own);
    assert_eq!(acked.len(), 1);
    let (state, next_key, peer_key) = acked[0];
    assert_eq!(state, Active);
    assert!(next_key != self_key && peer_key == new_key);
    assert_eq!(fx.states(), (Active, Active));
}

/// An inactive server reports no stats, so three keepalives degrade the client.
#[test]
fn an_idle_inactive_server_degrades_the_client() {
    let mut fx = Fx::in_states((Active, Inactive), false);

    for _ in 0..3 {
        assert!(fx.up());
        fx.keepalive();
    }

    assert_eq!(fx.states(), (Degraded, Degraded));
    assert_eq!(fx.outcome(), Outcome::Flows);
}

#[test_matrix(
    [(Some(Stats::Zero), None), (Some(Stats::Unavailable), None), (None, Some(Stats::Unavailable))],
    [false, true]
)]
fn data_flows_without_usable_stats(stats: (Option<Stats>, Option<Stats>), keepalive: bool) {
    let mut fx = Fx::active_with(Setup {
        client_stats: stats.0,
        server_stats: stats.1,
        ..Default::default()
    });

    fx.settle(keepalive);

    assert_eq!(fx.outcome(), Outcome::Flows);
    let state = if keepalive { Degraded } else { Active };
    assert_eq!(fx.states(), (state, state));
}

#[test_matrix([Dir::Up, Dir::Down], [false, true])]
fn keepalives_recover_from_lost_expresslane_frames(dir: Dir, engine: bool) {
    let mut fx = Fx::active(engine);
    fx.lose = every(dir, Pkt::Expresslane);

    fx.settle(true);

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_eq!(fx.states(), (Degraded, Degraded));
}

/// Under ten packets per keepalive: the count carries over until it can be judged.
#[test_matrix([Dir::Up, Dir::Down])]
fn lost_expresslane_frames_of_a_quiet_connection_are_recovered(dir: Dir) {
    let mut fx = Fx::active(false);
    fx.lose = every(dir, Pkt::Expresslane);

    for _ in 0..ROUNDS {
        fx.round(8, true);
    }

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_eq!(fx.states(), (Degraded, Degraded));
}

#[test_matrix([Dir::Up, Dir::Down])]
fn idle_keepalives_do_not_clear_the_loss_seen_before_them(dir: Dir) {
    fn lossy_window(fx: &mut Fx) {
        for _ in 0..12 {
            fx.up();
            fx.down();
        }
        fx.keepalive();
    }
    let mut fx = Fx::active(false);
    fx.keepalive();
    fx.lose = every(dir, Pkt::Expresslane);

    lossy_window(&mut fx);
    lossy_window(&mut fx);
    for _ in 0..ROUNDS {
        fx.keepalive();
    }
    assert_eq!(fx.states(), (Active, Active));
    lossy_window(&mut fx);

    assert_eq!(fx.states(), (Degraded, Degraded));
    assert_eq!(fx.outcome(), Outcome::Flows);
}

#[test]
fn a_server_that_missed_the_degrade_falls_back_at_its_next_key_update() {
    let mut fx = server_that_missed_the_degrade();

    fx.key_update(Side::Server);
    fx.retransmits_run_out();

    assert_eq!(fx.states(), (Degraded, Inactive));
    assert_eq!(fx.outcome(), Outcome::Flows);
}

/// The first degrade notices are lost, and a resent one arrives.
#[test]
fn a_server_that_missed_the_degrade_stops_sending_expresslane() {
    let mut fx = server_that_missed_the_degrade();
    fx.lose = every(Dir::Down, Pkt::Expresslane);

    fx.settle(true);

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_eq!(fx.states(), (Degraded, Degraded));
}

/// The server acks each resent notice too, so the client can stop.
#[test]
fn a_degrade_notice_is_resent_until_an_ack_arrives() {
    let mut fx = Fx::active(false);
    fx.lose = every(Dir::Down, Pkt::Ack);
    fx.client_degrades();
    assert_eq!(fx.states(), (Degraded, Degraded));

    for _ in 0..3 * ROUNDS {
        fx.retransmit();
    }
    assert!(!fx.client_timers.is_empty());

    fx.lose = nothing();
    fx.retransmit();
    fx.retransmit();
    assert!(fx.client_timers.is_empty());
}

/// A degraded client acks no key, so the server stops resending its own.
#[test]
fn a_server_that_follows_a_degrade_gives_its_key_update_up() {
    let mut fx = Fx::active(false);
    fx.lose = every(Dir::Down, Pkt::Config);
    fx.key_update(Side::Server);
    fx.lose = nothing();
    assert!(!fx.server_timers.is_empty());

    fx.client_degrades();
    fx.retransmits_run_out();

    assert!(fx.client_timers.is_empty() && fx.server_timers.is_empty());
    assert_eq!(fx.states(), (Degraded, Degraded));
    assert_eq!(fx.outcome(), Outcome::Flows);
}

/// The server's engine fails to stop when the client degrades, and goes on
/// sending expresslane. Its first frames could have been in flight before the
/// degrade, but later ones tell the client the server did not stop: the client
/// tells it again, the server publishes again, and this time the engine stops.
#[test]
fn a_server_still_sending_expresslane_after_the_degrade_is_told_again() {
    let mut fx = Fx::active_with(Setup {
        engine: true,
        engine_offloads_send: true,
        ..Default::default()
    });
    let engine = fx.engine.clone().unwrap();
    engine.failed_stops.store(1, Ordering::SeqCst);
    fx.client_degrades();
    assert_eq!(fx.states(), (Degraded, Degraded));

    assert!(fx.down());
    assert!(engine.holds_session());

    fx.on_client(|c| c.age_expresslane_degrade(EXPRESSLANE_DEGRADE_NOTICE_REPEAT_AFTER));
    assert!(fx.down());
    assert!(!engine.holds_session());
    assert_eq!(fx.outcome(), Outcome::Flows);
}

/// Anyone who saw the session id can send a frame that does not decrypt, so
/// only one that does tells the peer again.
#[test]
fn a_replayed_frame_does_not_repeat_the_degrade_notice() {
    let mut fx = Fx::active(false);
    let packet = fx.packet();
    fx.server_sends(&packet);
    let (_, frame) = pop(&fx.down).unwrap();
    assert_eq!(classify(&frame), Pkt::Expresslane);
    fx.client_receives(&frame);
    fx.client_degrades();
    fx.on_client(|c| c.age_expresslane_degrade(EXPRESSLANE_DEGRADE_NOTICE_REPEAT_AFTER));

    fx.client_receives(&frame);

    assert!(pop(&fx.up).is_none());
}

/// A degraded side publishes again on a repeated degrade notice, so a
/// consumer that did not stop gets the state once more.
#[test]
fn a_repeated_degrade_notice_publishes_again() {
    let (mut fx, _, server) = recorded();
    fx.lose = every(Dir::Down, Pkt::Ack);
    fx.client_degrades();
    server.take();

    fx.retransmit();

    assert_eq!(server.take(), [(Degraded, true)]);
}

fn server_that_missed_the_degrade() -> Fx {
    let mut fx = Fx::active(false);
    fx.lose = Box::new(|dir, pkt| match dir {
        Dir::Down => pkt == Pkt::Expresslane,
        Dir::Up => pkt == Pkt::Config,
    });
    fx.settle(true);
    fx.retransmits_run_out();
    assert_eq!(fx.states(), (Degraded, Active));
    fx
}

#[derive(Clone, Copy, Debug)]
enum Transition {
    Degrade,
    ClientKeyUpdate,
    ServerKeyUpdate,
    SessionIdRotation,
}

#[test_matrix(
    [
        Transition::Degrade,
        Transition::ClientKeyUpdate,
        Transition::ServerKeyUpdate,
        Transition::SessionIdRotation
    ],
    [false, true]
)]
fn frames_in_flight_at_a_transition_are_delivered(transition: Transition, engine: bool) {
    let mut fx = Fx::active(engine);
    let packets: Vec<BytesMut> = (0..5).map(|_| fx.packet()).collect();
    for packet in &packets {
        fx.client_sends(packet);
        fx.server_sends(packet);
    }
    let held = |path: &Path| -> Vec<_> { path.lock().unwrap().drain(..).rev().collect() };
    let (up, down) = (held(&fx.up), held(&fx.down));
    assert!(
        up.iter()
            .chain(&down)
            .all(|(_, d)| classify(d) == Pkt::Expresslane)
    );

    match transition {
        Transition::Degrade => fx.client_degrades(),
        Transition::ClientKeyUpdate => fx.key_update(Side::Client),
        Transition::ServerKeyUpdate => fx.key_update(Side::Server),
        Transition::SessionIdRotation => fx.session_id_rotation(),
    }
    fx.up.lock().unwrap().extend(up);
    fx.down.lock().unwrap().extend(down);
    fx.pump();

    for packet in &packets {
        assert!(fx.server_tun.0.lock().unwrap().contains(packet));
        assert!(fx.client_tun.0.lock().unwrap().contains(packet));
    }
    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_eq!(fx.client.session_id(), fx.server.session_id());
}

/// The engine must not get the session back: it would restart its counter.
#[test]
fn a_roam_after_a_degrade_leaves_the_session_with_the_connection() {
    let mut fx = Fx::in_states((Degraded, Degraded), true);
    let engine = fx.engine.clone().unwrap();
    assert!(!engine.holds_session());

    fx.roam();
    fx.settle(false);

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert!(!engine.holds_session());
    assert_eq!(engine.sessions_taken.load(Ordering::SeqCst), 1);
}

/// The roam is published as inactive, so the engine must not take the session.
#[test]
fn a_roam_while_inactive_leaves_the_session_with_the_connection() {
    let mut fx = Fx::in_states((Active, Inactive), true);
    let engine = fx.engine.clone().unwrap();
    assert!(!engine.holds_session());
    // The server stays inactive: its next key update is not acked.
    fx.lose = every(Dir::Up, Pkt::Ack);

    fx.roam();

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_eq!(fx.server.peer_addr(), fx.client_link.peer_addr());
    assert_eq!(fx.states(), (Active, Inactive));
    assert!(!engine.holds_session());
    assert_eq!(engine.sessions_taken.load(Ordering::SeqCst), 1);
}

#[test_matrix([(Active, Active), (Degraded, Active)])]
fn a_roam_moves_the_session_of_the_engine(states: (ExpresslaneState, ExpresslaneState)) {
    let mut fx = Fx::in_states(states, true);
    let engine = fx.engine.clone().unwrap();
    let old = engine.peer().unwrap();

    fx.roam();

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_ne!(engine.peer().unwrap(), old);
    assert_eq!(engine.sessions_taken.load(Ordering::SeqCst), 1);
}

/// How the downlink sender changes under a client whose replay window moved on.
#[derive(Clone, Copy, Debug)]
enum Handover {
    /// The server went inactive and active, and the engine took the session again.
    TakenAgain,
    /// The engine lost the session, and the connection sends.
    Evicted,
}

fn handover(handover: Handover, client: ExpresslaneState) -> Fx {
    let mut fx = match handover {
        Handover::TakenAgain => Fx::in_states((client, Inactive), true),
        Handover::Evicted => Fx::in_states((client, Active), true),
    };
    let engine = fx.engine.clone().unwrap();
    match handover {
        Handover::TakenAgain => {
            // The server's next packet starts the key update again.
            assert!(fx.down());
            assert_eq!(engine.sessions_taken.load(Ordering::SeqCst), 2);
        }
        Handover::Evicted => engine.evict(),
    }
    assert_eq!(fx.states(), (client, Active));
    fx
}

/// The client rejects the new sender's frames as replays until it degrades or fails.
#[test_matrix(
    [Handover::TakenAgain, Handover::Evicted],
    [Active, Degraded],
    [false, true]
)]
fn a_downlink_sender_that_restarts_its_counter_stalls_for_a_bounded_time(
    by: Handover,
    client: ExpresslaneState,
    keepalive: bool,
) {
    // A degraded client acks no key, so its server stays inactive.
    if matches!((by, client), (Handover::TakenAgain, Degraded)) {
        return;
    }
    let mut fx = handover(by, client);

    fx.settle(keepalive);

    let expected = match client {
        Active => Outcome::Flows,
        _ => Outcome::Ended,
    };
    assert_eq!(fx.outcome(), expected);
}

#[test_matrix([Handover::TakenAgain, Handover::Evicted])]
fn a_quiet_downlink_sender_that_restarts_its_counter_stalls_for_a_bounded_time(by: Handover) {
    let mut fx = handover(by, Active);

    for _ in 0..STALL_FRAMES / 2 {
        for _ in 0..2 {
            fx.up();
            fx.down();
        }
        fx.client.age_expresslane_rx_stall(Duration::from_secs(30));
    }

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_eq!(fx.states(), (Degraded, Degraded));
}

/// The degrade notice overtakes the client's ack of a server key update.
fn late_key_update_ack_on_a_degraded_server(setup: Setup) -> Fx {
    let mut fx = Fx::active_with(setup);
    fx.on_server(|s| s.rotate_expresslane_key_now().unwrap());
    let (_, key) = pop(&fx.down).unwrap();
    fx.client_receives(&key);
    let ack = pop(&fx.up).unwrap();
    assert_eq!(classify(&ack.1), Pkt::Ack);

    fx.client_degrades();
    assert_eq!(fx.states(), (Degraded, Degraded));
    fx.up.lock().unwrap().push_back(ack);
    fx.pump();
    fx
}

#[test]
fn a_late_key_update_ack_on_a_degraded_server_keeps_the_connection() {
    let mut fx = late_key_update_ack_on_a_degraded_server(Setup {
        engine: true,
        ..Default::default()
    });
    let engine = fx.engine.clone().unwrap();
    assert!(!engine.holds_session());

    fx.settle(false);

    assert_eq!(fx.outcome(), Outcome::Flows);
    assert_eq!(engine.sessions_taken.load(Ordering::SeqCst), 1);
}

/// What a connection publishes: the state, and whether both keys are valid.
#[derive(Default)]
struct Publishes(Mutex<Vec<(ExpresslaneState, bool)>>);

impl Publishes {
    fn take(&self) -> Vec<(ExpresslaneState, bool)> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

impl ExpresslaneCb<()> for Publishes {
    fn update(&self, _: SessionId, data: ExpresslaneCbData, _: &()) {
        let full = !data.self_key.is_invalid() && !data.peer_key.is_invalid();
        self.0.lock().unwrap().push((data.state, full));
    }
}

fn recorded() -> (Fx, Arc<Publishes>, Arc<Publishes>) {
    recorded_in((Active, Active))
}

fn recorded_in(
    states: (ExpresslaneState, ExpresslaneState),
) -> (Fx, Arc<Publishes>, Arc<Publishes>) {
    let client = Arc::new(Publishes::default());
    let server = Arc::new(Publishes::default());
    let setup = Setup {
        client_consumer: Some(client.clone()),
        server_consumer: Some(server.clone()),
        ..Default::default()
    };
    (Fx::in_states_with(states, setup), client, server)
}

#[test]
fn activation_is_one_publish_with_the_active_state() {
    let (_fx, client, server) = recorded();

    // The client learns its session id first, without any key.
    assert_eq!(
        client.take(),
        [(Inactive, false), (Inactive, false), (Active, true)]
    );
    // The server leaves the wait for its client first, without any key.
    assert_eq!(
        server.take(),
        [(Inactive, false), (Inactive, false), (Active, true)]
    );
}

#[test_matrix([Side::Client, Side::Server])]
fn a_key_update_timeout_and_the_recovery_are_published(by: Side) {
    let (mut fx, client, server) = recorded();
    let publishes = match by {
        Side::Client => client,
        Side::Server => server,
    };
    publishes.take();

    fx.key_update_times_out(by);
    assert_eq!(publishes.take(), [(Inactive, true)]);

    // The next packet of `by` starts its key update again.
    assert!(match by {
        Side::Client => fx.up(),
        Side::Server => fx.down(),
    });
    assert_eq!(fx.states(), (Active, Active));
    assert_eq!(publishes.take(), [(Active, true)]);
}

#[test]
fn a_key_update_while_active_is_published_as_active() {
    let (mut fx, client, server) = recorded();
    client.take();
    server.take();

    fx.key_update(Side::Server);
    assert_eq!(client.take(), [(Active, true)]);
    assert_eq!(server.take(), [(Active, true)]);
}

/// Each side publishes a roam once, with its state, unless expresslane is off.
#[test_matrix([(Active, Active), (Inactive, Inactive), (Inactive, Disabled)])]
fn a_roam_is_published_with_the_state(states: (ExpresslaneState, ExpresslaneState)) {
    let (mut fx, client, server) = recorded_in(states);
    client.take();
    server.take();
    let session_id = fx.client.session_id();

    // The server follows the keepalive and rotates the session id.
    fx.roam();
    fx.keepalive();
    assert_eq!(fx.server.peer_addr(), fx.client_link.peer_addr());
    assert_ne!(fx.client.session_id(), session_id);
    assert_eq!(fx.states(), states);

    let full = states.1 != Disabled;
    let expected = |state| match state {
        Disabled => vec![],
        state => vec![(state, full)],
    };
    assert_eq!(client.take(), expected(states.0));
    assert_eq!(server.take(), expected(states.1));
}

// Known failures: the connection stays up but loses one direction's data.

/// Some clients send a keepalive only on a network change.
#[test_matrix([Dir::Up, Dir::Down], [false, true])]
#[ignore = "only the keepalive health check notices lost expresslane frames"]
fn lost_expresslane_frames_are_recovered_without_keepalives(dir: Dir, engine: bool) {
    let mut fx = Fx::active(engine);
    fx.lose = every(dir, Pkt::Expresslane);

    fx.settle(false);

    assert_eq!(fx.outcome(), Outcome::Flows);
}

/// A published session carries no counter. The loss ends when the client degrades.
#[test_matrix([Handover::TakenAgain, Handover::Evicted])]
#[ignore = "a new downlink sender numbers its frames below the client's replay window"]
fn a_change_of_downlink_sender_keeps_data_flowing(by: Handover) {
    let mut fx = handover(by, Active);

    assert_eq!(fx.outcome(), Outcome::Flows);
}

#[test]
#[ignore = "the connection and the engine number their frames separately"]
fn packets_the_connection_sends_next_to_the_engine_are_delivered() {
    let mut fx = Fx::active(true);

    for _ in 0..ROUNDS {
        fx.round(STALL_FRAMES, true);
        let packet = fx.packet();
        fx.connection_sends(&packet);
        fx.pump();
        assert!(fx.client_tun.0.lock().unwrap().contains(&packet));
    }
}

fn offloading_engine() -> Fx {
    Fx::active_with(Setup {
        engine: true,
        engine_offloads_send: true,
        ..Default::default()
    })
}

#[test]
fn packets_the_connection_sends_next_to_an_engine_that_offloads_sends_are_delivered() {
    let mut fx = offloading_engine();

    for _ in 0..ROUNDS {
        fx.round(STALL_FRAMES, true);
        let packet = fx.packet();
        fx.connection_sends(&packet);
        let down = fx.down.lock().unwrap();
        assert!(down.iter().all(|(_, d)| classify(d) != Pkt::Expresslane));
        drop(down);
        fx.pump();
        assert!(fx.client_tun.0.lock().unwrap().contains(&packet));
    }
}

#[test]
fn an_engine_that_offloads_sends_and_lost_its_session_keeps_data_flowing() {
    let mut fx = offloading_engine();
    fx.engine.clone().unwrap().evict();

    assert_eq!(fx.outcome(), Outcome::Flows);
}

/// The server's key update timed out, so it is inactive while the client
/// still sends expresslane. An engine that receives takes that uplink.
#[test]
fn an_engine_that_receives_takes_the_uplink_while_its_side_is_inactive() {
    let mut fx = Fx::in_states_with(
        (Active, Inactive),
        Setup {
            engine: true,
            engine_offloads_recv: true,
            ..Default::default()
        },
    );
    assert_eq!(fx.outcome(), Outcome::Flows);
}

#[test]
fn a_frame_the_engine_received_is_dropped_when_replayed_to_the_connection() {
    let mut fx = Fx::active_with(Setup {
        engine: true,
        engine_offloads_recv: true,
        ..Default::default()
    });
    let packet = fx.packet();
    fx.client_sends(&packet);
    let (from, frame) = pop(&fx.up).unwrap();
    assert_eq!(classify(&frame), Pkt::Expresslane);
    fx.server_receives(from, &frame);

    let mut replay = frame.clone();
    let frames = fx
        .on_server(|s| s.outside_data_received(OutsidePacket::Wire(&mut replay)))
        .unwrap();

    assert_eq!(frames, 0);
    let tun = fx.server_tun.0.lock().unwrap();
    assert_eq!(tun.iter().filter(|p| **p == packet).count(), 1);
}
