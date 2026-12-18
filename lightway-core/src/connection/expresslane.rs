use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::wire::{ExpresslaneData, ExpresslaneKey, ExpresslaneVersion};
use crate::{Event, SessionId};

/// Data published when the expresslane keys or state change.
#[derive(Debug)]
pub struct ExpresslaneCbData {
    /// Self key
    pub self_key: ExpresslaneKey,
    /// Peer key
    pub peer_key: ExpresslaneKey,
    /// Peer socket address
    pub peer_sockaddr: SocketAddr,
    /// Negotiated expresslane wire version
    pub version: ExpresslaneVersion,
    /// Expresslane state. A consumer may hold the keys in any state, but
    /// must send only while this is [`ExpresslaneState::Active`].
    pub state: ExpresslaneState,
}

/// Callback trait for expresslane key updates.
///
/// Generic over `AppState` so consumers can read connection state directly
/// (e.g. server reads `internal_ip` from its `ConnectionState`).
///
/// Its methods are called inline, on the connection's packet path, with the
/// connection locked. They must not block - a slow call stalls the
/// connection and whatever drives it, such as a server's receive loop - and
/// must not call back into the connection. Hand slow work to another
/// thread.
pub trait ExpresslaneCb<AppState> {
    /// Called when the expresslane keys, state, peer address or, on a
    /// client, session id change.
    fn update(&self, session_id: SessionId, data: ExpresslaneCbData, state: &AppState);

    /// The consumer sends the connection's expresslane data, so the connection
    /// sends its own over DTLS. Read once, when the connection is built.
    fn offloads_send(&self) -> bool {
        false
    }

    /// The consumer receives the connection's expresslane data, so the
    /// connection drops any that still reaches it. The consumer then has to
    /// keep receiving with the last keys it was given, whatever the state,
    /// until the connection ends. Read once, when the connection is built.
    fn offloads_recv(&self) -> bool {
        false
    }

    /// Called for each [`Event`] the connection raises, with the session id
    /// it uses at that point, just before the event reaches the
    /// [`EventCallback`](crate::EventCallback).
    ///
    /// The event callback may hand events to another task and handle them
    /// later; this is called inline, in order with [`update`](Self::update).
    /// State keyed by session id can follow expresslane state changes and
    /// session id rotations through it exactly.
    fn event(&self, _session_id: SessionId, _event: &Event, _state: &AppState) {}
}

/// Convenience type for [`ExpresslaneCb`] trait objects.
pub type ExpresslaneCbType<AppState> = Arc<dyn ExpresslaneCb<AppState> + Sync + Send>;

/// Default interval between expresslane key rotations
pub const DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL: Duration = Duration::from_mins(15);

/// Strike-bucket level at which a direction degrades expresslane. A single
/// over-threshold window can be an artifact of bursty traffic straddling
/// the peer's counter snapshot, so one is never enough.
pub(crate) const EXPRESSLANE_DEGRADE_STRIKES: u8 = 3;

/// A direction's strikes are forgotten this long after its last bad window.
pub(crate) const EXPRESSLANE_STRIKES_EXPIRY: Duration = Duration::from_mins(10);

/// Consecutive health windows without a stats reading, in either direction,
/// before the connection stops flying blind and degrades.
pub(crate) const EXPRESSLANE_MISSING_STATS_LIMIT: u8 = 3;

/// Longest wait between resends of a degrade notice, which go on until acked.
pub(crate) const EXPRESSLANE_DEGRADE_NOTICE_MAX_WAIT: Duration = Duration::from_secs(10);

/// Expresslane data from the peer that still decrypts this long after this
/// side degraded, or had a degrade notice acked, was not in flight from
/// before: the peer still sends it, and is told again.
pub(crate) const EXPRESSLANE_DEGRADE_NOTICE_REPEAT_AFTER: Duration = Duration::from_secs(5);

/// Rejected frames, none decrypted between, before the receive path counts
/// as stalled: more than duplication or reordering leaves, less than a burst.
pub(crate) const EXPRESSLANE_RX_STALL_MIN_FRAMES: u32 = 32;

/// Separate seconds those frames must span, so no burst of unauthenticated
/// replays is enough and a degrade notice gets three retransmits to land.
pub(crate) const EXPRESSLANE_RX_STALL_MIN_SECONDS: u32 = 5;

/// Detects a stalled receive path. Only a decrypted frame ends a run, not a
/// pause: on a quiet connection rejected frames come far apart.
#[derive(Debug, Default)]
pub(crate) struct RxStall(Option<RxStallRun>);

#[derive(Debug)]
struct RxStallRun {
    first: Instant,
    frames: u32,
    /// Whole seconds since `first` in which a frame was rejected.
    seconds: u32,
    /// The latest of them, in seconds awake: `Instant` stops while asleep.
    last_second: u64,
}

impl RxStall {
    /// Count a rejected frame. Returns true when the run amounts to a stall.
    pub(crate) fn rejected(&mut self, now: Instant) -> bool {
        let run = self.0.get_or_insert(RxStallRun {
            first: now,
            frames: 0,
            seconds: 0,
            last_second: 0,
        });
        let second = now.saturating_duration_since(run.first).as_secs();
        if run.frames == 0 || second != run.last_second {
            run.seconds = run.seconds.saturating_add(1);
            run.last_second = second;
        }
        run.frames = run.frames.saturating_add(1);

        let stalled = run.frames >= EXPRESSLANE_RX_STALL_MIN_FRAMES
            && run.seconds >= EXPRESSLANE_RX_STALL_MIN_SECONDS;
        if stalled {
            self.0 = None;
        }
        stalled
    }

    pub(crate) fn decrypted(&mut self) {
        self.0 = None;
    }

    /// Make the run look `by` older, so the next frame falls in a later second.
    #[cfg(test)]
    pub(crate) fn age(&mut self, by: Duration) {
        if let Some(run) = &mut self.0 {
            run.first = run.first.checked_sub(by).expect("uptime shorter than `by`");
        }
    }
}

/// Packet counters for ExpressLane health monitoring.
#[derive(Debug, Default, Clone, Copy)]
pub struct ExpresslanePacketStats {
    /// Total packets sent via expresslane
    pub sent_packets: u64,
    /// Total packets received via expresslane
    pub received_packets: u64,
    /// Total bytes sent via expresslane
    pub sent_bytes: u64,
    /// Total bytes received via expresslane
    pub received_bytes: u64,
}

/// Why a stats provider had no reading for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExpresslaneStatsError {
    /// The provider has no entry for this session - e.g. the session id
    /// just rotated and the mapping has not caught up.
    #[error("session unknown to the stats provider")]
    UnknownSession,
    /// The provider itself could not be reached or failed.
    #[error("stats provider unavailable")]
    Unavailable,
    /// A transient failure the provider expects to recover from by the
    /// next reading.
    #[error("temporary stats provider failure")]
    Temporary,
}

/// Provider of ExpressLane packet metrics.
///
/// When expresslane encryption/decryption is offloaded, the userspace
/// packet counters stay at zero. Implementors of this trait supply the
/// real packet counters from wherever the offload happens.
pub trait ExpresslaneMetrics {
    /// Returns cumulative packet counters for the given session, or why
    /// there is no reading right now. The health check skips that window
    /// on an error; never substitute zeros for a missing reading - zeros
    /// are a claim of total loss.
    fn get_stats(
        &self,
        session_id: SessionId,
    ) -> Result<ExpresslanePacketStats, ExpresslaneStatsError>;
}

/// Convenience type for [`ExpresslaneMetrics`] trait objects.
pub type ExpresslaneMetricsType = Arc<dyn ExpresslaneMetrics + Send + Sync>;

/// Something an offload engine observed about a session that this library
/// cannot see for itself.
///
/// An engine reporting these must only report what it has authenticated.
/// A peer address that has not been verified hands an attacker the ability
/// to redirect that session's traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffloadEvent {
    /// A datagram for `session_id` authenticated from `addr`, which differs
    /// from the address this session is currently sending to.
    ///
    /// Server-side only in practice: a client's peer is its server, whose
    /// address does not move under it.
    PeerAddrChanged {
        /// The session the engine observed.
        session_id: SessionId,
        /// The authenticated source address.
        addr: SocketAddr,
    },
    /// `session_id` has spent enough of its current key's budget that the
    /// key should be rotated, regardless of how long ago the last rotation
    /// was.
    KeyRotationNeeded {
        /// The session the engine observed.
        session_id: SessionId,
    },
}

/// What a rotation guard decided about an attempt to rotate the expresslane key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RotateGate {
    /// Nothing blocks the rotation.
    Proceed,
    /// Not due, or an earlier config exchange is still outstanding. The
    /// caller reports `Ok(false)`.
    Skip,
    /// Expresslane is degraded; the caller returns
    /// [`crate::ConnectionError::ExpreslaneDegraded`].
    Degraded,
}

/// Expresslane state machine and connection-level state.
///
/// Groups all expresslane-related connection state: the state machine,
/// config exchange tracking, health monitoring snapshots, the wire-level
/// crypto engine, and the key update callback.
pub(crate) struct Expresslane<AppState: Send> {
    /// Current expresslane state
    pub(crate) state: ExpresslaneState,
    /// Counter value last sent in the ExpresslaneConfig message
    pub(crate) config_counter: u64,
    /// `config_counter` value as of the last resolved (acked or abandoned)
    /// expresslane config exchange. Differs from `config_counter` exactly
    /// while a config exchange is outstanding.
    pub(crate) resolved_config_counter: u64,
    /// Number of retransmissions done with the latest pending expresslane config packet
    pub(crate) retransmit_count: u8,
    /// Last key rotation timestamp
    pub(crate) last_key_rotation: Option<Instant>,
    /// The last key update of this side timed out, and none was acked since.
    pub(crate) key_update_timed_out: bool,
    /// When this side degraded, or last had a degrade notice acked.
    pub(crate) degrade_settled_at: Option<Instant>,
    /// Peer's total packets sent as of the last received Pong
    pub(crate) prev_peer_sent: u64,
    /// Peer's total packets received as of the last received Pong
    pub(crate) prev_peer_recv: u64,
    /// Packets sent at the time of last keepalive exchange
    pub(crate) last_snapshot_sent: u64,
    /// Packets received at the time of last keepalive exchange
    pub(crate) last_snapshot_recv: u64,
    /// Inbound loss strike bucket; +1 per bad window, -1 per good one
    pub(crate) inbound_strikes: u8,
    /// Outbound loss strike bucket; +1 per bad window, -1 per good one
    pub(crate) outbound_strikes: u8,
    pub(crate) inbound_last_bad: Option<Instant>,
    pub(crate) outbound_last_bad: Option<Instant>,
    /// Consecutive health windows where the local provider failed to read
    pub(crate) missing_local_readings: u8,
    /// Consecutive health windows where the peer's keepalive payload carried no reading
    pub(crate) missing_peer_reports: u8,
    /// Rejected inbound frames since the last one that decrypted
    pub(crate) rx_stall: RxStall,
    /// Wire-level crypto engine (encrypt/decrypt/serialize)
    pub(crate) data: ExpresslaneData,
    /// Callback invoked on session key updates so the application can
    /// propagate them to an external consumer.
    pub(crate) cb: Option<ExpresslaneCbType<AppState>>,
    /// [`ExpresslaneCb::offloads_send`] of `cb`.
    pub(crate) send_offloaded: bool,
    /// [`ExpresslaneCb::offloads_recv`] of `cb`.
    pub(crate) recv_offloaded: bool,
    /// External metrics provider
    pub(crate) metrics: Option<ExpresslaneMetricsType>,
    /// Interval between expresslane key rotations
    pub(crate) keys_rotation_interval: Duration,
}

impl<AppState: Send> Expresslane<AppState> {
    pub(crate) fn new(
        state: ExpresslaneState,
        cb: Option<ExpresslaneCbType<AppState>>,
        metrics: Option<ExpresslaneMetricsType>,
        keys_rotation_interval: Duration,
    ) -> Self {
        let send_offloaded = cb.as_ref().is_some_and(|cb| cb.offloads_send());
        let recv_offloaded = cb.as_ref().is_some_and(|cb| cb.offloads_recv());
        Self {
            state,
            config_counter: 0,
            resolved_config_counter: 0,
            retransmit_count: 0,
            last_key_rotation: None,
            key_update_timed_out: false,
            degrade_settled_at: None,
            prev_peer_sent: 0,
            prev_peer_recv: 0,
            last_snapshot_sent: 0,
            last_snapshot_recv: 0,
            inbound_strikes: 0,
            outbound_strikes: 0,
            inbound_last_bad: None,
            outbound_last_bad: None,
            missing_local_readings: 0,
            missing_peer_reports: 0,
            rx_stall: RxStall::default(),
            data: ExpresslaneData::new(ExpresslaneVersion::Unknown),
            cb,
            send_offloaded,
            recv_offloaded,
            metrics,
            keys_rotation_interval,
        }
    }

    /// Get current Expresslane packet stats. Fails only when an installed
    /// provider has no reading; without a provider the in-core counters
    /// are always available.
    pub(crate) fn stats(&self, session_id: SessionId) -> Result<(u64, u64), ExpresslaneStatsError> {
        match &self.metrics {
            Some(provider) => provider
                .get_stats(session_id)
                .map(|stats| (stats.sent_packets, stats.received_packets)),
            None => Ok((self.data.packets_sent(), self.data.packets_received())),
        }
    }

    pub(crate) fn retransmit_wait_time(&self) -> Duration {
        const INITIAL_WAIT_TIME: Duration = Duration::from_millis(500);
        INITIAL_WAIT_TIME * (1 + u32::from(self.retransmit_count))
    }

    pub(crate) fn degrade_notice_wait_time(&self) -> Duration {
        self.retransmit_wait_time()
            .min(EXPRESSLANE_DEGRADE_NOTICE_MAX_WAIT)
    }

    pub(crate) fn time_to_rotate_key(&self) -> bool {
        match self.last_key_rotation {
            None => true,
            Some(last) => last.elapsed() > self.keys_rotation_interval,
        }
    }

    /// Whether an expresslane config exchange is outstanding - sent but not
    /// yet acked or abandoned. A forcing caller must not start a second
    /// exchange on top of one still in flight.
    pub(crate) fn rotation_outstanding(&self) -> bool {
        self.config_counter != self.resolved_config_counter
    }

    /// Guard decision for a forced rotation attempt. `Degraded` is checked
    /// ahead of the outstanding gate so a forced rotation on a degraded
    /// session always errors, even while a prior (never resolved) exchange
    /// is still outstanding.
    pub(crate) fn rotate_now_gate(&self) -> RotateGate {
        if matches!(self.state, ExpresslaneState::Degraded) {
            return RotateGate::Degraded;
        }
        if self.rotation_outstanding() {
            return RotateGate::Skip;
        }
        RotateGate::Proceed
    }

    /// Guard decision for a periodic rotation attempt. Mirrors
    /// [`Self::rotate_now_gate`] with the interval check in place of the
    /// outstanding one - `Degraded` first, so a degraded session still
    /// inside the rotation interval errors rather than reading as a quiet
    /// no-op.
    pub(crate) fn rotate_periodic_gate(&self) -> RotateGate {
        if matches!(self.state, ExpresslaneState::Degraded) {
            return RotateGate::Degraded;
        }
        if !self.time_to_rotate_key() {
            return RotateGate::Skip;
        }
        RotateGate::Proceed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::MAX_RETRANSMISSION_ATTEMPTS;

    const ROTATION_INTERVAL: Duration = Duration::from_secs(15 * 60);

    fn expresslane() -> Expresslane<()> {
        Expresslane::new(ExpresslaneState::Inactive, None, None, ROTATION_INTERVAL)
    }

    /// A config exchange that burns its whole budget leaves the counter at
    /// MAX. Without a reset the next exchange schedules one 3s tick that
    /// immediately re-enters the exhaustion branch, spending no retransmits.
    #[test]
    fn exhausted_budget_leaves_a_single_shot_wait() {
        let mut xp = expresslane();
        assert_eq!(xp.retransmit_wait_time(), Duration::from_millis(500));

        xp.retransmit_count = MAX_RETRANSMISSION_ATTEMPTS;
        assert_eq!(xp.retransmit_wait_time(), Duration::from_secs(3));

        xp.retransmit_count = 0;
        assert_eq!(xp.retransmit_wait_time(), Duration::from_millis(500));
    }

    #[test]
    fn wait_time_grows_with_each_attempt() {
        let mut xp = expresslane();
        let mut prev = Duration::ZERO;
        for attempt in 0..=MAX_RETRANSMISSION_ATTEMPTS {
            xp.retransmit_count = attempt;
            let wait = xp.retransmit_wait_time();
            assert!(wait > prev, "attempt {attempt} did not back off: {wait:?}");
            prev = wait;
        }
    }

    #[test]
    fn degrade_notice_wait_grows_to_its_limit_and_stays_there() {
        let mut xp = expresslane();
        assert_eq!(xp.degrade_notice_wait_time(), xp.retransmit_wait_time());

        let mut prev = Duration::ZERO;
        for attempt in 0..=u8::MAX {
            xp.retransmit_count = attempt;
            let wait = xp.degrade_notice_wait_time();
            assert!(wait >= prev && wait <= EXPRESSLANE_DEGRADE_NOTICE_MAX_WAIT);
            prev = wait;
        }
        assert_eq!(prev, EXPRESSLANE_DEGRADE_NOTICE_MAX_WAIT);
    }

    /// The rotation stamp is taken before the peer has acked. Clearing it on
    /// the timeout path is what lets the next inside packet re-arm.
    #[test]
    fn cleared_stamp_reopens_the_rotation_gate() {
        let mut xp = expresslane();
        assert!(xp.time_to_rotate_key(), "first rotation is always allowed");

        xp.last_key_rotation = Some(Instant::now());
        assert!(
            !xp.time_to_rotate_key(),
            "a fresh stamp holds the gate shut for the rotation interval"
        );

        xp.last_key_rotation = None;
        assert!(xp.time_to_rotate_key());
    }

    /// `ExpresslaneCbData.version` is a public field, so its type must be
    /// nameable by an external crate without casting.
    #[test]
    fn callback_version_type_is_publicly_nameable() {
        let v: crate::ExpresslaneVersion = crate::ExpresslaneVersion::MAX;
        assert_eq!(v, crate::ExpresslaneVersion::Version2);
    }

    /// A fresh config counter with nothing yet resolved reads as outstanding;
    /// once resolution catches up, it does not.
    #[test]
    fn outstanding_tracks_the_gap_between_sent_and_resolved() {
        let mut xp = expresslane();
        assert!(
            !xp.rotation_outstanding(),
            "nothing sent yet, nothing can be outstanding"
        );

        xp.config_counter += 1;
        assert!(
            xp.rotation_outstanding(),
            "sent counter has moved ahead of resolved"
        );

        xp.resolved_config_counter = xp.config_counter;
        assert!(
            !xp.rotation_outstanding(),
            "resolved caught up with sent, nothing outstanding"
        );
    }

    /// A second exchange started before the first resolves keeps the gate
    /// shut - only catching resolution up, not another send, closes it.
    #[test]
    fn outstanding_holds_across_a_second_send_before_resolution() {
        let mut xp = expresslane();
        xp.config_counter += 1;
        assert!(xp.rotation_outstanding());

        // A forcing caller that ignored the gate and sent again anyway.
        xp.config_counter += 1;
        assert!(
            xp.rotation_outstanding(),
            "still outstanding after a second unresolved send"
        );

        xp.resolved_config_counter = xp.config_counter;
        assert!(!xp.rotation_outstanding());
    }

    /// Regression: a forced rotation on a degraded session must error, even
    /// while a prior exchange never resolved (the degrade notice itself
    /// timed out unacked). Degraded has to win over the outstanding gate,
    /// or a session stuck this way silently reports success forever.
    #[test]
    fn degraded_wins_over_outstanding_in_the_forcing_gate() {
        let mut xp = expresslane();
        xp.state = ExpresslaneState::Degraded;
        xp.config_counter += 1; // sent, never resolved - permanently outstanding

        assert!(xp.rotation_outstanding());
        assert_eq!(xp.rotate_now_gate(), RotateGate::Degraded);
    }

    const STALL_FRAMES: u32 = EXPRESSLANE_RX_STALL_MIN_FRAMES;
    const STALL_DURATION: Duration = Duration::from_secs(EXPRESSLANE_RX_STALL_MIN_SECONDS as u64);

    /// Reject `frames` frames spread over `over`; true if any completed a stall.
    fn reject_spread(stall: &mut RxStall, from: Instant, frames: u32, over: Duration) -> bool {
        let mut stalled = false;
        for i in 0..frames {
            stalled |= stall.rejected(from + over * i / (frames.max(2) - 1));
        }
        stalled
    }

    #[test]
    fn stall_is_reported_once_frames_and_seconds_are_both_met() {
        let mut stall = RxStall::default();
        let t0 = Instant::now();

        assert!(!reject_spread(
            &mut stall,
            t0,
            STALL_FRAMES - 1,
            STALL_DURATION
        ));
        assert!(stall.rejected(t0 + STALL_DURATION));
    }

    #[test]
    fn many_rejections_in_a_short_time_are_not_a_stall() {
        let mut stall = RxStall::default();
        let short = STALL_DURATION - Duration::from_millis(1001);

        assert!(!reject_spread(
            &mut stall,
            Instant::now(),
            100 * STALL_FRAMES,
            short
        ));
    }

    #[test]
    fn few_rejections_over_a_long_time_are_not_a_stall() {
        let mut stall = RxStall::default();

        assert!(!reject_spread(
            &mut stall,
            Instant::now(),
            STALL_FRAMES - 1,
            10 * STALL_DURATION
        ));
    }

    #[test]
    fn a_decrypted_frame_starts_the_run_over() {
        let mut stall = RxStall::default();
        let t0 = Instant::now();

        reject_spread(&mut stall, t0, STALL_FRAMES - 1, STALL_DURATION);
        stall.decrypted();
        assert!(!stall.rejected(t0 + STALL_DURATION));

        let t1 = t0 + STALL_DURATION;
        assert!(!reject_spread(
            &mut stall,
            t1,
            STALL_FRAMES - 2,
            STALL_DURATION
        ));
        assert!(stall.rejected(t1 + STALL_DURATION));
    }

    #[test]
    fn a_burst_long_after_a_stray_frame_is_not_a_stall() {
        let mut stall = RxStall::default();
        let t0 = Instant::now();
        assert!(!stall.rejected(t0));

        let later = t0 + Duration::from_secs(3600);
        let within = Duration::from_millis(999);
        assert!(!reject_spread(
            &mut stall,
            later,
            100 * STALL_FRAMES,
            within
        ));
    }

    #[test]
    fn rejected_frames_far_apart_are_a_stall() {
        let mut stall = RxStall::default();
        let t0 = Instant::now();
        let apart = Duration::from_secs(30);

        for i in 0..STALL_FRAMES - 1 {
            assert!(!stall.rejected(t0 + apart * i));
        }
        assert!(stall.rejected(t0 + apart * (STALL_FRAMES - 1)));
    }

    #[test]
    fn a_reported_stall_starts_the_run_over() {
        let mut stall = RxStall::default();
        let t0 = Instant::now();
        reject_spread(&mut stall, t0, STALL_FRAMES - 1, STALL_DURATION);
        assert!(stall.rejected(t0 + STALL_DURATION));

        assert!(!stall.rejected(t0 + STALL_DURATION));
    }

    /// Regression: a periodic rotation on a degraded session, still inside
    /// the rotation interval, must error rather than read as "not due yet".
    /// Degraded has to win over the interval gate too, symmetric with
    /// [`degraded_wins_over_outstanding_in_the_forcing_gate`].
    #[test]
    fn degraded_wins_over_interval_in_the_periodic_gate() {
        let mut xp = expresslane();
        xp.state = ExpresslaneState::Degraded;
        xp.last_key_rotation = Some(Instant::now()); // well inside the interval

        assert!(!xp.time_to_rotate_key());
        assert_eq!(xp.rotate_periodic_gate(), RotateGate::Degraded);
    }
}

/// Expresslane connection state
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExpresslaneState {
    /// Expresslane not enabled in config
    #[default]
    Disabled,
    /// Server side: Waiting for client to initiate key exchange
    WaitingForClient,
    /// Expresslane enabled but handshake not completed
    Inactive,
    /// Expresslane enabled and in use
    Active,
    /// Expresslane enabled but degraded, falling back to D/TLS
    Degraded,
}

impl ExpresslaneState {
    /// Get string representation of expresslane state
    pub fn as_str(&self) -> &'static str {
        match self {
            ExpresslaneState::Disabled => "disabled",
            ExpresslaneState::WaitingForClient => "waiting_for_client",
            ExpresslaneState::Inactive => "inactive",
            ExpresslaneState::Active => "active",
            ExpresslaneState::Degraded => "degraded",
        }
    }
}
