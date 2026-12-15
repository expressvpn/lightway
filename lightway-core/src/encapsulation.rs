//! Encapsulation turns records into outside packets and outside
//! packets back into records. It owns the wire header and the outside
//! plugins.

use std::collections::VecDeque;
use std::net::SocketAddr;
#[cfg(any(target_os = "linux", test))]
use std::num::NonZeroUsize;

use bytes::{Buf, BytesMut};
#[cfg(any(target_os = "linux", test))]
use more_asserts::*;
use thiserror::Error;

use crate::tls::IOCallbackResult;

use crate::{
    ConnectionError, ConnectionResult, Delivery, Header, IPV4_HEADER_SIZE,
    OutsideIOSendCallbackArg, PluginResult, SessionId, TransportCaps, UDP_HEADER_SIZE, Version,
    plugin::PluginList, wire,
};

/// Largest number of outside packets that wait on a stream path. The
/// TLS session also makes records by itself, for example key updates.
/// Thus a peer that does not read could otherwise make this queue
/// grow without a limit.
const MAX_PENDING_PACKETS: usize = 64;

/// Largest UDP payload of one outside packet on a path with `outside_mtu`.
pub(crate) const fn max_udp_payload(outside_mtu: usize) -> usize {
    outside_mtu.saturating_sub(IPV4_HEADER_SIZE + UDP_HEADER_SIZE)
}

/// Per-connection UDP GSO coalescing buffer + batch state.
#[cfg(any(target_os = "linux", test))]
#[derive(Default)]
pub(crate) struct GsoBuffer {
    /// Coalescing buffer for the current GSO frame. Retained across
    /// batches — `clear()`ed on reset, never dropped — so the
    /// allocation is reused for the connection's lifetime. Starts
    /// (and stays, on connections that never coalesce) zero-capacity,
    /// costing only the `BytesMut` struct.
    buf: BytesMut,
    state: GsoBufferState,
}

/// State of the in-progress GSO batch.
#[cfg(any(target_os = "linux", test))]
#[derive(Default)]
enum GsoBufferState {
    /// Not coalescing — `udp_send` passes a single datagram straight
    /// to the socket (cf. a non-GSO skb, `gso_size == 0`).
    #[default]
    Passthrough,
    /// Batch open, awaiting the first segment; `gso_size` not yet
    /// established.
    Pending,
    /// First segment fixed `gso_size` and whether the batch carries
    /// expresslane records; later segments coalesce at this stride
    /// for `UDP_SEGMENT`.
    Coalescing(NonZeroUsize, bool),
}

#[cfg(any(target_os = "linux", test))]
impl GsoBuffer {
    /// Open a GSO batch. Reserves worst-case capacity on first call;
    /// subsequent calls are a no-op on the underlying allocation.
    pub(crate) fn open(&mut self) {
        debug_assert!(matches!(self.state, GsoBufferState::Passthrough));
        self.buf.reserve(crate::gso::MAX_GSO_FRAME_BYTES);
        self.state = GsoBufferState::Pending;
    }

    /// True iff a batch is open (state ≠ Passthrough). `udp_send`
    /// uses this to dispatch between coalescing and pass-through.
    pub(crate) fn is_batching(&self) -> bool {
        !matches!(self.state, GsoBufferState::Passthrough)
    }

    /// Append one encrypted segment to the frame — echoes `skb_put`.
    ///
    /// The first segment fixes `gso_size`; every later segment must
    /// be `<= gso_size`, a shorter one being the final datagram. A
    /// non-final segment shorter than `gso_size` would misalign the
    /// kernel's slicing.
    ///
    /// Every segment shares one header, so the first segment also
    /// fixes `expresslane` for the batch.
    pub(crate) fn put(&mut self, seg: &[u8], expresslane: bool) {
        match self.state {
            GsoBufferState::Passthrough => unreachable!("put before open"),
            GsoBufferState::Pending => {
                let Some(gso_size) = NonZeroUsize::new(seg.len()) else {
                    unreachable!("zero-length first GSO segment")
                };
                self.state = GsoBufferState::Coalescing(gso_size, expresslane);
            }
            GsoBufferState::Coalescing(gso_size, first) => {
                // Only the final segment can be short.
                debug_assert_eq!(self.buf.len() % gso_size, 0);
                debug_assert!(seg.len() <= gso_size.get());
                debug_assert_eq!(first, expresslane);
            }
        }
        self.buf.extend_from_slice(seg);
    }

    /// Whether `put` can add a segment of `len` bytes. This is true when
    /// the batch has no segment yet. It is also true when the segment has
    /// the same expresslane flag, is not longer than the stride, and no
    /// short segment ended the batch.
    #[cfg(target_os = "linux")]
    pub(crate) fn fits(&self, len: usize, expresslane: bool) -> bool {
        match self.state {
            GsoBufferState::Passthrough => false,
            GsoBufferState::Pending => true,
            GsoBufferState::Coalescing(gso_size, first) => {
                first == expresslane && len <= gso_size.get() && self.buf.len() % gso_size == 0
            }
        }
    }

    /// The assembled frame, its `gso_size` for the `UDP_SEGMENT`
    /// sendmsg and its expresslane flag. `None` when nothing coalesced
    /// (Passthrough or Pending). This does not reset the buffer, so call
    /// `reset` after the send.
    pub(crate) fn frame(&self) -> Option<(&[u8], NonZeroUsize, bool)> {
        match self.state {
            GsoBufferState::Coalescing(gso_size, expresslane) => {
                Some((&self.buf[..], gso_size, expresslane))
            }
            _ => None,
        }
    }

    /// Clear the frame and return to `Passthrough`, keeping `buf`'s
    /// capacity.
    pub(crate) fn reset(&mut self) {
        self.buf.clear();
        self.state = GsoBufferState::Passthrough;
    }
}

/// Flush GSO wire segments, splitting into multiple `sendmsg(UDP_SEGMENT)`
/// calls when the batch exceeds either kernel per-send limit: payload bytes
/// ([`crate::gso::MAX_GSO_SEND_BYTES`], else `EMSGSIZE`) or segment count
/// ([`crate::gso::MAX_GSO_SEGS`], else `EINVAL` from `udp_send_skb()`). The
/// byte budget alone does not bound segments — stride 256 packs 255. Chunks
/// split on segment boundaries so `UDP_SEGMENT`'s uniform stride holds per
/// call. A mid-batch failure is surfaced for the caller's log and the
/// remainder dropped; the peer's transport recovers the loss — except when
/// that failure just latched GSO off on the socket
/// ([`crate::OutsideIOSendCallback::gso_enabled`] now false), where the failed
/// chunk and the rest are resent one datagram at a time so the switch to
/// the fallback path loses nothing.
#[cfg(target_os = "linux")]
fn send_gso_chunked(
    io: &OutsideIOSendCallbackArg,
    iovs: &[std::io::IoSlice<'_>],
    entries_per_seg: usize,
    stride: u16,
) -> IOCallbackResult<()> {
    let segs_per_send = (crate::gso::MAX_GSO_SEND_BYTES / stride.max(1) as usize)
        .clamp(1, crate::gso::MAX_GSO_SEGS);
    let entries_per_send = segs_per_send * entries_per_seg;

    // Note a failure at chunk index > 0 means the earlier chunks already
    // reached the wire and the remainder never will, unless resent below.
    for (idx, chunk) in iovs.chunks(entries_per_send).enumerate() {
        match io.send_gso(chunk, stride) {
            IOCallbackResult::Ok(_) => continue,
            IOCallbackResult::WouldBlock => return IOCallbackResult::WouldBlock,
            // The caller only batches while GSO is enabled, so a latch
            // seen here was tripped by this very send: the unsent segments
            // are intact, already encrypted and framed.
            IOCallbackResult::Err(_) if !io.gso_enabled() => {
                return send_segments_individually(
                    io,
                    &iovs[idx * entries_per_send..],
                    entries_per_seg,
                );
            }
            IOCallbackResult::Err(e) => return IOCallbackResult::Err(e),
        }
    }
    IOCallbackResult::Ok(())
}

/// Send GSO wire segments as plain datagrams, one per segment of
/// `entries_per_seg` iovec entries. Used once per socket, when the egress
/// path rejects `UDP_SEGMENT` mid-flush.
#[cfg(target_os = "linux")]
fn send_segments_individually(
    io: &OutsideIOSendCallbackArg,
    iovs: &[std::io::IoSlice<'_>],
    entries_per_seg: usize,
) -> IOCallbackResult<()> {
    let mut seg = Vec::new();
    for entries in iovs.chunks(entries_per_seg) {
        seg.clear();
        for e in entries {
            seg.extend_from_slice(e);
        }
        match io.send(&seg) {
            IOCallbackResult::Ok(_) => {}
            IOCallbackResult::WouldBlock => return IOCallbackResult::WouldBlock,
            IOCallbackResult::Err(e) => return IOCallbackResult::Err(e),
        }
    }
    IOCallbackResult::Ok(())
}

/// Wraps records into outside packets and sends them on the outside IO.
pub(crate) struct Encapsulation {
    delivery: Delivery,

    /// Server side: check the header of each received packet.
    server: bool,

    protocol_version: Version,

    outside_mtu: usize,

    /// [`Delivery::Stream`] only: outside packets that the outside IO
    /// did not take yet, in order. The head can be partly sent.
    pending: VecDeque<BytesMut>,

    /// [`Delivery::Datagram`] only: the buffer that each outside
    /// packet is built in, kept so that a send does not allocate.
    scratch: BytesMut,

    /// Per-connection UDP GSO coalescing buffer + batch state. On
    /// connections that never see GSO, this stays zero-capacity and
    /// costs only the `GsoBuffer` struct (no heap).
    #[cfg(target_os = "linux")]
    gso_buf: GsoBuffer,

    /// Application provided object used to send data.
    io: OutsideIOSendCallbackArg,

    /// The session ID in the header of each sent packet.
    session_id: wire::SessionId,

    /// Plugins to act on outside packets, in both directions.
    outside_plugins: PluginList,
}

impl Encapsulation {
    pub(crate) fn new(
        caps: TransportCaps,
        server: bool,
        protocol_version: Version,
        outside_mtu: usize,
        io: OutsideIOSendCallbackArg,
        session_id: wire::SessionId,
        outside_plugins: PluginList,
    ) -> Self {
        Self {
            delivery: caps.delivery,
            server,
            protocol_version,
            outside_mtu,
            pending: VecDeque::new(),
            scratch: BytesMut::new(),
            #[cfg(target_os = "linux")]
            gso_buf: GsoBuffer::default(),
            io,
            session_id,
            outside_plugins,
        }
    }

    pub(crate) fn session_id(&self) -> wire::SessionId {
        self.session_id
    }

    pub(crate) fn set_session_id(&mut self, session_id: wire::SessionId) {
        self.session_id = session_id;
    }

    pub(crate) fn protocol_version(&self) -> Version {
        self.protocol_version
    }

    pub(crate) fn set_protocol_version(&mut self, version: Version) {
        self.protocol_version = version;
    }

    pub(crate) fn peer_addr(&self) -> SocketAddr {
        self.io.peer_addr()
    }

    /// Returns the previous address.
    pub(crate) fn set_peer_addr(&mut self, addr: SocketAddr) -> SocketAddr {
        self.io.set_peer_addr(addr)
    }

    /// Read the record and the header out of an outside packet.
    ///
    /// On the server, a header with another protocol version or with
    /// the rejected session ID is an error.
    pub(crate) fn receive<'pkt>(
        &self,
        pkt: OutsidePacket<'pkt>,
    ) -> ConnectionResult<(&'pkt mut BytesMut, Option<Header>)> {
        let (record, hdr) = match (pkt, self.delivery) {
            (
                OutsidePacket::Wire(buf),
                Delivery::Datagram {
                    wire_header: true, ..
                },
            ) => {
                let (buf, hdr) = parse_datagram(buf, &self.outside_plugins)?;
                (buf, Some(hdr))
            }
            (OutsidePacket::Wire(buf), _) => {
                run_ingress(buf, &self.outside_plugins)?;
                (buf, None)
            }
            (OutsidePacket::Record(buf, hdr), _) => (buf, Some(hdr)),
        };

        if self.server
            && let Some(hdr) = &hdr
        {
            if hdr.version != self.protocol_version {
                return Err(ConnectionError::InvalidProtocolVersion);
            }

            if hdr.session == SessionId::REJECTED {
                // Drop reject packets to prevent an infinite loop
                // where an attacker causes us to send rejected
                // packets between servers.
                return Err(ConnectionError::RejectedSessionID);
            }
        }

        Ok((record, hdr))
    }

    /// Force enable the IPv4 DF bit is set for all packets.
    pub(crate) fn enable_pmtud_probe(&self) {
        match self.io.enable_pmtud_probe() {
            Ok(_) => {}
            Err(err) => {
                // TODO: metric
                tracing::warn!(?err, "Failed to enable PMTUD probe");
            }
        }
    }

    /// Stop force enabling the IPv4 DF bit.
    pub(crate) fn disable_pmtud_probe(&self) {
        match self.io.disable_pmtud_probe() {
            Ok(_) => {}
            Err(err) => {
                // TODO: metric
                tracing::warn!(?err, "Failed to disable PMTUD probe");
            }
        }
    }

    /// Wrap one datagram record and send it. A packet that the outside
    /// IO cannot take is dropped.
    fn udp_send(&mut self, buf: &[u8], expresslane_data: bool) -> std::io::Result<()> {
        // GSO buffering: when a batch is open, coalesce the raw
        // post-encrypt, pre-`wire::Header` bytes; `udp_send_gso` will
        // later wrap each segment with `wire::Header` and flush via
        // `sendmsg(UDP_SEGMENT)`. Both DTLS and expresslane callers
        // hand us bytes in the same shape (post-encrypt, no header),
        // so this branch covers both.
        #[cfg(target_os = "linux")]
        if self.gso_buf.is_batching() {
            // A transport can produce records of different lengths in one
            // batch. One that does not fit goes into a new GSO send.
            if !self.gso_buf.fits(buf.len(), expresslane_data) {
                self.end_batch();
                self.begin_batch();
            }
            self.gso_buf.put(buf, expresslane_data);
            return Ok(());
        }

        let mut b = std::mem::take(&mut self.scratch);
        b.clear();
        b.reserve(self.outside_mtu);
        let res = self.udp_send_in(&mut b, buf, expresslane_data);
        self.scratch = b;
        res
    }

    fn udp_send_in(
        &mut self,
        b: &mut BytesMut,
        buf: &[u8],
        expresslane_data: bool,
    ) -> std::io::Result<()> {
        self.append_header(b, expresslane_data);
        b.extend_from_slice(buf);

        match self.outside_plugins.do_egress(b) {
            PluginResult::Accept => {}
            // Outside plugins cannot drop with reply
            PluginResult::Drop | PluginResult::DropWithReply(_) => return Ok(()),
            PluginResult::Error(e) => return Err(std::io::Error::other(e)),
        }

        match self.io.send(&b[..]) {
            IOCallbackResult::Ok(_) | IOCallbackResult::WouldBlock => Ok(()),
            IOCallbackResult::Err(e) => Err(e),
        }
    }

    /// Whether the outside IO still takes a GSO batch.
    #[cfg(target_os = "linux")]
    pub(crate) fn gso_enabled(&self) -> bool {
        self.io.gso_enabled()
    }

    /// Start a GSO batch. Each datagram that [`Encapsulation::udp_send`]
    /// gets is coalesced, until [`Encapsulation::end_batch`] or
    /// [`Encapsulation::discard_batch`].
    #[cfg(target_os = "linux")]
    pub(crate) fn begin_batch(&mut self) {
        self.gso_buf.open();
    }

    /// Send the coalesced datagrams as one GSO send, and end the batch.
    #[cfg(target_os = "linux")]
    pub(crate) fn end_batch(&mut self) {
        if let IOCallbackResult::Err(e) = self.udp_send_gso() {
            tracing::warn!(error = %e, "udp_send_gso failed");
            crate::metrics::gso_send_failed();
        }
        self.gso_buf.reset();
    }

    /// Drop the coalesced datagrams, and end the batch.
    #[cfg(target_os = "linux")]
    pub(crate) fn discard_batch(&mut self) {
        self.gso_buf.reset();
    }

    /// Take the raw encrypted segments coalesced in `self.gso_buf`,
    /// wrap each with `wire::Header` (+ plugins), and send as one
    /// `sendmsg` with `UDP_SEGMENT`.
    ///
    /// Every segment but the last is `gso_size` long, so the frame
    /// holds `ceil(len / gso_size)` segments.
    ///
    /// When no outside plugins are configured, the encrypted payload
    /// is sent zero-copy: the kernel gathers a shared header buffer
    /// and slices of `tun_buf` via `iovec`, with no intermediate copy
    /// of the segment bytes.
    #[cfg(target_os = "linux")]
    fn udp_send_gso(&mut self) -> IOCallbackResult<()> {
        use std::io::{Error, IoSlice};

        // No coalesced frame yet — caller's `gso.reset()` cleanup
        // path runs unconditionally, so this is also the safe exit
        // when nothing was buffered.
        let Some((tun_buf, tun_gso_size, expresslane_data)) = self.gso_buf.frame() else {
            return IOCallbackResult::Ok(());
        };
        let tun_gso_size = tun_gso_size.get();
        let gso_segs = tun_buf.len().div_ceil(tun_gso_size);

        // Same Lightway header for every segment.
        let mut hdr_buf = BytesMut::with_capacity(wire::Header::WIRE_SIZE);
        self.append_header(&mut hdr_buf, expresslane_data);

        // Fast path: no outside plugins. Segments are not mutated, so
        // we scatter-gather via iovec — shared header buffer plus
        // borrowed slices of `tun_buf`, zero payload copies.
        if self.outside_plugins.is_empty() {
            let stride = (hdr_buf.len() + tun_gso_size) as u16;
            let mut iovs: Vec<IoSlice<'_>> = Vec::with_capacity(gso_segs * 2);
            for i in 0..gso_segs {
                let start = i * tun_gso_size;
                let end = ((i + 1) * tun_gso_size).min(tun_buf.len());
                iovs.push(IoSlice::new(&hdr_buf[..]));
                iovs.push(IoSlice::new(&tun_buf[start..end]));
            }
            return send_gso_chunked(&self.io, &iovs, 2, stride);
        }

        // Plugin path: each segment is built into its own BytesMut so
        // plugins can freely mutate it. The Vec<BytesMut> outlives the
        // Vec<IoSlice> built from it, so the borrows are sound.
        let mut segs: Vec<BytesMut> = Vec::with_capacity(gso_segs);
        let mut wire_gso_size: Option<usize> = None;

        for i in 0..gso_segs {
            let start = i * tun_gso_size;
            let end = ((i + 1) * tun_gso_size).min(tun_buf.len());
            debug_assert_le!(start, end);

            let mut seg = BytesMut::with_capacity(self.outside_mtu);
            seg.extend_from_slice(&hdr_buf[..]);
            seg.extend_from_slice(&tun_buf[start..end]);

            match self.outside_plugins.do_egress(&mut seg) {
                PluginResult::Accept => {}
                PluginResult::Drop | PluginResult::DropWithReply(_) => continue,
                PluginResult::Error(e) => {
                    return IOCallbackResult::Err(Error::other(e));
                }
            }

            // UDP_SEGMENT requires every segment except the last to
            // have identical stride.
            let is_last = i == gso_segs - 1;
            match wire_gso_size {
                None => wire_gso_size = Some(seg.len()),
                Some(s) if !is_last && seg.len() != s => {
                    return IOCallbackResult::Err(Error::other(
                        "outside plugins produced non-uniform GSO segment size",
                    ));
                }
                Some(s) if is_last && seg.len() > s => {
                    return IOCallbackResult::Err(Error::other(
                        "outside plugins produced oversized trailing GSO segment",
                    ));
                }
                _ => {}
            }

            segs.push(seg);
        }

        // All segments dropped by plugins — nothing to put on the wire,
        // but report success for the inside bytes the caller handed us.
        if segs.is_empty() {
            return IOCallbackResult::Ok(());
        }

        let stride = wire_gso_size.unwrap_or(0) as u16;
        let iovs: Vec<IoSlice<'_>> = segs.iter().map(|s| IoSlice::new(&s[..])).collect();
        send_gso_chunked(&self.io, &iovs, 1, stride)
    }

    /// Wrap one record into an outside packet and send it.
    ///
    /// On a datagram path, a packet that the outside IO cannot take
    /// is dropped. On a stream path, it waits in order until
    /// [`Encapsulation::flush`] sends it. If [`MAX_PENDING_PACKETS`]
    /// packets already wait, it returns an error.
    pub(crate) fn send(&mut self, record: BytesMut) -> std::io::Result<()> {
        match self.delivery {
            Delivery::Stream => self.tcp_send(record),
            Delivery::Datagram { .. } => self.udp_send(&record, false),
        }
    }

    fn append_header(&self, buf: &mut BytesMut, expresslane_data: bool) {
        if !matches!(
            self.delivery,
            Delivery::Datagram {
                wire_header: true,
                ..
            }
        ) {
            return;
        }
        wire::Header {
            version: self.protocol_version,
            aggressive_mode: false,
            expresslane_data,
            session: self.session_id,
        }
        .append_to_wire(buf);
    }

    /// Send one expresslane record. A packet that the outside IO
    /// cannot take is dropped.
    pub(crate) fn send_expresslane(&mut self, record: &[u8]) -> std::io::Result<()> {
        self.udp_send(record, true)
    }

    /// Whether outside packets wait for the outside IO. Only a stream
    /// path waits.
    pub(crate) fn is_blocked(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Replace the outside IO. Waiting packets are dropped, since a
    /// partly sent packet cannot continue on a new stream.
    pub(crate) fn set_outside_io(&mut self, io: OutsideIOSendCallbackArg) {
        self.io = io;
        self.pending.clear();
    }

    fn tcp_send(&mut self, mut packet: BytesMut) -> std::io::Result<()> {
        if self.pending.len() >= MAX_PENDING_PACKETS {
            return Err(std::io::Error::other("too many outside packets wait"));
        }
        // Some plugins grow a packet only into its spare capacity. A
        // stream has no MTU, so give them room for one more MTU.
        packet.reserve(self.outside_mtu);
        match self.outside_plugins.do_egress(&mut packet) {
            PluginResult::Accept => {}
            // Outside plugins cannot drop with reply
            PluginResult::Drop | PluginResult::DropWithReply(_) => return Ok(()),
            PluginResult::Error(e) => return Err(std::io::Error::other(e)),
        }
        self.pending.push_back(packet);
        self.flush()
    }

    /// Send the waiting outside packets, until the outside IO blocks.
    pub(crate) fn flush(&mut self) -> std::io::Result<()> {
        while let Some(head) = self.pending.front_mut() {
            match self.io.send(head) {
                IOCallbackResult::Ok(n) if n == head.len() => {
                    self.pending.pop_front();
                }
                IOCallbackResult::Ok(n) => {
                    head.advance(n);
                    return Ok(());
                }
                IOCallbackResult::WouldBlock => return Ok(()),
                IOCallbackResult::Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
/// An outside packet that the application gives to
/// [`crate::Connection::outside_data_received`].
pub enum OutsidePacket<'pkt> {
    /// An outside packet as it came from the outside IO.
    Wire(&'pkt mut BytesMut),
    /// The record of an outside packet, and its header, after
    /// [`crate::ServerContext::parse_raw_outside_packet`] ran the
    /// ingress plugins.
    Record(&'pkt mut BytesMut, Header),
}

impl OutsidePacket<'_> {
    /// Returns the `Header` of a [`OutsidePacket::Record`]
    pub fn header(&self) -> Option<&Header> {
        match self {
            Self::Record(_buf, hdr) => Some(hdr),
            Self::Wire(..) => None,
        }
    }
}

fn run_ingress(buf: &mut BytesMut, plugins: &PluginList) -> Result<(), OutsidePacketError> {
    match plugins.do_ingress(buf) {
        PluginResult::Accept => Ok(()),
        PluginResult::Drop | PluginResult::DropWithReply(_) => Err(OutsidePacketError::PluginDrop),
        PluginResult::Error(e) => Err(OutsidePacketError::PluginError(e)),
    }
}

/// Run the ingress plugins on a datagram, then read its header.
pub(crate) fn parse_datagram<'pkt>(
    buf: &'pkt mut BytesMut,
    plugins: &PluginList,
) -> Result<(&'pkt mut BytesMut, Header), OutsidePacketError> {
    run_ingress(buf, plugins)?;
    let hdr =
        Header::try_from_wire(buf).map_err(|e| OutsidePacketError::BadWireHeader(e.into()))?;
    Ok((buf, hdr))
}

/// An error with [`OutsidePacket`]
#[derive(Debug, Error)]
pub enum OutsidePacketError {
    /// The UDP packet had an incorrect `wire::Header`
    #[error("Bad Wire Header: {0}")]
    BadWireHeader(Box<dyn std::error::Error + Sync + Send>),

    /// Plugin dropped the packet
    #[error("Plugin dropped outside packet")]
    PluginDrop,

    /// Plugin returned error
    #[error("Plugin Error: {0}")]
    PluginError(Box<dyn std::error::Error + Sync + Send>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_OUTSIDE_MTU, OutsideIOSendCallback, Plugin, SessionId};
    use std::{
        collections::VecDeque,
        io::Error,
        sync::{Arc, Mutex},
    };
    use test_case::test_case;

    #[test_case(crate::MIN_OUTSIDE_MTU => (40, 0); "minimum outside mtu")]
    #[test_case(80 => (52, 0); "below dtls overhead")]
    #[test_case(1500 => (1472, 1419); "ethernet")]
    fn mtu_helpers_do_not_underflow(outside_mtu: usize) -> (usize, usize) {
        (
            max_udp_payload(outside_mtu),
            crate::transport::tls::max_dtls_mtu(outside_mtu),
        )
    }

    struct OneshotFakePlugin(Mutex<Option<PluginResult>>);

    impl OneshotFakePlugin {
        fn new(r: PluginResult) -> Box<Self> {
            Box::new(OneshotFakePlugin(Mutex::new(Some(r))))
        }
    }

    impl Plugin for OneshotFakePlugin {
        fn ingress(&self, _data: &mut BytesMut) -> PluginResult {
            self.0.lock().unwrap().take().unwrap()
        }

        fn egress(&self, _data: &mut BytesMut) -> PluginResult {
            self.0.lock().unwrap().take().unwrap()
        }
    }

    struct FakeOutsideIOSend(Mutex<(VecDeque<IOCallbackResult<usize>>, Vec<u8>)>);

    impl FakeOutsideIOSend {
        fn new() -> Arc<Self> {
            Arc::new(Self(Mutex::new((VecDeque::new(), Vec::new()))))
        }
        fn with_fakes(fakes: VecDeque<IOCallbackResult<usize>>) -> Arc<Self> {
            Arc::new(Self(Mutex::new((fakes, Vec::new()))))
        }
    }

    impl OutsideIOSendCallback for FakeOutsideIOSend {
        fn send(&self, buf: &[u8]) -> IOCallbackResult<usize> {
            let (fakes, sent) = &mut *self.0.lock().unwrap();
            match fakes.pop_front() {
                Some(IOCallbackResult::Ok(n)) => {
                    assert_le!(n, buf.len());
                    sent.extend_from_slice(&buf[0..n]);
                    IOCallbackResult::Ok(n)
                }

                Some(x) => x,

                None => {
                    sent.extend_from_slice(buf);
                    IOCallbackResult::Ok(buf.len())
                }
            }
        }

        fn send_gso(
            &self,
            _bufs: &[std::io::IoSlice<'_>],
            _gso_size: u16,
        ) -> IOCallbackResult<usize> {
            IOCallbackResult::Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        }

        fn peer_addr(&self) -> std::net::SocketAddr {
            std::unreachable!("Should not be testing peer_addr");
        }
    }

    /// Scripted results and the recorded `(total_bytes, gso_size)` of
    /// every `send_gso` call.
    #[cfg(target_os = "linux")]
    type FakeGsoState = (VecDeque<IOCallbackResult<usize>>, Vec<(usize, u16)>);

    /// Records every `send_gso` call as `(total_bytes, gso_size)`,
    /// optionally failing calls from a scripted queue first. With
    /// `latch_on_err`, a failing `send_gso` also latches GSO off (as the
    /// real socket does for `EIO`) and plain `send`s are recorded.
    #[cfg(target_os = "linux")]
    struct FakeGsoIOSend {
        state: Mutex<FakeGsoState>,
        latch_on_err: bool,
        latched: std::sync::atomic::AtomicBool,
        sends: Mutex<Vec<Vec<u8>>>,
    }

    #[cfg(target_os = "linux")]
    impl FakeGsoIOSend {
        fn build(fakes: VecDeque<IOCallbackResult<usize>>, latch_on_err: bool) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new((fakes, Vec::new())),
                latch_on_err,
                latched: Default::default(),
                sends: Mutex::new(Vec::new()),
            })
        }
        fn new() -> Arc<Self> {
            Self::build(VecDeque::new(), false)
        }
        fn with_fakes(fakes: VecDeque<IOCallbackResult<usize>>) -> Arc<Self> {
            Self::build(fakes, false)
        }
        fn latching(fakes: VecDeque<IOCallbackResult<usize>>) -> Arc<Self> {
            Self::build(fakes, true)
        }
        fn calls(&self) -> Vec<(usize, u16)> {
            self.state.lock().unwrap().1.clone()
        }
        fn sends(&self) -> Vec<Vec<u8>> {
            self.sends.lock().unwrap().clone()
        }
    }

    #[cfg(target_os = "linux")]
    impl OutsideIOSendCallback for FakeGsoIOSend {
        fn send(&self, buf: &[u8]) -> IOCallbackResult<usize> {
            assert!(self.latch_on_err, "Should not be testing send");
            self.sends.lock().unwrap().push(buf.to_vec());
            IOCallbackResult::Ok(buf.len())
        }

        fn gso_enabled(&self) -> bool {
            !self.latched.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn send_gso(
            &self,
            bufs: &[std::io::IoSlice<'_>],
            gso_size: u16,
        ) -> IOCallbackResult<usize> {
            let total: usize = bufs.iter().map(|b| b.len()).sum();
            let (fakes, calls) = &mut *self.state.lock().unwrap();
            calls.push((total, gso_size));
            match fakes.pop_front() {
                Some(IOCallbackResult::Err(e)) => {
                    if self.latch_on_err {
                        self.latched
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    IOCallbackResult::Err(e)
                }
                Some(r) => r,
                None => IOCallbackResult::Ok(total),
            }
        }

        fn peer_addr(&self) -> std::net::SocketAddr {
            std::unreachable!("Should not be testing peer_addr");
        }
    }

    const DATAGRAM: TransportCaps = TransportCaps {
        delivery: Delivery::Datagram {
            wire_header: true,
            reliable_control: false,
        },
        supports_roaming: true,
    };

    const STREAM: TransportCaps = TransportCaps {
        delivery: Delivery::Stream,
        supports_roaming: false,
    };

    fn make_encapsulation(
        caps: TransportCaps,
        io: OutsideIOSendCallbackArg,
        outside_plugins: PluginList,
    ) -> Encapsulation {
        Encapsulation::new(
            caps,
            false,
            Version::MAXIMUM,
            MAX_OUTSIDE_MTU,
            io,
            SessionId::from_const(*b"\xde\xad\xbe\xef\xde\xad\xbe\xef"),
            outside_plugins,
        )
    }

    #[test_case(PluginResult::Accept => matches Ok(()); "accept")]
    #[test_case(PluginResult::Drop => matches Ok(()); "drop")]
    #[test_case(PluginResult::Error("ERR".into()) => matches Err(e) if e.to_string() == "ERR"; "error")]
    fn udp_send_plugin(r: PluginResult) -> std::io::Result<()> {
        let plugins: Vec<crate::PluginType> = vec![OneshotFakePlugin::new(r)];
        let plugins = PluginList::from(plugins);
        let mut a = make_encapsulation(DATAGRAM, FakeOutsideIOSend::new(), plugins);
        a.udp_send(b"abc", false)
    }

    // Reminder: `udp_send` adds a 16 byte [`wire::Header`].
    #[test_case(vec![] => matches(Ok(()), v) if v == b"He\x01\x03\x00\x00\x00\x00\xde\xad\xbe\xef\xde\xad\xbe\xefabcdefghi"; "send all")]
    #[test_case(vec![IOCallbackResult::WouldBlock] => matches(Ok(()), v) if v.is_empty(); "would block")]
    #[test_case(vec![IOCallbackResult::Err(Error::other("ERR"))] => matches(Err(e), v) if e.to_string() == "ERR" && v.is_empty(); "error")]
    fn udp_send_io(fakes: Vec<IOCallbackResult<usize>>) -> (std::io::Result<()>, Vec<u8>) {
        let io = FakeOutsideIOSend::with_fakes(fakes.into());
        let mut a = make_encapsulation(DATAGRAM, io.clone(), Default::default());
        let r = a.udp_send(b"abcdefghi", false);

        let (fakes, sent) = &*io.0.lock().unwrap();
        assert!(fakes.is_empty());

        (r, sent.clone())
    }

    #[test_case(vec![IOCallbackResult::WouldBlock] => matches(Ok(()), v) if v.is_empty(); "would block")]
    #[test_case(vec![IOCallbackResult::Err(Error::other("ERR"))] => matches(Err(e), v) if e.to_string() == "ERR" && v.is_empty(); "error")]
    fn datagram_send_drops_a_blocked_packet(
        fakes: Vec<IOCallbackResult<usize>>,
    ) -> (std::io::Result<()>, Vec<u8>) {
        let io = FakeOutsideIOSend::with_fakes(fakes.into());
        let mut e = make_encapsulation(DATAGRAM, io.clone(), Default::default());
        let r = e.send(BytesMut::from(&b"abc"[..]));
        assert!(!e.is_blocked());

        let (fakes, sent) = &*io.0.lock().unwrap();
        assert!(fakes.is_empty());

        (r, sent.clone())
    }

    #[test_case(PluginResult::Accept => matches (Ok(()), v) if v == b"abc"; "accept")]
    #[test_case(PluginResult::Drop => matches (Ok(()), v) if v.is_empty(); "drop")]
    #[test_case(PluginResult::Error("ERR".into()) => matches (Err(e), v) if e.to_string() == "ERR" && v.is_empty(); "error")]
    fn stream_send_plugin(r: PluginResult) -> (std::io::Result<()>, Vec<u8>) {
        let plugins: Vec<crate::PluginType> = vec![OneshotFakePlugin::new(r)];
        let plugins = PluginList::from(plugins);
        let io = FakeOutsideIOSend::new();
        let mut e = make_encapsulation(STREAM, io.clone(), plugins);
        let r = e.send(BytesMut::from(&b"abc"[..]));
        assert!(!e.is_blocked());

        let sent = io.0.lock().unwrap().1.clone();
        (r, sent)
    }

    /// Grows a packet only into its spare capacity, as a plugin that
    /// cannot reallocate the buffer does.
    struct InPlacePadPlugin;

    impl Plugin for InPlacePadPlugin {
        fn ingress(&self, _data: &mut BytesMut) -> PluginResult {
            std::unreachable!("Should not be testing ingress")
        }

        fn egress(&self, data: &mut BytesMut) -> PluginResult {
            if data.capacity() - data.len() >= MAX_OUTSIDE_MTU {
                data.resize(data.len() + MAX_OUTSIDE_MTU, b'P');
            }
            PluginResult::Accept
        }
    }

    #[test]
    fn stream_send_gives_egress_plugins_room_to_grow() {
        let plugins: Vec<crate::PluginType> = vec![Box::new(InPlacePadPlugin)];
        let io = FakeOutsideIOSend::new();
        let mut e = make_encapsulation(STREAM, io.clone(), plugins.into());
        let record = BytesMut::from(&b"abc"[..]);
        assert_eq!(record.capacity(), record.len());

        e.send(record).unwrap();

        let sent = io.0.lock().unwrap().1.clone();
        assert_eq!(sent.len(), 3 + MAX_OUTSIDE_MTU);
    }

    #[test_case(vec![] => matches (Ok(()), sent, waiting) if sent == b"abcdefghi" && waiting.is_empty(); "send all")]
    #[test_case(vec![IOCallbackResult::Ok(5)] => matches (Ok(()), sent, waiting) if sent == b"abcde" && waiting == b"fghi"; "partial send")]
    #[test_case(vec![IOCallbackResult::WouldBlock] => matches (Ok(()), sent, waiting) if sent.is_empty() && waiting == b"abcdefghi"; "would block")]
    #[test_case(vec![IOCallbackResult::Err(Error::other("ERR"))] => matches (Err(e), sent, waiting) if e.to_string() == "ERR" && sent.is_empty() && waiting == b"abcdefghi"; "error")]
    fn stream_send_io(
        fakes: Vec<IOCallbackResult<usize>>,
    ) -> (std::io::Result<()>, Vec<u8>, Vec<u8>) {
        let io = FakeOutsideIOSend::with_fakes(fakes.into());
        let mut e = make_encapsulation(STREAM, io.clone(), Default::default());
        let r = e.send(BytesMut::from(&b"abcdefghi"[..]));
        assert_eq!(e.is_blocked(), !e.pending.is_empty());

        let (fakes, sent) = &*io.0.lock().unwrap();
        assert!(fakes.is_empty());

        (
            r,
            sent.clone(),
            e.pending.iter().flatten().copied().collect(),
        )
    }

    #[test]
    fn stream_keeps_order_while_blocked() {
        let io = FakeOutsideIOSend::with_fakes(
            vec![IOCallbackResult::Ok(3), IOCallbackResult::WouldBlock].into(),
        );
        let mut e = make_encapsulation(STREAM, io.clone(), Default::default());
        e.send(BytesMut::from(&b"abcdefghi"[..])).unwrap();
        e.send(BytesMut::from(&b"jkl"[..])).unwrap();
        assert!(e.is_blocked());
        assert_eq!(io.0.lock().unwrap().1, b"abc");

        e.flush().unwrap();
        assert!(!e.is_blocked());
        assert_eq!(io.0.lock().unwrap().1, b"abcdefghijkl");
    }

    #[test]
    fn stream_send_fails_when_too_many_packets_wait() {
        let fakes = std::iter::repeat_with(|| IOCallbackResult::WouldBlock)
            .take(MAX_PENDING_PACKETS)
            .collect();
        let io = FakeOutsideIOSend::with_fakes(fakes);
        let mut e = make_encapsulation(STREAM, io, Default::default());
        for _ in 0..MAX_PENDING_PACKETS {
            e.send(BytesMut::from(&b"abc"[..])).unwrap();
        }
        assert!(e.send(BytesMut::from(&b"abc"[..])).is_err());
        assert_eq!(e.pending.len(), MAX_PENDING_PACKETS);
    }

    #[test]
    fn set_outside_io_drops_waiting_packets() {
        let io = FakeOutsideIOSend::with_fakes(vec![IOCallbackResult::Ok(3)].into());
        let mut e = make_encapsulation(STREAM, io, Default::default());
        e.send(BytesMut::from(&b"abcdefghi"[..])).unwrap();
        assert!(e.is_blocked());

        let io = FakeOutsideIOSend::new();
        e.set_outside_io(io.clone());
        assert!(!e.is_blocked());

        e.send(BytesMut::from(&b"jkl"[..])).unwrap();
        assert_eq!(io.0.lock().unwrap().1, b"jkl");
    }

    fn header(version: Version, session: SessionId) -> Header {
        Header {
            version,
            aggressive_mode: false,
            expresslane_data: false,
            session,
        }
    }

    fn receiver(caps: TransportCaps, server: bool, plugins: PluginList) -> Encapsulation {
        let mut e = make_encapsulation(caps, FakeOutsideIOSend::new(), plugins);
        e.server = server;
        e
    }

    #[test]
    fn datagram_receive_reads_the_header() {
        let hdr = header(Version::MAXIMUM, SessionId::from_const(*b"12345678"));
        let mut buf = BytesMut::new();
        hdr.append_to_wire(&mut buf);
        buf.extend_from_slice(b"abc");
        let e = receiver(DATAGRAM, true, Default::default());

        let (record, got) = e.receive(OutsidePacket::Wire(&mut buf)).unwrap();
        assert_eq!(&record[..], b"abc");
        assert_eq!(got, Some(hdr));
    }

    #[test]
    fn stream_receive_has_no_header() {
        let mut buf = BytesMut::from(&b"abc"[..]);
        let e = receiver(STREAM, true, Default::default());

        let (record, got) = e.receive(OutsidePacket::Wire(&mut buf)).unwrap();
        assert_eq!(&record[..], b"abc");
        assert_eq!(got, None);
    }

    #[test_case(true, Version::MINIMUM, SessionId::EMPTY => matches Err(ConnectionError::InvalidProtocolVersion); "server, other version")]
    #[test_case(true, Version::MAXIMUM, SessionId::REJECTED => matches Err(ConnectionError::RejectedSessionID); "server, rejected session")]
    #[test_case(true, Version::MAXIMUM, SessionId::EMPTY => matches Ok(()); "server, valid")]
    #[test_case(false, Version::MINIMUM, SessionId::REJECTED => matches Ok(()); "client checks nothing")]
    fn receive_checks_the_header(
        server: bool,
        version: Version,
        session: SessionId,
    ) -> ConnectionResult<()> {
        let mut buf = BytesMut::from(&b"abc"[..]);
        let e = receiver(DATAGRAM, server, Default::default());
        e.receive(OutsidePacket::Record(&mut buf, header(version, session)))
            .map(|_| ())
    }

    #[test_case(PluginResult::Drop => matches Err(ConnectionError::PacketError(OutsidePacketError::PluginDrop)); "drop")]
    #[test_case(PluginResult::Error("ERR".into()) => matches Err(ConnectionError::PacketError(OutsidePacketError::PluginError(_))); "error")]
    fn receive_runs_the_ingress_plugins(r: PluginResult) -> ConnectionResult<()> {
        let plugins: Vec<crate::PluginType> = vec![OneshotFakePlugin::new(r)];
        let mut buf = BytesMut::from(&b"abc"[..]);
        let e = receiver(STREAM, false, PluginList::from(plugins));
        e.receive(OutsidePacket::Wire(&mut buf)).map(|_| ())
    }

    #[test]
    fn gso_default_is_passthrough() {
        let g = GsoBuffer::default();
        assert!(!g.is_batching());
        assert!(g.frame().is_none());
        assert_eq!(g.buf.capacity(), 0);
    }

    #[test]
    fn gso_open_transitions_to_pending() {
        let mut g = GsoBuffer::default();
        g.open();
        assert!(g.is_batching());
        assert!(g.frame().is_none());
        assert!(g.buf.capacity() >= crate::gso::MAX_GSO_FRAME_BYTES);
    }

    #[test]
    fn gso_put_fixes_stride() {
        let mut g = GsoBuffer::default();
        g.open();
        g.put(&[0xAB; 1280], false);

        let (bytes, stride, _) = g.frame().expect("Coalescing");
        assert_eq!(bytes.len(), 1280);
        assert_eq!(stride.get(), 1280);
        assert!(bytes.iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn gso_put_appends_subsequent_segments() {
        let mut g = GsoBuffer::default();
        g.open();
        g.put(&[0xAA; 1280], false);
        g.put(&[0xBB; 1280], false);

        let (bytes, stride, _) = g.frame().expect("Coalescing");
        assert_eq!(bytes.len(), 2560);
        assert_eq!(stride.get(), 1280);
        assert!(bytes[..1280].iter().all(|&b| b == 0xAA));
        assert!(bytes[1280..].iter().all(|&b| b == 0xBB));
    }

    #[test]
    fn gso_put_allows_shorter_trailing() {
        let mut g = GsoBuffer::default();
        g.open();
        g.put(&[0xAA; 1280], false);
        g.put(&[0xBB; 800], false);

        let (bytes, stride, _) = g.frame().expect("Coalescing");
        assert_eq!(bytes.len(), 1280 + 800);
        assert_eq!(stride.get(), 1280);
    }

    #[test]
    fn gso_reset_clears_state_keeps_capacity() {
        let mut g = GsoBuffer::default();
        g.open();
        g.put(&[0xAA; 1280], false);
        let cap_before = g.buf.capacity();
        g.reset();

        assert!(!g.is_batching());
        assert!(g.frame().is_none());
        assert_eq!(g.buf.len(), 0);
        assert_eq!(g.buf.capacity(), cap_before);
        assert!(g.buf.capacity() >= crate::gso::MAX_GSO_FRAME_BYTES);
    }

    #[test]
    fn gso_open_then_reset_then_open_reuses_buf() {
        let mut g = GsoBuffer::default();
        g.open();
        let cap_after_first_open = g.buf.capacity();
        g.put(&[0xAA; 1280], false);
        g.reset();

        g.open();
        assert_eq!(g.buf.capacity(), cap_after_first_open);
        assert!(g.is_batching());
    }

    #[test]
    #[should_panic(expected = "put before open")]
    fn gso_put_without_open_panics() {
        let mut g = GsoBuffer::default();
        g.put(&[0xAA; 1280], false);
    }

    #[test]
    #[should_panic(expected = "zero-length first GSO segment")]
    fn gso_put_zero_length_first_segment_panics() {
        let mut g = GsoBuffer::default();
        g.open();
        g.put(&[], false);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic]
    fn gso_put_oversized_segment_debug_asserts() {
        let mut g = GsoBuffer::default();
        g.open();
        g.put(&[0xAA; 1280], false);
        g.put(&[0xBB; 1281], false);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic]
    fn gso_put_after_short_segment_debug_asserts() {
        let mut g = GsoBuffer::default();
        g.open();
        g.put(&[0xAA; 1280], false);
        g.put(&[0xBB; 800], false);
        g.put(&[0xCC; 1280], false);
    }

    /// Records each GSO send: the frame and its `gso_size`.
    #[cfg(target_os = "linux")]
    struct GsoCapture(Mutex<Vec<(Vec<u8>, u16)>>);

    #[cfg(target_os = "linux")]
    impl OutsideIOSendCallback for GsoCapture {
        fn send(&self, _buf: &[u8]) -> IOCallbackResult<usize> {
            std::unreachable!("a batch sends only with GSO")
        }

        fn send_gso(
            &self,
            bufs: &[std::io::IoSlice<'_>],
            gso_size: u16,
        ) -> IOCallbackResult<usize> {
            let frame: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
            let n = frame.len();
            self.0.lock().unwrap().push((frame, gso_size));
            IOCallbackResult::Ok(n)
        }

        fn peer_addr(&self) -> std::net::SocketAddr {
            std::unreachable!("Should not be testing peer_addr");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn udp_send_gso_sends_every_segment_in_the_batch() {
        let io = Arc::new(GsoCapture(Mutex::new(Vec::new())));
        let mut e = make_encapsulation(DATAGRAM, io.clone(), Default::default());
        e.gso_buf.open();
        for seg in [&b"abcd"[..], b"efgh", b"ij"] {
            e.udp_send(seg, true).unwrap();
        }
        assert!(matches!(e.udp_send_gso(), IOCallbackResult::Ok(_)));

        let mut hdr = BytesMut::new();
        wire::Header {
            version: Version::MAXIMUM,
            aggressive_mode: false,
            expresslane_data: true,
            session: e.session_id,
        }
        .append_to_wire(&mut hdr);
        let expected: Vec<u8> = [&b"abcd"[..], b"efgh", b"ij"]
            .iter()
            .flat_map(|seg| [&hdr[..], seg].concat())
            .collect();

        let sent = io.0.lock().unwrap();
        assert_eq!(
            *sent,
            vec![(expected, (wire::Header::WIRE_SIZE + 4) as u16)]
        );
    }

    /// A segment longer than the batch stride, or any segment after a
    /// short one, does not fit the batch. It starts a new GSO send.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_segment_that_does_not_fit_starts_a_new_gso_send() {
        let io = Arc::new(GsoCapture(Mutex::new(Vec::new())));
        let mut e = make_encapsulation(DATAGRAM, io.clone(), Default::default());
        e.begin_batch();
        for len in [4, 4, 6, 6, 3, 6] {
            e.udp_send(&vec![0xAB; len], false).unwrap();
        }
        e.end_batch();

        let h = wire::Header::WIRE_SIZE;
        let sent: Vec<(usize, u16)> =
            io.0.lock()
                .unwrap()
                .iter()
                .map(|(frame, gso_size)| (frame.len(), *gso_size))
                .collect();
        assert_eq!(
            sent,
            vec![
                (2 * (h + 4), (h + 4) as u16),
                (2 * (h + 6) + h + 3, (h + 6) as u16),
                (h + 6, (h + 6) as u16),
            ]
        );
    }

    /// A batch that fits within the kernel's single-send limit goes
    /// out as exactly one `send_gso` call.
    #[test]
    #[cfg(target_os = "linux")]
    fn gso_flush_under_limit_single_send() {
        let io = FakeGsoIOSend::new();
        let seg = vec![0xAA; 1350];
        let iovs: Vec<std::io::IoSlice<'_>> =
            (0..10).map(|_| std::io::IoSlice::new(&seg)).collect();
        let arg: OutsideIOSendCallbackArg = io.clone();

        let r = send_gso_chunked(&arg, &iovs, 1, 1350);
        assert!(matches!(r, IOCallbackResult::Ok(())));
        assert_eq!(io.calls(), vec![(10 * 1350, 1350)]);
    }

    /// Field failure: a 65535-byte TSO aggregate at MTU 1350 is 50 wire
    /// segments (67500 bytes), over the skb limit, so the flush must split
    /// to keep every payload within `MAX_GSO_SEND_BYTES`.
    #[test]
    #[cfg(target_os = "linux")]
    fn gso_flush_over_limit_splits_on_segment_boundary() {
        const STRIDE: usize = 1350;
        const SEGS: usize = 50;

        let io = FakeGsoIOSend::new();
        let seg = vec![0xAA; STRIDE];
        let iovs: Vec<std::io::IoSlice<'_>> =
            (0..SEGS).map(|_| std::io::IoSlice::new(&seg)).collect();
        let arg: OutsideIOSendCallbackArg = io.clone();

        let r = send_gso_chunked(&arg, &iovs, 1, STRIDE as u16);
        assert!(matches!(r, IOCallbackResult::Ok(())));

        let calls = io.calls();
        let segs_per_send = crate::gso::MAX_GSO_SEND_BYTES / STRIDE; // 48
        assert_eq!(
            calls,
            vec![
                (segs_per_send * STRIDE, STRIDE as u16),
                ((SEGS - segs_per_send) * STRIDE, STRIDE as u16)
            ]
        );
        for (total, _) in calls {
            assert_le!(total, crate::gso::MAX_GSO_SEND_BYTES);
        }
    }

    /// Chunk boundaries must fall on whole segments even when each
    /// segment is scattered over multiple iovec entries (the
    /// zero-copy path uses 2 per segment: shared header + payload).
    #[test]
    #[cfg(target_os = "linux")]
    fn gso_flush_split_respects_entries_per_seg() {
        const HDR: usize = 16;
        const PAYLOAD: usize = 1334;
        const STRIDE: usize = HDR + PAYLOAD; // 1350
        const SEGS: usize = 50;

        let io = FakeGsoIOSend::new();
        let hdr = vec![0xBB; HDR];
        let payload = vec![0xAA; PAYLOAD];
        let mut iovs: Vec<std::io::IoSlice<'_>> = Vec::with_capacity(SEGS * 2);
        for _ in 0..SEGS {
            iovs.push(std::io::IoSlice::new(&hdr));
            iovs.push(std::io::IoSlice::new(&payload));
        }
        let arg: OutsideIOSendCallbackArg = io.clone();

        let r = send_gso_chunked(&arg, &iovs, 2, STRIDE as u16);
        assert!(matches!(r, IOCallbackResult::Ok(())));

        // Every chunk's byte count is a whole multiple of the stride
        // (all segments here are full-sized), within the send limit.
        let calls = io.calls();
        assert_eq!(calls.len(), 2);
        for (total, _) in calls {
            assert_eq!(total % STRIDE, 0, "chunk split mid-segment");
            assert_le!(total, crate::gso::MAX_GSO_SEND_BYTES);
        }
    }

    /// `WouldBlock` from the socket must reach the caller rather than
    /// folding into a successful return.
    #[test]
    #[cfg(target_os = "linux")]
    fn gso_flush_would_block_is_surfaced() {
        const STRIDE: usize = 1350;

        let io = FakeGsoIOSend::with_fakes(vec![IOCallbackResult::WouldBlock].into());
        let seg = vec![0xAA; STRIDE];
        let iovs: Vec<std::io::IoSlice<'_>> =
            (0..10).map(|_| std::io::IoSlice::new(&seg)).collect();
        let arg: OutsideIOSendCallbackArg = io.clone();

        let r = send_gso_chunked(&arg, &iovs, 1, STRIDE as u16);
        assert!(matches!(r, IOCallbackResult::WouldBlock));
        assert_eq!(io.calls().len(), 1);
    }

    /// The byte budget alone over-packs at small strides: the kernel also
    /// caps segments per send at `UDP_MAX_SEGMENTS`, so `segs_per_send`
    /// must be clamped to `MAX_GSO_SEGS` as well. At stride 256 the byte
    /// budget yields 255 segments (65487/256), over `UDP_MAX_SEGMENTS`.
    #[test_case(256 ; "stride 256")]
    #[test_case(100 ; "stride 100")]
    #[test_case(64  ; "stride 64")]
    #[cfg(target_os = "linux")]
    fn gso_flush_clamps_segments_per_send(stride: usize) {
        const SEGS: usize = 200;

        // Precondition: the byte budget alone would exceed the segment cap.
        assert!(
            crate::gso::MAX_GSO_SEND_BYTES / stride > crate::gso::MAX_GSO_SEGS,
            "stride {stride} does not exercise the clamp"
        );

        let io = FakeGsoIOSend::new();
        let seg = vec![0xAA; stride];
        let iovs: Vec<std::io::IoSlice<'_>> =
            (0..SEGS).map(|_| std::io::IoSlice::new(&seg)).collect();
        let arg: OutsideIOSendCallbackArg = io.clone();

        let r = send_gso_chunked(&arg, &iovs, 1, stride as u16);
        assert!(matches!(r, IOCallbackResult::Ok(())));

        let calls = io.calls();
        let mut total = 0usize;
        for (bytes, _) in &calls {
            assert_eq!(bytes % stride, 0, "chunk split mid-segment");
            assert!(
                bytes / stride <= crate::gso::MAX_GSO_SEGS,
                "chunk of {} segments exceeds the kernel cap",
                bytes / stride
            );
            assert!(*bytes <= crate::gso::MAX_GSO_SEND_BYTES);
            total += bytes;
        }
        assert_eq!(total, SEGS * stride, "no bytes lost");
        assert_eq!(calls.len(), SEGS.div_ceil(crate::gso::MAX_GSO_SEGS));
    }

    /// A stride larger than the whole byte budget still yields one segment
    /// per call rather than zero.
    #[test]
    #[cfg(target_os = "linux")]
    fn gso_flush_clamps_lower_bound() {
        let io = FakeGsoIOSend::new();
        let stride = crate::gso::MAX_GSO_SEND_BYTES + 100;
        let seg = vec![0xAA; stride];
        let iovs: Vec<std::io::IoSlice<'_>> = (0..3).map(|_| std::io::IoSlice::new(&seg)).collect();
        let arg: OutsideIOSendCallbackArg = io.clone();

        let r = send_gso_chunked(&arg, &iovs, 1, u16::MAX);
        assert!(matches!(r, IOCallbackResult::Ok(())));
        assert_eq!(io.calls().len(), 3, "one segment per call");
    }

    /// A failure after the first chunk is surfaced to the caller —
    /// the already-sent chunks cannot be retried, the rest is dropped.
    #[test]
    #[cfg(target_os = "linux")]
    fn gso_flush_mid_batch_error_is_surfaced() {
        const STRIDE: usize = 1350;
        const SEGS: usize = 50;

        let io = FakeGsoIOSend::with_fakes(
            vec![
                IOCallbackResult::Ok(48 * STRIDE),
                IOCallbackResult::Err(Error::other("EMSGSIZE")),
            ]
            .into(),
        );
        let seg = vec![0xAA; STRIDE];
        let iovs: Vec<std::io::IoSlice<'_>> =
            (0..SEGS).map(|_| std::io::IoSlice::new(&seg)).collect();
        let arg: OutsideIOSendCallbackArg = io.clone();

        let r = send_gso_chunked(&arg, &iovs, 1, STRIDE as u16);
        assert!(matches!(r, IOCallbackResult::Err(e) if e.to_string() == "EMSGSIZE"));
        assert_eq!(io.calls().len(), 2);
    }

    /// When a chunk's failure latches GSO off, that chunk and every later
    /// one are resent as plain datagrams, one per segment (header and
    /// payload joined), and the earlier chunks are not repeated.
    #[test]
    #[cfg(target_os = "linux")]
    fn gso_flush_latch_resends_remainder_individually() {
        const HDR: usize = 16;
        const PAYLOAD: usize = 1334;
        const STRIDE: usize = HDR + PAYLOAD;
        const SEGS: usize = 50;

        let io = FakeGsoIOSend::latching(
            vec![
                IOCallbackResult::Ok(48 * STRIDE),
                IOCallbackResult::Err(Error::other("EIO")),
            ]
            .into(),
        );
        let hdr = vec![0xBB; HDR];
        let payload = vec![0xAA; PAYLOAD];
        let mut iovs: Vec<std::io::IoSlice<'_>> = Vec::with_capacity(SEGS * 2);
        for _ in 0..SEGS {
            iovs.push(std::io::IoSlice::new(&hdr));
            iovs.push(std::io::IoSlice::new(&payload));
        }
        let arg: OutsideIOSendCallbackArg = io.clone();

        let r = send_gso_chunked(&arg, &iovs, 2, STRIDE as u16);
        assert!(matches!(r, IOCallbackResult::Ok(())));
        assert_eq!(io.calls().len(), 2, "no GSO send after the latch");

        let sends = io.sends();
        assert_eq!(sends.len(), SEGS - 48, "only the unsent segments");
        let mut expected = hdr.clone();
        expected.extend_from_slice(&payload);
        for s in sends {
            assert_eq!(s, expected);
        }
    }
}
