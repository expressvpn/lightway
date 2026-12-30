//! `virtio_net_hdr` framing for a Linux TUN opened with offload.

use bytes::BytesMut;
use lightway_core::IOCallbackResult;
use std::sync::Arc;

use super::TunDevice;

/// A TUN that reads and writes packets behind a `virtio_net_hdr`.
///
/// Only [`Tun::vnet`](super::Tun::vnet) hands one out, so holding it proves
/// that the device negotiated offload.
#[derive(Clone)]
pub struct VnetTun(Arc<TunDevice>);

impl VnetTun {
    pub(super) fn new(device: Arc<TunDevice>) -> Option<Self> {
        device.vnet_hdr.then_some(Self(device))
    }

    /// Send a packet as a plain write, see [`Tun::try_send`](super::Tun::try_send).
    pub fn try_send(&self, buf: BytesMut) -> IOCallbackResult<usize> {
        self.0.try_send(buf)
    }

    /// Recv a GSO frame into `buf`.
    ///
    /// Reads into the spare capacity, so one allocation can be reused across
    /// calls. The caller must reserve room for a virtio header plus the
    /// largest expected aggregate.
    ///
    /// On success `buf` holds the IP payload (header already advanced past)
    /// and the returned tuple is `(buf.len(), hdr)`. Short reads and headers
    /// that fail to decode are reported as [`IOCallbackResult::WouldBlock`] so
    /// the caller's recv loop retries instead of treating them as hard errors.
    pub async fn recv_gso(
        &self,
        buf: &mut BytesMut,
    ) -> IOCallbackResult<(usize, lightway_core::VirtioNetHdr)> {
        use bytes::Buf;
        use lightway_core::gso::VIRTIO_NET_HDR_LEN;

        // Read directly into the spare capacity. BytesMut's
        // spare_capacity_mut returns &mut [MaybeUninit<u8>] so there's
        // no zero-init pass on the hot path.
        let spare = buf.spare_capacity_mut();
        // SAFETY: `tun_rs::AsyncDevice::recv` takes `&mut [u8]` and forwards
        // to `libc::read(2)`. The kernel only writes — it never dereferences
        // userspace memory for reading — so handing it our uninitialized slab
        // is sound at the syscall boundary. The unsoundness lives in *Rust*:
        // constructing a `&mut [u8]` over uninitialized bytes is UB per strict
        // aliasing rules, even if no one reads them. This cast is the only
        // place we paper over that gap. Delete it once `tun-rs` exposes a
        // `MaybeUninit`-aware recv.
        #[allow(unsafe_code)]
        let raw =
            unsafe { std::slice::from_raw_parts_mut(spare.as_mut_ptr().cast::<u8>(), spare.len()) };

        let n = match self.0.tun.recv(raw).await {
            Ok(0) => return IOCallbackResult::WouldBlock,
            Ok(n) => n,
            Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                return IOCallbackResult::WouldBlock;
            }
            Err(err) => return IOCallbackResult::Err(err),
        };

        if n <= VIRTIO_NET_HDR_LEN {
            tracing::warn!(n, "tun recv_gso: read shorter than virtio header");
            crate::metrics::tun_recv_gso_short_read();
            // Discard the partial read (buf is untouched — no set_len)
            // and return WouldBlock so the caller's recv loop retries
            // immediately instead of treating this as a hard error.
            return IOCallbackResult::WouldBlock;
        }

        // SAFETY: the kernel wrote exactly `n` bytes into the spare
        // slab; `n <= buf.capacity()` because the kernel wrote into a
        // slice of that length.
        #[allow(unsafe_code)]
        unsafe {
            buf.set_len(n);
        }

        // SAFETY for VirtioNetHdr::from_bytes: BytesMut is heap-backed
        // and 8-byte aligned; `n > VIRTIO_NET_HDR_LEN` was just checked.
        let hdr = match lightway_core::VirtioNetHdr::from_bytes(&buf[..VIRTIO_NET_HDR_LEN]) {
            Ok(h) => *h,
            Err(e) => {
                tracing::warn!(?e, "tun recv_gso: virtio header decode failed");
                buf.clear();
                return IOCallbackResult::WouldBlock;
            }
        };
        buf.advance(VIRTIO_NET_HDR_LEN);

        IOCallbackResult::Ok((buf.len(), hdr))
    }

    /// Send a packet with an explicit virtio header (e.g. a TSO
    /// superpacket assembled by userspace GRO).
    pub fn try_send_gso(
        &self,
        buf: BytesMut,
        hdr: &lightway_core::VirtioNetHdr,
    ) -> IOCallbackResult<usize> {
        self.0.send_with_vnet_hdr(&hdr.to_bytes(), &buf)
    }
}

impl TunDevice {
    /// Strip the leading `virtio_net_hdr` from a packet just read from a
    /// device opened with offload, leaving `buf` holding the IP payload.
    ///
    /// A read no longer than the header carries no packet, so it is
    /// discarded and reported as [`IOCallbackResult::WouldBlock`] to make
    /// the caller's recv loop retry rather than treat it as a hard error.
    ///
    /// Also checks the IPv4 length field against what was actually read.
    /// They disagree only if the buffer was not sized
    /// `mtu + vnet_headroom()` and the kernel truncated the tail — a
    /// caller bug that is otherwise silent, since the packet still looks
    /// well-formed. Warn rather than drop: with `TUN_F_TSO*` enabled the
    /// kernel may also deliver an aggregate here whose length field
    /// legitimately exceeds one MTU, and dropping those would trade a
    /// diagnostic for data loss.
    pub(super) fn strip_vnet_hdr(buf: &mut BytesMut) -> IOCallbackResult<usize> {
        use bytes::Buf;
        use lightway_core::gso::VIRTIO_NET_HDR_LEN;

        if buf.len() <= VIRTIO_NET_HDR_LEN {
            tracing::warn!(
                n = buf.len(),
                "tun recv_buf: read shorter than the virtio header"
            );
            buf.clear();
            return IOCallbackResult::WouldBlock;
        }

        buf.advance(VIRTIO_NET_HDR_LEN);

        if buf.len() >= 4 && (buf[0] >> 4) == 4 {
            let total_length = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if total_length > buf.len() {
                tracing::warn!(
                    have = buf.len(),
                    total_length,
                    "tun recv_buf: IPv4 length exceeds the bytes read; \
                     receive buffer is missing Tun::vnet_headroom()"
                );
            }
        }

        IOCallbackResult::Ok(buf.len())
    }

    /// Write `hdr` then `pkt` in one vectored send, so the header is not
    /// copied onto the packet. The returned count excludes the header to
    /// match a plain send.
    pub(super) fn send_with_vnet_hdr(&self, hdr: &[u8], pkt: &[u8]) -> IOCallbackResult<usize> {
        let chunks = [std::io::IoSlice::new(hdr), std::io::IoSlice::new(pkt)];
        Self::map_send_result(
            self.tun
                .try_send_vectored(&chunks)
                .map(|n| n.saturating_sub(hdr.len())),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightway_core::gso::VIRTIO_NET_HDR_LEN;

    #[test]
    fn strip_vnet_hdr_leaves_the_packet() {
        let mut buf = BytesMut::zeroed(VIRTIO_NET_HDR_LEN);
        buf.extend_from_slice(b"packet");
        assert!(matches!(
            TunDevice::strip_vnet_hdr(&mut buf),
            IOCallbackResult::Ok(6)
        ));
        assert_eq!(&buf[..], b"packet");
    }

    #[test]
    fn strip_vnet_hdr_drops_a_read_without_a_packet() {
        let mut buf = BytesMut::zeroed(VIRTIO_NET_HDR_LEN);
        assert!(matches!(
            TunDevice::strip_vnet_hdr(&mut buf),
            IOCallbackResult::WouldBlock
        ));
        assert!(buf.is_empty());
    }
}
