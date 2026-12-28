//! `virtio_net_hdr` framing for a Linux TUN opened with offload.

use bytes::BytesMut;
use lightway_core::IOCallbackResult;

use super::TunDirect;

impl TunDirect {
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

    /// Recv a GSO frame into `buf`. See [`Tun::recv_gso`] for the
    /// buffer/result contract.
    pub async fn recv_gso(
        &self,
        buf: &mut BytesMut,
    ) -> IOCallbackResult<(usize, lightway_core::VirtioNetHdr)> {
        use bytes::Buf;
        use lightway_core::gso::VIRTIO_NET_HDR_LEN;

        let tun = self.tun.as_ref().unwrap();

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

        let n = match tun.recv(raw).await {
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
    /// superpacket assembled by userspace GRO). Requires the device to
    /// have been opened with offload ([`TunConfig::offload`]).
    pub fn try_send_gso(
        &self,
        buf: BytesMut,
        hdr: &lightway_core::VirtioNetHdr,
    ) -> IOCallbackResult<usize> {
        if !self.vnet_hdr {
            debug_assert!(false, "try_send_gso called on a Tun opened without offload");
            // The device won't accept a virtio header; fall back to a
            // plain write rather than corrupt traffic in release builds.
            return self.try_send(buf);
        }

        // The returned count excludes the virtio header to match a plain send.
        let hdr = hdr.to_bytes();
        let chunks = [std::io::IoSlice::new(&hdr), std::io::IoSlice::new(&buf[..])];
        Self::map_send_result(
            self.send_chunks(&chunks)
                .map(|n| n.saturating_sub(hdr.len())),
        )
    }

    /// Write `chunks` to the TUN in one vectored send — no copy, no
    /// allocation. Returns the total number of bytes written across all
    /// chunks.
    pub(super) fn send_chunks(&self, chunks: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.tun.as_ref().unwrap().try_send_vectored(chunks)
    }

    /// Whether this device was opened with offload (`IFF_VNET_HDR`), so
    /// reads and writes carry a `virtio_net_hdr`.
    pub fn supports_gso(&self) -> bool {
        self.vnet_hdr
    }
}
