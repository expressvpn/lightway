//! Packet reads and writes made directly on the device.

use bytes::BytesMut;
use lightway_core::IOCallbackResult;

use super::TunDirect;

impl TunDirect {
    /// Recv from Tun
    pub async fn recv_buf(&self, buf: &mut BytesMut) -> IOCallbackResult<usize> {
        let tun = self.tun.as_ref().unwrap();
        match tun.recv(buf).await {
            // TODO: Check whether we can use poll
            // Getting spurious reads
            Ok(0) => IOCallbackResult::WouldBlock,
            Ok(nr) => {
                buf.truncate(nr);
                #[cfg(target_os = "linux")]
                if self.vnet_hdr {
                    return Self::strip_vnet_hdr(buf);
                }
                IOCallbackResult::Ok(nr)
            }
            Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                IOCallbackResult::WouldBlock
            }
            Err(err) => IOCallbackResult::Err(err),
        }
    }

    /// Recv one packet from Tun, appending it to `pkts` as a buffer
    /// sized to the interface MTU. The direct backend has no batched
    /// read, so this is the single-packet counterpart of the io_uring
    /// backend's `recv_buf_many`.
    pub async fn recv_buf_many(&self, pkts: &mut Vec<BytesMut>) -> IOCallbackResult<usize> {
        // `mtu + vnet_headroom` so an `IFF_VNET_HDR` read is not
        // truncated by the length of the prepended header.
        let cap = self.mtu() + self.vnet_headroom();
        let mut buf = BytesMut::with_capacity(cap);
        buf.resize(cap, 0);
        match self.recv_buf(&mut buf).await {
            IOCallbackResult::Ok(_n) => {
                pkts.push(buf);
                IOCallbackResult::Ok(1)
            }
            IOCallbackResult::WouldBlock => IOCallbackResult::WouldBlock,
            IOCallbackResult::Err(e) => IOCallbackResult::Err(e),
        }
    }

    /// Try write from Tun
    pub fn try_send(&self, buf: BytesMut) -> IOCallbackResult<usize> {
        #[cfg(target_os = "linux")]
        if self.vnet_hdr {
            // IFF_VNET_HDR requires a zeroed `virtio_net_hdr` prefix on
            // every write (NEEDS_CSUM=0, GSO_NONE). Send it vectored so the
            // header is not copied onto the packet; the returned count
            // excludes it to match a plain send.
            let hdr = [0u8; tun_rs::VIRTIO_NET_HDR_LEN];
            let chunks = [std::io::IoSlice::new(&hdr), std::io::IoSlice::new(&buf[..])];
            return Self::map_send_result(
                self.send_chunks(&chunks)
                    .map(|n| n.saturating_sub(hdr.len())),
            );
        }

        let tun = self.tun.as_ref().unwrap();
        Self::map_send_result(tun.try_send(&buf[..]))
    }

    /// Map the result of a TUN write onto an [`IOCallbackResult`], shared by
    /// every send path. A full write queue is retried by the caller;
    /// anything else is fatal. Mirrors `map_send_result` on the outside UDP
    /// path.
    pub(super) fn map_send_result(res: std::io::Result<usize>) -> IOCallbackResult<usize> {
        match res {
            Ok(nr) => IOCallbackResult::Ok(nr),
            Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                IOCallbackResult::WouldBlock
            }
            Err(err) => IOCallbackResult::Err(err),
        }
    }
}
