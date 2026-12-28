//! TUN interface handling.
//!
//! Where a new method goes:
//! - an interface property (name, MTU, index): [`TunDevice`], in `device.rs`,
//!   or in `desktop.rs` and `mobile.rs` if the platforms differ;
//! - packet I/O that every backend has: [`Tun`], matching on the backend,
//!   with the two halves in `direct.rs` and `iouring.rs`;
//! - anything that needs offload: `VnetTun` in `vnet.rs`, so that no other
//!   backend has to mention it.

mod config;
#[cfg(desktop)]
mod desktop;
mod device;
mod direct;
#[cfg(feature = "io-uring")]
mod iouring;
#[cfg(mobile)]
mod mobile;
#[cfg(linux)]
mod vnet;
#[cfg(windows)]
mod windows;

#[cfg(desktop)]
use anyhow::Result;
use bytes::BytesMut;
use lightway_core::IOCallbackResult;

#[cfg(unix)]
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;
#[cfg(feature = "io-uring")]
use std::time::Duration;

pub use config::TunConfig;
pub use device::TunDevice;
#[cfg(feature = "io-uring")]
use iouring::TunIoUring;
#[cfg(linux)]
pub use vnet::VnetTun;

/// A TUN device and the backend that moves packets through it.
///
/// Only packet I/O depends on the backend. Interface properties such as the
/// name and MTU are the same for all of them, see [`Tun::device`].
pub struct Tun {
    device: Arc<TunDevice>,
    io: TunIo,
}

/// How packets get in and out of the device
enum TunIo {
    /// using direct read/write
    Direct,
    /// using io_uring read/write
    #[cfg(feature = "io-uring")]
    IoUring(TunIoUring),
}

impl Tun {
    /// Create new `Tun` instance with direct read/write
    #[cfg(desktop)]
    pub async fn direct(config: &TunConfig) -> Result<Self> {
        Ok(Self::with_direct_io(TunDevice::new(config)?))
    }

    /// Create new `Tun` instance with iouring read/write
    #[cfg(feature = "io-uring")]
    pub async fn iouring(
        config: &TunConfig,
        ring_size: usize,
        sqpoll_idle_time: Duration,
    ) -> Result<Self> {
        let device = Arc::new(TunDevice::new(config)?);
        let ring = TunIoUring::new(device.clone(), ring_size, sqpoll_idle_time).await?;
        Ok(Self {
            device,
            io: TunIo::IoUring(ring),
        })
    }

    /// Create new `Tun` instance with direct read/write on a descriptor it
    /// closes on drop, and also if this returns an error.
    ///
    /// `fd` must be a TUN device, opened on Linux with `IFF_NO_PI` and
    /// without `IFF_VNET_HDR`.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    #[cfg(unix)]
    pub fn from_owned_fd(fd: OwnedFd) -> std::io::Result<Self> {
        Ok(Self::with_direct_io(TunDevice::from_owned_fd(fd)?))
    }

    /// Create new `Tun` instance with direct read/write on a descriptor
    /// somebody else closes, such as the one a mobile VPN service hands over.
    ///
    /// `fd` must be a TUN device, opened on Linux with `IFF_NO_PI` and
    /// without `IFF_VNET_HDR`, and must stay open until this `Tun` is
    /// dropped. It is left open then, and also if this returns an error.
    /// It is switched to non-blocking mode and left so.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    #[cfg(unix)]
    pub fn from_borrowed_fd(fd: BorrowedFd<'static>) -> std::io::Result<Self> {
        Ok(Self::with_direct_io(TunDevice::from_borrowed_fd(fd)?))
    }

    fn with_direct_io(device: TunDevice) -> Self {
        Self {
            device: Arc::new(device),
            io: TunIo::Direct,
        }
    }

    /// The underlying device, for its name, index, MTU and descriptor
    pub fn device(&self) -> &TunDevice {
        &self.device
    }

    /// Offload reads and writes, if the backend and the device support them.
    ///
    /// Anything that only works with offload is a method of [`VnetTun`], so
    /// other backends don't have to mention it.
    #[cfg(linux)]
    pub fn vnet(&self) -> Option<VnetTun> {
        match &self.io {
            TunIo::Direct => VnetTun::new(self.device.clone()),
            #[cfg(feature = "io-uring")]
            TunIo::IoUring(_) => None,
        }
    }

    /// Recv a packet from `Tun` into `buf`.
    ///
    /// On success, `buf` holds the packet bytes and `buf.len()` equals the
    /// returned size. The caller must size `buf` to at least the interface
    /// MTU before calling (e.g. via `resize(mtu, 0)`).
    ///
    /// The direct backend fills `buf` in place. The `IoUring` backend
    /// swaps `buf` for a buffer from its internal pool, so the underlying
    /// allocation may differ between calls.
    ///
    /// If the device negotiated `IFF_VNET_HDR`, the direct backend
    /// strips the `virtio_net_hdr` the kernel prepends, so `buf` always holds
    /// a bare IP packet regardless of framing. Size the buffer
    /// [`TunDevice::mtu`] + [`Tun::vnet_headroom`].
    pub async fn recv_buf(&self, buf: &mut BytesMut) -> IOCallbackResult<usize> {
        match &self.io {
            TunIo::Direct => self.device.recv_buf(buf).await,
            #[cfg(feature = "io-uring")]
            TunIo::IoUring(t) => t.recv_buf(buf).await,
        }
    }

    /// Recv up to `max` packets from Tun, appending to `pkts` (each
    /// buffer sized to the interface MTU by the backend). Waits only
    /// when nothing is immediately available. Only the io_uring backend
    /// returns more than one packet per call; the direct backend reads
    /// a single packet.
    #[cfg_attr(not(feature = "io-uring"), allow(unused_variables))]
    pub async fn recv_buf_many(
        &self,
        pkts: &mut Vec<BytesMut>,
        max: usize,
    ) -> IOCallbackResult<usize> {
        match &self.io {
            TunIo::Direct => self.device.recv_buf_many(pkts).await,
            #[cfg(feature = "io-uring")]
            TunIo::IoUring(t) => t.recv_buf_many(pkts, max).await,
        }
    }

    /// Send a packet to `Tun`
    pub fn try_send(&self, buf: BytesMut) -> IOCallbackResult<usize> {
        match &self.io {
            TunIo::Direct => self.device.try_send(buf),
            #[cfg(feature = "io-uring")]
            TunIo::IoUring(t) => t.try_send(buf),
        }
    }

    /// Extra bytes a [`Tun::recv_buf`] buffer needs on top of [`TunDevice::mtu`].
    ///
    /// When the device negotiated `IFF_VNET_HDR` the kernel prepends a
    /// `virtio_net_hdr` to every read, so a buffer sized to the MTU alone
    /// cannot hold a full-size packet. The kernel truncates in that case
    /// and reports only the bytes it wrote — no flag the caller inspects
    /// says the tail was lost — so the shortfall is silent. Callers must
    /// size their buffer `mtu() + vnet_headroom()`.
    ///
    /// Zero unless offload is in use, and zero for the `IoUring` backend,
    /// which reads with its own pooled buffers.
    pub fn vnet_headroom(&self) -> usize {
        match &self.io {
            TunIo::Direct => self.device.vnet_headroom(),
            #[cfg(feature = "io-uring")]
            TunIo::IoUring(_) => 0,
        }
    }
}

#[cfg(all(test, linux))]
mod tests {
    use super::*;

    fn config(offload: bool) -> TunConfig {
        TunConfig {
            offload,
            ..Default::default()
        }
    }

    #[tokio::test]
    #[ignore = "Needs /dev/net/tun and CAP_NET_ADMIN"]
    async fn test_privileged_vnet_needs_offload() {
        let plain = Tun::direct(&config(false)).await.unwrap();
        assert!(plain.vnet().is_none());
        assert_eq!(plain.vnet_headroom(), 0);

        let offload = Tun::direct(&config(true)).await.unwrap();
        assert!(offload.vnet().is_some());
        assert_eq!(
            offload.vnet_headroom(),
            lightway_core::gso::VIRTIO_NET_HDR_LEN
        );
    }

    #[cfg(feature = "io-uring")]
    #[tokio::test]
    #[ignore = "Needs /dev/net/tun and CAP_NET_ADMIN"]
    async fn test_privileged_iouring_has_no_vnet() {
        let tun = Tun::iouring(&config(true), 8, Duration::ZERO)
            .await
            .unwrap();
        assert!(tun.vnet().is_none());
        assert_eq!(tun.vnet_headroom(), 0);
    }
}
