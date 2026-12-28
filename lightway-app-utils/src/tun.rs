//! TUN interface handling.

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
    /// closes on drop. See [`TunDevice::from_owned_fd`].
    #[cfg(unix)]
    pub fn from_owned_fd(fd: OwnedFd) -> std::io::Result<Self> {
        Ok(Self::with_direct_io(TunDevice::from_owned_fd(fd)?))
    }

    /// Create new `Tun` instance with direct read/write on a descriptor
    /// somebody else closes. See [`TunDevice::from_borrowed_fd`].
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

    /// Recv a GSO frame from `Tun` into `buf`, stripping and decoding the
    /// leading `virtio_net_hdr`.
    ///
    /// On success `buf` holds the IP payload (header already advanced past)
    /// and the returned tuple is `(buf.len(), hdr)`. Short reads and headers
    /// that fail to decode are reported as [`IOCallbackResult::WouldBlock`] so
    /// the caller's recv loop retries instead of treating them as hard errors.
    #[cfg(target_os = "linux")]
    pub async fn recv_gso(
        &self,
        buf: &mut BytesMut,
    ) -> IOCallbackResult<(usize, lightway_core::VirtioNetHdr)> {
        match &self.io {
            TunIo::Direct => self.device.recv_gso(buf).await,
            #[cfg(feature = "io-uring")]
            TunIo::IoUring(_) => {
                IOCallbackResult::Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
            }
        }
    }

    /// Whether this Tun supports GSO reads/writes. Only the direct
    /// backend, opened with [`TunConfig::offload`], does.
    #[cfg(linux)]
    pub fn supports_gso(&self) -> bool {
        match &self.io {
            TunIo::Direct => self.device.supports_gso(),
            #[cfg(feature = "io-uring")]
            TunIo::IoUring(_) => false,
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

    /// Send a packet with an explicit virtio header (e.g. a TSO
    /// superpacket assembled by userspace GRO). Requires the device to
    /// have been opened with offload ([`TunConfig::offload`]). Only the
    /// direct backend supports this; the `IoUring` backend reports
    /// [`std::io::ErrorKind::Unsupported`].
    #[cfg(target_os = "linux")]
    pub fn try_send_gso(
        &self,
        buf: BytesMut,
        hdr: &lightway_core::VirtioNetHdr,
    ) -> IOCallbackResult<usize> {
        match &self.io {
            TunIo::Direct => self.device.try_send_gso(buf, hdr),
            #[cfg(feature = "io-uring")]
            TunIo::IoUring(_) => {
                IOCallbackResult::Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
            }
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
