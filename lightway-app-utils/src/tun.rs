//! TUN interface handling.

mod config;
mod device;
mod direct;
#[cfg(feature = "io-uring")]
mod iouring;
#[cfg(linux)]
mod vnet;
#[cfg(windows)]
mod windows;

#[cfg(desktop)]
use anyhow::Result;
use bytes::BytesMut;
use lightway_core::IOCallbackResult;

#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
#[cfg(feature = "io-uring")]
use std::time::Duration;

pub use config::TunConfig;
pub use device::TunDirect;
#[cfg(feature = "io-uring")]
pub use iouring::TunIoUring;

/// Tun enum interface to read/write packets
pub enum Tun {
    /// using direct read/write
    Direct(TunDirect),
    /// using io_uring read/write
    #[cfg(feature = "io-uring")]
    IoUring(TunIoUring),
}

impl Tun {
    /// Create new `Tun` instance with direct read/write
    #[cfg(desktop)]
    pub async fn direct(config: &TunConfig) -> Result<Self> {
        Ok(Self::Direct(TunDirect::new(config)?))
    }

    /// Create new `Tun` instance with direct read/write on a descriptor it
    /// closes on drop. See [`TunDirect::from_owned_fd`].
    #[cfg(unix)]
    pub fn from_owned_fd(fd: OwnedFd) -> std::io::Result<Self> {
        Ok(Self::Direct(TunDirect::from_owned_fd(fd)?))
    }

    /// Create new `Tun` instance with direct read/write on a descriptor
    /// somebody else closes. See [`TunDirect::from_borrowed_fd`].
    #[cfg(unix)]
    pub fn from_borrowed_fd(fd: BorrowedFd<'static>) -> std::io::Result<Self> {
        Ok(Self::Direct(TunDirect::from_borrowed_fd(fd)?))
    }

    /// Create new `Tun` instance with iouring read/write
    #[cfg(feature = "io-uring")]
    pub async fn iouring(
        config: &TunConfig,
        ring_size: usize,
        sqpoll_idle_time: Duration,
    ) -> Result<Self> {
        Ok(Self::IoUring(
            TunIoUring::new(config, ring_size, sqpoll_idle_time).await?,
        ))
    }

    /// Recv a packet from `Tun` into `buf`.
    ///
    /// On success, `buf` holds the packet bytes and `buf.len()` equals the
    /// returned size. The caller must size `buf` to at least the interface
    /// MTU before calling (e.g. via `resize(mtu, 0)`).
    ///
    /// The [`Tun::Direct`] backend fills `buf` in place. The `IoUring` backend
    /// swaps `buf` for a buffer from its internal pool, so the underlying
    /// allocation may differ between calls.
    ///
    /// If the device negotiated `IFF_VNET_HDR`, the [`Tun::Direct`] backend
    /// strips the `virtio_net_hdr` the kernel prepends, so `buf` always holds
    /// a bare IP packet regardless of framing. Size the buffer
    /// [`Tun::mtu`] + [`Tun::vnet_headroom`].
    pub async fn recv_buf(&self, buf: &mut BytesMut) -> IOCallbackResult<usize> {
        match self {
            Tun::Direct(t) => t.recv_buf(buf).await,
            #[cfg(feature = "io-uring")]
            Tun::IoUring(t) => t.recv_buf(buf).await,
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
        match self {
            Tun::Direct(t) => t.recv_buf_many(pkts).await,
            #[cfg(feature = "io-uring")]
            Tun::IoUring(t) => t.recv_buf_many(pkts, max).await,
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
        match self {
            Tun::Direct(t) => t.recv_gso(buf).await,
            #[cfg(feature = "io-uring")]
            Tun::IoUring(_) => {
                IOCallbackResult::Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
            }
        }
    }

    /// Whether this Tun supports GSO reads/writes. Only the direct
    /// backend, opened with [`TunConfig::offload`], does.
    #[cfg(linux)]
    pub fn supports_gso(&self) -> bool {
        match self {
            Tun::Direct(t) => t.supports_gso(),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(_) => false,
        }
    }

    /// Send a packet to `Tun`
    pub fn try_send(&self, buf: BytesMut) -> IOCallbackResult<usize> {
        match self {
            Tun::Direct(t) => t.try_send(buf),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(t) => t.try_send(buf),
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
        match self {
            Tun::Direct(t) => t.try_send_gso(buf, hdr),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(_) => {
                IOCallbackResult::Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
            }
        }
    }

    /// MTU of `Tun` interface
    pub fn mtu(&self) -> usize {
        match self {
            Tun::Direct(t) => t.mtu(),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(t) => t.mtu(),
        }
    }

    /// Change the MTU of `Tun` interface
    pub fn set_mtu(&self, mtu: u16) -> std::io::Result<()> {
        match self {
            Tun::Direct(t) => t.set_mtu(mtu),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(t) => t.set_mtu(mtu),
        }
    }

    /// Extra bytes a [`Tun::recv_buf`] buffer needs on top of [`Tun::mtu`].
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
        match self {
            Tun::Direct(t) => t.vnet_headroom(),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(_) => 0,
        }
    }

    /// Interface index of 'Tun' interface
    pub fn if_index(&self) -> std::io::Result<u32> {
        match self {
            Tun::Direct(t) => t.if_index(),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(t) => t.if_index(),
        }
    }

    /// Name of 'Tun' interface
    pub fn name(&self) -> std::io::Result<String> {
        match self {
            Tun::Direct(t) => t.name(),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(t) => t.name(),
        }
    }
}

#[cfg(unix)]
impl AsRawFd for Tun {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Tun::Direct(t) => t.as_raw_fd(),
            #[cfg(feature = "io-uring")]
            Tun::IoUring(t) => t.as_raw_fd(),
        }
    }
}
