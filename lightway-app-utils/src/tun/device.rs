//! The TUN device itself: how it is opened and its interface properties.

#[cfg(desktop)]
use anyhow::Result;
#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd, IntoRawFd, OwnedFd, RawFd};
use std::{
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tun_rs::AsyncDevice;
#[cfg(unix)]
use tun_rs::BorrowedAsyncDevice;

#[cfg(desktop)]
use super::TunConfig;

/// Who closes the TUN descriptor.
///
/// `AsyncDevice` closes it on drop. `BorrowedAsyncDevice` only stops
/// polling it and leaves it open for whoever lent it.
pub(super) enum Device {
    Owned(AsyncDevice),
    #[cfg(unix)]
    Borrowed(BorrowedAsyncDevice<'static>),
}

impl Deref for Device {
    type Target = AsyncDevice;

    fn deref(&self) -> &AsyncDevice {
        match self {
            Device::Owned(device) => device,
            #[cfg(unix)]
            Device::Borrowed(device) => device,
        }
    }
}

/// Tun struct
pub struct TunDirect {
    pub(super) tun: Device,
    pub(super) mtu: Arc<AtomicUsize>,
    /// `IFF_VNET_HDR` enabled — sends must be prefixed with a 10-byte
    /// `virtio_net_hdr` (`size_of::<VirtioNetHdr>()`, the kernel's
    /// `TUNGETVNETHDRSZ` default), reads include it.
    #[cfg(target_os = "linux")]
    pub(super) vnet_hdr: bool,
}

impl TunDirect {
    /// Create a new TUN interface from `config`
    #[cfg(desktop)]
    pub fn new(config: &TunConfig) -> Result<Self> {
        let device = Self::from_device(Device::Owned(config.create_as_async()?))?;

        #[cfg(linux)]
        if config.offload && !device.vnet_hdr {
            tracing::warn!(
                "TUN offload requested but the kernel did not negotiate IFF_VNET_HDR; \
                 startup will fail; disable enable_tun_offload"
            );
        }

        Ok(device)
    }

    /// Use an existing TUN descriptor and close it on drop.
    ///
    /// `fd` must be a TUN device, opened on Linux with `IFF_NO_PI` and
    /// without `IFF_VNET_HDR`. It is also closed if this returns an error.
    #[cfg(unix)]
    pub fn from_owned_fd(fd: OwnedFd) -> std::io::Result<Self> {
        // SAFETY: `OwnedFd` is open and exclusively ours. tun-rs takes
        // over closing it, including when setup fails.
        #[allow(unsafe_code)]
        let device = unsafe { AsyncDevice::from_fd(fd.into_raw_fd()) }?;
        Self::from_device(Device::Owned(device))
    }

    /// Use an existing TUN descriptor that somebody else closes, such as
    /// the one a mobile VPN service hands over.
    ///
    /// `fd` must be a TUN device, opened on Linux with `IFF_NO_PI` and
    /// without `IFF_VNET_HDR`. It stays open on drop, and also if this
    /// returns an error. It is switched to non-blocking mode and left so.
    #[cfg(unix)]
    pub fn from_borrowed_fd(fd: BorrowedFd<'static>) -> std::io::Result<Self> {
        // SAFETY: `BorrowedFd<'static>` stays open for as long as the
        // device can exist, and tun-rs does not close a borrowed descriptor.
        #[allow(unsafe_code)]
        let device = unsafe { BorrowedAsyncDevice::borrow_raw(fd.as_raw_fd()) }?;
        Self::from_device(Device::Borrowed(device))
    }

    fn from_device(tun: Device) -> std::io::Result<Self> {
        #[cfg(desktop)]
        let mtu = tun.mtu()?;
        // This currently is not supported for Android and IOS
        #[cfg(mobile)]
        let mtu: u16 = 1350;

        // Reflect the capability the device negotiated, not what was
        // requested: `build_async` succeeds even when the kernel rejects
        // `TUNSETOFFLOAD` (tun-rs only warns), and `tcp_gso()` then reports
        // false. Note this tracks TSO/USO capability, not IFF_VNET_HDR
        // framing: tun-rs runs TUNSETIFF first and leaves the flag set on a
        // later TUNSETOFFLOAD failure, so the fd keeps vnet framing while
        // this flag says false. Harmless because supports_gso() returns this
        // flag and the as_gso() startup check aborts before traffic moves.
        #[cfg(target_os = "linux")]
        let vnet_hdr = tun.tcp_gso();

        Ok(TunDirect {
            tun,
            mtu: Arc::new(AtomicUsize::new(mtu.into())),
            #[cfg(target_os = "linux")]
            vnet_hdr,
        })
    }

    /// MTU of Tun
    pub fn mtu(&self) -> usize {
        self.mtu.load(Ordering::Relaxed)
    }

    /// Change the MTU of the Tun interface. Receive buffers are sized
    /// from [`Self::mtu`] on each refill, so they follow the new value.
    pub fn set_mtu(&self, mtu: u16) -> std::io::Result<()> {
        #[cfg(desktop)]
        {
            self.tun.set_mtu(mtu)?;
            self.mtu.store(mtu.into(), Ordering::Relaxed);
            Ok(())
        }
        // The platform owns the device on mobile
        #[cfg(mobile)]
        {
            let _ = mtu;
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        }
    }

    /// See [`Tun::vnet_headroom`].
    pub fn vnet_headroom(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            if self.vnet_hdr {
                return lightway_core::gso::VIRTIO_NET_HDR_LEN;
            }
        }
        0
    }

    /// Interface index of Tun
    pub fn if_index(&self) -> std::io::Result<u32> {
        #[cfg(desktop)]
        {
            self.tun.if_index()
        }
        #[cfg(mobile)]
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    /// Name of 'Tun' interface
    pub fn name(&self) -> std::io::Result<String> {
        #[cfg(desktop)]
        {
            self.tun.name()
        }
        #[cfg(mobile)]
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

#[cfg(unix)]
impl AsRawFd for TunDirect {
    fn as_raw_fd(&self) -> RawFd {
        self.tun.as_raw_fd()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[allow(unsafe_code)]
    fn is_open(fd: RawFd) -> bool {
        // SAFETY: F_GETFD only reads the descriptor's flags and is
        // harmless on a closed descriptor.
        unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
    }

    /// Lend out `fd` the way a mobile platform does.
    #[allow(unsafe_code)]
    fn lend(fd: &impl AsRawFd) -> BorrowedFd<'static> {
        // SAFETY: every test keeps `fd` alive until its device is dropped.
        unsafe { BorrowedFd::borrow_raw(fd.as_raw_fd()) }
    }

    #[tokio::test]
    async fn failed_borrow_is_an_error_and_leaves_the_fd_open() {
        let (not_a_tun, _peer) = UnixDatagram::pair().unwrap();
        assert!(TunDirect::from_borrowed_fd(lend(&not_a_tun)).is_err());
        assert!(is_open(not_a_tun.as_raw_fd()));
    }

    #[cfg(linux)]
    mod real_tun {
        use super::*;
        use std::{fs::File, path::Path};

        /// Open a TUN the way the platform does before lending it to us.
        fn open_tun() -> File {
            let tun = tun_rs::DeviceBuilder::new().build_sync().unwrap();
            // SAFETY: `into_raw_fd` just gave up ownership of the descriptor.
            #[allow(unsafe_code)]
            unsafe {
                std::os::fd::FromRawFd::from_raw_fd(tun.into_raw_fd())
            }
        }

        #[tokio::test]
        #[ignore = "Needs /dev/net/tun and CAP_NET_ADMIN"]
        async fn test_privileged_borrowed_fd_outlives_the_device() {
            let platform = open_tun();
            let first = TunDirect::from_borrowed_fd(lend(&platform)).unwrap();

            // The same descriptor can't be polled twice at once. Failing to
            // borrow it again must not close it under the first device.
            assert!(TunDirect::from_borrowed_fd(lend(&platform)).is_err());
            assert!(is_open(platform.as_raw_fd()));

            // The next connection reuses the platform's descriptor.
            drop(first);
            assert!(is_open(platform.as_raw_fd()));
            TunDirect::from_borrowed_fd(lend(&platform)).unwrap();
        }

        #[tokio::test]
        #[ignore = "Needs /dev/net/tun and CAP_NET_ADMIN"]
        async fn test_privileged_owned_fd_is_closed_with_the_device() {
            let device = TunDirect::from_owned_fd(open_tun().into()).unwrap();
            // The kernel removes the interface with its last descriptor.
            // Look for its index, because another test may already have
            // reused the fd number or the interface name.
            let path = Path::new("/sys/class/net")
                .join(device.name().unwrap())
                .join("ifindex");
            let index = std::fs::read_to_string(&path).unwrap();
            drop(device);
            assert_ne!(std::fs::read_to_string(&path).ok(), Some(index));
        }
    }
}
