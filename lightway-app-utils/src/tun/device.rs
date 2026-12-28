//! The TUN device itself: who owns its descriptor and what all platforms share.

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

/// An open TUN device.
///
/// Everything that belongs to the interface rather than to a way of moving
/// packets lives here, once, whichever backend [`Tun`](super::Tun) uses.
/// Reads and writes go through [`Tun`](super::Tun), so they can't bypass
/// its backend.
///
/// On Windows, dropping it also removes the interface's addresses, see
/// `windows.rs`.
pub struct TunDevice {
    pub(super) tun: Device,
    pub(super) mtu: Arc<AtomicUsize>,
    /// `IFF_VNET_HDR` enabled — sends must be prefixed with a 10-byte
    /// `virtio_net_hdr` (`size_of::<VirtioNetHdr>()`, the kernel's
    /// `TUNGETVNETHDRSZ` default), reads include it.
    #[cfg(linux)]
    pub(super) vnet_hdr: bool,
}

impl TunDevice {
    /// See [`Tun::from_owned_fd`](super::Tun::from_owned_fd).
    #[cfg(unix)]
    pub(super) fn from_owned_fd(fd: OwnedFd) -> std::io::Result<Self> {
        // SAFETY: `OwnedFd` is open and exclusively ours. tun-rs takes
        // over closing it, including when setup fails.
        #[allow(unsafe_code)]
        let device = unsafe { AsyncDevice::from_fd(fd.into_raw_fd()) }?;
        Self::from_device(Device::Owned(device))
    }

    /// See [`Tun::from_borrowed_fd`](super::Tun::from_borrowed_fd).
    #[cfg(unix)]
    pub(super) fn from_borrowed_fd(fd: BorrowedFd<'static>) -> std::io::Result<Self> {
        // SAFETY: `BorrowedFd<'static>` stays open for as long as the
        // device can exist, and tun-rs does not close a borrowed descriptor.
        #[allow(unsafe_code)]
        let device = unsafe { BorrowedAsyncDevice::borrow_raw(fd.as_raw_fd()) }?;
        Self::from_device(Device::Borrowed(device))
    }

    pub(super) fn from_device(tun: Device) -> std::io::Result<Self> {
        let mtu = tun.interface_mtu()?;

        // Reflect the capability the device negotiated, not what was
        // requested. Recent tun-rs fails to build the device when the kernel
        // rejects `TUNSETOFFLOAD`, but older 2.8 releases only warn, and
        // `tcp_gso()` then reports false. The fd keeps `IFF_VNET_HDR` framing
        // in that case. Harmless because Tun::vnet() then returns None and
        // the startup check aborts before traffic moves.
        #[cfg(linux)]
        let vnet_hdr = tun.tcp_gso();

        Ok(TunDevice {
            tun,
            mtu: Arc::new(AtomicUsize::new(mtu.into())),
            #[cfg(linux)]
            vnet_hdr,
        })
    }

    /// MTU of Tun
    pub fn mtu(&self) -> usize {
        self.mtu.load(Ordering::Relaxed)
    }

    /// See [`Tun::vnet_headroom`](super::Tun::vnet_headroom).
    pub(super) fn vnet_headroom(&self) -> usize {
        cfg_select! {
            linux => if self.vnet_hdr { lightway_core::gso::VIRTIO_NET_HDR_LEN } else { 0 },
            _ => 0,
        }
    }
}

#[cfg(unix)]
impl AsRawFd for TunDevice {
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
        assert!(TunDevice::from_borrowed_fd(lend(&not_a_tun)).is_err());
        assert!(is_open(not_a_tun.as_raw_fd()));
    }

    #[tokio::test]
    async fn failed_adoption_is_an_error_and_closes_the_fd() {
        use std::{io::Read, os::unix::net::UnixStream};

        let (not_a_tun, mut peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        assert!(TunDevice::from_owned_fd(not_a_tun.into()).is_err());
        // End of file on the peer shows our end was closed, without
        // trusting an fd number another test may have reused.
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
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
            let first = TunDevice::from_borrowed_fd(lend(&platform)).unwrap();

            // The same descriptor can't be polled twice at once. Failing to
            // borrow it again must not close it under the first device.
            assert!(TunDevice::from_borrowed_fd(lend(&platform)).is_err());
            assert!(is_open(platform.as_raw_fd()));

            // The next connection reuses the platform's descriptor.
            drop(first);
            assert!(is_open(platform.as_raw_fd()));
            TunDevice::from_borrowed_fd(lend(&platform)).unwrap();
        }

        #[tokio::test]
        #[ignore = "Needs /dev/net/tun and CAP_NET_ADMIN"]
        async fn test_privileged_owned_fd_is_closed_with_the_device() {
            let device = TunDevice::from_owned_fd(open_tun().into()).unwrap();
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
