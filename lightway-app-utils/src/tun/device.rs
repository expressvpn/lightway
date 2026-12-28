//! The TUN device itself: how it is opened and its interface properties.

use anyhow::Result;
#[cfg(unix)]
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tun_rs::AsyncDevice;

use super::TunConfig;

/// Tun struct
pub struct TunDirect {
    pub(super) tun: Option<AsyncDevice>,
    pub(super) mtu: Arc<AtomicUsize>,
    #[cfg(unix)]
    fd: RawFd,
    #[cfg(unix)]
    close_fd_on_drop: bool,
    /// `IFF_VNET_HDR` enabled — sends must be prefixed with a 10-byte
    /// `virtio_net_hdr` (`size_of::<VirtioNetHdr>()`, the kernel's
    /// `TUNGETVNETHDRSZ` default), reads include it.
    #[cfg(target_os = "linux")]
    pub(super) vnet_hdr: bool,
}

impl TunDirect {
    /// Create a new `Tun` struct
    pub fn new(config: &TunConfig) -> Result<Self> {
        let tun_device = config.create_as_async()?;
        #[cfg(unix)]
        let fd = tun_device.as_raw_fd();
        #[cfg(desktop)]
        let mtu = tun_device.mtu()?;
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
        let vnet_hdr = {
            let negotiated = tun_device.tcp_gso();
            if config.offload && !negotiated {
                tracing::warn!(
                    "TUN offload requested but the kernel did not negotiate IFF_VNET_HDR; \
                     startup will fail; disable enable_tun_offload"
                );
            }
            negotiated
        };

        let tun = Some(tun_device);

        Ok(TunDirect {
            tun,
            mtu: Arc::new(AtomicUsize::new(mtu.into())),
            #[cfg(unix)]
            fd,
            #[cfg(unix)]
            close_fd_on_drop: config.close_fd_on_drop,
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
            self.tun.as_ref().unwrap().set_mtu(mtu)?;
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
            let tun = self.tun.as_ref().unwrap();
            tun.if_index()
        }
        #[cfg(mobile)]
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    /// Name of 'Tun' interface
    pub fn name(&self) -> std::io::Result<String> {
        #[cfg(desktop)]
        {
            let tun = self.tun.as_ref().unwrap();
            tun.name()
        }
        #[cfg(mobile)]
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

#[cfg(unix)]
impl AsRawFd for TunDirect {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

#[cfg(unix)]
impl IntoRawFd for TunDirect {
    fn into_raw_fd(mut self) -> RawFd {
        // Alters state to prevent drop from closing fd
        self.close_fd_on_drop = false;
        self.fd
    }
}

#[cfg(unix)]
impl Drop for TunDirect {
    fn drop(&mut self) {
        if !self.close_fd_on_drop {
            let tun = self.tun.take().unwrap();
            let _ = tun.into_raw_fd();
        }
    }
}
