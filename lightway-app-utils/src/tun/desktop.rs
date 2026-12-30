//! Desktop platforms, where the interface can be created, queried and changed.

use anyhow::Result;
use std::sync::atomic::Ordering;

use super::{
    TunConfig,
    device::{Device, TunDevice},
};

impl Device {
    pub(super) fn interface_mtu(&self) -> std::io::Result<u16> {
        self.mtu()
    }
}

impl TunDevice {
    /// Create a new TUN interface from `config`
    pub(super) fn new(config: &TunConfig) -> Result<Self> {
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

    /// Change the MTU of the Tun interface. Receive buffers are sized
    /// from [`Self::mtu`] on each refill, so they follow the new value.
    pub fn set_mtu(&self, mtu: u16) -> std::io::Result<()> {
        self.tun.set_mtu(mtu)?;
        self.mtu.store(mtu.into(), Ordering::Relaxed);
        Ok(())
    }

    /// Interface index of Tun
    pub fn if_index(&self) -> std::io::Result<u32> {
        self.tun.if_index()
    }

    /// Name of 'Tun' interface
    pub fn name(&self) -> std::io::Result<String> {
        self.tun.name()
    }
}
