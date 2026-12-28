//! Android, iOS and tvOS, where the platform owns the interface and only
//! lends us its descriptor.

use std::io::{Error, ErrorKind, Result};

use super::device::{Device, TunDevice};

impl Device {
    /// The platform sets the MTU and tun-rs can't query it here.
    pub(super) fn interface_mtu(&self) -> Result<u16> {
        Ok(1350)
    }
}

impl TunDevice {
    /// Not supported, as the platform owns the interface
    pub fn set_mtu(&self, _mtu: u16) -> Result<()> {
        Err(Error::from(ErrorKind::Unsupported))
    }

    /// Not supported, as the platform owns the interface
    pub fn if_index(&self) -> Result<u32> {
        Err(Error::from(ErrorKind::Unsupported))
    }

    /// Not supported, as the platform owns the interface
    pub fn name(&self) -> Result<String> {
        Err(Error::from(ErrorKind::Unsupported))
    }
}
