//! Windows-specific handling of the TUN device.

use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::IpHelper::{GetIpInterfaceEntry, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry},
    Networking::WinSock::AF_INET,
};

use super::TunDirect;

/// Skip the duplicate IP check to avoid delaying traffic after connect.
/// The tunnel has no other devices that could claim the same IP.
#[allow(unsafe_code)]
pub(super) fn disable_ipv4_dad(if_index: u32) -> std::io::Result<()> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceIndex: if_index,
        ..Default::default()
    };

    // SAFETY: row is initialized and stays alive while Windows fills it in.
    let result = unsafe { GetIpInterfaceEntry(&mut row) };
    if result != NO_ERROR {
        return Err(std::io::Error::from_raw_os_error(result as i32));
    }

    if row.DadTransmits == 0 {
        return Ok(());
    }

    // Setting to 0 disables DAD, so Windows skips checking if the IP is already in use.
    row.DadTransmits = 0;
    // Windows rejects IPv4 updates unless this is zero.
    row.SitePrefixLength = 0;

    // SAFETY: we're passing back the same row Windows filled in above.
    let result = unsafe { SetIpInterfaceEntry(&mut row) };
    if result != NO_ERROR {
        return Err(std::io::Error::from_raw_os_error(result as i32));
    }

    Ok(())
}

impl Drop for TunDirect {
    fn drop(&mut self) {
        let tun = self.tun.as_ref().unwrap();
        for address in tun.addresses().unwrap() {
            let _ = tun.remove_address(address);
        }
    }
}
