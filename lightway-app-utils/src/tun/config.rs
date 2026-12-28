//! TUN interface configuration.

#[cfg(windows)]
use anyhow::Result;
use educe::Educe;
#[cfg(unix)]
use std::os::fd::{FromRawFd, RawFd};
use std::{
    fmt::Debug,
    net::{IpAddr, Ipv4Addr},
};
use tun_rs::AsyncDevice;
#[cfg(desktop)]
use tun_rs::DeviceBuilder;

#[cfg(windows)]
use super::windows::disable_ipv4_dad;

/// Configuration options for creating a interface
///
/// This struct provides a builder-like interface for configuring TUN interfaces
/// with various network settings including address assignment, routing, and MTU.
#[derive(Clone, Educe)]
#[educe(Default)]
pub struct TunConfig {
    /// Optional name for the TUN interface (e.g., "utun3" on macOS)
    pub tun_name: Option<String>,
    /// IP address to assign to the TUN interface (IPv4 or IPv6)
    pub address: Option<IpAddr>,
    /// Destination/gateway address for the TUN interface
    pub destination: Option<Ipv4Addr>,
    /// Network mask for the assigned address (defaults to host route if not specified)
    pub prefix: Option<u8>,
    /// Maximum transmission unit size in bytes
    pub mtu: Option<u16>,
    /// Whether the interface should be brought up after creation
    pub enabled: bool,
    /// File Descriptor of the Tunnel. If this is set, it will not create a TUN device from scratch.
    #[cfg(unix)]
    pub fd: Option<RawFd>,
    /// Whether to close the file descriptor when the TUN device is dropped
    #[cfg(unix)]
    #[educe(Default = true)]
    pub close_fd_on_drop: bool,
    /// Enable TUN offload (`IFF_VNET_HDR`) so reads/writes carry a
    /// `virtio_net_hdr` and the kernel performs GRO/GSO across the
    /// device. Required for the GSO inside-IO path.
    #[cfg(target_os = "linux")]
    pub offload: bool,
    /// Transmit queue length (txqueuelen) for the TUN interface.
    #[cfg(target_os = "linux")]
    pub tx_queue_len: Option<u32>,
    #[cfg(windows)]
    /// Optional wintun file path for Windows TUN interfaces
    pub wintun_file: Option<String>,
    #[cfg(windows)]
    /// Wintun ring buffer capacity in bytes. Larger values improve throughput.
    /// Must be a power of two between 128KiB and 64MiB.
    pub ring_capacity: Option<u32>,
    #[cfg(windows)]
    /// Optional fixed GUID for the Wintun adapter. Using a stable GUID ensures
    /// that adapter creation retries reuse the same device node rather than
    /// leaking duplicates.
    pub device_guid: Option<u128>,
}

impl Debug for TunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("TunConfig");
        s.field("enabled", &self.enabled);

        if let Some(tun_name) = self.tun_name.as_ref() {
            s.field("prefix", tun_name);
        }
        if let Some(address) = self.address.as_ref() {
            s.field("address", address);
        }
        if let Some(destination) = self.destination.as_ref() {
            s.field("destination", destination);
        }
        if let Some(prefix) = self.prefix.as_ref() {
            s.field("prefix", prefix);
        }
        if let Some(mtu) = self.mtu.as_ref() {
            s.field("mtu", mtu);
        }
        #[cfg(unix)]
        if let Some(fd) = self.fd.as_ref() {
            s.field("fd", fd);
        }
        #[cfg(unix)]
        s.field("close_fd_on_drop", &self.close_fd_on_drop);
        #[cfg(linux)]
        if let Some(txqueuelen) = self.tx_queue_len.as_ref() {
            s.field("txqueuelen", txqueuelen);
        }

        s.finish()
    }
}

impl TunConfig {
    /// Set the tun name.
    pub fn tun_name(&mut self, tun_name: String) -> &mut Self {
        #[cfg(macos)]
        assert!(
            tun_name.starts_with("utun"),
            "On macOS, the tun name must be the form `utunx` where `x` is a number, such as `utun3`"
        );
        self.tun_name = Some(tun_name);
        self
    }

    /// Set the gateway address.
    pub fn address(&mut self, value: IpAddr) -> &mut Self {
        self.address = Some(value);
        self
    }

    /// Set the destination address.
    pub fn destination(&mut self, value: Ipv4Addr) -> &mut Self {
        self.destination = Some(value);
        self
    }

    /// Set the netmask for address
    pub fn prefix(&mut self, prefix: u8) -> &mut Self {
        self.prefix = Some(prefix);
        self
    }

    /// Set the MTU.
    pub fn mtu(&mut self, value: u16) -> &mut Self {
        self.mtu = Some(value);
        self
    }

    /// Set the transmit queue length (txqueuelen) of the interface (Linux only).
    #[cfg(target_os = "linux")]
    pub fn tx_queue_len(&mut self, value: u32) -> &mut Self {
        self.tx_queue_len = Some(value);
        self
    }

    /// Set the interface to be enabled once created.
    pub fn up(&mut self) -> &mut Self {
        self.enabled = true;
        self
    }

    /// Set the file descriptor. If this is set, it will not create a TUN device from scratch.
    #[cfg(unix)]
    pub fn raw_fd(&mut self, fd: RawFd) -> &mut Self {
        self.fd = Some(fd);
        self
    }

    /// Set whether to close the received raw file descriptor on drop or not.
    /// The default behaviour is to close the received or tun generated file descriptor.
    /// Note: If this is set to true, it is up to the caller to ensure the
    /// file descriptor (obtainable via [`AsRawFd::as_raw_fd`]) is properly closed.
    #[cfg(unix)]
    pub fn close_fd_on_drop(&mut self, value: bool) -> &mut Self {
        self.close_fd_on_drop = value;
        self
    }

    /// Set the wintun file path (Windows only).
    #[cfg(windows)]
    pub fn wintun_file<T: Into<String>>(&mut self, wintun_file: T) -> &mut Self {
        self.wintun_file = Some(wintun_file.into());
        self
    }

    /// Set the wintun ring buffer capacity in bytes (Windows only).
    /// Must be a power of two between 128KiB and 64MiB.
    #[cfg(windows)]
    pub fn ring_capacity(&mut self, capacity: u32) -> Result<&mut Self> {
        const MIN: u32 = 128 * 1024;
        const MAX: u32 = 64 * 1024 * 1024;
        anyhow::ensure!(
            capacity.is_power_of_two() && (MIN..=MAX).contains(&capacity),
            "ring capacity must be a power of two between 128KiB and 64MiB, got {capacity}"
        );
        self.ring_capacity = Some(capacity);
        Ok(self)
    }

    /// Set a fixed GUID for the Wintun adapter (Windows only).
    #[cfg(windows)]
    pub fn device_guid(&mut self, guid: u128) -> &mut Self {
        self.device_guid = Some(guid);
        self
    }

    /// Creates an async device based on TunConfig
    pub fn create_as_async(&self) -> std::io::Result<AsyncDevice> {
        // If a fd was provided (e.g. Apple Network Extension), wrap it directly
        // instead of creating a new TUN device, which would require elevated privileges.
        #[cfg(unix)]
        match self.fd {
            Some(fd) => {
                // SAFETY: The caller must ensure `fd` is a valid TUN device file descriptor
                // and transfer exclusive ownership to this function. The AsyncDevice will
                // properly close the fd when dropped (unless close_fd_on_drop is false).
                #[allow(unsafe_code)]
                return Ok(unsafe { tun_rs::AsyncDevice::from_raw_fd(fd) });
            }
            #[cfg(mobile)]
            None => return Err(std::io::Error::other("Unable to create device without fd")),
            #[cfg(not(mobile))]
            None => {}
        };

        #[cfg(desktop)]
        {
            let mut builder = DeviceBuilder::new();
            if let Some(name) = self.tun_name.as_ref() {
                builder = builder.name(name);
            }
            #[cfg(windows)]
            {
                if let Some(wintun_file) = self.wintun_file.as_ref() {
                    builder = builder.wintun_file(wintun_file.clone());
                }
                if let Some(ring_capacity) = self.ring_capacity {
                    builder = builder.with(|opt| {
                        opt.ring_capacity(ring_capacity);
                    });
                }
            }
            #[cfg(windows)]
            if let Some(guid) = self.device_guid {
                builder = builder.device_guid(guid);
            }
            #[cfg(macos)]
            {
                builder = builder.associate_route(false);
            }
            #[cfg(target_os = "linux")]
            if self.offload {
                builder = builder.offload(true);
            }
            #[cfg(target_os = "linux")]
            if let Some(tx_queue_len) = self.tx_queue_len {
                builder = builder.tx_queue_len(tx_queue_len);
            }
            let device = builder.build_async()?;

            if let Some(mtu) = self.mtu {
                device.set_mtu(mtu)?;
            }

            device.enabled(self.enabled)?;

            if let Some(address) = self.address {
                match address {
                    IpAddr::V4(ipv4_addr) => {
                        let netmask = self
                            .prefix
                            .map(|x| x.min(Ipv4Addr::BITS as u8))
                            .unwrap_or(Ipv4Addr::BITS as u8);
                        // Windows if destination provided create a default route with
                        // high priority
                        if cfg!(windows) {
                            // remove address before adding it to prevent error
                            // when address is already present
                            let _ = device.remove_address(address);
                            #[cfg(windows)]
                            if let Err(error) = device.if_index().and_then(disable_ipv4_dad) {
                                tracing::warn!(
                                    ?error,
                                    "Failed to disable IPv4 duplicate address detection"
                                );
                            }
                            device.add_address_v4(ipv4_addr, netmask)?;
                        } else {
                            device.set_network_address(ipv4_addr, netmask, self.destination)?;
                        }
                    }
                    IpAddr::V6(ipv6_addr) => {
                        use std::net::Ipv6Addr;

                        let netmask = self
                            .prefix
                            .map(|x| x.min(Ipv6Addr::BITS as u8))
                            .unwrap_or(Ipv6Addr::BITS as u8);
                        device.add_address_v6(ipv6_addr, netmask)?;
                    }
                }
            }
            Ok(device)
        }
    }
}
