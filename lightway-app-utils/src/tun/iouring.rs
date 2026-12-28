//! Packet reads and writes made through io_uring.

use anyhow::Result;
use bytes::BytesMut;
use lightway_core::IOCallbackResult;
use std::{
    os::fd::{AsRawFd, RawFd},
    sync::Arc,
    time::Duration,
};

use super::{TunConfig, TunDirect};
use crate::IOUring;

/// TunIoUring struct
pub struct TunIoUring {
    tun_io_uring: IOUring<TunDirect>,
}

impl TunIoUring {
    /// Create `TunIoUring` struct
    pub async fn new(
        config: &TunConfig,
        ring_size: usize,
        sqpoll_idle_time: Duration,
    ) -> Result<Self> {
        let tun = TunDirect::new(config)?;
        let mtu = tun.mtu.clone();
        let tun_io_uring =
            IOUring::new(Arc::new(tun), ring_size, ring_size, mtu, sqpoll_idle_time).await?;

        Ok(TunIoUring { tun_io_uring })
    }

    /// Recv from Tun
    pub async fn recv_buf(&self, buf: &mut BytesMut) -> IOCallbackResult<usize> {
        match self.tun_io_uring.recv().await {
            Ok(pkt) => {
                let len = pkt.len();
                *buf = pkt;
                IOCallbackResult::Ok(len)
            }
            Err(e) => IOCallbackResult::Err(std::io::Error::other(e)),
        }
    }

    /// Recv up to `max` packets from Tun via the io_uring rx queue.
    pub async fn recv_buf_many(
        &self,
        pkts: &mut Vec<BytesMut>,
        max: usize,
    ) -> IOCallbackResult<usize> {
        match self.tun_io_uring.recv_many(pkts, max).await {
            Ok(n) => IOCallbackResult::Ok(n),
            Err(e) => IOCallbackResult::Err(std::io::Error::other(e)),
        }
    }

    /// Try send to Tun
    pub fn try_send(&self, buf: BytesMut) -> IOCallbackResult<usize> {
        self.tun_io_uring.try_send(buf)
    }

    /// MTU of tun
    pub fn mtu(&self) -> usize {
        self.tun_io_uring.owned_fd().mtu()
    }

    /// Change the MTU of the Tun interface
    pub fn set_mtu(&self, mtu: u16) -> std::io::Result<()> {
        self.tun_io_uring.owned_fd().set_mtu(mtu)
    }

    /// Interface index of tun
    pub fn if_index(&self) -> std::io::Result<u32> {
        self.tun_io_uring.owned_fd().if_index()
    }

    /// Name of 'Tun' interface
    pub fn name(&self) -> std::io::Result<String> {
        self.tun_io_uring.owned_fd().name()
    }
}

impl AsRawFd for TunIoUring {
    fn as_raw_fd(&self) -> RawFd {
        self.tun_io_uring.owned_fd().as_raw_fd()
    }
}
