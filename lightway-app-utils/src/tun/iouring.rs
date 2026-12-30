//! Packet reads and writes made through io_uring.

use anyhow::Result;
use bytes::BytesMut;
use lightway_core::IOCallbackResult;
use std::{sync::Arc, time::Duration};

use super::TunDevice;
use crate::IOUring;

/// Moves the packets of a [`TunDevice`] through io_uring
pub(super) struct TunIoUring {
    tun_io_uring: IOUring<TunDevice>,
}

impl TunIoUring {
    /// Create `TunIoUring` struct
    pub(super) async fn new(
        tun: Arc<TunDevice>,
        ring_size: usize,
        sqpoll_idle_time: Duration,
    ) -> Result<Self> {
        let mtu = tun.mtu.clone();
        let tun_io_uring = IOUring::new(tun, ring_size, ring_size, mtu, sqpoll_idle_time).await?;

        Ok(TunIoUring { tun_io_uring })
    }

    /// Recv from Tun
    pub(super) async fn recv_buf(&self, buf: &mut BytesMut) -> IOCallbackResult<usize> {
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
    pub(super) async fn recv_buf_many(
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
    pub(super) fn try_send(&self, buf: BytesMut) -> IOCallbackResult<usize> {
        self.tun_io_uring.try_send(buf)
    }
}
