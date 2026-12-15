use bytes::BytesMut;
use delegate::delegate;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, Weak},
};
use tracing::{trace, warn};

use crate::{
    connection_manager::{ConnectionManager, ConnectionManagerError},
    metrics,
};
use lightway_app_utils::{ConnectionTicker, ConnectionTickerState, EventStreamCallback, Tickable};
use lightway_core::{
    ConnectionActivity, ConnectionError, ConnectionResult, ExpresslaneState,
    OutsideIOSendCallbackArg, OutsidePacket, PacketDecoderType, PacketEncoderType, ProtocolVersion,
    ServerTransportBuilder, SessionId, State, TickType, TransportCaps, Version,
};

pub struct ConnectionState {
    // Handler for tick callbacks.
    ticker: ConnectionTicker,
    // The local IP which the client has connected to
    pub local_addr: SocketAddr,
    // Addr of connected client
    pub peer_addr: SocketAddr,
    // The backend IP (from IP pool) associated with this connection
    pub internal_ip: Option<Ipv4Addr>,
    // The connection
    pub(crate) conn: std::cell::OnceCell<Weak<Connection>>,
}

#[cfg(test)]
impl ConnectionState {
    /// A state with `addr` as both local and peer address, and no connection.
    pub(crate) fn for_test(addr: SocketAddr) -> Self {
        Self {
            ticker: ConnectionTicker::new().0,
            local_addr: addr,
            peer_addr: addr,
            internal_ip: None,
            conn: Default::default(),
        }
    }
}

impl ConnectionTickerState for ConnectionState {
    fn connection_ticker(&self) -> &ConnectionTicker {
        &self.ticker
    }
}

pub(crate) struct Connection {
    manager: Arc<ConnectionManager>,
    lw_conn: Mutex<lightway_core::Connection<ConnectionState>>,
    pub(crate) connection_started: std::time::Instant,
}

impl Tickable for Connection {
    fn tick(&self, t: TickType) -> ConnectionResult<()> {
        Connection::tick(self, t)
    }
}

impl Connection {
    pub fn new(
        manager: Arc<ConnectionManager>,
        protocol_version: Version,
        local_addr: SocketAddr,
        outside_io: OutsideIOSendCallbackArg,
        transport: ServerTransportBuilder<'_>,
        inside_io_codec: Option<(PacketEncoderType, PacketDecoderType)>,
        event_cb: EventStreamCallback,
    ) -> Result<Arc<Self>, ConnectionManagerError> {
        tracing::debug!(?local_addr, "New connection");
        let connection_started = std::time::Instant::now();

        let (ticker, ticker_task) = ConnectionTicker::new();
        let state = ConnectionState {
            ticker,
            local_addr,
            peer_addr: outside_io.peer_addr(),
            internal_ip: None,
            conn: std::cell::OnceCell::new(),
        };

        let lw_conn = Mutex::new(
            manager
                .ctx
                .start_accept(protocol_version, outside_io)?
                .with_inside_pkt_codec(inside_io_codec)
                .with_event_cb(Box::new(event_cb))
                .accept(state, transport)?,
        );

        let conn = Arc::new(Self {
            manager,
            lw_conn,
            connection_started,
        });

        conn.lw_conn
            .lock()
            .unwrap()
            .app_state_mut()
            .conn
            .set(Arc::downgrade(&conn))
            .unwrap();

        ticker_task.spawn(Arc::downgrade(&conn));
        metrics::connection_created(&protocol_version);

        Ok(conn)
    }

    delegate! {
        to self.lw_conn.lock().unwrap() {
            pub fn tls_protocol_version(&self) -> ProtocolVersion;
            pub fn tunnel_protocol_version(&self) -> Version;
            pub fn transport_caps(&self) -> TransportCaps;
            pub fn is_fatal(&self, err: &ConnectionError) -> bool;
            pub fn session_id(&self) -> SessionId;
            pub fn mark_offload_activity(&self, rx: bool, tx: bool);
            pub fn peer_addr(&self) -> SocketAddr;
            pub fn set_peer_addr(&self, addr: SocketAddr) -> SocketAddr;
            pub fn rotate_expresslane_key_now(&self) -> ConnectionResult<bool>;
            pub fn current_cipher(&self) -> Option<String>;
            pub fn current_curve(&self) -> Option<String>;
            pub fn state(&self) -> State;
            pub fn activity(&self) -> ConnectionActivity;
            pub fn expresslane_state(&self) -> ExpresslaneState;
            pub fn tick(&self, t: TickType) -> ConnectionResult<()>;
            pub fn authentication_expired(&self) -> ConnectionResult<bool>;

            pub fn outside_data_received(&self, buf: OutsidePacket) -> ConnectionResult<usize>;
            pub fn inside_data_received(&self, pkt: &mut BytesMut) -> ConnectionResult<()>;
            #[cfg(target_os = "linux")]
            pub fn inside_data_received_gso(&self, pkt: &mut BytesMut, hdr: &lightway_core::gso::VirtioNetHdr) -> ConnectionResult<()>;
        }
    }

    /// Handle an outside data error. On a fatal error will disconnect
    /// and return [`std::ops::ControlFlow::Break`], the caller should
    /// stop processing further traffic for this connection (closing
    /// the underlying stream if needed). Otherwise returns
    /// [`std::ops::ControlFlow::Continue`] and the caller continue to
    /// process future data.
    pub fn handle_outside_data_error(&self, err: &ConnectionError) -> std::ops::ControlFlow<()> {
        let fatal = self.is_fatal(err);

        match err {
            ConnectionError::Goodbye => {
                metrics::connection_client_closed();
            }
            ConnectionError::Disconnected => {
                metrics::connection_data_after_disconnect();
            }
            ConnectionError::Transport(_) => {
                metrics::connection_tls_error(fatal);
            }
            _ => {
                metrics::connection_unknown_error(fatal);
            }
        }

        if fatal {
            tracing::info!(session = ?self.session_id(), "Outside IO error, disconnecting");
            let _ = self.disconnect();
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    }

    pub fn begin_session_id_rotation(self: &Arc<Self>) {
        let mut conn = self.lw_conn.lock().unwrap();

        // A rotation is already in flight, nothing to be done this time.
        if conn.pending_session_id().is_some() {
            return;
        }

        let new_session = match conn.rotate_session_id() {
            Ok(s) => s,
            Err(err) => {
                warn!(?err, "Failed to start session id rotation");
                return;
            }
        };

        // Drop Connection mutex, before adding it in pending_session_ids
        drop(conn);

        self.manager.begin_session_id_rotation(self, new_session);
    }

    pub fn finalize_session_id_rotation(self: &Arc<Self>, old: SessionId, new: SessionId) {
        self.manager.finalize_session_id_rotation(self, old, new)
    }

    pub fn send_to_outside(
        self: &Arc<Self>,
        mut packet: BytesMut,
        is_encoded: bool,
    ) -> ConnectionResult<()> {
        let mut conn = self.lw_conn.lock().unwrap();

        conn.send_to_outside(&mut packet, is_encoded)
    }

    pub fn send_to_inside(self: &Arc<Self>, packet: BytesMut) -> ConnectionResult<()> {
        let mut conn = self.lw_conn.lock().unwrap();

        conn.send_to_inside(packet)
    }

    // Use this only during shutdown, after clearing all connections from
    // connection_manager
    pub fn lw_disconnect(self: Arc<Self>) -> ConnectionResult<()> {
        self.lw_conn.lock().unwrap().disconnect()
    }

    // This api should be idempotent since it can be called from multiple places
    // when there is failures
    pub fn disconnect(&self) -> ConnectionResult<()> {
        self.manager.remove_connection(self);
        self.lw_conn.lock().unwrap().disconnect()
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        trace!("Dropping Connection!");
        let conn = self.lw_conn.lock().unwrap();
        if conn.is_encoding_enabled() {
            metrics::connection_encoding_disabled();
        }
        metrics::connection_closed();
    }
}
