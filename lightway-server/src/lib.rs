pub mod config;
mod connection;
mod connection_manager;
mod io;
mod ip_manager;
pub mod metrics;
mod offload_events;
mod offload_stats;
mod statistics;

// re-export so server app does not need to depend on lightway-core
pub use crate::connection_manager::DEFAULT_CONNECTION_AGE_EXPIRATION_INTERVAL;
pub use crate::statistics::DEFAULT_STATISTICS_REPORTING_INTERVAL;
use bytesize::ByteSize;
pub use connection::Connection;
pub use connection_manager::{ConnectionManager, ConnectionManagerError, InsertError};
#[cfg(feature = "debug")]
pub use lightway_core::enable_tls_debug;
pub use lightway_core::{
    ConnectionType, DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL, Event, ExpresslaneCbType,
    ExpresslaneMetricsType, OffloadEvent, PluginFactoryError, PluginFactoryList, ServerAuth,
    ServerAuthHandle, ServerAuthResult, SessionId, Version,
};

/// Callback type for receiving per-connection events with session ID.
/// Implement this to handle events like session rotation and disconnection.
pub type ServerEventCbType = Arc<dyn Fn(SessionId, &Event) + Send + Sync>;

use anyhow::{Context, Result, anyhow};
use bytes::BytesMut;
use ipnet::Ipv4Net;
use lightway_app_utils::{PacketCodecFactoryType, TunConfig, connection_ticker_cb};
use lightway_core::{
    AuthMethod, BuilderPredicates, ConnectionError, ConnectionResult, IOCallbackResult,
    InsideIpConfig, MAX_IO_BATCH_SIZE, Secret, ServerContextBuilder, ipv4_update_destination,
};
use lightway_core::{TlsBackend, TlsServerFactory};
use pnet_packet::ipv4::Ipv4Packet;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};
use tracing::info;

pub use crate::connection::ConnectionState;
#[cfg(linux)]
pub use crate::io::inside::InsideIORecvGso;
pub use crate::io::inside::{InsideIO, InsideIORecv, InsideIORecvBatch};
pub use crate::io::outside::{OutsideIO, RecvMeta, Server};

use crate::io::outside::udp::send_queue::for_each_in_batch;
use crate::ip_manager::IpManager;

fn debug_fmt_plugin_list(
    list: &PluginFactoryList,
    f: &mut std::fmt::Formatter,
) -> Result<(), std::fmt::Error> {
    write!(f, "{} plugins", list.len())
}

fn debug_pkt_codec_fac(
    codec_fac: &Option<PacketCodecFactoryType>,
    f: &mut std::fmt::Formatter,
) -> Result<(), std::fmt::Error> {
    match codec_fac {
        Some(codec_fac) => write!(f, "{}", codec_fac.get_codec_name()),
        None => write!(f, "No Codec"),
    }
}

#[derive(Debug)]
pub struct AuthState<'a> {
    pub local_addr: &'a SocketAddr,
    pub peer_addr: &'a SocketAddr,
    pub internal_ip: &'a Option<Ipv4Addr>,
    pub tunnel_protocol_version: Option<Version>,
}

struct AuthAdapter<SA: for<'a> ServerAuth<AuthState<'a>>>(SA);

impl<SA: for<'a> ServerAuth<AuthState<'a>>> ServerAuth<connection::ConnectionState>
    for AuthAdapter<SA>
{
    fn authorize(
        &self,
        method: &AuthMethod,
        app_state: &mut connection::ConnectionState,
    ) -> ServerAuthResult {
        let tunnel_protocol_version = match method {
            AuthMethod::VersionedToken { version, .. } => Some(*version),
            _ => None,
        };
        let mut auth_state = AuthState {
            local_addr: &app_state.local_addr,
            peer_addr: &app_state.peer_addr,
            internal_ip: &app_state.internal_ip,
            tunnel_protocol_version,
        };
        let authorized = self.0.authorize(method, &mut auth_state);
        if matches!(authorized, ServerAuthResult::Denied) {
            metrics::connection_rejected_access_denied();
        }
        authorized
    }
}

/// Connection mode
///
/// Application can also attach server socket for library to use directly,
/// instead of library creating socket and binding.
/// If socket is sent from application, it must be already binded to proper address
pub enum ServerConnectionMode {
    Stream(Option<TcpListener>),
    Datagram(Option<UdpSocket>),
    /// A datagram transport supplied by the application, in place of the
    /// socket the server otherwise creates. Every socket option on
    /// `ServerConfig` goes unused, `enable_batch_send` included: the
    /// batched inside loop needs the UDP send queue that only the built-in
    /// socket provides.
    DatagramIo(Box<dyn OutsideIO>),
    /// A server supplied by the application. It builds the transport
    /// of each connection that it creates. The certificate, the key,
    /// `enable_pqc` and every socket option on `ServerConfig` go unused.
    Custom(Box<dyn Server>),
}

impl std::fmt::Debug for ServerConnectionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stream(_) => f.debug_tuple("Stream").finish(),
            Self::Datagram(_) => f.debug_tuple("Datagram").finish(),
            Self::DatagramIo(_) => f.debug_tuple("DatagramIo").finish(),
            Self::Custom(_) => f.debug_tuple("Custom").finish(),
        }
    }
}

#[derive(educe::Educe)]
#[educe(Debug)]
pub struct ServerConfig<SA: for<'a> ServerAuth<AuthState<'a>>> {
    /// Connection mode
    pub mode: ServerConnectionMode,

    /// Authentication manager
    #[educe(Debug(ignore))]
    pub auth: SA,

    /// Server certificate
    pub server_cert: PathBuf,

    /// Server key
    pub server_key: PathBuf,

    /// Tun device name to use
    #[educe(Debug(ignore))]
    pub tun_config: TunConfig,

    /// Alternate Inside IO to use
    /// When this is supplied, tun_config
    /// will not be used for creating tun interface
    #[educe(Debug(ignore))]
    pub inside_io: Option<Arc<dyn InsideIO>>,

    /// IP pool to assign clients
    pub ip_pool: Ipv4Net,

    /// The IP assigned to the Tun device. If this is within `ip_pool`
    /// then it will be reserved.
    pub tun_ip: Option<Ipv4Addr>,

    /// A map of connection IP to a subnet of `ip_pool` to use
    /// exclusively for that particular incoming IP.
    pub ip_map: HashMap<IpAddr, Ipv4Net>,

    /// Server IP to send in network_config message
    pub lightway_server_ip: Ipv4Addr,

    /// Client IP to send in network_config message
    pub lightway_client_ip: Ipv4Addr,

    /// DNS IP to send in network_config message
    pub lightway_dns_ip: Ipv4Addr,

    /// Boolean flag to select actual client ip assigned or above static ip
    /// in network_config message
    pub use_dynamic_client_ip: bool,

    /// Enable Expresslane for Udp connections
    pub enable_expresslane: bool,

    /// Interval between Expresslane key rotations
    pub expresslane_keys_rotation_interval: Duration,

    /// Callback for expresslane key updates
    #[educe(Debug(ignore))]
    pub expresslane_cb: Option<ExpresslaneCbType<ConnectionState>>,

    /// External metrics provider for expresslane packet stats,
    /// supplied when packet processing happens outside the lightway runtime.
    #[educe(Debug(ignore))]
    pub expresslane_metrics: Option<ExpresslaneMetricsType>,

    /// Optional callback to receive per-connection events with session ID.
    /// Called for every event (state changes, session rotation, etc.).
    #[educe(Debug(ignore))]
    pub event_cb: Option<ServerEventCbType>,

    /// Events from an offload engine that owns part of the data plane.
    /// Dropped by [`server`] into a consumer task; close the sender to stop it.
    #[educe(Debug(ignore))]
    pub offload_events: Option<tokio::sync::mpsc::Receiver<OffloadEvent>>,

    /// Enable Post Quantum Crypto
    pub enable_pqc: bool,

    /// TLS backend to use for connections
    pub tls_backend: TlsBackend,

    /// Enable TUN offload (GRO/GSO) for batch packet processing
    #[cfg(target_os = "linux")]
    pub enable_tun_offload: bool,

    #[cfg(feature = "io-uring")]
    /// Enable IO-uring interface for Tunnel
    pub enable_tun_iouring: bool,

    #[cfg(feature = "io-uring")]
    /// IO-uring submission queue count
    pub iouring_entry_count: usize,

    #[cfg(feature = "io-uring")]
    /// IO-uring sqpoll idle time.
    pub iouring_sqpoll_idle_time: Duration,

    /// The key update interval for DTLS/TLS 1.3 connections
    pub key_update_interval: Duration,

    /// How often to check for connections to expire aged connections
    pub connection_age_expiration_interval: Duration,

    /// Interval between session statistics reports
    pub statistics_reporting_interval: Duration,

    /// Inside plugins to use
    #[educe(Debug(method(debug_fmt_plugin_list)))]
    pub inside_plugins: PluginFactoryList,

    /// Outside plugins to use
    #[educe(Debug(method(debug_fmt_plugin_list)))]
    pub outside_plugins: PluginFactoryList,

    /// Inside packet codec to use
    #[educe(Debug(method(debug_pkt_codec_fac)))]
    pub inside_pkt_codec: Option<PacketCodecFactoryType>,

    /// Address to listen to
    pub bind_address: SocketAddr,

    /// Enable PROXY protocol support (TCP only)
    pub proxy_protocol: bool,

    /// UDP Buffer size for the server
    pub udp_buffer_size: ByteSize,

    /// Enable batch receive (`recvmsg_x` on macOS, `recvmmsg` on Linux)
    pub enable_batch_receive: bool,

    /// Batch inside-path receives and flush the resulting UDP datagrams
    /// with a single syscall where the platform supports it. UDP mode
    /// only — a TCP server falls back to the default inside loop.
    /// Default off.
    pub enable_batch_send: bool,

    /// Disable IP pool randomization
    /// Should be used for debugging only
    #[cfg(feature = "debug")]
    pub randomize_ippool: bool,
}

impl<SA: for<'a> ServerAuth<AuthState<'a>>> ServerConfig<SA> {
    pub fn try_from_auth_and_config(auth: SA, config: config::Config) -> Result<Self> {
        config.validate()?;

        let mut tun_config = lightway_app_utils::TunConfig::default();
        if let Some(tun_name) = config.tun_name {
            tun_config.tun_name(tun_name);
        }
        #[cfg(linux)]
        tun_config.tx_queue_len(config.tun_txqueuelen);
        tun_config.up();

        Ok(crate::ServerConfig {
            mode: match config.mode {
                lightway_app_utils::args::ConnectionType::Udp => {
                    crate::ServerConnectionMode::Datagram(None)
                }
                lightway_app_utils::args::ConnectionType::Tcp => {
                    crate::ServerConnectionMode::Stream(None)
                }
            },
            auth,
            server_cert: config.server_cert,
            server_key: config.server_key,
            tun_config,
            ip_pool: config.ip_pool,
            ip_map: config.ip_map.unwrap_or_default().try_into()?,
            inside_io: None,
            tun_ip: config.tun_ip,
            lightway_server_ip: config.lightway_server_ip,
            lightway_client_ip: config.lightway_client_ip,
            lightway_dns_ip: config.lightway_dns_ip,
            use_dynamic_client_ip: false,
            enable_expresslane: config.enable_expresslane,
            expresslane_keys_rotation_interval: config.expresslane_keys_rotation_interval.into(),
            expresslane_cb: None,
            expresslane_metrics: None,
            event_cb: None,
            offload_events: None,
            enable_pqc: config.enable_pqc,
            tls_backend: config.tls_backend.into(),
            #[cfg(target_os = "linux")]
            enable_tun_offload: config.enable_tun_offload,
            #[cfg(feature = "io-uring")]
            enable_tun_iouring: config.enable_tun_iouring,
            #[cfg(feature = "io-uring")]
            iouring_entry_count: config.iouring_entry_count,
            #[cfg(feature = "io-uring")]
            iouring_sqpoll_idle_time: config.iouring_sqpoll_idle_time.into(),
            key_update_interval: config.key_update_interval.into(),
            connection_age_expiration_interval: config.connection_age_expiration_interval.into(),
            statistics_reporting_interval: config.statistics_reporting_interval.into(),
            inside_plugins: Default::default(),
            outside_plugins: Default::default(),
            inside_pkt_codec: None,
            bind_address: config.bind_address,
            proxy_protocol: config.proxy_protocol,
            udp_buffer_size: config.udp_buffer_size,
            enable_batch_receive: config.enable_batch_receive,
            enable_batch_send: config.enable_batch_send,
            #[cfg(feature = "debug")]
            randomize_ippool: config.randomize_ippool,
        })
    }
}

pub(crate) fn handle_inside_io_error(conn: Arc<Connection>, result: ConnectionResult<()>) {
    match result {
        Ok(()) => {}
        Err(ConnectionError::InvalidState | ConnectionError::Disconnected) => {
            // Skip forwarding packet when offline
            metrics::tun_rejected_packet_invalid_state();
        }
        Err(ConnectionError::InvalidInsidePacket(_)) => {
            // Skip processing invalid packet
            metrics::tun_rejected_packet_invalid_inside_packet();
        }
        Err(err) => {
            let fatal = conn.is_fatal(&err);
            metrics::tun_rejected_packet_invalid_other(fatal);
            if fatal {
                tracing::info!(session = ?conn.session_id(), ?err, "Inside IO error, disconnecting");
                let _ = conn.disconnect();
            }
        }
    }
}

async fn inside_io_loop_default(
    inside_io: Arc<dyn InsideIO>,
    ip_manager: Arc<IpManager<Arc<Connection>>>,
    lightway_client_ip: Ipv4Addr,
) -> anyhow::Result<()> {
    // `mtu + vnet_headroom` so a read from a TUN opened with offload is
    // not truncated by the length of the virtio header the kernel
    // prepends. Zero extra unless offload is in use.
    let cap = inside_io.mtu() + inside_io.vnet_headroom();
    let mut buf = BytesMut::with_capacity(cap);
    loop {
        buf.clear();
        buf.resize(cap, 0);
        match inside_io.recv_buf(&mut buf).await {
            IOCallbackResult::Ok(_n) => {}
            IOCallbackResult::WouldBlock => continue,
            IOCallbackResult::Err(err) => {
                break Err(anyhow!(err).context("InsideIO recv buf error"));
            }
        };

        let packet = Ipv4Packet::new(buf.as_ref());
        let Some(packet) = packet else {
            eprintln!("Invalid inside packet size (less than Ipv4 header)!");
            continue;
        };
        let conn = ip_manager.find_connection(packet.get_destination());

        ipv4_update_destination(buf.as_mut(), lightway_client_ip);

        if let Some(conn) = conn {
            let result = conn.inside_data_received(&mut buf);
            handle_inside_io_error(conn, result);
        } else {
            metrics::tun_rejected_packet_no_connection();
        }
    }
}

/// Like [`inside_io_loop_default`], but pops packets in batches and
/// holds every resulting encrypted datagram in a send queue that is
/// flushed with one batched syscall per receive batch. Only runs for
/// UDP servers — stream transports have no batched send path.
///
/// `recv_buf_many` waits only when no packet is available, so batches
/// form under backlog without adding latency.
async fn inside_io_loop_batched(
    inside_io: Arc<dyn InsideIORecvBatch>,
    ip_manager: Arc<IpManager<Arc<Connection>>>,
    lightway_client_ip: Ipv4Addr,
) -> anyhow::Result<()> {
    let mut pkts: Vec<BytesMut> = Vec::with_capacity(MAX_IO_BATCH_SIZE);
    loop {
        pkts.clear();
        match inside_io.recv_buf_many(&mut pkts, MAX_IO_BATCH_SIZE).await {
            IOCallbackResult::Ok(_n) => {}
            IOCallbackResult::WouldBlock => continue,
            IOCallbackResult::Err(err) => {
                break Err(anyhow!(err).context("InsideIO recv_buf_many error"));
            }
        };

        metrics::tun_recv_batch(pkts.len());

        // Sends triggered by inside_data_received (which is synchronous)
        // are queued in the batch window and flushed together once
        // the batch has been processed. There are no await points inside
        // the window; the flush itself may wait for socket writability,
        // which backpressures this loop.
        for_each_in_batch(pkts.drain(..), |mut buf| {
            let packet = Ipv4Packet::new(buf.as_ref());
            let Some(packet) = packet else {
                eprintln!("Invalid inside packet size (less than Ipv4 header)!");
                return;
            };
            let conn = ip_manager.find_connection(packet.get_destination());

            ipv4_update_destination(buf.as_mut(), lightway_client_ip);

            if let Some(conn) = conn {
                let result = conn.inside_data_received(&mut buf);
                handle_inside_io_error(conn, result);
            } else {
                metrics::tun_rejected_packet_no_connection();
            }
        })
        .await;
    }
}

#[cfg(target_os = "linux")]
async fn inside_io_loop_gso(
    inside_io: Arc<dyn crate::io::inside::InsideIORecvGso>,
    ip_manager: Arc<IpManager<Arc<Connection>>>,
    lightway_client_ip: Ipv4Addr,
) -> anyhow::Result<()> {
    use lightway_core::gso::{VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_LEN, gso_none_checksum};

    // Receive buffer reused across iterations. `recv_gso` writes
    // directly into `pkt.spare_capacity_mut()` (a `&mut
    // [MaybeUninit<u8>]`), so there's no zero-init pass on the hot
    // path. On success it has already done `set_len` + parsed the
    // virtio header + `advance(VIRTIO_NET_HDR_LEN)`, so `pkt` holds
    // exactly the IP packet on return.
    //
    // Mental model: `BytesMut` is a (ptr, len, cap) *window* into a
    // backing slab. `cap` is the distance from `ptr` to the end of
    // the slab — NOT the slab size. Every `advance(N)` slides
    // `ptr += N` and shrinks `cap -= N`; the slab itself doesn't
    // change. `clear()` + `reserve(initial_cap)` at the top of the
    // loop compacts the window back to the start of the slab (with
    // `len = 0`, the reserve is a pointer reset — no memcpy).
    let initial_cap = VIRTIO_NET_HDR_LEN + 65535;
    let mut pkt = bytes::BytesMut::with_capacity(initial_cap);

    loop {
        pkt.clear();
        pkt.reserve(initial_cap);

        let (_, hdr) = match inside_io.recv_gso(&mut pkt).await {
            IOCallbackResult::Ok(pair) => pair,
            IOCallbackResult::WouldBlock => continue,
            IOCallbackResult::Err(err) => {
                break Err(anyhow!(err).context("InsideIO recv gso error"));
            }
        };

        // Only for non-GSO packets: the kernel sets NEEDS_CSUM on TSO
        // aggregates too, but `gso::build_segment` recomputes each
        // segment's checksum from scratch, so folding the (up to
        // ~64KB) superpacket here would be immediately discarded work.
        if hdr.is_gso_none() && hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
            gso_none_checksum(pkt.as_mut(), hdr.csum_start, hdr.csum_offset);
        }

        let packet = Ipv4Packet::new(pkt.as_ref());
        let Some(packet) = packet else {
            pkt.clear();
            continue;
        };
        let conn = ip_manager.find_connection(packet.get_destination());

        ipv4_update_destination(pkt.as_mut(), lightway_client_ip);

        if let Some(conn) = conn {
            let result = if hdr.is_gso_none() {
                conn.inside_data_received(&mut pkt)
            } else {
                conn.inside_data_received_gso(&mut pkt, &hdr)
            };
            handle_inside_io_error(conn, result);
        } else {
            metrics::tun_rejected_packet_no_connection();
        }

        pkt.clear();
    }
}

pub async fn server<SA: for<'a> ServerAuth<AuthState<'a>> + Sync + Send + 'static>(
    mut config: ServerConfig<SA>,
) -> Result<()> {
    let server_key = Secret::PemFile(&config.server_key);
    let server_cert = Secret::PemFile(&config.server_cert);

    info!("Server starting with config:\n{:#?}", &config);

    if let Some(tun_ip) = config.tun_ip {
        info!("Server started with inside ip: {}", tun_ip);
    }

    let inside_ip_config = InsideIpConfig {
        client_ip: config.lightway_client_ip,
        server_ip: config.lightway_server_ip,
        dns_ip: config.lightway_dns_ip,
        mtu: None,
    };

    let reserved_ips = [config.lightway_client_ip, config.lightway_server_ip]
        .into_iter()
        .chain(config.tun_ip)
        .chain(std::iter::once(config.lightway_dns_ip));
    let randomize_ippool = cfg_select! {
        feature = "debug" => config.randomize_ippool,
        _ => true,
    };

    let ip_manager = IpManager::new(
        config.ip_pool,
        config.ip_map,
        reserved_ips,
        inside_ip_config,
        config.use_dynamic_client_ip,
        randomize_ippool,
    );
    let ip_manager = Arc::new(ip_manager);

    let mode = config.mode;

    let auth = Arc::new(AuthAdapter(config.auth));

    let inside_io: Arc<dyn InsideIO> = match config.inside_io.take() {
        Some(io) => io,
        None => {
            use io::inside::Tun;
            #[cfg(target_os = "linux")]
            if config.enable_tun_offload {
                config.tun_config.offload = true;
            }
            let tun = cfg_select! {
                feature = "io-uring" => {
                    if config.enable_tun_iouring {
                        Tun::new_with_iouring(
                            &config.tun_config,
                            config.iouring_entry_count,
                            config.iouring_sqpoll_idle_time,
                        )
                        .await
                    } else {
                        Tun::new(&config.tun_config).await
                    }
                }
                _ => Tun::new(&config.tun_config).await,
            };

            let tun = tun.context("Tun creation")?;

            Arc::new(tun)
        }
    };

    let tls_factory = |connection_type| -> Result<TlsServerFactory> {
        Ok(TlsServerFactory::new(
            config.tls_backend,
            connection_type,
            server_cert,
            server_key,
            config.enable_pqc,
        )?)
    };

    let ctx = ServerContextBuilder::new(
        auth,
        ip_manager.clone(),
        inside_io.clone().into_io_send_callback(),
        connection_ticker_cb,
    )
    .with_key_update_interval(config.key_update_interval)
    .when(config.enable_expresslane, |b| {
        b.with_expresslane(config.expresslane_keys_rotation_interval)
    })
    .when(config.expresslane_cb.is_some(), |b| {
        b.with_expresslane_cb(config.expresslane_cb.clone().unwrap())
    })
    .when(config.expresslane_metrics.is_some(), |b| {
        b.with_expresslane_metrics(config.expresslane_metrics.clone().unwrap())
    })
    .with_inside_plugins(config.inside_plugins)
    .with_outside_plugins(config.outside_plugins)
    .build()?;

    let conn_manager = ConnectionManager::new(
        ctx,
        config.inside_pkt_codec,
        config.event_cb,
        config.connection_age_expiration_interval,
    );

    tokio::spawn(statistics::run(
        conn_manager.clone(),
        ip_manager.clone(),
        config.statistics_reporting_interval,
    ));

    let gso = cfg_select! {
        linux => config.enable_tun_offload,
        _ => false,
    };

    // Also enforced by config::Config::validate; repeated here to cover
    // ServerConfig built directly by library consumers. With offload on,
    // the GSO loop already aggregates packets, so batch send has nothing
    // to add.
    anyhow::ensure!(
        !(gso && config.enable_batch_send),
        "enable_batch_send cannot be used with enable_tun_offload"
    );

    let is_udp = matches!(mode, ServerConnectionMode::Datagram(_));

    if let Some(provider) = config.expresslane_metrics.clone() {
        tokio::spawn(offload_stats::run(
            conn_manager.clone(),
            provider,
            offload_stats::DEFAULT_OFFLOAD_STATS_INTERVAL,
        ));
    }

    if let Some(events) = config.offload_events.take() {
        tokio::spawn(offload_events::run(conn_manager.clone(), events));
    }

    let server: Box<dyn Server> = match mode {
        ServerConnectionMode::Datagram(may_be_sock) => {
            let udp_io = io::outside::UdpIo::new(
                config.bind_address,
                config.udp_buffer_size,
                config.enable_batch_receive,
                config.enable_batch_send,
                may_be_sock,
            )
            .await?;
            Box::new(io::outside::DatagramIoServer {
                io: Box::new(udp_io),
                transport: tls_factory(ConnectionType::Datagram)?,
            })
        }
        ServerConnectionMode::DatagramIo(outside_io) => Box::new(io::outside::DatagramIoServer {
            io: outside_io,
            transport: tls_factory(ConnectionType::Datagram)?,
        }),
        ServerConnectionMode::Stream(may_be_sock) => Box::new(
            io::outside::TcpServer::new(
                config.bind_address,
                tls_factory(ConnectionType::Stream)?,
                config.proxy_protocol,
                may_be_sock,
            )
            .await?,
        ),
        ServerConnectionMode::Custom(server) => server,
    };

    let inside_io_loop: JoinHandle<anyhow::Result<()>> = {
        if gso {
            cfg_select! {
                linux => {
                    let gso_io = inside_io.clone().as_gso().context(
                        "enable_tun_offload is set but the inside IO backend does not support GSO offload",
                    )?;
                    tokio::spawn(inside_io_loop_gso(
                        gso_io,
                        ip_manager.clone(),
                        config.lightway_client_ip,
                    ))
                }
                _ => unreachable!(),
            }
        } else if config.enable_batch_send && is_udp {
            // On stream transports there is no batched send path, so the
            // flag is a no-op and the default loop runs below.
            let batch_io = inside_io.clone().as_batch().context(
                "enable_batch_send is set but the inside IO backend does not support batched receive",
            )?;
            tokio::spawn(inside_io_loop_batched(
                batch_io,
                ip_manager.clone(),
                config.lightway_client_ip,
            ))
        } else {
            tokio::spawn(inside_io_loop_default(
                inside_io,
                ip_manager.clone(),
                config.lightway_client_ip,
            ))
        }
    };

    let (ctrlc_tx, ctrlc_rx) = tokio::sync::oneshot::channel();

    #[cfg(unix)]
    {
        tokio::spawn(async move {
            let mut sigint =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .expect("Failed to register SIGINT handler");
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("Failed to register SIGTERM handler");
            tokio::select! {
                _ = sigint.recv() => {}
                _ = sigterm.recv() => {}
            }
            let _ = ctrlc_tx.send(());
        });
    }

    #[cfg(windows)]
    {
        let mut ctrlc_tx = Some(ctrlc_tx);
        ctrlc::set_handler(move || {
            if let Some(Err(err)) = ctrlc_tx.take().map(|tx| tx.send(())) {
                tracing::warn!("Failed to send Ctrl-C signal: {err:?}");
            }
        })?;
    }

    let result = tokio::select! {
        err = server.run(conn_manager.clone()) => err.context("Outside IO loop exited"),
        io = inside_io_loop => io.map_err(|e| anyhow!(e).context("Inside IO loop panicked")).and_then(|io| io.context("Inside IO loop exited")),
        _ = ctrlc_rx => {
            info!("Sigterm or Sigint received");
            Ok(())
        }
    };
    // Each connection holds the manager, so without this the connections
    // and the manager stay alive after `server` returns.
    conn_manager.shutdown();
    result
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use lightway_core::InsideIOSendCallbackArg;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// InsideIO whose recv_buf_many pops scripted batches, then errors.
    struct ScriptedInsideIO {
        batches: Mutex<VecDeque<Vec<Vec<u8>>>>,
    }

    #[async_trait::async_trait]
    impl crate::io::inside::InsideIORecv for ScriptedInsideIO {
        async fn recv_buf(&self, _buf: &mut BytesMut) -> IOCallbackResult<usize> {
            unimplemented!("batched loop must use recv_buf_many")
        }

        fn as_batch(self: Arc<Self>) -> Option<Arc<dyn InsideIORecvBatch>> {
            Some(self)
        }

        fn into_io_send_callback(self: Arc<Self>) -> InsideIOSendCallbackArg<ConnectionState> {
            self
        }
    }

    #[async_trait::async_trait]
    impl InsideIORecvBatch for ScriptedInsideIO {
        async fn recv_buf_many(
            &self,
            pkts: &mut Vec<BytesMut>,
            _max: usize,
        ) -> IOCallbackResult<usize> {
            match self.batches.lock().unwrap().pop_front() {
                Some(batch) => {
                    let n = batch.len();
                    pkts.extend(batch.into_iter().map(|p| BytesMut::from(&p[..])));
                    IOCallbackResult::Ok(n)
                }
                None => IOCallbackResult::Err(std::io::Error::other("script exhausted")),
            }
        }
    }

    impl lightway_core::InsideIOSendCallback<ConnectionState> for ScriptedInsideIO {
        fn send(&self, buf: BytesMut, _state: &mut ConnectionState) -> IOCallbackResult<usize> {
            IOCallbackResult::Ok(buf.len())
        }

        fn mtu(&self) -> usize {
            1350
        }

        fn if_index(&self) -> std::io::Result<u32> {
            Ok(0)
        }

        fn name(&self) -> std::io::Result<String> {
            Ok("mock".to_string())
        }
    }

    impl crate::io::inside::InsideIO for ScriptedInsideIO {}

    pub(crate) fn test_ip_manager() -> Arc<IpManager<Arc<Connection>>> {
        let pool: Ipv4Net = "10.125.0.0/16".parse().unwrap();
        Arc::new(IpManager::new(
            pool,
            HashMap::new(),
            std::iter::empty::<Ipv4Addr>(),
            InsideIpConfig {
                client_ip: Ipv4Addr::new(10, 125, 0, 5),
                server_ip: Ipv4Addr::new(10, 125, 0, 6),
                dns_ip: Ipv4Addr::new(10, 125, 0, 1),
                mtu: None,
            },
            false,
            true,
        ))
    }

    /// Minimal valid IPv4 header (20 bytes) to an address with no
    /// connection, exercising the no-connection drop path without a
    /// real Connection.
    fn ipv4_packet_to(dest: Ipv4Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45; // version 4, IHL 5
        pkt[16..20].copy_from_slice(&dest.octets());
        pkt
    }

    #[tokio::test]
    #[cfg_attr(
        miri,
        ignore = "binds a real UDP socket, unsupported under miri isolation"
    )]
    async fn batched_loop_drains_all_batches_then_exits_on_recv_error() {
        let io = Arc::new(ScriptedInsideIO {
            batches: Mutex::new(VecDeque::from([
                vec![ipv4_packet_to(Ipv4Addr::new(10, 125, 0, 7)); 3],
                vec![ipv4_packet_to(Ipv4Addr::new(10, 125, 0, 8)); 2],
            ])),
        });
        let batches_handle = Arc::clone(&io);

        let result =
            inside_io_loop_batched(io, test_ip_manager(), Ipv4Addr::new(10, 125, 0, 5)).await;

        assert!(result.is_err(), "loop must terminate on recv error");
        assert!(
            batches_handle.batches.lock().unwrap().is_empty(),
            "loop must consume every scripted batch before the error"
        );
    }

    struct IdleInsideIO;

    #[async_trait::async_trait]
    impl crate::io::inside::InsideIORecv for IdleInsideIO {
        async fn recv_buf(&self, _buf: &mut BytesMut) -> IOCallbackResult<usize> {
            std::future::pending().await
        }

        fn into_io_send_callback(self: Arc<Self>) -> InsideIOSendCallbackArg<ConnectionState> {
            self
        }
    }

    impl<S> lightway_core::InsideIOSendCallback<S> for IdleInsideIO {
        fn send(&self, buf: BytesMut, _state: &mut S) -> IOCallbackResult<usize> {
            IOCallbackResult::Ok(buf.len())
        }

        fn mtu(&self) -> usize {
            1350
        }

        fn if_index(&self) -> std::io::Result<u32> {
            Ok(0)
        }

        fn name(&self) -> std::io::Result<String> {
            Ok("idle".to_string())
        }
    }

    impl crate::io::inside::InsideIO for IdleInsideIO {}

    struct GrantAll;

    impl<'a> ServerAuth<AuthState<'a>> for GrantAll {
        fn authorize(&self, _method: &AuthMethod, _state: &mut AuthState<'a>) -> ServerAuthResult {
            ServerAuthResult::Granted {
                handle: None,
                tunnel_protocol_version: None,
            }
        }
    }

    struct ClientIp;

    impl lightway_core::ClientIpConfig<()> for ClientIp {
        fn ip_config(&self, _state: &mut (), _config: InsideIpConfig) {}
    }

    fn tick(_d: Duration, _state: &mut (), _t: lightway_core::TickType) {}

    /// Accepts one connection over a mock transport and relays it to an
    /// in-process client until both ends are quiet.
    struct OneConnection {
        client: lightway_core::Connection<()>,
        client_io: Arc<lightway_core::mock::MockOutsideIo>,
        server_io: Arc<lightway_core::mock::MockOutsideIo>,
        transport: lightway_core::mock::MockTransport,
        /// Disconnect the connection before `run` returns.
        disconnect: bool,
        /// The connection that `run` creates.
        created: Arc<std::sync::OnceLock<Arc<Connection>>>,
    }

    fn deliver(
        inbox: &lightway_core::mock::Inbox,
        mut to: impl FnMut(&mut BytesMut) -> lightway_core::ConnectionResult<usize>,
    ) -> lightway_core::ConnectionResult<bool> {
        let mut moved = false;
        while let Some(mut pkt) = inbox.lock().unwrap().pop_front() {
            to(&mut pkt)?;
            moved = true;
        }
        Ok(moved)
    }

    #[async_trait::async_trait]
    impl Server for OneConnection {
        async fn run(self: Box<Self>, manager: Arc<ConnectionManager>) -> Result<()> {
            let OneConnection {
                mut client,
                client_io,
                server_io,
                transport,
                disconnect,
                created,
            } = *self;
            let client_inbox = client_io.inbox();
            let server_inbox = server_io.inbox();
            let conn = manager.create_connection(
                Version::MAXIMUM,
                "198.51.100.1:443".parse().unwrap(),
                server_io,
                Box::new(|_| Ok(Box::new(transport))),
            )?;
            assert!(created.set(conn.clone()).is_ok());

            loop {
                let up = deliver(&server_inbox, |pkt| {
                    conn.outside_data_received(lightway_core::OutsidePacket::Wire(pkt))
                })?;
                let down = deliver(&client_inbox, |pkt| {
                    client.outside_data_received(lightway_core::OutsidePacket::Wire(pkt))
                })?;
                if !up && !down {
                    break;
                }
            }

            let online = manager.online_connections();
            anyhow::ensure!(online.len() == 1, "{} connections online", online.len());
            anyhow::ensure!(
                Arc::ptr_eq(&online[0], &conn),
                "another connection is online"
            );

            if disconnect {
                conn.disconnect()?;
                anyhow::ensure!(
                    manager.connection_count() == 0,
                    "the connection is still in the map"
                );
            }
            Ok(())
        }
    }

    #[test_case::test_case(true; "disconnected by the custom server")]
    #[test_case::test_case(false; "disconnected when run returns")]
    #[tokio::test]
    async fn custom_server_connection_goes_online_then_disconnects(disconnect: bool) {
        const CAPS: lightway_core::TransportCaps = lightway_core::TransportCaps {
            delivery: lightway_core::Delivery::Stream,
            supports_roaming: false,
        };
        let (client_io, server_io) = lightway_core::mock::MockOutsideIo::pair();
        let client = lightway_core::ClientContextBuilder::new(
            Arc::new(lightway_core::mock::MockFactory::new(
                lightway_core::mock::MockTransport::new(CAPS),
            )),
            None,
            Arc::new(ClientIp),
            tick,
        )
        .build()
        .start_connect(client_io.clone(), lightway_core::MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("token")
        .connect(())
        .unwrap();

        let mut config =
            ServerConfig::try_from_auth_and_config(GrantAll, config::Config::default()).unwrap();
        config.inside_io = Some(Arc::new(IdleInsideIO));
        let created = Arc::new(std::sync::OnceLock::new());
        config.mode = ServerConnectionMode::Custom(Box::new(OneConnection {
            client,
            client_io,
            server_io,
            transport: lightway_core::mock::MockTransport::new(CAPS),
            disconnect,
            created: created.clone(),
        }));

        tokio::time::timeout(Duration::from_secs(5), server(config))
            .await
            .expect("custom server did not finish")
            .unwrap();
        assert_eq!(
            created.get().unwrap().state(),
            lightway_core::State::Disconnected
        );
    }
}
