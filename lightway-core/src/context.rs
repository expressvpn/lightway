pub mod ip_pool;
mod server_auth;

use std::sync::{Arc, Mutex};
use thiserror::Error;

use crate::{
    BuilderPredicates, Cipher, ClientConnectionBuilder, ConnectionBuilderError,
    InsideIOSendCallbackArg, OutsideIOSendCallbackArg, OutsidePacket, PluginResult,
    RootCertificate, Secret, ServerConnectionBuilder, ServerIpPoolArg, Version,
    connection::expresslane::{
        DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL, ExpresslaneCbType, ExpresslaneMetricsType,
    },
    context::ip_pool::ClientIpConfigArg,
    encapsulation::{OutsidePacketError, parse_datagram},
    plugin::{PluginFactoryError, PluginFactoryList, PluginList},
    version::VersionRangeInclusive,
    wire::{self, ExpresslaneConfig},
};
pub use server_auth::{ServerAuth, ServerAuthArg, ServerAuthHandle, ServerAuthResult};

cfg_select! {
    test => { use crate::cipher::mock_cpu as cpu; }
    _ => { use crate::cipher::cpu; }
}

/// Expresslane encrypts with AES-GCM, which is slow without hardware
/// support, so it is only enabled when the CPU accelerates AES-GCM.
fn expresslane_supported() -> bool {
    static WARN_ONCE: std::sync::Once = std::sync::Once::new();

    let supported = cpu::aes_gcm_accelerated();
    if !supported {
        WARN_ONCE.call_once(|| {
            tracing::warn!("CPU lacks AES-GCM acceleration, disabling expresslane");
        });
    }
    supported
}

/// An error while building a [`ClientContext`] via [`ClientContextBuilder`]
/// or a [`ServerContext`] via [`ServerContextBuilder`].
#[derive(Debug, Error)]
pub enum ContextBuilderError {
    /// Inside MTU is not in MIN_INSIDE_MTU..=MAX_INSIDE_MTU
    #[error("Inside MTU {0} unsupported")]
    InvalidInsideMtu(usize),

    /// Failed to create a new ContextBuilder
    #[error("TLS Error: {0}")]
    FailedNew(#[from] crate::tls::NewContextBuilderError),

    /// A TLS error occurred
    #[error("TLS Error: {0}")]
    Tls(#[from] crate::tls::Error),

    /// Plugin factory error occurred
    #[error("PluginFactory Error: {0}")]
    PluginFactory(#[from] PluginFactoryError),

    /// Attempt to set an invalid parameter
    #[error("Invalid Parameter: {0}")]
    InvalidParameter(String),
}

type ContextBuilderResult<T> = Result<T, ContextBuilderError>;

/// The type of connection used by a Lightway context
#[derive(Debug, Clone, Copy)]
pub enum ConnectionType {
    /// Stream mode (i.e. TCP)
    Stream,
    /// Datagram mode (i.e. UDP)
    Datagram,
}

impl ConnectionType {
    /// Returns true if this is `ConnectionType::Stream`
    pub fn is_stream(&self) -> bool {
        matches!(self, Self::Stream)
    }

    /// Returns true if this is `ConnectionType::Datagram`
    pub fn is_datagram(&self) -> bool {
        matches!(self, Self::Datagram)
    }
}

#[cfg(test)]
mod test_connection_type {
    use super::ConnectionType;
    use test_case::test_case;

    #[test_case(ConnectionType::Stream => true; "stream")]
    #[test_case(ConnectionType::Datagram => false; "datagram")]
    fn is_stream(ct: ConnectionType) -> bool {
        ct.is_stream()
    }

    #[test_case(ConnectionType::Stream => false; "stream")]
    #[test_case(ConnectionType::Datagram => true; "datagram")]
    fn is_datagram(ct: ConnectionType) -> bool {
        ct.is_datagram()
    }
}

/// Struct to control `ExpresslaneConfig` visibility
/// Without this, `ExpresslaneConfig` has to be made pub
#[derive(Debug, Clone)]
pub struct ExpresslaneTickData(pub(crate) ExpresslaneConfig);

/// Tick type
pub enum TickType {
    /// Ticks for connection management
    ConnectionTick,
    /// Ticks for inside packet codec
    PktCodecTick(u64),
    /// Ticks for Expresslane key sharing
    ExpresslaneKeyShareTick(ExpresslaneTickData),
}

/// Type of the application provided method to schedule a call to
/// [`crate::Connection::tick`] after an interval. When this method is
/// called by lightway the application should arrange to call
/// [`crate::Connection::tick`] after `d` has elapsed. There is no
/// requirement to cancel any other pending callback.
///
/// Take care if calling [`crate::Connection`] methods from within the
/// callback to avoid deadlock with any application lock you have
/// wrapped the connection in.
pub type ScheduleTickCb<AppState> =
    fn(d: std::time::Duration, state: &mut AppState, tick_type: TickType);

/// The core Lightway Client-side context.
pub struct ClientContext<AppState> {
    pub(crate) tls_ctx: crate::tls::Context,
    pub(crate) connection_type: ConnectionType,
    pub(crate) inside_io: Option<InsideIOSendCallbackArg<AppState>>,
    pub(crate) schedule_tick_cb: ScheduleTickCb<AppState>,
    pub(crate) ip_config: ClientIpConfigArg<AppState>,
    pub(crate) inside_plugins: Arc<PluginFactoryList>,
    pub(crate) outside_plugins: Arc<PluginFactoryList>,
    pub(crate) rng: Arc<Mutex<dyn rand_core::CryptoRng + Send>>,
    pub(crate) expresslane: bool,
    pub(crate) expresslane_cb: Option<ExpresslaneCbType<AppState>>,
    pub(crate) expresslane_metrics: Option<ExpresslaneMetricsType>,
    pub(crate) expresslane_keys_rotation_interval: std::time::Duration,
    /// TLS key logger applied to each session created by this context.
    /// Used by wolfSSL, which logs per session;
    #[cfg(all(feature = "debug", wolfssl))]
    pub(crate) key_logger: Option<crate::tls::Tls13SecretCallbacksArg>,
}

impl<AppState: Send + 'static> ClientContext<AppState> {
    /// Start connecting to a server, creating a
    /// [`ClientConnectionBuilder`].
    pub fn start_connect(
        self,
        outside_io: OutsideIOSendCallbackArg,
        outside_mtu: usize,
    ) -> Result<ClientConnectionBuilder<AppState>, ContextError> {
        Ok(ClientConnectionBuilder::new(self, outside_io, outside_mtu)?)
    }
}

/// Builder for a client side instance of [`ClientContext`].
pub struct ClientContextBuilder<AppState> {
    tls_ctx: crate::tls::ContextBuilder,
    connection_type: ConnectionType,
    inside_io: Option<InsideIOSendCallbackArg<AppState>>,
    schedule_tick_cb: ScheduleTickCb<AppState>,
    ip_config: ClientIpConfigArg<AppState>,
    inside_plugins: Arc<PluginFactoryList>,
    outside_plugins: Arc<PluginFactoryList>,
    expresslane: bool,
    expresslane_cb: Option<ExpresslaneCbType<AppState>>,
    expresslane_metrics: Option<ExpresslaneMetricsType>,
    expresslane_keys_rotation_interval: std::time::Duration,
    #[cfg(all(feature = "debug", wolfssl))]
    key_logger: Option<crate::tls::Tls13SecretCallbacksArg>,
}

impl<AppState> ClientContextBuilder<AppState> {
    /// Create a new builder
    pub fn new(
        connection_type: ConnectionType,
        root_ca: RootCertificate,
        inside_io: Option<InsideIOSendCallbackArg<AppState>>,
        ip_config: ClientIpConfigArg<AppState>,
        schedule_tick_cb: ScheduleTickCb<AppState>,
    ) -> ContextBuilderResult<Self> {
        let protocol = match connection_type {
            ConnectionType::Stream => crate::tls::Method::TlsClientV1_3,
            ConnectionType::Datagram => crate::tls::Method::DtlsClientV1_3,
        };

        let tls_ctx = crate::tls::ContextBuilder::new(protocol)?.with_root_certificate(root_ca)?;
        // BoringSSL picks the (D)TLS 1.3 cipher itself based on AES hardware
        // support, and does not allow restricting it.
        let tls_ctx = cfg_select! {
            boringssl => tls_ctx,
            _ => tls_ctx.with_cipher_list(Cipher::default().as_cipher_list(connection_type))?,
        };

        Ok(Self {
            tls_ctx,
            connection_type,
            inside_io,
            schedule_tick_cb,
            ip_config,
            inside_plugins: Arc::new(PluginFactoryList::default()),
            outside_plugins: Arc::new(PluginFactoryList::default()),
            expresslane: false,
            expresslane_cb: None,
            expresslane_metrics: None,
            expresslane_keys_rotation_interval: DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL,
            #[cfg(all(feature = "debug", wolfssl))]
            key_logger: None,
        })
    }

    /// Sets the inside plugins list which should be used for Lightway connection.
    /// See [`PluginFactoryList`].
    pub fn with_inside_plugins(self, inside_plugins: PluginFactoryList) -> Self {
        Self {
            inside_plugins: Arc::new(inside_plugins),
            ..self
        }
    }

    /// Sets the outside plugins list which should be used for Lightway connection.
    /// See [`PluginFactoryList`].
    pub fn with_outside_plugins(self, outside_plugins: PluginFactoryList) -> Self {
        Self {
            outside_plugins: Arc::new(outside_plugins),
            ..self
        }
    }

    /// Sets the cipher which should be used for Lightway connection.
    /// See [`Cipher`].
    ///
    /// BoringSSL does not support restricting the cipher suites for TLS 1.3
    /// or DTLS 1.3, so with the `boringssl` backend this does nothing and
    /// BoringSSL picks the cipher based on AES hardware support.
    pub fn with_cipher(self, cipher: Cipher) -> ContextBuilderResult<Self> {
        cfg_select! {
            boringssl => {
                // Every connection builds a context, so only log this once.
                static LOGGED: std::sync::Once = std::sync::Once::new();
                LOGGED.call_once(|| {
                    tracing::info!(
                        ?cipher,
                        "Using BoringSSL, which picks the cipher itself; the configured cipher is ignored"
                    );
                });
                Ok(self)
            }
            _ => {
                let tls_ctx = self
                    .tls_ctx
                    .with_cipher_list(cipher.as_cipher_list(self.connection_type))?;
                Ok(Self { tls_ctx, ..self })
            }
        }
    }

    /// Enable expresslane data path with the given key rotation interval
    ///
    /// Has no effect if the CPU lacks AES-GCM acceleration.
    pub fn with_expresslane(self, keys_rotation_interval: std::time::Duration) -> Self {
        if !expresslane_supported() {
            return self;
        }
        Self {
            expresslane: true,
            expresslane_keys_rotation_interval: keys_rotation_interval,
            ..self
        }
    }

    /// Sets callback for expresslane key update
    pub fn with_expresslane_cb(self, cb: ExpresslaneCbType<AppState>) -> Self {
        Self {
            expresslane_cb: Some(cb),
            ..self
        }
    }

    /// Sets the external provider for expresslane packet stats.
    pub fn with_expresslane_metrics(self, metrics: ExpresslaneMetricsType) -> Self {
        Self {
            expresslane_metrics: Some(metrics),
            ..self
        }
    }

    /// Enable post-quantum cryptography by configuring PQC curve groups.
    ///
    /// On BoringSSL this adds the PQ groups to the context's supported_groups
    /// so a per-connection PQ key share can be offered. On wolfSSL it is a
    /// no-op: PQ groups are configured per session instead.
    pub fn enable_pq_crypto(self) -> ContextBuilderResult<Self> {
        #[cfg(boringssl)]
        let tls_ctx = self.tls_ctx.with_groups(SERVER_CURVE_PQC_GROUPS)?;
        #[cfg(wolfssl)]
        let tls_ctx = self.tls_ctx;
        Ok(Self { tls_ctx, ..self })
    }

    /// Register a TLS key logger on the context.
    ///
    /// BoringSSL exposes keylog only at the SSL_CTX level, so the callback is
    /// set on the context here. wolfSSL logs per session, so the callback is
    /// stored and applied to each session the context creates. Either way the
    /// caller registers it once on the context and stays backend agnostic.
    #[cfg(feature = "debug")]
    pub fn with_key_logger(self, keylog: crate::tls::Tls13SecretCallbacksArg) -> Self {
        #[cfg(boringssl)]
        {
            Self {
                tls_ctx: self.tls_ctx.with_key_logger(keylog),
                ..self
            }
        }
        #[cfg(wolfssl)]
        {
            Self {
                key_logger: Some(keylog),
                ..self
            }
        }
    }

    /// Finalize the builder, creating a [`ClientContext`].
    pub fn build(self) -> ClientContext<AppState> {
        let tls_ctx = self.tls_ctx.build();
        ClientContext {
            tls_ctx,
            connection_type: self.connection_type,
            inside_io: self.inside_io,
            schedule_tick_cb: self.schedule_tick_cb,
            ip_config: self.ip_config,
            inside_plugins: self.inside_plugins,
            outside_plugins: self.outside_plugins,
            rng: Arc::new(Mutex::new(rand::make_rng::<rand::rngs::StdRng>())),
            expresslane: self.expresslane,
            expresslane_cb: self.expresslane_cb,
            expresslane_keys_rotation_interval: self.expresslane_keys_rotation_interval,
            expresslane_metrics: self.expresslane_metrics,
            #[cfg(all(feature = "debug", wolfssl))]
            key_logger: self.key_logger,
        }
    }
}

impl<AppState> BuilderPredicates for ClientContextBuilder<AppState> {
    type Error = ContextBuilderError;
}

/// An error while accessing a [`ClientContext`] or a [`ServerContext`]
#[derive(Debug, Error)]
pub enum ContextError {
    /// Plugin return error or drop
    #[error("Plugin error: {0}")]
    PluginError(#[from] PluginResult),

    /// Plugin factory error occurred
    #[error("PluginFactory Error: {0}")]
    PluginFactory(#[from] PluginFactoryError),

    /// Connection builder error occurred
    #[error("ConnectionBuilderError Error: {0}")]
    ConnectionBuilder(#[from] ConnectionBuilderError),

    /// A wire protocol error occurred
    #[error("Wire protocol Error: {0}")]
    WireError(#[from] wire::FromWireError),

    /// Packet parsing error occurred
    #[error("Packet Error: {0}")]
    PacketError(#[from] OutsidePacketError),
}

/// The core Lightway Server-side context.
pub struct ServerContext<AppState = ()> {
    pub(crate) tls_ctx: crate::tls::Context,
    pub(crate) connection_type: ConnectionType,
    pub(crate) schedule_tick_cb: ScheduleTickCb<AppState>,
    pub(crate) inside_io: InsideIOSendCallbackArg<AppState>,
    pub(crate) auth: ServerAuthArg<AppState>,
    pub(crate) ip_pool: ServerIpPoolArg<AppState>,
    pub(crate) supported_protocol_versions: VersionRangeInclusive,
    pub(crate) key_update_interval: std::time::Duration,
    pub(crate) rng: Arc<Mutex<dyn rand_core::CryptoRng + Send>>,
    pub(crate) inside_plugins: PluginFactoryList,
    pub(crate) outside_plugins: PluginFactoryList,
    pub(crate) outside_plugins_instance: PluginList,
    pub(crate) expresslane: bool,
    pub(crate) expresslane_cb: Option<ExpresslaneCbType<AppState>>,
    pub(crate) expresslane_metrics: Option<ExpresslaneMetricsType>,
    pub(crate) expresslane_keys_rotation_interval: std::time::Duration,
}

impl<AppState: Send + 'static> ServerContext<AppState> {
    /// Predicate returning whether `v` is a supported `Version`
    pub fn is_supported_version(&self, v: Version) -> bool {
        self.supported_protocol_versions.contains(v)
    }

    /// Predicate returning whether `v` is the latest  `Version`
    pub fn is_latest_version(&self, v: Version) -> bool {
        self.supported_protocol_versions.maximum() == v
    }

    /// Parse a datagram `OutsidePacket::Wire` to an `OutsidePacket::Record`
    ///
    /// Usage:
    /// Normally application does not need to parse the `OutsidePacket::Wire` frame
    /// and can call `Connection::outside_data_received` directly.
    /// But a datagram server needs the `Header` to route the packet before
    /// it has a connection, so it calls this to run the plugin chain and
    /// then parse the header.
    pub fn parse_raw_outside_packet<'pkt>(
        &self,
        pkt: OutsidePacket<'pkt>,
    ) -> Result<OutsidePacket<'pkt>, ContextError> {
        match pkt {
            OutsidePacket::Wire(buf, _) => {
                let (buf, hdr) = parse_datagram(buf, &self.outside_plugins_instance)?;
                Ok(OutsidePacket::Record(buf, hdr))
            }
            record @ OutsidePacket::Record(..) => Ok(record),
        }
    }

    /// Start accepting a server connection, creating a
    /// [`ServerConnectionBuilder`].
    pub fn start_accept(
        &self,
        protocol_version: Version,
        outside_io: OutsideIOSendCallbackArg,
    ) -> Result<ServerConnectionBuilder<'_, AppState>, ContextError> {
        Ok(ServerConnectionBuilder::new(
            self,
            protocol_version,
            outside_io,
        )?)
    }
}

/// Builder for a server side instance of [`ServerContext`].
pub struct ServerContextBuilder<AppState> {
    tls_ctx: crate::tls::ContextBuilder,
    connection_type: ConnectionType,
    schedule_tick_cb: ScheduleTickCb<AppState>,
    inside_io: InsideIOSendCallbackArg<AppState>,
    auth: ServerAuthArg<AppState>,
    ip_pool: ServerIpPoolArg<AppState>,
    supported_protocol_versions: VersionRangeInclusive,
    key_update_interval: std::time::Duration,
    inside_plugins: PluginFactoryList,
    outside_plugins: PluginFactoryList,
    expresslane: bool,
    expresslane_cb: Option<ExpresslaneCbType<AppState>>,
    expresslane_metrics: Option<ExpresslaneMetricsType>,
    expresslane_keys_rotation_interval: std::time::Duration,
}

/// server curves when PQC is not enabled, in decreasing order of preference.
const SERVER_CURVE_BASE_GROUPS: &[crate::tls::CurveGroup] = &[
    crate::tls::CurveGroup::EccSecp256R1,
    crate::tls::CurveGroup::EccX25519,
];

const SERVER_CURVE_PQC_GROUPS: &[crate::tls::CurveGroup] = &[
    #[cfg(wolfssl)]
    crate::tls::CurveGroup::P521MLKEM1024,
    #[cfg(wolfssl)]
    crate::tls::CurveGroup::P521KyberLevel5,
    crate::tls::CurveGroup::X25519MLKEM768,
    #[cfg(wolfssl)]
    crate::tls::CurveGroup::P256MLKEM512,
    #[cfg(wolfssl)]
    crate::tls::CurveGroup::P256KyberLevel1,
    crate::tls::CurveGroup::EccSecp256R1,
    crate::tls::CurveGroup::EccX25519,
];

impl<AppState> ServerContextBuilder<AppState> {
    /// Create a new builder
    pub fn new(
        connection_type: ConnectionType,
        server_cert: Secret,
        server_key: Secret,
        auth: ServerAuthArg<AppState>,
        ip_pool: ServerIpPoolArg<AppState>,
        inside_io: InsideIOSendCallbackArg<AppState>,
        schedule_tick_cb: ScheduleTickCb<AppState>,
    ) -> ContextBuilderResult<Self> {
        let protocol = match connection_type {
            ConnectionType::Stream => crate::tls::Method::TlsServerV1_3,
            ConnectionType::Datagram => crate::tls::Method::DtlsServerV1_3,
        };

        let cipher_list = match connection_type {
            ConnectionType::Stream => "TLS13-AES256-GCM-SHA384:TLS13-CHACHA20-POLY1305-SHA256",
            ConnectionType::Datagram => "TLS13-CHACHA20-POLY1305-SHA256:TLS13-AES256-GCM-SHA384",
        };

        let tls_ctx = crate::tls::ContextBuilder::new(protocol)?
            .with_private_key(server_key)?
            .with_certificate(server_cert)?
            .with_groups(SERVER_CURVE_BASE_GROUPS)?
            .with_cipher_list(cipher_list)?;

        Ok(Self {
            tls_ctx,
            connection_type,
            auth,
            ip_pool,
            inside_io,
            schedule_tick_cb,
            supported_protocol_versions: VersionRangeInclusive::all(),
            key_update_interval: std::time::Duration::ZERO,
            inside_plugins: PluginFactoryList::default(),
            outside_plugins: PluginFactoryList::default(),
            expresslane: false,
            expresslane_cb: None,
            expresslane_metrics: None,
            expresslane_keys_rotation_interval: DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL,
        })
    }

    /// Sets the inside plugins list which should be used for Lightway connection.
    /// See [`PluginFactoryList`].
    pub fn with_inside_plugins(self, list: PluginFactoryList) -> Self {
        Self {
            inside_plugins: list,
            ..self
        }
    }

    /// Sets the outside plugins list which should be used for Lightway connection.
    /// See [`PluginFactoryList`].
    pub fn with_outside_plugins(self, list: PluginFactoryList) -> Self {
        Self {
            outside_plugins: list,
            ..self
        }
    }

    /// Sets the minimum protocol version to be supported by this
    /// server context
    pub fn with_minimum_protocol_version(self, v: Version) -> ContextBuilderResult<Self> {
        Ok(Self {
            supported_protocol_versions: self
                .supported_protocol_versions
                .set_minimum(v)
                .map_err(ContextBuilderError::InvalidParameter)?,
            ..self
        })
    }

    /// Sets the maximum protocol version to be supported by this
    /// server context
    pub fn with_maximum_protocol_version(self, v: Version) -> ContextBuilderResult<Self> {
        Ok(Self {
            supported_protocol_versions: self
                .supported_protocol_versions
                .set_maximum(v)
                .map_err(ContextBuilderError::InvalidParameter)?,
            ..self
        })
    }

    /// Sets the key update interval for DTLS/TLS 1.3 connections
    pub fn with_key_update_interval(self, key_update_interval: std::time::Duration) -> Self {
        Self {
            key_update_interval,
            ..self
        }
    }

    /// Enable expresslane data path with the given key rotation interval
    ///
    /// Has no effect if the CPU lacks AES-GCM acceleration.
    pub fn with_expresslane(self, keys_rotation_interval: std::time::Duration) -> Self {
        if !expresslane_supported() {
            return self;
        }
        Self {
            expresslane: true,
            expresslane_keys_rotation_interval: keys_rotation_interval,
            ..self
        }
    }

    /// Sets callback for expresslane key update
    pub fn with_expresslane_cb(self, cb: ExpresslaneCbType<AppState>) -> Self {
        Self {
            expresslane_cb: Some(cb),
            ..self
        }
    }

    /// Sets the external metrics provider for expresslane packet stats.
    pub fn with_expresslane_metrics(self, metrics: ExpresslaneMetricsType) -> Self {
        Self {
            expresslane_metrics: Some(metrics),
            ..self
        }
    }

    /// Enable Post Quantum Crypto
    pub fn enable_pq_crypto(self) -> ContextBuilderResult<Self> {
        Ok(Self {
            tls_ctx: self.tls_ctx.with_groups(SERVER_CURVE_PQC_GROUPS)?,
            ..self
        })
    }

    /// Finalize the builder, creating a [`ServerContext`].
    pub fn build(self) -> ContextBuilderResult<ServerContext<AppState>> {
        debug_assert!(self.supported_protocol_versions.valid());
        let outside_plugins_instance = self.outside_plugins.build()?;

        let tls_ctx = self.tls_ctx.build();
        Ok(ServerContext {
            tls_ctx,
            connection_type: self.connection_type,
            auth: self.auth,
            ip_pool: self.ip_pool,
            inside_io: self.inside_io,
            key_update_interval: self.key_update_interval,
            rng: Arc::new(Mutex::new(rand::make_rng::<rand::rngs::StdRng>())),
            schedule_tick_cb: self.schedule_tick_cb,
            supported_protocol_versions: self.supported_protocol_versions,
            inside_plugins: self.inside_plugins,
            outside_plugins: self.outside_plugins,
            outside_plugins_instance,
            expresslane: self.expresslane,
            expresslane_cb: self.expresslane_cb,
            expresslane_metrics: self.expresslane_metrics,
            expresslane_keys_rotation_interval: self.expresslane_keys_rotation_interval,
        })
    }
}

impl<AppState> BuilderPredicates for ServerContextBuilder<AppState> {
    type Error = ContextBuilderError;
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::{InsideIpConfig, context::ip_pool::ClientIpConfig};

    /// The mocked CPU check is a global, so tests that set it must not
    /// overlap.
    static CPU_MOCK: Mutex<()> = Mutex::new(());

    struct NoIpConfig;

    impl ClientIpConfig<()> for NoIpConfig {
        fn ip_config(&self, _state: &mut (), _ip_config: InsideIpConfig) {}
    }

    fn client_builder() -> ClientContextBuilder<()> {
        ClientContextBuilder::new(
            ConnectionType::Datagram,
            RootCertificate::PemBuffer(include_bytes!("../../tests/certs/ca.crt")),
            None,
            Arc::new(NoIpConfig),
            |_, _, _| {},
        )
        .unwrap()
    }

    #[test_case::test_case(true; "accelerated")]
    #[test_case::test_case(false; "not accelerated")]
    fn client_expresslane_follows_aes_gcm_acceleration(accelerated: bool) {
        let _guard = CPU_MOCK.lock().unwrap_or_else(|e| e.into_inner());
        let ctx = cpu::aes_gcm_accelerated_context();
        ctx.expect().times(1).return_const(accelerated);

        let builder = client_builder().with_expresslane(std::time::Duration::from_secs(1));

        assert_eq!(builder.expresslane, accelerated);
    }
}
