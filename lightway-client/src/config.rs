#[cfg(desktop)]
use super::dns_manager::DnsConfigMode;
#[cfg(desktop)]
use super::route_manager::RouteMode;
use bytesize::ByteSize;
use clap::Parser;
use lightway_app_utils::args::{
    Cipher, ConfigFormat, ConnectionType, Duration, KeyShare, LogLevel, NonZeroDuration,
};
use lightway_app_utils::key_tree;
use lightway_core::{AuthMethod, MAX_OUTSIDE_MTU, Version};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration as StdDuration;
use struct_patch::{Patch, Substrate};

static CLI: OnceLock<Cli> = OnceLock::new();

const DEFAULT_SNDBUF: ByteSize = ByteSize::mib(8);
const DEFAULT_RCVBUF: ByteSize = ByteSize::mib(8);

const ENV_PREFIX: &str = "LW_CLIENT";

/// `LW_CLIENT_RUST_LOG` is the filter of the log output, not a config key.
const ENV_RUST_LOG: &str = "LW_CLIENT_RUST_LOG";

// NOTE
// Each key is in a group, and each group is a struct with a `Patch`.
// A config file, the environment and the command line each give one
// `ConfigPatch`. All default values follow the Rust convention in Default
// trait, such that we are able to serialize out any kind of configuration
// from the Config::default(), such that our library will be nice and easy
// to further do integrations.
#[derive(
    Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch, Substrate,
)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
pub struct Config {
    /// Credentials, used by each `connect.servers` entry that has none
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub auth: AuthConfig,

    /// Servers and connection options
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub connect: ConnectConfig,

    /// Keepalive options
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub keepalive: KeepaliveConfig,

    /// Tun device options
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub tun: TunConfig,

    /// Outside socket options
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub socket: SocketConfig,

    /// Route and DNS setup
    #[cfg(desktop)]
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    #[schemars(extend("x-cfg" = "desktop"))]
    pub network: NetworkConfig,

    /// Log options
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub log: LogConfig,

    /// Expresslane options
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub expresslane: ExpresslaneConfig,

    /// PMTU discovery options
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub pmtud: PmtudConfig,

    /// Inside packet codec options
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub inside_pkt_codec: InsidePktCodecConfig,

    /// Debug helpers
    #[cfg(feature = "debug")]
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    #[schemars(extend("x-cfg" = "desktop"))]
    pub debug: DebugConfig,

    /// Config handling
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub config: ConfigMeta,

    /// The unknown top-level keys
    #[patch(attribute(serde(flatten)))]
    #[patch(skip_wrap, apply_by(std::collections::HashMap::extend))]
    #[serde(skip_serializing)]
    #[schemars(skip)]
    pub unknowns: HashMap<String, serde_json::Value>,
}

/// Credentials
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Username for auth
    #[serde(default)]
    pub user: Option<String>,

    /// Password for auth
    #[serde(default)]
    #[schemars(extend("format" = "password"))]
    pub password: Option<String>,

    /// Auth token
    /// If both token and user/pass are provided, token auth will
    /// be used. user/pass will be ignored in this case
    #[serde(default)]
    #[schemars(extend("format" = "password"))]
    pub token: Option<String>,
}

/// Servers and connection options
#[derive(
    Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch, Substrate,
)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct ConnectConfig {
    /// Enable Post Quantum Crypto
    #[schemars(extend("x-cfg" = "desktop"))]
    pub keyshare: KeyShare,

    /// SNI (Server Name Indication) header to send during the TLS handshake
    pub sni_header: Option<String>,

    /// Options for more than one connection at the same time
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub parallel_connect: ParallelConnectConfig,

    /// Connection options, used by each `servers` entry that does not set them
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    pub default: ConnectionDefaults,

    /// Servers to attempt to connect to, at least one entry is required
    #[patch(attribute(serde(default)))]
    pub servers: Vec<ServerConfig>,
}

/// Options for more than one connection at the same time
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct ParallelConnectConfig {
    // NOTE: also "Defer timeout" in mobile device
    /// How long to wait before selecting the best connection.
    /// If the preferred connection connects before the timeout, it will be used immediately.
    /// ex: 2000ms
    #[schemars(schema_with = "lightway_app_utils::args::duration_schema")]
    pub preferred_connection_timeout: Duration,
}

impl Default for ParallelConnectConfig {
    fn default() -> Self {
        Self {
            preferred_connection_timeout: Duration::from_std_duration(StdDuration::from_secs(0)),
        }
    }
}

/// Connection options, used by each `connect.servers` entry that does not set them
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch, Substrate)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct ConnectionDefaults {
    /// Connection mode
    pub mode: ConnectionType,

    /// Server domain name
    pub server_dn: String,

    /// Cipher to use for encryption
    /// Ignored with the BoringSSL backend, which picks the cipher itself
    pub cipher: Cipher,

    /// Outside (wire) MTU
    pub outside_mtu: usize,

    /// CA certificate
    /// This can either be a path to the file, or a string starting with
    /// "-----BEGIN CERTIFICATE-----"
    #[schemars(extend("format" = "textarea"))]
    pub ca_cert: String,
}

impl Default for ConnectionDefaults {
    fn default() -> Self {
        Self {
            mode: ConnectionType::Tcp,
            server_dn: String::new(),
            cipher: Cipher::Automatic,
            outside_mtu: MAX_OUTSIDE_MTU,
            ca_cert: "./ca_cert.crt".to_string(),
        }
    }
}

/// A server to attempt to connect to. Each key but `server` falls back to
/// `connect.default`, and `auth` falls back to the top-level `auth`.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Substrate)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Server to connect to in `<hostname>:<port>` format
    /// socket address, ex: 127.0.0.1:27690
    pub server: String,

    /// Connection mode
    #[serde(default)]
    pub mode: Option<ConnectionType>,

    /// Server domain name
    #[serde(default)]
    pub server_dn: Option<String>,

    /// Cipher to use for encryption
    #[serde(default)]
    pub cipher: Option<Cipher>,

    /// Credentials of this server. If set, the top-level `auth` is not used
    #[serde(default)]
    pub auth: Option<AuthConfig>,

    /// Outside (wire) MTU
    #[serde(default)]
    pub outside_mtu: Option<usize>,

    /// The CA Cert content or Path
    #[serde(default)]
    #[schemars(extend("format" = "textarea"))]
    pub ca_cert: Option<String>,
}

/// Keepalive options
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct KeepaliveConfig {
    /// Interval between keepalives
    /// ex: 10s
    #[schemars(schema_with = "lightway_app_utils::args::nonzero_duration_schema")]
    pub interval: NonZeroDuration,

    /// Keepalive timeout
    /// ex: 60s
    #[schemars(schema_with = "lightway_app_utils::args::nonzero_duration_schema")]
    pub timeout: NonZeroDuration,

    /// Enable continuous Keepalive
    pub continuous: bool,

    /// Time it takes to trigger a tracer packet
    /// when we haven't received an outside packet
    /// ex: 10s
    #[schemars(extend("x-cfg" = "desktop"))]
    #[schemars(schema_with = "lightway_app_utils::args::nonzero_duration_schema")]
    pub tracer_timeout: NonZeroDuration,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            interval: NonZeroDuration::from_std_duration(StdDuration::from_secs(10)),
            timeout: NonZeroDuration::from_std_duration(StdDuration::from_secs(60)),
            continuous: true,
            tracer_timeout: NonZeroDuration::from_std_duration(StdDuration::from_secs(10)),
        }
    }
}

/// Tun device options
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch, Substrate)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct TunConfig {
    /// Tun device name to use
    pub name: Option<String>,

    /// Local IP to use in Tun device
    pub local_ip: Ipv4Addr,

    /// Peer IP to use in Tun device
    #[schemars(extend("x-cfg" = "desktop"))]
    pub peer_ip: Ipv4Addr,

    /// DNS IP to use in Tun device
    pub dns_ip: Ipv4Addr,

    /// Transmit queue length (txqueuelen) of the Tun device
    #[cfg(linux)]
    #[schemars(extend("x-cfg" = "linux"))]
    pub txqueuelen: u32,

    /// Tear the connection down when the TUN device stops
    /// passing packets while the outside path is still healthy. 0 disables the check
    /// ex: 30s
    #[schemars(schema_with = "lightway_app_utils::args::duration_schema")]
    pub liveness_timeout: Duration,

    /// TUN offload (GSO/GRO) for batch packet processing
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    #[schemars(extend("x-cfg" = "linux"))]
    pub offload: TunOffloadConfig,

    /// IO-uring interface for Tunnel
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    #[schemars(extend("x-cfg" = "linux"))]
    pub iouring: IouringConfig,

    /// Wintun options (Windows only)
    #[cfg(windows)]
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    #[schemars(extend("x-cfg" = "windows"))]
    pub wintun: WintunConfig,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: cfg_select! {
                macos => None,
                _ => Some("lightway".to_string()),
            },
            local_ip: Ipv4Addr::new(100, 64, 0, 6),
            peer_ip: Ipv4Addr::new(100, 64, 0, 5),
            dns_ip: Ipv4Addr::new(100, 64, 0, 1),
            #[cfg(linux)]
            txqueuelen: 1000,
            liveness_timeout: Duration::from_std_duration(StdDuration::ZERO),
            offload: TunOffloadConfig::default(),
            iouring: IouringConfig::default(),
            #[cfg(windows)]
            wintun: WintunConfig::default(),
        }
    }
}

/// TUN offload (GSO/GRO) for batch packet processing
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct TunOffloadConfig {
    /// Enable TUN offload
    pub enabled: bool,
}

/// IO-uring interface for Tunnel
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct IouringConfig {
    /// Enable IO-uring interface for Tunnel
    pub enabled: bool,

    // Any value more than 1024 negatively impact the throughput
    /// IO-uring submission queue count.
    /// Only applicable when `enabled` is `true`
    pub entry_count: usize,

    /// IO-uring sqpoll idle time.
    /// If non-zero use a kernel thread to perform submission queue polling.
    /// After the given idle time the thread will go to sleep.
    /// ex: 100ms
    #[schemars(schema_with = "lightway_app_utils::args::duration_schema")]
    pub sqpoll_idle_time: Duration,
}

impl Default for IouringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            entry_count: 1024,
            sqpoll_idle_time: Duration::from_std_duration(StdDuration::from_millis(100)),
        }
    }
}

/// Wintun options (Windows only)
#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct WintunConfig {
    /// Path to wintun.dll file
    pub file: Option<String>,

    /// Wintun ring buffer capacity in bytes.
    /// Must be a power of two between 128KiB and 64MiB.
    /// Larger values improve throughput.
    #[schemars(schema_with = "byte_size_schema")]
    pub ring_capacity: ByteSize,

    /// Fixed GUID for the Wintun adapter.
    /// Ensures adapter creation retries reuse the same device node.
    /// Accepts a UUID string (e.g. "550e8400-e29b-41d4-a716-446655440000").
    pub device_guid: Option<String>,
}

#[cfg(windows)]
impl Default for WintunConfig {
    fn default() -> Self {
        Self {
            file: None,
            ring_capacity: ByteSize::mib(8),
            device_guid: None,
        }
    }
}

/// Outside socket options
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct SocketConfig {
    /// Socket send buffer size.
    /// Always applied for UDP.
    /// For TCP, only applied on macOS; skipped on Windows and Linux
    /// to preserve kernel buffer autotuning.
    /// ex: 1.5 MiB
    #[schemars(extend("x-cfg" = "desktop"))]
    #[schemars(schema_with = "byte_size_schema")]
    pub sndbuf: ByteSize,

    /// Socket receive buffer size.
    /// Always applied for UDP.
    /// For TCP, only applied on macOS; skipped on Windows and Linux
    /// to preserve kernel buffer autotuning.
    /// ex: 1.5 MiB
    #[schemars(extend("x-cfg" = "desktop"))]
    #[schemars(schema_with = "byte_size_schema")]
    pub rcvbuf: ByteSize,

    /// Batch receive (`recvmsg_x` on macOS, `recvmmsg` on Linux/Android)
    #[cfg(batch_receive)]
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    #[schemars(extend("x-cfg" = "batch_receive"))]
    pub batch_receive: BatchReceiveConfig,

    /// Firewall mark (SO_MARK) applied to the outside socket.
    /// The tunnel's own encrypted packets carry this mark so policy routing
    /// rules can keep them out of the tunnel.
    /// In Linux networking, a fwmark of 0 represents the default unmarked state
    /// and will not apply SO_MARK to the socket.
    #[cfg(linux)]
    #[schemars(extend("x-cfg" = "linux"))]
    pub fwmark: u32,

    /// Connect the outside UDP socket to the server (Apple platforms only)
    #[cfg(apple)]
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    #[schemars(extend("x-cfg" = "apple"))]
    pub connected_udp: ConnectedUdpConfig,

    /// Pin the outside UDP socket's egress interface
    /// via IP_UNICAST_IF / IPV6_UNICAST_IF.
    /// Pinning prevents the tunnel's own default route from
    /// capturing outside traffic. It applies in all route modes; `noexec` installs
    /// no server route, so the egress interface is resolved with a live
    /// routing-table lookup instead.
    #[cfg(windows)]
    #[schemars(extend("x-cfg" = "windows"))]
    pub pin_egress_interface: bool,
}

impl Default for SocketConfig {
    fn default() -> Self {
        Self {
            sndbuf: DEFAULT_SNDBUF,
            rcvbuf: DEFAULT_RCVBUF,
            #[cfg(batch_receive)]
            batch_receive: BatchReceiveConfig::default(),
            #[cfg(linux)]
            fwmark: 0,
            #[cfg(apple)]
            connected_udp: ConnectedUdpConfig::default(),
            #[cfg(windows)]
            pin_egress_interface: true,
        }
    }
}

/// Batch receive (`recvmsg_x` on macOS, `recvmmsg` on Linux/Android)
#[cfg(batch_receive)]
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct BatchReceiveConfig {
    /// Enable batch receive
    pub enabled: bool,
}

/// Connect the outside UDP socket to the server (Apple platforms only).
/// Connecting the single-peer outside socket lets sends skip the per-packet
/// route lookup. The socket is re-connected on network changes.
#[cfg(apple)]
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct ConnectedUdpConfig {
    /// Enable the connected outside UDP socket
    pub enabled: bool,
}

/// Route and DNS setup
#[cfg(desktop)]
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct NetworkConfig {
    /// Setup of route table
    /// Modes:
    ///     default: Sets up routes as specified in server, tun.local_ip, tun.peer_ip, tun.dns_ip
    ///     noexec : Does not setup any routes
    ///     lan    : Sets up default + additional lan routes
    pub route_mode: RouteMode,

    /// DNS configuration mode
    /// Modes:
    ///     default: Sets up DNS Configuration based on target platform
    ///     noexec : Skips DNS Configuration setup
    pub dns_config_mode: DnsConfigMode,
}

/// Log options
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch, Substrate)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct LogConfig {
    /// Log level to use
    pub level: LogLevel,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
        }
    }
}

/// Expresslane options
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct ExpresslaneConfig {
    /// Enable Expresslane for [`ConnectionType::Udp`] connections
    /// (ignored if the CPU lacks AES-GCM acceleration)
    pub enabled: bool,

    /// Interval between Expresslane key rotations
    #[schemars(schema_with = "lightway_app_utils::args::duration_schema")]
    pub keys_rotation_interval: Duration,
}

impl Default for ExpresslaneConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            keys_rotation_interval: Duration::from_std_duration(
                lightway_core::DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL,
            ),
        }
    }
}

/// PMTU discovery options
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct PmtudConfig {
    /// Enable PMTU discovery for [`ConnectionType::Udp`] connections
    #[schemars(extend("x-cfg" = "desktop"))]
    pub enabled: bool,

    /// Base MTU to use for PMTU discovery
    #[schemars(extend("x-cfg" = "desktop"))]
    pub base_mtu: Option<u16>,
}

/// Inside packet codec options
#[derive(
    Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch, Substrate,
)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct InsidePktCodecConfig {
    /// Enable inside packet encoding once lightway connects
    /// Only used if a codec is set
    #[schemars(extend("x-cfg" = "desktop"))]
    pub enabled: bool,
}

/// Debug helpers
#[cfg(feature = "debug")]
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct DebugConfig {
    /// File path to save wireshark keylog
    pub keylog: Option<PathBuf>,

    /// Enable TLS debug logging
    pub tls: bool,
}

/// Config handling
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct ConfigMeta {
    /// DPAPI encryption/decryption for config file (Windows only).
    /// Only the command line and the environment can set it,
    /// because the client reads it before the file
    #[cfg(windows)]
    #[patch(nesting)]
    #[patch(attribute(serde(default)))]
    #[schemars(extend("x-cfg" = "windows"))]
    pub dpapi: DpapiConfig,

    /// Accept unknown top-level keys with error message without quiting
    pub accept_unknowns: bool,
}

/// DPAPI encryption/decryption for config file (Windows only)
#[cfg(windows)]
#[derive(Clone, Debug, Default, PartialEq, Deserialize, JsonSchema, Serialize, Patch)]
#[patch(attribute(derive(Clone, Debug, Default, Deserialize)))]
#[patch(attribute(serde(deny_unknown_fields)))]
pub struct DpapiConfig {
    /// Enable DPAPI for the config file
    pub enabled: bool,
}

impl Config {
    /// The number of servers
    pub fn len(&self) -> usize {
        self.connect.servers.len()
    }

    /// Check if there is any server setting
    pub fn is_empty(&self) -> bool {
        self.connect.servers.is_empty()
    }

    /// Take out configures for servers.
    /// Each key of an entry takes the value of the entry, else the value of
    /// `connect.default`. An entry with no `auth` takes the top-level `auth`.
    pub fn take_servers(&mut self) -> Result<Vec<ConnectionConfig>, Error> {
        let default = &self.connect.default;
        std::mem::take(&mut self.connect.servers)
            .into_iter()
            .map(|server| {
                let auth = server.auth.unwrap_or_else(|| self.auth.clone());
                let ca_cert = server.ca_cert.unwrap_or_else(|| default.ca_cert.clone());
                let ca_cert = if check_cert_header(&ca_cert) {
                    ca_cert
                } else if cfg!(desktop) {
                    // NOTE: we support a path input on desktop
                    std::fs::read_to_string(&ca_cert).map_err(|_| Error::CaFileNotFound)?
                } else {
                    return Err(Error::InvalidCertificate);
                };
                let server_dn = server
                    .server_dn
                    .unwrap_or_else(|| default.server_dn.clone());
                Ok(ConnectionConfig {
                    server: server.server,
                    mode: server.mode.unwrap_or(default.mode),
                    server_dn: (!server_dn.is_empty()).then_some(server_dn),
                    cipher: server.cipher.unwrap_or(default.cipher),
                    user: auth.user,
                    password: auth.password,
                    token: auth.token,
                    outside_mtu: server.outside_mtu.unwrap_or(default.outside_mtu),
                    ca_cert: Some(ca_cert),
                })
            })
            .collect()
    }

    /// Ensure the config is validated, and alerted when there's a conflict in the settings.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.unknowns.is_empty() {
            let fields: Vec<&str> = self.unknowns.keys().map(String::as_str).collect();
            if self.config.accept_unknowns {
                tracing::warn!(fields = ?fields, "unknown config fields will be ignored");
            } else {
                anyhow::bail!("unknown config fields: {:?}", fields);
            }
        }

        let all_servers: Vec<(&str, ConnectionType)> = self
            .connect
            .servers
            .iter()
            .map(|s| {
                (
                    s.server.as_str(),
                    s.mode.unwrap_or(self.connect.default.mode),
                )
            })
            .collect();

        #[cfg(not(macos))]
        if self.socket.sndbuf != DEFAULT_SNDBUF {
            for (server, mode) in &all_servers {
                if mode.is_tcp() {
                    tracing::warn!(
                        server,
                        "socket.sndbuf is set but cannot be applied to this TCP connections"
                    );
                }
            }
        }

        #[cfg(not(macos))]
        if self.socket.rcvbuf != DEFAULT_RCVBUF {
            for (server, mode) in &all_servers {
                if mode.is_tcp() {
                    tracing::warn!(
                        server,
                        "socket.rcvbuf is set but cannot be applied to this TCP connections"
                    );
                }
            }
        }

        #[cfg(windows)]
        if let Some(guid) = &self.tun.wintun.device_guid {
            anyhow::ensure!(
                uuid::Uuid::parse_str(guid).is_ok(),
                "tun.wintun.device_guid must be a valid UUID (e.g. 550e8400-e29b-41d4-a716-446655440000)"
            );
        }

        if self.pmtud.enabled {
            for (server, mode) in &all_servers {
                if mode.is_tcp() {
                    tracing::warn!(
                        server,
                        "pmtud.enabled is set but cannot be applied to this TCP connections"
                    );
                }
            }
        }

        #[cfg(windows)]
        anyhow::ensure!(
            self.tun.wintun.ring_capacity.0.is_power_of_two()
                && self.tun.wintun.ring_capacity >= ByteSize::kib(128)
                && self.tun.wintun.ring_capacity <= ByteSize::mib(64),
            "tun.wintun.ring_capacity must be a power of two between 128KiB and 64MiB"
        );

        #[cfg(linux)]
        {
            anyhow::ensure!(self.tun.txqueuelen != 0, "tun.txqueuelen must not be 0");
            if self.tun.txqueuelen < 1000 {
                tracing::warn!(
                    txqueuelen = self.tun.txqueuelen,
                    "tun.txqueuelen is below the recommended minimum of 1000"
                );
            }
        }

        Ok(())
    }
}

/// A server with each value resolved, see [`Config::take_servers`]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnectionConfig {
    /// Server to connect to in `<hostname>:<port>` format
    pub server: String,

    /// Connection mode
    pub mode: ConnectionType,

    /// Server domain name
    pub server_dn: Option<String>,

    /// Cipher to use for encryption
    pub cipher: Cipher,

    /// Username for User/Pass Auth
    pub user: Option<String>,

    /// Passwordfor User/Pass Auth
    pub password: Option<String>,

    /// Auth token
    pub token: Option<String>,

    /// Outside mtu
    pub outside_mtu: usize,

    /// The CA Cert content
    pub ca_cert: Option<String>,
}

impl ConnectionConfig {
    /// Try build auth from config
    pub fn take_auth(&mut self) -> Result<AuthMethod, Error> {
        take_auth(self.token.take(), self.user.take(), self.password.take())
    }

    /// Try build CA from ca_crt
    #[cfg(feature = "mobile")]
    pub fn load_ca(&self) -> Result<lightway_core::tls::RootCertificate<'_>, Error> {
        self.ca_cert
            .as_ref()
            .map(|ca| {
                if check_cert_header(ca) {
                    Ok(lightway_core::tls::RootCertificate::PemBuffer(
                        ca.as_bytes(),
                    ))
                } else {
                    Err(Error::InvalidCertificate)
                }
            })
            .ok_or(Error::InvalidCertificate)?
    }

    /// Try build SocketAddress from server field
    #[cfg(feature = "mobile")]
    pub fn skt_addr(&self) -> Result<std::net::SocketAddr, Error> {
        self.server
            .parse()
            .map_err(|_e| Error::InvalidSocketAddress)
    }
}

#[derive(Debug, thiserror::Error)]
#[cfg_attr(
    all(feature = "mobile", not(feature = "mobile-test")),
    derive(uniffi::Error)
)]
pub enum Error {
    /// Invalid network protocol
    #[error("Invalid network protocol")]
    #[allow(dead_code)]
    InvalidProtocol,

    /// Unable to load certificate
    #[error("Unable to load certificate")]
    InvalidCertificate,

    #[cfg(feature = "mobile")]
    /// Unable to parse the sokcet address
    #[error("Invalid Socket Address")]
    InvalidSocketAddress,

    /// Lack information to Authentication
    #[error("Insufficient information for Authentication")]
    InsufficientAuth,

    /// No such Ca file from user's input
    #[error("Ca file is absent")]
    CaFileNotFound,
}

fn take_auth(
    token: Option<String>,
    user: Option<String>,
    password: Option<String>,
) -> Result<AuthMethod, Error> {
    match (token, user, password) {
        (Some(token), _, _) => Ok(AuthMethod::VersionedToken {
            version: Version::MAXIMUM,
            token,
        }),
        (_, Some(user), Some(password)) => Ok(AuthMethod::UserPass { user, password }),
        _ => Err(Error::InsufficientAuth),
    }
}

fn check_cert_header<T: AsRef<str>>(content: T) -> bool {
    content.as_ref().starts_with("-----BEGIN CERTIFICATE-----")
}

fn byte_size_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut schema = String::json_schema(generator);
    schema.insert(
        "pattern".into(),
        "^[0-9]+(\\.[0-9]+)?\\s*(EB|EIB|GB|GIB|KB|KIB|MB|MIB|PB|PIB|TB|TIB|eb|eib|gb|gib|kb|kib|mb|mib|pb|pib|tb|tib)$".into(),
    );
    schema
}

/// The command line. Each config key is also an option, see [`key_options`].
#[derive(Clone, Debug, Default, Parser)]
#[command(about = "A lightway client")]
#[command(
    after_help = r#"Each config key is an option and an environment variable:
  --<group>.<key>=<value>         for example --log.level=debug
  LW_CLIENT_<GROUP>__<KEY>=<value>  for example LW_CLIENT_LOG__LEVEL=debug
`--generate jsonschema` writes the list of the keys."#
)]
pub struct Cli {
    /// Generate configure for single server in the format to path from `-c, --config-file`
    #[arg(short, long)]
    pub generate: Option<ConfigFormat>,

    /// Config File to load
    #[arg(short, long)]
    pub config_file: Option<PathBuf>,

    /// The config keys from `--<group>.<key>=<value>` options
    #[arg(skip)]
    pub keys: Vec<(String, String)>,
}

/// Divide the arguments into the config keys and the other arguments.
/// `--log.level=debug` is the key `log.level` with the value `debug`.
/// An option with no value has the value `true`. A config key has a `.`,
/// because each key is in a group.
pub fn key_options(args: impl IntoIterator<Item = String>) -> (Vec<(String, String)>, Vec<String>) {
    let mut keys = Vec::new();
    let mut others = Vec::new();
    for arg in args {
        match arg
            .strip_prefix("--")
            .map(|option| option.split_once('=').unwrap_or((option, "true")))
        {
            Some((key, value)) if key.contains('.') => {
                keys.push((key.to_string(), value.to_string()))
            }
            _ => others.push(arg),
        }
    }
    (keys, others)
}

impl Cli {
    fn from_args(args: impl IntoIterator<Item = String>) -> Result<Self, clap::Error> {
        let (keys, others) = key_options(args);
        Ok(Self {
            keys,
            ..Self::try_parse_from(others)?
        })
    }
}

impl ConfigPatch {
    /// The patch from the config keys of the command line
    pub fn from_key_options(keys: &[(String, String)]) -> Result<Self, key_tree::Error> {
        key_tree::from_iter(keys.iter().cloned(), ".")
    }

    /// The patch from `LW_CLIENT_<GROUP>__<KEY>` environment variables
    pub fn from_env_vars(
        vars: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, key_tree::Error> {
        key_tree::from_iter_with_prefix(
            vars.into_iter()
                .filter(|(name, _)| !name.eq_ignore_ascii_case(ENV_RUST_LOG)),
            ENV_PREFIX,
        )
    }
}

impl Config {
    pub fn cli() -> &'static Cli {
        CLI.get_or_init(|| Cli::from_args(std::env::args()).unwrap_or_else(|e| e.exit()))
    }

    pub async fn load(config_file: &Path) -> anyhow::Result<(Self, Vec<String>)> {
        let cli_patch = ConfigPatch::from_key_options(&Self::cli().keys)?;
        let env_patch = ConfigPatch::from_env_vars(std::env::vars())?;

        let content = cfg_select! {
            windows => {
                // The file is not readable yet, thus only these two sources can enable DPAPI.
                if cli_patch.config.dpapi.enabled.or(env_patch.config.dpapi.enabled).unwrap_or(false) {
                    use crate::platform::windows::crypto::decrypt_dpapi_config_file;
                    use windows_dpapi::Scope::User;

                    tracing::info!("DPAPI decryption enabled for config file");
                    decrypt_dpapi_config_file(config_file, User).map_err(|e| {
                        anyhow::anyhow!("Failed to decrypt DPAPI-protected config file: {e}")
                    })?
                } else {
                    tracing::debug!("Loading config file directly (no DPAPI)");
                    tokio::fs::read_to_string(config_file).await?
                }
            }
            _ => tokio::fs::read_to_string(config_file).await?,
        };

        let file_patch = serde_saphyr::from_str::<ConfigPatch>(&content)?;

        let mut config = Config::default();

        let mut logs = Vec::new();
        for (source, patch) in [
            ("config file set", file_patch),
            ("environment var", env_patch),
            ("commandline arg", cli_patch),
        ] {
            let mut fields = Vec::new();
            config.apply_with_log(patch, |groups, field| {
                if field != "unknowns" {
                    fields.push([groups, &[field]].concat().join("."))
                }
            });
            if !fields.is_empty() {
                logs.push(format!("{source}: {}", fields.join(", ")));
            }
        }

        Ok((config, logs))
    }
}

// Note: it easier to see what is different from default in each validate testcase
#[allow(clippy::field_reassign_with_default)]
#[cfg(test)]
mod tests {
    use std::fs::read_to_string;

    use super::*;
    use regex::Regex;
    use schemars::SchemaGenerator;
    use test_case::test_case;

    fn server(server: &str, mode: Option<ConnectionType>) -> ServerConfig {
        ServerConfig {
            server: server.to_string(),
            mode,
            ..Default::default()
        }
    }

    fn keys(keys: &[(&str, &str)]) -> Vec<(String, String)> {
        keys.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn from_yaml(yaml: &str) -> Config {
        let mut config = Config::default();
        config.apply(serde_saphyr::from_str::<ConfigPatch>(yaml).unwrap());
        config
    }

    #[test_case("../tests/client/client_config.yaml", 1)]
    #[test_case("../tests/client/parallel_connect/client_config.tcp_then_udp.yaml", 2)]
    #[test_case("../tests/client/parallel_connect/client_config.tcp.yaml", 10)]
    #[test_case("../tests/client/parallel_connect/client_config.udp_then_tcp.yaml", 2)]
    #[test_case("../tests/client/parallel_connect/client_config.udp.yaml", 10)]
    fn test_parse_config(config_file: &str, servers_len: usize) {
        let config = from_yaml(&read_to_string(config_file).unwrap());

        assert_eq!(config.len(), servers_len);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn default_config_survives_a_yaml_round_trip() {
        let yaml = serde_saphyr::to_string(&Config::default()).unwrap();

        assert_eq!(from_yaml(&yaml), Config::default());
    }

    #[test]
    fn each_key_is_in_a_group() {
        let yaml = serde_saphyr::to_string(&Config::default()).unwrap();
        let tree: serde_json::Value = serde_saphyr::from_str(&yaml).unwrap();

        for (key, value) in tree.as_object().unwrap() {
            assert!(value.is_object(), "`{key}` must be a group");
        }
    }

    #[test]
    fn key_options_take_the_options_with_a_group() {
        let args = [
            "lightway-client",
            "-c",
            "client.yaml",
            "--log.level=debug",
            "--pmtud.enabled",
            "--generate",
            "yaml",
        ];
        let cli = Cli::from_args(args.map(String::from)).unwrap();

        assert_eq!(cli.config_file, Some(PathBuf::from("client.yaml")));
        assert!(cli.generate.is_some());
        assert_eq!(
            cli.keys,
            keys(&[("log.level", "debug"), ("pmtud.enabled", "true")])
        );
    }

    #[test]
    fn key_options_set_each_type_of_value() {
        let patch = ConfigPatch::from_key_options(&keys(&[
            ("log.level", "debug"),
            ("connect.default.outside_mtu", "1300"),
            ("connect.default.mode", "udp"),
            ("connect.sni_header", "example.com"),
            (
                "connect.parallel_connect.preferred_connection_timeout",
                "2000ms",
            ),
            ("keepalive.interval", "3s"),
            ("keepalive.continuous", "false"),
            ("socket.sndbuf", "1 MiB"),
            ("tun.local_ip", "10.0.0.2"),
            ("tun.iouring.entry_count", "512"),
            ("pmtud.base_mtu", "1250"),
            ("auth.token", "1234"),
            ("connect.servers.0.server", "127.0.0.1:27690"),
            ("connect.servers.0.auth.user", "alice"),
        ]))
        .unwrap();
        let mut config = Config::default();
        config.apply(patch);

        assert_eq!(config.log.level, LogLevel::Debug);
        assert_eq!(config.connect.default.outside_mtu, 1300);
        assert_eq!(config.connect.default.mode, ConnectionType::Udp);
        assert_eq!(config.connect.sni_header, Some("example.com".to_string()));
        assert_eq!(
            StdDuration::from(config.connect.parallel_connect.preferred_connection_timeout),
            StdDuration::from_secs(2)
        );
        assert_eq!(
            StdDuration::from(config.keepalive.interval),
            StdDuration::from_secs(3)
        );
        assert!(!config.keepalive.continuous);
        assert_eq!(config.socket.sndbuf, ByteSize::mib(1));
        assert_eq!(config.tun.local_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(config.tun.iouring.entry_count, 512);
        assert_eq!(config.pmtud.base_mtu, Some(1250));
        assert_eq!(config.auth.token, Some("1234".to_string()));
        assert_eq!(config.connect.servers[0].server, "127.0.0.1:27690");
        assert_eq!(
            config.connect.servers[0].auth.as_ref().unwrap().user,
            Some("alice".to_string())
        );
    }

    #[test]
    fn env_vars_use_two_underscores_between_groups() {
        let patch = ConfigPatch::from_env_vars(keys(&[
            ("LW_CLIENT_LOG__LEVEL", "debug"),
            ("LW_CLIENT_CONNECT__DEFAULT__OUTSIDE_MTU", "1300"),
            ("LW_CLIENT_TUN__IOURING__SQPOLL_IDLE_TIME", "5ms"),
            ("LW_CLIENT_RUST_LOG", "trace"),
            ("PATH", "/bin"),
        ]))
        .unwrap();
        let mut config = Config::default();
        config.apply(patch);

        assert_eq!(config.log.level, LogLevel::Debug);
        assert_eq!(config.connect.default.outside_mtu, 1300);
        assert_eq!(
            StdDuration::from(config.tun.iouring.sqpoll_idle_time),
            StdDuration::from_millis(5)
        );
        assert!(config.validate().is_ok());
    }

    #[test]
    fn key_with_one_underscore_between_groups_is_unknown() {
        let patch = ConfigPatch::from_env_vars(keys(&[("LW_CLIENT_LOG_LEVEL", "debug")])).unwrap();
        let mut config = Config::default();
        config.apply(patch);

        assert_eq!(config.log.level, LogLevel::Info);
        assert!(config.validate().is_err());
    }

    #[test]
    fn unknown_key_in_a_group_is_an_error() {
        assert!(ConfigPatch::from_key_options(&keys(&[("log.levle", "debug")])).is_err());
        assert!(
            ConfigPatch::from_env_vars(keys(&[("LW_CLIENT_TUN__IOURING__ENTRIES", "1")])).is_err()
        );
        assert!(serde_saphyr::from_str::<ConfigPatch>("log:\n  levle: debug\n").is_err());
        assert!(
            serde_saphyr::from_str::<ConfigPatch>(
                "connect:\n  servers:\n    - server: a:1\n      mtu: 1\n"
            )
            .is_err()
        );
    }

    #[test]
    fn wrong_type_of_value_is_an_error() {
        assert!(
            ConfigPatch::from_key_options(&keys(&[("connect.default.outside_mtu", "big")]))
                .is_err()
        );
    }

    #[test]
    fn later_patch_overrides_one_key_of_a_group() {
        let mut config = from_yaml("keepalive:\n  interval: 3s\n  continuous: false\n");
        config.apply(
            ConfigPatch::from_key_options(&keys(&[("keepalive.continuous", "true")])).unwrap(),
        );

        assert_eq!(
            StdDuration::from(config.keepalive.interval),
            StdDuration::from_secs(3)
        );
        assert!(config.keepalive.continuous);
    }

    const CA: &str = "-----BEGIN CERTIFICATE-----\nA";
    const OTHER_CA: &str = "-----BEGIN CERTIFICATE-----\nB";

    #[test]
    fn server_takes_the_values_of_connect_default() {
        let mut config = Config::default();
        config.auth.token = Some("token".to_string());
        config.connect.default.mode = ConnectionType::Udp;
        config.connect.default.server_dn = "example.com".to_string();
        config.connect.default.outside_mtu = 1300;
        config.connect.default.ca_cert = CA.to_string();
        config.connect.servers = vec![server("a:1", None)];

        assert_eq!(
            config.take_servers().unwrap(),
            vec![ConnectionConfig {
                server: "a:1".to_string(),
                mode: ConnectionType::Udp,
                server_dn: Some("example.com".to_string()),
                cipher: Cipher::Automatic,
                user: None,
                password: None,
                token: Some("token".to_string()),
                outside_mtu: 1300,
                ca_cert: Some(CA.to_string()),
            }]
        );
    }

    #[test]
    fn server_keeps_its_own_values() {
        let mut config = Config::default();
        config.auth.token = Some("token".to_string());
        config.connect.default.mode = ConnectionType::Udp;
        config.connect.default.server_dn = "example.com".to_string();
        config.connect.default.ca_cert = CA.to_string();
        config.connect.servers = vec![ServerConfig {
            server: "a:1".to_string(),
            mode: Some(ConnectionType::Tcp),
            server_dn: Some("other.example.com".to_string()),
            cipher: Some(Cipher::Aes256),
            auth: Some(AuthConfig {
                user: Some("user".to_string()),
                password: Some("password".to_string()),
                token: None,
            }),
            outside_mtu: Some(1200),
            ca_cert: Some(OTHER_CA.to_string()),
        }];

        assert_eq!(
            config.take_servers().unwrap(),
            vec![ConnectionConfig {
                server: "a:1".to_string(),
                mode: ConnectionType::Tcp,
                server_dn: Some("other.example.com".to_string()),
                cipher: Cipher::Aes256,
                user: Some("user".to_string()),
                password: Some("password".to_string()),
                token: None,
                outside_mtu: 1200,
                ca_cert: Some(OTHER_CA.to_string()),
            }]
        );
    }

    #[cfg(desktop)]
    #[test]
    fn ca_cert_file_must_exist() {
        let mut config = Config::default();
        config.connect.default.ca_cert = "/no/such/ca_cert.crt".to_string();
        config.connect.servers = vec![server("a:1", None)];

        assert!(matches!(config.take_servers(), Err(Error::CaFileNotFound)));
    }

    fn get_byte_pattern() -> String {
        let schema = byte_size_schema(&mut SchemaGenerator::default());
        schema
            .get("pattern")
            .and_then(|v| v.as_str())
            .expect("pattern key must exist and be a string")
            .to_string()
    }

    #[test]
    fn valid_byte_size_input() {
        let re = Regex::new(&get_byte_pattern()).unwrap();
        for s in &["1KB", "1MB", "1GB", "1TB", "1PB", "1EB"] {
            assert!(
                re.is_match(s),
                "expected valid with si units uppercase input: {s}"
            );
        }
        for s in &["1KIB", "1MIB", "1GIB", "1TIB", "1PIB", "1EIB"] {
            assert!(
                re.is_match(s),
                "expected valid with iec units uppercase input: {s}"
            );
        }
        for s in &["1kb", "1mb", "1gb", "1tb", "1pb", "1eb"] {
            assert!(
                re.is_match(s),
                "expected valid with si units lowercase input: {s}"
            );
        }
        for s in &["1kib", "1mib", "1gib", "1tib", "1pib", "1eib"] {
            assert!(
                re.is_match(s),
                "expected valid with iec units lowercase input: {s}"
            );
        }
        for s in &["1.5KB", "0.5mb", "2.25GIB", "10.0tb"] {
            assert!(re.is_match(s), "expected valid with decimal input: {s}");
        }
        for s in &["1 KB", "10  MB", "1.5\tGIB", "100 tb"] {
            assert!(
                re.is_match(s),
                "expected valid with whitespace spacer input: {s}"
            );
        }
        for s in &["512MB", "1024KIB", "8gb"] {
            assert!(re.is_match(s), "expected valid with no spacer input: {s}");
        }
        for s in &["999999GB", "123456789TB", "1000000EIB"] {
            assert!(
                re.is_match(s),
                "expected valid with larger number input: {s}"
            );
        }
    }

    #[test]
    fn invalid_byte_size_input() {
        let re = Regex::new(&get_byte_pattern()).unwrap();
        assert!(!re.is_match(""), "empty string must not match");
        assert!(!re.is_match("1024"), "bare number must not match");
        for s in &["KB", "MIB", "gb"] {
            assert!(!re.is_match(s), "unit without number must not match: {s}");
        }
        for s in &["1B", "1YB", "1ZB", "1bit", "1byte", "1kbps"] {
            assert!(!re.is_match(s), "unknown unit must not match: {s}");
        }
        for s in &["1Kb", "1mB", "1Gib", "1tIb"] {
            assert!(!re.is_match(s), "mixed case must not match: {s}");
        }
        assert!(!re.is_match(".5KB"), "leading dot must not match");
        assert!(!re.is_match("1.2.3KB"), "multiple dots must not match");
        assert!(!re.is_match("-1KB"), "negative value must not match");
        for s in &["1KBs", "1MB/s", "1GIB "] {
            assert!(!re.is_match(s), "trailing content must not match: {s}");
        }
        for s in &["~1KB", "about 1MB", " 1GB"] {
            assert!(!re.is_match(s), "leading text must not match: {s}");
        }
        for s in &["1GB 512MB", "1TB1GB"] {
            assert!(
                !re.is_match(s),
                "multi-component byte size must not match: {s}"
            );
        }
    }

    #[test]
    fn validate_default_config() {
        let config = Config::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn config_unknown_fields_cause_error() {
        let config = from_yaml("unknown_field: true\n");
        assert!(config.validate().is_err());
    }

    #[tracing_test::traced_test]
    #[test]
    fn config_unknown_fields_with_accept_flag_only_warns() {
        let config = from_yaml("unknown_field: true\nconfig:\n  accept_unknowns: true\n");
        assert!(config.validate().is_ok());
        assert!(logs_contain("unknown config fields will be ignored"));
    }

    #[cfg(not(macos))]
    #[tracing_test::traced_test]
    #[test]
    fn validate_sndbuf_on_tcp_server() {
        let mut config = Config::default();
        config.connect.servers = vec![server("127.0.0.1:27690", Some(ConnectionType::Tcp))];
        config.socket.sndbuf = ByteSize::mib(16);
        assert!(config.validate().is_ok());
        assert!(logs_contain(
            "socket.sndbuf is set but cannot be applied to this TCP connections"
        ));
        assert!(logs_contain("127.0.0.1:27690"));
    }

    #[cfg(linux)]
    #[tracing_test::traced_test]
    #[test]
    fn validate_warns_on_low_tun_txqueuelen() {
        let mut config = Config::default();
        config.tun.txqueuelen = 500;
        assert!(config.validate().is_ok());
        assert!(logs_contain(
            "tun.txqueuelen is below the recommended minimum of 1000"
        ));
    }

    #[cfg(linux)]
    #[test]
    fn validate_rejects_zero_tun_txqueuelen() {
        let mut config = Config::default();
        config.tun.txqueuelen = 0;
        assert!(config.validate().is_err());
    }

    #[cfg(not(macos))]
    #[tracing_test::traced_test]
    #[test]
    fn validate_rcvbuf_on_tcp_server() {
        let mut config = Config::default();
        config.connect.servers = vec![server("127.0.0.1:27690", None)];
        config.socket.rcvbuf = ByteSize::mib(16);
        assert!(config.validate().is_ok());
        assert!(logs_contain(
            "socket.rcvbuf is set but cannot be applied to this TCP connections"
        ));
        assert!(logs_contain("127.0.0.1:27690"));
    }

    #[cfg(windows)]
    #[test]
    fn validate_device_guid() {
        let mut config = Config::default();
        config.tun.wintun.device_guid = Some("550e8400-e29b-41d4-a716-446655440000".to_string());
        assert!(config.validate().is_ok());

        config.tun.wintun.device_guid = Some("not-a-valid-uuid".to_string());
        assert!(config.validate().is_err());
    }

    #[tracing_test::traced_test]
    #[test]
    fn validate_pmtud_on_tcp_server() {
        let mut config = Config::default();
        config.connect.servers = vec![server("127.0.0.1:27690", Some(ConnectionType::Tcp))];
        config.pmtud.enabled = true;
        assert!(config.validate().is_ok());
        assert!(logs_contain(
            "pmtud.enabled is set but cannot be applied to this TCP connections"
        ));
        assert!(logs_contain("127.0.0.1:27690"));
    }

    #[cfg(windows)]
    #[test]
    fn validate_wintun_ring_capacity() {
        let mut config = Config::default();
        config.tun.wintun.ring_capacity = ByteSize::mib(3);
        assert!(config.validate().is_err());
    }
}
