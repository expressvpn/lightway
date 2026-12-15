//! Types useful for integrating with clap (CLI)

mod cipher;
mod config_format;
mod connection_type;
mod duration;
mod ip_map;
mod keyshare;
mod logging;
mod nonzero_duration;
// As a dev-dependency of lightway-core, this crate builds without a TLS
// backend feature, and thus cannot name a backend.
#[cfg(any(wolfssl, boringssl))]
mod tls_backend;

pub use cipher::Cipher;
pub use config_format::ConfigFormat;
pub use connection_type::ConnectionType;
pub use duration::Duration;
pub use duration::custom_schema as duration_schema;
pub use ip_map::IpMap;
pub use keyshare::KeyShare;
pub use logging::{LogFormat, LogLevel};
pub use nonzero_duration::NonZeroDuration;
pub use nonzero_duration::custom_schema as nonzero_duration_schema;
#[cfg(any(wolfssl, boringssl))]
pub use tls_backend::TlsBackend;
