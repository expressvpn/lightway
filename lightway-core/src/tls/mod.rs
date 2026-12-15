//! TLS types that do not depend on the TLS backend. Each connection uses
//! one [`TlsBackend`] that the build includes.

#[cfg(not(any(wolfssl, boringssl)))]
compile_error!("enable the `wolfssl` feature, the `boringssl` feature, or both");

use std::path::Path;

/// The wolfSSL crate, for applications that run TLS of their own.
#[cfg(wolfssl)]
pub use wolfssl;

/// The BoringSSL crate, for applications that run TLS of their own.
#[cfg(boringssl)]
pub use boringssl;

/// A TLS backend that the build includes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TlsBackend {
    /// wolfSSL
    #[cfg(wolfssl)]
    #[default]
    Wolfssl,
    /// BoringSSL
    #[cfg(boringssl)]
    #[cfg_attr(not(wolfssl), default)]
    Boringssl,
}

/// Get version string for the TLS backends that the build includes.
///
/// This is the `build_info()` of each backend rendered as a single line,
/// covering the crate versions, the underlying C library version and
/// enabled features. "; " separates the backends.
pub fn get_version_string() -> String {
    let mut version = String::new();
    #[cfg(wolfssl)]
    version.push_str(&wolfssl::build_info().to_string());
    #[cfg(all(wolfssl, boringssl))]
    version.push_str("; ");
    #[cfg(boringssl)]
    version.push_str(&boringssl::build_info().to_string());
    version
}

/// Negotiated TLS or DTLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolVersion {
    /// TLS 1.2
    TlsV1_2,
    /// TLS 1.3
    TlsV1_3,
    /// DTLS 1.3
    DtlsV1_3,
    /// Not negotiated yet, or a version that Lightway does not use
    Unknown,
}

impl ProtocolVersion {
    /// Static string for metric labels.
    pub fn as_str(&self) -> &'static str {
        match self {
            ProtocolVersion::TlsV1_2 => "tls_1_2",
            ProtocolVersion::TlsV1_3 => "tls_1_3",
            ProtocolVersion::DtlsV1_3 => "dtls_1_3",
            ProtocolVersion::Unknown => "unknown",
        }
    }
}

/// Result of an I/O callback.
#[derive(Debug)]
pub enum IOCallbackResult<T> {
    /// Success
    Ok(T),
    /// The operation would block
    WouldBlock,
    /// Any other error
    Err(std::io::Error),
}

/// Root certificate that a client uses to verify the server.
#[derive(Debug, Clone, Copy)]
pub enum RootCertificate<'a> {
    /// PEM certificates in memory
    PemBuffer(&'a [u8]),
    /// ASN.1 (DER) certificate in memory
    Asn1Buffer(&'a [u8]),
    /// A PEM file, or a directory of PEM files
    PemFileOrDirectory(&'a Path),
}

/// Certificate or private key of a server.
#[derive(Debug, Clone, Copy)]
pub enum Secret<'a> {
    /// ASN.1 (DER) in memory
    Asn1Buffer(&'a [u8]),
    /// ASN.1 (DER) file
    Asn1File(&'a Path),
    /// PEM in memory
    PemBuffer(&'a [u8]),
    /// PEM file
    PemFile(&'a Path),
}

/// Callback for TLS backend log lines.
#[cfg(feature = "debug")]
pub type LoggingCallback = fn(message: &str);

/// Receives TLS 1.3 secrets in the Wireshark key log format.
#[cfg(feature = "debug")]
pub trait Tls13SecretCallbacks {
    /// One key log line, which ends with a newline.
    fn wireshark_keylog(&self, secret: String);
}

/// Shared [`Tls13SecretCallbacks`].
#[cfg(feature = "debug")]
pub type Tls13SecretCallbacksArg = std::sync::Arc<dyn Tls13SecretCallbacks + Send + Sync>;

/// Enable or disable the debug logs of every TLS backend.
#[cfg(feature = "debug")]
pub fn enable_debugging(on: bool) {
    #[cfg(wolfssl)]
    wolfssl::enable_debugging(on);
    #[cfg(boringssl)]
    boringssl::enable_debugging(on);
}

/// Send the logs of every TLS backend to `cb`.
#[cfg(feature = "debug")]
pub fn install_logging_callback(cb: LoggingCallback) {
    #[cfg(wolfssl)]
    wolfssl::install_logging_callback(cb);
    #[cfg(boringssl)]
    boringssl::install_logging_callback(cb);
}
