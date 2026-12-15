use clap::ValueEnum;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use lightway_core::TlsBackend as LWTlsBackend;

#[derive(
    Copy, Clone, PartialEq, Eq, Debug, JsonSchema, ValueEnum, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
#[value(rename_all = "lowercase")]
/// [`LWTlsBackend`] wrapper compatible with clap and twelf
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

impl From<TlsBackend> for LWTlsBackend {
    fn from(item: TlsBackend) -> LWTlsBackend {
        match item {
            #[cfg(wolfssl)]
            TlsBackend::Wolfssl => LWTlsBackend::Wolfssl,
            #[cfg(boringssl)]
            TlsBackend::Boringssl => LWTlsBackend::Boringssl,
        }
    }
}
