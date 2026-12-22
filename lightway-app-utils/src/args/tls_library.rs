use clap::ValueEnum;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use lightway_core::TlsLibrary as LWTlsLibrary;

#[derive(
    Copy, Clone, PartialEq, Eq, Debug, JsonSchema, ValueEnum, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
#[value(rename_all = "lowercase")]
/// [`LWTlsLibrary`] wrapper compatible with clap and twelf
pub enum TlsLibrary {
    /// wolfSSL
    #[cfg(wolfssl)]
    #[default]
    Wolfssl,
    /// BoringSSL
    #[cfg(boringssl)]
    #[cfg_attr(not(wolfssl), default)]
    Boringssl,
}

impl From<TlsLibrary> for LWTlsLibrary {
    fn from(item: TlsLibrary) -> LWTlsLibrary {
        match item {
            #[cfg(wolfssl)]
            TlsLibrary::Wolfssl => LWTlsLibrary::Wolfssl,
            #[cfg(boringssl)]
            TlsLibrary::Boringssl => LWTlsLibrary::Boringssl,
        }
    }
}
