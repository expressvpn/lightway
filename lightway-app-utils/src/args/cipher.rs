use clap::ValueEnum;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use lightway_core::Cipher as LWCipher;

#[derive(Copy, Clone, PartialEq, Eq, JsonSchema, ValueEnum, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
#[value(rename_all = "lowercase")]
/// [`LWCipher`] wrapper compatible with clap
pub enum Cipher {
    /// AES256 Cipher
    Aes256,
    /// Chacha20 Cipher
    Chacha20,
    /// AES256 if the CPU accelerates AES-GCM, otherwise Chacha20
    #[default]
    Automatic,
}

// BoringSSL ignores the configured cipher
impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        cfg_select! {
            boringssl => {
                let _ = self;
                f.write_str("<ignored by BoringSSL>")
            }
            _ => match self {
                Cipher::Aes256 => f.write_str("Aes256"),
                Cipher::Chacha20 => f.write_str("Chacha20"),
                Cipher::Automatic => f.write_str("Automatic"),
            },
        }
    }
}

impl From<Cipher> for LWCipher {
    fn from(item: Cipher) -> LWCipher {
        match item {
            Cipher::Aes256 => LWCipher::Aes256,
            Cipher::Chacha20 => LWCipher::Chacha20,
            Cipher::Automatic => LWCipher::Automatic,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(boringssl))]
    #[test]
    fn debug_shows_variant() {
        assert_eq!(format!("{:?}", Cipher::Aes256), "Aes256");
        assert_eq!(format!("{:?}", Cipher::Chacha20), "Chacha20");
        assert_eq!(format!("{:?}", Cipher::Automatic), "Automatic");
    }

    #[cfg(boringssl)]
    #[test]
    fn debug_is_redacted_on_boringssl() {
        for cipher in [Cipher::Aes256, Cipher::Chacha20, Cipher::Automatic] {
            assert_eq!(format!("{cipher:?}"), "<ignored by BoringSSL>");
        }
    }
}
