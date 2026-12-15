/// Key share group for post-quantum key exchange.
/// Client can choose one based on server compatibility.
#[derive(Copy, Clone, Debug, Default)]
pub enum KeyShare {
    /// P-521 + ML-KEM-1024 (wolfSSL only)
    #[cfg(wolfssl)]
    #[default]
    P521MLKEM1024,

    /// X25519 + ML-KEM-768
    #[cfg_attr(boringssl, default)]
    X25519MLKEM768,
}
