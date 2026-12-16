/// Key share group for post-quantum key exchange.
/// Client can choose one based on server compatibility.
/// [`crate::TlsClientFactoryBuilder::enable_pq_crypto`] gives the default.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyShare {
    /// P-521 + ML-KEM-1024 (wolfSSL only)
    P521MLKEM1024,

    /// X25519 + ML-KEM-768
    X25519MLKEM768,
}
