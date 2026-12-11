//! What the TLS transport needs from a TLS library. Each library module
//! implements these traits by forwarding to its crate.

use std::time::Duration;

use bytes::{Bytes, BytesMut};

use super::TlsFactoryError;
use super::io_adapter::TlsIOAdapter;
use crate::transport::{ClientKeyShare, TransportError};
use crate::{Cipher, ConnectionType, ProtocolVersion, RootCertificate, Secret};

/// A TLS library that the build includes.
pub(crate) trait Library: 'static {
    type ContextBuilder: ContextBuilder<Context = Self::Context>;
    type Context: Context<Session = Self::Session>;
    type Session: Session;
}

pub(crate) trait ContextBuilder: Sized {
    type Context;

    fn new_client(connection_type: ConnectionType) -> Result<Self, TlsFactoryError>;
    fn new_server(connection_type: ConnectionType) -> Result<Self, TlsFactoryError>;
    fn with_root_certificate(self, root_ca: RootCertificate) -> Result<Self, TlsFactoryError>;
    fn with_private_key(self, key: Secret) -> Result<Self, TlsFactoryError>;
    fn with_certificate(self, cert: Secret) -> Result<Self, TlsFactoryError>;

    /// The groups of a server, with the PQC groups when `pqc` is set.
    fn with_server_groups(self, pqc: bool) -> Result<Self, TlsFactoryError>;

    /// The ciphers of a server, in its order of preference.
    fn with_server_ciphers(self, connection_type: ConnectionType) -> Result<Self, TlsFactoryError>;

    /// The cipher of a client.
    fn with_cipher(
        self,
        cipher: Cipher,
        connection_type: ConnectionType,
    ) -> Result<Self, TlsFactoryError>;

    /// Lets a client offer a PQC key share.
    fn enable_pq_crypto(self) -> Result<Self, TlsFactoryError>;

    #[cfg(feature = "debug")]
    fn with_key_logger(self, key_logger: crate::tls::Tls13SecretCallbacksArg) -> Self;

    fn build(self) -> Self::Context;
}

/// The settings of one session.
pub(crate) struct SessionOptions<'a> {
    /// Datagram only, like `dtls13_allow_ch_frag`
    pub(crate) dtls_mtu: Option<u16>,
    pub(crate) dtls13_allow_ch_frag: bool,
    pub(crate) domain_name: Option<&'a str>,
    pub(crate) sni: Option<&'a str>,
    pub(crate) key_share: ClientKeyShare,
}

pub(crate) trait Context: Send + Sync + 'static {
    type Session;

    fn new_session(
        &self,
        io: TlsIOAdapter,
        options: SessionOptions<'_>,
    ) -> Result<Self::Session, TransportError>;
}

/// The result of a session operation that did not fail.
pub(crate) enum TlsPoll<T> {
    Ready(T),
    Pending,
    /// Application data that the library returns outside a read
    AppData(Bytes),
}

pub(crate) trait Session: Send + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Whether `err` ends a datagram connection. Every error ends a
    /// stream.
    fn is_fatal_on_datagram(err: &Self::Error) -> bool;

    fn try_negotiate(&mut self) -> Result<TlsPoll<()>, Self::Error>;
    fn try_read(&mut self, buf: &mut BytesMut) -> Result<TlsPoll<usize>, Self::Error>;
    fn try_write(&mut self, buf: &mut BytesMut) -> Result<TlsPoll<usize>, Self::Error>;
    fn try_shutdown(&mut self);
    fn try_trigger_update_key(&mut self) -> Result<TlsPoll<()>, Self::Error>;
    fn is_update_keys_pending(&mut self) -> bool;
    fn dtls_current_timeout(&mut self) -> Duration;
    fn dtls13_use_quick_timeout(&mut self) -> bool;
    fn dtls_has_timed_out(&mut self) -> bool;
    fn version(&mut self) -> ProtocolVersion;
    fn current_cipher(&mut self) -> Option<String>;
    fn current_curve(&mut self) -> Option<String>;
    fn io(&mut self) -> &mut TlsIOAdapter;
}
