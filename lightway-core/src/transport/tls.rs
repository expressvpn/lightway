//! TLS over a stream, or DTLS over datagrams, through the
//! [`TlsBackend`] that a factory selects.

mod backend;
#[cfg(boringssl)]
mod boringssl_backend;
mod generic;
mod io_adapter;
#[cfg(wolfssl)]
mod wolfssl_backend;

use super::{
    ClientTransportArgs, ClientTransportFactory, Transport, TransportArgs, TransportError,
};
use crate::{
    BuilderPredicates, Cipher, ConnectionType, KeyShare, RootCertificate, Secret, TlsBackend,
};
use backend::Backend;

/// Evaluates `$body` with `$B` as the [`Backend`] of `$backend`. This is
/// the one place that lists the backends.
macro_rules! with_backend {
    ($backend:expr, $B:ident => $body:expr) => {
        match $backend {
            #[cfg(wolfssl)]
            TlsBackend::Wolfssl => {
                type $B = wolfssl_backend::Wolfssl;
                $body
            }
            #[cfg(boringssl)]
            TlsBackend::Boringssl => {
                type $B = boringssl_backend::Boringssl;
                $body
            }
        }
    };
}

impl TlsBackend {
    /// The key share that a client offers when its configuration names
    /// none.
    pub fn default_key_share(self) -> KeyShare {
        with_backend!(self, B => B::DEFAULT_KEY_SHARE)
    }
}

/// An error while building a TLS factory.
#[derive(Debug, thiserror::Error)]
pub enum TlsFactoryError {
    /// Failed to create the TLS context builder
    #[error("TLS Error: {0}")]
    FailedNew(Box<dyn std::error::Error + Send + Sync>),

    /// A TLS error occurred
    #[error("TLS Error: {0}")]
    Tls(Box<dyn std::error::Error + Send + Sync>),
}

/// Builds [`TlsClientFactory`]. It keeps the settings, and [`Self::build`]
/// gives them to the backend.
pub struct TlsClientFactoryBuilder<'a> {
    backend: TlsBackend,
    connection_type: ConnectionType,
    root_ca: RootCertificate<'a>,
    cipher: Cipher,
    pqc: bool,
    #[cfg(feature = "debug")]
    key_logger: Option<crate::tls::Tls13SecretCallbacksArg>,
}

impl TlsClientFactoryBuilder<'_> {
    /// Sets the cipher which should be used for Lightway connection.
    /// See [`Cipher`].
    ///
    /// BoringSSL cannot restrict the cipher suites of TLS 1.3 or DTLS 1.3.
    /// On BoringSSL this does nothing, and BoringSSL picks the cipher from
    /// the AES hardware support.
    pub fn with_cipher(self, cipher: Cipher) -> Self {
        Self { cipher, ..self }
    }

    /// Enable post-quantum cryptography by configuring PQC curve groups.
    ///
    /// On BoringSSL this sets the context's supported_groups to the PQ list
    /// so a per-connection PQ key share can be offered. On wolfSSL it is a
    /// no-op: PQ groups are configured per session instead.
    pub fn enable_pq_crypto(self) -> Self {
        Self { pqc: true, ..self }
    }

    /// Register a TLS key logger.
    ///
    /// BoringSSL exposes keylog only at the SSL_CTX level, so the callback is
    /// set on the context. wolfSSL logs per session, so the callback is
    /// applied to each session the factory creates.
    #[cfg(feature = "debug")]
    pub fn with_key_logger(self, keylog: crate::tls::Tls13SecretCallbacksArg) -> Self {
        Self {
            key_logger: Some(keylog),
            ..self
        }
    }

    /// Finalize the builder.
    pub fn build(self) -> Result<TlsClientFactory, TlsFactoryError> {
        Ok(TlsClientFactory(with_backend!(self.backend, B => {
            Box::new(generic::ClientFactory::<B>::new(self)?)
        })))
    }
}

impl BuilderPredicates for TlsClientFactoryBuilder<'_> {
    type Error = TlsFactoryError;
}

/// Builds a TLS or DTLS transport for each client connection.
pub struct TlsClientFactory(Box<dyn ClientTransportFactory>);

impl TlsClientFactory {
    /// Start building a factory on `backend` that verifies the server
    /// against `root_ca`.
    pub fn builder(
        backend: TlsBackend,
        connection_type: ConnectionType,
        root_ca: RootCertificate<'_>,
    ) -> TlsClientFactoryBuilder<'_> {
        TlsClientFactoryBuilder {
            backend,
            connection_type,
            root_ca,
            cipher: Cipher::default(),
            pqc: false,
            #[cfg(feature = "debug")]
            key_logger: None,
        }
    }
}

impl ClientTransportFactory for TlsClientFactory {
    fn connect(
        &self,
        args: TransportArgs,
        client: ClientTransportArgs,
    ) -> Result<Box<dyn Transport>, TransportError> {
        self.0.connect(args, client)
    }
}

/// Builds a TLS or DTLS transport for each accepted server connection.
pub struct TlsServerFactory(Box<dyn ServerTransportFactory>);

/// The server factory of one backend.
trait ServerTransportFactory: Send + Sync {
    fn accept(&self, args: TransportArgs) -> Result<Box<dyn Transport>, TransportError>;
}

impl TlsServerFactory {
    /// Build a factory on `backend` that presents `server_cert`. `pqc`
    /// adds the post-quantum key exchange groups.
    pub fn new(
        backend: TlsBackend,
        connection_type: ConnectionType,
        server_cert: Secret,
        server_key: Secret,
        pqc: bool,
    ) -> Result<Self, TlsFactoryError> {
        Ok(Self(with_backend!(backend, B => {
            Box::new(generic::ServerFactory::<B>::new(
                connection_type,
                server_cert,
                server_key,
                pqc,
            )?)
        })))
    }

    /// Build a transport for one accepted peer.
    pub fn accept(&self, args: TransportArgs) -> Result<Box<dyn Transport>, TransportError> {
        self.0.accept(args)
    }
}

/// The largest record for the outside packets of `args`. The
/// encapsulation puts the wire header in front of each record.
const fn record_size(args: &TransportArgs) -> usize {
    args.max_udp_payload - crate::wire::Header::WIRE_SIZE
}

/// Default MTU size for DTLS payload (max DTLS record less DTLS overheads)
#[cfg(test)]
pub(crate) const fn max_dtls_mtu(outside_mtu: usize) -> usize {
    record_size(&TransportArgs {
        max_udp_payload: crate::encapsulation::max_udp_payload(outside_mtu),
    }) - crate::MAX_DTLS_HEADER_SIZE
}

/// D/TLS is a UDP based protocol and requires the application
/// (rather than the OS as with TCP) to keep track of the need to do
/// retransmits on packet loss.
///
/// Currently the TLS library has timeouts based in seconds. However this is not
/// sufficient for our goal of sub-second connection times.
///
/// As the TLS library lacks millisecond timers we use its internal timers but
/// change its definition to be in 100 millisecond intervals instead of
/// seconds. So a TLS timeout of 1 second means 100 milliseconds.
///
/// By default the TLS library's DTLS max timeout is 64 seconds which translates to
/// 6.4 seconds. Since it scales from 1 to 64 by a factor
/// of 2 each timeout. The total timeout is 12.7 seconds with this scaling
/// which for our purposes is plenty.
///
/// In lightway for simplicity we do not treat this as a strict
/// timeout (firing after a period of inactivity) but instead treat it
/// as a tick (albeit with an interval which may be adjusted over
/// time). This tick runs until the connection reaches `State::Online`,
/// and again while a key update is pending.
const TLS_TICK_INTERVAL_DIVISOR: u32 = 1000 / 100;

const TLS_TICK_DTLS13_QUICK_TIMEOUT_DIVISOR: u32 = 4;
