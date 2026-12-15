//! The TLS transport on wolfSSL.

use super::TlsFactoryError;
use super::backend::{self, SessionOptions};
use super::io_adapter::TlsIOAdapter;
use crate::transport::{ClientKeyShare, TransportError};
use crate::{Cipher, ConnectionType, KeyShare, RootCertificate, Secret};

pub(crate) struct Wolfssl;

impl backend::Backend for Wolfssl {
    const DEFAULT_KEY_SHARE: KeyShare = KeyShare::P521MLKEM1024;

    type ContextBuilder = ContextBuilder;
    type Context = Context;
    type Session = wolfssl::Session<TlsIOAdapter>;
}

backend::forward_to_crate!(
    wolfssl,
    fatal_on_datagram: [
        DomainNameMismatch,
        DuplicateMessage,
        PeerClosed,
        CaCertNotAvailable,
        PeerFatalAlert,
    ]
);

/// wolfSSL logs TLS secrets per session, so the context keeps the key
/// logger for the sessions that it builds.
pub(crate) struct ContextBuilder {
    inner: wolfssl::ContextBuilder,
    #[cfg(feature = "debug")]
    key_logger: Option<wolfssl::Tls13SecretCallbacksArg>,
}

pub(crate) struct Context {
    inner: wolfssl::Context,
    #[cfg(feature = "debug")]
    key_logger: Option<wolfssl::Tls13SecretCallbacksArg>,
}

impl ContextBuilder {
    fn new(method: wolfssl::Method) -> Result<Self, TlsFactoryError> {
        Ok(Self {
            inner: wolfssl::ContextBuilder::new(method)?,
            #[cfg(feature = "debug")]
            key_logger: None,
        })
    }

    fn map(
        mut self,
        f: impl FnOnce(wolfssl::ContextBuilder) -> Result<wolfssl::ContextBuilder, wolfssl::Error>,
    ) -> Result<Self, TlsFactoryError> {
        self.inner = f(self.inner)?;
        Ok(self)
    }
}

impl backend::ContextBuilder for ContextBuilder {
    type Context = Context;

    fn new_client(connection_type: ConnectionType) -> Result<Self, TlsFactoryError> {
        Self::new(match connection_type {
            ConnectionType::Stream => wolfssl::Method::TlsClientV1_3,
            ConnectionType::Datagram => wolfssl::Method::DtlsClientV1_3,
        })
    }

    fn new_server(connection_type: ConnectionType) -> Result<Self, TlsFactoryError> {
        Self::new(match connection_type {
            ConnectionType::Stream => wolfssl::Method::TlsServerV1_3,
            ConnectionType::Datagram => wolfssl::Method::DtlsServerV1_3,
        })
    }

    fn with_root_certificate(self, root_ca: RootCertificate) -> Result<Self, TlsFactoryError> {
        self.map(|b| b.with_root_certificate(root_certificate(root_ca)))
    }

    fn with_private_key(self, key: Secret) -> Result<Self, TlsFactoryError> {
        self.map(|b| b.with_private_key(secret(key)))
    }

    fn with_certificate(self, cert: Secret) -> Result<Self, TlsFactoryError> {
        self.map(|b| b.with_certificate(secret(cert)))
    }

    fn with_cipher_list(self, cipher_list: &str) -> Result<Self, TlsFactoryError> {
        self.map(|b| b.with_cipher_list(cipher_list))
    }

    fn with_server_groups(self, pqc: bool) -> Result<Self, TlsFactoryError> {
        self.map(|b| {
            b.with_groups(if pqc {
                SERVER_CURVE_PQC_GROUPS
            } else {
                SERVER_CURVE_BASE_GROUPS
            })
        })
    }

    fn with_cipher(
        self,
        cipher: Cipher,
        connection_type: ConnectionType,
    ) -> Result<Self, TlsFactoryError> {
        self.with_cipher_list(cipher.as_cipher_list(connection_type))
    }

    /// wolfSSL sets the PQ groups per session.
    fn enable_pq_crypto(self) -> Result<Self, TlsFactoryError> {
        Ok(self)
    }

    #[cfg(feature = "debug")]
    fn with_key_logger(self, key_logger: crate::tls::Tls13SecretCallbacksArg) -> Self {
        Self {
            key_logger: Some(std::sync::Arc::new(KeyLogger(key_logger))),
            ..self
        }
    }

    fn build(self) -> Context {
        Context {
            inner: self.inner.build(),
            #[cfg(feature = "debug")]
            key_logger: self.key_logger,
        }
    }
}

impl backend::Context for Context {
    type Session = wolfssl::Session<TlsIOAdapter>;

    fn new_session(
        &self,
        io: TlsIOAdapter,
        options: SessionOptions<'_>,
    ) -> Result<Self::Session, TransportError> {
        let key_share = match options.key_share {
            ClientKeyShare::Default => None,
            ClientKeyShare::Group(k) => Some(wolfssl::KeyShareOffer::Group(curve_group(k))),
            ClientKeyShare::Empty => Some(wolfssl::KeyShareOffer::Empty),
        };
        let config = wolfssl::SessionConfig::new(io)
            .when_some(options.dtls_mtu, |s, mtu| {
                s.with_dtls_mtu(mtu).with_dtls_nonblocking(true)
            })
            .when(options.dtls13_allow_ch_frag, |s| {
                s.with_dtls13_allow_ch_frag(true)
            })
            .when_some(options.domain_name, |s, dn| s.with_checked_domain_name(dn))
            .when_some(options.sni, |s, sni| s.with_sni(sni))
            .when_some(key_share, |s, ks| s.with_key_share(ks));

        #[cfg(feature = "debug")]
        let config = config.when_some(self.key_logger.clone(), |c, k| c.with_key_logger(k));

        self.inner
            .new_session(config)
            .map_err(|e| TransportError::new(true, e))
    }
}

/// server curves when PQC is not enabled, in decreasing order of preference.
const SERVER_CURVE_BASE_GROUPS: &[wolfssl::CurveGroup] = &[
    wolfssl::CurveGroup::EccSecp256R1,
    wolfssl::CurveGroup::EccX25519,
];

const SERVER_CURVE_PQC_GROUPS: &[wolfssl::CurveGroup] = &[
    wolfssl::CurveGroup::P521MLKEM1024,
    wolfssl::CurveGroup::P521KyberLevel5,
    wolfssl::CurveGroup::X25519MLKEM768,
    wolfssl::CurveGroup::P256MLKEM512,
    wolfssl::CurveGroup::P256KyberLevel1,
    wolfssl::CurveGroup::EccSecp256R1,
    wolfssl::CurveGroup::EccX25519,
];

fn curve_group(key_share: KeyShare) -> wolfssl::CurveGroup {
    match key_share {
        KeyShare::P521MLKEM1024 => wolfssl::CurveGroup::P521MLKEM1024,
        KeyShare::X25519MLKEM768 => wolfssl::CurveGroup::X25519MLKEM768,
    }
}
