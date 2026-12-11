//! The TLS transport on wolfSSL.

use std::time::Duration;

use bytes::BytesMut;
use wolfssl::{ErrorKind, IOCallbackResult};

use super::TlsFactoryError;
use super::io_adapter::TlsIOAdapter;
use super::library::{self, SessionOptions, TlsPoll};
use crate::transport::{ClientKeyShare, TransportError};
use crate::{Cipher, ConnectionType, KeyShare, ProtocolVersion, RootCertificate, Secret};

pub(crate) struct Wolfssl;

impl library::Library for Wolfssl {
    type ContextBuilder = ContextBuilder;
    type Context = Context;
    type Session = wolfssl::Session<TlsIOAdapter>;
}

impl From<wolfssl::NewContextBuilderError> for TlsFactoryError {
    fn from(e: wolfssl::NewContextBuilderError) -> Self {
        Self::FailedNew(Box::new(e))
    }
}

impl From<wolfssl::Error> for TlsFactoryError {
    fn from(e: wolfssl::Error) -> Self {
        Self::Tls(Box::new(e))
    }
}

impl wolfssl::IOCallbacks for TlsIOAdapter {
    fn recv(&mut self, buf: &mut [u8]) -> IOCallbackResult<usize> {
        match self.take_received(buf) {
            Some(n) => IOCallbackResult::Ok(n),
            None => IOCallbackResult::WouldBlock,
        }
    }

    fn send(&mut self, buf: &[u8]) -> IOCallbackResult<usize> {
        self.push_record(buf);
        IOCallbackResult::Ok(buf.len())
    }
}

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

impl library::ContextBuilder for ContextBuilder {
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
        let root_ca = match root_ca {
            RootCertificate::PemBuffer(b) => wolfssl::RootCertificate::PemBuffer(b),
            RootCertificate::Asn1Buffer(b) => wolfssl::RootCertificate::Asn1Buffer(b),
            RootCertificate::PemFileOrDirectory(p) => {
                wolfssl::RootCertificate::PemFileOrDirectory(p)
            }
        };
        self.map(|b| b.with_root_certificate(root_ca))
    }

    fn with_private_key(self, key: Secret) -> Result<Self, TlsFactoryError> {
        self.map(|b| b.with_private_key(secret(key)))
    }

    fn with_certificate(self, cert: Secret) -> Result<Self, TlsFactoryError> {
        self.map(|b| b.with_certificate(secret(cert)))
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

    fn with_server_ciphers(self, connection_type: ConnectionType) -> Result<Self, TlsFactoryError> {
        self.map(|b| {
            b.with_cipher_list(match connection_type {
                ConnectionType::Stream => "TLS13-AES256-GCM-SHA384:TLS13-CHACHA20-POLY1305-SHA256",
                ConnectionType::Datagram => {
                    "TLS13-CHACHA20-POLY1305-SHA256:TLS13-AES256-GCM-SHA384"
                }
            })
        })
    }

    fn with_cipher(
        self,
        cipher: Cipher,
        connection_type: ConnectionType,
    ) -> Result<Self, TlsFactoryError> {
        self.map(|b| b.with_cipher_list(cipher.as_cipher_list(connection_type)))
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

impl library::Context for Context {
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

impl library::Session for wolfssl::Session<TlsIOAdapter> {
    type Error = wolfssl::Error;

    fn is_fatal_on_datagram(err: &wolfssl::Error) -> bool {
        matches!(
            err,
            wolfssl::Error::Fatal(
                ErrorKind::DomainNameMismatch
                    | ErrorKind::DuplicateMessage
                    | ErrorKind::PeerClosed
                    | ErrorKind::CaCertNotAvailable
                    | ErrorKind::PeerFatalAlert
            )
        )
    }

    fn try_negotiate(&mut self) -> Result<TlsPoll<()>, wolfssl::Error> {
        wolfssl::Session::try_negotiate(self).map(poll)
    }

    fn try_read(&mut self, buf: &mut BytesMut) -> Result<TlsPoll<usize>, wolfssl::Error> {
        wolfssl::Session::try_read(self, buf).map(poll)
    }

    fn try_write(&mut self, buf: &mut BytesMut) -> Result<TlsPoll<usize>, wolfssl::Error> {
        wolfssl::Session::try_write(self, buf).map(poll)
    }

    fn try_shutdown(&mut self) {
        let _ = wolfssl::Session::try_shutdown(self);
    }

    fn try_trigger_update_key(&mut self) -> Result<TlsPoll<()>, wolfssl::Error> {
        wolfssl::Session::try_trigger_update_key(self).map(poll)
    }

    fn is_update_keys_pending(&mut self) -> bool {
        wolfssl::Session::is_update_keys_pending(self)
    }

    fn dtls_current_timeout(&mut self) -> Duration {
        wolfssl::Session::dtls_current_timeout(self)
    }

    fn dtls13_use_quick_timeout(&mut self) -> bool {
        wolfssl::Session::dtls13_use_quick_timeout(self)
    }

    fn dtls_has_timed_out(&mut self) -> bool {
        matches!(
            wolfssl::Session::dtls_has_timed_out(self),
            wolfssl::Poll::Ready(true)
        )
    }

    fn version(&mut self) -> ProtocolVersion {
        match wolfssl::Session::version(self) {
            wolfssl::ProtocolVersion::TlsV1_2 => ProtocolVersion::TlsV1_2,
            wolfssl::ProtocolVersion::TlsV1_3 => ProtocolVersion::TlsV1_3,
            wolfssl::ProtocolVersion::DtlsV1_3 => ProtocolVersion::DtlsV1_3,
            _ => ProtocolVersion::Unknown,
        }
    }

    fn current_cipher(&mut self) -> Option<String> {
        wolfssl::Session::get_current_cipher_name(self)
    }

    fn current_curve(&mut self) -> Option<String> {
        wolfssl::Session::get_current_curve_name(self)
    }

    fn io(&mut self) -> &mut TlsIOAdapter {
        wolfssl::Session::io_cb_mut(self)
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

fn poll<T>(poll: wolfssl::Poll<T>) -> TlsPoll<T> {
    match poll {
        wolfssl::Poll::Ready(t) => TlsPoll::Ready(t),
        wolfssl::Poll::PendingRead | wolfssl::Poll::PendingWrite => TlsPoll::Pending,
        wolfssl::Poll::AppData(data) => TlsPoll::AppData(data),
    }
}

fn secret(secret: Secret<'_>) -> wolfssl::Secret<'_> {
    match secret {
        Secret::Asn1Buffer(b) => wolfssl::Secret::Asn1Buffer(b),
        Secret::Asn1File(p) => wolfssl::Secret::Asn1File(p),
        Secret::PemBuffer(b) => wolfssl::Secret::PemBuffer(b),
        Secret::PemFile(p) => wolfssl::Secret::PemFile(p),
    }
}

/// Gives wolfSSL the key log callback of the core.
#[cfg(feature = "debug")]
struct KeyLogger(crate::tls::Tls13SecretCallbacksArg);

#[cfg(feature = "debug")]
impl wolfssl::Tls13SecretCallbacks for KeyLogger {
    fn wireshark_keylog(&self, secret: String) {
        self.0.wireshark_keylog(secret)
    }
}
