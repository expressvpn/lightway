//! The TLS transport on BoringSSL.

use std::time::Duration;

use boringssl::{ErrorKind, IOCallbackResult};
use bytes::BytesMut;

use super::TlsFactoryError;
use super::io_adapter::TlsIOAdapter;
use super::library::{self, SessionOptions, TlsPoll};
use crate::transport::{ClientKeyShare, TransportError};
use crate::{Cipher, ConnectionType, KeyShare, ProtocolVersion, RootCertificate, Secret};

pub(crate) struct Boringssl;

impl library::Library for Boringssl {
    type ContextBuilder = boringssl::ContextBuilder;
    type Context = boringssl::Context;
    type Session = boringssl::Session<TlsIOAdapter>;
}

impl From<boringssl::NewContextBuilderError> for TlsFactoryError {
    fn from(e: boringssl::NewContextBuilderError) -> Self {
        Self::FailedNew(Box::new(e))
    }
}

impl From<boringssl::Error> for TlsFactoryError {
    fn from(e: boringssl::Error) -> Self {
        Self::Tls(Box::new(e))
    }
}

impl boringssl::IOCallbacks for TlsIOAdapter {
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

impl library::ContextBuilder for boringssl::ContextBuilder {
    type Context = boringssl::Context;

    fn new_client(connection_type: ConnectionType) -> Result<Self, TlsFactoryError> {
        Ok(Self::new(match connection_type {
            ConnectionType::Stream => boringssl::Method::TlsClientV1_3,
            ConnectionType::Datagram => boringssl::Method::DtlsClientV1_3,
        })?)
    }

    fn new_server(connection_type: ConnectionType) -> Result<Self, TlsFactoryError> {
        Ok(Self::new(match connection_type {
            ConnectionType::Stream => boringssl::Method::TlsServerV1_3,
            ConnectionType::Datagram => boringssl::Method::DtlsServerV1_3,
        })?)
    }

    fn with_root_certificate(self, root_ca: RootCertificate) -> Result<Self, TlsFactoryError> {
        let root_ca = match root_ca {
            RootCertificate::PemBuffer(b) => boringssl::RootCertificate::PemBuffer(b),
            RootCertificate::Asn1Buffer(b) => boringssl::RootCertificate::Asn1Buffer(b),
            RootCertificate::PemFileOrDirectory(p) => {
                boringssl::RootCertificate::PemFileOrDirectory(p)
            }
        };
        Ok(boringssl::ContextBuilder::with_root_certificate(
            self, root_ca,
        )?)
    }

    fn with_private_key(self, key: Secret) -> Result<Self, TlsFactoryError> {
        Ok(boringssl::ContextBuilder::with_private_key(
            self,
            secret(key),
        )?)
    }

    fn with_certificate(self, cert: Secret) -> Result<Self, TlsFactoryError> {
        Ok(boringssl::ContextBuilder::with_certificate(
            self,
            secret(cert),
        )?)
    }

    fn with_server_groups(self, pqc: bool) -> Result<Self, TlsFactoryError> {
        Ok(self.with_groups(if pqc {
            SERVER_CURVE_PQC_GROUPS
        } else {
            SERVER_CURVE_BASE_GROUPS
        })?)
    }

    /// BoringSSL cannot restrict the (D)TLS 1.3 cipher suites, so a server
    /// accepts each suite that BoringSSL supports.
    fn with_server_ciphers(
        self,
        _connection_type: ConnectionType,
    ) -> Result<Self, TlsFactoryError> {
        tracing::info!(
            "Using BoringSSL, which cannot restrict the cipher suites: the server accepts each suite that BoringSSL supports"
        );
        Ok(self)
    }

    /// BoringSSL cannot restrict the (D)TLS 1.3 cipher suites. It picks
    /// the cipher from the AES hardware support.
    fn with_cipher(
        self,
        _cipher: Cipher,
        _connection_type: ConnectionType,
    ) -> Result<Self, TlsFactoryError> {
        // Every connection builds a context, so only log this once.
        static LOGGED: std::sync::Once = std::sync::Once::new();
        LOGGED.call_once(|| {
            tracing::info!(
                "Using BoringSSL, which picks the cipher itself and ignores the cipher setting"
            );
        });
        Ok(self)
    }

    /// The context's supported groups must include the PQ group of a
    /// per-connection key share.
    fn enable_pq_crypto(self) -> Result<Self, TlsFactoryError> {
        Ok(self.with_groups(SERVER_CURVE_PQC_GROUPS)?)
    }

    /// BoringSSL logs TLS secrets only on the context.
    #[cfg(feature = "debug")]
    fn with_key_logger(self, key_logger: crate::tls::Tls13SecretCallbacksArg) -> Self {
        boringssl::ContextBuilder::with_key_logger(self, std::sync::Arc::new(KeyLogger(key_logger)))
    }

    fn build(self) -> boringssl::Context {
        boringssl::ContextBuilder::build(self)
    }
}

impl library::Context for boringssl::Context {
    type Session = boringssl::Session<TlsIOAdapter>;

    fn new_session(
        &self,
        io: TlsIOAdapter,
        options: SessionOptions<'_>,
    ) -> Result<Self::Session, TransportError> {
        let key_share = match options.key_share {
            ClientKeyShare::Default => None,
            ClientKeyShare::Group(k) => {
                let group = curve_group(k).ok_or_else(|| {
                    TransportError::new(true, format!("BoringSSL does not support {k:?}"))
                })?;
                Some(boringssl::KeyShareOffer::Group(group))
            }
            ClientKeyShare::Empty => Some(boringssl::KeyShareOffer::Empty),
        };
        let config = boringssl::SessionConfig::new(io)
            .when_some(options.dtls_mtu, |s, mtu| {
                s.with_dtls_mtu(mtu).with_dtls_nonblocking(true)
            })
            .when(options.dtls13_allow_ch_frag, |s| {
                s.with_dtls13_allow_ch_frag(true)
            })
            .when_some(options.domain_name, |s, dn| s.with_checked_domain_name(dn))
            .when_some(options.sni, |s, sni| s.with_sni(sni))
            .when_some(key_share, |s, ks| s.with_key_share(ks));

        boringssl::Context::new_session(self, config).map_err(|e| TransportError::new(true, e))
    }
}

impl library::Session for boringssl::Session<TlsIOAdapter> {
    type Error = boringssl::Error;

    fn is_fatal_on_datagram(err: &boringssl::Error) -> bool {
        matches!(
            err,
            boringssl::Error::Fatal(
                ErrorKind::DomainNameMismatch
                    | ErrorKind::DuplicateMessage
                    | ErrorKind::PeerClosed
                    | ErrorKind::CaCertNotAvailable
            )
        )
    }

    fn try_negotiate(&mut self) -> Result<TlsPoll<()>, boringssl::Error> {
        boringssl::Session::try_negotiate(self).map(poll)
    }

    fn try_read(&mut self, buf: &mut BytesMut) -> Result<TlsPoll<usize>, boringssl::Error> {
        boringssl::Session::try_read(self, buf).map(poll)
    }

    fn try_write(&mut self, buf: &mut BytesMut) -> Result<TlsPoll<usize>, boringssl::Error> {
        boringssl::Session::try_write(self, buf).map(poll)
    }

    fn try_shutdown(&mut self) {
        let _ = boringssl::Session::try_shutdown(self);
    }

    fn try_trigger_update_key(&mut self) -> Result<TlsPoll<()>, boringssl::Error> {
        boringssl::Session::try_trigger_update_key(self).map(poll)
    }

    fn is_update_keys_pending(&mut self) -> bool {
        boringssl::Session::is_update_keys_pending(self)
    }

    fn dtls_current_timeout(&mut self) -> Duration {
        boringssl::Session::dtls_current_timeout(self)
    }

    fn dtls13_use_quick_timeout(&mut self) -> bool {
        boringssl::Session::dtls13_use_quick_timeout(self)
    }

    fn dtls_has_timed_out(&mut self) -> bool {
        matches!(
            boringssl::Session::dtls_has_timed_out(self),
            boringssl::Poll::Ready(true)
        )
    }

    fn version(&mut self) -> ProtocolVersion {
        match boringssl::Session::version(self) {
            boringssl::ProtocolVersion::TlsV1_2 => ProtocolVersion::TlsV1_2,
            boringssl::ProtocolVersion::TlsV1_3 => ProtocolVersion::TlsV1_3,
            boringssl::ProtocolVersion::DtlsV1_3 => ProtocolVersion::DtlsV1_3,
            boringssl::ProtocolVersion::Unknown => ProtocolVersion::Unknown,
        }
    }

    fn current_cipher(&mut self) -> Option<String> {
        boringssl::Session::get_current_cipher_name(self)
    }

    fn current_curve(&mut self) -> Option<String> {
        boringssl::Session::get_current_curve_name(self)
    }

    fn io(&mut self) -> &mut TlsIOAdapter {
        boringssl::Session::io_cb_mut(self)
    }
}

/// server curves when PQC is not enabled, in decreasing order of preference.
const SERVER_CURVE_BASE_GROUPS: &[boringssl::CurveGroup] = &[
    boringssl::CurveGroup::EccSecp256R1,
    boringssl::CurveGroup::EccX25519,
];

/// BoringSSL has no P-521 or ML-KEM-512 hybrids.
const SERVER_CURVE_PQC_GROUPS: &[boringssl::CurveGroup] = &[
    boringssl::CurveGroup::X25519MLKEM768,
    boringssl::CurveGroup::EccSecp256R1,
    boringssl::CurveGroup::EccX25519,
];

fn curve_group(key_share: KeyShare) -> Option<boringssl::CurveGroup> {
    match key_share {
        KeyShare::P521MLKEM1024 => None,
        KeyShare::X25519MLKEM768 => Some(boringssl::CurveGroup::X25519MLKEM768),
    }
}

fn poll<T>(poll: boringssl::Poll<T>) -> TlsPoll<T> {
    match poll {
        boringssl::Poll::Ready(t) => TlsPoll::Ready(t),
        boringssl::Poll::PendingRead | boringssl::Poll::PendingWrite => TlsPoll::Pending,
        boringssl::Poll::AppData(data) => TlsPoll::AppData(data),
    }
}

fn secret(secret: Secret<'_>) -> boringssl::Secret<'_> {
    match secret {
        Secret::Asn1Buffer(b) => boringssl::Secret::Asn1Buffer(b),
        Secret::Asn1File(p) => boringssl::Secret::Asn1File(p),
        Secret::PemBuffer(b) => boringssl::Secret::PemBuffer(b),
        Secret::PemFile(p) => boringssl::Secret::PemFile(p),
    }
}

/// Gives BoringSSL the key log callback of the core.
#[cfg(feature = "debug")]
struct KeyLogger(crate::tls::Tls13SecretCallbacksArg);

#[cfg(feature = "debug")]
impl boringssl::Tls13SecretCallbacks for KeyLogger {
    fn wireshark_keylog(&self, secret: String) {
        self.0.wireshark_keylog(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::super::generic::ClientFactoryBuilder;
    use super::Boringssl;
    use crate::transport::{
        ClientKeyShare, ClientTransportArgs, ClientTransportFactory, TransportArgs,
    };
    use crate::{ConnectionType, KeyShare, RootCertificate};

    #[test]
    fn connect_rejects_p521mlkem1024_key_share() {
        let factory = ClientFactoryBuilder::<Boringssl>::new(
            ConnectionType::Datagram,
            RootCertificate::PemBuffer(include_bytes!("../../../../tests/certs/ca.crt")),
        )
        .unwrap()
        .build();
        let client = ClientTransportArgs {
            domain_name: None,
            sni: None,
            key_share: ClientKeyShare::Group(KeyShare::P521MLKEM1024),
        };

        let Err(err) = factory.connect(
            TransportArgs {
                max_udp_payload: 1400,
            },
            client,
        ) else {
            panic!("BoringSSL accepted a P521MLKEM1024 key share");
        };

        assert!(err.is_fatal());
    }
}
