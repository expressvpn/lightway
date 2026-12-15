//! The TLS transport on BoringSSL.

use super::TlsFactoryError;
use super::backend::{self, SessionOptions};
use super::io_adapter::TlsIOAdapter;
use crate::transport::{ClientKeyShare, TransportError};
use crate::{Cipher, ConnectionType, KeyShare, RootCertificate, Secret};

pub(crate) struct Boringssl;

impl backend::Backend for Boringssl {
    const DEFAULT_KEY_SHARE: KeyShare = KeyShare::X25519MLKEM768;

    type ContextBuilder = boringssl::ContextBuilder;
    type Context = boringssl::Context;
    type Session = boringssl::Session<TlsIOAdapter>;
}

backend::forward_to_crate!(
    boringssl,
    fatal_on_datagram: [DomainNameMismatch, DuplicateMessage, PeerClosed, CaCertNotAvailable]
);

impl backend::ContextBuilder for boringssl::ContextBuilder {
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
        Ok(boringssl::ContextBuilder::with_root_certificate(
            self,
            root_certificate(root_ca),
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

    fn with_cipher_list(self, cipher_list: &str) -> Result<Self, TlsFactoryError> {
        Ok(boringssl::ContextBuilder::with_cipher_list(
            self,
            cipher_list,
        )?)
    }

    fn with_server_groups(self, pqc: bool) -> Result<Self, TlsFactoryError> {
        Ok(self.with_groups(if pqc {
            SERVER_CURVE_PQC_GROUPS
        } else {
            SERVER_CURVE_BASE_GROUPS
        })?)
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

impl backend::Context for boringssl::Context {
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

#[cfg(test)]
mod tests {
    use crate::transport::{
        ClientKeyShare, ClientTransportArgs, ClientTransportFactory, TransportArgs,
    };
    use crate::{ConnectionType, KeyShare, RootCertificate, TlsBackend, TlsClientFactory};

    #[test]
    fn connect_rejects_p521mlkem1024_key_share() {
        let factory = TlsClientFactory::builder(
            TlsBackend::Boringssl,
            ConnectionType::Datagram,
            RootCertificate::PemBuffer(include_bytes!("../../../../tests/certs/ca.crt")),
        )
        .build()
        .unwrap();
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
