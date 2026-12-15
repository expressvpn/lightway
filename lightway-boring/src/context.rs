//! TLS/DTLS context builder and context.
//!
//! [`ContextBuilder`] configures TLS/DTLS parameters (method, certificates,
//! cipher list, curve groups) and produces a [`Context`] which can create
//! [`Session`]s for individual connections.
//!
//! Like wolfssl's `ContextBuilder`, each `with_*` method immediately applies
//! the configuration to the underlying BoringSSL `SSL_CTX`.

#![allow(unsafe_code)]
use crate::NewContextBuilderError;
use crate::error::Result;

#[cfg(feature = "debug")]
use crate::debug::Tls13SecretCallbacksArg;

use super::{CurveGroup, IOCallbacks, Method, RootCertificate, Secret, SslVerifyMode, TlsError};
use boring::error::ErrorStack;
use boring::pkey::PKey;
use boring::ssl::{SslContext, SslContextBuilder, SslMethod, SslSignatureAlgorithm, SslVersion};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use zeroize::Zeroizing;

use super::config::SessionConfig;
use super::session::Session;

/// The signature algorithms we use in boring.
const CLIENT_VERIFY_SIGALGS: &[SslSignatureAlgorithm] = &[
    SslSignatureAlgorithm::ECDSA_SECP256R1_SHA256,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256,
    SslSignatureAlgorithm::RSA_PKCS1_SHA256,
    SslSignatureAlgorithm::ECDSA_SECP384R1_SHA384,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA384,
    SslSignatureAlgorithm::RSA_PKCS1_SHA384,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA512,
    SslSignatureAlgorithm::RSA_PKCS1_SHA512,
    SslSignatureAlgorithm::RSA_PKCS1_SHA1,
];

/// BoringSSL context builder.
///
/// Wraps `SslContextBuilder` directly — each `with_*` call configures
/// the underlying SSL_CTX immediately, just like the wolfssl backend.
pub struct ContextBuilder {
    builder: SslContextBuilder,
    method: Method,
}

impl ContextBuilder {
    /// Create a new BoringSSL context builder
    pub fn new(method: Method) -> std::result::Result<Self, NewContextBuilderError> {
        let mut builder = match method {
            Method::TlsClient
            | Method::TlsClientV1_3
            | Method::TlsServerV1_3
            | Method::TlsClientV1_2 => SslContext::builder(SslMethod::tls()),
            Method::DtlsClientV1_3 | Method::DtlsServerV1_3 => {
                SslContext::builder(SslMethod::dtls())
            }
        }
        .map_err(|e| NewContextBuilderError(e.to_string()))?;

        // BoringSSL defaults to SSL_VERIFY_NONE everywhere; wolfSSL clients
        // verify the server certificate by default. Match wolfSSL here.
        // Currently this could be overridden by per-session config.
        if method.is_client() {
            builder.set_verify(SslVerifyMode::SslVerifyPeer.into());
            builder
                .set_verify_algorithm_prefs(CLIENT_VERIFY_SIGALGS)
                .map_err(|e| NewContextBuilderError(e.to_string()))?;
        }

        // Pin the context to the requested protocol version, or to the
        // TLS 1.2..=1.3 range for the version-flexible client.
        {
            let (min, max) = match method {
                Method::TlsClient => (SslVersion::TLS1_2, SslVersion::TLS1_3),
                Method::TlsClientV1_3 | Method::TlsServerV1_3 => {
                    (SslVersion::TLS1_3, SslVersion::TLS1_3)
                }
                Method::DtlsClientV1_3 | Method::DtlsServerV1_3 => {
                    (SslVersion::DTLS1_3, SslVersion::DTLS1_3)
                }
                Method::TlsClientV1_2 => (SslVersion::TLS1_2, SslVersion::TLS1_2),
            };

            builder
                .set_min_proto_version(Some(min))
                .map_err(|e| NewContextBuilderError(e.to_string()))?;

            builder
                .set_max_proto_version(Some(max))
                .map_err(|e| NewContextBuilderError(e.to_string()))?;
        }

        Ok(Self { builder, method })
    }

    /// When `cond` is True call fallible `func` on `Self`
    pub fn try_when<F>(self, cond: bool, func: F) -> Result<Self>
    where
        F: FnOnce(Self) -> Result<Self>,
    {
        if cond { func(self) } else { Ok(self) }
    }

    /// When `maybe` is Some(_) call fallible `func` on `Self` and the contained value
    pub fn try_when_some<F, T>(self, maybe: Option<T>, func: F) -> Result<Self>
    where
        F: FnOnce(Self, T) -> Result<Self>,
    {
        if let Some(t) = maybe {
            func(self, t)
        } else {
            Ok(self)
        }
    }

    /// Load a root certificate into the SSL context immediately.
    ///
    /// For [`RootCertificate::PemFileOrDirectory`] a directory is loaded like
    /// wolfSSL's `wolfSSL_CTX_load_verify_locations`: every regular file in
    /// the directory (non-recursive) is parsed as PEM. Files containing no
    /// PEM certificates are skipped; a directory yielding no certificates at
    /// all is an error.
    pub fn with_root_certificate(mut self, cert: RootCertificate) -> Result<Self> {
        let mut store_builder = X509StoreBuilder::new().map_err(TlsError::BoringSSL)?;

        let certs = match cert {
            RootCertificate::Asn1Buffer(buf) => {
                vec![X509::from_der(buf).map_err(TlsError::BoringSSL)?]
            }
            RootCertificate::PemBuffer(buf) => {
                X509::stack_from_pem(buf).map_err(TlsError::BoringSSL)?
            }
            RootCertificate::PemFileOrDirectory(path) if path.is_dir() => {
                let mut certs = Vec::new();
                for entry in std::fs::read_dir(path).map_err(TlsError::Io)? {
                    let file = entry.map_err(TlsError::Io)?.path();
                    if !file.is_file() {
                        continue;
                    }
                    let data = std::fs::read(&file).map_err(TlsError::Io)?;
                    certs.extend(X509::stack_from_pem(&data).map_err(TlsError::BoringSSL)?);
                }
                if certs.is_empty() {
                    return Err(TlsError::InvalidParameter(format!(
                        "no PEM certificates found in directory: {}",
                        path.display()
                    ))
                    .into());
                }
                certs
            }
            RootCertificate::PemFileOrDirectory(path) => {
                let data = std::fs::read(path).map_err(TlsError::Io)?;
                X509::stack_from_pem(&data).map_err(TlsError::BoringSSL)?
            }
        };

        for c in certs {
            store_builder.add_cert(&c).map_err(TlsError::BoringSSL)?;
        }
        self.builder
            .set_verify_cert_store(store_builder.build())
            .map_err(TlsError::BoringSSL)?;

        Ok(self)
    }

    /// Load a private key into the SSL context immediately.
    pub fn with_private_key(mut self, key: Secret) -> Result<Self> {
        let pkey = {
            let data = read_secret(key)?;
            // Try DER first, fallback to PEM
            match PKey::private_key_from_der(&data) {
                Ok(k) => k,
                Err(_) => PKey::private_key_from_pem(&data).map_err(TlsError::BoringSSL)?,
            }
        };

        self.builder
            .set_private_key(&pkey)
            .map_err(TlsError::BoringSSL)?;

        Ok(self)
    }

    /// Load a certificate into the SSL context immediately.
    pub fn with_certificate(mut self, cert: Secret) -> Result<Self> {
        let x509 = {
            let data = read_secret(cert)?;
            // Try DER first, fallback to PEM
            match X509::from_der(&data) {
                Ok(c) => c,
                Err(_) => X509::from_pem(&data).map_err(TlsError::BoringSSL)?,
            }
        };

        self.builder
            .set_certificate(&x509)
            .map_err(TlsError::BoringSSL)?;

        Ok(self)
    }

    /// Set the cipher list for (D)TLS 1.2 ciphersuites.
    ///
    /// BoringSSL's (D)TLS 1.3 ciphersuites are fixed and cannot be
    /// restricted via `SSL_CTX_set_cipher_list`, so wolfSSL-style
    /// `TLS13-*` entries are dropped with a warning. Only the remaining
    /// TLS 1.2 entries are applied. For [`Method::TlsClient`] that means
    /// the list only takes effect if the server picks TLS 1.2.
    pub fn with_cipher_list(mut self, cipher_list: &str) -> Result<Self> {
        if self.method.is_v1_3() {
            tracing::warn!(
                "BoringSSL does not support cipher list restriction for (D)TLS 1.3, ignoring \"with_cipher_list\". The default cipher list and behavior in BoringSSL will be used."
            );
            return Ok(self);
        }

        // We remove all TLS1.3 ciphers and supply the rest to BoringSSL
        let entries: Vec<&str> = cipher_list.split(':').filter(|c| !c.is_empty()).collect();
        let tls12: Vec<&str> = entries
            .iter()
            .copied()
            .filter(|c| !c.starts_with("TLS13-"))
            .collect();
        if !tls12.is_empty() {
            self.builder
                .set_cipher_list(&tls12.join(":"))
                .map_err(TlsError::BoringSSL)?;
        }

        Ok(self)
    }

    /// Set the supported curve groups.
    pub fn with_groups(self, groups: &[CurveGroup]) -> Result<Self> {
        let group_ids = groups
            .iter()
            .map(|g| g.to_ssl_group())
            .collect::<std::result::Result<Vec<_>, TlsError>>()?;

        if !group_ids.is_empty() {
            // SAFETY: `builder.as_ptr()` is the SSL_CTX owned by this builder,
            // valid for the call. SSL_CTX_set1_group_ids copies the ids from the
            // slice (valid for its length) and does not retain the pointer.
            unsafe {
                let ctx_ptr = self.builder.as_ptr();
                let result = boring_sys::SSL_CTX_set1_group_ids(
                    ctx_ptr,
                    group_ids.as_ptr(),
                    group_ids.len(),
                );
                if result != 1 {
                    return Err(TlsError::BoringSSL(ErrorStack::get()).into());
                }
            }
        }

        Ok(self)
    }

    /// Register a TLS 1.3 key logger on the context.
    ///
    /// BoringSSL exposes keylog only at the `SSL_CTX` level
    /// (`SSL_CTX_set_keylog_callback`), so it is set on the context here and
    /// every session the context spawns inherits it. wolfSSL logs per session.
    #[cfg(feature = "debug")]
    pub fn with_key_logger(mut self, callback: Tls13SecretCallbacksArg) -> Self {
        self.builder
            .set_keylog_callback(move |_ssl, line| callback.wireshark_keylog(line.to_string()));
        self
    }

    /// Finalize and build the context.
    pub fn build(self) -> Context {
        #[allow(unused_mut)]
        let Self {
            mut builder,
            method,
        } = self;

        #[cfg(feature = "debug")]
        {
            crate::debug::attach_info_callback(&mut builder);
            crate::debug::attach_msg_callback(&mut builder);
        }

        Context {
            ssl_ctx: builder.build(),
            method,
        }
    }
}

/// Read bytes from a Secret enum variant.
fn read_secret(secret: Secret) -> std::result::Result<Zeroizing<Vec<u8>>, TlsError> {
    match secret {
        Secret::Asn1Buffer(buf) | Secret::PemBuffer(buf) => Ok(Zeroizing::new(buf.to_vec())),
        Secret::Asn1File(path) | Secret::PemFile(path) => std::fs::read(path)
            .map(Zeroizing::new)
            .map_err(TlsError::Io),
    }
}

/// BoringSSL context — holds a built `SslContext` ready to create sessions.
pub struct Context {
    pub(crate) ssl_ctx: SslContext,
    pub(crate) method: Method,
}

impl Context {
    /// Create a new session from this context
    pub fn new_session<IOCB>(
        &self,
        config: SessionConfig<IOCB>,
    ) -> std::result::Result<Session<IOCB>, super::NewSessionError>
    where
        IOCB: IOCallbacks,
    {
        Session::new(self, config).map_err(|e| super::NewSessionError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use crate::test_utils::mock::{root_cert, server_cert, server_key};
    use crate::{ContextBuilder, Method, RootCertificate, Secret};

    #[test]
    fn context_builder_all_methods() {
        // Every Method variant must construct a valid context without error.
        ContextBuilder::new(Method::TlsClient).unwrap().build();
        ContextBuilder::new(Method::TlsClientV1_2).unwrap().build();
        ContextBuilder::new(Method::TlsClientV1_3).unwrap().build();
        ContextBuilder::new(Method::TlsServerV1_3).unwrap().build();
        ContextBuilder::new(Method::DtlsClientV1_3).unwrap().build();
        ContextBuilder::new(Method::DtlsServerV1_3).unwrap().build();
    }

    #[test]
    fn with_root_certificate_pem_buffer() {
        ContextBuilder::new(Method::TlsClientV1_3)
            .unwrap()
            .with_root_certificate(RootCertificate::PemBuffer(root_cert()))
            .unwrap()
            .build();
    }

    #[test]
    fn with_certificate_and_private_key() {
        ContextBuilder::new(Method::TlsServerV1_3)
            .unwrap()
            .with_certificate(Secret::PemBuffer(server_cert()))
            .unwrap()
            .with_private_key(Secret::PemBuffer(server_key()))
            .unwrap()
            .build();
    }

    #[test]
    fn with_groups_empty() {
        // An empty slice is a no-op and must succeed.
        ContextBuilder::new(Method::TlsClientV1_3)
            .unwrap()
            .with_groups(&[])
            .unwrap()
            .build();
    }

    #[test]
    fn try_when_branches() {
        // true branch: the closure is called and cert is loaded successfully.
        ContextBuilder::new(Method::TlsClientV1_3)
            .unwrap()
            .try_when(true, |b| {
                b.with_root_certificate(RootCertificate::PemBuffer(root_cert()))
            })
            .unwrap()
            .build();

        // false branch: the closure must NOT be called.
        ContextBuilder::new(Method::TlsClientV1_3)
            .unwrap()
            .try_when(false, |_b| {
                panic!("false branch must not invoke the closure")
            })
            .unwrap()
            .build();
    }

    #[test]
    fn try_when_some_branches() {
        // Some: closure is invoked with the contained value.
        ContextBuilder::new(Method::TlsClientV1_3)
            .unwrap()
            .try_when_some(Some(root_cert()), |b, cert| {
                b.with_root_certificate(RootCertificate::PemBuffer(cert))
            })
            .unwrap()
            .build();

        // None: closure must NOT be called.
        let no_cert: Option<&[u8]> = None;
        ContextBuilder::new(Method::TlsClientV1_3)
            .unwrap()
            .try_when_some(no_cert, |_b, _cert| {
                panic!("None branch must not invoke the closure")
            })
            .unwrap()
            .build();
    }

    #[test]
    fn with_cipher_list_applied_for_tls12_client() {
        // Mixing TLS13-* and 1.2 entries should still build (with_cipher_list should remove the TLS1.3)
        ContextBuilder::new(Method::TlsClientV1_2)
            .unwrap()
            .with_cipher_list("TLS13-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384")
            .unwrap()
            .build();

        // An invalid cipher list must be rejected rather than silently ignored.
        assert!(
            ContextBuilder::new(Method::TlsClientV1_2)
                .unwrap()
                .with_cipher_list("NOT-A-REAL-CIPHER")
                .is_err()
        );
    }

    #[test]
    fn with_cipher_list_ignores_tls13_only_list() {
        // Pure TLS13-* lists (the core stream defaults) must be ignored
        // entirely rather than producing an empty-list error.
        for method in [Method::TlsClientV1_3, Method::TlsClientV1_2] {
            ContextBuilder::new(method)
                .unwrap()
                .with_cipher_list("TLS13-AES256-GCM-SHA384")
                .unwrap()
                .build();
        }
    }

    #[test]
    fn is_dtls_classification() {
        let dtls_ctx = ContextBuilder::new(Method::DtlsClientV1_3).unwrap().build();
        assert!(
            dtls_ctx.method.is_dtls(),
            "DtlsClientV1_3 should report is_dtls()=true"
        );

        let tls_ctx = ContextBuilder::new(Method::TlsClientV1_3).unwrap().build();
        assert!(
            !tls_ctx.method.is_dtls(),
            "TlsClientV1_3 should report is_dtls()=false"
        );
    }
}
