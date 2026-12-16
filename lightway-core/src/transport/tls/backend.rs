//! What the TLS transport needs from a TLS backend. Each backend module
//! implements these traits by forwarding to its crate.

use std::time::Duration;

use bytes::{Bytes, BytesMut};

use super::TlsFactoryError;
use super::io_adapter::TlsIOAdapter;
use crate::transport::{ClientKeyShare, TransportError};
use crate::{Cipher, ConnectionType, KeyShare, ProtocolVersion, RootCertificate, Secret};

/// A TLS backend that the build includes.
pub(crate) trait Backend: 'static {
    /// The key share that a client with PQ crypto offers when its
    /// connection names none.
    const DEFAULT_KEY_SHARE: KeyShare;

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
    fn with_cipher_list(self, cipher_list: &str) -> Result<Self, TlsFactoryError>;

    /// The groups of a server, with the PQC groups when `pqc` is set.
    fn with_server_groups(self, pqc: bool) -> Result<Self, TlsFactoryError>;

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
    /// `Some` on a datagram connection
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
    /// Application data that the backend returns outside a read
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

/// Implements the parts of a backend that only forward to its crate. The
/// `wolfssl` and `boringssl` crates have the same API, so these parts
/// differ only in the crate name.
macro_rules! forward_to_crate {
    ($tls:ident, fatal_on_datagram: [$($fatal:ident),+ $(,)?]) => {
        impl From<$tls::NewContextBuilderError> for super::TlsFactoryError {
            fn from(e: $tls::NewContextBuilderError) -> Self {
                Self::FailedNew(Box::new(e))
            }
        }

        impl From<$tls::Error> for super::TlsFactoryError {
            fn from(e: $tls::Error) -> Self {
                Self::Tls(Box::new(e))
            }
        }

        impl $tls::IOCallbacks for super::io_adapter::TlsIOAdapter {
            fn recv(&mut self, buf: &mut [u8]) -> $tls::IOCallbackResult<usize> {
                match self.take_received(buf) {
                    Some(n) => $tls::IOCallbackResult::Ok(n),
                    None => $tls::IOCallbackResult::WouldBlock,
                }
            }

            fn send(&mut self, buf: &[u8]) -> $tls::IOCallbackResult<usize> {
                self.push_record(buf);
                $tls::IOCallbackResult::Ok(buf.len())
            }
        }

        impl super::backend::Session for $tls::Session<super::io_adapter::TlsIOAdapter> {
            type Error = $tls::Error;

            fn is_fatal_on_datagram(err: &$tls::Error) -> bool {
                matches!(err, $tls::Error::Fatal($($tls::ErrorKind::$fatal)|+))
            }

            fn try_negotiate(&mut self) -> Result<super::backend::TlsPoll<()>, $tls::Error> {
                $tls::Session::try_negotiate(self).map(poll)
            }

            fn try_read(
                &mut self,
                buf: &mut bytes::BytesMut,
            ) -> Result<super::backend::TlsPoll<usize>, $tls::Error> {
                $tls::Session::try_read(self, buf).map(poll)
            }

            fn try_write(
                &mut self,
                buf: &mut bytes::BytesMut,
            ) -> Result<super::backend::TlsPoll<usize>, $tls::Error> {
                $tls::Session::try_write(self, buf).map(poll)
            }

            fn try_shutdown(&mut self) {
                let _ = $tls::Session::try_shutdown(self);
            }

            fn try_trigger_update_key(
                &mut self,
            ) -> Result<super::backend::TlsPoll<()>, $tls::Error> {
                $tls::Session::try_trigger_update_key(self).map(poll)
            }

            fn is_update_keys_pending(&mut self) -> bool {
                $tls::Session::is_update_keys_pending(self)
            }

            fn dtls_current_timeout(&mut self) -> std::time::Duration {
                $tls::Session::dtls_current_timeout(self)
            }

            fn dtls13_use_quick_timeout(&mut self) -> bool {
                $tls::Session::dtls13_use_quick_timeout(self)
            }

            fn dtls_has_timed_out(&mut self) -> bool {
                matches!(
                    $tls::Session::dtls_has_timed_out(self),
                    $tls::Poll::Ready(true)
                )
            }

            fn version(&mut self) -> $crate::ProtocolVersion {
                match $tls::Session::version(self) {
                    $tls::ProtocolVersion::TlsV1_2 => $crate::ProtocolVersion::TlsV1_2,
                    $tls::ProtocolVersion::TlsV1_3 => $crate::ProtocolVersion::TlsV1_3,
                    $tls::ProtocolVersion::DtlsV1_3 => $crate::ProtocolVersion::DtlsV1_3,
                    _ => $crate::ProtocolVersion::Unknown,
                }
            }

            fn current_cipher(&mut self) -> Option<String> {
                $tls::Session::get_current_cipher_name(self)
            }

            fn current_curve(&mut self) -> Option<String> {
                $tls::Session::get_current_curve_name(self)
            }

            fn io(&mut self) -> &mut super::io_adapter::TlsIOAdapter {
                $tls::Session::io_cb_mut(self)
            }
        }

        fn poll<T>(poll: $tls::Poll<T>) -> super::backend::TlsPoll<T> {
            match poll {
                $tls::Poll::Ready(t) => super::backend::TlsPoll::Ready(t),
                $tls::Poll::PendingRead | $tls::Poll::PendingWrite => {
                    super::backend::TlsPoll::Pending
                }
                $tls::Poll::AppData(data) => super::backend::TlsPoll::AppData(data),
            }
        }

        fn root_certificate(root_ca: $crate::RootCertificate<'_>) -> $tls::RootCertificate<'_> {
            match root_ca {
                $crate::RootCertificate::PemBuffer(b) => $tls::RootCertificate::PemBuffer(b),
                $crate::RootCertificate::Asn1Buffer(b) => $tls::RootCertificate::Asn1Buffer(b),
                $crate::RootCertificate::PemFileOrDirectory(p) => {
                    $tls::RootCertificate::PemFileOrDirectory(p)
                }
            }
        }

        fn secret(secret: $crate::Secret<'_>) -> $tls::Secret<'_> {
            match secret {
                $crate::Secret::Asn1Buffer(b) => $tls::Secret::Asn1Buffer(b),
                $crate::Secret::Asn1File(p) => $tls::Secret::Asn1File(p),
                $crate::Secret::PemBuffer(b) => $tls::Secret::PemBuffer(b),
                $crate::Secret::PemFile(p) => $tls::Secret::PemFile(p),
            }
        }

        /// Gives the crate the key log callback of the core.
        #[cfg(feature = "debug")]
        struct KeyLogger($crate::tls::Tls13SecretCallbacksArg);

        #[cfg(feature = "debug")]
        impl $tls::Tls13SecretCallbacks for KeyLogger {
            fn wireshark_keylog(&self, secret: String) {
                self.0.wireshark_keylog(secret)
            }
        }
    };
}
pub(super) use forward_to_crate;
