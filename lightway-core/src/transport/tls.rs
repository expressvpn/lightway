//! TLS over a stream, or DTLS over datagrams, through the
//! backend selected at build time.

mod io_adapter;

use std::time::Duration;

use bytes::BytesMut;

use super::{
    ClientKeyShare, ClientTransportArgs, ClientTransportFactory, Delivery, Poll, PollResult,
    Transport, TransportArgs, TransportCaps, TransportError,
};
use crate::tls::{ErrorKind, ProtocolVersion, Session};
use crate::{
    BuilderPredicates, Cipher, ConnectionType, MAX_DTLS_HEADER_SIZE, RootCertificate, Secret,
};
use io_adapter::TlsIOAdapter;

/// An error while building a TLS factory.
#[derive(Debug, thiserror::Error)]
pub enum TlsFactoryError {
    /// Failed to create the TLS context builder
    #[error("TLS Error: {0}")]
    FailedNew(#[from] crate::tls::NewContextBuilderError),

    /// A TLS error occurred
    #[error("TLS Error: {0}")]
    Tls(#[from] crate::tls::Error),
}

/// server curves when PQC is not enabled, in decreasing order of preference.
const SERVER_CURVE_BASE_GROUPS: &[crate::tls::CurveGroup] = &[
    crate::tls::CurveGroup::EccSecp256R1,
    crate::tls::CurveGroup::EccX25519,
];

const SERVER_CURVE_PQC_GROUPS: &[crate::tls::CurveGroup] = &[
    #[cfg(wolfssl)]
    crate::tls::CurveGroup::P521MLKEM1024,
    #[cfg(wolfssl)]
    crate::tls::CurveGroup::P521KyberLevel5,
    crate::tls::CurveGroup::X25519MLKEM768,
    #[cfg(wolfssl)]
    crate::tls::CurveGroup::P256MLKEM512,
    #[cfg(wolfssl)]
    crate::tls::CurveGroup::P256KyberLevel1,
    crate::tls::CurveGroup::EccSecp256R1,
    crate::tls::CurveGroup::EccX25519,
];

/// Builds [`TlsClientFactory`].
pub struct TlsClientFactoryBuilder {
    tls_ctx: crate::tls::ContextBuilder,
    connection_type: ConnectionType,
    #[cfg(all(feature = "debug", wolfssl))]
    key_logger: Option<crate::tls::Tls13SecretCallbacksArg>,
}

impl TlsClientFactoryBuilder {
    /// Sets the cipher which should be used for Lightway connection.
    /// See [`Cipher`].
    ///
    /// BoringSSL does not support restricting the cipher suites for TLS 1.3
    /// or DTLS 1.3, so with the `boringssl` backend this does nothing and
    /// BoringSSL picks the cipher based on AES hardware support.
    pub fn with_cipher(self, cipher: Cipher) -> Result<Self, TlsFactoryError> {
        cfg_select! {
            boringssl => {
                // Every connection builds a context, so only log this once.
                static LOGGED: std::sync::Once = std::sync::Once::new();
                LOGGED.call_once(|| {
                    tracing::info!(
                        ?cipher,
                        "Using BoringSSL, which picks the cipher itself; the configured cipher is ignored"
                    );
                });
                Ok(self)
            }
            _ => {
                let tls_ctx = self
                    .tls_ctx
                    .with_cipher_list(cipher.as_cipher_list(self.connection_type))?;
                Ok(Self { tls_ctx, ..self })
            }
        }
    }

    /// Enable post-quantum cryptography by configuring PQC curve groups.
    ///
    /// On BoringSSL this sets the context's supported_groups to the PQ list
    /// so a per-connection PQ key share can be offered. On wolfSSL it is a
    /// no-op: PQ groups are configured per session instead.
    pub fn enable_pq_crypto(self) -> Result<Self, TlsFactoryError> {
        #[cfg(boringssl)]
        let tls_ctx = self.tls_ctx.with_groups(SERVER_CURVE_PQC_GROUPS)?;
        #[cfg(wolfssl)]
        let tls_ctx = self.tls_ctx;
        Ok(Self { tls_ctx, ..self })
    }

    /// Register a TLS key logger.
    ///
    /// BoringSSL exposes keylog only at the SSL_CTX level, so the callback is
    /// set on the context here. wolfSSL logs per session, so the callback is
    /// stored and applied to each session the factory creates.
    #[cfg(feature = "debug")]
    pub fn with_key_logger(self, keylog: crate::tls::Tls13SecretCallbacksArg) -> Self {
        #[cfg(boringssl)]
        {
            Self {
                tls_ctx: self.tls_ctx.with_key_logger(keylog),
                ..self
            }
        }
        #[cfg(wolfssl)]
        {
            Self {
                key_logger: Some(keylog),
                ..self
            }
        }
    }

    /// Finalize the builder.
    pub fn build(self) -> TlsClientFactory {
        TlsClientFactory {
            tls_ctx: self.tls_ctx.build(),
            connection_type: self.connection_type,
            #[cfg(all(feature = "debug", wolfssl))]
            key_logger: self.key_logger,
        }
    }
}

impl BuilderPredicates for TlsClientFactoryBuilder {
    type Error = TlsFactoryError;
}

/// Builds a TLS or DTLS transport for each client connection.
pub struct TlsClientFactory {
    tls_ctx: crate::tls::Context,
    connection_type: ConnectionType,
    #[cfg(all(feature = "debug", wolfssl))]
    key_logger: Option<crate::tls::Tls13SecretCallbacksArg>,
}

impl TlsClientFactory {
    /// Start building a factory that verifies the server against `root_ca`.
    pub fn builder(
        connection_type: ConnectionType,
        root_ca: RootCertificate,
    ) -> Result<TlsClientFactoryBuilder, TlsFactoryError> {
        let protocol = match connection_type {
            ConnectionType::Stream => crate::tls::Method::TlsClientV1_3,
            ConnectionType::Datagram => crate::tls::Method::DtlsClientV1_3,
        };

        let tls_ctx = crate::tls::ContextBuilder::new(protocol)?.with_root_certificate(root_ca)?;
        // BoringSSL picks the (D)TLS 1.3 cipher itself based on AES hardware
        // support, and does not allow restricting it.
        let tls_ctx = cfg_select! {
            boringssl => tls_ctx,
            _ => tls_ctx.with_cipher_list(Cipher::default().as_cipher_list(connection_type))?,
        };

        Ok(TlsClientFactoryBuilder {
            tls_ctx,
            connection_type,
            #[cfg(all(feature = "debug", wolfssl))]
            key_logger: None,
        })
    }
}

impl ClientTransportFactory for TlsClientFactory {
    fn connect(
        &self,
        args: TransportArgs,
        client: ClientTransportArgs,
    ) -> Result<Box<dyn Transport>, TransportError> {
        let connection_type = self.connection_type;
        let key_share = match client.key_share {
            ClientKeyShare::Default => None,
            ClientKeyShare::Group(k) => Some(crate::tls::KeyShareOffer::Group(k.as_curve_group())),
            ClientKeyShare::Empty => Some(crate::tls::KeyShareOffer::Empty),
        };
        let io = TlsIOAdapter {
            aggressive_send: connection_type.is_datagram(),
            ..Default::default()
        };
        let config = crate::tls::SessionConfig::new(io)
            .when(connection_type.is_datagram(), |s| {
                s.with_dtls_mtu(record_size(&args) as u16)
                    .with_dtls_nonblocking(true)
            })
            .when_some(client.domain_name.as_deref(), |s, dn| {
                s.with_checked_domain_name(dn)
            })
            .when_some(client.sni.as_deref(), |s, sni| s.with_sni(sni))
            .when_some(key_share, |s, ks| s.with_key_share(ks));

        // wolfSSL logs TLS secrets per session, so apply the factory's key
        // logger (if set) to this session.
        #[cfg(all(feature = "debug", wolfssl))]
        let config = match self.key_logger.clone() {
            Some(k) => config.with_key_logger(k),
            None => config,
        };

        let session = self
            .tls_ctx
            .new_session(config)
            .map_err(|e| TransportError::new(true, e))?;
        Ok(Box::new(TlsTransport::new(
            session,
            connection_type,
            record_size(&args),
        )))
    }
}

/// Builds a TLS or DTLS transport for each accepted server connection.
pub struct TlsServerFactory {
    tls_ctx: crate::tls::Context,
    connection_type: ConnectionType,
}

impl TlsServerFactory {
    /// Build a factory that presents `server_cert`. `pqc` adds the
    /// post-quantum key exchange groups.
    pub fn new(
        connection_type: ConnectionType,
        server_cert: Secret,
        server_key: Secret,
        pqc: bool,
    ) -> Result<Self, TlsFactoryError> {
        let protocol = match connection_type {
            ConnectionType::Stream => crate::tls::Method::TlsServerV1_3,
            ConnectionType::Datagram => crate::tls::Method::DtlsServerV1_3,
        };

        let cipher_list = match connection_type {
            ConnectionType::Stream => "TLS13-AES256-GCM-SHA384:TLS13-CHACHA20-POLY1305-SHA256",
            ConnectionType::Datagram => "TLS13-CHACHA20-POLY1305-SHA256:TLS13-AES256-GCM-SHA384",
        };

        let tls_ctx = crate::tls::ContextBuilder::new(protocol)?
            .with_private_key(server_key)?
            .with_certificate(server_cert)?
            .with_groups(if pqc {
                SERVER_CURVE_PQC_GROUPS
            } else {
                SERVER_CURVE_BASE_GROUPS
            })?
            .with_cipher_list(cipher_list)?;

        Ok(Self {
            tls_ctx: tls_ctx.build(),
            connection_type,
        })
    }

    /// Build a transport for one accepted peer.
    pub fn accept(&self, args: TransportArgs) -> Result<Box<dyn Transport>, TransportError> {
        let connection_type = self.connection_type;
        let io = TlsIOAdapter::default();
        let config = crate::tls::SessionConfig::new(io).when(connection_type.is_datagram(), |s| {
            s.with_dtls_mtu(record_size(&args) as u16)
                .with_dtls_nonblocking(true)
                .with_dtls13_allow_ch_frag(true)
        });

        let session = self
            .tls_ctx
            .new_session(config)
            .map_err(|e| TransportError::new(true, e))?;
        Ok(Box::new(TlsTransport::new(
            session,
            connection_type,
            record_size(&args),
        )))
    }
}

/// The largest record for the outside packets of `args`. The
/// encapsulation puts the wire header in front of each record.
const fn record_size(args: &TransportArgs) -> usize {
    args.max_udp_payload
        .saturating_sub(crate::wire::Header::WIRE_SIZE)
}

/// Default MTU size for DTLS payload (max DTLS record less DTLS overheads)
#[cfg(test)]
pub(crate) const fn max_dtls_mtu(outside_mtu: usize) -> usize {
    record_size(&TransportArgs {
        max_udp_payload: crate::encapsulation::max_udp_payload(outside_mtu),
    })
    .saturating_sub(MAX_DTLS_HEADER_SIZE)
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

pub(crate) struct TlsTransport {
    session: Session<TlsIOAdapter>,
    connection_type: ConnectionType,
    max_record_size: usize,
    online: bool,
}

impl TlsTransport {
    pub(crate) fn new(
        session: Session<TlsIOAdapter>,
        connection_type: ConnectionType,
        max_record_size: usize,
    ) -> Self {
        Self {
            session,
            connection_type,
            max_record_size,
            online: false,
        }
    }

    /// Every error ends a stream. On datagrams only these errors end
    /// the connection.
    fn error(&self, err: crate::tls::Error) -> TransportError {
        use crate::tls::Error::Fatal;
        let fatal = !self.connection_type.is_datagram()
            || matches!(
                err,
                Fatal(ErrorKind::DomainNameMismatch)
                    | Fatal(ErrorKind::DuplicateMessage)
                    | Fatal(ErrorKind::PeerClosed)
                    | Fatal(ErrorKind::CaCertNotAvailable)
            );
        #[cfg(wolfssl)]
        let fatal = fatal || matches!(err, Fatal(ErrorKind::PeerFatalAlert));
        TransportError::new(fatal, err)
    }

    /// The backend can return application data outside a read, for
    /// example to a DTLS 1.3 client that waits for the ACK of its
    /// Finished. Count it and drop it, and report `Pending` so that the
    /// connection retries the operation. During the handshake no frame
    /// is lost: the server sends none before the auth request, and the
    /// client sends that only when the handshake is `Ready`.
    fn poll<T>(&mut self, poll: crate::tls::Poll<T>) -> Poll<T> {
        match poll {
            crate::tls::Poll::Ready(t) => Poll::Ready(t),
            crate::tls::Poll::PendingRead | crate::tls::Poll::PendingWrite => Poll::Pending,
            crate::tls::Poll::AppData(_) => {
                crate::metrics::tls_appdata(&self.session.version());
                Poll::Pending
            }
        }
    }
}

impl Transport for TlsTransport {
    fn caps(&self) -> TransportCaps {
        let datagram = self.connection_type.is_datagram();
        TransportCaps {
            delivery: if datagram {
                Delivery::Datagram {
                    wire_header: true,
                    reliable_control: false,
                }
            } else {
                Delivery::Stream
            },
            supports_roaming: datagram,
        }
    }

    fn max_frame_payload(&self) -> usize {
        self.max_record_size.saturating_sub(MAX_DTLS_HEADER_SIZE)
    }

    fn handshake(&mut self) -> PollResult<()> {
        let poll = self.session.try_negotiate().map_err(|e| self.error(e))?;
        Ok(self.poll(poll))
    }

    fn feed(&mut self, buf: &[u8]) {
        self.session.io_cb_mut().recv_buf.extend_from_slice(buf);
    }

    fn packet_done(&mut self) {
        // RFC6347 mandates each datagram should have full record and one TLS record cannot span
        // over multiple datagrams
        // https://datatracker.ietf.org/doc/html/rfc6347#section-4.1.2.6
        if self.connection_type.is_datagram() {
            self.session.io_cb_mut().recv_buf.clear();
        }
    }

    fn read(&mut self, into: &mut BytesMut) -> PollResult<usize> {
        match self.session.try_read(into).map_err(|e| self.error(e))? {
            // Here AppData is frame bytes. It must reach `into`, which
            // `poll` does not do.
            crate::tls::Poll::AppData(data) => {
                crate::metrics::tls_appdata(&self.session.version());
                into.extend_from_slice(&data);
                Ok(Poll::Ready(data.len()))
            }
            poll => Ok(self.poll(poll)),
        }
    }

    /// The I/O callback takes every record, so the session never waits
    /// for the outside path and writes the whole frame. After the
    /// handshake it never waits for a read either.
    fn write(&mut self, frame: &mut BytesMut) -> Result<(), TransportError> {
        let poll = self.session.try_write(frame).map_err(|e| self.error(e))?;
        match self.poll(poll) {
            Poll::Ready(_) => {
                debug_assert!(frame.is_empty(), "a write consumes the whole frame");
                Ok(())
            }
            Poll::Pending => Err(TransportError::new(false, "frame write did not complete")),
        }
    }

    fn poll_transmit(&mut self) -> Option<BytesMut> {
        self.session.io_cb_mut().pop_record()
    }

    fn shutdown(&mut self) {
        let _ = self.session.try_shutdown();
    }

    fn key_update(&mut self) -> PollResult<()> {
        let poll = self
            .session
            .try_trigger_update_key()
            .map_err(|e| self.error(e))?;
        Ok(self.poll(poll))
    }

    fn key_update_pending(&mut self) -> bool {
        self.session.is_update_keys_pending()
    }

    fn tick_interval(&mut self) -> Option<Duration> {
        if !self.connection_type.is_datagram()
            || (self.online && !self.session.is_update_keys_pending())
        {
            return None;
        }
        let mut interval = self.session.dtls_current_timeout() / TLS_TICK_INTERVAL_DIVISOR;
        if matches!(self.session.version(), ProtocolVersion::DtlsV1_3)
            && self.session.dtls13_use_quick_timeout()
        {
            interval /= TLS_TICK_DTLS13_QUICK_TIMEOUT_DIVISOR;
        }
        Some(interval)
    }

    fn has_timed_out(&mut self) -> bool {
        self.connection_type.is_datagram()
            && matches!(
                self.session.dtls_has_timed_out(),
                crate::tls::Poll::Ready(true)
            )
    }

    fn protocol_version(&mut self) -> ProtocolVersion {
        self.session.version()
    }

    fn current_cipher(&mut self) -> Option<String> {
        self.session.get_current_cipher_name()
    }

    fn current_curve(&mut self) -> Option<String> {
        self.session.get_current_curve_name()
    }

    /// Aggressive send covers the handshake and the auth exchange, so
    /// it ends here and not when the TLS handshake completes.
    fn online(&mut self) {
        self.session.io_cb_mut().aggressive_send = false;
        self.online = true;
    }
}
