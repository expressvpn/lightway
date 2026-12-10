//! The TLS transport, generic over the [`Library`] it runs on.

use std::time::Duration;

use bytes::BytesMut;

use super::io_adapter::TlsIOAdapter;
use super::library::{Context, ContextBuilder, Library, Session, SessionOptions, TlsPoll};
use super::{
    ClientBuilder, ServerTransportFactory, TLS_TICK_DTLS13_QUICK_TIMEOUT_DIVISOR,
    TLS_TICK_INTERVAL_DIVISOR, TlsFactoryError, record_size,
};
use crate::transport::{
    ClientTransportArgs, ClientTransportFactory, Delivery, Poll, PollResult, Transport,
    TransportArgs, TransportCaps, TransportError,
};
use crate::{
    Cipher, ConnectionType, MAX_DTLS_HEADER_SIZE, ProtocolVersion, RootCertificate, Secret,
};

pub(crate) struct ClientFactoryBuilder<L: Library> {
    tls_ctx: L::ContextBuilder,
    connection_type: ConnectionType,
}

impl<L: Library> ClientFactoryBuilder<L> {
    pub(crate) fn new(
        connection_type: ConnectionType,
        root_ca: RootCertificate,
    ) -> Result<Self, TlsFactoryError> {
        let tls_ctx = L::ContextBuilder::new_client(connection_type)?
            .with_root_certificate(root_ca)?
            .with_cipher(Cipher::default(), connection_type)?;
        Ok(Self {
            tls_ctx,
            connection_type,
        })
    }
}

impl<L: Library> ClientBuilder for ClientFactoryBuilder<L> {
    fn with_cipher(
        self: Box<Self>,
        cipher: Cipher,
    ) -> Result<Box<dyn ClientBuilder>, TlsFactoryError> {
        let tls_ctx = self.tls_ctx.with_cipher(cipher, self.connection_type)?;
        Ok(Box::new(Self { tls_ctx, ..*self }))
    }

    fn enable_pq_crypto(self: Box<Self>) -> Result<Box<dyn ClientBuilder>, TlsFactoryError> {
        let tls_ctx = self.tls_ctx.enable_pq_crypto()?;
        Ok(Box::new(Self { tls_ctx, ..*self }))
    }

    #[cfg(feature = "debug")]
    fn with_key_logger(
        self: Box<Self>,
        keylog: crate::tls::Tls13SecretCallbacksArg,
    ) -> Box<dyn ClientBuilder> {
        let tls_ctx = self.tls_ctx.with_key_logger(keylog);
        Box::new(Self { tls_ctx, ..*self })
    }

    fn build(self: Box<Self>) -> Box<dyn ClientTransportFactory> {
        Box::new(ClientFactory::<L> {
            tls_ctx: self.tls_ctx.build(),
            connection_type: self.connection_type,
        })
    }
}

pub(crate) struct ClientFactory<L: Library> {
    tls_ctx: L::Context,
    connection_type: ConnectionType,
}

impl<L: Library> ClientTransportFactory for ClientFactory<L> {
    fn connect(
        &self,
        args: TransportArgs,
        client: ClientTransportArgs,
    ) -> Result<Box<dyn Transport>, TransportError> {
        let connection_type = self.connection_type;
        let io = TlsIOAdapter {
            aggressive_send: connection_type.is_datagram(),
            ..Default::default()
        };
        let options = SessionOptions {
            dtls_mtu: connection_type
                .is_datagram()
                .then_some(record_size(&args) as u16),
            dtls13_allow_ch_frag: false,
            domain_name: client.domain_name.as_deref(),
            sni: client.sni.as_deref(),
            key_share: client.key_share,
        };
        let session = self.tls_ctx.new_session(io, options)?;
        Ok(Box::new(TlsTransport::new(
            session,
            connection_type,
            record_size(&args),
        )))
    }
}

pub(crate) struct ServerFactory<L: Library> {
    tls_ctx: L::Context,
    connection_type: ConnectionType,
}

impl<L: Library> ServerFactory<L> {
    pub(crate) fn new(
        connection_type: ConnectionType,
        server_cert: Secret,
        server_key: Secret,
        pqc: bool,
    ) -> Result<Self, TlsFactoryError> {
        let cipher_list = match connection_type {
            ConnectionType::Stream => "TLS13-AES256-GCM-SHA384:TLS13-CHACHA20-POLY1305-SHA256",
            ConnectionType::Datagram => "TLS13-CHACHA20-POLY1305-SHA256:TLS13-AES256-GCM-SHA384",
        };

        let tls_ctx = L::ContextBuilder::new_server(connection_type)?
            .with_private_key(server_key)?
            .with_certificate(server_cert)?
            .with_server_groups(pqc)?
            .with_cipher_list(cipher_list)?;

        Ok(Self {
            tls_ctx: tls_ctx.build(),
            connection_type,
        })
    }
}

impl<L: Library> ServerTransportFactory for ServerFactory<L> {
    fn accept(&self, args: TransportArgs) -> Result<Box<dyn Transport>, TransportError> {
        let connection_type = self.connection_type;
        let options = SessionOptions {
            dtls_mtu: connection_type
                .is_datagram()
                .then_some(record_size(&args) as u16),
            dtls13_allow_ch_frag: connection_type.is_datagram(),
            domain_name: None,
            sni: None,
            key_share: Default::default(),
        };
        let session = self.tls_ctx.new_session(TlsIOAdapter::default(), options)?;
        Ok(Box::new(TlsTransport::new(
            session,
            connection_type,
            record_size(&args),
        )))
    }
}

struct TlsTransport<S: Session> {
    session: S,
    connection_type: ConnectionType,
    max_record_size: usize,
    online: bool,
}

impl<S: Session> TlsTransport<S> {
    fn new(session: S, connection_type: ConnectionType, max_record_size: usize) -> Self {
        Self {
            session,
            connection_type,
            max_record_size,
            online: false,
        }
    }

    /// Every error ends a stream. On datagrams only some errors end the
    /// connection.
    fn error(&self, err: S::Error) -> TransportError {
        let fatal = !self.connection_type.is_datagram() || S::is_fatal_on_datagram(&err);
        TransportError::new(fatal, err)
    }

    /// The library can return application data outside a read, for
    /// example to a DTLS 1.3 client that waits for the ACK of its
    /// Finished. Count it and drop it, and report `Pending` so that the
    /// connection retries the operation. During the handshake no frame
    /// is lost: the server sends none before the auth request, and the
    /// client sends that only when the handshake is `Ready`.
    fn poll<T>(&mut self, poll: TlsPoll<T>) -> Poll<T> {
        match poll {
            TlsPoll::Ready(t) => Poll::Ready(t),
            TlsPoll::Pending => Poll::Pending,
            TlsPoll::AppData(_) => {
                crate::metrics::tls_appdata(&self.session.version());
                Poll::Pending
            }
        }
    }
}

impl<S: Session> Transport for TlsTransport<S> {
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
        self.max_record_size - MAX_DTLS_HEADER_SIZE
    }

    fn handshake(&mut self) -> PollResult<()> {
        let poll = self.session.try_negotiate().map_err(|e| self.error(e))?;
        Ok(self.poll(poll))
    }

    fn feed(&mut self, buf: &[u8]) {
        self.session.io().recv_buf.extend_from_slice(buf);
    }

    fn packet_done(&mut self) {
        // RFC6347 mandates each datagram should have full record and one TLS record cannot span
        // over multiple datagrams
        // https://datatracker.ietf.org/doc/html/rfc6347#section-4.1.2.6
        if self.connection_type.is_datagram() {
            self.session.io().recv_buf.clear();
        }
    }

    fn read(&mut self, into: &mut BytesMut) -> PollResult<usize> {
        match self.session.try_read(into).map_err(|e| self.error(e))? {
            // Here AppData is frame bytes. It must reach `into`, which
            // `poll` does not do.
            TlsPoll::AppData(data) => {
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
        self.session.io().pop_record()
    }

    fn shutdown(&mut self) {
        self.session.try_shutdown();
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
        self.connection_type.is_datagram() && self.session.dtls_has_timed_out()
    }

    fn protocol_version(&mut self) -> ProtocolVersion {
        self.session.version()
    }

    fn current_cipher(&mut self) -> Option<String> {
        self.session.current_cipher()
    }

    fn current_curve(&mut self) -> Option<String> {
        self.session.current_curve()
    }

    /// Aggressive send covers the handshake and the auth exchange, so
    /// it ends here and not when the TLS handshake completes.
    fn online(&mut self) {
        self.session.io().aggressive_send = false;
        self.online = true;
    }
}
