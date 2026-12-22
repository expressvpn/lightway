use std::num::NonZeroU16;

use bytes::Bytes;
use rand::distr::{Distribution, StandardUniform};
use thiserror::Error;

use crate::{
    AuthMethod, BuilderPredicates, ClientContext, ClientKeyShare, ClientTransportArgs, Connection,
    KeyShare, MAX_OUTSIDE_MTU, MIN_OUTSIDE_MTU, OutsideIOSendCallbackArg, PacketDecoderType,
    PacketEncoderType, ServerContext, ServerIpPoolArg, ServerTransportBuilder, TransportArgs,
    TransportError, Version,
    connection::{EventCallbackArg, dplpmtud, fragment_map::FragmentMap, key_update},
    context::ServerAuthArg,
    encapsulation::max_udp_payload,
    plugin::PluginFactoryError,
    wire::{AuthRequestWithExtensions, SessionId},
};

use super::{ConnectionError, ConnectionMode, NewConnectionArgs, PluginList};

/// An error while building a [`Connection`] via [`ClientConnectionBuilder`]
/// or [`ServerConnectionBuilder`].
#[derive(Debug, Error)]
pub enum ConnectionBuilderError {
    /// No auth method was provided for client connection.
    #[error("An Auth method is required")]
    AuthRequired,
    /// Protocol version
    #[error("Connection uses unsupported protocol version {0}")]
    UnsupportedProtocolVersion(Version),
    /// Invalid Outside MTU
    #[error("Unsupported Outside MTU: {0}")]
    UnsupportedOutsideMtu(usize),
    /// Failed to build the transport
    #[error("Transport Error: {0}")]
    Transport(#[from] TransportError),
    /// Plugin factory error occurred
    #[error("PluginFactory Error: {0}")]
    PluginFactory(#[from] PluginFactoryError),
    /// Failed to connect the stream
    #[error("Connection Error: {0}")]
    FailedConnect(#[from] ConnectionError),
}

type ConnectionBuilderResult<T> = Result<T, ConnectionBuilderError>;

/// Builder for a client  [`Connection`].
pub struct ClientConnectionBuilder<AppState> {
    ctx: ClientContext<AppState>,
    outside_io: OutsideIOSendCallbackArg,
    outside_mtu: usize,
    pmtud_base_mtu: Option<u16>,
    auth_method: Option<AuthMethod>,
    auth_application_data: Option<Bytes>,
    client: ClientTransportArgs,
    event_cb: Option<EventCallbackArg>,
    max_fragment_map_entries: NonZeroU16,
    pmtud_timer: Option<dplpmtud::TimerArg<AppState>>,
    outside_plugins: PluginList,
    inside_pkt_codec: Option<(PacketEncoderType, PacketDecoderType)>,
}

impl<AppState: Send + 'static> ClientConnectionBuilder<AppState> {
    /// Create a new client connection builder
    pub(crate) fn new(
        ctx: ClientContext<AppState>,
        outside_io: OutsideIOSendCallbackArg,
        outside_mtu: usize,
    ) -> ConnectionBuilderResult<Self> {
        if !(MIN_OUTSIDE_MTU..=MAX_OUTSIDE_MTU).contains(&outside_mtu) {
            return Err(ConnectionBuilderError::UnsupportedOutsideMtu(outside_mtu));
        }

        let outside_plugins = ctx.outside_plugins.build()?;

        Ok(Self {
            ctx,
            outside_io,
            outside_mtu,
            auth_method: None,
            auth_application_data: None,
            client: ClientTransportArgs::default(),
            event_cb: None,
            max_fragment_map_entries: FragmentMap::DEFAULT_MAX_ENTRIES,
            pmtud_timer: None,
            pmtud_base_mtu: None,
            outside_plugins,
            inside_pkt_codec: None,
        })
    }

    /// Setup authentication using the given method
    pub fn with_auth(self, auth_method: AuthMethod) -> Self {
        Self {
            auth_method: Some(auth_method),
            ..self
        }
    }

    /// Setup authentication using a username and password
    pub fn with_auth_user_password(self, user: &str, password: &str) -> Self {
        let auth_method = AuthMethod::UserPass {
            user: user.to_string(),
            password: password.to_string(),
        };

        self.with_auth(auth_method)
    }

    /// Setup authentication using a token. The client's maximum
    /// supported lightway protocol [`Version`] is sent alongside the
    /// token via [`AuthMethod::VersionedToken`] so the server can
    /// determine the client's version even on transports without a
    /// wire header (e.g. TCP).
    pub fn with_auth_token(self, token: &str) -> Self {
        self.with_auth_versioned_token(token, Version::MAXIMUM)
    }

    /// Setup authentication using a token plus an explicit lightway
    /// protocol [`Version`]. Prefer [`Self::with_auth_token`] which
    /// auto-fills the client's maximum supported version.
    pub fn with_auth_versioned_token(self, token: &str, version: Version) -> Self {
        let auth_method = AuthMethod::VersionedToken {
            version,
            token: token.to_string(),
        };

        self.with_auth(auth_method)
    }

    /// Setup authentication using the callback method
    pub fn with_auth_cb_data(self, data: Bytes) -> Self {
        let auth_method = AuthMethod::CustomCallback { data };

        self.with_auth(auth_method)
    }

    /// Send `data` alongside the auth method, in an auth request with
    /// extensions. Lightway does not interpret `data`; the server
    /// application receives it via
    /// [`crate::ServerAuth::authorize_with_application_data`].
    ///
    /// The data is sent only if the request still fits: at most 1350
    /// bytes after the frame kind (as for a plain auth request) and, on
    /// datagram transports, one record at the configured outside MTU.
    /// Otherwise the connection logs a warning and sends a plain auth
    /// request without it; the caller is not told.
    ///
    /// There is no negotiation: only send it to servers that understand
    /// auth requests with extensions. Older servers do not answer them,
    /// so the connection does not come up.
    pub fn with_auth_application_data(self, data: Bytes) -> Self {
        Self {
            auth_application_data: Some(data),
            ..self
        }
    }

    /// Sets the callback to notify events
    pub fn with_event_cb(self, event_cb: EventCallbackArg) -> Self {
        Self {
            event_cb: Some(event_cb),
            ..self
        }
    }

    /// Enable server domain name validation
    pub fn with_server_domain_name_validation(mut self, server_dn: &str) -> Self {
        self.client.domain_name = Some(server_dn.to_string());
        self
    }

    /// Offer `keyshare` in the first ClientHello. On BoringSSL the group
    /// must also be enabled with
    /// [`crate::TlsClientFactoryBuilder::enable_pq_crypto`].
    pub fn with_pq_crypto(mut self, keyshare: KeyShare) -> Self {
        self.client.key_share = ClientKeyShare::Group(keyshare);
        self
    }

    /// Send the first ClientHello without a key share.
    pub fn with_no_key_shares(mut self) -> Self {
        self.client.key_share = ClientKeyShare::Empty;
        self
    }

    /// Sets SNI header of the session
    pub fn with_sni_header(mut self, server_hostname: &str) -> Self {
        self.client.sni = Some(server_hostname.to_string());
        self
    }

    /// Sets the maximum number of in-progress fragmented packets to support.
    pub fn with_fragment_map_entries(self, max_fragment_map_entries: NonZeroU16) -> Self {
        Self {
            max_fragment_map_entries,
            ..self
        }
    }

    /// Sets the timer to use for PMTU discovery (lossy transports only)
    pub fn with_pmtud_timer(self, timer: dplpmtud::TimerArg<AppState>) -> Self {
        Self {
            pmtud_timer: Some(timer),
            ..self
        }
    }

    /// Sets the Inside Packet Codec which should be used for Lightway connection.
    /// See [`PacketEncoderType`] and [`PacketDecoderType`].
    pub fn with_inside_pkt_codec(
        self,
        inside_pkt_codec: Option<(PacketEncoderType, PacketDecoderType)>,
    ) -> Self {
        Self {
            inside_pkt_codec,
            ..self
        }
    }

    /// Sets the base mtu to use for PMTU discovery (lossy transports only)
    pub fn with_pmtud_base_mtu(self, mtu: u16) -> Self {
        Self {
            pmtud_base_mtu: Some(mtu),
            ..self
        }
    }

    /// Finalize the builder to create a [`Connection`] and begin the connection process.
    pub fn connect(self, app_state: AppState) -> ConnectionBuilderResult<Connection<AppState>> {
        let auth_method = self
            .auth_method
            .ok_or(ConnectionBuilderError::AuthRequired)?;

        let transport = self.ctx.transport.connect(
            TransportArgs {
                max_udp_payload: max_udp_payload(self.outside_mtu),
            },
            self.client,
        )?;

        let auth_application_data = self.auth_application_data.filter(|data| {
            let request = AuthRequestWithExtensions {
                application_data: Some(data.clone()),
                auth_method: auth_method.clone(),
            };
            let max_frame = transport
                .caps()
                .is_lossy()
                .then(|| transport.max_frame_payload());
            let fits = request.fits(max_frame);
            if !fits {
                tracing::warn!(
                    application_data_len = data.len(),
                    ?max_frame,
                    "Auth application data does not fit, sending auth request without it"
                );
            }
            fits
        });

        tracing::info!("New Connection");

        Ok(Connection::new(NewConnectionArgs {
            app_state,
            protocol_version: Version::MAXIMUM,
            outside_mtu: self.outside_mtu,
            transport,
            outside_io: self.outside_io,
            session_id: SessionId::EMPTY,
            mode: ConnectionMode::Client {
                auth_method,
                auth_application_data,
                ip_config_cb: self.ctx.ip_config,
            },
            rng: self.ctx.rng.clone(),
            inside_io: self.ctx.inside_io,
            schedule_tick_cb: self.ctx.schedule_tick_cb,
            event_cb: self.event_cb,
            inside_plugins: self.ctx.inside_plugins.build()?,
            outside_plugins: self.outside_plugins,
            max_fragment_map_entries: self.max_fragment_map_entries,
            pmtud_timer: self.pmtud_timer,
            pmtud_base_mtu: self.pmtud_base_mtu,
            inside_pkt_codec: self.inside_pkt_codec,
            expresslane: self.ctx.expresslane,
            expresslane_cb: self.ctx.expresslane_cb.clone(),
            expresslane_metrics: self.ctx.expresslane_metrics.clone(),
            expresslane_keys_rotation_interval: self.ctx.expresslane_keys_rotation_interval,
        })?)
    }
}

impl<AppState> BuilderPredicates for ClientConnectionBuilder<AppState> {
    type Error = ConnectionBuilderError;
}

/// Builder for a server  [`Connection`].
pub struct ServerConnectionBuilder<'a, AppState> {
    protocol_version: Version,
    ctx: &'a ServerContext<AppState>,
    auth: ServerAuthArg<AppState>,
    ip_pool: ServerIpPoolArg<AppState>,
    outside_io: OutsideIOSendCallbackArg,
    session_id: SessionId,
    event_cb: Option<EventCallbackArg>,
    max_fragment_map_entries: NonZeroU16,
    outside_plugins: PluginList,
    inside_pkt_codec: Option<(PacketEncoderType, PacketDecoderType)>,
}

impl<'a, AppState: Send + 'static> ServerConnectionBuilder<'a, AppState> {
    /// Create a new server connection builder
    pub(crate) fn new(
        ctx: &'a ServerContext<AppState>,
        protocol_version: Version,
        outside_io: OutsideIOSendCallbackArg,
    ) -> ConnectionBuilderResult<Self> {
        let auth = ctx.auth.clone();
        let ip_pool = ctx.ip_pool.clone();

        let session_id = StandardUniform.sample(&mut *ctx.rng.lock().unwrap());

        let outside_plugins = ctx.outside_plugins.build()?;

        Ok(Self {
            protocol_version,
            ctx,
            outside_io,
            session_id,
            auth,
            ip_pool,
            event_cb: None,
            max_fragment_map_entries: FragmentMap::DEFAULT_MAX_ENTRIES,
            outside_plugins,
            inside_pkt_codec: None,
        })
    }

    /// Sets the callback to notify events
    pub fn with_event_cb(self, event_cb: EventCallbackArg) -> Self {
        Self {
            event_cb: Some(event_cb),
            ..self
        }
    }

    /// Sets the maximum number of in-progress fragmented packets to support.
    pub fn with_fragment_map_entries(self, max_fragment_map_entries: NonZeroU16) -> Self {
        Self {
            max_fragment_map_entries,
            ..self
        }
    }

    /// Sets the Inside Packet Codec which should be used for Lightway connection.
    /// See [`PacketEncoderType`] and [`PacketDecoderType`].
    pub fn with_inside_pkt_codec(
        self,
        inside_pkt_codec: Option<(PacketEncoderType, PacketDecoderType)>,
    ) -> Self {
        Self {
            inside_pkt_codec,
            ..self
        }
    }

    /// Finalize the builder to accept [`Connection`] and begin the connection process.
    pub fn accept(
        self,
        app_state: AppState,
        transport: ServerTransportBuilder<'_>,
    ) -> ConnectionBuilderResult<Connection<AppState>> {
        if !self.ctx.is_supported_version(self.protocol_version) {
            return Err(ConnectionBuilderError::UnsupportedProtocolVersion(
                self.protocol_version,
            ));
        }

        let transport = transport(TransportArgs {
            max_udp_payload: max_udp_payload(MAX_OUTSIDE_MTU),
        })?;

        Ok(Connection::new(NewConnectionArgs {
            app_state,
            protocol_version: self.protocol_version,
            transport,
            outside_io: self.outside_io,
            session_id: self.session_id,
            mode: ConnectionMode::Server {
                auth: self.auth,
                auth_handle: None,
                ip_pool: self.ip_pool,
                key_update: key_update::State::new(self.ctx.key_update_interval),
                pending_session_id: None,
            },
            rng: self.ctx.rng.clone(),
            outside_mtu: MAX_OUTSIDE_MTU,
            inside_io: Some(self.ctx.inside_io.clone()),
            schedule_tick_cb: self.ctx.schedule_tick_cb,
            event_cb: self.event_cb,
            inside_plugins: self.ctx.inside_plugins.build()?,
            outside_plugins: self.outside_plugins,
            max_fragment_map_entries: self.max_fragment_map_entries,
            pmtud_timer: None,
            pmtud_base_mtu: None,
            inside_pkt_codec: self.inside_pkt_codec,
            expresslane: self.ctx.expresslane,
            expresslane_cb: self.ctx.expresslane_cb.clone(),
            expresslane_metrics: self.ctx.expresslane_metrics.clone(),
            expresslane_keys_rotation_interval: self.ctx.expresslane_keys_rotation_interval,
        })?)
    }
}

impl<AppState> BuilderPredicates for ServerConnectionBuilder<'_, AppState> {
    type Error = ConnectionBuilderError;
}
