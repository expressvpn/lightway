use bytes::BytesMut;
use lightway_app_utils::{
    ConnectionTicker, EventStreamCallback, PacketCodecFactory, connection_ticker_cb,
};
use lightway_core::*;
use rcgen::RsaKeySize;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};
use test_case::test_case;
use tokio::{
    net::{UnixDatagram, UnixStream},
    sync::oneshot,
    task::JoinSet,
};
use tokio_stream::StreamExt;
pub mod common;
use crate::common::{certgen::TestPki, packet_codec::BlackHolePacketCodecFactory};
use crate::common::{connection::*, get_test_timeout, skip_without_expresslane};

async fn run_test_tcp<S: TestSock>(
    libraries: Libraries,
    cipher: Option<Cipher>,
    pqc: PQCrypto,
    server_sock: Arc<S>,
    client_sock: Arc<S>,
) -> Arc<Mutex<Option<AuthMethod>>> {
    // Inside packet codec is only supported by Lightway UDP
    run_test(
        libraries,
        cipher,
        pqc,
        server_sock,
        client_sock,
        false,
        false,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_test<S: TestSock>(
    libraries: Libraries,
    cipher: Option<Cipher>,
    pqc: PQCrypto,
    server_sock: Arc<S>,
    client_sock: Arc<S>,
    enable_codec: bool,
    enable_expresslane: bool,
    use_versioned_token: bool,
) -> Arc<Mutex<Option<AuthMethod>>> {
    let (auth, last_method) = TestAuth::new();

    // Take the shared test PKI before the timeout window: RSA keygen is very
    // slow on QEMU (especially on RISCV) and only happens on first use.
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);

    let test = async move {
        let (cert, key) = pki.server_secrets();
        tokio::join!(
            server(
                server_sock,
                TestServerConfig {
                    libraries,
                    auth,
                    pqc,
                    expresslane: enable_expresslane
                        .then_some(DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL),
                    conn_out: None,
                    metrics: None,
                    expresslane_cb: None,
                    cert,
                    key,
                },
            ),
            client(
                client_sock,
                TestClientConfig {
                    libraries,
                    cipher,
                    pqc,
                    server_dn: None,
                    enable_codec,
                    enable_expresslane,
                    use_versioned_token,
                    root_ca: pki.root_ca(),
                },
            )
        )
    };

    tokio::time::timeout(std::time::Duration::from_millis(get_test_timeout()), test)
        .await
        .expect("Timed out");

    last_method
}

#[cfg_attr(wolfssl,
    test_case(None,                   PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::P521MLKEM1024) },  false, false; "PQC P521MLKEM1024"),
    test_case(Some(Cipher::Aes256),   PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::P521MLKEM1024) },  false, false; "aes + PQC"),
    test_case(Some(Cipher::Chacha20), PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::P521MLKEM1024) },  false, false; "chacha20 + PQC"),
    test_case(None,                   PQCrypto { server_pqc: false, keyshare: Some(KeyShare::P521MLKEM1024) },  false, false; "server PQC disabled"),
    test_case(Some(Cipher::Aes256),   PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::P521MLKEM1024) },   true, false; "Inside packet codec"),
    test_case(None,                   PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::P521MLKEM1024) },  false,  true; "PQC + Expresslane"),
)]
#[test_case(None,                   PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::X25519MLKEM768) }, false, false; "PQC X25519MLKEM768")]
#[test_case(None,                   PQCrypto { server_pqc: false, keyshare: Some(KeyShare::X25519MLKEM768) }, false, false; "server PQC disabled + X25519MLKEM768")]
#[test_case(None,                   PQCrypto { server_pqc: true,  keyshare: Some(TlsLibrary::default().default_key_share()) },      false, false; "PQC default keyshare")]
#[test_case(None,                   PQCrypto { server_pqc: false, keyshare: None }, false, false; "no PQC")]
#[test_case(Some(Cipher::Aes256),   PQCrypto { server_pqc: false, keyshare: None }, false, false; "no PQC + aes")]
#[test_case(Some(Cipher::Chacha20), PQCrypto { server_pqc: false, keyshare: None }, false, false; "no PQC + chacha20")]
#[test_case(Some(Cipher::Aes256),   PQCrypto { server_pqc: false, keyshare: None },  true, false; "no PQC + Inside packet codec")]
#[test_case(None,                   PQCrypto { server_pqc: false, keyshare: None }, false,  true; "no PQC + Expresslane")]
#[tokio::test]
async fn test_datagram_connection(
    cipher: Option<Cipher>,
    pqc: PQCrypto,
    enable_codec: bool,
    enable_expresslane: bool,
) {
    if enable_expresslane && skip_without_expresslane() {
        return;
    }

    // Communicate over a local datagram socket for simplicity
    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let socket = socket2::SockRef::from(&client_sock);
    socket.set_recv_buffer_size(1024 * 256).unwrap();
    let socket = socket2::SockRef::from(&server_sock);
    socket.set_recv_buffer_size(1024 * 256).unwrap();

    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    run_test(
        Libraries::default(),
        cipher,
        pqc,
        server_sock,
        client_sock,
        enable_codec,
        enable_expresslane,
        false,
    )
    .await;
}

/// A black-hole inside packet codec accepts every outbound packet but never
/// emits it, so once encoding is enabled the data plane silently stalls while
/// control frames (which bypass the codec) keep the tunnel alive. Verify the
/// client detects the stall via `downgrade_inside_pkt_codec_if_stalled` and
/// disables the codec, rather than depending on keepalive which cannot observe
/// a codec-level black-hole.
#[tokio::test]
async fn inside_pkt_codec_stall_triggers_codec_downgrade() {
    const STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let (auth, _last_method) = TestAuth::new();
    let pqc = PQCrypto {
        server_pqc: false,
        keyshare: None,
    };

    // Server reflects inside data and ACKs the client's encoding requests.
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert, key) = pki.server_secrets();
    let mut server_task = tokio::spawn(server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc,
            expresslane: None,
            conn_out: None,
            metrics: None,
            expresslane_cb: None,
            cert,
            key,
        },
    ));

    let ca_cert = pki.root_ca();
    let (tun, _inside_rx) = ChannelTun::new();
    let (event_cb, mut event_stream) = EventStreamCallback::new();

    let packet_codec = BlackHolePacketCodecFactory::default().build();
    let encoder = packet_codec.encoder.clone();
    let (packet_codec, mut encoded_pkt_receiver, mut decoded_pkt_receiver) = (
        Some((packet_codec.encoder, packet_codec.decoder)),
        packet_codec.encoded_pkt_receiver,
        packet_codec.decoded_pkt_receiver,
    );

    let (ticker, ticker_task) = ConnectionTicker::new();
    let state = ConnectionState { ticker };

    let client = ClientContextBuilder::new(
        Arc::new(
            TlsClientFactory::builder(
                TlsLibrary::default(),
                client_sock.connection_type(),
                ca_cert,
            )
            .unwrap()
            .build(),
        ),
        Some(Arc::new(tun)),
        Arc::new(Client),
        connection_ticker_cb,
    )
    .build()
    .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
    .unwrap()
    .with_auth_token("LET ME IN")
    .with_event_cb(Box::new(event_cb))
    .with_inside_pkt_codec(packet_codec)
    .connect(state)
    .unwrap();
    let client = Arc::new(Mutex::new(client));

    let mut join_set = JoinSet::new();
    ticker_task.spawn_in(Arc::downgrade(&client), &mut join_set);

    // Drain events so the stream never backpressures the connection.
    tokio::spawn(async move { while event_stream.next().await.is_some() {} });

    #[derive(PartialEq, Debug)]
    enum Step {
        Connecting,
        EncodingRequested,
        MessageSent,
        Downgraded,
    }
    let mut step = Step::Connecting;
    let mut stall_check = tokio::time::interval(std::time::Duration::from_millis(10));

    let driver = async {
        loop {
            tokio::select! {
                // inside -> outside: the black-hole encoder never emits, so this stays
                // silent once encoding is enabled.
                Some(mut encoded) = encoded_pkt_receiver.recv() => {
                    client.lock().unwrap().send_to_outside(&mut encoded, true).expect("send encoded");
                }
                Some(decoded) = decoded_pkt_receiver.recv() => {
                    client.lock().unwrap().send_to_inside(decoded).expect("send decoded");
                }
                is_readable = client_sock.readable() => {
                    is_readable.expect("client socket readable");
                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match client_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_) => {}
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock) => continue,
                        Err(e) => panic!("client recv: {e}"),
                    }
                    let mut c = client.lock().unwrap();
                    let pkt = OutsidePacket::Wire(&mut buf);
                    c.outside_data_received(pkt).expect("outside data received");
                    if !matches!(c.state(), State::Online) {
                        continue;
                    }
                    match step {
                        Step::Connecting => {
                            c.set_encoding(true).expect("enable encoding");
                            step = Step::EncodingRequested;
                        }
                        Step::EncodingRequested if encoder.get_encoding_state() => {
                            // Codec is enabled: push a packet the black-hole encoder drops.
                            let mut msg = BytesMut::from(&b"\x40Hello World!"[..]);
                            c.inside_data_received(&mut msg).expect("send message");
                            step = Step::MessageSent;
                        }
                        _ => {}
                    }
                }
                _ = stall_check.tick() => {
                    let mut c = client.lock().unwrap();
                    match step {
                        Step::MessageSent => {
                            if c
                                .downgrade_inside_pkt_codec_if_stalled(STALL_TIMEOUT)
                                .expect("stall check")
                            {
                                step = Step::Downgraded;
                            }
                        }
                        // Server ACKed the disable: the codec is off, fix confirmed.
                        Step::Downgraded if !encoder.get_encoding_state() => return,
                        _ => {}
                    }
                }
            }
        }
    };

    tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout()),
        async {
            tokio::select! {
                _ = driver => {}
                r = &mut server_task => panic!("server task ended early: {r:?}"),
            }
        },
    )
    .await
    .expect("test timed out");
}

#[cfg_attr(wolfssl,
    test_case(None,                   PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::P521MLKEM1024) };  "PQC P521MLKEM1024"),
    test_case(Some(Cipher::Aes256),   PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::P521MLKEM1024) };  "aes + PQC"),
    test_case(Some(Cipher::Chacha20), PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::P521MLKEM1024) };  "chacha20 + PQC"),
    test_case(None,                   PQCrypto { server_pqc: false, keyshare: Some(KeyShare::P521MLKEM1024) };  "server PQC disabled"),
)]
#[test_case(None,                   PQCrypto { server_pqc: true,  keyshare: Some(KeyShare::X25519MLKEM768) }; "PQC X25519MLKEM768")]
#[test_case(None,                   PQCrypto { server_pqc: false, keyshare: Some(KeyShare::X25519MLKEM768) }; "server PQC disabled + X25519MLKEM768")]
#[test_case(None,                   PQCrypto { server_pqc: true,  keyshare: Some(TlsLibrary::default().default_key_share()) };      "PQC default keyshare")]
#[test_case(None,                   PQCrypto { server_pqc: false, keyshare: None }; "no PQC")]
#[test_case(Some(Cipher::Aes256),   PQCrypto { server_pqc: false, keyshare: None }; "no PQC + aes")]
#[test_case(Some(Cipher::Chacha20), PQCrypto { server_pqc: false, keyshare: None }; "no PQC + chacha20")]
#[tokio::test]
async fn test_stream_connection(cipher: Option<Cipher>, pqc: PQCrypto) {
    // Communicate over a local stream socket for simplicity
    let (client_sock, server_sock) = UnixStream::pair().expect("UnixStream");
    let server_sock = Arc::new(TestStreamSock(server_sock));
    let client_sock = Arc::new(TestStreamSock(client_sock));

    // We need the server end to be ready to receive before we can get
    // started, else we'll get a `WouldBlock`.
    let _ = client_sock.writable().await;

    run_test_tcp(Libraries::default(), cipher, pqc, server_sock, client_sock).await;
}

/// The client uses `client`, and the server uses the other library.
/// Each case sets a key share, as the Lightway clients do. `None` gives
/// the default key share of the client library. A BoringSSL client that
/// offers its built-in default share does not complete a DTLS handshake
/// with a wolfSSL server.
#[cfg(all(wolfssl, boringssl))]
fn across(
    client: TlsLibrary,
    server_pqc: bool,
    keyshare: Option<KeyShare>,
) -> (Libraries, PQCrypto) {
    let server = match client {
        TlsLibrary::Wolfssl => TlsLibrary::Boringssl,
        TlsLibrary::Boringssl => TlsLibrary::Wolfssl,
    };
    let keyshare = keyshare.unwrap_or(client.default_key_share());
    (
        Libraries { client, server },
        PQCrypto {
            server_pqc,
            keyshare: Some(keyshare),
        },
    )
}

#[cfg(all(wolfssl, boringssl))]
#[test_case::test_matrix(
    [TlsLibrary::Wolfssl, TlsLibrary::Boringssl],
    [false, true],
    [Some(KeyShare::X25519MLKEM768), None],
    [false, true]
)]
#[tokio::test]
async fn test_datagram_connection_across_libraries(
    client: TlsLibrary,
    server_pqc: bool,
    keyshare: Option<KeyShare>,
    enable_expresslane: bool,
) {
    if enable_expresslane && skip_without_expresslane() {
        return;
    }

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let socket = socket2::SockRef::from(&client_sock);
    socket.set_recv_buffer_size(1024 * 256).unwrap();
    let socket = socket2::SockRef::from(&server_sock);
    socket.set_recv_buffer_size(1024 * 256).unwrap();

    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let (libraries, pqc) = across(client, server_pqc, keyshare);
    run_test(
        libraries,
        None,
        pqc,
        server_sock,
        client_sock,
        false,
        enable_expresslane,
        false,
    )
    .await;
}

#[cfg(all(wolfssl, boringssl))]
#[test_case::test_matrix(
    [TlsLibrary::Wolfssl, TlsLibrary::Boringssl],
    [false, true],
    [Some(KeyShare::X25519MLKEM768), None]
)]
#[tokio::test]
async fn test_stream_connection_across_libraries(
    client: TlsLibrary,
    server_pqc: bool,
    keyshare: Option<KeyShare>,
) {
    let (client_sock, server_sock) = UnixStream::pair().expect("UnixStream");
    let server_sock = Arc::new(TestStreamSock(server_sock));
    let client_sock = Arc::new(TestStreamSock(client_sock));

    let _ = client_sock.writable().await;

    let (libraries, pqc) = across(client, server_pqc, keyshare);
    run_test_tcp(libraries, None, pqc, server_sock, client_sock).await;
}

/// Drive an end-to-end UDP connection that uses
/// [`ClientConnectionBuilder::with_auth_versioned_token`] and assert
/// the server received an [`AuthMethod::VersionedToken`] carrying the
/// client's [`Version::MAXIMUM`].
#[tokio::test]
async fn test_datagram_connection_versioned_token() {
    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let socket = socket2::SockRef::from(&client_sock);
    socket.set_recv_buffer_size(1024 * 256).unwrap();
    let socket = socket2::SockRef::from(&server_sock);
    socket.set_recv_buffer_size(1024 * 256).unwrap();

    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let pqc = PQCrypto {
        server_pqc: false,
        keyshare: None,
    };
    let last_method = run_test(
        Libraries::default(),
        None,
        pqc,
        server_sock,
        client_sock,
        false,
        false,
        true, // use_versioned_token
    )
    .await;

    let method = last_method.lock().unwrap().clone().expect("Auth seen");
    assert_eq!(
        method,
        AuthMethod::VersionedToken {
            version: Version::MAXIMUM,
            token: "LET ME IN".to_string(),
        }
    );
}

/// Drive an end-to-end TCP connection that uses
/// [`ClientConnectionBuilder::with_auth_versioned_token`] and assert
/// the server received an [`AuthMethod::VersionedToken`] carrying the
/// client's [`Version::MAXIMUM`].
#[tokio::test]
async fn test_stream_connection_versioned_token() {
    let (client_sock, server_sock) = UnixStream::pair().expect("UnixStream");
    let server_sock = Arc::new(TestStreamSock(server_sock));
    let client_sock = Arc::new(TestStreamSock(client_sock));

    let _ = client_sock.writable().await;

    let pqc = PQCrypto {
        server_pqc: false,
        keyshare: None,
    };
    let last_method = run_test(
        Libraries::default(),
        None,
        pqc,
        server_sock,
        client_sock,
        false,
        false,
        true, // use_versioned_token
    )
    .await;

    let method = last_method.lock().unwrap().clone().expect("Auth seen");
    assert_eq!(
        method,
        AuthMethod::VersionedToken {
            version: Version::MAXIMUM,
            token: "LET ME IN".to_string(),
        }
    );
}

#[test_case(None; "No server domain name")]
#[test_case(Some(TestPki::SERVER_DOMAIN); "Valid server domain name")]
#[cfg_attr(not(wolfssl), test_case(Some("invalid") => panics "Transport Error: Fatal error: DomainNameMismatch"; "Invalid server domain name"))]
#[cfg_attr(wolfssl, test_case(Some("invalid") => panics "Transport Error: Fatal: Domain name mismatch"; "Invalid server domain name"))]
#[tokio::test]
async fn test_server_dn(server_dn: Option<&str>) {
    // Communicate over a local stream socket for simplicity
    let (client_sock, server_sock) = UnixStream::pair().expect("UnixStream");
    let server_sock = Arc::new(TestStreamSock(server_sock));
    let client_sock = Arc::new(TestStreamSock(client_sock));
    let pqc = PQCrypto::default();
    // We need the server end to be ready to receive before we can get
    // started, else we'll get a `WouldBlock`.
    let _ = client_sock.writable().await;

    let auth = Arc::new(TestAuth::default());

    // Take the shared test PKI *before the timed window* to prevent flaky tests. (see run_test).
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);

    let test = async move {
        tokio::join!(
            {
                let (cert, key) = pki.server_secrets();
                server(
                    server_sock,
                    TestServerConfig {
                        libraries: Libraries::default(),
                        auth,
                        pqc,
                        expresslane: None,
                        conn_out: None,
                        metrics: None,
                        expresslane_cb: None,
                        cert,
                        key,
                    },
                )
            },
            client(
                client_sock,
                TestClientConfig {
                    libraries: Libraries::default(),
                    cipher: None,
                    pqc,
                    server_dn,
                    enable_codec: false,
                    enable_expresslane: false,
                    use_versioned_token: false,
                    root_ca: pki.root_ca(),
                },
            )
        )
    };

    tokio::time::timeout(std::time::Duration::from_millis(get_test_timeout()), test)
        .await
        .expect("Timed out");
}

/// Builds a `Connection` by reusing the `client()` construction pattern
/// above (`ClientContextBuilder` -> `start_connect` -> `with_auth_token` ->
/// `connect`), trimmed down to just the construction step - no handshake is
/// driven. `Connection::new` performs one (pending) TLS negotiation attempt
/// internally, which is enough to exercise `mark_offload_activity` without
/// needing the full client/server event loop.
#[tokio::test]
async fn mark_offload_activity_bumps_by_rule() {
    let (client_sock, _server_sock) = UnixStream::pair().expect("UnixStream");
    let client_sock = Arc::new(TestStreamSock(client_sock));

    let ca_cert = TestPki::get_valid(2, RsaKeySize::_2048).root_ca();
    let (ticker, _ticker_task) = ConnectionTicker::new();
    let state = ConnectionState { ticker };

    let mut conn = ClientContextBuilder::new(
        Arc::new(
            TlsClientFactory::builder(
                TlsLibrary::default(),
                client_sock.connection_type(),
                ca_cert,
            )
            .unwrap()
            .build(),
        ),
        None,
        Arc::new(Client),
        connection_ticker_cb,
    )
    .build()
    .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
    .unwrap()
    .with_auth_token("LET ME IN")
    .connect(state)
    .unwrap();

    let before = conn.activity();
    std::thread::sleep(std::time::Duration::from_millis(2));

    conn.mark_offload_activity(false, true); // tx only
    let after_tx = conn.activity();
    assert!(after_tx.last_outside_data_received > before.last_outside_data_received);
    assert_eq!(
        after_tx.last_data_traffic_from_peer,
        before.last_data_traffic_from_peer
    );

    std::thread::sleep(std::time::Duration::from_millis(2));
    conn.mark_offload_activity(true, false); // rx bumps both
    let after_rx = conn.activity();
    assert!(after_rx.last_data_traffic_from_peer > before.last_data_traffic_from_peer);
    assert!(after_rx.last_outside_data_received > after_tx.last_outside_data_received);
}

#[test_case(true, ExpresslaneState::Inactive; "expresslane enabled")]
#[test_case(false, ExpresslaneState::Disabled; "expresslane disabled")]
#[tokio::test]
async fn expresslane_state_reports_initial_client_state(
    enable_expresslane: bool,
    expected: ExpresslaneState,
) {
    if enable_expresslane && skip_without_expresslane() {
        return;
    }

    let (client_sock, _server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let ca_cert = TestPki::get_valid(2, RsaKeySize::_2048).root_ca();
    let (ticker, _ticker_task) = ConnectionTicker::new();
    let state = ConnectionState { ticker };

    let conn = ClientContextBuilder::new(
        Arc::new(
            TlsClientFactory::builder(
                TlsLibrary::default(),
                client_sock.connection_type(),
                ca_cert,
            )
            .unwrap()
            .build(),
        ),
        None,
        Arc::new(Client),
        connection_ticker_cb,
    )
    .when(enable_expresslane, |b| {
        b.with_expresslane(DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL)
    })
    .build()
    .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
    .unwrap()
    .with_auth_token("LET ME IN")
    .connect(state)
    .unwrap();

    assert_eq!(conn.expresslane_state(), expected);
}

/// Proves the offload-nudge chain end to end: a server-side
/// `mark_offload_activity` call (exactly what the offload-stats poller
/// does) rotates the expresslane key on both ends while the client sees
/// no inside/outside traffic of its own.
#[tokio::test]
async fn server_nudge_rotates_both_ends_while_client_is_idle() {
    if skip_without_expresslane() {
        return;
    }

    const INTERVAL: std::time::Duration = std::time::Duration::from_millis(300);

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    // Collects the distinct real (non-sentinel) self keys the client publishes.
    struct KeyCollector(Mutex<HashSet<Vec<u8>>>);
    impl<T> ExpresslaneCb<T> for KeyCollector {
        fn update(&self, _sid: SessionId, data: ExpresslaneCbData, _s: &T) {
            if !data.self_key.is_invalid() {
                self.0.lock().unwrap().insert(data.self_key.0.to_vec());
            }
        }
    }
    let keys = Arc::new(KeyCollector(Mutex::new(HashSet::new())));

    let (conn_tx, conn_rx) = oneshot::channel();

    let auth = Arc::new(TestAuth::default());
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert, key) = pki.server_secrets();
    let server_task = server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc: PQCrypto {
                server_pqc: false,
                keyshare: None,
            },
            expresslane: Some(INTERVAL),
            conn_out: Some(conn_tx),
            metrics: None,
            expresslane_cb: None,
            cert,
            key,
        },
    );

    let client_task = async move {
        // The server sends this before any handshake traffic, so this
        // cannot deadlock.
        let server_conn = conn_rx.await.expect("server conn handle");

        let ca_cert = pki.root_ca();
        let (tun, _inside_rx) = ChannelTun::new();
        let (ticker, ticker_task) = ConnectionTicker::new();
        let state = ConnectionState { ticker };

        let conn = ClientContextBuilder::new(
            Arc::new(
                TlsClientFactory::builder(
                    TlsLibrary::default(),
                    client_sock.connection_type(),
                    ca_cert,
                )
                .unwrap()
                .build(),
            ),
            Some(Arc::new(tun)),
            Arc::new(Client),
            connection_ticker_cb,
        )
        .with_expresslane(INTERVAL)
        .with_expresslane_cb(keys.clone())
        .build()
        .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("LET ME IN")
        .connect(state)
        .unwrap();
        let conn = Arc::new(Mutex::new(conn));

        let mut join_set = JoinSet::new();
        ticker_task.spawn_in(Arc::downgrade(&conn), &mut join_set);

        let mut phase = 1u8;
        let mut phase1_at: Option<std::time::Instant> = None;
        let mut ticks = tokio::time::interval(std::time::Duration::from_millis(50));

        loop {
            tokio::select! {
                is_readable = client_sock.readable() => {
                    is_readable.expect("client socket readable");

                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match client_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_nr) => {}
                        Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                            continue;
                        }
                        Err(err) => panic!("read for sock {err}"),
                    };

                    let mut conn = conn.lock().unwrap();
                    let pkt = OutsidePacket::Wire(&mut buf);
                    if let Err(err) = conn.outside_data_received(pkt) {
                        panic!("{err}")
                    }
                }

                _ = ticks.tick() => {
                    let key_count = keys.0.lock().unwrap().len();
                    match phase {
                        1 => {
                            // Initial exchange done.
                            if key_count >= 1 {
                                phase1_at = Some(std::time::Instant::now());
                                phase = 2;
                            }
                        }
                        2 => {
                            // More than 2 rotation intervals of pure idle.
                            if phase1_at.unwrap().elapsed()
                                >= std::time::Duration::from_millis(700)
                            {
                                assert_eq!(
                                    key_count, 1,
                                    "an idle offloaded client must not rotate on its own - that is the point"
                                );
                                phase = 3;
                            }
                        }
                        3 => {
                            // Exactly the call the offload-stats poller makes
                            // when offload counters show traffic.
                            server_conn.lock().unwrap().mark_offload_activity(true, false);
                            phase = 4;
                        }
                        4 => {
                            if key_count >= 2 {
                                conn.lock().unwrap().disconnect().unwrap();
                                return;
                            }
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
    };

    let test = async move { tokio::join!(server_task, client_task) };

    tokio::time::timeout(std::time::Duration::from_secs(10), test)
        .await
        .expect("server nudge did not cascade into a client rotation");
}

/// Pins the forcing gate through a real connection pair: a second
/// `rotate_expresslane_key_now()` while the first is still outstanding must
/// not push a second key, and a third call after the first is acked must.
///
/// Counts the client's own promoted self keys (as `server_nudge_...` does)
/// cannot tell a suppressed second call apart from an accepted one - the
/// client's own reflexive counter-rotation only ever fires once regardless,
/// which collapses both cases to the same final count. Distinct peer keys
/// the client observes (i.e. distinct keys the server actually advertised)
/// does not have that blind spot, so that is the observable here. The
/// server side is built manually, like the client below, so it can carry
/// its own callback - the shared `server()` helper has no way to attach one.
#[tokio::test]
async fn rotate_now_suppressed_while_outstanding_reopens_after_ack() {
    if skip_without_expresslane() {
        return;
    }

    // Larger than this test's runtime, so neither side's periodic reflexive
    // rotation ever fires on its own - only the explicit
    // rotate_expresslane_key_now() calls below produce any wire traffic.
    const INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    // Records every distinct self/peer key an endpoint has held.
    struct KeyObserver {
        self_keys: Mutex<HashSet<Vec<u8>>>,
        peer_keys: Mutex<HashSet<Vec<u8>>>,
    }
    impl KeyObserver {
        fn new() -> Self {
            Self {
                self_keys: Mutex::new(HashSet::new()),
                peer_keys: Mutex::new(HashSet::new()),
            }
        }
    }
    impl<T> ExpresslaneCb<T> for KeyObserver {
        fn update(&self, _sid: SessionId, data: ExpresslaneCbData, _s: &T) {
            if !data.self_key.is_invalid() {
                self.self_keys
                    .lock()
                    .unwrap()
                    .insert(data.self_key.0.to_vec());
            }
            if !data.peer_key.is_invalid() {
                self.peer_keys
                    .lock()
                    .unwrap()
                    .insert(data.peer_key.0.to_vec());
            }
        }
    }
    let client_obs = Arc::new(KeyObserver::new());
    let server_obs = Arc::new(KeyObserver::new());

    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (server_cert, server_key) = pki.server_secrets();

    let test = async move {
        let ip_pool = Arc::new(StaticIpPool);
        let (server_tun, _server_inside_rx) = ChannelTun::new();
        let auth = Arc::new(TestAuth::default());

        let transport = TlsServerFactory::new(
            TlsLibrary::default(),
            server_sock.connection_type(),
            server_cert,
            server_key,
            false,
        )
        .unwrap();
        let server_ctx = ServerContextBuilder::<ConnectionTicker>::new(
            auth,
            ip_pool,
            Arc::new(server_tun),
            connection_ticker_cb,
        )
        .with_minimum_protocol_version(Version::MINIMUM)
        .unwrap()
        .with_maximum_protocol_version(Version::MAXIMUM)
        .unwrap()
        .with_expresslane(INTERVAL)
        .with_expresslane_cb(server_obs.clone())
        .build()
        .unwrap();

        let (server_ticker, server_ticker_task) = ConnectionTicker::new();
        let server_conn = Arc::new(Mutex::new(
            server_ctx
                .start_accept(
                    Version::MAXIMUM,
                    server_sock.clone().into_io_send_callback(),
                )
                .unwrap()
                .accept(server_ticker, Box::new(|args| transport.accept(args)))
                .unwrap(),
        ));

        let ca_cert = pki.root_ca();
        let (client_tun, _client_inside_rx) = ChannelTun::new();
        let (client_ticker, client_ticker_task) = ConnectionTicker::new();
        let state = ConnectionState {
            ticker: client_ticker,
        };

        let conn = ClientContextBuilder::new(
            Arc::new(
                TlsClientFactory::builder(
                    TlsLibrary::default(),
                    client_sock.connection_type(),
                    ca_cert,
                )
                .unwrap()
                .build(),
            ),
            Some(Arc::new(client_tun)),
            Arc::new(Client),
            connection_ticker_cb,
        )
        .with_expresslane(INTERVAL)
        .with_expresslane_cb(client_obs.clone())
        .build()
        .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("LET ME IN")
        .connect(state)
        .unwrap();
        let conn = Arc::new(Mutex::new(conn));

        let mut join_set = JoinSet::new();
        server_ticker_task.spawn_in(Arc::downgrade(&server_conn), &mut join_set);
        client_ticker_task.spawn_in(Arc::downgrade(&conn), &mut join_set);

        let mut phase = 1u8;
        let mut ticks = tokio::time::interval(std::time::Duration::from_millis(50));

        loop {
            tokio::select! {
                is_readable = server_sock.readable() => {
                    is_readable.expect("server socket readable");

                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match server_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_nr) => {}
                        Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                            continue;
                        }
                        Err(err) => panic!("read for server sock {err}"),
                    };

                    let mut server_conn = server_conn.lock().unwrap();
                    let pkt = OutsidePacket::Wire(&mut buf);
                    if let Err(err) = server_conn.outside_data_received(pkt) {
                        panic!("{err}")
                    }
                }

                is_readable = client_sock.readable() => {
                    is_readable.expect("client socket readable");

                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match client_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_nr) => {}
                        Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                            continue;
                        }
                        Err(err) => panic!("read for client sock {err}"),
                    };

                    let mut conn = conn.lock().unwrap();
                    let pkt = OutsidePacket::Wire(&mut buf);
                    if let Err(err) = conn.outside_data_received(pkt) {
                        panic!("{err}")
                    }
                }

                _ = ticks.tick() => {
                    let server_self_keys = server_obs.self_keys.lock().unwrap().len();
                    let client_peer_keys = client_obs.peer_keys.lock().unwrap().len();

                    match phase {
                        1 => {
                            // Initial handshake key exchange acked on both ends -
                            // nothing outstanding yet.
                            if server_self_keys >= 1 && client_peer_keys >= 1 {
                                phase = 2;
                            }
                        }
                        2 => {
                            let mut server_conn = server_conn.lock().unwrap();
                            assert!(
                                server_conn
                                    .rotate_expresslane_key_now()
                                    .expect("first forced rotation must start"),
                                "a started rotation reports true"
                            );
                            // Immediately after, with no await in between: the
                            // exchange above is still outstanding.
                            assert!(
                                !server_conn
                                    .rotate_expresslane_key_now()
                                    .expect("a suppressed call still returns Ok, it just does nothing"),
                                "a suppressed rotation must be distinguishable from a started one"
                            );
                            phase = 3;
                        }
                        3 => {
                            if server_self_keys >= 2 {
                                assert_eq!(
                                    client_peer_keys, 2,
                                    "second immediate call must not push a second key while the first is outstanding"
                                );
                                phase = 4;
                            }
                        }
                        4 => {
                            assert!(
                                server_conn
                                    .lock()
                                    .unwrap()
                                    .rotate_expresslane_key_now()
                                    .expect("a call after the first exchange acked must be allowed again"),
                                "the reopened gate reports a started rotation"
                            );
                            phase = 5;
                        }
                        5 => {
                            if server_self_keys >= 3 {
                                assert_eq!(
                                    client_peer_keys, 3,
                                    "the gate must reopen once the outstanding exchange resolves"
                                );
                                return;
                            }
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
    };

    tokio::time::timeout(std::time::Duration::from_secs(10), test)
        .await
        .expect("forced rotation gate did not behave as expected");
}

/// Drives a client/server pair through repeated keepalive windows and
/// reports how the client's expresslane health check reacted: the final
/// state, which window (if any) first saw it go Degraded, how many
/// probe packets came back reflected (proof traffic actually flowed), and
/// the server's final state.
async fn expresslane_health_probe(
    client_metrics: Option<Arc<dyn ExpresslaneMetrics + Send + Sync>>,
    server_metrics: Option<ExpresslaneMetricsType>,
) -> (ExpresslaneState, Option<usize>, usize, ExpresslaneState) {
    expresslane_health_probe_with(client_metrics, server_metrics, None, |server| {
        server.expresslane_state()
    })
    .await
}

/// [`expresslane_health_probe`] with a server expresslane callback, and
/// `inspect_server` run on the server connection before the client leaves.
async fn expresslane_health_probe_with<R>(
    client_metrics: Option<Arc<dyn ExpresslaneMetrics + Send + Sync>>,
    server_metrics: Option<ExpresslaneMetricsType>,
    server_cb: Option<ExpresslaneCbType<ConnectionTicker>>,
    inspect_server: impl FnOnce(&mut lightway_core::Connection<ConnectionTicker>) -> R,
) -> (ExpresslaneState, Option<usize>, usize, R) {
    // Comfortably above MIN_PACKETS_FOR_LOSS_CHECK (10) so a bad window is
    // unambiguous; WINDOWS above EXPRESSLANE_MISSING_STATS_LIMIT (3) so
    // "degrades at the limit, not before" is observable.
    const WINDOWS: usize = 5;
    const BURST: usize = 12;

    // A small yield between sends, rather than one lock held over the whole
    // burst: the server needs several of its own select! iterations (decode,
    // deliver, reflect) to drain one packet, and firing all BURST packets
    // back-to-back can outrun that pipeline faster than it drains.
    async fn send_burst(conn: &Arc<Mutex<lightway_core::Connection<ConnectionState>>>) {
        for _ in 0..BURST {
            let mut pkt = BytesMut::from(&b"\x40Health probe"[..]);
            conn.lock()
                .unwrap()
                .inside_data_received(&mut pkt)
                .expect("send probe packet");
            tokio::time::sleep(std::time::Duration::from_micros(200)).await;
        }
    }

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let pqc = PQCrypto {
        server_pqc: false,
        keyshare: None,
    };

    let auth = Arc::new(TestAuth::default());
    // A long rotation interval on purpose: rotation must not interfere with
    // the health-check windows this probe measures.
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert, key) = pki.server_secrets();
    let (server_conn_tx, server_conn_rx) = oneshot::channel();
    let server_task = server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc,
            expresslane: Some(DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL),
            conn_out: Some(server_conn_tx),
            metrics: server_metrics,
            expresslane_cb: server_cb,
            cert,
            key,
        },
    );

    let client_task = async move {
        let ca_cert = pki.root_ca();
        let (tun, mut inside_rx) = ChannelTun::new();
        let (ticker, ticker_task) = ConnectionTicker::new();
        let state = ConnectionState { ticker };
        let (event_cb, mut event_stream) = EventStreamCallback::new();

        let client = ClientContextBuilder::new(
            Arc::new(
                TlsClientFactory::builder(
                    TlsLibrary::default(),
                    client_sock.connection_type(),
                    ca_cert,
                )
                .unwrap()
                // Match the shared client helper: the server asserts the
                // negotiated curve against PQCrypto::expected_curve,
                // which assumes this.
                .enable_pq_crypto()
                .unwrap()
                .build(),
            ),
            Some(Arc::new(tun)),
            Arc::new(Client),
            connection_ticker_cb,
        )
        .with_expresslane(DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL)
        .when_some(client_metrics, |b, m| b.with_expresslane_metrics(m));

        let conn = client
            .build()
            .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
            .unwrap()
            .with_auth_token("LET ME IN")
            .with_event_cb(Box::new(event_cb))
            .connect(state)
            .unwrap();
        let conn = Arc::new(Mutex::new(conn));

        let mut join_set = JoinSet::new();
        ticker_task.spawn_in(Arc::downgrade(&conn), &mut join_set);

        let mut el_state = ExpresslaneState::Disabled;
        let mut windows_done = 0usize;
        let mut degraded_at: Option<usize> = None;
        let mut reflected = 0usize;
        let mut grace = 0usize;
        let mut keepalive_countdown: Option<usize> = None;
        let mut ticks = tokio::time::interval(std::time::Duration::from_millis(50));

        loop {
            tokio::select! {
                is_readable = client_sock.readable() => {
                    is_readable.expect("client socket readable");

                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match client_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_nr) => {}
                        Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                            continue;
                        }
                        Err(err) => panic!("read for sock {err}"),
                    };

                    let mut conn = conn.lock().unwrap();
                    let pkt = OutsidePacket::Wire(&mut buf);
                    if let Err(err) = conn.outside_data_received(pkt) {
                        panic!("{err}")
                    }
                }

                Some(event) = event_stream.next() => {
                    match event {
                        Event::ExpresslaneStateChanged(s) => {
                            if matches!(s, ExpresslaneState::Active)
                                && !matches!(el_state, ExpresslaneState::Active)
                                && windows_done == 0
                            {
                                send_burst(&conn).await;
                                keepalive_countdown = Some(3);
                            }
                            if matches!(s, ExpresslaneState::Degraded) && degraded_at.is_none() {
                                degraded_at = Some(windows_done);
                            }
                            el_state = s;
                        }
                        Event::KeepaliveReply => {
                            windows_done += 1;
                            if windows_done < WINDOWS {
                                send_burst(&conn).await;
                                keepalive_countdown = Some(3);
                            }
                        }
                        _ => {}
                    }
                }

                Some(_buf) = inside_rx.recv() => {
                    reflected += 1;
                }

                _ = ticks.tick() => {
                    // The reflecting server counts through an async channel,
                    // so the countdown gives the whole burst time to land
                    // before the pong that snapshots it goes out.
                    if let Some(n) = keepalive_countdown {
                        if n == 0 {
                            keepalive_countdown = None;
                            conn.lock().unwrap().keepalive().expect("send keepalive");
                        } else {
                            keepalive_countdown = Some(n - 1);
                        }
                    }

                    if matches!(el_state, ExpresslaneState::Degraded) {
                        grace += 1;
                        if grace >= 2 {
                            break;
                        }
                    } else if windows_done >= WINDOWS {
                        grace += 1;
                        if grace >= 4 {
                            break;
                        }
                    }
                }
            }
        }

        let server_conn = server_conn_rx.await.expect("server connection");
        let server_out = inspect_server(&mut server_conn.lock().unwrap());

        conn.lock().unwrap().disconnect().unwrap();
        (el_state, degraded_at, reflected, server_out)
    };

    // Emulated targets requires much more time to run this,
    // sometimes >15s. So we use the platform-aware base timeout, scaled up.
    let (_, result) = tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout() * 8),
        async move { tokio::join!(server_task, client_task) },
    )
    .await
    .expect("expresslane health probe timed out");

    result
}

/// A provider that is always reachable but always reports total loss.
/// Distinguishes it from a missing reading: the health check must treat
/// persistent zeros as a real 100% loss window, not as "no data yet".
struct AlwaysZeroStats;
impl ExpresslaneMetrics for AlwaysZeroStats {
    fn get_stats(
        &self,
        _session_id: SessionId,
    ) -> Result<ExpresslanePacketStats, ExpresslaneStatsError> {
        Ok(ExpresslanePacketStats::default())
    }
}

/// A provider that always fails to produce a reading.
struct AlwaysUnavailableStats;
impl ExpresslaneMetrics for AlwaysUnavailableStats {
    fn get_stats(
        &self,
        _session_id: SessionId,
    ) -> Result<ExpresslanePacketStats, ExpresslaneStatsError> {
        Err(ExpresslaneStatsError::Unavailable)
    }
}

/// A provider returning zeros - a claim of total loss - degrades exactly
/// like real total loss would. This is the behavior the error return exists
/// to be distinguishable from: an installed provider that has genuinely
/// nothing to report must say so, not fabricate zeros.
#[tokio::test]
async fn zero_stats_readings_degrade_as_total_loss() {
    if skip_without_expresslane() {
        return;
    }

    let (state, _degraded_at, reflected, _) =
        expresslane_health_probe(Some(Arc::new(AlwaysZeroStats)), None).await;

    assert_eq!(
        state,
        ExpresslaneState::Degraded,
        "persistent zeros ARE a reading, read as 100% loss - the safe default \
         the error return exists to be distinguishable from"
    );
    assert!(
        reflected >= 12,
        "a probe that carried no traffic proves nothing"
    );
}

/// A provider that cannot read is tolerated for two windows (skip, touch no
/// snapshots) and fail-safes on the third, never earlier.
#[tokio::test]
async fn failed_local_readings_skip_briefly_then_degrade() {
    if skip_without_expresslane() {
        return;
    }

    let (state, degraded_at, reflected, _) =
        expresslane_health_probe(Some(Arc::new(AlwaysUnavailableStats)), None).await;

    assert_eq!(state, ExpresslaneState::Degraded);
    assert!(
        reflected >= 12,
        "a probe that carried no traffic proves nothing"
    );
    assert_eq!(
        degraded_at,
        Some(3),
        "the first two windows must be tolerated (skip) and the third fail-safe"
    );
}

/// A peer that stops reporting its own stats is exactly as untrustworthy as
/// one that has gone dark: the client must count the missing reports itself
/// and degrade, even though its own local counters read fine throughout.
#[tokio::test]
async fn peer_that_stops_reporting_degrades() {
    if skip_without_expresslane() {
        return;
    }

    let (state, degraded_at, reflected, _) =
        expresslane_health_probe(None, Some(Arc::new(AlwaysUnavailableStats))).await;

    assert_eq!(state, ExpresslaneState::Degraded);
    assert!(
        reflected >= 12,
        "a probe that carried no traffic proves nothing"
    );
    assert_eq!(
        degraded_at,
        Some(3),
        "the first two windows must be tolerated (skip) and the third fail-safe"
    );
}

/// A client that degrades notifies the server, which must degrade too
/// rather than fall back to Inactive and keep offering expresslane.
#[tokio::test]
async fn server_follows_client_degrade() {
    if skip_without_expresslane() {
        return;
    }

    let (state, _degraded_at, _reflected, server_state) =
        expresslane_health_probe(Some(Arc::new(AlwaysZeroStats)), None).await;

    assert_eq!(state, ExpresslaneState::Degraded);
    assert_eq!(server_state, ExpresslaneState::Degraded);
}

/// The inactive state is covered on the in-memory transport.
#[test_case(None, ExpresslaneState::Active; "active")]
#[test_case(Some(Arc::new(AlwaysZeroStats)), ExpresslaneState::Degraded; "degraded")]
#[tokio::test]
async fn roam_publishes_expresslane_keys_with_the_state(
    client_metrics: Option<Arc<dyn ExpresslaneMetrics + Send + Sync>>,
    expected_state: ExpresslaneState,
) {
    if skip_without_expresslane() {
        return;
    }

    struct Publishes(Mutex<Vec<ExpresslaneState>>);
    impl<T> ExpresslaneCb<T> for Publishes {
        fn update(&self, _sid: SessionId, data: ExpresslaneCbData, _s: &T) {
            self.0.lock().unwrap().push(data.state);
        }
    }

    let publishes = Arc::new(Publishes(Default::default()));
    let seen = publishes.clone();
    let (state, _degraded_at, _reflected, (server_state, before, after)) =
        expresslane_health_probe_with(client_metrics, None, Some(publishes), move |server| {
            let before = seen.0.lock().unwrap().clone();
            let roamed: std::net::SocketAddr = "192.0.2.1:4000".parse().unwrap();
            assert_ne!(server.peer_addr(), roamed);
            server.set_peer_addr(roamed);
            let after = seen.0.lock().unwrap()[before.len()..].to_vec();
            (server.expresslane_state(), before, after)
        })
        .await;

    assert_eq!(state, expected_state);
    assert_eq!(server_state, expected_state);
    assert_eq!(before.last(), Some(&expected_state));
    let active = before.iter().filter(|s| **s == ExpresslaneState::Active);
    assert_eq!(active.count(), 1);
    let degraded = before.iter().filter(|s| **s == ExpresslaneState::Degraded);
    assert_eq!(
        degraded.count(),
        usize::from(expected_state == ExpresslaneState::Degraded)
    );
    assert_eq!(after, [expected_state]);
}

/// A server with expresslane disabled must not take up a client's
/// expresslane config: no key install or publish, no state change. It
/// still acks, so the client does not keep retransmitting.
#[tokio::test]
async fn disabled_server_ignores_expresslane_config() {
    if skip_without_expresslane() {
        return;
    }

    struct CallCount(std::sync::atomic::AtomicUsize);
    impl<T> ExpresslaneCb<T> for CallCount {
        fn update(&self, _sid: SessionId, _data: ExpresslaneCbData, _s: &T) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // Set once the client's own key is promoted, i.e. the server acked.
    struct AckSeen(std::sync::atomic::AtomicBool);
    impl<T> ExpresslaneCb<T> for AckSeen {
        fn update(&self, _sid: SessionId, data: ExpresslaneCbData, _s: &T) {
            if !data.self_key.is_invalid() {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let server_cb = Arc::new(CallCount(Default::default()));
    let client_cb = Arc::new(AckSeen(Default::default()));
    let (conn_tx, conn_rx) = oneshot::channel();

    let auth = Arc::new(TestAuth::default());
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert, key) = pki.server_secrets();
    let server_task = server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc: PQCrypto {
                server_pqc: false,
                keyshare: None,
            },
            expresslane: None,
            conn_out: Some(conn_tx),
            metrics: None,
            expresslane_cb: Some(server_cb.clone()),
            cert,
            key,
        },
    );

    let client_task = async move {
        let server_conn = conn_rx.await.expect("server conn handle");

        let ca_cert = pki.root_ca();
        let (tun, _inside_rx) = ChannelTun::new();
        let (ticker, ticker_task) = ConnectionTicker::new();
        let state = ConnectionState { ticker };

        let conn = ClientContextBuilder::new(
            Arc::new(
                TlsClientFactory::builder(
                    TlsLibrary::default(),
                    client_sock.connection_type(),
                    ca_cert,
                )
                .unwrap()
                .build(),
            ),
            Some(Arc::new(tun)),
            Arc::new(Client),
            connection_ticker_cb,
        )
        .with_expresslane(DEFAULT_EXPRESSLANE_KEYS_ROTATION_INTERVAL)
        .with_expresslane_cb(client_cb.clone())
        .build()
        .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("LET ME IN")
        .connect(state)
        .unwrap();
        let conn = Arc::new(Mutex::new(conn));

        let mut join_set = JoinSet::new();
        ticker_task.spawn_in(Arc::downgrade(&conn), &mut join_set);

        let mut ticks = tokio::time::interval(std::time::Duration::from_millis(50));

        loop {
            tokio::select! {
                is_readable = client_sock.readable() => {
                    is_readable.expect("client socket readable");

                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match client_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_nr) => {}
                        Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                            continue;
                        }
                        Err(err) => panic!("read for sock {err}"),
                    };

                    let mut conn = conn.lock().unwrap();
                    let pkt = OutsidePacket::Wire(&mut buf);
                    if let Err(err) = conn.outside_data_received(pkt) {
                        panic!("{err}")
                    }
                }

                _ = ticks.tick() => {
                    if client_cb.0.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                }
            }
        }

        assert_eq!(
            server_conn.lock().unwrap().expresslane_state(),
            ExpresslaneState::Disabled
        );
        assert_eq!(
            server_cb.0.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "a disabled server must not install or publish the client key"
        );
        assert_eq!(
            conn.lock().unwrap().expresslane_state(),
            ExpresslaneState::Inactive
        );

        conn.lock().unwrap().disconnect().unwrap();
    };

    tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout()),
        async move { tokio::join!(server_task, client_task) },
    )
    .await
    .expect("client never saw its expresslane config acked");
}

/// The server announces a session id rotation with a ping stamped with the
/// new id. An idle client's pong to it has to carry the new id already, so
/// that it completes the rotation without waiting for other traffic.
#[tokio::test]
async fn idle_client_acknowledges_session_id_rotation_with_its_pong() {
    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let (conn_tx, conn_rx) = oneshot::channel();

    let auth = Arc::new(TestAuth::default());
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert, key) = pki.server_secrets();
    let server_task = server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc: PQCrypto {
                server_pqc: false,
                keyshare: None,
            },
            expresslane: None,
            conn_out: Some(conn_tx),
            metrics: None,
            expresslane_cb: None,
            cert,
            key,
        },
    );

    let client_task = async move {
        let server_conn = conn_rx.await.expect("server conn handle");

        let ca_cert = pki.root_ca();
        let (tun, _inside_rx) = ChannelTun::new();
        let (ticker, ticker_task) = ConnectionTicker::new();
        let state = ConnectionState { ticker };

        let conn = ClientContextBuilder::new(
            Arc::new(
                TlsClientFactory::builder(
                    TlsLibrary::default(),
                    client_sock.connection_type(),
                    ca_cert,
                )
                .unwrap()
                .build(),
            ),
            Some(Arc::new(tun)),
            Arc::new(Client),
            connection_ticker_cb,
        )
        .build()
        .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("LET ME IN")
        .connect(state)
        .unwrap();
        let conn = Arc::new(Mutex::new(conn));

        let mut join_set = JoinSet::new();
        ticker_task.spawn_in(Arc::downgrade(&conn), &mut join_set);

        let mut ticks = tokio::time::interval(std::time::Duration::from_millis(50));
        let mut rotated_to = None;

        loop {
            tokio::select! {
                is_readable = client_sock.readable() => {
                    is_readable.expect("client socket readable");

                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match client_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_nr) => {}
                        Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                            continue;
                        }
                        Err(err) => panic!("read for sock {err}"),
                    };

                    let mut conn = conn.lock().unwrap();
                    let pkt = OutsidePacket::Wire(&mut buf);
                    if let Err(err) = conn.outside_data_received(pkt) {
                        panic!("{err}")
                    }
                }

                _ = ticks.tick() => {
                    let mut server = server_conn.lock().unwrap();
                    match rotated_to {
                        None if server.state() == State::Online
                            && conn.lock().unwrap().state() == State::Online =>
                        {
                            rotated_to = Some(server.rotate_session_id().unwrap());
                        }
                        Some(new) if server.session_id() == new => {
                            assert_eq!(server.pending_session_id(), None);
                            assert_eq!(conn.lock().unwrap().session_id(), new);
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        conn.lock().unwrap().disconnect().unwrap();
    };

    tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout()),
        async move { tokio::join!(server_task, client_task) },
    )
    .await
    .expect("the client's pong never completed the session id rotation");
}

/// The session id in a packet's header is only adopted once the packet's
/// record decrypts. A replayed datagram, or one whose record fails to
/// decrypt, must not move the client to the id in its header.
#[tokio::test]
async fn client_ignores_session_id_of_replayed_or_corrupted_packets() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Phase {
        Connecting,
        AwaitPing,
        AwaitSecondPing,
        Done,
    }

    fn with_session(raw: &BytesMut, session: SessionId) -> BytesMut {
        let mut pkt = raw.clone();
        pkt[8..16].copy_from_slice(session.as_bytes());
        pkt
    }

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let (conn_tx, conn_rx) = oneshot::channel();

    let auth = Arc::new(TestAuth::default());
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert, key) = pki.server_secrets();
    let server_task = server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc: PQCrypto {
                server_pqc: false,
                keyshare: None,
            },
            expresslane: None,
            conn_out: Some(conn_tx),
            metrics: None,
            expresslane_cb: None,
            cert,
            key,
        },
    );

    let client_task = async move {
        let server_conn = conn_rx.await.expect("server conn handle");

        let ca_cert = pki.root_ca();
        let (tun, _inside_rx) = ChannelTun::new();
        let (ticker, ticker_task) = ConnectionTicker::new();
        let state = ConnectionState { ticker };

        let conn = ClientContextBuilder::new(
            Arc::new(
                TlsClientFactory::builder(
                    TlsLibrary::default(),
                    client_sock.connection_type(),
                    ca_cert,
                )
                .unwrap()
                .build(),
            ),
            Some(Arc::new(tun)),
            Arc::new(Client),
            connection_ticker_cb,
        )
        .build()
        .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("LET ME IN")
        .connect(state)
        .unwrap();
        let conn = Arc::new(Mutex::new(conn));

        let mut join_set = JoinSet::new();
        ticker_task.spawn_in(Arc::downgrade(&conn), &mut join_set);

        let bogus = SessionId::from_const([0x42; 8]);
        let mut phase = Phase::Connecting;
        let mut ticks = tokio::time::interval(std::time::Duration::from_millis(50));

        while phase != Phase::Done {
            tokio::select! {
                is_readable = client_sock.readable() => {
                    is_readable.expect("client socket readable");

                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match client_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_nr) => {}
                        Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                            continue;
                        }
                        Err(err) => panic!("read for sock {err}"),
                    };
                    let raw = buf.clone();

                    let mut conn = conn.lock().unwrap();
                    let session = conn.session_id();
                    match phase {
                        Phase::Connecting => {}
                        Phase::AwaitPing => {
                            // Deliver the ping, then replay it under another id.
                            let pkt = OutsidePacket::Wire(&mut buf);
                            conn.outside_data_received(pkt).unwrap();
                            let mut replay = with_session(&raw, bogus);
                            let pkt = OutsidePacket::Wire(&mut replay);
                            let _ = conn.outside_data_received(pkt);
                            assert_eq!(conn.session_id(), session, "adopted a replayed packet's id");
                            phase = Phase::AwaitSecondPing;
                            server_conn.lock().unwrap().keepalive().unwrap();
                            continue;
                        }
                        Phase::AwaitSecondPing => {
                            // Corrupt the record, then deliver the original.
                            let mut corrupted = with_session(&raw, bogus);
                            let last = corrupted.len() - 1;
                            corrupted[last] ^= 0xff;
                            let pkt = OutsidePacket::Wire(&mut corrupted);
                            let _ = conn.outside_data_received(pkt);
                            assert_eq!(conn.session_id(), session, "adopted a corrupted packet's id");
                            phase = Phase::Done;
                        }
                        Phase::Done => unreachable!(),
                    }
                    let pkt = OutsidePacket::Wire(&mut buf);
                    if let Err(err) = conn.outside_data_received(pkt) {
                        panic!("{err}")
                    }
                }

                _ = ticks.tick() => {
                    if phase == Phase::Connecting
                        && conn.lock().unwrap().state() == State::Online
                        && server_conn.lock().unwrap().state() == State::Online
                    {
                        phase = Phase::AwaitPing;
                        server_conn.lock().unwrap().keepalive().unwrap();
                    }
                }
            }
        }

        conn.lock().unwrap().disconnect().unwrap();
    };

    tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout()),
        async move { tokio::join!(server_task, client_task) },
    )
    .await
    .expect("test never reached the replayed and corrupted packets");
}

#[tokio::test]
async fn a_rejected_transport_packet_is_not_outside_activity() {
    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let (conn_tx, conn_rx) = oneshot::channel();

    let auth = Arc::new(TestAuth::default());
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let (cert, key) = pki.server_secrets();
    let server_task = server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc: PQCrypto {
                server_pqc: false,
                keyshare: None,
            },
            expresslane: None,
            conn_out: Some(conn_tx),
            metrics: None,
            expresslane_cb: None,
            cert,
            key,
        },
    );

    let client_task = async move {
        let server_conn = conn_rx.await.expect("server conn handle");

        let ca_cert = pki.root_ca();
        let (tun, _inside_rx) = ChannelTun::new();
        let (ticker, ticker_task) = ConnectionTicker::new();
        let state = ConnectionState { ticker };

        let conn = ClientContextBuilder::new(
            Arc::new(
                TlsClientFactory::builder(
                    TlsLibrary::default(),
                    client_sock.connection_type(),
                    ca_cert,
                )
                .unwrap()
                .build(),
            ),
            Some(Arc::new(tun)),
            Arc::new(Client),
            connection_ticker_cb,
        )
        .build()
        .start_connect(client_sock.clone().into_io_send_callback(), MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("LET ME IN")
        .connect(state)
        .unwrap();
        let conn = Arc::new(Mutex::new(conn));

        let mut join_set = JoinSet::new();
        ticker_task.spawn_in(Arc::downgrade(&conn), &mut join_set);

        let mut pinged = false;
        let mut ticks = tokio::time::interval(std::time::Duration::from_millis(50));

        loop {
            tokio::select! {
                is_readable = client_sock.readable() => {
                    is_readable.expect("client socket readable");

                    let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
                    match client_sock.try_recv_buf(&mut buf) {
                        Ok(0) => panic!("EOF"),
                        Ok(_nr) => {}
                        Err(err) if matches!(err.kind(), std::io::ErrorKind::WouldBlock) => {
                            continue;
                        }
                        Err(err) => panic!("read for sock {err}"),
                    };
                    let raw = buf.clone();

                    let mut conn = conn.lock().unwrap();
                    if !pinged {
                        conn.outside_data_received(OutsidePacket::Wire(&mut buf)).unwrap();
                        continue;
                    }

                    let before = conn.activity().last_outside_data_received;
                    std::thread::sleep(std::time::Duration::from_millis(2));

                    // Sent ahead of the original, so neither is a replay.
                    let mut forged = raw.clone();
                    let last = forged.len() - 1;
                    forged[last] ^= 0xff;
                    let mut garbage = raw.clone();
                    garbage[Header::WIRE_SIZE..].fill(0x5a);
                    for mut pkt in [forged, garbage] {
                        let _ = conn.outside_data_received(OutsidePacket::Wire(&mut pkt));
                        assert_eq!(conn.activity().last_outside_data_received, before);
                    }

                    if conn.outside_data_received(OutsidePacket::Wire(&mut buf)).unwrap() == 0 {
                        continue; // no frames, so not the ping
                    }
                    let accepted = conn.activity().last_outside_data_received;
                    assert!(accepted > before);
                    std::thread::sleep(std::time::Duration::from_millis(2));

                    let mut replayed = raw;
                    let _ = conn.outside_data_received(OutsidePacket::Wire(&mut replayed));
                    assert_eq!(conn.activity().last_outside_data_received, accepted);
                    break;
                }

                _ = ticks.tick() => {
                    if !pinged
                        && conn.lock().unwrap().state() == State::Online
                        && server_conn.lock().unwrap().state() == State::Online
                    {
                        pinged = true;
                        server_conn.lock().unwrap().keepalive().unwrap();
                    }
                }
            }
        }

        conn.lock().unwrap().disconnect().unwrap();
    };

    tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout()),
        async move { tokio::join!(server_task, client_task) },
    )
    .await
    .expect("test never reached the rejected packets");
}

/// PMTUD reports its progress to the application: `Event::PmtudStateChanged`
/// fires once per state or estimate change (never for a no-op step), the
/// getter agrees with the last event, and for every step that requests a
/// probe the event is delivered before that probe reaches the outside I/O.
#[tokio::test]
async fn pmtud_reports_status_changes() {
    /// One entry per PMTUD event and per outside send, in the order the
    /// connection produced them: both happen synchronously inside the call
    /// that drives the state machine, so the log preserves their ordering.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Entry {
        Online,
        Pmtud(PmtudStatus),
        Send(usize),
    }
    type Log = Arc<Mutex<Vec<Entry>>>;

    struct RecordingSock {
        inner: Arc<TestDatagramSock>,
        log: Log,
    }

    impl OutsideIOSendCallback for RecordingSock {
        fn send(&self, buf: &[u8]) -> IOCallbackResult<usize> {
            self.log.lock().unwrap().push(Entry::Send(buf.len()));
            self.inner.send(buf)
        }

        fn send_gso(
            &self,
            bufs: &[std::io::IoSlice<'_>],
            gso_size: u16,
        ) -> IOCallbackResult<usize> {
            self.inner.send_gso(bufs, gso_size)
        }

        fn peer_addr(&self) -> std::net::SocketAddr {
            self.inner.peer_addr()
        }

        // Unix datagram sockets have no DF bit; accept the probe bracket.
        fn enable_pmtud_probe(&self) -> std::io::Result<()> {
            Ok(())
        }

        fn disable_pmtud_probe(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct RecordingEvents {
        inner: EventStreamCallback,
        log: Log,
    }

    impl EventCallback for RecordingEvents {
        fn event(&mut self, event: Event) {
            match &event {
                Event::StateChanged(State::Online) => self.log.lock().unwrap().push(Entry::Online),
                Event::PmtudStateChanged(status) => {
                    self.log.lock().unwrap().push(Entry::Pmtud(*status))
                }
                _ => {}
            }
            self.inner.event(event);
        }
    }

    // Take the shared test PKI before the timeout window (RSA keygen is very
    // slow on QEMU, and only happens on first use).
    let pki = TestPki::get_valid(2, RsaKeySize::_2048);

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let (auth, _last_method) = TestAuth::new();
    let pqc = PQCrypto {
        server_pqc: false,
        keyshare: None,
    };

    // The server answers every probe Ping with a Pong.
    let (cert, key) = pki.server_secrets();
    let mut server_task = tokio::spawn(server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc,
            expresslane: None,
            conn_out: None,
            metrics: None,
            expresslane_cb: None,
            cert,
            key,
        },
    ));

    let log: Log = Default::default();
    let ca_cert = pki.root_ca();
    let (tun, _inside_rx) = ChannelTun::new();
    let (event_cb, mut event_stream) = EventStreamCallback::new();
    let (ticker, ticker_task) = ConnectionTicker::new();
    let (pmtud_timer, pmtud_timer_task) = lightway_app_utils::DplpmtudTimer::new();
    let state = ConnectionState { ticker };
    let outside: OutsideIOSendCallbackArg = Arc::new(RecordingSock {
        inner: client_sock.clone(),
        log: log.clone(),
    });

    let client = ClientContextBuilder::new(
        Arc::new(
            TlsClientFactory::builder(
                TlsLibrary::default(),
                client_sock.connection_type(),
                ca_cert,
            )
            .unwrap()
            .build(),
        ),
        Some(Arc::new(tun)),
        Arc::new(Client),
        connection_ticker_cb,
    )
    .build()
    .start_connect(outside, MAX_OUTSIDE_MTU)
    .unwrap()
    .with_auth_token("LET ME IN")
    .with_event_cb(Box::new(RecordingEvents {
        inner: event_cb,
        log: log.clone(),
    }))
    .with_pmtud_timer(pmtud_timer)
    .connect(state)
    .unwrap();
    let client = Arc::new(Mutex::new(client));

    let mut join_set = JoinSet::new();
    ticker_task.spawn_in(Arc::downgrade(&client), &mut join_set);
    pmtud_timer_task.spawn(Arc::downgrade(&client), &mut join_set);

    // Drain events so the stream never backpressures the connection.
    tokio::spawn(async move { while event_stream.next().await.is_some() {} });

    // Pump the client until the search converges. Nothing is lost on the
    // socket pair, so no probe timer ever fires and every probe is confirmed.
    let driver = async {
        loop {
            client_sock
                .readable()
                .await
                .expect("client socket readable");
            let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
            match client_sock.try_recv_buf(&mut buf) {
                Ok(0) => panic!("EOF"),
                Ok(_) => {}
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock) => continue,
                Err(e) => panic!("client recv: {e}"),
            }
            let mut c = client.lock().unwrap();
            let pkt = OutsidePacket::Wire(&mut buf);
            c.outside_data_received(pkt).expect("outside data received");
            if c.pmtud_status()
                .is_some_and(|s| s.state == PmtudState::SearchComplete)
            {
                return;
            }
        }
    };

    tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout()),
        async {
            tokio::select! {
                _ = driver => {}
                r = &mut server_task => panic!("server task ended early: {r:?}"),
            }
        },
    )
    .await
    .expect("test timed out");

    let log = log.lock().unwrap().clone();
    let online = log
        .iter()
        .position(|e| *e == Entry::Online)
        .expect("Online was reported");
    let pmtud: Vec<(usize, PmtudStatus)> = log
        .iter()
        .enumerate()
        .filter_map(|(i, e)| match e {
            Entry::Pmtud(s) => Some((i, *s)),
            _ => None,
        })
        .collect();
    assert!(
        pmtud.first().is_some_and(|(i, _)| *i > online),
        "discovery starts once Online: {log:?}"
    );

    // One event per change, none for a no-op step: base 1250, big steps of
    // 32 up to max_dtls_mtu(MAX_OUTSIDE_MTU) = 1419, at which point the
    // search converges without an intermediate Searching(1419).
    let expected = [
        (PmtudState::Base, None),
        (PmtudState::Searching, Some(1250)),
        (PmtudState::Searching, Some(1282)),
        (PmtudState::Searching, Some(1314)),
        (PmtudState::Searching, Some(1346)),
        (PmtudState::Searching, Some(1378)),
        (PmtudState::Searching, Some(1410)),
        (PmtudState::SearchComplete, Some(1419)),
    ];
    let observed: Vec<_> = pmtud.iter().map(|(_, s)| (s.state, s.plpmtu)).collect();
    assert_eq!(observed, expected, "full log: {log:?}");
    for (_, s) in &pmtud {
        // wire::Data frame overhead: kind byte plus 2-byte length.
        assert_eq!(s.max_packet_size, s.plpmtu.map(|p| p as usize - 3), "{s:?}");
    }

    // The getter reports the same snapshot as the last event.
    assert_eq!(
        client.lock().unwrap().pmtud_status(),
        pmtud.last().map(|(_, s)| *s)
    );

    // Every snapshot that requests a probe is delivered BEFORE that probe
    // is sent: the next log entry after it is the probe itself (an
    // encrypted datagram at least as large as the probed PLPMTU, which here
    // is never below the base).
    for (i, s) in &pmtud {
        if s.state == PmtudState::SearchComplete {
            continue;
        }
        match log.get(i + 1) {
            Some(Entry::Send(len)) => {
                assert!(*len >= 1250, "probe after {s:?} was only {len} bytes")
            }
            other => panic!("expected the probe send right after {s:?}, found {other:?}"),
        }
    }
}

/// A PMTUD probe that meets a blocked socket never leaves later without
/// the probe mode. Else the path fragments it, the probe succeeds, and
/// PMTUD learns an MTU that is too large.
#[tokio::test]
async fn a_blocked_pmtud_probe_never_leaves_without_probe_mode() {
    /// The smallest probe that PMTUD sends (its base PLPMTU). Every other
    /// datagram in this test is much smaller.
    const PROBE_LEN: usize = 1250;

    #[derive(Default)]
    struct Shared {
        probe_mode: bool,
        blocked_probes: usize,
        /// Length of each datagram sent after the blocked probe, and
        /// whether probe mode was on.
        sends: Vec<(usize, bool)>,
    }

    struct BlockingSock {
        inner: Arc<TestDatagramSock>,
        shared: Arc<Mutex<Shared>>,
    }

    impl OutsideIOSendCallback for BlockingSock {
        fn send(&self, buf: &[u8]) -> IOCallbackResult<usize> {
            let mut shared = self.shared.lock().unwrap();
            if shared.probe_mode && shared.blocked_probes == 0 {
                shared.blocked_probes += 1;
                return IOCallbackResult::WouldBlock;
            }
            if shared.blocked_probes > 0 {
                let probe_mode = shared.probe_mode;
                shared.sends.push((buf.len(), probe_mode));
            }
            self.inner.send(buf)
        }

        fn send_gso(
            &self,
            bufs: &[std::io::IoSlice<'_>],
            gso_size: u16,
        ) -> IOCallbackResult<usize> {
            self.inner.send_gso(bufs, gso_size)
        }

        fn peer_addr(&self) -> std::net::SocketAddr {
            self.inner.peer_addr()
        }

        fn enable_pmtud_probe(&self) -> std::io::Result<()> {
            self.shared.lock().unwrap().probe_mode = true;
            Ok(())
        }

        fn disable_pmtud_probe(&self) -> std::io::Result<()> {
            self.shared.lock().unwrap().probe_mode = false;
            Ok(())
        }
    }

    let pki = TestPki::get_valid(2, RsaKeySize::_2048);

    let (client_sock, server_sock) = UnixDatagram::pair().expect("UnixDatagram");
    let server_sock = Arc::new(TestDatagramSock(server_sock));
    let client_sock = Arc::new(TestDatagramSock(client_sock));

    let (auth, _last_method) = TestAuth::new();
    let (cert, key) = pki.server_secrets();
    let mut server_task = tokio::spawn(server(
        server_sock,
        TestServerConfig {
            libraries: Libraries::default(),
            auth,
            pqc: PQCrypto {
                server_pqc: false,
                keyshare: None,
            },
            expresslane: None,
            conn_out: None,
            metrics: None,
            expresslane_cb: None,
            cert,
            key,
        },
    ));

    let shared: Arc<Mutex<Shared>> = Default::default();
    let (tun, _inside_rx) = ChannelTun::new();
    let (ticker, ticker_task) = ConnectionTicker::new();
    let (pmtud_timer, _pmtud_timer_task) = lightway_app_utils::DplpmtudTimer::new();
    let outside: OutsideIOSendCallbackArg = Arc::new(BlockingSock {
        inner: client_sock.clone(),
        shared: shared.clone(),
    });

    let client = ClientContextBuilder::new(
        Arc::new(
            TlsClientFactory::builder(
                TlsLibrary::default(),
                client_sock.connection_type(),
                pki.root_ca(),
            )
            .unwrap()
            .build(),
        ),
        Some(Arc::new(tun)),
        Arc::new(Client),
        connection_ticker_cb,
    )
    .build()
    .start_connect(outside, MAX_OUTSIDE_MTU)
    .unwrap()
    .with_auth_token("LET ME IN")
    .with_pmtud_timer(pmtud_timer)
    .connect(ConnectionState { ticker })
    .unwrap();
    let client = Arc::new(Mutex::new(client));

    let mut join_set = JoinSet::new();
    ticker_task.spawn_in(Arc::downgrade(&client), &mut join_set);

    // Going Online starts PMTUD, which sends the first probe at once.
    let driver = async {
        loop {
            client_sock
                .readable()
                .await
                .expect("client socket readable");
            let mut buf = BytesMut::with_capacity(MAX_OUTSIDE_MTU);
            match client_sock.try_recv_buf(&mut buf) {
                Ok(0) => panic!("EOF"),
                Ok(_) => {}
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock) => continue,
                Err(e) => panic!("client recv: {e}"),
            }
            let mut c = client.lock().unwrap();
            let pkt = OutsidePacket::Wire(&mut buf);
            c.outside_data_received(pkt).expect("outside data received");
            if c.state() == State::Online {
                return;
            }
        }
    };

    tokio::time::timeout(
        std::time::Duration::from_millis(get_test_timeout()),
        async {
            tokio::select! {
                _ = driver => {}
                r = &mut server_task => panic!("server task ended early: {r:?}"),
            }
        },
    )
    .await
    .expect("test timed out");

    assert_eq!(shared.lock().unwrap().blocked_probes, 1);

    // The socket is free again, and the next frame is not a probe.
    client.lock().unwrap().keepalive().expect("keepalive");

    let shared = shared.lock().unwrap();
    let late: Vec<_> = shared
        .sends
        .iter()
        .filter(|(len, probe_mode)| *len >= PROBE_LEN && !probe_mode)
        .collect();
    assert!(
        late.is_empty(),
        "probe sent without probe mode: {:?}",
        shared.sends
    );
}

/// A failed send must not stop the other records of the same call to
/// the session. Records left behind go out with a later, unrelated send,
/// for example inside a GSO batch, where a short stale record sets the
/// segment size of the whole batch.
#[tokio::test]
async fn a_failed_send_still_sends_the_other_records() {
    struct CountingSock {
        sends: Mutex<usize>,
        fail_first: bool,
    }

    impl OutsideIOSendCallback for CountingSock {
        fn send(&self, buf: &[u8]) -> IOCallbackResult<usize> {
            let mut sends = self.sends.lock().unwrap();
            *sends += 1;
            if self.fail_first && *sends == 1 {
                return IOCallbackResult::Err(std::io::Error::other("refused"));
            }
            IOCallbackResult::Ok(buf.len())
        }

        fn send_gso(
            &self,
            _bufs: &[std::io::IoSlice<'_>],
            _gso_size: u16,
        ) -> IOCallbackResult<usize> {
            IOCallbackResult::Err(std::io::ErrorKind::Unsupported.into())
        }

        fn peer_addr(&self) -> std::net::SocketAddr {
            ([127, 0, 0, 1], 1).into()
        }
    }

    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let connect = |fail_first| {
        let sock = Arc::new(CountingSock {
            sends: Mutex::new(0),
            fail_first,
        });
        let (tun, _inside_rx) = ChannelTun::new();
        let (ticker, _ticker_task) = ConnectionTicker::new();
        let result = ClientContextBuilder::new(
            Arc::new(
                TlsClientFactory::builder(
                    TlsLibrary::default(),
                    ConnectionType::Datagram,
                    pki.root_ca(),
                )
                .unwrap()
                .build(),
            ),
            Some(Arc::new(tun)),
            Arc::new(Client),
            connection_ticker_cb,
        )
        .build()
        .start_connect(sock.clone(), MAX_OUTSIDE_MTU)
        .unwrap()
        .with_auth_token("LET ME IN")
        .connect(ConnectionState { ticker });
        (result.is_ok(), *sock.sends.lock().unwrap())
    };

    let (ok, records) = connect(false);
    assert!(ok);
    assert!(
        records > 1,
        "the client sends its first flight more than once"
    );

    let (ok, sends) = connect(true);
    assert!(!ok);
    assert_eq!(sends, records);
}

/// A DTLS retransmit that fails to send must not stop the DTLS timer.
/// Else the handshake waits with no retransmit and no timeout.
#[test]
fn a_failed_retransmit_keeps_the_dtls_timer() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

    struct FailingSock {
        fail: AtomicBool,
        sends: AtomicUsize,
    }

    impl OutsideIOSendCallback for FailingSock {
        fn send(&self, buf: &[u8]) -> IOCallbackResult<usize> {
            self.sends.fetch_add(1, Relaxed);
            if self.fail.load(Relaxed) {
                return IOCallbackResult::Err(std::io::ErrorKind::NetworkUnreachable.into());
            }
            IOCallbackResult::Ok(buf.len())
        }

        fn send_gso(
            &self,
            _bufs: &[std::io::IoSlice<'_>],
            _gso_size: u16,
        ) -> IOCallbackResult<usize> {
            IOCallbackResult::Err(std::io::ErrorKind::Unsupported.into())
        }

        fn peer_addr(&self) -> std::net::SocketAddr {
            ([127, 0, 0, 1], 1).into()
        }
    }

    /// The number of ticks that the connection scheduled.
    struct Ticks(usize);

    struct NoIpConfig;

    impl ClientIpConfig<Ticks> for NoIpConfig {
        fn ip_config(&self, _state: &mut Ticks, _ip_config: InsideIpConfig) {}
    }

    fn count_tick(_d: std::time::Duration, ticks: &mut Ticks, _tick_type: TickType) {
        ticks.0 += 1;
    }

    let pki = TestPki::get_valid(2, RsaKeySize::_2048);
    let sock = Arc::new(FailingSock {
        fail: AtomicBool::new(false),
        sends: AtomicUsize::new(0),
    });
    let mut client = ClientContextBuilder::new(
        Arc::new(
            TlsClientFactory::builder(
                TlsLibrary::default(),
                ConnectionType::Datagram,
                pki.root_ca(),
            )
            .unwrap()
            .build(),
        ),
        None,
        Arc::new(NoIpConfig),
        count_tick,
    )
    .build()
    .start_connect(sock.clone(), MAX_OUTSIDE_MTU)
    .unwrap()
    .with_auth_token("LET ME IN")
    .connect(Ticks(0))
    .unwrap();

    let sent = sock.sends.load(Relaxed);
    sock.fail.store(true, Relaxed);

    // The server never answers, so a tick soon retransmits the first flight.
    let start = std::time::Instant::now();
    let (scheduled, result) = loop {
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
        std::thread::sleep(client.tick_interval().expect("DTLS timer"));
        let scheduled = client.app_state().0;
        let result = client.tick(TickType::ConnectionTick);
        if sock.sends.load(Relaxed) > sent {
            break (scheduled, result);
        }
    };

    assert!(client.app_state().0 > scheduled, "the DTLS timer stopped");
    assert!(result.is_ok(), "{result:?}");
}

/// Records the arguments that the connection gives to its transport, and
/// builds no transport.
#[derive(Default)]
struct RecordingFactory(std::sync::Mutex<Option<usize>>);

impl ClientTransportFactory for RecordingFactory {
    fn connect(
        &self,
        args: TransportArgs,
        _client: ClientTransportArgs,
    ) -> Result<Box<dyn Transport>, TransportError> {
        *self.0.lock().unwrap() = Some(args.max_udp_payload);
        Err(TransportError::new(true, "no transport"))
    }
}

/// A transport without a wire header can fill the whole UDP payload, so
/// the connection must not keep room for that header.
#[tokio::test]
async fn a_transport_gets_the_whole_udp_payload() {
    let (client_sock, _server_sock) = UnixStream::pair().expect("UnixStream");
    let client_sock = Arc::new(TestStreamSock(client_sock));
    let factory = Arc::new(RecordingFactory::default());
    let (ticker, _ticker_task) = ConnectionTicker::new();

    let res = ClientContextBuilder::new(
        factory.clone(),
        None,
        Arc::new(Client),
        connection_ticker_cb,
    )
    .build()
    .start_connect(client_sock.into_io_send_callback(), MAX_OUTSIDE_MTU)
    .unwrap()
    .with_auth_token("LET ME IN")
    .connect(ConnectionState { ticker });

    assert!(res.is_err());
    assert_eq!(*factory.0.lock().unwrap(), Some(MAX_OUTSIDE_MTU - 20 - 8));
}

/// DTLS keeps room for the wire header in front of each record, and for
/// its own record header.
#[test]
fn a_dtls_transport_keeps_room_for_the_wire_header() {
    let ca_cert = TestPki::get_valid(2, RsaKeySize::_2048).root_ca();
    let factory =
        TlsClientFactory::builder(TlsLibrary::default(), ConnectionType::Datagram, ca_cert)
            .unwrap()
            .build();

    let transport = factory
        .connect(
            TransportArgs {
                max_udp_payload: MAX_OUTSIDE_MTU - 20 - 8,
            },
            ClientTransportArgs::default(),
        )
        .unwrap();

    assert_eq!(
        transport.max_frame_payload(),
        MAX_OUTSIDE_MTU - 20 - 8 - 16 - 37
    );
}
