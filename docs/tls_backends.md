# TLS backends
Lightway delegates all TLS/DTLS handling to a TLS backend that the client
and the server select at startup. Two backends are supported:
* **wolfSSL** (default) - the main, recommended backend, used for all release
  builds. Provided by the [`wolfssl`](https://crates.io/crates/wolfssl) crate.
* **BoringSSL** - now supported as an alternative backend, provided by the
  in-tree `lightway-boring` crate (a thin layer over Cloudflare's
  [`boring`](https://github.com/cloudflare/boring) bindings, designed as a
  drop-in replacement for the `wolfssl` crate's API).

> [!CAUTION]
> The backends are not fully equivalent: switching backend changes some
> runtime behavior, such as which TLS 1.3 cipher suites a server accepts.

## Backend selection
The `wolfssl` and `boringssl` cargo features select the backends that the
build includes. The default features of `lightway-core`, `lightway-client`
and `lightway-server` include both. `lightway-core` fails the build with a
`compile_error!` if neither is enabled.

The `tls_backend` setting of the client and the server selects the backend
at startup. The default is `wolfssl` when the build includes it. A setting
that names a backend that the build does not include is a configuration
error. The mobile client has no `tls_backend` setting, and uses the default.

When the `keyshare` setting of the client is not set, the client offers the
default key share of its backend: `p521mlkem1024` on wolfSSL and
`x25519mlkem768` on BoringSSL. BoringSSL has no `p521mlkem1024`, so a
BoringSSL client with that setting fails when it connects.

To build with one backend only, disable the default features and enable
`wolfssl` or `boringssl`. Do this for a smaller binary, or for a toolchain
that cannot build BoringSSL. For example, the wolfSSL cross builds and the
wolfSSL Windows build include wolfSSL only.

## How the switch actually works

* `lightway_core::TlsBackend` names the backends that the build includes.
  `TlsClientFactory::builder` and `TlsServerFactory::new` take one.
* `lightway-core/src/tls/mod.rs` owns the TLS types that the rest of the
  codebase uses, for example `ProtocolVersion` and `RootCertificate`. No
  type of a backend crate crosses the `lightway-core` API.
* `lightway-core/src/transport/tls/generic.rs` holds the TLS transport. It
  is generic over the traits in `backend.rs`. `wolfssl_backend.rs` and
  `boringssl_backend.rs` implement these traits for their backend, and hold the
  parts that differ between the backends.
* ExpressLane uses the AES-GCM of wolfSSL when the build includes it, and
  the AES-GCM of BoringSSL when it does not. AES-GCM interoperates, so the
  client and the server can use different backends.

## Behavioral differences
### (D)TLS 1.3 cipher suite restriction
**BoringSSL** cannot restrict or reorder TLS 1.3 cipher suites at all.
This is an upstream design decision: BoringSSL's TLS 1.3 suites (and preferences) are fixed and do not participate in the `SSL_CTX_set_cipher_list` mechanism.
The client logs a message about this once.

In practice, a BoringSSL-backed server always accepts all three TLS 1.3
suites - `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
`TLS_CHACHA20_POLY1305_SHA256` - and selects among them using BoringSSL's
built-in preference (typically AES-128-GCM on machines with AES hardware).
Therefore,

* **AES-128-GCM may be negotiated** even though the configured cipher list
  requests AES-256/ChaCha20 only, including with clients that would be
  rejected by a wolfSSL-backed server.
 
* **The DTLS ChaCha20-first preference is not honored**; the negotiated
  suite for Lightway/UDP follows BoringSSL's built-in ordering instead.