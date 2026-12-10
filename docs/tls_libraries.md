# TLS libraries
Lightway delegates all TLS/DTLS handling to a TLS library that the client
and the server select at startup. Two libraries are supported:
* **wolfSSL** (default) - the main, recommended library, used for all release
  builds. Provided by the [`wolfssl`](https://crates.io/crates/wolfssl) crate.
* **BoringSSL** - now supported as an alternative library, provided by the
  in-tree `lightway-boring` crate (a thin layer over Cloudflare's
  [`boring`](https://github.com/cloudflare/boring) bindings, designed as a
  drop-in replacement for the `wolfssl` crate's API).

> [!CAUTION]
> The libraries are not fully equivalent: a change of library changes some
> runtime behavior, such as which TLS 1.3 cipher suites a server accepts.

## Library selection
The `wolfssl` and `boringssl` cargo features select the libraries that the
build includes. The default features of `lightway-core`, `lightway-client`
and `lightway-server` include both. `lightway-core` fails the build with a
`compile_error!` if neither is enabled.

The `tls_library` setting of the client and the server selects the library
at startup. The default is `wolfssl` when the build includes it. A setting
that names a library that the build does not include is a configuration
error. The mobile client has no `tls_library` setting, and uses the default.

When the `keyshare` setting of the client is not set, the client offers the
default key share of its library: `p521mlkem1024` on wolfSSL and
`x25519mlkem768` on BoringSSL. BoringSSL has no `p521mlkem1024`, so that
setting with `tls_library: boringssl` is a configuration error. A build
without wolfSSL does not have the `p521mlkem1024` value.

To build with one library only, disable the default features and enable
`wolfssl` or `boringssl`. Do this for a smaller binary, or for a toolchain
that cannot build BoringSSL. For example, the wolfSSL cross builds and the
wolfSSL Windows build include wolfSSL only.

## How the switch actually works

* `lightway_core::TlsLibrary` names the libraries that the build includes.
  `TlsClientFactory::builder` and `TlsServerFactory::new` take one.
* `lightway-core/src/tls/mod.rs` owns the TLS types that the rest of the
  codebase uses, for example `ProtocolVersion` and `RootCertificate`. No
  type of a library crate crosses the `lightway-core` API.
* `lightway-core/src/transport/tls/generic.rs` holds the TLS transport. It
  is generic over the traits in `library.rs`. `wolfssl_lib.rs` and
  `boringssl_lib.rs` implement these traits for their library, and hold the
  parts that differ between the libraries.
* ExpressLane uses the AES-GCM of wolfSSL when the build includes it, and
  the AES-GCM of BoringSSL when it does not. AES-GCM interoperates, so the
  client and the server can use different libraries.

## Behavioral differences
### (D)TLS 1.3 cipher suite restriction
**BoringSSL** cannot restrict or reorder TLS 1.3 cipher suites at all.
This is an upstream design decision: BoringSSL's TLS 1.3 suites (and preferences) are fixed and do not participate in the `SSL_CTX_set_cipher_list` mechanism.
The client logs a message about this once.

In practice, a BoringSSL server always accepts all three TLS 1.3
suites - `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and
`TLS_CHACHA20_POLY1305_SHA256` - and selects among them using BoringSSL's
built-in preference (typically AES-128-GCM on machines with AES hardware).
Therefore,

* **The negotiated cipher can be AES-128-GCM** even though the configured
  cipher list requests AES-256/ChaCha20 only. This includes clients that a
  wolfSSL server rejects.
 
* **The DTLS ChaCha20-first preference is not honored**; the negotiated
  suite for Lightway/UDP follows BoringSSL's built-in ordering instead.