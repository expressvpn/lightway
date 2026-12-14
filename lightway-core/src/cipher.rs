use std::sync::LazyLock;

use crate::ConnectionType;

/// Cipher suite to use for Lightway connection
/// Client can choose one based on hardware support
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Cipher {
    /// AES256 cipher
    Aes256,
    /// Chacha20 cipher
    Chacha20,
    /// Pick [`Cipher::Aes256`] if the CPU has AES-GCM acceleration,
    /// otherwise [`Cipher::Chacha20`]. See [`Cipher::resolve`]. (default)
    #[default]
    Automatic,
}

impl Cipher {
    /// Resolve [`Cipher::Automatic`] to a concrete cipher by checking the
    /// running CPU for AES and carry-less multiply instructions, which
    /// AES-GCM needs to run fast. Other variants are returned unchanged.
    ///
    /// The hardware check runs once per process and the result is cached.
    pub fn resolve(self) -> Cipher {
        log_wolfssl_hw_crypto();

        static AUTOMATIC: LazyLock<Cipher> = LazyLock::new(|| {
            let aes_gcm_accelerated = cpu::aes_gcm_accelerated();
            let cipher = if aes_gcm_accelerated {
                Cipher::Aes256
            } else {
                Cipher::Chacha20
            };
            tracing::info!(?cipher, aes_gcm_accelerated, "Resolved automatic cipher");
            cipher
        });

        match self {
            Cipher::Automatic => *AUTOMATIC,
            cipher => cipher,
        }
    }

    /// Get the cipher list as string slice
    pub fn as_cipher_list(&self, conn_type: ConnectionType) -> &'static str {
        match (conn_type, self.resolve()) {
            (ConnectionType::Stream, Cipher::Aes256) => "TLS13-AES256-GCM-SHA384",
            (ConnectionType::Stream, Cipher::Chacha20) => "TLS13-CHACHA20-POLY1305-SHA256",
            (ConnectionType::Datagram, Cipher::Aes256) => {
                "TLS13-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
            }
            (ConnectionType::Datagram, Cipher::Chacha20) => {
                "TLS13-CHACHA20-POLY1305-SHA256:ECDHE-RSA-CHACHA20-POLY1305"
            }
            (_, Cipher::Automatic) => unreachable!("resolve() never returns Automatic"),
        }
    }
}

/// CPU feature checks, mocked in unit tests.
#[cfg_attr(test, mockall::automock)]
pub(crate) mod cpu {
    use std::sync::LazyLock;

    /// Whether the running CPU accelerates AES-GCM. Expresslane is only
    /// enabled when it does. Checked once per process.
    pub fn aes_gcm_accelerated() -> bool {
        static ACCELERATED: LazyLock<bool> = LazyLock::new(super::has_aes_gcm_acceleration);
        *ACCELERATED
    }
}

/// Whether the running CPU accelerates AES-GCM (AES rounds plus the
/// carry-less multiply used by GHASH).
///
/// Only the CPU is checked, so with wolfSSL this may pick AES-GCM where it
/// runs in software: Windows arm64, 32-bit x86 and the x86_64 iOS/tvOS
/// simulators. On Arm without these instructions wolfSSL's AES fallback is
/// table-based, so ChaCha20 is preferred there. BoringSSL ignores the choice
/// for TLS 1.3.
fn has_aes_gcm_acceleration() -> bool {
    cfg_select! {
        any(target_arch = "x86", target_arch = "x86_64") => {
            std::arch::is_x86_feature_detected!("aes")
                && std::arch::is_x86_feature_detected!("pclmulqdq")
        }
        target_arch = "aarch64" => {
            std::arch::is_aarch64_feature_detected!("aes")
                && std::arch::is_aarch64_feature_detected!("pmull")
        }
        // RISC-V uses ChaCha20: wolfSSL picks its RISC-V AES-GCM code at
        // build time with no runtime CPU check, so our portable build only
        // has the table-based version, which is much slower than ChaCha20.
        any(target_arch = "riscv32", target_arch = "riscv64") => false,
        // 32-bit Arm uses ChaCha20: wolfSSL's AES-GCM is not hardware
        // accelerated on 32-bit Arm builds yet.
        _ => false,
    }
}

/// Which ARMv8 crypto instructions wolfSSL's own run-time check decided to
/// use, read back from a keyed `Aes` context.
///
/// `--enable-armasm` (`-p:WolfSSLAarch64Asm=true` under MSVC) compiles in both
/// the crypto-extension assembly and a fallback; wolfSSL picks between them
/// per `Aes` object in `Check_CPU_support_HwCrypto()` at key setup.
/// [`has_aes_gcm_acceleration`] asks the CPU the same question from Rust, but
/// it cannot see what wolfSSL concluded - which is the thing worth confirming
/// on Windows arm64, where the MSVC build reaches the AArch64 code path only
/// because `settings.h` maps `_M_ARM64` onto `__aarch64__`.
#[cfg(all(wolfssl, target_arch = "aarch64"))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WolfsslHwCrypto {
    /// `aes->use_aes_hw_crypto`: AES rounds run on `aese`/`aesmc`.
    pub aes: bool,
    /// `aes->use_pmull_hw_crypto`: GHASH runs on `pmull`.
    pub pmull: bool,
    /// `aes->use_sha3_hw_crypto`: the CPU reports FEAT_SHA3.
    pub sha3: bool,
}

#[cfg(all(wolfssl, target_arch = "aarch64"))]
impl std::fmt::Display for WolfsslHwCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "use_aes_hw_crypto={} use_pmull_hw_crypto={} use_sha3_hw_crypto={}",
            self.aes, self.pmull, self.sha3
        )
    }
}

/// Read back the flags `Check_CPU_support_HwCrypto()` set, by keying a
/// throwaway AES-GCM context. `None` means wolfSSL refused the context, which
/// is itself worth seeing in the log.
#[cfg(all(wolfssl, target_arch = "aarch64"))]
#[allow(unsafe_code)]
pub fn wolfssl_hw_crypto() -> Option<WolfsslHwCrypto> {
    use std::mem::MaybeUninit;

    let mut aes = Box::new(MaybeUninit::<wolfssl_sys::Aes>::uninit());

    // SAFETY: `wc_AesInit` initialises the `Aes` its first argument points at,
    // so uninitialised storage is what it expects. A null heap pointer means
    // "default allocator" and `INVALID_DEVID` "no crypto device" - the same
    // arguments wolfssl-rs itself passes in `Aes256Gcm::new`.
    let rc = unsafe {
        wolfssl_sys::wc_AesInit(
            aes.as_mut_ptr(),
            std::ptr::null_mut(),
            wolfssl_sys::INVALID_DEVID,
        )
    };
    if rc != 0 {
        tracing::warn!(rc, "wc_AesInit failed, wolfSSL CPU detection unreadable");
        return None;
    }

    // SAFETY: `wc_AesInit` returned 0, so the context is initialised.
    let mut aes = unsafe { aes.assume_init() };

    // Key setup is what runs the CPU check. Nothing is encrypted with this
    // key, so its value does not matter.
    let key = [0u8; 32];
    // SAFETY: `aes` is an initialised context, and `key` is a 32 byte buffer
    // whose length is passed alongside the pointer.
    let rc = unsafe {
        wolfssl_sys::wc_AesGcmSetKey(aes.as_mut(), key.as_ptr(), key.len() as wolfssl_sys::word32)
    };

    let flags = if rc == 0 {
        Some(WolfsslHwCrypto {
            aes: aes.use_aes_hw_crypto != 0,
            pmull: aes.use_pmull_hw_crypto != 0,
            sha3: aes.use_sha3_hw_crypto != 0,
        })
    } else {
        tracing::warn!(
            rc,
            "wc_AesGcmSetKey failed, wolfSSL CPU detection unreadable"
        );
        None
    };

    // SAFETY: `aes` was initialised by `wc_AesInit` and is not used afterwards.
    unsafe { wolfssl_sys::wc_AesFree(aes.as_mut()) };

    flags
}

/// Log wolfSSL's ARMv8 crypto dispatch once per process. Does nothing where
/// there is no such dispatch to report.
fn log_wolfssl_hw_crypto() {
    #[cfg(all(wolfssl, target_arch = "aarch64"))]
    {
        static LOGGED: std::sync::Once = std::sync::Once::new();
        LOGGED.call_once(|| match wolfssl_hw_crypto() {
            Some(hw) => tracing::info!(
                use_aes_hw_crypto = hw.aes,
                use_pmull_hw_crypto = hw.pmull,
                use_sha3_hw_crypto = hw.sha3,
                "wolfSSL ARMv8 crypto dispatch"
            ),
            None => tracing::warn!("wolfSSL ARMv8 crypto dispatch unknown"),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_case::test_case;

    #[test_case(Cipher::Aes256,   ConnectionType::Stream   => "TLS13-AES256-GCM-SHA384")]
    #[test_case(Cipher::Aes256,   ConnectionType::Datagram => "TLS13-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384")]
    #[test_case(Cipher::Chacha20, ConnectionType::Stream   => "TLS13-CHACHA20-POLY1305-SHA256")]
    #[test_case(Cipher::Chacha20, ConnectionType::Datagram => "TLS13-CHACHA20-POLY1305-SHA256:ECDHE-RSA-CHACHA20-POLY1305")]
    fn as_cipher_list(cipher: Cipher, connection_type: ConnectionType) -> &'static str {
        cipher.as_cipher_list(connection_type)
    }

    #[test_case(Cipher::Aes256   => Cipher::Aes256)]
    #[test_case(Cipher::Chacha20 => Cipher::Chacha20)]
    fn resolve_keeps_explicit_cipher(cipher: Cipher) -> Cipher {
        cipher.resolve()
    }

    #[test]
    fn resolve_automatic_follows_hardware() {
        let expected = if has_aes_gcm_acceleration() {
            Cipher::Aes256
        } else {
            Cipher::Chacha20
        };
        assert_eq!(Cipher::Automatic.resolve(), expected);
        assert_eq!(
            Cipher::Automatic.as_cipher_list(ConnectionType::Stream),
            expected.as_cipher_list(ConnectionType::Stream)
        );
    }

    /// In-memory I/O callback that records everything the TLS stack tries to
    /// send and reports "would block" on every read, so a single
    /// `try_negotiate()` step emits the ClientHello and then parks.
    struct CaptureIO {
        sent: Vec<u8>,
    }

    impl crate::tls::IOCallbacks for CaptureIO {
        fn recv(&mut self, _buf: &mut [u8]) -> crate::tls::IOCallbackResult<usize> {
            crate::tls::IOCallbackResult::WouldBlock
        }

        fn send(&mut self, buf: &[u8]) -> crate::tls::IOCallbackResult<usize> {
            self.sent.extend_from_slice(buf);
            crate::tls::IOCallbackResult::Ok(buf.len())
        }
    }

    /// Parse the `cipher_suites` list (Vec of IANA suite IDs) out of a raw
    /// TLS (TCP) ClientHello record. Returns `None` if the bytes are not a
    /// well-formed handshake ClientHello record. DTLS is not handled here —
    /// its record/handshake framing differs.
    fn parse_client_hello_cipher_suites(wire: &[u8]) -> Option<Vec<u16>> {
        // TLS record header: type(1) + version(2) + length(2)
        // type 22 == handshake
        if wire.len() < 5 || wire[0] != 22 {
            return None;
        }
        let body = &wire[5..];

        // Handshake header: msg_type(1) + length(3); msg_type 1 == ClientHello
        if body.len() < 4 || body[0] != 1 {
            return None;
        }
        let ch = &body[4..];

        // ClientHello: legacy_version(2) + random(32) + session_id(1+n)
        //              + cipher_suites(2 + n) + ...
        let mut off = 2 + 32;
        let sid_len = *ch.get(off)? as usize;
        off += 1 + sid_len;

        let cs_len = ((*ch.get(off)? as usize) << 8) | (*ch.get(off + 1)? as usize);
        off += 2;

        let cs_bytes = ch.get(off..off + cs_len)?;
        let (chunks, _remain) = cs_bytes.as_chunks::<2>();
        Some(
            chunks
                .iter()
                .map(|c| ((c[0] as u16) << 8) | (c[1] as u16))
                .collect(),
        )
    }

    #[test]
    fn ensure_cipher_list() {
        let ctx = crate::tls::ContextBuilder::new(crate::tls::Method::TlsClientV1_3)
            .unwrap()
            .build();
        let mut session = ctx
            .new_session(crate::tls::SessionConfig::new(CaptureIO {
                sent: Vec::new(),
            }))
            .unwrap();
        let _ = session.try_negotiate();
        let wire = &session.io_cb().sent;
        let suites = parse_client_hello_cipher_suites(wire)
            .expect("captured bytes were not a well-formed ClientHello");

        // The following bytes are from
        // https://www.ssl.org/cipher-suite-mapping

        // The order MATTERS in the following vec, the order is the cipher preferences
        #[cfg(wolfssl)]
        assert_eq!(
            suites,
            vec![
                0x1302, // TLS_AES_256_GCM_SHA384
                0x1301, // TLS_AES_128_GCM_SHA256
                0x1303, // TLS_CHACHA20_POLY1305_SHA256
                0xC02C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
                0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                0xCCA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
                0xCCA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                0xC027, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
                0xC023, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
                0xC028, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
                0xC024, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
                0xC00A, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
                0xC009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
                0xC014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
                0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
                0xCC14, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_OLD
                0xCC13  // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD
            ]
        );

        // Note: BoringSSL backend expose no APIs for restricting cipher list in TLS1.3.
        #[cfg(boringssl)]
        assert_eq!(
            suites,
            vec![
                0x1301, // AES-128
                0x1302, // AES-256
                0x1303  // ChaCha20
            ]
        );
    }

    /// Get the raw bytes of extension `ext_type` in u8.
    fn parse_client_hello_extension(wire: &[u8], ext_type: u16) -> Option<&[u8]> {
        if wire.len() < 5 || wire[0] != 22 {
            return None;
        }
        let ch = wire.get(9..)?; // skip record(5) + handshake(4) headers

        // Walk to the extensions block.
        let mut off = 2 + 32; // legacy_version + random
        let sid_len = *ch.get(off)? as usize;
        off += 1 + sid_len;
        let cs_len = ((*ch.get(off)? as usize) << 8) | (*ch.get(off + 1)? as usize);
        off += 2 + cs_len;
        let comp_len = *ch.get(off)? as usize;
        off += 1 + comp_len;
        let ext_total = ((*ch.get(off)? as usize) << 8) | (*ch.get(off + 1)? as usize);
        off += 2;
        let ext_end = off + ext_total;
        while off + 4 <= ext_end {
            let this_type = ((*ch.get(off)? as u16) << 8) | (*ch.get(off + 1)? as u16);
            let ext_len = ((*ch.get(off + 2)? as usize) << 8) | (*ch.get(off + 3)? as usize);
            let data = ch.get(off + 4..off + 4 + ext_len)?;
            if this_type == ext_type {
                return Some(data);
            }
            off += 4 + ext_len;
        }
        None
    }

    /// Combine 2 `u8` into 1 `u16` in the list, for every 2 items.
    fn parse_u16_list(data: &[u8]) -> Option<Vec<u16>> {
        let (chunks, _) = data.get(2..)?.as_chunks::<2>();
        Some(
            chunks
                .iter()
                .map(|c| ((c[0] as u16) << 8) | (c[1] as u16))
                .collect(),
        )
    }

    fn parse_client_hello_supported_groups(wire: &[u8]) -> Option<Vec<u16>> {
        parse_u16_list(parse_client_hello_extension(wire, 0x000a)?)
    }

    fn parse_client_hello_signature_algorithms(wire: &[u8]) -> Option<Vec<u16>> {
        parse_u16_list(parse_client_hello_extension(wire, 0x000d)?)
    }

    #[test]
    fn ensure_supported_group_list() {
        let ctx = crate::tls::ContextBuilder::new(crate::tls::Method::TlsClientV1_3)
            .unwrap()
            .build();
        let mut session = ctx
            .new_session(crate::tls::SessionConfig::new(CaptureIO {
                sent: Vec::new(),
            }))
            .unwrap();
        let _ = session.try_negotiate();
        let wire = &session.io_cb().sent;
        let groups = parse_client_hello_supported_groups(wire)
            .expect("captured bytes were not a well-formed ClientHello");

        // Classical list can be found here:
        // https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml

        // PQ List can be found here:
        // https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md

        #[cfg(boringssl)]
        assert_eq!(
            groups,
            vec![
                0x11ec, // X25519MLKEM768
                0xfe32, // X25519Kyber768Draft00 (legacy hybrid, boring default)
                0x001d, // x25519
                0x0017, // secp256r1
                0x0018, // secp384r1
            ]
        );

        #[cfg(wolfssl)]
        assert_eq!(
            groups,
            vec![
                4588,   // X25519MLKEM768
                4589,   // SecP384r1MLKEM1024
                4587,   // SecP256r1MLKEM768
                25,     // secp521r1
                24,     // secp384r1
                23,     // secp256r1
                29,     // x25519
                21,     // secp224r1
                0x2f4d, // p521_mlkem1024
                0x2f49, // Unknown
                0x2f4c, // p384_mlkem768
                0x2f48, // Unknown
                0x2f4b, // p256_mlkem512
                0x2f47, // Unknown
                0x2fb6, // x25519_mlkem512
                0x023d, // kyber1024
                0x2f3d, // p521_kyber1024
                0x023c, // kyber768 (from wireshark)
                0x2f3c, // p38_kyber1024 (from wireshark)
                0x639a, // SecP256r1Kyber768Draft00 (from wireshark)
                0x6399, // X25519Kyber768Draft00 (from wireshark)
                0x023a, // kyber512 (from wireshark)
                0x2f3a, // p256_kyber512 (from wireshark)
                0x2f39, // Unknown
            ]
        );
    }

    /// Pin the client's `signature_algorithms`, which size the ClientHello.
    #[test]
    fn ensure_signature_algorithm_list() {
        let ctx = crate::tls::ContextBuilder::new(crate::tls::Method::TlsClientV1_3)
            .unwrap()
            .build();
        let mut session = ctx
            .new_session(crate::tls::SessionConfig::new(CaptureIO {
                sent: Vec::new(),
            }))
            .unwrap();
        let _ = session.try_negotiate();
        let wire = &session.io_cb().sent;
        let sigalgs = parse_client_hello_signature_algorithms(wire)
            .expect("captured bytes were not a well-formed ClientHello");

        // IANA TLS SignatureScheme registry:
        // https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme

        #[cfg(boringssl)]
        assert_eq!(
            sigalgs,
            vec![
                0x0403, // ecdsa_secp256r1_sha256
                0x0804, // rsa_pss_rsae_sha256
                0x0401, // rsa_pkcs1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0805, // rsa_pss_rsae_sha384
                0x0501, // rsa_pkcs1_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0601, // rsa_pkcs1_sha512
                0x0201, // rsa_pkcs1_sha1
            ]
        );

        #[cfg(wolfssl)]
        {
            let mut expected = vec![
                0x0603, // ecdsa_secp521r1_sha512
                0x0503, // ecdsa_secp384r1_sha384
                0x0403, // ecdsa_secp256r1_sha256
                0x0806, // rsa_pss_rsae_sha512
                0x080b, // rsa_pss_pss_sha512
                0x0805, // rsa_pss_rsae_sha384
                0x080a, // rsa_pss_pss_sha384
                0x0804, // rsa_pss_rsae_sha256
                0x0809, // rsa_pss_pss_sha256
                0x0601, // rsa_pkcs1_sha512
                0x0501, // rsa_pkcs1_sha384
                0x0401, // rsa_pkcs1_sha256
            ];

            // wolfSSL's configure enables SHA-224 by default only on x86_64
            // and aarch64
            if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
                expected.push(0x0301); // rsa_pkcs1_sha224
            }
            assert_eq!(sigalgs, expected);
        }
    }
}
