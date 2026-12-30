//! ExpressLane data-packet types.
//!
//! The implementation lives in the `lightway-expresslane` crate so external
//! offload engines can use it without linking the TLS stack. This module
//! re-exports it under the names the rest of lightway-core already uses, and
//! supplies the AEAD: the `Aes256Gcm` of a TLS library that the build
//! includes, so ExpressLane does not pin a second crypto library into the
//! build.

use bytes::BytesMut;
use lightway_expresslane::{ExpresslaneResult, PooledAead, PooledCipher};

pub use lightway_expresslane::{
    EXPRESSLANE_KEY_SIZE, ExpresslaneError, ExpresslaneKey, ExpresslaneVersion,
};

#[cfg(wolfssl)]
type Aes256Gcm = wolfssl::Aes256Gcm;
#[cfg(not(wolfssl))]
type Aes256Gcm = boringssl::Aes256Gcm;

/// The Rust path of [`Aes256Gcm`], which starts with the crate of its TLS
/// library. The library does not follow the [`crate::TlsLibrary`] of the
/// connection.
pub(crate) fn aes_gcm_type_name() -> &'static str {
    std::any::type_name::<Aes256Gcm>()
}

// Make sure TLS library Aes256Gcm key size is as expected
const _: () = {
    assert!(Aes256Gcm::KEY_SIZE == EXPRESSLANE_KEY_SIZE);
};

/// The active TLS backend's AES-256-GCM, pooled so the `&mut self` cipher can
/// be driven through the shared reference the TX path needs.
pub(crate) struct TlsAesGcm(Aes256Gcm);

impl PooledCipher for TlsAesGcm {
    fn build(key: &ExpresslaneKey) -> ExpresslaneResult<Self> {
        let mut cipher = Aes256Gcm::new().map_err(|_| ExpresslaneError::NewCipherFailed)?;
        cipher
            .set_key(key.0)
            .map_err(|_| ExpresslaneError::SetKeyFailed)?;
        Ok(Self(cipher))
    }

    fn encrypt(
        &mut self,
        iv: [u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> ExpresslaneResult<(BytesMut, [u8; 16])> {
        self.0
            .encrypt(iv, plaintext, aad)
            .map_err(|_| ExpresslaneError::EncryptFailed)
    }

    fn decrypt(
        &mut self,
        iv: [u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
        tag: &[u8; 16],
    ) -> ExpresslaneResult<BytesMut> {
        self.0
            .decrypt(iv, ciphertext, aad, tag)
            .map_err(|_| ExpresslaneError::AuthFailed)
    }

    // BoringSSL's binding has no in-place entry points, so it takes the
    // allocating default.
    #[cfg(wolfssl)]
    fn encrypt_into(
        &mut self,
        iv: [u8; 12],
        plaintext: &[u8],
        aad: &[u8],
        out: &mut [u8],
    ) -> ExpresslaneResult<[u8; 16]> {
        self.0
            .encrypt_into(iv, plaintext, aad, out)
            .map_err(|_| ExpresslaneError::EncryptFailed)
    }

    #[cfg(wolfssl)]
    fn decrypt_into(
        &mut self,
        iv: [u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
        tag: &[u8; 16],
        out: &mut [u8],
    ) -> ExpresslaneResult<usize> {
        self.0
            .decrypt_into(iv, ciphertext, aad, tag, out)
            .map_err(|_| ExpresslaneError::AuthFailed)
    }
}

/// The concrete session type lightway-core uses.
pub(crate) type ExpresslaneData = lightway_expresslane::ExpresslaneSession<PooledAead<TlsAesGcm>>;

#[cfg(all(test, wolfssl, boringssl))]
mod tests {
    use super::*;

    /// A peer with a BoringSSL-only build seals and opens with the
    /// AES-GCM of BoringSSL.
    #[test]
    fn each_library_opens_what_the_other_seals() {
        let key = [7u8; EXPRESSLANE_KEY_SIZE];
        let mut wolfssl = wolfssl::Aes256Gcm::new().unwrap();
        wolfssl.set_key(key).unwrap();
        let mut boringssl = boringssl::Aes256Gcm::new().unwrap();
        boringssl.set_key(key).unwrap();

        let (ct, tag) = wolfssl.encrypt([1u8; 12], b"hello", b"aad").unwrap();
        let pt = boringssl.decrypt([1u8; 12], &ct, b"aad", &tag).unwrap();
        assert_eq!(&pt[..], b"hello");

        let (ct, tag) = boringssl.encrypt([2u8; 12], b"hello", b"aad").unwrap();
        let pt = wolfssl.decrypt([2u8; 12], &ct, b"aad", &tag).unwrap();
        assert_eq!(&pt[..], b"hello");
    }
}
