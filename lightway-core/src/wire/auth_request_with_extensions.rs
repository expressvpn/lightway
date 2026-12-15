use bytes::{Buf, BufMut, Bytes, BytesMut};
use more_asserts::*;
use num_enum::{IntoPrimitive, TryFromPrimitive};

use super::{AuthMethod, FromWireError, FromWireResult};
use crate::borrowed_bytesmut::BorrowedBytesMut;

/// Encoding of an extension type in [`AuthRequestWithExtensions`].
///
/// Type 0 is never assigned. A receiver skips every type it does not
/// know, so each extension must be advisory: a server that skips it
/// must still authenticate correctly. Anything that changes how the
/// [`AuthMethod`] is interpreted needs a new auth method kind or a new
/// frame instead.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, TryFromPrimitive, IntoPrimitive)]
pub(crate) enum AuthRequestExtensionKind {
    /// Opaque bytes defined by the application. Lightway never
    /// interprets them.
    ApplicationData = 1,
}

/// Authentication request with typed extensions (only sent from
/// client to server).
///
/// The same as [`super::AuthRequest`], with a list of extensions in
/// front of the [`AuthMethod`]. Extension type 1 carries
/// application-defined data.
///
/// Wire Format:
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |   ext_count   |   ext type    |      ext length (u16 BE)      |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | ... ext length bytes of extension data, then further          |
/// | extensions, ext_count in total ...                            |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |   auth kind   | ... per AuthMethod data
/// +-+-+-+-+-+-+-+-+
/// ```
///
/// The extensions together (`ext_count` included) are at most
/// [`Self::MAX_EXTENSIONS_BYTES`]. Unknown types are skipped. For a
/// repeated [`AuthRequestExtensionKind::ApplicationData`] the first one
/// wins.
///
/// See [`AuthMethod`] for the wire format of each auth method.
#[derive(PartialEq, Debug)]
pub(crate) struct AuthRequestWithExtensions {
    pub(crate) application_data: Option<Bytes>,
    pub(crate) auth_method: AuthMethod,
}

impl AuthRequestWithExtensions {
    /// The largest size of all extensions together, including the
    /// `ext_count` byte. This is the receiver's limit; the auth method
    /// after the extensions has its own limit, as in a plain auth request.
    pub(crate) const MAX_EXTENSIONS_BYTES: usize = 1350;

    /// The largest frame body (excluding the frame kind byte) a client
    /// sends. It matches the limit on an auth method alone, so this
    /// frame is never larger than the largest
    /// [`super::AuthRequest`].
    pub(crate) const MAX_BODY_BYTES: usize = 1350;

    const EXTENSION_HEADER_BYTES: usize = 1 + 2;

    pub(crate) fn try_from_wire(buf: &mut BorrowedBytesMut) -> FromWireResult<Self> {
        if buf.is_empty() {
            return Err(FromWireError::InsufficientData);
        }

        let ext_count = buf.get_u8();
        let mut total = 1;
        let mut application_data = None;

        for _ in 0..ext_count {
            if buf.len() < Self::EXTENSION_HEADER_BYTES {
                return Err(FromWireError::InsufficientData);
            }

            let ext_type = buf.get_u8();
            let ext_len = buf.get_u16() as usize;

            total += Self::EXTENSION_HEADER_BYTES + ext_len;
            if total > Self::MAX_EXTENSIONS_BYTES {
                return Err(FromWireError::FieldTooLarge);
            }

            if buf.len() < ext_len {
                return Err(FromWireError::InsufficientData);
            }

            match AuthRequestExtensionKind::try_from(ext_type) {
                Ok(AuthRequestExtensionKind::ApplicationData) if application_data.is_none() => {
                    application_data = Some(buf.copy_to_bytes(ext_len));
                }
                // A repeated known type, or an unknown type (0 included).
                _ => buf.advance(ext_len),
            }
        }

        let auth_method = AuthMethod::try_from_wire(buf)?;

        Ok(Self {
            application_data,
            auth_method,
        })
    }

    pub(crate) fn append_to_wire(&self, buf: &mut BytesMut) {
        let ext_count = u8::from(self.application_data.is_some());
        buf.reserve(1);
        buf.put_u8(ext_count);

        if let Some(data) = &self.application_data {
            debug_assert_le!(
                Self::EXTENSION_HEADER_BYTES + data.len(),
                Self::MAX_EXTENSIONS_BYTES - 1
            );

            buf.reserve(Self::EXTENSION_HEADER_BYTES + data.len());
            buf.put_u8(AuthRequestExtensionKind::ApplicationData.into());
            buf.put_u16(data.len() as u16);
            buf.put(&data[..]);
        }

        self.auth_method.append_to_wire(buf)
    }

    /// Whether a client may send this request: the body is at most
    /// [`Self::MAX_BODY_BYTES`] and, when `max_frame` is given, the whole
    /// frame (with its frame kind byte) is at most `max_frame` bytes.
    pub(crate) fn fits(&self, max_frame: Option<usize>) -> bool {
        let mut auth_method = BytesMut::new();
        self.auth_method.append_to_wire(&mut auth_method);

        let extensions = 1 + self
            .application_data
            .as_ref()
            .map_or(0, |data| Self::EXTENSION_HEADER_BYTES + data.len());
        let body = extensions + auth_method.len();

        // `body < max`: the frame kind byte goes in front of the body.
        body <= Self::MAX_BODY_BYTES && max_frame.is_none_or(|max| body < max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Version, borrowed_bytesmut::ImmutableBytesMut};
    use test_case::test_case;

    fn decode(bytes: &[u8]) -> FromWireResult<AuthRequestWithExtensions> {
        let mut buf = ImmutableBytesMut::from(Bytes::copy_from_slice(bytes));
        let mut buf = buf.as_borrowed_bytesmut();
        AuthRequestWithExtensions::try_from_wire(&mut buf)
    }

    fn token() -> AuthMethod {
        AuthMethod::VersionedToken {
            version: Version::MAXIMUM,
            token: "token".to_string(),
        }
    }

    const TOKEN_WIRE: &[u8] = b"\x03\x01\x03\x00\x05token";

    #[test]
    fn extension_kind_values() {
        assert_eq!(u8::from(AuthRequestExtensionKind::ApplicationData), 1);
        assert!(AuthRequestExtensionKind::try_from(0).is_err());
        for b in 2..=255 {
            assert!(AuthRequestExtensionKind::try_from(b).is_err());
        }
    }

    #[test]
    fn round_trip_with_application_data() {
        let req = AuthRequestWithExtensions {
            application_data: Some(Bytes::from_static(b"abc")),
            auth_method: token(),
        };
        let mut buf = BytesMut::new();
        req.append_to_wire(&mut buf);

        let mut expected = b"\x01\x01\x00\x03abc".to_vec();
        expected.extend_from_slice(TOKEN_WIRE);
        assert_eq!(&buf[..], &expected[..]);

        assert_eq!(decode(&buf).unwrap(), req);
    }

    #[test]
    fn round_trip_without_extensions() {
        let req = AuthRequestWithExtensions {
            application_data: None,
            auth_method: token(),
        };
        let mut buf = BytesMut::new();
        req.append_to_wire(&mut buf);

        let mut expected = b"\x00".to_vec();
        expected.extend_from_slice(TOKEN_WIRE);
        assert_eq!(&buf[..], &expected[..]);

        assert_eq!(decode(&buf).unwrap(), req);
    }

    #[test_case(AuthMethod::UserPass { user: "me".to_string(), password: "secret".to_string() }; "user pass")]
    #[test_case(AuthMethod::Token { token: "token".to_string() }; "token")]
    #[test_case(token(); "versioned token")]
    #[test_case(AuthMethod::CustomCallback { data: Bytes::from_static(&[1, 2, 3]) }; "custom callback")]
    fn every_auth_method_can_be_wrapped(auth_method: AuthMethod) {
        let req = AuthRequestWithExtensions {
            application_data: Some(Bytes::from_static(b"x")),
            auth_method,
        };
        let mut buf = BytesMut::new();
        req.append_to_wire(&mut buf);
        assert_eq!(decode(&buf).unwrap(), req);
    }

    #[test_case(0; "type zero")]
    #[test_case(2; "next unassigned type")]
    #[test_case(255; "last type")]
    fn unknown_types_are_skipped(ext_type: u8) {
        let mut wire = vec![2, ext_type, 0, 2, 0xde, 0xad, 1, 0, 1, b'a'];
        wire.extend_from_slice(TOKEN_WIRE);

        let req = decode(&wire).unwrap();
        assert_eq!(req.application_data, Some(Bytes::from_static(b"a")));
        assert_eq!(req.auth_method, token());
    }

    #[test]
    fn empty_extensions_are_accepted() {
        // An empty unknown extension, then an empty application data.
        let mut wire = vec![2, 9, 0, 0, 1, 0, 0];
        wire.extend_from_slice(TOKEN_WIRE);

        let req = decode(&wire).unwrap();
        assert_eq!(req.application_data, Some(Bytes::new()));
        assert_eq!(req.auth_method, token());
    }

    #[test]
    fn first_application_data_wins() {
        let mut wire = vec![2, 1, 0, 1, b'a', 1, 0, 1, b'b'];
        wire.extend_from_slice(TOKEN_WIRE);

        let req = decode(&wire).unwrap();
        assert_eq!(req.application_data, Some(Bytes::from_static(b"a")));
    }

    #[test]
    fn extensions_at_limit_are_accepted() {
        // 1 count byte + 3 header bytes + data = 1350
        let data = vec![7u8; 1350 - 4];
        let mut wire = vec![1, 1];
        wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
        wire.extend_from_slice(&data);
        wire.extend_from_slice(TOKEN_WIRE);

        let req = decode(&wire).unwrap();
        assert_eq!(req.application_data.unwrap().len(), 1346);
    }

    #[test]
    fn declared_length_over_limit_is_too_large_before_data_arrives() {
        // Only the header is present: the declared length alone exceeds the limit.
        let wire = [1, 1, 0x05, 0x43]; // 1347
        assert!(matches!(decode(&wire), Err(FromWireError::FieldTooLarge)));
    }

    #[test]
    fn running_total_over_limit_is_too_large() {
        // Two unknown extensions of 700 bytes each.
        let mut wire = vec![2, 9, 0x02, 0xbc];
        wire.extend_from_slice(&[0u8; 700]);
        wire.extend_from_slice(&[9, 0x02, 0xbc]);
        assert!(matches!(decode(&wire), Err(FromWireError::FieldTooLarge)));
    }

    #[test]
    fn short_buffer_is_insufficient_data_until_complete() {
        let req = AuthRequestWithExtensions {
            application_data: Some(Bytes::from_static(b"abcdef")),
            auth_method: token(),
        };
        let mut full = BytesMut::new();
        req.append_to_wire(&mut full);

        for len in 0..full.len() {
            assert!(
                matches!(decode(&full[..len]), Err(FromWireError::InsufficientData)),
                "prefix of {len} bytes"
            );
        }
        assert_eq!(decode(&full).unwrap(), req);
    }

    #[test]
    fn invalid_auth_method_is_rejected() {
        let wire = [0, 111];
        assert!(matches!(
            decode(&wire),
            Err(FromWireError::InvalidEnumEncoding)
        ));
    }

    #[test]
    fn fits_body_limit() {
        // Body = 1 count + 3 header + data + 10 versioned token bytes (5 + "token").
        let at_limit = AuthRequestWithExtensions {
            application_data: Some(vec![0u8; 1350 - 4 - 10].into()),
            auth_method: token(),
        };
        assert!(at_limit.fits(None));

        let over = AuthRequestWithExtensions {
            application_data: Some(vec![0u8; 1350 - 4 - 10 + 1].into()),
            auth_method: token(),
        };
        assert!(!over.fits(None));
    }

    #[test]
    fn fits_max_frame() {
        let req = AuthRequestWithExtensions {
            application_data: Some(Bytes::from_static(b"abc")),
            auth_method: token(),
        };
        // Frame kind 1 + count 1 + header 3 + data 3 + token 10
        assert!(req.fits(Some(18)));
        assert!(!req.fits(Some(17)));
    }
}
