use std::{error, fmt};

use bitcoin::bech32::{self, EncodeError};
use bitcoin::key::constants::UNCOMPRESSED_PUBLIC_KEY_SIZE;
use hpke::rand_core::{OsRng, RngCore};

use crate::directory::ENCAPSULATED_MESSAGE_BYTES;

const N_ENC: usize = UNCOMPRESSED_PUBLIC_KEY_SIZE;
const N_T: usize = crate::hpke::POLY1305_TAG_SIZE;
const OHTTP_REQ_HEADER_BYTES: usize = 7;
pub const PADDED_BHTTP_REQ_BYTES: usize =
    ENCAPSULATED_MESSAGE_BYTES - (N_ENC + N_T + OHTTP_REQ_HEADER_BYTES);

pub(crate) fn ohttp_encapsulate(
    ohttp_keys: &OhttpKeys,
    method: &str,
    target_resource: &str,
    body: Option<&[u8]>,
) -> Result<([u8; ENCAPSULATED_MESSAGE_BYTES], ohttp::ClientResponse), OhttpEncapsulationError> {
    use std::fmt::Write;
    let ctx = ohttp::ClientRequest::from_config(&ohttp_keys.0)?;
    let url = crate::core::Url::parse(target_resource)?;
    let authority_bytes = {
        let mut authority = url.host_str();
        if let Some(port) = url.port() {
            write!(authority, ":{port}").unwrap();
        }
        authority.into_bytes()
    };
    let mut bhttp_message = bhttp::Message::request(
        method.as_bytes().to_vec(),
        url.scheme().as_bytes().to_vec(),
        authority_bytes,
        url.path().as_bytes().to_vec(),
    );
    // None of our messages include headers, so we don't add them
    if let Some(body) = body {
        bhttp_message.write_content(body);
    }

    let mut bhttp_req = [0u8; PADDED_BHTTP_REQ_BYTES];
    OsRng.fill_bytes(&mut bhttp_req);
    bhttp_message.write_bhttp(bhttp::Mode::KnownLength, &mut bhttp_req.as_mut_slice())?;
    let (encapsulated, ohttp_ctx) = ctx.encapsulate(&bhttp_req)?;

    let mut buffer = [0u8; ENCAPSULATED_MESSAGE_BYTES];
    let len = encapsulated.len().min(ENCAPSULATED_MESSAGE_BYTES);
    buffer[..len].copy_from_slice(&encapsulated[..len]);
    Ok((buffer, ohttp_ctx))
}

/// Error processing the directory's response to an OHTTP request.
///
/// The OHTTP relay can return any bytes, so only a response that passes OHTTP
/// decapsulation is known to come from the directory's OHTTP gateway.
#[derive(Debug)]
pub enum DirectoryResponseError {
    /// The response is not the size of an encapsulated response.
    InvalidSize(usize),
    /// The response failed OHTTP decapsulation.
    OhttpDecapsulation(ohttp::Error),
    /// The decapsulated response is not a valid bhttp response.
    InvalidBhttp(InvalidBhttpResponse),
    /// The decapsulated response has a status the request does not expect.
    UnexpectedStatusCode(http::StatusCode),
}

impl DirectoryResponseError {
    /// Only an error in a response that passed OHTTP decapsulation can be
    /// fatal, since the relay may have caused any other.
    pub(crate) fn is_fatal(&self) -> bool {
        use DirectoryResponseError::*;

        match self {
            InvalidSize(_) | OhttpDecapsulation(_) => false,
            InvalidBhttp(_) => true,
            UnexpectedStatusCode(status_code) => status_code.is_client_error(),
        }
    }

    /// Whether the response failed OHTTP decapsulation or was not the size of
    /// an encapsulated response. Such a response did not come from the
    /// directory's OHTTP gateway, so the relay may have caused it.
    pub(crate) fn is_ohttp_decapsulation_failure(&self) -> bool {
        matches!(
            self,
            DirectoryResponseError::InvalidSize(_) | DirectoryResponseError::OhttpDecapsulation(_)
        )
    }
}

impl fmt::Display for DirectoryResponseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use DirectoryResponseError::*;

        match self {
            OhttpDecapsulation(e) => write!(f, "OHTTP Decapsulation Error: {e}"),
            InvalidBhttp(e) => write!(f, "Invalid bhttp response: {e}"),
            InvalidSize(size) => write!(
                f,
                "Unexpected response size {}, expected {} bytes",
                size,
                crate::directory::ENCAPSULATED_MESSAGE_BYTES
            ),
            UnexpectedStatusCode(status) => write!(f, "Unexpected status code: {status}"),
        }
    }
}

impl error::Error for DirectoryResponseError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        use DirectoryResponseError::*;

        match self {
            OhttpDecapsulation(e) => Some(e),
            InvalidBhttp(e) => Some(e),
            InvalidSize(_) => None,
            UnexpectedStatusCode(_) => None,
        }
    }
}

/// A decapsulated directory response that is not a valid bhttp response.
#[derive(Debug)]
pub enum InvalidBhttpResponse {
    /// The message is not valid bhttp or has no valid response status.
    Bhttp(bhttp::Error),
    /// The message has a header that is not valid HTTP.
    Http(http::Error),
}

impl From<bhttp::Error> for InvalidBhttpResponse {
    fn from(value: bhttp::Error) -> Self { Self::Bhttp(value) }
}

impl From<http::Error> for InvalidBhttpResponse {
    fn from(value: http::Error) -> Self { Self::Http(value) }
}

impl fmt::Display for InvalidBhttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Bhttp(e) => e.fmt(f),
            Self::Http(e) => e.fmt(f),
        }
    }
}

impl error::Error for InvalidBhttpResponse {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Bhttp(e) => Some(e),
            Self::Http(e) => Some(e),
        }
    }
}

pub(crate) fn process_get_res(
    res: &[u8],
    ohttp_context: ohttp::ClientResponse,
) -> Result<Option<Vec<u8>>, DirectoryResponseError> {
    let response = process_ohttp_res(res, ohttp_context)?;
    match response.status() {
        http::StatusCode::OK => Ok(Some(response.body().to_vec())),
        http::StatusCode::ACCEPTED => Ok(None),
        status_code => Err(DirectoryResponseError::UnexpectedStatusCode(status_code)),
    }
}

pub(crate) fn process_post_res(
    res: &[u8],
    ohttp_context: ohttp::ClientResponse,
) -> Result<(), DirectoryResponseError> {
    let response = process_ohttp_res(res, ohttp_context)?;
    match response.status() {
        http::StatusCode::OK => Ok(()),
        status_code => Err(DirectoryResponseError::UnexpectedStatusCode(status_code)),
    }
}

fn process_ohttp_res(
    res: &[u8],
    ohttp_context: ohttp::ClientResponse,
) -> Result<http::Response<Vec<u8>>, DirectoryResponseError> {
    let response_array: &[u8; crate::directory::ENCAPSULATED_MESSAGE_BYTES] =
        res.try_into().map_err(|_| DirectoryResponseError::InvalidSize(res.len()))?;
    tracing::trace!("decapsulating directory response");
    let bhttp_body = ohttp_context
        .decapsulate(response_array)
        .map_err(DirectoryResponseError::OhttpDecapsulation)?;
    parse_bhttp_response(bhttp_body).map_err(DirectoryResponseError::InvalidBhttp)
}

/// Parse a decapsulated bhttp response into an http response.
fn parse_bhttp_response(
    bhttp_body: Vec<u8>,
) -> Result<http::Response<Vec<u8>>, InvalidBhttpResponse> {
    let mut r = std::io::Cursor::new(bhttp_body);
    let m: bhttp::Message = bhttp::Message::read_bhttp(&mut r)?;
    let mut builder = http::Response::builder();
    for field in m.header().iter() {
        builder = builder.header(field.name(), field.value());
    }
    Ok(builder
        .status({
            let code = m.control().status().ok_or(bhttp::Error::InvalidStatus)?;

            http::StatusCode::from_u16(code.code()).map_err(|_| bhttp::Error::InvalidStatus)?
        })
        .body(m.content().to_vec())?)
}

/// Error from encapsulating an Oblivious HTTP request.
#[derive(Debug)]
pub enum OhttpEncapsulationError {
    Ohttp(ohttp::Error),
    Bhttp(bhttp::Error),
    ParseUrl(crate::core::UrlParseError),
}

impl From<ohttp::Error> for OhttpEncapsulationError {
    fn from(value: ohttp::Error) -> Self { Self::Ohttp(value) }
}

impl From<bhttp::Error> for OhttpEncapsulationError {
    fn from(value: bhttp::Error) -> Self { Self::Bhttp(value) }
}

impl From<crate::core::UrlParseError> for OhttpEncapsulationError {
    fn from(value: crate::core::UrlParseError) -> Self { Self::ParseUrl(value) }
}

impl fmt::Display for OhttpEncapsulationError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use OhttpEncapsulationError::*;

        match &self {
            Ohttp(e) => e.fmt(f),
            Bhttp(e) => e.fmt(f),
            ParseUrl(e) => e.fmt(f),
        }
    }
}

impl error::Error for OhttpEncapsulationError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        use OhttpEncapsulationError::*;

        match &self {
            Ohttp(e) => Some(e),
            Bhttp(e) => Some(e),
            ParseUrl(e) => Some(e),
        }
    }
}

// Boxed because a key configuration can hold an ML-KEM-768 key, several kilobytes inline.
#[derive(Debug, Clone)]
pub struct OhttpKeys(Box<ohttp::KeyConfig>);

impl OhttpKeys {
    /// Decode an OHTTP KeyConfig
    ///
    /// The configuration's KEM must be DHKEM(secp256k1, HKDF-SHA256), the only one payjoin
    /// encodes these keys for.
    pub fn decode(bytes: &[u8]) -> Result<Self, OhttpKeysError> {
        // A key configuration starts with a one byte key ID and the two byte KEM ID. Check the
        // KEM before decoding, so another KEM is refused the same way whichever KEMs the `ohttp`
        // crate was built with.
        if let Some(kem) = bytes.get(1..3).filter(|kem| *kem != KEM_ID) {
            return Err(OhttpKeysError::UnsupportedKem(u16::from_be_bytes([kem[0], kem[1]])));
        }
        let config =
            ohttp::KeyConfig::decode(bytes).map_err(|e| OhttpKeysError::Decode(Box::new(e)))?;
        Ok(Self(Box::new(config)))
    }

    /// Encode the OHTTP KeyConfig, decodable via [`OhttpKeys::decode`].
    pub fn encode(&self) -> Result<Vec<u8>, OhttpKeysError> {
        self.0.encode().map_err(|e| OhttpKeysError::Encode(Box::new(e)))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, OhttpKeysError> {
        let bytes = self.0.encode().map_err(|e| OhttpKeysError::Encode(Box::new(e)))?;

        let key_id = bytes[0];
        let uncompressed_pubkey = &bytes[3..68];

        let compressed_pubkey = bitcoin::secp256k1::PublicKey::from_slice(uncompressed_pubkey)
            .expect("serialization of public key should be deserializable without error")
            .serialize();

        let mut buf = vec![key_id];
        buf.extend_from_slice(&compressed_pubkey);

        Ok(buf)
    }
}

/// An opaque OHTTP client context.
///
/// Returned alongside the [`Request`](crate::Request) by a `create_*_request`
/// method and consumed by the paired `process_*` method to decapsulate the
/// directory's response. Callers hold it between the two calls without
/// inspecting it.
pub struct OhttpResponse(ohttp::ClientResponse);

impl OhttpResponse {
    pub(crate) fn new(inner: ohttp::ClientResponse) -> Self { Self(inner) }

    pub(crate) fn into_inner(self) -> ohttp::ClientResponse { self.0 }
}

const KEM_ID: &[u8] = b"\x00\x16"; // DHKEM(secp256k1, HKDF-SHA256)
const SYMMETRIC_LEN: &[u8] = b"\x00\x04"; // 4 bytes
const SYMMETRIC_KDF_AEAD: &[u8] = b"\x00\x01\x00\x03"; // KDF(HKDF-SHA256), AEAD(ChaCha20Poly1305)

impl fmt::Display for OhttpKeys {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let buf = self.to_bytes().map_err(|_| fmt::Error)?;

        let oh_hrp: bech32::Hrp =
            bech32::Hrp::parse("OH").expect("parsing a valid HRP constant should never fail");

        crate::bech32::nochecksum::encode_to_fmt(f, oh_hrp, &buf).map_err(|e| match e {
            EncodeError::Fmt(e) => e,
            _ => fmt::Error,
        })
    }
}

impl TryFrom<&[u8]> for OhttpKeys {
    type Error = OhttpKeysError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let buf: [u8; 34] =
            bytes.try_into().map_err(|_| OhttpKeysError::IncorrectLength(bytes.len()))?;

        let key_id = buf[0];
        let compressed_pk = &buf[1..];

        let pubkey = bitcoin::secp256k1::PublicKey::from_slice(compressed_pk)
            .map_err(|_| OhttpKeysError::InvalidPublicKey)?;

        let mut buf = vec![key_id];
        buf.extend_from_slice(KEM_ID);
        buf.extend_from_slice(&pubkey.serialize_uncompressed());
        buf.extend_from_slice(SYMMETRIC_LEN);
        buf.extend_from_slice(SYMMETRIC_KDF_AEAD);

        ohttp::KeyConfig::decode(&buf)
            .map(|config| Self(Box::new(config)))
            .map_err(|e| OhttpKeysError::Decode(Box::new(e)))
    }
}

#[cfg(test)]
impl std::str::FromStr for OhttpKeys {
    type Err = OhttpKeysError;

    /// Parses a base64URL-encoded string into OhttpKeys.
    /// The string format is: key_id || compressed_public_key
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let oh_hrp: bech32::Hrp =
            bech32::Hrp::parse("OH").expect("parsing a valid HRP constant should never fail");

        let (hrp, bytes) =
            crate::bech32::nochecksum::decode(s).map_err(|_| OhttpKeysError::InvalidFormat)?;

        if hrp != oh_hrp {
            return Err(OhttpKeysError::InvalidFormat);
        }

        Self::try_from(&bytes[..])
    }
}

impl PartialEq for OhttpKeys {
    fn eq(&self, other: &Self) -> bool {
        match (self.0.encode(), other.0.encode()) {
            (Ok(self_encoded), Ok(other_encoded)) => self_encoded == other_encoded,
            // If the key config fails to encode, return false
            _ => false,
        }
    }
}

impl Eq for OhttpKeys {}

impl<'de> serde::Deserialize<'de> for OhttpKeys {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        OhttpKeys::decode(&bytes).map_err(serde::de::Error::custom)
    }
}

impl serde::Serialize for OhttpKeys {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let bytes = self.0.encode().map_err(serde::ser::Error::custom)?;
        bytes.serialize(serializer)
    }
}

/// Error encoding or decoding [`OhttpKeys`].
#[derive(Debug)]
#[non_exhaustive]
pub enum OhttpKeysError {
    /// The provided bytes were not the expected length.
    IncorrectLength(usize),
    /// The bytes did not encode a valid public key.
    InvalidPublicKey,
    /// The bytes could not be decoded as an OHTTP key config.
    Decode(Box<dyn std::error::Error + Send + Sync>),
    /// The OHTTP key config could not be encoded.
    Encode(Box<dyn std::error::Error + Send + Sync>),
    /// The OHTTP key config uses a KEM other than DHKEM(secp256k1, HKDF-SHA256), with this ID.
    UnsupportedKem(u16),
    #[cfg(test)]
    InvalidFormat,
}

impl std::fmt::Display for OhttpKeysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use OhttpKeysError::*;
        match self {
            IncorrectLength(l) => write!(f, "Invalid length, got {l} expected 34"),
            InvalidPublicKey => write!(f, "Invalid public key"),
            Decode(e) => write!(f, "Failed to decode OHTTP keys: {e}"),
            Encode(e) => write!(f, "Failed to encode OHTTP keys: {e}"),
            UnsupportedKem(kem) =>
                write!(f, "Unsupported OHTTP KEM 0x{kem:04x}, expected secp256k1 (0x0016)"),
            #[cfg(test)]
            InvalidFormat => write!(f, "Invalid format"),
        }
    }
}

impl std::error::Error for OhttpKeysError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use OhttpKeysError::*;
        match self {
            Decode(e) | Encode(e) => Some(e.as_ref()),
            IncorrectLength(_) | InvalidPublicKey | UnsupportedKem(_) => None,
            #[cfg(test)]
            InvalidFormat => None,
        }
    }
}

#[cfg(test)]
mod test {
    use payjoin_test_utils::{
        ohttp_gateway_response, ohttp_gateway_status_response, KEM, KEY_ID, SYMMETRIC,
    };

    use super::*;

    #[test]
    fn test_ohttp_keys_roundtrip() {
        let keys =
            OhttpKeys(Box::new(ohttp::KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap()));
        let serialized = keys.to_bytes().unwrap();
        let deserialized = OhttpKeys::try_from(&serialized[..]).unwrap();
        assert!(keys.eq(&deserialized));
    }

    /// A key configuration whose KEM is not secp256k1, such as ML-KEM-768, is refused rather
    /// than decoded into keys that `to_bytes` and `Display` cannot encode. The configuration is
    /// written out by hand, so the test doesn't depend on which KEMs the `ohttp` crate supports.
    #[test]
    fn test_ohttp_keys_decode_refuses_other_kems() {
        const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1184;
        let mut config = vec![KEY_ID, 0x00, 0x41];
        config.extend_from_slice(&[0x42; ML_KEM_768_PUBLIC_KEY_BYTES]);
        // One symmetric suite: HKDF-SHA256 and ChaCha20Poly1305
        config.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x03]);
        assert!(matches!(OhttpKeys::decode(&config), Err(OhttpKeysError::UnsupportedKem(0x0041))));
    }

    /// A KEM the `ohttp` crate doesn't know is refused as unsupported too, not as a generic
    /// decode error, since `decode` checks the KEM before `ohttp` reads the configuration.
    #[test]
    fn test_ohttp_keys_decode_refuses_unknown_kems() {
        let mut config = vec![KEY_ID, 0xff, 0xff];
        config.extend_from_slice(&[0x42; 65]);
        // One symmetric suite: HKDF-SHA256 and ChaCha20Poly1305
        config.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x03]);
        assert!(matches!(OhttpKeys::decode(&config), Err(OhttpKeysError::UnsupportedKem(0xffff))));
    }

    #[test]
    fn test_ohttp_keys_equality() {
        use ohttp::KeyId;
        const KEY_ID_ONE: KeyId = 1;
        let keys_one = OhttpKeys(Box::new(
            ohttp::KeyConfig::new(KEY_ID_ONE, KEM, Vec::from(SYMMETRIC)).unwrap(),
        ));
        let serialized_one = &keys_one.to_bytes().unwrap();
        let deserialized_one = OhttpKeys::try_from(&serialized_one[..]).unwrap();

        const KEY_ID_TWO: KeyId = 2;
        let keys_two = OhttpKeys(Box::new(
            ohttp::KeyConfig::new(KEY_ID_TWO, KEM, Vec::from(SYMMETRIC)).unwrap(),
        ));
        let serialized_two = &keys_two.to_bytes().unwrap();
        let deserialized_two = OhttpKeys::try_from(&serialized_two[..]).unwrap();
        assert!(keys_one.eq(&deserialized_one));
        assert!(keys_two.eq(&deserialized_two));
        assert!(!keys_one.eq(&deserialized_two));
        assert!(!keys_two.eq(&deserialized_one));
    }

    /// An encapsulated request to the test directory and its response context.
    fn request() -> ([u8; ENCAPSULATED_MESSAGE_BYTES], ohttp::ClientResponse) {
        let keys = OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
            .expect("test key config should decode");
        ohttp_encapsulate(&keys, "GET", "https://directory.example/mailbox", None)
            .expect("request should encapsulate")
    }

    /// A bhttp response with `status` and the given headers.
    fn bhttp_response(status: u16, headers: &[(&str, &str)]) -> Vec<u8> {
        let mut message =
            bhttp::Message::response(bhttp::StatusCode::try_from(status).expect("valid status"));
        for (name, value) in headers {
            message.put_header(*name, *value);
        }
        let mut bytes = Vec::new();
        message.write_bhttp(bhttp::Mode::KnownLength, &mut bytes).expect("bhttp should encode");
        bytes
    }

    fn get_res_error(res: &[u8], ctx: ohttp::ClientResponse) -> DirectoryResponseError {
        process_get_res(res, ctx).expect_err("response should be rejected")
    }

    #[test]
    fn response_of_wrong_size_is_a_transient_decapsulation_failure() {
        let (_, ctx) = request();
        let err = get_res_error(&[0u8; 1], ctx);
        assert!(matches!(err, DirectoryResponseError::InvalidSize(1)), "{err:?}");
        assert!(!err.is_fatal());
        assert!(err.is_ohttp_decapsulation_failure());
    }

    #[test]
    fn response_that_fails_decapsulation_is_a_transient_decapsulation_failure() {
        let (_, ctx) = request();
        let err = get_res_error(&[0u8; ENCAPSULATED_MESSAGE_BYTES], ctx);
        assert!(matches!(err, DirectoryResponseError::OhttpDecapsulation(_)), "{err:?}");
        assert!(!err.is_fatal());
        assert!(err.is_ohttp_decapsulation_failure());
    }

    #[test]
    fn decapsulated_response_that_is_not_bhttp_is_fatal() {
        let (req, ctx) = request();
        // All zeros parse as a bhttp request, which has no response status.
        let res = ohttp_gateway_response(&req, &[]);
        let err = get_res_error(&res, ctx);
        assert!(
            matches!(err, DirectoryResponseError::InvalidBhttp(InvalidBhttpResponse::Bhttp(_))),
            "{err:?}"
        );
        assert!(err.is_fatal());
        assert!(!err.is_ohttp_decapsulation_failure());
    }

    #[test]
    fn decapsulated_response_with_invalid_header_is_fatal() {
        let (req, ctx) = request();
        let res = ohttp_gateway_response(&req, &bhttp_response(200, &[("bad name", "value")]));
        let err = get_res_error(&res, ctx);
        assert!(
            matches!(err, DirectoryResponseError::InvalidBhttp(InvalidBhttpResponse::Http(_))),
            "{err:?}"
        );
        assert!(err.is_fatal());
        assert!(!err.is_ohttp_decapsulation_failure());
    }

    #[test]
    fn decapsulated_response_status_decides_fatality() {
        for (status, fatal) in [(404, true), (500, false), (503, false), (302, false)] {
            let (req, ctx) = request();
            let res = ohttp_gateway_status_response(&req, status);
            let err = get_res_error(&res, ctx);
            assert!(
                matches!(err, DirectoryResponseError::UnexpectedStatusCode(s) if s.as_u16() == status),
                "{status}: {err:?}"
            );
            assert_eq!(err.is_fatal(), fatal, "{status}");
            assert!(!err.is_ohttp_decapsulation_failure(), "{status}");
        }
    }

    #[test]
    fn decapsulated_response_with_expected_status_is_accepted() {
        let (req, ctx) = request();
        let res = ohttp_gateway_status_response(&req, 202);
        assert_eq!(process_get_res(&res, ctx).expect("202 should be accepted"), None);
    }
}
