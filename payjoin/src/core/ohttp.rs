use std::{error, fmt};

use bitcoin::bech32::{self, EncodeError};
use bitcoin::key::constants::UNCOMPRESSED_PUBLIC_KEY_SIZE;
use hpke::rand_core::{OsRng, RngCore};

use crate::directory::ENCAPSULATED_MESSAGE_BYTES;

/// Size of a nested request, and of the response to one. The public copies are in
/// [`crate::directory`].
const NESTED_REQUEST_BYTES: usize = 9728;
const NESTED_RESPONSE_BYTES: usize = 8320;
const _: () = assert!(
    NESTED_REQUEST_BYTES == crate::directory::PQ_ENCAPSULATED_REQUEST_BYTES
        && NESTED_RESPONSE_BYTES == crate::directory::PQ_ENCAPSULATED_RESPONSE_BYTES
);
const N_ENC: usize = UNCOMPRESSED_PUBLIC_KEY_SIZE;
const N_T: usize = crate::hpke::POLY1305_TAG_SIZE;
const OHTTP_REQ_HEADER_BYTES: usize = 7;
pub const PADDED_BHTTP_REQ_BYTES: usize =
    ENCAPSULATED_MESSAGE_BYTES - (N_ENC + N_T + OHTTP_REQ_HEADER_BYTES);
/// The inner request of a nested exchange: today's padded BHTTP request encapsulated to the
/// directory's ML-KEM-768 key configuration.
pub(crate) const PQ_INNER_REQUEST_BYTES: usize =
    OHTTP_REQ_HEADER_BYTES + crate::pq::MLKEM_CT_BYTES + PADDED_BHTTP_REQ_BYTES + N_T;
pub(crate) const PQ_PADDED_OUTER_BHTTP_REQ_BYTES: usize =
    NESTED_REQUEST_BYTES - (N_ENC + N_T + OHTTP_REQ_HEADER_BYTES);
pub(crate) const OHTTP_GATEWAY_PATH: &str = "/.well-known/ohttp-gateway";
pub(crate) const OHTTP_REQ_CONTENT_TYPE: &str = "message/ohttp-req";

/// The key configurations a request is encapsulated to.
#[derive(Clone, Copy)]
pub(crate) enum Encapsulation<'a> {
    /// The directory's secp256k1 key configuration alone.
    Classic(&'a OhttpKeys),
    /// An RFC 9458 request to the directory's ML-KEM-768 key configuration, carried as the
    /// content of a request to the gateway itself under the secp256k1 key configuration.
    Nested(&'a OhttpKeys, &'a PqOhttpKeys),
}

/// Encapsulate an HTTP request for the directory.
///
/// The result is exactly [`ENCAPSULATED_MESSAGE_BYTES`] long for a classic request and
/// [`NESTED_REQUEST_BYTES`] for a nested one, whatever the target and body.
pub(crate) fn ohttp_encapsulate(
    keys: Encapsulation<'_>,
    method: &str,
    target_resource: &str,
    body: Option<&[u8]>,
) -> Result<(Vec<u8>, OhttpResponse), OhttpEncapsulationError> {
    let url = crate::core::Url::parse(target_resource)?;
    let mut path = url.path().to_string();
    if let Some(query) = url.query() {
        path = format!("{path}?{query}");
    }
    let bhttp_req =
        bhttp_request(method, &url, &path, None, body, PADDED_BHTTP_REQ_BYTES, &mut OsRng)?;
    match keys {
        Encapsulation::Classic(ohttp_keys) => {
            let (request, ctx) =
                encapsulate_to(&ohttp_keys.0, &bhttp_req, ENCAPSULATED_MESSAGE_BYTES)?;
            Ok((request, OhttpResponse(ResponseContext::Classic(ctx))))
        }
        Encapsulation::Nested(ohttp_keys, pq_ohttp_keys) => {
            let (inner, inner_ctx) =
                encapsulate_to(&pq_ohttp_keys.key_config()?, &bhttp_req, PQ_INNER_REQUEST_BYTES)?;
            let outer_bhttp = bhttp_request(
                "POST",
                &url,
                OHTTP_GATEWAY_PATH,
                Some(OHTTP_REQ_CONTENT_TYPE),
                Some(&inner),
                PQ_PADDED_OUTER_BHTTP_REQ_BYTES,
                &mut OsRng,
            )?;
            let (request, outer_ctx) =
                encapsulate_to(&ohttp_keys.0, &outer_bhttp, NESTED_REQUEST_BYTES)?;
            Ok((
                request,
                OhttpResponse(ResponseContext::Nested { outer: outer_ctx, inner: inner_ctx }),
            ))
        }
    }
}

/// A known-length BHTTP request to `url`'s authority, random-padded to `padded_len`.
pub(crate) fn bhttp_request(
    method: &str,
    url: &crate::core::Url,
    path: &str,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    padded_len: usize,
    rng: &mut impl RngCore,
) -> Result<Vec<u8>, OhttpEncapsulationError> {
    use std::fmt::Write;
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
        path.as_bytes().to_vec(),
    );
    if let Some(content_type) = content_type {
        bhttp_message.put_header("content-type", content_type);
    }
    if let Some(body) = body {
        bhttp_message.write_content(body);
    }

    let mut bhttp_req = vec![0u8; padded_len];
    rng.fill_bytes(&mut bhttp_req);
    bhttp_message.write_bhttp(bhttp::Mode::KnownLength, &mut bhttp_req.as_mut_slice())?;
    Ok(bhttp_req)
}

/// Encapsulate to `config` and require the result to be `expected_len` bytes, which it is for
/// the secp256k1 and ML-KEM-768 configurations BIP 77 uses. A key configuration with another
/// KEM would change the length, and the directory expects exact sizes.
fn encapsulate_to(
    config: &ohttp::KeyConfig,
    bhttp_req: &[u8],
    expected_len: usize,
) -> Result<(Vec<u8>, ohttp::ClientResponse), OhttpEncapsulationError> {
    let (encapsulated, ctx) = ohttp::ClientRequest::from_config(config)?.encapsulate(bhttp_req)?;
    if encapsulated.len() != expected_len {
        return Err(OhttpEncapsulationError::Ohttp(ohttp::Error::InvalidKem));
    }
    Ok((encapsulated, ctx))
}

#[derive(Debug)]
pub enum DirectoryResponseError {
    InvalidSize(usize),
    OhttpDecapsulation(OhttpEncapsulationError),
    UnexpectedStatusCode(http::StatusCode),
}

impl DirectoryResponseError {
    pub(crate) fn is_fatal(&self) -> bool {
        use DirectoryResponseError::*;

        match self {
            OhttpDecapsulation(_) => true,
            InvalidSize(_) => false,
            UnexpectedStatusCode(status_code) => status_code.is_client_error(),
        }
    }
}

impl fmt::Display for DirectoryResponseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use DirectoryResponseError::*;

        match self {
            OhttpDecapsulation(e) => write!(f, "OHTTP Decapsulation Error: {e}"),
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
            InvalidSize(_) => None,
            UnexpectedStatusCode(_) => None,
        }
    }
}

pub(crate) fn process_get_res(
    res: &[u8],
    ohttp_context: OhttpResponse,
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
    ohttp_context: OhttpResponse,
) -> Result<(), DirectoryResponseError> {
    let response = process_ohttp_res(res, ohttp_context)?;
    match response.status() {
        http::StatusCode::OK => Ok(()),
        status_code => Err(DirectoryResponseError::UnexpectedStatusCode(status_code)),
    }
}

/// The directory's key configuration list, from a response to a request for
/// `/.well-known/ohttp-gateway?config_list`.
///
/// A directory that predates post-quantum OHTTP answers with `404`, which reads as offering no
/// post-quantum configuration, like a list that has none.
pub(crate) fn process_config_list_res(
    res: &[u8],
    ohttp_context: OhttpResponse,
) -> Result<Vec<PqOhttpKeys>, DirectoryResponseError> {
    let response = process_ohttp_res(res, ohttp_context)?;
    match response.status() {
        http::StatusCode::OK => Ok(PqOhttpKeys::all_from_config_list(response.body())),
        http::StatusCode::NOT_FOUND => Ok(Vec::new()),
        status_code => Err(DirectoryResponseError::UnexpectedStatusCode(status_code)),
    }
}

fn process_ohttp_res(
    res: &[u8],
    ohttp_context: OhttpResponse,
) -> Result<http::Response<Vec<u8>>, DirectoryResponseError> {
    tracing::trace!("decapsulating directory response");
    match ohttp_context.0 {
        ResponseContext::Classic(ctx) => decapsulate_classic(res, ctx),
        ResponseContext::Nested { outer, inner } => {
            // The outer layer is the gateway's answer to the forwarded request. Only a 200
            // carries an inner response; anything else means the inner request was refused.
            if res.len() != NESTED_RESPONSE_BYTES {
                return Err(DirectoryResponseError::InvalidSize(res.len()));
            }
            let outer = decapsulate_bhttp(outer, res)
                .map_err(DirectoryResponseError::OhttpDecapsulation)?;
            if outer.status() != http::StatusCode::OK {
                return Err(DirectoryResponseError::UnexpectedStatusCode(outer.status()));
            }
            decapsulate_classic(outer.body(), inner)
        }
    }
}

fn decapsulate_classic(
    res: &[u8],
    ctx: ohttp::ClientResponse,
) -> Result<http::Response<Vec<u8>>, DirectoryResponseError> {
    let response_array: &[u8; crate::directory::ENCAPSULATED_MESSAGE_BYTES] =
        res.try_into().map_err(|_| DirectoryResponseError::InvalidSize(res.len()))?;
    ohttp_decapsulate(ctx, response_array).map_err(DirectoryResponseError::OhttpDecapsulation)
}

/// decapsulate ohttp, bhttp response and return http response body and status code
pub(crate) fn ohttp_decapsulate(
    res_ctx: ohttp::ClientResponse,
    ohttp_body: &[u8; ENCAPSULATED_MESSAGE_BYTES],
) -> Result<http::Response<Vec<u8>>, OhttpEncapsulationError> {
    decapsulate_bhttp(res_ctx, ohttp_body)
}

fn decapsulate_bhttp(
    res_ctx: ohttp::ClientResponse,
    ohttp_body: &[u8],
) -> Result<http::Response<Vec<u8>>, OhttpEncapsulationError> {
    let bhttp_body = res_ctx.decapsulate(ohttp_body)?;
    let mut r = std::io::Cursor::new(bhttp_body);
    let m: bhttp::Message = bhttp::Message::read_bhttp(&mut r)?;
    let mut builder = http::Response::builder();
    for field in m.header().iter() {
        builder = builder.header(field.name(), field.value());
    }
    builder
        .status({
            let code = m.control().status().ok_or(bhttp::Error::InvalidStatus)?;

            http::StatusCode::from_u16(code.code()).map_err(|_| bhttp::Error::InvalidStatus)?
        })
        .body(m.content().to_vec())
        .map_err(OhttpEncapsulationError::Http)
}

/// Error from de/encapsulating an Oblivious HTTP request or response.
#[derive(Debug)]
pub enum OhttpEncapsulationError {
    Http(http::Error),
    Ohttp(ohttp::Error),
    Bhttp(bhttp::Error),
    ParseUrl(crate::core::UrlParseError),
}

impl From<http::Error> for OhttpEncapsulationError {
    fn from(value: http::Error) -> Self { Self::Http(value) }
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
            Http(e) => e.fmt(f),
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
            Http(e) => Some(e),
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
    pub fn decode(bytes: &[u8]) -> Result<Self, OhttpKeysError> {
        ohttp::KeyConfig::decode(bytes)
            .map(|config| Self(Box::new(config)))
            .map_err(|e| OhttpKeysError::Decode(Box::new(e)))
    }

    /// Select the secp256k1 configuration from an RFC 9458 §3.2 key configuration list
    /// (`application/ohttp-keys`), as a directory serves it for
    /// `/.well-known/ohttp-gateway?config_list`.
    ///
    /// Returns `None` when the bytes are not such a list or the list has no secp256k1
    /// configuration. A directory that predates the list serves its one bare configuration
    /// there instead, which [`OhttpKeys::decode`] reads.
    pub fn from_config_list(bytes: &[u8]) -> Option<Self> {
        config_list_entries(bytes)?
            .into_iter()
            // KEM ID 0x0016, DHKEM(secp256k1, HKDF-SHA256)
            .filter(|config| config.get(1..3) == Some(&[0x00, 0x16][..]))
            .find_map(|config| Self::decode(config).ok())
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

/// A directory's post-quantum OHTTP key configuration.
///
/// One RFC 9458 key configuration whose KEM is ML-KEM-768 (0x0041) and which offers
/// HKDF-SHA256 with ChaCha20Poly1305. A receiver that passes it to
/// [`ReceiverBuilder::with_post_quantum`](crate::receive::v2::ReceiverBuilder::with_post_quantum)
/// commits its Payjoin URI to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqOhttpKeys(Vec<u8>);

impl PqOhttpKeys {
    /// Decode one RFC 9458 key configuration, which must be ML-KEM-768 with HKDF-SHA256 and
    /// ChaCha20Poly1305.
    pub fn decode(bytes: &[u8]) -> Result<Self, OhttpKeysError> {
        crate::pq::validate_pq_config(bytes)
            .map(|()| Self(bytes.to_vec()))
            .map_err(|e| OhttpKeysError::Decode(Box::new(e)))
    }

    /// Select the first usable post-quantum configuration from an RFC 9458 §3.2 key
    /// configuration list (`application/ohttp-keys`), as a directory serves it for
    /// `/.well-known/ohttp-gateway?config_list`.
    ///
    /// Returns `None` when the bytes are not such a list or the list has no usable
    /// post-quantum configuration, which means the directory does not offer post-quantum OHTTP.
    pub fn from_config_list(bytes: &[u8]) -> Option<Self> {
        Self::all_from_config_list(bytes).into_iter().next()
    }

    /// Every usable post-quantum configuration in a key configuration list, in list order. A
    /// directory lists each one it still accepts, the one for new sessions first.
    pub(crate) fn all_from_config_list(bytes: &[u8]) -> Vec<Self> {
        config_list_entries(bytes)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|config| Self::decode(config).ok())
            .collect()
    }

    /// The RFC 9458 encoding of this key configuration.
    pub fn encode(&self) -> Vec<u8> { self.0.clone() }

    pub(crate) fn key_config(&self) -> Result<ohttp::KeyConfig, OhttpEncapsulationError> {
        Ok(ohttp::KeyConfig::decode(&self.0)?)
    }
}

/// The entries of an RFC 9458 §3.2 key configuration list, or `None` if `bytes` is not one.
fn config_list_entries(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let mut configs = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let (len, tail) = rest.split_at_checked(2)?;
        let len = u16::from_be_bytes([len[0], len[1]]) as usize;
        let (config, tail) = tail.split_at_checked(len)?;
        configs.push(config);
        rest = tail;
    }
    Some(configs)
}

impl serde::Serialize for PqOhttpKeys {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for PqOhttpKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        PqOhttpKeys::decode(&bytes).map_err(serde::de::Error::custom)
    }
}

/// An opaque OHTTP client context.
///
/// Returned alongside the [`Request`](crate::Request) by a `create_*_request`
/// method and consumed by the paired `process_*` method to decapsulate the
/// directory's response. Callers hold it between the two calls without
/// inspecting it.
pub struct OhttpResponse(ResponseContext);

enum ResponseContext {
    Classic(ohttp::ClientResponse),
    Nested { outer: ohttp::ClientResponse, inner: ohttp::ClientResponse },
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
            IncorrectLength(_) | InvalidPublicKey => None,
            #[cfg(test)]
            InvalidFormat => None,
        }
    }
}

#[cfg(test)]
mod test {
    use payjoin_test_utils::{KEM, KEY_ID, SYMMETRIC};

    use super::*;

    #[test]
    fn test_ohttp_keys_roundtrip() {
        let keys =
            OhttpKeys(Box::new(ohttp::KeyConfig::new(KEY_ID, KEM, Vec::from(SYMMETRIC)).unwrap()));
        let serialized = keys.to_bytes().unwrap();
        let deserialized = OhttpKeys::try_from(&serialized[..]).unwrap();
        assert!(keys.eq(&deserialized));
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
}
