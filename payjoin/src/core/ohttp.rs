use std::{error, fmt};

use bitcoin::bech32::{self, EncodeError};
use bitcoin::key::constants::UNCOMPRESSED_PUBLIC_KEY_SIZE;
use hpke::rand_core::{OsRng, RngCore};
use hpke::Deserializable;

use crate::directory::{
    ENCAPSULATED_MESSAGE_BYTES, PQ_ENCAPSULATED_REQUEST_BYTES as NESTED_REQUEST_BYTES,
    PQ_ENCAPSULATED_RESPONSE_BYTES as NESTED_RESPONSE_BYTES,
};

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
    /// The outer response to a nested request passed OHTTP decapsulation, but
    /// the inner response it carries is not the size of an encapsulated
    /// response or fails OHTTP decapsulation.
    InvalidInnerResponse(Box<DirectoryResponseError>),
    /// The directory's gateway refused a nested request: the outer response
    /// has this status and carries no inner response.
    NestedRequestRefused(http::StatusCode),
}

impl DirectoryResponseError {
    /// Only an error in a response that passed OHTTP decapsulation can be
    /// fatal, since the relay may have caused any other.
    pub(crate) fn is_fatal(&self) -> bool {
        use DirectoryResponseError::*;

        match self {
            InvalidSize(_) | OhttpDecapsulation(_) => false,
            InvalidBhttp(_) | InvalidInnerResponse(_) => true,
            UnexpectedStatusCode(status_code) | NestedRequestRefused(status_code) =>
                status_code.is_client_error(),
        }
    }

    /// Whether the response failed OHTTP decapsulation or was not the size of
    /// an encapsulated response. The relay may have produced such a response.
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
            InvalidInnerResponse(e) => write!(f, "Invalid inner response: {e}"),
            NestedRequestRefused(status) =>
                write!(f, "Directory gateway refused the nested request: {status}"),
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
            NestedRequestRefused(_) => None,
            InvalidInnerResponse(e) => Some(e.as_ref()),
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
            let outer = decapsulate_bhttp(outer, res)?;
            if outer.status() != http::StatusCode::OK {
                return Err(DirectoryResponseError::NestedRequestRefused(outer.status()));
            }
            // The directory's gateway sent the outer layer, so the relay can't have caused an
            // inner response that fails decapsulation.
            decapsulate_classic(outer.body(), inner).map_err(|e| {
                if e.is_ohttp_decapsulation_failure() {
                    DirectoryResponseError::InvalidInnerResponse(Box::new(e))
                } else {
                    e
                }
            })
        }
    }
}

fn decapsulate_classic(
    res: &[u8],
    ctx: ohttp::ClientResponse,
) -> Result<http::Response<Vec<u8>>, DirectoryResponseError> {
    let response_array: &[u8; crate::directory::ENCAPSULATED_MESSAGE_BYTES] =
        res.try_into().map_err(|_| DirectoryResponseError::InvalidSize(res.len()))?;
    decapsulate_bhttp(ctx, response_array)
}

/// Decapsulate an OHTTP response and parse the bhttp response inside it.
fn decapsulate_bhttp(
    res_ctx: ohttp::ClientResponse,
    ohttp_body: &[u8],
) -> Result<http::Response<Vec<u8>>, DirectoryResponseError> {
    let bhttp_body =
        res_ctx.decapsulate(ohttp_body).map_err(DirectoryResponseError::OhttpDecapsulation)?;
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

    /// Select the secp256k1 configuration from an RFC 9458 §3.2 key configuration list
    /// (`application/ohttp-keys`), as a directory serves it for
    /// `/.well-known/ohttp-gateway?config_list`.
    ///
    /// Returns `None` when the bytes are not such a list, an entry of it is incorrectly encoded
    /// (RFC 9458 §3.2), or the list has no secp256k1 configuration. A directory that predates the
    /// list serves its one bare configuration there instead, which [`OhttpKeys::decode`] reads.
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
    ///
    /// A list with an incorrectly encoded entry yields none (RFC 9458 §3.2). A correctly encoded
    /// entry that this client cannot use, such as one for another KEM or without HKDF-SHA256 and
    /// ChaCha20Poly1305, is skipped.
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

/// The entries of an RFC 9458 §3.2 key configuration list, or `None` if `bytes` is not one or
/// any entry in it is incorrectly encoded, since a client discards such a list whole.
fn config_list_entries(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let mut configs = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let (len, tail) = rest.split_at_checked(2)?;
        let len = u16::from_be_bytes([len[0], len[1]]) as usize;
        let (config, tail) = tail.split_at_checked(len)?;
        if !is_correctly_encoded_config(config) {
            return None;
        }
        configs.push(config);
        rest = tail;
    }
    Some(configs)
}

/// Whether `config` is a correctly encoded RFC 9458 key configuration, `key_id(1) || kem_id(2)
/// || public_key || u16be(len(suites)) || suites`, with whole suites and a public key that
/// decodes.
///
/// The length of the public key depends on the KEM, so a configuration for a KEM this client
/// does not know can be read no further than its KEM ID. It counts as correctly encoded if it
/// is at least [`MIN_CONFIG_BYTES`] long, and the client skips it as one it cannot use.
fn is_correctly_encoded_config(config: &[u8]) -> bool {
    let Some(kem_id) = config.get(1..CONFIG_KEM_ID_END) else { return false };
    let kem_id = u16::from_be_bytes([kem_id[0], kem_id[1]]);
    let pk_len = match kem_id {
        KEM_ID_SECP256K1 => UNCOMPRESSED_PUBLIC_KEY_SIZE,
        crate::pq::KEM_ML_KEM_768 => crate::pq::EK_BYTES,
        _ => return config.len() >= MIN_CONFIG_BYTES,
    };
    let Some((pk, rest)) = config[CONFIG_KEM_ID_END..].split_at_checked(pk_len) else {
        return false;
    };
    let Some((suites_len, suites)) = rest.split_first_chunk::<2>() else { return false };
    let suites_len = u16::from_be_bytes(*suites_len) as usize;
    if suites_len == 0 || suites_len % 4 != 0 || suites.len() != suites_len {
        return false;
    }
    match kem_id {
        KEM_ID_SECP256K1 => bitcoin::secp256k1::PublicKey::from_slice(pk).is_ok(),
        _ => <hpke::kem::MlKem768 as hpke::Kem>::PublicKey::from_bytes(pk).is_ok(),
    }
}

/// The end of `key_id(1) || kem_id(2)` at the start of a key configuration.
const CONFIG_KEM_ID_END: usize = 3;

/// The shortest a key configuration can be whatever its KEM (RFC 9458 §3.1): its key ID and KEM
/// ID, the length of its suites and one suite.
const MIN_CONFIG_BYTES: usize = CONFIG_KEM_ID_END + 2 + 4;

impl serde::Serialize for PqOhttpKeys {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::pq::hex_bytes::serialize(&self.0, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for PqOhttpKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = crate::pq::hex_bytes::deserialize(deserializer)?;
        PqOhttpKeys::decode(&bytes).map_err(serde::de::Error::custom)
    }
}

/// The post-quantum OHTTP key configurations a directory lists, in list order, never empty.
///
/// A sender whose session follows BIP 77's post-quantum layer gets it from
/// [`Sender<FetchingPqKeys>::process_directory_pq_key_config_response`](crate::send::v2::Sender::process_directory_pq_key_config_response)
/// and passes it to the requests for the receiver's key message. Only this crate makes one, from
/// a directory's response.
pub struct DirectoryPqKeyConfig {
    first: PqOhttpKeys,
    rest: Vec<PqOhttpKeys>,
}

impl DirectoryPqKeyConfig {
    /// The configurations of `listed`, or `None` if it has none.
    pub(crate) fn from_listed(listed: Vec<PqOhttpKeys>) -> Option<Self> {
        let mut listed = listed.into_iter();
        let first = listed.next()?;
        Some(Self { first, rest: listed.collect() })
    }

    /// The first listed configuration, the one the directory names for new sessions.
    pub(crate) fn first(&self) -> &PqOhttpKeys { &self.first }

    /// Every listed configuration, in list order.
    pub(crate) fn listed(&self) -> Vec<PqOhttpKeys> {
        std::iter::once(&self.first).chain(&self.rest).cloned().collect()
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
const KEM_ID_SECP256K1: u16 = 0x0016;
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
pub(crate) mod test {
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

    #[test]
    fn test_ohttp_keys_from_config_list() {
        let (_, ohttp_keys, pq_ohttp_keys) = nested_gateway();
        let classic = ohttp_keys.encode().unwrap();
        let pq = pq_ohttp_keys.encode();
        let list = |configs: &[&[u8]]| {
            let mut list = Vec::new();
            for config in configs {
                list.extend_from_slice(&(config.len() as u16).to_be_bytes());
                list.extend_from_slice(config);
            }
            list
        };

        for configs in [&[&classic[..]][..], &[&classic, &pq], &[&pq, &classic]] {
            assert_eq!(OhttpKeys::from_config_list(&list(configs)), Some(ohttp_keys.clone()));
        }
        assert_eq!(OhttpKeys::from_config_list(&list(&[&pq])), None);
        assert_eq!(OhttpKeys::from_config_list(&list(&[])), None);
        // RFC 9458 §3.2: an incorrectly encoded entry voids the list, the good entry beside it too.
        assert_eq!(OhttpKeys::from_config_list(&list(&[&[], &classic])), None);
        let truncated = list(&[&pq, &classic]);
        assert_eq!(OhttpKeys::from_config_list(&truncated[..truncated.len() - 1]), None);
    }

    /// An encapsulated request to the test directory and its response context.
    fn request() -> (Vec<u8>, OhttpResponse) {
        let keys = OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
            .expect("test key config should decode");
        ohttp_encapsulate(
            Encapsulation::Classic(&keys),
            "GET",
            "https://directory.example/mailbox",
            None,
        )
        .expect("request should encapsulate")
    }

    /// A bhttp response with `status` and the given headers.
    fn bhttp_response_with_headers(status: u16, headers: &[(&str, &str)]) -> Vec<u8> {
        let mut message =
            bhttp::Message::response(bhttp::StatusCode::try_from(status).expect("valid status"));
        for (name, value) in headers {
            message.put_header(*name, *value);
        }
        let mut bytes = Vec::new();
        message.write_bhttp(bhttp::Mode::KnownLength, &mut bytes).expect("bhttp should encode");
        bytes
    }

    fn get_res_error(res: &[u8], ctx: OhttpResponse) -> DirectoryResponseError {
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
        let res = ohttp_gateway_response(
            &req,
            &bhttp_response_with_headers(200, &[("bad name", "value")]),
        );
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

    /// An `application/ohttp-keys` list of `configs`, each prefixed by its 2-byte length.
    fn config_list(configs: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for config in configs {
            list.extend_from_slice(&u16::try_from(config.len()).unwrap().to_be_bytes());
            list.extend_from_slice(config);
        }
        list
    }

    fn encoded_config(kem: ohttp::hpke::Kem, suites: &[ohttp::SymmetricSuite]) -> Vec<u8> {
        ohttp::KeyConfig::new(KEY_ID, kem, suites.to_vec()).unwrap().encode().unwrap()
    }

    /// RFC 9458 §3.2: a client discards a key configuration list with any incorrectly encoded
    /// entry, so a usable post-quantum entry beside it, before or after, is not used.
    #[test]
    fn config_list_with_incorrectly_encoded_entry_yields_nothing() {
        let pq = encoded_config(ohttp::hpke::Kem::MlKem768, SYMMETRIC);
        let classic = encoded_config(KEM, SYMMETRIC);
        let pq_keys = PqOhttpKeys::decode(&pq).unwrap();
        assert_eq!(PqOhttpKeys::all_from_config_list(&config_list(&[&pq])), vec![pq_keys]);

        let suites_at = 3 + crate::pq::EK_BYTES;
        let with_suites = |config: &[u8], suites: &[u8]| {
            let mut config = config[..suites_at].to_vec();
            config.extend_from_slice(suites);
            config
        };
        let mut bad_ek = pq.clone();
        // FIPS 203 §7.2: a first 12-bit coefficient of 0xFFF is not below q = 3329.
        bad_ek[3] = 0xFF;
        bad_ek[4] |= 0x0F;
        let mut classic_not_a_point = classic.clone();
        // 0x05 is no SEC 1 point prefix.
        classic_not_a_point[3] = 0x05;
        let mut trailing = pq.clone();
        trailing.push(0);
        let malformed: [(&str, Vec<u8>); 14] = [
            ("empty", vec![]),
            ("no KEM ID", vec![KEY_ID, 0x00]),
            ("unknown KEM, header only", vec![KEY_ID, 0xff, 0xf0]),
            ("unknown KEM, one byte short of a suite", vec![KEY_ID, 0xff, 0xf0, 0, 4, 0, 1, 0]),
            ("pq key cut short", pq[..100].to_vec()),
            ("pq without suites length", pq[..suites_at].to_vec()),
            ("pq suites length cut short", pq[..suites_at + 1].to_vec()),
            ("pq without suites", with_suites(&pq, &[0, 0])),
            ("pq suites not whole", with_suites(&pq, &[0, 6, 0, 1, 0, 3, 0, 1])),
            ("pq suites cut short", pq[..pq.len() - 1].to_vec()),
            ("pq trailing byte", trailing),
            ("pq key fails modulus check", bad_ek),
            ("classic key cut short", classic[..classic.len() - 1].to_vec()),
            ("classic key not a point", classic_not_a_point),
        ];
        for (name, entry) in &malformed {
            for list in [config_list(&[entry, &pq]), config_list(&[&pq, entry])] {
                assert_eq!(PqOhttpKeys::all_from_config_list(&list), vec![], "{name}");
                assert_eq!(PqOhttpKeys::from_config_list(&list), None, "{name}");
            }
        }

        let list = config_list(&[&pq, &classic]);
        assert_eq!(PqOhttpKeys::all_from_config_list(&list[..list.len() - 1]), vec![]);
    }

    /// A correctly encoded entry that this client cannot use is skipped, and the usable
    /// post-quantum entries of the list are kept.
    #[test]
    fn config_list_skips_unusable_entries() {
        let pq = encoded_config(ohttp::hpke::Kem::MlKem768, SYMMETRIC);
        let pq_keys = PqOhttpKeys::decode(&pq).unwrap();
        let classic = encoded_config(KEM, SYMMETRIC);
        let mut aes_only = pq.clone();
        let n = aes_only.len();
        aes_only[n - 4..].copy_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // Too long for a key message, with every suite usable.
        let suite = SYMMETRIC[0];
        let too_long = encoded_config(ohttp::hpke::Kem::MlKem768, &[suite; 1300]);
        let unusable: [(&str, Vec<u8>); 5] = [
            ("unknown KEM, no key and one suite", vec![KEY_ID, 0xff, 0xf0, 0, 4, 0, 1, 0, 3]),
            (
                "unknown KEM with a key",
                [&[KEY_ID, 0xff, 0xf0][..], &[7; 100], &[0, 4, 0, 1, 0, 3]].concat(),
            ),
            ("classic", classic),
            ("pq without ChaCha20Poly1305", aes_only),
            ("pq too long for a key message", too_long),
        ];
        for (name, entry) in &unusable {
            assert!(PqOhttpKeys::decode(entry).is_err(), "{name}");
            let list = config_list(&[entry, &pq, entry]);
            assert_eq!(PqOhttpKeys::all_from_config_list(&list), vec![pq_keys.clone()], "{name}");
        }
    }

    /// A directory gateway holding a secp256k1 and an ML-KEM-768 key configuration, with the
    /// keys a client encapsulates a nested request to.
    pub(crate) fn nested_gateway() -> (ohttp::Server, OhttpKeys, PqOhttpKeys) {
        use ohttp::hpke::{Aead, Kdf, Kem};
        let suite = vec![ohttp::SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)];
        let classic = ohttp::KeyConfig::derive(KEY_ID, KEM, suite.clone(), &[1u8; 32]).unwrap();
        let pq = ohttp::KeyConfig::derive(KEY_ID + 1, Kem::MlKem768, suite, &[2u8; 32]).unwrap();
        let ohttp_keys = OhttpKeys(Box::new(classic.clone()));
        let pq_ohttp_keys = PqOhttpKeys::decode(&pq.encode().unwrap()).unwrap();
        (ohttp::Server::new_with_configs(vec![classic, pq]).unwrap(), ohttp_keys, pq_ohttp_keys)
    }

    /// A post-quantum key configuration is stored as hex in JSON and as its bytes in a binary
    /// format, and a stored form that isn't hex is refused.
    #[test]
    fn pq_ohttp_keys_serde() {
        let (_, _, pq_ohttp_keys) = nested_gateway();
        let encoded = pq_ohttp_keys.encode();
        let json = serde_json::to_value(&pq_ohttp_keys).unwrap();
        assert_eq!(json.as_str().map(str::len), Some(2 * encoded.len()));
        assert_eq!(serde_json::from_value::<PqOhttpKeys>(json).unwrap(), pq_ohttp_keys);

        let stored = crate::pq::hex_bytes::binary::to_bytes(&pq_ohttp_keys).unwrap();
        assert_eq!(stored, encoded);
        assert_eq!(
            crate::pq::hex_bytes::binary::from_bytes::<PqOhttpKeys>(&stored).unwrap(),
            pq_ohttp_keys
        );

        let hex = serde_json::to_string(&pq_ohttp_keys).unwrap();
        let odd = format!("{}\"", &hex[..hex.len() - 2]);
        let not_hex = format!("\"zz{}", &hex[3..]);
        for json in [odd, not_hex] {
            assert!(serde_json::from_str::<PqOhttpKeys>(&json).is_err());
        }
    }

    /// A known-length BHTTP response, zero-padded to `padded_len`.
    fn bhttp_response(
        status: u16,
        header: Option<(&str, &str)>,
        body: &[u8],
        padded_len: usize,
    ) -> Vec<u8> {
        let mut msg = bhttp::Message::response(bhttp::StatusCode::try_from(status).unwrap());
        if let Some((name, value)) = header {
            msg.put_header(name, value);
        }
        msg.write_content(body);
        let mut out = Vec::new();
        msg.write_bhttp(bhttp::Mode::KnownLength, &mut out).unwrap();
        out.resize(padded_len, 0);
        out
    }

    /// The gateway's answer to a nested request.
    pub(crate) enum NestedAnswer<'a> {
        /// The mailbox handler's status and body, inside a `200` outer response.
        Inner(u16, &'a [u8]),
        /// A refused inner request: an outer response with only this status.
        Refused(u16),
        /// These bytes in place of the inner response, inside a `200` outer response.
        RawInner(&'a [u8]),
    }

    /// Open a nested `request` at `server` as the directory gateway does, and answer it. Returns
    /// the inner BHTTP request and the encapsulated response.
    pub(crate) fn answer_nested(
        server: &ohttp::Server,
        request: &[u8],
        answer: NestedAnswer<'_>,
    ) -> (bhttp::Message, Vec<u8>) {
        assert_eq!(request.len(), NESTED_REQUEST_BYTES);
        let (outer_bhttp, outer_server) = server.decapsulate(request).unwrap();
        let outer_request =
            bhttp::Message::read_bhttp(&mut std::io::Cursor::new(&outer_bhttp)).unwrap();
        assert_eq!(outer_request.control().method(), Some(&b"POST"[..]));
        assert_eq!(outer_request.control().path(), Some(OHTTP_GATEWAY_PATH.as_bytes()));
        assert_eq!(
            outer_request.header().get(b"content-type"),
            Some(OHTTP_REQ_CONTENT_TYPE.as_bytes())
        );
        // An RFC 9458 request header (key ID, KEM, KDF, AEAD) for ML-KEM-768 (0x0041).
        assert_eq!(outer_request.content().len(), PQ_INNER_REQUEST_BYTES);
        assert_eq!(&outer_request.content()[1..3], &[0x00, 0x41]);
        let (inner_bhttp, inner_server) = server.decapsulate(outer_request.content()).unwrap();
        let inner_request =
            bhttp::Message::read_bhttp(&mut std::io::Cursor::new(&inner_bhttp)).unwrap();

        // The response nonce (32 bytes) and AEAD tag frame each padded BHTTP response.
        let outer_bhttp_len = NESTED_RESPONSE_BYTES - 32 - N_T;
        let outer_response = match answer {
            NestedAnswer::Refused(status) => bhttp_response(status, None, &[], outer_bhttp_len),
            NestedAnswer::RawInner(inner) => bhttp_response(
                200,
                Some(("content-type", "message/ohttp-res")),
                inner,
                outer_bhttp_len,
            ),
            NestedAnswer::Inner(status, body) => {
                let inner =
                    bhttp_response(status, None, body, ENCAPSULATED_MESSAGE_BYTES - 32 - N_T);
                let inner = inner_server.encapsulate(&inner).unwrap();
                bhttp_response(
                    200,
                    Some(("content-type", "message/ohttp-res")),
                    &inner,
                    outer_bhttp_len,
                )
            }
        };
        let response = outer_server.encapsulate(&outer_response).unwrap();
        assert_eq!(response.len(), NESTED_RESPONSE_BYTES);
        (inner_request, response)
    }

    /// Open a classic `request` at `server` and answer it with `status` and `body`. Returns the
    /// BHTTP request and the encapsulated response.
    pub(crate) fn answer_classic(
        server: &ohttp::Server,
        request: &[u8],
        status: u16,
        body: &[u8],
    ) -> (bhttp::Message, Vec<u8>) {
        assert_eq!(request.len(), ENCAPSULATED_MESSAGE_BYTES);
        let (bhttp_request, server_response) = server.decapsulate(request).unwrap();
        let bhttp_request =
            bhttp::Message::read_bhttp(&mut std::io::Cursor::new(&bhttp_request)).unwrap();
        let response = bhttp_response(status, None, body, ENCAPSULATED_MESSAGE_BYTES - 32 - N_T);
        let response = server_response.encapsulate(&response).unwrap();
        assert_eq!(response.len(), ENCAPSULATED_MESSAGE_BYTES);
        (bhttp_request, response)
    }

    /// Encapsulate a nested GET of a mailbox and have the gateway answer it.
    fn nested_get(answer: NestedAnswer<'_>) -> (Vec<u8>, OhttpResponse) {
        let (server, ohttp_keys, pq_ohttp_keys) = nested_gateway();
        let (request, ctx) = ohttp_encapsulate(
            Encapsulation::Nested(&ohttp_keys, &pq_ohttp_keys),
            "GET",
            "https://payjo.in/TXJCGKTKXLUUZ",
            None,
        )
        .unwrap();
        let (inner_request, response) = answer_nested(&server, &request, answer);
        assert_eq!(inner_request.control().method(), Some(&b"GET"[..]));
        assert_eq!(inner_request.control().path(), Some(&b"/TXJCGKTKXLUUZ"[..]));
        (response, ctx)
    }

    #[test]
    fn test_nested_response() {
        let (response, ctx) = nested_get(NestedAnswer::Inner(200, b"message"));
        assert_eq!(process_get_res(&response, ctx).unwrap(), Some(b"message".to_vec()));

        let (response, ctx) = nested_get(NestedAnswer::Inner(202, &[]));
        assert_eq!(process_get_res(&response, ctx).unwrap(), None);
    }

    #[test]
    fn test_nested_post_response() {
        let (server, ohttp_keys, pq_ohttp_keys) = nested_gateway();
        let (request, ctx) = ohttp_encapsulate(
            Encapsulation::Nested(&ohttp_keys, &pq_ohttp_keys),
            "POST",
            "https://payjo.in/TXJCGKTKXLUUZ",
            Some(b"message"),
        )
        .unwrap();
        let (inner_request, response) =
            answer_nested(&server, &request, NestedAnswer::Inner(200, &[]));
        assert_eq!(inner_request.control().method(), Some(&b"POST"[..]));
        assert_eq!(inner_request.control().path(), Some(&b"/TXJCGKTKXLUUZ"[..]));
        assert_eq!(inner_request.content(), b"message");
        process_post_res(&response, ctx).unwrap();
    }

    #[test]
    fn test_nested_response_refused_by_gateway() {
        let (response, ctx) = nested_get(NestedAnswer::Refused(400));
        let err = process_post_res(&response, ctx).expect_err("the gateway refused the request");
        assert!(
            matches!(
                err,
                DirectoryResponseError::NestedRequestRefused(http::StatusCode::BAD_REQUEST)
            ),
            "{err:?}"
        );
        assert!(err.is_fatal());
    }

    /// A refusal with `404` is not the status of a mailbox, which the inner response carries.
    #[test]
    fn test_nested_request_refused_with_not_found() {
        let (response, ctx) = nested_get(NestedAnswer::Refused(404));
        let err = process_get_res(&response, ctx).expect_err("the gateway refused the request");
        assert!(
            matches!(
                err,
                DirectoryResponseError::NestedRequestRefused(http::StatusCode::NOT_FOUND)
            ),
            "{err:?}"
        );
    }

    /// An inner response that is the wrong size or fails decapsulation came from the directory,
    /// whose gateway sent the authenticated outer response, so the relay is not to blame.
    #[test]
    fn test_nested_invalid_inner_response() {
        let garbage = [0u8; ENCAPSULATED_MESSAGE_BYTES];

        let (response, ctx) = nested_get(NestedAnswer::RawInner(&garbage));
        let err = process_get_res(&response, ctx).expect_err("inner response is invalid");
        assert!(
            matches!(&err, DirectoryResponseError::InvalidInnerResponse(e)
                if matches!(**e, DirectoryResponseError::OhttpDecapsulation(_))),
            "{err:?}"
        );
        assert!(err.is_fatal());
        assert!(!err.is_ohttp_decapsulation_failure());

        let short = &garbage[..ENCAPSULATED_MESSAGE_BYTES - 1];
        let (response, ctx) = nested_get(NestedAnswer::RawInner(short));
        let err = process_get_res(&response, ctx).expect_err("inner response is invalid");
        assert!(
            matches!(&err, DirectoryResponseError::InvalidInnerResponse(e)
                if matches!(**e, DirectoryResponseError::InvalidSize(l)
                    if l == ENCAPSULATED_MESSAGE_BYTES - 1)),
            "{err:?}"
        );
        assert!(err.is_fatal());
        assert!(!err.is_ohttp_decapsulation_failure());
    }

    /// An outer response that is the wrong size or fails decapsulation is not authenticated, so
    /// it stays a relay failure that is not fatal, as for a classic response.
    #[test]
    fn test_nested_outer_failure_is_a_relay_failure() {
        let (response, ctx) = nested_get(NestedAnswer::Inner(200, b"message"));
        let err = process_get_res(&response[..NESTED_RESPONSE_BYTES - 1], ctx)
            .expect_err("outer response is the wrong size");
        assert!(
            matches!(err, DirectoryResponseError::InvalidSize(l) if l == NESTED_RESPONSE_BYTES - 1),
            "{err:?}"
        );
        assert!(!err.is_fatal());
        assert!(err.is_ohttp_decapsulation_failure());

        let (mut response, ctx) = nested_get(NestedAnswer::Inner(200, b"message"));
        *response.last_mut().expect("response is not empty") ^= 1;
        let err = process_get_res(&response, ctx).expect_err("outer response fails decapsulation");
        assert!(matches!(err, DirectoryResponseError::OhttpDecapsulation(_)), "{err:?}");
        assert!(!err.is_fatal());
        assert!(err.is_ohttp_decapsulation_failure());
    }

    #[test]
    fn test_nested_response_wrong_size() {
        for len in
            [ENCAPSULATED_MESSAGE_BYTES, NESTED_RESPONSE_BYTES - 1, NESTED_RESPONSE_BYTES + 1]
        {
            let (response, ctx) = nested_get(NestedAnswer::Inner(200, b"message"));
            let mut resized = response.clone();
            resized.resize(len, 0);
            assert!(matches!(
                process_get_res(&resized, ctx),
                Err(DirectoryResponseError::InvalidSize(l)) if l == len
            ));
        }
    }
}
