use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::Result;
use axum::body::{Body, Bytes};
use axum::http::header::{HeaderValue, ACCESS_CONTROL_ALLOW_ORIGIN, ALLOW, CONTENT_TYPE};
use axum::http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, LengthLimitError};
use payjoin::directory::{
    ShortId, ShortIdError, ENCAPSULATED_MESSAGE_BYTES, PQ_ENCAPSULATED_REQUEST_BYTES,
    PQ_ENCAPSULATED_RESPONSE_BYTES,
};
use tracing::{error, warn};

use crate::db::{Db, Error as DbError, SendableError};
use crate::ohttp_relay::SentinelTag;
use crate::LimitedBody;

const CHACHA20_POLY1305_NONCE_LEN: usize = 32; // chacha20poly1305 n_k
const POLY1305_TAG_SIZE: usize = 16;
pub const BHTTP_REQ_BYTES: usize =
    ENCAPSULATED_MESSAGE_BYTES - (CHACHA20_POLY1305_NONCE_LEN + POLY1305_TAG_SIZE);

/// Padded size of the BHTTP response that wraps the inner response of a nested request.
const PQ_OUTER_BHTTP_RES_BYTES: usize =
    PQ_ENCAPSULATED_RESPONSE_BYTES - (CHACHA20_POLY1305_NONCE_LEN + POLY1305_TAG_SIZE);
/// KEM IDs as they appear in an RFC 9458 request header.
const KEM_ID_SECP256K1: u16 = ohttp::hpke::Kem::K256Sha256 as u16;
const KEM_ID_ML_KEM_768: u16 = ohttp::hpke::Kem::MlKem768 as u16;
const OHTTP_GATEWAY_PATH: &str = "/.well-known/ohttp-gateway";

/// bhttp framing around a mailbox payload in the gateway's `200` response:
/// framing indicator (1), status code (2), empty header section (1),
/// content length (2, as payloads stay below 16384 bytes) and empty
/// trailer section (1).
const BHTTP_RES_FRAMING_BYTES: usize = 1 + 2 + 1 + 2 + 1;

/// The largest mailbox payload the gateway can hand back. Every gateway
/// response is padded to exactly [`BHTTP_REQ_BYTES`], so a larger payload
/// could be stored but never retrieved intact.
const MAX_MAILBOX_PAYLOAD_BYTES: usize = BHTTP_REQ_BYTES - BHTTP_RES_FRAMING_BYTES;

/// The status of the response the gateway encapsulated, kept as an
/// extension on the outer response. Extensions are never written to the
/// wire, so the relay does not learn it.
#[derive(Clone, Copy, Debug)]
struct InnerStatus(StatusCode);

/// Reads the status the OHTTP gateway encapsulated in a response.
pub(crate) trait GatewayResponseExt {
    /// The status inside the encapsulated response, or `None` if this is
    /// not an encapsulated gateway response.
    fn inner_status(&self) -> Option<StatusCode>;
}

impl<B> GatewayResponseExt for Response<B> {
    fn inner_status(&self) -> Option<StatusCode> {
        self.extensions().get::<InnerStatus>().map(|s| s.0)
    }
}

/// The largest request body the directory reads. Every BIP77 request is an
/// OHTTP message of exactly [`ENCAPSULATED_MESSAGE_BYTES`], or of
/// [`PQ_ENCAPSULATED_REQUEST_BYTES`] when it nests a post-quantum request,
/// and a V1 body this large is already over [`MAX_MAILBOX_PAYLOAD_BYTES`].
pub(crate) const MAX_REQUEST_BODY_BYTES: usize = PQ_ENCAPSULATED_REQUEST_BYTES;

const V1_REJECT_RES_JSON: &str =
    r#"{"errorCode": "original-psbt-rejected", "message": "Body is not a string"}"#;
const V1_UNAVAILABLE_RES_JSON: &str = r#"{"errorCode": "unavailable", "message": "V2 receiver offline. V1 sends require synchronous communications."}"#;
const V1_VERSION_UNSUPPORTED_RES_JSON: &str =
    r#"{"errorCode": "version-unsupported", "supported": [2], "message": "V1 is not supported"}"#;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Collect a request body into bytes, answering a body over the limit set by
/// [`crate::limit_body`] with 413. `post_mailbox` and `put_payjoin_v1` read
/// the decapsulated request, which is already in memory and never limited,
/// so for them this only collects.
async fn collect_body<B>(body: B) -> Result<Bytes, HandlerError>
where
    B: axum::body::HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    match body.collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(e) => {
            let e: BoxError = e.into();
            if e.is::<LengthLimitError>() {
                Err(HandlerError::PayloadTooLarge)
            } else {
                Err(HandlerError::BadRequest(anyhow::anyhow!(
                    "request body could not be read: {e}"
                )))
            }
        }
    }
}

/// Opaque blocklist of Bitcoin addresses stored as script pubkeys.
///
/// Addresses are converted to `ScriptBuf` at parse time so that
/// screening only requires a `HashSet::contains` on raw scripts,
/// avoiding address-encoding round-trips and bech32 case issues.
#[derive(Clone)]
pub struct BlockedAddresses(
    pub(crate) Arc<tokio::sync::RwLock<std::collections::HashSet<bitcoin::ScriptBuf>>>,
);

impl BlockedAddresses {
    pub fn empty() -> Self {
        Self(Arc::new(tokio::sync::RwLock::new(std::collections::HashSet::new())))
    }

    pub fn from_address_lines(text: &str) -> Self {
        Self(Arc::new(tokio::sync::RwLock::new(parse_address_lines(text))))
    }

    /// Replace the contents with scripts parsed from newline-delimited
    /// address text.  Returns the number of entries after update.
    pub async fn update_from_lines(&self, text: &str) -> usize {
        let scripts = parse_address_lines(text);
        let count = scripts.len();
        *self.0.write().await = scripts;
        count
    }
}

/// V1 protocol configuration.
///
/// Its presence in [`Service`] enables the V1 fallback path;
/// its contents carry optional blocklist screening.
#[derive(Clone, Default)]
pub struct V1 {
    blocked_addresses: Option<BlockedAddresses>,
}

impl V1 {
    pub fn new(blocked_addresses: Option<BlockedAddresses>) -> Self { Self { blocked_addresses } }
}

fn parse_address_lines(text: &str) -> std::collections::HashSet<bitcoin::ScriptBuf> {
    text.lines()
        .filter_map(|l| {
            let trimmed = l.trim();
            if trimmed.is_empty() {
                return None;
            }
            match trimmed.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>() {
                Ok(addr) => Some(addr.assume_checked().script_pubkey()),
                Err(e) => {
                    tracing::warn!("Skipping unparsable blocked address {trimmed:?}: {e}");
                    None
                }
            }
        })
        .collect()
}

#[derive(Clone)]
pub struct Service<D: Db> {
    db: D,
    ohttp: ohttp::Server,
    sentinel_tag: SentinelTag,
    v1: Option<V1>,
}

impl<D: Db, B> tower::Service<Request<B>> for Service<D>
where
    B: axum::body::HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = Response<Body>;
    type Error = anyhow::Error;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let this = self.clone();
        let req = req.map(|body| crate::limit_body(body, MAX_REQUEST_BODY_BYTES));
        Box::pin(async move { this.serve_request(req).await })
    }
}

impl<D: Db> Service<D> {
    pub fn new(db: D, ohttp: ohttp::Server, sentinel_tag: SentinelTag, v1: Option<V1>) -> Self {
        Self { db, ohttp, sentinel_tag, v1 }
    }

    async fn serve_request(&self, req: Request<LimitedBody>) -> Result<Response<Body>> {
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or_default().to_string();
        let (parts, body) = req.into_parts();
        let path_segments: Vec<&str> = path.split('/').collect();

        // Best-effort validation that the relay and gateway aren't on the same
        // payjoin-mailroom instance
        if let Some(header_value) = parts
            .headers
            .get(crate::ohttp_relay::sentinel::HEADER_NAME)
            .and_then(|v| v.to_str().ok())
        {
            if crate::ohttp_relay::sentinel::is_self_loop(&self.sentinel_tag, header_value) {
                warn!("Rejected OHTTP request from same-instance relay");
                return Ok(HandlerError::Forbidden(anyhow::anyhow!(
                    "Relay and gateway must be operated by different entities"
                ))
                .to_response());
            }
        }

        // HEAD is served as GET, and the body is dropped before sending.
        let method = match parts.method {
            Method::HEAD => Method::GET,
            method => method,
        };
        let mut response = match (method, path_segments.as_slice()) {
            (Method::POST, ["", ".well-known", "ohttp-gateway"]) =>
                self.handle_ohttp_gateway(body).await,
            (Method::GET, ["", ".well-known", "ohttp-gateway"]) =>
                self.handle_ohttp_gateway_get(&query).await,
            (Method::POST, ["", ""]) => self.handle_ohttp_gateway(body).await,
            (Method::GET, ["", "ohttp-keys"]) => self.get_ohttp_keys().await,
            (Method::POST, ["", id]) => self.handle_post_v1(id, query, body).await,
            (Method::GET, ["", "health"]) => self.health_check().await,
            (Method::GET, ["", ""]) => handle_directory_home_path().await,
            (Method::GET, ["", id]) if ShortId::from_str(id).is_ok() =>
                handle_mailbox_browser_get().await,
            (Method::GET, _) => handle_not_found_page().await,
            _ => Ok(not_found()),
        }
        .unwrap_or_else(|e| e.to_response());

        // Allow CORS for third-party access
        response.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        Ok(response)
    }

    /// Route POST /{id}: forward to V1 fallback when enabled, otherwise reject.
    async fn handle_post_v1(
        &self,
        id: &str,
        query: String,
        body: LimitedBody,
    ) -> Result<Response<Body>, HandlerError> {
        if self.v1.is_some() {
            self.post_fallback_v1(id, query, body).await
        } else {
            Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header(CONTENT_TYPE, "application/json")
                .body(full(V1_VERSION_UNSUPPORTED_RES_JSON))?)
        }
    }

    /// Handle an encapsulated OHTTP request and return an encapsulated response
    ///
    /// Errors before decapsulation are sent without protection, since there
    /// is no key to encapsulate them with. Every error after it is sent in
    /// the encapsulated response, as RFC 9458 section 5.2 requires, so the
    /// client can tell it came from the directory and not the relay.
    async fn handle_ohttp_gateway(
        &self,
        body: LimitedBody,
    ) -> Result<Response<Body>, HandlerError> {
        let ohttp_body = collect_body(body).await?;

        // A post-quantum key configuration is only ever used for the inner request of a nested
        // request, so that confidentiality never rests on ML-KEM alone.
        if request_kem(&ohttp_body) != Some(KEM_ID_SECP256K1) {
            return Err(HandlerError::OhttpKeyRejection(anyhow::anyhow!(
                "outer requests must use the secp256k1 key configuration"
            )));
        }

        // Decapsulate OHTTP request
        let (bhttp_req, res_ctx) = self
            .ohttp
            .decapsulate(&ohttp_body)
            .map_err(|e| HandlerError::OhttpKeyRejection(e.into()))?;

        let request = match decode_bhttp_request(bhttp_req) {
            Ok(request) if is_nested_request(&request) => {
                let (status, outer_response) = match self
                    .handle_nested_request(request.into_body())
                    .await
                {
                    Ok((inner_status, inner_res)) => {
                        let mut res = Response::new(full(inner_res));
                        res.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("message/ohttp-res"));
                        (inner_status, res)
                    }
                    Err(e) => {
                        let res = e.to_response();
                        (res.status(), res)
                    }
                };
                let bhttp_bytes =
                    encode_bhttp_response(outer_response, PQ_OUTER_BHTTP_RES_BYTES).await?;
                let ohttp_res = res_ctx
                    .encapsulate(&bhttp_bytes)
                    .map_err(|e| HandlerError::InternalServerError(e.into()))?;
                return sized_response(ohttp_res, PQ_ENCAPSULATED_RESPONSE_BYTES, status);
            }
            request => request,
        };

        let response = match request {
            Ok(request) if is_config_list_request(&request) => self.get_ohttp_config_list().await,
            Ok(request) => self.handle_decapsulated_request(request).await,
            Err(e) => Err(e),
        }
        .unwrap_or_else(|e| e.to_response());

        // Encapsulate OHTTP response
        let (status, bhttp_bytes) = encode_bhttp_response_or_error(response).await?;
        let ohttp_res = res_ctx
            .encapsulate(&bhttp_bytes)
            .map_err(|e| HandlerError::InternalServerError(e.into()))?;
        sized_response(ohttp_res, ENCAPSULATED_MESSAGE_BYTES, status)
    }

    /// Handle the inner request of a nested request and return the mailbox handler's status and
    /// the encapsulated response.
    ///
    /// Nesting is one level deep: the inner request must use a post-quantum key configuration
    /// and target a mailbox. An inner request the gateway can't open with the key configuration
    /// it names is refused on the outer response with the RFC 9458 key rejection, since there is
    /// no inner response to put the refusal in. Once the inner request is decapsulated, every
    /// refusal goes in the inner response, as RFC 9458 section 5.2 requires for a request the
    /// gateway has opened: one that isn't a mailbox request, and the mailbox's errors, including
    /// a response too large to encode, as for a request that is not nested. Either way the outer
    /// response is the same size.
    async fn handle_nested_request(
        &self,
        body: Body,
    ) -> Result<(StatusCode, Vec<u8>), HandlerError> {
        let inner = body
            .collect()
            .await
            .map_err(|e| HandlerError::BadRequest(anyhow::anyhow!(e)))?
            .to_bytes();
        // As for the outer request, a request the gateway can't open with the key configuration
        // it names is a key rejection, which RFC 9458 uses to mark a key configuration as
        // outdated or incorrect.
        if request_kem(&inner) != Some(KEM_ID_ML_KEM_768) {
            return Err(HandlerError::OhttpKeyRejection(anyhow::anyhow!(
                "inner requests must use the ML-KEM-768 key configuration"
            )));
        }
        let (bhttp_req, res_ctx) = self
            .ohttp
            .decapsulate(&inner)
            .map_err(|e| HandlerError::OhttpKeyRejection(e.into()))?;
        let response = match decode_inner_request(bhttp_req) {
            Ok(request) => self.handle_decapsulated_request(request).await,
            Err(e) => Err(e),
        }
        .unwrap_or_else(|e| e.to_response());
        let (status, bhttp_bytes) = encode_bhttp_response_or_error(response).await?;
        let inner_res = res_ctx
            .encapsulate(&bhttp_bytes)
            .map_err(|e| HandlerError::InternalServerError(e.into()))?;
        if inner_res.len() != ENCAPSULATED_MESSAGE_BYTES {
            return Err(HandlerError::InternalServerError(anyhow::anyhow!(
                "inner response of {} bytes, expected {ENCAPSULATED_MESSAGE_BYTES}",
                inner_res.len()
            )));
        }
        Ok((status, inner_res))
    }

    async fn handle_decapsulated_request(
        &self,
        req: Request<Body>,
    ) -> Result<Response<Body>, HandlerError> {
        let path = req.uri().path().to_string();
        let (parts, body) = req.into_parts();
        let path_segments: Vec<&str> = path.split('/').collect();
        match (parts.method, path_segments.as_slice()) {
            (Method::POST, &["", id]) => self.post_mailbox(id, body).await,
            (Method::GET, &["", id]) => self.get_mailbox(id).await,
            (Method::PUT, &["", id]) if self.v1.is_some() => self.put_payjoin_v1(id, body).await,
            _ => Ok(not_found()),
        }
    }

    async fn post_mailbox(&self, id: &str, body: Body) -> Result<Response<Body>, HandlerError> {
        let none_response = Response::builder().status(StatusCode::OK).body(empty())?;
        let id = ShortId::from_str(id)?;
        let req = collect_body(body).await?;
        if req.len() > MAX_MAILBOX_PAYLOAD_BYTES {
            return Err(HandlerError::PayloadTooLarge);
        }
        match self.db.post_v2_payload(&id, req.into()).await {
            Ok(_) => Ok(none_response),
            Err(e) => Err(handle_db_error(e)),
        }
    }

    async fn get_mailbox(&self, id: &str) -> Result<Response<Body>, HandlerError> {
        let id = ShortId::from_str(id)?;
        let timeout_response = Response::builder().status(StatusCode::ACCEPTED).body(empty())?;
        handle_peek(self.db.wait_for_v2_payload(&id).await, timeout_response)
    }

    /// Screen a V1 PSBT body against the address blocklist.
    ///
    /// Returns `Ok(())` if screening passes or is not configured.
    async fn check_v1_blocklist(&self, body_str: &str) -> Result<(), HandlerError> {
        if let Some(blocked) = self.v1.as_ref().and_then(|v| v.blocked_addresses.as_ref()) {
            let scripts = blocked.0.read().await;
            if !scripts.is_empty() {
                match screen_v1_addresses(body_str, &scripts) {
                    ScreenResult::Blocked => {
                        return Err(HandlerError::V1PsbtRejected(anyhow::anyhow!(
                            "blocked address in V1 PSBT"
                        )));
                    }
                    ScreenResult::Clean => {}
                    ScreenResult::ParseError(e) => warn!("Could not parse V1 PSBT: {e}"),
                }
            }
        }
        Ok(())
    }

    async fn put_payjoin_v1(&self, id: &str, body: Body) -> Result<Response<Body>, HandlerError> {
        let ok_response = Response::builder().status(StatusCode::OK).body(empty())?;
        let id = ShortId::from_str(id)?;
        let req = collect_body(body).await?;

        let body_str = std::str::from_utf8(&req).map_err(|e| HandlerError::BadRequest(e.into()))?;
        self.check_v1_blocklist(body_str).await?;

        match self.db.post_v1_response(&id, req.into()).await {
            Ok(_) => Ok(ok_response),
            Err(e) => Err(handle_db_error(e)),
        }
    }

    async fn post_fallback_v1(
        &self,
        id: &str,
        query: String,
        body: LimitedBody,
    ) -> Result<Response<Body>, HandlerError> {
        let none_response = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(full(V1_UNAVAILABLE_RES_JSON))?;
        let bad_request_body_res =
            Response::builder().status(StatusCode::BAD_REQUEST).body(full(V1_REJECT_RES_JSON))?;

        // A BIP78 v1 sender expects the JSON reject body, not a 413, so a body
        // over the limit is answered like any other unreadable body.
        let body_bytes = match body.collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => return Ok(bad_request_body_res),
        };
        let body_str = match String::from_utf8(body_bytes.to_vec()) {
            Ok(body_str) => body_str,
            Err(_) => return Ok(bad_request_body_res),
        };
        self.check_v1_blocklist(&body_str).await?;

        let v2_compat_body = format!("{body_str}\n{query}");
        // The receiver fetches this through the gateway like any mailbox
        // payload, so it has to fit in a gateway response.
        if v2_compat_body.len() > MAX_MAILBOX_PAYLOAD_BYTES {
            return Err(HandlerError::V1PsbtRejected(anyhow::anyhow!(
                "V1 request of {} bytes exceeds the {MAX_MAILBOX_PAYLOAD_BYTES} byte mailbox limit",
                v2_compat_body.len()
            )));
        }
        let id = ShortId::from_str(id)?;
        handle_peek(
            self.db.post_v1_request_and_wait_for_response(&id, v2_compat_body.into()).await,
            none_response,
        )
    }

    async fn handle_ohttp_gateway_get(&self, query: &str) -> Result<Response<Body>, HandlerError> {
        match query {
            "allowed_purposes" => Ok(self.get_ohttp_allowed_purposes().await),
            "config_list" => self.get_ohttp_config_list().await,
            _ => self.get_ohttp_keys().await,
        }
    }

    /// The RFC 9458 §3.2 list of the key configurations clients may use, served under its own
    /// query because deployed clients expect the bare path to return one configuration.
    async fn get_ohttp_config_list(&self) -> Result<Response<Body>, HandlerError> {
        let list = ohttp::KeyConfig::encode_list(self.ohttp.configs())
            .map_err(|e| HandlerError::InternalServerError(e.into()))?;
        let mut res = Response::new(full(list));
        res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/ohttp-keys"));
        Ok(res)
    }

    async fn get_ohttp_keys(&self) -> Result<Response<Body>, HandlerError> {
        let ohttp_keys = self
            .ohttp
            .configs()
            .first()
            .ok_or_else(|| HandlerError::InternalServerError(anyhow::anyhow!("No OHTTP key")))?
            .encode()
            .map_err(|e| HandlerError::InternalServerError(e.into()))?;
        let mut res = Response::new(full(ohttp_keys));
        res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/ohttp-keys"));
        Ok(res)
    }

    async fn get_ohttp_allowed_purposes(&self) -> Response<Body> {
        // Encode the magic string in the same format as a TLS ALPN protocol list (a
        // U16BE length encoded list of U8 length encoded strings).
        //
        // The string is just "BIP77" followed by a UUID, that signals to relays
        // that this OHTTP gateway will accept any requests associated with this
        // purpose.
        let mut res = Response::new(full(Bytes::from_static(
            b"\x00\x01\x2aBIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e",
        )));
        res.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/x-ohttp-allowed-purposes"));
        res
    }

    async fn health_check(&self) -> Result<Response<Body>, HandlerError> {
        let versions = if self.v1.is_some() { "[1,2]" } else { "[2]" };
        let body = format!(r#"{{"versions":{versions}}}"#);
        let mut res = Response::new(full(body));
        res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(res)
    }
}

fn handle_peek<E: SendableError>(
    result: Result<Arc<Vec<u8>>, DbError<E>>,
    timeout_response: Response<Body>,
) -> Result<Response<Body>, HandlerError> {
    match result {
        Ok(payload) => Ok(Response::new(full((*payload).clone()))), // TODO Bytes instead of Arc<Vec<u8>>
        Err(DbError::Timeout(_) | DbError::AlreadyRead) => Ok(timeout_response),
        Err(e) => Err(handle_db_error(e)),
    }
}

/// Map a storage error to the response status the client sees.
///
/// Operational failures are the server's fault and must not be reported as
/// a bad request. Reads turn `Timeout` and `AlreadyRead` into a timeout
/// response before calling this, so here they are unexpected.
fn handle_db_error<E: SendableError>(e: DbError<E>) -> HandlerError {
    match e {
        DbError::Operational(err) =>
            HandlerError::InternalServerError(anyhow::anyhow!("Storage error: {err}")),
        DbError::OverCapacity =>
            HandlerError::ServiceUnavailable(anyhow::Error::msg("mailbox storage at capacity")),
        DbError::V1SenderUnavailable =>
            HandlerError::SenderGone(anyhow::Error::msg("Sender is unavailable try a new request")),
        DbError::Timeout(_) | DbError::AlreadyRead =>
            HandlerError::InternalServerError(anyhow::anyhow!("Unexpected storage error: {e}")),
    }
}

/// Encode a handler's response as the bhttp message the gateway
/// encapsulates, padded to exactly [`BHTTP_REQ_BYTES`].
///
/// A response that does not fit is an error rather than being cut off:
/// truncated bhttp decrypts fine but cannot be parsed by the client.
async fn encode_bhttp_response(
    response: Response<Body>,
    padded_len: usize,
) -> Result<Vec<u8>, HandlerError> {
    let (parts, body) = response.into_parts();
    let mut bhttp_res = bhttp::Message::response(
        bhttp::StatusCode::try_from(parts.status.as_u16())
            .map_err(|e| HandlerError::InternalServerError(e.into()))?,
    );
    for (name, value) in parts.headers.iter() {
        bhttp_res.put_header(name.as_str(), value.to_str().unwrap_or_default());
    }
    let full_body =
        body.collect().await.map_err(|e| HandlerError::InternalServerError(e.into()))?.to_bytes();
    bhttp_res.write_content(&full_body);
    let mut bhttp_bytes = Vec::new();
    bhttp_res
        .write_bhttp(bhttp::Mode::KnownLength, &mut bhttp_bytes)
        .map_err(|e| HandlerError::InternalServerError(e.into()))?;
    if bhttp_bytes.len() > padded_len {
        return Err(HandlerError::InternalServerError(anyhow::anyhow!(
            "bhttp response of {} bytes does not fit in {padded_len}",
            bhttp_bytes.len()
        )));
    }
    bhttp_bytes.resize(padded_len, 0);
    Ok(bhttp_bytes)
}

/// Encode `response` for an encapsulated mailbox response, padded to `BHTTP_REQ_BYTES`, and
/// return its status. A response too large to encode is replaced by the error, which always fits.
async fn encode_bhttp_response_or_error(
    response: Response<Body>,
) -> Result<(StatusCode, Vec<u8>), HandlerError> {
    let status = response.status();
    match encode_bhttp_response(response, BHTTP_REQ_BYTES).await {
        Ok(bytes) => Ok((status, bytes)),
        Err(e) => {
            let response = e.to_response();
            Ok((response.status(), encode_bhttp_response(response, BHTTP_REQ_BYTES).await?))
        }
    }
}

/// Clients only accept responses of the exact size for the request they sent.
///
/// `inner_status` is the status of the directory's response in `ohttp_res`,
/// the mailbox handler's for a nested request, kept on the response as
/// [`InnerStatus`].
fn sized_response(
    ohttp_res: Vec<u8>,
    expected_len: usize,
    inner_status: StatusCode,
) -> Result<Response<Body>, HandlerError> {
    if ohttp_res.len() != expected_len {
        return Err(HandlerError::InternalServerError(anyhow::anyhow!(
            "OHTTP response of {} bytes, expected {expected_len}",
            ohttp_res.len()
        )));
    }
    let mut response = Response::new(full(ohttp_res));
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("message/ohttp-res"));
    response.extensions_mut().insert(InnerStatus(inner_status));
    Ok(response)
}

/// The KEM ID in an RFC 9458 request header: key ID (1), KEM ID (2), KDF ID (2), AEAD ID (2).
fn request_kem(request: &[u8]) -> Option<u16> {
    request.get(1..3).map(|kem| u16::from_be_bytes([kem[0], kem[1]]))
}

fn decode_bhttp_request(bhttp_req: Vec<u8>) -> Result<Request<Body>, HandlerError> {
    let mut cursor = std::io::Cursor::new(bhttp_req);
    let req =
        bhttp::Message::read_bhttp(&mut cursor).map_err(|e| HandlerError::BadRequest(e.into()))?;
    let uri = Uri::builder()
        .scheme(req.control().scheme().unwrap_or_default())
        .authority(req.control().authority().unwrap_or_default())
        .path_and_query(req.control().path().unwrap_or_default())
        .build()
        .map_err(|e| HandlerError::BadRequest(e.into()))?;
    let body = req.content().to_vec();
    let mut http_req =
        Request::builder().uri(uri).method(req.control().method().unwrap_or_default());
    for header in req.header().fields() {
        http_req = http_req.header(header.name(), header.value())
    }
    // Every part the `http` crate checks comes from the client's bhttp, so a value it refuses,
    // such as an invalid header name, is a malformed request, not a fault in the directory.
    http_req.body(full(body)).map_err(|e| HandlerError::BadRequest(e.into()))
}

/// Decode the decapsulated inner request of a nested request, which must be a mailbox request.
fn decode_inner_request(bhttp_req: Vec<u8>) -> Result<Request<Body>, HandlerError> {
    let request = decode_bhttp_request(bhttp_req)?;
    if !is_mailbox_request(&request) {
        // The path can hold a mailbox ID, which the inner request keeps from the outer layer.
        return Err(HandlerError::BadRequest(anyhow::anyhow!(
            "inner {} request is not a mailbox request",
            request.method()
        )));
    }
    Ok(request)
}

/// A request to the gateway itself carrying another encapsulated request.
fn is_nested_request(req: &Request<Body>) -> bool {
    req.method() == Method::POST
        && req.uri().path() == OHTTP_GATEWAY_PATH
        // Media types are case insensitive (RFC 9110, section 8.3.1).
        && req
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"message/ohttp-req"))
}

fn is_config_list_request(req: &Request<Body>) -> bool {
    req.method() == Method::GET
        && req.uri().path() == OHTTP_GATEWAY_PATH
        && req.uri().query() == Some("config_list")
}

fn is_mailbox_request(req: &Request<Body>) -> bool {
    let path_segments: Vec<&str> = req.uri().path().split('/').collect();
    matches!(*req.method(), Method::GET | Method::POST | Method::PUT)
        && matches!(path_segments.as_slice(), ["", id] if !id.is_empty() && !id.starts_with('.'))
}

/// The landing page's "What is this?" card, served on `/`.
const ABOUT_CARD: &str = include_str!("../static/about.html");
/// Shown to a browser that opens the `pj` URL of a Payjoin URI.
const MAILBOX_CARD: &str = include_str!("../static/mailbox.html");
const NOT_FOUND_CARD: &str = include_str!("../static/not-found.html");

/// Fill the landing page frame with `card`.
fn landing_page_html(card: &str) -> String {
    const TEMPLATE: &str = include_str!("../static/index.html");
    const VERSION: &str = env!("CARGO_PKG_VERSION");
    let version_string = match option_env!("GIT_COMMIT") {
        Some(commit) => format!("payjoin-mailroom-v{VERSION} @ {commit}"),
        None => format!("payjoin-mailroom-v{VERSION}"),
    };
    TEMPLATE.replace("{{VERSION_STRING}}", &version_string).replace("{{CARD}}", card)
}

async fn handle_directory_home_path() -> Result<Response<Body>, HandlerError> {
    let html = landing_page_html(ABOUT_CARD);
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html")
        .body(full(html))?)
}

/// A browser GET on a mailbox. Senders and receivers only reach a mailbox
/// with POST or through OHTTP, so a GET here is someone who opened the `pj`
/// URL. Answer 405 with a page that explains what they opened.
async fn handle_mailbox_browser_get() -> Result<Response<Body>, HandlerError> {
    Ok(Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(ALLOW, "POST")
        .header(CONTENT_TYPE, "text/html")
        .body(full(landing_page_html(MAILBOX_CARD)))?)
}

async fn handle_not_found_page() -> Result<Response<Body>, HandlerError> {
    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(CONTENT_TYPE, "text/html")
        .body(full(landing_page_html(NOT_FOUND_CARD)))?)
}

#[derive(Debug)]
enum HandlerError {
    PayloadTooLarge,
    InternalServerError(anyhow::Error),
    ServiceUnavailable(anyhow::Error),
    SenderGone(anyhow::Error),
    OhttpKeyRejection(anyhow::Error),
    BadRequest(anyhow::Error),
    /// V1 PSBT rejected — returns the BIP78 `original-psbt-rejected` error.
    V1PsbtRejected(anyhow::Error),
    Forbidden(anyhow::Error),
}

impl HandlerError {
    fn to_response(&self) -> Response<Body> {
        let mut res = Response::new(empty());
        match self {
            HandlerError::PayloadTooLarge => *res.status_mut() = StatusCode::PAYLOAD_TOO_LARGE,
            HandlerError::InternalServerError(e) => {
                error!("Internal server error: {}", e);
                *res.status_mut() = StatusCode::INTERNAL_SERVER_ERROR
            }
            HandlerError::ServiceUnavailable(e) => {
                error!("Service temporarily unavailable: {}", e);
                *res.status_mut() = StatusCode::SERVICE_UNAVAILABLE
            }
            HandlerError::SenderGone(e) => {
                warn!("Sender gone: {}", e);
                *res.status_mut() = StatusCode::GONE
            }
            HandlerError::OhttpKeyRejection(e) => {
                const OHTTP_KEY_REJECTION_RES_JSON: &str = r#"{"type":"https://iana.org/assignments/http-problem-types#ohttp-key", "title": "key identifier unknown"}"#;
                warn!("Bad request: Key configuration rejected: {}", e);
                *res.status_mut() = StatusCode::BAD_REQUEST;
                res.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
                *res.body_mut() = full(OHTTP_KEY_REJECTION_RES_JSON);
            }
            HandlerError::BadRequest(e) => {
                warn!("Bad request: {}", e);
                *res.status_mut() = StatusCode::BAD_REQUEST
            }
            HandlerError::V1PsbtRejected(e) => {
                warn!("PSBT rejected: {}", e);
                *res.status_mut() = StatusCode::BAD_REQUEST;
                *res.body_mut() = full(V1_REJECT_RES_JSON);
            }
            HandlerError::Forbidden(e) => {
                warn!("Forbidden: {}", e);
                *res.status_mut() = StatusCode::FORBIDDEN
            }
        }
        res
    }
}

impl From<axum::http::Error> for HandlerError {
    fn from(e: axum::http::Error) -> Self { HandlerError::InternalServerError(e.into()) }
}

impl From<ShortIdError> for HandlerError {
    fn from(_: ShortIdError) -> Self {
        HandlerError::BadRequest(anyhow::anyhow!("mailbox ID must be 13 bech32 characters"))
    }
}

fn not_found() -> Response<Body> {
    let mut res = Response::default();
    *res.status_mut() = StatusCode::NOT_FOUND;
    res
}

fn empty() -> Body { Body::empty() }

fn full<T: Into<Bytes>>(chunk: T) -> Body { Body::from(chunk.into()) }

enum ScreenResult {
    Blocked,
    Clean,
    ParseError(String),
}

fn screen_v1_addresses(
    body: &str,
    blocked: &std::collections::HashSet<bitcoin::ScriptBuf>,
) -> ScreenResult {
    use bitcoin::base64::prelude::{Engine, BASE64_STANDARD};
    use bitcoin::psbt::Psbt;

    let psbt_bytes = match BASE64_STANDARD.decode(body) {
        Ok(b) => b,
        Err(e) => return ScreenResult::ParseError(format!("base64 decode: {e}")),
    };
    let psbt = match Psbt::deserialize(&psbt_bytes) {
        Ok(p) => p,
        Err(e) => return ScreenResult::ParseError(format!("PSBT deserialize: {e}")),
    };

    // Check output scripts
    for txout in &psbt.unsigned_tx.output {
        if blocked.contains(&txout.script_pubkey) {
            return ScreenResult::Blocked;
        }
    }

    // Check input scripts from witness_utxo and non_witness_utxo
    for (i, input) in psbt.inputs.iter().enumerate() {
        if let Some(ref utxo) = input.witness_utxo {
            if blocked.contains(&utxo.script_pubkey) {
                return ScreenResult::Blocked;
            }
        }
        if let Some(ref tx) = input.non_witness_utxo {
            if let Some(prev_out) = psbt.unsigned_tx.input.get(i) {
                if let Some(txout) = tx.output.get(prev_out.previous_output.vout as usize) {
                    if blocked.contains(&txout.script_pubkey) {
                        return ScreenResult::Blocked;
                    }
                }
            }
        }
    }
    ScreenResult::Clean
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use http_body_util::BodyExt;
    use payjoin::directory::ShortId;

    use super::*;
    use crate::db::FilesDb;
    use crate::ohttp_relay::SentinelTag;

    async fn test_service(v1: Option<V1>) -> Service<FilesDb> {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = FilesDb::init(
            Duration::from_millis(100),
            dir.keep(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await
        .expect("db init");
        let ohttp: ohttp::Server =
            crate::key_config::gen_ohttp_server_config().expect("ohttp config").into();
        Service::new(db, ohttp, SentinelTag::new([0u8; 32]), v1)
    }

    /// A valid ShortId encoded as bech32 for use in URL paths.
    fn valid_short_id_path() -> String {
        let id = ShortId([0u8; 8]);
        id.to_string()
    }

    async fn collect_body(res: Response<Body>) -> (StatusCode, String) {
        let (parts, body) = res.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        (parts.status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    // V1 routing

    #[tokio::test]
    async fn post_v1_when_disabled_returns_version_unsupported() {
        let mut svc = test_service(None).await;
        let id = valid_short_id_path();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost/{id}"))
            .body(Body::from("base64-psbt"))
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        let (status, body) = collect_body(res).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, V1_VERSION_UNSUPPORTED_RES_JSON);
    }

    #[tokio::test]
    async fn post_v1_with_invalid_body_returns_reject() {
        let mut svc = test_service(Some(V1::new(None))).await;
        let id = valid_short_id_path();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost/{id}"))
            .body(Body::from(vec![0xFF, 0xFE]))
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        let (status, body) = collect_body(res).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, V1_REJECT_RES_JSON);
    }

    #[tokio::test]
    async fn post_v1_too_large_to_relay_returns_reject() {
        let mut svc = test_service(Some(V1::new(None))).await;
        let id = valid_short_id_path();
        // With the "\n" separator this no longer fits in a mailbox.
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost/{id}"))
            .body(Body::from("a".repeat(MAX_MAILBOX_PAYLOAD_BYTES)))
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        let (status, body) = collect_body(res).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, V1_REJECT_RES_JSON);
    }

    // Post-quantum OHTTP

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        use hex::FromHex;
        Vec::<u8>::from_hex(v.as_str().expect("hex string")).expect("valid hex")
    }

    async fn call_gateway(svc: &mut Service<FilesDb>, request: Vec<u8>) -> (StatusCode, Vec<u8>) {
        call_gateway_at(svc, OHTTP_GATEWAY_PATH, request).await
    }

    /// Send an OHTTP request to the gateway's HTTP endpoint at `path`.
    async fn call_gateway_at(
        svc: &mut Service<FilesDb>,
        path: &str,
        request: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost{path}"))
            .body(Body::from(request))
            .unwrap();
        let res = tower::Service::call(svc, req).await.unwrap();
        let (parts, body) = res.into_parts();
        (parts.status, body.collect().await.unwrap().to_bytes().to_vec())
    }

    /// The gateway answers every nested exchange in BIP 77's post-quantum test vectors as the
    /// vectors say: same status, same inner response once opened, and a same-size outer
    /// `400` for every inner request it must refuse.
    #[tokio::test]
    async fn gateway_answers_pq_vectors() {
        use payjoin_test_utils::rfc9458;
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../payjoin/tests/vectors/bip77-pq-vectors.json"))
                .unwrap();
        let suite = vec![ohttp::SymmetricSuite::new(
            ohttp::hpke::Kdf::HkdfSha256,
            ohttp::hpke::Aead::ChaCha20Poly1305,
        )];
        let classic_ikm = unhex(&vectors["inputs"]["directory_classic_ikm"]);
        let pq_ikm = unhex(&vectors["inputs"]["directory_pq_ikm"]);
        let pq_key_id = vectors["inputs"]["directory_pq_key_id"].as_u64().unwrap() as u8;
        let server = ohttp::Server::new_with_configs(vec![
            ohttp::KeyConfig::derive(1, ohttp::hpke::Kem::K256Sha256, suite.clone(), &classic_ikm)
                .unwrap(),
            ohttp::KeyConfig::derive(pq_key_id, ohttp::hpke::Kem::MlKem768, suite, &pq_ikm)
                .unwrap(),
        ])
        .unwrap();
        let mut svc = test_service(None).await;
        svc.ohttp = server;
        let (_, classic_pk) = rfc9458::secp256k1_keypair(&classic_ikm);

        for case in vectors["ohttp"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            if case.get("outer_request").is_none() {
                let (status, _) = call_gateway(&mut svc, unhex(&case["request"])).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
                continue;
            }
            let (status, response) = call_gateway(&mut svc, unhex(&case["outer_request"])).await;
            assert_eq!(status, StatusCode::OK, "{name}");
            assert_eq!(response.len(), PQ_ENCAPSULATED_RESPONSE_BYTES, "{name}");

            let (_, outer_secret) = rfc9458::encapsulate_request(
                1,
                rfc9458::KEM_SECP256K1,
                &classic_pk,
                &unhex(&case["outer_ikm_e"]),
                &unhex(&case["outer_bhttp_request"]),
            );
            let outer = rfc9458::open_response(&outer_secret, &response).expect(name);
            let expected_outer = unhex(&case["outer_bhttp_response"]);
            assert_eq!(outer.len(), expected_outer.len(), "{name}");
            let outer_msg = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(&outer)).unwrap();
            let status = outer_msg.control().status().unwrap().code();
            assert_eq!(status as u64, case["outer_status"].as_u64().unwrap(), "{name}");
            if status != 200 {
                assert_eq!(outer, expected_outer, "{name}");
                continue;
            }
            let inner_key_id = case["inner_key_id"].as_u64().unwrap() as u8;
            let pq_pk = rfc9458::ml_kem_768_public_key(&pq_ikm);
            let (_, inner_secret) = rfc9458::encapsulate_request(
                inner_key_id,
                rfc9458::KEM_ML_KEM_768,
                &pq_pk,
                &unhex(&case["inner_ikm_e"]),
                &unhex(&case["inner_bhttp_request"]),
            );
            let inner = rfc9458::open_response(&inner_secret, outer_msg.content()).expect(name);
            assert_eq!(inner, unhex(&case["inner_bhttp_response"]), "{name}");
        }
    }

    /// Encode a request as known-length bhttp.
    fn bhttp_request(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        content: &[u8],
    ) -> Vec<u8> {
        let mut message = bhttp::Message::request(
            method.as_bytes().to_vec(),
            b"https".to_vec(),
            b"localhost".to_vec(),
            path.as_bytes().to_vec(),
        );
        for (name, value) in headers {
            message.put_header(*name, *value);
        }
        message.write_content(content);
        let mut bhttp = Vec::new();
        message.write_bhttp(bhttp::Mode::KnownLength, &mut bhttp).unwrap();
        bhttp
    }

    /// A bhttp GET of an empty mailbox.
    fn mailbox_get() -> Vec<u8> {
        bhttp_request("GET", &format!("/{}", valid_short_id_path()), &[], b"")
    }

    /// `inner_req` nested inside an outer request to the secp256k1 key. Returns the request and
    /// the outer response secret.
    fn nested_request(
        classic_pk: &[u8],
        inner_req: &[u8],
    ) -> (Vec<u8>, payjoin_test_utils::rfc9458::ResponseSecret) {
        use payjoin_test_utils::rfc9458;
        let outer_bhttp = bhttp_request(
            "POST",
            OHTTP_GATEWAY_PATH,
            &[("content-type", "message/ohttp-req")],
            inner_req,
        );
        rfc9458::encapsulate_request(1, rfc9458::KEM_SECP256K1, classic_pk, &[2; 32], &outer_bhttp)
    }

    /// A nested GET of an empty mailbox: an inner request to the ML-KEM-768 key `pq_key_id`
    /// inside an outer request to the secp256k1 key. Returns the request and the outer
    /// response secret.
    fn nested_mailbox_get(
        classic_pk: &[u8],
        pq_key_id: u8,
        pq_pk: &[u8],
    ) -> (Vec<u8>, payjoin_test_utils::rfc9458::ResponseSecret) {
        use payjoin_test_utils::rfc9458;
        let (inner_req, _) = rfc9458::encapsulate_request(
            pq_key_id,
            rfc9458::KEM_ML_KEM_768,
            pq_pk,
            &[1; 32],
            &mailbox_get(),
        );
        nested_request(classic_pk, &inner_req)
    }

    fn nested_outer_status(
        secret: &payjoin_test_utils::rfc9458::ResponseSecret,
        response: &[u8],
    ) -> u16 {
        let outer = payjoin_test_utils::rfc9458::open_response(secret, response).unwrap();
        bhttp::Message::read_bhttp(&mut std::io::Cursor::new(outer))
            .unwrap()
            .control()
            .status()
            .unwrap()
            .code()
    }

    /// Generate and persist a gateway's keys in `dir`. Returns the secp256k1 and ML-KEM-768
    /// public keys.
    fn persisted_keys(dir: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
        use payjoin_test_utils::rfc9458;
        crate::key_config::persist_new_key_config(
            crate::key_config::gen_ohttp_server_config().unwrap(),
            dir,
        )
        .unwrap();
        let classic_ikm = std::fs::read(dir.join("1.ikm")).unwrap();
        let pq_ikm = std::fs::read(dir.join("2.ikm")).unwrap();
        (rfc9458::secp256k1_keypair(&classic_ikm).1, rfc9458::ml_kem_768_public_key(&pq_ikm))
    }

    /// A gateway with the keys of a fresh key directory lists its ML-KEM-768 configuration after
    /// the secp256k1 one and answers a request nested inside to it.
    #[tokio::test]
    async fn gateway_lists_and_serves_its_pq_key() {
        let keys = tempfile::tempdir().unwrap();
        let (classic_pk, pq_pk) = persisted_keys(keys.path());
        let mut svc = test_service(None).await;
        svc.ohttp = crate::key_config::load_or_create_server_config(keys.path()).unwrap().into();

        let (status, list) =
            through_gateway(&mut svc, "GET", "/.well-known/ohttp-gateway?config_list", &[]).await;
        assert_eq!(status, StatusCode::OK);
        let listed = ohttp::KeyConfig::decode_list(&list).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(&listed[1].encode().unwrap()[3..3 + pq_pk.len()], &pq_pk[..]);

        let (request, secret) = nested_mailbox_get(&classic_pk, 2, &pq_pk);
        let (status, response) = call_gateway(&mut svc, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(nested_outer_status(&secret, &response), 200);
    }

    /// The bare key path and `/ohttp-keys` serve the secp256k1 configuration alone, which
    /// deployed clients parse, never the ML-KEM-768 one or the list. `?config_list` serves both.
    #[tokio::test]
    async fn bare_key_paths_serve_only_the_secp256k1_config() {
        use ohttp::hpke::{Aead, Kdf, Kem};
        let keys = tempfile::tempdir().unwrap();
        persisted_keys(keys.path());
        let mut svc = test_service(None).await;
        svc.ohttp = crate::key_config::load_or_create_server_config(keys.path()).unwrap().into();
        let classic = ohttp::KeyConfig::derive(
            1,
            Kem::K256Sha256,
            vec![ohttp::SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)],
            &std::fs::read(keys.path().join("1.ikm")).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap();
        assert_eq!(classic[..3], [1, 0x00, 0x16]);

        let mut get = async |path: &str| {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("http://localhost{path}"))
                .body(Body::empty())
                .unwrap();
            let res = tower::Service::call(&mut svc, req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            res.into_body().collect().await.unwrap().to_bytes().to_vec()
        };
        for path in ["/.well-known/ohttp-gateway", "/ohttp-keys"] {
            assert_eq!(get(path).await, classic, "{path}");
        }
        let list =
            ohttp::KeyConfig::decode_list(&get("/.well-known/ohttp-gateway?config_list").await)
                .unwrap();
        let listed: Vec<_> = list.iter().map(|config| config.encode().unwrap()).collect();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0], classic);
        assert_eq!(listed[1][..3], [2, 0x00, 0x41]);
    }

    /// A nested response records the mailbox handler's status, not the outer `200` that carries
    /// it, and a refused inner request records the outer status it is refused with.
    #[tokio::test]
    async fn nested_response_records_the_mailbox_status() {
        let keys = tempfile::tempdir().unwrap();
        let (classic_pk, pq_pk) = persisted_keys(keys.path());
        let mut svc = test_service(None).await;
        svc.ohttp = crate::key_config::load_or_create_server_config(keys.path()).unwrap().into();

        for (pq_key_id, outer_status, inner_status) in
            [(2, 200, StatusCode::ACCEPTED), (3, 400, StatusCode::BAD_REQUEST)]
        {
            let (request, secret) = nested_mailbox_get(&classic_pk, pq_key_id, &pq_pk);
            let req = Request::builder()
                .method(Method::POST)
                .uri("http://localhost/.well-known/ohttp-gateway")
                .body(Body::from(request))
                .unwrap();
            let res = tower::Service::call(&mut svc, req).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(res.inner_status(), Some(inner_status));
            let response = res.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(nested_outer_status(&secret, &response), outer_status);
        }
    }

    /// A request to the ML-KEM-768 key without the secp256k1 layer is refused before it is
    /// decapsulated, so no request rests on ML-KEM alone.
    #[tokio::test]
    async fn gateway_refuses_a_pq_request_that_is_not_nested() {
        use payjoin_test_utils::rfc9458;
        let keys = tempfile::tempdir().unwrap();
        let (_, pq_pk) = persisted_keys(keys.path());
        let mut svc = test_service(None).await;
        svc.ohttp = crate::key_config::load_or_create_server_config(keys.path()).unwrap().into();

        let (request, _) = rfc9458::encapsulate_request(
            2,
            rfc9458::KEM_ML_KEM_768,
            &pq_pk,
            &[1; 32],
            &mailbox_get(),
        );
        let (status, body) = call_gateway(&mut svc, request).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8(body).unwrap().contains("ohttp-key"));
    }

    /// The gateway checks only the KEM a request's header names, so the `ohttp` crate must refuse
    /// a request whose key ID belongs to a configuration with another KEM. Otherwise an outer
    /// request naming the secp256k1 KEM but sealed to the ML-KEM-768 key would rest on ML-KEM
    /// alone, and an inner request could do the reverse.
    #[tokio::test]
    async fn gateway_refuses_a_header_kem_that_does_not_match_the_key_id() {
        use payjoin_test_utils::rfc9458;
        let (mut svc, classic_pk, pq_pk) = keyed_service().await;

        let (request, _) = rfc9458::encapsulate_request_with_header_kem(
            2,
            rfc9458::KEM_SECP256K1,
            rfc9458::KEM_ML_KEM_768,
            &pq_pk,
            &[1; 32],
            &mailbox_get(),
        );
        let (status, body) = call_gateway(&mut svc, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8(body).unwrap().contains("ohttp-key"));

        let (inner_req, _) = rfc9458::encapsulate_request_with_header_kem(
            1,
            rfc9458::KEM_ML_KEM_768,
            rfc9458::KEM_SECP256K1,
            &classic_pk,
            &[1; 32],
            &mailbox_get(),
        );
        let (request, secret) = nested_request(&classic_pk, &inner_req);
        let (status, response) = call_gateway(&mut svc, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer(&secret, &response), Answer::Nested(400));
        let outer = open_bhttp_response(&secret, &response);
        assert_eq!(outer.header().get(b"content-type"), Some(&b"application/problem+json"[..]));
        assert!(String::from_utf8(outer.content().to_vec()).unwrap().contains("ohttp-key"));
    }

    /// The inner request of a nested request must use the ML-KEM-768 key. One sealed to the
    /// secp256k1 key is refused.
    #[tokio::test]
    async fn nested_request_refuses_an_inner_request_to_the_secp256k1_key() {
        use payjoin_test_utils::rfc9458;
        let keys = tempfile::tempdir().unwrap();
        let (classic_pk, _) = persisted_keys(keys.path());
        let mut svc = test_service(None).await;
        svc.ohttp = crate::key_config::load_or_create_server_config(keys.path()).unwrap().into();

        let (inner_req, _) = rfc9458::encapsulate_request(
            1,
            rfc9458::KEM_SECP256K1,
            &classic_pk,
            &[1; 32],
            &mailbox_get(),
        );
        let (request, secret) = nested_request(&classic_pk, &inner_req);
        let (status, response) = call_gateway(&mut svc, request).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(response.len(), PQ_ENCAPSULATED_RESPONSE_BYTES);
        assert_eq!(nested_outer_status(&secret, &response), 400);
    }

    /// The gateway gives the reason for refusing a nested request to `HandlerError::to_response`,
    /// which logs it: at warn for a request the client got wrong, and without the inner request's
    /// path. A refusal of an inner request the gateway can't open is returned for the outer
    /// response, and one it has opened is answered in the inner response.
    #[tokio::test]
    async fn nested_request_refusals_give_their_reason() {
        use payjoin_test_utils::rfc9458;
        let (svc, classic_pk, pq_pk) = keyed_service().await;
        let refuse = async |inner: Vec<u8>| {
            svc.handle_nested_request(Body::from(inner)).await.expect_err("refused")
        };
        let refuse_inside = async |bhttp: &[u8]| {
            let (inner, _) =
                rfc9458::encapsulate_request(2, rfc9458::KEM_ML_KEM_768, &pq_pk, &[1; 32], bhttp);
            let (status, _) =
                svc.handle_nested_request(Body::from(inner)).await.expect("answered inside");
            status
        };

        let (to_classic_key, _) = rfc9458::encapsulate_request(
            1,
            rfc9458::KEM_SECP256K1,
            &classic_pk,
            &[1; 32],
            &mailbox_get(),
        );
        match refuse(to_classic_key).await {
            HandlerError::OhttpKeyRejection(e) => assert_eq!(
                e.to_string(),
                "inner requests must use the ML-KEM-768 key configuration"
            ),
            e => panic!("{e:?}"),
        }

        let mailbox = format!("/{}", valid_short_id_path());
        let delete = bhttp_request("DELETE", &mailbox, &[], b"");
        match decode_inner_request(delete.clone()) {
            Err(HandlerError::BadRequest(e)) =>
                assert_eq!(e.to_string(), "inner DELETE request is not a mailbox request"),
            r => panic!("{r:?}"),
        }
        assert_eq!(refuse_inside(&delete).await, StatusCode::BAD_REQUEST);

        // An inner request the `http` crate won't build is the client's error. Its path is a
        // mailbox's, so only the header can be refused.
        let bad_header = bhttp_request("GET", &mailbox, &[("bad header", "x")], b"");
        match decode_inner_request(bad_header.clone()) {
            Err(HandlerError::BadRequest(e)) =>
                assert_ne!(e.to_string(), "inner GET request is not a mailbox request"),
            r => panic!("{r:?}"),
        }
        assert_eq!(refuse_inside(&bad_header).await, StatusCode::BAD_REQUEST);
    }

    /// A nested request whose inner request the gateway can't open with the key configuration it
    /// names is refused with the RFC 9458 key rejection, as an outer request is, marking the
    /// client's ML-KEM-768 configuration as outdated or incorrect. An inner request it opens but
    /// won't serve is refused in the inner response, with no problem document.
    #[tokio::test]
    async fn nested_refusal_of_the_inner_key_is_a_key_rejection() {
        use payjoin_test_utils::rfc9458;
        let (mut svc, classic_pk, pq_pk) = keyed_service().await;
        /// The content type and content of a nested refusal's outer bhttp response.
        fn refusal(
            secret: &rfc9458::ResponseSecret,
            response: &[u8],
        ) -> (Option<Vec<u8>>, Vec<u8>) {
            let outer = open_bhttp_response(secret, response);
            assert_eq!(bhttp_status(&outer), 400);
            let content_type = outer.header().get(b"content-type").map(<[u8]>::to_vec);
            (content_type, outer.content().to_vec())
        }

        let (to_unknown_key, secret) = nested_mailbox_get(&classic_pk, 3, &pq_pk);
        let (to_classic_key, _) = rfc9458::encapsulate_request(
            1,
            rfc9458::KEM_SECP256K1,
            &classic_pk,
            &[1; 32],
            &mailbox_get(),
        );
        let (to_classic_key, classic_secret) = nested_request(&classic_pk, &to_classic_key);
        for (request, secret) in [(to_unknown_key, secret), (to_classic_key, classic_secret)] {
            let (status, response) = call_gateway(&mut svc, request).await;
            assert_eq!(status, StatusCode::OK);
            let (content_type, body) = refusal(&secret, &response);
            assert_eq!(content_type.as_deref(), Some(&b"application/problem+json"[..]));
            assert!(String::from_utf8(body).unwrap().contains("ohttp-key"));
        }

        let delete = bhttp_request("DELETE", &format!("/{}", valid_short_id_path()), &[], b"");
        let (request, outer_secret, inner_secret) = nested_pq_request(&classic_pk, &pq_pk, &delete);
        let (_, response) = call_gateway(&mut svc, request).await;
        assert_eq!(answer(&outer_secret, &response), Answer::Nested(200));
        let outer = open_bhttp_response(&outer_secret, &response);
        let inner = open_bhttp_response(&inner_secret, outer.content());
        assert_eq!(bhttp_status(&inner), 400);
        assert_eq!(inner.header().get(b"content-type"), None);
        assert_eq!(inner.content(), b"");
    }

    // Gateway layers
    //
    // A request the gateway accepts has up to three layers:
    //
    // 1. The HTTP request from the relay, whose content is sealed to the secp256k1 key.
    // 2. The bhttp request inside it. This is a mailbox request, a request for the key
    //    configuration list, or a request to the gateway carrying a nested request.
    // 3. For a nested request only, the bhttp request inside the nested request, which is sealed
    //    to the ML-KEM-768 key. This must be a mailbox request.
    //
    // The tests below pin down which requests each layer accepts and how it answers the rest.

    /// A gateway serving the keys of a fresh key directory, with its secp256k1 and ML-KEM-768
    /// public keys.
    async fn keyed_service() -> (Service<FilesDb>, Vec<u8>, Vec<u8>) {
        let keys = tempfile::tempdir().unwrap();
        let (classic_pk, pq_pk) = persisted_keys(keys.path());
        let mut svc = test_service(None).await;
        svc.ohttp = crate::key_config::load_or_create_server_config(keys.path()).unwrap().into();
        (svc, classic_pk, pq_pk)
    }

    /// `bhttp` sealed to the secp256k1 key, as a request that is not nested. Returns the
    /// request and its response secret.
    fn plain_request(
        classic_pk: &[u8],
        bhttp: &[u8],
    ) -> (Vec<u8>, payjoin_test_utils::rfc9458::ResponseSecret) {
        use payjoin_test_utils::rfc9458;
        rfc9458::encapsulate_request(1, rfc9458::KEM_SECP256K1, classic_pk, &[2; 32], bhttp)
    }

    /// `inner_bhttp` sealed to the ML-KEM-768 key and nested in a request to the secp256k1 key.
    /// Returns the request and the outer and inner response secrets.
    fn nested_pq_request(
        classic_pk: &[u8],
        pq_pk: &[u8],
        inner_bhttp: &[u8],
    ) -> (
        Vec<u8>,
        payjoin_test_utils::rfc9458::ResponseSecret,
        payjoin_test_utils::rfc9458::ResponseSecret,
    ) {
        use payjoin_test_utils::rfc9458;
        let (inner_req, inner_secret) =
            rfc9458::encapsulate_request(2, rfc9458::KEM_ML_KEM_768, pq_pk, &[1; 32], inner_bhttp);
        let (request, outer_secret) = nested_request(classic_pk, &inner_req);
        (request, outer_secret, inner_secret)
    }

    fn open_bhttp_response(
        secret: &payjoin_test_utils::rfc9458::ResponseSecret,
        response: &[u8],
    ) -> bhttp::Message {
        let bhttp = payjoin_test_utils::rfc9458::open_response(secret, response).unwrap();
        bhttp::Message::read_bhttp(&mut std::io::Cursor::new(bhttp)).unwrap()
    }

    fn bhttp_status(message: &bhttp::Message) -> u16 { message.control().status().unwrap().code() }

    /// How the gateway answered a request it decapsulated.
    #[derive(Debug, PartialEq)]
    enum Answer {
        /// An answer the size of one to a request that is not nested, with this status.
        Plain(u16),
        /// An answer the size of one to a nested request, with this outer status.
        Nested(u16),
    }

    fn answer(secret: &payjoin_test_utils::rfc9458::ResponseSecret, response: &[u8]) -> Answer {
        match response.len() {
            ENCAPSULATED_MESSAGE_BYTES =>
                Answer::Plain(bhttp_status(&open_bhttp_response(secret, response))),
            PQ_ENCAPSULATED_RESPONSE_BYTES =>
                Answer::Nested(bhttp_status(&open_bhttp_response(secret, response))),
            len => panic!("response of {len} bytes"),
        }
    }

    /// Layer 1: the short gateway path `POST /` serves every request the full path serves, in
    /// the same way.
    #[tokio::test]
    async fn short_gateway_path_answers_like_the_full_one() {
        use payjoin_test_utils::rfc9458;
        let (mut svc, classic_pk, pq_pk) = keyed_service().await;

        for path in [OHTTP_GATEWAY_PATH, "/"] {
            let (request, secret) = plain_request(&classic_pk, &mailbox_get());
            let (status, response) = call_gateway_at(&mut svc, path, request).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(answer(&secret, &response), Answer::Plain(202), "{path}");

            let (request, outer_secret, inner_secret) =
                nested_pq_request(&classic_pk, &pq_pk, &mailbox_get());
            let (status, response) = call_gateway_at(&mut svc, path, request).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert_eq!(answer(&outer_secret, &response), Answer::Nested(200), "{path}");
            let outer = open_bhttp_response(&outer_secret, &response);
            assert_eq!(bhttp_status(&open_bhttp_response(&inner_secret, outer.content())), 202);

            let (request, _) = rfc9458::encapsulate_request(
                2,
                rfc9458::KEM_ML_KEM_768,
                &pq_pk,
                &[1; 32],
                &mailbox_get(),
            );
            let (status, body) = call_gateway_at(&mut svc, path, request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
            assert!(String::from_utf8(body).unwrap().contains("ohttp-key"), "{path}");
        }
    }

    /// Layer 2: a bhttp request the `http` crate won't build, such as one with an invalid header
    /// name or authority, is the client's error and answered `400`, not `500`. This holds for the
    /// outer request of a nested request too, which is read before it is known to be nested, so
    /// it is answered at the size of a request that isn't nested.
    #[tokio::test]
    async fn malformed_outer_request_is_a_bad_request() {
        let (mut svc, classic_pk, _) = keyed_service().await;
        let mailbox = format!("/{}", valid_short_id_path());
        let bad_authority = {
            let mut message = bhttp::Message::request(
                b"GET".to_vec(),
                b"https".to_vec(),
                b"bad host".to_vec(),
                mailbox.as_bytes().to_vec(),
            );
            message.write_content(b"");
            let mut bhttp = Vec::new();
            message.write_bhttp(bhttp::Mode::KnownLength, &mut bhttp).unwrap();
            bhttp
        };

        for (name, bhttp) in [
            ("header name", bhttp_request("GET", &mailbox, &[("bad header", "x")], b"")),
            ("authority", bad_authority),
            (
                "header on a nested request",
                bhttp_request(
                    "POST",
                    OHTTP_GATEWAY_PATH,
                    &[("content-type", "message/ohttp-req"), ("bad header", "x")],
                    b"",
                ),
            ),
        ] {
            let (request, secret) = plain_request(&classic_pk, &bhttp);
            let (status, response) = call_gateway(&mut svc, request).await;
            assert_eq!(status, StatusCode::OK, "{name}");
            assert_eq!(answer(&secret, &response), Answer::Plain(400), "{name}");
        }
    }

    /// Layer 2: only `POST /.well-known/ohttp-gateway` with content type `message/ohttp-req`
    /// carries a nested request, and only `GET /.well-known/ohttp-gateway?config_list` asks for
    /// the key configuration list. Every other request, including those to the short gateway
    /// path `/`, is a mailbox request.
    #[tokio::test]
    async fn outer_request_is_nested_only_at_the_full_gateway_path() {
        use payjoin_test_utils::rfc9458;
        let (mut svc, classic_pk, pq_pk) = keyed_service().await;
        let (inner_req, _) = rfc9458::encapsulate_request(
            2,
            rfc9458::KEM_ML_KEM_768,
            &pq_pk,
            &[1; 32],
            &mailbox_get(),
        );
        let id_path = format!("/{}", valid_short_id_path());
        let ohttp_req = [("content-type", "message/ohttp-req")];
        let ohttp_req_mixed_case = [("content-type", "Message/OHTTP-Req")];
        let other_type = [("content-type", "application/octet-stream")];

        let cases = [
            // A nested request
            (
                bhttp_request("POST", OHTTP_GATEWAY_PATH, &ohttp_req, &inner_req),
                Answer::Nested(200),
            ),
            // Media types are case insensitive
            (
                bhttp_request("POST", OHTTP_GATEWAY_PATH, &ohttp_req_mixed_case, &inner_req),
                Answer::Nested(200),
            ),
            // The key configuration list
            (
                bhttp_request("GET", "/.well-known/ohttp-gateway?config_list", &[], b""),
                Answer::Plain(200),
            ),
            // Mailbox requests
            (bhttp_request("GET", &id_path, &[], b""), Answer::Plain(202)),
            (bhttp_request("POST", &id_path, &[], b"payload"), Answer::Plain(200)),
            // The short gateway path is read as a mailbox with an empty ID
            (bhttp_request("POST", "/", &ohttp_req, &inner_req), Answer::Plain(400)),
            (bhttp_request("GET", "/?config_list", &[], b""), Answer::Plain(400)),
            // The full gateway path without the nested content type, or without `?config_list`,
            // is no route
            (bhttp_request("POST", OHTTP_GATEWAY_PATH, &[], &inner_req), Answer::Plain(404)),
            (
                bhttp_request("POST", OHTTP_GATEWAY_PATH, &other_type, &inner_req),
                Answer::Plain(404),
            ),
            (bhttp_request("GET", OHTTP_GATEWAY_PATH, &[], b""), Answer::Plain(404)),
        ];

        for (i, (bhttp, expected)) in cases.into_iter().enumerate() {
            let (request, secret) = plain_request(&classic_pk, &bhttp);
            let (status, response) = call_gateway(&mut svc, request).await;
            assert_eq!(status, StatusCode::OK, "case {i}");
            assert_eq!(answer(&secret, &response), expected, "case {i}");
        }
    }

    /// Layer 3: the inner request of a nested request is a mailbox request, which the mailbox
    /// handler answers inside the inner response. Anything else is refused with an inner `400`.
    #[tokio::test]
    async fn inner_request_must_be_a_mailbox_request() {
        use payjoin_test_utils::rfc9458;
        let (mut svc, classic_pk, pq_pk) = keyed_service().await;
        let (innermost_req, _) = rfc9458::encapsulate_request(
            2,
            rfc9458::KEM_ML_KEM_768,
            &pq_pk,
            &[3; 32],
            &mailbox_get(),
        );
        let id_path = format!("/{}", valid_short_id_path());

        // The inner response's status and content.
        let cases = [
            // Mailbox requests. The POST stores a payload the GET after it returns.
            (bhttp_request("POST", &id_path, &[], b"payload"), 200, &b""[..]),
            (bhttp_request("GET", &id_path, &[], b""), 200, &b"payload"[..]),
            // PUT is a mailbox request, served only with v1 enabled
            (bhttp_request("PUT", &id_path, &[], b"payload"), 404, &b""[..]),
            // Not mailbox requests
            (bhttp_request("DELETE", &id_path, &[], b""), 400, &b""[..]),
            (bhttp_request("POST", "/", &[], b"payload"), 400, &b""[..]),
            (bhttp_request("GET", "/?config_list", &[], b""), 400, &b""[..]),
            (
                bhttp_request("GET", "/.well-known/ohttp-gateway?config_list", &[], b""),
                400,
                &b""[..],
            ),
            (
                bhttp_request(
                    "POST",
                    OHTTP_GATEWAY_PATH,
                    &[("content-type", "message/ohttp-req")],
                    &innermost_req,
                ),
                400,
                &b""[..],
            ),
        ];

        for (i, (inner_bhttp, inner_status, content)) in cases.into_iter().enumerate() {
            let (request, outer_secret, inner_secret) =
                nested_pq_request(&classic_pk, &pq_pk, &inner_bhttp);
            let (status, response) = call_gateway(&mut svc, request).await;
            assert_eq!(status, StatusCode::OK, "case {i}");
            assert_eq!(answer(&outer_secret, &response), Answer::Nested(200), "case {i}");
            let outer = open_bhttp_response(&outer_secret, &response);
            let inner = open_bhttp_response(&inner_secret, outer.content());
            assert_eq!(bhttp_status(&inner), inner_status, "case {i}");
            assert_eq!(inner.content(), content, "case {i}");
        }
    }

    /// BIP78 senders parse these bodies as JSON to read `errorCode`.
    #[test]
    fn v1_error_responses_are_valid_json() {
        for (body, error_code) in [
            (V1_REJECT_RES_JSON, "original-psbt-rejected"),
            (V1_UNAVAILABLE_RES_JSON, "unavailable"),
            (V1_VERSION_UNSUPPORTED_RES_JSON, "version-unsupported"),
        ] {
            let json: serde_json::Value =
                serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON {body:?}: {e}"));
            assert_eq!(json["errorCode"], error_code);
        }
    }

    // Gateway response size

    fn client_key_config<D: Db>(svc: &Service<D>) -> ohttp::KeyConfig {
        let encoded_config = svc.ohttp.configs()[0].encode().expect("encode key config");
        ohttp::KeyConfig::decode(&encoded_config).expect("decode key config")
    }

    /// The size payjoin's client pads a bhttp request to, so that the
    /// encapsulated request is exactly `ENCAPSULATED_MESSAGE_BYTES`.
    fn padded_bhttp_req_bytes<D: Db>(svc: &Service<D>) -> usize {
        let (empty, _) = ohttp::ClientRequest::from_config(&client_key_config(svc))
            .expect("client context")
            .encapsulate(&[])
            .expect("encapsulate request");
        ENCAPSULATED_MESSAGE_BYTES - empty.len()
    }

    /// Send a request through the OHTTP gateway the way payjoin's client
    /// does and return the status and content the client ends up with.
    async fn through_gateway<D: Db>(
        svc: &mut Service<D>,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (StatusCode, Vec<u8>) {
        through_gateway_bhttp(svc, bhttp_request(method, path, &[], body)).await
    }

    /// Pad `bhttp_req` as payjoin's client does, encapsulate it, send it to
    /// the OHTTP gateway, and return the status and content of the
    /// encapsulated response. Fails the test if the gateway answers without
    /// encapsulating, since every response to a request it decapsulated
    /// must be encapsulated.
    async fn through_gateway_bhttp<D: Db>(
        svc: &mut Service<D>,
        mut bhttp_req: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let padded_len = padded_bhttp_req_bytes(svc);
        assert!(bhttp_req.len() <= padded_len, "request does not fit in one OHTTP message");
        bhttp_req.resize(padded_len, 0);
        let (encapsulated, client) = ohttp::ClientRequest::from_config(&client_key_config(svc))
            .expect("client context")
            .encapsulate(&bhttp_req)
            .expect("encapsulate request");
        assert_eq!(encapsulated.len(), ENCAPSULATED_MESSAGE_BYTES);

        let req = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/.well-known/ohttp-gateway")
            .body(Body::from(encapsulated))
            .unwrap();
        let res = tower::Service::call(svc, req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "the gateway must encapsulate its response");
        assert_eq!(
            res.headers().get(CONTENT_TYPE).map(HeaderValue::as_bytes),
            Some(&b"message/ohttp-res"[..]),
            "an encapsulated response carries the RFC 9458 media type"
        );
        let inner_status = res.inner_status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();

        let bhttp_res = client.decapsulate(&bytes).expect("decapsulate response");
        let message = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(bhttp_res))
            .expect("gateway response must parse");
        let status = message.control().status().expect("response status").code();
        let status = StatusCode::from_u16(status).unwrap();
        assert_eq!(
            inner_status,
            Some(status),
            "the gateway must record the status it encapsulated"
        );
        (status, message.content().to_vec())
    }

    /// The largest payload a client can fit in one request is stored and
    /// handed back intact.
    #[tokio::test]
    async fn largest_mailbox_payload_round_trips_through_gateway() {
        let mut svc = test_service(None).await;
        let path = format!("/{}", valid_short_id_path());
        let padded_len = padded_bhttp_req_bytes(&svc);
        let mut payload = vec![0x42; padded_len];
        while bhttp_request("POST", &path, &[], &payload).len() > padded_len {
            payload.pop();
        }

        let (status, _) = through_gateway(&mut svc, "POST", &path, &payload).await;
        assert_eq!(status, StatusCode::OK);

        let (status, content) = through_gateway(&mut svc, "GET", &path, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content, payload);
    }

    /// A client's request cannot carry a payload too large to hand back, so
    /// this checks the handler behind the gateway directly.
    #[tokio::test]
    async fn mailbox_payload_too_large_to_return_is_rejected() {
        let svc = test_service(None).await;
        let id = valid_short_id_path();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://localhost/{id}"))
            .body(full(vec![0x42; MAX_MAILBOX_PAYLOAD_BYTES + 1]))
            .unwrap();

        let res = svc.handle_decapsulated_request(req).await;
        assert!(matches!(res, Err(HandlerError::PayloadTooLarge)));
    }

    /// A nested post-quantum request is larger than any other BIP77 request,
    /// and one padded to its full size is read and answered, not refused as
    /// too large.
    #[tokio::test]
    async fn full_size_nested_request_is_read() {
        use payjoin_test_utils::rfc9458;
        let (mut svc, classic_pk, pq_pk) = keyed_service().await;
        let (inner_req, _) = rfc9458::encapsulate_request(
            2,
            rfc9458::KEM_ML_KEM_768,
            &pq_pk,
            &[1; 32],
            &mailbox_get(),
        );
        let mut outer_bhttp = bhttp_request(
            "POST",
            OHTTP_GATEWAY_PATH,
            &[("content-type", "message/ohttp-req")],
            &inner_req,
        );
        let encapsulate = |bhttp: &[u8]| {
            rfc9458::encapsulate_request(1, rfc9458::KEM_SECP256K1, &classic_pk, &[2; 32], bhttp)
        };
        let overhead = encapsulate(&[]).0.len();
        outer_bhttp.resize(PQ_ENCAPSULATED_REQUEST_BYTES - overhead, 0);
        let (request, secret) = encapsulate(&outer_bhttp);
        assert_eq!(request.len(), PQ_ENCAPSULATED_REQUEST_BYTES);

        let (status, response) = call_gateway(&mut svc, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer(&secret, &response), Answer::Nested(200));
    }

    /// A stored payload too large to encode, which `post_mailbox` never
    /// stores, is replaced by an encapsulated error instead of leaving the
    /// gateway unencapsulated.
    #[tokio::test]
    async fn response_too_large_to_encode_is_an_encapsulated_error() {
        let mut svc = test_service(None).await;
        let id = ShortId([0u8; 8]);
        svc.db
            .post_v2_payload(&id, vec![0x42; MAX_MAILBOX_PAYLOAD_BYTES + 1])
            .await
            .expect("store payload");

        let (status, content) = through_gateway(&mut svc, "GET", &format!("/{id}"), &[]).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(content.is_empty());
    }

    /// As for a request that is not nested, a stored payload too large to encode is replaced by
    /// an error in the inner response, not refused with an outer status.
    #[tokio::test]
    async fn nested_response_too_large_to_encode_is_an_inner_error() {
        use payjoin_test_utils::rfc9458;
        let keys = tempfile::tempdir().unwrap();
        let (classic_pk, pq_pk) = persisted_keys(keys.path());
        let mut svc = test_service(None).await;
        svc.ohttp = crate::key_config::load_or_create_server_config(keys.path()).unwrap().into();
        svc.db
            .post_v2_payload(&ShortId([0u8; 8]), vec![0x42; MAX_MAILBOX_PAYLOAD_BYTES + 1])
            .await
            .expect("store payload");

        let (inner_req, inner_secret) = rfc9458::encapsulate_request(
            2,
            rfc9458::KEM_ML_KEM_768,
            &pq_pk,
            &[1; 32],
            &mailbox_get(),
        );
        let (request, outer_secret) = nested_request(&classic_pk, &inner_req);
        let req = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/.well-known/ohttp-gateway")
            .body(Body::from(request))
            .unwrap();
        let res = tower::Service::call(&mut svc, req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.inner_status(), Some(StatusCode::INTERNAL_SERVER_ERROR));
        let response = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(response.len(), PQ_ENCAPSULATED_RESPONSE_BYTES);

        let outer = rfc9458::open_response(&outer_secret, &response).unwrap();
        let outer = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(outer)).unwrap();
        assert_eq!(outer.control().status().unwrap().code(), 200);
        let inner = rfc9458::open_response(&inner_secret, outer.content()).unwrap();
        let inner = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(inner)).unwrap();
        assert_eq!(inner.control().status().unwrap().code(), 500);
        assert!(inner.content().is_empty());
    }

    #[tokio::test]
    async fn invalid_mailbox_id_is_an_encapsulated_bad_request() {
        let mut svc = test_service(None).await;

        let (status, _) = through_gateway(&mut svc, "POST", "/not-a-mailbox", b"payload").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn malformed_bhttp_request_is_an_encapsulated_bad_request() {
        let mut svc = test_service(None).await;

        let padded_len = padded_bhttp_req_bytes(&svc);
        let (status, _) = through_gateway_bhttp(&mut svc, vec![0xFF; padded_len]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// Without decapsulation there is no key to encapsulate with, so the
    /// gateway rejects the key configuration without protection.
    #[tokio::test]
    async fn undecapsulatable_request_is_an_unencapsulated_key_rejection() {
        let mut svc = test_service(None).await;
        let req = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/.well-known/ohttp-gateway")
            .body(Body::from(vec![0u8; ENCAPSULATED_MESSAGE_BYTES]))
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        assert_eq!(
            res.headers().get(CONTENT_TYPE).map(HeaderValue::as_bytes),
            Some(&b"application/problem+json"[..]),
            "a response sent without encapsulation must not claim to be message/ohttp-res"
        );
        let (status, body) = collect_body(res).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("ohttp-key"), "unexpected body: {body}");
    }

    /// Pins `MAX_MAILBOX_PAYLOAD_BYTES` to the bhttp framing: the largest
    /// payload fits exactly, one byte more is an error, not a truncation.
    #[tokio::test]
    async fn oversized_bhttp_response_is_an_error() {
        let fits = Response::new(full(vec![0u8; MAX_MAILBOX_PAYLOAD_BYTES]));
        let encoded =
            encode_bhttp_response(fits, BHTTP_REQ_BYTES).await.expect("largest payload fits");
        assert_eq!(encoded.len(), BHTTP_REQ_BYTES);

        let too_large = Response::new(full(vec![0u8; MAX_MAILBOX_PAYLOAD_BYTES + 1]));
        assert!(matches!(
            encode_bhttp_response(too_large, BHTTP_REQ_BYTES).await,
            Err(HandlerError::InternalServerError(_))
        ));
    }

    #[tokio::test]
    async fn post_v1_with_no_receiver_returns_unavailable() {
        let mut svc = test_service(Some(V1::new(None))).await;
        let id = valid_short_id_path();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost/{id}"))
            .body(Body::from("base64-psbt"))
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        let (status, body) = collect_body(res).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, V1_UNAVAILABLE_RES_JSON);
    }

    #[tokio::test]
    async fn put_v1_response_with_no_waiting_sender_returns_gone() {
        let mut svc = test_service(Some(V1::new(None))).await;
        let path = format!("/{}", valid_short_id_path());

        let (status, _) = through_gateway(&mut svc, "PUT", &path, b"base64-psbt").await;
        assert_eq!(status, StatusCode::GONE);
    }

    /// Makes the error a [`FailingDb`] fails with.
    type MakeDbError = fn() -> DbError<std::io::Error>;

    /// A store whose every operation fails with the error its function makes.
    #[derive(Clone)]
    struct FailingDb(MakeDbError);

    impl Db for FailingDb {
        type OperationalError = std::io::Error;

        async fn post_v2_payload(
            &self,
            _: &ShortId,
            _: Vec<u8>,
        ) -> Result<Option<()>, DbError<std::io::Error>> {
            Err((self.0)())
        }

        async fn wait_for_v2_payload(
            &self,
            _: &ShortId,
        ) -> Result<Arc<Vec<u8>>, DbError<std::io::Error>> {
            Err((self.0)())
        }

        async fn post_v1_response(
            &self,
            _: &ShortId,
            _: Vec<u8>,
        ) -> Result<(), DbError<std::io::Error>> {
            Err((self.0)())
        }

        async fn post_v1_request_and_wait_for_response(
            &self,
            _: &ShortId,
            _: Vec<u8>,
        ) -> Result<Arc<Vec<u8>>, DbError<std::io::Error>> {
            Err((self.0)())
        }
    }

    /// A storage failure on a mailbox write or a v1 response reaches the
    /// client through the gateway as a server error, not a bad request.
    #[tokio::test]
    async fn write_storage_errors_return_server_errors() {
        let path = format!("/{}", valid_short_id_path());
        let cases: [(MakeDbError, StatusCode); 2] = [
            (
                || DbError::Operational(std::io::Error::other("disk failed")),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (|| DbError::OverCapacity, StatusCode::SERVICE_UNAVAILABLE),
        ];
        for (fail, expected) in cases {
            let ohttp: ohttp::Server =
                crate::key_config::gen_ohttp_server_config().expect("ohttp config").into();
            let mut svc = Service::new(
                FailingDb(fail),
                ohttp,
                SentinelTag::new([0u8; 32]),
                Some(V1::new(None)),
            );
            for method in ["POST", "PUT"] {
                let (status, _) = through_gateway(&mut svc, method, &path, b"payload").await;
                assert_eq!(status, expected, "{method}");
            }
        }
    }

    #[tokio::test]
    async fn storage_errors_map_to_server_side_statuses() {
        let status = |e: DbError<std::io::Error>| handle_db_error(e).to_response().status();
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("a pending future should time out");

        assert_eq!(
            status(DbError::Operational(std::io::Error::other("disk full"))),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(status(DbError::OverCapacity), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(status(DbError::V1SenderUnavailable), StatusCode::GONE);
        assert_eq!(status(DbError::Timeout(elapsed)), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(status(DbError::AlreadyRead), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // Address screening

    fn make_test_psbt_base64(output_address: &str) -> String {
        use bitcoin::base64::prelude::{Engine, BASE64_STANDARD};
        use bitcoin::psbt::Psbt;
        use bitcoin::{Amount, Transaction, TxIn, TxOut};

        let addr: bitcoin::Address<bitcoin::address::NetworkUnchecked> =
            output_address.parse().expect("valid address");
        let script_pubkey = addr.assume_checked().script_pubkey();

        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut { value: Amount::from_sat(50_000), script_pubkey }],
        };

        let psbt = Psbt::from_unsigned_tx(tx).expect("valid psbt");
        BASE64_STANDARD.encode(psbt.serialize())
    }

    fn addr_to_script(address: &str) -> bitcoin::ScriptBuf {
        let addr: bitcoin::Address<bitcoin::address::NetworkUnchecked> =
            address.parse().expect("valid address");
        addr.assume_checked().script_pubkey()
    }

    #[tokio::test]
    async fn post_v1_with_blocked_address_returns_bad_request() {
        let blocked_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let blocked = BlockedAddresses::from_address_lines(blocked_addr);
        let mut svc = test_service(Some(V1::new(Some(blocked)))).await;
        let id = valid_short_id_path();
        let psbt_b64 = make_test_psbt_base64(blocked_addr);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost/{id}"))
            .body(Body::from(psbt_b64))
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        let (status, body) = collect_body(res).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, V1_REJECT_RES_JSON);
    }

    #[test]
    fn screen_blocks_blocked_output_address() {
        let blocked_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let blocked = std::collections::HashSet::from([addr_to_script(blocked_addr)]);

        let psbt_b64 = make_test_psbt_base64(blocked_addr);
        assert!(matches!(screen_v1_addresses(&psbt_b64, &blocked), ScreenResult::Blocked));
    }

    #[test]
    fn screen_allows_clean_psbt() {
        let clean_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let blocked = std::collections::HashSet::new(); // empty
        let psbt_b64 = make_test_psbt_base64(clean_addr);
        assert!(matches!(screen_v1_addresses(&psbt_b64, &blocked), ScreenResult::Clean));
    }

    #[test]
    fn screen_allows_non_blocked_address() {
        let addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let blocked =
            std::collections::HashSet::from([addr_to_script("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")]);

        let psbt_b64 = make_test_psbt_base64(addr);
        assert!(matches!(screen_v1_addresses(&psbt_b64, &blocked), ScreenResult::Clean));
    }

    #[test]
    fn screen_parse_error_on_invalid_base64() {
        let blocked =
            std::collections::HashSet::from([addr_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")]);
        assert!(matches!(
            screen_v1_addresses("not-valid-base64!!!", &blocked),
            ScreenResult::ParseError(_)
        ));
    }

    #[test]
    fn screen_parse_error_on_invalid_psbt() {
        use bitcoin::base64::prelude::{Engine, BASE64_STANDARD};
        let blocked =
            std::collections::HashSet::from([addr_to_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")]);
        let bad_psbt = BASE64_STANDARD.encode(b"not a psbt");
        assert!(matches!(screen_v1_addresses(&bad_psbt, &blocked), ScreenResult::ParseError(_)));
    }

    #[test]
    fn screen_blocks_bech32_address() {
        let addr = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        let blocked = std::collections::HashSet::from([addr_to_script(addr)]);

        let psbt_b64 = make_test_psbt_base64(addr);
        assert!(matches!(screen_v1_addresses(&psbt_b64, &blocked), ScreenResult::Blocked));
    }

    // Health check

    #[tokio::test]
    async fn health_check_without_v1() {
        let mut svc = test_service(None).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://localhost/health")
            .body(Body::empty())
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        assert_eq!(res.headers().get(CONTENT_TYPE).unwrap(), "application/json");
        let (status, body) = collect_body(res).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, r#"{"versions":[2]}"#);
    }

    #[tokio::test]
    async fn health_check_with_v1() {
        let mut svc = test_service(Some(V1::new(None))).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://localhost/health")
            .body(Body::empty())
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        assert_eq!(res.headers().get(CONTENT_TYPE).unwrap(), "application/json");
        let (status, body) = collect_body(res).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, r#"{"versions":[1,2]}"#);
    }

    // Landing page

    #[test]
    fn landing_page_contains_version() {
        let html = landing_page_html(ABOUT_CARD);
        assert!(!html.contains("{{VERSION_STRING}}"));
        assert!(!html.contains("{{CARD}}"));
        assert!(html.contains("What is this?"));
    }

    #[tokio::test]
    async fn browser_get_on_mailbox_explains_payjoin_url() {
        let mut svc = test_service(None).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("http://localhost/{}", valid_short_id_path()))
            .body(Body::empty())
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        assert_eq!(res.headers().get(ALLOW).unwrap(), "POST");
        assert_eq!(res.headers().get(CONTENT_TYPE).unwrap(), "text/html");
        let (status, body) = collect_body(res).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(body.contains("You opened a Payjoin URL"));
        assert!(!body.contains("What is this?"));
    }

    #[tokio::test]
    async fn browser_get_on_unknown_path_shows_not_found_page() {
        let mut svc = test_service(None).await;
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://localhost/favicon.ico")
            .body(Body::empty())
            .unwrap();

        let res = tower::Service::call(&mut svc, req).await.unwrap();
        assert_eq!(res.headers().get(CONTENT_TYPE).unwrap(), "text/html");
        let (status, body) = collect_body(res).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("Page not found"));
    }

    #[tokio::test]
    async fn head_gets_the_same_status_and_headers_as_get() {
        let mut svc = test_service(None).await;
        let mailbox = format!("/{}", valid_short_id_path());
        for path in [
            "/",
            mailbox.as_str(),
            "/favicon.ico",
            "/health",
            "/ohttp-keys",
            "/.well-known/ohttp-gateway",
        ] {
            let mut responses = Vec::new();
            for method in [Method::GET, Method::HEAD] {
                let req = Request::builder()
                    .method(method)
                    .uri(format!("http://localhost{path}"))
                    .body(Body::empty())
                    .unwrap();
                responses.push(tower::Service::call(&mut svc, req).await.unwrap());
            }
            let (get, head) = (&responses[0], &responses[1]);
            assert_eq!(head.status(), get.status(), "{path}");
            assert_eq!(head.headers().get(ALLOW), get.headers().get(ALLOW), "{path}");
            assert_eq!(head.headers().get(CONTENT_TYPE), get.headers().get(CONTENT_TYPE), "{path}");
        }
    }

    // MetricsDb decorator

    #[tokio::test]
    async fn post_mailbox_increments_v2_db_entry_metric() {
        use opentelemetry_sdk::metrics::{
            InMemoryMetricExporter, PeriodicReader, SdkMeterProvider,
        };

        use crate::db::MetricsDb;
        use crate::metrics::{MetricsService, DB_ENTRIES};

        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone()).build();
        let provider = SdkMeterProvider::builder().with_reader(reader).build();
        let metrics = MetricsService::new(Some(provider.clone()));

        let dir = tempfile::tempdir().expect("tempdir");
        let db = FilesDb::init(
            Duration::from_millis(100),
            dir.keep(),
            Duration::from_secs(60 * 60 * 24 * 7),
        )
        .await
        .expect("db init");
        let db = MetricsDb::new(db, metrics);
        let ohttp: ohttp::Server =
            crate::key_config::gen_ohttp_server_config().expect("ohttp config").into();
        let svc = Service::new(db, ohttp, SentinelTag::new([0u8; 32]), None);

        let id = valid_short_id_path();
        let res = svc
            .post_mailbox(&id, Body::from(b"small payload under 65k limit".to_vec()))
            .await
            .expect("post_mailbox should succeed");
        assert_eq!(res.status(), StatusCode::OK);

        provider.force_flush().expect("flush failed");
        let finished = exporter.get_finished_metrics().expect("metrics");
        let db_metric = finished
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .find(|m| m.name() == DB_ENTRIES)
            .expect("missing db_entries_total metric");

        use opentelemetry::KeyValue;
        use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};

        // This checks that  counter value is 1 as post_mailbox was called once
        // Also confirms the v2 label is recorded
        match db_metric.data() {
            AggregatedMetrics::U64(MetricData::Sum(sum)) => {
                let points: Vec<_> = sum.data_points().collect();
                assert_eq!(points.len(), 1, "expected exactly one data point");
                assert_eq!(points[0].value(), 1, "expected counter value of 1");
                let attrs: Vec<_> = points[0].attributes().collect();
                assert!(
                    attrs.contains(&&KeyValue::new("version", "2")),
                    "expected version=2 attribute"
                );
            }
            other => panic!("expected U64 Sum, got {other:?}"),
        }
    }
}
