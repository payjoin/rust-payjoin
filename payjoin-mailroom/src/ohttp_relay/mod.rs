use std::fmt::Debug;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};

use gateway_prober::OptIn;
pub(crate) use gateway_prober::Prober;
pub use gateway_prober::{AllowedPurposes, InvalidPurpose};
pub use gateway_uri::GatewayUri;
use http::uri::Authority;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    HeaderValue, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, CONTENT_LENGTH, CONTENT_TYPE,
};
use hyper::{Method, Request, Response};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use tracing::instrument;

mod address;
pub mod error;
mod gateway_prober;
mod gateway_uri;
pub mod sentinel;
pub use sentinel::SentinelTag;

use self::address::{AddressPolicy, PolicyConnector};
use self::error::{BoxError, Error};
use crate::metrics::MetricsService;
use crate::LimitedBody;

#[cfg(any(feature = "connect-bootstrap", feature = "ws-bootstrap"))]
pub mod bootstrap;

/// The largest request body the relay forwards. A BIP77 request is far
/// smaller, but the relay also serves gateways with other purposes (see
/// `extra_allowed_purposes`), whose messages may be larger; this is a
/// conservative in-memory ceiling for all of them.
pub(crate) const MAX_REQUEST_BODY_BYTES: usize = 65536;
pub const EXPECTED_MEDIA_TYPE: HeaderValue = HeaderValue::from_static("message/ohttp-req");
pub const DEFAULT_GATEWAY: &str = "https://payjo.in";

/// The address a request came from, as the relay's listener saw it, set as a
/// request extension by whoever accepts the connection.
///
/// Each client may have only a few gateway probes in flight, and a few
/// bootstrap tunnels open, at once. Requests without this extension are
/// subject only to the relay-wide probe and tunnel limits. Behind a TCP proxy
/// that does not pass on client addresses, every request comes from the
/// proxy, so the per-client limits are in effect relay-wide ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClientAddr(pub(crate) std::net::IpAddr);

#[derive(Debug)]
struct RelayConfig {
    default_gateway: GatewayUri,
    client: HttpClient,
    prober: Prober,
    sentinel_tag: SentinelTag,
    metrics: MetricsService,
    #[cfg(any(feature = "connect-bootstrap", feature = "ws-bootstrap"))]
    tunnel_limits: bootstrap::TunnelLimits,
}

impl RelayConfig {
    fn new_with_default_client(
        default_gateway: GatewayUri,
        sentinel_tag: SentinelTag,
        metrics: MetricsService,
        purposes: AllowedPurposes,
    ) -> Self {
        Self::new(default_gateway, HttpClient::default(), sentinel_tag, metrics, purposes)
    }

    fn new(
        default_gateway: GatewayUri,
        client: HttpClient,
        sentinel_tag: SentinelTag,
        metrics: MetricsService,
        purposes: AllowedPurposes,
    ) -> Self {
        let prober = Prober::new_with_client(client.clone(), purposes);
        RelayConfig {
            default_gateway,
            client,
            prober,
            sentinel_tag,
            metrics,
            #[cfg(any(feature = "connect-bootstrap", feature = "ws-bootstrap"))]
            tunnel_limits: bootstrap::TunnelLimits::default(),
        }
    }
}

#[derive(Clone)]
pub struct Service {
    config: Arc<RelayConfig>,
}

impl Service {
    /// A relay that forwards to gateways declaring the BIP77 purpose.
    pub async fn new(sentinel_tag: SentinelTag, metrics: MetricsService) -> Self {
        Self::new_with_purposes(sentinel_tag, metrics, AllowedPurposes::default()).await
    }

    /// A relay that forwards to gateways declaring any of `purposes`.
    pub async fn new_with_purposes(
        sentinel_tag: SentinelTag,
        metrics: MetricsService,
        purposes: AllowedPurposes,
    ) -> Self {
        // The default gateway is hardcoded because it is obsolete and required only for backwards
        // compatibility.
        // The new mechanism for specifying a custom gateway is via RFC 9540 using
        // `/.well-known/ohttp-gateway` request paths.
        let gateway_origin = GatewayUri::from_str(DEFAULT_GATEWAY).expect("valid gateway uri");
        let config =
            RelayConfig::new_with_default_client(gateway_origin, sentinel_tag, metrics, purposes);
        config.prober.assert_opt_in(&config.default_gateway).await;
        Self { config: Arc::new(config) }
    }

    #[cfg(feature = "_manual-tls")]
    pub async fn new_with_roots(
        sentinel_tag: SentinelTag,
        root_store: rustls::RootCertStore,
        default_gateway: Option<GatewayUri>,
        metrics: MetricsService,
        purposes: AllowedPurposes,
    ) -> Result<Self, rustls::Error> {
        let gateway_origin = default_gateway
            .unwrap_or_else(|| GatewayUri::from_str(DEFAULT_GATEWAY).expect("valid gateway uri"));
        // Relays built with their own roots serve local test networks, where
        // gateways listen on loopback and private addresses.
        let client = HttpClient::with_roots(root_store, AddressPolicy::Any)?;
        let config = RelayConfig::new(gateway_origin, client, sentinel_tag, metrics, purposes);
        config.prober.assert_opt_in(&config.default_gateway).await;
        Ok(Self { config: Arc::new(config) })
    }

    /// Always forward to `gateways`, without probing their opt-in, the way
    /// the default gateway is. Pinned gateways are never evicted from the
    /// gateway cache and never wait for a probe, so requests for other
    /// gateways cannot affect them.
    ///
    /// Call this before serving requests: a gateway already cached from a
    /// probe stays unpinned. Each gateway is still probed once in the
    /// background, and a warning logged if it does not opt in.
    pub async fn pin_gateways(&self, gateways: &[GatewayUri]) {
        for gateway in gateways {
            self.config.prober.assert_opt_in(gateway).await;
            tokio::spawn(self.config.prober.check_pinned(gateway.clone()));
        }
    }
}

impl<B> tower::Service<Request<B>> for Service
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = Response<BoxBody<Bytes, hyper::Error>>;
    type Error = hyper::Error;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let config = self.config.clone();
        let req = req.map(|body| crate::limit_body(body, MAX_REQUEST_BODY_BYTES));
        Box::pin(async move { serve_ohttp_relay(req, &config).await })
    }
}

/// The client the relay probes and forwards to gateways with.
#[derive(Debug, Clone)]
pub(crate) struct HttpClient {
    client: Client<HttpsConnector<PolicyConnector>, BoxBody<Bytes, hyper::Error>>,
    tls_config: rustls::ClientConfig,
    address_policy: AddressPolicy,
}

impl std::ops::Deref for HttpClient {
    type Target = Client<HttpsConnector<PolicyConnector>, BoxBody<Bytes, hyper::Error>>;
    fn deref(&self) -> &Self::Target { &self.client }
}

impl HttpClient {
    fn new(tls_config: rustls::ClientConfig, address_policy: AddressPolicy) -> Self {
        Self::build(tls_config, address_policy, None)
    }

    fn build(
        tls_config: rustls::ClientConfig,
        address_policy: AddressPolicy,
        connect_timeout: Option<std::time::Duration>,
    ) -> Self {
        // Enable HTTP/2 so concurrent relayed requests (notably long-poll
        // mailbox reads) multiplex over a single connection to the gateway
        // instead of pinning one file descriptor each. Falls back to HTTP/1.1
        // when the gateway does not negotiate h2 via ALPN.
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config.clone())
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(PolicyConnector::new(address_policy, connect_timeout));
        Self {
            client: Client::builder(TokioExecutor::new()).build(https),
            tls_config,
            address_policy,
        }
    }

    /// A client with the same TLS roots and address policy that gives up on
    /// a TCP connection attempt after `timeout`.
    pub(crate) fn with_connect_timeout(&self, timeout: std::time::Duration) -> Self {
        Self::build(self.tls_config.clone(), self.address_policy, Some(timeout))
    }

    #[cfg(feature = "_manual-tls")]
    fn with_roots(
        root_store: rustls::RootCertStore,
        address_policy: AddressPolicy,
    ) -> Result<Self, rustls::Error> {
        let tls_config = rustls::ClientConfig::builder_with_provider(crate::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Self::new(tls_config, address_policy))
    }

    #[cfg(any(feature = "connect-bootstrap", feature = "ws-bootstrap"))]
    /// Which addresses this client, and the relay's tunnels, may connect to.
    pub(crate) fn address_policy(&self) -> AddressPolicy { self.address_policy }

    /// A client trusting the webpki roots that connects to any address, for
    /// tests whose gateways listen on loopback.
    #[cfg(test)]
    pub(crate) fn reaching_any_address() -> Self {
        let tls_config = crate::webpki_client_config().expect("default TLS config");
        Self::new(tls_config, AddressPolicy::Any)
    }
}

impl Default for HttpClient {
    /// An HTTPS client trusting the webpki roots that connects only to
    /// publicly routable addresses.
    ///
    /// `crate::crypto_provider` only returns a provider that supports
    /// rustls's safe default protocol versions, falling back to aws-lc-rs
    /// when an installed provider does not, so building the config cannot
    /// fail.
    fn default() -> Self {
        let tls_config = crate::webpki_client_config()
            .expect("crypto_provider returns a provider supporting the safe default versions");
        Self::new(tls_config, AddressPolicy::PublicOnly)
    }
}

#[instrument(skip_all)]
async fn serve_ohttp_relay(
    req: Request<LimitedBody>,
    config: &RelayConfig,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path();
    let authority = req.uri().authority().cloned();
    let client = req.extensions().get::<ClientAddr>().map(|addr| addr.0);

    let mut res = match (&method, path) {
        (&Method::OPTIONS, _) => Ok(handle_preflight()),
        (&Method::GET, "/health") => Ok(health_check().await),
        (&Method::POST, _) if declares_body_over_limit(&req) => Err(Error::PayloadTooLarge),
        (&Method::POST, _) =>
            match parse_gateway_uri(&method, path, authority, client, config).await {
                Ok(gateway_uri) => handle_ohttp_relay(req, config, gateway_uri).await,
                Err(e) => Err(e),
            },
        #[cfg(any(feature = "connect-bootstrap", feature = "ws-bootstrap"))]
        (&Method::GET, _) | (&Method::CONNECT, _) => {
            match parse_gateway_uri(&method, path, authority, client, config).await {
                Ok(gateway_uri) =>
                    bootstrap::handle_ohttp_keys(
                        req,
                        gateway_uri,
                        config.client.address_policy(),
                        &config.tunnel_limits,
                        &config.metrics,
                        client,
                    )
                    .await,
                Err(e) => Err(e),
            }
        }
        _ => Err(Error::NotFound),
    }
    .unwrap_or_else(|e| e.to_response());
    res.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    Ok(res)
}

/// Whether `req` declares, through `Content-Length`, a body over
/// [`MAX_REQUEST_BODY_BYTES`]. Such a request is refused before its gateway
/// is probed, so it uses none of the client's probe slots. A body that
/// declares no length is bounded when it is read.
fn declares_body_over_limit<B>(req: &Request<B>) -> bool {
    req.headers()
        .get(CONTENT_LENGTH)
        .and_then(|len| len.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|len| len > MAX_REQUEST_BODY_BYTES as u64)
}

async fn parse_gateway_uri(
    method: &Method,
    path: &str,
    authority: Option<Authority>,
    client: Option<std::net::IpAddr>,
    config: &RelayConfig,
) -> Result<GatewayUri, Error> {
    // for POST and GET (websockets), the gateway URI is provided in the path
    // for CONNECT requests, just an authority is provided, and we assume HTTPS
    let gateway_uri = match method {
        &Method::CONNECT => authority.and_then(|a| GatewayUri::try_from(a).ok()),
        _ => parse_gateway_uri_from_path(path, &config.default_gateway).ok(),
    }
    .ok_or_else(|| Error::BadRequest("Invalid gateway".to_string()))?;

    let policy = config.prober.check_opt_in_for(&gateway_uri, client).await.map_err(|reason| {
        let retry_after = reason.retry_after();
        tracing::warn!(
            gateway = ?gateway_uri,
            %reason,
            retry_after_secs = retry_after.as_secs(),
            "relay unavailable: could not determine gateway opt-in"
        );
        Error::Unavailable(retry_after)
    })?;

    match policy.opt_in {
        OptIn::Yes => Ok(gateway_uri),
        // TODO Cache-Control header for error based on policy.expires
        // is not found the right error? maybe forbidden?
        OptIn::No => Err(Error::NotFound),
        OptIn::Unknown => {
            let retry_after = policy.retry_after();
            tracing::warn!(
                gateway = ?gateway_uri,
                retry_after_secs = retry_after.as_secs(),
                "relay unavailable: gateway could not be asked whether it opts in"
            );
            Err(Error::Unavailable(retry_after))
        }
    }
}

fn parse_gateway_uri_from_path(path: &str, default: &GatewayUri) -> Result<GatewayUri, BoxError> {
    if path.is_empty() || path == "/" {
        return Ok(default.clone());
    }

    let path = &path[1..];

    if path.starts_with("http://") || path.starts_with("https://") {
        GatewayUri::from_str(path)
    } else {
        GatewayUri::try_from(Authority::from_str(path)?)
    }
}

/// Exposed for fuzzing the gateway-URI path parser without network I/O.
/// Only compiled under `cfg(fuzzing)`; mirrors what `parse_gateway_uri`
/// feeds the parser for a POST request. Returns `None` where the parser
/// errors.
#[cfg(fuzzing)]
pub fn fuzz_parse_gateway_uri_from_path(path: &str, default: &GatewayUri) -> Option<GatewayUri> {
    parse_gateway_uri_from_path(path, default).ok()
}

fn handle_preflight() -> Response<BoxBody<Bytes, hyper::Error>> {
    let mut res = Response::new(empty());
    *res.status_mut() = hyper::StatusCode::NO_CONTENT;
    res.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    res.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("CONNECT, GET, OPTIONS, POST"),
    );
    res.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Content-Length"),
    );
    res
}

async fn health_check() -> Response<BoxBody<Bytes, hyper::Error>> { Response::new(empty()) }

#[instrument(skip_all)]
async fn handle_ohttp_relay(
    req: Request<LimitedBody>,
    config: &RelayConfig,
    gateway: GatewayUri,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>, Error> {
    let fwd_req = into_forward_req(req, gateway.clone(), &config.sentinel_tag).await?;

    forward_request(fwd_req, config, &gateway).await.map(|res| {
        let (parts, body) = res.into_parts();
        let boxed_body = BoxBody::new(body);
        Response::from_parts(parts, boxed_body)
    })
}

/// Convert an incoming request into a request to forward to the target gateway server.
#[instrument(skip_all)]
async fn into_forward_req(
    req: Request<LimitedBody>,
    gateway_origin: GatewayUri,
    sentinel_tag: &SentinelTag,
) -> Result<Request<BoxBody<Bytes, hyper::Error>>, Error> {
    let (head, body) = req.into_parts();

    if head.method != hyper::Method::POST {
        return Err(Error::MethodNotAllowed);
    }

    if head.headers.get(CONTENT_TYPE) != Some(&EXPECTED_MEDIA_TYPE) {
        return Err(Error::UnsupportedMediaType);
    }

    let mut builder = Request::builder()
        .method(hyper::Method::POST)
        .uri(gateway_origin.rfc_9540_url())
        .header(CONTENT_TYPE, EXPECTED_MEDIA_TYPE);

    if let Some(content_length) = head.headers.get(CONTENT_LENGTH) {
        builder = builder.header(CONTENT_LENGTH, content_length);
    }

    let bytes = body
        .collect()
        .await
        .map_err(|e| {
            if e.is::<LengthLimitError>() {
                Error::PayloadTooLarge
            } else {
                Error::BadRequest(format!("request body could not be read: {e}"))
            }
        })?
        .to_bytes();

    builder = builder.header(sentinel::HEADER_NAME, sentinel_tag.to_header_value());

    builder.body(full(bytes)).map_err(|e| Error::InternalServerError(Box::new(e)))
}

#[instrument(skip_all)]
async fn forward_request(
    req: Request<BoxBody<Bytes, hyper::Error>>,
    config: &RelayConfig,
    gateway: &GatewayUri,
) -> Result<Response<Incoming>, Error> {
    config.client.request(req).await.map_err(|e| {
        // Only failures are logged, and without the client's address, so
        // the relay keeps no record of which gateway a client reached.
        tracing::warn!(gateway = %gateway.to_uri(), error = ?e, "relay failed to reach gateway");
        Error::BadGateway
    })
}

pub(crate) fn empty() -> BoxBody<Bytes, hyper::Error> {
    Empty::<Bytes>::new().map_err(|never| match never {}).boxed()
}

pub(crate) fn full<T: Into<Bytes>>(chunk: T) -> BoxBody<Bytes, hyper::Error> {
    Full::new(chunk.into()).map_err(|never| match never {}).boxed()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Bounds `req`'s body as [`Service`]'s `call` does, for tests that
    /// serve a request without a `Service`.
    fn bounded<B>(req: Request<B>) -> Request<LimitedBody>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        req.map(|body| crate::limit_body(body, MAX_REQUEST_BODY_BYTES))
    }

    /// Collects everything a `tracing_subscriber::fmt` layer writes.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("capture lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("capture lock").clone()).expect("utf8")
        }
    }

    /// A relay config whose client reaches gateways on loopback, where test
    /// gateways listen.
    fn local_relay_config() -> RelayConfig {
        RelayConfig::new(
            GatewayUri::from_static(DEFAULT_GATEWAY),
            HttpClient::reaching_any_address(),
            SentinelTag::new([0; 32]),
            MetricsService::new(None),
            AllowedPurposes::default(),
        )
    }

    /// A gateway that resolves to a loopback address is neither probed nor
    /// forwarded to by a relay serving the public internet, whether named by
    /// address or by a host name, and even if it is known to opt in.
    #[tokio::test]
    async fn gateways_on_loopback_are_not_reached() {
        let mut server = mockito::Server::new_async().await;
        let port = server.socket_address().port();
        let probe = server
            .mock("GET", "/.well-known/ohttp-gateway")
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .expect(0)
            .create_async()
            .await;
        let relayed =
            server.mock("POST", "/.well-known/ohttp-gateway").expect(0).create_async().await;

        let config = RelayConfig::new_with_default_client(
            GatewayUri::from_static(DEFAULT_GATEWAY),
            SentinelTag::new([0; 32]),
            MetricsService::new(None),
            AllowedPurposes::default(),
        );
        let probed = GatewayUri::from_str(&format!("http://127.0.0.1:{port}")).unwrap();
        let pinned = GatewayUri::from_str(&format!("http://localhost:{port}")).unwrap();
        let pinned_v6 = GatewayUri::from_str(&format!("http://[::1]:{port}")).unwrap();
        config.prober.assert_opt_in(&pinned).await.expect("gateway pinned");
        config.prober.assert_opt_in(&pinned_v6).await.expect("gateway pinned");

        for (gateway, want) in [
            (&probed, hyper::StatusCode::SERVICE_UNAVAILABLE),
            (&pinned, hyper::StatusCode::BAD_GATEWAY),
            (&pinned_v6, hyper::StatusCode::BAD_GATEWAY),
        ] {
            let req = Request::post(format!("/{}", gateway.to_uri()))
                .header(CONTENT_TYPE, EXPECTED_MEDIA_TYPE)
                .body(full(vec![0u8; 8]))
                .unwrap();
            let res = serve_ohttp_relay(bounded(req), &config).await.unwrap();
            assert_eq!(res.status(), want, "{gateway:?}");
        }
        probe.assert_async().await;
        relayed.assert_async().await;
    }

    /// A CONNECT tunnel to a gateway known to opt in is not opened when its
    /// name resolves to a loopback address, as a name rebound after the
    /// gateway's opt-in would.
    #[cfg(feature = "connect-bootstrap")]
    #[tokio::test]
    async fn tunnels_do_not_reach_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let internal = tokio::net::TcpListener::bind("localhost:0").await.unwrap();
        let port = internal.local_addr().unwrap().port();
        let service = Service::new(SentinelTag::new([0; 32]), MetricsService::new(None)).await;
        let gateway = GatewayUri::from_str(&format!("https://localhost:{port}")).unwrap();
        service.config.prober.assert_opt_in(&gateway).await.expect("gateway pinned");

        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (io, _) = relay.accept().await.unwrap();
            let service = hyper_util::service::TowerToHyperService::new(service);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(io), service)
                .with_upgrades()
                .await;
        });

        let mut client = tokio::net::TcpStream::connect(relay_addr).await.unwrap();
        let connect =
            format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
        client.write_all(connect.as_bytes()).await.unwrap();
        let mut response = [0u8; 256];
        let _ = client.read(&mut response).await.unwrap();

        let reached =
            tokio::time::timeout(std::time::Duration::from_secs(1), internal.accept()).await;
        server.abort();
        assert!(reached.is_err(), "the tunnel must not connect to loopback");
    }

    /// A gateway that cannot be reached is logged, with the gateway and the
    /// reason, at the default level, and without dumping relay state.
    #[tokio::test]
    async fn unreachable_gateway_is_logged() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let gateway = GatewayUri::from_str(&format!("http://{}", closed.local_addr().unwrap()))
            .expect("valid gateway");
        drop(closed);

        let config = local_relay_config();
        config.prober.assert_opt_in(&gateway).await.expect("gateway pinned");

        let captured = Captured::default();
        let sink = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let req = Request::post(format!("/{}", gateway.to_uri()))
            .header(CONTENT_TYPE, EXPECTED_MEDIA_TYPE)
            .body(full(vec![0u8; 8]))
            .unwrap();
        let res = serve_ohttp_relay(bounded(req), &config).await.unwrap();
        assert_eq!(res.status(), hyper::StatusCode::BAD_GATEWAY);

        let log = captured.text();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("relay failed to reach gateway"), "{log}");
        assert!(log.contains(&gateway.to_uri().to_string()), "gateway missing: {log}");
        assert!(log.contains("ConnectionRefused"), "reason missing: {log}");
        // Span fields must not dump relay state, such as every cached
        // gateway, or the client's request headers.
        assert!(!log.contains("KnownGateways"), "relay state must not be logged: {log}");
        assert!(!log.contains("message/ohttp-req"), "request headers must not be logged: {log}");
    }

    /// A gateway that refuses its probe is reported as not found, while one
    /// that answers it with an error is reported as unavailable, passing on
    /// when to retry, so clients can tell a refusal from a transient failure.
    #[tokio::test]
    async fn gateway_probe_errors_are_passed_to_clients() {
        for (probe_status, probe_retry_after, want_status, want_retry_after) in [
            (404, None, hyper::StatusCode::NOT_FOUND, None),
            (429, Some("120"), hyper::StatusCode::SERVICE_UNAVAILABLE, Some("120")),
            (503, Some("30"), hyper::StatusCode::SERVICE_UNAVAILABLE, Some("30")),
            (500, None, hyper::StatusCode::SERVICE_UNAVAILABLE, Some("5")),
        ] {
            let mut gateway = mockito::Server::new_async().await;
            let mut probe = gateway
                .mock("GET", "/.well-known/ohttp-gateway")
                .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
                .with_status(probe_status);
            if let Some(retry_after) = probe_retry_after {
                probe = probe.with_header("Retry-After", retry_after);
            }
            let probe = probe.create_async().await;
            let gateway = GatewayUri::from_str(&gateway.url()).expect("valid gateway");

            let config = local_relay_config();
            let req = Request::post(format!("/{}", gateway.to_uri()))
                .header(CONTENT_TYPE, EXPECTED_MEDIA_TYPE)
                .body(full(vec![0u8; 8]))
                .unwrap();
            let res = serve_ohttp_relay(bounded(req), &config).await.unwrap();
            probe.assert_async().await;

            assert_eq!(res.status(), want_status, "gateway answered its probe {probe_status}");
            assert_eq!(
                res.headers().get(hyper::header::RETRY_AFTER).map(|v| v.to_str().unwrap()),
                want_retry_after,
                "gateway answered its probe {probe_status}"
            );
        }
    }

    /// A request declaring a body over the limit is refused before its
    /// gateway is probed, so it costs neither a probe nor a probe slot.
    #[tokio::test]
    async fn declared_body_over_limit_is_refused_before_probing() {
        let mut gateway = mockito::Server::new_async().await;
        let probe = gateway
            .mock("GET", "/.well-known/ohttp-gateway")
            .match_query(mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let gateway = GatewayUri::from_str(&gateway.url()).expect("valid gateway");

        let config = local_relay_config();
        let req = Request::post(format!("/{}", gateway.to_uri()))
            .header(CONTENT_TYPE, EXPECTED_MEDIA_TYPE)
            .header(CONTENT_LENGTH, MAX_REQUEST_BODY_BYTES + 1)
            .body(Empty::<Bytes>::new())
            .unwrap();
        let res = serve_ohttp_relay(bounded(req), &config).await.unwrap();

        assert_eq!(res.status(), hyper::StatusCode::PAYLOAD_TOO_LARGE);
        probe.assert_async().await;
    }

    #[test]
    fn gateway_path_whose_host_is_not_an_authority_returns_error() {
        let default = GatewayUri::from_static(DEFAULT_GATEWAY);

        // Userinfo is rejected outright
        assert!(parse_gateway_uri_from_path("/[@j];", &default).is_err());
        assert!(parse_gateway_uri_from_path("/https://[@j];", &default).is_err());
        assert!(parse_gateway_uri_from_path("/user@example.com", &default).is_err());

        // No userinfo, but the host "a[" still cannot take a port
        assert!(parse_gateway_uri_from_path("/a[:]", &default).is_err());
        assert!(parse_gateway_uri_from_path("/https://a[:]", &default).is_err());
    }

    #[test]
    fn short_gateway_path_returns_error() {
        let default = GatewayUri::from_static(DEFAULT_GATEWAY);

        assert!(parse_gateway_uri_from_path("/http:/", &default).is_err());
        assert!(parse_gateway_uri_from_path("/https:/", &default).is_err());
    }

    #[test]
    fn short_gateway_host_and_full_gateway_path_parse() {
        let default = GatewayUri::from_static(DEFAULT_GATEWAY);

        assert_eq!(
            parse_gateway_uri_from_path("/a.io", &default).unwrap(),
            GatewayUri::from_static("https://a.io")
        );
        assert_eq!(
            parse_gateway_uri_from_path("/https://payjo.in", &default).unwrap(),
            GatewayUri::from_static("https://payjo.in")
        );
    }
}
