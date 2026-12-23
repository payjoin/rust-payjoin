//! Combined Payjoin Directory and OHTTP Relay.
//!
//! # TLS crypto provider
//!
//! Every TLS client and server the mailroom builds uses the process-wide
//! default rustls [`CryptoProvider`](rustls::crypto::CryptoProvider) if one
//! is installed, and otherwise aws-lc-rs, which prefers the hybrid
//! post-quantum X25519MLKEM768 key exchange.
//!
//! You can choose your own provider. Depend on `rustls` with the feature for
//! that provider, and install it with
//! [`CryptoProvider::install_default`](rustls::crypto::CryptoProvider::install_default)
//! before calling a `serve` function. With manual TLS, the `tls_config`
//! passed to `serve_manual_tls` decides the provider for incoming
//! connections. A provider without ML-KEM gives up the hybrid post-quantum
//! key exchange.
//!
//! The `payjoin-mailroom` binary installs no provider, so it always uses
//! aws-lc-rs. To run the mailroom with a different provider, build your own
//! binary on this library that installs the provider before serving.

use axum::extract::connect_info::Connected;
use axum::extract::State;
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use axum::serve::IncomingStream;
use axum::Router;
use config::Config;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use rand::Rng;
use tokio_listener::{Listener, SystemOptions, UserOptions};
use tower::{Service, ServiceBuilder};
use tower_http::trace::TraceLayer;
use tracing::info;

use crate::ohttp_relay::SentinelTag;

#[cfg(feature = "access-control")]
pub mod access_control;
pub mod cli;
pub mod config;
pub mod db;
pub mod directory;
pub mod heartbeat;
pub mod key_config;
pub mod metrics;
pub mod middleware;
pub mod ohttp_relay;
#[cfg(feature = "telemetry")]
pub mod telemetry;

use crate::metrics::MetricsService;
use crate::middleware::{track_connections, track_metrics};

/// The rustls `CryptoProvider` for every
/// TLS client and server the mailroom builds.
///
/// This is the process-wide default provider if the application installed
/// one, and otherwise aws-lc-rs, which offers the hybrid post-quantum
/// X25519MLKEM768 key exchange. Configs take the provider explicitly rather
/// than letting rustls pick one, which it cannot do on its own when another
/// crate in the same build also enables ring.
///
/// An installed provider that supports none of rustls's safe default
/// protocol versions cannot build any TLS config, so it is skipped with a
/// warning in favor of aws-lc-rs.
pub(crate) fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    let fallback = || std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let Some(installed) = rustls::crypto::CryptoProvider::get_default().cloned() else {
        return fallback();
    };
    match rustls::ClientConfig::builder_with_provider(installed.clone())
        .with_safe_default_protocol_versions()
    {
        Ok(_) => installed,
        Err(e) => {
            tracing::warn!(
                "Installed rustls CryptoProvider is unusable ({e}); falling back to aws-lc-rs"
            );
            fallback()
        }
    }
}

/// A TLS client config trusting the webpki roots, using `crypto_provider`.
pub(crate) fn webpki_client_config() -> Result<rustls::ClientConfig, rustls::Error> {
    use hyper_rustls::ConfigBuilderExt;

    Ok(rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_webpki_roots()
        .with_no_client_auth())
}

/// A TLS server config for a DER-encoded certificate chain and private key,
/// advertising HTTP/2 and HTTP/1.1 via ALPN. It uses the process-wide default
/// rustls `CryptoProvider` if one is
/// installed, and otherwise aws-lc-rs.
#[cfg(feature = "_manual-tls")]
pub fn tls_server_config(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<axum_server::tls_rustls::RustlsConfig, rustls::Error> {
    let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(config)))
}

/// An HTTPS client for fetching access-control lists, using
/// `crypto_provider`.
#[cfg(feature = "access-control")]
pub(crate) fn http_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder().use_preconfigured_tls(webpki_client_config()?).build()?)
}

/// A request body bounded by [`limit_body`].
pub(crate) type LimitedBody =
    http_body_util::combinators::UnsyncBoxBody<bytes::Bytes, axum::BoxError>;

/// Bounds a request body at `limit` bytes. Each service applies it, with its
/// own limit, to every request it is called with, so the bound holds whether
/// the service runs behind `build_app` or on its own.
///
/// A body that declares more than the limit, through `Content-Length`, fails
/// on its first read without reading anything from the client. Any other body
/// fails once more than the limit has been read. Either way the read fails
/// with a [`http_body_util::LengthLimitError`], and the handler chooses the
/// response.
pub(crate) fn limit_body<B>(body: B, limit: usize) -> LimitedBody
where
    B: hyper::body::Body<Data = bytes::Bytes> + Send + 'static,
    B::Error: Into<axum::BoxError>,
{
    use http_body_util::{BodyExt, Full, Limited};

    if body.size_hint().lower() > limit as u64 {
        // One byte over a zero limit: the first read fails with
        // LengthLimitError, and the client's body is never polled.
        Limited::new(Full::new(bytes::Bytes::from_static(&[0])), 0).boxed_unsync()
    } else {
        Limited::new(body, limit).boxed_unsync()
    }
}

type DirectoryService =
    crate::directory::Service<crate::db::MetricsDb<crate::db::DbServiceAdapter>>;

#[derive(Clone)]
struct Services {
    directory: DirectoryService,
    relay: crate::ohttp_relay::Service,
    metrics: MetricsService,
    #[cfg(feature = "access-control")]
    geoip: Option<std::sync::Arc<access_control::IpFilter>>,
}

pub async fn serve(config: Config, meter_provider: Option<SdkMeterProvider>) -> anyhow::Result<()> {
    // Refuse a bad setting before doing anything else.
    let relay_purposes = relay_purposes(&config)?;
    let sentinel_tag = generate_sentinel_tag();
    let metrics = build_metrics(&config, meter_provider);
    let flush_on_exit = metrics.clone();
    spawn_heartbeat(metrics.clone());

    #[cfg(feature = "access-control")]
    let geoip = init_geoip(&config).await?;

    let directory = init_directory(&config, sentinel_tag, &metrics).await?;

    let services = Services {
        directory,
        relay: crate::ohttp_relay::Service::new_with_purposes(
            sentinel_tag,
            metrics.clone(),
            relay_purposes,
        )
        .await,
        metrics,
        #[cfg(feature = "access-control")]
        geoip,
    };

    pin_gateways(&services.relay, &config).await;
    let app = build_app(services).into_make_service_with_connect_info::<middleware::MaybePeerIp>();

    // EMFILE/ENFILE (file-descriptor exhaustion) is transient. Without
    // sleep_on_errors, tokio_listener treats it as fatal and the axum08
    // accept loop hangs forever (std::future::pending), so a momentary FD
    // spike permanently downs the service until it is manually restarted.
    // Backing off 1s and retrying lets the listener self-heal once
    // descriptors free up (long-polls time out, tunnels close).
    let mut system_options = SystemOptions::default();
    system_options.sleep_on_errors = true;
    let listener =
        Listener::bind(&config.listener, &system_options, &UserOptions::default()).await?;
    info!("Payjoin service listening on {:?}", listener.local_addr());
    tokio::select! {
        served = axum::serve(listener, app) => served?,
        () = shutdown_signal() => info!("Shutdown signal received"),
    }
    flush_on_exit.flush_windows();

    Ok(())
}

/// Serves payjoin-mailroom with manual TLS configuration.
///
/// Binds to `config.listener` (use port 0 to let the OS assign a free port) and returns
/// the actual bound port and a task handle.
///
/// If `tls_config` is provided, the server will use TLS for incoming connections.
/// The `root_store` is used for outgoing relay connections to the gateway.
#[cfg(feature = "_manual-tls")]
pub async fn serve_manual_tls(
    config: Config,
    tls_config: Option<axum_server::tls_rustls::RustlsConfig>,
    root_store: rustls::RootCertStore,
    default_gateway: Option<crate::ohttp_relay::GatewayUri>,
) -> anyhow::Result<(u16, tokio::task::JoinHandle<anyhow::Result<()>>)> {
    // Refuse a bad setting before doing anything else.
    let relay_purposes = relay_purposes(&config)?;
    use std::net::SocketAddr;

    let sentinel_tag = generate_sentinel_tag();
    let metrics = MetricsService::new(None);

    #[cfg(feature = "access-control")]
    let geoip = init_geoip(&config).await?;

    let directory = init_directory(&config, sentinel_tag, &metrics).await?;

    let services = Services {
        directory,
        relay: crate::ohttp_relay::Service::new_with_roots(
            sentinel_tag,
            root_store,
            default_gateway,
            metrics.clone(),
            relay_purposes,
        )
        .await?,
        metrics,
        #[cfg(feature = "access-control")]
        geoip,
    };
    pin_gateways(&services.relay, &config).await;
    let app = build_app(services);

    let addr: SocketAddr = config
        .listener
        .to_string()
        .parse()
        .map_err(|_| anyhow::anyhow!("TLS mode requires a TCP address (e.g., '[::]:8080')"))?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let port = listener.local_addr()?.port();

    let handle = match tls_config {
        Some(tls) => {
            info!("Payjoin service listening on port {} with TLS", port);
            tokio::spawn(async move {
                axum_server::from_tcp_rustls(listener.into_std()?, tls)?
                    .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                    .await
                    .map_err(Into::into)
            })
        }
        None => {
            info!("Payjoin service listening on port {} without TLS", port);
            tokio::spawn(async move {
                axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                    .await
                    .map_err(Into::into)
            })
        }
    };

    Ok((port, handle))
}

/// Serves payjoin-mailroom with ACME-managed TLS certificates.
///
/// Uses `tokio-rustls-acme` to automatically obtain and renew TLS
/// certificates from Let's Encrypt via the TLS-ALPN-01 challenge.
#[cfg(feature = "acme")]
pub async fn serve_acme(
    config: Config,
    meter_provider: Option<SdkMeterProvider>,
) -> anyhow::Result<()> {
    // Refuse a bad setting before doing anything else.
    let relay_purposes = relay_purposes(&config)?;
    use std::net::SocketAddr;
    use std::sync::Arc;

    let acme_config = config
        .acme
        .clone()
        .ok_or_else(|| anyhow::anyhow!("ACME configuration is required for serve_acme"))?;

    let sentinel_tag = generate_sentinel_tag();
    let metrics = build_metrics(&config, meter_provider);
    let flush_on_exit = metrics.clone();
    spawn_heartbeat(metrics.clone());

    #[cfg(feature = "access-control")]
    let geoip = init_geoip(&config).await?;

    let directory = init_directory(&config, sentinel_tag, &metrics).await?;

    let services = Services {
        directory,
        relay: crate::ohttp_relay::Service::new_with_purposes(
            sentinel_tag,
            metrics.clone(),
            relay_purposes,
        )
        .await,
        metrics,
        #[cfg(feature = "access-control")]
        geoip,
    };
    pin_gateways(&services.relay, &config).await;
    let app = build_app(services);

    let addr: SocketAddr = config
        .listener
        .to_string()
        .parse()
        .map_err(|_| anyhow::anyhow!("ACME mode requires a TCP address (e.g., '[::]:443')"))?;

    let acme = acme_config.into_rustls_config(&config.storage_dir);
    let mut state = acme.state();
    // Advertise HTTP/2 in ALPN so peer relays multiplex their forwarded
    // requests over a single connection instead of one per concurrent
    // long-poll. tokio-rustls-acme only injects the `acme-tls/1` challenge
    // protocol, so application ALPN must be set here. Without this the server
    // config negotiates no protocol and clients fall back to HTTP/1.1.
    let mut server_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(state.resolver());
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let rustls_config = Arc::new(server_config);
    let acceptor = state.axum_acceptor(rustls_config);

    // Drive ACME cert renewal in background
    tokio::spawn(async move {
        use tokio_stream::StreamExt;
        loop {
            match state.next().await {
                Some(Ok(ok)) => info!("ACME event: {:?}", ok),
                Some(Err(err)) => tracing::error!("ACME error: {:?}", err),
                None => break,
            }
        }
    });

    info!("Payjoin service listening on {} with ACME TLS", addr);
    let server = axum_server::bind(addr)
        .acceptor(acceptor)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>());
    tokio::select! {
        served = server => served?,
        () = shutdown_signal() => info!("Shutdown signal received"),
    }
    flush_on_exit.flush_windows();
    Ok(())
}

/// Generate random sentinel tag at startup.
/// The relay and directory share this tag in a best-effort attempt
/// at detecting self loops.
fn generate_sentinel_tag() -> SentinelTag { SentinelTag::new(rand::thread_rng().r#gen()) }

/// Builds the metrics service for a server process.
///
/// Precise instruments always stay in-process. When an export provider is
/// present, the only instruments registered on it are the coarse
/// settled-window gauges: nothing precise or live leaves the operator
/// boundary.
fn build_metrics(config: &Config, export_provider: Option<SdkMeterProvider>) -> MetricsService {
    match export_provider {
        Some(provider) =>
            MetricsService::with_export(&provider).with_persisted_windows(&config.storage_dir),
        None => MetricsService::new(None),
    }
}

/// Logs connection pressure once a minute for as long as the runtime lives.
fn spawn_heartbeat(metrics: MetricsService) {
    tokio::spawn(heartbeat::run(metrics, || tokio::time::sleep(heartbeat::HEARTBEAT_INTERVAL)));
}

/// Pin the configured gateways on `relay`, before it serves any request.
async fn pin_gateways(relay: &crate::ohttp_relay::Service, config: &Config) {
    let pinned = &config.ohttp_relay.pinned_gateways;
    if !pinned.is_empty() {
        info!("Pinning OHTTP gateways: {pinned:?}");
    }
    relay.pin_gateways(pinned).await;
}

/// The gateway purposes the relay forwards to: BIP77 plus any configured.
fn relay_purposes(config: &Config) -> anyhow::Result<crate::ohttp_relay::AllowedPurposes> {
    Ok(crate::ohttp_relay::AllowedPurposes::new(&config.ohttp_relay.extra_allowed_purposes)?)
}

/// Resolves on SIGINT or SIGTERM, the signals a terminal and systemd use to
/// stop the service. Returning from the serve loop instead of dying in the
/// default handler gives the weekly buckets a chance to reach disk.
async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                terminate.recv().await;
            }
            Err(err) => {
                tracing::warn!(%err, "SIGTERM handler unavailable");
                std::future::pending::<()>().await
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = interrupt => {}
        () = terminate => {}
    }
}

impl Connected<IncomingStream<'_, Listener>> for middleware::MaybePeerIp {
    fn connect_info(stream: IncomingStream<'_, Listener>) -> Self {
        let ip = match stream.remote_addr() {
            tokio_listener::SomeSocketAddr::Tcp(addr) => Some(addr.ip()),
            _ => None,
        };
        Self(ip)
    }
}

async fn init_directory(
    config: &Config,
    sentinel_tag: SentinelTag,
    metrics: &MetricsService,
) -> anyhow::Result<DirectoryService> {
    let files_db =
        crate::db::FilesDb::init(config.timeout, config.storage_dir.clone(), config.mailbox_ttl)
            .await?;
    files_db.spawn_background_prune().await;
    let db = crate::db::MetricsDb::new(crate::db::DbServiceAdapter::new(files_db), metrics.clone());

    let ohttp_keys_dir = config.storage_dir.join("ohttp-keys");
    let ohttp_config = init_ohttp_config(&ohttp_keys_dir)?;

    let v1 = if config.v1.is_some() {
        #[cfg(feature = "access-control")]
        let blocked = init_blocked_addresses(config).await?;
        #[cfg(not(feature = "access-control"))]
        let blocked = None;
        Some(crate::directory::V1::new(blocked))
    } else {
        None
    };
    Ok(crate::directory::Service::new(db, ohttp_config.into(), sentinel_tag, v1))
}

#[cfg(feature = "access-control")]
async fn init_geoip(
    config: &Config,
) -> anyhow::Result<Option<std::sync::Arc<access_control::IpFilter>>> {
    match &config.access_control {
        Some(ac_config) => {
            let gi = access_control::IpFilter::from_config(ac_config, &config.storage_dir).await?;
            info!("GeoIP access control enabled");
            Ok(Some(std::sync::Arc::new(gi)))
        }
        None => Ok(None),
    }
}

#[cfg(feature = "access-control")]
async fn init_blocked_addresses(
    config: &Config,
) -> anyhow::Result<Option<crate::directory::BlockedAddresses>> {
    let v1_config = match &config.v1 {
        Some(c) => c,
        None => return Ok(None),
    };

    // Neither file nor URL configured
    if v1_config.blocked_addresses_path.is_none() && v1_config.blocked_addresses_url.is_none() {
        return Ok(None);
    }

    // Load initial addresses from file if available
    let blocked = match &v1_config.blocked_addresses_path {
        Some(path) => {
            let text = access_control::load_blocked_address_text(path)?;
            let ba = crate::directory::BlockedAddresses::from_address_lines(&text);
            info!("Loaded blocked addresses from {}", path.display());
            ba
        }
        None => crate::directory::BlockedAddresses::empty(),
    };

    // If URL configured, try initial fetch and spawn background updater
    if let Some(url) = &v1_config.blocked_addresses_url {
        let cache_path = config.storage_dir.join("blocked_addresses_cache.txt");
        let refresh = std::time::Duration::from_secs(
            v1_config.blocked_addresses_refresh_secs.unwrap_or(86400),
        );

        // Try initial fetch; fall back to cache on any failure, including
        // failing to build the client, so startup does not depend on it.
        let client = match http_client() {
            Ok(client) => client,
            Err(e) => {
                tracing::error!(
                    "Failed to build address list client, blocked addresses will not refresh: {e}"
                );
                load_address_cache(&cache_path, &blocked).await;
                return Ok(Some(blocked));
            }
        };
        match client.get(url).send().await.and_then(|r| r.error_for_status()) {
            Ok(resp) => match resp.text().await {
                Ok(body) => {
                    if let Err(e) = std::fs::write(&cache_path, &body) {
                        tracing::warn!("Failed to write address cache: {e}");
                    }
                    let count = blocked.update_from_lines(&body).await;
                    info!("Fetched {count} blocked addresses from URL");
                }
                Err(e) => {
                    tracing::warn!("Failed to read address list response: {e}");
                    load_address_cache(&cache_path, &blocked).await;
                }
            },
            Err(e) => {
                tracing::warn!("Failed to fetch address list: {e}");
                load_address_cache(&cache_path, &blocked).await;
            }
        }

        access_control::spawn_address_list_updater(
            client,
            url.clone(),
            refresh,
            cache_path,
            blocked.clone(),
        );
    }

    Ok(Some(blocked))
}

#[cfg(feature = "access-control")]
async fn load_address_cache(
    cache_path: &std::path::Path,
    blocked: &crate::directory::BlockedAddresses,
) {
    if cache_path.exists() {
        match access_control::load_blocked_address_text(cache_path) {
            Ok(text) => {
                let count = blocked.update_from_lines(&text).await;
                info!("Loaded {count} blocked addresses from cache");
            }
            Err(e) => tracing::warn!("Failed to load address cache: {e}"),
        }
    }
}

fn init_ohttp_config(
    ohttp_keys_dir: &std::path::Path,
) -> anyhow::Result<crate::key_config::ServerKeyConfig> {
    std::fs::create_dir_all(ohttp_keys_dir)?;
    crate::key_config::load_or_create_server_config(ohttp_keys_dir)
}

fn build_app(services: Services) -> Router {
    let metrics = services.metrics.clone();

    #[cfg(feature = "access-control")]
    let geoip = services.geoip.clone();

    #[allow(unused_mut)]
    let mut router = Router::new()
        .fallback(route_request)
        .layer(
            ServiceBuilder::new()
                .layer(TraceLayer::new_for_http())
                .layer(axum::middleware::from_fn_with_state(metrics.clone(), track_metrics))
                .layer(axum::middleware::from_fn_with_state(metrics, track_connections)),
        )
        .with_state(services);

    #[cfg(feature = "access-control")]
    {
        router = router
            .layer(axum::middleware::from_fn(middleware::check_geoip))
            .layer(axum::Extension(geoip));
    }

    router
}

async fn route_request(
    State(mut services): State<Services>,
    mut req: axum::extract::Request,
) -> Response {
    if is_relay_request(&req) {
        if let Some(ip) = middleware::peer_ip(req.extensions()) {
            req.extensions_mut().insert(crate::ohttp_relay::ClientAddr(ip));
        }
        match services.relay.call(req).await {
            Ok(res) => res.into_response(),
            Err(e) => (axum::http::StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
        }
    } else {
        // The directory service handles all other requests (including 404)
        match services.directory.call(req).await {
            Ok(res) => res.into_response(),
            Err(e) =>
                (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }
}

/// Determines if a request should be routed to the OHTTP relay service.
///
/// Routing rules:
/// - `(OPTIONS, _)` => CORS preflight handling
/// - `(CONNECT, _)` => OHTTP bootstrap tunneling
/// - `(POST, "/")` => relay to default gateway (needed for backwards-compatibility only)
/// - `(POST, /http(s)://...)` => RFC 9540 opt-in gateway specified in path
/// - `(GET, /http(s)://...)` => OHTTP bootstrap via WebSocket with opt-in gateway
fn is_relay_request(req: &axum::extract::Request) -> bool {
    let method = req.method();
    let path = req.uri().path();

    match (method, path) {
        (&Method::OPTIONS, _) | (&Method::CONNECT, _) | (&Method::POST, "/") => true,
        (&Method::POST, p) | (&Method::GET, p)
            if p.starts_with("/http://") || p.starts_with("/https://") =>
            true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum_server::tls_rustls::RustlsConfig;
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
    use payjoin_test_utils::{http_agent, local_cert_key, wait_for_service_ready};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::RootCertStore;
    use tempfile::tempdir;

    use super::*;
    use crate::metrics::{HTTP_REQUESTS_IN_FLIGHT, HTTP_REQUESTS_STARTED, HTTP_REQUESTS_TOTAL};

    fn test_tls_config(cert_der: Vec<u8>, key_der: Vec<u8>) -> RustlsConfig {
        let key = PrivateKeyDer::try_from(key_der).expect("valid private key DER");
        tls_server_config(vec![CertificateDer::from(cert_der)], key).expect("valid TLS config")
    }

    fn test_config(storage_dir: &std::path::Path) -> Config {
        Config::new(
            "[::]:0".parse().expect("valid listener address"),
            storage_dir.to_path_buf(),
            Duration::from_secs(2),
            None,
        )
    }

    async fn start_service(
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
    ) -> (u16, tokio::task::JoinHandle<anyhow::Result<()>>, tempfile::TempDir) {
        let tempdir = tempdir().unwrap();
        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der.clone())).unwrap();
        let tls_config = test_tls_config(cert_der, key_der);

        let (port, handle) =
            serve_manual_tls(test_config(tempdir.path()), Some(tls_config), root_store, None)
                .await
                .unwrap();
        (port, handle, tempdir)
    }

    /// Serves one request to `/health` from a fresh instance whose
    /// access-control policy blocks `blocked_ips`, over TLS or in the clear,
    /// and reports the status it answered with.
    #[cfg(feature = "access-control")]
    async fn health_status(tls: bool, blocked_ips: &[&str]) -> axum::http::StatusCode {
        let tempdir = tempdir().unwrap();
        let mut config = test_config(tempdir.path());
        config.access_control = Some(crate::config::AccessControlConfig {
            blocked_ips: blocked_ips.iter().map(|ip| ip.to_string()).collect(),
            ..Default::default()
        });

        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();
        let tls_config = match tls {
            true => Some(test_tls_config(cert_der.clone(), key_der)),
            false => None,
        };
        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der.clone())).unwrap();

        let (port, _handle) = serve_manual_tls(config, tls_config, root_store, None).await.unwrap();

        let scheme = if tls { "https" } else { "http" };
        http_agent(cert_der)
            .unwrap()
            .get(format!("{scheme}://localhost:{port}/health"))
            .send()
            .await
            .expect("request should complete")
            .status()
    }

    #[cfg(feature = "access-control")]
    #[tokio::test]
    async fn geoip_policy_is_enforced_on_the_manual_serve_paths() {
        use axum::http::StatusCode;

        for tls in [true, false] {
            // 192.0.2.0/24 is TEST-NET-1, which no loopback client falls in.
            assert_eq!(
                health_status(tls, &["192.0.2.0/24"]).await,
                StatusCode::OK,
                "a peer outside the blocked range must be served (tls: {tls})"
            );
            assert_eq!(
                health_status(tls, &["0.0.0.0/0", "::/0"]).await,
                StatusCode::FORBIDDEN,
                "a blocked source address must be refused (tls: {tls})"
            );
        }
    }

    /// With no process-wide default installed, every TLS client and server
    /// the mailroom builds takes aws-lc-rs, so it must rank the hybrid
    /// post-quantum group first. A rustls client sends a full key share only
    /// for its first group. When that group is the hybrid X25519MLKEM768, it
    /// also sends the X25519 component as a separate share, so a peer that
    /// supports ML-KEM can choose the hybrid group, and one that does not
    /// can fall back to X25519 without a HelloRetryRequest.
    #[test]
    fn crypto_provider_prefers_hybrid_post_quantum_key_exchange() {
        let preferred = crypto_provider().kx_groups.first().map(|group| group.name());
        assert_eq!(preferred, Some(rustls::NamedGroup::X25519MLKEM768));
    }

    #[tokio::test]
    async fn tls_handshake_negotiates_hybrid_post_quantum_key_exchange() {
        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();

        let (port, _handle, _tempdir) = start_service(cert_der.clone(), key_der).await;
        let base_url = format!("https://localhost:{port}");
        wait_for_service_ready(&base_url, Arc::new(http_agent(cert_der.clone()).unwrap()))
            .await
            .unwrap();

        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der)).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

        let tcp = tokio::net::TcpStream::connect(("localhost", port)).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = connector.connect(server_name, tcp).await.expect("TLS handshake");

        let (_, connection) = tls.get_ref();
        assert_eq!(connection.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(
            connection.negotiated_key_exchange_group().map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
        );
    }

    #[tokio::test]
    async fn self_loop_request_is_rejected() {
        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();

        let (port, _handle, _tempdir) = start_service(cert_der.clone(), key_der).await;

        let client = Arc::new(http_agent(cert_der.clone()).unwrap());
        let base_url = format!("https://localhost:{}", port);
        wait_for_service_ready(&base_url, client.clone()).await.unwrap();

        // Make a request through the relay that targets this same instance's directory.
        // The path format is /{gateway_url} where gateway_url points back to ourselves.
        let ohttp_req_url = format!("{base_url}/{base_url}");

        let response = client
            .post(&ohttp_req_url)
            .header("Content-Type", "message/ohttp-req")
            .body(vec![0u8; 100])
            .send()
            .await
            .expect("request should complete");

        assert_eq!(
            response.status(),
            axum::http::StatusCode::FORBIDDEN,
            "self-loop request should be rejected with 403 Forbidden"
        );
    }

    #[tokio::test]
    async fn cross_instance_request_is_accepted() {
        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();

        let (relay_port, _relay_handle, _relay_tempdir) =
            start_service(cert_der.clone(), key_der.clone()).await;
        let (directory_port, _directory_handle, _directory_tempdir) =
            start_service(cert_der.clone(), key_der).await;

        let client = Arc::new(http_agent(cert_der).unwrap());
        let relay_url = format!("https://localhost:{}", relay_port);
        let directory_url = format!("https://localhost:{}", directory_port);

        wait_for_service_ready(&relay_url, client.clone()).await.unwrap();
        wait_for_service_ready(&directory_url, client.clone()).await.unwrap();

        // Make a request through the relay instance to the directory instance.
        // Since they're different instances with different sentinel tags, this should work.
        let ohttp_req_url = format!("{}/{}", relay_url, directory_url);

        let response = client
            .post(&ohttp_req_url)
            .header("Content-Type", "message/ohttp-req")
            .body(vec![0u8; 100])
            .send()
            .await
            .expect("request should complete");

        // The request may fail for other reasons (invalid OHTTP body), but not due to self-loop.
        assert_ne!(
            response.status(),
            axum::http::StatusCode::FORBIDDEN,
            "cross-instance request should not be rejected as forbidden"
        );
    }

    /// Relays one request, from an instance configured with
    /// `extra_allowed_purposes`, to a mock gateway that declares only
    /// `Example v0 …`. Returns the relay's status and whether the request
    /// reached the gateway.
    async fn relay_to_gateway_declaring_other_purpose(
        extra_allowed_purposes: Vec<String>,
    ) -> (axum::http::StatusCode, bool) {
        const OTHER_PURPOSE: &[u8] = b"Example v0 5f0a2b6e-6c1d-4f8a-9d3e-2b7c1a0e4d5f";

        let mut gateway = mockito::Server::new_async().await;
        let mut purposes_body = (1 + OTHER_PURPOSE.len() as u16).to_be_bytes().to_vec();
        purposes_body.push(OTHER_PURPOSE.len() as u8);
        purposes_body.extend_from_slice(OTHER_PURPOSE);
        let _purposes = gateway
            .mock("GET", "/.well-known/ohttp-gateway")
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header("content-type", "application/x-ohttp-allowed-purposes")
            .with_body(purposes_body)
            .create_async()
            .await;
        let relayed = gateway
            .mock("POST", "/.well-known/ohttp-gateway")
            .with_header("content-type", "message/ohttp-res")
            .with_body("response")
            .create_async()
            .await;

        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();
        let tempdir = tempdir().unwrap();
        let mut config = test_config(tempdir.path());
        config.ohttp_relay.extra_allowed_purposes = extra_allowed_purposes;
        let tls_config = test_tls_config(cert_der.clone(), key_der);
        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der.clone())).unwrap();
        let (port, _handle) =
            serve_manual_tls(config, Some(tls_config), root_store, None).await.unwrap();

        let client = Arc::new(http_agent(cert_der).unwrap());
        let relay_url = format!("https://localhost:{port}");
        wait_for_service_ready(&relay_url, client.clone()).await.unwrap();

        let status = client
            .post(format!("{relay_url}/{}", gateway.url()))
            .header("Content-Type", "message/ohttp-req")
            .body(vec![0u8; 100])
            .send()
            .await
            .expect("request should complete")
            .status();
        (status, relayed.matched_async().await)
    }

    #[tokio::test]
    async fn configured_purposes_reach_the_relay() {
        let (status, reached) = relay_to_gateway_declaring_other_purpose(vec![
            "Example v0 5f0a2b6e-6c1d-4f8a-9d3e-2b7c1a0e4d5f".to_string(),
        ])
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(reached, "a gateway declaring a configured purpose must be reached");

        let (status, reached) = relay_to_gateway_declaring_other_purpose(Vec::new()).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        assert!(!reached, "without the setting, only BIP77 gateways are reached");
    }

    /// Relays one request to a mock gateway that does not opt in, from an
    /// instance that pins it or not. Returns the relay's status and whether
    /// the request reached the gateway.
    async fn relay_to_gateway_without_opt_in(pin: bool) -> (axum::http::StatusCode, bool) {
        let mut gateway = mockito::Server::new_async().await;
        let _probe = gateway
            .mock("GET", "/.well-known/ohttp-gateway")
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_status(404)
            .create_async()
            .await;
        let relayed = gateway
            .mock("POST", "/.well-known/ohttp-gateway")
            .with_header("content-type", "message/ohttp-res")
            .with_body("response")
            .create_async()
            .await;

        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();
        let tempdir = tempdir().unwrap();
        let mut config = test_config(tempdir.path());
        if pin {
            config.ohttp_relay.pinned_gateways = vec![gateway.url().parse().unwrap()];
        }
        let tls_config = test_tls_config(cert_der.clone(), key_der);
        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der.clone())).unwrap();
        let (port, _handle) =
            serve_manual_tls(config, Some(tls_config), root_store, None).await.unwrap();

        let client = Arc::new(http_agent(cert_der).unwrap());
        let relay_url = format!("https://localhost:{port}");
        wait_for_service_ready(&relay_url, client.clone()).await.unwrap();

        let status = client
            .post(format!("{relay_url}/{}", gateway.url()))
            .header("Content-Type", "message/ohttp-req")
            .body(vec![0u8; 100])
            .send()
            .await
            .expect("request should complete")
            .status();
        (status, relayed.matched_async().await)
    }

    #[tokio::test]
    async fn pinned_gateways_are_relayed_without_opting_in() {
        let (status, reached) = relay_to_gateway_without_opt_in(true).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(reached, "a pinned gateway must be reached");

        let (status, reached) = relay_to_gateway_without_opt_in(false).await;
        assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
        assert!(!reached, "an unpinned gateway that does not opt in must not be reached");
    }

    /// A client with as many probes in flight as one client may have is
    /// refused a third probe, even of a gateway that opts in, and told to
    /// retry shortly. The relay tells clients apart by the peer address the
    /// listener attached to the request.
    #[tokio::test]
    async fn one_client_is_limited_in_how_many_probes_it_runs() {
        use axum::body::Body;
        use axum::extract::ConnectInfo;
        use axum::http::Request;
        use tower::ServiceExt;

        let mut gateway = mockito::Server::new_async().await;
        let _probe = gateway
            .mock("GET", "/.well-known/ohttp-gateway")
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header("content-type", "application/x-ohttp-allowed-purposes")
            .with_body(b"\x00\x2b\x2aBIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e")
            .create_async()
            .await;

        let tempdir = tempdir().unwrap();
        let config = test_config(tempdir.path());
        let sentinel_tag = generate_sentinel_tag();
        let metrics = MetricsService::new(None);
        // A relay built with its own roots reaches gateways on loopback.
        let relay = crate::ohttp_relay::Service::new_with_roots(
            sentinel_tag,
            RootCertStore::empty(),
            None,
            metrics.clone(),
            crate::ohttp_relay::AllowedPurposes::default(),
        )
        .await
        .unwrap();
        let app = build_app(Services {
            directory: init_directory(&config, sentinel_tag, &metrics).await.unwrap(),
            relay,
            metrics,
            #[cfg(feature = "access-control")]
            geoip: None,
        });

        let relay = |gateway: String| {
            let app = app.clone();
            let peer: std::net::SocketAddr = "8.8.8.8:40000".parse().unwrap();
            let mut req = Request::post(format!("/{gateway}"))
                .header("Content-Type", "message/ohttp-req")
                .body(Body::from(vec![0u8; 100]))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            ServiceExt::<Request<Body>>::oneshot(app, req)
        };

        let mut silent = Vec::new();
        for _ in 0..2 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            silent.push(tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    held.push(stream);
                }
            }));
            tokio::spawn(relay(url));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;

        let res = relay(gateway.url()).await.unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let retry_after: u64 = res.headers()["retry-after"].to_str().unwrap().parse().unwrap();
        assert!((1..=5).contains(&retry_after), "retry shortly, not after {retry_after} s");
        for task in silent {
            task.abort();
        }
    }

    /// The relay bounds the forwarded body: an over-limit request is rejected
    /// with 413 before it is buffered or forwarded; a body at the limit still
    /// reaches the gateway.
    async fn relay_body_of_size(body_len: usize) -> (axum::http::StatusCode, bool) {
        const OTHER_PURPOSE: &[u8] = b"Example v0 5f0a2b6e-6c1d-4f8a-9d3e-2b7c1a0e4d5f";

        let mut gateway = mockito::Server::new_async().await;
        let mut purposes_body = (1 + OTHER_PURPOSE.len() as u16).to_be_bytes().to_vec();
        purposes_body.push(OTHER_PURPOSE.len() as u8);
        purposes_body.extend_from_slice(OTHER_PURPOSE);
        let _purposes = gateway
            .mock("GET", "/.well-known/ohttp-gateway")
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header("content-type", "application/x-ohttp-allowed-purposes")
            .with_body(purposes_body)
            .create_async()
            .await;
        let relayed = gateway
            .mock("POST", "/.well-known/ohttp-gateway")
            .with_header("content-type", "message/ohttp-res")
            .with_body("response")
            .create_async()
            .await;

        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();
        let tempdir = tempdir().unwrap();
        let mut config = test_config(tempdir.path());
        config.ohttp_relay.extra_allowed_purposes =
            vec![String::from_utf8(OTHER_PURPOSE.to_vec()).unwrap()];
        let tls_config = test_tls_config(cert_der.clone(), key_der);
        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der.clone())).unwrap();
        let (port, _handle) =
            serve_manual_tls(config, Some(tls_config), root_store, None).await.unwrap();

        let client = Arc::new(http_agent(cert_der).unwrap());
        let relay_url = format!("https://localhost:{port}");
        wait_for_service_ready(&relay_url, client.clone()).await.unwrap();

        let status = client
            .post(format!("{relay_url}/{}", gateway.url()))
            .header("Content-Type", "message/ohttp-req")
            .body(vec![0u8; body_len])
            .send()
            .await
            .expect("request should complete")
            .status();
        (status, relayed.matched_async().await)
    }

    #[tokio::test]
    async fn relay_rejects_body_over_limit_before_forwarding() {
        let (status, reached) =
            relay_body_of_size(crate::ohttp_relay::MAX_REQUEST_BODY_BYTES + 1).await;
        assert_eq!(status, axum::http::StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!reached, "an over-limit body must be rejected before it reaches the gateway");
    }

    #[tokio::test]
    async fn relay_forwards_body_at_limit() {
        let (status, reached) =
            relay_body_of_size(crate::ohttp_relay::MAX_REQUEST_BODY_BYTES).await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(reached, "a body at the limit must still reach the gateway");
    }

    /// A client holding as many bootstrap tunnels as one client may is
    /// refused another, while a client at another address still gets one.
    /// The relay tells clients apart by the peer address the listener
    /// attached to the request.
    #[cfg(feature = "connect-bootstrap")]
    #[tokio::test]
    async fn one_client_is_limited_in_how_many_tunnels_it_holds() {
        use std::net::SocketAddr;

        use axum::extract::ConnectInfo;
        use axum::http::Request;
        use hyper::body::Incoming;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tower::ServiceExt;

        use crate::ohttp_relay::bootstrap::MAX_TUNNELS_PER_CLIENT;

        /// Serve `app` as the listener does, with upgrades, attaching `peer`
        /// to every request as the address of its connection.
        async fn listen_as(app: Router, peer: SocketAddr) -> SocketAddr {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let app = app.clone();
                    let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                        req.extensions_mut().insert(ConnectInfo(peer));
                        ServiceExt::<Request<Incoming>>::oneshot(app.clone(), req)
                    });
                    tokio::spawn(
                        hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                            .with_upgrades(),
                    );
                }
            });
            addr
        }

        /// Ask the relay at `relay` for a tunnel to `gateway`, and return the
        /// status it answers with and the connection.
        async fn open_tunnel(relay: SocketAddr, gateway: SocketAddr) -> (u16, TcpStream) {
            let mut stream = TcpStream::connect(relay).await.unwrap();
            let request = format!("CONNECT {gateway} HTTP/1.1\r\nHost: {gateway}\r\n\r\n");
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let status = head.split(' ').nth(1).unwrap().parse().unwrap();
            (status, stream)
        }

        // A gateway that holds every tunnel open.
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = gateway.accept().await {
                held.push(stream);
            }
        });

        let tempdir = tempdir().unwrap();
        let config = test_config(tempdir.path());
        let sentinel_tag = generate_sentinel_tag();
        let metrics = MetricsService::new(None);
        // The gateway is the relay's default, so no probe asks it whether it
        // opts in, and a relay built with its own roots reaches it on
        // loopback.
        let relay = crate::ohttp_relay::Service::new_with_roots(
            sentinel_tag,
            RootCertStore::empty(),
            Some(format!("https://{gateway_addr}").parse().unwrap()),
            metrics.clone(),
            crate::ohttp_relay::AllowedPurposes::default(),
        )
        .await
        .unwrap();
        let app = build_app(Services {
            directory: init_directory(&config, sentinel_tag, &metrics).await.unwrap(),
            relay,
            metrics,
            #[cfg(feature = "access-control")]
            geoip: None,
        });
        let first = listen_as(app.clone(), "8.8.8.8:40000".parse().unwrap()).await;
        let second = listen_as(app, "9.9.9.9:40000".parse().unwrap()).await;

        let mut tunnels = Vec::new();
        for _ in 0..MAX_TUNNELS_PER_CLIENT {
            let (status, tunnel) = open_tunnel(first, gateway_addr).await;
            assert_eq!(status, 200, "a client gets tunnels up to its limit");
            tunnels.push(tunnel);
        }
        let (status, _) = open_tunnel(first, gateway_addr).await;
        assert_eq!(status, 503, "a client is refused a tunnel past its limit");
        let (status, _tunnel) = open_tunnel(second, gateway_addr).await;
        assert_eq!(status, 200, "another client still gets a tunnel");
        holder.abort();
    }

    #[tokio::test]
    async fn middleware_records_metrics() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone()).build();
        let provider = SdkMeterProvider::builder().with_reader(reader).build();

        let tempdir = tempdir().unwrap();
        let config = Config::new(
            "[::]:0".parse().expect("valid listener address"),
            tempdir.path().to_path_buf(),
            Duration::from_secs(2),
            None,
        );

        let sentinel_tag = generate_sentinel_tag();
        let metrics = MetricsService::new(Some(provider.clone()));
        let services = Services {
            directory: init_directory(&config, sentinel_tag, &metrics).await.unwrap(),
            relay: crate::ohttp_relay::Service::new(sentinel_tag, metrics.clone()).await,
            metrics,
            #[cfg(feature = "access-control")]
            geoip: None,
        };

        let app = build_app(services);

        let request = Request::builder().method("GET").uri("/health").body(Body::empty()).unwrap();
        let response = ServiceExt::<Request<Body>>::oneshot(app, request).await.unwrap();
        assert_eq!(response.status(), 200);

        provider.force_flush().expect("flush failed");

        let finished = exporter.get_finished_metrics().expect("metrics");
        let metric_names: Vec<&str> = finished
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .map(|m| m.name())
            .collect();
        assert!(metric_names.contains(&HTTP_REQUESTS_TOTAL), "missing http_requests_total");
        assert!(
            metric_names.contains(&HTTP_REQUESTS_STARTED),
            "missing http_requests_started_total"
        );
        assert!(metric_names.contains(&HTTP_REQUESTS_IN_FLIGHT), "missing http_requests_in_flight");
    }

    #[tokio::test]
    async fn middleware_bounds_endpoint_labels_in_metrics() {
        use axum::body::Body;
        use axum::http::Request;
        use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
        use tower::ServiceExt;

        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone()).build();
        let provider = SdkMeterProvider::builder().with_reader(reader).build();

        let tempdir = tempdir().unwrap();
        let config = Config::new(
            "[::]:0".parse().expect("valid listener address"),
            tempdir.path().to_path_buf(),
            Duration::from_secs(2),
            None,
        );

        let sentinel_tag = generate_sentinel_tag();
        let metrics = MetricsService::new(Some(provider.clone()));
        let services = Services {
            directory: init_directory(&config, sentinel_tag, &metrics).await.unwrap(),
            relay: crate::ohttp_relay::Service::new(sentinel_tag, metrics.clone()).await,
            metrics,
            #[cfg(feature = "access-control")]
            geoip: None,
        };

        let app = build_app(services);

        // A 13-char bech32 mailbox id collapses to the /{mailbox} template,
        // keeping the id itself out of the metric label.
        let short_id = payjoin::directory::ShortId([0u8; 8]).to_string();
        let mailbox_uri = format!("/{short_id}");
        let mailbox_req =
            Request::builder().method("GET").uri(&mailbox_uri).body(Body::empty()).unwrap();
        let _ = ServiceExt::<Request<Body>>::oneshot(app.clone(), mailbox_req).await.unwrap();

        // A scanner-style path is not a known template, so it must collapse to
        // `other` rather than leak a client-controlled, unbounded label value.
        let scanner_req =
            Request::builder().method("GET").uri("/wp-login.php").body(Body::empty()).unwrap();
        let _ = ServiceExt::<Request<Body>>::oneshot(app, scanner_req).await.unwrap();

        provider.force_flush().expect("flush failed");

        let finished = exporter.get_finished_metrics().expect("metrics");
        let endpoint_attrs: Vec<String> = finished
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .filter(|m| m.name() == HTTP_REQUESTS_TOTAL)
            .flat_map(|m| match m.data() {
                AggregatedMetrics::U64(MetricData::Sum(sum)) => sum
                    .data_points()
                    .flat_map(|dp| dp.attributes())
                    .filter_map(|kv| {
                        if kv.key.as_str() == "endpoint" {
                            Some(kv.value.to_string())
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>(),
                _ => vec![],
            })
            .collect();

        const ALLOWED: &[&str] = &[
            "/{mailbox}",
            "/{gateway}",
            "/",
            "/health",
            "/ohttp-keys",
            "/.well-known/ohttp-gateway",
            "other",
        ];
        assert!(
            endpoint_attrs.iter().all(|ep| ALLOWED.contains(&ep.as_str())),
            "endpoint labels must stay within the bounded set, got: {endpoint_attrs:?}"
        );
        assert!(
            endpoint_attrs.iter().any(|ep| ep == "/{mailbox}"),
            "mailbox request should record the /{{mailbox}} template, got: {endpoint_attrs:?}"
        );
        assert!(
            endpoint_attrs.iter().any(|ep| ep == "other"),
            "scanner path should collapse to `other`, got: {endpoint_attrs:?}"
        );
        assert!(
            endpoint_attrs.iter().all(|ep| !ep.contains(&short_id)),
            "actual short ID value must not appear in metrics"
        );
    }

    /// The gateway sends its errors inside a `200`, so the metric records
    /// the status inside the encapsulated response.
    #[tokio::test]
    async fn metrics_record_the_gateway_inner_status() {
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt;
        use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
        use tower::ServiceExt;

        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone()).build();
        let provider = SdkMeterProvider::builder().with_reader(reader).build();
        let tempdir = tempdir().unwrap();
        let config = test_config(tempdir.path());
        let sentinel_tag = generate_sentinel_tag();
        let metrics = MetricsService::new(Some(provider.clone()));
        let services = Services {
            directory: init_directory(&config, sentinel_tag, &metrics).await.unwrap(),
            relay: crate::ohttp_relay::Service::new(sentinel_tag, metrics.clone()).await,
            metrics,
            #[cfg(feature = "access-control")]
            geoip: None,
        };
        let app = build_app(services);

        let keys_req = Request::builder().uri("/ohttp-keys").body(Body::empty()).unwrap();
        let keys = ServiceExt::<Request<Body>>::oneshot(app.clone(), keys_req).await.unwrap();
        let keys = keys.into_body().collect().await.unwrap().to_bytes();
        let key_config = ohttp::KeyConfig::decode(&keys).expect("decode key config");
        // Not bhttp, so the gateway decapsulates it and answers 400 inside.
        // Padded as payjoin's client pads, to one OHTTP message.
        let encapsulate = |bhttp_req: &[u8]| {
            ohttp::ClientRequest::from_config(&key_config)
                .expect("client context")
                .encapsulate(bhttp_req)
                .expect("encapsulate request")
                .0
        };
        let padded_len = payjoin::directory::ENCAPSULATED_MESSAGE_BYTES - encapsulate(&[]).len();
        let encapsulated = encapsulate(&vec![0xFF; padded_len]);
        let gateway_req = Request::builder()
            .method("POST")
            .uri("/.well-known/ohttp-gateway")
            .body(Body::from(encapsulated))
            .unwrap();
        let res = ServiceExt::<Request<Body>>::oneshot(app, gateway_req).await.unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::OK);

        provider.force_flush().expect("flush failed");
        let finished = exporter.get_finished_metrics().expect("metrics");
        let gateway_statuses: Vec<String> = finished
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .filter(|m| m.name() == HTTP_REQUESTS_TOTAL)
            .flat_map(|m| match m.data() {
                AggregatedMetrics::U64(MetricData::Sum(sum)) => sum
                    .data_points()
                    .filter(|dp| {
                        dp.attributes().any(|kv| {
                            kv.key.as_str() == "endpoint"
                                && kv.value.as_str() == "/.well-known/ohttp-gateway"
                        })
                    })
                    .flat_map(|dp| dp.attributes())
                    .filter(|kv| kv.key.as_str() == "status_code")
                    .map(|kv| kv.value.to_string())
                    .collect::<Vec<_>>(),
                _ => vec![],
            })
            .collect();
        assert_eq!(gateway_statuses, vec!["400".to_string()]);
    }

    async fn build_test_app(v1: Option<crate::config::V1Config>) -> (Router, tempfile::TempDir) {
        let (services, tempdir) = test_services(v1).await;
        (build_app(services), tempdir)
    }

    async fn test_services(v1: Option<crate::config::V1Config>) -> (Services, tempfile::TempDir) {
        let tempdir = tempdir().unwrap();
        let config = Config::new(
            "[::]:0".parse().expect("valid listener address"),
            tempdir.path().to_path_buf(),
            Duration::from_secs(2),
            v1,
        );
        let sentinel_tag = generate_sentinel_tag();
        let metrics = MetricsService::new(None);
        let services = Services {
            directory: init_directory(&config, sentinel_tag, &metrics).await.unwrap(),
            relay: crate::ohttp_relay::Service::new(sentinel_tag, metrics.clone()).await,
            metrics,
            #[cfg(feature = "access-control")]
            geoip: None,
        };
        (services, tempdir)
    }

    /// Each service bounds its own bodies, so one served without `build_app`
    /// is bounded too.
    #[tokio::test]
    async fn services_bound_bodies_without_the_router() {
        use axum::http::{Request, StatusCode};

        let (mut services, _tempdir) = test_services(None).await;

        let req = Request::builder()
            .method("POST")
            .uri("/.well-known/ohttp-gateway")
            .body(oversized_stream(crate::directory::MAX_REQUEST_BODY_BYTES))
            .unwrap();
        let res = services.directory.call(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // `/` relays to the default gateway, which is opted in without a probe.
        let req = Request::builder()
            .method("POST")
            .uri("/")
            .header("content-type", "message/ohttp-req")
            .body(oversized_stream(crate::ohttp_relay::MAX_REQUEST_BODY_BYTES))
            .unwrap();
        let res = services.relay.call(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn request_body_over_limit_is_rejected_at_ingress() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let (app, _tempdir) = build_test_app(None).await;
        let oversized = vec![0u8; crate::directory::MAX_REQUEST_BODY_BYTES + 1];
        let req = Request::builder()
            .method("POST")
            .uri("/.well-known/ohttp-gateway")
            .body(Body::from(oversized))
            .unwrap();
        let res = ServiceExt::<Request<Body>>::oneshot(app, req).await.unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn request_body_at_limit_passes_ingress() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let (app, _tempdir) = build_test_app(None).await;
        let at_limit = vec![0u8; crate::directory::MAX_REQUEST_BODY_BYTES];
        let req = Request::builder()
            .method("POST")
            .uri("/.well-known/ohttp-gateway")
            .body(Body::from(at_limit))
            .unwrap();
        let res = ServiceExt::<Request<Body>>::oneshot(app, req).await.unwrap();
        // The whole body reached the gateway, which rejected its unknown key id.
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert_eq!(res.headers()["content-type"], "application/problem+json");
    }

    /// A body with no declared length is still cut off at the limit.
    #[tokio::test]
    async fn streamed_body_over_limit_is_rejected_at_ingress() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let (app, _tempdir) = build_test_app(None).await;
        let req = Request::builder()
            .method("POST")
            .uri("/.well-known/ohttp-gateway")
            .body(oversized_stream(crate::directory::MAX_REQUEST_BODY_BYTES))
            .unwrap();
        let res = ServiceExt::<Request<Body>>::oneshot(app, req).await.unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// A body that declares more than the limit is rejected without being
    /// read, on the gateway and on the relay: these never yield a frame.
    #[tokio::test]
    async fn declared_body_over_limit_is_rejected_without_reading() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let (app, _tempdir) = build_test_app(None).await;
        for (uri, limit) in [
            ("/.well-known/ohttp-gateway", crate::directory::MAX_REQUEST_BODY_BYTES),
            ("/", crate::ohttp_relay::MAX_REQUEST_BODY_BYTES),
        ] {
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "message/ohttp-req")
                .body(Body::new(NeverSent(limit as u64 + 1)))
                .unwrap();
            let res = tokio::time::timeout(
                Duration::from_secs(5),
                ServiceExt::<Request<Body>>::oneshot(app.clone(), req),
            )
            .await
            .unwrap_or_else(|_| panic!("{uri}: a declared over-limit body must not be read"))
            .unwrap();
            assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
        }
    }

    /// A body that fails to read for any other reason is a bad request, not
    /// an over-limit one. The relay passes the read error on.
    #[tokio::test]
    async fn unreadable_body_is_a_bad_request() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let (app, _tempdir) = build_test_app(None).await;
        for uri in ["/.well-known/ohttp-gateway", "/"] {
            let failing = futures::stream::iter([Err::<bytes::Bytes, _>(std::io::Error::other(
                "connection reset",
            ))]);
            let req = Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "message/ohttp-req")
                .body(Body::from_stream(failing))
                .unwrap();
            let res = ServiceExt::<Request<Body>>::oneshot(app.clone(), req).await.unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{uri}");
            if uri == "/" {
                let bytes = res.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(&bytes[..], b"request body could not be read: connection reset");
            }
        }
    }

    /// A BIP78 v1 sender gets the JSON reject body for an over-limit body,
    /// whether or not the body declared its length.
    #[tokio::test]
    async fn v1_body_over_limit_returns_reject_json() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        for body in [
            Body::from(vec![b'a'; crate::directory::MAX_REQUEST_BODY_BYTES + 1]),
            oversized_stream(crate::directory::MAX_REQUEST_BODY_BYTES),
        ] {
            let (app, _tempdir) = build_test_app(Some(crate::config::V1Config::default())).await;
            let req = Request::builder().method("POST").uri("/ABCDEFGHIJKLM").body(body).unwrap();
            let res = ServiceExt::<Request<Body>>::oneshot(app, req).await.unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["errorCode"], "original-psbt-rejected");
        }
    }

    /// A body that declares `self.0` bytes and never yields a frame.
    struct NeverSent(u64);

    impl hyper::body::Body for NeverSent {
        type Data = bytes::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, Self::Error>>>
        {
            std::task::Poll::Pending
        }

        fn size_hint(&self) -> hyper::body::SizeHint { hyper::body::SizeHint::with_exact(self.0) }
    }

    /// An over-limit body with no declared length, sent in chunks.
    fn oversized_stream(limit: usize) -> axum::body::Body {
        let chunk = bytes::Bytes::from(vec![0u8; 1024]);
        let n = limit / chunk.len() + 1;
        let chunks = (0..n).map(move |_| Ok::<_, std::io::Error>(chunk.clone()));
        axum::body::Body::from_stream(futures::stream::iter(chunks))
    }
}
