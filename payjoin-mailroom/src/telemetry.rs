//! OpenTelemetry OTLP meter-provider construction.
//!
//! See [`build_otlp_meter_provider`] for the public entry point used by both
//! the binary (`main.rs`) and the integration tests.

use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use http::HeaderValue;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use opentelemetry::KeyValue;
use opentelemetry_http::hyper::HyperClient;
use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider, Temporality};
use opentelemetry_sdk::Resource;
use url::Url;

use crate::config::OperatorDomain;

/// How often the exporter pushes to the collection endpoint.
///
/// Exported values cover one completed UTC reporting week, so every push in
/// a week carries the same frozen value. Pushing hourly is about delivery,
/// not resolution: a restarted node reports within the hour, and a value
/// that misses one push has many more chances to land. The interval is not
/// configurable, so an operator cannot narrow it into a live feed.
const EXPORT_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The URL metrics are posted to: `endpoint` with `v1/metrics` added to its
/// path, whether or not the path ends in `/`.
///
/// `endpoint` must be an `http` or `https` URL with no query or fragment.
pub(crate) fn metrics_url(endpoint: &str) -> Result<Url, String> {
    let mut url = Url::parse(endpoint).map_err(|e| format!("{endpoint:?}: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{endpoint:?} must start with http:// or https://"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!("{endpoint:?} must not have a query or fragment"));
    }
    url.path_segments_mut()
        .map_err(|()| format!("{endpoint:?} cannot have a path"))?
        .pop_if_empty()
        .extend(["v1", "metrics"]);
    Ok(url)
}

/// Resource attributes attached to every exported metric.
///
/// Built from an empty resource rather than the SDK default so nothing about
/// the host environment leaks into the export: the default builder includes
/// an environment detector (`OTEL_RESOURCE_ATTRIBUTES`) through which
/// hostnames or other identifying attributes could silently join the stream.
/// The export carries exactly the service name and the operator-chosen
/// `operator.domain` label.
pub(crate) fn export_resource(operator_domain: &OperatorDomain) -> Resource {
    Resource::builder_empty()
        .with_service_name("payjoin-mailroom")
        .with_attribute(KeyValue::new("operator.domain", operator_domain.as_str().to_string()))
        .build()
}

/// Build an OTLP/HTTP `SdkMeterProvider` pinned to the mailroom's
/// `crate::crypto_provider`.
///
/// Rather than `opentelemetry-otlp`'s `reqwest-rustls` feature, which pulls
/// in a second `reqwest` (0.13) that falls back to rustls's process-wide
/// default provider, we enable only the `hyper-client` feature and supply
/// our own `hyper_rustls` `HttpsConnector` built from
/// `crate::webpki_client_config`. The exporter therefore uses the same
/// crypto provider as every other TLS client in the mailroom: an installed
/// process-wide default, or else aws-lc-rs with its hybrid post-quantum key
/// exchange.
///
/// The caller is responsible for invoking
/// `opentelemetry::global::set_meter_provider` and installing any tracing
/// subscriber; this function deliberately touches no global state so it remains
/// unit-testable.
///
/// Settings passed here take precedence over the `OTEL_*` environment
/// variables the exporter also reads.
///
/// # Errors
/// Returns an error if `endpoint` is not an `http` or `https` URL without a
/// query or fragment, if `auth_token` is not a valid header value, or if the
/// exporter fails to build, e.g. because `OTEL_EXPORTER_OTLP_COMPRESSION` is
/// set.
///
/// # Panics
/// Panics if no Tokio runtime is active on the current thread. The OTLP
/// exporter's `HyperClient` requires a Tokio context, which we capture here
/// (the SDK's `PeriodicReader` otherwise polls exporters from a bare thread
/// with no runtime, panicking on the first export).
pub fn build_otlp_meter_provider(
    endpoint: &str,
    auth_token: &str,
    operator_domain: &OperatorDomain,
) -> anyhow::Result<SdkMeterProvider> {
    let resource = export_resource(operator_domain);
    let http_client = http_client(auth_token)?;

    // Set temporality and protocol explicitly so that the exporter does not
    // read `OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE` or
    // `OTEL_EXPORTER_OTLP_*PROTOCOL`.
    let metric_exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_temporality(Temporality::Cumulative)
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(metrics_url(endpoint).map_err(anyhow::Error::msg)?)
        .with_http_client(http_client)
        .build()
        .context("failed to build OTLP metric exporter")?;

    let reader = PeriodicReader::builder(metric_exporter).with_interval(EXPORT_INTERVAL).build();

    Ok(SdkMeterProvider::builder().with_reader(reader).with_resource(resource).build())
}

/// The HTTP client that sends each export request.
///
/// It sets the `Authorization` header itself, replacing any value the
/// exporter took from `OTEL_EXPORTER_OTLP_HEADERS`, so `auth_token` wins.
///
/// # Panics
/// Panics if no Tokio runtime is active on the current thread.
fn http_client(
    auth_token: &str,
) -> anyhow::Result<TokioDispatchClient<HttpsConnector<HttpConnector>>> {
    let mut authorization = HeaderValue::from_str(&format!("Basic {auth_token}"))
        .context("telemetry.auth_token is not a valid HTTP header value")?;
    authorization.set_sensitive(true);

    let tls_config = crate::webpki_client_config()
        .expect("crypto_provider returns a provider supporting the safe default versions");
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();

    // The SDK's `PeriodicReader` drives exports on a plain OS thread via
    // `futures_executor::block_on`, with no Tokio context. `HyperClient` calls
    // `tokio::time::timeout`, which panics outside a Tokio runtime. Capture the
    // ambient handle and dispatch each request onto it.
    let handle = tokio::runtime::Handle::try_current()
        .expect("build_otlp_meter_provider must be called from a Tokio runtime");
    Ok(TokioDispatchClient {
        inner: HyperClient::new(connector, Duration::from_secs(10), Some(authorization)),
        handle,
    })
}

/// `HttpClient` adapter that runs the inner client on a captured Tokio handle.
///
/// The OpenTelemetry SDK's `PeriodicReader` polls exporters from a standalone
/// thread (via `futures_executor::block_on`), not from the application's Tokio
/// runtime. `HyperClient::send_bytes` uses `tokio::time::timeout`, which panics
/// without a Tokio context. This wrapper spawns each request onto the captured
/// handle and awaits the `JoinHandle`, which is safe to poll from any executor.
#[derive(Debug, Clone)]
struct TokioDispatchClient<C>
where
    C: hyper_util::client::legacy::connect::Connect
        + Clone
        + Send
        + Sync
        + std::fmt::Debug
        + 'static,
{
    inner: HyperClient<C>,
    handle: tokio::runtime::Handle,
}

#[async_trait]
impl<C> HttpClient for TokioDispatchClient<C>
where
    C: hyper_util::client::legacy::connect::Connect
        + Clone
        + Send
        + Sync
        + std::fmt::Debug
        + 'static,
{
    async fn send_bytes(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        let inner = self.inner.clone();
        self.handle.spawn(async move { HttpClient::send_bytes(&inner, request).await }).await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::MetricsService;

    #[test]
    fn metrics_url_appends_to_the_endpoint_path() {
        for (endpoint, expected) in [
            ("https://x.io", "https://x.io/v1/metrics"),
            ("https://x.io/", "https://x.io/v1/metrics"),
            ("https://x.io/otlp", "https://x.io/otlp/v1/metrics"),
            ("https://x.io/otlp/", "https://x.io/otlp/v1/metrics"),
        ] {
            assert_eq!(metrics_url(endpoint).expect(endpoint).as_str(), expected);
        }
    }

    #[test]
    fn metrics_url_rejects_other_schemes_queries_and_fragments() {
        for endpoint in
            ["", "x.io", "ftp://x.io", "https://", "https://x.io/?a=b", "https://x.io/otlp#frag"]
        {
            assert!(metrics_url(endpoint).is_err(), "{endpoint}");
        }
    }

    fn operator_domain() -> OperatorDomain {
        OperatorDomain::try_from("test.example.com".to_string()).expect("non-blank")
    }

    /// Run the test `name` from this module again in a child process, with
    /// every `OTEL_*` variable removed and `env` set, and assert that it
    /// passes. Returns `true` inside the child, where the caller should run
    /// the test body, and `false` in the parent.
    ///
    /// The exporter reads `OTEL_*` variables from the process environment.
    /// A child process lets a test set them without affecting other tests,
    /// and keeps the developer's own variables out of the result.
    fn rerun_with_otel_env(name: &str, env: &[(&str, &str)]) -> bool {
        const CHILD: &str = "PAYJOIN_MAILROOM_OTEL_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return true;
        }
        let module = module_path!().split_once("::").expect("crate prefix").1;
        let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"));
        child.args(["--exact", &format!("{module}::{name}"), "--test-threads=1"]).env(CHILD, "1");
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("OTEL_") {
                child.env_remove(key);
            }
        }
        let output = child.envs(env.iter().copied()).output().expect("runs child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{name} failed in child process:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    /// Export one batch through the real exporter to a mock collector and
    /// assert that the request matched `mock`.
    async fn export_once(server: &mockito::ServerGuard, mock: mockito::Mock, auth_token: &str) {
        let provider = build_otlp_meter_provider(&server.url(), auth_token, &operator_domain())
            .expect("builds");

        // Drive a real meter through the same MetricsService the app uses so
        // the export batch is non-empty.
        let metrics = MetricsService::new(Some(provider.clone()));
        metrics.record_http_request("/health", "GET", 200);

        provider.force_flush().expect("force_flush");

        mock.assert_async().await;

        let _ = provider.shutdown();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_token_wins_over_otel_headers() {
        if !rerun_with_otel_env(
            "auth_token_wins_over_otel_headers",
            &[("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Basic%20from-env,x-extra=1")],
        ) {
            return;
        }
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v1/metrics")
            .match_header("authorization", "Basic mine")
            .match_header("x-extra", "1")
            .with_status(200)
            .create_async()
            .await;
        export_once(&server, mock, "mine").await;
    }

    #[tokio::test]
    async fn otel_temporality_is_ignored() {
        if !rerun_with_otel_env(
            "otel_temporality_is_ignored",
            &[("OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE", "invalid")],
        ) {
            return;
        }
        build_otlp_meter_provider("https://x.io", "token", &operator_domain()).expect("builds");
    }

    #[tokio::test]
    async fn auth_token_must_be_a_valid_header_value() {
        assert!(http_client("line\nbreak").is_err());
    }

    #[tokio::test]
    async fn invalid_endpoint_is_an_error() {
        assert!(build_otlp_meter_provider("not a uri", "token", &operator_domain()).is_err());
    }

    #[test]
    fn exporter_retries_frozen_weekly_values_hourly() {
        assert_eq!(EXPORT_INTERVAL, Duration::from_secs(60 * 60));
    }

    /// The exported resource must carry exactly the service name and the
    /// operator-chosen domain label. Anything else (hostname, IP, instance
    /// id, env-injected attributes) could identify the operator's
    /// infrastructure beyond what they chose to publish, so this pins the
    /// exact key set rather than a subset.
    #[test]
    fn export_resource_carries_only_allowlisted_attributes() {
        let resource = export_resource(&operator_domain());
        let mut keys: Vec<&str> = resource.iter().map(|(key, _)| key.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["operator.domain", "service.name"]);
    }

    /// Regression test for the OTLP transport swap (opentelemetry 0.32).
    ///
    /// Replaces the manual `mock_otlp.py` + `curl` + 65s-wait smoke test.
    /// Confirms the telemetry feature functions end-to-end:
    ///
    /// 1. The exporter builds without panicking (`NoHttpClient` is gone, since
    ///    we supply a `hyper-client` explicitly instead of the dropped
    ///    `reqwest-rustls` feature).
    /// 2. The HTTP transport works under the SDK's `PeriodicReader` -- the
    ///    `TokioDispatchClient` bridges the standalone export thread onto the
    ///    test's Tokio runtime, so no "no reactor running" panic.
    /// 3. The wire request is well-formed OTLP/protobuf with the configured
    ///    Basic-auth header, proving the encoding + auth path survived the
    ///    version bump.
    ///
    /// This test does not check which crypto provider or key exchange the
    /// exporter negotiates; the connector takes `crate::webpki_client_config`,
    /// whose provider is covered by the post-quantum tests in `lib.rs`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn otlp_exporter_posts_metrics_over_http() {
        if !rerun_with_otel_env("otlp_exporter_posts_metrics_over_http", &[]) {
            return;
        }
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/v1/metrics")
            .match_header("authorization", "Basic dXNlcjpwYXNz")
            .match_header("content-type", "application/x-protobuf")
            .with_status(200)
            .create_async()
            .await;
        export_once(&server, mock, "dXNlcjpwYXNz").await;
    }
}
