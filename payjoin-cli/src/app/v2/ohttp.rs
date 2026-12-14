//! OHTTP relay and payjoin directory selection / key bootstrapping for the payjoin-cli.
//!
//! [`MailroomManager`] hands out the configured relays in a fresh random order
//! for every request, so a caller tries each relay at most once per request and
//! moves on to the next one when a relay fails. A relay that fails one request
//! is still tried on later requests. Every attempt is recorded in the database
//! so `payjoin-cli relay-stats` can show how often each relay has failed.
//!
//! `post_via_relay` sends one [`RelayExchange`] and has the session process
//! the response inside the relay loop. A relay that fails the request, returns
//! a 2xx with a truncated body, or returns a body that fails OHTTP
//! decapsulation is recorded as failing, and the next relay is tried. A
//! response that passes OHTTP decapsulation came from the directory, since a
//! relay cannot forge one, so the relay counts as successful whether the
//! session accepts the response or rejects it. A transient rejection of such
//! a response is not retried through another relay, which would reach the
//! same directory. It and a request that every relay failed are handed back
//! so the user can resume the session later.
//!
//! A relay that does not answer a POST within [`RELAY_TIMEOUT`] fails too,
//! so one that stalls cannot hold up the request, as does one that sends a
//! body longer than an OHTTP response can be. The library's OHTTP key fetch
//! sets its own 10 second timeout.
//!
//! The relay sees the client's IP address and the directory sees its mailbox,
//! so an operator running both could link the two. A request never goes
//! through a relay under the registrable domain of the session's directory,
//! and a receiver only picks a directory that has a relay under another
//! domain.
//!
//! Directories that fail are excluded from future selections for the lifetime
//! of the [`MailroomManager`].
//!
//! `unwrap_ohttp_keys_or_else_fetch_from_directory` returns user-supplied keys
//! when present, otherwise fetches OHTTP keys from the given directory through
//! the relays in random order. It fails when an `https` directory answers with
//! an error or unusable keys, which no other relay would change, or when every
//! relay fails, and the caller then drops the directory. Once a directory is
//! chosen for a session it must not change. The directory is embedded in the
//! BIP21 URI at session creation and recovered from the session event log on
//! resume.
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use payjoin::Url;

use super::relay_exchange::{Processed, RelayExchange, RelayOutcome, RelayRequest, RequestExpiry};
use super::Config;
use crate::app::http_agent;
use crate::db::Database;

/// How long one request through a relay may take, from connecting until
/// the whole response has arrived, before the relay counts as failed.
///
/// BIP 77 says a directory should hold a poll on an empty mailbox open for
/// 30 seconds, so this leaves room for that and for the relay's own latency.
const RELAY_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct MailroomManager {
    config: Config,
    db: Arc<Database>,
    failed_directories: Arc<Mutex<Vec<Url>>>,
    relay_timeout: Duration,
}

impl MailroomManager {
    pub fn new(config: Config, db: Arc<Database>) -> Self {
        MailroomManager {
            config,
            db,
            failed_directories: Arc::new(Mutex::new(Vec::new())),
            relay_timeout: RELAY_TIMEOUT,
        }
    }

    pub fn add_failed_directory(&self, directory: Url) {
        self.failed_directories.lock().expect("Lock should not be poisoned").push(directory);
    }

    /// The configured relays that may carry requests to `directory`, in a new
    /// random order.
    ///
    /// Fails when no relay is configured, or when every configured relay is
    /// under `directory`'s registrable domain.
    pub fn relays_for(&self, directory: &Url) -> Result<Vec<Url>> {
        use payjoin::bitcoin::secp256k1::rand::prelude::SliceRandom;
        let configured = &self.config.v2()?.ohttp_relays;
        if configured.is_empty() {
            return Err(anyhow!("No OHTTP relays configured"));
        }
        let mut relays: Vec<Url> =
            configured.iter().filter(|r| independent(r, directory)).cloned().collect();
        if relays.is_empty() {
            return Err(anyhow!(
                "Every configured OHTTP relay is run under {}, the domain of directory {directory}. \
                 A relay and a directory of one operator could link your IP address to your \
                 mailbox, so add an ohttp_relays entry run by another operator.",
                registrable_domain(directory).unwrap_or_default()
            ));
        }
        relays.shuffle(&mut payjoin::bitcoin::key::rand::thread_rng());
        Ok(relays)
    }

    /// Send `state`'s request through the relays in random order until a
    /// response passes OHTTP decapsulation or every relay fails.
    ///
    /// A relay fails when the HTTP request fails, the body cannot be read, or
    /// the response fails OHTTP decapsulation, and the next relay is tried.
    /// A response that passes OHTTP decapsulation counts as a success for the
    /// relay and stops the loop, whether the session accepts it, rejects it
    /// fatally, which the session has already persisted, or rejects it
    /// transiently. A transient rejection and a request that every relay
    /// failed both return [`RelayOutcome::Transient`] with the reason, to be
    /// retried later. Returns an error only if building the request fails for
    /// a reason other than expiry, or if no relay may carry requests to
    /// `directory`, the session's directory (see [`Self::relays_for`]).
    pub(crate) async fn post_via_relay<S: RelayExchange>(
        &self,
        state: S,
        directory: &Url,
        persister: &S::Persister,
    ) -> Result<RelayOutcome<S>> {
        self.post_via_relays(self.relays_for(directory)?, state, persister).await
    }

    /// [`Self::post_via_relay`], trying `relays` in the given order.
    async fn post_via_relays<S: RelayExchange>(
        &self,
        relays: Vec<Url>,
        mut state: S,
        persister: &S::Persister,
    ) -> Result<RelayOutcome<S>> {
        let http = http_agent(&self.config)?;
        let relay_count = relays.len();
        let mut last_error = None;
        for relay in relays {
            let (req, ctx) = match state.build(relay.as_str()) {
                Ok(r) => r,
                Err(e) if e.expired() => return Ok(RelayOutcome::Expired),
                Err(e) => return Err(e.into()),
            };
            let body = match post(&http, req, self.relay_timeout).await {
                Ok(body) => body,
                Err(e) => {
                    tracing::debug!("Request to relay {relay} failed: {e:?}");
                    self.record_relay_failure(&relay, format_args!("{e:#}"));
                    last_error = Some(e);
                    continue;
                }
            };
            match state.process(&body, ctx, persister) {
                Processed::Done(output) => {
                    self.record_relay_success(&relay);
                    return Ok(RelayOutcome::Done(output));
                }
                Processed::DecapsulationFailure(current, message) => {
                    tracing::debug!("Response via relay {relay} rejected: {message}");
                    self.record_relay_failure(&relay, &message);
                    state = current;
                    last_error = Some(anyhow!(message));
                }
                // The directory sent this response, so another relay would
                // reach the same directory. Hand the state back to retry
                // later.
                Processed::Transient(current, message) => {
                    tracing::debug!("Directory response via relay {relay} rejected: {message}");
                    self.record_relay_success(&relay);
                    return Ok(RelayOutcome::Transient(current, message));
                }
                // Only a response that passed OHTTP decapsulation, which a
                // relay cannot forge, can be rejected fatally, so the relay
                // delivered what the directory sent.
                Processed::Fatal(e) => {
                    tracing::debug!("Response via relay {relay} rejected fatally: {e}");
                    self.record_relay_success(&relay);
                    return Ok(RelayOutcome::Failed(e));
                }
                // A local database error says nothing about the relay.
                Processed::Storage(e) => return Ok(RelayOutcome::Failed(e)),
            }
        }
        let Some(last_error) = last_error else {
            return Err(anyhow!("No OHTTP relays configured"));
        };
        let reason = last_error.context(format!("Request failed via all {relay_count} relays"));
        Ok(RelayOutcome::Transient(state, format!("{reason:#}")))
    }

    /// Record a request that `relay` forwarded. A database error is logged
    /// and otherwise ignored so that it cannot fail the request.
    pub fn record_relay_success(&self, relay: &Url) {
        if let Err(e) = self.db.record_relay_success(relay.as_str()) {
            tracing::warn!("Failed to record success for relay {relay}: {e}");
        }
    }

    /// Record a request that failed at `relay`. A database error is logged
    /// and otherwise ignored so that it cannot fail the request.
    pub fn record_relay_failure(&self, relay: &Url, error: impl fmt::Display) {
        if let Err(e) = self.db.record_relay_failure(relay.as_str(), &error.to_string()) {
            tracing::warn!("Failed to record failure for relay {relay}: {e}");
        }
    }

    /// Pick a directory at random among those that have not failed and have a
    /// configured relay under another registrable domain.
    pub fn choose_directory(&self) -> Result<Url> {
        use payjoin::bitcoin::secp256k1::rand::prelude::SliceRandom;
        let v2 = self.config.v2()?;
        if v2.ohttp_relays.is_empty() {
            return Err(anyhow!("No OHTTP relays configured"));
        }
        let failed_directories =
            self.failed_directories.lock().expect("Lock should not be poisoned");
        let working_directories: Vec<_> =
            v2.pj_directories.iter().filter(|d| !failed_directories.contains(d)).collect();
        if working_directories.is_empty() {
            return Err(anyhow!("No valid directories available"));
        }
        let remaining_directories: Vec<Url> = working_directories
            .iter()
            .filter(|d| v2.ohttp_relays.iter().any(|r| independent(r, d)))
            .map(|d| (*d).clone())
            .collect();
        // A directory is left out only when every relay shares its domain, so
        // when none is left, every relay and directory shares one domain.
        if remaining_directories.is_empty() {
            return Err(anyhow!(
                "Every OHTTP relay and every remaining directory is run under {}. A relay and \
                 a directory of one operator could link your IP address to your mailbox, so \
                 add an ohttp_relays entry run by another operator.",
                registrable_domain(working_directories[0]).unwrap_or_default()
            ));
        }

        remaining_directories
            .choose(&mut payjoin::bitcoin::key::rand::thread_rng())
            .cloned()
            .ok_or_else(|| anyhow!("Failed to select from remaining directories"))
    }

    pub(crate) async fn unwrap_ohttp_keys_or_else_fetch_from_directory(
        &self,
        directory: &Url,
    ) -> Result<ValidatedOhttpKeys> {
        if let Some(ohttp_keys) = self.config.v2()?.ohttp_keys.clone() {
            return Ok(ValidatedOhttpKeys { ohttp_keys });
        }
        self.fetch_ohttp_keys_from_directory(directory).await
    }

    async fn fetch_ohttp_keys_from_directory(&self, directory: &Url) -> Result<ValidatedOhttpKeys> {
        self.fetch_ohttp_keys_via(self.relays_for(directory)?, directory).await
    }

    /// Fetch OHTTP keys from `directory`, trying `relays` in the given order.
    async fn fetch_ohttp_keys_via(
        &self,
        relays: Vec<Url>,
        directory: &Url,
    ) -> Result<ValidatedOhttpKeys> {
        #[cfg(feature = "_manual-tls")]
        let cert_der = match self.config.root_certificate.as_ref() {
            Some(cert_path) => Some(std::fs::read(cert_path)?),
            None => None,
        };

        let relay_count = relays.len();
        let mut last_error = None;
        for relay in relays {
            let ohttp_keys = {
                #[cfg(feature = "_manual-tls")]
                {
                    if let Some(cert_der) = cert_der.as_ref() {
                        payjoin::io::fetch_ohttp_keys_with_cert(
                            relay.as_str(),
                            directory.as_str(),
                            cert_der,
                        )
                        .await
                    } else {
                        payjoin::io::fetch_ohttp_keys(relay.as_str(), directory.as_str()).await
                    }
                }
                #[cfg(not(feature = "_manual-tls"))]
                payjoin::io::fetch_ohttp_keys(relay.as_str(), directory.as_str()).await
            };

            match ohttp_keys {
                Ok(keys) => {
                    self.record_relay_success(&relay);
                    return Ok(ValidatedOhttpKeys { ohttp_keys: keys });
                }
                // The relay only tunnels TLS to an https directory, so it
                // delivered the directory's answer, and every other relay
                // would reach the same directory.
                Err(e) if directory.scheme() == "https" && e.is_directory_response_error() => {
                    tracing::debug!("Directory {directory} rejected OHTTP keys request: {e:?}");
                    self.record_relay_success(&relay);
                    return Err(anyhow!("Failed to fetch OHTTP keys from {directory}: {e}"));
                }
                // Any other failure counts against the relay and moves on to
                // the next one. That includes a directory answer over http,
                // which the relay could have changed.
                Err(e) => {
                    tracing::debug!("Failed to fetch OHTTP keys via relay {relay}: {e:?}");
                    self.record_relay_failure(&relay, &e);
                    last_error = Some(e);
                }
            }
        }
        Err(anyhow!(
            "Failed to fetch OHTTP keys from {directory} via all {relay_count} relays, last error: {}",
            last_error.map(|e| e.to_string()).unwrap_or_default()
        ))
    }
}

/// The size of every OHTTP response from a directory. A longer body cannot
/// be one, so reading stops there.
const MAX_RESPONSE_BYTES: usize = payjoin::directory::ENCAPSULATED_MESSAGE_BYTES;

/// POST `req` and read the whole response body, giving up after `timeout`.
async fn post(http: &reqwest::Client, req: RelayRequest, timeout: Duration) -> Result<Vec<u8>> {
    let response = http
        .post(req.url)
        .header("Content-Type", req.content_type)
        .body(req.body)
        .timeout(timeout)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .context("HTTP request failed")?;
    read_limited_body(response).await.context("Failed to read response body")
}

/// Read `response`'s body, failing once it is longer than
/// [`MAX_RESPONSE_BYTES`] instead of buffering whatever the relay sends.
async fn read_limited_body(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let too_long = || anyhow!("Body is longer than {MAX_RESPONSE_BYTES} bytes");
    if response.content_length().is_some_and(|len| len > MAX_RESPONSE_BYTES as u64) {
        return Err(too_long());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(too_long());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The directory a session talks to, from a `pj` endpoint: the endpoint
/// without the mailbox path and the key material in the fragment.
pub(crate) fn directory_of(endpoint: &str) -> Result<Url> {
    Url::parse(endpoint)
        .and_then(|url| url.join("/"))
        .with_context(|| format!("Invalid payjoin endpoint: {endpoint}"))
}

/// Whether `relay` may carry requests to `directory`: they must not share a
/// registrable domain. Hosts without one, such as `localhost` or an IP
/// address, are never matched.
fn independent(relay: &Url, directory: &Url) -> bool {
    match registrable_domain(directory) {
        Some(domain) => registrable_domain(relay).as_ref() != Some(&domain),
        None => true,
    }
}

/// The last two labels of a URL's host name, standing in for the entity that
/// operates it. Without a public suffix list this over-matches: it treats
/// `a.co.uk` and `b.co.uk` as one entity. It never misses a pair under the
/// same registrable domain, because a registrable domain has at least two
/// labels. IP addresses and single-label hosts have no registrable domain.
fn registrable_domain(url: &Url) -> Option<String> {
    let host = url.domain()?.trim_end_matches('.');
    let mut labels = host.rsplit('.');
    let top = labels.next()?;
    let second = labels.next()?;
    Some(format!("{second}.{top}").to_ascii_lowercase())
}

pub(crate) struct ValidatedOhttpKeys {
    pub(crate) ohttp_keys: payjoin::OhttpKeys,
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use clap::Parser;
    use payjoin::persist::OptionalTransitionOutcome;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::cli::Cli;
    use crate::db::v2::ReceiverPersister;

    /// Never contacted: the relay answers in its place.
    const DIRECTORY: &str = "http://directory.invalid/";

    struct MockRelay {
        url: Url,
        requests: Arc<AtomicUsize>,
    }

    impl MockRelay {
        fn requests(&self) -> usize { self.requests.load(Ordering::SeqCst) }
    }

    /// An HTTP response with `status` and `body` that closes the connection.
    fn http_response(status: &str, body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    /// Start an HTTP proxy that answers every request with `status` and `body`.
    async fn mock_relay(status: &'static str, body: Vec<u8>) -> MockRelay {
        mock_relay_raw(http_response(status, &body)).await
    }

    /// Start an HTTP proxy that reads each request and then writes `response`
    /// as is and closes the connection.
    async fn mock_relay_raw(response: Vec<u8>) -> MockRelay {
        mock_relay_with(move |_| response.clone()).await
    }

    /// Start an HTTP proxy that reads each request, writes `response` as is
    /// and then holds the connection open without sending anything more.
    async fn mid_response_stalling_relay(response: Vec<u8>) -> MockRelay {
        serve(move |_| response.clone(), true).await
    }

    /// Start an HTTP proxy that acts as the directory's OHTTP gateway. It
    /// decapsulates each request with the test keys and answers with an
    /// encapsulated response that has `status` and no content.
    async fn mock_gateway_relay(status: u16) -> MockRelay {
        mock_relay_with(move |request| {
            let body = payjoin_test_utils::ohttp_gateway_status_response(request, status);
            http_response("200 OK", &body)
        })
        .await
    }

    /// Start an HTTP proxy that reads each request, writes `respond` applied
    /// to the request body, and closes the connection.
    async fn mock_relay_with(
        respond: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    ) -> MockRelay {
        serve(respond, false).await
    }

    async fn serve(
        respond: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
        hold_open: bool,
    ) -> MockRelay {
        let respond = Arc::new(respond);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let addr = listener.local_addr().expect("listener should have an address");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let respond = respond.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head_len, request_len) = loop {
                        if let Some(head_len) = head_len(&buf) {
                            break (head_len, head_len + content_length(&buf[..head_len]));
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    while buf.len() < request_len {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let response = respond(&buf[head_len..request_len]);
                    let _ = stream.write_all(&response).await;
                    if hold_open {
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        let url = Url::parse(&format!("http://{addr}")).expect("relay URL should be valid");
        MockRelay { url, requests }
    }

    /// The length of the request head, including the blank line, once it has
    /// all arrived.
    fn head_len(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
    }

    /// The request's `Content-Length`, or 0 if it has none.
    fn content_length(head: &[u8]) -> usize {
        String::from_utf8_lossy(head)
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse().ok())
            .unwrap_or(0)
    }

    /// Start an HTTP proxy that accepts connections and never answers.
    async fn stalling_relay() -> MockRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let addr = listener.local_addr().expect("listener should have an address");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });
        let url = Url::parse(&format!("http://{addr}")).expect("relay URL should be valid");
        MockRelay { url, requests }
    }

    /// Short enough to keep the tests fast, and long enough for a working
    /// relay to answer while other tests run in parallel.
    const TEST_TIMEOUT: Duration = Duration::from_secs(2);

    /// Fails a test that would otherwise hang on a stalling relay.
    const HANG_GUARD: Duration = Duration::from_secs(20);

    fn manager(relays: &[&MockRelay], db_dir: &Path) -> (MailroomManager, Arc<Database>) {
        manager_with_args(relays, db_dir, &[])
    }

    /// [`manager`], with `args` added to the command line.
    fn manager_with_args(
        relays: &[&MockRelay],
        db_dir: &Path,
        args: &[&str],
    ) -> (MailroomManager, Arc<Database>) {
        // `main` is not run in unit tests, and reqwest has no fallback
        // provider. Another test may have installed it already.
        let _ = crate::install_crypto_provider();
        let relays = relays.iter().map(|r| r.url.as_str()).collect::<Vec<_>>().join(",");
        let mut command_line =
            vec!["payjoin-cli", "--ohttp-relays", &relays, "--pj-directories", DIRECTORY];
        command_line.extend_from_slice(args);
        command_line.push("history");
        let cli = Cli::parse_from(command_line);
        let config = Config::new(&cli).expect("config should be valid");
        let db = Arc::new(
            Database::create(db_dir.join("payjoin.sqlite")).expect("database should open"),
        );
        (MailroomManager::new(config, db.clone()), db)
    }

    fn stats_for(db: &Database, relay: &MockRelay) -> Option<crate::db::v2::RelayStats> {
        db.get_relay_stats()
            .expect("query should succeed")
            .into_iter()
            .find(|s| s.relay_url == relay.url.as_str())
    }

    /// An error status from one relay does not stop the others being tried,
    /// and every relay that fails is counted.
    #[tokio::test]
    async fn error_status_falls_through_to_every_relay() {
        let a = mock_relay("503 Service Unavailable", vec![]).await;
        let b = mock_relay("503 Service Unavailable", vec![]).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&a, &b], tmp.path());
        let directory = Url::parse(DIRECTORY).expect("directory URL should be valid");

        let err = manager
            .fetch_ohttp_keys_from_directory(&directory)
            .await
            .err()
            .expect("every relay failed");
        assert!(err.to_string().contains("via all 2 relays"), "unexpected error: {err}");

        for relay in [&a, &b] {
            assert_eq!(relay.requests(), 1, "{}", relay.url);
            let stats = stats_for(&db, relay).expect("relay should be recorded");
            assert_eq!((stats.successes, stats.failures), (0, 1), "{}", relay.url);
            let last_error = stats.last_error.expect("failure should store its error");
            assert!(last_error.contains("503"), "unexpected error: {last_error}");
        }
    }

    /// Start a TLS server for `localhost`, like an `https` directory, that
    /// answers every request with `response`. Returns its port and the DER
    /// certificate to trust.
    #[cfg(feature = "_manual-tls")]
    async fn mock_tls_directory(response: Vec<u8>) -> (u16, Vec<u8>) {
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_rustls::rustls::ServerConfig;
        use tokio_rustls::TlsAcceptor;

        // `ServerConfig::builder` needs the process-wide provider, which this
        // may be the first to use. Another test may have installed it already.
        let _ = crate::install_crypto_provider();
        let cert_key = payjoin_test_utils::local_cert_key();
        let cert_der = cert_key.cert.der().to_vec();
        let key = PrivateKeyDer::try_from(cert_key.signing_key.serialize_der())
            .expect("key should parse");
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
            .expect("TLS config should build");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let port = listener.local_addr().expect("listener should have an address").port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let response = response.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else { return };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while head_len(&buf).is_none() {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (port, cert_der)
    }

    /// Start an HTTP proxy that accepts every CONNECT and tunnels it to the
    /// local `port`, the way a relay forwards a request for OHTTP keys. It
    /// answers any other request itself with an empty 200, the way a relay
    /// can forge a reply to a request it forwards in the clear.
    #[cfg(feature = "_manual-tls")]
    async fn mock_connect_relay(port: u16) -> MockRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let addr = listener.local_addr().expect("listener should have an address");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_len = loop {
                        if let Some(head_len) = head_len(&buf) {
                            break head_len;
                        }
                        match client.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    if !buf.starts_with(b"CONNECT ") {
                        let _ = client.write_all(&http_response("200 OK", &[])).await;
                        return;
                    }
                    let Ok(mut upstream) =
                        tokio::net::TcpStream::connect(("127.0.0.1", port)).await
                    else {
                        return;
                    };
                    if client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err()
                        || upstream.write_all(&buf[head_len..]).await.is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        let url = Url::parse(&format!("http://{addr}")).expect("relay URL should be valid");
        MockRelay { url, requests }
    }

    /// An `https` directory answers through a TLS tunnel the relay cannot
    /// change, so its error status is not retried through another relay, and
    /// the relay that delivered it counts as a success.
    #[cfg(feature = "_manual-tls")]
    #[tokio::test]
    async fn https_directory_error_stops_at_the_relay() {
        let (port, cert_der) =
            mock_tls_directory(http_response("503 Service Unavailable", &[])).await;
        let first = mock_connect_relay(port).await;
        let second = mock_connect_relay(port).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let cert_path = tmp.path().join("directory.der");
        std::fs::write(&cert_path, cert_der).expect("certificate should be written");
        let cert_path = cert_path.to_str().expect("path should be UTF-8");
        let (manager, db) =
            manager_with_args(&[&first, &second], tmp.path(), &["--root-certificate", cert_path]);
        let directory = Url::parse(&format!("https://localhost:{port}/"))
            .expect("directory URL should be valid");

        let err = manager
            .fetch_ohttp_keys_via(urls(&[&first, &second]), &directory)
            .await
            .err()
            .expect("the directory returned an error");

        assert!(err.to_string().contains("503"), "unexpected error: {err}");
        assert_eq!((first.requests(), second.requests()), (1, 0));
        assert_eq!(counts(&db, &first), Some((1, 0)));
        assert_eq!(counts(&db, &second), None);
    }

    /// An `https` directory that redirects to `http` would let the relay
    /// answer in the clear, so the fetch refuses the redirect and the relay
    /// counts as a failure, not a source of the directory's answer.
    #[cfg(feature = "_manual-tls")]
    #[tokio::test]
    async fn https_directory_downgrade_counts_against_the_relay() {
        let response = b"HTTP/1.1 302 Found\r\n\
            Location: http://localhost/.well-known/ohttp-gateway\r\n\
            Content-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();
        let (port, cert_der) = mock_tls_directory(response).await;
        let first = mock_connect_relay(port).await;
        let second = mock_connect_relay(port).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let cert_path = tmp.path().join("directory.der");
        std::fs::write(&cert_path, cert_der).expect("certificate should be written");
        let cert_path = cert_path.to_str().expect("path should be UTF-8");
        let (manager, db) =
            manager_with_args(&[&first, &second], tmp.path(), &["--root-certificate", cert_path]);
        let directory = Url::parse(&format!("https://localhost:{port}/"))
            .expect("directory URL should be valid");

        let err = manager
            .fetch_ohttp_keys_via(urls(&[&first, &second]), &directory)
            .await
            .err()
            .expect("every relay failed");

        assert!(err.to_string().contains("via all 2 relays"), "unexpected error: {err}");
        assert_eq!((first.requests(), second.requests()), (1, 1));
        assert_eq!(counts(&db, &first), Some((0, 1)));
        assert_eq!(counts(&db, &second), Some((0, 1)));
    }

    /// After a relay returns an error status, keys are fetched through the
    /// next relay.
    #[tokio::test]
    async fn error_status_does_not_prevent_fetch_via_another_relay() {
        let bad = mock_relay("503 Service Unavailable", vec![]).await;
        let good = mock_relay("200 OK", payjoin_test_utils::ohttp_key_config_bytes()).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&bad, &good], tmp.path());
        let directory = Url::parse(DIRECTORY).expect("directory URL should be valid");

        // Try the bad relay first, so the fall-through always runs.
        let relays = vec![bad.url.clone(), good.url.clone()];
        manager.fetch_ohttp_keys_via(relays, &directory).await.expect("keys should be fetched");

        assert_eq!(bad.requests(), 1);
        assert_eq!(good.requests(), 1);
        let bad_stats = stats_for(&db, &bad).expect("bad relay should be recorded");
        assert_eq!((bad_stats.successes, bad_stats.failures), (0, 1));
        let good_stats = stats_for(&db, &good).expect("good relay should be recorded");
        assert_eq!((good_stats.successes, good_stats.failures), (1, 0));
    }

    /// A session that accepts any response except `decapsulation`,
    /// `transient`, `fatal` and `storage`.
    #[derive(Debug)]
    struct MockSession {
        expired: bool,
    }

    #[derive(Debug)]
    struct MockBuildError;

    impl fmt::Display for MockBuildError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "session expired") }
    }

    impl std::error::Error for MockBuildError {}

    impl RequestExpiry for MockBuildError {
        fn expired(&self) -> bool { true }
    }

    impl RelayExchange for MockSession {
        type Persister = ();
        type Ctx = ();
        type Output = Vec<u8>;
        type Error = String;
        type BuildError = MockBuildError;

        fn build(&self, relay: &str) -> Result<(RelayRequest, ()), MockBuildError> {
            if self.expired {
                return Err(MockBuildError);
            }
            let req = RelayRequest {
                url: relay.to_string(),
                content_type: "message/ohttp-req",
                body: b"request".to_vec(),
            };
            Ok((req, ()))
        }

        fn process(self, body: &[u8], _: (), _: &()) -> Processed<Self, Vec<u8>, String> {
            match body {
                b"decapsulation" =>
                    Processed::DecapsulationFailure(self, "decapsulation failure".to_string()),
                b"transient" => Processed::Transient(self, "transient rejection".to_string()),
                b"fatal" => Processed::Fatal("fatal rejection".to_string()),
                b"storage" => Processed::Storage("storage error".to_string()),
                _ => Processed::Done(body.to_vec()),
            }
        }
    }

    fn urls(relays: &[&MockRelay]) -> Vec<Url> { relays.iter().map(|r| r.url.clone()).collect() }

    fn counts(db: &Database, relay: &MockRelay) -> Option<(u64, u64)> {
        stats_for(db, relay).map(|s| (s.successes, s.failures))
    }

    /// An error status, a truncated body and a response that fails OHTTP
    /// decapsulation each move on to the next relay and count as failures.
    #[tokio::test]
    async fn post_falls_through_to_a_relay_that_works() {
        let error_status = mock_relay("503 Service Unavailable", vec![]).await;
        let truncated = mock_relay_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort".to_vec(),
        )
        .await;
        let undecapsulated = mock_relay("200 OK", b"decapsulation".to_vec()).await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&error_status, &truncated, &undecapsulated, &good];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&relays, tmp.path());

        let outcome = manager
            .post_via_relays(urls(&relays), MockSession { expired: false }, &())
            .await
            .expect("a relay should work");

        assert!(matches!(outcome, RelayOutcome::Done(body) if body == b"response"));
        for relay in &relays[..3] {
            assert_eq!(relay.requests(), 1, "{}", relay.url);
            assert_eq!(counts(&db, relay), Some((0, 1)), "{}", relay.url);
        }
        assert_eq!(good.requests(), 1);
        assert_eq!(counts(&db, &good), Some((1, 0)));
        let error = |relay| stats_for(&db, relay).and_then(|s| s.last_error).unwrap_or_default();
        assert!(error(&error_status).contains("503"), "{}", error(&error_status));
        assert!(error(&truncated).contains("response body"), "{}", error(&truncated));
        let undecapsulated_error = error(&undecapsulated);
        assert!(undecapsulated_error.contains("decapsulation failure"), "{undecapsulated_error}");
    }

    /// A transient rejection of the directory's response is retried later,
    /// not through another relay, and the relay that delivered it counts as
    /// a success.
    #[tokio::test]
    async fn post_stops_at_a_transient_rejection() {
        let transient = mock_relay("200 OK", b"transient".to_vec()).await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&transient, &good];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&relays, tmp.path());

        let outcome = manager
            .post_via_relays(urls(&relays), MockSession { expired: false }, &())
            .await
            .expect("a transient rejection is not an error");

        assert!(matches!(
            outcome,
            RelayOutcome::Transient(MockSession { expired: false }, reason)
                if reason == "transient rejection"
        ));
        assert_eq!(good.requests(), 0);
        assert_eq!(counts(&db, &transient), Some((1, 0)));
        assert_eq!(counts(&db, &good), None);
    }

    /// A relay that stalls times out, counts as failing, and the request goes
    /// through the next relay, whether it stalls before answering or partway
    /// through the body.
    #[tokio::test]
    async fn stalling_relay_falls_through_to_the_next() {
        let stalling = stalling_relay().await;
        let mid_body = mid_response_stalling_relay(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".to_vec(),
        )
        .await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&stalling, &mid_body, &good];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (mut manager, db) = manager(&relays, tmp.path());
        manager.relay_timeout = TEST_TIMEOUT;

        let outcome = tokio::time::timeout(
            HANG_GUARD,
            manager.post_via_relays(urls(&relays), MockSession { expired: false }, &()),
        )
        .await
        .expect("the stalling relays should time out")
        .expect("the third relay should work");

        assert!(matches!(outcome, RelayOutcome::Done(body) if body == b"response"));
        assert_eq!((stalling.requests(), mid_body.requests(), good.requests()), (1, 1, 1));
        assert_eq!(counts(&db, &good), Some((1, 0)));
        for relay in [&stalling, &mid_body] {
            assert_eq!(counts(&db, relay), Some((0, 1)), "{}", relay.url);
            let last_error = stats_for(&db, relay).and_then(|s| s.last_error).unwrap_or_default();
            assert!(last_error.contains("timed out"), "unexpected error: {last_error}");
        }
    }

    /// A body longer than an OHTTP response counts against the relay, whether
    /// or not the relay declared its length up front.
    #[tokio::test]
    async fn oversized_body_falls_through_to_the_next_relay() {
        let oversized = vec![0u8; MAX_RESPONSE_BYTES + 1];
        let declared = mock_relay("200 OK", oversized.clone()).await;
        let mut undeclared_response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        undeclared_response.extend_from_slice(&oversized);
        let undeclared = mock_relay_raw(undeclared_response).await;
        let good = mock_relay("200 OK", vec![0u8; MAX_RESPONSE_BYTES]).await;
        let relays = [&declared, &undeclared, &good];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&relays, tmp.path());

        let outcome = manager
            .post_via_relays(urls(&relays), MockSession { expired: false }, &())
            .await
            .expect("the last relay should work");

        assert!(matches!(outcome, RelayOutcome::Done(body) if body.len() == MAX_RESPONSE_BYTES));
        for relay in [&declared, &undeclared] {
            assert_eq!(counts(&db, relay), Some((0, 1)), "{}", relay.url);
            let last_error = stats_for(&db, relay).and_then(|s| s.last_error).unwrap_or_default();
            assert!(last_error.contains("longer than"), "unexpected error: {last_error}");
        }
        assert_eq!(counts(&db, &good), Some((1, 0)));
    }

    /// When every relay fails, the session is handed back to retry later
    /// with the last relay's error, however the relays failed.
    #[tokio::test]
    async fn post_returns_the_session_when_every_relay_fails() {
        let error_status = mock_relay("503 Service Unavailable", vec![]).await;
        let bad_gateway = mock_relay("502 Bad Gateway", vec![]).await;
        let undecapsulated = mock_relay("200 OK", b"decapsulation".to_vec()).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&error_status, &bad_gateway, &undecapsulated], tmp.path());

        for (relays, last_error) in [
            (vec![&error_status, &bad_gateway], "502"),
            (vec![&bad_gateway, &undecapsulated], "decapsulation failure"),
        ] {
            let outcome = manager
                .post_via_relays(urls(&relays), MockSession { expired: false }, &())
                .await
                .expect("failing relays are not an error");

            let RelayOutcome::Transient(MockSession { expired: false }, reason) = outcome else {
                panic!("every relay failed, so the session should be handed back");
            };
            assert!(reason.contains("via all 2 relays"), "unexpected reason: {reason}");
            assert!(reason.contains(last_error), "unexpected reason: {reason}");
        }
        assert_eq!(counts(&db, &error_status), Some((0, 1)));
        assert_eq!(counts(&db, &bad_gateway), Some((0, 2)));
        assert_eq!(counts(&db, &undecapsulated), Some((0, 1)));
    }

    /// With no relays there is nothing to retry, so the request fails.
    #[tokio::test]
    async fn post_fails_without_relays() {
        let configured = mock_relay("200 OK", b"response".to_vec()).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, _db) = manager(&[&configured], tmp.path());

        let err = manager
            .post_via_relays(Vec::new(), MockSession { expired: false }, &())
            .await
            .err()
            .expect("there are no relays");

        assert!(err.to_string().contains("No OHTTP relays"), "unexpected error: {err}");
    }

    /// A fatal rejection has already been persisted, so no other relay is
    /// tried. The relay delivered the directory's response, so it counts as a
    /// success.
    #[tokio::test]
    async fn post_stops_at_a_fatal_rejection() {
        let fatal = mock_relay("200 OK", b"fatal".to_vec()).await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&fatal, &good];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&relays, tmp.path());

        let outcome = manager
            .post_via_relays(urls(&relays), MockSession { expired: false }, &())
            .await
            .expect("a fatal rejection is returned as an outcome");

        assert!(matches!(outcome, RelayOutcome::Failed(e) if e == "fatal rejection"));
        assert_eq!(good.requests(), 0);
        assert_eq!(counts(&db, &fatal), Some((1, 0)));
        assert_eq!(counts(&db, &good), None);
    }

    /// A receiver session polling `DIRECTORY` with the test OHTTP keys.
    fn receiver_session(
        db: &Arc<Database>,
    ) -> (payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>, ReceiverPersister)
    {
        receiver_session_on(db, DIRECTORY)
    }

    /// A receiver session polling `directory` with the test OHTTP keys.
    fn receiver_session_on(
        db: &Arc<Database>,
        directory: &str,
    ) -> (payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>, ReceiverPersister)
    {
        let keys = payjoin::OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
            .expect("test keys should decode");
        let address = payjoin::bitcoin::Address::p2wsh(
            &payjoin::bitcoin::ScriptBuf::new(),
            payjoin::bitcoin::Network::Regtest,
        );
        let persister = ReceiverPersister::new(db.clone()).expect("persister should open");
        let receiver = payjoin::receive::v2::ReceiverBuilder::new(address, directory, keys)
            .expect("builder should accept the directory")
            .build()
            .save(&persister)
            .expect("session should save");
        (receiver, persister)
    }

    /// A relay that answers with a correctly sized body it made up fails
    /// OHTTP decapsulation. It counts against the relay, and the request
    /// moves on to the next relay.
    #[tokio::test]
    async fn forged_reply_counts_against_the_relay() {
        let forged =
            mock_relay("200 OK", vec![0u8; payjoin::directory::ENCAPSULATED_MESSAGE_BYTES]).await;
        let gateway = mock_gateway_relay(202).await;
        let relays = [&forged, &gateway];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&relays, tmp.path());
        let (receiver, persister) = receiver_session(&db);

        let outcome = manager
            .post_via_relays(urls(&relays), receiver, &persister)
            .await
            .expect("an outcome should be returned");

        assert!(matches!(outcome, RelayOutcome::Done(OptionalTransitionOutcome::Stasis(_))));
        assert_eq!(counts(&db, &forged), Some((0, 1)));
        assert_eq!(counts(&db, &gateway), Some((1, 0)));
        let last_error = stats_for(&db, &forged).and_then(|s| s.last_error).unwrap_or_default();
        assert!(last_error.contains("Decapsulation"), "unexpected error: {last_error}");
    }

    /// An error status inside a response that passed OHTTP decapsulation came
    /// from the directory. The session retries it later instead of through
    /// another relay, and the relay that delivered it counts as a success.
    #[tokio::test]
    async fn directory_error_status_stops_at_the_relay() {
        let gateway = mock_gateway_relay(503).await;
        let other = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&gateway, &other];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&relays, tmp.path());
        let (receiver, persister) = receiver_session(&db);

        let outcome = manager
            .post_via_relays(urls(&relays), receiver, &persister)
            .await
            .expect("an outcome should be returned");

        assert!(
            matches!(&outcome, RelayOutcome::Transient(_, reason) if reason.contains("503")),
            "unexpected outcome"
        );
        assert_eq!((gateway.requests(), other.requests()), (1, 0));
        assert_eq!(counts(&db, &gateway), Some((1, 0)));
        assert_eq!(counts(&db, &other), None);
    }

    /// A storage error stops without trying another relay, and is not
    /// counted for or against the relay.
    #[tokio::test]
    async fn post_stops_at_a_storage_error() {
        let storage = mock_relay("200 OK", b"storage".to_vec()).await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&storage, &good];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&relays, tmp.path());

        let outcome = manager
            .post_via_relays(urls(&relays), MockSession { expired: false }, &())
            .await
            .expect("a storage error is returned as an outcome");

        assert!(matches!(outcome, RelayOutcome::Failed(e) if e == "storage error"));
        assert_eq!(good.requests(), 0);
        assert_eq!(counts(&db, &storage), None);
        assert_eq!(counts(&db, &good), None);
    }

    /// An expired session sends nothing and records nothing.
    #[tokio::test]
    async fn post_stops_when_the_session_has_expired() {
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&good], tmp.path());

        let outcome = manager
            .post_via_relays(urls(&[&good]), MockSession { expired: true }, &())
            .await
            .expect("expiry is returned as an outcome");

        assert!(matches!(outcome, RelayOutcome::Expired));
        assert_eq!(good.requests(), 0);
        assert_eq!(counts(&db, &good), None);
    }

    /// Mailrooms run by three operators, each serving as relay and directory
    /// from one URL.
    const MAILROOMS: [&str; 3] =
        ["https://pj.one.example", "https://payjoin.lab.two.example", "https://three.example"];

    /// A manager configured with `relays` and `directories` by URL.
    fn manager_for(relays: &[&str], directories: &[&str], db_dir: &Path) -> MailroomManager {
        let cli = Cli::parse_from([
            "payjoin-cli",
            "--ohttp-relays",
            &relays.join(","),
            "--pj-directories",
            &directories.join(","),
            "history",
        ]);
        let config = Config::new(&cli).expect("config should be valid");
        let db = Database::create(db_dir.join("payjoin.sqlite")).expect("database should open");
        MailroomManager::new(config, Arc::new(db))
    }

    fn url(s: &str) -> Url { Url::parse(s).expect("URL should be valid") }

    /// With every operator running both roles, a session never gets a relay
    /// of its directory's operator, however the picks fall, and every other
    /// operator's relay stays in use.
    #[test]
    fn relay_of_the_directory_operator_is_never_used() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let manager = manager_for(&MAILROOMS, &MAILROOMS, tmp.path());
        for _ in 0..200 {
            let directory = manager.choose_directory().expect("a directory should be chosen");
            let relays = manager.relays_for(&directory).expect("other operators' relays remain");
            assert_eq!(relays.len(), MAILROOMS.len() - 1, "{directory}: {relays:?}");
            for relay in &relays {
                assert_ne!(registrable_domain(relay), registrable_domain(&directory));
            }
        }
    }

    /// A directory whose operator runs every relay has no relay to use, and
    /// the error names the shared domain. Nothing is sent.
    #[tokio::test]
    async fn no_relay_for_a_directory_of_the_relays_operator() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let manager = manager_for(
            &["https://pj.one.example", "https://ohttp.one.example"],
            &["https://one.example"],
            tmp.path(),
        );
        let directory = url("https://one.example");

        let err = manager.relays_for(&directory).expect_err("every relay is the directory's");
        assert!(err.to_string().contains("run under one.example"), "unexpected error: {err}");
        let err = manager
            .post_via_relay(MockSession { expired: false }, &directory, &())
            .await
            .err()
            .expect("there is no relay to post through");
        assert!(err.to_string().contains("run under one.example"), "unexpected error: {err}");
        let err = manager
            .fetch_ohttp_keys_from_directory(&directory)
            .await
            .err()
            .expect("there is no relay to fetch keys through");
        assert!(err.to_string().contains("run under one.example"), "unexpected error: {err}");
    }

    /// A receiver only picks a directory it has an independent relay for,
    /// and fails, naming the domain, when there is none.
    #[test]
    fn receiver_skips_directories_of_the_relays_operator() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let manager = manager_for(&[MAILROOMS[0]], &MAILROOMS[..2], tmp.path());
        for _ in 0..100 {
            assert_eq!(manager.choose_directory().unwrap(), url(MAILROOMS[1]));
        }

        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let manager = manager_for(&[MAILROOMS[0]], &[MAILROOMS[0]], tmp.path());
        let err = manager.choose_directory().expect_err("the only directory shares the relay");
        assert!(err.to_string().contains("run under one.example"), "unexpected error: {err}");
    }

    /// A resumed receiver and the sender both recover the directory from the
    /// session's Payjoin URI, so neither gets a relay of its operator.
    #[test]
    fn session_directory_comes_from_the_payjoin_uri() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let manager = manager_for(&MAILROOMS, &MAILROOMS, tmp.path());
        let db = Arc::new(
            Database::create(tmp.path().join("sessions.sqlite")).expect("database should open"),
        );
        let (receiver, persister) = receiver_session_on(&db, MAILROOMS[0]);
        let shared_uri = receiver.pj_uri().to_string();
        drop(receiver);

        let (_, history) =
            payjoin::receive::v2::replay_event_log(&persister).expect("the session should replay");
        let resumed = directory_of(&history.pj_uri().extras().endpoint()).unwrap();
        let sender_uri = payjoin::Uri::try_from(shared_uri.as_str())
            .expect("the URI should parse")
            .assume_checked()
            .check_pj_supported()
            .expect("the URI should support Payjoin");
        let sent_to = directory_of(&sender_uri.extras().endpoint()).unwrap();

        // The shared URI is upper case, so only the domain, which is
        // compared case-insensitively, is the same.
        assert_eq!(registrable_domain(&resumed).as_deref(), Some("one.example"));
        assert_eq!(registrable_domain(&sent_to).as_deref(), Some("one.example"));
        for _ in 0..100 {
            let relays = manager.relays_for(&resumed).unwrap();
            assert!(!relays.contains(&url(MAILROOMS[0])), "{relays:?}");
        }
    }

    /// Every default directory keeps the relays of the other default
    /// operators.
    #[test]
    fn default_relays_pair_with_every_default_directory() {
        use crate::app::config::DEFAULT_MAILROOMS;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let manager = manager_for(&DEFAULT_MAILROOMS, &DEFAULT_MAILROOMS, tmp.path());
        for directory in DEFAULT_MAILROOMS {
            let relays = manager.relays_for(&url(directory)).expect("other operators remain");
            assert_eq!(relays.len(), DEFAULT_MAILROOMS.len() - 1, "{directory}: {relays:?}");
        }
    }

    #[test]
    fn registrable_domain_is_the_last_two_host_labels() {
        let domain = |s| registrable_domain(&url(s));
        assert_eq!(
            domain("https://pj.pow.plan-b.foundation").as_deref(),
            Some("plan-b.foundation")
        );
        assert_eq!(domain("https://a.b.Example.COM.").as_deref(), Some("example.com"));
        assert_eq!(domain("https://example.com").as_deref(), Some("example.com"));
        assert_eq!(domain("https://localhost:8080"), None);
        assert_eq!(domain("http://127.0.0.1:8080"), None);
        assert_eq!(domain("http://[::1]:8080"), None);
    }

    /// Hosts without a registrable domain, as in local test setups, are
    /// never paired by the rule.
    #[test]
    fn hosts_without_a_registrable_domain_are_independent() {
        assert!(independent(&url("http://localhost:1234"), &url("https://localhost:4443")));
        assert!(independent(&url("http://127.0.0.1:1234"), &url("https://127.0.0.1:4443")));
        assert!(independent(&url("http://127.0.0.1:1234"), &url("https://one.example")));
    }
}
