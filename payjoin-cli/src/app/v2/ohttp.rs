//! OHTTP relay and payjoin directory selection / key bootstrapping for the payjoin-cli.
//!
//! [`MailroomManager`] hands out the configured relays in a fresh random order
//! for every request, so a caller tries each relay at most once per request and
//! moves on to the next one when a relay fails. A relay that fails one request
//! is still tried on later requests. Every attempt is recorded in the database
//! so `payjoin-cli relay-stats` can show how often each relay has failed.
//!
//! `post_via_relay` sends one [`RelayExchange`] and has the session process
//! the response inside the relay loop. A relay counts as successful only once
//! the session has accepted its response. A relay that returns a 2xx with a
//! truncated body, or one the session rejects transiently, is recorded as
//! failing, and the next relay is tried. A fatal rejection also counts as a
//! failure, since a relay can cause one by sending a body that fails OHTTP
//! decapsulation. A request that every relay failed is handed back so the
//! user can resume the session later.
//!
//! A relay that does not answer a POST within [`RELAY_TIMEOUT`] fails too,
//! so one that stalls cannot hold up the request, as does one that sends a
//! body longer than an OHTTP response can be. The library's OHTTP key fetch
//! sets its own 10 second timeout.
//!
//! Directories that fail are excluded from future selections for the lifetime
//! of the [`MailroomManager`].
//!
//! `unwrap_ohttp_keys_or_else_fetch_from_directory` returns user-supplied keys
//! when present, otherwise fetches OHTTP keys from the given directory through
//! the relays in random order. It fails only when every relay fails, and the
//! caller then drops the directory. Once a directory is chosen for a session
//! it must not change. The directory is embedded in the BIP21 URI at session
//! creation and recovered from the session event log on resume.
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

    /// The configured relays in a new random order.
    pub fn shuffled_relays(&self) -> Result<Vec<Url>> {
        use payjoin::bitcoin::secp256k1::rand::prelude::SliceRandom;
        let mut relays = self.config.v2()?.ohttp_relays.clone();
        if relays.is_empty() {
            return Err(anyhow!("No OHTTP relays configured"));
        }
        relays.shuffle(&mut payjoin::bitcoin::key::rand::thread_rng());
        Ok(relays)
    }

    /// Send `state`'s request through the relays in random order until the
    /// session accepts a response.
    ///
    /// A relay fails when the HTTP request fails, the body cannot be read, or
    /// the session rejects the response transiently, and the next relay is
    /// tried. A fatal rejection stops, since the session has already persisted
    /// it, and counts as a failure for the relay. When every relay fails,
    /// returns [`RelayOutcome::Transient`] with the reason, to be retried
    /// later. Returns an error only if building the request fails for a
    /// reason other than expiry, or if there are no relays.
    pub(crate) async fn post_via_relay<S: RelayExchange>(
        &self,
        state: S,
        persister: &S::Persister,
    ) -> Result<RelayOutcome<S>> {
        self.post_via_relays(self.shuffled_relays()?, state, persister).await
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
                Processed::Transient(current, message) => {
                    tracing::debug!("Response via relay {relay} rejected: {message}");
                    self.record_relay_failure(&relay, &message);
                    state = current;
                    last_error = Some(anyhow!(message));
                }
                // A relay can cause a fatal rejection by sending a body of
                // the right size that fails OHTTP decapsulation, which the
                // library treats as fatal. A rejection from the directory or
                // the other party lands on whichever relay was picked at
                // random, so it spreads across the relays and does not single
                // one out.
                Processed::Fatal(e) => {
                    tracing::debug!("Response via relay {relay} rejected fatally: {e}");
                    self.record_relay_failure(&relay, &e);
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

    pub fn choose_directory(&self) -> Result<Url> {
        use payjoin::bitcoin::secp256k1::rand::prelude::SliceRandom;
        let directories = &self.config.v2()?.pj_directories;
        let failed_directories =
            self.failed_directories.lock().expect("Lock should not be poisoned");
        let remaining_directories: Vec<_> =
            directories.iter().filter(|d| !failed_directories.contains(d)).cloned().collect();

        if remaining_directories.is_empty() {
            return Err(anyhow!("No valid directories available"));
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
        self.fetch_ohttp_keys_via(self.shuffled_relays()?, directory).await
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
                // Every failure counts against the relay and moves on to the
                // next one, including an unexpected status or an oversized
                // body that look like the directory's fault. An honest,
                // working relay fails these only when the others do too, so
                // the directory is not blamed until every relay has failed.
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

pub(crate) struct ValidatedOhttpKeys {
    pub(crate) ohttp_keys: payjoin::OhttpKeys,
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use clap::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::cli::Cli;

    /// Never contacted: the relay answers in its place.
    const DIRECTORY: &str = "http://directory.invalid/";

    struct MockRelay {
        url: Url,
        requests: Arc<AtomicUsize>,
    }

    impl MockRelay {
        fn requests(&self) -> usize { self.requests.load(Ordering::SeqCst) }
    }

    /// Start an HTTP proxy that answers every request with `status` and `body`.
    async fn mock_relay(status: &'static str, body: Vec<u8>) -> MockRelay {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        mock_relay_raw(response).await
    }

    /// Start an HTTP proxy that reads each request and then writes `response`
    /// as is and closes the connection.
    async fn mock_relay_raw(response: Vec<u8>) -> MockRelay { serve_raw(response, false).await }

    /// Start an HTTP proxy that reads each request, writes `response` as is
    /// and then holds the connection open without sending anything more.
    async fn mid_response_stalling_relay(response: Vec<u8>) -> MockRelay {
        serve_raw(response, true).await
    }

    async fn serve_raw(response: Vec<u8>, hold_open: bool) -> MockRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let addr = listener.local_addr().expect("listener should have an address");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let response = response.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let request_len = loop {
                        if let Some(head_len) = head_len(&buf) {
                            break head_len + content_length(&buf[..head_len]);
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
        // `main` is not run in unit tests, and reqwest has no fallback
        // provider. Another test may have installed it already.
        let _ = crate::install_crypto_provider();
        let relays = relays.iter().map(|r| r.url.as_str()).collect::<Vec<_>>().join(",");
        let cli = Cli::parse_from([
            "payjoin-cli",
            "--ohttp-relays",
            &relays,
            "--pj-directories",
            DIRECTORY,
            "history",
        ]);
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

    /// A session that accepts any response except `transient`, `fatal` and
    /// `storage`.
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

    /// An error status, a truncated body and a transient rejection each move
    /// on to the next relay and count as failures.
    #[tokio::test]
    async fn post_falls_through_to_a_relay_that_works() {
        let error_status = mock_relay("503 Service Unavailable", vec![]).await;
        let truncated = mock_relay_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort".to_vec(),
        )
        .await;
        let transient = mock_relay("200 OK", b"transient".to_vec()).await;
        let good = mock_relay("200 OK", b"response".to_vec()).await;
        let relays = [&error_status, &truncated, &transient, &good];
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
        assert!(error(&transient).contains("transient rejection"), "{}", error(&transient));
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
        let transient = mock_relay("200 OK", b"transient".to_vec()).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&error_status, &bad_gateway, &transient], tmp.path());

        for (relays, last_error) in [
            (vec![&error_status, &bad_gateway], "502"),
            (vec![&bad_gateway, &transient], "transient rejection"),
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
        assert_eq!(counts(&db, &transient), Some((0, 1)));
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
    /// tried. A relay can cause a fatal rejection, so it counts as a failure.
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
        assert_eq!(counts(&db, &fatal), Some((0, 1)));
        assert_eq!(counts(&db, &good), None);
    }

    /// A relay that answers with a correctly sized body it made up fails
    /// OHTTP decapsulation, which aborts a real session, and counts against
    /// the relay.
    #[tokio::test]
    async fn forged_reply_counts_against_the_relay() {
        use payjoin::receive::v2::ReceiverBuilder;

        let forged =
            mock_relay("200 OK", vec![0u8; payjoin::directory::ENCAPSULATED_MESSAGE_BYTES]).await;
        let honest = mock_relay("200 OK", vec![]).await;
        let relays = [&forged, &honest];
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&relays, tmp.path());

        let keys = payjoin::OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
            .expect("test keys should decode");
        let address = payjoin::bitcoin::Address::p2wsh(
            &payjoin::bitcoin::ScriptBuf::new(),
            payjoin::bitcoin::Network::Regtest,
        );
        let persister =
            crate::db::v2::ReceiverPersister::new(db.clone()).expect("persister should open");
        let receiver = ReceiverBuilder::new(address, DIRECTORY, keys)
            .expect("builder should accept the directory")
            .build()
            .save(&persister)
            .expect("session should save");

        let outcome = manager
            .post_via_relays(urls(&relays), receiver, &persister)
            .await
            .expect("an outcome should be returned");

        assert!(matches!(outcome, RelayOutcome::Failed(e) if e.is_fatal()));
        assert_eq!(honest.requests(), 0);
        assert_eq!(counts(&db, &forged), Some((0, 1)));
        let last_error = stats_for(&db, &forged).and_then(|s| s.last_error).unwrap_or_default();
        assert!(last_error.contains("Decapsulation"), "unexpected error: {last_error}");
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
}
