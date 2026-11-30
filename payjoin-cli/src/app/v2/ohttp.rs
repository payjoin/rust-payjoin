//! OHTTP relay and payjoin directory selection / key bootstrapping for the payjoin-cli.
//!
//! [`MailroomManager`] hands out the configured relays in a fresh random order
//! for every request, so a caller tries each relay at most once per request and
//! moves on to the next one when a relay fails. A relay that fails one request
//! is still tried on later requests. Every attempt is recorded in the database
//! so `payjoin-cli relay-stats` can show how often each relay has failed.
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

use anyhow::{anyhow, Result};
use payjoin::Url;

use super::Config;
use crate::db::Database;

#[derive(Debug, Clone)]
pub struct MailroomManager {
    config: Config,
    db: Arc<Database>,
    failed_directories: Arc<Mutex<Vec<Url>>>,
}

impl MailroomManager {
    pub fn new(config: Config, db: Arc<Database>) -> Self {
        MailroomManager { config, db, failed_directories: Arc::new(Mutex::new(Vec::new())) }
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
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let addr = listener.local_addr().expect("listener should have an address");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let body = body.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    // A GET has no body, so the request ends with its head.
                    let mut buf = vec![0u8; 4096];
                    let mut read = 0;
                    while !buf[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf[read..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read += n,
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                });
            }
        });
        let url = Url::parse(&format!("http://{addr}")).expect("relay URL should be valid");
        MockRelay { url, requests }
    }

    fn manager(relays: &[&MockRelay], db_dir: &Path) -> (MailroomManager, Arc<Database>) {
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
}
