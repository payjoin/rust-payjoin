//! OHTTP relay and payjoin directory selection for the payjoin-cli.
//!
//! Relay selection, failover and the processing of each relay's response
//! live in [`payjoin::request_handler`]. [`MailroomManager`] wires the
//! configured relays, directories, pinned OHTTP keys and root certificate
//! into a [`RequestHandler`], and records the outcome of every relay attempt
//! in the database so `payjoin-cli relay-stats` can show how often each
//! relay has failed.
//!
//! Once a directory is chosen for a session it must not change. The
//! directory is embedded in the BIP21 URI at session creation and recovered
//! from the session on resume, and [`RequestHandler::post`] takes it from
//! the session itself.
use std::fmt;
use std::sync::Arc;

#[cfg(feature = "_manual-tls")]
use anyhow::Context;
use anyhow::{anyhow, Result};
use payjoin::bitcoin::secp256k1::rand::rngs::StdRng;
use payjoin::bitcoin::secp256k1::rand::seq::SliceRandom;
use payjoin::bitcoin::secp256k1::rand::SeedableRng;
use payjoin::request_handler::{RelayExchange, RelayObserver, RelayOutcome, RequestHandler};
use payjoin::{OhttpKeys, Url};

use super::Config;
use crate::db::Database;

#[derive(Debug, Clone)]
pub struct MailroomManager {
    handler: RequestHandler,
    directories: Vec<Url>,
    ohttp_keys: Option<OhttpKeys>,
}

impl MailroomManager {
    pub fn new(config: &Config, db: Arc<Database>) -> Result<Self> {
        let v2 = config.v2()?;
        let handler =
            RequestHandler::new(v2.ohttp_relays.clone()).with_observer(RelayStatsRecorder { db });
        #[cfg(feature = "_manual-tls")]
        let handler = match config.root_certificate.as_ref() {
            Some(cert_path) => handler.with_cert_der(
                std::fs::read(cert_path)
                    .with_context(|| format!("Failed to read {}", cert_path.display()))?,
            ),
            None => handler,
        };
        Ok(MailroomManager {
            handler,
            directories: v2.pj_directories.clone(),
            ohttp_keys: v2.ohttp_keys.clone(),
        })
    }

    /// Choose a directory for a new receiver session, along with its OHTTP
    /// keys.
    ///
    /// With user-supplied keys, a directory is picked at random and the keys
    /// are pinned to it, so no keys are fetched. Otherwise
    /// directories are tried in random order until one yields keys through
    /// some relay. A directory is passed over only once every relay has
    /// failed to fetch its keys.
    pub(crate) async fn choose_directory_and_keys(&self) -> Result<(Url, OhttpKeys)> {
        let mut rng = StdRng::from_entropy();
        let Some(ohttp_keys) = &self.ohttp_keys else {
            return Ok(self.handler.fetch_ohttp_keys_from(&self.directories, &mut rng).await?);
        };
        let directory = self
            .directories
            .choose(&mut rng)
            .cloned()
            .ok_or_else(|| anyhow!("No valid directories available"))?;
        let handle = self.handler.for_directory(directory).with_ohttp_keys(ohttp_keys.clone());
        let keys = handle.fetch_ohttp_keys(&mut rng).await?;
        Ok((handle.directory().clone(), keys))
    }

    /// Send `state`'s request to its directory through the relays in random
    /// order until the session accepts a response. See
    /// [`RequestHandler::post`].
    pub(crate) async fn post_via_relay<S, P>(
        &self,
        state: S,
        persister: &P,
    ) -> Result<RelayOutcome<S, S::Output, S::Error>>
    where
        S: RelayExchange<P>,
    {
        let mut rng = StdRng::from_entropy();
        Ok(self.handler.post(state, persister, &mut rng).await?)
    }
}

/// Records every relay attempt in the database for `relay-stats`.
struct RelayStatsRecorder {
    db: Arc<Database>,
}

/// A database error is logged and otherwise ignored so that it cannot fail
/// the request.
impl RelayObserver for RelayStatsRecorder {
    fn relay_succeeded(&self, relay: &Url) {
        if let Err(e) = self.db.record_relay_success(relay.as_str()) {
            tracing::warn!("Failed to record success for relay {relay}: {e}");
        }
    }

    fn relay_failed(&self, relay: &Url, error: &dyn fmt::Display) {
        if let Err(e) = self.db.record_relay_failure(relay.as_str(), &error.to_string()) {
            tracing::warn!("Failed to record failure for relay {relay}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use clap::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::cli::Cli;

    /// Never contacted: the relay answers in its place.
    const DIRECTORY: &str = "http://directory.invalid/";

    /// Start an HTTP proxy that answers every request with `status` and
    /// `body`.
    async fn mock_relay(status: &'static str, body: Vec<u8>) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let addr = listener.local_addr().expect("listener should have an address");
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let response = response.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = stream.write_all(&response).await;
                });
            }
        });
        Url::parse(&format!("http://{addr}")).expect("relay URL should be valid")
    }

    fn manager(relays: &[&Url], db_dir: &Path) -> (MailroomManager, Arc<Database>) {
        manager_with_args(relays, db_dir, &[])
    }

    fn manager_with_args(
        relays: &[&Url],
        db_dir: &Path,
        extra_args: &[&str],
    ) -> (MailroomManager, Arc<Database>) {
        let relays = relays.iter().map(|r| r.as_str()).collect::<Vec<_>>().join(",");
        let mut args =
            vec!["payjoin-cli", "--ohttp-relays", &relays, "--pj-directories", DIRECTORY];
        args.extend_from_slice(extra_args);
        args.push("history");
        let cli = Cli::parse_from(args);
        let config = Config::new(&cli).expect("config should be valid");
        let db = Arc::new(
            Database::create(db_dir.join("payjoin.sqlite")).expect("database should open"),
        );
        (MailroomManager::new(&config, db.clone()).expect("manager should build"), db)
    }

    fn stats_for(db: &Database, relay: &Url) -> Option<crate::db::v2::RelayStats> {
        db.get_relay_stats()
            .expect("query should succeed")
            .into_iter()
            .find(|s| s.relay_url == relay.as_str())
    }

    /// Every failed relay attempt is recorded for `relay-stats`, with its
    /// error, and the directory is given up only once every relay failed.
    #[tokio::test]
    async fn relay_failures_are_recorded() {
        let a = mock_relay("503 Service Unavailable", vec![]).await;
        let b = mock_relay("404 Not Found", vec![]).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&a, &b], tmp.path());

        let err = manager.choose_directory_and_keys().await.expect_err("every relay failed");
        assert!(err.to_string().contains("No valid directories"), "unexpected error: {err}");

        for (relay, status) in [(&a, "503"), (&b, "404")] {
            let stats = stats_for(&db, relay).expect("relay should be recorded");
            assert_eq!((stats.successes, stats.failures), (0, 1), "{relay}");
            let last_error = stats.last_error.expect("failure should store its error");
            assert!(last_error.contains(status), "unexpected error: {last_error}");
        }
    }

    /// A relay that delivers the directory's keys is recorded as
    /// successful.
    #[tokio::test]
    async fn relay_successes_are_recorded() {
        let good = mock_relay("200 OK", payjoin_test_utils::ohttp_key_config_bytes()).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&good], tmp.path());

        let (directory, _keys) =
            manager.choose_directory_and_keys().await.expect("keys should be fetched");

        assert_eq!(directory.as_str(), DIRECTORY);
        let stats = stats_for(&db, &good).expect("relay should be recorded");
        assert_eq!((stats.successes, stats.failures), (1, 0));
    }

    /// User-supplied keys are pinned to the chosen directory and returned
    /// without fetching keys through a relay. Session requests still go
    /// through the relays.
    #[tokio::test]
    async fn pinned_ohttp_keys_skip_the_key_fetch() {
        let failing = mock_relay("503 Service Unavailable", vec![]).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let key_bytes = payjoin_test_utils::ohttp_key_config_bytes();
        let keys_path = tmp.path().join("ohttp-keys");
        std::fs::write(&keys_path, &key_bytes).expect("keys should be written");
        let keys_path = keys_path.to_str().expect("path should be UTF-8");
        let (manager, db) =
            manager_with_args(&[&failing], tmp.path(), &["--ohttp-keys", keys_path]);

        let (directory, keys) =
            manager.choose_directory_and_keys().await.expect("pinned keys should be returned");

        assert_eq!(directory.as_str(), DIRECTORY);
        assert_eq!(keys, OhttpKeys::decode(&key_bytes).expect("test keys should decode"));
        assert!(stats_for(&db, &failing).is_none(), "no key fetch should go through a relay");
    }
}
