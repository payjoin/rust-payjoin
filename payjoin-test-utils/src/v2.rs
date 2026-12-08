use std::result::Result;
use std::sync::Arc;
use std::time::Duration;

type RelayEntry = (u16, Option<JoinHandle<Result<(), BoxSendSyncError>>>);

use http::StatusCode;
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{KeyId, SymmetricSuite};
use payjoin::io::{fetch_ohttp_keys_with_cert, Error as IOError};
pub use payjoin::persist::{InMemoryPersister, SessionPersister};
use payjoin::OhttpKeys;
use rcgen::Certificate;
use reqwest::{Client, ClientBuilder};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;
use tempfile::tempdir;
use tokio::task::JoinHandle;

use crate::BoxSendSyncError;

pub struct TestServices {
    cert: Certificate,
    directory: (u16, Option<JoinHandle<Result<(), BoxSendSyncError>>>),
    directory_storage: std::path::PathBuf,
    ohttp_relays: Vec<RelayEntry>,
    http_agent: Arc<Client>,
}

impl TestServices {
    pub async fn initialize() -> Result<Self, BoxSendSyncError> {
        Self::initialize_with_relays(2).await
    }

    pub async fn initialize_with_relays(num_relays: u8) -> Result<Self, BoxSendSyncError> {
        // TODO add a UUID, and cleanup guard to delete after on successful run
        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.signing_key.serialize_der();
        let cert_key = (cert_der.clone(), key_der);

        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(cert.cert.der().to_vec())).unwrap();

        let (directory_port, directory_handle, directory_storage) =
            init_directory_with_storage(cert_key, root_store.clone()).await?;

        let mut ohttp_relays = Vec::with_capacity(num_relays as usize);
        for _ in 0..num_relays {
            let relay = init_ohttp_relay(root_store.clone(), None).await?;
            ohttp_relays.push((relay.0, Some(relay.1)));
        }

        let http_agent: Arc<Client> = Arc::new(http_agent(cert_der)?);

        Ok(Self {
            cert: cert.cert,
            directory: (directory_port, Some(directory_handle)),
            directory_storage,
            ohttp_relays,
            http_agent,
        })
    }

    pub fn cert(&self) -> Vec<u8> { self.cert.der().to_vec() }

    pub fn directory_url(&self) -> String { format!("https://localhost:{}", self.directory.0) }

    /// The directory's storage directory: its OHTTP keys and stored mailbox payloads, for tests
    /// that check what someone holding the directory's records could read.
    pub fn directory_storage(&self) -> &std::path::Path { &self.directory_storage }

    pub fn take_directory_handle(&mut self) -> JoinHandle<Result<(), BoxSendSyncError>> {
        self.directory.1.take().expect("directory handle not found")
    }

    pub fn ohttp_relay_url(&self) -> String {
        format!("http://localhost:{}", self.ohttp_relays[0].0)
    }

    pub fn ohttp_relay_urls(&self) -> String {
        self.ohttp_relays
            .iter()
            .map(|r| format!("http://localhost:{}", r.0))
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn ohttp_gateway_url(&self) -> String {
        format!("{}/.well-known/ohttp-gateway", self.directory_url())
    }

    pub fn take_ohttp_relay_handle(&mut self) -> JoinHandle<Result<(), BoxSendSyncError>> {
        let handles: Vec<_> = self
            .ohttp_relays
            .iter_mut()
            .map(|r| r.1.take().expect("ohttp relay handle not found"))
            .collect();
        tokio::spawn(async move {
            match futures::future::select_all(handles).await {
                (Ok(inner), _idx, _rest) => inner,
                (Err(e), _idx, _rest) => Err(e.into()),
            }
        })
    }

    pub fn http_agent(&self) -> Arc<Client> { self.http_agent.clone() }

    pub async fn wait_for_services_ready(&self) -> Result<(), &'static str> {
        for relay in &self.ohttp_relays {
            wait_for_service_ready(&format!("http://localhost:{}", relay.0), self.http_agent())
                .await?;
        }
        wait_for_service_ready(&self.directory_url(), self.http_agent()).await?;
        Ok(())
    }

    pub async fn fetch_ohttp_keys(&self) -> Result<OhttpKeys, IOError> {
        fetch_ohttp_keys_with_cert(
            self.ohttp_relay_url().as_str(),
            self.directory_url().as_str(),
            &self.cert(),
        )
        .await
    }
}

pub async fn init_directory(
    local_cert_key: (Vec<u8>, Vec<u8>),
    root_store: RootCertStore,
) -> std::result::Result<
    (u16, tokio::task::JoinHandle<std::result::Result<(), BoxSendSyncError>>),
    BoxSendSyncError,
> {
    let (port, handle, _storage) = init_directory_with_storage(local_cert_key, root_store).await?;
    Ok((port, handle))
}

async fn init_directory_with_storage(
    local_cert_key: (Vec<u8>, Vec<u8>),
    root_store: RootCertStore,
) -> std::result::Result<
    (u16, tokio::task::JoinHandle<std::result::Result<(), BoxSendSyncError>>, std::path::PathBuf),
    BoxSendSyncError,
> {
    let tempdir = tempdir()?;
    let storage = tempdir.path().to_path_buf();
    let config = payjoin_mailroom::config::Config::new(
        "[::]:0".parse().expect("valid listener address"),
        tempdir.path().to_path_buf(),
        Duration::from_secs(2),
        Some(payjoin_mailroom::config::V1Config::default()),
    );

    let key = PrivateKeyDer::try_from(local_cert_key.1)?;
    let tls_config =
        payjoin_mailroom::tls_server_config(vec![CertificateDer::from(local_cert_key.0)], key)?;

    let (port, handle) =
        payjoin_mailroom::serve_manual_tls(config, Some(tls_config), root_store, None)
            .await
            .map_err(|e| e.to_string())?;

    let handle = tokio::spawn(async move {
        let _tempdir = tempdir; // keep the tempdir until the directory shuts down
        handle.await.map_err(|e| e.to_string())?.map_err(|e| e.to_string().into())
    });

    Ok((port, handle, storage))
}

pub async fn init_ohttp_relay(
    root_store: RootCertStore,
    default_gateway: Option<payjoin_mailroom::ohttp_relay::GatewayUri>,
) -> std::result::Result<
    (u16, tokio::task::JoinHandle<std::result::Result<(), BoxSendSyncError>>),
    BoxSendSyncError,
> {
    let tempdir = tempdir()?;
    let config = payjoin_mailroom::config::Config::new(
        "[::]:0".parse().expect("valid listener address"),
        tempdir.path().to_path_buf(),
        Duration::from_secs(2),
        None,
    );

    let (port, handle) =
        payjoin_mailroom::serve_manual_tls(config, None, root_store, default_gateway)
            .await
            .map_err(|e| e.to_string())?;

    let handle = tokio::spawn(async move {
        let _tempdir = tempdir; // keep the tempdir until the relay shuts down
        handle.await.map_err(|e| e.to_string())?.map_err(|e| e.to_string().into())
    });

    Ok((port, handle))
}

/// generate or get a DER encoded localhost cert and key.
pub fn local_cert_key() -> rcgen::CertifiedKey<rcgen::KeyPair> {
    rcgen::generate_simple_self_signed(vec!["0.0.0.0".to_string(), "localhost".to_string()])
        .expect("Failed to generate cert")
}

pub fn http_agent(cert_der: Vec<u8>) -> Result<Client, BoxSendSyncError> {
    Ok(http_agent_builder(cert_der).build()?)
}

/// A client trusting only `cert_der`. It uses the process-wide default rustls
/// `CryptoProvider` if one is installed, and otherwise aws-lc-rs, which
/// prefers the hybrid post-quantum X25519MLKEM768 key exchange.
fn http_agent_builder(cert_der: Vec<u8>) -> ClientBuilder {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert_der))
        .expect("cert_der should be a valid DER-encoded certificate");
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("crypto provider supports rustls's safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    ClientBuilder::new().http1_only().use_preconfigured_tls(tls_config)
}

const TESTS_TIMEOUT: Duration = Duration::from_secs(20);
const WAIT_SERVICE_INTERVAL: Duration = Duration::from_secs(3);

pub async fn wait_for_service_ready(
    service_url: &str,
    agent: Arc<Client>,
) -> Result<(), &'static str> {
    let health_url = format!("{}/health", service_url.trim_end_matches("/"));
    let start = std::time::Instant::now();

    while start.elapsed() < TESTS_TIMEOUT {
        let request_result =
            agent.get(health_url.clone()).send().await.map_err(|_| "Bad request")?;
        match request_result.status() {
            StatusCode::OK => return Ok(()),
            StatusCode::NOT_FOUND => return Err("Endpoint not found"),
            _ => std::thread::sleep(WAIT_SERVICE_INTERVAL),
        }
    }

    Err("Timeout waiting for service to be ready")
}

pub const KEY_ID: KeyId = 1;
pub const KEM: Kem = Kem::K256Sha256;
pub const SYMMETRIC: &[SymmetricSuite] =
    &[ohttp::SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)];

/// Derive the test OHTTP key config deterministically so that
/// [`ohttp_key_config_bytes`] and [`ohttp_server`] agree on the same key pair.
fn test_key_config() -> ohttp::KeyConfig {
    ohttp::KeyConfig::derive(KEY_ID, KEM, SYMMETRIC.to_vec(), &crate::DUMMY32)
        .expect("valid test key config")
}

/// The encoded OHTTP key config for tests, decodable via the public
/// `OhttpKeys::decode`.
///
/// Returns raw bytes rather than `OhttpKeys` so it is usable from payjoin's own
/// unit tests, where a helper returning a `payjoin` type would resolve to a
/// separate crate instance through the dev-dependency cycle.
pub fn ohttp_key_config_bytes() -> Vec<u8> {
    test_key_config().encode().expect("valid key config encoding")
}

/// The OHTTP server matching [`ohttp_key_config_bytes`], for tests that emulate
/// the directory's OHTTP gateway and must decapsulate client requests.
pub fn ohttp_server() -> ohttp::Server {
    ohttp::Server::new(test_key_config()).expect("valid ohttp server")
}

/// Answer the encapsulated OHTTP request `req` the way the directory's OHTTP
/// gateway does: encapsulate `bhttp`, zero-padded, into a response exactly
/// `ENCAPSULATED_MESSAGE_BYTES` long. `req` must use the keys from
/// [`ohttp_key_config_bytes`].
pub fn ohttp_gateway_response(req: &[u8], bhttp: &[u8]) -> Vec<u8> {
    let server = ohttp_server();
    // Each decapsulation gives a response context that encapsulates once, so
    // the first measures the encapsulation overhead and the second answers.
    let (_, probe) = server.decapsulate(req).expect("request should decapsulate");
    let overhead = probe.encapsulate(&[]).expect("probe should encapsulate").len();
    let (_, response) = server.decapsulate(req).expect("request should decapsulate");
    let mut padded = vec![0u8; payjoin::directory::ENCAPSULATED_MESSAGE_BYTES - overhead];
    padded[..bhttp.len()].copy_from_slice(bhttp);
    response.encapsulate(&padded).expect("response should encapsulate")
}

/// [`ohttp_gateway_response`] for a bhttp response with `status` and no
/// headers or content.
pub fn ohttp_gateway_status_response(req: &[u8], status: u16) -> Vec<u8> {
    // A known-length bhttp response (RFC 9292) is framing indicator 1, the
    // status as a varint (two bytes for any status code), and then empty
    // header, content and trailer sections, each a zero length.
    let bhttp = [0x01, 0x40 | (status >> 8) as u8, status as u8, 0, 0, 0];
    ohttp_gateway_response(req, &bhttp)
}
