//! IO-related types and functions. Specifically, fetching OHTTP keys from a payjoin directory.
//!
//! # TLS crypto provider
//!
//! The helpers here use the process-wide default rustls
//! [`CryptoProvider`](rustls::crypto::CryptoProvider) if the application
//! installed one, and otherwise aws-lc-rs, which prefers the hybrid
//! post-quantum X25519MLKEM768 key exchange.
//!
//! You can choose your own provider. Depend on `rustls` with the feature for
//! that provider, and install it with
//! [`CryptoProvider::install_default`](rustls::crypto::CryptoProvider::install_default)
//! at startup, before calling these helpers. A provider without ML-KEM gives
//! up the hybrid post-quantum key exchange.
//!
//! # Root certificates
//!
//! With an installed provider, reqwest builds the TLS config and trusts its
//! built-in roots: the webpki roots, plus the platform's roots if the
//! application enables a reqwest native roots feature, such as
//! `rustls-tls-native-roots-no-provider`. Without one, the helpers trust the
//! webpki roots only, and log a warning the first time they do.
use std::sync::Arc;
use std::time::Duration;

use http::header::ACCEPT;
use reqwest::{Client, ClientBuilder, Proxy};

use crate::into_url::IntoUrl;
use crate::OhttpKeys;

/// Upper bound on the size of an OHTTP key configuration response body.
///
/// Derived from the Ohttp Key Config (RFC 9458) wire format: `key_id(1) + kem_id(2) +
/// K-256 public key(65) + cipher suite vector length(2) + cipher suites` where
/// the suite vector is u16-length-bounded (at most 65532 bytes of suites). Any
/// larger response cannot decode and is rejected before being fully buffered
/// to prevent memory exhaustion from a hostile payjoin directory.
pub(crate) const MAX_OHTTP_KEYS_BODY_LEN: usize = 1 + 2 + 65 + 2 + u16::MAX as usize - 3;

/// A reqwest client builder trusting `extra_root` besides the default roots.
///
/// With an installed process-wide rustls `CryptoProvider`, reqwest builds the
/// TLS config itself, using that provider and its built-in roots, which
/// include the platform's roots when the application enables them. Without
/// one, reqwest would fall back to ring, so the config is built here with
/// aws-lc-rs, which ranks the hybrid post-quantum X25519MLKEM768 key exchange
/// first, and trusts the webpki roots.
fn client_builder(extra_root: Option<&[u8]>) -> Result<ClientBuilder, Error> {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        let mut builder = Client::builder().use_rustls_tls();
        if let Some(cert_der) = extra_root {
            builder = builder.add_root_certificate(reqwest::tls::Certificate::from_der(cert_der)?);
        }
        return Ok(builder);
    }

    // payjoin cannot see at compile time whether the application enabled a
    // reqwest native roots feature, so warn on every fallback, once per
    // process, rather than drop the platform's roots silently.
    static WARN_WEBPKI_ONLY: std::sync::Once = std::sync::Once::new();
    WARN_WEBPKI_ONLY.call_once(|| {
        tracing::warn!(
            "No process-wide rustls CryptoProvider installed; fetching OHTTP keys with \
             aws-lc-rs and the webpki roots only. Platform roots from reqwest native roots \
             features are ignored. Install a default CryptoProvider to keep them."
        );
    });

    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    if let Some(cert_der) = extra_root {
        roots
            .add(rustls::pki_types::CertificateDer::from(cert_der.to_vec()))
            .map_err(InternalErrorInner::Rustls)?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(InternalErrorInner::Rustls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Client::builder().use_preconfigured_tls(tls_config))
}

/// Fetch the ohttp keys from the specified payjoin directory via proxy.
///
/// * `ohttp_relay`: The http CONNECT method proxy to request the ohttp keys from a payjoin
///   directory.  Proxying requests for ohttp keys ensures a client IP address is never revealed to
///   the payjoin directory.
///
/// * `payjoin_directory`: The payjoin directory from which to fetch the ohttp keys.  This
///   directory stores and forwards payjoin client payloads.
///
/// An `https` directory may redirect the request, but only to another
/// `https` URL.
pub async fn fetch_ohttp_keys(
    ohttp_relay: impl IntoUrl,
    payjoin_directory: impl IntoUrl,
) -> Result<OhttpKeys, Error> {
    let ohttp_keys_url = payjoin_directory.into_url()?.join("/.well-known/ohttp-gateway")?;
    let proxy = Proxy::all(ohttp_relay.into_url()?.as_str())?;
    let client = client_builder(None)?
        .proxy(proxy)
        .http1_only()
        .https_only(ohttp_keys_url.scheme() == "https")
        .build()?;
    let res = client
        .get(ohttp_keys_url.as_str())
        .timeout(Duration::from_secs(10))
        .header(ACCEPT, "application/ohttp-keys")
        .send()
        .await?;
    parse_ohttp_keys_response(res).await
}

/// Fetch the ohttp keys from the specified payjoin directory via proxy.
///
/// * `ohttp_relay`: The http CONNECT method proxy to request the ohttp keys from a payjoin
///   directory.  Proxying requests for ohttp keys ensures a client IP address is never revealed to
///   the payjoin directory.
///
/// * `payjoin_directory`: The payjoin directory from which to fetch the ohttp keys.  This
///   directory stores and forwards payjoin client payloads.
///
/// * `cert_der`: The DER-encoded certificate to use for local HTTPS connections.
///
/// An `https` directory may redirect the request, but only to another
/// `https` URL.
#[cfg(feature = "_manual-tls")]
pub async fn fetch_ohttp_keys_with_cert(
    ohttp_relay: impl IntoUrl,
    payjoin_directory: impl IntoUrl,
    cert_der: &[u8],
) -> Result<OhttpKeys, Error> {
    let ohttp_keys_url = payjoin_directory.into_url()?.join("/.well-known/ohttp-gateway")?;
    let proxy = Proxy::all(ohttp_relay.into_url()?.as_str())?;
    let client = client_builder(Some(cert_der))?
        .proxy(proxy)
        .http1_only()
        .https_only(ohttp_keys_url.scheme() == "https")
        .build()?;
    let res = client
        .get(ohttp_keys_url.as_str())
        .timeout(Duration::from_secs(10))
        .header(ACCEPT, "application/ohttp-keys")
        .send()
        .await?;
    parse_ohttp_keys_response(res).await
}

async fn parse_ohttp_keys_response(res: reqwest::Response) -> Result<OhttpKeys, Error> {
    if !res.status().is_success() {
        return Err(Error::UnexpectedStatusCode(res.status()));
    }

    if let Some(len) = res.content_length() {
        if len > MAX_OHTTP_KEYS_BODY_LEN as u64 {
            return Err(Error::OhttpKeysBodyTooLarge(len));
        }
    }

    let mut body = Vec::new();
    let mut res = res;
    while let Some(chunk) = res.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_OHTTP_KEYS_BODY_LEN {
            return Err(Error::OhttpKeysBodyTooLarge(body.len() as u64));
        }
    }

    OhttpKeys::decode(&body).map_err(|e| {
        Error::Internal(InternalError(InternalErrorInner::InvalidOhttpKeys(e.to_string())))
    })
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// When the payjoin directory returns an unexpected status code
    UnexpectedStatusCode(http::StatusCode),
    /// When the payjoin directory returns an OHTTP key configuration body
    /// larger than `MAX_OHTTP_KEYS_BODY_LEN`
    OhttpKeysBodyTooLarge(u64),
    /// Internal errors that should not be pattern matched by users
    #[doc(hidden)]
    Internal(InternalError),
}

impl Error {
    /// Returns `true` if the payjoin directory answered, but not with a usable
    /// OHTTP key configuration: the status code was not a success, the body
    /// was too large, or the keys did not decode.
    ///
    /// For an `https` directory the request goes through the OHTTP relay in a
    /// TLS tunnel to the directory, so the relay cannot change the response
    /// and the directory sent it. The request does not follow a redirect from
    /// an `https` directory to an `http` URL, so this holds after redirects.
    /// For an `http` directory the relay forwards the request in the clear
    /// and may have changed the response.
    pub fn is_directory_response_error(&self) -> bool {
        matches!(
            self,
            Self::UnexpectedStatusCode(_)
                | Self::OhttpKeysBodyTooLarge(_)
                | Self::Internal(InternalError(InternalErrorInner::InvalidOhttpKeys(_)))
        )
    }
}

#[derive(Debug)]
pub struct InternalError(InternalErrorInner);

#[derive(Debug)]
enum InternalErrorInner {
    ParseUrl(crate::into_url::Error),
    Reqwest(reqwest::Error),
    Io(std::io::Error),
    Rustls(rustls::Error),
    InvalidOhttpKeys(String),
}

impl From<crate::core::UrlParseError> for Error {
    fn from(value: crate::core::UrlParseError) -> Self {
        Self::Internal(InternalError(InternalErrorInner::ParseUrl(value.into())))
    }
}

macro_rules! impl_from_error {
    ($from:ty, $to:ident) => {
        impl From<$from> for Error {
            fn from(value: $from) -> Self {
                Self::Internal(InternalError(InternalErrorInner::$to(value)))
            }
        }
    };
}

impl_from_error!(crate::into_url::Error, ParseUrl);
impl_from_error!(reqwest::Error, Reqwest);
impl_from_error!(std::io::Error, Io);
impl_from_error!(rustls::Error, Rustls);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::UnexpectedStatusCode(code) => {
                write!(f, "Unexpected status code from payjoin directory: {code}")
            }
            Self::OhttpKeysBodyTooLarge(len) => write!(
                f,
                "OHTTP keys body of {len} bytes exceeds the maximum of {MAX_OHTTP_KEYS_BODY_LEN} bytes"
            ),
            Self::Internal(InternalError(e)) => e.fmt(f),
        }
    }
}

impl std::fmt::Display for InternalErrorInner {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        use InternalErrorInner::*;

        match &self {
            Reqwest(_) => write!(f, "HTTP request failed"),
            ParseUrl(_) => write!(f, "URL parse failed"),
            Io(_) => write!(f, "I/O error"),
            InvalidOhttpKeys(e) => {
                write!(f, "Invalid ohttp keys returned from payjoin directory: {e}")
            }
            Rustls(_) => write!(f, "TLS error"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Internal(InternalError(e)) => e.source(),
            Self::UnexpectedStatusCode(_) => None,
            Self::OhttpKeysBodyTooLarge(_) => None,
        }
    }
}

impl std::error::Error for InternalErrorInner {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        use InternalErrorInner::*;

        match self {
            Reqwest(e) => Some(e),
            ParseUrl(e) => Some(e),
            Io(e) => Some(e),
            InvalidOhttpKeys(_) => None,
            Rustls(e) => Some(e),
        }
    }
}

impl From<InternalError> for Error {
    fn from(value: InternalError) -> Self { Self::Internal(value) }
}

impl From<InternalErrorInner> for Error {
    fn from(value: InternalErrorInner) -> Self { Self::Internal(InternalError(value)) }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use http::StatusCode;
    use reqwest::Response;

    use super::*;

    /// Format an error the way a chain-aware printer such as anyhow's `{:#}`
    /// does, so a repeated message in the source chain is visible.
    fn format_chain(error: &dyn std::error::Error) -> String {
        let mut formatted = error.to_string();
        let mut source = error.source();
        while let Some(error) = source {
            formatted.push_str(": ");
            formatted.push_str(&error.to_string());
            source = error.source();
        }
        formatted
    }

    #[test]
    fn wrapped_errors_report_the_cause_once() {
        let error = Error::from(std::io::Error::other("disk full"));
        assert_eq!(error.to_string(), "I/O error");
        assert_eq!(format_chain(&error), "I/O error: disk full");

        let error = Error::from(crate::into_url::Error::BadScheme);
        assert_eq!(error.to_string(), "URL parse failed");
        assert_eq!(format_chain(&error), "URL parse failed: URL scheme is not allowed");

        let error = Error::from(rustls::Error::General("bad certificate".into()));
        let chain = format_chain(&error);
        assert_eq!(error.to_string(), "TLS error");
        assert!(chain.starts_with("TLS error: "));
        assert_eq!(chain.matches("bad certificate").count(), 1);
    }

    fn mock_response(status: StatusCode, body: Vec<u8>) -> Response {
        Response::from(http::response::Response::builder().status(status).body(body).unwrap())
    }

    /// Wraps a body so it reports no exact size, the way a `Transfer-Encoding:
    /// chunked` response does. `reqwest::Response::content_length` reads the
    /// body's size hint rather than a header, so a plain `Vec<u8>` body always
    /// has a known length and never reaches the streaming size check.
    struct UnknownLengthBody(reqwest::Body);

    impl http_body::Body for UnknownLengthBody {
        type Data = <reqwest::Body as http_body::Body>::Data;
        type Error = <reqwest::Body as http_body::Body>::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            Pin::new(&mut self.0).poll_frame(cx)
        }
    }

    /// Builds a 200 response whose body length is unknown up front, forcing
    /// `parse_ohttp_keys_response` through its streaming size check.
    fn mock_chunked_response(body: Vec<u8>) -> Response {
        let body = reqwest::Body::wrap(UnknownLengthBody(reqwest::Body::from(body)));
        let response = Response::from(
            http::response::Response::builder().status(StatusCode::OK).body(body).unwrap(),
        );
        assert_eq!(
            response.content_length(),
            None,
            "chunked mock must have no known length, or the streaming check is never exercised"
        );
        response
    }

    #[tokio::test]
    async fn test_parse_success_response() {
        let valid_keys = payjoin_test_utils::ohttp_key_config_bytes();

        let response = mock_response(StatusCode::OK, valid_keys);
        assert!(parse_ohttp_keys_response(response).await.is_ok(), "expected valid keys response");
    }

    #[tokio::test]
    async fn test_parse_error_status_codes() {
        let error_codes = [
            StatusCode::BAD_REQUEST,
            StatusCode::NOT_FOUND,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SERVICE_UNAVAILABLE,
        ];

        for status in error_codes {
            let response = mock_response(status, vec![]);
            match parse_ohttp_keys_response(response).await {
                Err(Error::UnexpectedStatusCode(code)) => assert_eq!(code, status),
                result => panic!(
                    "Expected UnexpectedStatusCode error for status code: {status}, got: {result:?}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn test_parse_invalid_keys() {
        // Invalid OHTTP keys (not properly encoded)
        let invalid_keys = vec![1, 2, 3, 4];

        let response = mock_response(StatusCode::OK, invalid_keys);

        assert!(
            matches!(
                parse_ohttp_keys_response(response).await,
                Err(Error::Internal(InternalError(InternalErrorInner::InvalidOhttpKeys(_))))
            ),
            "expected InvalidOhttpKeys error"
        );
    }

    #[tokio::test]
    async fn test_max_body_len_boundary() {
        // number is literal pin of MAX_OHTTP_KEYS_BODY_LEN
        let response = mock_response(StatusCode::OK, vec![0u8; 65602]);
        assert!(
            matches!(
                parse_ohttp_keys_response(response).await,
                Err(Error::Internal(InternalError(InternalErrorInner::InvalidOhttpKeys(_))))
            ),
            "body of exactly MAX_OHTTP_KEYS_BODY_LEN must not be rejected as oversized"
        );
    }

    #[tokio::test]
    async fn test_parse_oversized_body_with_content_length() {
        // number is literal pin of MAX_OHTTP_KEYS_BODY_LEN
        let response = mock_response(StatusCode::OK, vec![0u8; 65602 + 1]);
        assert_eq!(response.content_length(), Some(65602 + 1));

        assert!(
            matches!(
                parse_ohttp_keys_response(response).await,
                Err(Error::OhttpKeysBodyTooLarge(len)) if len == 65602 + 1
            ),
            "expected OhttpKeysBodyTooLarge from the declared length"
        );
    }

    #[tokio::test]
    async fn test_parse_oversized_body_without_content_length() {
        // number is literal pin of MAX_OHTTP_KEYS_BODY_LEN
        let response = mock_chunked_response(vec![0u8; 65602 + 1]);

        assert!(
            matches!(
                parse_ohttp_keys_response(response).await,
                Err(Error::OhttpKeysBodyTooLarge(_))
            ),
            "expected OhttpKeysBodyTooLarge from the streaming check"
        );
    }

    #[tokio::test]
    async fn test_parse_body_without_content_length_at_boundary() {
        // number is literal pin of MAX_OHTTP_KEYS_BODY_LEN
        let response = mock_chunked_response(vec![0u8; 65602]);

        assert!(
            matches!(
                parse_ohttp_keys_response(response).await,
                Err(Error::Internal(InternalError(InternalErrorInner::InvalidOhttpKeys(_))))
            ),
            "streamed body of exactly MAX_OHTTP_KEYS_BODY_LEN must not be rejected as oversized"
        );
    }

    /// Reads an HTTP request head up to and including the blank line.
    async fn read_request_head<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> String {
        use tokio::io::AsyncReadExt;

        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.expect("request head"));
        }
        String::from_utf8(head).expect("UTF-8 request head")
    }

    /// With no process-wide rustls `CryptoProvider` installed, the helper must
    /// fall back to aws-lc-rs and negotiate the hybrid post-quantum key
    /// exchange, rather than to reqwest's built-in classical-only provider.
    #[cfg(feature = "_manual-tls")]
    #[tokio::test]
    async fn fetch_ohttp_keys_with_cert_negotiates_hybrid_post_quantum_key_exchange() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        // This only holds while there is no other provider. Will fail if another provider is
        // added.
        assert!(
            rustls::crypto::CryptoProvider::get_default().is_none(),
            "a process-wide default provider would mask the helper's fallback"
        );

        let cert = payjoin_test_utils::local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        // Payjoin directory: serves the OHTTP keys over TLS and reports the
        // key exchange group the handshake settled on.
        let directory = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let directory_port = directory.local_addr().unwrap().port();
        let ohttp_keys = payjoin_test_utils::ohttp_key_config_bytes();
        let directory_task = tokio::spawn(async move {
            let (tcp, _) = directory.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.expect("TLS handshake");
            let group = tls.get_ref().1.negotiated_key_exchange_group().map(|group| group.name());
            read_request_head(&mut tls).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/ohttp-keys\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                ohttp_keys.len()
            );
            tls.write_all(head.as_bytes()).await.unwrap();
            tls.write_all(&ohttp_keys).await.unwrap();
            tls.shutdown().await.unwrap();
            group
        });

        // OHTTP relay: a plain HTTP CONNECT proxy to the directory.
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut client, _) = relay.accept().await.unwrap();
            let head = read_request_head(&mut client).await;
            let target = head
                .strip_prefix("CONNECT ")
                .and_then(|rest| rest.split_whitespace().next())
                .expect("CONNECT request")
                .to_owned();
            let mut upstream = TcpStream::connect(target).await.unwrap();
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        fetch_ohttp_keys_with_cert(
            format!("http://127.0.0.1:{relay_port}").as_str(),
            format!("https://localhost:{directory_port}").as_str(),
            &cert_der,
        )
        .await
        .expect("fetch OHTTP keys");

        assert_eq!(
            directory_task.await.unwrap(),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "the helper must negotiate the hybrid post-quantum key exchange"
        );
    }

    #[tokio::test]
    async fn test_directory_response_errors() {
        let responses = [
            mock_response(StatusCode::SERVICE_UNAVAILABLE, vec![]),
            mock_response(StatusCode::OK, vec![1, 2, 3, 4]),
            mock_response(StatusCode::OK, vec![0u8; MAX_OHTTP_KEYS_BODY_LEN + 1]),
        ];
        for response in responses {
            let err = parse_ohttp_keys_response(response).await.expect_err("response is invalid");
            assert!(err.is_directory_response_error(), "{err:?}");
        }

        let connection_error = Error::from(std::io::Error::other("connection reset"));
        assert!(!connection_error.is_directory_response_error());
    }

    /// Start an OHTTP relay that tunnels CONNECT requests to their target and
    /// answers any plain HTTP request with the OHTTP test keys, as an `http`
    /// directory would through it. Returns the relay's URL and the number of
    /// plain requests it has answered.
    async fn relay_with_http_directory() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        relay_with_http_directory_serving(payjoin_test_utils::ohttp_key_config_bytes()).await
    }

    /// As [`relay_with_http_directory`], answering plain requests with `ohttp_keys`.
    async fn relay_with_http_directory_serving(
        ohttp_keys: Vec<u8>,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let plain_requests = Arc::new(AtomicUsize::new(0));
        let counter = plain_requests.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = relay.accept().await {
                let counter = counter.clone();
                let ohttp_keys = ohttp_keys.clone();
                tokio::spawn(async move {
                    let head = read_request_head(&mut client).await;
                    if let Some(rest) = head.strip_prefix("CONNECT ") {
                        let target = rest.split_whitespace().next().expect("CONNECT target");
                        let mut upstream = TcpStream::connect(target).await.unwrap();
                        client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        return;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/ohttp-keys\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n",
                        ohttp_keys.len()
                    );
                    client.write_all(head.as_bytes()).await.unwrap();
                    client.write_all(&ohttp_keys).await.unwrap();
                    client.shutdown().await.unwrap();
                });
            }
        });
        (format!("http://127.0.0.1:{relay_port}"), plain_requests)
    }

    /// Keys from an `http` directory come in a plain request through the
    /// relay, since only an `https` directory is limited to `https`.
    #[tokio::test]
    async fn fetch_ohttp_keys_from_an_http_directory() {
        let (relay, plain_requests) = relay_with_http_directory().await;

        let keys = fetch_ohttp_keys(relay.as_str(), "http://directory.invalid")
            .await
            .expect("keys from an http directory should be fetched");

        let expected = OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes()).unwrap();
        assert!(keys == expected);
        assert_eq!(plain_requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A directory may serve its keys as an RFC 9458 `application/ohttp-keys`
    /// list instead of a single bare configuration.
    #[tokio::test]
    async fn fetch_ohttp_keys_from_a_key_config_list() {
        let config = payjoin_test_utils::ohttp_key_config_bytes();
        let mut list = (config.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&config);
        let (relay, _) = relay_with_http_directory_serving(list).await;

        let keys = fetch_ohttp_keys(relay.as_str(), "http://directory.invalid")
            .await
            .expect("keys from a key configuration list should be fetched");

        assert!(keys == OhttpKeys::decode(&config).unwrap());
    }

    /// As [`fetch_ohttp_keys_from_an_http_directory`], with an extra root.
    #[cfg(feature = "_manual-tls")]
    #[tokio::test]
    async fn fetch_ohttp_keys_with_cert_from_an_http_directory() {
        let (relay, plain_requests) = relay_with_http_directory().await;
        let cert_der = payjoin_test_utils::local_cert_key().cert.der().to_vec();

        let keys =
            fetch_ohttp_keys_with_cert(relay.as_str(), "http://directory.invalid", &cert_der)
                .await
                .expect("keys from an http directory should be fetched");

        let expected = OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes()).unwrap();
        assert!(keys == expected);
        assert_eq!(plain_requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// An `https` directory that redirects to an `http` URL is refused, so the
    /// request never reaches the relay in the clear, where the relay could
    /// answer in the directory's place.
    #[cfg(feature = "_manual-tls")]
    #[tokio::test]
    async fn https_directory_redirect_to_http_is_refused() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let cert = payjoin_test_utils::local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        // Payjoin directory: redirects the keys request to an http URL.
        let directory = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let directory_port = directory.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = directory.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.expect("TLS handshake");
            read_request_head(&mut tls).await;
            tls.write_all(
                b"HTTP/1.1 302 Found\r\n\
                  Location: http://directory.invalid/.well-known/ohttp-gateway\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            tls.shutdown().await.unwrap();
        });
        let (relay, plain_requests) = relay_with_http_directory().await;

        fetch_ohttp_keys_with_cert(
            relay.as_str(),
            format!("https://localhost:{directory_port}").as_str(),
            &cert_der,
        )
        .await
        .expect_err("a redirect to http should be refused");

        assert_eq!(plain_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
