//! With the `native-certs` feature, OHTTP keys fetched without a configured
//! root certificate must trust the platform's root store, as they did when
//! `payjoin::io` let reqwest load its built-in roots.
//!
//! This points `SSL_CERT_FILE` at a test certificate, which changes
//! process-wide state, so it lives in its own test binary and sets the
//! variable before starting any other thread.
#![cfg(all(feature = "native-certs", feature = "_manual-tls", feature = "v2"))]

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls;

/// Reads an HTTP request head up to and including the blank line.
async fn read_request_head<S: AsyncRead + Unpin>(stream: &mut S) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("request head"));
    }
    String::from_utf8(head).expect("UTF-8 request head")
}

#[test]
fn fetch_ohttp_keys_trusts_native_roots() {
    let cert = payjoin_test_utils::local_cert_key();
    let tempdir = tempfile::tempdir().expect("tempdir");
    let cert_file = tempdir.path().join("roots.pem");
    std::fs::write(&cert_file, cert.cert.pem()).expect("write SSL_CERT_FILE");
    // SAFETY: this is the only test in this binary, and no other thread has
    // started yet; the Tokio runtime is built below.
    unsafe { std::env::set_var("SSL_CERT_FILE", &cert_file) };

    // payjoin-cli installs this provider at startup in `main`.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("no provider installed yet");

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Tokio runtime")
        .block_on(fetch_through_relay(cert.cert.der().to_vec(), cert.signing_key.serialize_der()));
}

async fn fetch_through_relay(cert_der: Vec<u8>, key_der: Vec<u8>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let key = PrivateKeyDer::try_from(key_der).expect("key DER");
    let provider = rustls::crypto::CryptoProvider::get_default().expect("installed").clone();
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der)], key)
        .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

    // Payjoin directory: serves the OHTTP keys over TLS.
    let directory = TcpListener::bind("127.0.0.1:0").await.expect("bind directory");
    let directory_port = directory.local_addr().expect("directory address").port();
    let ohttp_keys = payjoin_test_utils::ohttp_key_config_bytes();
    tokio::spawn(async move {
        let (tcp, _) = directory.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("TLS handshake");
        read_request_head(&mut tls).await;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/ohttp-keys\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            ohttp_keys.len()
        );
        tls.write_all(head.as_bytes()).await.expect("write head");
        tls.write_all(&ohttp_keys).await.expect("write body");
        tls.shutdown().await.expect("shutdown");
    });

    // OHTTP relay: a plain HTTP CONNECT proxy to the directory.
    let relay = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let relay_port = relay.local_addr().expect("relay address").port();
    tokio::spawn(async move {
        let (mut client, _) = relay.accept().await.expect("accept");
        let head = read_request_head(&mut client).await;
        let target = head
            .strip_prefix("CONNECT ")
            .and_then(|rest| rest.split_whitespace().next())
            .expect("CONNECT request")
            .to_owned();
        let mut upstream = TcpStream::connect(target).await.expect("connect upstream");
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.expect("reply");
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    payjoin::io::fetch_ohttp_keys(
        format!("http://127.0.0.1:{relay_port}").as_str(),
        format!("https://localhost:{directory_port}").as_str(),
    )
    .await
    .expect("the directory certificate is trusted through SSL_CERT_FILE");
}
