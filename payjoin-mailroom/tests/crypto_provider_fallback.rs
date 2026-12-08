//! Installs an unusable process-wide rustls `CryptoProvider`, so it lives in
//! its own test binary to keep that global state away from other tests.

#[cfg(feature = "_manual-tls")]
#[test]
fn unusable_installed_provider_falls_back_to_aws_lc_rs() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    // A provider without cipher suites supports no protocol version, so
    // rustls refuses to build any config with it.
    let unusable = rustls::crypto::CryptoProvider {
        cipher_suites: vec![],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    unusable.install_default().expect("no provider installed yet");

    let cert = payjoin_test_utils::local_cert_key();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
    let tls_config = payjoin_mailroom::tls_server_config(
        vec![CertificateDer::from(cert.cert.der().to_vec())],
        key,
    )
    .expect("falls back to aws-lc-rs instead of failing");

    let provider = tls_config.get_inner().crypto_provider().clone();
    assert!(!provider.cipher_suites.is_empty(), "the unusable provider must not be used");
    assert_eq!(
        provider.kx_groups.first().map(|group| group.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
}
