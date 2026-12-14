//! Test vectors for BIP 77's post-quantum layer.
//!
//! The vectors are the reference for spec compliance of the post-quantum layer, for other
//! implementations to check against and for inclusion in the BIP. This module produces them and
//! checks that this implementation still reproduces them. `generate` builds every vector, and it
//! opens the key message and decrypts Messages A and B to check them against their inputs.
//!
//! The published file is `payjoin/tests/vectors/bip77-pq-vectors.json`. It is kept out of the
//! published crate, because `payjoin/Cargo.toml` excludes `tests` from the package.
//!
//! Every input that determines the vectors is fixed. Each random input is derived with SHA-256
//! from a fixed label (see `input`), and the other inputs are constants, so the same code writes
//! the same bytes on any machine.
//!
//! `bip77_pq_vectors` fails when the code no longer reproduces the published file.
//! `write_bip77_pq_vectors` is ignored by default and writes the file to the path in
//! `BIP77_PQ_VECTORS_OUT`. Cargo runs the test from the `payjoin` package directory, so a
//! relative path is relative to `payjoin/`. To regenerate the file in place, run this from the
//! repository root:
//!
//! ```sh
//! BIP77_PQ_VECTORS_OUT="$PWD/payjoin/tests/vectors/bip77-pq-vectors.json" \
//!     cargo test -p payjoin --lib write_bip77_pq_vectors -- --ignored
//! ```

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use hpke::kem::MlKem768;
use hpke::rand_core::{CryptoRng, RngCore};
use hpke::{Kem, Serializable};
use serde_json::{json, Value};

use super::*;
use crate::hpke::{seal_message_b, HpkeKeyPair, HpkeSecretKey};

const VECTORS: &str = include_str!("../../../tests/vectors/bip77-pq-vectors.json");

/// Yields exactly the bytes it was given, so each vector names every random input it consumes.
struct FixedRng(Vec<u8>);

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 { unimplemented!("only fill_bytes draws randomness here") }
    fn next_u64(&mut self) -> u64 { unimplemented!("only fill_bytes draws randomness here") }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        assert!(dest.len() <= self.0.len(), "a vector consumed more randomness than it lists");
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), hpke::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

impl Drop for FixedRng {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.0.is_empty(), "a vector lists randomness that was never consumed");
        }
    }
}

/// Deterministic input bytes: `SHA256("BIP77 PQ test vector" || label)`, repeated as needed.
fn input(label: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 0u8;
    while out.len() < len {
        let mut data = b"BIP77 PQ test vector".to_vec();
        data.extend_from_slice(label.as_bytes());
        data.push(counter);
        out.extend_from_slice(sha256::Hash::hash(&data).as_byte_array());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Deterministic bytes for padding, which is longer than `input` can produce: the blocks
/// `SHA256(seed || u64be(i))` with `seed = input(label, 32)`. Every vector lists the padded bytes
/// themselves.
fn padding(label: &str, len: usize) -> Vec<u8> {
    let seed: [u8; 32] = input(label, 32).try_into().unwrap();
    let mut out: Vec<u8> =
        (0..).map(|i| seeded_block(&seed, i)).take(len.div_ceil(32)).flatten().collect();
    out.truncate(len);
    out
}

fn hex(bytes: &[u8]) -> String { bytes.to_lower_hex_string() }

fn secp_keypair(label: &str) -> (Vec<u8>, HpkeKeyPair) {
    let sk = input(label, 32);
    let secret_key = HpkeSecretKey::from_bytes(&sk).expect("test scalar is valid");
    (sk, HpkeKeyPair::from_secret_key(&secret_key))
}

/// The directory's post-quantum key configuration: ML-KEM-768 DeriveKeyPair(ikm) as the key,
/// one suite (HKDF-SHA256, ChaCha20Poly1305).
fn pq_config(key_id: u8, ikm: &[u8]) -> Vec<u8> {
    let (_, pk) = MlKem768::derive_keypair(ikm);
    let mut config = vec![key_id];
    config.extend_from_slice(&KEM_ML_KEM_768.to_be_bytes());
    config.extend_from_slice(&pk.to_bytes());
    config.extend_from_slice(&4u16.to_be_bytes());
    config.extend_from_slice(&SUITE_HKDF_SHA256_CHACHA20POLY1305);
    config
}

/// The directory's secp256k1 key configuration, key ID 1.
fn classic_config_for_vectors() -> Vec<u8> {
    let (_, pk) = <hpke::kem::SecpK256HkdfSha256 as Kem>::derive_keypair(&input(
        "directory secp256k1 ikm",
        32,
    ));
    let mut c = vec![1u8, 0x00, 0x16];
    c.extend_from_slice(&pk.to_bytes());
    c.extend_from_slice(&4u16.to_be_bytes());
    c.extend_from_slice(&SUITE_HKDF_SHA256_CHACHA20POLY1305);
    c
}

/// `config` with its suites replaced by `len` bytes of `suite` repeated, every one a suite that
/// RFC 9180 defines, so a configuration fails only on its length or on which suite it offers.
fn with_suites_len(config: &[u8], suite: [u8; 4], len: usize) -> Vec<u8> {
    assert_eq!(len % suite.len(), 0, "suites are whole");
    let suites_at = config.len() - 4;
    let mut out = config[..suites_at - 2].to_vec();
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend(suite.iter().copied().cycle().take(len));
    out
}

/// The tweak preimage, and key message plaintext, for `internal_key` and ML-KEM-768.
fn preimage(internal_key: &HpkePublicKey, ek: &[u8], config: &[u8]) -> Vec<u8> {
    key_message_preimage(internal_key, KEM_ML_KEM_768, ek, config)
}

/// Seal arbitrary key-message plaintext under the key that `receiver_key` derives, to build
/// negative cases whose AEAD layer is valid.
fn seal_raw_key_message(receiver_key: &HpkePublicKey, mut plaintext: Vec<u8>) -> Vec<u8> {
    plaintext.resize(KEY_MESSAGE_PLAINTEXT_BYTES, 0);
    let tag = aead_seal(&key_message_key(receiver_key), &[0u8; 12], &mut plaintext);
    plaintext.extend_from_slice(&tag);
    plaintext
}

fn key_message_error(
    message: &[u8],
    receiver_key: &HpkePublicKey,
    listed: &[PqOhttpKeys],
) -> &'static str {
    match open_key_message(message, receiver_key, listed) {
        Ok(Some(_)) => "accepted",
        Ok(None) => "classic",
        Err(KeyMessageError::Length(_)) => "length",
        Err(KeyMessageError::Decryption) => "decryption",
        Err(KeyMessageError::FieldLength) => "field_length",
        Err(KeyMessageError::TweakMismatch) => "tweak_mismatch",
        Err(KeyMessageError::Padding) => "padding",
        Err(KeyMessageError::InvalidEncapsulationKey) => "invalid_encapsulation_key",
        Err(KeyMessageError::ConfigLength(_)) => "config_length",
        Err(KeyMessageError::Config) => "config",
        Err(KeyMessageError::ConfigNotListed) => "config_not_listed",
    }
}

/// An `application/ohttp-keys` list of `configs`, each prefixed by its 2-byte length.
fn config_list(configs: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for config in configs {
        list.extend_from_slice(&(config.len() as u16).to_be_bytes());
        list.extend_from_slice(config);
    }
    list
}

/// Parse a directory endpoint the way a sender parses the `pj` parameter of a BIP 21 URI.
fn parse_endpoint(endpoint: &str) -> Option<crate::uri::v2::PjParam> {
    use std::str::FromStr;
    let uri =
        format!("bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?pj={}", endpoint.replace('#', "%23"));
    let pj_uri = crate::Uri::from_str(&uri).ok()?.assume_checked().check_pj_supported().ok()?;
    match pj_uri.extras().pj_param() {
        crate::uri::PjParam::V2(pj_param) => Some(pj_param.clone()),
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

fn generate() -> Value {
    let (internal_sk, internal) = secp_keypair("receiver key");
    let (reply_sk, reply) = secp_keypair("reply key");
    let mlkem_seed: [u8; MLKEM_SEED_BYTES] =
        input("receiver ML-KEM seed", MLKEM_SEED_BYTES).try_into().unwrap();
    let mlkem_key = MlKemSecretKey::from_seed(mlkem_seed);
    let ek = mlkem_key.encapsulation_key();
    let pq_key_id = 2u8;
    let gateway_pq_ikm = input("directory ML-KEM ikm", 32);
    let config = pq_config(pq_key_id, &gateway_pq_ikm);
    let classic_config = classic_config_for_vectors();
    let list = config_list(&[&classic_config, &config]);
    let listed = crate::ohttp::PqOhttpKeys::all_from_config_list(&list);
    assert_eq!(listed, vec![PqOhttpKeys::decode(&config).unwrap()]);

    let receiver = tweak_receiver_key(&internal, &ek, &config).unwrap();
    let t = tweak(&preimage(internal.public_key(), &ek, &config));
    let (receiver_key, key_message) =
        seal_key_message(internal.public_key(), &ek, &config).unwrap();
    assert_eq!(&receiver_key, receiver.public_key());
    let opened = open_key_message(&key_message, &receiver_key, &listed).unwrap().unwrap();
    assert_eq!((opened.ek, opened.config.encode()), (ek, config.clone()));
    let key_mailbox = key_mailbox_id(&receiver_key);

    let ohttp_keys = crate::OhttpKeys::decode(&classic_config).unwrap();
    let expiration = crate::time::Time::from_unix_seconds(1_800_000_000).unwrap();
    let pj_param = crate::uri::v2::PjParam::new(
        crate::Url::parse("https://payjo.in/").unwrap(),
        crate::uri::ShortId::from(receiver.public_key()),
        expiration,
        ohttp_keys,
        receiver.public_key().clone(),
    )
    .with_pq();
    let endpoint = pj_param.endpoint().to_string();

    let psbt_a = payjoin_test_utils::PARSED_ORIGINAL_PSBT.serialize();
    let query_a = "v=2&maxadditionalfeecontribution=182&additionalfeeoutputindex=0";
    let body_a = message_a_body(&psbt_a, query_a).unwrap();
    let a_outer_ikm_e = input("message A secp256k1 ikmE", 32);
    let a_inner_ikm_e = input("message A ML-KEM ikmE", 32);
    let (message_a, sender_secret) = encrypt_message_a_with_rng(
        body_a.clone(),
        reply.public_key(),
        receiver.public_key(),
        &ek,
        &mut FixedRng(a_outer_ikm_e.clone()),
        &mut FixedRng(a_inner_ikm_e.clone()),
    )
    .unwrap();
    let (opened_a, opened_reply_pk, receiver_secret) =
        decrypt_message_a(&message_a, receiver.secret_key(), &mlkem_key).unwrap();
    let receiver_secret = receiver_secret.expect("the post-quantum form opens");
    assert_eq!(&opened_a[..body_a.len()], &body_a[..]);
    assert_eq!(split_message_a_body(&opened_a), Some((&psbt_a[..], query_a.as_bytes())));
    assert_eq!(&opened_reply_pk, reply.public_key());
    assert_eq!(receiver_secret, sender_secret);
    let a_inner = open_base(&message_a, receiver.secret_key(), INFO_A_PQ).unwrap();
    let mlkem_ciphertext = &a_inner[..MLKEM_CT_BYTES];

    let body_b = payjoin_test_utils::PARSED_PAYJOIN_PROPOSAL.serialize();
    let b_ikm_e = input("message B secp256k1 ikmE", 32);
    let message_b = encrypt_message_b(
        body_b.clone(),
        &receiver_secret,
        &receiver,
        reply.public_key(),
        &mut FixedRng(b_ikm_e.clone()),
    )
    .unwrap();
    let opened_b = super::decrypt_message_b(
        &message_b,
        &sender_secret,
        receiver.public_key(),
        reply.secret_key(),
    )
    .unwrap();
    assert_eq!(&opened_b[..body_b.len()], &body_b[..]);

    json!({
        "description": "BIP 77 post-quantum layer test vectors. See README.md for the schema.",
        "version": 1,
        "inputs": {
            "receiver_internal_sk": hex(&internal_sk),
            "reply_secp256k1_sk": hex(&reply_sk),
            "receiver_mlkem_seed": hex(&mlkem_seed),
            "directory_pq_key_id": pq_key_id,
            "directory_pq_ikm": hex(&gateway_pq_ikm),
            "directory_classic_ikm": hex(&input("directory secp256k1 ikm", 32)),
            "directory_classic_config": hex(&classic_config),
            "directory_url": "https://payjo.in/",
            "expiration_unix": 1_800_000_000u32,
        },
        "keys": {
            "receiver_internal_pk": hex(&internal.public_key().to_compressed_bytes()),
            "reply_secp256k1_pk": hex(&reply.public_key().to_compressed_bytes()),
            "receiver_mlkem_ek": hex(&ek),
            "directory_pq_config": hex(&config),
            "directory_config_list": hex(&list),
        },
        "tweak": {
            "preimage": hex(&preimage(internal.public_key(), &ek, &config)),
            "t": hex(&t),
            "receiver_secp256k1_sk": hex(&receiver.secret_key().to_bytes()),
            "receiver_secp256k1_pk": hex(&receiver.public_key().to_compressed_bytes()),
            "pq_param": "PQ1",
            "pj_endpoint": endpoint,
        },
        "key_message": {
            "key_mailbox_id": hex(&key_mailbox.0),
            "key_mailbox_short_id": key_mailbox.to_string(),
            "key_message_key": hex(&key_message_key(&receiver_key)),
            "key_message": hex(&key_message),
        },
        "message_a": {
            "body": hex(&body_a),
            "outer_ikm_e": hex(&a_outer_ikm_e),
            "inner_ikm_e": hex(&a_inner_ikm_e),
            "mlkem_ciphertext": hex(mlkem_ciphertext),
            "inner_layer": hex(&a_inner),
            "reply_secret": hex(&sender_secret.0),
            "message_a": hex(&message_a),
        },
        "message_b": {
            "body": hex(&body_b),
            "ikm_e": hex(&b_ikm_e),
            "message_b": hex(&message_b),
        },
        "negative": negative_vectors(
            &ek, &config, &listed, &internal, &key_message, &mlkem_key, &receiver, &reply,
            &sender_secret, &message_a, &endpoint,
        ),
        "ohttp": ohttp_vectors(
            &input("directory secp256k1 ikm", 32),
            &gateway_pq_ikm,
            pq_key_id,
            &crate::uri::ShortId::from(receiver.public_key()),
            &crate::uri::ShortId::from(reply.public_key()),
            &message_a,
        ),
    })
}

/// The gateway's half of a nested exchange, framed as payjoin-mailroom frames it.
enum Answer {
    /// The inner response's status and body, wrapped in a `200` outer response.
    Inner(u16, Vec<u8>),
    /// An inner request the gateway can't open with the key configuration it names: an outer
    /// `400` carrying the RFC 9458 key rejection problem document.
    KeyRejection,
}

/// The RFC 9458 key rejection problem document, as payjoin-mailroom sends it.
const OHTTP_KEY_REJECTION: &str = r#"{"type":"https://iana.org/assignments/http-problem-types#ohttp-key", "title": "key identifier unknown"}"#;

/// A known-length BHTTP response, zero-padded to `padded_len`.
fn bhttp_response(
    status: u16,
    header: Option<(&str, &str)>,
    body: &[u8],
    padded_len: usize,
) -> Vec<u8> {
    let mut msg = bhttp::Message::response(bhttp::StatusCode::try_from(status).unwrap());
    if let Some((name, value)) = header {
        msg.put_header(name, value);
    }
    msg.write_content(body);
    let mut out = Vec::new();
    msg.write_bhttp(bhttp::Mode::KnownLength, &mut out).unwrap();
    assert!(out.len() <= padded_len);
    out.resize(padded_len, 0);
    out
}

#[allow(clippy::too_many_arguments)]
fn nested_exchange(
    label: &str,
    classic: (u8, &[u8]),
    inner_key: (u8, u16, &[u8]),
    inner_bhttp: Vec<u8>,
    answer: Answer,
    server: &ohttp::Server,
) -> Value {
    use payjoin_test_utils::rfc9458;

    use crate::ohttp::{
        bhttp_request, OHTTP_GATEWAY_PATH, OHTTP_REQ_CONTENT_TYPE, PQ_PADDED_OUTER_BHTTP_REQ_BYTES,
    };
    let url = crate::Url::parse("https://payjo.in/").unwrap();
    let inner_ikm_e = input(&format!("{label} inner ikmE"), 32);
    let (inner_request, inner_secret) = rfc9458::encapsulate_request(
        inner_key.0,
        inner_key.1,
        inner_key.2,
        &inner_ikm_e,
        &inner_bhttp,
    );
    let outer_padding = padding(&format!("{label} outer padding"), PQ_PADDED_OUTER_BHTTP_REQ_BYTES);
    let outer_bhttp = bhttp_request(
        "POST",
        &url,
        OHTTP_GATEWAY_PATH,
        Some(OHTTP_REQ_CONTENT_TYPE),
        Some(&inner_request),
        PQ_PADDED_OUTER_BHTTP_REQ_BYTES,
        &mut FixedRng(outer_padding),
    )
    .unwrap();
    let outer_ikm_e = input(&format!("{label} outer ikmE"), 32);
    let (outer_request, outer_secret) = rfc9458::encapsulate_request(
        classic.0,
        rfc9458::KEM_SECP256K1,
        classic.1,
        &outer_ikm_e,
        &outer_bhttp,
    );
    assert_eq!(outer_request.len(), crate::directory::PQ_ENCAPSULATED_REQUEST_BYTES);

    let (opened, _) = server.decapsulate(&outer_request).expect("outer layer opens");
    assert_eq!(opened, outer_bhttp);

    let inner_res_nonce = input(&format!("{label} inner response nonce"), 32);
    let outer_res_nonce = input(&format!("{label} outer response nonce"), 32);
    let outer_status = match answer {
        Answer::Inner(..) => 200,
        Answer::KeyRejection => 400,
    };
    let (inner_res_bhttp, inner_response, outer_res_bhttp) = match answer {
        Answer::Inner(status, body) => {
            assert_eq!(inner_request.len(), crate::ohttp::PQ_INNER_REQUEST_BYTES);
            let (opened, _) = server.decapsulate(&inner_request).expect("inner layer opens");
            assert_eq!(opened, inner_bhttp);
            let inner_res_bhttp = bhttp_response(status, None, &body, 8144);
            let inner_response =
                rfc9458::seal_response(&inner_secret, &inner_res_nonce, &inner_res_bhttp);
            assert_eq!(inner_response.len(), crate::directory::ENCAPSULATED_MESSAGE_BYTES);
            let outer_res_bhttp = bhttp_response(
                200,
                Some(("content-type", "message/ohttp-res")),
                &inner_response,
                8272,
            );
            (Some(inner_res_bhttp), Some(inner_response), outer_res_bhttp)
        }
        Answer::KeyRejection => (
            None,
            None,
            bhttp_response(
                400,
                Some(("content-type", "application/problem+json")),
                OHTTP_KEY_REJECTION.as_bytes(),
                8272,
            ),
        ),
    };
    let outer_response = rfc9458::seal_response(&outer_secret, &outer_res_nonce, &outer_res_bhttp);
    assert_eq!(outer_response.len(), crate::directory::PQ_ENCAPSULATED_RESPONSE_BYTES);

    let mut v = json!({
        "name": label,
        "inner_bhttp_request": hex(&inner_bhttp),
        "inner_key_id": inner_key.0,
        "inner_kem_id": inner_key.1,
        "inner_ikm_e": hex(&inner_ikm_e),
        "inner_request": hex(&inner_request),
        "outer_bhttp_request": hex(&outer_bhttp),
        "outer_ikm_e": hex(&outer_ikm_e),
        "outer_request": hex(&outer_request),
        "outer_response_nonce": hex(&outer_res_nonce),
        "outer_bhttp_response": hex(&outer_res_bhttp),
        "outer_response": hex(&outer_response),
        "outer_status": outer_status,
    });
    if let (Some(bhttp), Some(response)) = (inner_res_bhttp, inner_response) {
        v["inner_response_nonce"] = json!(hex(&inner_res_nonce));
        v["inner_bhttp_response"] = json!(hex(&bhttp));
        v["inner_response"] = json!(hex(&response));
    }
    v
}

/// Nested OHTTP exchanges: a mailbox POST, a GET answered with `200` and with `202`, and inner
/// requests the gateway must refuse. One the gateway can't open with the key configuration it
/// names is refused with a same-size outer `400` carrying the RFC 9458 key rejection. One it opens
/// but won't serve is refused with an inner `400`, as the mailbox's errors are.
fn ohttp_vectors(
    classic_ikm: &[u8],
    pq_ikm: &[u8],
    pq_key_id: u8,
    receiver_mailbox: &crate::uri::ShortId,
    reply_mailbox: &crate::uri::ShortId,
    message_a: &[u8],
) -> Value {
    use ohttp::hpke::{Aead, Kdf, Kem as OhttpKem};
    use payjoin_test_utils::rfc9458;

    use crate::ohttp::{bhttp_request, OHTTP_GATEWAY_PATH, OHTTP_REQ_CONTENT_TYPE};
    let suite = vec![ohttp::SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)];
    let server = ohttp::Server::new_with_configs(vec![
        ohttp::KeyConfig::derive(1, OhttpKem::K256Sha256, suite.clone(), classic_ikm).unwrap(),
        ohttp::KeyConfig::derive(pq_key_id, OhttpKem::MlKem768, suite, pq_ikm).unwrap(),
    ])
    .unwrap();
    let (_, classic_pk) = rfc9458::secp256k1_keypair(classic_ikm);
    let pq_pk = rfc9458::ml_kem_768_public_key(pq_ikm);
    let classic = (1u8, classic_pk.as_slice());
    let pq = (pq_key_id, rfc9458::KEM_ML_KEM_768, pq_pk.as_slice());

    let url = crate::Url::parse("https://payjo.in/").unwrap();
    let inner = |label: &str, method: &str, path: &str, ct: Option<&str>, body: Option<&[u8]>| {
        bhttp_request(
            method,
            &url,
            path,
            ct,
            body,
            crate::ohttp::PADDED_BHTTP_REQ_BYTES,
            &mut FixedRng(padding(
                &format!("{label} inner padding"),
                crate::ohttp::PADDED_BHTTP_REQ_BYTES,
            )),
        )
        .unwrap()
    };
    let receiver_path = format!("/{receiver_mailbox}");
    let reply_path = format!("/{reply_mailbox}");

    let mut cases = vec![
        nested_exchange(
            "post_message_a",
            classic,
            pq,
            inner("post_message_a", "POST", &receiver_path, None, Some(message_a)),
            Answer::Inner(200, vec![]),
            &server,
        ),
        nested_exchange(
            "get_200",
            classic,
            pq,
            inner("get_200", "GET", &receiver_path, None, None),
            Answer::Inner(200, message_a.to_vec()),
            &server,
        ),
        nested_exchange(
            "get_202",
            classic,
            pq,
            inner("get_202", "GET", &reply_path, None, None),
            Answer::Inner(202, vec![]),
            &server,
        ),
        nested_exchange(
            "inner_unknown_key_id",
            classic,
            (9, rfc9458::KEM_ML_KEM_768, pq.2),
            inner("inner_unknown_key_id", "GET", &receiver_path, None, None),
            Answer::KeyRejection,
            &server,
        ),
        nested_exchange(
            "inner_to_classic_config",
            classic,
            (1, rfc9458::KEM_SECP256K1, classic.1),
            inner("inner_to_classic_config", "GET", &receiver_path, None, None),
            Answer::KeyRejection,
            &server,
        ),
        nested_exchange(
            "inner_targets_gateway",
            classic,
            pq,
            inner(
                "inner_targets_gateway",
                "POST",
                OHTTP_GATEWAY_PATH,
                Some(OHTTP_REQ_CONTENT_TYPE),
                Some(&[0u8; 16]),
            ),
            Answer::Inner(400, vec![]),
            &server,
        ),
    ];

    let bhttp = inner("non_nested_pq", "GET", &receiver_path, None, None);
    let ikm_e = input("non_nested_pq ikmE", 32);
    let (request, _) = rfc9458::encapsulate_request(pq.0, pq.1, pq.2, &ikm_e, &bhttp);
    cases.push(json!({
        "name": "non_nested_pq",
        "inner_bhttp_request": hex(&bhttp),
        "ikm_e": hex(&ikm_e),
        "request": hex(&request),
        "expected": "reject",
    }));
    Value::Array(cases)
}

#[allow(clippy::too_many_arguments)]
fn negative_vectors(
    ek: &[u8; EK_BYTES],
    config: &[u8],
    listed: &[PqOhttpKeys],
    internal: &HpkeKeyPair,
    key_message: &[u8],
    mlkem_key: &MlKemSecretKey,
    receiver: &HpkeKeyPair,
    reply: &HpkeKeyPair,
    sender_secret: &ReplySecret,
    message_a: &[u8],
    endpoint: &str,
) -> Value {
    let mut cases = Vec::new();
    let internal_pk = internal.public_key();
    let receiver_key = receiver.public_key();

    for (name, param) in
        [("pq_param_with_data", "PQ1Q"), ("pq_param_with_long_data", "PQ1QQQQQQQQ")]
    {
        let uri = endpoint.replace("-PQ1-", &format!("-{param}-"));
        let parsed = parse_endpoint(&uri).expect("a URI offering PQ with data should parse");
        assert!(parsed.pq(), "{name}");
        cases.push(json!({"name": name, "kind": "pq_param", "pj_endpoint": uri,
            "expected": "accept"}));
    }

    let unknown = endpoint.replace("-RK1", "-QX1QQQQ-RK1");
    let parsed = parse_endpoint(&unknown).expect("unknown parameters are ignored");
    assert!(parsed.pq());
    assert_eq!(parsed.receiver_pubkey(), receiver_key);
    cases.push(json!({"name": "unknown_fragment_parameter", "kind": "pq_param",
        "pj_endpoint": unknown, "expected": "accept"}));

    let mut key_message_case =
        |name: &str, rk: &HpkePublicKey, message: Vec<u8>, expected: &str| {
            assert_eq!(key_message_error(&message, rk, listed), expected, "{name}");
            cases.push(json!({"name": name, "kind": "key_message",
            "receiver_secp256k1_pk": hex(&rk.to_compressed_bytes()),
            "key_message": hex(&message), "expected": expected}));
        };

    let (_, other) = secp_keypair("unrelated receiver key");
    key_message_case(
        "key_message_wrong_key",
        other.public_key(),
        key_message.to_vec(),
        "decryption",
    );
    let mut tampered = key_message.to_vec();
    tampered[100] ^= 1;
    key_message_case("key_message_tampered", receiver_key, tampered, "decryption");
    key_message_case(
        "key_message_truncated",
        receiver_key,
        key_message[..key_message.len() - 1].to_vec(),
        "length",
    );

    let mut flipped_ek = *ek;
    flipped_ek[0] ^= 1;
    key_message_case(
        "tweak_mismatch_ek",
        receiver_key,
        seal_raw_key_message(receiver_key, preimage(internal_pk, &flipped_ek, config)),
        "tweak_mismatch",
    );
    let mut flipped_config = config.to_vec();
    flipped_config[10] ^= 1;
    key_message_case(
        "tweak_mismatch_config",
        receiver_key,
        seal_raw_key_message(receiver_key, preimage(internal_pk, ek, &flipped_config)),
        "tweak_mismatch",
    );
    key_message_case(
        "tweak_mismatch_internal_key",
        receiver_key,
        seal_raw_key_message(receiver_key, preimage(other.public_key(), ek, config)),
        "tweak_mismatch",
    );
    // The receiver key itself as the internal key, which is what a receiver that skipped the
    // tweak would send.
    key_message_case(
        "tweak_mismatch_untweaked",
        receiver_key,
        seal_raw_key_message(receiver_key, preimage(receiver_key, ek, config)),
        "tweak_mismatch",
    );
    // 0x04 is no compressed point prefix, so there is no internal key to tweak.
    let mut not_a_point = preimage(internal_pk, ek, config);
    not_a_point[0] = 0x04;
    key_message_case(
        "internal_key_not_a_point",
        receiver_key,
        seal_raw_key_message(receiver_key, not_a_point),
        "tweak_mismatch",
    );
    // The config length one short: the parsed config drops its last byte and no longer tweaks
    // to `RK`.
    let header = COMPRESSED_KEY_BYTES + KEM_ID_BYTES + LEN_PREFIX_BYTES;
    let config_len_at = header + EK_BYTES;
    let mut short_len = preimage(internal_pk, ek, config);
    short_len[config_len_at..config_len_at + 2]
        .copy_from_slice(&(config.len() as u16 - 1).to_be_bytes());
    key_message_case(
        "tweak_mismatch_len",
        receiver_key,
        seal_raw_key_message(receiver_key, short_len),
        "tweak_mismatch",
    );

    let mut ek_len_too_large = preimage(internal_pk, &[], &[]);
    ek_len_too_large.truncate(header - LEN_PREFIX_BYTES);
    ek_len_too_large
        .extend_from_slice(&((KEY_MESSAGE_PLAINTEXT_BYTES - header + 1) as u16).to_be_bytes());
    key_message_case(
        "ek_len_too_large",
        receiver_key,
        seal_raw_key_message(receiver_key, ek_len_too_large),
        "field_length",
    );
    let mut len_too_large = preimage(internal_pk, ek, &[]);
    len_too_large.truncate(config_len_at);
    len_too_large.extend_from_slice(
        &((KEY_MESSAGE_PLAINTEXT_BYTES - config_len_at - 1) as u16).to_be_bytes(),
    );
    key_message_case(
        "config_len_too_large",
        receiver_key,
        seal_raw_key_message(receiver_key, len_too_large),
        "field_length",
    );
    // The largest config length that fits: the length check passes and the tweak check fails.
    let mut len_max = preimage(internal_pk, ek, &[]);
    len_max.truncate(config_len_at);
    len_max.extend_from_slice(
        &((KEY_MESSAGE_PLAINTEXT_BYTES - config_len_at - 2) as u16).to_be_bytes(),
    );
    key_message_case(
        "config_len_max",
        receiver_key,
        seal_raw_key_message(receiver_key, len_max),
        "tweak_mismatch",
    );

    // Key messages whose receiver key is the internal key tweaked by their own preimage, so they
    // pass the tweak check and exercise the checks after it.
    let mut keyed_padded = |name: &str, preimage: Vec<u8>, padding: &[u8], expected: &str| {
        let rk = internal_pk.add_tweak(&tweak(&preimage)).unwrap();
        let message = seal_raw_key_message(&rk, [&preimage[..], padding].concat());
        assert_eq!(key_message_error(&message, &rk, listed), expected, "{name}");
        cases.push(json!({"name": name, "kind": "key_message",
            "receiver_secp256k1_pk": hex(&rk.to_compressed_bytes()),
            "key_message": hex(&message), "expected": expected}));
    };
    // A nonzero byte where the zero padding starts, after a preimage the tweak matches.
    keyed_padded("key_message_nonzero_padding", preimage(internal_pk, ek, config), &[1], "padding");
    let mut keyed =
        |name: &str, preimage: Vec<u8>, expected: &str| keyed_padded(name, preimage, &[], expected);
    keyed(
        "kem_id_unknown",
        key_message_preimage(
            internal_pk,
            0xfff0,
            &input("unknown KEM encapsulation key", 1568),
            config,
        ),
        "classic",
    );
    let mut classic_kem = config.to_vec();
    classic_kem[1..3].copy_from_slice(&0x0016u16.to_be_bytes());
    keyed("config_kem_unsupported", preimage(internal_pk, ek, &classic_kem), "classic");
    keyed(
        "ek_len_not_mlkem768",
        preimage(internal_pk, &ek[..EK_BYTES - 1], config),
        "invalid_encapsulation_key",
    );
    keyed("config_empty", preimage(internal_pk, ek, &[]), "config");
    // Just a key ID and a KEM ID: too short for an ML-KEM-768 config, but another KEM's config
    // is the receiver's choice, so the session is classic.
    keyed("config_header_only_other_kem", preimage(internal_pk, ek, &[2, 0x00, 0x16]), "classic");
    let mut aes_suite = config.to_vec();
    let n = aes_suite.len();
    aes_suite[n - 2..].copy_from_slice(&0x0001u16.to_be_bytes());
    keyed("config_without_chacha20poly1305", preimage(internal_pk, ek, &aes_suite), "config");
    keyed("config_truncated", preimage(internal_pk, ek, &config[..config.len() - 5]), "config");
    let mut odd_suites = config.to_vec();
    let n = odd_suites.len();
    odd_suites[n - 6..n - 4].copy_from_slice(&6u16.to_be_bytes());
    odd_suites.extend_from_slice(&[0, 0]);
    keyed("config_suites_len_not_multiple_of_4", preimage(internal_pk, ek, &odd_suites), "config");
    // Exactly as long as a key message allows (`1223 + len = 7152`), offering only HKDF-SHA256
    // with AES-128-GCM, so only the lack of ChaCha20Poly1305 fails.
    let exact = with_suites_len(config, [0x00, 0x01, 0x00, 0x01], 4740);
    keyed("config_max_len_bad_suites", preimage(internal_pk, ek, &exact), "config");
    // FIPS 203 §7.2: every 12-bit coefficient of `ek` must be below q = 3329. Setting the first
    // coefficient to 0xFFF breaks that.
    let mut bad_ek = *ek;
    bad_ek[0] = 0xFF;
    bad_ek[1] |= 0x0F;
    keyed(
        "ek_fails_modulus_check",
        preimage(internal_pk, &bad_ek, config),
        "invalid_encapsulation_key",
    );
    // A valid configuration the directory did not list for this session: the receiver may have
    // been given a tagged configuration, or the sender a different list.
    let unlisted = pq_config(3, &input("unlisted directory ML-KEM ikm", 32));
    keyed("config_not_listed", preimage(internal_pk, ek, &unlisted), "config_not_listed");

    let mut inner = open_base(message_a, receiver.secret_key(), INFO_A_PQ).unwrap();
    inner[MLKEM_CT_BYTES + 5] ^= 1;
    let outer_ikm_e = input("negative message A secp256k1 ikmE", 32);
    let bad_a =
        seal_base(&inner, receiver_key, INFO_A_PQ, &mut FixedRng(outer_ikm_e.clone())).unwrap();
    assert!(decrypt_message_a(&bad_a, receiver.secret_key(), mlkem_key).is_err());
    cases.push(json!({"name": "message_a_pq_outer_bad_inner", "kind": "message_a",
        "outer_ikm_e": hex(&outer_ikm_e), "inner_layer": hex(&inner),
        "message_a": hex(&bad_a), "expected": "reject"}));

    let body = b"classic reply".to_vec();
    let b_ikm_e = input("negative classic message B secp256k1 ikmE", 32);
    let mut padded = body.clone();
    padded.resize(PADDED_PLAINTEXT_B_LENGTH, 0);
    let classic_b = seal_message_b(
        &padded,
        receiver,
        reply.public_key(),
        crate::hpke::INFO_B,
        &mut FixedRng(b_ikm_e.clone()),
    )
    .unwrap();
    assert!(crate::hpke::decrypt_message_b(&classic_b, receiver_key.clone(), reply.secret_key())
        .is_ok());
    assert!(super::decrypt_message_b(&classic_b, sender_secret, receiver_key, reply.secret_key())
        .is_err());
    cases.push(json!({"name": "classic_message_b_after_pq_a", "kind": "message_b",
        "body": hex(&body), "ikm_e": hex(&b_ikm_e), "message_b": hex(&classic_b),
        "expected": "reject"}));

    // An AuthPSK reply under a PSK that is not the one exported from this session's Message A,
    // as a party that broke only secp256k1 would have to produce.
    let wrong_psk =
        ReplySecret(input("negative message B wrong PSK", SECRET_BYTES).try_into().unwrap());
    let b_ikm_e = input("negative wrong-PSK message B secp256k1 ikmE", 32);
    let wrong_psk_b = encrypt_message_b(
        body.clone(),
        &wrong_psk,
        receiver,
        reply.public_key(),
        &mut FixedRng(b_ikm_e.clone()),
    )
    .unwrap();
    assert!(super::decrypt_message_b(
        &wrong_psk_b,
        sender_secret,
        receiver_key,
        reply.secret_key()
    )
    .is_err());
    cases.push(json!({"name": "message_b_wrong_psk", "kind": "message_b",
        "body": hex(&body), "reply_secret": hex(&wrong_psk.0), "ikm_e": hex(&b_ikm_e),
        "message_b": hex(&wrong_psk_b), "expected": "reject"}));

    // RFC 9458 §3.2: an incorrectly encoded entry voids the whole list, while a correctly
    // encoded entry the sender cannot use is skipped.
    let mut broken_suites = config.to_vec();
    let n = broken_suites.len();
    broken_suites[n - 6..n - 4].copy_from_slice(&6u16.to_be_bytes());
    let unknown_kem = [&[1, 0xff, 0xf0][..], &[7; 32], &[0, 4, 0, 1, 0, 3]].concat();
    for (name, list, expected) in [
        ("config_list_empty_entry", config_list(&[&[], config]), "no_pq"),
        ("config_list_malformed_pq_entry", config_list(&[config, &broken_suites]), "no_pq"),
        ("config_list_unknown_kem_entry", config_list(&[&unknown_kem, config]), "pq"),
        ("config_list_short_unknown_kem_entry", config_list(&[&[1, 0xff, 0xf0], config]), "no_pq"),
    ] {
        let offered = crate::ohttp::PqOhttpKeys::all_from_config_list(&list);
        assert_eq!(!offered.is_empty(), expected == "pq", "{name}");
        cases.push(json!({"name": name, "kind": "config_list", "config_list": hex(&list),
            "expected": expected}));
    }

    let classic_only = classic_config_for_vectors();
    let chacha = SUITE_HKDF_SHA256_CHACHA20POLY1305;
    // Every oversized or largest config repeats the one required suite, so it is well formed
    // and usable but for its length.
    let huge = with_suites_len(config, chacha, 6000);
    for (name, list, expected) in [
        ("config_list_bare_classic_config", classic_only, "no_pq"),
        ("config_list_oversized_config", config_list(&[&huge]), "no_pq"),
        // The largest config with whole suites that fits a key message, and the next size up.
        (
            "config_list_largest_config",
            config_list(&[&with_suites_len(config, chacha, 4740)]),
            "pq",
        ),
        (
            "config_list_config_too_long_by_4",
            config_list(&[&with_suites_len(config, chacha, 4744)]),
            "no_pq",
        ),
    ] {
        let offered = crate::ohttp::PqOhttpKeys::all_from_config_list(&list);
        assert_eq!(!offered.is_empty(), expected == "pq", "{name}");
        for keys in offered {
            assert!(keys.key_config().is_ok(), "{name}");
        }
        cases.push(json!({"name": name, "kind": "config_list", "config_list": hex(&list),
            "expected": expected}));
    }

    Value::Array(cases)
}

#[test]
fn bip77_pq_vectors() {
    let published: Value = serde_json::from_str(VECTORS).expect("vectors file is JSON");
    assert_eq!(generate(), published, "the implementation no longer matches the vectors");
}

#[test]
#[ignore = "writes the vectors file"]
fn write_bip77_pq_vectors() {
    let path = std::env::var("BIP77_PQ_VECTORS_OUT").expect("set BIP77_PQ_VECTORS_OUT");
    let mut out = serde_json::to_string_pretty(&generate()).unwrap();
    out.push('\n');
    std::fs::write(path, out).unwrap();
}

/// The [`SeededRng`] key for `seed` and a Message A: `SHA256(seed || reply_pk || body)`.
fn seeded_key(seed: &[u8; 32], reply_pk: &HpkePublicKey, body: &[u8]) -> [u8; 32] {
    let mut data = seed.to_vec();
    data.extend_from_slice(&reply_pk.to_compressed_bytes());
    data.extend_from_slice(body);
    sha256::Hash::hash(&data).to_byte_array()
}

/// Block `i` of the [`SeededRng`] stream under `key`: `SHA256(key || u64be(i))`.
fn seeded_block(key: &[u8; 32], i: u64) -> [u8; 32] {
    let mut data = key.to_vec();
    data.extend_from_slice(&i.to_be_bytes());
    sha256::Hash::hash(&data).to_byte_array()
}

#[test]
fn seeded_rng_stream() {
    let seed: [u8; 32] = input("seeded RNG seed", 32).try_into().unwrap();
    let (_, reply) = secp_keypair("reply key");
    let body = b"seeded RNG body";
    let key = seeded_key(&seed, reply.public_key(), body);
    let stream: Vec<u8> = (0..4).flat_map(|i| seeded_block(&key, i)).collect();

    let mut whole = vec![0u8; stream.len()];
    SeededRng::new(seed, reply.public_key(), body).fill_bytes(&mut whole);
    assert_eq!(whole, stream);

    // Draws of any size continue the stream where the last one stopped, across blocks.
    let mut rng = SeededRng::new(seed, reply.public_key(), body);
    let mut drawn = Vec::new();
    for len in [5, 0, 27, 1, 40, 55] {
        let mut part = vec![0u8; len];
        rng.fill_bytes(&mut part);
        drawn.extend_from_slice(&part);
    }
    assert_eq!(drawn, stream);

    // Another seed, reply key or body gives another stream.
    let other_seed: [u8; 32] = input("another seeded RNG seed", 32).try_into().unwrap();
    let (_, other_reply) = secp_keypair("another reply key");
    for mut rng in [
        SeededRng::new(other_seed, reply.public_key(), body),
        SeededRng::new(seed, other_reply.public_key(), body),
        SeededRng::new(seed, reply.public_key(), b"another seeded RNG body"),
    ] {
        let mut other = [0u8; 32];
        rng.fill_bytes(&mut other);
        assert_ne!(other[..], stream[..32]);
    }
}

#[test]
fn seeded_rng_integers() {
    let seed: [u8; 32] = input("seeded RNG seed", 32).try_into().unwrap();
    let (_, reply) = secp_keypair("reply key");
    let body = b"seeded RNG body";
    let block = seeded_block(&seeded_key(&seed, reply.public_key(), body), 0);
    let mut rng = SeededRng::new(seed, reply.public_key(), body);
    assert_eq!(rng.next_u32(), u32::from_le_bytes(block[..4].try_into().unwrap()));
    assert_eq!(rng.next_u64(), u64::from_le_bytes(block[4..12].try_into().unwrap()));
    let mut try_filled = [0u8; 20];
    rng.try_fill_bytes(&mut try_filled).unwrap();
    assert_eq!(try_filled, block[12..]);
}

/// A seed reused for the same Message A gives the same inner layer, so a retried request still
/// matches, and reused for another body gives a different ML-KEM ciphertext and reply secret.
#[test]
fn seeded_rng_binds_message_a() {
    let seed: [u8; 32] = input("seeded RNG seed", 32).try_into().unwrap();
    let (_, receiver) = secp_keypair("receiver key");
    let (_, reply) = secp_keypair("reply key");
    let ek = MlKemSecretKey::from_seed(
        input("receiver ML-KEM seed", MLKEM_SEED_BYTES).try_into().unwrap(),
    )
    .encapsulation_key();
    let encrypt = |body: &[u8]| {
        let (message_a, secret) = encrypt_message_a(
            body.to_vec(),
            reply.public_key(),
            receiver.public_key(),
            &ek,
            seed,
            &mut hpke::rand_core::OsRng,
        )
        .unwrap();
        (open_base(&message_a, receiver.secret_key(), INFO_A_PQ).unwrap(), secret)
    };

    let (inner, secret) = encrypt(b"psbt-one");
    assert_eq!(encrypt(b"psbt-one"), (inner.clone(), secret.clone()));
    let (other_inner, other_secret) = encrypt(b"psbt-two");
    assert_ne!(other_inner[..MLKEM_CT_BYTES], inner[..MLKEM_CT_BYTES]);
    assert_ne!(other_secret, secret);
}
