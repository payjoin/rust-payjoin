#![cfg_attr(not(test), no_main)]

//! The directory's OHTTP gateway under post-quantum nested requests.
//!
//! Anyone can post to the gateway, so it must answer every body without
//! panicking. Once it has decapsulated the outer request, what the relay sees
//! must not depend on the request: always a 200, always the same size for the
//! same kind of request (a nested request's response is always
//! PQ_ENCAPSULATED_RESPONSE_BYTES, whatever happens to the inner one). A
//! post-quantum key configuration is only ever used for the inner layer, so an
//! outer request to it is refused before decapsulation.
//!
//! Requests are built here from RFC 9458 directly on HPKE, with the
//! encapsulation randomness taken from the input, so every input replays
//! exactly. The gateway's keys are the ones in BIP 77's post-quantum vectors,
//! which makes the vectors' recorded requests valid seeds.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use arbitrary::{Arbitrary, Unstructured};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use libfuzzer_sys::fuzz_target;
use payjoin::directory::{ShortId, ENCAPSULATED_MESSAGE_BYTES, PQ_ENCAPSULATED_RESPONSE_BYTES};
use payjoin_mailroom::db::{Db, Error as DbError};
use payjoin_mailroom::directory::Service;
use payjoin_mailroom::ohttp_relay::SentinelTag;
use tower::Service as _;

const CLASSIC_KEY_ID: u8 = 1;
const GATEWAY_PATH: &str = "/.well-known/ohttp-gateway";

#[derive(Arbitrary, Debug)]
enum Input {
    /// Any body at all.
    Raw(Bytes),
    /// A valid outer layer around arbitrary bhttp bytes.
    OuterBhttp { ikm_e: [u8; 32], bhttp: Bytes },
    /// A valid outer layer around a request that is not nested.
    Plain { ikm_e: [u8; 32], req: Req },
    /// A valid outer nested request whose inner request is arbitrary bytes.
    NestedRaw { ikm_e: [u8; 32], inner: Bytes },
    /// A valid outer nested request around an ML-KEM inner request.
    Nested { outer_ikm_e: [u8; 32], inner_ikm_e: [u8; 32], inner_key_id: u8, req: Req },
    /// A request sealed to the post-quantum configuration with no outer layer.
    PqOuter { ikm_e: [u8; 32], req: Req },
}

/// Bytes taken as they are. `Vec<u8>` spends a flag byte before every
/// element, which doubles the input needed for a request and keeps the
/// recorded requests from being seeds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Bytes(Vec<u8>);

impl<'a> Arbitrary<'a> for Bytes {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let len = u.arbitrary_len::<u8>()?;
        Ok(Bytes(u.bytes(len)?.to_vec()))
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Bytes(u.take_rest().to_vec()))
    }
}

impl std::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.0 }
}

impl From<Vec<u8>> for Bytes {
    fn from(v: Vec<u8>) -> Self { Bytes(v) }
}

#[derive(Arbitrary, Debug)]
struct Req {
    method: Method,
    path: Path,
    content_type: Option<String>,
    content: Bytes,
}

#[derive(Arbitrary, Debug)]
enum Method {
    Get,
    Post,
    Put,
    Other(String),
}

#[derive(Arbitrary, Debug)]
enum Path {
    Mailbox([u8; 8]),
    Gateway,
    ConfigList,
    Other(String),
}

impl Req {
    fn to_bhttp(&self) -> Vec<u8> {
        let method = match &self.method {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Other(m) => m,
        };
        let path = match &self.path {
            Path::Mailbox(id) => format!("/{}", ShortId(*id)),
            Path::Gateway => GATEWAY_PATH.to_string(),
            Path::ConfigList => format!("{GATEWAY_PATH}?config_list"),
            Path::Other(p) => p.clone(),
        };
        let headers: Vec<(&str, &str)> =
            self.content_type.iter().map(|v| ("content-type", v.as_str())).collect();
        bhttp_request(method, &path, &headers, &self.content)
    }
}

fn bhttp_request(method: &str, path: &str, headers: &[(&str, &str)], content: &[u8]) -> Vec<u8> {
    let mut message = bhttp::Message::request(
        method.as_bytes().to_vec(),
        b"https".to_vec(),
        b"localhost".to_vec(),
        path.as_bytes().to_vec(),
    );
    for (name, value) in headers {
        message.put_header(*name, *value);
    }
    message.write_content(content);
    let mut out = Vec::new();
    message.write_bhttp(bhttp::Mode::KnownLength, &mut out).expect("writing to a Vec");
    out
}

/// What the relay sees: the HTTP status and body, before any decryption.
struct Answer {
    status: StatusCode,
    body: Vec<u8>,
}

fn do_test(data: &[u8]) {
    let Ok(input) = Input::arbitrary_take_rest(Unstructured::new(data)) else { return };
    run(input);
}

fn run(input: Input) {
    let gw = gateway();

    match input {
        Input::Raw(body) => {
            call(&body);
        }
        Input::OuterBhttp { ikm_e, bhttp } => {
            let (request, secret) = rfc9458::seal_secp256k1(&gw.classic_pk, &ikm_e, &bhttp);
            let answer = call(&request);
            // The harness can't tell whether arbitrary bhttp decodes to a nested
            // request, so either size is fine, but nothing else is.
            assert_eq!(answer.status, StatusCode::OK, "decapsulated request not answered 200");
            assert!(
                answer.body.len() == ENCAPSULATED_MESSAGE_BYTES
                    || answer.body.len() == PQ_ENCAPSULATED_RESPONSE_BYTES,
                "decapsulated request answered with {} bytes",
                answer.body.len()
            );
            rfc9458::open_response(&secret, &answer.body).expect("response opens");
        }
        Input::Plain { ikm_e, req } => {
            let bhttp = req.to_bhttp();
            let (request, secret) = rfc9458::seal_secp256k1(&gw.classic_pk, &ikm_e, &bhttp);
            let answer = call(&request);
            assert_eq!(answer.status, StatusCode::OK, "decapsulated request not answered 200");
            match is_nested_shape(&req) {
                Some(nested) => {
                    let expected = if nested {
                        PQ_ENCAPSULATED_RESPONSE_BYTES
                    } else {
                        ENCAPSULATED_MESSAGE_BYTES
                    };
                    assert_eq!(answer.body.len(), expected, "size depends on the request");
                }
                None => assert!(
                    answer.body.len() == ENCAPSULATED_MESSAGE_BYTES
                        || answer.body.len() == PQ_ENCAPSULATED_RESPONSE_BYTES,
                    "decapsulated request answered with {} bytes",
                    answer.body.len()
                ),
            }
            rfc9458::open_response(&secret, &answer.body).expect("response opens");
        }
        Input::NestedRaw { ikm_e, inner } => {
            let (status, outer) = call_nested(gw, &ikm_e, &inner);
            // Garbage inside a nested request is refused on the outer bhttp
            // response, never with a 500.
            assert!(status == 200 || status == 400, "nested request answered {status}");
            if status != 200 {
                assert!(outer.content().is_empty());
            }
        }
        Input::Nested { outer_ikm_e, inner_ikm_e, inner_key_id, req } => {
            let inner_bhttp = req.to_bhttp();
            let (inner, inner_secret) =
                rfc9458::seal_ml_kem_768(inner_key_id, &gw.pq_pk, &inner_ikm_e, &inner_bhttp);
            let (status, outer) = call_nested(gw, &outer_ikm_e, &inner);
            assert!(status == 200 || status == 400, "nested request answered {status}");
            if status == 200 {
                assert_eq!(inner_key_id, gw.pq_key_id, "inner request to an unknown key served");
                assert_eq!(outer.content().len(), ENCAPSULATED_MESSAGE_BYTES);
                rfc9458::open_response(&inner_secret, outer.content())
                    .expect("inner response opens under the inner secret");
            }
        }
        Input::PqOuter { ikm_e, req } => {
            let (request, _) =
                rfc9458::seal_ml_kem_768(gw.pq_key_id, &gw.pq_pk, &ikm_e, &req.to_bhttp());
            let answer = call(&request);
            assert_eq!(answer.status, StatusCode::BAD_REQUEST, "PQ-only request accepted");
        }
    }
}

/// Whether the gateway should treat `req` as nested: a POST to the gateway
/// path, query ignored, with a message/ohttp-req body, the media type compared
/// case insensitively. `None` for an arbitrary path, whose parse the harness
/// doesn't try to predict.
fn is_nested_shape(req: &Req) -> Option<bool> {
    let to_gateway = match req.path {
        Path::Gateway | Path::ConfigList => true,
        Path::Mailbox(_) => false,
        Path::Other(_) => return None,
    };
    Some(
        matches!(req.method, Method::Post)
            && to_gateway
            && req
                .content_type
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("message/ohttp-req")),
    )
}

/// Send `inner` nested in an outer request and return the outer bhttp
/// response's status and message, after checking what the relay sees.
fn call_nested(gw: &Gateway, ikm_e: &[u8; 32], inner: &[u8]) -> (u16, bhttp::Message) {
    let outer_bhttp =
        bhttp_request("POST", GATEWAY_PATH, &[("content-type", "message/ohttp-req")], inner);
    let (request, secret) = rfc9458::seal_secp256k1(&gw.classic_pk, ikm_e, &outer_bhttp);
    let answer = call(&request);
    assert_eq!(answer.status, StatusCode::OK, "nested request not answered 200");
    assert_eq!(
        answer.body.len(),
        PQ_ENCAPSULATED_RESPONSE_BYTES,
        "nested response size depends on the inner request"
    );
    let outer = rfc9458::open_response(&secret, &answer.body).expect("outer response opens");
    let message = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(&outer))
        .expect("outer response is bhttp");
    let status = message.control().status().expect("a response").code();
    (status, message)
}

fn call(body: &[u8]) -> Answer {
    let mut svc =
        Service::new(MemDb::default(), gateway().server.clone(), SentinelTag::new([0; 32]), None);
    let req = Request::post(GATEWAY_PATH).body(Body::from(body.to_vec())).expect("valid request");
    runtime().block_on(async move {
        let res = svc.call(req).await.expect("the service answers every request");
        let status = res.status();
        let body = res.into_body().collect().await.expect("body").to_bytes().to_vec();
        Answer { status, body }
    })
}

struct Gateway {
    server: ohttp::Server,
    classic_pk: Vec<u8>,
    pq_pk: Vec<u8>,
    pq_key_id: u8,
}

fn gateway() -> &'static Gateway {
    static GATEWAY: OnceLock<Gateway> = OnceLock::new();
    GATEWAY.get_or_init(|| {
        let vectors = vectors();
        let classic_ikm = unhex(&vectors["inputs"]["directory_classic_ikm"]);
        let pq_ikm = unhex(&vectors["inputs"]["directory_pq_ikm"]);
        let pq_key_id = vectors["inputs"]["directory_pq_key_id"].as_u64().expect("key id") as u8;
        let suite = vec![ohttp::SymmetricSuite::new(
            ohttp::hpke::Kdf::HkdfSha256,
            ohttp::hpke::Aead::ChaCha20Poly1305,
        )];
        let server = ohttp::Server::new_with_configs(vec![
            ohttp::KeyConfig::derive(
                CLASSIC_KEY_ID,
                ohttp::hpke::Kem::K256Sha256,
                suite.clone(),
                &classic_ikm,
            )
            .expect("classic config"),
            ohttp::KeyConfig::derive(pq_key_id, ohttp::hpke::Kem::MlKem768, suite, &pq_ikm)
                .expect("pq config"),
        ])
        .expect("server");
        Gateway {
            server,
            classic_pk: rfc9458::secp256k1_public_key(&classic_ikm),
            pq_pk: rfc9458::ml_kem_768_public_key(&pq_ikm),
            pq_key_id,
        }
    })
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread().enable_time().build().expect("runtime")
    })
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../payjoin/tests/vectors/bip77-pq-vectors.json"))
        .expect("vectors parse")
}

fn unhex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// In-memory mailboxes, fresh for every input. A read of an empty mailbox
/// times out at once instead of waiting, so the gateway answers 202 without
/// stalling the fuzzer.
#[derive(Clone, Default)]
struct MemDb(Arc<Mutex<HashMap<ShortId, Arc<Vec<u8>>>>>);

impl Db for MemDb {
    type OperationalError = std::io::Error;

    async fn post_v2_payload(
        &self,
        mailbox_id: &ShortId,
        data: Vec<u8>,
    ) -> Result<Option<()>, DbError<Self::OperationalError>> {
        self.0.lock().expect("lock").insert(*mailbox_id, Arc::new(data));
        Ok(Some(()))
    }

    async fn wait_for_v2_payload(
        &self,
        mailbox_id: &ShortId,
    ) -> Result<Arc<Vec<u8>>, DbError<Self::OperationalError>> {
        let stored = self.0.lock().expect("lock").get(mailbox_id).cloned();
        match stored {
            Some(payload) => Ok(payload),
            None => Err(DbError::Timeout(elapsed().await)),
        }
    }

    async fn post_v1_response(
        &self,
        _: &ShortId,
        _: Vec<u8>,
    ) -> Result<(), DbError<Self::OperationalError>> {
        Ok(())
    }

    async fn post_v1_request_and_wait_for_response(
        &self,
        _: &ShortId,
        _: Vec<u8>,
    ) -> Result<Arc<Vec<u8>>, DbError<Self::OperationalError>> {
        Err(DbError::Timeout(elapsed().await))
    }
}

/// Elapsed has no public constructor, so take one from a zero timeout.
async fn elapsed() -> tokio::time::error::Elapsed {
    tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>())
        .await
        .expect_err("a pending future times out")
}

/// RFC 9458 encapsulation for the two key configurations BIP 77 uses, written
/// against the RFC on HPKE so it shares no code with the gateway. The
/// encapsulation randomness comes from the caller.
mod rfc9458 {
    use hpke::aead::ChaCha20Poly1305;
    use hpke::kdf::HkdfSha256;
    use hpke::kem::{MlKem768, SecpK256HkdfSha256};
    use hpke::rand_core::{CryptoRng, RngCore};
    use hpke::{Deserializable, Kem, OpModeS, Serializable};
    use payjoin::bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};

    const KEM_SECP256K1: u16 = 0x0016;
    const KEM_ML_KEM_768: u16 = 0x0041;
    const KDF_HKDF_SHA256: u16 = 0x0001;
    const AEAD_CHACHA20POLY1305: u16 = 0x0003;
    const REQUEST_LABEL: &[u8] = b"message/bhttp request";
    const RESPONSE_LABEL: &[u8] = b"message/bhttp response";
    const RESPONSE_NONCE_BYTES: usize = 32;

    pub struct ResponseSecret {
        secret: [u8; 32],
        enc: Vec<u8>,
    }

    struct FixedRng<'a>(&'a [u8]);

    impl RngCore for FixedRng<'_> {
        fn next_u32(&mut self) -> u32 { unreachable!("HPKE only calls fill_bytes") }
        fn next_u64(&mut self) -> u64 { unreachable!("HPKE only calls fill_bytes") }
        fn fill_bytes(&mut self, dest: &mut [u8]) { dest.copy_from_slice(&self.0[..dest.len()]) }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), hpke::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for FixedRng<'_> {}

    fn header(key_id: u8, kem: u16) -> Vec<u8> {
        let mut hdr = vec![key_id];
        hdr.extend_from_slice(&kem.to_be_bytes());
        hdr.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        hdr.extend_from_slice(&AEAD_CHACHA20POLY1305.to_be_bytes());
        hdr
    }

    fn info(hdr: &[u8]) -> Vec<u8> {
        let mut info = REQUEST_LABEL.to_vec();
        info.push(0);
        info.extend_from_slice(hdr);
        info
    }

    macro_rules! seal {
        ($kem:ty, $kem_id:expr, $key_id:expr, $pk:expr, $ikm_e:expr, $bhttp:expr) => {{
            let hdr = header($key_id, $kem_id);
            let pk = <$kem as Kem>::PublicKey::from_bytes($pk).expect("valid key");
            let (enc, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, $kem, _>(
                &OpModeS::Base,
                &pk,
                &info(&hdr),
                &mut FixedRng($ikm_e),
            )
            .expect("encapsulation");
            let ct = ctx.seal($bhttp, &[]).expect("seal");
            let mut secret = [0u8; 32];
            ctx.export(RESPONSE_LABEL, &mut secret).expect("export");
            let enc = enc.to_bytes().to_vec();
            let mut request = hdr;
            request.extend_from_slice(&enc);
            request.extend_from_slice(&ct);
            (request, ResponseSecret { secret, enc })
        }};
    }

    pub fn seal_secp256k1(pk: &[u8], ikm_e: &[u8], bhttp: &[u8]) -> (Vec<u8>, ResponseSecret) {
        seal!(SecpK256HkdfSha256, KEM_SECP256K1, super::CLASSIC_KEY_ID, pk, ikm_e, bhttp)
    }

    pub fn seal_ml_kem_768(
        key_id: u8,
        pk: &[u8],
        ikm_e: &[u8],
        bhttp: &[u8],
    ) -> (Vec<u8>, ResponseSecret) {
        seal!(MlKem768, KEM_ML_KEM_768, key_id, pk, ikm_e, bhttp)
    }

    /// RFC 9458 section 4.4.
    pub fn open_response(secret: &ResponseSecret, response: &[u8]) -> Option<Vec<u8>> {
        let (response_nonce, rest) = response.split_at_checked(RESPONSE_NONCE_BYTES)?;
        let (ct, tag) = rest.split_at_checked(rest.len().checked_sub(16)?)?;
        let mut salt = secret.enc.clone();
        salt.extend_from_slice(response_nonce);
        let mut engine = HmacEngine::<sha256::Hash>::new(&salt);
        engine.input(&secret.secret);
        let prk = Hmac::from_engine(engine).to_byte_array();
        let expand = |label: &[u8]| {
            let mut engine = HmacEngine::<sha256::Hash>::new(&prk);
            engine.input(label);
            engine.input(&[1]);
            Hmac::from_engine(engine).to_byte_array()
        };
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&expand(b"nonce")[..12]);
        let mut pt = ct.to_vec();
        chacha20_poly1305::ChaCha20Poly1305::new(
            chacha20_poly1305::Key::new(expand(b"key")),
            chacha20_poly1305::Nonce::new(nonce),
        )
        .decrypt(&mut pt, tag.try_into().ok()?, None)
        .ok()?;
        Some(pt)
    }

    pub fn secp256k1_public_key(ikm: &[u8]) -> Vec<u8> {
        SecpK256HkdfSha256::derive_keypair(ikm).1.to_bytes().to_vec()
    }

    pub fn ml_kem_768_public_key(ikm: &[u8]) -> Vec<u8> {
        MlKem768::derive_keypair(ikm).1.to_bytes().to_vec()
    }
}

fuzz_target!(|data: &[u8]| do_test(data));

#[cfg(test)]
mod tests {
    use super::*;

    /// The harness encoder must reproduce the vectors' recorded requests byte
    /// for byte, or the target would fuzz a protocol of its own.
    #[test]
    fn encoder_reproduces_pq_vectors() {
        let gw = gateway();
        let seal_inner = |kem_id: u64, key_id: u8, ikm_e: &[u8], bhttp: &[u8]| match kem_id {
            0x16 => rfc9458::seal_secp256k1(&gw.classic_pk, ikm_e, bhttp).0,
            0x41 => rfc9458::seal_ml_kem_768(key_id, &gw.pq_pk, ikm_e, bhttp).0,
            other => panic!("KEM {other:#x} not in BIP 77"),
        };
        let cases = vectors()["ohttp"].as_array().expect("ohttp cases").clone();
        for case in &cases {
            let name = &case["name"];
            if case.get("outer_request").is_none() {
                let request = rfc9458::seal_ml_kem_768(
                    gw.pq_key_id,
                    &gw.pq_pk,
                    &unhex(&case["ikm_e"]),
                    &unhex(&case["inner_bhttp_request"]),
                )
                .0;
                assert_eq!(request, unhex(&case["request"]), "{name}");
                continue;
            }
            let inner = seal_inner(
                case["inner_kem_id"].as_u64().expect("kem id"),
                case["inner_key_id"].as_u64().expect("key id") as u8,
                &unhex(&case["inner_ikm_e"]),
                &unhex(&case["inner_bhttp_request"]),
            );
            assert_eq!(inner, unhex(&case["inner_request"]), "{name}");
            let (outer, _) = rfc9458::seal_secp256k1(
                &gw.classic_pk,
                &unhex(&case["outer_ikm_e"]),
                &unhex(&case["outer_bhttp_request"]),
            );
            assert_eq!(outer, unhex(&case["outer_request"]), "{name}");
        }
        assert!(!cases.is_empty());
    }

    /// Bytes that `Input::arbitrary_take_rest` decodes back to `input`, for
    /// the shapes the seeds use (no `Other` method or path, no content type).
    fn encode(input: &Input) -> Vec<u8> {
        // The derive picks variant `(u32 * count) >> 32` of `count`.
        fn tag(out: &mut Vec<u8>, k: u64, count: u64) {
            out.extend_from_slice(&(k << 32).div_ceil(count).to_le_bytes()[..4]);
        }
        fn req(out: &mut Vec<u8>, req: &Req) {
            match req.method {
                Method::Get => tag(out, 0, 4),
                Method::Post => tag(out, 1, 4),
                Method::Put => tag(out, 2, 4),
                Method::Other(_) => unimplemented!("not a seed shape"),
            }
            match req.path {
                Path::Mailbox(id) => {
                    tag(out, 0, 4);
                    out.extend_from_slice(&id);
                }
                Path::Gateway => tag(out, 1, 4),
                Path::ConfigList => tag(out, 2, 4),
                Path::Other(_) => unimplemented!("not a seed shape"),
            }
            assert!(req.content_type.is_none(), "not a seed shape");
            out.push(0);
            out.extend_from_slice(&req.content);
        }
        let mut out = Vec::new();
        match input {
            Input::Raw(body) => {
                tag(&mut out, 0, 6);
                out.extend_from_slice(body);
            }
            Input::OuterBhttp { ikm_e, bhttp } => {
                tag(&mut out, 1, 6);
                out.extend_from_slice(ikm_e);
                out.extend_from_slice(bhttp);
            }
            Input::Plain { ikm_e, req: r } => {
                tag(&mut out, 2, 6);
                out.extend_from_slice(ikm_e);
                req(&mut out, r);
            }
            Input::NestedRaw { ikm_e, inner } => {
                tag(&mut out, 3, 6);
                out.extend_from_slice(ikm_e);
                out.extend_from_slice(inner);
            }
            Input::Nested { outer_ikm_e, inner_ikm_e, inner_key_id, req: r } => {
                tag(&mut out, 4, 6);
                out.extend_from_slice(outer_ikm_e);
                out.extend_from_slice(inner_ikm_e);
                out.push(*inner_key_id);
                req(&mut out, r);
            }
            Input::PqOuter { ikm_e, req: r } => {
                tag(&mut out, 5, 6);
                out.extend_from_slice(ikm_e);
                req(&mut out, r);
            }
        }
        out
    }

    /// The request a vector's inner bhttp carries, in the harness's terms.
    fn vector_req(bhttp: &[u8]) -> Option<Req> {
        let message = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(bhttp)).ok()?;
        let control = message.control();
        let method = match control.method()? {
            b"GET" => Method::Get,
            b"POST" => Method::Post,
            b"PUT" => Method::Put,
            _ => return None,
        };
        let path = std::str::from_utf8(control.path()?).ok()?;
        let path = match path {
            GATEWAY_PATH => Path::Gateway,
            p if p == format!("{GATEWAY_PATH}?config_list") => Path::ConfigList,
            p => Path::Mailbox(p.strip_prefix('/')?.parse::<ShortId>().ok()?.0),
        };
        Some(Req { method, path, content_type: None, content: message.content().to_vec().into() })
    }

    /// Seeds built from the vectors: every recorded request as is, and the
    /// same requests as structured inputs, so mutations land inside the
    /// encryption instead of breaking it.
    fn seeds() -> Vec<(String, Input)> {
        let gw = gateway();
        let fixed =
            |hex: &serde_json::Value| -> [u8; 32] { unhex(hex).try_into().expect("32-byte ikm") };
        let mut seeds = Vec::new();
        for case in vectors()["ohttp"].as_array().expect("ohttp cases") {
            let name = case["name"].as_str().expect("case name");
            let request = case.get("outer_request").or(case.get("request")).expect("a request");
            seeds.push((format!("{name}-raw"), Input::Raw(unhex(request).into())));
            let inner_req = vector_req(&unhex(&case["inner_bhttp_request"]));
            if case.get("outer_request").is_none() {
                if let Some(req) = inner_req {
                    let ikm_e = fixed(&case["ikm_e"]);
                    seeds.push((format!("{name}-pq-outer"), Input::PqOuter { ikm_e, req }));
                }
                continue;
            }
            let outer_ikm_e = fixed(&case["outer_ikm_e"]);
            seeds.push((
                format!("{name}-outer-bhttp"),
                Input::OuterBhttp {
                    ikm_e: outer_ikm_e,
                    bhttp: unhex(&case["outer_bhttp_request"]).into(),
                },
            ));
            seeds.push((
                format!("{name}-nested-raw"),
                Input::NestedRaw {
                    ikm_e: outer_ikm_e,
                    inner: unhex(&case["inner_request"]).into(),
                },
            ));
            if let Some(req) = inner_req {
                seeds.push((
                    format!("{name}-nested"),
                    Input::Nested {
                        outer_ikm_e,
                        inner_ikm_e: fixed(&case["inner_ikm_e"]),
                        inner_key_id: case["inner_key_id"].as_u64().expect("key id") as u8,
                        req,
                    },
                ));
            }
        }
        // Requests the vectors don't record, on the right keys.
        let ikm_e = [7u8; 32];
        let get =
            |path| Req { method: Method::Get, path, content_type: None, content: Bytes(vec![]) };
        seeds
            .push(("plain-config-list".into(), Input::Plain { ikm_e, req: get(Path::ConfigList) }));
        seeds.push(("plain-get".into(), Input::Plain { ikm_e, req: get(Path::Mailbox([1; 8])) }));
        seeds.push((
            "nested-config-list".into(),
            Input::Nested {
                outer_ikm_e: ikm_e,
                inner_ikm_e: ikm_e,
                inner_key_id: gw.pq_key_id,
                req: get(Path::ConfigList),
            },
        ));
        seeds
    }

    /// Every seed decodes to the input it was built from and passes the checks.
    #[test]
    fn seeds_decode_and_pass_the_checks() {
        let seeds = seeds();
        for (name, input) in seeds {
            let bytes = encode(&input);
            let decoded = Input::arbitrary_take_rest(Unstructured::new(&bytes)).expect(&name);
            assert_eq!(format!("{decoded:?}"), format!("{input:?}"), "{name}");
            do_test(&bytes);
        }
    }

    /// Writes the seeds into the corpus. Run from fuzz/ with
    /// `cargo test --bin directory-pq-gateway write_seeds -- --ignored`.
    #[test]
    #[ignore = "writes files"]
    fn write_seeds() {
        let dir = std::env::var("SEED_DIR").unwrap_or("corpus/directory-pq-gateway".into());
        std::fs::create_dir_all(&dir).expect("create corpus dir");
        for (name, input) in seeds() {
            std::fs::write(format!("{dir}/seed-{name}"), encode(&input)).expect("write seed");
        }
    }

    /// Every recorded request in the vectors goes through the target's checks.
    #[test]
    fn vector_requests_pass_the_checks() {
        for case in vectors()["ohttp"].as_array().expect("ohttp cases") {
            let request = case.get("outer_request").or(case.get("request")).expect("a request");
            let mut data = vec![0, 0, 0, 0]; // Input::Raw, the first variant
            data.extend_from_slice(&unhex(request));
            do_test(&data);
        }
    }

    /// Structured inputs through every variant, including the shapes the
    /// gateway serves (mailbox GET/POST, config list, nested to the right key).
    #[test]
    fn structured_inputs_pass_the_checks() {
        let mut state: u64 = 0x9e3779b97f4a7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let pq_key_id = gateway().pq_key_id;
        for i in 0..400u64 {
            let mut ikm = [0u8; 32];
            ikm.iter_mut().for_each(|b| *b = next() as u8);
            let content_len = match next() % 4 {
                0 => 0,
                1 => (next() % 64) as usize,
                2 => 7000 + (next() % 2000) as usize,
                _ => (next() % 16000) as usize,
            };
            let req = Req {
                method: match next() % 4 {
                    0 => Method::Get,
                    1 => Method::Post,
                    2 => Method::Put,
                    _ => Method::Other("DELETE".into()),
                },
                path: match next() % 4 {
                    0 | 1 => Path::Mailbox((next()).to_be_bytes()),
                    2 => Path::Gateway,
                    _ => Path::ConfigList,
                },
                content_type: match next() % 3 {
                    0 => None,
                    1 => Some("Message/OHTTP-req".into()),
                    _ => Some("text/plain".into()),
                },
                content: (0..content_len).map(|_| next() as u8).collect::<Vec<u8>>().into(),
            };
            let input = match i % 5 {
                0 => Input::Plain { ikm_e: ikm, req },
                1 => Input::Nested {
                    outer_ikm_e: ikm,
                    inner_ikm_e: ikm,
                    inner_key_id: if next() % 4 == 0 { next() as u8 } else { pq_key_id },
                    req,
                },
                2 => Input::NestedRaw { ikm_e: ikm, inner: req.content },
                3 => Input::OuterBhttp { ikm_e: ikm, bhttp: req.to_bhttp().into() },
                _ => Input::PqOuter { ikm_e: ikm, req },
            };
            run(input);
        }
    }

    /// Cheap stand-in for a fuzz run under cargo test: arbitrary bytes through
    /// every variant.
    #[test]
    fn arbitrary_inputs_do_not_trip_the_checks() {
        let mut state: u64 = 0x2545f4914f6cdd1d;
        for len in 0..600usize {
            let data: Vec<u8> = (0..len * 3)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            do_test(&data);
        }
    }
}
