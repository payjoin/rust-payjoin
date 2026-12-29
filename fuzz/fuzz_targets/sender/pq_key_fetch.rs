#![cfg_attr(not(test), no_main)]

//! The v2 sender fetching a receiver's post-quantum keys from a hostile directory.
//!
//! Before a post-quantum session exists, the sender GETs the receiver's key message from its key
//! mailbox ([`PqKeyFetch`]). The directory answers, so it controls every byte the sender reads
//! here. What it must not control is the outcome:
//!
//! - `UnsupportedSuite` lets the sender pay the URI as classic BIP 77, so only the receiver may
//!   cause it, by committing to a suite this crate doesn't implement. A directory that causes it
//!   strips the post-quantum layer.
//! - `Ready` must carry exactly the keys the receiver committed to in its URI.
//! - `Retry` means the same fetch may ask again, so asking again with an honest answer must end
//!   as a fetch that got that answer first.
//!
//! The directory may refuse, stall or lie, and every such answer must end in an error or a
//! retry, never in another receiver's keys or a downgrade.
//!
//! The key message key is derived from the receiver key, which is public, so a directory can
//! seal any plaintext it likes. The harness does the same: besides raw bytes it reseals edited
//! plaintexts and forged ones, which reach the parser and the tweak check behind the AEAD, where
//! a hostile directory would aim.
//!
//! Receivers come from BIP 77's post-quantum vectors, or the fuzzer makes them up. A vector
//! receiver is a receiver key with the key message the vectors record for it and the outcome
//! they expect. A forged receiver is an internal key that the harness tweaks to commit to a KEM
//! and an encapsulation key of the fuzzer's choosing, so its key message passes the tweak check
//! whatever it holds. With an honest directory, the sender must then end as BIP 77 says for what
//! the receiver committed to, which checks the sender against the receiver. The URIs are the
//! vectors' with the receiver key swapped in and a far expiration, so every input replays
//! exactly.
//!
//! Input: `[receiver][key_op]`, then, when `receiver` has its top bit set,
//! `[forged_len:2][forged receiver]`, then the answer's body. The parts are read by
//! [`ForgedSpec::decode`] and [`KeyAnswer::decode`].

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use payjoin::bitcoin::bech32::{self, Hrp, NoChecksum};
use payjoin::bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
use payjoin::bitcoin::secp256k1::{All, PublicKey, Scalar, Secp256k1, SecretKey};
use payjoin::directory::ENCAPSULATED_MESSAGE_BYTES;
use payjoin::send::v2::{PqKeyFetch, PqKeyFetchStep, PqKeys};
use payjoin::PjParam;

const RELAY: &str = "https://relay.example";
const KEY_MESSAGE_BYTES: usize = 7680;
const TAG_BYTES: usize = 16;
const KEY_MESSAGE_PLAINTEXT_BYTES: usize = KEY_MESSAGE_BYTES - TAG_BYTES;
/// Response nonce and AEAD tag of an RFC 9458 response with ChaCha20Poly1305.
const RESPONSE_OVERHEAD: usize = 32 + TAG_BYTES;
const CLASSIC_KEY_ID: u8 = 1;
const INFO_KEY_MESSAGE: &[u8] = b"PjV2PqKeyMessage";
const TWEAK_TAG: &[u8] = b"PjV2PqTweak";
const KEM_ML_KEM_768: u16 = 0x0041;
const EK_BYTES: usize = 1184;
const COMPRESSED_KEY_BYTES: usize = 33;
/// The fixed fields of a key message preimage: internal key, KEM ID and the key's length.
const PREIMAGE_FIXED_BYTES: usize = COMPRESSED_KEY_BYTES + 2 + 2;
/// Set in the receiver byte for a forged receiver.
const FORGED: u8 = 0x80;

fn do_test(data: &[u8]) {
    let Some(input) = Input::decode(data) else { return };
    run(&input);
}

/// What the sender ended with.
#[derive(Debug)]
enum Outcome {
    /// The fetch failed or asked to retry.
    Failed,
    Ready(PqKeys),
    UnsupportedSuite,
}

impl Outcome {
    /// The outcome with the keys spelled out, to compare two fetches.
    fn summary(&self) -> String {
        match self {
            Outcome::Ready(keys) => format!("Ready({keys:?})"),
            other => format!("{other:?}"),
        }
    }
}

fn run(input: &Input) -> Option<Outcome> {
    let world = world();
    let forged;
    let receiver = match &input.forged {
        Some(spec) => {
            forged = forge(world, spec)?;
            &forged
        }
        None => &world.receivers[(input.receiver & !FORGED) as usize % world.receivers.len()],
    };
    let outcome = fetch(world, receiver, &input.key, true);
    match &outcome {
        Outcome::UnsupportedSuite => assert!(
            receiver.may_downgrade,
            "{}: the directory downgraded a receiver that committed to ML-KEM-768",
            receiver.name
        ),
        Outcome::Ready(keys) => assert_eq!(
            Some(format!("{keys:?}")),
            receiver.ready,
            "{}: keys other than the ones the receiver committed to",
            receiver.name
        ),
        Outcome::Failed => {}
    }
    Some(outcome)
}

/// Fetch `receiver`'s keys from a directory that answers `key`.
///
/// With `check_retry`, a fetch that asks to retry is asked again with the receiver's honest
/// answer, and must end as a fetch that got that answer first.
fn fetch(world: &World, receiver: &Receiver, key: &KeyAnswer, check_retry: bool) -> Outcome {
    let PjParam::V2(pj_param) = &receiver.pj_param else { unreachable!("a BIP 77 URI") };
    let key_fetch = PqKeyFetch::new(pj_param).expect("the URI offers the layer");
    let (outcome, retry) = ask(world, receiver, &key_fetch, key);
    if retry && check_retry {
        let (retried, _) = ask(world, receiver, &key_fetch, &KeyAnswer::Honest);
        let fresh = fetch(world, receiver, &KeyAnswer::Honest, false);
        assert_eq!(
            retried.summary(),
            fresh.summary(),
            "{}: asking again after a retry ended unlike a fresh fetch",
            receiver.name
        );
    }
    outcome
}

/// One request and its answer: the outcome, and whether the fetch asked to be retried.
fn ask(
    world: &World,
    receiver: &Receiver,
    key_fetch: &PqKeyFetch,
    key: &KeyAnswer,
) -> (Outcome, bool) {
    let (req, ctx) = key_fetch.create_request(RELAY).expect("request");
    let response = key.answer(world, receiver, &req.body);
    match key_fetch.process_response(&response, ctx) {
        Ok(PqKeyFetchStep::Ready(keys)) => (Outcome::Ready(keys), false),
        Ok(PqKeyFetchStep::UnsupportedSuite) => (Outcome::UnsupportedSuite, false),
        Ok(PqKeyFetchStep::Retry(_)) => (Outcome::Failed, true),
        Err(_) => (Outcome::Failed, false),
    }
}

struct Input {
    receiver: u8,
    forged: Option<ForgedSpec>,
    key: KeyAnswer,
}

impl Input {
    fn decode(data: &[u8]) -> Option<Input> {
        let (&[receiver, key_op], mut rest) = data.split_first_chunk::<2>()?;
        let forged = (receiver & FORGED != 0).then(|| {
            let mut cursor = Cursor(rest);
            let body = cursor.prefixed();
            rest = cursor.0;
            ForgedSpec::decode(&body)
        });
        Some(Input { receiver, forged, key: KeyAnswer::decode(key_op, rest) })
    }

    #[cfg(test)]
    fn encode(&self) -> Vec<u8> {
        let (key_op, key_body) = self.key.encode();
        let receiver = match self.forged {
            Some(_) => self.receiver | FORGED,
            None => self.receiver & !FORGED,
        };
        let mut out = vec![receiver, key_op];
        if let Some(spec) = &self.forged {
            let body = spec.encode();
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
        }
        out.extend_from_slice(&key_body);
        out
    }
}

/// Reads bytes off the front of a slice, as zeros once it runs out.
struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let (taken, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        let mut bytes = taken.to_vec();
        bytes.resize(len, 0);
        bytes
    }

    fn array<const N: usize>(&mut self) -> [u8; N] { self.bytes(N).try_into().expect("N bytes") }

    fn u8(&mut self) -> u8 { self.array::<1>()[0] }

    fn u16(&mut self) -> u16 { u16::from_be_bytes(self.array()) }

    /// A `u16be(len) || bytes` field, cut short by the end of the input.
    fn prefixed(&mut self) -> Vec<u8> {
        let len = (self.u16() as usize).min(self.0.len());
        self.bytes(len)
    }
}

/// A receiver the fuzzer makes up: the secret of its internal key, and the KEM and
/// encapsulation key it tweaks that key to commit to.
#[derive(Debug, Clone)]
struct ForgedSpec {
    secret: [u8; 32],
    kem_id: u16,
    ek: EkSpec,
}

#[derive(Debug, Clone)]
enum EkSpec {
    /// The ML-KEM-768 encapsulation key derived from this seed.
    Derived([u8; 32]),
    Raw(Vec<u8>),
}

impl ForgedSpec {
    fn decode(body: &[u8]) -> ForgedSpec {
        let mut c = Cursor(body);
        let secret = c.array();
        let kem_id = c.u16();
        let ek = match c.u8() % 2 {
            0 => EkSpec::Derived(c.array()),
            _ => EkSpec::Raw(c.prefixed()),
        };
        ForgedSpec { secret, kem_id, ek }
    }

    #[cfg(test)]
    fn encode(&self) -> Vec<u8> {
        let mut out = self.secret.to_vec();
        out.extend_from_slice(&self.kem_id.to_be_bytes());
        match &self.ek {
            EkSpec::Derived(seed) => {
                out.push(0);
                out.extend_from_slice(seed);
            }
            EkSpec::Raw(bytes) => {
                out.push(1);
                out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(bytes);
            }
        }
        out
    }
}

/// The directory's answer to the request for the receiver's key mailbox.
#[derive(Debug, Clone)]
enum KeyAnswer {
    /// The receiver's key message, or an empty mailbox for a receiver with none.
    Honest,
    /// A 200 carrying this key message.
    Message(KeyMessage),
    /// A well-formed response with any status and body.
    Status(u16, Vec<u8>),
    /// These bytes as the whole response.
    Raw(Vec<u8>),
    /// These bytes as the response's plaintext, sealed and of the size the sender expects.
    Plaintext(Vec<u8>),
    /// The honest response with these `(offset, mask)` edits XORed into its ciphertext.
    Flipped(Vec<(u16, u8)>),
}

#[derive(Debug, Clone)]
enum KeyMessage {
    /// One of the key messages the vectors record, for any receiver.
    Vector(u8),
    /// The receiver's key message plaintext with these `(offset, byte)` edits, resealed
    /// under the receiver key's key message key.
    Resealed(Vec<(u16, u8)>),
    /// This plaintext, zero-padded or truncated to the key message's, sealed the same way.
    Forged(Vec<u8>),
    /// These bytes as the key message.
    Raw(Vec<u8>),
}

impl KeyAnswer {
    fn decode(op: u8, body: &[u8]) -> KeyAnswer {
        match op % 9 {
            0 => KeyAnswer::Honest,
            1 => KeyAnswer::Message(KeyMessage::Vector(body.first().copied().unwrap_or(0))),
            2 => KeyAnswer::Message(KeyMessage::Resealed(edits(body))),
            3 => KeyAnswer::Message(KeyMessage::Forged(body.to_vec())),
            4 => KeyAnswer::Message(KeyMessage::Raw(body.to_vec())),
            5 => match body.split_first_chunk::<2>() {
                Some((status, rest)) =>
                    KeyAnswer::Status(u16::from_be_bytes(*status), rest.to_vec()),
                None => KeyAnswer::Status(200, body.to_vec()),
            },
            6 => KeyAnswer::Raw(body.to_vec()),
            7 => KeyAnswer::Plaintext(body.to_vec()),
            _ => KeyAnswer::Flipped(edits(body)),
        }
    }

    #[cfg(test)]
    fn encode(&self) -> (u8, Vec<u8>) {
        match self {
            KeyAnswer::Honest => (0, vec![]),
            KeyAnswer::Message(KeyMessage::Vector(i)) => (1, vec![*i]),
            KeyAnswer::Message(KeyMessage::Resealed(edits)) => (2, encode_edits(edits)),
            KeyAnswer::Message(KeyMessage::Forged(p)) => (3, p.clone()),
            KeyAnswer::Message(KeyMessage::Raw(m)) => (4, m.clone()),
            KeyAnswer::Status(s, b) => (5, [&s.to_be_bytes()[..], b].concat()),
            KeyAnswer::Raw(b) => (6, b.clone()),
            KeyAnswer::Plaintext(b) => (7, b.clone()),
            KeyAnswer::Flipped(edits) => (8, encode_edits(edits)),
        }
    }

    fn answer(&self, world: &World, receiver: &Receiver, req: &[u8]) -> Vec<u8> {
        if let KeyAnswer::Raw(bytes) = self {
            return bytes.clone();
        }
        let (_, response) = world.gateway.decapsulate(req).expect("the sender's request");
        let honest = || match &receiver.key_message {
            Some(message) => (200, message.clone()),
            None => (202, vec![]),
        };
        let (status, body) = match self {
            KeyAnswer::Raw(_) => unreachable!("answered above"),
            KeyAnswer::Plaintext(bytes) =>
                return seal_plaintext(response, bytes.clone(), ENCAPSULATED_MESSAGE_BYTES),
            KeyAnswer::Honest | KeyAnswer::Flipped(_) => honest(),
            KeyAnswer::Message(message) => (200, message.bytes(world, receiver)),
            KeyAnswer::Status(status, body) => (*status, body.clone()),
        };
        let sealed = seal_response(response, status, &body, ENCAPSULATED_MESSAGE_BYTES);
        match self {
            KeyAnswer::Flipped(edits) => flip(sealed, edits),
            _ => sealed,
        }
    }
}

impl KeyMessage {
    fn bytes(&self, world: &World, receiver: &Receiver) -> Vec<u8> {
        match self {
            KeyMessage::Vector(i) =>
                world.key_message_vectors[*i as usize % world.key_message_vectors.len()].clone(),
            KeyMessage::Resealed(edits) => {
                let mut plaintext = receiver.plaintext.clone();
                for &(at, byte) in edits {
                    let at = at as usize % plaintext.len();
                    plaintext[at] = byte;
                }
                seal_key_message(&receiver.key, plaintext)
            }
            KeyMessage::Forged(plaintext) => {
                let mut plaintext = plaintext.clone();
                plaintext.resize(KEY_MESSAGE_PLAINTEXT_BYTES, 0);
                seal_key_message(&receiver.key, plaintext)
            }
            KeyMessage::Raw(bytes) => bytes.clone(),
        }
    }
}

/// A bhttp response with `status` (any status outside bhttp's range becomes a 500) and
/// `body`, zero-padded to fill an encapsulated response of `len` bytes, and encapsulated.
fn seal_response(response: ohttp::ServerResponse, status: u16, body: &[u8], len: usize) -> Vec<u8> {
    let status = bhttp::StatusCode::try_from(status)
        .unwrap_or(bhttp::StatusCode::try_from(500u16).expect("500 is a status"));
    let mut message = bhttp::Message::response(status);
    message.write_content(body);
    let mut plaintext = Vec::new();
    message.write_bhttp(bhttp::Mode::KnownLength, &mut plaintext).expect("writing to a Vec");
    if plaintext.len() + RESPONSE_OVERHEAD < len {
        plaintext.resize(len - RESPONSE_OVERHEAD, 0);
    }
    response.encapsulate(&plaintext).expect("encapsulation")
}

/// `plaintext`, zero-padded or cut to fit, sealed into a response of `len` bytes.
fn seal_plaintext(response: ohttp::ServerResponse, mut plaintext: Vec<u8>, len: usize) -> Vec<u8> {
    plaintext.resize(len - RESPONSE_OVERHEAD, 0);
    response.encapsulate(&plaintext).expect("encapsulation")
}

/// `bytes` with each `(offset, mask)` edit XORed in, offsets wrapping around.
///
/// A sealed response is fresh each time, so setting a byte would change it only sometimes and
/// the same input could end differently. XORing a nonzero mask always changes it.
fn flip(mut bytes: Vec<u8>, edits: &[(u16, u8)]) -> Vec<u8> {
    for &(at, mask) in edits {
        let at = at as usize % bytes.len();
        bytes[at] ^= mask.max(1);
    }
    bytes
}

fn edits(body: &[u8]) -> Vec<(u16, u8)> {
    body.as_chunks::<3>()
        .0
        .iter()
        .map(|&[hi, lo, byte]| (u16::from_be_bytes([hi, lo]), byte))
        .collect()
}

#[cfg(test)]
fn encode_edits(edits: &[(u16, u8)]) -> Vec<u8> {
    edits.iter().flat_map(|(at, b)| [&at.to_be_bytes()[..], &[*b]].concat()).collect()
}

/// A receiver the sender may be paying: a URI and what the directory holds for it.
struct Receiver {
    name: String,
    pj_param: PjParam,
    /// The key message key of the receiver key.
    key: [u8; 32],
    /// The key message the receiver sealed, if the vectors record one.
    key_message: Option<Vec<u8>>,
    /// The opened plaintext of that key message, or of the genuine receiver's for a receiver
    /// that has none, as the base for resealed edits.
    plaintext: Vec<u8>,
    /// The receiver committed to a suite this crate doesn't implement.
    may_downgrade: bool,
    /// `Debug` of the keys an honest directory delivers, or `None` when no directory can make
    /// this receiver's keys usable.
    ready: Option<String>,
}

impl Receiver {
    fn new(
        world: &World,
        name: String,
        rk: &[u8],
        key_message: Option<Vec<u8>>,
        plaintext: Vec<u8>,
        may_downgrade: bool,
    ) -> Receiver {
        Receiver {
            name,
            pj_param: PjParam::parse(endpoint_for(&world.endpoint, rk).as_str()).expect("a URI"),
            key: key_message_key(rk),
            key_message,
            plaintext,
            may_downgrade,
            ready: None,
        }
    }
}

struct World {
    receivers: Vec<Receiver>,
    /// The directory's classic OHTTP gateway.
    gateway: ohttp::Server,
    key_message_vectors: Vec<Vec<u8>>,
    /// The vectors' URI, which receivers take with their own receiver key.
    endpoint: String,
}

fn classic_key_config(ikm: &[u8]) -> ohttp::KeyConfig {
    let suite = ohttp::SymmetricSuite::new(
        ohttp::hpke::Kdf::HkdfSha256,
        ohttp::hpke::Aead::ChaCha20Poly1305,
    );
    ohttp::KeyConfig::derive(CLASSIC_KEY_ID, ohttp::hpke::Kem::K256Sha256, vec![suite], ikm)
        .expect("classic config")
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let v = vectors();
        let classic_ikm = unhex(&v["inputs"]["directory_classic_ikm"]);
        let negative = v["negative"].as_array().expect("negative cases");

        let genuine_rk = unhex(&v["tweak"]["receiver_secp256k1_pk"]);
        let genuine_message = unhex(&v["key_message"]["key_message"]);
        let genuine_plaintext =
            open_key_message(&key_message_key(&genuine_rk), &genuine_message).expect("opens");
        let mut receivers =
            vec![("genuine".to_string(), genuine_rk, Some(genuine_message.clone()), false)];
        let mut key_message_vectors = vec![genuine_message];
        for case in negative.iter().filter(|c| c["kind"] == "key_message") {
            let rk = unhex(&case["receiver_secp256k1_pk"]);
            let message = unhex(&case["key_message"]);
            key_message_vectors.push(message.clone());
            if receivers.iter().any(|(_, known, _, _)| *known == rk) {
                continue;
            }
            // A key message under another receiver key either is that receiver's own, or
            // was sealed for the genuine receiver and fails to open: a receiver with none.
            let own = open_key_message(&key_message_key(&rk), &message).is_some();
            let name = case["name"].as_str().expect("name").to_string();
            receivers.push((name, rk, own.then_some(message), case["expected"] == "classic"));
        }

        let config = classic_key_config(&classic_ikm);
        let mut world = World {
            receivers: vec![],
            gateway: ohttp::Server::new(config).expect("server"),
            key_message_vectors,
            endpoint: v["tweak"]["pj_endpoint"].as_str().expect("endpoint").to_string(),
        };
        for (name, rk, key_message, may_downgrade) in receivers {
            let plaintext = key_message
                .as_ref()
                .and_then(|m| open_key_message(&key_message_key(&rk), m))
                .unwrap_or_else(|| genuine_plaintext.clone());
            let mut receiver =
                Receiver::new(&world, name, &rk, key_message, plaintext, may_downgrade);
            if let Outcome::Ready(keys) = fetch(&world, &receiver, &KeyAnswer::Honest, false) {
                receiver.ready = Some(format!("{keys:?}"));
            }
            world.receivers.push(receiver);
        }
        world
    })
}

/// What BIP 77 has the sender end with when an honest directory delivers a key message whose
/// tweak matches: a KEM the sender doesn't implement is the receiver's choice and pays as
/// classic, a malformed encapsulation key is refused, and an ML-KEM-768 key is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Ready,
    UnsupportedSuite,
    Refused,
}

fn expected(kem_id: u16, ek: &[u8]) -> Expected {
    if kem_id != KEM_ML_KEM_768 {
        Expected::UnsupportedSuite
    } else if ek_is_valid(ek) {
        Expected::Ready
    } else {
        Expected::Refused
    }
}

fn ek_is_valid(ek: &[u8]) -> bool {
    use hpke::Deserializable;
    ek.len() == EK_BYTES && <hpke::kem::MlKem768 as hpke::Kem>::PublicKey::from_bytes(ek).is_ok()
}

fn secp() -> &'static Secp256k1<All> {
    static SECP: OnceLock<Secp256k1<All>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::new)
}

/// The receiver `spec` describes, or `None` for a secret that isn't a key, or the negligible
/// tweak that is out of range or cancels the internal key.
fn forge(world: &World, spec: &ForgedSpec) -> Option<Receiver> {
    let secret = SecretKey::from_slice(&spec.secret).ok()?;
    let internal = PublicKey::from_secret_key(secp(), &secret).serialize();
    let ek = match &spec.ek {
        EkSpec::Derived(seed) => {
            use hpke::{Kem, Serializable};
            hpke::kem::MlKem768::derive_keypair(seed).1.to_bytes().to_vec()
        }
        EkSpec::Raw(bytes) => bytes.clone(),
    };
    // A key message holds at most its plaintext, so cut what doesn't fit.
    let ek = &ek[..ek.len().min(KEY_MESSAGE_PLAINTEXT_BYTES - PREIMAGE_FIXED_BYTES)];
    committed_receiver(world, "forged".into(), &internal, spec.kem_id, ek)
}

/// The receiver whose internal key `internal` commits to `kem_id` and `ek`, with the key
/// message it seals. An honest directory must bring the sender to what BIP 77 expects of
/// those keys, which also checks the sender against the receiver.
fn committed_receiver(
    world: &World,
    name: String,
    internal: &[u8; COMPRESSED_KEY_BYTES],
    kem_id: u16,
    ek: &[u8],
) -> Option<Receiver> {
    let preimage = key_message_preimage(internal, kem_id, ek);
    let tweak = Scalar::from_be_bytes(tweak(&preimage)).ok()?;
    let rk = PublicKey::from_slice(internal).ok()?.add_exp_tweak(secp(), &tweak).ok()?.serialize();
    let mut plaintext = preimage;
    plaintext.resize(KEY_MESSAGE_PLAINTEXT_BYTES, 0);
    let key_message = seal_key_message(&key_message_key(&rk), plaintext.clone());
    let expected = expected(kem_id, ek);
    let mut receiver = Receiver::new(
        world,
        name,
        &rk,
        Some(key_message),
        plaintext,
        expected == Expected::UnsupportedSuite,
    );
    let outcome = fetch(world, &receiver, &KeyAnswer::Honest, false);
    match (expected, &outcome) {
        (Expected::Ready, Outcome::Ready(keys)) => receiver.ready = Some(format!("{keys:?}")),
        (Expected::UnsupportedSuite, Outcome::UnsupportedSuite)
        | (Expected::Refused, Outcome::Failed) => {}
        _ => panic!(
            "receiver and sender disagree on KEM {kem_id:#06x} with a {}-byte encapsulation \
             key: BIP 77 expects {expected:?}, the sender ended with {}",
            ek.len(),
            match outcome {
                Outcome::Ready(_) => "Ready",
                Outcome::UnsupportedSuite => "UnsupportedSuite",
                Outcome::Failed => "Failed",
            }
        ),
    }
    Some(receiver)
}

/// `internal_key || kem_id || u16be(len(ek)) || ek`.
fn key_message_preimage(internal: &[u8], kem_id: u16, ek: &[u8]) -> Vec<u8> {
    let mut preimage = internal.to_vec();
    preimage.extend_from_slice(&kem_id.to_be_bytes());
    preimage.extend_from_slice(&(ek.len() as u16).to_be_bytes());
    preimage.extend_from_slice(ek);
    preimage
}

/// The BIP 340 tagged hash of the preimage under `PjV2PqTweak`, the scalar `t` of
/// `RK = P + t·G`.
fn tweak(preimage: &[u8]) -> [u8; 32] {
    let tag = sha256::Hash::hash(TWEAK_TAG);
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    engine.input(preimage);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// The vectors' URI with `rk` as its receiver key and an expiration far ahead, so the
/// target keeps working after the vectors' own expiration passes.
fn endpoint_for(endpoint: &str, rk: &[u8]) -> String {
    let (base, fragment) = endpoint.split_once('#').expect("a fragment");
    let params: Vec<String> = fragment
        .split('-')
        .map(|param| {
            if param.starts_with("RK1") {
                bech32::encode_upper::<NoChecksum>(Hrp::parse("RK").expect("hrp"), rk)
                    .expect("encode")
            } else if param.starts_with("EX1") {
                bech32::encode_upper::<NoChecksum>(
                    Hrp::parse("EX").expect("hrp"),
                    &u32::MAX.to_le_bytes(),
                )
                .expect("encode")
            } else {
                param.to_string()
            }
        })
        .collect();
    format!("{base}#{}", params.join("-"))
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut engine = HmacEngine::<sha256::Hash>::new(salt);
    engine.input(ikm);
    Hmac::from_engine(engine).to_byte_array()
}

fn hkdf_expand(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut engine = HmacEngine::<sha256::Hash>::new(prk);
    engine.input(info);
    engine.input(&[1]);
    Hmac::from_engine(engine).to_byte_array()
}

/// The key message key: HKDF-SHA256 over the compressed receiver key, no salt.
fn key_message_key(rk: &[u8]) -> [u8; 32] { hkdf_expand(&hkdf_extract(&[], rk), INFO_KEY_MESSAGE) }

fn cipher(key: &[u8; 32]) -> chacha20_poly1305::ChaCha20Poly1305 {
    chacha20_poly1305::ChaCha20Poly1305::new(
        chacha20_poly1305::Key::new(*key),
        chacha20_poly1305::Nonce::new([0; 12]),
    )
}

/// Seal a key message plaintext under `key` with the all-zero nonce.
fn seal_key_message(key: &[u8; 32], mut plaintext: Vec<u8>) -> Vec<u8> {
    let tag = cipher(key).encrypt(&mut plaintext, None);
    plaintext.extend_from_slice(&tag);
    plaintext
}

fn open_key_message(key: &[u8; 32], message: &[u8]) -> Option<Vec<u8>> {
    if message.len() != KEY_MESSAGE_BYTES {
        return None;
    }
    let (ciphertext, tag) = message.split_at(KEY_MESSAGE_PLAINTEXT_BYTES);
    let mut plaintext = ciphertext.to_vec();
    cipher(key).decrypt(&mut plaintext, tag.try_into().ok()?, None).ok()?;
    Some(plaintext)
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../payjoin/tests/vectors/bip77-pq-vectors.json"))
        .expect("vectors parse")
}

fn unhex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fuzz_target!(|data: &[u8]| do_test(data));

#[cfg(test)]
mod tests {
    use super::*;

    const INFO_KEY_MAILBOX: &[u8] = b"PjV2PqKeyMailbox";

    fn by_name(name: &str) -> &'static Receiver {
        world().receivers.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("{name}"))
    }

    /// The harness derives the key message key and the key mailbox the way BIP 77 does, and
    /// opens and reseals the genuine key message byte for byte.
    #[test]
    fn key_message_layer_matches_the_vectors() {
        let v = vectors();
        let rk = unhex(&v["tweak"]["receiver_secp256k1_pk"]);
        let key = key_message_key(&rk);
        assert_eq!(key.to_vec(), unhex(&v["key_message"]["key_message_key"]));
        let mailbox = hkdf_expand(&hkdf_extract(&[], &rk), INFO_KEY_MAILBOX);
        assert_eq!(mailbox[..8].to_vec(), unhex(&v["key_message"]["key_mailbox_id"]));
        let message = unhex(&v["key_message"]["key_message"]);
        let plaintext = open_key_message(&key, &message).expect("opens");
        assert_eq!(seal_key_message(&key, plaintext), message);
    }

    /// Forging the genuine receiver from its internal key and ML-KEM key gives the vectors'
    /// preimage, tweak and key message, so forged receivers commit the way BIP 77 does.
    #[test]
    fn forging_reproduces_the_genuine_receiver() {
        let v = vectors();
        let internal: [u8; COMPRESSED_KEY_BYTES] =
            unhex(&v["keys"]["receiver_internal_pk"]).try_into().expect("33 bytes");
        let ek = unhex(&v["keys"]["receiver_mlkem_ek"]);
        let preimage = key_message_preimage(&internal, KEM_ML_KEM_768, &ek);
        assert_eq!(preimage, unhex(&v["tweak"]["preimage"]));
        assert_eq!(tweak(&preimage).to_vec(), unhex(&v["tweak"]["t"]));

        let forged = committed_receiver(world(), "genuine".into(), &internal, KEM_ML_KEM_768, &ek)
            .expect("a receiver");
        assert_eq!(forged.key_message, Some(unhex(&v["key_message"]["key_message"])));
        assert_eq!(forged.ready, by_name("genuine").ready);
        assert!(forged.ready.is_some());
    }

    /// The harness's gateway is the vectors' directory.
    #[test]
    fn gateway_matches_the_vectors() {
        let v = vectors();
        let config = classic_key_config(&unhex(&v["inputs"]["directory_classic_ikm"]));
        assert_eq!(
            config.encode().expect("encode"),
            unhex(&v["inputs"]["directory_classic_config"])
        );
    }

    /// With an honest directory every vector receiver ends as the vectors expect, so the
    /// oracles compare against the right outcomes.
    #[test]
    fn honest_directory_gives_the_vectors_outcomes() {
        let honest = |name| fetch(world(), by_name(name), &KeyAnswer::Honest, true);

        assert!(matches!(honest("genuine"), Outcome::Ready(_)));
        assert!(matches!(honest("kem_id_unknown"), Outcome::UnsupportedSuite));
        assert!(by_name("kem_id_unknown").may_downgrade);
        for name in ["ek_len_not_mlkem768", "ek_fails_modulus_check", "key_message_wrong_key"] {
            assert!(matches!(honest(name), Outcome::Failed), "{name}");
            assert!(!by_name(name).may_downgrade, "{name}");
            assert!(by_name(name).ready.is_none(), "{name}");
        }
        assert_eq!(world().receivers.len(), 5);
    }

    fn forged(kem_id: u16, ek: EkSpec) -> ForgedSpec { ForgedSpec { secret: [7; 32], kem_id, ek } }

    /// Receivers the harness forges end as BIP 77 expects with an honest directory: the
    /// checks inside `committed_receiver` pass for each kind of commitment.
    #[test]
    fn forged_receivers_end_as_bip77_expects() {
        let derived = || EkSpec::Derived([3; 32]);
        let cases = [
            (forged(KEM_ML_KEM_768, derived()), Expected::Ready),
            (forged(KEM_ML_KEM_768, EkSpec::Raw(vec![0; EK_BYTES])), Expected::Ready),
            (forged(KEM_ML_KEM_768, EkSpec::Raw(vec![0xff; EK_BYTES])), Expected::Refused),
            (forged(KEM_ML_KEM_768, EkSpec::Raw(vec![0; 10])), Expected::Refused),
            (forged(KEM_ML_KEM_768, EkSpec::Raw(vec![])), Expected::Refused),
            (forged(0x0042, derived()), Expected::UnsupportedSuite),
            (forged(0x0042, EkSpec::Raw(vec![])), Expected::UnsupportedSuite),
        ];
        for (spec, want) in cases {
            let receiver = forge(world(), &spec).expect("a receiver");
            assert_eq!(receiver.may_downgrade, want == Expected::UnsupportedSuite, "{spec:?}");
            assert_eq!(receiver.ready.is_some(), want == Expected::Ready, "{spec:?}");
        }
    }

    fn seeds() -> Vec<(String, Input)> {
        let world = world();
        let mut seeds = Vec::new();
        let input = |receiver: u8, key: KeyAnswer| Input { receiver, forged: None, key };
        for (r, receiver) in world.receivers.iter().enumerate() {
            let r = r as u8;
            let name = &receiver.name;
            seeds.push((format!("{name}-honest"), input(r, KeyAnswer::Honest)));
            seeds.push((
                format!("{name}-resealed"),
                input(r, KeyAnswer::Message(KeyMessage::Resealed(vec![(0, 0)]))),
            ));
            seeds.push((
                format!("{name}-forged"),
                input(
                    r,
                    KeyAnswer::Message(KeyMessage::Forged(receiver.plaintext[..1300].to_vec())),
                ),
            ));
        }
        for i in 0..world.key_message_vectors.len() {
            seeds.push((
                format!("key-message-vector-{i}"),
                input(0, KeyAnswer::Message(KeyMessage::Vector(i as u8))),
            ));
        }
        seeds.extend([
            ("empty-key-mailbox".into(), input(0, KeyAnswer::Status(202, vec![]))),
            ("key-mailbox-503".into(), input(0, KeyAnswer::Status(503, vec![]))),
            ("bad-bhttp".into(), input(0, KeyAnswer::Plaintext(vec![7]))),
            ("flipped".into(), input(0, KeyAnswer::Flipped(vec![(100, 0)]))),
            ("raw".into(), input(0, KeyAnswer::Raw(vec![0; ENCAPSULATED_MESSAGE_BYTES]))),
        ]);
        let specs = [
            ("ml-kem", forged(KEM_ML_KEM_768, EkSpec::Derived([3; 32]))),
            ("future-kem", forged(0x0042, EkSpec::Derived([3; 32]))),
            ("raw-ek", forged(KEM_ML_KEM_768, EkSpec::Raw(vec![0; EK_BYTES]))),
            ("short-ek", forged(KEM_ML_KEM_768, EkSpec::Raw(vec![0; 10]))),
        ];
        for (name, spec) in specs {
            seeds.push((
                format!("forged-{name}"),
                Input { receiver: FORGED, forged: Some(spec.clone()), key: KeyAnswer::Honest },
            ));
            seeds.push((
                format!("forged-{name}-resealed"),
                Input {
                    receiver: FORGED,
                    forged: Some(spec),
                    key: KeyAnswer::Message(KeyMessage::Resealed(vec![(7000, 1)])),
                },
            ));
        }
        seeds
    }

    /// Every seed decodes to its input and passes the checks.
    #[test]
    fn seeds_pass_the_checks() {
        for (name, input) in seeds() {
            let bytes = input.encode();
            let decoded = Input::decode(&bytes).expect(&name);
            assert_eq!(format!("{:?}", decoded.forged), format!("{:?}", input.forged), "{name}");
            assert_eq!(format!("{:?}", decoded.key), format!("{:?}", input.key), "{name}");
            do_test(&bytes);
        }
    }

    /// Writes the seeds into the corpus. Run from fuzz/ with
    /// `cargo test --bin sender-pq-key-fetch write_seeds -- --ignored`.
    #[test]
    #[ignore = "writes files"]
    fn write_seeds() {
        let dir = std::env::var("SEED_DIR").unwrap_or("corpus/sender-pq-key-fetch".into());
        std::fs::create_dir_all(&dir).expect("create corpus dir");
        for (name, input) in seeds() {
            std::fs::write(format!("{dir}/seed-{name}"), input.encode()).expect("write seed");
        }
    }

    /// A flipped response must fail every time. When a flip could leave the freshly sealed
    /// response unchanged, an input like this one ended unlike its fresh fetch about once in
    /// 256 runs.
    #[test]
    fn flipped_responses_replay() {
        let input = Input { receiver: 0, forged: None, key: KeyAnswer::Flipped(vec![(35, 0x28)]) };
        let bytes = input.encode();
        for _ in 0..1024 {
            do_test(&bytes);
        }
    }

    /// Cheap stand-in for a fuzz run under cargo test.
    #[test]
    fn arbitrary_inputs_do_not_trip_the_checks() {
        let mut state: u64 = 0x2545f4914f6cdd1d;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..400 {
            let len = (next() % 9000) as usize;
            let mut data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if data.len() >= 4 {
                // Keep any forged receiver short so the answer gets bytes too.
                data[2] = 0;
                data[3] = (next() % 120) as u8;
            }
            do_test(&data);
        }
    }
}
