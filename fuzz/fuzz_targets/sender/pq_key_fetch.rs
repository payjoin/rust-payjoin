#![cfg_attr(not(test), no_main)]

//! The v2 sender fetching a receiver's post-quantum keys from a hostile directory.
//!
//! Before a post-quantum session exists, the sender asks the directory for its key
//! configuration list (`PqConfigFetch`), then for the receiver's key message
//! (`PqKeyFetch`). The directory answers both, so it controls every byte the sender
//! reads here. What it must not control is the outcome:
//!
//! - `UnsupportedSuite` lets the sender pay the URI as classic BIP 77, so only the
//!   receiver may cause it, by committing to a suite this crate doesn't implement. A
//!   directory that causes it strips the post-quantum layer.
//! - `Ready` must carry exactly the keys the receiver committed to in its URI.
//! - `Retry` means the same fetch may ask again, so asking again with an honest answer must
//!   end as a fetch that got that answer first.
//!
//! The directory may refuse, stall or lie, and every such answer must end in an error or
//! a retry, never in another receiver's keys or a downgrade.
//!
//! The key message is sealed under a key derived from the receiver key, which is public,
//! so a directory can seal any plaintext it likes. The harness does the same: besides
//! raw bytes it reseals edited plaintexts and forged ones, which reach the parser and the
//! tweak check behind the AEAD, where a hostile directory would aim.
//!
//! Receivers come from BIP 77's post-quantum vectors, or the fuzzer makes them up. A vector
//! receiver is a receiver key with the key message the vectors record for it and the outcome
//! they expect. A forged receiver is an internal key that the harness tweaks to commit to a
//! KEM, an encapsulation key and an OHTTP key configuration of the fuzzer's choosing, so its
//! key message passes the tweak check whatever it holds. With an honest directory, the
//! sender must then end as BIP 77 says for what the receiver committed to, which checks the
//! sender against the receiver: a configuration a receiver can commit to must reach `Ready`.
//! The URIs are the vectors' with the receiver key swapped in and a far expiration, so every
//! input replays exactly.
//!
//! Input: `[receiver][config_op][key_op][config_len:2]`, then, when `receiver` has its top
//! bit set, `[forged_len:2][forged receiver]`, then `[config body][key body]`. The parts are
//! read by [`ForgedSpec::decode`], [`ConfigAnswer::decode`] and [`KeyAnswer::decode`].

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use payjoin::bitcoin::bech32::{self, Hrp, NoChecksum};
use payjoin::bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
use payjoin::bitcoin::secp256k1::{All, PublicKey, Scalar, Secp256k1, SecretKey};
use payjoin::directory::{ENCAPSULATED_MESSAGE_BYTES, PQ_ENCAPSULATED_RESPONSE_BYTES};
use payjoin::send::v2::{PqConfigFetch, PqConfigFetchStep, PqKeyFetch, PqKeyFetchStep, PqKeys};
use payjoin::PjParam;

const RELAY: &str = "https://relay.example";
const KEY_MESSAGE_BYTES: usize = 7168;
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
/// The fixed fields of a key message preimage: internal key, KEM ID and two length prefixes.
const PREIMAGE_FIXED_BYTES: usize = COMPRESSED_KEY_BYTES + 2 + 2 + 2;
/// `key_id(1) || kem_id(2) || public_key` at the start of an ML-KEM-768 key configuration.
const CONFIG_KEY_END: usize = 3 + EK_BYTES;
/// Set in the receiver byte for a forged receiver.
const FORGED: u8 = 0x80;

fn do_test(data: &[u8]) {
    let Some(input) = Input::decode(data) else { return };
    run(&input);
}

/// What the sender ended with, after the directory answered both requests.
#[derive(Debug)]
enum Outcome {
    /// The configuration list step failed or asked to retry.
    ConfigStep,
    /// The key message step failed or asked to retry.
    KeyStep,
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
    let outcome = fetch(world, receiver, &input.config, &input.key, true);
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
        Outcome::ConfigStep | Outcome::KeyStep => {}
    }
    Some(outcome)
}

/// Fetch `receiver`'s keys from a directory that answers `config`, then `key`.
///
/// With `check_retry`, a step that asks to retry is asked again on the same fetch, with the
/// receiver's honest answer, and must end as a fetch that got that answer first.
fn fetch(
    world: &World,
    receiver: &Receiver,
    config: &ConfigAnswer,
    key: &KeyAnswer,
    check_retry: bool,
) -> Outcome {
    let PjParam::V2(pj_param) = &receiver.pj_param else { unreachable!("a BIP 77 URI") };
    let config_fetch = PqConfigFetch::new(pj_param).expect("the URI offers the layer");
    let extra = config.extra_configs();
    let owned;
    let gateway = if extra.is_empty() {
        &world.gateway
    } else {
        owned = world.gateway_with(&extra);
        &owned
    };

    let key_fetch = match ask_config(world, receiver, gateway, &config_fetch, config) {
        Ok(next) => next,
        Err(Retryable(true)) if check_retry => {
            let honest = &receiver.reference;
            let retried = match ask_config(world, receiver, gateway, &config_fetch, honest) {
                Ok(next) => ask_key(world, receiver, gateway, &next, key).0,
                Err(_) => Outcome::ConfigStep,
            };
            let fresh = fetch(world, receiver, honest, key, false);
            assert_eq!(
                retried.summary(),
                fresh.summary(),
                "{}: asking again after a configuration retry ended unlike a fresh fetch",
                receiver.name
            );
            return retried;
        }
        Err(_) => return Outcome::ConfigStep,
    };

    let (outcome, Retryable(retry)) = ask_key(world, receiver, gateway, &key_fetch, key);
    if retry && check_retry {
        let (retried, _) = ask_key(world, receiver, gateway, &key_fetch, &KeyAnswer::Honest);
        let fresh = fetch(world, receiver, config, &KeyAnswer::Honest, false);
        assert_eq!(
            retried.summary(),
            fresh.summary(),
            "{}: asking again after a key message retry ended unlike a fresh fetch",
            receiver.name
        );
    }
    outcome
}

/// Whether the step that failed asked to be retried.
struct Retryable(bool);

fn ask_config(
    world: &World,
    receiver: &Receiver,
    gateway: &Gateway,
    config_fetch: &PqConfigFetch,
    config: &ConfigAnswer,
) -> Result<PqKeyFetch, Retryable> {
    let (req, ctx) = config_fetch.create_request(RELAY).expect("request");
    let response = config.answer(world, receiver, gateway, &req.body);
    match config_fetch.process_response(&response, ctx) {
        Ok(PqConfigFetchStep::Ready(next)) => Ok(next),
        Ok(PqConfigFetchStep::Retry(_)) => Err(Retryable(true)),
        Err(_) => Err(Retryable(false)),
    }
}

fn ask_key(
    world: &World,
    receiver: &Receiver,
    gateway: &Gateway,
    key_fetch: &PqKeyFetch,
    key: &KeyAnswer,
) -> (Outcome, Retryable) {
    let (req, ctx) = key_fetch.create_request(RELAY).expect("request");
    let response = key.answer(world, receiver, gateway, &req.body);
    match key_fetch.process_response(&response, ctx) {
        Ok(PqKeyFetchStep::Ready(keys)) => (Outcome::Ready(keys), Retryable(false)),
        Ok(PqKeyFetchStep::UnsupportedSuite) => (Outcome::UnsupportedSuite, Retryable(false)),
        Ok(PqKeyFetchStep::Retry(_)) => (Outcome::KeyStep, Retryable(true)),
        Err(_) => (Outcome::KeyStep, Retryable(false)),
    }
}

struct Input {
    receiver: u8,
    forged: Option<ForgedSpec>,
    config: ConfigAnswer,
    key: KeyAnswer,
}

impl Input {
    fn decode(data: &[u8]) -> Option<Input> {
        let (head, mut rest) = data.split_first_chunk::<5>()?;
        let [receiver, config_op, key_op, hi, lo] = *head;
        let forged = (receiver & FORGED != 0).then(|| {
            let mut cursor = Cursor(rest);
            let body = cursor.prefixed();
            rest = cursor.0;
            ForgedSpec::decode(&body)
        });
        let config_len = (u16::from_be_bytes([hi, lo]) as usize).min(rest.len());
        let (config_body, key_body) = rest.split_at(config_len);
        Some(Input {
            receiver,
            forged,
            config: ConfigAnswer::decode(config_op, config_body),
            key: KeyAnswer::decode(key_op, key_body),
        })
    }

    #[cfg(test)]
    fn encode(&self) -> Vec<u8> {
        let (config_op, config_body) = self.config.encode();
        let (key_op, key_body) = self.key.encode();
        let receiver = match self.forged {
            Some(_) => self.receiver | FORGED,
            None => self.receiver & !FORGED,
        };
        let mut out = vec![receiver, config_op, key_op];
        out.extend_from_slice(&(config_body.len() as u16).to_be_bytes());
        if let Some(spec) = &self.forged {
            let body = spec.encode();
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
        }
        out.extend_from_slice(&config_body);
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

/// A receiver the fuzzer makes up: the secret of its internal key, and the KEM, encapsulation
/// key and OHTTP key configuration it tweaks that key to commit to.
#[derive(Debug, Clone)]
struct ForgedSpec {
    secret: [u8; 32],
    kem_id: u16,
    ek: EkSpec,
    config: ConfigSpec,
}

#[derive(Debug, Clone)]
enum EkSpec {
    /// The ML-KEM-768 encapsulation key derived from this seed.
    Derived([u8; 32]),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone)]
enum ConfigSpec {
    /// The directory's own post-quantum configuration.
    DirectoryPq,
    /// The directory's post-quantum configuration with these `(offset, byte)` edits.
    Edited(Vec<(u16, u8)>),
    /// An ML-KEM-768 configuration with the key derived from `ikm`, which the directory only
    /// serves when it lists it.
    OtherPq {
        key_id: u8,
        ikm: [u8; 32],
    },
    /// A configuration a vector receiver commits to.
    Vector(u8),
    Raw(Vec<u8>),
    /// An ML-KEM-768 configuration with the key derived from `ikm` and these suite bytes
    /// behind this declared length, to reach suite lists the other configurations don't.
    Suites {
        key_id: u8,
        ikm: [u8; 32],
        declared_len: u16,
        suites: Vec<u8>,
    },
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
        let config = match c.u8() % 6 {
            0 => ConfigSpec::DirectoryPq,
            1 => {
                let count = c.u8();
                let mut edits = Vec::new();
                for _ in 0..count {
                    let at = c.u16();
                    edits.push((at, c.u8()));
                }
                ConfigSpec::Edited(edits)
            }
            2 => ConfigSpec::OtherPq { key_id: c.u8(), ikm: c.array() },
            3 => ConfigSpec::Vector(c.u8()),
            4 => ConfigSpec::Raw(c.prefixed()),
            _ => {
                let (key_id, ikm, declared_len) = (c.u8(), c.array(), c.u16());
                ConfigSpec::Suites { key_id, ikm, declared_len, suites: c.prefixed() }
            }
        };
        ForgedSpec { secret, kem_id, ek, config }
    }

    #[cfg(test)]
    fn encode(&self) -> Vec<u8> {
        let mut out = self.secret.to_vec();
        out.extend_from_slice(&self.kem_id.to_be_bytes());
        let prefixed = |out: &mut Vec<u8>, bytes: &[u8]| {
            out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            out.extend_from_slice(bytes);
        };
        match &self.ek {
            EkSpec::Derived(seed) => {
                out.push(0);
                out.extend_from_slice(seed);
            }
            EkSpec::Raw(bytes) => {
                out.push(1);
                prefixed(&mut out, bytes);
            }
        }
        match &self.config {
            ConfigSpec::DirectoryPq => out.push(0),
            ConfigSpec::Edited(edits) => {
                out.extend_from_slice(&[1, edits.len() as u8]);
                for (at, byte) in edits {
                    out.extend_from_slice(&at.to_be_bytes());
                    out.push(*byte);
                }
            }
            ConfigSpec::OtherPq { key_id, ikm } => {
                out.extend_from_slice(&[2, *key_id]);
                out.extend_from_slice(ikm);
            }
            ConfigSpec::Vector(i) => out.extend_from_slice(&[3, *i]),
            ConfigSpec::Raw(bytes) => {
                out.push(4);
                prefixed(&mut out, bytes);
            }
            ConfigSpec::Suites { key_id, ikm, declared_len, suites } => {
                out.extend_from_slice(&[5, *key_id]);
                out.extend_from_slice(ikm);
                out.extend_from_slice(&declared_len.to_be_bytes());
                prefixed(&mut out, suites);
            }
        }
        out
    }
}

/// The directory's answer to the request for its key configuration list.
#[derive(Debug, Clone)]
enum ConfigAnswer {
    /// The list the vectors' directory serves.
    Honest,
    /// A 200 listing these entries.
    Listing(Vec<Entry>),
    /// A 200 carrying one of the vectors' configuration lists.
    Vector(u8),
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
enum Entry {
    DirectoryPq,
    DirectoryClassic,
    /// The configuration the receiver's key message commits to.
    Committed,
    /// An ML-KEM-768 configuration the harness holds the key of.
    OtherPq {
        key_id: u8,
        ikm: [u8; 32],
    },
    Bytes(Vec<u8>),
}

impl ConfigAnswer {
    fn decode(op: u8, body: &[u8]) -> ConfigAnswer {
        match op % 7 {
            0 => ConfigAnswer::Honest,
            1 => ConfigAnswer::Listing(Entry::decode_all(body)),
            2 => ConfigAnswer::Vector(body.first().copied().unwrap_or(0)),
            3 => {
                let (status, body) = status_and_body(body);
                ConfigAnswer::Status(status, body.to_vec())
            }
            4 => ConfigAnswer::Raw(body.to_vec()),
            5 => ConfigAnswer::Plaintext(body.to_vec()),
            _ => ConfigAnswer::Flipped(edits(body)),
        }
    }

    #[cfg(test)]
    fn encode(&self) -> (u8, Vec<u8>) {
        match self {
            ConfigAnswer::Honest => (0, vec![]),
            ConfigAnswer::Listing(entries) => (1, entries.iter().flat_map(Entry::encode).collect()),
            ConfigAnswer::Vector(i) => (2, vec![*i]),
            ConfigAnswer::Status(status, body) => (3, [&status.to_be_bytes()[..], body].concat()),
            ConfigAnswer::Raw(body) => (4, body.clone()),
            ConfigAnswer::Plaintext(bytes) => (5, bytes.clone()),
            ConfigAnswer::Flipped(e) => (6, encode_edits(e)),
        }
    }

    /// The configurations the harness must hold keys for to read the sender's nested request.
    fn extra_configs(&self) -> Vec<(u8, [u8; 32])> {
        match self {
            ConfigAnswer::Listing(entries) => entries
                .iter()
                .filter_map(|e| match e {
                    Entry::OtherPq { key_id, ikm } => Some((*key_id, *ikm)),
                    _ => None,
                })
                .collect(),
            _ => vec![],
        }
    }

    fn answer(&self, world: &World, receiver: &Receiver, gateway: &Gateway, req: &[u8]) -> Vec<u8> {
        let (_, response) = gateway.server.decapsulate(req).expect("the sender's classic request");
        let (status, body) = match self {
            ConfigAnswer::Raw(bytes) => return bytes.clone(),
            ConfigAnswer::Plaintext(bytes) =>
                return seal_plaintext(response, bytes.clone(), ENCAPSULATED_MESSAGE_BYTES),
            ConfigAnswer::Flipped(edits) => {
                let honest =
                    seal_response(response, 200, &world.config_list, ENCAPSULATED_MESSAGE_BYTES);
                return flip(honest, edits);
            }
            ConfigAnswer::Honest => (200, world.config_list.clone()),
            ConfigAnswer::Listing(entries) => {
                let configs: Vec<Vec<u8>> =
                    entries.iter().map(|e| e.bytes(world, receiver)).collect();
                (200, config_list(&configs))
            }
            ConfigAnswer::Vector(i) => (
                200,
                world.config_list_vectors[*i as usize % world.config_list_vectors.len()].clone(),
            ),
            ConfigAnswer::Status(status, body) => (*status, body.clone()),
        };
        seal_response(response, status, &body, ENCAPSULATED_MESSAGE_BYTES)
    }
}

impl Entry {
    fn decode_all(mut body: &[u8]) -> Vec<Entry> {
        let mut entries = Vec::new();
        while let Some((&op, rest)) = body.split_first() {
            body = rest;
            entries.push(match op % 5 {
                0 => Entry::DirectoryPq,
                1 => Entry::DirectoryClassic,
                2 => Entry::Committed,
                3 => {
                    let mut seed = [0u8; 33];
                    let n = body.len().min(33);
                    seed[..n].copy_from_slice(&body[..n]);
                    body = &body[n..];
                    Entry::OtherPq { key_id: seed[0], ikm: seed[1..].try_into().expect("32") }
                }
                _ => {
                    let (len, rest) = match body.split_first_chunk::<2>() {
                        Some((len, rest)) => (u16::from_be_bytes(*len) as usize, rest),
                        None => (0, body),
                    };
                    let len = len.min(rest.len());
                    body = &rest[len..];
                    Entry::Bytes(rest[..len].to_vec())
                }
            });
        }
        entries
    }

    #[cfg(test)]
    fn encode(&self) -> Vec<u8> {
        match self {
            Entry::DirectoryPq => vec![0],
            Entry::DirectoryClassic => vec![1],
            Entry::Committed => vec![2],
            Entry::OtherPq { key_id, ikm } => [&[3, *key_id][..], ikm].concat(),
            Entry::Bytes(bytes) => [&[4][..], &(bytes.len() as u16).to_be_bytes(), bytes].concat(),
        }
    }

    fn bytes(&self, world: &World, receiver: &Receiver) -> Vec<u8> {
        match self {
            Entry::DirectoryPq => world.pq_config.clone(),
            Entry::DirectoryClassic => world.classic_config.clone(),
            Entry::Committed => receiver.committed_config.clone().unwrap_or_default(),
            Entry::OtherPq { key_id, ikm } => pq_key_config(*key_id, ikm).encode().expect("encode"),
            Entry::Bytes(bytes) => bytes.clone(),
        }
    }
}

/// The directory's answer to the nested request for the receiver's key message.
#[derive(Debug, Clone)]
enum KeyAnswer {
    /// What the vectors' directory holds for this receiver: its key message, or nothing.
    Honest,
    /// A 200 carrying this key message.
    Message(KeyMessage),
    /// An inner response with any status and body.
    Status(u16, Vec<u8>),
    /// An outer response with any status, carrying these bytes as its body.
    OuterStatus(u16, Vec<u8>),
    /// These bytes as the whole response.
    Raw(Vec<u8>),
    /// These bytes as the plaintext of the outer response, or of the inner one, sealed and of
    /// the size the sender expects.
    Plaintext { outer: bool, bytes: Vec<u8> },
    /// The honest response with these `(offset, mask)` edits XORed into the ciphertext of the
    /// outer response, or of the inner one.
    Flipped { outer: bool, edits: Vec<(u16, u8)> },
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
        match op % 10 {
            0 => KeyAnswer::Honest,
            1 => KeyAnswer::Message(KeyMessage::Vector(body.first().copied().unwrap_or(0))),
            2 => KeyAnswer::Message(KeyMessage::Resealed(edits(body))),
            3 => KeyAnswer::Message(KeyMessage::Forged(body.to_vec())),
            4 => KeyAnswer::Message(KeyMessage::Raw(body.to_vec())),
            5 => {
                let (status, body) = status_and_body(body);
                KeyAnswer::Status(status, body.to_vec())
            }
            6 => {
                let (status, body) = status_and_body(body);
                KeyAnswer::OuterStatus(status, body.to_vec())
            }
            7 => KeyAnswer::Raw(body.to_vec()),
            op => {
                let (outer, rest) = match body.split_first() {
                    Some((flag, rest)) => (flag & 1 == 1, rest),
                    None => (false, body),
                };
                match op {
                    8 => KeyAnswer::Plaintext { outer, bytes: rest.to_vec() },
                    _ => KeyAnswer::Flipped { outer, edits: edits(rest) },
                }
            }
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
            KeyAnswer::OuterStatus(s, b) => (6, [&s.to_be_bytes()[..], b].concat()),
            KeyAnswer::Raw(b) => (7, b.clone()),
            KeyAnswer::Plaintext { outer, bytes } => (8, [&[*outer as u8][..], bytes].concat()),
            KeyAnswer::Flipped { outer, edits } =>
                (9, [&[*outer as u8][..], &encode_edits(edits)].concat()),
        }
    }

    fn answer(&self, world: &World, receiver: &Receiver, gateway: &Gateway, req: &[u8]) -> Vec<u8> {
        let (inner_status, inner_body) = match self {
            KeyAnswer::Raw(bytes) => return bytes.clone(),
            KeyAnswer::Honest => match &receiver.key_message {
                Some(message) => (200, message.clone()),
                None => (202, vec![]),
            },
            KeyAnswer::Message(message) => (200, message.bytes(world, receiver)),
            KeyAnswer::Status(status, body) => (*status, body.clone()),
            KeyAnswer::OuterStatus(..) | KeyAnswer::Plaintext { outer: true, .. } => (0, vec![]),
            KeyAnswer::Plaintext { outer: false, .. } | KeyAnswer::Flipped { .. } =>
                match &receiver.key_message {
                    Some(message) => (200, message.clone()),
                    None => (202, vec![]),
                },
        };
        let (outer_req, outer_response) =
            gateway.server.decapsulate(req).expect("the sender's outer request");
        match self {
            KeyAnswer::OuterStatus(status, body) =>
                return seal_response(outer_response, *status, body, PQ_ENCAPSULATED_RESPONSE_BYTES),
            KeyAnswer::Plaintext { outer: true, bytes } =>
                return seal_plaintext(
                    outer_response,
                    bytes.clone(),
                    PQ_ENCAPSULATED_RESPONSE_BYTES,
                ),
            _ => {}
        }
        let outer_req = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(&outer_req))
            .expect("the outer request is bhttp");
        // The sender nests its request in the first configuration listed. Without the key of
        // that configuration the directory can't answer inside it, only around it.
        let inner = match gateway.server.decapsulate(outer_req.content()) {
            Ok((_, inner_response)) => match self {
                KeyAnswer::Plaintext { outer: false, bytes } =>
                    seal_plaintext(inner_response, bytes.clone(), ENCAPSULATED_MESSAGE_BYTES),
                _ => seal_response(
                    inner_response,
                    inner_status,
                    &inner_body,
                    ENCAPSULATED_MESSAGE_BYTES,
                ),
            },
            Err(_) => vec![0; ENCAPSULATED_MESSAGE_BYTES],
        };
        let inner = match self {
            KeyAnswer::Flipped { outer: false, edits } => flip(inner, edits),
            _ => inner,
        };
        let response = seal_response(outer_response, 200, &inner, PQ_ENCAPSULATED_RESPONSE_BYTES);
        match self {
            KeyAnswer::Flipped { outer: true, edits } => flip(response, edits),
            _ => response,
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

fn status_and_body(body: &[u8]) -> (u16, &[u8]) {
    match body.split_first_chunk::<2>() {
        Some((status, rest)) => (u16::from_be_bytes(*status), rest),
        None => (200, body),
    }
}

/// An RFC 9458 key configuration list: each configuration prefixed with its u16 length.
fn config_list(configs: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for config in configs {
        list.extend_from_slice(&(config.len() as u16).to_be_bytes());
        list.extend_from_slice(config);
    }
    list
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
    /// The OHTTP key configuration the key message commits to, if it parses.
    committed_config: Option<Vec<u8>>,
    /// The receiver committed to a suite this crate doesn't implement.
    may_downgrade: bool,
    /// What an honest directory lists: its own post-quantum configuration, and the committed
    /// one when a receiver could have committed to it.
    reference: ConfigAnswer,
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
        committed_config: Option<Vec<u8>>,
        may_downgrade: bool,
    ) -> Receiver {
        let listed = committed_config.as_deref().is_some_and(receiver_accepts);
        let reference = ConfigAnswer::Listing(match listed {
            true => vec![Entry::DirectoryPq, Entry::Committed],
            false => vec![Entry::DirectoryPq],
        });
        Receiver {
            name,
            pj_param: PjParam::parse(endpoint_for(&world.endpoint, rk).as_str()).expect("a URI"),
            key: key_message_key(rk),
            key_message,
            plaintext,
            committed_config,
            may_downgrade,
            reference,
            ready: None,
        }
    }
}

struct Gateway {
    server: ohttp::Server,
}

struct World {
    receivers: Vec<Receiver>,
    gateway: Gateway,
    classic_ikm: Vec<u8>,
    pq_ikm: Vec<u8>,
    pq_key_id: u8,
    classic_config: Vec<u8>,
    pq_config: Vec<u8>,
    config_list: Vec<u8>,
    config_list_vectors: Vec<Vec<u8>>,
    key_message_vectors: Vec<Vec<u8>>,
    /// The configurations the vector receivers commit to.
    vector_configs: Vec<Vec<u8>>,
    /// The vectors' URI, which receivers take with their own receiver key.
    endpoint: String,
}

impl World {
    /// The vectors' gateway, also holding the keys of `extra` ML-KEM-768 configurations.
    fn gateway_with(&self, extra: &[(u8, [u8; 32])]) -> Gateway {
        let mut configs = vec![
            classic_key_config(&self.classic_ikm),
            pq_key_config(self.pq_key_id, &self.pq_ikm),
        ];
        // A gateway holds one key per key identifier, so a listed configuration that reuses
        // an identifier is one the harness can't decapsulate to, like any unknown key.
        let mut used = vec![CLASSIC_KEY_ID, self.pq_key_id];
        for (key_id, ikm) in extra {
            if !used.contains(key_id) {
                used.push(*key_id);
                configs.push(pq_key_config(*key_id, ikm));
            }
        }
        Gateway { server: ohttp::Server::new_with_configs(configs).expect("server") }
    }
}

fn suite() -> Vec<ohttp::SymmetricSuite> {
    vec![ohttp::SymmetricSuite::new(
        ohttp::hpke::Kdf::HkdfSha256,
        ohttp::hpke::Aead::ChaCha20Poly1305,
    )]
}

fn classic_key_config(ikm: &[u8]) -> ohttp::KeyConfig {
    ohttp::KeyConfig::derive(CLASSIC_KEY_ID, ohttp::hpke::Kem::K256Sha256, suite(), ikm)
        .expect("classic config")
}

fn pq_key_config(key_id: u8, ikm: &[u8]) -> ohttp::KeyConfig {
    ohttp::KeyConfig::derive(key_id, ohttp::hpke::Kem::MlKem768, suite(), ikm).expect("pq config")
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let v = vectors();
        let classic_ikm = unhex(&v["inputs"]["directory_classic_ikm"]);
        let pq_ikm = unhex(&v["inputs"]["directory_pq_ikm"]);
        let pq_key_id = v["inputs"]["directory_pq_key_id"].as_u64().expect("key id") as u8;
        let gateway = Gateway {
            server: ohttp::Server::new_with_configs(vec![
                classic_key_config(&classic_ikm),
                pq_key_config(pq_key_id, &pq_ikm),
            ])
            .expect("server"),
        };
        let negative = v["negative"].as_array().expect("negative cases");
        let of_kind = |kind: &'static str| negative.iter().filter(move |c| c["kind"] == kind);

        let genuine_rk = unhex(&v["tweak"]["receiver_secp256k1_pk"]);
        let genuine_message = unhex(&v["key_message"]["key_message"]);
        let genuine_plaintext =
            open_key_message(&key_message_key(&genuine_rk), &genuine_message).expect("opens");
        let mut receivers =
            vec![("genuine".to_string(), genuine_rk, Some(genuine_message.clone()), false)];
        let mut key_message_vectors = vec![genuine_message];
        for case in of_kind("key_message") {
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

        let mut world = World {
            receivers: vec![],
            gateway,
            classic_config: classic_key_config(&classic_ikm).encode().expect("encode"),
            pq_config: pq_key_config(pq_key_id, &pq_ikm).encode().expect("encode"),
            classic_ikm,
            pq_ikm,
            pq_key_id,
            config_list: unhex(&v["keys"]["directory_config_list"]),
            config_list_vectors: of_kind("config_list").map(|c| unhex(&c["config_list"])).collect(),
            key_message_vectors,
            vector_configs: vec![],
            endpoint: v["tweak"]["pj_endpoint"].as_str().expect("endpoint").to_string(),
        };
        for (name, rk, key_message, may_downgrade) in receivers {
            let plaintext = key_message
                .as_ref()
                .and_then(|m| open_key_message(&key_message_key(&rk), m))
                .unwrap_or_else(|| genuine_plaintext.clone());
            let committed_config = key_message.as_ref().and_then(|_| committed_config(&plaintext));
            let mut receiver = Receiver::new(
                &world,
                name,
                &rk,
                key_message,
                plaintext,
                committed_config,
                may_downgrade,
            );
            let reference = receiver.reference.clone();
            if let Outcome::Ready(keys) =
                fetch(&world, &receiver, &reference, &KeyAnswer::Honest, false)
            {
                receiver.ready = Some(format!("{keys:?}"));
            }
            world.vector_configs.extend(receiver.committed_config.clone());
            world.receivers.push(receiver);
        }
        world
    })
}

/// What BIP 77 has the sender end with when an honest directory delivers a key message whose
/// tweak matches: an E2EE KEM or an OHTTP KEM the sender doesn't implement is the receiver's
/// choice and pays as classic, a malformed encapsulation key or configuration is refused,
/// and a configuration a receiver can commit to, which the honest directory lists, is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Ready,
    UnsupportedSuite,
    Refused,
}

fn expected(kem_id: u16, ek: &[u8], config: &[u8]) -> Expected {
    if kem_id != KEM_ML_KEM_768 {
        return Expected::UnsupportedSuite;
    }
    if !ek_is_valid(ek) {
        return Expected::Refused;
    }
    match config.get(1..3) {
        None => Expected::Refused,
        Some(kem) if kem != KEM_ML_KEM_768.to_be_bytes() => Expected::UnsupportedSuite,
        Some(_) if receiver_accepts(config) => Expected::Ready,
        Some(_) => Expected::Refused,
    }
}

/// Whether a receiver can commit to `config`: one RFC 9458 key configuration for
/// ML-KEM-768 that offers HKDF-SHA256 with ChaCha20Poly1305 and fits a key message beside an
/// encapsulation key.
fn receiver_accepts(config: &[u8]) -> bool {
    const MAX_CONFIG_BYTES: usize = KEY_MESSAGE_PLAINTEXT_BYTES - PREIMAGE_FIXED_BYTES - EK_BYTES;
    config.len() <= MAX_CONFIG_BYTES
        && config.get(1..3) == Some(&KEM_ML_KEM_768.to_be_bytes()[..])
        && ohttp::KeyConfig::decode(config).is_ok_and(|c| c.select(suite()[0]).is_ok())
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
    let mut config = match &spec.config {
        ConfigSpec::DirectoryPq => world.pq_config.clone(),
        ConfigSpec::Edited(edits) => {
            let mut config = world.pq_config.clone();
            for &(at, byte) in edits {
                let at = at as usize % config.len();
                config[at] = byte;
            }
            config
        }
        ConfigSpec::OtherPq { key_id, ikm } =>
            pq_key_config(*key_id, ikm).encode().expect("encode"),
        ConfigSpec::Vector(i) =>
            world.vector_configs[*i as usize % world.vector_configs.len()].clone(),
        ConfigSpec::Raw(bytes) => bytes.clone(),
        ConfigSpec::Suites { key_id, ikm, declared_len, suites } => {
            // The directory's own configuration minus its suites is key ID, KEM and key.
            let mut config = pq_key_config(*key_id, ikm).encode().expect("encode");
            config.truncate(CONFIG_KEY_END);
            config.extend_from_slice(&declared_len.to_be_bytes());
            config.extend_from_slice(suites);
            config
        }
    };
    // A key message holds at most its plaintext, so cut what doesn't fit.
    let ek = &ek[..ek.len().min(KEY_MESSAGE_PLAINTEXT_BYTES - PREIMAGE_FIXED_BYTES)];
    config.truncate(KEY_MESSAGE_PLAINTEXT_BYTES - PREIMAGE_FIXED_BYTES - ek.len());
    committed_receiver(world, "forged".into(), &internal, spec.kem_id, ek, &config)
}

/// The receiver whose internal key `internal` commits to `kem_id`, `ek` and `config`, with
/// the key message it seals. An honest directory must bring the sender to what BIP 77
/// expects of those keys, which also checks the sender against the receiver.
fn committed_receiver(
    world: &World,
    name: String,
    internal: &[u8; COMPRESSED_KEY_BYTES],
    kem_id: u16,
    ek: &[u8],
    config: &[u8],
) -> Option<Receiver> {
    let preimage = key_message_preimage(internal, kem_id, ek, config);
    let tweak = Scalar::from_be_bytes(tweak(&preimage)).ok()?;
    let rk = PublicKey::from_slice(internal).ok()?.add_exp_tweak(secp(), &tweak).ok()?.serialize();
    let mut plaintext = preimage;
    plaintext.resize(KEY_MESSAGE_PLAINTEXT_BYTES, 0);
    let key_message = seal_key_message(&key_message_key(&rk), plaintext.clone());
    let expected = expected(kem_id, ek, config);
    let mut receiver = Receiver::new(
        world,
        name,
        &rk,
        Some(key_message),
        plaintext,
        Some(config.to_vec()),
        expected == Expected::UnsupportedSuite,
    );
    let reference = receiver.reference.clone();
    let outcome = fetch(world, &receiver, &reference, &KeyAnswer::Honest, false);
    match (expected, &outcome) {
        (Expected::Ready, Outcome::Ready(keys)) => receiver.ready = Some(format!("{keys:?}")),
        (Expected::UnsupportedSuite, Outcome::UnsupportedSuite)
        | (Expected::Refused, Outcome::KeyStep) => {}
        _ => panic!(
            "receiver and sender disagree on KEM {kem_id:#06x}, a {}-byte encapsulation key \
             and a {}-byte configuration whose header is {} and whose suites are {}: BIP 77 \
             expects {expected:?}, the sender ended with {}",
            ek.len(),
            config.len(),
            hex(&config[..config.len().min(3)]),
            hex(config.get(CONFIG_KEY_END..).unwrap_or_default()),
            outcome.summary()
        ),
    }
    Some(receiver)
}

/// `internal_key || kem_id || u16be(len(ek)) || ek || u16be(len(config)) || config`.
fn key_message_preimage(internal: &[u8], kem_id: u16, ek: &[u8], config: &[u8]) -> Vec<u8> {
    let mut preimage = internal.to_vec();
    preimage.extend_from_slice(&kem_id.to_be_bytes());
    preimage.extend_from_slice(&(ek.len() as u16).to_be_bytes());
    preimage.extend_from_slice(ek);
    preimage.extend_from_slice(&(config.len() as u16).to_be_bytes());
    preimage.extend_from_slice(config);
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

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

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

/// `internal_key || kem_id || u16be(len(ek)) || ek || u16be(len(config)) || config`.
fn committed_config(plaintext: &[u8]) -> Option<Vec<u8>> {
    let rest = plaintext.get(33 + 2..)?;
    let (ek_len, rest) = rest.split_first_chunk::<2>()?;
    let rest = rest.get(u16::from_be_bytes(*ek_len) as usize..)?;
    let (config_len, rest) = rest.split_first_chunk::<2>()?;
    rest.get(..u16::from_be_bytes(*config_len) as usize).map(<[u8]>::to_vec)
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
        let mailbox = hkdf_expand(&hkdf_extract(&[], &rk), b"PjV2PqKeyMailbox");
        assert_eq!(mailbox[..8].to_vec(), unhex(&v["key_message"]["key_mailbox_id"]));
        let message = unhex(&v["key_message"]["key_message"]);
        let plaintext = open_key_message(&key, &message).expect("opens");
        assert_eq!(seal_key_message(&key, plaintext.clone()), message);
        assert_eq!(committed_config(&plaintext), Some(unhex(&v["keys"]["directory_pq_config"])));
    }

    /// Forging the genuine receiver from its internal key and commitments gives the vectors'
    /// tweak, receiver key and key message, so forged receivers commit the way BIP 77 does.
    #[test]
    fn forging_reproduces_the_genuine_receiver() {
        let v = vectors();
        let rk = unhex(&v["tweak"]["receiver_secp256k1_pk"]);
        let message = unhex(&v["key_message"]["key_message"]);
        let plaintext = open_key_message(&key_message_key(&rk), &message).expect("opens");
        let internal: [u8; COMPRESSED_KEY_BYTES] =
            plaintext[..COMPRESSED_KEY_BYTES].try_into().expect("33 bytes");
        let kem_id = u16::from_be_bytes([plaintext[33], plaintext[34]]);
        let ek_len = u16::from_be_bytes([plaintext[35], plaintext[36]]) as usize;
        let ek = &plaintext[37..37 + ek_len];
        let config = committed_config(&plaintext).expect("a configuration");
        let preimage = key_message_preimage(&internal, kem_id, ek, &config);
        assert_eq!(preimage, unhex(&v["tweak"]["preimage"]));
        assert_eq!(tweak(&preimage).to_vec(), unhex(&v["tweak"]["t"]));

        let forged = committed_receiver(world(), "genuine".into(), &internal, kem_id, ek, &config)
            .expect("a receiver");
        assert_eq!(forged.key_message, Some(message));
        assert_eq!(forged.ready, by_name("genuine").ready);
        assert!(forged.ready.is_some());
    }

    /// The harness's gateway is the vectors' directory.
    #[test]
    fn gateway_matches_the_vectors() {
        let v = vectors();
        let world = world();
        assert_eq!(world.classic_config, unhex(&v["inputs"]["directory_classic_config"]));
        assert_eq!(world.pq_config, unhex(&v["keys"]["directory_pq_config"]));
    }

    /// With an honest directory every vector receiver ends as the vectors expect, so the
    /// oracles compare against the right outcomes.
    #[test]
    fn honest_directory_gives_the_vectors_outcomes() {
        let world = world();
        let honest =
            |r: &Receiver| fetch(world, r, &ConfigAnswer::Honest, &KeyAnswer::Honest, true);

        assert!(matches!(honest(by_name("genuine")), Outcome::Ready(_)));
        assert!(by_name("genuine").ready.is_some());
        for name in ["kem_id_unknown", "config_kem_unsupported", "config_header_only_other_kem"] {
            assert!(matches!(honest(by_name(name)), Outcome::UnsupportedSuite), "{name}");
            assert!(by_name(name).may_downgrade, "{name}");
        }
        for name in [
            "ek_len_not_mlkem768",
            "config_empty",
            "config_without_chacha20poly1305",
            "config_truncated",
            "config_suites_len_not_multiple_of_4",
            "config_max_len_bad_suites",
            "ek_fails_modulus_check",
            "config_not_listed",
        ] {
            assert!(matches!(honest(by_name(name)), Outcome::KeyStep), "{name}");
            assert!(!by_name(name).may_downgrade, "{name}");
        }
        // The directory chooses what it lists, so listing the committed configuration makes
        // this receiver's keys usable: they are still the ones it committed to.
        assert!(by_name("config_not_listed").ready.is_some());
        // A receiver key whose only recorded key message was sealed for another receiver.
        assert!(matches!(honest(by_name("key_message_wrong_key")), Outcome::KeyStep));
        assert!(by_name("key_message_wrong_key").ready.is_none());
        assert_eq!(world.receivers.len(), 13);
    }

    fn forged(kem_id: u16, ek: EkSpec, config: ConfigSpec) -> ForgedSpec {
        ForgedSpec { secret: [7; 32], kem_id, ek, config }
    }

    /// Receivers the harness forges end as BIP 77 expects with an honest directory, the
    /// checks inside `committed_receiver` pass for each kind of commitment, and the vector
    /// receivers' configurations behave the same when a forged receiver commits to them.
    #[test]
    fn forged_receivers_end_as_bip77_expects() {
        let world = world();
        let derived = || EkSpec::Derived([3; 32]);
        // The last byte of the directory's configuration is its AEAD ID.
        let last = world.pq_config.len() as u16 - 1;
        let cases = [
            (forged(KEM_ML_KEM_768, derived(), ConfigSpec::DirectoryPq), Expected::Ready),
            (
                forged(KEM_ML_KEM_768, derived(), ConfigSpec::OtherPq { key_id: 9, ikm: [9; 32] }),
                Expected::Ready,
            ),
            (forged(0x0042, derived(), ConfigSpec::DirectoryPq), Expected::UnsupportedSuite),
            (
                forged(0x0042, EkSpec::Raw(vec![]), ConfigSpec::Raw(vec![])),
                Expected::UnsupportedSuite,
            ),
            (
                forged(KEM_ML_KEM_768, derived(), ConfigSpec::Edited(vec![(2, 0x16)])),
                Expected::UnsupportedSuite,
            ),
            (
                forged(KEM_ML_KEM_768, EkSpec::Raw(vec![0; 10]), ConfigSpec::DirectoryPq),
                Expected::Refused,
            ),
            (forged(KEM_ML_KEM_768, derived(), ConfigSpec::Raw(vec![0; 2])), Expected::Refused),
            (
                forged(KEM_ML_KEM_768, derived(), ConfigSpec::Edited(vec![(last, 0xff)])),
                Expected::Refused,
            ),
        ];
        for (spec, want) in cases {
            let receiver = forge(world, &spec).expect("a receiver");
            assert_eq!(receiver.may_downgrade, want == Expected::UnsupportedSuite, "{spec:?}");
            assert_eq!(receiver.ready.is_some(), want == Expected::Ready, "{spec:?}");
        }
        for (suites, want) in suite_lists() {
            let spec = forged(KEM_ML_KEM_768, derived(), suites);
            let receiver = forge(world, &spec).expect("a receiver");
            assert_eq!(receiver.ready.is_some(), want == Expected::Ready, "{spec:?}");
        }
        for i in 0..world.vector_configs.len() {
            forge(world, &forged(KEM_ML_KEM_768, derived(), ConfigSpec::Vector(i as u8)))
                .expect("a receiver");
        }
    }

    /// Suite lists a receiver might commit to, with what BIP 77 expects of each.
    fn suite_lists() -> Vec<(ConfigSpec, Expected)> {
        const CHACHA: [u8; 4] = [0, 1, 0, 3];
        const AES: [u8; 4] = [0, 1, 0, 1];
        let list = |suites: &[[u8; 4]], want| {
            let suites = suites.concat();
            let declared_len = suites.len() as u16;
            (ConfigSpec::Suites { key_id: 9, ikm: [9; 32], declared_len, suites }, want)
        };
        let mut lists = vec![
            list(&[CHACHA], Expected::Ready),
            list(&[AES, CHACHA], Expected::Ready),
            list(&[CHACHA, AES], Expected::Ready),
            list(&[AES], Expected::Refused),
            list(&[], Expected::Refused),
        ];
        let (mut lying, _) = list(&[CHACHA], Expected::Refused);
        if let ConfigSpec::Suites { declared_len, .. } = &mut lying {
            *declared_len = 8;
        }
        lists.push((lying, Expected::Refused));
        lists
    }

    fn seeds() -> Vec<(String, Input)> {
        let world = world();
        let mut seeds = Vec::new();
        let input = |receiver: u8, config: ConfigAnswer, key: KeyAnswer| Input {
            receiver,
            forged: None,
            config,
            key,
        };
        for (r, receiver) in world.receivers.iter().enumerate() {
            let r = r as u8;
            let name = &receiver.name;
            let listed = receiver.reference.clone();
            seeds.push((
                format!("{name}-honest"),
                input(r, ConfigAnswer::Honest, KeyAnswer::Honest),
            ));
            seeds.push((format!("{name}-listed"), input(r, listed.clone(), KeyAnswer::Honest)));
            seeds.push((
                format!("{name}-resealed"),
                input(r, listed.clone(), KeyAnswer::Message(KeyMessage::Resealed(vec![(0, 0)]))),
            ));
            seeds.push((
                format!("{name}-forged"),
                input(
                    r,
                    listed.clone(),
                    KeyAnswer::Message(KeyMessage::Forged(receiver.plaintext[..2400].to_vec())),
                ),
            ));
        }
        for i in 0..world.key_message_vectors.len() {
            seeds.push((
                format!("key-message-vector-{i}"),
                input(0, ConfigAnswer::Honest, KeyAnswer::Message(KeyMessage::Vector(i as u8))),
            ));
        }
        for i in 0..world.config_list_vectors.len() {
            seeds.push((
                format!("config-list-vector-{i}"),
                input(0, ConfigAnswer::Vector(i as u8), KeyAnswer::Honest),
            ));
        }
        let listed = ConfigAnswer::Listing(vec![Entry::DirectoryPq]);
        seeds.extend([
            ("empty-key-mailbox".into(), input(0, listed.clone(), KeyAnswer::Status(202, vec![]))),
            ("outer-refused".into(), input(0, listed.clone(), KeyAnswer::OuterStatus(400, vec![]))),
            (
                "config-list-404".into(),
                input(0, ConfigAnswer::Status(404, vec![]), KeyAnswer::Honest),
            ),
            (
                "config-list-503".into(),
                input(0, ConfigAnswer::Status(503, vec![]), KeyAnswer::Honest),
            ),
            ("key-mailbox-503".into(), input(0, listed.clone(), KeyAnswer::Status(503, vec![]))),
            (
                "config-list-bad-bhttp".into(),
                input(0, ConfigAnswer::Plaintext(vec![7]), KeyAnswer::Honest),
            ),
            (
                "config-list-flipped".into(),
                input(0, ConfigAnswer::Flipped(vec![(100, 0)]), KeyAnswer::Honest),
            ),
            (
                "outer-bad-bhttp".into(),
                input(0, listed.clone(), KeyAnswer::Plaintext { outer: true, bytes: vec![7] }),
            ),
            (
                "inner-bad-bhttp".into(),
                input(0, listed.clone(), KeyAnswer::Plaintext { outer: false, bytes: vec![7] }),
            ),
            (
                "outer-flipped".into(),
                input(0, listed.clone(), KeyAnswer::Flipped { outer: true, edits: vec![(100, 0)] }),
            ),
            (
                "inner-flipped".into(),
                input(
                    0,
                    listed.clone(),
                    KeyAnswer::Flipped { outer: false, edits: vec![(100, 0)] },
                ),
            ),
            (
                "other-pq-first".into(),
                input(
                    0,
                    ConfigAnswer::Listing(vec![
                        Entry::OtherPq { key_id: 9, ikm: [9; 32] },
                        Entry::DirectoryPq,
                    ]),
                    KeyAnswer::Honest,
                ),
            ),
        ]);
        let derived = || EkSpec::Derived([3; 32]);
        let mut specs = vec![
            ("ml-kem".to_string(), forged(KEM_ML_KEM_768, derived(), ConfigSpec::DirectoryPq)),
            (
                "other-pq".into(),
                forged(KEM_ML_KEM_768, derived(), ConfigSpec::OtherPq { key_id: 9, ikm: [9; 32] }),
            ),
            ("future-kem".into(), forged(0x0042, derived(), ConfigSpec::DirectoryPq)),
            (
                "classic-ohttp".into(),
                forged(KEM_ML_KEM_768, derived(), ConfigSpec::Edited(vec![(2, 0x16)])),
            ),
            (
                "raw-ek".into(),
                forged(KEM_ML_KEM_768, EkSpec::Raw(vec![0; 1184]), ConfigSpec::DirectoryPq),
            ),
        ];
        for (i, (suites, _)) in suite_lists().into_iter().enumerate() {
            specs.push((format!("suites-{i}"), forged(KEM_ML_KEM_768, derived(), suites)));
        }
        for i in 0..world.vector_configs.len() {
            specs.push((
                format!("vector-config-{i}"),
                forged(KEM_ML_KEM_768, derived(), ConfigSpec::Vector(i as u8)),
            ));
        }
        for (name, spec) in specs {
            let reference = forge(world, &spec).expect("a receiver").reference;
            seeds.push((
                format!("forged-{name}"),
                Input {
                    receiver: FORGED,
                    forged: Some(spec.clone()),
                    config: reference.clone(),
                    key: KeyAnswer::Honest,
                },
            ));
            seeds.push((
                format!("forged-{name}-resealed"),
                Input {
                    receiver: FORGED,
                    forged: Some(spec),
                    config: reference,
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
            assert_eq!(format!("{:?}", decoded.config), format!("{:?}", input.config), "{name}");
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
    /// response unchanged, this input ended unlike its fresh fetch about once in 256 runs.
    #[test]
    fn flipped_responses_replay() {
        let input = [0x60, 0xb5, 0x57, 0x00, 0xf7, 0x00, 0x23, 0x28, 0x03, 0xef];
        for _ in 0..1024 {
            do_test(&input);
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
            if data.len() >= 7 {
                // Keep the configuration body and any forged receiver short so the key step
                // is reached.
                data[3] = 0;
                data[4] = (next() % 40) as u8;
                data[5] = 0;
                data[6] = (next() % 120) as u8;
            }
            do_test(&data);
        }
    }
}
