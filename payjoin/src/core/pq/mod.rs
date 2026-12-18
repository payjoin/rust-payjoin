//! BIP 77's post-quantum layer.
//!
//! Message A keeps its secp256k1 HPKE encryption as the outer layer. Inside it, an HPKE
//! Base-mode encryption to the receiver's ML-KEM-768 key (draft-ietf-hpke-pq, KEM 0x0041,
//! HKDF-SHA256, ChaCha20Poly1305) carries the reply key and the Original PSBT. Every reply is a
//! single secp256k1 HPKE AuthPSK encryption whose PSK is exported from that inner context. A
//! payload stays confidential while either secp256k1 or ML-KEM-768 holds.
//!
//! The receiver's 1184-byte encapsulation key is too large for a URI. Instead the receiver key
//! `RK` in the URI is tweaked, as BIP 341 tweaks a taproot output key, to commit to it:
//! `RK = P + t·G` with `t = TaggedHash("PjV2PqTweak", P || kem_id || u16be(len(ek)) || ek ||
//! u16be(len(config)) || config)`, where `P` is the receiver's internal key and `config` the
//! directory's ML-KEM-768 OHTTP key configuration. The receiver stores `P` and the keys at the
//! directory in a key message, encrypted under a key derived from `RK`, in a mailbox whose ID is
//! derived from `RK`. A sender recomputes the tweak and checks it against `RK`. Because the
//! tweak covers the KEM ID, a later suite needs no new URI parameter, and a sender that finds a
//! suite it doesn't implement behind a matching tweak knows the receiver chose it and proceeds
//! with classic BIP 77.

use std::fmt;

use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::MlKem768;
use hpke::rand_core::{CryptoRng, RngCore};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, PskBundle, Serializable};
use serde::{Deserialize, Serialize};

use crate::hpke::{
    open_auth_psk, open_base, pad_plaintext, seal_auth_psk, seal_base, HpkeError, HpkeKeyPair,
    HpkePublicKey, HpkeSecretKey, PADDED_MESSAGE_BYTES, PADDED_PLAINTEXT_A_LENGTH,
    PADDED_PLAINTEXT_B_LENGTH, POLY1305_TAG_SIZE,
};
use crate::ohttp::PqOhttpKeys;

/// ML-KEM-768 encapsulation key size (FIPS 203).
pub(crate) const EK_BYTES: usize = 1184;
/// ML-KEM-768 ciphertext size, which is the HPKE `enc` (FIPS 203).
pub(crate) const MLKEM_CT_BYTES: usize = 1088;
/// ML-KEM-768 private key size, the seed `d || z` (draft-ietf-hpke-pq).
pub(crate) const MLKEM_SEED_BYTES: usize = 64;
const SECRET_BYTES: usize = 32;
const COMPRESSED_KEY_BYTES: usize = 33;
const LEN_PREFIX_BYTES: usize = 2;
const KEM_ID_BYTES: usize = 2;

/// Room for the Original PSBT and the query string in a post-quantum Message A: the classic
/// body minus the ML-KEM ciphertext and the inner AEAD tag. The reply key, which a classic
/// Message A carries in its outer layer, moves into the inner one at no cost.
pub(crate) const PQ_PLAINTEXT_A_LENGTH: usize =
    PADDED_PLAINTEXT_A_LENGTH - MLKEM_CT_BYTES - POLY1305_TAG_SIZE;
const KEY_MESSAGE_PLAINTEXT_BYTES: usize = PADDED_MESSAGE_BYTES - POLY1305_TAG_SIZE;

pub(crate) const INFO_A_PQ: &[u8] = b"PjV2PqMsgA";
pub(crate) const INFO_B_PQ: &[u8] = b"PjV2PqMsgB";
const INFO_INNER_A: &[u8] = b"PjV2PqInnerA";
/// The exporter context of the reply PSK, which is also its `psk_id`.
const EXPORT_INNER_B: &[u8] = b"PjV2PqInnerB";
const INFO_KEY_MAILBOX: &[u8] = b"PjV2PqKeyMailbox";
const INFO_KEY_MESSAGE: &[u8] = b"PjV2PqKeyMessage";
const TWEAK_TAG: &[u8] = b"PjV2PqTweak";

/// KEM ID of ML-KEM-768 (draft-ietf-hpke-pq).
pub(crate) const KEM_ML_KEM_768: u16 = 0x0041;
/// The (KDF, AEAD) pair BIP 77 uses at every layer: HKDF-SHA256 with ChaCha20Poly1305.
const SUITE: ohttp::SymmetricSuite =
    ohttp::SymmetricSuite::new(ohttp::hpke::Kdf::HkdfSha256, ohttp::hpke::Aead::ChaCha20Poly1305);
/// [`SUITE`] as RFC 9458 encodes it in a key configuration.
#[cfg(test)]
const SUITE_HKDF_SHA256_CHACHA20POLY1305: [u8; 4] = [0x00, 0x01, 0x00, 0x03];

type MlKemPublicKey = <MlKem768 as Kem>::PublicKey;
type MlKemPrivateKey = <MlKem768 as Kem>::PrivateKey;
type MlKemEncappedKey = <MlKem768 as Kem>::EncappedKey;

/// The key message preimage `P || kem_id || u16be(len(ek)) || ek || u16be(len(config)) ||
/// config`. Its tagged hash is the tweak, and zero-padded it is the key message plaintext.
/// Every variable-length field is length-prefixed, so distinct keys never share a preimage.
fn key_message_preimage(
    internal_key: &HpkePublicKey,
    kem_id: u16,
    ek: &[u8],
    config: &[u8],
) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(KEY_MESSAGE_PLAINTEXT_BYTES);
    preimage.extend_from_slice(&internal_key.to_compressed_bytes());
    preimage.extend_from_slice(&kem_id.to_be_bytes());
    preimage.extend_from_slice(&(ek.len() as u16).to_be_bytes());
    preimage.extend_from_slice(ek);
    preimage.extend_from_slice(&(config.len() as u16).to_be_bytes());
    preimage.extend_from_slice(config);
    preimage
}

/// The BIP 340 tagged hash `SHA256(SHA256(tag) || SHA256(tag) || preimage)` with the tag
/// `PjV2PqTweak`, read as the scalar `t` of `RK = P + t·G`.
fn tweak(preimage: &[u8]) -> [u8; 32] {
    let tag = sha256::Hash::hash(TWEAK_TAG);
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    engine.input(preimage);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Tweak the receiver's internal key pair to commit to an ML-KEM-768 key and the directory's
/// post-quantum OHTTP key configuration, giving the key pair whose public key is `RK`.
///
/// Fails with [`KeyMessageError::TweakMismatch`] in the negligible case that the tweak is not
/// below the curve order or cancels the internal key. A fresh ML-KEM key then gives another
/// tweak.
pub(crate) fn tweak_receiver_key(
    internal_key: &HpkeKeyPair,
    ek: &[u8; EK_BYTES],
    config: &[u8],
) -> Result<HpkeKeyPair, KeyMessageError> {
    validate_pq_config(config)?;
    let preimage = key_message_preimage(internal_key.public_key(), KEM_ML_KEM_768, ek, config);
    internal_key.add_tweak(&tweak(&preimage)).ok_or(KeyMessageError::TweakMismatch)
}

/// `HKDF-Extract("", RK)` over the 33-byte compressed receiver key, from which the key mailbox
/// and the key message key are expanded. Only holders of the URI know `RK`.
fn key_message_prk(receiver_key: &HpkePublicKey) -> [u8; 32] {
    hkdf_extract(&[], &receiver_key.to_compressed_bytes())
}

/// The mailbox holding the key message of the session whose receiver key is `receiver_key`.
pub(crate) fn key_mailbox_id(receiver_key: &HpkePublicKey) -> crate::uri::ShortId {
    let mut id = [0u8; 8];
    hkdf_expand(&key_message_prk(receiver_key), INFO_KEY_MAILBOX, &mut id);
    crate::uri::ShortId(id)
}

fn key_message_key(receiver_key: &HpkePublicKey) -> [u8; 32] {
    let mut key = [0u8; 32];
    hkdf_expand(&key_message_prk(receiver_key), INFO_KEY_MESSAGE, &mut key);
    key
}

/// Seal the key message for an ML-KEM-768 key, zero-padded, under a key derived from the
/// tweaked receiver key, so the directory holding it can't read it. Returns that receiver key
/// and the message.
pub(crate) fn seal_key_message(
    internal_key: &HpkePublicKey,
    ek: &[u8; EK_BYTES],
    config: &[u8],
) -> Result<(HpkePublicKey, Vec<u8>), KeyMessageError> {
    validate_pq_config(config)?;
    let mut message = key_message_preimage(internal_key, KEM_ML_KEM_768, ek, config);
    let receiver_key =
        internal_key.add_tweak(&tweak(&message)).ok_or(KeyMessageError::TweakMismatch)?;
    message.resize(KEY_MESSAGE_PLAINTEXT_BYTES, 0);
    // Each key is derived from one receiver key, which the tweak binds to exactly this
    // plaintext, so the fixed nonce never encrypts two different messages under one key.
    let tag = aead_seal(&key_message_key(&receiver_key), &[0u8; 12], &mut message);
    message.extend_from_slice(&tag);
    Ok((receiver_key, message))
}

/// The receiver keys a sender recovered from a key message and checked against `RK`.
#[derive(Clone)]
pub(crate) struct OpenedKeyMessage {
    pub(crate) ek: [u8; EK_BYTES],
    pub(crate) config: PqOhttpKeys,
}

/// Open a key message, check it against the URI's receiver key, and check that its OHTTP key
/// configuration is one the directory lists.
///
/// `listed` holds the post-quantum key configurations from the directory's key configuration
/// list, fetched for this session. Returns `None` when the keys match `RK` but name an E2EE
/// KEM or an OHTTP KEM this implementation doesn't implement. Only the receiver could have
/// committed to them, so the sender proceeds with classic BIP 77, which receivers accept while
/// they migrate.
pub(crate) fn open_key_message(
    message: &[u8],
    receiver_key: &HpkePublicKey,
    listed: &[PqOhttpKeys],
) -> Result<Option<OpenedKeyMessage>, KeyMessageError> {
    if message.len() != PADDED_MESSAGE_BYTES {
        return Err(KeyMessageError::Length(message.len()));
    }
    let (ciphertext, tag) = message.split_at(KEY_MESSAGE_PLAINTEXT_BYTES);
    let mut plaintext = ciphertext.to_vec();
    aead_open(&key_message_key(receiver_key), &[0u8; 12], &mut plaintext, tag)
        .map_err(|_| KeyMessageError::Decryption)?;

    // Lengths are untrusted until the tweak matches, so check that each field fits first.
    let mut fields = &plaintext[..];
    let internal_key = take(&mut fields, COMPRESSED_KEY_BYTES)?;
    let kem_id = take(&mut fields, KEM_ID_BYTES)?;
    let kem_id = u16::from_be_bytes([kem_id[0], kem_id[1]]);
    let ek = take_length_prefixed(&mut fields)?;
    let config = take_length_prefixed(&mut fields)?;
    let preimage_len = KEY_MESSAGE_PLAINTEXT_BYTES - fields.len();
    let tweaked = HpkePublicKey::from_compressed_bytes(internal_key)
        .ok()
        .and_then(|internal_key| internal_key.add_tweak(&tweak(&plaintext[..preimage_len])));
    if tweaked.as_ref() != Some(receiver_key) {
        return Err(KeyMessageError::TweakMismatch);
    }
    // The tweak covers only the preimage, so require the zero padding that
    // `seal_key_message` writes and keep the key message encoding canonical.
    if fields.iter().any(|&b| b != 0) {
        return Err(KeyMessageError::Padding);
    }

    if kem_id != KEM_ML_KEM_768 {
        return Ok(None);
    }
    let ek: [u8; EK_BYTES] = ek.try_into().map_err(|_| KeyMessageError::InvalidEncapsulationKey)?;
    MlKemPublicKey::from_bytes(&ek).map_err(|_| KeyMessageError::InvalidEncapsulationKey)?;
    if config.len() < CONFIG_HEADER_BYTES {
        return Err(KeyMessageError::Config);
    }
    if u16::from_be_bytes([config[1], config[2]]) != KEM_ML_KEM_768 {
        return Ok(None);
    }
    let config = PqOhttpKeys::decode(config).map_err(|_| KeyMessageError::Config)?;
    if !listed.contains(&config) {
        return Err(KeyMessageError::ConfigNotListed);
    }
    Ok(Some(OpenedKeyMessage { ek, config }))
}

/// The internal key a key message reveals to anyone who holds the URI's receiver key.
#[cfg(test)]
pub(crate) fn key_message_internal_key(
    message: &[u8],
    receiver_key: &HpkePublicKey,
) -> Result<HpkePublicKey, KeyMessageError> {
    let (ciphertext, tag) = message.split_at(KEY_MESSAGE_PLAINTEXT_BYTES);
    let mut plaintext = ciphertext.to_vec();
    aead_open(&key_message_key(receiver_key), &[0u8; 12], &mut plaintext, tag)
        .map_err(|_| KeyMessageError::Decryption)?;
    HpkePublicKey::from_compressed_bytes(&plaintext[..COMPRESSED_KEY_BYTES])
        .map_err(|_| KeyMessageError::TweakMismatch)
}

fn take<'a>(fields: &mut &'a [u8], len: usize) -> Result<&'a [u8], KeyMessageError> {
    let (field, rest) = fields.split_at_checked(len).ok_or(KeyMessageError::FieldLength)?;
    *fields = rest;
    Ok(field)
}

/// Split a `u16be(len) || field` off the front of `fields`.
fn take_length_prefixed<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8], KeyMessageError> {
    let len = take(fields, LEN_PREFIX_BYTES)?;
    take(fields, u16::from_be_bytes([len[0], len[1]]) as usize)
}

/// key_id(1) || kem_id(2) of an RFC 9458 key configuration.
const CONFIG_HEADER_BYTES: usize = 1 + 2;

/// The longest key configuration a key message holds: the key message's plaintext less its fixed
/// fields, which are the internal key, the KEM ID, the length-prefixed encapsulation key and the
/// configuration's own length prefix.
const MAX_PQ_CONFIG_BYTES: usize = KEY_MESSAGE_PLAINTEXT_BYTES
    - (COMPRESSED_KEY_BYTES + KEM_ID_BYTES + LEN_PREFIX_BYTES + EK_BYTES + LEN_PREFIX_BYTES);

/// Check that `config` is one RFC 9458 key configuration for ML-KEM-768 with a valid key that
/// offers HKDF-SHA256 with ChaCha20Poly1305 and is short enough to fit a key message.
pub(crate) fn validate_pq_config(config: &[u8]) -> Result<(), KeyMessageError> {
    if config.len() > MAX_PQ_CONFIG_BYTES {
        return Err(KeyMessageError::ConfigLength(config.len()));
    }
    // key_id(1) || kem_id(2) || public key(1184) || u16be(suites length) || suites
    let kem_id = config.get(1..CONFIG_HEADER_BYTES).ok_or(KeyMessageError::Config)?;
    if kem_id != KEM_ML_KEM_768.to_be_bytes() {
        return Err(KeyMessageError::Config);
    }
    // The rest goes through the decoder that the OHTTP requests use. It refuses a configuration
    // that lists any KDF or AEAD it does not know, even beside a usable suite, and a receiver
    // commits its key to the configuration and cannot change it later.
    let key_config = ohttp::KeyConfig::decode(config).map_err(|_| KeyMessageError::Config)?;
    key_config.select(SUITE).map_err(|_| KeyMessageError::Config)?;
    Ok(())
}

/// A receiver's ML-KEM-768 key for one session, stored as its 64-byte seed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct MlKemSecretKey([u8; MLKEM_SEED_BYTES]);

impl MlKemSecretKey {
    pub(crate) fn generate() -> Self {
        let mut seed = [0u8; MLKEM_SEED_BYTES];
        hpke::rand_core::OsRng.fill_bytes(&mut seed);
        Self(seed)
    }

    #[cfg(test)]
    pub(crate) fn from_seed(seed: [u8; MLKEM_SEED_BYTES]) -> Self { Self(seed) }

    fn private_key(&self) -> MlKemPrivateKey {
        MlKemPrivateKey::from_bytes(&self.0).expect("every 64-byte seed is a valid private key")
    }

    pub(crate) fn encapsulation_key(&self) -> [u8; EK_BYTES] {
        let pk = <MlKem768 as Kem>::sk_to_pk(&self.private_key());
        let mut ek = [0u8; EK_BYTES];
        ek.copy_from_slice(&pk.to_bytes());
        ek
    }
}

impl fmt::Debug for MlKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlKemSecretKey([REDACTED])")
    }
}

impl Serialize for MlKemSecretKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for MlKemSecretKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| serde::de::Error::custom("ML-KEM seed must be 64 bytes"))
    }
}

/// The PSK of every reply in a session whose Message A was post-quantum, exported from the
/// inner Message A context. Both parties keep only this secret, not the context.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReplySecret([u8; SECRET_BYTES]);

impl fmt::Debug for ReplySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReplySecret([REDACTED])")
    }
}

impl ReplySecret {
    fn psk(&self) -> PskBundle<'_> { PskBundle { psk: &self.0, psk_id: EXPORT_INNER_B } }

    #[cfg(test)]
    pub(crate) fn from_bytes(secret: [u8; SECRET_BYTES]) -> Self { Self(secret) }
}

/// The plaintext of a post-quantum Message A, `u16be(len(psbt)) || psbt || query`, where `psbt`
/// is the Original PSBT in BIP 174 binary form and `query` the sender's parameters.
pub(crate) fn message_a_body(psbt: &[u8], query: &str) -> Result<Vec<u8>, HpkeError> {
    let len = u16::try_from(psbt.len()).map_err(|_| HpkeError::PayloadTooLarge {
        actual: psbt.len(),
        max: PQ_PLAINTEXT_A_LENGTH,
    })?;
    let mut body = len.to_be_bytes().to_vec();
    body.extend_from_slice(psbt);
    body.extend_from_slice(query.as_bytes());
    Ok(body)
}

/// Split the plaintext of a post-quantum Message A into the binary Original PSBT and the query
/// string. A query string has no zero byte, so it ends where the zero padding starts.
///
/// Returns `None` if the PSBT length runs past the end of the plaintext.
pub(crate) fn split_message_a_body(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = body.split_first_chunk::<LEN_PREFIX_BYTES>()?;
    let (psbt, rest) = rest.split_at_checked(u16::from_be_bytes(*len) as usize)?;
    let query_len = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some((psbt, &rest[..query_len]))
}

/// Encrypt a post-quantum Message A. The ML-KEM encapsulation randomness comes from a
/// [`SeededRng`] over `inner_seed`, `reply_pk` and `body`, and `outer_rng` supplies the
/// secp256k1 ephemeral key.
///
/// A sender stores `inner_seed` with the session, so a resumed or retried request produces the
/// same inner ciphertext and reply secret, and the reply still opens whichever copy the receiver
/// read. That holds only if `body` and `reply_pk` are byte for byte the ones first sent, so a
/// sender has to store the body or rebuild it deterministically. Any other body or reply key
/// gives a new reply secret.
pub(crate) fn encrypt_message_a<R: CryptoRng + RngCore>(
    body: Vec<u8>,
    reply_pk: &HpkePublicKey,
    receiver_pk: &HpkePublicKey,
    ek: &[u8],
    inner_seed: [u8; 32],
    outer_rng: &mut R,
) -> Result<(Vec<u8>, ReplySecret), HpkeError> {
    let mut inner_rng = SeededRng::new(inner_seed, reply_pk, &body);
    encrypt_message_a_with_rng(body, reply_pk, receiver_pk, ek, outer_rng, &mut inner_rng)
}

/// [`encrypt_message_a`] with the ML-KEM encapsulation randomness drawn from `inner_rng`, which
/// the vectors use to fix it.
fn encrypt_message_a_with_rng<R1, R2>(
    mut body: Vec<u8>,
    reply_pk: &HpkePublicKey,
    receiver_pk: &HpkePublicKey,
    ek: &[u8],
    outer_rng: &mut R1,
    inner_rng: &mut R2,
) -> Result<(Vec<u8>, ReplySecret), HpkeError>
where
    R1: CryptoRng + RngCore,
    R2: CryptoRng + RngCore,
{
    pad_plaintext(&mut body, PQ_PLAINTEXT_A_LENGTH)?;
    let mut plaintext = reply_pk.to_compressed_bytes().to_vec();
    plaintext.extend(body);
    let ek = MlKemPublicKey::from_bytes(ek)?;
    let (mlkem_ct, mut inner_ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, MlKem768, _>(
        &OpModeS::Base,
        &ek,
        INFO_INNER_A,
        inner_rng,
    )?;
    let mut inner = mlkem_ct.to_bytes().to_vec();
    inner.extend(inner_ctx.seal(&plaintext, &[])?);
    let mut secret = [0u8; SECRET_BYTES];
    inner_ctx.export(EXPORT_INNER_B, &mut secret)?;
    let message_a = seal_base(&inner, receiver_pk, INFO_A_PQ, outer_rng)?;
    Ok((message_a, ReplySecret(secret)))
}

/// Open a Message A as a receiver that offered the post-quantum layer.
///
/// The post-quantum form is tried first. A message whose post-quantum outer layer opens but
/// whose inner layer does not is rejected, never retried as classic.
pub(crate) fn decrypt_message_a(
    message_a: &[u8],
    receiver_sk: &HpkeSecretKey,
    mlkem_sk: &MlKemSecretKey,
) -> Result<(Vec<u8>, HpkePublicKey, Option<ReplySecret>), HpkeError> {
    let inner = match open_base(message_a, receiver_sk, INFO_A_PQ) {
        Ok(inner) => inner,
        Err(_) => {
            let (body, reply_pk) = crate::hpke::decrypt_message_a(message_a, receiver_sk)?;
            return Ok((body, reply_pk, None));
        }
    };
    let (mlkem_ct, ciphertext) =
        inner.split_at_checked(MLKEM_CT_BYTES).ok_or(HpkeError::PayloadTooShort)?;
    let enc = MlKemEncappedKey::from_bytes(mlkem_ct)?;
    let mut inner_ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, MlKem768>(
        &OpModeR::Base,
        &mlkem_sk.private_key(),
        &enc,
        INFO_INNER_A,
    )?;
    let plaintext = inner_ctx.open(ciphertext, &[])?;
    let (reply_pk, body) =
        plaintext.split_at_checked(COMPRESSED_KEY_BYTES).ok_or(HpkeError::PayloadTooShort)?;
    let reply_pk = HpkePublicKey::from_compressed_bytes(reply_pk)?;
    let mut secret = [0u8; SECRET_BYTES];
    inner_ctx.export(EXPORT_INNER_B, &mut secret)?;
    Ok((body.to_vec(), reply_pk, Some(ReplySecret(secret))))
}

/// Encrypt a post-quantum Message B, the form every reply to a post-quantum Message A takes.
pub(crate) fn encrypt_message_b<R: CryptoRng + RngCore>(
    mut body: Vec<u8>,
    reply_secret: &ReplySecret,
    receiver_keypair: &HpkeKeyPair,
    reply_pk: &HpkePublicKey,
    rng: &mut R,
) -> Result<Vec<u8>, HpkeError> {
    pad_plaintext(&mut body, PADDED_PLAINTEXT_B_LENGTH)?;
    seal_auth_psk(&body, receiver_keypair, reply_pk, INFO_B_PQ, reply_secret.psk(), rng)
}

/// Open a post-quantum Message B. A classic Message B never opens here, so a sender that sent a
/// post-quantum Message A rejects it.
pub(crate) fn decrypt_message_b(
    message_b: &[u8],
    reply_secret: &ReplySecret,
    receiver_pk: &HpkePublicKey,
    reply_sk: &HpkeSecretKey,
) -> Result<Vec<u8>, HpkeError> {
    open_auth_psk(message_b, receiver_pk, reply_sk, INFO_B_PQ, reply_secret.psk())
}

/// A deterministic RNG over a 32-byte seed and the Message A it encrypts: block `i` is
/// `SHA256(key || u64be(i))` with `key = SHA256(seed || reply_pk || body)`.
///
/// [`encrypt_message_a`] builds it from the reply key and body it encrypts. A seed reused for a
/// different Message A therefore gives a different ML-KEM ciphertext and never encrypts two
/// plaintexts under one inner key and nonce.
struct SeededRng {
    key: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl SeededRng {
    fn new(seed: [u8; 32], reply_pk: &HpkePublicKey, body: &[u8]) -> Self {
        let mut engine = sha256::Hash::engine();
        engine.input(&seed);
        engine.input(&reply_pk.to_compressed_bytes());
        engine.input(body);
        let key = sha256::Hash::from_engine(engine).to_byte_array();
        Self { key, counter: 0, block: [0u8; 32], used: 32 }
    }
}

impl RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.used == self.block.len() {
                let mut engine = sha256::Hash::engine();
                engine.input(&self.key);
                engine.input(&self.counter.to_be_bytes());
                self.block = sha256::Hash::from_engine(engine).to_byte_array();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), hpke::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeededRng {}

/// HKDF-Extract with SHA-256 (RFC 5869 §2.2). An empty salt is the same HMAC key as 32 zeros.
fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut engine = HmacEngine::<sha256::Hash>::new(salt);
    engine.input(ikm);
    Hmac::from_engine(engine).to_byte_array()
}

/// HKDF-Expand with SHA-256 (RFC 5869 §2.3) for outputs of at most 32 bytes, the only lengths
/// used here.
fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    debug_assert!(out.len() <= 32);
    let mut engine = HmacEngine::<sha256::Hash>::new(prk);
    engine.input(info);
    engine.input(&[1u8]);
    let block = Hmac::from_engine(engine).to_byte_array();
    out.copy_from_slice(&block[..out.len()]);
}

fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], content: &mut [u8]) -> [u8; POLY1305_TAG_SIZE] {
    chacha20_poly1305::ChaCha20Poly1305::new(
        chacha20_poly1305::Key::new(*key),
        chacha20_poly1305::Nonce::new(*nonce),
    )
    .encrypt(content, None)
}

fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    content: &mut [u8],
    tag: &[u8],
) -> Result<(), chacha20_poly1305::Error> {
    let tag: [u8; POLY1305_TAG_SIZE] = tag.try_into().expect("callers split off 16 bytes");
    chacha20_poly1305::ChaCha20Poly1305::new(
        chacha20_poly1305::Key::new(*key),
        chacha20_poly1305::Nonce::new(*nonce),
    )
    .decrypt(content, tag, None)
}

/// Why a key message or a post-quantum key configuration was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyMessageError {
    /// The key message is not 7168 bytes.
    Length(usize),
    /// The key message does not decrypt under the key derived from the receiver key.
    Decryption,
    /// A length field overruns the key message.
    FieldLength,
    /// The internal key and the keys do not tweak to the URI's receiver key.
    TweakMismatch,
    /// The key message plaintext after the preimage is not all zeros.
    Padding,
    /// The encapsulation key fails the FIPS 203 encapsulation key check.
    InvalidEncapsulationKey,
    /// The configuration is too long to fit a key message.
    ConfigLength(usize),
    /// The ML-KEM-768 configuration is malformed, lists a suite the OHTTP client does not know,
    /// or lacks HKDF-SHA256 with ChaCha20Poly1305.
    Config,
    /// The OHTTP key configuration is not in the directory's key configuration list.
    ConfigNotListed,
}

impl fmt::Display for KeyMessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use KeyMessageError::*;
        match self {
            Length(len) => write!(f, "key message is {len} bytes, expected {PADDED_MESSAGE_BYTES}"),
            Decryption => write!(f, "key message does not decrypt under the URI's receiver key"),
            FieldLength => write!(f, "key message field overruns the message"),
            TweakMismatch => write!(f, "keys do not tweak to the URI's receiver key"),
            Padding => write!(f, "key message padding is not zero"),
            InvalidEncapsulationKey => write!(f, "invalid ML-KEM-768 encapsulation key"),
            ConfigLength(len) => write!(
                f,
                "key configuration is {len} bytes, more than the {MAX_PQ_CONFIG_BYTES} a key message holds"
            ),
            Config => write!(
                f,
                "key configuration is not ML-KEM-768 with HKDF-SHA256 and ChaCha20Poly1305"
            ),
            ConfigNotListed =>
                write!(f, "key configuration is not in the directory's key configuration list"),
        }
    }
}

impl std::error::Error for KeyMessageError {}

#[cfg(test)]
mod bip77_vectors;

#[cfg(test)]
mod tests {
    use hpke::Serializable;

    use super::*;

    /// An ML-KEM-768 key configuration offering HKDF-SHA256 with ChaCha20Poly1305 `suites` times.
    fn config_with_suites(suites: usize) -> Vec<u8> {
        let (_, pk) = MlKem768::derive_keypair(&[2; 64]);
        let mut config = vec![1];
        config.extend_from_slice(&KEM_ML_KEM_768.to_be_bytes());
        config.extend_from_slice(&pk.to_bytes());
        config.extend_from_slice(&u16::try_from(suites * 4).unwrap().to_be_bytes());
        for _ in 0..suites {
            config.extend_from_slice(&SUITE_HKDF_SHA256_CHACHA20POLY1305);
        }
        config
    }

    /// A configuration needs its key, its suites length and at least one suite.
    #[test]
    fn validate_pq_config_needs_one_suite() {
        let config = config_with_suites(1);
        assert_eq!(validate_pq_config(&config), Ok(()));
        let suites_at = CONFIG_HEADER_BYTES + EK_BYTES;
        for len in [0, CONFIG_HEADER_BYTES, suites_at, suites_at + 1, config.len() - 1] {
            assert_eq!(validate_pq_config(&config[..len]), Err(KeyMessageError::Config), "{len}");
        }
    }

    /// A configuration is refused when it is incorrectly encoded, is for another KEM, carries an
    /// invalid key, or lacks HKDF-SHA256 with ChaCha20Poly1305.
    #[test]
    fn validate_pq_config_refuses_bad_configs() {
        let config = config_with_suites(1);
        let suites_at = CONFIG_HEADER_BYTES + EK_BYTES;
        let with = |at: usize, bytes: &[u8]| {
            let mut config = config[..at].to_vec();
            config.extend_from_slice(bytes);
            config
        };
        let mut trailing = config.clone();
        trailing.push(0);
        let mut invalid_key = config.clone();
        invalid_key[CONFIG_HEADER_BYTES..suites_at].fill(0xff);
        let classic = ohttp::KeyConfig::new(1, ohttp::hpke::Kem::K256Sha256, vec![SUITE])
            .unwrap()
            .encode()
            .unwrap();
        let cases = [
            ("no suites", with(suites_at, &[0, 0])),
            ("partial suite", with(suites_at, &[0, 6, 0, 1, 0, 3, 0, 1])),
            ("suites length past the end", with(suites_at, &[0, 8, 0, 1, 0, 3])),
            ("trailing byte", trailing),
            ("invalid key", invalid_key),
            ("AES-128-GCM only", with(suites_at, &[0, 4, 0, 1, 0, 1])),
            ("secp256k1", classic),
        ];
        for (name, config) in cases {
            assert_eq!(validate_pq_config(&config), Err(KeyMessageError::Config), "{name}");
        }
    }

    /// The longest configuration that is accepted fills the key message plaintext, and one byte
    /// more does not fit.
    #[test]
    fn validate_pq_config_fits_key_message() {
        let longest = config_with_suites(1185);
        assert_eq!(validate_pq_config(&longest), Ok(()));
        let internal_key = HpkeKeyPair::gen_keypair();
        let preimage = key_message_preimage(
            internal_key.public_key(),
            KEM_ML_KEM_768,
            &[0; EK_BYTES],
            &longest,
        );
        assert_eq!(preimage.len(), KEY_MESSAGE_PLAINTEXT_BYTES);

        let mut too_long = longest;
        too_long.push(0);
        assert_eq!(
            validate_pq_config(&too_long),
            Err(KeyMessageError::ConfigLength(MAX_PQ_CONFIG_BYTES + 1))
        );
        assert_eq!(
            validate_pq_config(&config_with_suites(1186)),
            Err(KeyMessageError::ConfigLength(MAX_PQ_CONFIG_BYTES + 4))
        );
    }

    /// A configuration that offers HKDF-SHA256 with ChaCha20Poly1305 beside a suite the OHTTP
    /// client does not know is refused, since no request could use it, and one that validates
    /// gives a key configuration for requests.
    #[test]
    fn validate_pq_config_agrees_with_ohttp_decoding() {
        for unknown in
            [[0x00, 0x00, 0x00, 0x00], [0x00, 0x04, 0x00, 0x03], [0x00, 0x01, 0x00, 0x04]]
        {
            let mut config = config_with_suites(2);
            let last = config.len() - 4;
            config[last..].copy_from_slice(&unknown);
            assert_eq!(validate_pq_config(&config), Err(KeyMessageError::Config), "{unknown:?}");
            assert!(ohttp::KeyConfig::decode(&config).is_err(), "{unknown:?}");
        }
        for suites in [1, 2, 1185] {
            let keys = PqOhttpKeys::decode(&config_with_suites(suites)).unwrap();
            assert!(keys.key_config().is_ok(), "{suites}");
        }
    }

    /// A receiver that offered the post-quantum layer still opens a classic Message A, from a
    /// sender that does not implement it, and gets no reply secret.
    #[test]
    fn decrypt_message_a_accepts_classic() {
        let receiver = HpkeKeyPair::gen_keypair();
        let reply = HpkeKeyPair::gen_keypair();
        let mlkem_key = MlKemSecretKey::from_seed([3; MLKEM_SEED_BYTES]);
        let body = b"classic body".to_vec();
        let message_a =
            crate::hpke::encrypt_message_a(body.clone(), reply.public_key(), receiver.public_key())
                .unwrap();
        let (opened, reply_pk, secret) =
            decrypt_message_a(&message_a, receiver.secret_key(), &mlkem_key).unwrap();
        assert_eq!(&opened[..body.len()], &body[..]);
        assert_eq!(&reply_pk, reply.public_key());
        assert_eq!(secret, None);
    }

    /// A stored ML-KEM key deserializes to the same seed, and a seed of any other length is
    /// refused.
    #[test]
    fn mlkem_secret_key_serde() {
        let key = MlKemSecretKey::from_seed(std::array::from_fn(|i| i as u8));
        let json = serde_json::to_string(&key).unwrap();
        assert_eq!(serde_json::from_str::<MlKemSecretKey>(&json).unwrap(), key);
        for len in [0, MLKEM_SEED_BYTES - 1, MLKEM_SEED_BYTES + 1] {
            let json = serde_json::to_string(&vec![0u8; len]).unwrap();
            assert!(serde_json::from_str::<MlKemSecretKey>(&json).is_err(), "{len}");
        }
    }
}
