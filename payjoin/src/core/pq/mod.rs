//! BIP 77's post-quantum layer.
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
use hpke::kem::MlKem768;
use hpke::rand_core::RngCore;
use hpke::{Deserializable, Kem, Serializable};
use serde::{Deserialize, Serialize};

use crate::hpke::{HpkeKeyPair, HpkePublicKey, PADDED_MESSAGE_BYTES, POLY1305_TAG_SIZE};
use crate::ohttp::PqOhttpKeys;

/// ML-KEM-768 encapsulation key size (FIPS 203).
pub(crate) const EK_BYTES: usize = 1184;
/// ML-KEM-768 private key size, the seed `d || z` (draft-ietf-hpke-pq).
pub(crate) const MLKEM_SEED_BYTES: usize = 64;
const COMPRESSED_KEY_BYTES: usize = 33;
const LEN_PREFIX_BYTES: usize = 2;
const KEM_ID_BYTES: usize = 2;

const KEY_MESSAGE_PLAINTEXT_BYTES: usize = PADDED_MESSAGE_BYTES - POLY1305_TAG_SIZE;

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
#[allow(dead_code)]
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
#[allow(dead_code)]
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
#[allow(dead_code)]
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
#[allow(dead_code)]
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
#[allow(dead_code)]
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
        return Err(KeyMessageError::FieldLength);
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
    #[allow(dead_code)]
    pub(crate) fn generate() -> Self {
        let mut seed = [0u8; MLKEM_SEED_BYTES];
        hpke::rand_core::OsRng.fill_bytes(&mut seed);
        Self(seed)
    }

    fn private_key(&self) -> MlKemPrivateKey {
        MlKemPrivateKey::from_bytes(&self.0).expect("every 64-byte seed is a valid private key")
    }

    #[allow(dead_code)]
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
    /// A length field overruns the key message, or a configuration is too long to fit one.
    FieldLength,
    /// The internal key and the keys do not tweak to the URI's receiver key.
    TweakMismatch,
    /// The encapsulation key fails the FIPS 203 encapsulation key check.
    InvalidEncapsulationKey,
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
            InvalidEncapsulationKey => write!(f, "invalid ML-KEM-768 encapsulation key"),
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
        assert_eq!(validate_pq_config(&too_long), Err(KeyMessageError::FieldLength));
        assert_eq!(
            validate_pq_config(&config_with_suites(1186)),
            Err(KeyMessageError::FieldLength)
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
}
