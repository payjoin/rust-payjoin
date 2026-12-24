use core::fmt;
use std::error;

use bitcoin::key::constants::{ELLSWIFT_ENCODING_SIZE, PUBLIC_KEY_SIZE};
use bitcoin::secp256k1;
use bitcoin::secp256k1::ellswift::ElligatorSwift;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::SecpK256HkdfSha256;
use hpke::rand_core::{CryptoRng, OsRng, RngCore};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};

/// The size of every BIP 77 message, classic or post-quantum. It makes room for the ML-KEM
/// ciphertext in a post-quantum Message A, and leaves room in the OHTTP request for the bhttp
/// framing and the target URL.
///
/// Releases up to 1.3.0 send classic messages of 7168 bytes, so a classic message is opened
/// whatever its length.
pub const PADDED_MESSAGE_BYTES: usize = 7680;
pub const PADDED_PLAINTEXT_A_LENGTH: usize =
    PADDED_MESSAGE_BYTES - (ELLSWIFT_ENCODING_SIZE + PUBLIC_KEY_SIZE + POLY1305_TAG_SIZE);
pub const PADDED_PLAINTEXT_B_LENGTH: usize =
    PADDED_MESSAGE_BYTES - (ELLSWIFT_ENCODING_SIZE + POLY1305_TAG_SIZE);
pub const POLY1305_TAG_SIZE: usize = 16; // FIXME there is a U16 defined for poly1305, should bitcoin hpke re-export it?
pub const INFO_A: &[u8; 8] = b"PjV2MsgA";
pub const INFO_B: &[u8; 8] = b"PjV2MsgB";

pub type SecretKey = <SecpK256HkdfSha256 as hpke::Kem>::PrivateKey;
pub type PublicKey = <SecpK256HkdfSha256 as hpke::Kem>::PublicKey;
pub type EncappedKey = <SecpK256HkdfSha256 as hpke::Kem>::EncappedKey;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpkeKeyPair(pub HpkeSecretKey, pub HpkePublicKey);

impl From<HpkeKeyPair> for (HpkeSecretKey, HpkePublicKey) {
    fn from(value: HpkeKeyPair) -> Self { (value.0, value.1) }
}

impl HpkeKeyPair {
    pub fn from_secret_key(secret_key: &HpkeSecretKey) -> Self {
        let public_key = <SecpK256HkdfSha256 as hpke::Kem>::sk_to_pk(&secret_key.0);
        Self(secret_key.clone(), HpkePublicKey(public_key))
    }

    pub fn gen_keypair() -> Self {
        let (sk, pk) = <SecpK256HkdfSha256 as hpke::Kem>::gen_keypair(&mut OsRng);
        Self(HpkeSecretKey(sk), HpkePublicKey(pk))
    }
    pub fn secret_key(&self) -> &HpkeSecretKey { &self.0 }
    pub fn public_key(&self) -> &HpkePublicKey { &self.1 }
}

fn pubkey_from_compressed_bytes(pk_bytes: &[u8]) -> Result<HpkePublicKey, HpkeError> {
    let uncompressed_pk_bytes =
        secp256k1::PublicKey::from_slice(pk_bytes)?.serialize_uncompressed();

    Ok(HpkePublicKey(
        PublicKey::from_bytes(&uncompressed_pk_bytes)
            .expect("conversion to uncompressed pubkey must not fail"),
    ))
}

fn compressed_bytes_from_pubkey(pk: &HpkePublicKey) -> [u8; PUBLIC_KEY_SIZE] {
    let reply_pk_uncompressed = pk.0.to_bytes();
    secp256k1::PublicKey::from_slice(&reply_pk_uncompressed[..])
        .expect("parsing a pubkey immediately after serializing it must not fail")
        .serialize()
}

fn encapped_key_from_ellswift_bytes(encoded: &[u8]) -> Result<EncappedKey, HpkeError> {
    let mut buf = [0u8; ELLSWIFT_ENCODING_SIZE];
    buf.copy_from_slice(encoded);
    let ellswift = ElligatorSwift::from_array(buf);
    let pk = secp256k1::PublicKey::from_ellswift(ellswift);
    Ok(EncappedKey::from_bytes(pk.serialize_uncompressed().as_slice())?)
}

fn ellswift_bytes_from_encapped_key(
    enc: &EncappedKey,
) -> Result<[u8; ELLSWIFT_ENCODING_SIZE], HpkeError> {
    let uncompressed = enc.to_bytes();
    let pk = secp256k1::PublicKey::from_slice(&uncompressed)?;
    let ellswift = ElligatorSwift::from_pubkey(pk);
    Ok(ellswift.to_array())
}

#[derive(Clone, PartialEq, Eq)]
pub struct HpkeSecretKey(SecretKey);

impl HpkeSecretKey {
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, HpkeError> {
        Ok(Self(SecretKey::from_bytes(bytes)?))
    }

    #[cfg(test)]
    pub(crate) fn to_bytes(&self) -> Vec<u8> { self.0.to_bytes().to_vec() }

    /// `self + tweak` mod n, or `None` if `tweak` is not below the curve order or the sum is
    /// zero.
    fn add_tweak(&self, tweak: &[u8; 32]) -> Option<Self> {
        let scalar = secp256k1::Scalar::from_be_bytes(*tweak).ok()?;
        let sk = secp256k1::SecretKey::from_slice(&self.0.to_bytes()).ok()?;
        let tweaked = sk.add_tweak(&scalar).ok()?;
        Some(Self(SecretKey::from_bytes(&tweaked.secret_bytes()).ok()?))
    }
}

impl HpkeKeyPair {
    /// The key pair with secret `p + t` and public key `P + t·G`, where `t` is `tweak` read as a
    /// big-endian integer. `None` if `t` is not below the curve order or `p + t` is zero.
    pub(crate) fn add_tweak(&self, tweak: &[u8; 32]) -> Option<Self> {
        Some(Self::from_secret_key(&self.0.add_tweak(tweak)?))
    }
}

impl HpkePublicKey {
    /// `P + t·G`, where `t` is `tweak` read as a big-endian integer. `None` if `t` is not below
    /// the curve order or the sum is the point at infinity.
    pub(crate) fn add_tweak(&self, tweak: &[u8; 32]) -> Option<Self> {
        let scalar = secp256k1::Scalar::from_be_bytes(*tweak).ok()?;
        let pk = secp256k1::PublicKey::from_slice(&self.0.to_bytes()).ok()?;
        let tweaked = pk.add_exp_tweak(&secp256k1::Secp256k1::verification_only(), &scalar).ok()?;
        pubkey_from_compressed_bytes(&tweaked.serialize()).ok()
    }
}

impl fmt::Debug for HpkeSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecpHpkeSecretKey([REDACTED])")
    }
}

impl serde::Serialize for HpkeSecretKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&self.0.to_bytes())
    }
}

impl<'de> serde::Deserialize<'de> for HpkeSecretKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Ok(HpkeSecretKey(
            SecretKey::from_bytes(&bytes)
                .map_err(|_| serde::de::Error::custom("Invalid secret key"))?,
        ))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HpkePublicKey(PublicKey);

impl HpkePublicKey {
    pub fn to_compressed_bytes(&self) -> [u8; 33] {
        let compressed_key = secp256k1::PublicKey::from_slice(&self.0.to_bytes())
            .expect("Invalid public key from known valid bytes");
        compressed_key.serialize()
    }

    pub fn from_compressed_bytes(bytes: &[u8]) -> Result<Self, HpkeError> {
        let compressed_key = secp256k1::PublicKey::from_slice(bytes)?;
        Ok(HpkePublicKey(PublicKey::from_bytes(
            compressed_key.serialize_uncompressed().as_slice(),
        )?))
    }
}

impl fmt::Debug for HpkePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecpHpkePublicKey({:?})", self.0)
    }
}

impl serde::Serialize for HpkePublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_bytes(&self.0.to_bytes())
    }
}

impl<'de> serde::Deserialize<'de> for HpkePublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Ok(HpkePublicKey(
            PublicKey::from_bytes(&bytes)
                .map_err(|_| serde::de::Error::custom("Invalid public key"))?,
        ))
    }
}

/// Message A is sent from the sender to the receiver containing an Original PSBT payload
pub fn encrypt_message_a(
    mut body: Vec<u8>,
    reply_pk: &HpkePublicKey,
    receiver_pk: &HpkePublicKey,
) -> Result<Vec<u8>, HpkeError> {
    pad_plaintext(&mut body, PADDED_PLAINTEXT_A_LENGTH)?;
    seal_message_a(&body, reply_pk, receiver_pk, INFO_A, &mut OsRng)
}

/// Seal `reply_pk || body` to `receiver_pk` in HPKE Base mode, with the encapsulated key
/// ElligatorSwift-encoded in front of the ciphertext.
pub(crate) fn seal_message_a<R: CryptoRng + RngCore>(
    body: &[u8],
    reply_pk: &HpkePublicKey,
    receiver_pk: &HpkePublicKey,
    info: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, HpkeError> {
    let (encapsulated_key, mut encryption_context) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, SecpK256HkdfSha256, _>(
            &OpModeS::Base,
            &receiver_pk.0,
            info,
            rng,
        )?;
    let mut plaintext = compressed_bytes_from_pubkey(reply_pk).to_vec();
    plaintext.extend(body);
    let ciphertext = encryption_context.seal(&plaintext, &[])?;
    let mut message_a = ellswift_bytes_from_encapped_key(&encapsulated_key)?.to_vec();
    message_a.extend(&ciphertext);
    Ok(message_a)
}

pub fn decrypt_message_a(
    message_a: &[u8],
    receiver_sk: &HpkeSecretKey,
) -> Result<(Vec<u8>, HpkePublicKey), HpkeError> {
    open_message_a(message_a, receiver_sk, INFO_A)
}

/// Open a message sealed by [`seal_message_a`], returning the body and the reply key.
pub(crate) fn open_message_a(
    message_a: &[u8],
    receiver_sk: &HpkeSecretKey,
    info: &[u8],
) -> Result<(Vec<u8>, HpkePublicKey), HpkeError> {
    use std::io::{Cursor, Read};

    let mut cursor = Cursor::new(message_a);

    let mut enc_bytes = [0u8; ELLSWIFT_ENCODING_SIZE];
    cursor.read_exact(&mut enc_bytes).map_err(|_| HpkeError::PayloadTooShort)?;
    let enc = encapped_key_from_ellswift_bytes(&enc_bytes)?;

    let mut decryption_ctx = hpke::setup_receiver::<
        ChaCha20Poly1305,
        HkdfSha256,
        SecpK256HkdfSha256,
    >(&OpModeR::Base, &receiver_sk.0, &enc, info)?;

    let mut ciphertext = Vec::new();
    cursor.read_to_end(&mut ciphertext).map_err(|_| HpkeError::PayloadTooShort)?;
    let plaintext = decryption_ctx.open(&ciphertext, &[])?;

    let (reply_pk_bytes, body) =
        plaintext.split_at_checked(PUBLIC_KEY_SIZE).ok_or(HpkeError::PayloadTooShort)?;
    let reply_pk = pubkey_from_compressed_bytes(reply_pk_bytes)?;

    Ok((body.to_vec(), reply_pk))
}

/// Message B is sent from the receiver to the sender containing a Payjoin PSBT payload or an error
pub fn encrypt_message_b(
    mut plaintext: Vec<u8>,
    receiver_keypair: &HpkeKeyPair,
    sender_pk: &HpkePublicKey,
) -> Result<Vec<u8>, HpkeError> {
    let plaintext: &[u8] = pad_plaintext(&mut plaintext, PADDED_PLAINTEXT_B_LENGTH)?;
    seal_message_b(plaintext, receiver_keypair, sender_pk, INFO_B, &mut OsRng)
}

/// Seal `plaintext` to `sender_pk` in HPKE Auth mode from `receiver_keypair`, with the
/// encapsulated key ElligatorSwift-encoded in front of the ciphertext.
pub(crate) fn seal_message_b<R: CryptoRng + RngCore>(
    plaintext: &[u8],
    receiver_keypair: &HpkeKeyPair,
    sender_pk: &HpkePublicKey,
    info: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, HpkeError> {
    let (encapsulated_key, mut encryption_context) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, SecpK256HkdfSha256, _>(
            &OpModeS::Auth((
                receiver_keypair.secret_key().0.clone(),
                receiver_keypair.public_key().0.clone(),
            )),
            &sender_pk.0,
            info,
            rng,
        )?;
    let ciphertext = encryption_context.seal(plaintext, &[])?;
    let mut message_b = ellswift_bytes_from_encapped_key(&encapsulated_key)?.to_vec();
    message_b.extend(&ciphertext);
    Ok(message_b)
}

pub fn decrypt_message_b(
    message_b: &[u8],
    receiver_pk: HpkePublicKey,
    sender_sk: &HpkeSecretKey,
) -> Result<Vec<u8>, HpkeError> {
    open_message_b(message_b, receiver_pk, sender_sk, INFO_B)
}

/// Open a message sealed by [`seal_message_b`].
pub(crate) fn open_message_b(
    message_b: &[u8],
    receiver_pk: HpkePublicKey,
    sender_sk: &HpkeSecretKey,
    info: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    let enc = message_b.get(..ELLSWIFT_ENCODING_SIZE).ok_or(HpkeError::PayloadTooShort)?;
    let enc = encapped_key_from_ellswift_bytes(enc)?;
    let mut decryption_ctx = hpke::setup_receiver::<
        ChaCha20Poly1305,
        HkdfSha256,
        SecpK256HkdfSha256,
    >(&OpModeR::Auth(receiver_pk.0), &sender_sk.0, &enc, info)?;
    let plaintext = decryption_ctx
        .open(message_b.get(ELLSWIFT_ENCODING_SIZE..).ok_or(HpkeError::PayloadTooShort)?, &[])?;
    Ok(plaintext)
}

/// Seal `plaintext` to `recipient_pk` in HPKE Base mode, with the encapsulated key
/// ElligatorSwift-encoded in front of the ciphertext.
pub(crate) fn seal_base<R: CryptoRng + RngCore>(
    plaintext: &[u8],
    recipient_pk: &HpkePublicKey,
    info: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, HpkeError> {
    seal(&OpModeS::Base, plaintext, recipient_pk, info, rng)
}

/// Open a message sealed by [`seal_base`].
pub(crate) fn open_base(
    message: &[u8],
    recipient_sk: &HpkeSecretKey,
    info: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    open(&OpModeR::Base, message, recipient_sk, info)
}

/// Seal `plaintext` to `recipient_pk` in HPKE AuthPSK mode from `sender_keypair`, with the
/// encapsulated key ElligatorSwift-encoded in front of the ciphertext.
pub(crate) fn seal_auth_psk<R: CryptoRng + RngCore>(
    plaintext: &[u8],
    sender_keypair: &HpkeKeyPair,
    recipient_pk: &HpkePublicKey,
    info: &[u8],
    psk: hpke::PskBundle,
    rng: &mut R,
) -> Result<Vec<u8>, HpkeError> {
    let mode = OpModeS::AuthPsk(
        (sender_keypair.secret_key().0.clone(), sender_keypair.public_key().0.clone()),
        psk,
    );
    seal(&mode, plaintext, recipient_pk, info, rng)
}

/// Open a message sealed by [`seal_auth_psk`].
pub(crate) fn open_auth_psk(
    message: &[u8],
    sender_pk: &HpkePublicKey,
    recipient_sk: &HpkeSecretKey,
    info: &[u8],
    psk: hpke::PskBundle,
) -> Result<Vec<u8>, HpkeError> {
    open(&OpModeR::AuthPsk(sender_pk.0.clone(), psk), message, recipient_sk, info)
}

fn seal<R: CryptoRng + RngCore>(
    mode: &OpModeS<SecpK256HkdfSha256>,
    plaintext: &[u8],
    recipient_pk: &HpkePublicKey,
    info: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, HpkeError> {
    let (encapsulated_key, mut encryption_context) = hpke::setup_sender::<
        ChaCha20Poly1305,
        HkdfSha256,
        SecpK256HkdfSha256,
        _,
    >(mode, &recipient_pk.0, info, rng)?;
    let mut message = ellswift_bytes_from_encapped_key(&encapsulated_key)?.to_vec();
    message.extend(encryption_context.seal(plaintext, &[])?);
    Ok(message)
}

fn open(
    mode: &OpModeR<SecpK256HkdfSha256>,
    message: &[u8],
    recipient_sk: &HpkeSecretKey,
    info: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    let (enc, ciphertext) =
        message.split_at_checked(ELLSWIFT_ENCODING_SIZE).ok_or(HpkeError::PayloadTooShort)?;
    let enc = encapped_key_from_ellswift_bytes(enc)?;
    let mut decryption_ctx = hpke::setup_receiver::<
        ChaCha20Poly1305,
        HkdfSha256,
        SecpK256HkdfSha256,
    >(mode, &recipient_sk.0, &enc, info)?;
    Ok(decryption_ctx.open(ciphertext, &[])?)
}

pub(crate) fn pad_plaintext(msg: &mut Vec<u8>, padded_length: usize) -> Result<&[u8], HpkeError> {
    if msg.len() > padded_length {
        return Err(HpkeError::PayloadTooLarge { actual: msg.len(), max: padded_length });
    }
    msg.resize(padded_length, 0);
    Ok(msg)
}

/// Error from de/encrypting a v2 Hybrid Public Key Encryption payload.
#[derive(Debug, PartialEq, Eq)]
pub enum HpkeError {
    InvalidPublicKey,
    Hpke(hpke::HpkeError),
    InvalidKeyLength,
    PayloadTooLarge { actual: usize, max: usize },
    PayloadTooShort,
    UnexpectedLength { actual: usize, expected: usize },
    UnexpectedSecp256k1Error,
}

impl From<hpke::HpkeError> for HpkeError {
    fn from(value: hpke::HpkeError) -> Self { Self::Hpke(value) }
}

impl From<secp256k1::Error> for HpkeError {
    fn from(value: secp256k1::Error) -> Self {
        match value {
            // As of writing, this is the only relevant variant that could arise here. The other variant has
            // been added due to new secp256k1::Error variants that may be added in the future. update this
            // match statement if relevant error variants that are needed are added to secp256k1
            secp256k1::Error::InvalidPublicKey => Self::InvalidPublicKey,
            _other => Self::UnexpectedSecp256k1Error,
        }
    }
}

impl fmt::Display for HpkeError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use HpkeError::*;

        match &self {
            Hpke(e) => e.fmt(f),
            InvalidKeyLength => write!(f, "Invalid Length"),
            PayloadTooLarge { actual, max } => {
                write!(
                    f,
                    "Plaintext too large, max size is {max} bytes, actual size is {actual} bytes"
                )
            }
            PayloadTooShort => write!(f, "Payload too small"),
            UnexpectedLength { actual, expected } => {
                write!(f, "Message is {actual} bytes, expected {expected} bytes")
            }
            InvalidPublicKey => write!(f, "Invalid public key"),
            UnexpectedSecp256k1Error => write!(f, "Unexpected secp256k1 error"),
        }
    }
}

impl error::Error for HpkeError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        use HpkeError::*;

        match &self {
            Hpke(e) => Some(e),
            PayloadTooLarge { .. } | UnexpectedLength { .. } => None,
            InvalidKeyLength | PayloadTooShort => None,
            InvalidPublicKey => None,
            UnexpectedSecp256k1Error => None,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn secp256k1_error_conversion_no_panic() {
        // Test the known variant that maps to InvalidPublicKey(update if new variants are added)
        let err = secp256k1::Error::InvalidPublicKey;
        let hpke_err: HpkeError = err.into();
        assert_eq!(hpke_err, HpkeError::InvalidPublicKey);
        // Test other variants that may arise
        let other_variants = [
            secp256k1::Error::InvalidSecretKey,
            secp256k1::Error::InvalidRecoveryId,
            secp256k1::Error::InvalidTweak,
            secp256k1::Error::NotEnoughMemory,
        ];
        for err in other_variants {
            let hpke_err: HpkeError = err.into();
            assert_eq!(hpke_err, HpkeError::UnexpectedSecp256k1Error);
        }
    }

    #[test]
    fn message_a_round_trip() {
        let mut plaintext = "foo".as_bytes().to_vec();

        let reply_keypair = HpkeKeyPair::gen_keypair();
        let receiver_keypair = HpkeKeyPair::gen_keypair();

        let message_a = encrypt_message_a(
            plaintext.clone(),
            reply_keypair.public_key(),
            receiver_keypair.public_key(),
        )
        .expect("encryption should work");
        assert_eq!(message_a.len(), PADDED_MESSAGE_BYTES);

        let decrypted = decrypt_message_a(&message_a, receiver_keypair.secret_key())
            .expect("decryption should work");

        assert_eq!(decrypted.0.len(), PADDED_PLAINTEXT_A_LENGTH);

        // decrypted plaintext is padded, so pad the expected plaintext
        plaintext.resize(PADDED_PLAINTEXT_A_LENGTH, 0);
        assert_eq!(decrypted, (plaintext.to_vec(), reply_keypair.public_key().clone()));

        // ensure full plaintext round trips
        plaintext[PADDED_PLAINTEXT_A_LENGTH - 1] = 42;
        let message_a = encrypt_message_a(
            plaintext.clone(),
            reply_keypair.public_key(),
            receiver_keypair.public_key(),
        )
        .expect("encryption should work");

        let decrypted = decrypt_message_a(&message_a, receiver_keypair.secret_key())
            .expect("decryption should work");

        assert_eq!(decrypted.0.len(), plaintext.len());
        assert_eq!(decrypted, (plaintext.to_vec(), reply_keypair.public_key().clone()));

        let unrelated_keypair = HpkeKeyPair::gen_keypair();
        assert_eq!(
            decrypt_message_a(&message_a, unrelated_keypair.secret_key()),
            Err(HpkeError::Hpke(hpke::HpkeError::OpenError))
        );

        let mut corrupted_message_a = message_a.clone();
        corrupted_message_a[3] ^= 1; // corrupt dhkem
        assert_eq!(
            decrypt_message_a(&corrupted_message_a, receiver_keypair.secret_key()),
            Err(HpkeError::Hpke(hpke::HpkeError::OpenError))
        );
        let mut corrupted_message_a = message_a.clone();
        corrupted_message_a[PADDED_MESSAGE_BYTES - 3] ^= 1; // corrupt aead ciphertext
        assert_eq!(
            decrypt_message_a(&corrupted_message_a, receiver_keypair.secret_key()),
            Err(HpkeError::Hpke(hpke::HpkeError::OpenError))
        );

        plaintext.resize(PADDED_PLAINTEXT_A_LENGTH + 1, 0);
        assert_eq!(
            encrypt_message_a(
                plaintext.clone(),
                reply_keypair.public_key(),
                receiver_keypair.public_key(),
            ),
            Err(HpkeError::PayloadTooLarge {
                actual: PADDED_PLAINTEXT_A_LENGTH + 1,
                max: PADDED_PLAINTEXT_A_LENGTH,
            })
        );
    }

    #[test]
    fn message_b_round_trip() {
        let mut plaintext = "foo".as_bytes().to_vec();

        let reply_keypair = HpkeKeyPair::gen_keypair();
        let receiver_keypair = HpkeKeyPair::gen_keypair();

        let message_b =
            encrypt_message_b(plaintext.clone(), &receiver_keypair, reply_keypair.public_key())
                .expect("encryption should work");

        assert_eq!(message_b.len(), PADDED_MESSAGE_BYTES);

        let decrypted = decrypt_message_b(
            &message_b,
            receiver_keypair.public_key().clone(),
            reply_keypair.secret_key(),
        )
        .expect("decryption should work");

        assert_eq!(decrypted.len(), PADDED_PLAINTEXT_B_LENGTH);
        // decrypted plaintext is padded, so pad the expected plaintext
        plaintext.resize(PADDED_PLAINTEXT_B_LENGTH, 0);
        assert_eq!(decrypted, plaintext.to_vec());

        plaintext[PADDED_PLAINTEXT_B_LENGTH - 1] = 42;
        let message_b =
            encrypt_message_b(plaintext.clone(), &receiver_keypair, reply_keypair.public_key())
                .expect("encryption should work");

        assert_eq!(message_b.len(), PADDED_MESSAGE_BYTES);

        let decrypted = decrypt_message_b(
            &message_b,
            receiver_keypair.public_key().clone(),
            reply_keypair.secret_key(),
        )
        .expect("decryption should work");
        assert_eq!(decrypted.len(), plaintext.len());
        assert_eq!(decrypted, plaintext.to_vec());

        let unrelated_keypair = HpkeKeyPair::gen_keypair();
        assert_eq!(
            decrypt_message_b(
                &message_b,
                receiver_keypair.public_key().clone(),
                unrelated_keypair.secret_key() // wrong decryption key
            ),
            Err(HpkeError::Hpke(hpke::HpkeError::OpenError))
        );
        assert_eq!(
            decrypt_message_b(
                &message_b,
                unrelated_keypair.public_key().clone(), // wrong auth key
                reply_keypair.secret_key()
            ),
            Err(HpkeError::Hpke(hpke::HpkeError::OpenError))
        );

        let mut corrupted_message_b = message_b.clone();
        corrupted_message_b[3] ^= 1; // corrupt dhkem
        assert_eq!(
            decrypt_message_b(
                &corrupted_message_b,
                receiver_keypair.public_key().clone(),
                reply_keypair.secret_key()
            ),
            Err(HpkeError::Hpke(hpke::HpkeError::OpenError))
        );
        let mut corrupted_message_b = message_b.clone();
        corrupted_message_b[PADDED_MESSAGE_BYTES - 3] ^= 1; // corrupt aead ciphertext
        assert_eq!(
            decrypt_message_b(
                &corrupted_message_b,
                receiver_keypair.public_key().clone(),
                reply_keypair.secret_key()
            ),
            Err(HpkeError::Hpke(hpke::HpkeError::OpenError))
        );

        plaintext.resize(PADDED_PLAINTEXT_B_LENGTH + 1, 0);
        assert_eq!(
            encrypt_message_b(plaintext.clone(), &receiver_keypair, reply_keypair.public_key()),
            Err(HpkeError::PayloadTooLarge {
                actual: PADDED_PLAINTEXT_B_LENGTH + 1,
                max: PADDED_PLAINTEXT_B_LENGTH
            })
        );
    }

    /// Classic messages are 7680 bytes, the size of the post-quantum ones.
    #[test]
    fn classic_message_sizes() {
        let reply = HpkeKeyPair::gen_keypair();
        let receiver = HpkeKeyPair::gen_keypair();
        let message_a =
            encrypt_message_a(vec![], reply.public_key(), receiver.public_key()).unwrap();
        assert_eq!(message_a.len(), 7680);
        let message_b = encrypt_message_b(vec![], &receiver, reply.public_key()).unwrap();
        assert_eq!(message_b.len(), 7680);
    }

    /// This version opens the Messages A and B that payjoin 1.3.0 sent, and finds the PSBTs of
    /// their session in them. It also checks that a receiver with post-quantum support can read
    /// the 1.3.0 Message A.
    ///
    /// The vectors are the stored messages and the session keys of a session between two payjoin
    /// 1.3.0 parties over a local directory.
    #[test]
    fn released_messages_open() {
        use bitcoin::hex::FromHex;
        use bitcoin::Psbt;
        use payjoin_test_utils::{PARSED_ORIGINAL_PSBT, PARSED_PAYJOIN_PROPOSAL};

        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/vectors/payjoin-1.3.0-messages.json"))
                .unwrap();
        let bytes = |name: &str| Vec::<u8>::from_hex(vectors[name].as_str().unwrap()).unwrap();
        let key_pair = |name: &str| {
            HpkeKeyPair::from_secret_key(&HpkeSecretKey::from_bytes(&bytes(name)).unwrap())
        };
        let (receiver, reply) = (key_pair("receiver_sk"), key_pair("reply_sk"));
        let (message_a, message_b) = (bytes("message_a"), bytes("message_b"));
        assert_eq!((message_a.len(), message_b.len()), (7168, 7168));

        let (body, reply_pk) = decrypt_message_a(&message_a, receiver.secret_key()).unwrap();
        assert_eq!(&reply_pk, reply.public_key());
        let psbt = std::str::from_utf8(&body).unwrap().lines().next().unwrap();
        let psbt: Psbt = psbt.parse().unwrap();
        assert_eq!(psbt.unsigned_tx, PARSED_ORIGINAL_PSBT.unsigned_tx);

        // A receiver with post-quantum support must also be able to read this classic message A.
        let mlkem_sk = crate::pq::MlKemSecretKey::generate();
        let (pq_body, pq_reply_pk, reply_secret) =
            crate::pq::decrypt_message_a(&message_a, receiver.secret_key(), &mlkem_sk).unwrap();
        assert_eq!((pq_body, &pq_reply_pk), (body, reply.public_key()));
        assert!(reply_secret.is_none());

        let body = decrypt_message_b(&message_b, receiver.public_key().clone(), reply.secret_key())
            .unwrap();
        let psbt = Psbt::deserialize(&body).unwrap();
        let receiver_input = PARSED_PAYJOIN_PROPOSAL.unsigned_tx.input[1].previous_output;
        assert!(psbt.unsigned_tx.input.iter().any(|i| i.previous_output == receiver_input));
    }

    /// Test that the encrypted payloads are uniform.
    ///
    /// This randomized test will generate a false negative with negligible probability
    /// if all encrypted messages share an identical bit at a given position by chance.
    /// It should fail deterministically if any bit position has a fixed value.
    #[test]
    fn test_encrypted_payload_bit_uniformity() {
        fn generate_messages(count: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
            let mut messages_a = Vec::with_capacity(count);
            let mut messages_b = Vec::with_capacity(count);

            for _ in 0..count {
                let sender_keypair = HpkeKeyPair::gen_keypair();
                let receiver_keypair = HpkeKeyPair::gen_keypair();
                let reply_keypair = HpkeKeyPair::gen_keypair();

                let plaintext_a = vec![0u8; PADDED_PLAINTEXT_A_LENGTH];
                let message_a = encrypt_message_a(
                    plaintext_a,
                    reply_keypair.public_key(),
                    receiver_keypair.public_key(),
                )
                .expect("encryption should work");

                let plaintext_b = vec![0u8; PADDED_PLAINTEXT_B_LENGTH];
                let message_b =
                    encrypt_message_b(plaintext_b, &receiver_keypair, sender_keypair.public_key())
                        .expect("encryption should work");

                messages_a.push(message_a);
                messages_b.push(message_b);
            }

            (messages_a, messages_b)
        }

        /// Compare each message to the first message, XOR the results,
        /// and OR this into an accumulator that starts as all 0x00s.
        fn check_uniformity(messages: Vec<Vec<u8>>) {
            assert!(!messages.is_empty(), "Messages vector should not be empty");
            let reference_message = &messages[0];
            let mut accumulator = vec![0u8; PADDED_MESSAGE_BYTES];

            for message in &messages[1..] {
                assert_eq!(
                    reference_message.len(),
                    message.len(),
                    "Message lengths should be equal"
                );
                for (acc, (&b_ref, &b)) in
                    accumulator.iter_mut().zip(reference_message.iter().zip(message.iter()))
                {
                    *acc |= b_ref ^ b;
                }
            }

            assert!(
                accumulator.iter().all(|&b| b == 0xFF),
                "All bits in the accumulator should be 1"
            );
        }

        let (messages_a, messages_b) = generate_messages(80);
        assert_eq!(messages_a[0].len(), messages_b[0].len());
        check_uniformity(messages_a);
        check_uniformity(messages_b);
    }
}
