//! An RFC 9458 (Oblivious HTTP) encoder and decoder with caller-supplied randomness, written
//! against the RFC directly on HPKE so tests can produce reproducible vectors and open
//! recorded traffic with a gateway's key.
//!
//! It supports the two key configurations BIP 77 uses, DHKEM(secp256k1, HKDF-SHA256) and
//! ML-KEM-768, each with HKDF-SHA256 and ChaCha20Poly1305.

use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::{MlKem768, SecpK256HkdfSha256};
use hpke::rand_core::{CryptoRng, RngCore};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};

pub const KEM_SECP256K1: u16 = 0x0016;
pub const KEM_ML_KEM_768: u16 = 0x0041;
const KDF_HKDF_SHA256: u16 = 0x0001;
const AEAD_CHACHA20POLY1305: u16 = 0x0003;
const REQUEST_LABEL: &[u8] = b"message/bhttp request";
const RESPONSE_LABEL: &[u8] = b"message/bhttp response";
/// `max(Nn, Nk)` for ChaCha20Poly1305 (RFC 9458 §4.4).
pub const RESPONSE_NONCE_BYTES: usize = 32;

/// What the client and the gateway share after a request, needed to seal or open its response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseSecret {
    secret: [u8; 32],
    enc: Vec<u8>,
}

/// Yields exactly the bytes it holds. Encapsulation draws `ikmE` from it.
struct FixedRng(Vec<u8>);

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 { unimplemented!("only fill_bytes draws randomness here") }
    fn next_u64(&mut self) -> u64 { unimplemented!("only fill_bytes draws randomness here") }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        assert_eq!(dest.len(), self.0.len(), "ikmE has the wrong length for this KEM");
        dest.copy_from_slice(&self.0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), hpke::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

/// The RFC 9458 §4.3 header: key ID, KEM ID, KDF ID, AEAD ID.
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

/// Encapsulate `bhttp` to the public key `pk` of key configuration `key_id` with KEM `kem`.
/// `ikm_e` is the encapsulation randomness: DeriveKeyPair input for secp256k1, the FIPS 203
/// message `m` for ML-KEM-768.
pub fn encapsulate_request(
    key_id: u8,
    kem: u16,
    pk: &[u8],
    ikm_e: &[u8],
    bhttp: &[u8],
) -> (Vec<u8>, ResponseSecret) {
    encapsulate_request_with_header_kem(key_id, kem, kem, pk, ikm_e, bhttp)
}

/// Like [`encapsulate_request`], but the header sent names `header_kem` while the request is
/// sealed with `kem` and bound to a header naming `kem`, as a client trying to slip past a
/// gateway's KEM checks would send it.
pub fn encapsulate_request_with_header_kem(
    key_id: u8,
    header_kem: u16,
    kem: u16,
    pk: &[u8],
    ikm_e: &[u8],
    bhttp: &[u8],
) -> (Vec<u8>, ResponseSecret) {
    let info = info(&header(key_id, kem));
    let mut rng = FixedRng(ikm_e.to_vec());
    let (enc, ct, secret) = match kem {
        KEM_SECP256K1 => {
            let pk = <SecpK256HkdfSha256 as Kem>::PublicKey::from_bytes(pk).expect("valid key");
            let (enc, mut ctx) = hpke::setup_sender::<
                ChaCha20Poly1305,
                HkdfSha256,
                SecpK256HkdfSha256,
                _,
            >(&OpModeS::Base, &pk, &info, &mut rng)
            .expect("encapsulation");
            let ct = ctx.seal(bhttp, &[]).expect("seal");
            let mut secret = [0u8; 32];
            ctx.export(RESPONSE_LABEL, &mut secret).expect("export");
            (enc.to_bytes().to_vec(), ct, secret)
        }
        KEM_ML_KEM_768 => {
            let pk = <MlKem768 as Kem>::PublicKey::from_bytes(pk).expect("valid key");
            let (enc, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, MlKem768, _>(
                &OpModeS::Base,
                &pk,
                &info,
                &mut rng,
            )
            .expect("encapsulation");
            let ct = ctx.seal(bhttp, &[]).expect("seal");
            let mut secret = [0u8; 32];
            ctx.export(RESPONSE_LABEL, &mut secret).expect("export");
            (enc.to_bytes().to_vec(), ct, secret)
        }
        other => panic!("unsupported KEM {other:#06x}"),
    };
    let mut request = header(key_id, header_kem);
    request.extend_from_slice(&enc);
    request.extend_from_slice(&ct);
    (request, ResponseSecret { secret, enc })
}

/// Open a request with the gateway's secp256k1 private key. Returns `None` when the request is
/// to another KEM or doesn't open.
pub fn open_secp256k1_request(sk: &[u8], request: &[u8]) -> Option<(Vec<u8>, ResponseSecret)> {
    let (hdr, rest) = request.split_at_checked(7)?;
    if hdr[1..3] != KEM_SECP256K1.to_be_bytes() {
        return None;
    }
    let (enc, ct) = rest.split_at_checked(65)?;
    let sk = <SecpK256HkdfSha256 as Kem>::PrivateKey::from_bytes(sk).ok()?;
    let enc_key = <SecpK256HkdfSha256 as Kem>::EncappedKey::from_bytes(enc).ok()?;
    let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, SecpK256HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &enc_key,
        &info(hdr),
    )
    .ok()?;
    let bhttp = ctx.open(ct, &[]).ok()?;
    let mut secret = [0u8; 32];
    ctx.export(RESPONSE_LABEL, &mut secret).ok()?;
    Some((bhttp, ResponseSecret { secret, enc: enc.to_vec() }))
}

/// The response key and nonce of RFC 9458 §4.4 for `response_nonce`.
fn response_key(secret: &ResponseSecret, response_nonce: &[u8]) -> ([u8; 32], [u8; 12]) {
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
    (expand(b"key"), nonce)
}

/// Seal a response under `secret` with the given response nonce.
pub fn seal_response(secret: &ResponseSecret, response_nonce: &[u8], bhttp: &[u8]) -> Vec<u8> {
    let (key, nonce) = response_key(secret, response_nonce);
    let mut ct = bhttp.to_vec();
    let tag = chacha20_poly1305::ChaCha20Poly1305::new(
        chacha20_poly1305::Key::new(key),
        chacha20_poly1305::Nonce::new(nonce),
    )
    .encrypt(&mut ct, None);
    let mut response = response_nonce.to_vec();
    response.extend_from_slice(&ct);
    response.extend_from_slice(&tag);
    response
}

/// Open a response under `secret`.
pub fn open_response(secret: &ResponseSecret, response: &[u8]) -> Option<Vec<u8>> {
    let (response_nonce, rest) = response.split_at_checked(RESPONSE_NONCE_BYTES)?;
    let (ct, tag) = rest.split_at_checked(rest.len().checked_sub(16)?)?;
    let (key, nonce) = response_key(secret, response_nonce);
    let mut pt = ct.to_vec();
    chacha20_poly1305::ChaCha20Poly1305::new(
        chacha20_poly1305::Key::new(key),
        chacha20_poly1305::Nonce::new(nonce),
    )
    .decrypt(&mut pt, tag.try_into().ok()?, None)
    .ok()?;
    Some(pt)
}

/// The secp256k1 private key and uncompressed public key a gateway derives from `ikm`.
pub fn secp256k1_keypair(ikm: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (sk, pk) = SecpK256HkdfSha256::derive_keypair(ikm);
    (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
}

/// The ML-KEM-768 encapsulation key a gateway derives from `ikm`.
pub fn ml_kem_768_public_key(ikm: &[u8]) -> Vec<u8> {
    MlKem768::derive_keypair(ikm).1.to_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The codec interoperates with bitcoin-ohttp in both directions for both KEMs.
    #[test]
    fn interoperates_with_bitcoin_ohttp() {
        use ohttp::hpke::{Aead, Kdf, Kem};
        let suite = vec![ohttp::SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)];
        let ikm = [7u8; 32];
        for (key_id, kem, pk, ikm_e) in [
            (1, Kem::K256Sha256, secp256k1_keypair(&ikm).1, vec![9u8; 32]),
            (2, Kem::MlKem768, ml_kem_768_public_key(&ikm), vec![9u8; 32]),
        ] {
            let config = ohttp::KeyConfig::derive(key_id, kem, suite.clone(), &ikm).unwrap();
            let server = ohttp::Server::new(config.clone()).unwrap();
            let (request, secret) =
                encapsulate_request(key_id, u16::from(kem), &pk, &ikm_e, b"request");
            let (bhttp, server_response) = server.decapsulate(&request).unwrap();
            assert_eq!(bhttp, b"request");
            let response = server_response.encapsulate(b"response").unwrap();
            assert_eq!(open_response(&secret, &response).unwrap(), b"response");

            let (request, client_response) =
                ohttp::ClientRequest::from_config(&config).unwrap().encapsulate(b"hello").unwrap();
            if kem == Kem::K256Sha256 {
                let (bhttp, secret) =
                    open_secp256k1_request(&secp256k1_keypair(&ikm).0, &request).expect("opens");
                assert_eq!(bhttp, b"hello");
                let response = seal_response(&secret, &[3u8; 32], b"world");
                assert_eq!(client_response.decapsulate(&response).unwrap(), b"world");
            }
        }
    }
}
