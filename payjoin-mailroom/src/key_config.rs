//! Manage the OHTTP key configuration

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::SymmetricSuite;
use tracing::info;

const KEY_ID: u8 = 1;
const KEM: Kem = Kem::K256Sha256;
const PQ_KEY_ID: u8 = 2;
const PQ_KEM: Kem = Kem::MlKem768;
const SYMMETRIC: &[SymmetricSuite] =
    &[SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)];

/// OHTTP server key configuration
///
/// This is combined so that the test path and the prod path both use the same
/// code. The ServerKeyConfig.ikm is persisted to the configured path, and the
/// server is used to run the directory server.
#[derive(Debug, Clone)]
pub struct ServerKeyConfig {
    ikm: [u8; 32],
    pq_ikm: [u8; 32],
    server: ohttp::Server,
}

impl From<ServerKeyConfig> for ohttp::Server {
    fn from(value: ServerKeyConfig) -> Self { value.server }
}

impl ServerKeyConfig {
    /// The secp256k1 key configuration and, for BIP 77's post-quantum OHTTP, an ML-KEM-768 one.
    fn new(ikm: [u8; 32], pq_ikm: [u8; 32]) -> Result<Self> {
        let configs = vec![
            ohttp::KeyConfig::derive(KEY_ID, KEM, Vec::from(SYMMETRIC), &ikm)?,
            ohttp::KeyConfig::derive(PQ_KEY_ID, PQ_KEM, Vec::from(SYMMETRIC), &pq_ikm)?,
        ];
        Ok(ServerKeyConfig { ikm, pq_ikm, server: ohttp::Server::new_with_configs(configs)? })
    }
}

/// Generate a new OHTTP server key configuration
pub fn gen_ohttp_server_config() -> Result<ServerKeyConfig> {
    ServerKeyConfig::new(
        bitcoin::key::rand::random::<[u8; 32]>(),
        bitcoin::key::rand::random::<[u8; 32]>(),
    )
}

/// Persist an OHTTP Key Configuration to the default path
pub fn persist_new_key_config(ohttp_config: ServerKeyConfig, dir: &Path) -> Result<PathBuf> {
    let classic_path = key_path(dir, KEY_ID);
    write_new_ikm(&classic_path, &ohttp_config.ikm)?;
    write_new_ikm(&key_path(dir, PQ_KEY_ID), &ohttp_config.pq_ikm)?;
    Ok(classic_path)
}

fn write_new_ikm(path: &Path, ikm: &[u8; 32]) -> Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| anyhow!("Failed to create new OHTTP key file: {}", e))?;
    file.write_all(ikm).map_err(|e| anyhow!("Failed to write OHTTP keys to file: {}", e))?;
    info!("Saved OHTTP Key Configuration to {}", path.display());
    Ok(())
}

/// Load the key configurations in `dir`, creating whichever key file is missing.
///
/// A directory created before post-quantum OHTTP has only the secp256k1 key; it gets its
/// ML-KEM-768 key here.
pub fn load_or_create_server_config(dir: &Path) -> Result<ServerKeyConfig> {
    let ikm = load_or_create_ikm(&key_path(dir, KEY_ID))?;
    let pq_ikm = load_or_create_ikm(&key_path(dir, PQ_KEY_ID))?;
    info!("Loaded OHTTP Key Configuration from {}", dir.display());
    ServerKeyConfig::new(ikm, pq_ikm)
}

fn load_or_create_ikm(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        return read_ikm(path);
    }
    let ikm = bitcoin::key::rand::random::<[u8; 32]>();
    write_new_ikm(path, &ikm)?;
    Ok(ikm)
}

fn read_ikm(path: &Path) -> Result<[u8; 32]> {
    let bytes = fs::read(path).map_err(|e| anyhow!("Failed to read OHTTP key file: {}", e))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        anyhow!("OHTTP key file {} has {} bytes, expected 32", path.display(), bytes.len())
    })
}

/// Get the path to the file holding the IKM of key configuration `key_id`
fn key_path(dir: &Path, key_id: u8) -> PathBuf { dir.join(format!("{key_id}.ikm")) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_file_of_the_wrong_size_is_an_error() {
        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        fs::write(key_path(temp_dir.path(), KEY_ID), [0u8; 31]).unwrap();

        let err = load_or_create_server_config(temp_dir.path()).unwrap_err().to_string();
        assert!(err.contains("has 31 bytes, expected 32"), "{err}");
    }

    #[test]
    fn round_trip_server_config() {
        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let ohttp_config = gen_ohttp_server_config().expect("Failed to generate server config");
        let _path = persist_new_key_config(ohttp_config.clone(), temp_dir.path())
            .expect("Failed to persist server config");
        let ohttp_config_again =
            load_or_create_server_config(temp_dir.path()).expect("Failed to read server config");
        assert_eq!(ohttp_config.ikm, ohttp_config_again.ikm);
        assert_eq!(
            ohttp::KeyConfig::encode_list(ohttp_config.server.configs())
                .expect("Failed to encode server config"),
            ohttp::KeyConfig::encode_list(ohttp_config_again.server.configs())
                .expect("Failed to encode server config"),
        );
    }
}
