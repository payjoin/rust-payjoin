pub use error::OhttpError;

pub mod error {
    #[derive(Debug, thiserror::Error, uniffi::Object)]
    #[uniffi::export(Debug, Display)]
    #[error(transparent)]
    pub struct OhttpError(#[from] payjoin::OhttpKeysError);
}

impl From<payjoin::OhttpKeys> for OhttpKeys {
    fn from(value: payjoin::OhttpKeys) -> Self { Self(value, None) }
}
impl From<OhttpKeys> for payjoin::OhttpKeys {
    fn from(value: OhttpKeys) -> Self { value.0 }
}
/// A directory's secp256k1 key configuration and, when the directory offers BIP 77's
/// post-quantum OHTTP, its ML-KEM-768 configuration.
#[derive(Debug, Clone, uniffi::Object)]
pub struct OhttpKeys(payjoin::OhttpKeys, pub(crate) Option<payjoin::PqOhttpKeys>);

#[uniffi::export]
impl OhttpKeys {
    /// Decode an OHTTP KeyConfig, or the key configuration list a directory serves at
    /// `/.well-known/ohttp-gateway?config_list`
    #[uniffi::constructor]
    pub fn decode(bytes: Vec<u8>) -> Result<Self, OhttpError> {
        if let Some(keys) = payjoin::OhttpKeys::from_config_list(&bytes) {
            return Ok(Self(keys, payjoin::PqOhttpKeys::from_config_list(&bytes)));
        }
        payjoin::OhttpKeys::decode(bytes.as_slice()).map(Into::into).map_err(Into::into)
    }
}

use std::sync::Mutex;

#[derive(uniffi::Object)]
pub struct ClientResponse(Mutex<Option<payjoin::OhttpResponse>>);

impl From<&ClientResponse> for payjoin::OhttpResponse {
    fn from(value: &ClientResponse) -> Self {
        let mut data_guard = value.0.lock().unwrap();
        Option::take(&mut *data_guard).expect("ClientResponse moved out of memory")
    }
}

impl From<payjoin::OhttpResponse> for ClientResponse {
    fn from(value: payjoin::OhttpResponse) -> Self { Self(Mutex::new(Some(value))) }
}
