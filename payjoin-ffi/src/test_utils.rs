use std::io;
use std::sync::Arc;

use lazy_static::lazy_static;
use payjoin_test_utils::bitcoind::AddressType;
use payjoin_test_utils::{
    bitcoind, EXAMPLE_URL, INVALID_PSBT, ORIGINAL_PSBT, PAYJOIN_PROPOSAL,
    PAYJOIN_PROPOSAL_WITH_SENDER_INFO, QUERY_PARAMS, RECEIVER_INPUT_CONTRIBUTION,
};
use serde_json::Value;
use tokio::runtime::Runtime;
use tokio::sync::Mutex;

lazy_static! {
    static ref RUNTIME: Arc<std::sync::Mutex<Runtime>> =
        Arc::new(std::sync::Mutex::new(Runtime::new().expect("Failed to create Tokio runtime")));
}

#[derive(uniffi::Object)]
pub struct BitcoindEnv {
    pub bitcoind: Arc<BitcoindInstance>,
    pub receiver: Arc<RpcClient>,
    pub sender: Arc<RpcClient>,
}

#[uniffi::export]
impl BitcoindEnv {
    pub fn get_receiver(&self) -> Arc<RpcClient> { self.receiver.clone() }

    pub fn get_sender(&self) -> Arc<RpcClient> { self.sender.clone() }

    pub fn get_bitcoind(&self) -> Arc<BitcoindInstance> { self.bitcoind.clone() }
}

#[derive(uniffi::Object)]
pub struct BitcoindInstance {
    _inner: bitcoind::BitcoinD,
}

#[derive(uniffi::Object)]
pub struct RpcClient {
    inner: bitcoind::Client,
}

#[uniffi::export]
impl RpcClient {
    pub fn call(&self, method: String, params: Vec<Option<String>>) -> Result<String, FfiError> {
        let mut parsed_params: Vec<Value> = params
            .into_iter()
            .map(|param| match param {
                Some(p) => serde_json::from_str(&p).unwrap_or(Value::String(p)),
                None => Value::Null,
            })
            .collect();

        if method == "walletcreatefundedpsbt" {
            self.request_psbt_v0(&mut parsed_params)?;
        }

        let result = self
            .inner
            .call::<Value>(&method, &parsed_params)
            .map_err(|e| FfiError::new(format!("RPC call failed: {e}")))?;

        serde_json::to_string(&result)
            .map_err(|e| FfiError::new(format!("Serialization error: {e}")))
    }
}

/// Bitcoin Core 32 returns a version 2 PSBT from `walletcreatefundedpsbt`
/// unless asked otherwise, and rust-bitcoin only parses version 0.
const PSBT_V2_DEFAULT_CORE_VERSION: u64 = 320000;

/// Index of the `psbt_version` argument of `walletcreatefundedpsbt`, after
/// inputs, outputs, locktime, options, bip32derivs and version.
const PSBT_VERSION_ARG: usize = 6;

impl RpcClient {
    /// Ask a Core 32 or later node for a version 0 PSBT, unless the caller
    /// already chose a PSBT version.
    ///
    /// Older nodes reject the extra arguments, and the bitcoind crate downloads
    /// Core 29 when `BITCOIND_EXE` is unset, so their params are left alone.
    fn request_psbt_v0(&self, params: &mut Vec<Value>) -> Result<(), FfiError> {
        if params.len() > PSBT_VERSION_ARG {
            return Ok(());
        }
        let network_info = self
            .inner
            .call::<Value>("getnetworkinfo", &[])
            .map_err(|e| FfiError::new(format!("RPC call failed: {e}")))?;
        let core_version = network_info["version"]
            .as_u64()
            .ok_or_else(|| FfiError::new("getnetworkinfo returned no version".to_string()))?;
        if core_version >= PSBT_V2_DEFAULT_CORE_VERSION {
            // Unset optional arguments before psbt_version keep their defaults.
            params.resize(PSBT_VERSION_ARG, Value::Null);
            params.push(Value::from(0));
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, uniffi::Error)]
pub enum FfiError {
    #[error("Init error: {0}")]
    InitError(String),
    #[error("Rpc error: {0}")]
    RpcError(String),
    #[error("{0}")]
    Message(String),
}

impl FfiError {
    pub fn new(msg: impl Into<String>) -> Self { FfiError::Message(msg.into()) }
}

#[derive(Debug, thiserror::Error, uniffi::Object)]
#[uniffi::export(Debug, Display)]
#[error(transparent)]
pub struct BoxSendSyncError(#[from] payjoin_test_utils::BoxSendSyncError);

impl From<io::Error> for BoxSendSyncError {
    fn from(err: io::Error) -> Self { payjoin_test_utils::BoxSendSyncError::from(err).into() }
}

#[uniffi::export]
pub fn init_tracing() { payjoin_test_utils::init_tracing(); }

#[derive(uniffi::Object)]
pub struct JoinHandle(
    #[allow(dead_code)]
    Arc<tokio::task::JoinHandle<Result<(), payjoin_test_utils::BoxSendSyncError>>>,
);

#[derive(uniffi::Object)]
pub struct TestServices(pub(crate) Mutex<payjoin_test_utils::TestServices>);

impl From<payjoin_test_utils::TestServices> for TestServices {
    fn from(value: payjoin_test_utils::TestServices) -> Self { Self(Mutex::new(value)) }
}

impl From<TestServices> for payjoin_test_utils::TestServices {
    fn from(value: TestServices) -> Self { value.0.into_inner() }
}

#[uniffi::export]
impl TestServices {
    #[uniffi::constructor]
    pub fn initialize() -> Result<Self, BoxSendSyncError> {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        let service = runtime.block_on(async {
            payjoin_test_utils::TestServices::initialize().await.map_err(|e| {
                eprintln!("Initialization failed: {e}");
                BoxSendSyncError::from(e)
            })
        })?;
        Ok(TestServices(Mutex::new(service)))
    }

    pub fn cert(&self) -> Vec<u8> {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async { self.0.lock().await.cert() })
    }

    pub fn directory_url(&self) -> String {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async { self.0.lock().await.directory_url() })
    }

    pub fn take_directory_handle(&self) -> JoinHandle {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime
            .block_on(async { JoinHandle(Arc::new(self.0.lock().await.take_directory_handle())) })
    }

    pub fn ohttp_relay_url(&self) -> String {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async { self.0.lock().await.ohttp_relay_url() })
    }

    pub fn ohttp_gateway_url(&self) -> String {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async { self.0.lock().await.ohttp_gateway_url() })
    }

    pub fn take_ohttp_relay_handle(&self) -> JoinHandle {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime
            .block_on(async { JoinHandle(Arc::new(self.0.lock().await.take_ohttp_relay_handle())) })
    }

    pub fn wait_for_services_ready(&self) -> Result<(), BoxSendSyncError> {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async {
            self.0
                .lock()
                .await
                .wait_for_services_ready()
                .await
                .map_err(|e| payjoin_test_utils::BoxSendSyncError::from(e).into())
        })
    }

    pub fn fetch_ohttp_keys(&self) -> Result<crate::OhttpKeys, BoxSendSyncError> {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async {
            self.0
                .lock()
                .await
                .fetch_ohttp_keys()
                .await
                .map(Into::into)
                .map_err(|e| payjoin_test_utils::BoxSendSyncError::from(e).into())
        })
    }
}

#[uniffi::export]
pub fn init_bitcoind_sender_receiver() -> Result<Arc<BitcoindEnv>, FfiError> {
    let (bitcoind, receiver, sender) = payjoin_test_utils::init_bitcoind_sender_receiver(
        Some(AddressType::Bech32),
        Some(AddressType::Bech32),
    )
    .map_err(|e| FfiError::InitError(e.to_string()))?;

    Ok(Arc::new(BitcoindEnv {
        bitcoind: Arc::new(BitcoindInstance { _inner: bitcoind }),
        receiver: Arc::new(RpcClient { inner: receiver }),
        sender: Arc::new(RpcClient { inner: sender }),
    }))
}

/// Like [`init_bitcoind_sender_receiver`], but both wallets are funded with
/// Taproot (P2TR) coins.
#[uniffi::export]
pub fn init_bitcoind_sender_receiver_taproot() -> Result<Arc<BitcoindEnv>, FfiError> {
    let (bitcoind, receiver, sender) = payjoin_test_utils::init_bitcoind_sender_receiver(
        Some(AddressType::Bech32m),
        Some(AddressType::Bech32m),
    )
    .map_err(|e| FfiError::InitError(e.to_string()))?;

    Ok(Arc::new(BitcoindEnv {
        bitcoind: Arc::new(BitcoindInstance { _inner: bitcoind }),
        receiver: Arc::new(RpcClient { inner: receiver }),
        sender: Arc::new(RpcClient { inner: sender }),
    }))
}

#[uniffi::export]
pub fn example_url() -> String { EXAMPLE_URL.to_string() }

#[uniffi::export]
pub fn query_params() -> String { QUERY_PARAMS.to_string() }

#[uniffi::export]
pub fn original_psbt() -> String { ORIGINAL_PSBT.to_string() }

#[uniffi::export]
pub fn invalid_psbt() -> String { INVALID_PSBT.to_string() }

#[uniffi::export]
pub fn payjoin_proposal() -> String { PAYJOIN_PROPOSAL.to_string() }

#[uniffi::export]
pub fn payjoin_proposal_with_sender_info() -> String {
    PAYJOIN_PROPOSAL_WITH_SENDER_INFO.to_string()
}

#[uniffi::export]
pub fn receiver_input_contribution() -> String { RECEIVER_INPUT_CONTRIBUTION.to_string() }
