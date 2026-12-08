use std::str::FromStr;
use std::sync::{Arc, RwLock};

pub use error::{
    AddressParseError, BuildReceiverError, CoinSelectionError, InputContributionError,
    InputPairError, JsonReply, OutputSubstitutionError, ProtocolError, PsbtInputError,
    ReceiverCreateRequestError, ReceiverError, SessionError, TransactionParseError,
};
use payjoin::bitcoin::psbt::Psbt;
use payjoin::bitcoin::FeeRate;
use payjoin::persist::{MaybeFatalTransition, NextStateTransition};

use crate::error::ForeignError;
pub use crate::error::{FfiValidationError, ImplementationError, SerdeJsonError};
use crate::ohttp::{OhttpKeys, PqOhttpKeys};
use crate::receive::error::{ReceiverPersistedError, ReceiverReplayError};
use crate::uri::error::FeeRateError;
use crate::validation::{
    validate_amount_sat, validate_expiration_secs, validate_fee_rate_sat_per_kwu_opt,
    validate_fee_rate_sat_per_vb_opt, validate_optional_script, validate_script_bytes,
    validate_script_vec, validate_weight_units, validate_witness_stack,
};
use crate::{ClientResponse, OutputSubstitution, Request};

pub mod error;

macro_rules! impl_save_for_transition {
    ($ty:ident, $next_state:ident) => {
        #[uniffi::export]
        impl $ty {
            pub fn save(
                &self,
                persister: Arc<dyn JsonReceiverSessionPersister>,
            ) -> Result<$next_state, ReceiverPersistedError> {
                let adapter = CallbackPersisterAdapter::new(persister);
                let mut inner = self.0.write().expect("Lock should not be poisoned");

                let value = inner.take().expect("Already saved or moved");

                let res = value
                    .save(&adapter)
                    .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
                Ok(res.into())
            }

            pub async fn save_async(
                &self,
                persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
            ) -> Result<$next_state, ReceiverPersistedError> {
                let adapter = AsyncCallbackPersisterAdapter::new(persister);
                // Extract value while holding the lock, then drop the guard before await
                let value = {
                    let mut inner = self.0.write().expect("Lock should not be poisoned");
                    inner.take().expect("Already saved or moved")
                };

                let res = value
                    .save_async(&adapter)
                    .await
                    .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
                Ok(res.into())
            }
        }
    };
}

enum ReceiverCancelTransition {
    Terminal(payjoin::persist::TerminalTransition<payjoin::receive::v2::SessionEvent, ()>),
    PendingFallback(
        payjoin::persist::NextStateTransition<
            payjoin::receive::v2::SessionEvent,
            payjoin::receive::v2::Receiver<payjoin::receive::v2::PendingFallback>,
        >,
    ),
    MaybePendingFallback(
        payjoin::persist::MaybeTerminalTransition<
            payjoin::receive::v2::SessionEvent,
            payjoin::receive::v2::Receiver<payjoin::receive::v2::PendingFallback>,
        >,
    ),
}

/// A transition produced by cancelling a receiver session.
#[derive(uniffi::Object)]
pub struct CancelTransition {
    transition: RwLock<Option<ReceiverCancelTransition>>,
}

#[uniffi::export]
impl CancelTransition {
    /// Persist the cancellation and return pending fallback handling if needed.
    pub fn save(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersister>,
    ) -> Result<Option<Arc<ReceiverPendingFallback>>, ReceiverPersistedError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.transition.write().expect("Lock should not be poisoned");
        let value = inner.take().expect("Already saved or moved");
        match value {
            ReceiverCancelTransition::Terminal(transition) => {
                transition
                    .save(&adapter)
                    .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
                Ok(None)
            }
            ReceiverCancelTransition::PendingFallback(transition) => {
                let pending_fallback = transition
                    .save(&adapter)
                    .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
                Ok(Some(Arc::new(pending_fallback.into())))
            }
            ReceiverCancelTransition::MaybePendingFallback(transition) => {
                let pending_fallback = transition
                    .save(&adapter)
                    .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
                Ok(pending_fallback.map(|pending_fallback| Arc::new(pending_fallback.into())))
            }
        }
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
    ) -> Result<Option<Arc<ReceiverPendingFallback>>, ReceiverPersistedError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.transition.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };
        match value {
            ReceiverCancelTransition::Terminal(transition) => {
                transition
                    .save_async(&adapter)
                    .await
                    .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
                Ok(None)
            }
            ReceiverCancelTransition::PendingFallback(transition) => {
                let pending_fallback = transition
                    .save_async(&adapter)
                    .await
                    .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
                Ok(Some(Arc::new(pending_fallback.into())))
            }
            ReceiverCancelTransition::MaybePendingFallback(transition) => {
                let pending_fallback = transition
                    .save_async(&adapter)
                    .await
                    .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
                Ok(pending_fallback.map(|pending_fallback| Arc::new(pending_fallback.into())))
            }
        }
    }
}

macro_rules! impl_terminal_cancel_for_receiver {
    ($ty:ident) => {
        #[uniffi::export]
        impl $ty {
            /// Cancel the Payjoin session immediately.
            ///
            /// Returns an [`CancelTransition`] that, once persisted, closes the
            /// the receiver session.
            pub fn cancel(&self) -> CancelTransition {
                let transition = self.0.clone().cancel();
                CancelTransition {
                    transition: RwLock::new(Some(ReceiverCancelTransition::Terminal(transition))),
                }
            }
        }
    };
}

macro_rules! impl_pending_fallback_cancel_for_receiver {
    ($ty:ident) => {
        #[uniffi::export]
        impl $ty {
            /// Cancel the Payjoin session and return pending fallback handling.
            ///
            /// Returns an [`CancelTransition`] that, once persisted, yields a
            /// [`ReceiverPendingFallback`].
            pub fn cancel(&self) -> CancelTransition {
                let transition = self.0.clone().cancel();
                CancelTransition {
                    transition: RwLock::new(Some(ReceiverCancelTransition::PendingFallback(
                        transition,
                    ))),
                }
            }
        }
    };
}

/// Decode a consensus-encoded transaction, rejecting trailing bytes.
fn decode_transaction(tx: &[u8]) -> Result<payjoin::bitcoin::Transaction, TransactionParseError> {
    payjoin::bitcoin::consensus::deserialize(tx)
        .map_err(|e| TransactionParseError::InvalidTransaction(e.to_string()))
}

macro_rules! impl_resolution_for_receiver {
    ($ty:ident) => {
        #[uniffi::export]
        impl $ty {
            /// Classify a consensus-encoded transaction against this session's
            /// Payjoin proposal and fallback transaction.
            ///
            /// Call this with each transaction the wallet receives. Signatures
            /// are not verified, so pass only transactions seen on the network.
            /// If several transactions spend the sender's inputs, classify the
            /// one with the most confirmations.
            ///
            /// Returns a [`Resolution`] holding the classification of `tx`,
            /// read with [`resolved_by`](Resolution::resolved_by), if it
            /// spends any of the sender's original inputs, or `None` if it
            /// spends none of them. Pass the [`Resolution`] to
            /// [`close_session`](Self::close_session) once `tx` has enough
            /// confirmations to close the session with finality.
            pub fn classify_tx(
                &self,
                tx: Vec<u8>,
            ) -> Result<Option<Arc<Resolution>>, TransactionParseError> {
                let tx = decode_transaction(&tx)?;
                Ok(self.0.classify_tx(&tx).map(|resolution| Arc::new(Resolution(resolution))))
            }

            /// Close the Payjoin session.
            ///
            /// Call this with the [`Resolution`] returned by
            /// [`classify_tx`](Self::classify_tx) once its transaction has
            /// enough confirmations.
            ///
            /// The recorded [`ReceiverSessionOutcome`] says whether the receiver
            /// completed its side of the Payjoin protocol and sent the Payjoin
            /// proposal, not which transaction resolved the session. It is
            /// `PayjoinProposalSent` if the proposal was posted or the Payjoin
            /// resolved the session, and `Aborted` otherwise. The session does
            /// not persist the [`ResolvedBy`] classification.
            ///
            /// Returns a [`CloseTransition`] that, once persisted, closes the
            /// receiver session.
            pub fn close_session(&self, resolution: Arc<Resolution>) -> CloseTransition {
                CloseTransition::new(
                    payjoin::receive::v2::ReceiveSession::$ty(self.0.clone())
                        .close(resolution.0.clone()),
                )
            }
        }
    };
}

impl_terminal_cancel_for_receiver!(Initialized);
impl_terminal_cancel_for_receiver!(UncheckedOriginalPayload);
impl_pending_fallback_cancel_for_receiver!(MaybeInputsOwned);
impl_pending_fallback_cancel_for_receiver!(MaybeInputsSeen);
impl_pending_fallback_cancel_for_receiver!(OutputsUnknown);
impl_pending_fallback_cancel_for_receiver!(WantsOutputs);
impl_pending_fallback_cancel_for_receiver!(WantsInputs);
impl_pending_fallback_cancel_for_receiver!(WantsFeeRange);
impl_pending_fallback_cancel_for_receiver!(ProvisionalProposal);
impl_pending_fallback_cancel_for_receiver!(PayjoinProposal);
impl_pending_fallback_cancel_for_receiver!(Monitor);

impl_resolution_for_receiver!(MaybeInputsOwned);
impl_resolution_for_receiver!(MaybeInputsSeen);
impl_resolution_for_receiver!(OutputsUnknown);
impl_resolution_for_receiver!(WantsOutputs);
impl_resolution_for_receiver!(WantsInputs);
impl_resolution_for_receiver!(WantsFeeRange);
impl_resolution_for_receiver!(ProvisionalProposal);
impl_resolution_for_receiver!(PayjoinProposal);
impl_resolution_for_receiver!(Monitor);

#[uniffi::export]
impl HasReplyableError {
    /// Cancel the Payjoin session without posting the receiver error response.
    ///
    /// Returns an [`CancelTransition`] that, once persisted, yields either
    /// a [`ReceiverPendingFallback`] if current session has validated fallback tx,
    /// or otherwise closes the session.
    pub fn cancel(&self) -> CancelTransition {
        let transition = self.0.clone().cancel();
        CancelTransition {
            transition: RwLock::new(Some(ReceiverCancelTransition::MaybePendingFallback(
                transition,
            ))),
        }
    }
}

#[derive(Debug, Clone, uniffi::Object)]
pub struct ReceiverSessionEvent(payjoin::receive::v2::SessionEvent);

impl From<payjoin::receive::v2::SessionEvent> for ReceiverSessionEvent {
    fn from(event: payjoin::receive::v2::SessionEvent) -> Self { Self(event) }
}

impl From<ReceiverSessionEvent> for payjoin::receive::v2::SessionEvent {
    fn from(event: ReceiverSessionEvent) -> Self { event.0 }
}

#[uniffi::export]
impl ReceiverSessionEvent {
    pub fn to_json(&self) -> Result<String, SerdeJsonError> {
        serde_json::to_string(&self.0).map_err(Into::into)
    }

    #[uniffi::constructor]
    pub fn from_json(json: String) -> Result<Self, SerdeJsonError> {
        let event: payjoin::receive::v2::SessionEvent = serde_json::from_str(&json)?;
        Ok(ReceiverSessionEvent(event))
    }
}

#[derive(Clone, uniffi::Object)]
pub struct ReceiverSessionOutcome {
    inner: payjoin::receive::v2::SessionOutcome,
}

impl From<payjoin::receive::v2::SessionOutcome> for ReceiverSessionOutcome {
    fn from(value: payjoin::receive::v2::SessionOutcome) -> Self { Self { inner: value } }
}

impl From<ReceiverSessionOutcome> for payjoin::receive::v2::SessionOutcome {
    fn from(value: ReceiverSessionOutcome) -> Self { value.inner }
}

#[derive(Clone, uniffi::Enum)]
pub enum ReceiveSession {
    Initialized { inner: Arc<Initialized> },
    UncheckedOriginalPayload { inner: Arc<UncheckedOriginalPayload> },
    MaybeInputsOwned { inner: Arc<MaybeInputsOwned> },
    MaybeInputsSeen { inner: Arc<MaybeInputsSeen> },
    OutputsUnknown { inner: Arc<OutputsUnknown> },
    WantsOutputs { inner: Arc<WantsOutputs> },
    WantsInputs { inner: Arc<WantsInputs> },
    WantsFeeRange { inner: Arc<WantsFeeRange> },
    ProvisionalProposal { inner: Arc<ProvisionalProposal> },
    PayjoinProposal { inner: Arc<PayjoinProposal> },
    HasReplyableError { inner: Arc<HasReplyableError> },
    Monitor { inner: Arc<Monitor> },
    ReceiverPendingFallback { inner: Arc<ReceiverPendingFallback> },
    Closed { inner: Arc<ReceiverSessionOutcome> },
}

impl From<payjoin::receive::v2::ReceiveSession> for ReceiveSession {
    fn from(value: payjoin::receive::v2::ReceiveSession) -> Self {
        use payjoin::receive::v2::ReceiveSession;
        match value {
            ReceiveSession::Initialized(inner) =>
                Self::Initialized { inner: Arc::new(inner.into()) },
            ReceiveSession::UncheckedOriginalPayload(inner) =>
                Self::UncheckedOriginalPayload { inner: Arc::new(inner.into()) },
            ReceiveSession::MaybeInputsOwned(inner) =>
                Self::MaybeInputsOwned { inner: Arc::new(inner.into()) },
            ReceiveSession::MaybeInputsSeen(inner) =>
                Self::MaybeInputsSeen { inner: Arc::new(inner.into()) },
            ReceiveSession::OutputsUnknown(inner) =>
                Self::OutputsUnknown { inner: Arc::new(inner.into()) },
            ReceiveSession::WantsOutputs(inner) =>
                Self::WantsOutputs { inner: Arc::new(inner.into()) },
            ReceiveSession::WantsInputs(inner) =>
                Self::WantsInputs { inner: Arc::new(inner.into()) },
            ReceiveSession::WantsFeeRange(inner) =>
                Self::WantsFeeRange { inner: Arc::new(inner.into()) },
            ReceiveSession::ProvisionalProposal(inner) =>
                Self::ProvisionalProposal { inner: Arc::new(inner.into()) },
            ReceiveSession::PayjoinProposal(inner) =>
                Self::PayjoinProposal { inner: Arc::new(inner.into()) },
            ReceiveSession::HasReplyableError(inner) =>
                Self::HasReplyableError { inner: Arc::new(inner.into()) },
            ReceiveSession::Monitor(inner) => Self::Monitor { inner: Arc::new(inner.into()) },
            ReceiveSession::PendingFallback(inner) =>
                Self::ReceiverPendingFallback { inner: Arc::new(inner.into()) },
            ReceiveSession::Closed(session_outcome) =>
                Self::Closed { inner: Arc::new(session_outcome.into()) },
        }
    }
}

#[derive(uniffi::Object)]
pub struct ReplayResult {
    state: ReceiveSession,
    session_history: ReceiverSessionHistory,
}

#[uniffi::export]
impl ReplayResult {
    pub fn state(&self) -> ReceiveSession { self.state.clone() }

    pub fn session_history(&self) -> ReceiverSessionHistory { self.session_history.clone() }
}

/// Classify a consensus-encoded transaction against a receiver session's
/// Payjoin proposal and fallback transaction.
///
/// Call this with each transaction the wallet receives. Signatures are not
/// verified, so pass only transactions seen on the network. If several
/// transactions spend the sender's inputs, classify the one with the most
/// confirmations.
///
/// Returns a [`Resolution`] holding the classification of `tx`, read with
/// [`resolved_by`](Resolution::resolved_by), if it spends any of the sender's
/// original inputs, or `None` if it spends none of them or this session's
/// current state does not support classification. Pass the [`Resolution`] to
/// [`close_receiver_session`] once `tx` has enough confirmations to close the
/// session with finality.
#[uniffi::export]
pub fn classify_receiver_tx(
    session: ReceiveSession,
    tx: Vec<u8>,
) -> Result<Option<Arc<Resolution>>, TransactionParseError> {
    let tx = decode_transaction(&tx)?;
    Ok(core_session(session).classify_tx(&tx).map(|resolution| Arc::new(Resolution(resolution))))
}

/// Close a receiver session.
///
/// Call this with the [`Resolution`] returned by [`classify_receiver_tx`]
/// once its transaction has enough confirmations.
///
/// Returns a [`CloseTransition`] that, once persisted, closes the receiver
/// session.
#[uniffi::export]
pub fn close_receiver_session(
    session: ReceiveSession,
    resolution: Arc<Resolution>,
) -> CloseTransition {
    CloseTransition::new(core_session(session).close(resolution.0.clone()))
}

fn core_session(session: ReceiveSession) -> payjoin::receive::v2::ReceiveSession {
    use payjoin::receive::v2::ReceiveSession as Core;
    match session {
        ReceiveSession::Initialized { inner } => Core::Initialized(inner.0.clone()),
        ReceiveSession::UncheckedOriginalPayload { inner } =>
            Core::UncheckedOriginalPayload(inner.0.clone()),
        ReceiveSession::MaybeInputsOwned { inner } => Core::MaybeInputsOwned(inner.0.clone()),
        ReceiveSession::MaybeInputsSeen { inner } => Core::MaybeInputsSeen(inner.0.clone()),
        ReceiveSession::OutputsUnknown { inner } => Core::OutputsUnknown(inner.0.clone()),
        ReceiveSession::WantsOutputs { inner } => Core::WantsOutputs(inner.0.clone()),
        ReceiveSession::WantsInputs { inner } => Core::WantsInputs(inner.0.clone()),
        ReceiveSession::WantsFeeRange { inner } => Core::WantsFeeRange(inner.0.clone()),
        ReceiveSession::ProvisionalProposal { inner } => Core::ProvisionalProposal(inner.0.clone()),
        ReceiveSession::PayjoinProposal { inner } => Core::PayjoinProposal(inner.0.clone()),
        ReceiveSession::HasReplyableError { inner } => Core::HasReplyableError(inner.0.clone()),
        ReceiveSession::Monitor { inner } => Core::Monitor(inner.0.clone()),
        ReceiveSession::ReceiverPendingFallback { inner } =>
            Core::PendingFallback(inner.0.as_ref().clone()),
        ReceiveSession::Closed { inner } => Core::Closed(inner.inner.clone()),
    }
}

#[uniffi::export]
pub fn replay_receiver_event_log(
    persister: Arc<dyn JsonReceiverSessionPersister>,
) -> Result<ReplayResult, ReceiverReplayError> {
    let adapter = CallbackPersisterAdapter::new(persister);
    let (state, session_history) = payjoin::receive::v2::replay_event_log(&adapter)?;
    Ok(ReplayResult { state: state.into(), session_history: session_history.into() })
}

#[uniffi::export]
pub async fn replay_receiver_event_log_async(
    persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
) -> Result<ReplayResult, ReceiverReplayError> {
    let adapter = AsyncCallbackPersisterAdapter::new(persister);
    let (state, session_history) = payjoin::receive::v2::replay_event_log_async(&adapter).await?;
    Ok(ReplayResult { state: state.into(), session_history: session_history.into() })
}

/// Represents the status of a session that can be inferred from the information in the session
/// event log.
#[derive(uniffi::Object)]
pub struct ReceiverSessionStatus(payjoin::receive::v2::SessionStatus);

impl From<payjoin::receive::v2::SessionStatus> for ReceiverSessionStatus {
    fn from(value: payjoin::receive::v2::SessionStatus) -> Self { Self(value) }
}

impl From<ReceiverSessionStatus> for payjoin::receive::v2::SessionStatus {
    fn from(value: ReceiverSessionStatus) -> Self { value.0 }
}

#[derive(Clone, uniffi::Object)]
pub struct ReceiverSessionHistory(pub payjoin::receive::v2::SessionHistory);

impl From<payjoin::receive::v2::SessionHistory> for ReceiverSessionHistory {
    fn from(value: payjoin::receive::v2::SessionHistory) -> Self { Self(value) }
}

#[uniffi::export]
impl ReceiverSessionHistory {
    /// Receiver session Payjoin URI
    pub fn pj_uri(&self) -> Arc<crate::PjUri> { Arc::new(self.0.pj_uri().into()) }

    /// Fallback transaction from the session if present
    pub fn fallback_tx(&self) -> Option<Vec<u8>> {
        self.0.fallback_tx().map(|tx| payjoin::bitcoin::consensus::encode::serialize(&tx))
    }

    /// Helper method to query the current status of the session.
    pub fn status(&self) -> ReceiverSessionStatus { self.0.status().into() }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct InitialReceiveTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::NextStateTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>,
                >,
            >,
        >,
    >,
);

#[uniffi::export]
impl InitialReceiveTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersister>,
    ) -> Result<Initialized, ForeignError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.0.write().expect("Lock should not be poisoned");

        let value = inner.take().expect("Already saved or moved");

        let res = value.save(&adapter)?;
        Ok(res.into())
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
    ) -> Result<Initialized, ForeignError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.0.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };

        let res = value.save_async(&adapter).await?;
        Ok(res.into())
    }
}

/// A builder for a BIP 77 (v2) receiver session.
///
/// It takes the address to be paid, the directory the session runs over and that directory's
/// OHTTP keys, and [`ReceiverBuilder::build`] makes a classic session. To offer BIP 77's
/// post-quantum layer instead, pass the directory's [`PqOhttpKeys`] to
/// [`ReceiverBuilder::with_post_quantum`], which gives back the session's
/// [`InitialReceiveTransition`] once the receiver's key message is stored. Set the amount,
/// expiration and maximum fee rate before that call.
#[derive(Clone, Debug, uniffi::Object)]
pub struct ReceiverBuilder(payjoin::receive::v2::ReceiverBuilder);

/// Primitive representation of a transaction output for the FFI boundary.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, uniffi::Record)]
pub struct TxOut {
    /// Amount in satoshis.
    pub value_sat: u64,
    /// Raw scriptPubKey bytes.
    pub script_pubkey: Vec<u8>,
}

impl TxOut {
    fn into_core(self) -> Result<payjoin::bitcoin::TxOut, FfiValidationError> {
        let value = validate_amount_sat(self.value_sat)?;
        let script_pubkey = validate_script_vec("script_pubkey", self.script_pubkey, false)?;
        Ok(payjoin::bitcoin::TxOut { value, script_pubkey })
    }
}

impl From<payjoin::bitcoin::TxOut> for TxOut {
    fn from(value: payjoin::bitcoin::TxOut) -> Self {
        TxOut { value_sat: value.value.to_sat(), script_pubkey: value.script_pubkey.into_bytes() }
    }
}

/// Primitive representation of a transaction input for the FFI boundary.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, uniffi::Record)]
pub struct TxIn {
    pub previous_output: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

impl TxIn {
    fn into_core(self) -> Result<payjoin::bitcoin::TxIn, InputPairError> {
        validate_script_bytes("script_sig", &self.script_sig, true)?;
        validate_witness_stack(&self.witness)?;
        let previous_output = self.previous_output.into_core()?;
        Ok(payjoin::bitcoin::TxIn {
            previous_output,
            script_sig: payjoin::bitcoin::ScriptBuf::from_bytes(self.script_sig),
            sequence: payjoin::bitcoin::Sequence(self.sequence),
            witness: self.witness.into(),
        })
    }
}

/// Primitive representation of an outpoint for the FFI boundary.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, uniffi::Record)]
pub struct OutPoint {
    /// Hex-encoded txid (big-endian).
    pub txid: String,
    /// Output index.
    pub vout: u32,
}

impl From<payjoin::bitcoin::OutPoint> for OutPoint {
    fn from(value: payjoin::bitcoin::OutPoint) -> Self {
        OutPoint { txid: value.txid.to_string(), vout: value.vout }
    }
}

impl OutPoint {
    fn into_core(self) -> Result<payjoin::bitcoin::OutPoint, InputPairError> {
        let txid = payjoin::bitcoin::Txid::from_str(&self.txid)
            .map_err(|_| InputPairError::invalid_outpoint(self.txid, self.vout))?;
        Ok(payjoin::bitcoin::OutPoint { txid, vout: self.vout })
    }
}

/// Primitive representation of a PSBT input for the FFI boundary.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, uniffi::Record)]
pub struct PsbtInput {
    pub witness_utxo: Option<TxOut>,
    pub redeem_script: Option<Vec<u8>>,
    pub witness_script: Option<Vec<u8>>,
}

impl PsbtInput {
    fn into_core(self) -> Result<payjoin::bitcoin::psbt::Input, InputPairError> {
        let witness_utxo = self
            .witness_utxo
            .map(|utxo| utxo.into_core())
            .transpose()
            .map_err(InputPairError::from)?;
        let redeem_script = validate_optional_script("redeem_script", self.redeem_script)?;
        let witness_script = validate_optional_script("witness_script", self.witness_script)?;
        Ok(payjoin::bitcoin::psbt::Input {
            witness_utxo,
            redeem_script,
            witness_script,
            ..Default::default()
        })
    }
}

/// Primitive representation of a weight measurement.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, uniffi::Record)]
pub struct Weight {
    pub weight_units: u64,
}

impl Weight {
    fn into_core(self) -> Result<payjoin::bitcoin::Weight, FfiValidationError> {
        validate_weight_units(self.weight_units)
    }
}

impl From<payjoin::bitcoin::Weight> for Weight {
    fn from(value: payjoin::bitcoin::Weight) -> Self { Weight { weight_units: value.to_wu() } }
}

#[uniffi::export]
impl ReceiverBuilder {
    /// Creates a new [`Initialized`] with the provided parameters.
    ///
    /// # Parameters
    /// - `address`: The Bitcoin address for the payjoin session.
    /// - `directory`: The URL of the store-and-forward payjoin directory.
    /// - `ohttp_keys`: The OHTTP keys used for encrypting and decrypting HTTP requests and responses.
    ///
    /// # References
    /// - [BIP 77: Payjoin Version 2: Serverless Payjoin](https://github.com/bitcoin/bips/blob/master/bip-0077.md)
    #[uniffi::constructor]
    pub fn new(
        address: String,
        directory: String,
        ohttp_keys: Arc<OhttpKeys>,
    ) -> Result<Self, BuildReceiverError> {
        let parsed_address = payjoin::bitcoin::Address::from_str(address.as_str())
            .map_err(BuildReceiverError::from)?
            .assume_checked();
        Ok(Self(
            payjoin::receive::v2::ReceiverBuilder::new(
                parsed_address,
                directory,
                Arc::unwrap_or_clone(ohttp_keys).into(),
            )
            .map_err(BuildReceiverError::from)?,
        ))
    }

    pub fn with_amount(&self, amount_sats: u64) -> Result<Self, FfiValidationError> {
        let amount = validate_amount_sat(amount_sats)?;
        Ok(Self(self.0.clone().with_amount(amount)))
    }

    pub fn with_expiration(&self, expiration_secs: u64) -> Result<Self, FfiValidationError> {
        let expiration = validate_expiration_secs(expiration_secs)?;
        Ok(Self(self.0.clone().with_expiration(expiration)))
    }

    /// Set the maximum effective fee rate the receiver is willing to pay for their own input/output contributions
    pub fn with_max_fee_rate(
        &self,
        max_effective_fee_rate_sat_per_vb: u64,
    ) -> Result<Self, FeeRateError> {
        let fee_rate = FeeRate::from_sat_per_vb(max_effective_fee_rate_sat_per_vb)
            .ok_or_else(|| FeeRateError::overflow(max_effective_fee_rate_sat_per_vb))?;
        Ok(Self(self.0.clone().with_max_fee_rate(fee_rate)))
    }

    /// Construct an OHTTP encapsulated request for the directory's key configuration list, to
    /// learn whether it offers post-quantum OHTTP.
    ///
    /// The request goes over classic OHTTP to the keys this builder was given and names nothing
    /// specific to the session. Pass the response to
    /// [`ReceiverBuilder::process_pq_config_response`].
    pub fn create_pq_config_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestResponse, ReceiverCreateRequestError> {
        self.0
            .create_pq_config_request(ohttp_relay)
            .map(|(req, ctx)| RequestResponse {
                request: req.into(),
                client_response: Arc::new(ctx.into()),
            })
            .map_err(Into::into)
    }

    /// Process the directory's key configuration list.
    ///
    /// Returns the keys to pass to [`ReceiverBuilder::with_post_quantum`], or `None` if the
    /// directory offers no post-quantum configuration, in which case the session can only be
    /// classic.
    pub fn process_pq_config_response(
        &self,
        body: &[u8],
        ctx: &ClientResponse,
    ) -> Result<Option<Arc<PqOhttpKeys>>, ReceiverError> {
        self.0
            .process_pq_config_response(body, ctx.into())
            .map(|keys| keys.map(|keys| Arc::new(keys.into())))
            .map_err(|e| ReceiverError::Protocol(Arc::new(e.into())))
    }

    /// Offer BIP 77's post-quantum layer in this session, committing the receiver key in the
    /// Payjoin URI to a fresh ML-KEM-768 key and to the directory's post-quantum configuration.
    ///
    /// The returned [`PqReceiverBuilder`] stores the receiver's key message at the directory and
    /// then gives back the session's initial state transition, which keeps this builder's amount,
    /// expiration and maximum fee rate. Senders that don't use the layer can still pay its Payjoin
    /// URI. A session built without this call is classic.
    pub fn with_post_quantum(&self, pq_ohttp_keys: &PqOhttpKeys) -> PqReceiverBuilder {
        PqReceiverBuilder(self.0.clone().with_post_quantum(pq_ohttp_keys.0.clone()))
    }

    pub fn build(&self) -> InitialReceiveTransition {
        InitialReceiveTransition(Arc::new(RwLock::new(Some(self.0.clone().build()))))
    }
}

/// A receiver session that offers BIP 77's post-quantum layer, before its key message is stored
/// at the directory.
///
/// Returned by [`ReceiverBuilder::with_post_quantum`]. Nothing is persisted until the key message
/// is stored, so an interrupted exchange starts over with a new [`ReceiverBuilder`].
#[derive(Clone, Debug, uniffi::Object)]
pub struct PqReceiverBuilder(payjoin::receive::v2::PqReceiverBuilder);

/// The outcome of [`PqReceiverBuilder::process_key_response`].
#[derive(uniffi::Enum)]
pub enum PqKeyPostStep {
    /// The directory stored the key message. Saving the transition starts a session whose
    /// Payjoin URI offers the post-quantum layer.
    Stored { inner: Arc<InitialReceiveTransition> },
    /// The exchange failed in a way another request may cure, such as a server error status or a
    /// response that failed OHTTP decapsulation, which the relay may have caused. Ask again with
    /// the same [`PqReceiverBuilder`].
    Retry { inner: Arc<ProtocolError> },
}

#[uniffi::export]
impl PqReceiverBuilder {
    /// Construct an OHTTP encapsulated POST request that stores the key message at the directory.
    ///
    /// The key message is the same every time, so posting it again is harmless.
    pub fn create_key_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestResponse, ReceiverCreateRequestError> {
        self.0
            .create_key_request(ohttp_relay)
            .map(|(req, ctx)| RequestResponse {
                request: req.into(),
                client_response: Arc::new(ctx.into()),
            })
            .map_err(Into::into)
    }

    /// Process the directory's response to the key message request.
    ///
    /// An error is fatal: asking again would get the same answer. An error that another request
    /// may cure is returned in [`PqKeyPostStep::Retry`].
    pub fn process_key_response(
        &self,
        body: &[u8],
        ctx: &ClientResponse,
    ) -> Result<PqKeyPostStep, ReceiverError> {
        use payjoin::receive::v2::PqKeyPostStep as Step;
        let step = self
            .0
            .clone()
            .process_key_response(body, ctx.into())
            .map_err(|e| ReceiverError::Protocol(Arc::new(e.into())))?;
        Ok(match step {
            Step::Stored(transition) => PqKeyPostStep::Stored {
                inner: Arc::new(InitialReceiveTransition(Arc::new(RwLock::new(Some(transition))))),
            },
            Step::Retry(_, e) => PqKeyPostStep::Retry { inner: Arc::new(e.into()) },
        })
    }
}

impl From<payjoin::receive::v2::ReceiverBuilder> for ReceiverBuilder {
    fn from(value: payjoin::receive::v2::ReceiverBuilder) -> Self { Self(value) }
}

impl From<ReceiverBuilder> for payjoin::receive::v2::ReceiverBuilder {
    fn from(value: ReceiverBuilder) -> Self { value.0 }
}

#[derive(Clone, Debug, uniffi::Object)]
pub struct Initialized(payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>);

impl From<Initialized> for payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized> {
    fn from(value: Initialized) -> Self { value.0 }
}

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>> for Initialized {
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct InitializedTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::MaybeFatalTransitionWithNoResults<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::UncheckedOriginalPayload>,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>,
                    payjoin::receive::ProtocolError,
                >,
            >,
        >,
    >,
);

#[uniffi::export]
impl InitializedTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersister>,
    ) -> Result<InitializedTransitionOutcome, ReceiverPersistedError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.0.write().expect("Lock should not be poisoned");

        let value = inner.take().expect("Already saved or moved");

        let res = value.save(&adapter).map_err(ReceiverPersistedError::from)?;
        Ok(res.into())
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
    ) -> Result<InitializedTransitionOutcome, ReceiverPersistedError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.0.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };

        let res = value.save_async(&adapter).await.map_err(ReceiverPersistedError::from)?;
        Ok(res.into())
    }
}

#[derive(uniffi::Enum)]
pub enum InitializedTransitionOutcome {
    Progress { inner: Arc<UncheckedOriginalPayload> },
    Stasis { inner: Arc<Initialized> },
}

impl
    From<
        payjoin::persist::OptionalTransitionOutcome<
            payjoin::receive::v2::Receiver<payjoin::receive::v2::UncheckedOriginalPayload>,
            payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>,
        >,
    > for InitializedTransitionOutcome
{
    fn from(
        value: payjoin::persist::OptionalTransitionOutcome<
            payjoin::receive::v2::Receiver<payjoin::receive::v2::UncheckedOriginalPayload>,
            payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>,
        >,
    ) -> Self {
        match value {
            payjoin::persist::OptionalTransitionOutcome::Progress(payload) =>
                Self::Progress { inner: Arc::new(payload.into()) },
            payjoin::persist::OptionalTransitionOutcome::Stasis(state) =>
                Self::Stasis { inner: Arc::new(state.into()) },
        }
    }
}

#[derive(uniffi::Record)]
pub struct RequestResponse {
    pub request: Request,
    pub client_response: Arc<ClientResponse>,
}

#[uniffi::export]
impl Initialized {
    /// Construct an OHTTP encapsulated GET request, polling the mailbox for the Original PSBT
    pub fn create_poll_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestResponse, ReceiverCreateRequestError> {
        self.0
            .create_poll_request(ohttp_relay)
            .map(|(req, ctx)| RequestResponse {
                request: req.into(),
                client_response: Arc::new(ctx.into()),
            })
            .map_err(Into::into)
    }

    /// Process the polling response from the directory.
    ///
    /// Returns an [`InitializedTransition`] that, once persisted, yields either
    /// an [`UncheckedOriginalPayload`] if the sender's Original PSBT is available,
    /// or [`Initialized`] if no proposal has arrived yet.
    pub fn process_response(&self, body: &[u8], ctx: &ClientResponse) -> InitializedTransition {
        InitializedTransition(Arc::new(RwLock::new(Some(
            self.0.clone().process_response(body, ctx.into()),
        ))))
    }

    /// Build a V2 Payjoin URI from the receiver's context
    pub fn pj_uri(&self) -> crate::PjUri {
        <Self as Into<payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>>>::into(
            self.clone(),
        )
        .pj_uri()
        .into()
    }
}

#[derive(Clone, uniffi::Object)]
pub struct UncheckedOriginalPayload(
    payjoin::receive::v2::Receiver<payjoin::receive::v2::UncheckedOriginalPayload>,
);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::UncheckedOriginalPayload>>
    for UncheckedOriginalPayload
{
    fn from(
        value: payjoin::receive::v2::Receiver<payjoin::receive::v2::UncheckedOriginalPayload>,
    ) -> Self {
        Self(value)
    }
}

impl From<UncheckedOriginalPayload>
    for payjoin::receive::v2::Receiver<payjoin::receive::v2::UncheckedOriginalPayload>
{
    fn from(value: UncheckedOriginalPayload) -> Self { value.0 }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct UncheckedOriginalPayloadTransition(
    Arc<
        RwLock<
            Option<
                MaybeFatalTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsOwned>,
                    payjoin::receive::Error,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::UncheckedOriginalPayload>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(UncheckedOriginalPayloadTransition, MaybeInputsOwned);

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct AssumeInteractiveTransition(
    Arc<
        RwLock<
            Option<
                NextStateTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsOwned>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(AssumeInteractiveTransition, MaybeInputsOwned);

/// Callback that checks whether the Original PSBT's transaction is suitable
/// for broadcast. It receives the consensus-encoded transaction bytes.
///
/// # Privacy
///
/// Run the broadcast check against a resource you trust with your privacy, for
/// example your own node with Bitcoin Core's `testmempoolaccept`. Do not send
/// the transaction to an untrusted backend such as a public block explorer API.
/// Because the payjoin spends the same sender inputs, the backend can tell
/// which inputs are the receiver's and how much was paid, which breaks
/// payjoin's privacy model.
#[uniffi::export(with_foreign)]
pub trait CanBroadcast: Send + Sync {
    fn callback(&self, tx: Vec<u8>) -> Result<bool, ForeignError>;
}

#[uniffi::export]
impl UncheckedOriginalPayload {
    /// Check that the sender's Original PSBT is suitable for broadcast, ensuring
    /// it can be used as a fallback if the payjoin does not complete.
    ///
    /// Returns an [`UncheckedOriginalPayloadTransition`] that, once persisted,
    /// yields a [`MaybeInputsOwned`] to continue validation.
    ///
    /// # Privacy
    ///
    /// Run the broadcast check against a resource you trust with your privacy, for
    /// example your own node with Bitcoin Core's `testmempoolaccept`. Do not send
    /// the transaction to an untrusted backend such as a public block explorer API.
    /// Because the payjoin spends the same sender inputs, the backend can tell
    /// which inputs are the receiver's and how much was paid, which breaks
    /// payjoin's privacy model.
    pub fn check_broadcast_suitability(
        &self,
        min_fee_rate_sat_per_kwu: Option<u64>,
        can_broadcast: Arc<dyn CanBroadcast>,
    ) -> Result<UncheckedOriginalPayloadTransition, FfiValidationError> {
        let min_fee_rate = validate_fee_rate_sat_per_kwu_opt(min_fee_rate_sat_per_kwu)?;
        Ok(UncheckedOriginalPayloadTransition(Arc::new(RwLock::new(Some(
            self.0.clone().check_broadcast_suitability(min_fee_rate, |transaction| {
                can_broadcast
                    .callback(payjoin::bitcoin::consensus::encode::serialize(transaction))
                    .map_err(|e| ImplementationError::new(e).into())
            }),
        )))))
    }

    /// Extract the transaction from the Original PSBT for external broadcast suitability checks.
    ///
    /// Submit the result of the check to [`UncheckedOriginalPayload::apply_broadcast_suitability`].
    ///
    /// Returns the consensus-encoded raw transaction bytes.
    ///
    /// # Privacy
    ///
    /// Run the broadcast check against a resource you trust with your privacy, for
    /// example your own node with Bitcoin Core's `testmempoolaccept`. Do not send
    /// the transaction to an untrusted backend such as a public block explorer API.
    /// Because the payjoin spends the same sender inputs, the backend can tell
    /// which inputs are the receiver's and how much was paid, which breaks
    /// payjoin's privacy model.
    pub fn extract_tx_to_check_broadcast_suitability(&self) -> Vec<u8> {
        payjoin::bitcoin::consensus::encode::serialize(
            &self.0.clone().extract_tx_to_check_broadcast_suitability(),
        )
    }

    /// Apply the result of an external broadcast suitability check, ensuring
    /// the Original PSBT can be used as a fallback if the payjoin does
    /// not complete.
    ///
    /// Use [`UncheckedOriginalPayload::extract_tx_to_check_broadcast_suitability`] to obtain
    /// the transaction that needs to be checked.
    ///
    /// Returns an [`UncheckedOriginalPayloadTransition`] that, once persisted,
    /// yields a [`MaybeInputsOwned`] to continue validation.
    pub fn apply_broadcast_suitability(
        &self,
        min_fee_rate_sat_per_kwu: Option<u64>,
        is_broadcast_suitable: bool,
    ) -> Result<UncheckedOriginalPayloadTransition, FfiValidationError> {
        let min_fee_rate = validate_fee_rate_sat_per_kwu_opt(min_fee_rate_sat_per_kwu)?;
        Ok(UncheckedOriginalPayloadTransition(Arc::new(RwLock::new(Some(
            self.0.clone().apply_broadcast_suitability(min_fee_rate, is_broadcast_suitable),
        )))))
    }

    /// Call this method if the only way to initiate a Payjoin with this receiver
    /// requires manual intervention, as in most consumer wallets.
    ///
    /// So-called "non-interactive" receivers, like payment processors, that allow arbitrary requests are otherwise vulnerable to probing attacks.
    /// Those receivers call `extract_tx_to_check_broadcast()` and `attest_tested_and_scheduled_broadcast()` after making those checks downstream.
    pub fn assume_interactive_receiver(&self) -> AssumeInteractiveTransition {
        AssumeInteractiveTransition(Arc::new(RwLock::new(Some(
            self.0.clone().assume_interactive_receiver(),
        ))))
    }
}

/// Unwrap foreign marked checklist items into the core items they wrap, preserving the
/// order the caller submitted them in so core validation checks the caller's list.
fn to_marked_checklist<K, R>(
    ffi_marked_checklist: Vec<Arc<R>>,
) -> impl Iterator<Item = payjoin::receive::MarkedChecklistItem<K>>
where
    K: payjoin::receive::ChecklistKind,
    R: AsRef<payjoin::receive::MarkedChecklistItem<K>>,
{
    ffi_marked_checklist.into_iter().map(|item| R::as_ref(&item).clone())
}

#[derive(Debug, uniffi::Object)]
pub struct InputOwnedChecklistItem(
    payjoin::receive::ChecklistItem<payjoin::receive::InputOwnership>,
);

#[uniffi::export]
impl InputOwnedChecklistItem {
    pub fn value(&self) -> OutPoint { (*self.0.value()).into() }
    pub fn mark(&self, result: bool) -> Arc<MarkedInputOwnedChecklistItem> {
        Arc::new(MarkedInputOwnedChecklistItem(self.0.clone().mark(result)))
    }
}

#[derive(Debug, Clone, uniffi::Object)]
pub struct MarkedInputOwnedChecklistItem(
    payjoin::receive::MarkedChecklistItem<payjoin::receive::InputOwnership>,
);

impl AsRef<payjoin::receive::MarkedChecklistItem<payjoin::receive::InputOwnership>>
    for MarkedInputOwnedChecklistItem
{
    fn as_ref(&self) -> &payjoin::receive::MarkedChecklistItem<payjoin::receive::InputOwnership> {
        &self.0
    }
}

#[derive(Clone, uniffi::Object)]
pub struct MaybeInputsOwned(payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsOwned>);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsOwned>>
    for MaybeInputsOwned
{
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsOwned>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct MaybeInputsOwnedTransition(
    Arc<
        RwLock<
            Option<
                MaybeFatalTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsSeen>,
                    payjoin::receive::Error,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsOwned>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(MaybeInputsOwnedTransition, MaybeInputsSeen);

#[uniffi::export(with_foreign)]
pub trait IsScriptOwned: Send + Sync {
    fn callback(&self, script: Vec<u8>) -> Result<bool, ForeignError>;
}

/// Answers whether the receiver's wallet can sign the coin at a given outpoint.
/// Implement this against the wallet's own authoritative state, covering every
/// outpoint the wallet can sign, including locked and unconfirmed coins.
#[uniffi::export(with_foreign)]
pub trait IsInputOwned: Send + Sync {
    fn callback(&self, outpoint: OutPoint) -> Result<bool, ForeignError>;
}

#[uniffi::export]
impl MaybeInputsOwned {
    /// Check that none of the Original PSBT's inputs belong to the receiver,
    /// preventing an attacker from spending the receiver's own inputs.
    ///
    /// Returns a [`MaybeInputsOwnedTransition`] that, once persisted,
    /// yields a [`MaybeInputsSeen`] to continue validation.
    pub fn check_inputs_not_owned(
        &self,
        is_owned: Arc<dyn IsInputOwned>,
    ) -> MaybeInputsOwnedTransition {
        MaybeInputsOwnedTransition(Arc::new(RwLock::new(Some(
            self.0.clone().check_inputs_not_owned(&mut |outpoint| {
                is_owned
                    .callback(OutPoint::from(*outpoint))
                    .map_err(|e| ImplementationError::new(e).into())
            }),
        ))))
    }

    /// Get the inputs owned checklist for external ownership verification.
    ///
    /// Each item can be marked with the result via [`InputOwnedChecklistItem::mark`]
    /// and passed to [`MaybeInputsOwned::apply_inputs_owned_checklist`].
    pub fn inputs_owned_checklist(&self) -> Vec<Arc<InputOwnedChecklistItem>> {
        self.0
            .clone()
            .inputs_owned_checklist()
            .map(|item| Arc::new(InputOwnedChecklistItem(item)))
            .collect()
    }

    /// Apply the results of the input ownership checklist, ensuring none of the
    /// inputs are owned by the receiver. This prevents an attacker from spending
    /// the receiver's own inputs.
    ///
    /// Use [`MaybeInputsOwned::inputs_owned_checklist`] to obtain the items that need to be checked.
    ///
    /// Returns a [`MaybeInputsOwnedTransition`] that, once persisted,
    /// yields a [`MaybeInputsSeen`] to continue validation.
    pub fn apply_inputs_owned_checklist(
        &self,
        marked_checklist: Vec<Arc<MarkedInputOwnedChecklistItem>>,
    ) -> Result<MaybeInputsOwnedTransition, ReceiverError> {
        Ok(MaybeInputsOwnedTransition(Arc::new(RwLock::new(Some(
            self.0.clone().apply_inputs_owned_checklist(to_marked_checklist(marked_checklist)),
        )))))
    }
}

#[derive(Debug, uniffi::Object)]
pub struct InputSeenChecklistItem(
    payjoin::receive::ChecklistItem<payjoin::receive::InputSeenBefore>,
);

#[uniffi::export]
impl InputSeenChecklistItem {
    pub fn value(&self) -> OutPoint { (*self.0.value()).into() }
    pub fn mark(&self, result: bool) -> Arc<MarkedInputSeenChecklistItem> {
        Arc::new(MarkedInputSeenChecklistItem(self.0.clone().mark(result)))
    }
}

#[derive(Debug, Clone, uniffi::Object)]
pub struct MarkedInputSeenChecklistItem(
    payjoin::receive::MarkedChecklistItem<payjoin::receive::InputSeenBefore>,
);

impl AsRef<payjoin::receive::MarkedChecklistItem<payjoin::receive::InputSeenBefore>>
    for MarkedInputSeenChecklistItem
{
    fn as_ref(&self) -> &payjoin::receive::MarkedChecklistItem<payjoin::receive::InputSeenBefore> {
        &self.0
    }
}

#[derive(Clone, uniffi::Object)]
pub struct MaybeInputsSeen(payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsSeen>);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsSeen>>
    for MaybeInputsSeen
{
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsSeen>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct MaybeInputsSeenTransition(
    Arc<
        RwLock<
            Option<
                MaybeFatalTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::OutputsUnknown>,
                    payjoin::receive::Error,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::MaybeInputsSeen>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(MaybeInputsSeenTransition, OutputsUnknown);

#[uniffi::export(with_foreign)]
pub trait IsOutputKnown: Send + Sync {
    fn callback(&self, outpoint: OutPoint) -> Result<bool, ForeignError>;
}

#[uniffi::export]
impl MaybeInputsSeen {
    /// Check that none of the inputs have been seen before, preventing input
    /// probing and replay attacks (where inputs have been used in a previous
    /// payjoin attempt).
    ///
    /// Returns a [`MaybeInputsSeenTransition`] that, once persisted,
    /// yields an [`OutputsUnknown`] to continue validation.
    pub fn check_no_inputs_seen_before(
        &self,
        is_known: Arc<dyn IsOutputKnown>,
    ) -> MaybeInputsSeenTransition {
        MaybeInputsSeenTransition(Arc::new(RwLock::new(Some(
            self.0.clone().check_no_inputs_seen_before(&mut |outpoint| {
                is_known
                    .callback(OutPoint::from(*outpoint))
                    .map_err(|e| ImplementationError::new(e).into())
            }),
        ))))
    }

    /// Get the inputs seen checklist for external outpoint seen verification.
    ///
    /// Each item can be marked with the result via [`InputSeenChecklistItem::mark`]
    /// and passed to [`MaybeInputsSeen::apply_inputs_seen_checklist`].
    pub fn inputs_seen_checklist(&self) -> Vec<Arc<InputSeenChecklistItem>> {
        self.0
            .clone()
            .inputs_seen_checklist()
            .map(|item| Arc::new(InputSeenChecklistItem(item)))
            .collect::<Vec<_>>()
    }

    /// Apply the results of the outpoint seen checklist, ensuring none of
    /// the inputs have been seen before. This prevents input probing and replay
    /// attacks (where inputs have been used in a previous payjoin attempt).
    ///
    /// Use [`MaybeInputsSeen::inputs_seen_checklist`] to obtain the items that need to be checked.
    ///
    /// Returns a [`MaybeInputsSeenTransition`] that, once persisted,
    /// yields an [`OutputsUnknown`] to continue validation.
    pub fn apply_inputs_seen_checklist(
        &self,
        marked_checklist: Vec<Arc<MarkedInputSeenChecklistItem>>,
    ) -> Result<MaybeInputsSeenTransition, ReceiverError> {
        Ok(MaybeInputsSeenTransition(Arc::new(RwLock::new(Some(
            self.0.clone().apply_inputs_seen_checklist(to_marked_checklist(marked_checklist)),
        )))))
    }
}

#[derive(Debug, uniffi::Object)]
pub struct OutputOwnedChecklistItem(
    payjoin::receive::ChecklistItem<payjoin::receive::OutputOwnership>,
);

#[uniffi::export]
impl OutputOwnedChecklistItem {
    pub fn value(&self) -> Vec<u8> { self.0.value().to_bytes() }
    pub fn mark(&self, result: bool) -> Arc<MarkedOutputOwnedChecklistItem> {
        Arc::new(MarkedOutputOwnedChecklistItem(self.0.clone().mark(result)))
    }
}

#[derive(Debug, Clone, uniffi::Object)]
pub struct MarkedOutputOwnedChecklistItem(
    payjoin::receive::MarkedChecklistItem<payjoin::receive::OutputOwnership>,
);

impl AsRef<payjoin::receive::MarkedChecklistItem<payjoin::receive::OutputOwnership>>
    for MarkedOutputOwnedChecklistItem
{
    fn as_ref(&self) -> &payjoin::receive::MarkedChecklistItem<payjoin::receive::OutputOwnership> {
        &self.0
    }
}

/// The receiver has not yet identified which outputs belong to the receiver.
///
/// Only accept PSBTs that send us money.
/// Identify those outputs with `identify_receiver_outputs()` to proceed
#[derive(Clone, uniffi::Object)]
pub struct OutputsUnknown(payjoin::receive::v2::Receiver<payjoin::receive::v2::OutputsUnknown>);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::OutputsUnknown>> for OutputsUnknown {
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::OutputsUnknown>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct OutputsUnknownTransition(
    Arc<
        RwLock<
            Option<
                MaybeFatalTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsOutputs>,
                    payjoin::receive::Error,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::OutputsUnknown>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(OutputsUnknownTransition, WantsOutputs);

#[uniffi::export]
impl OutputsUnknown {
    /// Identify which outputs in the original transaction belong to the receiver
    /// and ensure at least one output pays the receiver.
    ///
    /// Returns an [`OutputsUnknownTransition`] that, once persisted,
    /// yields a [`WantsOutputs`] to continue the proposal.
    pub fn identify_receiver_outputs(
        &self,
        is_receiver_output: Arc<dyn IsScriptOwned>,
    ) -> OutputsUnknownTransition {
        OutputsUnknownTransition(Arc::new(RwLock::new(Some(
            self.0.clone().identify_receiver_outputs(&mut |input| {
                is_receiver_output
                    .callback(input.to_bytes())
                    .map_err(|e| ImplementationError::new(e).into())
            }),
        ))))
    }

    /// Get the outputs owned checklist for external ownership verification.
    ///
    /// Each item can be marked with the result via [`OutputOwnedChecklistItem::mark`]
    /// and passed to [`OutputsUnknown::apply_outputs_owned_checklist`].
    pub fn outputs_owned_checklist(&self) -> Vec<Arc<OutputOwnedChecklistItem>> {
        self.0
            .clone()
            .outputs_owned_checklist()
            .map(|item| Arc::new(OutputOwnedChecklistItem(item)))
            .collect::<Vec<_>>()
    }

    /// Apply the results of the output ownership checklist, identifying which
    /// outputs in the original transaction belong to the receiver and ensuring
    /// at least one output pays the receiver.
    ///
    /// Use [`OutputsUnknown::outputs_owned_checklist`] to obtain the items that need to be checked.
    ///
    /// Returns an [`OutputsUnknownTransition`] that, once persisted,
    /// yields a [`WantsOutputs`] to continue the proposal.
    pub fn apply_outputs_owned_checklist(
        &self,
        marked_checklist: Vec<Arc<MarkedOutputOwnedChecklistItem>>,
    ) -> Result<OutputsUnknownTransition, ReceiverError> {
        Ok(OutputsUnknownTransition(Arc::new(RwLock::new(Some(
            self.0.clone().apply_outputs_owned_checklist(to_marked_checklist(marked_checklist)),
        )))))
    }
}

#[derive(uniffi::Object)]
pub struct WantsOutputs(payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsOutputs>);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsOutputs>> for WantsOutputs {
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsOutputs>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct WantsOutputsTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::NextStateTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsInputs>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(WantsOutputsTransition, WantsInputs);

#[uniffi::export]
impl WantsOutputs {
    /// Returns whether output substitution is enabled for this session.
    pub fn output_substitution(&self) -> OutputSubstitution { self.0.output_substitution() }

    /// Replace all receiver outputs with the provided `replacement_outputs`,
    /// and set up the `drain_script` as the receiver-owned output whose value
    /// may be adjusted based on modifications in subsequent states.
    ///
    /// Returns an updated [`WantsOutputs`] with the replaced outputs.
    pub fn replace_receiver_outputs(
        &self,
        replacement_outputs: Vec<TxOut>,
        drain_script_pubkey: Vec<u8>,
    ) -> Result<WantsOutputs, OutputSubstitutionError> {
        let replacement_outputs = replacement_outputs
            .into_iter()
            .map(|output| output.into_core())
            .collect::<Result<Vec<_>, _>>()?;
        let drain_script = validate_script_vec("drain_script_pubkey", drain_script_pubkey, false)?;
        self.0
            .clone()
            .replace_receiver_outputs(replacement_outputs, &drain_script)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Substitute the receiver output script with the provided script.
    ///
    /// If `output_script` is not owned by the receiver's wallet, watch it to
    /// find the Payjoin proposal when it settles.
    ///
    /// Returns an updated [`WantsOutputs`] with the substituted output.
    pub fn substitute_receiver_script(
        &self,
        output_script_pubkey: Vec<u8>,
    ) -> Result<WantsOutputs, OutputSubstitutionError> {
        let output_script =
            validate_script_vec("output_script_pubkey", output_script_pubkey, false)?;
        self.0
            .clone()
            .substitute_receiver_script(&output_script)
            .map(Into::into)
            .map_err(Into::into)
    }

    /// Commit the output modifications and proceed to input contribution.
    ///
    /// Returns a [`WantsOutputsTransition`] that, once persisted,
    /// yields a [`WantsInputs`].
    pub fn commit_outputs(&self) -> WantsOutputsTransition {
        WantsOutputsTransition(Arc::new(RwLock::new(Some(self.0.clone().commit_outputs()))))
    }
}

#[derive(uniffi::Object)]
pub struct WantsInputs(payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsInputs>);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsInputs>> for WantsInputs {
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsInputs>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct WantsInputsTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::NextStateTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsFeeRange>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(WantsInputsTransition, WantsFeeRange);

#[uniffi::export]
impl WantsInputs {
    /// Select receiver input such that the payjoin avoids surveillance.
    /// Return the input chosen that has been applied to the Proposal.
    ///
    /// Proper coin selection allows payjoin to resemble ordinary transactions.
    /// To ensure the resemblance, a number of heuristics must be avoided.
    ///
    /// UIH "Unnecessary input heuristic" is one class of them to avoid. We define
    /// UIH1 and UIH2 according to the BlockSci practice
    /// BlockSci UIH1 and UIH2:
    // if min(out) < min(in) then UIH1 else UIH2
    // https://eprint.iacr.org/2022/589.pdf
    pub fn try_preserving_privacy(
        &self,
        candidate_inputs: Vec<Arc<InputPair>>,
    ) -> Result<Arc<InputPair>, CoinSelectionError> {
        let candidate_inputs: Vec<payjoin::receive::InputPair> =
            candidate_inputs.into_iter().map(|pair| Arc::unwrap_or_clone(pair).into()).collect();
        match self.0.clone().try_preserving_privacy(candidate_inputs) {
            Ok(t) => Ok(Arc::new(t.into())),
            Err(e) => Err(e.into()),
        }
    }

    /// Add the provided inputs to the payjoin proposal.
    ///
    /// Returns an updated [`WantsInputs`] with the contributed inputs.
    pub fn contribute_inputs(
        &self,
        replacement_inputs: Vec<Arc<InputPair>>,
    ) -> Result<Arc<WantsInputs>, InputContributionError> {
        let replacement_inputs: Vec<payjoin::receive::InputPair> =
            replacement_inputs.into_iter().map(|pair| Arc::unwrap_or_clone(pair).into()).collect();
        self.0
            .clone()
            .contribute_inputs(replacement_inputs)
            .map(|t| Arc::new(t.into()))
            .map_err(Into::into)
    }

    /// Commit the input contributions and proceed to fee negotiation.
    ///
    /// Returns a [`WantsInputsTransition`] that, once persisted,
    /// yields a [`WantsFeeRange`].
    pub fn commit_inputs(&self) -> WantsInputsTransition {
        WantsInputsTransition(Arc::new(RwLock::new(Some(self.0.clone().commit_inputs()))))
    }
}

#[derive(Debug, Clone, uniffi::Object)]
pub struct InputPair(payjoin::receive::InputPair);

#[uniffi::export]
impl InputPair {
    /// Creates a new InputPair from a raw transaction input and PSBT input, validating
    /// that both refer to the same UTXO.
    ///
    /// Prefer a typed constructor such as [`InputPair::new_p2wpkh`] or
    /// [`InputPair::new_p2tr_keyspend`], which build both halves and set the expected
    /// input weight for you.
    ///
    /// `expected_weight` is required when the weight cannot be predicted from the
    /// input itself, such as an unsigned P2TR input, and must be `None` otherwise.
    #[uniffi::constructor]
    pub fn new(
        txin: TxIn,
        psbtin: PsbtInput,
        expected_weight: Option<Weight>,
    ) -> Result<Self, InputPairError> {
        let txin = txin.into_core()?;
        let psbtin = psbtin.into_core()?;
        let expected_weight = expected_weight.map(|weight| weight.into_core()).transpose()?;
        payjoin::receive::InputPair::new(txin, psbtin, expected_weight)
            .map(Self)
            .map_err(|err| InputPairError::InvalidPsbtInput(Arc::new(err.into())))
    }

    /// Constructs a new InputPair for spending a legacy P2PKH output.
    ///
    /// `non_witness_utxo` is the consensus encoded transaction that created the
    /// output being spent.
    #[uniffi::constructor]
    pub fn new_p2pkh(
        non_witness_utxo: Vec<u8>,
        outpoint: OutPoint,
    ) -> Result<Self, InputPairError> {
        let non_witness_utxo = decode_transaction(&non_witness_utxo)?;
        for txout in &non_witness_utxo.output {
            validate_amount_sat(txout.value.to_sat())?;
        }
        let outpoint = outpoint.into_core()?;
        payjoin::receive::InputPair::new_p2pkh(non_witness_utxo, outpoint)
            .map(Self)
            .map_err(|err| InputPairError::InvalidPsbtInput(Arc::new(err.into())))
    }

    /// Constructs a new InputPair for spending a native SegWit P2WPKH output.
    #[uniffi::constructor]
    pub fn new_p2wpkh(txout: TxOut, outpoint: OutPoint) -> Result<Self, InputPairError> {
        let txout = txout.into_core()?;
        let outpoint = outpoint.into_core()?;
        payjoin::receive::InputPair::new_p2wpkh(txout, outpoint)
            .map(Self)
            .map_err(|err| InputPairError::InvalidPsbtInput(Arc::new(err.into())))
    }

    /// Constructs a new InputPair for spending a native SegWit P2WSH output.
    ///
    /// `expected_weight` must accurately reflect the witness script spend, or fee
    /// calculation will be wrong.
    #[uniffi::constructor]
    pub fn new_p2wsh(
        txout: TxOut,
        outpoint: OutPoint,
        expected_weight: Weight,
    ) -> Result<Self, InputPairError> {
        let txout = txout.into_core()?;
        let outpoint = outpoint.into_core()?;
        let expected_weight = expected_weight.into_core()?;
        payjoin::receive::InputPair::new_p2wsh(txout, outpoint, expected_weight)
            .map(Self)
            .map_err(|err| InputPairError::InvalidPsbtInput(Arc::new(err.into())))
    }

    /// Constructs a new InputPair for spending a P2TR output via the key path,
    /// using the default taproot sighash (64-byte signature) and no annex.
    #[uniffi::constructor]
    pub fn new_p2tr_keyspend(txout: TxOut, outpoint: OutPoint) -> Result<Self, InputPairError> {
        let txout = txout.into_core()?;
        let outpoint = outpoint.into_core()?;
        payjoin::receive::InputPair::new_p2tr_keyspend(txout, outpoint)
            .map(Self)
            .map_err(|err| InputPairError::InvalidPsbtInput(Arc::new(err.into())))
    }

    /// Constructs a new InputPair for spending a P2TR output via the script path.
    ///
    /// `expected_weight` must accurately reflect the script path spend, or fee
    /// calculation will be wrong. Use [`InputPair::new_p2tr_keyspend`] for key path
    /// spends.
    #[uniffi::constructor]
    pub fn new_p2tr_scriptpath_spend(
        txout: TxOut,
        outpoint: OutPoint,
        expected_weight: Weight,
    ) -> Result<Self, InputPairError> {
        let txout = txout.into_core()?;
        let outpoint = outpoint.into_core()?;
        let expected_weight = expected_weight.into_core()?;
        payjoin::receive::InputPair::new_p2tr_scriptpath_spend(txout, outpoint, expected_weight)
            .map(Self)
            .map_err(|err| InputPairError::InvalidPsbtInput(Arc::new(err.into())))
    }

    /// Returns the outpoint spent by this input pair.
    pub fn outpoint(&self) -> OutPoint { self.0.outpoint().into() }
}

impl From<InputPair> for payjoin::receive::InputPair {
    fn from(value: InputPair) -> Self { value.0 }
}

impl From<payjoin::receive::InputPair> for InputPair {
    fn from(value: payjoin::receive::InputPair) -> Self { Self(value) }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct WantsFeeRangeTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::MaybeFatalTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::ProvisionalProposal>,
                    payjoin::receive::ProtocolError,
                    (),
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsFeeRange>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(WantsFeeRangeTransition, ProvisionalProposal);

#[derive(uniffi::Object)]
pub struct WantsFeeRange(payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsFeeRange>);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsFeeRange>> for WantsFeeRange {
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::WantsFeeRange>) -> Self {
        Self(value)
    }
}

#[uniffi::export]
impl WantsFeeRange {
    /// Applies additional fee contribution now that the receiver has contributed inputs
    /// and may have added new outputs.
    ///
    /// How much the receiver ends up paying for fees depends on how much the sender stated they
    /// were willing to pay in the parameters of the original proposal. For additional
    /// inputs, fees will be subtracted from the sender's outputs as much as possible until we hit
    /// the limit the sender specified in the Payjoin parameters. Any remaining fees for the new inputs
    /// will be then subtracted from the change output of the receiver.
    /// Fees for additional outputs are always subtracted from the receiver's outputs.
    ///
    /// `max_effective_fee_rate` is the maximum effective fee rate that the receiver is
    /// willing to pay for their own input/output contributions. A `max_effective_fee_rate`
    /// of zero indicates that the receiver is not willing to pay any additional
    /// fees. Errors if the final effective fee rate exceeds `max_effective_fee_rate`.
    ///
    /// If not provided, `min_fee_rate_sat_per_vb` and `max_effective_fee_rate_sat_per_vb` default to the
    /// minimum possible relay fee.
    ///
    /// The minimum effective fee limit is the highest of the minimum limit set by the sender in
    /// the original proposal parameters and the limit passed in the `min_fee_rate_sat_per_vb` parameter.
    pub fn apply_fee_range(
        &self,
        min_fee_rate_sat_per_vb: Option<u64>,
        max_effective_fee_rate_sat_per_vb: Option<u64>,
    ) -> Result<WantsFeeRangeTransition, FfiValidationError> {
        let min_fee_rate_sat_per_vb = validate_fee_rate_sat_per_vb_opt(min_fee_rate_sat_per_vb)?;
        let max_effective_fee_rate_sat_per_vb =
            validate_fee_rate_sat_per_vb_opt(max_effective_fee_rate_sat_per_vb)?;
        Ok(WantsFeeRangeTransition(Arc::new(RwLock::new(Some(
            self.0
                .clone()
                .apply_fee_range(min_fee_rate_sat_per_vb, max_effective_fee_rate_sat_per_vb),
        )))))
    }
}

#[derive(uniffi::Object)]
pub struct ProvisionalProposal(
    pub payjoin::receive::v2::Receiver<payjoin::receive::v2::ProvisionalProposal>,
);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::ProvisionalProposal>>
    for ProvisionalProposal
{
    fn from(
        value: payjoin::receive::v2::Receiver<payjoin::receive::v2::ProvisionalProposal>,
    ) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct ProvisionalProposalTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::MaybeTransientTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::PayjoinProposal>,
                    payjoin::ImplementationError,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::ProvisionalProposal>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(ProvisionalProposalTransition, PayjoinProposal);

#[uniffi::export(with_foreign)]
pub trait ProcessPsbt: Send + Sync {
    fn callback(&self, psbt: String) -> Result<String, ForeignError>;
}

#[uniffi::export]
impl ProvisionalProposal {
    /// Finalize the proposal by signing the PSBT via the `process_psbt` callback.
    ///
    /// Returns a [`ProvisionalProposalTransition`] that, once persisted,
    /// yields the final [`PayjoinProposal`].
    pub fn finalize_proposal(
        &self,
        process_psbt: Arc<dyn ProcessPsbt>,
    ) -> ProvisionalProposalTransition {
        ProvisionalProposalTransition(Arc::new(RwLock::new(Some(
            self.0.clone().finalize_proposal(|pre_processed| {
                let psbt = process_psbt
                    .callback(pre_processed.to_string())
                    .map_err(ImplementationError::new)?;
                Ok(Psbt::from_str(&psbt).map_err(ImplementationError::new)?)
            }),
        ))))
    }

    /// Extract the PSBT that needs to be signed by the receiver's wallet.
    ///
    /// Submit the signed PSBT to [`ProvisionalProposal::finalize_signed_proposal`].
    pub fn psbt_to_sign(&self) -> String { self.0.clone().psbt_to_sign().to_string() }

    /// Finalize the proposal with a signed PSBT.
    ///
    /// Use [`ProvisionalProposal::psbt_to_sign`] to obtain the unsigned PSBT for the receiver
    /// to sign and return here.
    ///
    /// Returns a [`ProvisionalProposalTransition`] that, once persisted,
    /// yields the final [`PayjoinProposal`].
    pub fn finalize_signed_proposal(
        &self,
        signed_psbt: String,
    ) -> Result<ProvisionalProposalTransition, ImplementationError> {
        let signed_psbt = Psbt::from_str(&signed_psbt).map_err(ImplementationError::new)?;
        Ok(ProvisionalProposalTransition(Arc::new(RwLock::new(Some(
            self.0.clone().finalize_signed_proposal(&signed_psbt),
        )))))
    }
}

#[derive(Clone, uniffi::Object)]
pub struct PayjoinProposal(
    pub payjoin::receive::v2::Receiver<payjoin::receive::v2::PayjoinProposal>,
);

impl From<PayjoinProposal>
    for payjoin::receive::v2::Receiver<payjoin::receive::v2::PayjoinProposal>
{
    fn from(value: PayjoinProposal) -> Self { value.0 }
}

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::PayjoinProposal>>
    for PayjoinProposal
{
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::PayjoinProposal>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct PayjoinProposalTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::MaybeFatalTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::Monitor>,
                    payjoin::receive::ProtocolError,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::PendingFallback>,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::PayjoinProposal>,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(PayjoinProposalTransition, Monitor);

#[uniffi::export]
impl PayjoinProposal {
    /// Returns the finalized payjoin proposal PSBT.
    pub fn psbt(&self) -> String {
        <PayjoinProposal as Into<
            payjoin::receive::v2::Receiver<payjoin::receive::v2::PayjoinProposal>,
        >>::into(self.clone())
        .psbt()
        .clone()
        .to_string()
    }

    /// Construct an OHTTP-encapsulated HTTP request carrying the Proposal PSBT.
    ///
    /// The inner HTTP method, body encoding, and target mailbox depend on
    /// whether the original sender used Payjoin v2 (BIP 77) or Payjoin v1
    /// (BIP 78), as recorded in the session context:
    ///
    /// - v2 sender (reply key present): POST an HPKE-encrypted `PjV2MsgB`
    ///   payload to the sender's reply mailbox.
    /// - v1 sender (no reply key): PUT the base64-encoded PSBT as cleartext
    ///   UTF-8 bytes to the receiver's own mailbox, per the
    ///   [BIP 77](https://github.com/bitcoin/bips/blob/master/bip-0077.md)
    ///   Backwards compatibility section.
    ///
    /// Both paths are then OHTTP-encapsulated to the directory's OHTTP Gateway.
    pub fn create_post_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestResponse, ReceiverCreateRequestError> {
        self.0.clone().create_post_request(ohttp_relay).map_err(Into::into).map(|(req, ctx)| {
            RequestResponse { request: req.into(), client_response: Arc::new(ctx.into()) }
        })
    }

    /// Processes the response for the final POST message from the receiver client in the v2 Payjoin protocol.
    ///
    /// This function decapsulates the response using the provided OHTTP context. If the response status is successful, it indicates that the Payjoin proposal has been accepted. Otherwise, it returns an error with the status code.
    ///
    /// After this function is called, the receiver can either wait for the Payjoin transaction to be broadcast or choose to broadcast the original PSBT.
    pub fn process_response(
        &self,
        body: &[u8],
        ohttp_context: &ClientResponse,
    ) -> PayjoinProposalTransition {
        PayjoinProposalTransition(Arc::new(RwLock::new(Some(
            self.0.clone().process_response(body, ohttp_context.into()),
        ))))
    }
}

#[derive(Clone, uniffi::Object)]
pub struct HasReplyableError(
    pub payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>,
);

impl From<HasReplyableError>
    for payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>
{
    fn from(value: HasReplyableError) -> Self { value.0 }
}

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>>
    for HasReplyableError
{
    fn from(
        value: payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>,
    ) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct HasReplyableErrorTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::MaybeTerminalSuccessTransition<
                    payjoin::receive::v2::SessionEvent,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::PendingFallback>,
                    payjoin::receive::ProtocolError,
                    payjoin::receive::v2::Receiver<payjoin::receive::v2::HasReplyableError>,
                >,
            >,
        >,
    >,
);

#[uniffi::export]
impl HasReplyableErrorTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersister>,
    ) -> Result<Option<Arc<ReceiverPendingFallback>>, ReceiverPersistedError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.0.write().expect("Lock should not be poisoned");

        let value = inner.take().expect("Already saved or moved");

        let pending_fallback = value.save(&adapter).map_err(ReceiverPersistedError::from)?;
        Ok(pending_fallback.map(|pending_fallback| Arc::new(pending_fallback.into())))
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
    ) -> Result<Option<Arc<ReceiverPendingFallback>>, ReceiverPersistedError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.0.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };

        let pending_fallback =
            value.save_async(&adapter).await.map_err(ReceiverPersistedError::from)?;
        Ok(pending_fallback.map(|pending_fallback| Arc::new(pending_fallback.into())))
    }
}

#[uniffi::export]
impl HasReplyableError {
    /// Construct an OHTTP encapsulated POST request to post the receiver
    /// error response to the directory so it can be retrieved by the sender.
    pub fn create_error_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestResponse, ReceiverCreateRequestError> {
        self.0.clone().create_error_request(ohttp_relay).map_err(Into::into).map(|(req, ctx)| {
            RequestResponse { request: req.into(), client_response: Arc::new(ctx.into()) }
        })
    }

    /// Process the response from the directory after posting the receiver
    /// error response.
    ///
    /// Returns a [`HasReplyableErrorTransition`] that, once persisted,
    /// completes the error reporting and either yields a
    /// [`ReceiverPendingFallback`] if current session has validated fallback tx,
    /// or otherwise closes the session.
    pub fn process_error_response(
        &self,
        body: &[u8],
        ohttp_context: &ClientResponse,
    ) -> HasReplyableErrorTransition {
        HasReplyableErrorTransition(Arc::new(RwLock::new(Some(
            self.0.clone().process_error_response(body, ohttp_context.into()),
        ))))
    }
}

/// Typestate for a Payjoin proposal that has been posted to the sender.
///
/// Call [`Monitor::classify_tx`] with each transaction the wallet receives, and
/// close the session with the returned [`Resolution`] once it has enough
/// confirmations. If nothing spends the sender's inputs before the session
/// expires, cancel it and broadcast the fallback.
#[derive(uniffi::Object)]
pub struct Monitor(pub payjoin::receive::v2::Receiver<payjoin::receive::v2::Monitor>);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::Monitor>> for Monitor {
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::Monitor>) -> Self {
        Self(value)
    }
}

/// The classification of the transaction that spent the sender's original
/// inputs and so resolved the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ResolvedBy {
    /// The Payjoin proposal.
    Payjoin,
    /// The fallback transaction.
    Fallback,
    /// Neither the Payjoin proposal nor the fallback, e.g. a fee bump or a
    /// sender double-spend.
    Unrecognized,
}

impl From<payjoin::receive::v2::ResolvedBy> for ResolvedBy {
    fn from(value: payjoin::receive::v2::ResolvedBy) -> Self {
        use payjoin::receive::v2::ResolvedBy as Core;

        match value {
            Core::Payjoin => ResolvedBy::Payjoin,
            Core::Fallback => ResolvedBy::Fallback,
            Core::Unrecognized => ResolvedBy::Unrecognized,
            // The core enum is non_exhaustive.
            _ => ResolvedBy::Unrecognized,
        }
    }
}

/// A transaction spending the sender's original inputs, as classified by
/// `classify_tx` or [`classify_receiver_tx`].
///
/// Only these return one, so a session cannot be closed with it without
/// classifying a transaction first.
#[derive(uniffi::Object)]
pub struct Resolution(payjoin::receive::v2::Resolution);

#[uniffi::export]
impl Resolution {
    /// Returns the classification of the transaction that spent the sender's
    /// original inputs.
    pub fn resolved_by(&self) -> ResolvedBy { self.0.resolved_by().into() }
}

/// A transition produced by closing a receiver session.
#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct CloseTransition(
    RwLock<
        Option<
            payjoin::persist::MaybeTerminalSuccessTransition<
                payjoin::receive::v2::SessionEvent,
                (),
                payjoin::receive::Error,
                payjoin::receive::v2::ReceiveSession,
            >,
        >,
    >,
);

impl CloseTransition {
    #[allow(clippy::type_complexity)]
    fn new(
        transition: payjoin::persist::MaybeTerminalSuccessTransition<
            payjoin::receive::v2::SessionEvent,
            (),
            payjoin::receive::Error,
            payjoin::receive::v2::ReceiveSession,
        >,
    ) -> Self {
        Self(RwLock::new(Some(transition)))
    }
}

#[uniffi::export]
impl CloseTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersister>,
    ) -> Result<(), ReceiverPersistedError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let value = self.0.write().expect("Lock should not be poisoned").take();
        value
            .expect("Already saved or moved")
            .save(&adapter)
            .map_err(ReceiverPersistedError::from)?;
        Ok(())
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
    ) -> Result<(), ReceiverPersistedError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = self.0.write().expect("Lock should not be poisoned").take();
        value
            .expect("Already saved or moved")
            .save_async(&adapter)
            .await
            .map_err(ReceiverPersistedError::from)?;
        Ok(())
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct PendingFallbackTransition(
    Arc<
        RwLock<
            Option<payjoin::persist::TerminalTransition<payjoin::receive::v2::SessionEvent, ()>>,
        >,
    >,
);

#[uniffi::export]
impl PendingFallbackTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersister>,
    ) -> Result<(), ReceiverPersistedError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.0.write().expect("Lock should not be poisoned");

        let value = inner.take().expect("Already saved or moved");

        value
            .save(&adapter)
            .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
        Ok(())
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
    ) -> Result<(), ReceiverPersistedError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.0.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };

        value
            .save_async(&adapter)
            .await
            .map_err(|e| ReceiverPersistedError::from(ImplementationError::new(e)))?;
        Ok(())
    }
}

#[derive(Clone, uniffi::Object)]
pub struct ReceiverPendingFallback(
    Arc<payjoin::receive::v2::Receiver<payjoin::receive::v2::PendingFallback>>,
);

impl From<payjoin::receive::v2::Receiver<payjoin::receive::v2::PendingFallback>>
    for ReceiverPendingFallback
{
    fn from(value: payjoin::receive::v2::Receiver<payjoin::receive::v2::PendingFallback>) -> Self {
        Self(Arc::new(value))
    }
}

impl From<ReceiverPendingFallback>
    for payjoin::receive::v2::Receiver<payjoin::receive::v2::PendingFallback>
{
    fn from(value: ReceiverPendingFallback) -> Self { value.0.as_ref().clone() }
}

#[uniffi::export]
impl ReceiverPendingFallback {
    pub fn fallback_tx(&self) -> Vec<u8> {
        payjoin::bitcoin::consensus::encode::serialize(self.0.fallback_tx())
    }

    pub fn close(&self) -> PendingFallbackTransition {
        PendingFallbackTransition(Arc::new(RwLock::new(Some(self.0.as_ref().clone().close()))))
    }
}

/// Session persister that should save and load events as JSON strings.
#[uniffi::export(with_foreign)]
pub trait JsonReceiverSessionPersister: Send + Sync {
    fn save(&self, event: String) -> Result<(), ForeignError>;
    fn load(&self) -> Result<Vec<String>, ForeignError>;
    fn close(&self) -> Result<(), ForeignError>;
}

/// Adapter for the [JsonReceiverSessionPersister] trait to use the save and load callbacks.
struct CallbackPersisterAdapter {
    callback_persister: Arc<dyn JsonReceiverSessionPersister>,
}

impl CallbackPersisterAdapter {
    pub fn new(callback_persister: Arc<dyn JsonReceiverSessionPersister>) -> Self {
        Self { callback_persister }
    }
}

impl payjoin::persist::SessionPersister for CallbackPersisterAdapter {
    type SessionEvent = payjoin::receive::v2::SessionEvent;
    type InternalStorageError = ForeignError;

    fn save_event(&self, event: Self::SessionEvent) -> Result<(), Self::InternalStorageError> {
        let uni_event: ReceiverSessionEvent = event.into();
        self.callback_persister
            .save(uni_event.to_json().map_err(|e| ForeignError::InternalError(e.to_string()))?)
    }

    fn load(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Self::SessionEvent>>, Self::InternalStorageError> {
        let res = self.callback_persister.load()?;
        let events = res
            .into_iter()
            .map(|event| {
                ReceiverSessionEvent::from_json(event)
                    .map_err(|e| ForeignError::InternalError(e.to_string()))
                    .map(|e| e.into())
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Box::new(events.into_iter()))
    }

    fn close(&self) -> Result<(), Self::InternalStorageError> { self.callback_persister.close() }
}

/// Async session persister that should save and load events as JSON strings.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait JsonReceiverSessionPersisterAsync: Send + Sync {
    async fn save(&self, event: String) -> Result<(), ForeignError>;
    async fn load(&self) -> Result<Vec<String>, ForeignError>;
    async fn close(&self) -> Result<(), ForeignError>;
}

/// Adapter for the [JsonReceiverSessionPersisterAsync] trait to use the save and load callbacks.
struct AsyncCallbackPersisterAdapter {
    callback_persister: Arc<dyn JsonReceiverSessionPersisterAsync>,
}

impl AsyncCallbackPersisterAdapter {
    pub fn new(callback_persister: Arc<dyn JsonReceiverSessionPersisterAsync>) -> Self {
        Self { callback_persister }
    }
}

impl payjoin::persist::AsyncSessionPersister for AsyncCallbackPersisterAdapter {
    type SessionEvent = payjoin::receive::v2::SessionEvent;
    type InternalStorageError = ForeignError;

    fn save_event(
        &self,
        event: Self::SessionEvent,
    ) -> impl std::future::Future<Output = Result<(), Self::InternalStorageError>> + Send {
        let uni_event: ReceiverSessionEvent = event.into();
        let persister = self.callback_persister.clone();
        async move {
            let json =
                uni_event.to_json().map_err(|e| ForeignError::InternalError(e.to_string()))?;
            persister.save(json).await
        }
    }

    fn load(
        &self,
    ) -> impl std::future::Future<
        Output = Result<
            Box<dyn Iterator<Item = Self::SessionEvent> + Send>,
            Self::InternalStorageError,
        >,
    > + Send {
        let persister = self.callback_persister.clone();
        async move {
            let res = persister.load().await?;
            let events: Vec<_> = res
                .into_iter()
                .map(|event| {
                    ReceiverSessionEvent::from_json(event)
                        .map_err(|e| ForeignError::InternalError(e.to_string()))
                        .map(Into::into)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Box::new(events.into_iter()) as Box<dyn Iterator<Item = _> + Send>)
        }
    }

    fn close(
        &self,
    ) -> impl std::future::Future<Output = Result<(), Self::InternalStorageError>> + Send {
        let persister = self.callback_persister.clone();
        async move { persister.close().await }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TXID: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn outpoint() -> OutPoint { OutPoint { txid: TXID.to_string(), vout: 0 } }

    fn p2wpkh_txout() -> TxOut {
        let mut script_pubkey = vec![0x00, 0x14];
        script_pubkey.extend([0x01; 20]);
        TxOut { value_sat: 100_000, script_pubkey }
    }

    fn p2tr_txout() -> TxOut {
        let mut script_pubkey = vec![0x51, 0x20];
        script_pubkey.extend([0x01; 32]);
        TxOut { value_sat: 100_000, script_pubkey }
    }

    #[test]
    fn typed_constructors_accept_matching_script_types() {
        InputPair::new_p2wpkh(p2wpkh_txout(), outpoint()).expect("valid p2wpkh input");
        InputPair::new_p2tr_keyspend(p2tr_txout(), outpoint()).expect("valid p2tr key path input");
        InputPair::new_p2tr_scriptpath_spend(
            p2tr_txout(),
            outpoint(),
            Weight { weight_units: 200 },
        )
        .expect("valid p2tr script path input");
    }

    #[test]
    fn typed_constructors_reject_mismatched_script_types() {
        assert!(matches!(
            InputPair::new_p2wpkh(p2tr_txout(), outpoint()),
            Err(InputPairError::InvalidPsbtInput(_))
        ));
        assert!(matches!(
            InputPair::new_p2tr_keyspend(p2wpkh_txout(), outpoint()),
            Err(InputPairError::InvalidPsbtInput(_))
        ));
        assert!(matches!(
            InputPair::new_p2tr_scriptpath_spend(
                p2wpkh_txout(),
                outpoint(),
                Weight { weight_units: 200 }
            ),
            Err(InputPairError::InvalidPsbtInput(_))
        ));
    }

    #[test]
    fn typed_constructors_reject_invalid_ffi_values() {
        let bad_outpoint = OutPoint { txid: "not-a-txid".to_string(), vout: 0 };
        assert!(matches!(
            InputPair::new_p2wpkh(p2wpkh_txout(), bad_outpoint),
            Err(InputPairError::InvalidOutPoint { .. })
        ));

        let too_much = TxOut { value_sat: u64::MAX, ..p2tr_txout() };
        assert!(matches!(
            InputPair::new_p2tr_keyspend(too_much, outpoint()),
            Err(InputPairError::FfiValidation(FfiValidationError::AmountOutOfRange { .. }))
        ));

        assert!(matches!(
            InputPair::new_p2tr_scriptpath_spend(
                p2tr_txout(),
                outpoint(),
                Weight { weight_units: u64::MAX }
            ),
            Err(InputPairError::FfiValidation(FfiValidationError::WeightOutOfRange { .. }))
        ));
    }

    #[test]
    fn p2wsh_constructor_validates_script_type() {
        let mut script_pubkey = vec![0x00, 0x20];
        script_pubkey.extend([0x01; 32]);
        let p2wsh_txout = TxOut { value_sat: 100_000, script_pubkey };
        InputPair::new_p2wsh(p2wsh_txout, outpoint(), Weight { weight_units: 300 })
            .expect("valid p2wsh input");

        assert!(matches!(
            InputPair::new_p2wsh(p2wpkh_txout(), outpoint(), Weight { weight_units: 300 }),
            Err(InputPairError::InvalidPsbtInput(_))
        ));
    }

    /// An unsigned P2TR input has no witness to predict its weight from, so the
    /// generic constructor fails without a caller supplied weight while the key
    /// path constructor supplies it.
    #[test]
    fn p2tr_keyspend_does_not_need_caller_weight() {
        let txin = TxIn {
            previous_output: outpoint(),
            script_sig: vec![],
            sequence: u32::MAX,
            witness: vec![],
        };
        let psbtin = PsbtInput {
            witness_utxo: Some(p2tr_txout()),
            redeem_script: None,
            witness_script: None,
        };
        assert!(matches!(
            InputPair::new(txin, psbtin, None),
            Err(InputPairError::InvalidPsbtInput(_))
        ));

        InputPair::new_p2tr_keyspend(p2tr_txout(), outpoint()).expect("valid p2tr key path input");
    }

    fn p2pkh_script_pubkey() -> Vec<u8> {
        let mut script_pubkey = vec![0x76, 0xa9, 0x14];
        script_pubkey.extend([0x01; 20]);
        script_pubkey.extend([0x88, 0xac]);
        script_pubkey
    }

    fn funding_tx(script_pubkey: Vec<u8>) -> payjoin::bitcoin::Transaction {
        payjoin::bitcoin::Transaction {
            version: payjoin::bitcoin::transaction::Version::TWO,
            lock_time: payjoin::bitcoin::absolute::LockTime::ZERO,
            input: vec![payjoin::bitcoin::TxIn::default()],
            output: vec![payjoin::bitcoin::TxOut {
                value: payjoin::bitcoin::Amount::from_sat(100_000),
                script_pubkey: payjoin::bitcoin::ScriptBuf::from_bytes(script_pubkey),
            }],
        }
    }

    #[test]
    fn decode_transaction_rejects_trailing_bytes() {
        let tx = funding_tx(p2pkh_script_pubkey());
        let mut tx_bytes = payjoin::bitcoin::consensus::serialize(&tx);
        assert_eq!(decode_transaction(&tx_bytes).expect("valid transaction"), tx);

        tx_bytes.push(0x00);
        assert!(matches!(
            decode_transaction(&tx_bytes),
            Err(TransactionParseError::InvalidTransaction(_))
        ));
    }

    #[test]
    fn p2pkh_constructor_accepts_funding_transaction() {
        let tx = funding_tx(p2pkh_script_pubkey());
        let outpoint = OutPoint { txid: tx.compute_txid().to_string(), vout: 0 };
        InputPair::new_p2pkh(payjoin::bitcoin::consensus::serialize(&tx), outpoint)
            .expect("valid p2pkh input");
    }

    #[test]
    fn p2pkh_constructor_rejects_invalid_funding_transaction() {
        let tx = funding_tx(p2pkh_script_pubkey());
        let tx_bytes = payjoin::bitcoin::consensus::serialize(&tx);
        let txid = tx.compute_txid().to_string();

        // Output index past the end of the funding transaction
        assert!(matches!(
            InputPair::new_p2pkh(tx_bytes.clone(), OutPoint { txid, vout: 1 }),
            Err(InputPairError::InvalidPsbtInput(_))
        ));

        // Funding transaction does not hash to the outpoint txid
        assert!(matches!(
            InputPair::new_p2pkh(tx_bytes.clone(), outpoint()),
            Err(InputPairError::InvalidPsbtInput(_))
        ));

        // Funding output is not P2PKH
        let p2wpkh_tx = funding_tx(p2wpkh_txout().script_pubkey);
        assert!(matches!(
            InputPair::new_p2pkh(
                payjoin::bitcoin::consensus::serialize(&p2wpkh_tx),
                OutPoint { txid: p2wpkh_tx.compute_txid().to_string(), vout: 0 }
            ),
            Err(InputPairError::InvalidPsbtInput(_))
        ));

        assert!(matches!(
            InputPair::new_p2pkh(vec![0x00], outpoint()),
            Err(InputPairError::TransactionDecode(TransactionParseError::InvalidTransaction(_)))
        ));

        let mut too_much = funding_tx(p2pkh_script_pubkey());
        too_much.output[0].value = payjoin::bitcoin::Amount::from_sat(u64::MAX);
        assert!(matches!(
            InputPair::new_p2pkh(
                payjoin::bitcoin::consensus::serialize(&too_much),
                OutPoint { txid: too_much.compute_txid().to_string(), vout: 0 }
            ),
            Err(InputPairError::FfiValidation(FfiValidationError::AmountOutOfRange { .. }))
        ));

        let mut trailing_bytes = tx_bytes;
        trailing_bytes.push(0x00);
        assert!(matches!(
            InputPair::new_p2pkh(trailing_bytes, outpoint()),
            Err(InputPairError::TransactionDecode(TransactionParseError::InvalidTransaction(_)))
        ));
    }
}
