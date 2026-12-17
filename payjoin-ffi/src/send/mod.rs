use std::str::FromStr;
use std::sync::{Arc, RwLock};

pub use error::{
    BuildSenderError, CreateRequestError, DecapsulationError, PsbtParseError, ResponseError,
    SenderInputError,
};

use crate::error::ForeignError;
pub use crate::error::{ImplementationError, SerdeJsonError};
use crate::ohttp::ClientResponse;
use crate::request::Request;
use crate::send::error::{SenderError, SenderPersistedError, SenderReplayError};
use crate::uri::PjUri;
use crate::validation::{validate_amount_sat, validate_fee_rate_sat_per_kwu};

pub mod error;

macro_rules! impl_save_for_transition {
    ($ty:ident, $next_state:ident) => {
        #[uniffi::export]
        impl $ty {
            pub fn save(
                &self,
                persister: Arc<dyn JsonSenderSessionPersister>,
            ) -> Result<$next_state, SenderPersistedError> {
                let adapter = CallbackPersisterAdapter::new(persister);
                let mut inner = self.0.write().expect("Lock should not be poisoned");

                let value = inner.take().expect("Already saved or moved");

                let res = value.save(&adapter).map_err(SenderPersistedError::from)?;
                Ok(res.into())
            }

            pub async fn save_async(
                &self,
                persister: Arc<dyn JsonSenderSessionPersisterAsync>,
            ) -> Result<$next_state, SenderPersistedError> {
                let adapter = AsyncCallbackPersisterAdapter::new(persister);
                // Extract value while holding the lock, then drop the guard before await
                let value = {
                    let mut inner = self.0.write().expect("Lock should not be poisoned");
                    inner.take().expect("Already saved or moved")
                };

                let res = value.save_async(&adapter).await.map_err(SenderPersistedError::from)?;
                Ok(res.into())
            }
        }
    };
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct SenderCancelTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::NextStateTransition<
                    payjoin::send::v2::SessionEvent,
                    payjoin::send::v2::Sender<payjoin::send::v2::PendingFallback>,
                >,
            >,
        >,
    >,
);

#[uniffi::export]
impl SenderCancelTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonSenderSessionPersister>,
    ) -> Result<SenderPendingFallback, SenderPersistedError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.0.write().expect("Lock should not be poisoned");
        let value = inner.take().expect("Already saved or moved");
        let res = value
            .save(&adapter)
            .map_err(|e| SenderPersistedError::from(ImplementationError::new(e)))?;
        Ok(res.into())
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonSenderSessionPersisterAsync>,
    ) -> Result<SenderPendingFallback, SenderPersistedError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.0.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };
        let res = value
            .save_async(&adapter)
            .await
            .map_err(|e| SenderPersistedError::from(ImplementationError::new(e)))?;
        Ok(res.into())
    }
}

macro_rules! impl_cancel_for_sender {
    ($ty:ident) => {
        #[uniffi::export]
        impl $ty {
            /// Cancel the Payjoin session immediately.
            ///
            /// Returns a [`SenderCancelTransition`] that, once persisted, yields a
            /// [`SenderPendingFallback`] state. Call [`SenderPendingFallback::fallback_tx`] to get
            /// the original transaction
            pub fn cancel(&self) -> SenderCancelTransition {
                let transition = self.0.clone().cancel();
                SenderCancelTransition(Arc::new(RwLock::new(Some(transition))))
            }
        }
    };
}

impl_cancel_for_sender!(WithReplyKey);
impl_cancel_for_sender!(PollingForProposal);

#[derive(uniffi::Object, Debug, Clone)]
pub struct SenderSessionEvent(payjoin::send::v2::SessionEvent);

impl From<SenderSessionEvent> for payjoin::send::v2::SessionEvent {
    fn from(value: SenderSessionEvent) -> Self { value.0 }
}

impl From<payjoin::send::v2::SessionEvent> for SenderSessionEvent {
    fn from(value: payjoin::send::v2::SessionEvent) -> Self { SenderSessionEvent(value) }
}

#[uniffi::export]
impl SenderSessionEvent {
    pub fn to_json(&self) -> Result<String, SerdeJsonError> {
        serde_json::to_string(&self.0).map_err(Into::into)
    }

    #[uniffi::constructor]
    pub fn from_json(json: String) -> Result<Self, SerdeJsonError> {
        let event: payjoin::send::v2::SessionEvent = serde_json::from_str(&json)?;
        Ok(SenderSessionEvent(event))
    }
}

#[derive(Clone, uniffi::Object)]
pub struct SenderSessionOutcome(payjoin::send::v2::SessionOutcome);

impl From<payjoin::send::v2::SessionOutcome> for SenderSessionOutcome {
    fn from(value: payjoin::send::v2::SessionOutcome) -> Self { Self(value) }
}

impl From<SenderSessionOutcome> for payjoin::send::v2::SessionOutcome {
    fn from(value: SenderSessionOutcome) -> Self { value.0 }
}

#[uniffi::export]
impl SenderSessionOutcome {
    pub fn is_success(&self) -> bool {
        matches!(self.0, payjoin::send::v2::SessionOutcome::Success(_))
    }

    pub fn success_psbt_base64(&self) -> Option<String> {
        match &self.0 {
            payjoin::send::v2::SessionOutcome::Success(psbt) => Some(psbt.to_string()),
            _ => None,
        }
    }

    pub fn is_aborted(&self) -> bool {
        matches!(self.0, payjoin::send::v2::SessionOutcome::Aborted)
    }
}

#[derive(Clone, uniffi::Enum)]
pub enum SendSession {
    WithReplyKey { inner: Arc<WithReplyKey> },
    PollingForProposal { inner: Arc<PollingForProposal> },
    SenderPendingFallback { inner: Arc<SenderPendingFallback> },
    Closed { inner: Arc<SenderSessionOutcome> },
}

impl From<payjoin::send::v2::SendSession> for SendSession {
    fn from(value: payjoin::send::v2::SendSession) -> Self {
        use payjoin::send::v2::SendSession;
        match value {
            SendSession::WithReplyKey(inner) =>
                Self::WithReplyKey { inner: Arc::new(inner.into()) },
            SendSession::PollingForProposal(inner) =>
                Self::PollingForProposal { inner: Arc::new(inner.into()) },
            SendSession::PendingFallback(inner) =>
                Self::SenderPendingFallback { inner: Arc::new(inner.into()) },
            SendSession::Closed(session_outcome) =>
                Self::Closed { inner: Arc::new(session_outcome.into()) },
        }
    }
}

#[derive(uniffi::Object)]
pub struct SenderReplayResult {
    state: SendSession,
    session_history: SenderSessionHistory,
}

#[uniffi::export]
impl SenderReplayResult {
    pub fn state(&self) -> SendSession { self.state.clone() }

    pub fn session_history(&self) -> SenderSessionHistory { self.session_history.clone() }
}

#[uniffi::export]
pub fn replay_sender_event_log(
    persister: Arc<dyn JsonSenderSessionPersister>,
) -> Result<SenderReplayResult, SenderReplayError> {
    let adapter = CallbackPersisterAdapter::new(persister);
    let (state, session_history) = payjoin::send::v2::replay_event_log(&adapter)?;
    Ok(SenderReplayResult { state: state.into(), session_history: session_history.into() })
}

#[uniffi::export]
pub async fn replay_sender_event_log_async(
    persister: Arc<dyn JsonSenderSessionPersisterAsync>,
) -> Result<SenderReplayResult, SenderReplayError> {
    let adapter = AsyncCallbackPersisterAdapter::new(persister);
    let (state, session_history) = payjoin::send::v2::replay_event_log_async(&adapter).await?;
    Ok(SenderReplayResult { state: state.into(), session_history: session_history.into() })
}

/// Represents the status of a session that can be inferred from the information in the session
/// event log.
#[derive(uniffi::Object)]
pub struct SenderSessionStatus {
    inner: payjoin::send::v2::SessionStatus,
}

impl From<payjoin::send::v2::SessionStatus> for SenderSessionStatus {
    fn from(value: payjoin::send::v2::SessionStatus) -> Self { Self { inner: value } }
}

impl From<SenderSessionStatus> for payjoin::send::v2::SessionStatus {
    fn from(value: SenderSessionStatus) -> Self { value.inner }
}

#[derive(uniffi::Object)]
pub struct PjParam(payjoin::uri::v2::PjParam);

impl From<payjoin::uri::v2::PjParam> for PjParam {
    fn from(value: payjoin::uri::v2::PjParam) -> Self { Self(value) }
}

impl From<PjParam> for payjoin::uri::v2::PjParam {
    fn from(value: PjParam) -> Self { value.0 }
}

#[uniffi::export]
impl PjParam {
    /// The receiver's ephemeral HPKE public key, as 33 compressed bytes.
    ///
    /// Stable for the lifetime of a receive session. Consumers use it to
    /// deduplicate and resume sender sessions and to ensure a receiver key
    /// is not reused across sessions, without parsing the endpoint fragment.
    pub fn receiver_pubkey(&self) -> Vec<u8> {
        self.0.receiver_pubkey().to_compressed_bytes().to_vec()
    }
}

#[derive(uniffi::Object, Clone)]
pub struct SenderSessionHistory(pub payjoin::send::v2::SessionHistory);

impl From<payjoin::send::v2::SessionHistory> for SenderSessionHistory {
    fn from(value: payjoin::send::v2::SessionHistory) -> Self { Self(value) }
}

impl From<SenderSessionHistory> for payjoin::send::v2::SessionHistory {
    fn from(value: SenderSessionHistory) -> Self { value.0 }
}

#[uniffi::export]
impl SenderSessionHistory {
    /// Fallback transaction from the session if present
    pub fn fallback_tx(&self) -> Vec<u8> {
        payjoin::bitcoin::consensus::encode::serialize(&self.0.fallback_tx())
    }

    pub fn pj_param(&self) -> Arc<PjParam> { Arc::new(self.0.pj_param().to_owned().into()) }

    pub fn status(&self) -> SenderSessionStatus { self.0.status().into() }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct InitialSendTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::NextStateTransition<
                    payjoin::send::v2::SessionEvent,
                    payjoin::send::v2::Sender<payjoin::send::v2::WithReplyKey>,
                >,
            >,
        >,
    >,
);

#[uniffi::export]
impl InitialSendTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonSenderSessionPersister>,
    ) -> Result<WithReplyKey, ForeignError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.0.write().expect("Lock should not be poisoned");

        let value = inner.take().expect("Already saved or moved");

        let res = value.save(&adapter).map_err(|e| ForeignError::InternalError(e.to_string()))?;
        Ok(res.into())
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonSenderSessionPersisterAsync>,
    ) -> Result<WithReplyKey, ForeignError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.0.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };

        let res = value
            .save_async(&adapter)
            .await
            .map_err(|e| ForeignError::InternalError(e.to_string()))?;
        Ok(res.into())
    }
}

/// Fetches the post-quantum OHTTP key configurations of the directory named in a URI that offers
/// BIP 77's post-quantum layer, the first of two steps that fetch the receiver's keys before a
/// session exists.
///
/// Returned by [`PjUri::pq_config_fetch`]. [`PqConfigFetch::create_request`] asks the directory for
/// its key configuration list, and [`PqConfigFetch::process_response`] returns the second step, a
/// [`PqKeyFetch`], in a [`PqConfigFetchStep`].
///
/// Nothing of either step is persisted, so an interrupted fetch starts again here. The fetch needs
/// no PSBT. Finish both steps before funding the Original PSBT, so that a fetch that fails leaves
/// no coins reserved.
#[derive(Clone, Debug, uniffi::Object)]
pub struct PqConfigFetch(payjoin::send::v2::PqConfigFetch);

impl From<payjoin::send::v2::PqConfigFetch> for PqConfigFetch {
    fn from(value: payjoin::send::v2::PqConfigFetch) -> Self { Self(value) }
}

#[uniffi::export]
impl PqConfigFetch {
    /// Construct an OHTTP encapsulated request for the directory's key configuration list.
    pub fn create_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestOhttpContext, CreateRequestError> {
        let (req, ctx) = self.0.create_request(ohttp_relay)?;
        Ok(RequestOhttpContext { request: req.into(), ohttp_ctx: Arc::new(ctx.into()) })
    }

    /// Process the directory's response to the request from [`PqConfigFetch::create_request`].
    ///
    /// Returns the step that fetches the receiver's keys, or an answer worth asking again for.
    ///
    /// An error is fatal: the directory refused the request, sent a response that can't be read,
    /// or lists no usable post-quantum configuration although the URI commits to one there. End
    /// the session. The error is never a reason to pay the URI as classic BIP 77.
    pub fn process_response(
        &self,
        response: &[u8],
        ohttp_ctx: &ClientResponse,
    ) -> Result<PqConfigFetchStep, SenderError> {
        use payjoin::send::v2::PqConfigFetchStep as Step;
        let step = self
            .0
            .process_response(response, ohttp_ctx.into())
            .map_err(|e| SenderError::Decapsulation(Arc::new(e.into())))?;
        Ok(match step {
            Step::Ready(fetch) => PqConfigFetchStep::Ready { inner: Arc::new(PqKeyFetch(fetch)) },
            Step::Retry(e) => PqConfigFetchStep::Retry { inner: Arc::new(e.into()) },
        })
    }
}

/// The outcome of [`PqConfigFetch::process_response`].
#[derive(uniffi::Enum)]
pub enum PqConfigFetchStep {
    /// The directory lists a post-quantum configuration. Fetch the receiver's key message with
    /// this [`PqKeyFetch`].
    Ready { inner: Arc<PqKeyFetch> },
    /// The directory's answer is unusable for now. Ask again with the same [`PqConfigFetch`]. The
    /// [`DecapsulationError`] tells whether the relay may have caused the failure.
    Retry { inner: Arc<DecapsulationError> },
}

/// Fetches the receiver's key message, the second of two steps that fetch the receiver's keys
/// before a session exists.
///
/// Returned by [`PqConfigFetch::process_response`]. [`PqKeyFetch::create_request`] asks for the key
/// message, and [`PqKeyFetch::process_response`] checks it against the URI.
///
/// A receiver shares its URI only once the directory has stored its key message, so the key
/// mailbox of a valid URI is never empty. An empty one means the directory withheld or lost the
/// key message, and [`PqKeyFetch::process_response`] returns an error that ends the session.
#[derive(Clone, Debug, uniffi::Object)]
pub struct PqKeyFetch(payjoin::send::v2::PqKeyFetch);

/// The receiver's post-quantum keys, checked against the URI they were fetched for.
///
/// Pass them to [`SenderBuilder::with_pq_keys`].
#[derive(Clone, Debug, uniffi::Object)]
pub struct PqKeys(payjoin::send::v2::PqKeys);

/// The outcome of [`PqKeyFetch::process_response`].
#[derive(uniffi::Enum)]
pub enum PqKeyFetchStep {
    /// The receiver's keys match the URI. Pass them to [`SenderBuilder::with_pq_keys`].
    Ready { inner: Arc<PqKeys> },
    /// The directory's answer is unusable for now. Ask again with the same [`PqKeyFetch`].
    Retry { inner: Arc<DecapsulationError> },
    /// The receiver's keys match the URI but name a suite this library doesn't implement. Only
    /// the receiver could have chosen that suite, so a session built without keys may pay the URI
    /// as classic BIP 77.
    UnsupportedSuite,
}

#[uniffi::export]
impl PqKeyFetch {
    /// Construct an OHTTP encapsulated request for the receiver's key message.
    pub fn create_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestOhttpContext, CreateRequestError> {
        let (req, ctx) = self.0.create_request(ohttp_relay)?;
        Ok(RequestOhttpContext { request: req.into(), ohttp_ctx: Arc::new(ctx.into()) })
    }

    /// Process the directory's response to the request from [`PqKeyFetch::create_request`].
    ///
    /// An error is fatal: the key mailbox is empty, the directory refused the request or sent a
    /// response that can't be read, or the key message is malformed, doesn't match the URI, or
    /// names a supported OHTTP key configuration the directory doesn't list. End the session and
    /// don't pay the URI as classic BIP 77: the directory can cause any of these, and paying
    /// classic would let it strip the post-quantum layer. Only
    /// [`PqKeyFetchStep::UnsupportedSuite`], which the directory can't cause, allows that.
    pub fn process_response(
        &self,
        response: &[u8],
        ohttp_ctx: &ClientResponse,
    ) -> Result<PqKeyFetchStep, SenderError> {
        use payjoin::send::v2::PqKeyFetchStep as Step;
        let step = self
            .0
            .process_response(response, ohttp_ctx.into())
            .map_err(|e| SenderError::Decapsulation(Arc::new(e.into())))?;
        Ok(match step {
            Step::Ready(keys) => PqKeyFetchStep::Ready { inner: Arc::new(PqKeys(keys)) },
            Step::Retry(e) => PqKeyFetchStep::Retry { inner: Arc::new(e.into()) },
            Step::UnsupportedSuite => PqKeyFetchStep::UnsupportedSuite,
        })
    }
}

/// Builder for sender-side payjoin parameters
///
/// These parameters define how client wants to handle Payjoin.
#[derive(Clone, uniffi::Object)]
pub struct SenderBuilder(payjoin::send::v2::SenderBuilder);

impl From<payjoin::send::v2::SenderBuilder> for SenderBuilder {
    fn from(value: payjoin::send::v2::SenderBuilder) -> Self { Self(value) }
}

#[uniffi::export]
impl SenderBuilder {
    /// Prepare an HTTP request and request context to process the response
    ///
    /// Call [`SenderBuilder::build_recommended()`] or other `build` methods
    /// to create a [`WithReplyKey`]
    ///
    /// Only BIP 77 (v2) payjoin URIs are supported. A URI whose `pj` endpoint is
    /// BIP 78 (v1) only fails with [`SenderInputError::UnsupportedPjVersion`].
    #[uniffi::constructor]
    pub fn new(psbt: String, uri: Arc<PjUri>) -> Result<Self, SenderInputError> {
        let psbt = payjoin::bitcoin::psbt::Psbt::from_str(psbt.as_str())
            .map_err(PsbtParseError::from)
            .map_err(SenderInputError::Psbt)?;
        let uri: payjoin::PjUri = Arc::unwrap_or_clone(uri).into();
        // These bindings expose no v1 sender, so a BIP 78 endpoint is refused up front.
        let builder = match uri.extras().pj_param() {
            payjoin::PjParam::V2(pj_param) => payjoin::send::v2::SenderBuilder::from_parts(
                psbt,
                pj_param,
                uri.address(),
                uri.amount(),
            ),
            _ => return Err(SenderInputError::UnsupportedPjVersion),
        };
        Ok(builder.into())
    }

    /// Use BIP 77's post-quantum layer in the session, with the receiver's keys from
    /// [`PqKeyFetch::process_response`].
    ///
    /// Fails if the keys were fetched for another receiver's URI.
    pub fn with_pq_keys(&self, keys: &PqKeys) -> Result<Self, SenderInputError> {
        self.0.clone().with_pq_keys(keys.0.clone()).map(Into::into).map_err(
            |e: payjoin::send::BuildSenderError| SenderInputError::Build(Arc::new(e.into())),
        )
    }

    /// Disable output substitution even if the receiver didn't.
    ///
    /// This forbids receiver switching output or decreasing amount.
    /// It is generally **not** recommended to set this as it may prevent the receiver from
    /// doing advanced operations such as opening LN channels and it also guarantees the
    /// receiver will **not** reward the sender with a discount.
    pub fn always_disable_output_substitution(&self) -> Self {
        self.0.clone().always_disable_output_substitution().into()
    }
    // Calculate the recommended fee contribution for an Original PSBT.
    //
    // BIP 78 recommends contributing `originalPSBTFeeRate * vsize(sender_input_type)`.
    // The minfeerate parameter is set if the contribution is available in change.
    //
    // This method fails if no recommendation can be made or if the PSBT is malformed.
    pub fn build_recommended(
        &self,
        min_fee_rate_sat_per_kwu: u64,
    ) -> Result<InitialSendTransition, SenderInputError> {
        let fee_rate = validate_fee_rate_sat_per_kwu(min_fee_rate_sat_per_kwu)?;
        self.0
            .clone()
            .build_recommended(fee_rate)
            .map(|transition| InitialSendTransition(Arc::new(RwLock::new(Some(transition)))))
            .map_err(|e: payjoin::send::BuildSenderError| {
                SenderInputError::Build(Arc::new(e.into()))
            })
    }
    /// Offer the receiver contribution to pay for his input.
    ///
    /// These parameters will allow the receiver to take `max_fee_contribution_sats` from given change
    /// output to pay for additional inputs. The recommended fee is `size_of_one_input * fee_rate`.
    ///
    /// `change_index` specifies which output can be used to pay fee. If `None` is provided, then
    /// the output is auto-detected unless the supplied transaction has more than two outputs.
    ///
    /// `clamp_fee_contribution` decreases fee contribution instead of erroring.
    ///
    /// If this option is true and a transaction with change amount lower than fee
    /// contribution is provided then instead of returning error the fee contribution will
    /// be just lowered in the request to match the change amount.
    pub fn build_with_additional_fee(
        &self,
        max_fee_contribution_sats: u64,
        change_index: Option<u8>,
        min_fee_rate_sat_per_kwu: u64,
        clamp_fee_contribution: bool,
    ) -> Result<InitialSendTransition, SenderInputError> {
        let max_fee_contribution = validate_amount_sat(max_fee_contribution_sats)?;
        let fee_rate = validate_fee_rate_sat_per_kwu(min_fee_rate_sat_per_kwu)?;
        self.0
            .clone()
            .build_with_additional_fee(
                max_fee_contribution,
                change_index.map(|x| x as usize),
                fee_rate,
                clamp_fee_contribution,
            )
            .map(|transition| InitialSendTransition(Arc::new(RwLock::new(Some(transition)))))
            .map_err(|e: payjoin::send::BuildSenderError| {
                SenderInputError::Build(Arc::new(e.into()))
            })
    }
    /// Perform Payjoin without incentivizing the payee to cooperate.
    ///
    /// While it's generally better to offer some contribution some users may wish not to.
    /// This function disables contribution.
    pub fn build_non_incentivizing(
        &self,
        min_fee_rate_sat_per_kwu: u64,
    ) -> Result<InitialSendTransition, SenderInputError> {
        let fee_rate = validate_fee_rate_sat_per_kwu(min_fee_rate_sat_per_kwu)?;
        self.0
            .clone()
            .build_non_incentivizing(fee_rate)
            .map(|transition| InitialSendTransition(Arc::new(RwLock::new(Some(transition)))))
            .map_err(|e: payjoin::send::BuildSenderError| {
                SenderInputError::Build(Arc::new(e.into()))
            })
    }
}

#[derive(Clone, uniffi::Object)]
pub struct WithReplyKey(payjoin::send::v2::Sender<payjoin::send::v2::WithReplyKey>);

impl From<payjoin::send::v2::Sender<payjoin::send::v2::WithReplyKey>> for WithReplyKey {
    fn from(value: payjoin::send::v2::Sender<payjoin::send::v2::WithReplyKey>) -> Self {
        Self(value)
    }
}

impl From<WithReplyKey> for payjoin::send::v2::Sender<payjoin::send::v2::WithReplyKey> {
    fn from(value: WithReplyKey) -> Self { value.0 }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct WithReplyKeyTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::MaybeFatalTransition<
                    payjoin::send::v2::SessionEvent,
                    payjoin::send::v2::Sender<payjoin::send::v2::PollingForProposal>,
                    payjoin::send::v2::DecapsulationError,
                    (),
                    payjoin::send::v2::Sender<payjoin::send::v2::WithReplyKey>,
                >,
            >,
        >,
    >,
);

#[uniffi::export]
impl WithReplyKeyTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonSenderSessionPersister>,
    ) -> Result<PollingForProposal, SenderPersistedError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.0.write().expect("Lock should not be poisoned");

        let value = inner.take().expect("Already saved or moved");

        let res = value.save(&adapter).map_err(SenderPersistedError::from)?;
        Ok(res.into())
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonSenderSessionPersisterAsync>,
    ) -> Result<PollingForProposal, SenderPersistedError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.0.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };

        let res = value.save_async(&adapter).await.map_err(SenderPersistedError::from)?;
        Ok(res.into())
    }
}

#[uniffi::export]
impl WithReplyKey {
    /// Construct serialized Request and Context from a Payjoin Proposal.
    ///
    /// Important: This request must not be retried or reused on failure.
    /// Retransmitting the same ciphertext breaks OHTTP privacy properties.
    /// The specific concern is that the relay can see that a request is being retried.
    pub fn create_v2_post_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestOhttpContext, CreateRequestError> {
        match self.0.create_v2_post_request(ohttp_relay) {
            Ok((req, ctx)) =>
                Ok(RequestOhttpContext { request: req.into(), ohttp_ctx: Arc::new(ctx.into()) }),
            Err(e) => Err(e.into()),
        }
    }

    /// Decodes and validates the response.
    /// Call this method with a response from the receiver to continue the BIP77 flow.
    /// A successful response can either be `None` if the relay has no response yet,
    /// or `Some(Psbt)`.
    /// If the response is a valid PSBT you should sign and broadcast it.
    pub fn process_response(
        &self,
        response: &[u8],
        post_ctx: &ClientResponse,
    ) -> WithReplyKeyTransition {
        WithReplyKeyTransition(Arc::new(RwLock::new(Some(
            self.0.clone().process_response(response, post_ctx.into()),
        ))))
    }
}

#[derive(uniffi::Record)]
pub struct RequestV1Context {
    pub request: Request,
    pub context: Arc<V1Context>,
}

/// Data required for validation of response.
/// This type is used to process the response. Get it from SenderBuilder's build methods. Then you only need to call .process_response() on it to continue BIP78 flow.
#[derive(Clone, uniffi::Object)]
pub struct V1Context(Arc<payjoin::send::v1::V1Context>);
impl From<payjoin::send::v1::V1Context> for V1Context {
    fn from(value: payjoin::send::v1::V1Context) -> Self { Self(Arc::new(value)) }
}

#[uniffi::export]
impl V1Context {
    /// Decodes and validates the response.
    /// Call this method with response from receiver to continue BIP78 flow. If the response is valid you will get appropriate PSBT that you should sign and broadcast.
    pub fn process_response(&self, response: &[u8]) -> Result<String, ResponseError> {
        <payjoin::send::v1::V1Context as Clone>::clone(&self.0.clone())
            .process_response(response)
            .map(|e| e.to_string())
            .map_err(Into::into)
    }
}

#[derive(uniffi::Record)]
pub struct RequestOhttpContext {
    pub request: crate::Request,
    pub ohttp_ctx: Arc<crate::ClientResponse>,
}

#[derive(uniffi::Object)]
pub struct PollingForProposal(payjoin::send::v2::Sender<payjoin::send::v2::PollingForProposal>);

impl From<payjoin::send::v2::Sender<payjoin::send::v2::PollingForProposal>> for PollingForProposal {
    fn from(value: payjoin::send::v2::Sender<payjoin::send::v2::PollingForProposal>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Enum)]
pub enum PollingForProposalTransitionOutcome {
    Progress { psbt_base64: String },
    Stasis { inner: Arc<PollingForProposal> },
}

impl
    From<
        payjoin::persist::OptionalTransitionOutcome<
            payjoin::bitcoin::Psbt,
            payjoin::send::v2::Sender<payjoin::send::v2::PollingForProposal>,
        >,
    > for PollingForProposalTransitionOutcome
{
    fn from(
        value: payjoin::persist::OptionalTransitionOutcome<
            payjoin::bitcoin::Psbt,
            payjoin::send::v2::Sender<payjoin::send::v2::PollingForProposal>,
        >,
    ) -> Self {
        match value {
            payjoin::persist::OptionalTransitionOutcome::Progress(psbt) =>
                Self::Progress { psbt_base64: psbt.to_string() },
            payjoin::persist::OptionalTransitionOutcome::Stasis(state) =>
                Self::Stasis { inner: Arc::new(state.into()) },
        }
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct PollingForProposalTransition(
    Arc<
        RwLock<
            Option<
                payjoin::persist::MaybeSuccessTransitionWithNoResults<
                    payjoin::send::v2::SessionEvent,
                    payjoin::bitcoin::Psbt,
                    payjoin::send::v2::Sender<payjoin::send::v2::PollingForProposal>,
                    payjoin::send::ResponseError,
                >,
            >,
        >,
    >,
);

impl_save_for_transition!(PollingForProposalTransition, PollingForProposalTransitionOutcome);

#[uniffi::export]
impl PollingForProposal {
    pub fn create_poll_request(
        &self,
        ohttp_relay: String,
    ) -> Result<RequestOhttpContext, CreateRequestError> {
        self.0
            .create_poll_request(ohttp_relay)
            .map(|(req, ctx)| RequestOhttpContext {
                request: req.into(),
                ohttp_ctx: Arc::new(ctx.into()),
            })
            .map_err(|e| e.into())
    }

    /// Decodes and validates the response.
    /// Call this method with a response from the receiver to continue the BIP77 flow.
    /// A successful response can either be `None` if the relay has no response yet,
    /// or `Some(Psbt)`.
    /// If the response is a valid PSBT you should sign and broadcast it.
    pub fn process_response(
        &self,
        response: &[u8],
        ohttp_ctx: &ClientResponse,
    ) -> PollingForProposalTransition {
        PollingForProposalTransition(Arc::new(RwLock::new(Some(
            self.0.clone().process_response(response, ohttp_ctx.into()),
        ))))
    }
}

#[derive(Clone, uniffi::Object)]
pub struct SenderPendingFallback(payjoin::send::v2::Sender<payjoin::send::v2::PendingFallback>);

impl From<payjoin::send::v2::Sender<payjoin::send::v2::PendingFallback>> for SenderPendingFallback {
    fn from(value: payjoin::send::v2::Sender<payjoin::send::v2::PendingFallback>) -> Self {
        Self(value)
    }
}

#[derive(uniffi::Object)]
#[allow(clippy::type_complexity)]
pub struct BroadcastedTransition(
    Arc<RwLock<Option<payjoin::persist::TerminalTransition<payjoin::send::v2::SessionEvent, ()>>>>,
);

#[uniffi::export]
impl BroadcastedTransition {
    pub fn save(
        &self,
        persister: Arc<dyn JsonSenderSessionPersister>,
    ) -> Result<(), SenderPersistedError> {
        let adapter = CallbackPersisterAdapter::new(persister);
        let mut inner = self.0.write().expect("Lock should not be poisoned");
        let value = inner.take().expect("Already saved or moved");
        value.save(&adapter).map_err(|e| SenderPersistedError::from(ImplementationError::new(e)))
    }

    pub async fn save_async(
        &self,
        persister: Arc<dyn JsonSenderSessionPersisterAsync>,
    ) -> Result<(), SenderPersistedError> {
        let adapter = AsyncCallbackPersisterAdapter::new(persister);
        let value = {
            let mut inner = self.0.write().expect("Lock should not be poisoned");
            inner.take().expect("Already saved or moved")
        };
        value
            .save_async(&adapter)
            .await
            .map_err(|e| SenderPersistedError::from(ImplementationError::new(e)))
    }
}

#[uniffi::export]
impl SenderPendingFallback {
    /// Returns the fallback transaction as consensus-encoded raw bytes.
    ///
    /// This is the sender's original transaction that should be broadcast to
    /// complete the payment without Payjoin.
    pub fn fallback_tx(&self) -> Vec<u8> {
        payjoin::bitcoin::consensus::serialize(self.0.fallback_tx())
    }

    /// Mark the session as complete, signaling that the fallback transaction
    /// has been broadcast or its control has been transferred.
    ///
    /// Persist the returned [`BroadcastedTransition`] to close the session.
    pub fn close(&self) -> BroadcastedTransition {
        BroadcastedTransition(Arc::new(RwLock::new(Some(self.0.close()))))
    }
}

/// Session persister that should save and load events as JSON strings.
#[uniffi::export(with_foreign)]
pub trait JsonSenderSessionPersister: Send + Sync {
    fn save(&self, event: String) -> Result<(), ForeignError>;
    fn load(&self) -> Result<Vec<String>, ForeignError>;
    fn close(&self) -> Result<(), ForeignError>;
}

// The adapter to use the save and load callbacks
#[derive(Clone)]
struct CallbackPersisterAdapter {
    callback_persister: Arc<dyn JsonSenderSessionPersister>,
}

impl CallbackPersisterAdapter {
    pub fn new(callback_persister: Arc<dyn JsonSenderSessionPersister>) -> Self {
        Self { callback_persister }
    }
}

// Implement the Persister trait for the adapter
impl payjoin::persist::SessionPersister for CallbackPersisterAdapter {
    type SessionEvent = payjoin::send::v2::SessionEvent;
    type InternalStorageError = ForeignError;

    fn save_event(&self, event: Self::SessionEvent) -> Result<(), Self::InternalStorageError> {
        let event: SenderSessionEvent = event.into();
        self.callback_persister
            .save(event.to_json().map_err(|e| ForeignError::InternalError(e.to_string()))?)
    }

    fn load(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Self::SessionEvent>>, Self::InternalStorageError> {
        let res = self.callback_persister.load()?;
        let events = res
            .into_iter()
            .map(|event| {
                SenderSessionEvent::from_json(event)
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
pub trait JsonSenderSessionPersisterAsync: Send + Sync {
    async fn save(&self, event: String) -> Result<(), ForeignError>;
    async fn load(&self) -> Result<Vec<String>, ForeignError>;
    async fn close(&self) -> Result<(), ForeignError>;
}

/// Adapter for the [JsonSenderSessionPersisterAsync] trait to use the save and load callbacks.
struct AsyncCallbackPersisterAdapter {
    callback_persister: Arc<dyn JsonSenderSessionPersisterAsync>,
}

impl AsyncCallbackPersisterAdapter {
    pub fn new(callback_persister: Arc<dyn JsonSenderSessionPersisterAsync>) -> Self {
        Self { callback_persister }
    }
}

impl payjoin::persist::AsyncSessionPersister for AsyncCallbackPersisterAdapter {
    type SessionEvent = payjoin::send::v2::SessionEvent;
    type InternalStorageError = ForeignError;

    fn save_event(
        &self,
        event: Self::SessionEvent,
    ) -> impl std::future::Future<Output = Result<(), Self::InternalStorageError>> + Send {
        let uni_event: SenderSessionEvent = event.into();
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
                    SenderSessionEvent::from_json(event)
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

#[cfg(all(test, feature = "_test-utils"))]
mod tests {
    use payjoin_test_utils::ORIGINAL_PSBT;

    use super::*;
    use crate::uri::Uri;

    const V1_PJ_URI: &str =
        "bitcoin:12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX?amount=1&pj=https://example.com";
    const V2_PJ_URI: &str = "bitcoin:2N47mmrWXsNBvQR6k78hWJoTji57zXwNcU7?pjos=0&pj=HTTPS://PAYJO.IN/TXJCGKTKXLUUZ%23EX1WKV8CEC-OH1QYPM59NK2LXXS4890SUAXXYT25Z2VAPHP0X7YEYCJXGWAG6UG9ZU6NQ-RK1Q0DJS3VVDXWQQTLQ8022QGXSX7ML9PHZ6EDSF6AKEWQG758JPS2EV";

    // check_pj_supported accepts BIP 78 and BIP 77 endpoints alike, so a v1 URI
    // reaches SenderBuilder::new and the version check has to happen there.
    fn pj_uri(uri: &str) -> Arc<PjUri> {
        Uri::parse(uri.to_string())
            .expect("valid URI")
            .check_pj_supported()
            .expect("payjoin to be supported")
    }

    #[test]
    fn v1_uri_is_rejected_with_typed_error() {
        let err = SenderBuilder::new(ORIGINAL_PSBT.to_string(), pj_uri(V1_PJ_URI))
            .err()
            .expect("v1 URI must be rejected");
        assert!(matches!(err, SenderInputError::UnsupportedPjVersion), "got {err:?}");
    }

    #[test]
    fn v2_uri_is_accepted() {
        SenderBuilder::new(ORIGINAL_PSBT.to_string(), pj_uri(V2_PJ_URI))
            .expect("v2 URI must be accepted");
    }
}
