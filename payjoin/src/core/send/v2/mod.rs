//! Send BIP 77 Payjoin v2
//!
//! This module contains types and methods used to implement sending via [BIP77
//! Payjoin](https://github.com/bitcoin/bips/blob/master/bip-0077.md).
//!
//! Usage is pretty simple:
//!
//! 1. Parse BIP21 as [`payjoin::Uri`](crate::Uri)
//! 2. Construct URI request parameters, a finalized “Original PSBT” paying .amount to .address
//! 3. (optional) Spawn a thread or async task that will broadcast the original PSBT fallback after
//!    delay (e.g. 1 minute) unless canceled
//! 4. Construct the [`Sender`] using [`SenderBuilder`] with the PSBT and payjoin uri
//! 5. Send the request(s) and receive response(s) by following on the extracted Context
//! 6. Sign and finalize the Payjoin Proposal PSBT
//! 7. Broadcast the Payjoin Transaction (and cancel the optional fallback broadcast)
//!
//! ## OHTTP Privacy Warning
//! Encapsulated requests whether GET or POST—**must not be retried or reused**.
//! Retransmitting the same ciphertext (including via automatic retries) breaks the unlinkability and privacy guarantees of OHTTP,
//! as it allows the relay to correlate requests by comparing ciphertexts.
//! Note: Even fresh requests may be linkable via metadata (e.g. client IP, request timing),
//! but request reuse makes correlation trivial for the relay.

use bitcoin::Address;
pub use error::{CreateRequestError, DecapsulationError};
use error::{InternalCreateRequestError, InternalDecapsulationError};
use serde::{Deserialize, Serialize};
pub use session::{
    replay_event_log, replay_event_log_async, SessionEvent, SessionHistory, SessionOutcome,
    SessionStatus,
};

use super::error::BuildSenderError;
use super::*;
use crate::core::Url;
use crate::error::{InternalReplayError, ReplayError};
use crate::hpke::{decrypt_message_b, encrypt_message_a, HpkeSecretKey};
use crate::ohttp::{
    ohttp_encapsulate, process_config_list_res, process_get_res, process_post_res,
    DirectoryPqKeyConfig, Encapsulation, OhttpResponse, PqOhttpKeys,
};
use crate::persist::{
    MaybeFatalTransition, MaybeFatalTransitionWithNoResults, MaybeSuccessTransitionWithNoResults,
    NextStateTransition, TerminalTransition,
};
use crate::pq::{ReplySecret, SeededRng, EK_BYTES};
use crate::uri::v2::PjParam;
use crate::{HpkeKeyPair, IntoUrl, PjUri, Request};

mod error;
mod session;

/// A builder to construct the properties of a [`Sender`].
/// V2 SenderBuilder differs from V1 in that it does not allow the receiver's output substitution preference to be disabled.
/// This is because all communications with the receiver are end-to-end authenticated. So a
/// malicious man in the middle can't substitute outputs, only the receiver can.
/// The receiver can always choose not to substitute outputs, however.
#[derive(Clone)]
pub struct SenderBuilder {
    pj_param: crate::uri::v2::PjParam,
    output_substitution: OutputSubstitution,
    psbt_ctx_builder: PsbtContextBuilder,
}

impl SenderBuilder {
    /// Prepare the context from which to make Sender requests
    ///
    /// Call [`SenderBuilder::build_recommended()`] or other `build` methods
    /// to create a [`Sender`]
    ///
    /// # Panics
    ///
    /// Panics if the URI's `pj` endpoint is BIP 78 (v1) only. A v2 sender cannot
    /// pay a v1 receiver, and a URI scanned from a QR code may well be one, so
    /// match on [`PjUri::extras`]`().pj_param()` and call
    /// [`SenderBuilder::from_parts`] with the [`crate::PjParam::V2`] contents
    /// instead. That leaves the v1 case for the caller to handle.
    #[deprecated(
        since = "1.1.0",
        note = "panics on v1 payjoin URIs; match on the URI's `PjParam` and use `SenderBuilder::from_parts`"
    )]
    pub fn new(psbt: Psbt, uri: PjUri) -> Self {
        match uri.extras().pj_param() {
            #[cfg(feature = "v1")]
            crate::uri::PjParam::V1(_) => unimplemented!("V2 SenderBuilder only supports v2 URLs"),
            crate::uri::PjParam::V2(pj_param) =>
                Self::from_parts(psbt, pj_param, uri.address(), uri.amount()),
        }
    }

    /// Prepare the context from which to make Sender requests from the parts of a
    /// [`PjUri`]: its BIP 77 `pj` parameter, the receiver's address, and the
    /// requested amount, if any.
    ///
    /// Obtain `pj_param` by matching [`crate::PjParam::V2`] out of
    /// [`PjUri::extras`]`().pj_param()`. A BIP 78 (v1) endpoint cannot be paid
    /// by this sender; the `v1` module's `SenderBuilder` handles those.
    ///
    /// Call [`SenderBuilder::build_recommended()`] or other `build` methods
    /// to create a [`Sender`]
    pub fn from_parts(
        psbt: Psbt,
        pj_param: &PjParam,
        address: &Address,
        amount: Option<Amount>,
    ) -> Self {
        Self {
            pj_param: pj_param.clone(),
            // Ignore the receiver's output substitution preference, because all
            // communications with the receiver are end-to-end authenticated. So a
            // malicious man in the middle can't substitute outputs, only the receiver can.
            output_substitution: OutputSubstitution::Enabled,
            psbt_ctx_builder: PsbtContextBuilder::new(psbt, address.script_pubkey(), amount),
        }
    }

    /// Disable output substitution even if the receiver didn't.
    ///
    /// This forbids receiver switching output or decreasing amount.
    /// It is generally **not** recommended to set this as it may prevent the receiver from
    /// doing advanced operations such as opening LN channels and it also guarantees the
    /// receiver will **not** reward the sender with a discount.
    pub fn always_disable_output_substitution(self) -> Self {
        Self { output_substitution: OutputSubstitution::Disabled, ..self }
    }

    /// Calculate the recommended fee contribution for an Original PSBT.
    ///
    /// BIP 78 recommends contributing `originalPSBTFeeRate * vsize(sender_input_type)`.
    /// The minfeerate parameter is set if the contribution is available in change.
    ///
    /// This method fails if no recommendation can be made or if the PSBT is malformed.
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields the
    /// session's [`InitialSender`] state.
    pub fn build_recommended(
        self,
        min_fee_rate: FeeRate,
    ) -> Result<NextStateTransition<SessionEvent, InitialSender>, BuildSenderError> {
        let psbt_ctx =
            self.psbt_ctx_builder.build_recommended(min_fee_rate, self.output_substitution)?;
        Self::v2_transition_from_psbt_ctx(self.pj_param, psbt_ctx)
    }

    /// Offer the receiver contribution to pay for his input.
    ///
    /// These parameters will allow the receiver to take `max_fee_contribution` from given change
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
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields the
    /// session's [`InitialSender`] state.
    pub fn build_with_additional_fee(
        self,
        max_fee_contribution: bitcoin::Amount,
        change_index: Option<usize>,
        min_fee_rate: FeeRate,
        clamp_fee_contribution: bool,
    ) -> Result<NextStateTransition<SessionEvent, InitialSender>, BuildSenderError> {
        let psbt_ctx = self.psbt_ctx_builder.build_with_additional_fee(
            max_fee_contribution,
            change_index,
            min_fee_rate,
            clamp_fee_contribution,
            self.output_substitution,
        )?;
        Self::v2_transition_from_psbt_ctx(self.pj_param, psbt_ctx)
    }

    /// Perform Payjoin without incentivizing the payee to cooperate.
    ///
    /// While it's generally better to offer some contribution some users may wish not to.
    /// This function disables contribution.
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields the
    /// session's [`InitialSender`] state.
    pub fn build_non_incentivizing(
        self,
        min_fee_rate: FeeRate,
    ) -> Result<NextStateTransition<SessionEvent, InitialSender>, BuildSenderError> {
        let psbt_ctx = self
            .psbt_ctx_builder
            .build_non_incentivizing(min_fee_rate, self.output_substitution)?;
        Self::v2_transition_from_psbt_ctx(self.pj_param, psbt_ctx)
    }

    /// Helper function that takes a V1 sender build result and wraps it in a V2 Sender,
    /// returning the appropriate state transition.
    ///
    /// A sender that implements BIP 77's post-quantum layer uses it whenever the URI offers it,
    /// so a URI with a `PQ` parameter starts the session by fetching the receiver's keys. Fails
    /// if the URI's `PQ` parameter has a value.
    fn v2_transition_from_psbt_ctx(
        pj_param: PjParam,
        psbt_ctx: PsbtContext,
    ) -> Result<NextStateTransition<SessionEvent, InitialSender>, BuildSenderError> {
        if let Some(Err(e)) = pj_param.pq() {
            return Err(crate::send::InternalBuildSenderError::InvalidPqParam(e).into());
        }
        let session_context = SessionContext {
            pj_param,
            psbt_ctx,
            reply_key: HpkeKeyPair::gen_keypair().0,
            pq: None,
        };
        let event = SessionEvent::Created(Box::new(session_context.clone()));
        let sender = if session_context.pj_param.pq().is_some() {
            InitialSender::FetchingPqKeys(Sender { state: FetchingPqKeys, session_context })
        } else {
            InitialSender::WithReplyKey(Sender { state: WithReplyKey, session_context })
        };
        Ok(NextStateTransition::success(event, sender))
    }
}

mod sealed {
    pub trait State {}

    impl State for super::FetchingPqKeys {}
    impl State for super::WithReplyKey {}
    impl State for super::PollingForProposal {}
}

/// Sealed trait for V2 send session states.
///
/// This trait is sealed to prevent external implementations. Only types within this crate
/// can implement this trait, ensuring type safety and protocol integrity.
pub trait State: sealed::State {}

impl<S: sealed::State> State for S {}

/// A higher-level sender construct which will be taken through different states through the
/// protocol workflow.
///
/// A Payjoin sender is responsible for posting the Original PSBT to the Payjoin Directory for the
/// receiver, polling the directory for the receiver's Payjoin proposal, and validating that
/// proposal against the Original PSBT before signing and broadcasting the resulting transaction.
///
/// From a code/implementation perspective, Payjoin Development Kit uses a typestate pattern to
/// help senders go through the entire Payjoin protocol flow. Each typestate has various functions
/// to accomplish the goals of the typestate, and one or more functions which will commit the
/// changes/checks in the current typestate and move to the next one. For more information on the
/// typestate pattern, see
/// [The Typestate Pattern in Rust](https://cliffle.com/blog/rust-typestate/).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sender<State> {
    /// Data associated with the current state of the sender.
    pub(crate) state: State,
    pub(crate) session_context: SessionContext,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionContext {
    /// The endpoint in the Payjoin URI
    pub(crate) pj_param: PjParam,
    /// The Original PSBT context
    pub(crate) psbt_ctx: PsbtContext,
    /// The secret key to decrypt the receiver's reply.
    pub(crate) reply_key: HpkeSecretKey,
    /// The receiver's post-quantum keys, once fetched and checked, when the session uses BIP 77's
    /// post-quantum layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pq: Option<PqKeys>,
}

impl SessionContext {
    fn full_relay_url(&self, ohttp_relay: impl IntoUrl) -> Result<Url, InternalCreateRequestError> {
        let relay_base = ohttp_relay.into_url().map_err(InternalCreateRequestError::Url)?;

        // Only reveal scheme and authority to the relay
        let directory_base = self
            .pj_param
            .endpoint()
            .join("/")
            .map_err(|e| InternalCreateRequestError::Url(e.into()))?;

        // Append that information as a path to the relay URL
        relay_base
            .join(&format!("/{directory_base}"))
            .map_err(|e| InternalCreateRequestError::Url(e.into()))
    }

    /// The key configurations every request of this session is encapsulated to: nested inside
    /// the committed post-quantum configuration when the session uses the post-quantum layer.
    fn encapsulation(&self) -> Encapsulation<'_> {
        match &self.pq {
            Some(keys) => Encapsulation::Nested(self.pj_param.ohttp_keys(), &keys.ohttp_keys),
            None => Encapsulation::Classic(self.pj_param.ohttp_keys()),
        }
    }
}

/// The receiver's post-quantum keys, as checked against the URI's receiver key: its ML-KEM-768
/// encapsulation key and the directory's post-quantum OHTTP key configuration, with the seed of
/// this sender's ML-KEM encapsulation to that key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKeys {
    #[serde(with = "crate::pq::hex_bytes")]
    ek: Box<[u8; EK_BYTES]>,
    ohttp_keys: PqOhttpKeys,
    /// Drawn when the keys arrive and stored with them. It must not be derived from any
    /// secp256k1 secret: whoever recovers such a secret could then recompute the ML-KEM shared
    /// secret and open the post-quantum layer.
    #[serde(with = "crate::pq::hex_bytes")]
    encapsulation_seed: [u8; 32],
}

impl PqKeys {
    /// The receiver's keys, with a seed for this sender's encapsulation drawn afresh.
    fn new(ek: [u8; EK_BYTES], ohttp_keys: PqOhttpKeys) -> Self {
        let mut encapsulation_seed = [0u8; 32];
        hpke::rand_core::RngCore::fill_bytes(&mut hpke::rand_core::OsRng, &mut encapsulation_seed);
        Self { ek: Box::new(ek), ohttp_keys, encapsulation_seed }
    }

    /// Message A, whose inner layer is the same on every call so that any copy the receiver
    /// reads matches [`PqKeys::reply_secret`].
    fn encrypt_message_a(
        &self,
        body: Vec<u8>,
        reply_pk: &crate::HpkePublicKey,
        receiver_pk: &crate::HpkePublicKey,
    ) -> Result<(Vec<u8>, ReplySecret), crate::hpke::HpkeError> {
        crate::pq::encrypt_message_a(
            body,
            reply_pk,
            receiver_pk,
            &self.ek,
            &mut hpke::rand_core::OsRng,
            &mut SeededRng::new(self.encapsulation_seed),
        )
    }

    fn reply_secret(
        &self,
        reply_pk: &crate::HpkePublicKey,
        receiver_pk: &crate::HpkePublicKey,
    ) -> Result<ReplySecret, crate::hpke::HpkeError> {
        self.encrypt_message_a(Vec::new(), reply_pk, receiver_pk).map(|(_, secret)| secret)
    }
}

/// Leaves out the encapsulation seed, which opens the post-quantum layer of this session's
/// Message A to whoever reads it.
impl std::fmt::Debug for PqKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqKeys").field("ohttp_keys", &self.ohttp_keys).finish_non_exhaustive()
    }
}

impl<State> core::ops::Deref for Sender<State> {
    type Target = State;

    fn deref(&self) -> &Self::Target { &self.state }
}

impl<State> core::ops::DerefMut for Sender<State> {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.state }
}

impl<State> Sender<State> {
    /// The endpoint in the Payjoin URI
    pub fn endpoint(&self) -> String { self.session_context.pj_param.endpoint().to_string() }
}

impl<S: State> Sender<S> {
    /// Cancel the Payjoin session and return pending fallback handling.
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields a
    /// [`Sender<PendingFallback>`].
    pub fn cancel(self) -> NextStateTransition<SessionEvent, Sender<PendingFallback>> {
        NextStateTransition::success(
            SessionEvent::Cancelled(),
            Sender {
                state: PendingFallback {
                    fallback_tx: self
                        .session_context
                        .psbt_ctx
                        .original_psbt
                        .clone()
                        .extract_tx_unchecked_fee_rate(),
                },
                session_context: self.session_context,
            },
        )
    }
}

/// Represents the various states of a Payjoin send session during the protocol flow.
///
/// This provides type erasure for the send session state, allowing the session to be replayed
/// and the state to be updated with the next event over a uniform interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendSession {
    FetchingPqKeys(Sender<FetchingPqKeys>),
    WithReplyKey(Sender<WithReplyKey>),
    PollingForProposal(Sender<PollingForProposal>),
    PendingFallback(Sender<PendingFallback>),
    Closed(SessionOutcome),
}

impl SendSession {
    /// The state a session starts in, which the URI decides: the receiver's post-quantum keys
    /// reach the session with a later event, never with the context it was created with.
    fn new(session_context: SessionContext) -> Self {
        if session_context.pj_param.pq().is_some() {
            SendSession::FetchingPqKeys(Sender { state: FetchingPqKeys, session_context })
        } else {
            SendSession::WithReplyKey(Sender { state: WithReplyKey, session_context })
        }
    }

    fn process_event(
        self,
        event: SessionEvent,
    ) -> Result<SendSession, ReplayError<Self, SessionEvent>> {
        match (self, event) {
            (SendSession::FetchingPqKeys(state), SessionEvent::FetchedPqKeys(keys)) =>
                Ok(SendSession::WithReplyKey(state.apply_pq_keys(keys))),
            (SendSession::FetchingPqKeys(state), SessionEvent::Cancelled()) =>
                Ok(SendSession::PendingFallback(state.apply_cancelled())),
            (SendSession::WithReplyKey(state), SessionEvent::PostedOriginalPsbt()) =>
                Ok(state.apply_polling_for_proposal()),
            (
                SendSession::PollingForProposal(_state),
                SessionEvent::Closed(SessionOutcome::Success(proposal)),
            ) => Ok(SendSession::Closed(SessionOutcome::Success(proposal))),
            (SendSession::WithReplyKey(state), SessionEvent::Cancelled()) =>
                Ok(SendSession::PendingFallback(Sender {
                    state: PendingFallback {
                        fallback_tx: state
                            .session_context
                            .psbt_ctx
                            .original_psbt
                            .clone()
                            .extract_tx_unchecked_fee_rate(),
                    },
                    session_context: state.session_context,
                })),
            (SendSession::PollingForProposal(state), SessionEvent::Cancelled()) =>
                Ok(SendSession::PendingFallback(Sender {
                    state: PendingFallback {
                        fallback_tx: state
                            .session_context
                            .psbt_ctx
                            .original_psbt
                            .clone()
                            .extract_tx_unchecked_fee_rate(),
                    },
                    session_context: state.session_context,
                })),
            (_, SessionEvent::Closed(session_outcome)) => Ok(SendSession::Closed(session_outcome)),
            (current_state, event) => Err(InternalReplayError::InvalidEvent(
                Box::new(event),
                Some(Box::new(current_state)),
            )
            .into()),
        }
    }
}

/// The state a new sender session starts in, returned by [`SenderBuilder`]'s `build` methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitialSender {
    /// The receiver's URI offers BIP 77's post-quantum layer, so the session starts by fetching
    /// the receiver's post-quantum keys.
    FetchingPqKeys(Sender<FetchingPqKeys>),
    /// The session is ready to post the Original PSBT.
    WithReplyKey(Sender<WithReplyKey>),
}

impl From<InitialSender> for SendSession {
    fn from(value: InitialSender) -> Self {
        match value {
            InitialSender::FetchingPqKeys(sender) => SendSession::FetchingPqKeys(sender),
            InitialSender::WithReplyKey(sender) => SendSession::WithReplyKey(sender),
        }
    }
}

#[cfg(test)]
impl InitialSender {
    /// The sender of a classic URI, which starts ready to post the Original PSBT.
    pub(crate) fn expect_with_reply_key(self) -> Sender<WithReplyKey> {
        match self {
            InitialSender::WithReplyKey(sender) => sender,
            other => panic!("expected a classic sender, got {other:?}"),
        }
    }
}

/// Initial state of a session whose URI offers BIP 77's post-quantum layer, fetching the
/// receiver's post-quantum keys from the Payjoin Directory.
///
/// See [`Sender<FetchingPqKeys>`] for further documentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchingPqKeys;

/// Ready to post the Original PSBT to the Payjoin Directory.
///
/// See [`Sender<WithReplyKey>`] for further documentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithReplyKey;

/// The typestate of a Payjoin v2 sender session that is ready to post the Original PSBT.
///
/// A classic session starts here. A post-quantum one gets here from
/// [`Sender<FetchingPqKeys>`] once it has the receiver's keys. Post the Original PSBT to the
/// Payjoin Directory: build a request with [`Sender<WithReplyKey>::create_v2_post_request`], then
/// pass the response to [`Sender<WithReplyKey>::process_response`] to advance to
/// [`Sender<PollingForProposal>`].
impl Sender<WithReplyKey> {
    /// Construct serialized Request and Context from a Payjoin Proposal.
    ///
    /// Important: This request must not be retried or reused on failure.
    /// Retransmitting the same ciphertext breaks OHTTP privacy properties.
    /// The specific concern is that the relay can see that a request is being retried,
    /// which leaks that it's all the same request.
    ///
    /// This method requires the `rs` pubkey to be extracted from the endpoint
    /// and has no fallback to v1.
    pub fn create_v2_post_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        if self.session_context.pj_param.expiration().elapsed() {
            return Err(InternalCreateRequestError::Expired(
                self.session_context.pj_param.expiration(),
            )
            .into());
        }

        let mut sanitized_psbt = self.session_context.psbt_ctx.original_psbt.clone();
        clear_unneeded_fields(&mut sanitized_psbt);
        let psbt_ctx = &self.session_context.psbt_ctx;
        let body = match &self.session_context.pq {
            Some(_) => crate::pq::message_a_body(
                &sanitized_psbt.serialize(),
                &v2_query_params(
                    psbt_ctx.output_substitution,
                    psbt_ctx.fee_contribution,
                    psbt_ctx.min_fee_rate,
                ),
            )
            .map_err(InternalCreateRequestError::Hpke)?,
            None => serialize_v2_body(
                &sanitized_psbt,
                psbt_ctx.output_substitution,
                psbt_ctx.fee_contribution,
                psbt_ctx.min_fee_rate,
            )?,
        };
        let (request, ohttp_ctx) = extract_request(&self.session_context, ohttp_relay, body)?;
        Ok((request, ohttp_ctx))
    }

    /// Process the Payjoin directory response to the posted Original PSBT.
    ///
    /// This function decapsulates the response using the provided OHTTP context. A
    /// successful encapsulated response status indicates that the Original PSBT has been
    /// accepted. Otherwise, it returns an error with the encapsulated response status code.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Sender<PollingForProposal>`] to poll for the receiver's Payjoin proposal.
    pub fn process_response(
        self,
        response: &[u8],
        post_ctx: OhttpResponse,
    ) -> MaybeFatalTransition<SessionEvent, Sender<PollingForProposal>, DecapsulationError, (), Self>
    {
        match process_post_res(response, post_ctx) {
            Ok(()) => {}
            Err(e) =>
                if e.is_fatal() {
                    return MaybeFatalTransition::fatal(
                        SessionEvent::Closed(SessionOutcome::Aborted),
                        InternalDecapsulationError::DirectoryResponse(e).into(),
                    );
                } else {
                    return MaybeFatalTransition::transient(
                        InternalDecapsulationError::DirectoryResponse(e).into(),
                        self,
                    );
                },
        }

        let sender = Sender { state: PollingForProposal, session_context: self.session_context };
        MaybeFatalTransition::success(SessionEvent::PostedOriginalPsbt(), sender)
    }

    pub(crate) fn apply_polling_for_proposal(self) -> SendSession {
        SendSession::PollingForProposal(Sender {
            state: PollingForProposal,
            session_context: self.session_context,
        })
    }
}

/// The initial typestate of a Payjoin v2 sender session whose URI offers BIP 77's post-quantum
/// layer.
///
/// The receiver's keys are fetched in two steps:
///
/// 1. [`Sender<FetchingPqKeys>::create_directory_pq_key_config_request`] asks the directory for
///    its key configuration list over classic OHTTP, which names nothing specific to the session,
///    and [`Sender<FetchingPqKeys>::process_directory_pq_key_config_response`] returns the
///    post-quantum configurations it lists as a [`DirectoryPqKeyConfig`].
/// 2. [`Sender<FetchingPqKeys>::create_pq_key_request`] GETs the key mailbox nested inside the
///    first listed configuration, and [`Sender<FetchingPqKeys>::process_pq_key_response`] opens
///    the receiver's key message against the receiver key and the listed configurations. Repeat
///    this step with the same [`DirectoryPqKeyConfig`] until the key message is there.
///
/// The directory's configurations are fetched afresh for each session and never kept across
/// sessions. The caller holds them between the two steps, and the session doesn't store them, so
/// a sender rebuilt from its event log in this state starts again at the first step. Once the
/// keys tweak to the URI's receiver key and their OHTTP key configuration is one the directory
/// listed, the session advances to [`Sender<WithReplyKey>`], which posts the Original PSBT.
///
/// Once a URI offers the post-quantum layer, a sender that implements it must not send the
/// classic form, so this session never does, unless the keys that match the URI name a suite
/// this crate doesn't implement. Only the receiver could have chosen that suite, so the session
/// then continues as classic BIP 77.
impl Sender<FetchingPqKeys> {
    /// Construct an OHTTP encapsulated request for the directory's key configuration list, the
    /// first step of fetching the receiver's post-quantum keys.
    ///
    /// The request goes over classic OHTTP and names nothing specific to the session. Pass the
    /// response to [`Sender<FetchingPqKeys>::process_directory_pq_key_config_response`]. Nothing
    /// in the session changes, so a session that resumes in this state starts here again: the
    /// directory's configurations are fetched afresh for each session and never kept across
    /// sessions.
    pub fn create_directory_pq_key_config_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        let ctx = &self.session_context;
        if ctx.pj_param.expiration().elapsed() {
            return Err(InternalCreateRequestError::Expired(ctx.pj_param.expiration()).into());
        }
        let url = ctx
            .pj_param
            .endpoint()
            .join("/.well-known/ohttp-gateway?config_list")
            .map_err(|e| InternalCreateRequestError::Url(e.into()))?;
        let (body, ohttp_ctx) = ohttp_encapsulate(
            Encapsulation::Classic(ctx.pj_param.ohttp_keys()),
            "GET",
            url.as_str(),
            None,
        )
        .map_err(InternalCreateRequestError::OhttpEncapsulation)?;
        Ok((Request::new_v2(&ctx.full_relay_url(ohttp_relay)?, &body), ohttp_ctx))
    }

    /// Process the directory's response to the request from
    /// [`Sender<FetchingPqKeys>::create_directory_pq_key_config_request`].
    ///
    /// Returns the post-quantum OHTTP key configurations the directory lists. The caller holds
    /// them for [`Sender<FetchingPqKeys>::create_pq_key_request`] and
    /// [`Sender<FetchingPqKeys>::process_pq_key_response`]; the session doesn't store them, so a
    /// sender rebuilt from its event log fetches them again. Nothing in the session changes, and
    /// an error leaves it where it was: the directory's answer is unusable for now, including a
    /// list without a usable post-quantum configuration, which never makes the session classic.
    pub fn process_directory_pq_key_config_response(
        &self,
        response: &[u8],
        ohttp_ctx: OhttpResponse,
    ) -> Result<DirectoryPqKeyConfig, DecapsulationError> {
        let listed = process_config_list_res(response, ohttp_ctx)
            .map_err(InternalDecapsulationError::DirectoryResponse)?;
        DirectoryPqKeyConfig::from_listed(listed)
            .ok_or_else(|| InternalDecapsulationError::NoPqOhttpKeys.into())
    }

    /// Construct an OHTTP encapsulated request for the receiver's key message, nested inside the
    /// first configuration `directory` lists.
    ///
    /// `directory` is what [`Sender<FetchingPqKeys>::process_directory_pq_key_config_response`]
    /// returned for this session. Pass the response to
    /// [`Sender<FetchingPqKeys>::process_pq_key_response`] with the same `directory`.
    pub fn create_pq_key_request(
        &self,
        ohttp_relay: impl IntoUrl,
        directory: &DirectoryPqKeyConfig,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        let ctx = &self.session_context;
        if ctx.pj_param.expiration().elapsed() {
            return Err(InternalCreateRequestError::Expired(ctx.pj_param.expiration()).into());
        }
        let url = ctx
            .pj_param
            .endpoint()
            .join(&crate::pq::key_mailbox_id(ctx.pj_param.receiver_pubkey()).to_string())
            .map_err(|e| InternalCreateRequestError::Url(e.into()))?;
        let (body, ohttp_ctx) = ohttp_encapsulate(
            Encapsulation::Nested(ctx.pj_param.ohttp_keys(), directory.first()),
            "GET",
            url.as_str(),
            None,
        )
        .map_err(InternalCreateRequestError::OhttpEncapsulation)?;
        Ok((Request::new_v2(&ctx.full_relay_url(ohttp_relay)?, &body), ohttp_ctx))
    }

    /// Process the directory's response to the request from
    /// [`Sender<FetchingPqKeys>::create_pq_key_request`], with the same `directory`.
    ///
    /// Returns a [`MaybeFatalTransitionWithNoResults`] that, once persisted, yields:
    /// - Progress: a [`Sender<WithReplyKey>`]. The receiver's keys matched the URI and are stored
    ///   with the session, with the seed of this sender's ML-KEM encapsulation, drawn now. If
    ///   those keys name a suite this crate doesn't implement, the session continues as classic
    ///   BIP 77.
    /// - Stasis: the key mailbox is empty, because the receiver hasn't stored its key message
    ///   yet. Ask again with the same `directory`. A directory that withholds the key message
    ///   can delay the session until it expires, never make it classic.
    /// - A transient error when the directory's answer is unusable for now.
    /// - A fatal error when the key message doesn't match the URI, or names a supported OHTTP
    ///   key configuration `directory` doesn't list. The session is closed; the original
    ///   transaction can still be broadcast.
    pub fn process_pq_key_response(
        self,
        response: &[u8],
        ohttp_ctx: OhttpResponse,
        directory: &DirectoryPqKeyConfig,
    ) -> MaybeFatalTransitionWithNoResults<
        SessionEvent,
        Sender<WithReplyKey>,
        Sender<FetchingPqKeys>,
        DecapsulationError,
    > {
        let key_message = match process_get_res(response, ohttp_ctx) {
            Ok(Some(key_message)) => key_message,
            Ok(None) => return MaybeFatalTransitionWithNoResults::no_results(self),
            Err(e) =>
                return MaybeFatalTransitionWithNoResults::transient(
                    InternalDecapsulationError::DirectoryResponse(e).into(),
                    self,
                ),
        };
        let receiver_pk = self.session_context.pj_param.receiver_pubkey();
        let keys = match crate::pq::open_key_message(&key_message, receiver_pk, &directory.listed())
        {
            Ok(Some(keys)) => Some(PqKeys::new(keys.ek, keys.config)),
            Ok(None) => None,
            Err(e) =>
                return MaybeFatalTransitionWithNoResults::fatal(
                    SessionEvent::Closed(SessionOutcome::Aborted),
                    InternalDecapsulationError::PqKeyMessage(e).into(),
                ),
        };
        MaybeFatalTransitionWithNoResults::success(
            SessionEvent::FetchedPqKeys(keys.clone()),
            self.apply_pq_keys(keys),
        )
    }

    /// The session with the fetched keys, or continuing classic for `None`.
    pub(crate) fn apply_pq_keys(self, keys: Option<PqKeys>) -> Sender<WithReplyKey> {
        Sender {
            state: WithReplyKey,
            session_context: SessionContext { pq: keys, ..self.session_context },
        }
    }

    pub(crate) fn apply_cancelled(self) -> Sender<PendingFallback> {
        Sender {
            state: PendingFallback {
                fallback_tx: self
                    .session_context
                    .psbt_ctx
                    .original_psbt
                    .clone()
                    .extract_tx_unchecked_fee_rate(),
            },
            session_context: self.session_context,
        }
    }
}

pub(crate) fn extract_request(
    session_context: &SessionContext,
    ohttp_relay: impl IntoUrl,
    body: Vec<u8>,
) -> Result<(Request, OhttpResponse), CreateRequestError> {
    let reply_pk = HpkeKeyPair::from_secret_key(&session_context.reply_key).1;
    let receiver_pk = session_context.pj_param.receiver_pubkey();
    let encapsulation = session_context.encapsulation();
    let body = match &session_context.pq {
        Some(pq) => pq.encrypt_message_a(body, &reply_pk, receiver_pk).map(|(body, _)| body),
        None => encrypt_message_a(body, &reply_pk, receiver_pk),
    }
    .map_err(InternalCreateRequestError::Hpke)?;

    let (body, ohttp_ctx) = ohttp_encapsulate(
        encapsulation,
        "POST",
        session_context.pj_param.endpoint().as_str(),
        Some(&body),
    )
    .map_err(InternalCreateRequestError::OhttpEncapsulation)?;
    let full_relay_url = session_context.full_relay_url(ohttp_relay)?;
    tracing::debug!("ohttp_relay_url: {full_relay_url:?}");
    let request = Request::new_v2(&full_relay_url, &body);
    Ok((request, ohttp_ctx))
}

pub(crate) fn serialize_v2_body(
    psbt: &Psbt,
    output_substitution: OutputSubstitution,
    fee_contribution: Option<AdditionalFeeContribution>,
    min_fee_rate: FeeRate,
) -> Result<Vec<u8>, CreateRequestError> {
    let query_params = v2_query_params(output_substitution, fee_contribution, min_fee_rate);
    let base64 = psbt.to_string();
    Ok(format!("{base64}\n{query_params}").into_bytes())
}

/// The sender's optional parameters as the query string that follows the Original PSBT.
fn v2_query_params(
    output_substitution: OutputSubstitution,
    fee_contribution: Option<AdditionalFeeContribution>,
    min_fee_rate: FeeRate,
) -> String {
    // Grug say localhost base be discarded anyway. no big brain needed.
    let base_url = Url::parse("http://localhost").expect("invalid URL");

    let placeholder_url =
        serialize_url(base_url, output_substitution, fee_contribution, min_fee_rate, Version::Two);
    placeholder_url.query().unwrap_or_default().to_string()
}

/// State polling the Payjoin Directory for the receiver's Payjoin proposal.
///
/// See [`Sender<PollingForProposal>`] for further documentation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PollingForProposal;

impl ResponseError {
    fn from_slice(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let trimmed_bytes = bytes.split(|&byte| byte == 0).next().unwrap_or(bytes);
        let value: serde_json::Value = serde_json::from_slice(trimmed_bytes)?;
        Ok(ResponseError::from_json(value))
    }
}

/// Typestate for a sender that has posted the Original PSBT and is polling for the receiver's
/// Payjoin proposal.
///
/// Poll the Payjoin Directory for the receiver's proposal: build a fresh request for each
/// poll with [`Sender<PollingForProposal>::create_poll_request`], then pass each response to
/// [`Sender<PollingForProposal>::process_response`] until it yields the Payjoin proposal
/// PSBT, validated against the Original PSBT, and closes the session. The sender then signs
/// and finalizes that PSBT and broadcasts the resulting transaction.
impl Sender<PollingForProposal> {
    /// Construct an OHTTP Encapsulated HTTP GET request for the Proposal PSBT
    pub fn create_poll_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        if self.session_context.pj_param.expiration().elapsed() {
            return Err(InternalCreateRequestError::Expired(
                self.session_context.pj_param.expiration(),
            )
            .into());
        }

        let mailbox = crate::uri::ShortId::from(
            HpkeKeyPair::from_secret_key(&self.session_context.reply_key).public_key(),
        );
        let url = Url::parse(self.session_context.pj_param.endpoint().as_str())
            .expect("Could not parse url")
            .join(&mailbox.to_string())
            .map_err(|e| InternalCreateRequestError::Url(e.into()))?;
        let reply_pk = HpkeKeyPair::from_secret_key(&self.session_context.reply_key).1;
        let receiver_pk = self.session_context.pj_param.receiver_pubkey();
        let encapsulation = self.session_context.encapsulation();
        let body = match &self.session_context.pq {
            // A poll body is never decrypted. It takes the shape of a fresh Message A so that a
            // poll looks like any other request, and its randomness must not come from the
            // session seed, which would reuse the inner key and nonce for a different plaintext.
            Some(pq) => crate::pq::encrypt_message_a(
                Vec::new(),
                &reply_pk,
                receiver_pk,
                &pq.ek,
                &mut hpke::rand_core::OsRng,
                &mut hpke::rand_core::OsRng,
            )
            .map(|(message_a, _)| message_a),
            None => encrypt_message_a(Vec::new(), &reply_pk, receiver_pk),
        }
        .map_err(InternalCreateRequestError::Hpke)?;
        let (body, ohttp_ctx) = ohttp_encapsulate(encapsulation, "GET", url.as_str(), Some(&body))
            .map_err(InternalCreateRequestError::OhttpEncapsulation)?;

        Ok((Request::new_v2(&self.session_context.full_relay_url(ohttp_relay)?, &body), ohttp_ctx))
    }

    /// Process the Payjoin directory polling response.
    ///
    /// This function decapsulates the response using the provided OHTTP context. A
    /// successful response can either be a Proposal PSBT or an ACCEPTED message indicating
    /// no Proposal PSBT is available yet. Otherwise, it returns an error with the
    /// encapsulated status code.
    ///
    /// Returns a [`MaybeSuccessTransitionWithNoResults`] that, once successfully persisted,
    /// yields either the Payjoin proposal PSBT, validated against the Original PSBT, if the
    /// receiver's proposal is available, or a [`Sender<PollingForProposal>`] to remain in
    /// stasis if no proposal has arrived yet.
    ///
    /// Once the proposal is yielded, the sender signs and finalizes that PSBT and broadcasts
    /// the resulting Payjoin transaction to the network.
    pub fn process_response(
        self,
        response: &[u8],
        ohttp_ctx: OhttpResponse,
    ) -> MaybeSuccessTransitionWithNoResults<
        SessionEvent,
        Psbt,
        Sender<PollingForProposal>,
        ResponseError,
    > {
        let body = match process_get_res(response, ohttp_ctx) {
            Ok(Some(body)) => body,
            Ok(None) => return MaybeSuccessTransitionWithNoResults::no_results(self),
            Err(e) =>
                if e.is_fatal() {
                    return MaybeSuccessTransitionWithNoResults::fatal(
                        SessionEvent::Closed(SessionOutcome::Aborted),
                        InternalDecapsulationError::DirectoryResponse(e).into(),
                    );
                } else {
                    return MaybeSuccessTransitionWithNoResults::transient(
                        InternalDecapsulationError::DirectoryResponse(e).into(),
                        self,
                    );
                },
        };

        let receiver_pk = self.session_context.pj_param.receiver_pubkey().clone();
        let reply_sk = &self.session_context.reply_key;
        let decrypted = match &self.session_context.pq {
            Some(pq) =>
                pq.reply_secret(&HpkeKeyPair::from_secret_key(reply_sk).1, &receiver_pk).and_then(
                    |secret| crate::pq::decrypt_message_b(&body, &secret, &receiver_pk, reply_sk),
                ),
            None => decrypt_message_b(&body, receiver_pk, reply_sk),
        };
        let body = match decrypted {
            Ok(body) => body,
            Err(e) =>
                return MaybeSuccessTransitionWithNoResults::fatal(
                    SessionEvent::Closed(SessionOutcome::Aborted),
                    InternalDecapsulationError::Hpke(e).into(),
                ),
        };

        if let Ok(resp_err) = ResponseError::from_slice(&body) {
            return MaybeSuccessTransitionWithNoResults::fatal(
                SessionEvent::Closed(SessionOutcome::Aborted),
                resp_err,
            );
        }

        let proposal = match Psbt::deserialize(&body) {
            Ok(proposal) => proposal,
            Err(e) =>
                return MaybeSuccessTransitionWithNoResults::fatal(
                    SessionEvent::Closed(SessionOutcome::Aborted),
                    InternalProposalError::Psbt(e).into(),
                ),
        };
        let processed_proposal =
            match self.session_context.psbt_ctx.clone().process_proposal(proposal) {
                Ok(processed_proposal) => processed_proposal,
                Err(e) =>
                    return MaybeSuccessTransitionWithNoResults::fatal(
                        SessionEvent::Closed(SessionOutcome::Aborted),
                        e.into(),
                    ),
            };

        MaybeSuccessTransitionWithNoResults::success(
            processed_proposal.clone(),
            SessionEvent::Closed(SessionOutcome::Success(processed_proposal)),
        )
    }
}

/// The fallback transaction for a cancelled sender session.
///
/// See [`Sender<PendingFallback>`] for further documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingFallback {
    fallback_tx: bitcoin::Transaction,
}

/// Typestate holding the fallback transaction after the Payjoin session was cancelled.
///
/// The sender may broadcast the fallback transaction returned by
/// [`Sender<PendingFallback>::fallback_tx`] to complete the payment without Payjoin, then call
/// [`Sender<PendingFallback>::close`] to close the session.
impl Sender<PendingFallback> {
    /// Returns the fallback transaction that should be broadcast to complete the payment without Payjoin.
    pub fn fallback_tx(&self) -> &bitcoin::Transaction { &self.fallback_tx }

    /// Close the Payjoin session, signaling that the fallback transaction has been
    /// broadcast or its control has been transferred.
    ///
    /// Returns a [`TerminalTransition`] that, once successfully persisted, closes the
    /// sender session.
    pub fn close(&self) -> TerminalTransition<SessionEvent, ()> {
        TerminalTransition::new(SessionEvent::Closed(SessionOutcome::Aborted), ())
    }
}

#[cfg(test)]
mod test {
    use std::str::FromStr;
    use std::time::{Duration, SystemTime};

    use bitcoin::hex::FromHex;
    use bitcoin::Address;
    use payjoin_test_utils::{
        ohttp_gateway_status_response, BoxError, EXAMPLE_URL, PARSED_ORIGINAL_PSBT,
    };

    use super::*;
    use crate::persist::InMemoryPersister;
    use crate::receive::v2::ReceiverBuilder;
    use crate::time::Time;
    use crate::OhttpKeys;

    const SERIALIZED_BODY_V2: &str = "63484e696450384241484d43414141414159386e757447674a647959475857694245623435486f65396c5747626b78682f36624e694f4a6443447544414141414141442b2f2f2f2f41747956754155414141414146366b554865684a38476e536442554f4f7636756a584c72576d734a5244434867495165414141414141415871525233514a62627a30686e513849765130667074476e2b766f746e656f66544141414141414542494b6762317755414141414146366b55336b34656b47484b57524e6241317256357452356b455644564e4348415163584667415578347046636c4e56676f31575741644e3153594e583874706854414243477343527a424541694238512b41366465702b527a393276687932366c5430416a5a6e3450524c6938426639716f422f434d6b30774967502f526a3250575a3367456a556b546c6844524e415130675877544f3774396e2b563134705a366f6c6a554249514d566d7341616f4e5748564d5330324c6654536530653338384c4e697450613155515a794f6968592b464667414241425941464562324769753663344b4f35595730706677336c4770396a4d55554141413d0a763d32";

    fn create_sender_context(
        expiration: Time,
    ) -> Result<super::Sender<super::WithReplyKey>, BoxError> {
        let endpoint = Url::parse("http://localhost:1234")?;
        let pj_param = crate::uri::v2::PjParam::new(
            endpoint,
            crate::uri::ShortId::try_from(&b"12345670"[..]).expect("valid short id"),
            expiration,
            OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
                .expect("valid ohttp keys"),
            HpkeKeyPair::gen_keypair().1,
        );
        Ok(super::Sender {
            state: super::WithReplyKey,
            session_context: SessionContext {
                pj_param,
                psbt_ctx: PsbtContext {
                    original_psbt: PARSED_ORIGINAL_PSBT.clone(),
                    output_substitution: OutputSubstitution::Enabled,
                    fee_contribution: None,
                    min_fee_rate: FeeRate::ZERO,
                    payee: ScriptBuf::from(vec![0x00]),
                },
                reply_key: HpkeKeyPair::gen_keypair().0,
                pq: None,
            },
        })
    }

    #[test]
    fn test_serialize_v2() -> Result<(), BoxError> {
        let expiration =
            Time::from_now(Duration::from_secs(60)).expect("expiration should be valid");
        let sender = create_sender_context(expiration)?;
        let body = serialize_v2_body(
            &sender.session_context.psbt_ctx.original_psbt,
            sender.session_context.psbt_ctx.output_substitution,
            sender.session_context.psbt_ctx.fee_contribution,
            sender.session_context.psbt_ctx.min_fee_rate,
        );
        assert_eq!(body.as_ref().unwrap(), &<Vec<u8> as FromHex>::from_hex(SERIALIZED_BODY_V2)?,);
        Ok(())
    }

    #[test]
    fn test_extract_v2_success() -> Result<(), BoxError> {
        let expiration =
            Time::from_now(Duration::from_secs(60)).expect("expiration should be valid");
        let sender = create_sender_context(expiration)?;
        let ohttp_relay = EXAMPLE_URL;
        let result = sender.create_v2_post_request(ohttp_relay);
        let (request, _) = result.expect("Result should be ok");
        assert!(!request.body.is_empty(), "Request body should not be empty");
        assert_eq!(
            request.url.to_string(),
            format!("{}/{}", EXAMPLE_URL, sender.session_context.pj_param.endpoint().join("/")?)
        );
        Ok(())
    }

    #[test]
    fn test_extract_v2_fails_when_expired() -> Result<(), BoxError> {
        // Create a sender with an already expired timestamp
        let expiration = Time::try_from(SystemTime::now() - Duration::from_secs(1))
            .expect("time in the past should be representable");

        let sender = create_sender_context(expiration)?;
        let ohttp_relay = EXAMPLE_URL;
        let result = sender.create_v2_post_request(ohttp_relay);
        assert!(result.is_err(), "Extract v2 expected expiration error, but it succeeded");

        match result {
            Ok(_) => panic!("Expected error, got success"),
            Err(error) => assert_eq!(format!("{error}"), "session expired",),
        }
        Ok(())
    }

    #[test]
    fn test_poll_request_fails_when_expired() -> Result<(), BoxError> {
        let expiration = Time::try_from(SystemTime::now() - Duration::from_secs(1))
            .expect("time in the past should be representable");
        let sender = create_sender_context(expiration)?;
        let sender =
            Sender { state: PollingForProposal, session_context: sender.session_context.clone() };

        let result = sender.create_poll_request(EXAMPLE_URL);

        match result {
            Ok(_) => panic!("Expected session expiration error, got success"),
            Err(error) => assert!(error.is_expired()),
        }
        Ok(())
    }

    fn assert_nothing_persisted(persister: &InMemoryPersister<SessionEvent>) {
        let inner = persister.inner.lock().expect("Shouldn't be poisoned");
        assert!(inner.events.is_empty());
        assert!(!inner.is_closed);
    }

    /// A right-sized response that fails OHTTP decapsulation, as a relay could
    /// return in place of the directory's response.
    fn undecapsulatable_response() -> Vec<u8> {
        vec![0u8; crate::directory::ENCAPSULATED_MESSAGE_BYTES]
    }

    #[test]
    fn undecapsulatable_response_to_original_psbt_is_transient() -> Result<(), BoxError> {
        let expiration = Time::from_now(Duration::from_secs(60))?;
        let sender = create_sender_context(expiration)?;
        let (_, ctx) = sender.create_v2_post_request(EXAMPLE_URL)?;
        let persister = InMemoryPersister::default();

        let err = sender
            .process_response(&undecapsulatable_response(), ctx)
            .save(&persister)
            .expect_err("response should be rejected");

        assert!(err.is_transient());
        let api_error = err.api_error_ref().expect("rejection should carry an api error");
        assert!(api_error.is_ohttp_decapsulation_failure());
        assert_nothing_persisted(&persister);
        Ok(())
    }

    #[test]
    fn undecapsulatable_response_to_poll_is_transient() -> Result<(), BoxError> {
        let expiration = Time::from_now(Duration::from_secs(60))?;
        let sender = Sender {
            state: PollingForProposal,
            session_context: create_sender_context(expiration)?.session_context,
        };
        let (_, ctx) = sender.create_poll_request(EXAMPLE_URL)?;
        let persister = InMemoryPersister::default();

        let err = sender
            .process_response(&undecapsulatable_response(), ctx)
            .save(&persister)
            .expect_err("response should be rejected");

        assert!(err.is_transient());
        let api_error = err.api_error_ref().expect("rejection should carry an api error");
        assert!(api_error.is_ohttp_decapsulation_failure());
        assert_nothing_persisted(&persister);
        Ok(())
    }

    #[test]
    fn directory_server_error_to_poll_is_transient() -> Result<(), BoxError> {
        let expiration = Time::from_now(Duration::from_secs(60))?;
        let sender = Sender {
            state: PollingForProposal,
            session_context: create_sender_context(expiration)?.session_context,
        };
        let (req, ctx) = sender.create_poll_request(EXAMPLE_URL)?;
        let response = ohttp_gateway_status_response(
            &req.body,
            http::StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
        );
        let persister = InMemoryPersister::default();

        let err = sender
            .process_response(&response, ctx)
            .save(&persister)
            .expect_err("response should be rejected");

        assert!(err.is_transient());
        let api_error = err.api_error_ref().expect("rejection should carry an api error");
        assert!(!api_error.is_ohttp_decapsulation_failure());
        assert_nothing_persisted(&persister);
        Ok(())
    }

    #[test]
    #[allow(deprecated)]
    fn test_v2_sender_builder() {
        let address = Address::from_str("2N47mmrWXsNBvQR6k78hWJoTji57zXwNcU7")
            .expect("valid address")
            .assume_checked();
        let directory = EXAMPLE_URL;
        let ohttp_keys = OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
            .expect("valid ohttp keys");
        let pj_uri = ReceiverBuilder::new(address.clone(), directory, ohttp_keys)
            .expect("constructor on test vector should not fail")
            .build()
            .save(&InMemoryPersister::default())
            .expect("receiver should succeed")
            .expect_initialized()
            .pj_uri();
        let req_ctx = SenderBuilder::new(PARSED_ORIGINAL_PSBT.clone(), pj_uri.clone())
            .build_recommended(FeeRate::BROADCAST_MIN)
            .expect("build on test vector should succeed")
            .save(&InMemoryPersister::default())
            .expect("sender should succeed")
            .expect_with_reply_key();
        // v2 senders may always override the receiver's `pjos` parameter to enable output
        // substitution
        assert_eq!(
            req_ctx.session_context.psbt_ctx.output_substitution,
            OutputSubstitution::Enabled
        );
        assert_eq!(&req_ctx.session_context.psbt_ctx.payee, &address.script_pubkey());
        let fee_contribution = req_ctx
            .session_context
            .psbt_ctx
            .fee_contribution
            .expect("sender should contribute fees");
        assert_eq!(fee_contribution.max_amount, Amount::from_sat(91));
        assert_eq!(fee_contribution.vout, 0);
        assert_eq!(req_ctx.session_context.psbt_ctx.min_fee_rate, FeeRate::from_sat_per_kwu(250));
        // ensure that the other builder methods also enable output substitution
        let req_ctx = SenderBuilder::new(PARSED_ORIGINAL_PSBT.clone(), pj_uri.clone())
            .build_non_incentivizing(FeeRate::BROADCAST_MIN)
            .expect("build on test vector should succeed")
            .save(&InMemoryPersister::default())
            .expect("sender should succeed")
            .expect_with_reply_key();
        assert_eq!(
            req_ctx.session_context.psbt_ctx.output_substitution,
            OutputSubstitution::Enabled
        );
        let req_ctx = SenderBuilder::new(PARSED_ORIGINAL_PSBT.clone(), pj_uri.clone())
            .build_with_additional_fee(Amount::ZERO, Some(0), FeeRate::BROADCAST_MIN, false)
            .expect("build on test vector should succeed")
            .save(&InMemoryPersister::default())
            .expect("sender should succeed")
            .expect_with_reply_key();
        assert_eq!(
            req_ctx.session_context.psbt_ctx.output_substitution,
            OutputSubstitution::Enabled
        );
        // ensure that a v2 sender may still disable output substitution if they prefer.
        let req_ctx = SenderBuilder::new(PARSED_ORIGINAL_PSBT.clone(), pj_uri)
            .always_disable_output_substitution()
            .build_recommended(FeeRate::BROADCAST_MIN)
            .expect("build on test vector should succeed")
            .save(&InMemoryPersister::default())
            .expect("sender should succeed")
            .expect_with_reply_key();
        assert_eq!(
            req_ctx.session_context.psbt_ctx.output_substitution,
            OutputSubstitution::Disabled
        );
    }

    /// A session whose URI offers the post-quantum layer replays into `FetchingPqKeys` until its
    /// log records the fetched keys, and only that state accepts them. Its `Created` event carries
    /// nothing post-quantum.
    #[test]
    fn replay_fetches_pq_keys_before_posting() -> Result<(), BoxError> {
        use crate::persist::SessionPersister;

        let expiration = Time::from_now(Duration::from_secs(60))?;
        let classic = create_sender_context(expiration)?.session_context;
        let pending =
            SessionContext { pj_param: classic.pj_param.clone().with_pq(), ..classic.clone() };
        let ohttp_keys = other_pq_ohttp_keys()?;
        let keys = PqKeys {
            ek: Box::new(ohttp_keys.encode()[3..3 + EK_BYTES].try_into()?),
            ohttp_keys,
            encapsulation_seed: [3; 32],
        };
        assert!(!format!("{keys:?}").contains("encapsulation_seed"));

        let replay = |events: Vec<SessionEvent>| {
            let persister = InMemoryPersister::default();
            for event in events {
                persister.save_event(event).expect("in memory persister save should not fail");
            }
            replay_event_log(&persister).map(|(session, _)| session)
        };
        let created = SessionEvent::Created(Box::new(pending.clone()));
        assert_eq!(serde_json::to_value(&created)?["Created"].get("pq"), None);
        assert!(matches!(replay(vec![created.clone()]), Ok(SendSession::FetchingPqKeys(_))));
        match replay(vec![created.clone(), SessionEvent::FetchedPqKeys(Some(keys.clone()))]) {
            Ok(SendSession::WithReplyKey(sender)) =>
                assert_eq!(sender.session_context.pq, Some(keys.clone())),
            other => panic!("expected WithReplyKey with the keys, got {other:?}"),
        }
        match replay(vec![created, SessionEvent::FetchedPqKeys(None)]) {
            Ok(SendSession::WithReplyKey(sender)) => assert!(sender.session_context.pq.is_none()),
            other => panic!("expected a classic WithReplyKey, got {other:?}"),
        }
        assert!(replay(vec![
            SessionEvent::Created(Box::new(classic)),
            SessionEvent::FetchedPqKeys(Some(keys)),
        ])
        .is_err());
        Ok(())
    }

    /// A post-quantum OHTTP key configuration other than the one of
    /// [`crate::ohttp::test::nested_gateway`].
    fn other_pq_ohttp_keys() -> Result<PqOhttpKeys, BoxError> {
        use hpke::{Kem, Serializable};

        let (_, pk) = hpke::kem::MlKem768::derive_keypair(&[2; 64]);
        let mut config = vec![1, 0x00, 0x41];
        config.extend_from_slice(&pk.to_bytes());
        config.extend_from_slice(&[0, 4, 0, 1, 0, 3]);
        Ok(PqOhttpKeys::decode(&config)?)
    }

    /// A receiver's post-quantum keys at the directory of
    /// [`crate::ohttp::test::nested_gateway`], that directory's gateway and key configuration
    /// list, the receiver's key message, and a sender session fetching the keys from the URI.
    struct PqFetch {
        gateway: ohttp::Server,
        config_list: Vec<u8>,
        key_message: Vec<u8>,
        ek: Box<[u8; EK_BYTES]>,
        pq_ohttp_keys: PqOhttpKeys,
        sender: Sender<FetchingPqKeys>,
    }

    fn pq_fetch() -> Result<PqFetch, BoxError> {
        pq_fetch_with(Time::from_now(Duration::from_secs(60))?, None)
    }

    /// A [`PqFetch`] whose URI expires at `expiration`. With a `second` post-quantum
    /// configuration, the directory lists its own, its classic one and then `second`, and the
    /// key message commits to `second`, which is then `pq_ohttp_keys`.
    fn pq_fetch_with(expiration: Time, second: Option<PqOhttpKeys>) -> Result<PqFetch, BoxError> {
        let (gateway, ohttp_keys, first) = crate::ohttp::test::nested_gateway();
        let (listed, pq_ohttp_keys) = match second {
            None => (vec![ohttp_keys.encode()?, first.encode()], first),
            Some(second) => (vec![first.encode(), ohttp_keys.encode()?, second.encode()], second),
        };
        let mlkem_key = crate::pq::MlKemSecretKey::generate();
        let ek = mlkem_key.encapsulation_key();
        let (receiver_key, key_message) = crate::pq::seal_key_message(
            HpkeKeyPair::gen_keypair().public_key(),
            &ek,
            &pq_ohttp_keys.encode(),
        )?;
        let mut config_list = Vec::new();
        for config in listed {
            config_list.extend_from_slice(&(config.len() as u16).to_be_bytes());
            config_list.extend_from_slice(&config);
        }
        let mut session_context = create_sender_context(expiration)?.session_context;
        session_context.pj_param = crate::uri::v2::PjParam::new(
            Url::parse(EXAMPLE_URL)?,
            crate::uri::ShortId::from(&receiver_key),
            session_context.pj_param.expiration(),
            ohttp_keys,
            receiver_key,
        )
        .with_pq();
        Ok(PqFetch {
            gateway,
            config_list,
            key_message,
            ek: Box::new(ek),
            pq_ohttp_keys,
            sender: Sender { state: FetchingPqKeys, session_context },
        })
    }

    /// The first step, as a directory at `gateway` answers it with `config_list`.
    fn fetch_directory_pq_key_config(
        sender: &Sender<FetchingPqKeys>,
        gateway: &ohttp::Server,
        config_list: &[u8],
    ) -> Result<DirectoryPqKeyConfig, BoxError> {
        let (request, ctx) = sender.create_directory_pq_key_config_request(EXAMPLE_URL)?;
        let (_, response) =
            crate::ohttp::test::answer_classic(gateway, &request.body, 200, config_list);
        Ok(sender.process_directory_pq_key_config_response(&response, ctx)?)
    }

    /// The first step asks for the directory's key configuration list and returns its
    /// post-quantum configurations. A list without one, or a directory that serves no list, is
    /// an error.
    #[test]
    fn process_directory_pq_key_config() -> Result<(), BoxError> {
        use crate::ohttp::test::answer_classic;

        let PqFetch { gateway, config_list, pq_ohttp_keys, sender, .. } = pq_fetch()?;
        let no_pq_ohttp_keys =
            DecapsulationError::from(InternalDecapsulationError::NoPqOhttpKeys).to_string();
        for (status, body) in [(200, &[0, 0][..]), (404, &[][..])] {
            let (request, ctx) = sender.create_directory_pq_key_config_request(EXAMPLE_URL)?;
            let (bhttp_request, response) = answer_classic(&gateway, &request.body, status, body);
            assert_eq!(
                bhttp_request.control().path(),
                Some(&b"/.well-known/ohttp-gateway?config_list"[..])
            );
            let error = sender
                .process_directory_pq_key_config_response(&response, ctx)
                .err()
                .expect("a list without a post-quantum configuration is no use");
            assert_eq!(error.to_string(), no_pq_ohttp_keys, "{status}");
        }

        let directory = fetch_directory_pq_key_config(&sender, &gateway, &config_list)?;
        assert_eq!(directory.listed(), vec![pq_ohttp_keys.clone()]);
        assert_eq!(directory.first(), &pq_ohttp_keys);
        Ok(())
    }

    /// The key message, fetched nested inside the listed configuration, yields the receiver's
    /// keys with a fresh encapsulation seed, and the session holds just what its event log
    /// replays to. An empty mailbox leaves the session as it was and persists nothing.
    #[test]
    fn process_pq_key_message() -> Result<(), BoxError> {
        use crate::ohttp::test::{answer_nested, NestedAnswer};
        use crate::persist::{OptionalTransitionOutcome, SessionPersister};

        let PqFetch { gateway, config_list, key_message, ek, pq_ohttp_keys, sender } = pq_fetch()?;
        let persister = InMemoryPersister::default();
        persister.save_event(SessionEvent::Created(Box::new(sender.session_context.clone())))?;
        let directory = fetch_directory_pq_key_config(&sender, &gateway, &config_list)?;

        let (request, ctx) = sender.create_pq_key_request(EXAMPLE_URL, &directory)?;
        let (_, response) = answer_nested(&gateway, &request.body, NestedAnswer::Inner(202, &[]));
        let sender =
            match sender.process_pq_key_response(&response, ctx, &directory).save(&persister)? {
                OptionalTransitionOutcome::Stasis(sender) => sender,
                OptionalTransitionOutcome::Progress(_) => panic!("the key mailbox is empty"),
            };
        assert_eq!(persister.inner.lock().expect("not poisoned").events.len(), 1);

        let (request, ctx) = sender.create_pq_key_request(EXAMPLE_URL, &directory)?;
        let key_mailbox =
            crate::pq::key_mailbox_id(sender.session_context.pj_param.receiver_pubkey());
        let (inner_request, response) =
            answer_nested(&gateway, &request.body, NestedAnswer::Inner(200, &key_message));
        assert_eq!(inner_request.control().path(), Some(format!("/{key_mailbox}").as_bytes()));
        let with_keys =
            match sender.process_pq_key_response(&response, ctx, &directory).save(&persister)? {
                OptionalTransitionOutcome::Progress(with_keys) => with_keys,
                OptionalTransitionOutcome::Stasis(_) => panic!("the key message is there"),
            };
        let keys = with_keys.session_context.pq.clone().expect("the keys are post-quantum");
        assert_eq!((&keys.ek, &keys.ohttp_keys), (&ek, &pq_ohttp_keys));
        assert_ne!(keys.encapsulation_seed, [0; 32]);

        let (replayed, _) = replay_event_log(&persister)?;
        assert_eq!(replayed, SendSession::WithReplyKey(with_keys));
        Ok(())
    }

    /// Only an empty key mailbox, which the directory answers with `202`, is no results. Any
    /// other status, `404` included, is an error, and the session persists nothing.
    #[test]
    fn key_mailbox_not_found_is_an_error() -> Result<(), BoxError> {
        use crate::ohttp::test::{answer_nested, NestedAnswer};
        use crate::persist::SessionPersister;

        let PqFetch { gateway, config_list, sender, .. } = pq_fetch()?;
        let persister = InMemoryPersister::default();
        persister.save_event(SessionEvent::Created(Box::new(sender.session_context.clone())))?;
        let directory = fetch_directory_pq_key_config(&sender, &gateway, &config_list)?;

        let (request, ctx) = sender.create_pq_key_request(EXAMPLE_URL, &directory)?;
        let (_, response) = answer_nested(&gateway, &request.body, NestedAnswer::Inner(404, &[]));
        let error = sender
            .process_pq_key_response(&response, ctx, &directory)
            .save(&persister)
            .expect_err("a 404 is not an empty key mailbox");
        assert!(error.is_transient(), "{error}");
        assert_eq!(persister.inner.lock().expect("not poisoned").events.len(), 1);
        Ok(())
    }

    /// The directory's post-quantum configurations are kept in list order, around a classic
    /// one: the key mailbox is fetched nested inside the first, and a key message that commits
    /// to the second is accepted.
    #[test]
    fn directory_pq_key_config_keeps_every_listed_configuration() -> Result<(), BoxError> {
        use crate::ohttp::test::{answer_nested, NestedAnswer};

        let second = other_pq_ohttp_keys()?;
        let PqFetch { gateway, config_list, key_message, sender, .. } =
            pq_fetch_with(Time::from_now(Duration::from_secs(60))?, Some(second.clone()))?;
        let (_, _, first) = crate::ohttp::test::nested_gateway();
        assert_ne!(first, second);

        let directory = fetch_directory_pq_key_config(&sender, &gateway, &config_list)?;
        assert_eq!(directory.listed(), vec![first.clone(), second.clone()]);
        assert_eq!(directory.first(), &first);

        // The gateway holds only the first post-quantum configuration, so it opens only a
        // request nested inside that one.
        let (request, ctx) = sender.create_pq_key_request(EXAMPLE_URL, &directory)?;
        let (_, response) =
            answer_nested(&gateway, &request.body, NestedAnswer::Inner(200, &key_message));
        let with_keys = match sender
            .process_pq_key_response(&response, ctx, &directory)
            .save(&InMemoryPersister::default())?
        {
            crate::persist::OptionalTransitionOutcome::Progress(with_keys) => with_keys,
            crate::persist::OptionalTransitionOutcome::Stasis(_) =>
                panic!("the key message is there"),
        };
        let keys = with_keys.session_context.pq.expect("the keys are post-quantum");
        assert_eq!(keys.ohttp_keys, second);
        Ok(())
    }

    /// Each fetch of the keys draws its own encapsulation seed, even for equal sessions.
    #[test]
    fn each_fetch_draws_a_fresh_seed() -> Result<(), BoxError> {
        use crate::ohttp::test::{answer_nested, NestedAnswer};

        let PqFetch { gateway, config_list, key_message, sender, .. } = pq_fetch()?;
        let directory = fetch_directory_pq_key_config(&sender, &gateway, &config_list)?;
        let mut seeds = Vec::new();
        for sender in [sender.clone(), sender] {
            let (request, ctx) = sender.create_pq_key_request(EXAMPLE_URL, &directory)?;
            let (_, response) =
                answer_nested(&gateway, &request.body, NestedAnswer::Inner(200, &key_message));
            let with_keys = match sender
                .process_pq_key_response(&response, ctx, &directory)
                .save(&InMemoryPersister::default())?
            {
                crate::persist::OptionalTransitionOutcome::Progress(with_keys) => with_keys,
                crate::persist::OptionalTransitionOutcome::Stasis(_) =>
                    panic!("the key message is there"),
            };
            seeds.push(with_keys.session_context.pq.expect("post-quantum").encapsulation_seed);
        }
        assert_ne!(seeds[0], seeds[1]);
        Ok(())
    }

    /// An expired session builds neither request of the key fetch.
    #[test]
    fn expired_session_fetches_no_pq_keys() -> Result<(), BoxError> {
        let expired = Time::try_from(SystemTime::now() - Duration::from_secs(1))?;
        let PqFetch { pq_ohttp_keys, sender, .. } = pq_fetch_with(expired, None)?;
        let directory =
            DirectoryPqKeyConfig::from_listed(vec![pq_ohttp_keys]).expect("one configuration");
        let error = sender
            .create_directory_pq_key_config_request(EXAMPLE_URL)
            .err()
            .expect("the session expired");
        assert!(error.is_expired());
        let error = sender
            .create_pq_key_request(EXAMPLE_URL, &directory)
            .err()
            .expect("the session expired");
        assert!(error.is_expired());
        Ok(())
    }

    /// The builder starts a session whose URI offers the post-quantum layer at fetching the
    /// receiver's keys, and one whose URI doesn't with the reply key.
    #[test]
    fn builder_fetches_pq_keys_only_when_uri_offers_them() -> Result<(), BoxError> {
        use crate::uri::{PayjoinExtras, PjParam};
        use crate::Uri;

        let address = Address::from_str("2N47mmrWXsNBvQR6k78hWJoTji57zXwNcU7")?.assume_checked();
        let classic = crate::uri::v2::PjParam::new(
            Url::parse(EXAMPLE_URL)?,
            crate::uri::ShortId::try_from(&b"12345670"[..])?,
            Time::from_now(Duration::from_secs(60))?,
            OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())?,
            HpkeKeyPair::gen_keypair().1,
        );
        for (pj_param, offers_pq) in [(classic.clone(), false), (classic.with_pq(), true)] {
            let extras = PayjoinExtras {
                pj_param: PjParam::V2(pj_param),
                output_substitution: OutputSubstitution::Enabled,
            };
            let uri = crate::uri::PjUri::from_extras(address.clone(), extras).to_string();
            let uri = Uri::try_from(uri.as_str())
                .map_err(|e| e.to_string())?
                .assume_checked()
                .check_pj_supported()
                .map_err(|e| e.to_string())?;
            let builder = match uri.extras().pj_param() {
                PjParam::V2(pj_param) => SenderBuilder::from_parts(
                    PARSED_ORIGINAL_PSBT.clone(),
                    pj_param,
                    uri.address(),
                    uri.amount(),
                ),
                #[cfg(feature = "v1")]
                PjParam::V1(_) => panic!("a v2 URI"),
            };
            let initial = builder
                .build_recommended(FeeRate::BROADCAST_MIN)?
                .save(&InMemoryPersister::default())?;
            match initial {
                InitialSender::FetchingPqKeys(_) => assert!(offers_pq, "a classic URI"),
                InitialSender::WithReplyKey(_) => assert!(!offers_pq, "a post-quantum URI"),
            }
        }
        Ok(())
    }

    /// A key message committed to a configuration the directory didn't list closes the session.
    #[test]
    fn unlisted_pq_key_config_closes_the_session() -> Result<(), BoxError> {
        use crate::ohttp::test::{answer_nested, NestedAnswer};

        let PqFetch { gateway, config_list, key_message, sender, .. } = pq_fetch()?;
        let listed = fetch_directory_pq_key_config(&sender, &gateway, &config_list)?;
        let unlisted = DirectoryPqKeyConfig::from_listed(vec![other_pq_ohttp_keys()?])
            .expect("one configuration");

        let (request, ctx) = sender.create_pq_key_request(EXAMPLE_URL, &listed)?;
        let (_, response) =
            answer_nested(&gateway, &request.body, NestedAnswer::Inner(200, &key_message));
        let error = sender
            .process_pq_key_response(&response, ctx, &unlisted)
            .save(&InMemoryPersister::default())
            .expect_err("the committed configuration isn't listed");
        assert!(error.is_fatal());
        Ok(())
    }

    /// A sender rebuilt from its event log after the first step, and before the key message is
    /// fetched, holds no directory configurations. It completes the session by starting again
    /// at the first step.
    #[test]
    fn rebuilt_sender_starts_again_at_directory_pq_key_config() -> Result<(), BoxError> {
        use crate::ohttp::test::{answer_nested, NestedAnswer};
        use crate::persist::{OptionalTransitionOutcome, SessionPersister};

        let PqFetch { gateway, config_list, key_message, sender, .. } = pq_fetch()?;
        let persister = InMemoryPersister::default();
        persister.save_event(SessionEvent::Created(Box::new(sender.session_context.clone())))?;
        let directory = fetch_directory_pq_key_config(&sender, &gateway, &config_list)?;
        drop((sender, directory));

        let sender = match replay_event_log(&persister)? {
            (SendSession::FetchingPqKeys(sender), _) => sender,
            (other, _) => panic!("expected FetchingPqKeys, got {other:?}"),
        };
        let directory = fetch_directory_pq_key_config(&sender, &gateway, &config_list)?;
        let (request, ctx) = sender.create_pq_key_request(EXAMPLE_URL, &directory)?;
        let (_, response) =
            answer_nested(&gateway, &request.body, NestedAnswer::Inner(200, &key_message));
        let with_keys =
            match sender.process_pq_key_response(&response, ctx, &directory).save(&persister)? {
                OptionalTransitionOutcome::Progress(with_keys) => with_keys,
                OptionalTransitionOutcome::Stasis(_) => panic!("the key message is there"),
            };
        assert!(with_keys.session_context.pq.is_some());
        assert_eq!(replay_event_log(&persister)?.0, SendSession::WithReplyKey(with_keys));
        Ok(())
    }

    #[test]
    fn cancel_returns_expected_fallback() -> Result<(), BoxError> {
        let expiration =
            Time::from_now(Duration::from_secs(60)).expect("expiration should be valid");
        let sender = create_sender_context(expiration)?;
        let expected_tx = PARSED_ORIGINAL_PSBT.clone().extract_tx_unchecked_fee_rate();

        macro_rules! do_cancel_test {
            ($state:expr) => {{
                let persister = InMemoryPersister::<SessionEvent>::default();
                let fallback =
                    Sender { state: $state, session_context: sender.session_context.clone() }
                        .cancel()
                        .save(&persister)
                        .expect("save should succeed");
                assert_eq!(
                    *fallback.fallback_tx(),
                    expected_tx,
                    "cancel from {}",
                    stringify!($state)
                );
            }};
        }

        do_cancel_test!(WithReplyKey);
        do_cancel_test!(PollingForProposal);
        Ok(())
    }

    /// `Debug` shows the OHTTP key configuration and nothing of the encapsulation seed, which
    /// opens the post-quantum layer of the session's Message A.
    #[test]
    fn pq_keys_debug_leaves_out_the_seed() {
        use bitcoin::hex::DisplayHex;

        let compact = |s: String| s.split_whitespace().collect::<String>();
        let (_, _, ohttp_keys) = crate::ohttp::test::nested_gateway();
        let seed = [0xa5; 32];
        let keys = PqKeys {
            ek: Box::new([0; EK_BYTES]),
            ohttp_keys: ohttp_keys.clone(),
            encapsulation_seed: seed,
        };
        for debug in [format!("{keys:?}"), format!("{keys:#?}")].map(compact) {
            let shown = [format!("{ohttp_keys:?}"), format!("{ohttp_keys:#?}")];
            assert!(shown.map(compact).iter().any(|keys| debug.contains(keys)), "{debug}");
            assert!(!debug.contains("seed"), "{debug}");
            for seed_form in [
                format!("{seed:?}"),
                format!("{seed:#?}"),
                format!("{:?}", seed.to_vec()),
                seed.to_lower_hex_string(),
                seed.to_upper_hex_string(),
                "165,165,165,165".to_owned(),
            ] {
                assert!(!debug.contains(&compact(seed_form)), "{debug}");
            }
        }
    }

    /// The receiver's keys and the encapsulation seed are stored as hex strings. A stored `ek` or
    /// seed that isn't hex, or is of another length, is refused, in JSON and in a binary format.
    #[test]
    fn pq_keys_store_hex() -> Result<(), BoxError> {
        use crate::pq::hex_bytes::binary;

        let (_, _, ohttp_keys) = crate::ohttp::test::nested_gateway();
        let config = ohttp_keys.encode();
        let keys = PqKeys {
            ek: Box::new(config[3..3 + EK_BYTES].try_into()?),
            ohttp_keys,
            encapsulation_seed: [7; 32],
        };
        let json = serde_json::to_value(&keys)?;
        assert_eq!(json["ek"].as_str().map(str::len), Some(2 * EK_BYTES));
        assert_eq!(json["ohttp_keys"].as_str().map(str::len), Some(2 * config.len()));
        assert_eq!(json["encapsulation_seed"], "07".repeat(32));
        assert_eq!(serde_json::from_value::<PqKeys>(json.clone())?, keys);

        for (field, stored) in [
            ("ek", "0".repeat(2 * EK_BYTES - 1)),
            ("ek", "0".repeat(2 * EK_BYTES - 2)),
            ("ek", "0".repeat(2 * EK_BYTES + 2)),
            ("ek", format!("zz{}", "0".repeat(2 * EK_BYTES - 2))),
            ("encapsulation_seed", "0".repeat(63)),
            ("encapsulation_seed", "0".repeat(62)),
            ("encapsulation_seed", "0".repeat(66)),
            ("encapsulation_seed", format!("zz{}", "0".repeat(62))),
        ] {
            let mut json = json.clone();
            json[field] = stored.into();
            assert!(serde_json::from_value::<PqKeys>(json).is_err(), "{field}");
        }

        // The binary test format holds only a byte string, so `ek` goes through it in a newtype
        // declared as the field is.
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Ek(#[serde(with = "crate::pq::hex_bytes")] Box<[u8; EK_BYTES]>);
        let stored = binary::to_bytes(&Ek(keys.ek.clone()))?;
        assert_eq!(stored, keys.ek[..]);
        assert_eq!(binary::from_bytes::<Ek>(&stored)?, Ek(keys.ek.clone()));
        assert_eq!(binary::from_borrowed_bytes::<Ek>(&stored)?, Ek(keys.ek));
        for len in [EK_BYTES - 1, EK_BYTES + 1] {
            let stored = vec![0; len];
            let expected = format!("invalid length {len}, expected {EK_BYTES} bytes");
            assert_eq!(binary::from_bytes::<Ek>(&stored).unwrap_err().to_string(), expected);
            assert_eq!(
                binary::from_borrowed_bytes::<Ek>(&stored).unwrap_err().to_string(),
                expected
            );
        }
        Ok(())
    }
}
