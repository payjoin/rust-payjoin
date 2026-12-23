//! Receive BIP 77 Payjoin v2
//!
//! This module contains the typestates and helper methods to perform a Payjoin v2 receive.
//!
//! Receiving Payjoin transactions securely and privately requires the receiver to run safety
//! checks on the sender's original proposal, followed by actually making the input and output
//! contributions and modifications before sending the Payjoin proposal back to the sender. All
//! safety check and contribution/modification logic is identical between Payjoin v1 and v2.
//!
//! Additionally, this module also provides tools to manage
//! multiple Payjoin sessions which the receiver may have in progress at any given time.
//! The receiver can pause and resume Payjoin sessions when networking is available by using a
//! Payjoin directory as a store-and-forward server, and keep track of the success and failure of past sessions.
//!
//! See the typestate and function documentation on how to proceed through the receiver protocol
//! flow.
//!
//! For more information on Payjoin v2, see [BIP 77: Async Payjoin](https://github.com/bitcoin/bips/blob/master/bip-0077.md).
//!
//! ## OHTTP Privacy Warning
//! Encapsulated requests whether GET or POST—**must not be retried or reused**.
//! Retransmitting the same ciphertext (including via automatic retries) breaks the unlinkability and privacy guarantees of OHTTP,
//! as it allows the relay to correlate requests by comparing ciphertexts.
//! Note: Even fresh requests may be linkable via metadata (e.g. client IP, request timing),
//! but request reuse makes correlation trivial for the relay.

use std::str::FromStr;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use bitcoin::psbt::Psbt;
use bitcoin::{Address, Amount, FeeRate, OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid};
pub use error::{CreateRequestError, SessionError};
pub(crate) use error::{InternalCreateRequestError, InternalSessionError};
use serde::de::Deserializer;
use serde::{Deserialize, Serialize};
pub use session::{
    replay_event_log, replay_event_log_async, SessionEvent, SessionHistory, SessionOutcome,
    SessionStatus,
};
#[cfg(target_arch = "wasm32")]
use web_time::Duration;

use self::sealed::FallbackTx;
use super::error::{Error, InputContributionError};
use super::{
    common, CoinSelectionError, InternalPayloadError, JsonReply, OutputSubstitutionError,
    PayloadError, ProtocolError,
};
use crate::core::Url;
use crate::error::{InternalReplayError, ReplayError};
use crate::hpke::{decrypt_message_a, encrypt_message_b, HpkeKeyPair, HpkePublicKey};
use crate::ohttp::{
    ohttp_encapsulate, process_get_res, process_post_res, DirectoryResponseError,
    OhttpEncapsulationError, OhttpKeys, OhttpResponse, Posted,
};
use crate::output_substitution::OutputSubstitution;
use crate::persist::{
    MaybeFatalOrSuccessTransition, MaybeFatalTransition, MaybeFatalTransitionWithNoResults,
    MaybeTerminalSuccessTransition, MaybeTerminalTransition, MaybeTransientTransition,
    NextStateTransition, TerminalTransition,
};
use crate::pq::{MlKemSecretKey, ReplySecret};
use crate::receive::optional_parameters::Params;
use crate::receive::{
    check_payload, mark_checklist, parse_payload, ChecklistItem, InputOwnership, InputPair,
    InputSeenBefore, MarkedChecklistItem, OriginalPayload, OutputOwnership, PsbtContext,
};
use crate::time::Time;
use crate::uri::ShortId;
use crate::{ImplementationError, IntoUrl, IntoUrlError, Request, Version};

mod error;
mod session;

const SUPPORTED_VERSIONS: &[Version] = &[Version::One, Version::Two];

static TWENTY_FOUR_HOURS_DEFAULT_EXPIRATION: Duration = Duration::from_secs(60 * 60 * 24);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionContext {
    #[serde(deserialize_with = "deserialize_address_assume_checked")]
    address: Address,
    directory: Url,
    ohttp_keys: OhttpKeys,
    expiration: Time,
    amount: Option<Amount>,
    receiver_key: HpkeKeyPair,
    reply_key: Option<HpkePublicKey>,
    max_fee_rate: FeeRate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq: Option<ReceiverPq>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_reply_key: Option<ReplySecret>,
}

/// The ML-KEM key a receiver's key is tweaked to commit to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReceiverPq {
    mlkem_key: MlKemSecretKey,
}

impl SessionContext {
    fn full_relay_url(&self, ohttp_relay: impl IntoUrl) -> Result<Url, crate::into_url::Error> {
        let relay_base = ohttp_relay.into_url()?;

        // Only reveal scheme and authority to the relay
        let directory_base = self.directory.join("/")?;

        // Append that information as a path to the relay URL
        Ok(relay_base.join(&format!("/{directory_base}"))?)
    }

    /// The mailbox ID where the receiver expects the sender's Original PSBT.
    pub(crate) fn proposal_mailbox_id(&self) -> ShortId {
        ShortId::from(self.receiver_key.public_key())
    }

    /// The mailbox ID where replies (the Proposal PSBT or errors) should
    /// be sent. For V1 requests this is the same as the proposal mailbox ID.
    // FIXME before the UncheckedOriginalPayload typestate is reached, this returns the
    // proposal mailbox ID. It doesn't make sense to reply before receiving
    // anything from the sender and at that point it's ambiguous whether it's a
    // v2 or v1 sender anyway. Ideally this should be impossible leveraging the
    // typestate machinery
    pub(crate) fn reply_mailbox_id(&self) -> ShortId {
        ShortId::from(self.reply_key.as_ref().unwrap_or(self.receiver_key.public_key()))
    }

    /// Encrypt a reply to the sender's reply key, in the post-quantum form when the sender's
    /// Message A was post-quantum. Returns `None` if the sender gave no reply key.
    fn encrypt_reply(&self, body: Vec<u8>) -> Result<Option<Vec<u8>>, crate::hpke::HpkeError> {
        let Some(reply_key) = &self.reply_key else { return Ok(None) };
        match &self.pq_reply_key {
            Some(pq_reply_key) => crate::pq::encrypt_message_b(
                body,
                pq_reply_key,
                &self.receiver_key,
                reply_key,
                &mut hpke::rand_core::OsRng,
            ),
            None => encrypt_message_b(body, &self.receiver_key, reply_key),
        }
        .map(Some)
    }
}

fn deserialize_address_assume_checked<'de, D>(deserializer: D) -> Result<Address, D::Error>
where
    D: Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    let address = Address::from_str(&s).map_err(serde::de::Error::custom)?;
    Ok(address.assume_checked())
}

/// The classification of the transaction that spent the sender's original inputs and so resolved
/// the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolvedBy {
    /// The Payjoin proposal.
    Payjoin,
    /// The fallback transaction.
    Fallback,
    /// Neither the Payjoin proposal nor the fallback, e.g. a fee bump or a sender double-spend.
    Unrecognized,
}

/// A transaction spending the sender's original inputs, as classified by
/// [`Receiver::classify_tx`].
///
/// Only `classify_tx` returns one, so a session cannot be closed with it without classifying a
/// transaction first. It does not record how many confirmations the transaction has.
///
/// [`close`](Receiver::close) classifies the transaction again against the session's state at
/// close, so a resolution classified against an earlier state of the session cannot record a
/// stale outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    resolved_by: ResolvedBy,
    /// The txid of the sender's original transaction. Sessions built from the same original
    /// share it.
    original_txid: Txid,
    /// The classified transaction, classified again when the session closes.
    tx: Transaction,
}

impl Resolution {
    /// Returns the classification of the transaction that spent the sender's original inputs.
    pub fn resolved_by(&self) -> ResolvedBy { self.resolved_by }
}

/// Represents the various states of a Payjoin receiver session during the protocol flow.
/// Each variant parameterizes a `Receiver` with a specific state type.
///
/// This provides type erasure for the receive session state, allowing for the session to be replayed
/// and the state to be updated with the next event over a uniform interface.
#[derive(Debug, Clone, PartialEq)]
pub enum ReceiveSession {
    Initialized(Receiver<Initialized>),
    UncheckedOriginalPayload(Receiver<UncheckedOriginalPayload>),
    MaybeInputsOwned(Receiver<MaybeInputsOwned>),
    MaybeInputsSeen(Receiver<MaybeInputsSeen>),
    OutputsUnknown(Receiver<OutputsUnknown>),
    WantsOutputs(Receiver<WantsOutputs>),
    WantsInputs(Receiver<WantsInputs>),
    WantsFeeRange(Receiver<WantsFeeRange>),
    ProvisionalProposal(Receiver<ProvisionalProposal>),
    PayjoinProposal(Receiver<PayjoinProposal>),
    HasReplyableError(Receiver<HasReplyableError>),
    Monitor(Receiver<Monitor>),
    PendingFallback(Receiver<PendingFallback>),
    Closed(SessionOutcome),
}

impl ReceiveSession {
    /// Classify a transaction against this session's Payjoin proposal and fallback transaction.
    ///
    /// Call this with each transaction the wallet receives. Signatures are not verified, so pass
    /// only transactions seen on the network. If several transactions spend the sender's inputs,
    /// classify the one with the most confirmations.
    ///
    /// Returns a [`Resolution`] holding the classification of `tx`, read with
    /// [`resolved_by`](Resolution::resolved_by), if it spends any of the sender's original inputs,
    /// or `None` if it spends none of them or this session's current state does not support
    /// classification. Pass the [`Resolution`] to [`close`](Self::close) once `tx` has enough
    /// confirmations to close the session with finality.
    pub fn classify_tx(&self, tx: &Transaction) -> Option<Resolution> {
        match self {
            ReceiveSession::MaybeInputsOwned(r) => r.classify_tx(tx),
            ReceiveSession::MaybeInputsSeen(r) => r.classify_tx(tx),
            ReceiveSession::OutputsUnknown(r) => r.classify_tx(tx),
            ReceiveSession::WantsOutputs(r) => r.classify_tx(tx),
            ReceiveSession::WantsInputs(r) => r.classify_tx(tx),
            ReceiveSession::WantsFeeRange(r) => r.classify_tx(tx),
            ReceiveSession::ProvisionalProposal(r) => r.classify_tx(tx),
            ReceiveSession::PayjoinProposal(r) => r.classify_tx(tx),
            ReceiveSession::Monitor(r) => r.classify_tx(tx),
            ReceiveSession::Initialized(_)
            | ReceiveSession::UncheckedOriginalPayload(_)
            | ReceiveSession::HasReplyableError(_)
            | ReceiveSession::PendingFallback(_)
            | ReceiveSession::Closed(_) => None,
        }
    }

    /// Close the Payjoin session.
    ///
    /// Call this with the [`Resolution`] returned by [`classify_tx`](Self::classify_tx) once its
    /// transaction has enough confirmations.
    ///
    /// The recorded [`SessionOutcome`] says whether the receiver completed its side of the Payjoin
    /// protocol and sent the Payjoin proposal, not which transaction resolved the session. It is
    /// [`SessionOutcome::PayjoinProposalSent`] if the proposal was posted or the Payjoin resolved
    /// the session, and [`SessionOutcome::Aborted`] otherwise. The session does not persist the
    /// [`ResolvedBy`] classification.
    ///
    /// Returns a [`MaybeTerminalSuccessTransition`] that, once successfully persisted, closes the
    /// receiver session.
    pub fn close(
        self,
        resolution: Resolution,
    ) -> MaybeTerminalSuccessTransition<SessionEvent, (), Error, ReceiveSession> {
        match self {
            ReceiveSession::MaybeInputsOwned(r) =>
                r.close_into(resolution, ReceiveSession::MaybeInputsOwned),
            ReceiveSession::MaybeInputsSeen(r) =>
                r.close_into(resolution, ReceiveSession::MaybeInputsSeen),
            ReceiveSession::OutputsUnknown(r) =>
                r.close_into(resolution, ReceiveSession::OutputsUnknown),
            ReceiveSession::WantsOutputs(r) =>
                r.close_into(resolution, ReceiveSession::WantsOutputs),
            ReceiveSession::WantsInputs(r) => r.close_into(resolution, ReceiveSession::WantsInputs),
            ReceiveSession::WantsFeeRange(r) =>
                r.close_into(resolution, ReceiveSession::WantsFeeRange),
            ReceiveSession::ProvisionalProposal(r) =>
                r.close_into(resolution, ReceiveSession::ProvisionalProposal),
            ReceiveSession::PayjoinProposal(r) =>
                r.close_into(resolution, ReceiveSession::PayjoinProposal),
            ReceiveSession::Monitor(r) => r.close_into(resolution, ReceiveSession::Monitor),
            session @ (ReceiveSession::Initialized(_)
            | ReceiveSession::UncheckedOriginalPayload(_)
            | ReceiveSession::HasReplyableError(_)
            | ReceiveSession::PendingFallback(_)
            | ReceiveSession::Closed(_)) => MaybeTerminalSuccessTransition::transient(
                Error::Implementation(ImplementationError::from(
                    "Close error: this session state cannot be closed via resolution",
                )),
                session,
            ),
        }
    }

    fn new(context: SessionContext) -> Self {
        ReceiveSession::Initialized(Receiver { state: Initialized {}, session_context: context })
    }

    fn process_event(
        self,
        event: SessionEvent,
    ) -> Result<ReceiveSession, ReplayError<Self, SessionEvent>> {
        match (self, event) {
            (
                ReceiveSession::Initialized(state),
                SessionEvent::RetrievedOriginalPayload { original: proposal, reply_key },
            ) => Ok(state.apply_retrieved_original_payload(proposal, reply_key)),

            (
                ReceiveSession::UncheckedOriginalPayload(state),
                SessionEvent::CheckedBroadcastSuitability(),
            ) => Ok(state.apply_checked_broadcast_suitability()),

            (ReceiveSession::MaybeInputsOwned(state), SessionEvent::CheckedInputsNotOwned()) =>
                Ok(state.apply_checked_inputs_not_owned()),

            (ReceiveSession::MaybeInputsSeen(state), SessionEvent::CheckedNoInputsSeenBefore()) =>
                Ok(state.apply_checked_no_inputs_seen_before()),

            (
                ReceiveSession::OutputsUnknown(state),
                SessionEvent::IdentifiedReceiverOutputs(owned_vouts),
            ) => state.apply_identified_receiver_outputs(owned_vouts),

            (
                ReceiveSession::WantsOutputs(state),
                SessionEvent::CommittedOutputs { outputs, change_vout },
            ) => state.apply_committed_outputs(outputs, change_vout),

            (
                ReceiveSession::WantsInputs(state),
                SessionEvent::CommittedInputs { receiver_inputs, payjoin_psbt },
            ) => state.apply_committed_inputs(receiver_inputs, payjoin_psbt),

            (ReceiveSession::WantsFeeRange(state), SessionEvent::AppliedFeeRange(psbt_context)) =>
                Ok(state.apply_applied_fee_range(psbt_context)),

            (
                ReceiveSession::ProvisionalProposal(state),
                SessionEvent::FinalizedProposal(payjoin_proposal),
            ) => Ok(state.apply_payjoin_proposal(payjoin_proposal)),

            (ReceiveSession::PayjoinProposal(state), SessionEvent::PostedPayjoinProposal()) =>
                Ok(state.apply_payjoin_posted()),

            (session, SessionEvent::Cancelled) =>
                try_pending_fallback(session).map_err(|session| {
                    InternalReplayError::InvalidEvent(
                        Box::new(SessionEvent::Cancelled),
                        Some(session),
                    )
                    .into()
                }),

            (session, SessionEvent::ProtocolFailed) =>
                try_pending_fallback(session).map_err(|session| {
                    InternalReplayError::InvalidEvent(
                        Box::new(SessionEvent::ProtocolFailed),
                        Some(session),
                    )
                    .into()
                }),

            (_, SessionEvent::Closed(session_outcome)) =>
                Ok(ReceiveSession::Closed(session_outcome)),

            (session, SessionEvent::GotReplyableError(error)) => {
                let (session_context, fallback_tx) = match session {
                    ReceiveSession::Initialized(r) => (r.session_context, None),
                    ReceiveSession::UncheckedOriginalPayload(r) => (r.session_context, None),
                    ReceiveSession::MaybeInputsOwned(r) =>
                        (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::MaybeInputsSeen(r) =>
                        (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::OutputsUnknown(r) =>
                        (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::WantsOutputs(r) =>
                        (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::WantsInputs(r) =>
                        (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::WantsFeeRange(r) =>
                        (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::ProvisionalProposal(r) =>
                        (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::PayjoinProposal(r) =>
                        (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::HasReplyableError(r) =>
                        (r.session_context, r.state.fallback_tx.clone()),
                    ReceiveSession::Monitor(r) => (r.session_context, Some(r.state.fallback_tx())),
                    ReceiveSession::PendingFallback(r) => {
                        let fallback_tx = r.fallback_tx().clone();
                        (r.session_context, Some(fallback_tx))
                    }
                    ReceiveSession::Closed(session_outcome) =>
                        return Ok(ReceiveSession::Closed(session_outcome)),
                };

                Ok(ReceiveSession::HasReplyableError(Receiver {
                    state: HasReplyableError { error_reply: error, fallback_tx },
                    session_context,
                }))
            }

            (current_state, event) => Err(InternalReplayError::InvalidEvent(
                Box::new(event),
                Some(Box::new(current_state)),
            )
            .into()),
        }
    }
}

/// Payload validation failure for an otherwise well-sequenced replay event.
///
/// The event log is not trusted to uphold the live path's invariants: it is
/// deserialized from application storage, and a malformed payload would panic
/// in later typestates if applied unchecked.
fn invalid_event_payload(
    event: SessionEvent,
    reason: String,
) -> ReplayError<ReceiveSession, SessionEvent> {
    InternalReplayError::InvalidEventPayload(Box::new(event), reason).into()
}

fn pending_fallback_from<S: HasFallbackTx>(r: Receiver<S>) -> ReceiveSession {
    let fallback_tx = r.state.fallback_tx();
    ReceiveSession::PendingFallback(Receiver {
        state: PendingFallback { fallback_tx },
        session_context: r.session_context,
    })
}

fn pending_fallback_from_replyable_error(
    r: Receiver<HasReplyableError>,
) -> Result<ReceiveSession, Box<ReceiveSession>> {
    let Receiver { state: HasReplyableError { error_reply, fallback_tx }, session_context } = r;
    match fallback_tx {
        Some(fallback_tx) => Ok(ReceiveSession::PendingFallback(Receiver {
            state: PendingFallback { fallback_tx },
            session_context,
        })),
        None => Err(Box::new(ReceiveSession::HasReplyableError(Receiver {
            state: HasReplyableError { error_reply, fallback_tx: None },
            session_context,
        }))),
    }
}

fn try_pending_fallback(session: ReceiveSession) -> Result<ReceiveSession, Box<ReceiveSession>> {
    match session {
        ReceiveSession::MaybeInputsOwned(receiver) => Ok(pending_fallback_from(receiver)),
        ReceiveSession::MaybeInputsSeen(receiver) => Ok(pending_fallback_from(receiver)),
        ReceiveSession::OutputsUnknown(receiver) => Ok(pending_fallback_from(receiver)),
        ReceiveSession::WantsOutputs(receiver) => Ok(pending_fallback_from(receiver)),
        ReceiveSession::WantsInputs(receiver) => Ok(pending_fallback_from(receiver)),
        ReceiveSession::WantsFeeRange(receiver) => Ok(pending_fallback_from(receiver)),
        ReceiveSession::ProvisionalProposal(receiver) => Ok(pending_fallback_from(receiver)),
        ReceiveSession::PayjoinProposal(receiver) => Ok(pending_fallback_from(receiver)),
        ReceiveSession::HasReplyableError(receiver) =>
            pending_fallback_from_replyable_error(receiver),
        ReceiveSession::Monitor(receiver) => Ok(pending_fallback_from(receiver)),
        session => Err(Box::new(session)),
    }
}

mod sealed {
    use super::{ResolvedBy, SessionOutcome};

    pub trait State {}
    impl State for super::Initialized {}
    impl State for super::UncheckedOriginalPayload {}
    impl State for super::MaybeInputsOwned {}
    impl State for super::MaybeInputsSeen {}
    impl State for super::OutputsUnknown {}
    impl State for super::WantsOutputs {}
    impl State for super::WantsInputs {}
    impl State for super::WantsFeeRange {}
    impl State for super::ProvisionalProposal {}
    impl State for super::PayjoinProposal {}
    impl State for super::HasReplyableError {}
    impl State for super::Monitor {}
    impl State for super::PendingFallback {}

    pub(crate) trait FallbackTx: State {
        fn original_psbt(&self) -> &bitcoin::Psbt;

        fn fallback_tx(&self) -> bitcoin::Transaction {
            self.original_psbt().clone().extract_tx_unchecked_fee_rate()
        }

        /// The finalized Payjoin proposal, if the sender may have received it.
        fn payjoin_psbt(&self) -> Option<&bitcoin::Psbt> { None }

        /// The outcome closing a session in this state records for the classification
        /// `resolved_by`.
        fn closed_session_outcome(&self, _resolved_by: ResolvedBy) -> SessionOutcome {
            SessionOutcome::Aborted
        }
    }

    impl FallbackTx for super::MaybeInputsOwned {
        fn original_psbt(&self) -> &bitcoin::Psbt { &self.original.psbt }
    }

    impl FallbackTx for super::MaybeInputsSeen {
        fn original_psbt(&self) -> &bitcoin::Psbt { &self.original.psbt }
    }

    impl FallbackTx for super::OutputsUnknown {
        fn original_psbt(&self) -> &bitcoin::Psbt { &self.original.psbt }
    }

    impl FallbackTx for super::WantsOutputs {
        fn original_psbt(&self) -> &bitcoin::Psbt { self.inner.original_psbt() }
    }

    impl FallbackTx for super::WantsInputs {
        fn original_psbt(&self) -> &bitcoin::Psbt { self.inner.original_psbt() }
    }

    impl FallbackTx for super::WantsFeeRange {
        fn original_psbt(&self) -> &bitcoin::Psbt { self.inner.original_psbt() }
    }

    impl FallbackTx for super::ProvisionalProposal {
        fn original_psbt(&self) -> &bitcoin::Psbt { &self.psbt_context.original_psbt }
    }

    // The proposal may have reached the sender even if persisting the post failed.
    impl FallbackTx for super::PayjoinProposal {
        fn original_psbt(&self) -> &bitcoin::Psbt { &self.psbt_context.original_psbt }

        fn payjoin_psbt(&self) -> Option<&bitcoin::Psbt> { Some(&self.psbt_context.payjoin_psbt) }

        // Only the Payjoin spending the sender's inputs proves the proposal reached the sender.
        fn closed_session_outcome(&self, resolved_by: ResolvedBy) -> SessionOutcome {
            match resolved_by {
                ResolvedBy::Payjoin => SessionOutcome::PayjoinProposalSent,
                _ => SessionOutcome::Aborted,
            }
        }
    }

    impl FallbackTx for super::Monitor {
        fn original_psbt(&self) -> &bitcoin::Psbt { &self.psbt_context.original_psbt }

        fn payjoin_psbt(&self) -> Option<&bitcoin::Psbt> { Some(&self.psbt_context.payjoin_psbt) }

        fn closed_session_outcome(&self, _resolved_by: ResolvedBy) -> SessionOutcome {
            SessionOutcome::PayjoinProposalSent
        }
    }
}

/// Sealed trait for V2 receive session states.
///
/// Any typestate should implement this trait to be considered a part of the protocol flow.
/// This trait is sealed to prevent external implementations. Only types within this crate
/// can implement this trait, ensuring type safety and protocol integrity.
pub trait State: sealed::State {}

impl<S: sealed::State> State for S {}

/// Marker trait for receiver protocol states that hold a verified broadcastable
/// fallback transaction and are advancing the Payjoin protocol.
///
/// This trait is sealed to prevent external implementations. It does not expose the
/// fallback transaction itself: cancel the session with [`Receiver::cancel`] and read it
/// from [`Receiver<PendingFallback>::fallback_tx`].
///
/// ```compile_fail,E0624
/// use payjoin::bitcoin::Transaction;
/// use payjoin::receive::v2::{HasFallbackTx, Receiver};
///
/// fn fallback_tx<S: HasFallbackTx>(receiver: &Receiver<S>) -> Transaction {
///     receiver.fallback_tx()
/// }
/// ```
///
/// ```compile_fail,E0624
/// use payjoin::bitcoin::Psbt;
/// use payjoin::receive::v2::{HasFallbackTx, Receiver};
///
/// fn original_psbt<S: HasFallbackTx>(receiver: &Receiver<S>) -> Psbt {
///     receiver.original_psbt().clone()
/// }
/// ```
///
/// ```compile_fail,E0624
/// use payjoin::bitcoin::Psbt;
/// use payjoin::receive::v2::{HasFallbackTx, Receiver};
///
/// fn payjoin_psbt<S: HasFallbackTx>(receiver: &Receiver<S>) -> Option<Psbt> {
///     receiver.payjoin_psbt().cloned()
/// }
/// ```
#[allow(private_bounds)]
pub trait HasFallbackTx: sealed::FallbackTx {}

#[allow(private_bounds)]
impl<T: sealed::FallbackTx> HasFallbackTx for T {}

/// A higher-level receiver construct which will be taken through different states through the
/// protocol workflow.
///
/// A Payjoin receiver is responsible for receiving the original proposal from the sender, making
/// various safety checks, contributing and/or changing inputs and outputs, and sending the Payjoin
/// proposal back to the sender before they sign off on the receiver's contributions and broadcast
/// the transaction.
///
/// From a code/implementation perspective, Payjoin Development Kit uses a typestate pattern to
/// help receivers go through the entire Payjoin protocol flow. Each typestate has
/// various functions to accomplish the goals of the typestate, and one or more functions which
/// will commit the changes/checks in the current typestate and move to the next one. For more
/// information on the typestate pattern, see [The Typestate Pattern in Rust](https://cliffle.com/blog/rust-typestate/).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receiver<State> {
    /// Data associated with the current state of the receiver.
    pub(crate) state: State,
    pub(crate) session_context: SessionContext,
}

impl<State> core::ops::Deref for Receiver<State> {
    type Target = State;

    fn deref(&self) -> &Self::Target { &self.state }
}

impl<State> core::ops::DerefMut for Receiver<State> {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.state }
}

/// The fallback transaction for cancelled or failed receiver session.
///
/// See [`Receiver<PendingFallback>`] for further documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingFallback {
    fallback_tx: bitcoin::Transaction,
}

/// Typestate holding the fallback transaction after the Payjoin session was cancelled or
/// failed.
///
/// The receiver may broadcast the fallback transaction, then call
/// [`Receiver<PendingFallback>::close`] to close the session.
impl Receiver<PendingFallback> {
    /// Returns the fallback transaction to be broadcast.
    pub fn fallback_tx(&self) -> &bitcoin::Transaction { &self.state.fallback_tx }

    /// Close the Payjoin session.
    ///
    /// Returns a [`TerminalTransition`] that, once successfully persisted, closes the
    /// receiver session.
    pub fn close(self) -> TerminalTransition<SessionEvent, ()> {
        TerminalTransition::new(SessionEvent::Closed(SessionOutcome::Aborted), ())
    }
}

impl<S: HasFallbackTx> Receiver<S> {
    /// Cancel the Payjoin session and return pending fallback handling.
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields a
    /// [`Receiver<PendingFallback>`].
    pub fn cancel(self) -> NextStateTransition<SessionEvent, Receiver<PendingFallback>> {
        let fallback_tx = self.state.fallback_tx();
        NextStateTransition::success(
            SessionEvent::Cancelled,
            Receiver {
                state: PendingFallback { fallback_tx },
                session_context: self.session_context,
            },
        )
    }

    /// The outpoints spent by the sender's original inputs, which both the fallback and the Payjoin
    /// proposal spend.
    fn contested_prevouts(&self) -> impl Iterator<Item = OutPoint> + '_ {
        self.state.original_psbt().unsigned_tx.input.iter().map(|txin| txin.previous_output)
    }

    /// Classify a transaction against this session's Payjoin proposal and fallback transaction.
    ///
    /// Call this with each transaction the wallet receives. Signatures are not verified, so pass
    /// only transactions seen on the network. If several transactions spend the sender's inputs,
    /// classify the one with the most confirmations.
    ///
    /// Returns a [`Resolution`] holding the classification of `tx`, read with
    /// [`resolved_by`](Resolution::resolved_by), if it spends any of the sender's original inputs,
    /// or `None` if it spends none of them. Pass the [`Resolution`] to [`close`](Self::close) once
    /// `tx` has enough confirmations to close the session with finality.
    pub fn classify_tx(&self, tx: &Transaction) -> Option<Resolution> {
        let spends_contested_prevout = tx
            .input
            .iter()
            .any(|txin| self.contested_prevouts().any(|prevout| prevout == txin.previous_output));
        if !spends_contested_prevout {
            return None;
        }

        let mut unsigned_tx = tx.clone();
        for txin in &mut unsigned_tx.input {
            txin.script_sig = ScriptBuf::new();
        }
        let unsigned_txid = unsigned_tx.compute_txid();

        let original_txid = self.original_txid();
        let payjoin_txid = self.state.payjoin_psbt().map(|psbt| psbt.unsigned_tx.compute_txid());
        let resolved_by = if unsigned_txid == original_txid {
            ResolvedBy::Fallback
        } else if Some(unsigned_txid) == payjoin_txid {
            ResolvedBy::Payjoin
        } else {
            ResolvedBy::Unrecognized
        };
        Some(Resolution { resolved_by, original_txid, tx: tx.clone() })
    }

    /// Close the Payjoin session.
    ///
    /// Call this with the [`Resolution`] returned by [`classify_tx`](Self::classify_tx) once its
    /// transaction has enough confirmations.
    ///
    /// The recorded [`SessionOutcome`] says whether the receiver completed its side of the Payjoin
    /// protocol and sent the Payjoin proposal, not which transaction resolved the session. It is
    /// [`SessionOutcome::PayjoinProposalSent`] if the proposal was posted or the Payjoin resolved
    /// the session, and [`SessionOutcome::Aborted`] otherwise. The session does not persist the
    /// [`ResolvedBy`] classification.
    ///
    /// Returns a [`MaybeTerminalSuccessTransition`] that, once successfully persisted, closes the
    /// receiver session.
    pub fn close(
        self,
        resolution: Resolution,
    ) -> MaybeTerminalSuccessTransition<SessionEvent, (), Error, Self>
    where
        S: std::fmt::Debug,
    {
        self.close_into(resolution, |r| r)
    }

    /// Close the Payjoin session like [`close`](Self::close), handing back `wrap(self)` if the
    /// close fails.
    fn close_into<T: std::fmt::Debug>(
        self,
        resolution: Resolution,
        wrap: impl FnOnce(Self) -> T,
    ) -> MaybeTerminalSuccessTransition<SessionEvent, (), Error, T> {
        // Classify again against this state, in case `resolution` was classified against an
        // earlier one that could not yet recognize the Payjoin.
        match self.classify_tx(&resolution.tx) {
            Some(current) if current.original_txid == resolution.original_txid => {
                let outcome = self.state.closed_session_outcome(current.resolved_by);
                MaybeTerminalSuccessTransition::terminate(SessionEvent::Closed(outcome))
            }
            _ => MaybeTerminalSuccessTransition::transient(
                Error::Implementation(ImplementationError::from(
                    "Close error: resolution was not classified from this session",
                )),
                wrap(self),
            ),
        }
    }

    fn original_txid(&self) -> Txid { self.state.original_psbt().unsigned_tx.compute_txid() }

    /// Whether every sender input finalizes with an empty script_sig, so the sender's signatures
    /// leave the Payjoin proposal's txid unchanged.
    ///
    /// Only sender inputs are checked. A legacy or P2SH-wrapped receiver input still changes the
    /// txid of the unsigned proposal.
    #[deprecated(
        since = "1.3.0",
        note = "checks only the sender's inputs; use `Receiver::classify_tx`"
    )]
    pub fn proposal_txid_is_stable(&self) -> bool { self.sender_script_sigs_are_empty() }

    /// Whether every sender input finalizes with an empty script_sig.
    fn sender_script_sigs_are_empty(&self) -> bool {
        self.state.fallback_tx().input.iter().all(|txin| txin.script_sig.is_empty())
    }
}

impl Receiver<Initialized> {
    /// Cancel the Payjoin session immediately.
    ///
    /// Returns a [`TerminalTransition`] that, once successfully persisted, closes the
    /// receiver session.
    pub fn cancel(self) -> TerminalTransition<SessionEvent, ()> {
        TerminalTransition::new(SessionEvent::Closed(SessionOutcome::Aborted), ())
    }
}

/// A builder for a BIP 77 (v2) receiver session.
///
/// This is the receiver's entry point into payjoin v2, the counterpart to the
/// sender's [`SenderBuilder`](crate::send::v2::SenderBuilder). It collects the
/// address to be paid, the store-and-forward directory the session runs over,
/// and that directory's OHTTP keys, then [`build`](ReceiverBuilder::build)s an
/// [`Initialized`] receiver whose [`pj_uri`](Receiver::pj_uri) the receiver
/// publishes for a sender to pay.
///
/// # Examples
///
/// Build a receiver session and read back the Bitcoin URI to share with a sender:
///
/// ```
/// use std::str::FromStr;
///
/// use payjoin::bitcoin::address::NetworkUnchecked;
/// use payjoin::bitcoin::{Address, Amount, Network};
/// use payjoin::persist::InMemoryPersister;
/// use payjoin::receive::v2::ReceiverBuilder;
/// use payjoin::OhttpKeys;
/// # use payjoin_test_utils::{ohttp_key_config_bytes, EXAMPLE_URL};
///
/// // The address the sender will pay. Validate it against the network you expect
/// // before building a session around it, rather than assuming it is checked.
/// let address = Address::<NetworkUnchecked>::from_str("2N47mmrWXsNBvQR6k78hWJoTji57zXwNcU7")?
///     .require_network(Network::Testnet)?;
///
/// // The directory is the store-and-forward mailbox the session runs over; its
/// // OHTTP keys let sender and receiver talk through it without the directory
/// // reading the payjoin. A real receiver fetches these from its chosen directory.
/// let ohttp_keys = OhttpKeys::decode(&ohttp_key_config_bytes())?;
///
/// // `build` returns a state transition; persisting it yields the live session.
/// // A real integration supplies its own `SessionPersister` instead.
/// let receiver = ReceiverBuilder::new(address, EXAMPLE_URL, ohttp_keys)?
///     .with_amount(Amount::from_sat(2_000_000))
///     .build()
///     .save(&InMemoryPersister::default())?;
///
/// // The URI carries a `pj=` parameter: the sender scans it to start payjoin.
/// assert!(receiver.pj_uri().to_string().contains("pj="));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct ReceiverBuilder(SessionContext);

impl ReceiverBuilder {
    /// Creates a new [`ReceiverBuilder`] with the provided parameters.
    ///
    /// This is the beginning of the receiver protocol in Payjoin v2. It uses the passed address,
    /// store-and-forward Payjoin directory URL, and the OHTTP keys to encrypt and decrypt HTTP
    /// requests and responses to initialize a Payjoin v2 session.
    ///
    /// Expiration time can be optionally defined to set when the session expires (due to
    /// inactivity of either party, etc.) or otherwise set to a default of 24 hours.
    ///
    /// See [BIP 77: Payjoin Version 2: Serverless Payjoin](https://github.com/bitcoin/bips/blob/master/bip-0077.md)
    /// for more information on the purpose of each parameter for secure Payjoin v2 functionality.
    pub fn new(
        address: Address,
        directory: impl IntoUrl,
        ohttp_keys: OhttpKeys,
    ) -> Result<Self, IntoUrlError> {
        let directory = directory.into_url()?;
        let session_context = SessionContext {
            address,
            directory,
            ohttp_keys,
            receiver_key: HpkeKeyPair::gen_keypair(),
            expiration: Time::from_now(TWENTY_FOUR_HOURS_DEFAULT_EXPIRATION)
                .expect("Default expiration time should be representable as u32 unix time"),
            amount: None,
            reply_key: None,
            max_fee_rate: FeeRate::BROADCAST_MIN,
            pq: None,
            pq_reply_key: None,
        };
        Ok(Self(session_context))
    }

    pub fn with_expiration(self, expiration: Duration) -> Self {
        Self(SessionContext {
            expiration: Time::from_now(expiration)
                .expect("specifying expiration as Duration should not fail"),
            ..self.0
        })
    }

    pub fn with_amount(self, amount: Amount) -> Self {
        Self(SessionContext { amount: Some(amount), ..self.0 })
    }

    /// Set the maximum effective fee rate the receiver is willing to pay for their own input/output contributions
    pub fn with_max_fee_rate(self, max_fee_rate: FeeRate) -> Self {
        Self(SessionContext { max_fee_rate, ..self.0 })
    }

    /// Offer BIP 77's post-quantum layer in this session. The receiver key in the Payjoin URI
    /// becomes a fresh key tweaked to commit to a fresh ML-KEM-768 key.
    ///
    /// A sender that finds no key message at the directory can't complete a post-quantum session,
    /// so the returned [`PqReceiverBuilder`] stores it there before it gives back the session's
    /// initial state transition, and with it the Payjoin URI. Set the amount, expiration and
    /// maximum fee rate before this call: the key message doesn't commit to them, and the session
    /// keeps them.
    ///
    /// A session built without this call is classic.
    ///
    /// Every call draws fresh keys that replace this builder's receiver key, so calls on clones
    /// of one builder give sessions that can't be linked by their receiver keys.
    ///
    /// The session can't be downgraded: a plaintext BIP 78 Original PSBT is refused and closes
    /// it. To offer a classic session instead, start from a new [`ReceiverBuilder`].
    pub fn with_post_quantum(self) -> PqReceiverBuilder {
        // The key message reveals the internal key to anyone holding the URI, so reusing this
        // builder's key would link the session to any other URI built from it or its clones.
        let internal_key = HpkeKeyPair::gen_keypair();
        // The tweak fails only if it reaches the curve order or cancels the internal key, which
        // for a fresh ML-KEM key has a probability of about 2^-128, small enough to accept a panic.
        let mlkem_key = MlKemSecretKey::generate();
        let receiver_key =
            crate::pq::tweak_receiver_key(&internal_key, &mlkem_key.encapsulation_key())
                .expect("a tweak that reaches the curve order or cancels the key is negligible");
        let (_, key_message) =
            crate::pq::seal_key_message(internal_key.public_key(), &mlkem_key.encapsulation_key())
                .expect("keys that tweaked the receiver key seal its key message");
        let pq = ReceiverPq { mlkem_key };
        PqReceiverBuilder {
            session_context: SessionContext { pq: Some(pq), receiver_key, ..self.0 },
            key_message,
        }
    }

    pub fn build(self) -> NextStateTransition<SessionEvent, Receiver<Initialized>> {
        initialize(self.0)
    }
}

fn initialize(
    session_context: SessionContext,
) -> NextStateTransition<SessionEvent, Receiver<Initialized>> {
    NextStateTransition::success(
        SessionEvent::Created(session_context.clone()),
        Receiver { state: Initialized {}, session_context },
    )
}

/// A receiver session that offers BIP 77's post-quantum layer, before its key message is stored
/// at the directory.
///
/// Returned by [`ReceiverBuilder::with_post_quantum`]. Build the request with
/// [`PqReceiverBuilder::create_key_request`] and pass the response to
/// [`PqReceiverBuilder::process_key_response`], which gives back the session's initial state
/// transition once the directory stores the key message. Nothing is persisted until then, so an
/// interrupted exchange starts over with a new [`ReceiverBuilder`].
#[derive(Debug, Clone)]
pub struct PqReceiverBuilder {
    session_context: SessionContext,
    key_message: Vec<u8>,
}

/// The outcome of [`PqReceiverBuilder::process_key_response`].
#[allow(clippy::large_enum_variant)]
pub enum PqKeyPostStep {
    /// The directory stored the key message. Saving the transition starts a session whose
    /// Payjoin URI offers the post-quantum layer.
    Stored(NextStateTransition<SessionEvent, Receiver<Initialized>>),
    /// The exchange failed in a way another request may cure, such as a server error status or a
    /// response that failed OHTTP decapsulation, which the relay may have caused.
    Retry(PqReceiverBuilder, ProtocolError),
}

impl std::fmt::Debug for PqKeyPostStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stored(_) => f.write_str("Stored"),
            Self::Retry(builder, error) =>
                f.debug_tuple("Retry").field(builder).field(error).finish(),
        }
    }
}

impl PqReceiverBuilder {
    /// Construct an OHTTP encapsulated POST request that stores the key message at the directory.
    ///
    /// The key message is the same every time, so posting it again is harmless.
    pub fn create_key_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        let session_context = &self.session_context;
        if session_context.expiration.elapsed() {
            return Err(InternalCreateRequestError::Expired(session_context.expiration).into());
        }
        let target = mailbox_endpoint(
            &session_context.directory,
            &crate::pq::key_mailbox_id(session_context.receiver_key.public_key()),
        );
        let (body, ctx) = ohttp_encapsulate(
            &session_context.ohttp_keys,
            "POST",
            target.as_str(),
            Some(&self.key_message),
        )?;
        let req = Request::new_v2(&session_context.full_relay_url(ohttp_relay)?, &body);
        Ok((req, ctx))
    }

    /// Process the directory's response to the key message request.
    ///
    /// An `Err` is fatal: the directory refused the request with a client error status or
    /// answered with a malformed response, so asking again would get the same answer. An error that another request may cure is returned in [`PqKeyPostStep::Retry`].
    ///
    /// A `409 Conflict` means the key mailbox holds a different key message, so a sender
    /// would not find this session's key there. It is fatal, and the URI must not be shared.
    pub fn process_key_response(
        self,
        res: &[u8],
        ohttp_context: OhttpResponse,
    ) -> Result<PqKeyPostStep, ProtocolError> {
        match process_post_res(res, ohttp_context) {
            Ok(Posted::Stored) => Ok(PqKeyPostStep::Stored(initialize(self.session_context))),
            Ok(Posted::Conflict) => Err(ProtocolError::V2(
                InternalSessionError::DirectoryResponse(
                    DirectoryResponseError::UnexpectedStatusCode(http::StatusCode::CONFLICT),
                )
                .into(),
            )),
            Err(e) => {
                let is_fatal = e.is_fatal();
                let e = ProtocolError::V2(InternalSessionError::DirectoryResponse(e).into());
                if is_fatal {
                    Err(e)
                } else {
                    Ok(PqKeyPostStep::Retry(self, e))
                }
            }
        }
    }
}

/// Empty initial state awaiting the sender's Original PSBT.
///
/// See [`Receiver<Initialized>`] for further documentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Initialized {}

/// The initial typestate of a Payjoin v2 receiver session.
///
/// After sharing the Payjoin URI from [`Receiver<Initialized>::pj_uri`] with the
/// sender out of band, poll the Payjoin Directory in the PJ URI for the sender's
/// Original PSBT: build a request with [`Receiver<Initialized>::create_poll_request`],
/// then pass each response to [`Receiver<Initialized>::process_response`] until it
/// advances to [`Receiver<UncheckedOriginalPayload>`].
impl Receiver<Initialized> {
    /// Construct an OHTTP encapsulated GET request to be used to poll the Payjoin
    /// Directory for the sender's Original PSBT.
    pub fn create_poll_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        if self.session_context.expiration.elapsed() {
            return Err(InternalCreateRequestError::Expired(self.session_context.expiration).into());
        }
        let (body, ohttp_ctx) = self.fallback_req_body()?;
        let req = Request::new_v2(&self.session_context.full_relay_url(ohttp_relay)?, &body);
        Ok((req, ohttp_ctx))
    }

    /// Process the Payjoin directory polling response.
    ///
    /// Returns a [`MaybeFatalTransitionWithNoResults`] that, once successfully
    /// persisted, yields either a [`Receiver<UncheckedOriginalPayload>`] if the
    /// sender's Original PSBT is available, or a [`Receiver<Initialized>`] to remain
    /// in stasis if no proposal has arrived yet.
    pub fn process_response(
        self,
        body: &[u8],
        context: OhttpResponse,
    ) -> MaybeFatalTransitionWithNoResults<
        SessionEvent,
        Receiver<UncheckedOriginalPayload>,
        Receiver<Initialized>,
        ProtocolError,
    > {
        let current_state = self.clone();
        let proposal = match self.inner_process_res(body, context) {
            Ok(proposal) => proposal,
            Err(e) => match e {
                ProtocolError::V2(SessionError(InternalSessionError::DirectoryResponse(
                    ref directory_error,
                ))) =>
                    if directory_error.is_fatal() {
                        return MaybeFatalTransitionWithNoResults::fatal(
                            SessionEvent::Closed(SessionOutcome::Aborted),
                            e,
                        );
                    } else {
                        return MaybeFatalTransitionWithNoResults::transient(e, current_state);
                    },
                _ =>
                    return MaybeFatalTransitionWithNoResults::fatal(
                        SessionEvent::Closed(SessionOutcome::Aborted),
                        e,
                    ),
            },
        };

        if let Some((proposal, reply_key)) = proposal {
            MaybeFatalTransitionWithNoResults::success(
                SessionEvent::RetrievedOriginalPayload {
                    original: proposal.clone(),
                    reply_key: reply_key.clone(),
                },
                Receiver {
                    session_context: SessionContext {
                        reply_key,
                        pq_reply_key: proposal.pq_reply_key.clone(),
                        ..current_state.session_context
                    },
                    state: UncheckedOriginalPayload { original: proposal },
                },
            )
        } else {
            MaybeFatalTransitionWithNoResults::no_results(current_state)
        }
    }

    fn inner_process_res(
        self,
        body: &[u8],
        context: OhttpResponse,
    ) -> Result<Option<(OriginalPayload, Option<HpkePublicKey>)>, ProtocolError> {
        let body = match process_get_res(body, context)
            .map_err(|e| ProtocolError::V2(InternalSessionError::DirectoryResponse(e).into()))?
        {
            Some(body) => body,
            None => return Ok(None),
        };
        match std::str::from_utf8(&body) {
            // A receiver that offers the post-quantum layer should not also accept BIP 78
            // requests. A plaintext body is readable by the directory and anyone who recorded it,
            // which would defeat the encryption the URI promises.
            Ok(_) if self.session_context.pq.is_some() =>
                Err(ProtocolError::V2(InternalSessionError::Bip78Refused.into())),
            // V1 response bodies are utf8 plaintext
            Ok(response) =>
                Ok(Some(self.extract_proposal_from_v1(response).map(|original| (original, None))?)),
            // V2 response bodies are encrypted binary
            Err(_) => Ok(Some(
                self.extract_proposal_from_v2(body)
                    .map(|(original, reply_key)| (original, Some(reply_key)))?,
            )),
        }
    }

    fn fallback_req_body(&self) -> Result<(Vec<u8>, OhttpResponse), OhttpEncapsulationError> {
        let fallback_target = mailbox_endpoint(
            &self.session_context.directory,
            &self.session_context.proposal_mailbox_id(),
        );
        ohttp_encapsulate(&self.session_context.ohttp_keys, "GET", fallback_target.as_str(), None)
    }

    fn extract_proposal_from_v1(self, response: &str) -> Result<OriginalPayload, ProtocolError> {
        self.unchecked_from_payload(response, Version::One)
    }

    fn extract_proposal_from_v2(
        self,
        response: Vec<u8>,
    ) -> Result<(OriginalPayload, HpkePublicKey), ProtocolError> {
        let receiver_sk = self.session_context.receiver_key.secret_key();
        let (payload_bytes, reply_key, pq_reply_key) = match &self.session_context.pq {
            Some(pq) => crate::pq::decrypt_message_a(&response, receiver_sk, &pq.mlkem_key),
            None => decrypt_message_a(&response, receiver_sk).map(|(body, key)| (body, key, None)),
        }
        .map_err(|e| ProtocolError::V2(InternalSessionError::Hpke(e).into()))?;
        let original = if pq_reply_key.is_some() {
            self.unchecked_from_parsed(parse_pq_payload(&payload_bytes), Version::Two)
        } else {
            let payload = std::str::from_utf8(&payload_bytes).map_err(|e| {
                ProtocolError::OriginalPayload(InternalPayloadError::Utf8(e).into())
            })?;
            self.unchecked_from_payload(payload, Version::Two)
        };
        original.map(|original| (OriginalPayload { pq_reply_key, ..original }, reply_key))
    }

    fn unchecked_from_payload(
        self,
        payload: &str,
        version: Version,
    ) -> Result<OriginalPayload, ProtocolError> {
        let (base64, padded_query) = payload.split_once('\n').unwrap_or_default();
        let query = padded_query.trim_matches('\0');
        tracing::trace!("Received query: {query}, base64: {base64}"); // my guess is no \n so default is wrong
        self.unchecked_from_parsed(parse_payload(base64, query, SUPPORTED_VERSIONS), version)
    }

    /// Finish parsing an Original PSBT that arrived as `version`.
    ///
    /// The way the message arrived decides its version, not its `v` parameter: a message that
    /// passed HPKE decryption is v2 and a plaintext body is BIP 78, whatever `v` says. A `v` this
    /// receiver doesn't know is still refused with `version-unsupported`, since `parsed` failed.
    fn unchecked_from_parsed(
        self,
        parsed: Result<(Psbt, Params), PayloadError>,
        version: Version,
    ) -> Result<OriginalPayload, ProtocolError> {
        let (psbt, mut params) = parsed.map_err(ProtocolError::OriginalPayload)?;
        params.v = version;

        // Output substitution must be disabled for V1 sessions in V2 contexts.
        //
        // V2 contexts depend on a payjoin directory to store and forward payjoin
        // proposals. Plaintext V1 proposals are vulnerable to output replacement
        // attacks by a malicious directory if output substitution is not disabled.
        // V2 proposals are authenticated and encrypted to prevent such attacks.
        //
        // see: https://github.com/bitcoin/bips/blob/master/bip-0078.mediawiki#unsecured-payjoin-server
        if params.v == Version::One {
            params.output_substitution = OutputSubstitution::Disabled;
        }

        let inner = OriginalPayload::new(psbt, params);
        Ok(inner)
    }

    /// Build a V2 Payjoin URI from the receiver's context
    pub fn pj_uri(&self) -> crate::PjUri {
        pj_uri(&self.session_context, OutputSubstitution::Disabled)
    }

    pub(crate) fn apply_retrieved_original_payload(
        self,
        event: OriginalPayload,
        reply_key: Option<HpkePublicKey>,
    ) -> ReceiveSession {
        let new_state = Receiver {
            session_context: SessionContext {
                reply_key,
                pq_reply_key: event.pq_reply_key.clone(),
                ..self.session_context
            },
            state: UncheckedOriginalPayload { original: event },
        };

        ReceiveSession::UncheckedOriginalPayload(new_state)
    }
}

/// The sender's Original PSBT, received but not yet validated.
///
/// See [`Receiver<UncheckedOriginalPayload>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct UncheckedOriginalPayload {
    pub(crate) original: OriginalPayload,
}

impl Receiver<UncheckedOriginalPayload> {
    /// Cancel the Payjoin session immediately.
    ///
    /// Returns a [`TerminalTransition`] that, once successfully persisted, closes the
    /// receiver session.
    pub fn cancel(self) -> TerminalTransition<SessionEvent, ()> {
        TerminalTransition::new(SessionEvent::Closed(SessionOutcome::Aborted), ())
    }
}

/// This is the first typestate after retrieving the sender's proposal. Here the
/// receiver verifies the Original PSBT is broadcastable so it can serve as a
/// fallback if the payjoin fails.
///
/// Non-interactive receivers (e.g. a donation page that generates a fresh QR code
/// per visit) should call
/// [`Receiver<UncheckedOriginalPayload>::check_broadcast_suitability`] to confirm
/// the proposal is broadcastable (and optionally above a minimum fee rate),
/// guarding against probing attacks that trick the receiver into revealing its
/// UTXOs. Interactive receivers can skip that check and call
/// [`Receiver<UncheckedOriginalPayload>::assume_interactive_receiver`] instead.
/// Either path advances to [`Receiver<MaybeInputsOwned>`].
///
/// To perform the broadcast check without a synchronous callback, use
/// [`Receiver<UncheckedOriginalPayload>::extract_tx_to_check_broadcast_suitability`]
/// and [`Receiver<UncheckedOriginalPayload>::apply_broadcast_suitability`].
///
/// # Privacy
///
/// Run the broadcast check against a resource you trust with your privacy, for
/// example your own node with Bitcoin Core's `testmempoolaccept`. Do not send
/// the transaction to an untrusted backend such as a public block explorer API.
/// Because the payjoin spends the same sender inputs, the backend can tell
/// which inputs are the receiver's and how much was paid, which breaks
/// payjoin's privacy model.
impl Receiver<UncheckedOriginalPayload> {
    /// Check that the sender's Original PSBT is suitable for broadcast, ensuring
    /// it can be used as a fallback if the payjoin does not complete.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<MaybeInputsOwned>`] to continue validation.
    pub fn check_broadcast_suitability(
        self,
        min_fee_rate: Option<FeeRate>,
        can_broadcast: impl Fn(&bitcoin::Transaction) -> Result<bool, ImplementationError>,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<MaybeInputsOwned>,
        Error,
        Receiver<HasReplyableError>,
        Self,
    > {
        let tx = self.extract_tx_to_check_broadcast_suitability();
        match can_broadcast(&tx) {
            Ok(is_broadcast_suitable) =>
                self.apply_broadcast_suitability(min_fee_rate, is_broadcast_suitable),
            Err(e) => MaybeFatalTransition::transient(Error::Implementation(e), self),
        }
    }

    /// Extract the Original PSBT transaction so the caller can check that it is
    /// suitable for broadcast, ensuring it can be used as a fallback if the payjoin
    /// does not complete.
    ///
    /// Submit the result of the check to
    /// [`Receiver<UncheckedOriginalPayload>::apply_broadcast_suitability`].
    ///
    /// Returns the extracted [`bitcoin::Transaction`].
    pub fn extract_tx_to_check_broadcast_suitability(&self) -> bitcoin::Transaction {
        self.original.psbt.clone().extract_tx_unchecked_fee_rate()
    }

    /// Apply the result of the broadcast suitability check to advance the state machine.
    ///
    /// Use [`Receiver<UncheckedOriginalPayload>::extract_tx_to_check_broadcast_suitability`]
    /// to obtain the transaction that needs to be checked. Optionally enforce a minimum fee
    /// rate on the Original PSBT to further raise the cost of probing attacks.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<MaybeInputsOwned>`] to continue validation.
    pub fn apply_broadcast_suitability(
        self,
        min_fee_rate: Option<FeeRate>,
        is_broadcast_suitable: bool,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<MaybeInputsOwned>,
        Error,
        Receiver<HasReplyableError>,
        Self,
    > {
        match self.state.original.apply_broadcast_suitability(min_fee_rate, is_broadcast_suitable) {
            Ok(()) => MaybeFatalTransition::success(
                SessionEvent::CheckedBroadcastSuitability(),
                Receiver {
                    state: MaybeInputsOwned { original: self.original.clone() },
                    session_context: self.session_context,
                },
            ),
            Err(Error::Implementation(e)) =>
                MaybeFatalTransition::transient(Error::Implementation(e), self),
            Err(e) => MaybeFatalTransition::replyable_error(
                SessionEvent::GotReplyableError((&e).into()),
                Receiver {
                    state: HasReplyableError { error_reply: (&e).into(), fallback_tx: None },
                    session_context: self.session_context,
                },
                e,
            ),
        }
    }

    /// Skip the current typestate's validations.
    ///
    /// Use this for interactive receivers, which manually create Payjoin URIs and so
    /// are not exposed to the probing attacks the checks guard against.
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields a
    /// [`Receiver<MaybeInputsOwned>`].
    pub fn assume_interactive_receiver(
        self,
    ) -> NextStateTransition<SessionEvent, Receiver<MaybeInputsOwned>> {
        NextStateTransition::success(
            SessionEvent::CheckedBroadcastSuitability(),
            Receiver {
                state: MaybeInputsOwned { original: self.original.clone() },
                session_context: self.session_context,
            },
        )
    }

    pub(crate) fn apply_checked_broadcast_suitability(self) -> ReceiveSession {
        let new_state = Receiver {
            state: MaybeInputsOwned { original: self.original.clone() },
            session_context: self.session_context,
        };
        ReceiveSession::MaybeInputsOwned(new_state)
    }
}

/// The Original PSBT with inputs not yet checked for receiver ownership.
///
/// See [`Receiver<MaybeInputsOwned>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct MaybeInputsOwned {
    original: OriginalPayload,
}

/// Typestate to check that the Original PSBT has no inputs owned by the receiver.
///
/// At this point, the Original PSBT has been verified as broadcastable. If the payjoin
/// fails from here on, call [`Receiver<MaybeInputsOwned>::cancel`] to obtain the
/// fallback transaction to broadcast.
///
/// Call [`Receiver<MaybeInputsOwned>::check_inputs_not_owned`] to advance to
/// [`Receiver<MaybeInputsSeen>`] to continue validation.
///
/// To perform this check without a synchronous callback, use
/// [`Receiver<MaybeInputsOwned>::inputs_owned_checklist`] and
/// [`Receiver<MaybeInputsOwned>::apply_inputs_owned_checklist`].
impl Receiver<MaybeInputsOwned> {
    /// Extract the transaction from the Original PSBT.
    ///
    /// Broadcasting it from here bypasses the session: the event log never learns that
    /// the fallback was sent. When the payjoin fails, call
    /// [`Receiver<MaybeInputsOwned>::cancel`] instead and broadcast
    /// [`Receiver<PendingFallback>::fallback_tx`].
    ///
    /// Returns the extracted [`bitcoin::Transaction`].
    #[deprecated(
        since = "1.3.0",
        note = "cancel the session when the payjoin fails and broadcast `Receiver<PendingFallback>::fallback_tx` instead"
    )]
    pub fn extract_tx_to_schedule_broadcast(&self) -> bitcoin::Transaction {
        self.state.fallback_tx()
    }

    /// Check that none of the Original PSBT's inputs belong to the receiver,
    /// preventing an attacker from spending the receiver's own inputs.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<MaybeInputsSeen>`] to continue validation.
    pub fn check_inputs_not_owned(
        self,
        is_owned: &mut impl FnMut(&OutPoint) -> Result<bool, ImplementationError>,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<MaybeInputsSeen>,
        Error,
        Receiver<HasReplyableError>,
        Self,
    > {
        match mark_checklist(self.inputs_owned_checklist(), is_owned) {
            Ok(marked_checklist) => self.apply_inputs_owned_checklist(marked_checklist),
            Err(e) => MaybeFatalTransition::transient(Error::Implementation(e), self),
        }
    }

    /// Get the [`ChecklistItem`]s holding the input outpoints that need to be checked for
    /// ownership by the receiver, preventing an attacker from spending the receiver's
    /// own inputs.
    ///
    /// Each [`ChecklistItem`] must be marked with its result to obtain a
    /// [`MarkedChecklistItem`], which can then be collected and submitted to
    /// [`Receiver<MaybeInputsOwned>::apply_inputs_owned_checklist`].
    pub fn inputs_owned_checklist(
        &self,
    ) -> impl Iterator<Item = ChecklistItem<InputOwnership>> + use<> {
        self.state.original.inputs_owned_checklist()
    }

    /// Apply the input ownership checklist results to advance the state machine.
    ///
    /// Use [`Receiver<MaybeInputsOwned>::inputs_owned_checklist`] to obtain the items
    /// that need to be checked.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<MaybeInputsSeen>`] to continue validation.
    pub fn apply_inputs_owned_checklist(
        self,
        marked_checklist: impl IntoIterator<Item = MarkedChecklistItem<InputOwnership>>,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<MaybeInputsSeen>,
        Error,
        Receiver<HasReplyableError>,
        Self,
    > {
        match self.state.original.apply_inputs_owned_checklist(marked_checklist) {
            Ok(()) => MaybeFatalTransition::success(
                SessionEvent::CheckedInputsNotOwned(),
                Receiver {
                    state: MaybeInputsSeen { original: self.original.clone() },
                    session_context: self.session_context,
                },
            ),
            Err(e) => match e {
                Error::Implementation(_) => MaybeFatalTransition::transient(e, self),
                _ => MaybeFatalTransition::replyable_error(
                    SessionEvent::GotReplyableError((&e).into()),
                    Receiver {
                        state: HasReplyableError {
                            error_reply: (&e).into(),
                            fallback_tx: Some(self.state.fallback_tx()),
                        },
                        session_context: self.session_context,
                    },
                    e,
                ),
            },
        }
    }

    pub(crate) fn apply_checked_inputs_not_owned(self) -> ReceiveSession {
        let new_state = Receiver {
            state: MaybeInputsSeen { original: self.original.clone() },
            session_context: self.session_context,
        };
        ReceiveSession::MaybeInputsSeen(new_state)
    }
}

/// The Original PSBT with inputs not yet checked against previously seen inputs.
///
/// See [`Receiver<MaybeInputsSeen>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct MaybeInputsSeen {
    original: OriginalPayload,
}

/// Typestate to check that the Original PSBT has no inputs the receiver has seen before.
///
/// This check prevents the following attacks:
/// 1. Probing attacks, where the sender uses the exact same proposal (or with
///    minimal change) to have the receiver reveal their UTXO set by contributing
///    to all proposals with different inputs and sending them back to the receiver.
/// 2. Re-entrant payjoin, where the sender uses the payjoin PSBT of a previous
///    payjoin as the Original PSBT of the current, new payjoin.
///
/// Call [`Receiver<MaybeInputsSeen>::check_no_inputs_seen_before`] to advance to
/// [`Receiver<OutputsUnknown>`] to continue validation.
///
/// To perform this check without a synchronous callback, use
/// [`Receiver<MaybeInputsSeen>::inputs_seen_checklist`] and
/// [`Receiver<MaybeInputsSeen>::apply_inputs_seen_checklist`].
impl Receiver<MaybeInputsSeen> {
    /// Check that none of the inputs have been seen before, preventing input
    /// probing and replay attacks (where inputs have been used in a previous
    /// payjoin attempt).
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<OutputsUnknown>`] to continue validation.
    pub fn check_no_inputs_seen_before(
        self,
        is_known: &mut impl FnMut(&OutPoint) -> Result<bool, ImplementationError>,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<OutputsUnknown>,
        Error,
        Receiver<HasReplyableError>,
        Self,
    > {
        match mark_checklist(self.inputs_seen_checklist(), is_known) {
            Ok(marked_checklist) => self.apply_inputs_seen_checklist(marked_checklist),
            Err(e) => MaybeFatalTransition::transient(Error::Implementation(e), self),
        }
    }

    /// Get the [`ChecklistItem`]s holding the input outpoints that need to be checked
    /// for whether the receiver has seen them before, preventing input probing and
    /// replay attacks.
    ///
    /// Each [`ChecklistItem`] must be marked with its result to obtain a
    /// [`MarkedChecklistItem`], which can then be collected and submitted to
    /// [`Receiver<MaybeInputsSeen>::apply_inputs_seen_checklist`].
    pub fn inputs_seen_checklist(
        &self,
    ) -> impl Iterator<Item = ChecklistItem<InputSeenBefore>> + use<> {
        self.state.original.inputs_seen_checklist()
    }

    /// Apply the inputs-seen checklist results to advance the state machine.
    ///
    /// Use [`Receiver<MaybeInputsSeen>::inputs_seen_checklist`] to obtain the items
    /// that need to be checked.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<OutputsUnknown>`] to continue validation.
    pub fn apply_inputs_seen_checklist(
        self,
        marked_checklist: impl IntoIterator<Item = MarkedChecklistItem<InputSeenBefore>>,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<OutputsUnknown>,
        Error,
        Receiver<HasReplyableError>,
        Self,
    > {
        match self.state.original.apply_inputs_seen_checklist(marked_checklist) {
            Ok(()) => MaybeFatalTransition::success(
                SessionEvent::CheckedNoInputsSeenBefore(),
                Receiver {
                    state: OutputsUnknown { original: self.original.clone() },
                    session_context: self.session_context,
                },
            ),
            Err(e) => match e {
                Error::Implementation(_) => MaybeFatalTransition::transient(e, self),
                _ => MaybeFatalTransition::replyable_error(
                    SessionEvent::GotReplyableError((&e).into()),
                    Receiver {
                        state: HasReplyableError {
                            error_reply: (&e).into(),
                            fallback_tx: Some(self.state.fallback_tx()),
                        },
                        session_context: self.session_context,
                    },
                    e,
                ),
            },
        }
    }

    pub(crate) fn apply_checked_no_inputs_seen_before(self) -> ReceiveSession {
        let new_state = Receiver {
            state: OutputsUnknown { original: self.original.clone() },
            session_context: self.session_context,
        };
        ReceiveSession::OutputsUnknown(new_state)
    }
}

/// The Original PSBT with receiver outputs not yet identified.
///
/// See [`Receiver<OutputsUnknown>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct OutputsUnknown {
    original: OriginalPayload,
}

/// Typestate to check that the outputs of the Original PSBT actually pay the receiver.
///
/// The receiver should only accept Original PSBTs from the sender that actually send
/// them money. Call [`Receiver<OutputsUnknown>::identify_receiver_outputs`] to advance
/// to [`Receiver<WantsOutputs>`] to continue the proposal.
///
/// To perform this check without a synchronous callback, use
/// [`Receiver<OutputsUnknown>::outputs_owned_checklist`] and
/// [`Receiver<OutputsUnknown>::apply_outputs_owned_checklist`].
impl Receiver<OutputsUnknown> {
    /// Identify which outputs in the original transaction belong to the receiver
    /// and ensure at least one output pays the receiver.
    ///
    /// If the sender designated a receiver output for fee subtraction, that designation
    /// is cleared so the receiver does not accidentally subtract fees from their own output.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<WantsOutputs>`] to continue the proposal.
    pub fn identify_receiver_outputs(
        self,
        is_receiver_output: &mut impl FnMut(&Script) -> Result<bool, ImplementationError>,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<WantsOutputs>,
        Error,
        Receiver<HasReplyableError>,
        Self,
    > {
        match mark_checklist(self.outputs_owned_checklist(), &mut |script: &ScriptBuf| {
            is_receiver_output(script.as_script())
        }) {
            Ok(marked_checklist) => self.apply_outputs_owned_checklist(marked_checklist),
            Err(e) => MaybeFatalTransition::transient(Error::Implementation(e), self),
        }
    }

    /// Get the [`ChecklistItem`]s holding the output scripts that need to be checked
    /// for ownership by the receiver, ensuring at least one output pays the receiver.
    ///
    /// Each [`ChecklistItem`] must be marked with its result to obtain a
    /// [`MarkedChecklistItem`], which can then be collected and submitted to
    /// [`Receiver<OutputsUnknown>::apply_outputs_owned_checklist`].
    pub fn outputs_owned_checklist(
        &self,
    ) -> impl Iterator<Item = ChecklistItem<OutputOwnership>> + use<> {
        self.state.original.outputs_owned_checklist()
    }

    /// Apply the output ownership checklist results to advance the state machine.
    ///
    /// Use [`Receiver<OutputsUnknown>::outputs_owned_checklist`] to obtain the items
    /// that need to be checked.
    ///
    /// If the sender designated a receiver output for fee subtraction, that designation
    /// is cleared so the receiver does not accidentally subtract fees from their own output.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<WantsOutputs>`] to continue the proposal.
    pub fn apply_outputs_owned_checklist(
        self,
        marked_checklist: impl IntoIterator<Item = MarkedChecklistItem<OutputOwnership>>,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<WantsOutputs>,
        Error,
        Receiver<HasReplyableError>,
        Self,
    > {
        let fallback_tx = Some(self.state.fallback_tx());
        match self.state.original.clone().apply_outputs_owned_checklist(marked_checklist) {
            Ok(inner) => MaybeFatalTransition::success(
                SessionEvent::IdentifiedReceiverOutputs(inner.owned_vouts.clone()),
                Receiver { state: WantsOutputs { inner }, session_context: self.session_context },
            ),
            Err(e) => match e {
                Error::Implementation(_) => MaybeFatalTransition::transient(e, self),
                _ => MaybeFatalTransition::replyable_error(
                    SessionEvent::GotReplyableError((&e).into()),
                    Receiver {
                        state: HasReplyableError { error_reply: (&e).into(), fallback_tx },
                        session_context: self.session_context,
                    },
                    e,
                ),
            },
        }
    }

    pub(crate) fn apply_identified_receiver_outputs(
        self,
        owned_vouts: Vec<usize>,
    ) -> Result<ReceiveSession, ReplayError<ReceiveSession, SessionEvent>> {
        let output_count = self.state.original.psbt.unsigned_tx.output.len();
        if owned_vouts.is_empty() || owned_vouts.iter().any(|&vout| vout >= output_count) {
            return Err(invalid_event_payload(
                SessionEvent::IdentifiedReceiverOutputs(owned_vouts),
                format!(
                    "owned vouts must be non-empty and within the original PSBT's {output_count} outputs"
                ),
            ));
        }
        let inner = common::WantsOutputs::new(self.state.original, owned_vouts);
        let new_state =
            Receiver { state: WantsOutputs { inner }, session_context: self.session_context };
        Ok(ReceiveSession::WantsOutputs(new_state))
    }
}

/// The checked Original PSBT awaiting receiver output substitution and commitment.
///
/// See [`Receiver<WantsOutputs>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct WantsOutputs {
    inner: common::WantsOutputs,
}

/// Typestate for a checked proposal that the receiver may add or substitute outputs to.
///
/// Beyond contributing new inputs, Payjoin lets the receiver substitute the Original
/// PSBT's outputs to preserve privacy or perform batch transfers; the receiver is not
/// limited to the address shared in the Payjoin URI. Call
/// [`Receiver<WantsOutputs>::commit_outputs`] to advance to [`Receiver<WantsInputs>`].
impl Receiver<WantsOutputs> {
    /// Returns whether output substitution is enabled for this session.
    pub fn output_substitution(&self) -> OutputSubstitution { self.inner.output_substitution() }

    /// Substitute the receiver output script with the provided script.
    ///
    /// If `output_script` is not owned by the receiver's wallet, watch it to find the Payjoin
    /// proposal when it settles.
    ///
    /// Returns an updated [`Receiver<WantsOutputs>`] with the substituted output.
    pub fn substitute_receiver_script(
        self,
        output_script: &Script,
    ) -> Result<Self, OutputSubstitutionError> {
        let inner = self.state.inner.substitute_receiver_script(output_script)?;
        Ok(Receiver { state: WantsOutputs { inner }, session_context: self.session_context })
    }

    /// Replace all receiver outputs with the provided `replacement_outputs`, and set up
    /// the `drain_script` as the receiver-owned output whose value may be adjusted based
    /// on modifications in subsequent states.
    ///
    /// For example, when the receiver contributes an input, the drain output's value is
    /// increased by the same amount; when an output's value must be reduced to cover fees,
    /// it is taken from the drain output.
    ///
    /// Returns an updated [`Receiver<WantsOutputs>`] with the replaced outputs.
    pub fn replace_receiver_outputs(
        self,
        replacement_outputs: impl IntoIterator<Item = TxOut>,
        drain_script: &Script,
    ) -> Result<Self, OutputSubstitutionError> {
        let inner = self.state.inner.replace_receiver_outputs(replacement_outputs, drain_script)?;
        Ok(Receiver { state: WantsOutputs { inner }, session_context: self.session_context })
    }

    /// Commit the output modifications and proceed to input contribution.
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields a
    /// [`Receiver<WantsInputs>`].
    pub fn commit_outputs(self) -> NextStateTransition<SessionEvent, Receiver<WantsInputs>> {
        let inner = self.state.inner.commit_outputs();
        // change_vout, chosen by the output shuffle, can't be recomputed on replay.
        NextStateTransition::success(
            SessionEvent::CommittedOutputs {
                outputs: inner.proposal.payjoin_psbt.unsigned_tx.output.clone(),
                change_vout: inner.proposal.change_vout,
            },
            Receiver { state: WantsInputs { inner }, session_context: self.session_context },
        )
    }

    pub(crate) fn apply_committed_outputs(
        self,
        outputs: Vec<TxOut>,
        change_vout: usize,
    ) -> Result<ReceiveSession, ReplayError<ReceiveSession, SessionEvent>> {
        let output_count = outputs.len();
        if change_vout >= output_count {
            return Err(invalid_event_payload(
                SessionEvent::CommittedOutputs { outputs, change_vout },
                format!(
                    "change vout {change_vout} is out of bounds; {output_count} outputs committed"
                ),
            ));
        }
        let mut payjoin_psbt = self.state.inner.original.original_psbt.clone();
        payjoin_psbt.outputs = vec![Default::default(); outputs.len()];
        payjoin_psbt.unsigned_tx.output = outputs;
        let proposal =
            common::WorkingProposal { payjoin_psbt, change_vout, receiver_inputs: vec![] };
        let inner = common::WantsInputs { original: self.state.inner.original, proposal };
        let new_state =
            Receiver { state: WantsInputs { inner }, session_context: self.session_context };
        Ok(ReceiveSession::WantsInputs(new_state))
    }
}

/// The checked proposal awaiting receiver input contributions and commitment.
///
/// See [`Receiver<WantsInputs>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct WantsInputs {
    inner: common::WantsInputs,
}

/// Typestate for a checked proposal that the receiver may contribute inputs to.
///
/// Optionally pick a privacy-preserving input with
/// [`Receiver<WantsInputs>::try_preserving_privacy`], add inputs with
/// [`Receiver<WantsInputs>::contribute_inputs`], then call
/// [`Receiver<WantsInputs>::commit_inputs`] to advance to [`Receiver<WantsFeeRange>`].
impl Receiver<WantsInputs> {
    /// Selects and returns an input from `candidate_inputs` which will preserve the receiver's privacy by
    /// avoiding the Unnecessary Input Heuristic 2 (UIH2) outlined in [Unnecessary Input
    /// Heuristics and PayJoin Transactions by Ghesmati et al. (2022)](https://eprint.iacr.org/2022/589).
    ///
    /// Privacy preservation is only supported for 2-output transactions. If the PSBT has more than
    /// 2 outputs or if none of the candidates are suitable for avoiding UIH2, this function
    /// defaults to the first candidate in `candidate_inputs` list.
    pub fn try_preserving_privacy(
        &self,
        candidate_inputs: impl IntoIterator<Item = InputPair>,
    ) -> Result<InputPair, CoinSelectionError> {
        self.inner.try_preserving_privacy(candidate_inputs)
    }

    /// Add the provided inputs to the payjoin proposal at random indices. Any input value
    /// exceeding the total output amount is added to the receiver's change output.
    ///
    /// Returns an updated [`Receiver<WantsInputs>`] with the contributed inputs.
    pub fn contribute_inputs(
        self,
        inputs: impl IntoIterator<Item = InputPair>,
    ) -> Result<Self, InputContributionError> {
        let inner = self.state.inner.contribute_inputs(inputs)?;
        Ok(Receiver { state: WantsInputs { inner }, session_context: self.session_context })
    }

    /// Commit the input contributions and proceed to fee negotiation.
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields a
    /// [`Receiver<WantsFeeRange>`].
    pub fn commit_inputs(self) -> NextStateTransition<SessionEvent, Receiver<WantsFeeRange>> {
        let inner = self.state.inner.commit_inputs();
        // The RNG insert order and change bump aren't reconstructable; store the PSBT.
        NextStateTransition::success(
            SessionEvent::CommittedInputs {
                receiver_inputs: inner.proposal.receiver_inputs.clone(),
                payjoin_psbt: inner.proposal.payjoin_psbt.clone(),
            },
            Receiver { state: WantsFeeRange { inner }, session_context: self.session_context },
        )
    }

    pub(crate) fn apply_committed_inputs(
        self,
        receiver_inputs: Vec<InputPair>,
        payjoin_psbt: Psbt,
    ) -> Result<ReceiveSession, ReplayError<ReceiveSession, SessionEvent>> {
        // change_vout is unchanged by contribute_inputs; recover it from the predecessor.
        let change_vout = self.state.inner.proposal.change_vout;
        let output_count = payjoin_psbt.unsigned_tx.output.len();
        if change_vout >= output_count {
            return Err(invalid_event_payload(
                SessionEvent::CommittedInputs { receiver_inputs, payjoin_psbt },
                format!(
                    "change vout {change_vout} is out of bounds; committed PSBT has {output_count} outputs"
                ),
            ));
        }
        let proposal = common::WorkingProposal { payjoin_psbt, change_vout, receiver_inputs };
        let inner = common::WantsFeeRange { original: self.state.inner.original, proposal };
        let new_state =
            Receiver { state: WantsFeeRange { inner }, session_context: self.session_context };
        Ok(ReceiveSession::WantsFeeRange(new_state))
    }
}

/// The checked proposal awaiting the receiver's fee contribution.
///
/// See [`Receiver<WantsFeeRange>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct WantsFeeRange {
    inner: common::WantsFeeRange,
}

/// Typestate for a checked proposal that applies additional fee contribution for the
/// receiver contributed inputs and outputs.
///
/// Call [`Receiver<WantsFeeRange>::apply_fee_range`] to advance to
/// [`Receiver<ProvisionalProposal>`].
impl Receiver<WantsFeeRange> {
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
    /// If not provided, `min_fee_rate` and `max_effective_fee_rate` default to the
    /// minimum possible relay fee.
    ///
    /// The minimum effective fee limit is the highest of the minimum limit set by the sender in
    /// the original proposal parameters and the limit passed in the `min_fee_rate` parameter.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<ProvisionalProposal>`].
    pub fn apply_fee_range(
        self,
        min_fee_rate: Option<FeeRate>,
        max_effective_fee_rate: Option<FeeRate>,
    ) -> MaybeFatalTransition<SessionEvent, Receiver<ProvisionalProposal>, ProtocolError, (), Self>
    {
        let max_effective_fee_rate =
            max_effective_fee_rate.or(Some(self.session_context.max_fee_rate));
        match self
            .state
            .inner
            .clone()
            .calculate_psbt_context_with_fee_range(min_fee_rate, max_effective_fee_rate)
        {
            Ok(psbt_context) => MaybeFatalTransition::success(
                SessionEvent::AppliedFeeRange(psbt_context.clone()),
                Receiver {
                    state: ProvisionalProposal { psbt_context },
                    session_context: self.session_context,
                },
            ),
            Err(e) =>
                MaybeFatalTransition::transient(ProtocolError::OriginalPayload(e.into()), self),
        }
    }

    pub(crate) fn apply_applied_fee_range(self, psbt_context: PsbtContext) -> ReceiveSession {
        let new_state = Receiver {
            state: ProvisionalProposal { psbt_context },
            session_context: self.session_context,
        };
        ReceiveSession::ProvisionalProposal(new_state)
    }
}

/// The modified proposal ready to be signed and finalized.
///
/// See [`Receiver<ProvisionalProposal>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct ProvisionalProposal {
    psbt_context: PsbtContext,
}

/// Typestate for a checked proposal that the receiver has modified the outputs and
/// inputs of, and is ready to be signed and finalized.
///
/// Call [`Receiver<ProvisionalProposal>::finalize_proposal`] to advance to
/// [`Receiver<PayjoinProposal>`].
///
/// To sign without a synchronous callback, use
/// [`Receiver<ProvisionalProposal>::psbt_to_sign`] and
/// [`Receiver<ProvisionalProposal>::finalize_signed_proposal`].
impl Receiver<ProvisionalProposal> {
    /// Finalize the proposal by signing the PSBT via the `wallet_process_psbt` callback.
    ///
    /// Returns a [`MaybeTransientTransition`] that, once successfully persisted, yields the
    /// final [`Receiver<PayjoinProposal>`].
    pub fn finalize_proposal(
        self,
        wallet_process_psbt: impl Fn(&Psbt) -> Result<Psbt, ImplementationError>,
    ) -> MaybeTransientTransition<SessionEvent, Receiver<PayjoinProposal>, ImplementationError, Self>
    {
        let psbt = self.psbt_to_sign();
        let signed_psbt = wallet_process_psbt(&psbt);
        match signed_psbt {
            Ok(signed_psbt) => self.finalize_signed_proposal(&signed_psbt),
            Err(e) => MaybeTransientTransition::transient(e, self),
        }
    }

    /// Extract the PSBT that needs to be signed by the receiver's wallet.
    ///
    /// In some applications the entity that progresses the typestate is different from the
    /// entity that has access to the private keys, so the PSBT to sign must be accessible to
    /// such implementers. Submit the signed PSBT to
    /// [`Receiver<ProvisionalProposal>::finalize_signed_proposal`].
    ///
    /// Returns the Payjoin proposal [`Psbt`] to be signed.
    pub fn psbt_to_sign(&self) -> Psbt { self.state.psbt_context.psbt_to_sign() }

    /// Finalize the receiver-signed Payjoin proposal into a PSBT the sender will find
    /// acceptable before they sign and broadcast it to the network.
    ///
    /// Use [`Receiver<ProvisionalProposal>::psbt_to_sign`] to obtain the unsigned PSBT for
    /// the receiver to sign and return here.
    ///
    /// Returns a [`MaybeTransientTransition`] that, once successfully persisted, yields the
    /// final [`Receiver<PayjoinProposal>`].
    pub fn finalize_signed_proposal(
        self,
        signed_psbt: &Psbt,
    ) -> MaybeTransientTransition<SessionEvent, Receiver<PayjoinProposal>, ImplementationError, Self>
    {
        let original_psbt = self.state.psbt_context.original_psbt.clone();
        let payjoin_psbt =
            match self.state.psbt_context.finalize_signed_proposal(signed_psbt.clone()) {
                Ok(payjoin_psbt) => payjoin_psbt,
                Err(e) => {
                    return MaybeTransientTransition::transient(e, self);
                }
            };
        let psbt_context = PsbtContext { payjoin_psbt: payjoin_psbt.clone(), original_psbt };
        let payjoin_proposal = PayjoinProposal { psbt_context: psbt_context.clone() };
        MaybeTransientTransition::success(
            SessionEvent::FinalizedProposal(payjoin_psbt),
            Receiver { state: payjoin_proposal, session_context: self.session_context },
        )
    }

    pub(crate) fn apply_payjoin_proposal(self, payjoin_psbt: Psbt) -> ReceiveSession {
        let psbt_context = PsbtContext {
            payjoin_psbt,
            original_psbt: self.state.psbt_context.original_psbt.clone(),
        };
        let new_state = Receiver {
            state: PayjoinProposal { psbt_context },
            session_context: self.session_context,
        };
        ReceiveSession::PayjoinProposal(new_state)
    }
}

/// The signed and finalized Payjoin proposal to send to the sender.
///
/// See [`Receiver<PayjoinProposal>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct PayjoinProposal {
    psbt_context: PsbtContext,
}

/// Typestate for a signed and finalized Payjoin proposal that is to be sent to the
/// sender for them to sign and broadcast.
///
/// Post the proposal to the Payjoin directory with
/// [`Receiver<PayjoinProposal>::create_post_request`], then submit the Payjoin directory
/// response to [`Receiver<PayjoinProposal>::process_response`] to advance to
/// [`Receiver<Monitor>`].
impl Receiver<PayjoinProposal> {
    /// Returns the finalized payjoin proposal PSBT.
    pub fn psbt(&self) -> &Psbt { &self.psbt_context.payjoin_psbt }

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
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        if self.session_context.expiration.elapsed() {
            return Err(InternalCreateRequestError::Expired(self.session_context.expiration).into());
        }

        let target_resource: Url;
        let body: Vec<u8>;
        let method: &str;

        if let Some(reply) = self.session_context.encrypt_reply(self.psbt().serialize())? {
            // Prepare v2 payload
            let sender_mailbox = self.session_context.reply_mailbox_id();
            target_resource = mailbox_endpoint(&self.session_context.directory, &sender_mailbox);
            body = reply;
            method = "POST";
        } else {
            // Prepare v2 wrapped and backwards-compatible v1 payload
            body = self.psbt().to_string().as_bytes().to_vec();
            let receiver_mailbox = self.session_context.proposal_mailbox_id();
            target_resource = mailbox_endpoint(&self.session_context.directory, &receiver_mailbox);
            method = "PUT";
        }
        tracing::trace!("Payjoin PSBT target: {}", target_resource.as_str());
        let (body, ctx) = ohttp_encapsulate(
            &self.session_context.ohttp_keys,
            method,
            target_resource.as_str(),
            Some(&body),
        )?;

        let req = Request::new_v2(&self.session_context.full_relay_url(ohttp_relay)?, &body);
        Ok((req, ctx))
    }

    /// Process the Payjoin directory response to the posted Payjoin proposal.
    ///
    /// Returns a [`MaybeFatalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<Monitor>`] to watch for the payjoin transaction.
    pub fn process_response(
        self,
        res: &[u8],
        ohttp_context: OhttpResponse,
    ) -> MaybeFatalTransition<
        SessionEvent,
        Receiver<Monitor>,
        ProtocolError,
        Receiver<PendingFallback>,
        Self,
    > {
        match process_post_res(res, ohttp_context) {
            // A conflict means the sender's reply mailbox already holds a message, most
            // likely the proposal from an earlier post whose response was lost.
            Ok(Posted::Stored | Posted::Conflict) => MaybeFatalTransition::success(
                SessionEvent::PostedPayjoinProposal(),
                Receiver {
                    state: Monitor { psbt_context: self.state.psbt_context.clone() },
                    session_context: self.session_context.clone(),
                },
            ),
            Err(e) =>
                if e.is_fatal() {
                    MaybeFatalTransition::replyable_error(
                        SessionEvent::ProtocolFailed,
                        Receiver {
                            state: PendingFallback { fallback_tx: self.state.fallback_tx() },
                            session_context: self.session_context.clone(),
                        },
                        ProtocolError::V2(InternalSessionError::DirectoryResponse(e).into()),
                    )
                } else {
                    MaybeFatalTransition::transient(
                        ProtocolError::V2(InternalSessionError::DirectoryResponse(e).into()),
                        self,
                    )
                },
        }
    }

    pub(crate) fn apply_payjoin_posted(self) -> ReceiveSession {
        ReceiveSession::Monitor(Receiver {
            state: Monitor { psbt_context: self.state.psbt_context.clone() },
            session_context: self.session_context,
        })
    }
}

/// Replyable error hit during validation.
///
/// See [`Receiver<HasReplyableError>`] for further documentation.
#[derive(Debug, Clone, PartialEq)]
pub struct HasReplyableError {
    error_reply: JsonReply,
    fallback_tx: Option<bitcoin::Transaction>,
}

/// Typestate for a receiver that hit a replyable error during validation.
///
/// Post the error to the Payjoin directory to communicate it to the sender with
/// [`Receiver<HasReplyableError>::create_error_request`], then submit the Payjoin
/// directory response to [`Receiver<HasReplyableError>::process_error_response`].
/// Alternatively, call [`Receiver<HasReplyableError>::cancel`] to skip posting the error.
impl Receiver<HasReplyableError> {
    /// Cancel the Payjoin session without posting the replyable error to the Payjoin directory.
    ///
    /// Returns a [`MaybeTerminalTransition`] that, once successfully persisted, yields a
    /// [`Receiver<PendingFallback>`] if the session has a validated fallback transaction,
    /// or otherwise closes the session.
    pub fn cancel(self) -> MaybeTerminalTransition<SessionEvent, Receiver<PendingFallback>> {
        let Receiver { state: HasReplyableError { fallback_tx, .. }, session_context } = self;
        match fallback_tx {
            Some(fallback_tx) => MaybeTerminalTransition::advance(
                SessionEvent::Cancelled,
                Receiver { state: PendingFallback { fallback_tx }, session_context },
            ),
            None =>
                MaybeTerminalTransition::terminate(SessionEvent::Closed(SessionOutcome::Aborted)),
        }
    }

    /// Construct an OHTTP encapsulated request to post the replyable error to the
    /// Payjoin directory so it can be retrieved by the sender.
    ///
    /// - v2 sender (has a reply key): POST the error, encrypted as Message B, to the
    ///   sender's reply mailbox.
    /// - v1 sender (no reply key): PUT a generic `unavailable` error as cleartext to the
    ///   receiver's own mailbox, where the directory answers the waiting BIP 78 request,
    ///   as [`Receiver<PayjoinProposal>::create_post_request`] does with the proposal.
    pub fn create_error_request(
        &self,
        ohttp_relay: impl IntoUrl,
    ) -> Result<(Request, OhttpResponse), CreateRequestError> {
        let session_context = &self.session_context;
        if session_context.expiration.elapsed() {
            return Err(InternalCreateRequestError::Expired(self.session_context.expiration).into());
        }
        let error_reply = self.error_reply.to_json().to_string().into_bytes();
        let (mailbox, body, method) = match session_context.encrypt_reply(error_reply)? {
            Some(reply) => (session_context.reply_mailbox_id(), reply, "POST"),
            None => {
                // Post a generic unavailable error message in the case where we don't have a reply key
                let err =
                    JsonReply::new(crate::error_codes::ErrorCode::Unavailable, "Receiver error");
                (
                    session_context.proposal_mailbox_id(),
                    err.to_json().to_string().into_bytes(),
                    "PUT",
                )
            }
        };
        let mailbox = mailbox_endpoint(&session_context.directory, &mailbox);
        let (body, ohttp_ctx) =
            ohttp_encapsulate(&session_context.ohttp_keys, method, mailbox.as_str(), Some(&body))
                .map_err(InternalCreateRequestError::OhttpEncapsulation)?;
        let req = Request::new_v2(&session_context.full_relay_url(ohttp_relay)?, &body);
        Ok((req, ohttp_ctx))
    }

    /// Process the Payjoin directory response to the posted replyable error.
    ///
    /// Returns a [`MaybeTerminalSuccessTransition`] that, once successfully persisted,
    /// completes the error reporting and yields a [`Receiver<PendingFallback>`] if the
    /// session has a validated fallback transaction, or otherwise closes the session.
    pub fn process_error_response(
        self,
        res: &[u8],
        ohttp_context: OhttpResponse,
    ) -> MaybeTerminalSuccessTransition<SessionEvent, Receiver<PendingFallback>, ProtocolError, Self>
    {
        let pending = self.pending_fallback_after_protocol_failure();
        let event = match &pending {
            Some(_) => SessionEvent::ProtocolFailed,
            None => SessionEvent::Closed(SessionOutcome::Aborted),
        };
        let protocol_error =
            |e| ProtocolError::V2(InternalSessionError::DirectoryResponse(e).into());

        // A conflict means the sender's reply mailbox already holds a message, most likely
        // the error from an earlier post whose response was lost.
        match (process_post_res(res, ohttp_context), pending) {
            (Ok(Posted::Stored | Posted::Conflict), Some(pending_fallback)) =>
                MaybeTerminalSuccessTransition::advance(event, pending_fallback),
            (Ok(Posted::Stored | Posted::Conflict), None) =>
                MaybeTerminalSuccessTransition::terminate(event),
            (Err(e), _) if !e.is_fatal() =>
                MaybeTerminalSuccessTransition::transient(protocol_error(e), self),
            (Err(e), Some(pending_fallback)) => MaybeTerminalSuccessTransition::fatal_advance(
                event,
                pending_fallback,
                protocol_error(e),
            ),
            (Err(e), None) =>
                MaybeTerminalSuccessTransition::fatal_terminate(event, protocol_error(e)),
        }
    }

    fn pending_fallback_after_protocol_failure(&self) -> Option<Receiver<PendingFallback>> {
        self.state.fallback_tx.clone().map(|fallback_tx| Receiver {
            state: PendingFallback { fallback_tx },
            session_context: self.session_context.clone(),
        })
    }
}

/// Completed Payjoin proposal that has been posted to the sender.
///
/// See [`Receiver<Monitor>`] for further documentation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Monitor {
    psbt_context: PsbtContext,
}

/// Typestate for a Payjoin proposal that has been posted to the sender.
///
/// Call [`Receiver::classify_tx`] with each transaction the wallet receives, and close the
/// session with the returned [`Resolution`] once it has enough confirmations. If nothing spends
/// the sender's inputs before the session expires, [`cancel`](Receiver::cancel) it and broadcast
/// the fallback.
impl Receiver<Monitor> {
    /// The txid of the broadcast Payjoin proposal, or `None` if the sender's signatures change
    /// it.
    fn stable_payjoin_txid(&self) -> Option<Txid> {
        if !self.sender_script_sigs_are_empty() {
            return None;
        }
        // Includes the script_sigs of the receiver's finalized inputs.
        let payjoin_tx =
            self.state.psbt_context.payjoin_psbt.clone().extract_tx_unchecked_fee_rate();
        Some(payjoin_tx.compute_txid())
    }

    /// Check the network for the Payjoin or fallback transaction via the `find_transaction`
    /// callback.
    ///
    /// Returns a [`MaybeFatalOrSuccessTransition`] that, once successfully persisted, either
    /// concludes the session if a transaction is found, or yields a [`Receiver<Monitor>`] to
    /// remain in stasis if no transaction is found yet.
    #[deprecated(since = "1.3.0", note = "use `classify_tx` and `close`")]
    pub fn check_for_transaction(
        self,
        find_transaction: impl Fn(Txid) -> Result<Option<bitcoin::Transaction>, ImplementationError>,
    ) -> MaybeFatalOrSuccessTransition<SessionEvent, Self, Error> {
        let fallback_tx = self.state.fallback_tx();

        // If the fallback transaction included any non-SegWit inputs, then the transaction ID of
        // the Payjoin proposal is going to change when the sender signs their non-SegWit address
        // one more time. The receiver cannot monitor the transaction, and should conclude the session.
        let payjoin_txid = match self.stable_payjoin_txid() {
            Some(txid) => txid,
            None =>
                return MaybeFatalOrSuccessTransition::success(SessionEvent::Closed(
                    SessionOutcome::PayjoinProposalSent,
                )),
        };
        // If the sender is spending SegWit-only inputs, then the transaction ID of the Payjoin proposal
        // is not going to change when the sender signs it. So we can use the TXID to check the
        // network for the Payjoin proposal.
        match find_transaction(payjoin_txid) {
            Ok(Some(tx)) => {
                let tx_id = tx.compute_txid();
                if tx_id != payjoin_txid {
                    return MaybeFatalOrSuccessTransition::transient(
                        Error::Implementation(ImplementationError::from(
                            format!("Payjoin transaction ID mismatch. Expected: {payjoin_txid}, Got: {tx_id}").as_str(),
                        )),
                        self,
                    );
                }
                // Payjoin transaction with SegWit inputs was detected. Complete the session,
                // recording the txid of the transaction that settled it.
                if let Some(ResolvedBy::Payjoin) = self.classify_tx(&tx).map(|r| r.resolved_by()) {
                    return MaybeFatalOrSuccessTransition::success(SessionEvent::Closed(
                        SessionOutcome::Success(tx_id),
                    ));
                }
            }
            Ok(None) => {}
            Err(e) =>
                return MaybeFatalOrSuccessTransition::transient(Error::Implementation(e), self),
        }

        // If the Payjoin proposal was not found, check the fallback transaction, as it is
        // the second of two transactions whose IDs the receiver is aware of.
        match find_transaction(fallback_tx.compute_txid()) {
            Ok(Some(tx)) =>
                if let Some(ResolvedBy::Fallback) = self.classify_tx(&tx).map(|r| r.resolved_by()) {
                    return MaybeFatalOrSuccessTransition::success(SessionEvent::Closed(
                        SessionOutcome::FallbackBroadcasted,
                    ));
                },
            Ok(None) => {}
            Err(e) =>
                return MaybeFatalOrSuccessTransition::transient(Error::Implementation(e), self),
        }

        MaybeFatalOrSuccessTransition::no_results(self)
    }
}

/// Derive a mailbox endpoint on a directory given a [`ShortId`].
/// It consists of a directory URL and the session ShortID in the path.
fn mailbox_endpoint(directory: &Url, id: &ShortId) -> Url {
    let mut url = directory.clone();
    {
        let mut path_segments =
            url.path_segments_mut().expect("Payjoin Directory URL cannot be a base");
        path_segments.push(&id.to_string());
    }
    url
}

/// Parse and validate the plaintext of a post-quantum Message A, which carries the Original PSBT
/// in binary form.
fn parse_pq_payload(payload: &[u8]) -> Result<(Psbt, Params), PayloadError> {
    use bitcoin::psbt::{Error as PsbtError, PsbtParseError};
    let encoding = |e| InternalPayloadError::ParsePsbt(PsbtParseError::PsbtEncoding(e));
    let (psbt, query) = crate::pq::split_message_a_body(payload)
        .ok_or_else(|| encoding(PsbtError::Io(bitcoin::io::ErrorKind::UnexpectedEof.into())))?;
    let unchecked_psbt = Psbt::deserialize(psbt).map_err(encoding)?;
    let query = std::str::from_utf8(query).map_err(InternalPayloadError::Utf8)?;
    check_payload(unchecked_psbt, query, SUPPORTED_VERSIONS)
}

/// Gets the Payjoin URI from a session context
pub(crate) fn pj_uri(
    session_context: &SessionContext,
    output_substitution: OutputSubstitution,
) -> crate::PjUri {
    use crate::uri::PayjoinExtras;
    let mut pj_param = crate::uri::v2::PjParam::new(
        session_context.directory.clone(),
        session_context.proposal_mailbox_id(),
        session_context.expiration,
        session_context.ohttp_keys.clone(),
        session_context.receiver_key.public_key().clone(),
    );
    if session_context.pq.is_some() {
        pj_param = pj_param.with_pq();
    }
    let pj_param = crate::uri::PjParam::V2(pj_param);
    let extras = PayjoinExtras { pj_param, output_substitution };
    let mut uri = crate::uri::PjUri::from_extras(session_context.address.clone(), extras);
    if let Some(amount) = session_context.amount {
        uri.set_amount(amount);
    }

    uri
}

#[cfg(test)]
pub mod test {
    use std::str::FromStr;

    use bitcoin::{Amount, FeeRate, ScriptBuf, Witness};
    use once_cell::sync::Lazy;
    use payjoin_test_utils::{
        ohttp_gateway_status_response, BoxError, EXAMPLE_URL, ORIGINAL_PSBT, PARSED_ORIGINAL_PSBT,
        PARSED_PAYJOIN_PROPOSAL, QUERY_PARAMS,
    };

    use super::*;
    use crate::output_substitution::OutputSubstitution;
    use crate::persist::{
        InMemoryPersister, OptionalTransitionOutcome, RejectTransient, Rejection, SessionPersister,
    };
    use crate::receive::optional_parameters::Params;
    use crate::receive::v2;
    use crate::ImplementationError;

    pub(crate) static SHARED_CONTEXT: Lazy<SessionContext> = Lazy::new(|| SessionContext {
        address: Address::from_str("tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4")
            .expect("valid address")
            .assume_checked(),
        directory: Url::from_str(EXAMPLE_URL).expect("Could not parse Url"),
        ohttp_keys: OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
            .expect("valid ohttp keys"),
        expiration: Time::from_now(Duration::from_secs(60)).expect("Valid timestamp"),
        receiver_key: HpkeKeyPair::gen_keypair(),
        reply_key: None,
        amount: None,
        max_fee_rate: FeeRate::BROADCAST_MIN,
        pq: None,
        pq_reply_key: None,
    });

    pub(crate) fn unchecked_proposal_v2_from_test_vector() -> UncheckedOriginalPayload {
        let params = Params::from_query_str(QUERY_PARAMS, &[Version::Two])
            .expect("Test utils query params should not fail");
        UncheckedOriginalPayload {
            original: OriginalPayload::new(PARSED_ORIGINAL_PSBT.clone(), params),
        }
    }

    pub(crate) fn maybe_inputs_owned_v2_from_test_vector() -> MaybeInputsOwned {
        let params = Params::from_query_str(QUERY_PARAMS, &[Version::Two])
            .expect("Test utils query params should not fail");
        MaybeInputsOwned { original: OriginalPayload::new(PARSED_ORIGINAL_PSBT.clone(), params) }
    }

    pub(crate) fn mock_err() -> JsonReply {
        let persister = InMemoryPersister::default();
        let receiver = Receiver {
            state: unchecked_proposal_v2_from_test_vector(),
            session_context: SHARED_CONTEXT.clone(),
        };
        let error = receiver
            .clone()
            .check_broadcast_suitability(None, |_| Err("mock error".into()))
            .save(&persister)
            .expect_err("Server error should be populated with mock error");
        let res = error.api_error().expect("check_broadcast error should propagate to api error");
        JsonReply::from(&res)
    }

    pub(crate) fn mock_fallback_tx() -> bitcoin::Transaction {
        PARSED_ORIGINAL_PSBT.clone().extract_tx_unchecked_fee_rate()
    }

    fn receiver<S>(state: S) -> Receiver<S> {
        Receiver { state, session_context: SHARED_CONTEXT.clone() }
    }

    fn assert_events(
        persister: &InMemoryPersister<SessionEvent>,
        expected_events: &[SessionEvent],
        expected_closed: bool,
    ) {
        let inner = persister.inner.lock().expect("Shouldn't be poisoned");
        assert_eq!(&*inner.events, expected_events);
        assert_eq!(inner.is_closed, expected_closed);
    }

    /// Build a native SegWit (P2WPKH) original/payjoin PSBT pair for tests
    /// that need a txid-stable sender input.
    ///
    /// The canonical BIP78 vectors cannot serve that purpose: their sender
    /// input is P2SH-wrapped SegWit, so the finalized input carries the
    /// redeem script push in its script_sig, which changes the transaction
    /// ID when the sender signs.
    fn native_segwit_psbt_context() -> PsbtContext {
        use bitcoin::hashes::Hash;

        let payment_spk = SHARED_CONTEXT.address.script_pubkey();
        let sender_outpoint =
            bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([0x11; 32]), vout: 0 };
        let receiver_outpoint =
            bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([0x22; 32]), vout: 1 };
        let sender_utxo = bitcoin::TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                [0x33; 20],
            )),
        };
        let receiver_utxo = bitcoin::TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                [0x44; 20],
            )),
        };
        let txin_for = |previous_output| bitcoin::TxIn {
            previous_output,
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::default(),
        };
        let mut dummy_witness = Witness::new();
        dummy_witness.push([0x30; 71]); // dummy signature
        dummy_witness.push([0x02; 33]); // dummy compressed pubkey

        let original_unsigned_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![txin_for(sender_outpoint)],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: payment_spk.clone(),
            }],
        };
        let mut original_psbt =
            Psbt::from_unsigned_tx(original_unsigned_tx).expect("known tx should convert");
        original_psbt.inputs[0].witness_utxo = Some(sender_utxo.clone());
        original_psbt.inputs[0].final_script_witness = Some(dummy_witness);

        let payjoin_unsigned_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![txin_for(sender_outpoint), txin_for(receiver_outpoint)],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(148_000),
                script_pubkey: payment_spk,
            }],
        };
        let mut payjoin_psbt =
            Psbt::from_unsigned_tx(payjoin_unsigned_tx).expect("known tx should convert");
        payjoin_psbt.inputs[0].witness_utxo = Some(sender_utxo);
        payjoin_psbt.inputs[1].witness_utxo = Some(receiver_utxo);

        PsbtContext { original_psbt, payjoin_psbt }
    }

    #[test]
    #[allow(deprecated)]
    fn test_monitor_typestate() -> Result<(), BoxError> {
        let psbt_ctx = native_segwit_psbt_context();
        let payjoin_tx = psbt_ctx.payjoin_psbt.unsigned_tx.clone();
        let original_tx = psbt_ctx.original_psbt.clone().extract_tx().expect("valid tx");
        let monitor = Receiver {
            state: Monitor { psbt_context: psbt_ctx },
            session_context: SHARED_CONTEXT.clone(),
        };

        // The sender's input is native SegWit — its script_sig stays empty when
        // finalized — so the proposal's transaction ID is monitorable.
        assert!(monitor.proposal_txid_is_stable());

        // Nothing was spent, should be in the same state
        let persister = InMemoryPersister::default();
        let res = monitor
            .clone()
            .check_for_transaction(|_| Ok(None))
            .save(&persister)
            .expect("InMemoryPersister shouldn't fail");
        assert!(matches!(res, OptionalTransitionOutcome::Stasis(_)));
        assert!(!persister.inner.lock().expect("Shouldn't be poisoned").is_closed);
        assert_eq!(persister.inner.lock().expect("Shouldn't be poisoned").events.len(), 0);

        // Payjoin was broadcasted, should progress to success
        let persister = InMemoryPersister::default();
        let res = monitor
            .clone()
            .check_for_transaction(|_| Ok(Some(payjoin_tx.clone())))
            .save(&persister)
            .expect("InMemoryPersister shouldn't fail");

        assert!(matches!(res, OptionalTransitionOutcome::Progress(_)));
        assert!(persister.inner.lock().expect("Shouldn't be poisoned").is_closed);
        assert_eq!(persister.inner.lock().expect("Shouldn't be poisoned").events.len(), 1);
        assert_eq!(
            persister.inner.lock().expect("Shouldn't be poisoned").events.last(),
            Some(&SessionEvent::Closed(SessionOutcome::Success(payjoin_tx.compute_txid())))
        );

        // Fallback was broadcasted, should progress to success
        let persister = InMemoryPersister::default();
        let res = monitor
            .check_for_transaction(|txid| {
                // Emulate if one of the fallback outpoints was double spent
                if txid == original_tx.compute_txid() {
                    Ok(Some(original_tx.clone()))
                } else {
                    Ok(None)
                }
            })
            .save(&persister)
            .expect("InMemoryPersister shouldn't fail");

        assert!(matches!(res, OptionalTransitionOutcome::Progress(_)));
        assert!(persister.inner.lock().expect("Shouldn't be poisoned").is_closed);
        assert_eq!(persister.inner.lock().expect("Shouldn't be poisoned").events.len(), 1);
        assert_eq!(
            persister.inner.lock().expect("Shouldn't be poisoned").events.last(),
            Some(&SessionEvent::Closed(SessionOutcome::FallbackBroadcasted))
        );

        // Fallback transaction is non-SegWit address type, should end the session without checking
        // the network for broadcasts.
        // Not using the test-utils vectors here as they are SegWit.
        let parsed_original_psbt_p2pkh = Psbt::from_str("cHNidP8BAFICAAAAAd5tU7sqAGa46oUVdEfV1HTeVVPYqvSvxy8/dvF3dwpZAQAAAAD9////AUTxBSoBAAAAFgAUhV1NWa6seBB5g6VZC2lnduxfEaUAAAAAAAEA/QoBAgAAAAIT2eO393FPqJ4fw6NH0rXALebtTCderecX0y6DumtjNgAAAAAA/f///5hrwcRiTXqXScbvk3APDdzy162Yj+6JD/iSEO9KYQl+AQAAAGpHMEQCIGcFm57xH5tQvJMipWfzxS7OGRi7+JfTT6WA27kOt8fVAiAp2I3WGdLk3/dVhoVxN6Jl9Wp/xeCIZZ1OTukSs8jszgEhAjjEq9kNnhvQbdVlWsE9QTIe4h39UPQ8flvU5Ivq6DFm/f///wIo3gUqAQAAABl2qRTWng6zTFWPZX1k12UqqBI6kLz8z4isAPIFKgEAAAAZdqkUIz2wzl605b3cg3j72nXReQuXXaWIrGcAAAABB2pHMEQCIEP33+9X/ecNmaiydM54HS+HoHfZygAQ/vMlc5r1IWkeAiA9oKjOVmp+RnrDF4zzHHGtoG1yy1+UWXBNaDiwd0LokgEhAmfCwbIv1mi5psiB3HFqXN1bFAo+goNUPWIso60J1matAAA=").expect("known psbt should parse");
        let parsed_payjoin_proposal_p2pkh: Psbt =
            Psbt::from_str("cHNidP8BAHsCAAAAAphrwcRiTXqXScbvk3APDdzy162Yj+6JD/iSEO9KYQl+AAAAAAD9////3m1TuyoAZrjqhRV0R9XUdN5VU9iq9K/HLz928Xd3ClkBAAAAAP3///8BsOILVAIAAAAWABSFXU1Zrqx4EHmDpVkLaWd27F8RpQAAAAAAAQCgAgAAAAJgEjBIihNzFXar4wIYepzXJwQVpbqZep9GCY8pQCqh3wAAAAAA/f///x8caN/onT7AOPRWJz7vnT6yiNxcsAIs/U3RcgU4kiq4AAAAAAD9////AgDyBSoBAAAAGXapFDGh2kOIa5aNVHT2bHSoFfcawEMiiKyk6QUqAQAAABl2qRQY8AsQvx+jg9NdGUwCuShS3qk2KYisZwAAAAEBIgDyBSoBAAAAGXapFDGh2kOIa5aNVHT2bHSoFfcawEMiiKwBB2pHMEQCICQEE2dMDzlyH3ojsc0l98Da0yd2ARuy5AcWQjlgHHjkAiA70WPB+yQhW5zhsOBTg6qLsi0KzoofRAj1BZFpKT2QwAEhA68L99Q+xdIIp0rinuVDs+4qmqMZwg4E+aqbTQ8RClXLAAEA/QoBAgAAAAIT2eO393FPqJ4fw6NH0rXALebtTCderecX0y6DumtjNgAAAAAA/f///5hrwcRiTXqXScbvk3APDdzy162Yj+6JD/iSEO9KYQl+AQAAAGpHMEQCIGcFm57xH5tQvJMipWfzxS7OGRi7+JfTT6WA27kOt8fVAiAp2I3WGdLk3/dVhoVxN6Jl9Wp/xeCIZZ1OTukSs8jszgEhAjjEq9kNnhvQbdVlWsE9QTIe4h39UPQ8flvU5Ivq6DFm/f///wIo3gUqAQAAABl2qRTWng6zTFWPZX1k12UqqBI6kLz8z4isAPIFKgEAAAAZdqkUIz2wzl605b3cg3j72nXReQuXXaWIrGcAAAAAAA==").expect("known psbt should parse");

        let psbt_ctx_p2pkh = PsbtContext {
            original_psbt: parsed_original_psbt_p2pkh.clone(),
            payjoin_psbt: parsed_payjoin_proposal_p2pkh.clone(),
        };
        let monitor = Receiver {
            state: Monitor { psbt_context: psbt_ctx_p2pkh },
            session_context: SHARED_CONTEXT.clone(),
        };

        // A non-SegWit sender input means the sender's final signature will change
        // the proposal's transaction ID.
        assert!(!monitor.proposal_txid_is_stable());

        let persister = InMemoryPersister::default();
        let res = monitor
            .check_for_transaction(|_| {
                panic!("check_for_transaction should return before this closure is called")
            })
            .save(&persister)
            .expect("InMemoryPersister shouldn't fail");

        assert!(matches!(res, OptionalTransitionOutcome::Progress(_)));
        assert!(persister.inner.lock().expect("Shouldn't be poisoned").is_closed);
        assert_eq!(persister.inner.lock().expect("Shouldn't be poisoned").events.len(), 1);
        assert_eq!(
            persister.inner.lock().expect("Shouldn't be poisoned").events.last(),
            Some(&SessionEvent::Closed(SessionOutcome::PayjoinProposalSent))
        );

        Ok(())
    }

    #[test]
    #[allow(deprecated)]
    fn test_nested_segwit_sender_input_txid_is_unstable() -> Result<(), BoxError> {
        use bitcoin::hashes::Hash;

        // P2SH-wrapped SegWit (e.g. P2SH-P2WPKH): the finalized input carries
        // a non-empty witness AND a script_sig holding the redeem script push.
        // The script_sig is part of the txid preimage, so the txid computed
        // from the unsigned proposal never appears on the network even though
        // the witness is non-empty.
        let unsigned_original_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: PARSED_ORIGINAL_PSBT.unsigned_tx.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::default(),
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: SHARED_CONTEXT.address.script_pubkey(),
            }],
        };
        let mut original_psbt = Psbt::from_unsigned_tx(unsigned_original_tx)?;
        let redeem_script =
            ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([0x88; 20]));
        original_psbt.inputs[0].final_script_sig = Some(
            bitcoin::script::Builder::new()
                .push_slice(
                    <&bitcoin::script::PushBytes>::try_from(redeem_script.as_bytes())
                        .expect("redeem script fits in a push"),
                )
                .into_script(),
        );
        let mut witness = Witness::new();
        witness.push([0x30; 71]); // dummy signature
        witness.push([0x02; 33]); // dummy compressed pubkey
        original_psbt.inputs[0].final_script_witness = Some(witness);

        // Ground truth: finalizing the nested SegWit input rewrites the
        // script_sig and therefore changes the transaction ID.
        assert_ne!(
            original_psbt.unsigned_tx.compute_txid(),
            original_psbt.clone().extract_tx_unchecked_fee_rate().compute_txid(),
            "nested SegWit finalization must change the txid",
        );

        let monitor = Receiver {
            state: Monitor {
                psbt_context: PsbtContext {
                    original_psbt,
                    payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
                },
            },
            session_context: SHARED_CONTEXT.clone(),
        };

        // A nested SegWit sender input means the sender's final script_sig
        // (the redeem script push) will change the proposal's transaction ID,
        // even though the input also has a witness.
        assert!(!monitor.proposal_txid_is_stable());

        // check_for_transaction must conclude the session without polling
        // for a transaction ID that will never appear.
        let persister = InMemoryPersister::default();
        let res = monitor
            .check_for_transaction(|_| {
                panic!("check_for_transaction should return before this closure is called")
            })
            .save(&persister)
            .expect("InMemoryPersister shouldn't fail");

        assert!(matches!(res, OptionalTransitionOutcome::Progress(_)));
        assert!(persister.inner.lock().expect("Shouldn't be poisoned").is_closed);
        assert_eq!(
            persister.inner.lock().expect("Shouldn't be poisoned").events.last(),
            Some(&SessionEvent::Closed(SessionOutcome::PayjoinProposalSent))
        );

        Ok(())
    }

    #[test]
    fn test_classify_tx_payjoin_with_script_sigs() {
        // A non-SegWit sender's signature and a legacy receiver input both change the txid of
        // the unsigned proposal.
        let mut psbt_ctx = native_segwit_psbt_context();
        psbt_ctx.payjoin_psbt.inputs[1].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        let unsigned_txid = psbt_ctx.payjoin_psbt.unsigned_tx.compute_txid();
        let broadcast_tx =
            with_perturbed_txid(psbt_ctx.payjoin_psbt.clone().extract_tx_unchecked_fee_rate());
        let monitor = Receiver {
            state: Monitor { psbt_context: psbt_ctx },
            session_context: SHARED_CONTEXT.clone(),
        };

        assert_ne!(broadcast_tx.compute_txid(), unsigned_txid);
        assert_eq!(
            monitor.classify_tx(&broadcast_tx).map(|r| r.resolved_by()),
            Some(ResolvedBy::Payjoin)
        );
    }

    #[test]
    #[allow(deprecated)]
    fn test_check_for_transaction_regression() {
        // A receiver input with a script_sig changes the txid of the unsigned proposal.
        let mut psbt_ctx = native_segwit_psbt_context();
        psbt_ctx.payjoin_psbt.inputs[1].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        let payjoin_tx = psbt_ctx.payjoin_psbt.clone().extract_tx_unchecked_fee_rate();
        let fallback_tx = psbt_ctx.original_psbt.clone().extract_tx_unchecked_fee_rate();
        let monitor = Receiver {
            state: Monitor { psbt_context: psbt_ctx },
            session_context: SHARED_CONTEXT.clone(),
        };
        let check_for = |broadcast: &Transaction| {
            let persister = InMemoryPersister::default();
            monitor
                .clone()
                .check_for_transaction(|txid| {
                    Ok((txid == broadcast.compute_txid()).then(|| broadcast.clone()))
                })
                .save(&persister)
                .expect("InMemoryPersister shouldn't fail");
            let inner = persister.inner.lock().expect("Shouldn't be poisoned");
            assert!(inner.is_closed);
            inner.events.last().cloned()
        };

        assert_eq!(
            check_for(&payjoin_tx),
            Some(SessionEvent::Closed(SessionOutcome::Success(payjoin_tx.compute_txid())))
        );
        assert_eq!(
            check_for(&fallback_tx),
            Some(SessionEvent::Closed(SessionOutcome::FallbackBroadcasted))
        );
    }

    #[test]
    #[allow(deprecated)]
    fn test_proposal_txid_is_stable_regression() {
        // The BIP78 test vectors use a P2SH-wrapped SegWit sender.
        let native_segwit_monitor = Receiver {
            state: Monitor { psbt_context: native_segwit_psbt_context() },
            session_context: SHARED_CONTEXT.clone(),
        };
        assert!(native_segwit_monitor.proposal_txid_is_stable());
        assert!(!segwit_monitor().proposal_txid_is_stable());
    }

    fn segwit_monitor() -> Receiver<Monitor> {
        let psbt_ctx = PsbtContext {
            original_psbt: PARSED_ORIGINAL_PSBT.clone(),
            payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
        };
        Receiver {
            state: Monitor { psbt_context: psbt_ctx },
            session_context: SHARED_CONTEXT.clone(),
        }
    }

    /// A monitor whose proposal is identical to the original transaction.
    fn identical_proposal_monitor() -> Receiver<Monitor> {
        let original = PARSED_ORIGINAL_PSBT.clone();
        let psbt_ctx = PsbtContext { original_psbt: original.clone(), payjoin_psbt: original };
        Receiver {
            state: Monitor { psbt_context: psbt_ctx },
            session_context: SHARED_CONTEXT.clone(),
        }
    }

    /// A monitor whose proposal substitutes an output and contributes no input.
    fn cutthrough_monitor() -> Receiver<Monitor> {
        let original = PARSED_ORIGINAL_PSBT.clone();
        let mut proposal = original.clone();
        proposal.unsigned_tx.output[0].script_pubkey =
            ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x2a]);
        let psbt_ctx = PsbtContext { original_psbt: original, payjoin_psbt: proposal };
        Receiver {
            state: Monitor { psbt_context: psbt_ctx },
            session_context: SHARED_CONTEXT.clone(),
        }
    }

    /// The finalized fallback transaction.
    fn fallback_tx() -> Transaction { PARSED_ORIGINAL_PSBT.clone().extract_tx().expect("valid tx") }

    /// Returns `tx` with a non-empty script_sig on its first input, changing only its txid.
    fn with_perturbed_txid(mut tx: Transaction) -> Transaction {
        tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]); // OP_TRUE, arbitrary
        tx
    }

    /// Returns `tx` with a different output value, spending the same prevouts.
    fn respent(mut tx: Transaction) -> Transaction {
        tx.output[0].value = Amount::from_sat(tx.output[0].value.to_sat() - 1);
        tx
    }

    #[test]
    fn test_classify_tx_ignores_unrelated_tx() {
        use bitcoin::hashes::Hash as _;

        let monitor = segwit_monitor();
        let mut unrelated = PARSED_PAYJOIN_PROPOSAL.clone().unsigned_tx;
        for txin in unrelated.input.iter_mut() {
            txin.previous_output = OutPoint { txid: Txid::all_zeros(), vout: 9 };
        }
        assert_eq!(monitor.classify_tx(&unrelated).map(|r| r.resolved_by()), None);
    }

    #[test]
    fn test_classify_tx_payjoin() {
        let monitor = segwit_monitor();
        let payjoin_tx = PARSED_PAYJOIN_PROPOSAL.clone().unsigned_tx;

        assert_eq!(
            monitor.classify_tx(&payjoin_tx).map(|r| r.resolved_by()),
            Some(ResolvedBy::Payjoin)
        );
    }

    #[test]
    fn test_classify_tx_payjoin_without_receiver_input() {
        let monitor = cutthrough_monitor();
        let proposal_tx = monitor.state.psbt_context.payjoin_psbt.unsigned_tx.clone();
        assert!(proposal_tx
            .input
            .iter()
            .map(|txin| txin.previous_output)
            .eq(monitor.contested_prevouts()));

        assert_eq!(
            monitor.classify_tx(&proposal_tx).map(|r| r.resolved_by()),
            Some(ResolvedBy::Payjoin)
        );
    }

    #[test]
    fn test_classify_tx_fallback() {
        let monitor = segwit_monitor();
        assert_eq!(
            monitor.classify_tx(&fallback_tx()).map(|r| r.resolved_by()),
            Some(ResolvedBy::Fallback)
        );
    }

    #[test]
    fn test_classify_tx_malleated_fallback() {
        // A third party can malleate a non-SegWit fallback's script_sig.
        let monitor = segwit_monitor();
        let malleated = with_perturbed_txid(fallback_tx());
        assert_ne!(malleated.compute_txid(), monitor.fallback_tx().compute_txid());

        assert_eq!(
            monitor.classify_tx(&malleated).map(|r| r.resolved_by()),
            Some(ResolvedBy::Fallback)
        );
    }

    #[test]
    fn test_classify_tx_identical_proposal_is_fallback() {
        let monitor = identical_proposal_monitor();
        assert_eq!(
            monitor.classify_tx(&fallback_tx()).map(|r| r.resolved_by()),
            Some(ResolvedBy::Fallback)
        );
    }

    #[test]
    fn test_classify_tx_unrecognized() {
        let monitor = segwit_monitor();
        let other_tx = respent(fallback_tx());

        assert_eq!(
            monitor.classify_tx(&other_tx).map(|r| r.resolved_by()),
            Some(ResolvedBy::Unrecognized)
        );
    }

    #[test]
    fn test_classify_tx_reordered_outputs_is_unrecognized() {
        let monitor = cutthrough_monitor();
        let mut reordered_tx = monitor.state.psbt_context.payjoin_psbt.unsigned_tx.clone();
        reordered_tx.output.reverse();

        assert_eq!(
            monitor.classify_tx(&reordered_tx).map(|r| r.resolved_by()),
            Some(ResolvedBy::Unrecognized)
        );
    }

    #[test]
    fn test_classify_tx_shared_prevouts_are_not_payjoin() {
        // Same inputs as the proposal, different outputs.
        let monitor = segwit_monitor();
        let other_tx = respent(PARSED_PAYJOIN_PROPOSAL.clone().unsigned_tx);
        assert_eq!(other_tx.input, PARSED_PAYJOIN_PROPOSAL.unsigned_tx.input);

        assert_eq!(
            monitor.classify_tx(&other_tx).map(|r| r.resolved_by()),
            Some(ResolvedBy::Unrecognized)
        );
    }

    /// The events persisted by closing `receiver` with `resolution`.
    fn close_events<S: HasFallbackTx + std::fmt::Debug>(
        receiver: Receiver<S>,
        resolution: Resolution,
    ) -> Vec<SessionEvent> {
        let persister = InMemoryPersister::default();
        receiver.close(resolution).save(&persister).expect("resolution is from this session");
        let inner = persister.inner.lock().expect("Shouldn't be poisoned");
        assert!(inner.is_closed, "close must close the session");
        inner.events.clone()
    }

    #[test]
    fn test_close_from_monitor() {
        let monitor = segwit_monitor();
        let closed = vec![SessionEvent::Closed(SessionOutcome::PayjoinProposalSent)];
        for tx in
            [PARSED_PAYJOIN_PROPOSAL.unsigned_tx.clone(), fallback_tx(), respent(fallback_tx())]
        {
            let resolution = monitor.classify_tx(&tx).expect("tx spends the contested prevouts");
            assert_eq!(close_events(monitor.clone(), resolution), closed);
        }
    }

    #[test]
    fn test_close_from_payjoin_proposal() {
        let receiver = Receiver {
            state: PayjoinProposal {
                psbt_context: PsbtContext {
                    original_psbt: PARSED_ORIGINAL_PSBT.clone(),
                    payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
                },
            },
            session_context: SHARED_CONTEXT.clone(),
        };
        let cases = [
            (
                PARSED_PAYJOIN_PROPOSAL.unsigned_tx.clone(),
                ResolvedBy::Payjoin,
                SessionOutcome::PayjoinProposalSent,
            ),
            (fallback_tx(), ResolvedBy::Fallback, SessionOutcome::Aborted),
            (respent(fallback_tx()), ResolvedBy::Unrecognized, SessionOutcome::Aborted),
        ];
        for (tx, resolved_by, closed) in cases {
            let resolution = receiver.classify_tx(&tx).expect("tx spends the contested prevouts");
            assert_eq!(resolution.resolved_by(), resolved_by);
            assert_eq!(
                close_events(receiver.clone(), resolution),
                vec![SessionEvent::Closed(closed)]
            );
        }
    }

    #[test]
    fn test_close_before_proposal_is_aborted() {
        let receiver = Receiver {
            state: maybe_inputs_owned_v2_from_test_vector(),
            session_context: SHARED_CONTEXT.clone(),
        };
        let cases = [
            (fallback_tx(), ResolvedBy::Fallback),
            (respent(fallback_tx()), ResolvedBy::Unrecognized),
            (PARSED_PAYJOIN_PROPOSAL.unsigned_tx.clone(), ResolvedBy::Unrecognized),
        ];
        for (tx, resolved_by) in cases {
            let resolution = receiver.classify_tx(&tx).expect("tx spends the contested prevouts");
            assert_eq!(resolution.resolved_by(), resolved_by);
            assert_eq!(
                close_events(receiver.clone(), resolution),
                vec![SessionEvent::Closed(SessionOutcome::Aborted)]
            );
        }
    }

    #[test]
    fn test_close_reclassifies_against_closing_state() {
        // A stale copy of the session from before the proposal cannot recognize the Payjoin.
        let stale = Receiver {
            state: maybe_inputs_owned_v2_from_test_vector(),
            session_context: SHARED_CONTEXT.clone(),
        };
        let payjoin_tx = PARSED_PAYJOIN_PROPOSAL.unsigned_tx.clone();
        let resolution = stale.classify_tx(&payjoin_tx).expect("tx spends the sender's inputs");
        assert_eq!(resolution.resolved_by(), ResolvedBy::Unrecognized);

        let receiver = Receiver {
            state: PayjoinProposal {
                psbt_context: PsbtContext {
                    original_psbt: PARSED_ORIGINAL_PSBT.clone(),
                    payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
                },
            },
            session_context: SHARED_CONTEXT.clone(),
        };
        assert_eq!(
            close_events(receiver, resolution),
            vec![SessionEvent::Closed(SessionOutcome::PayjoinProposalSent)]
        );
    }

    #[test]
    fn test_close_rejects_resolution_from_another_session() {
        let other = Receiver {
            state: Monitor { psbt_context: native_segwit_psbt_context() },
            session_context: SHARED_CONTEXT.clone(),
        };
        let other_fallback = other.state.psbt_context.original_psbt.unsigned_tx.clone();
        let resolution = other.classify_tx(&other_fallback).expect("tx spends other's inputs");

        let persister = InMemoryPersister::default();
        let err = segwit_monitor()
            .close(resolution)
            .save(&persister)
            .expect_err("resolution is from another session");
        assert!(err.is_transient());
        assert_eq!(
            err.api_error_ref().map(ToString::to_string).as_deref(),
            Some("Implementation error: Close error: resolution was not classified from this session")
        );
        assert_eq!(err.transient_state(), Some(segwit_monitor()));
        let inner = persister.inner.lock().expect("Shouldn't be poisoned");
        assert!(inner.events.is_empty());
        assert!(!inner.is_closed);
    }

    #[test]
    fn test_close_rejects_resolution_from_session_sharing_inputs() {
        // Another original spending the same inputs, so this session can reclassify its
        // transaction and only the original txid tells the sessions apart.
        let mut other_original = PARSED_ORIGINAL_PSBT.clone();
        other_original.unsigned_tx = respent(other_original.unsigned_tx);
        let other = Receiver {
            state: Monitor {
                psbt_context: PsbtContext {
                    original_psbt: other_original,
                    payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
                },
            },
            session_context: SHARED_CONTEXT.clone(),
        };
        let other_fallback = other.state.psbt_context.original_psbt.unsigned_tx.clone();
        let resolution = other.classify_tx(&other_fallback).expect("tx spends other's inputs");
        assert!(segwit_monitor().classify_tx(&other_fallback).is_some());

        let persister = InMemoryPersister::default();
        let err = segwit_monitor()
            .close(resolution)
            .save(&persister)
            .expect_err("resolution is from another session");
        assert!(err.is_transient());
        assert_eq!(err.transient_state(), Some(segwit_monitor()));
        let inner = persister.inner.lock().expect("Shouldn't be poisoned");
        assert!(inner.events.is_empty());
        assert!(!inner.is_closed);
    }

    #[test]
    fn test_receive_session_classify_tx() {
        let monitor = segwit_monitor();
        assert_eq!(
            ReceiveSession::Monitor(monitor.clone()).classify_tx(&fallback_tx()),
            monitor.classify_tx(&fallback_tx())
        );

        let initialized = ReceiveSession::Initialized(Receiver {
            state: Initialized {},
            session_context: SHARED_CONTEXT.clone(),
        });
        assert_eq!(initialized.classify_tx(&fallback_tx()), None);
        let pending_fallback = ReceiveSession::PendingFallback(Receiver {
            state: PendingFallback { fallback_tx: fallback_tx() },
            session_context: SHARED_CONTEXT.clone(),
        });
        assert_eq!(pending_fallback.classify_tx(&fallback_tx()), None);
        assert_eq!(
            ReceiveSession::Closed(SessionOutcome::Aborted).classify_tx(&fallback_tx()),
            None
        );
    }

    #[test]
    fn test_receive_session_close() {
        let monitor = segwit_monitor();
        let resolution = monitor.classify_tx(&fallback_tx()).expect("tx spends the inputs");

        let persister = InMemoryPersister::default();
        ReceiveSession::Monitor(monitor)
            .close(resolution.clone())
            .save(&persister)
            .expect("resolution is from this session");
        let inner = persister.inner.lock().expect("Shouldn't be poisoned");
        assert_eq!(inner.events, vec![SessionEvent::Closed(SessionOutcome::PayjoinProposalSent)]);
        assert!(inner.is_closed);

        // A state without a fallback cannot be closed via resolution.
        let initialized = ReceiveSession::Initialized(Receiver {
            state: Initialized {},
            session_context: SHARED_CONTEXT.clone(),
        });
        let persister = InMemoryPersister::default();
        let err = initialized
            .clone()
            .close(resolution)
            .save(&persister)
            .expect_err("session state cannot be closed via resolution");
        assert!(err.is_transient());
        assert_eq!(
            err.api_error_ref().map(ToString::to_string).as_deref(),
            Some("Implementation error: Close error: this session state cannot be closed via resolution")
        );
        assert_eq!(err.transient_state(), Some(initialized));
        assert!(persister.inner.lock().expect("Shouldn't be poisoned").events.is_empty());
    }

    #[test]
    fn test_v2_mutable_receiver_state_closures() {
        let persister = InMemoryPersister::default();
        let mut call_count = 0;
        let maybe_inputs_owned = maybe_inputs_owned_v2_from_test_vector();
        let receiver =
            v2::Receiver { state: maybe_inputs_owned, session_context: SHARED_CONTEXT.clone() };

        fn mock_callback(call_count: &mut usize, ret: bool) -> Result<bool, ImplementationError> {
            *call_count += 1;
            Ok(ret)
        }

        let maybe_inputs_seen = receiver
            .check_inputs_not_owned(&mut |_| mock_callback(&mut call_count, false))
            .save(&persister)
            .expect("Persister shouldn't fail");
        assert_eq!(call_count, 1);

        let outputs_unknown = maybe_inputs_seen
            .check_no_inputs_seen_before(&mut |_| mock_callback(&mut call_count, false))
            .save(&persister)
            .expect("Persister shouldn't fail");
        assert_eq!(call_count, 2);

        let _wants_outputs = outputs_unknown
            .identify_receiver_outputs(&mut |_| mock_callback(&mut call_count, true))
            .save(&persister)
            .expect("Persister shouldn't fail");
        // there are 2 receiver outputs so we should expect this callback to run twice incrementing
        // call count twice
        assert_eq!(call_count, 4);
    }

    #[test]
    fn test_unchecked_proposal_transient_error() -> Result<(), BoxError> {
        let unchecked_proposal = unchecked_proposal_v2_from_test_vector();
        let receiver =
            v2::Receiver { state: unchecked_proposal, session_context: SHARED_CONTEXT.clone() };

        let expected_state = receiver.clone();
        let unchecked_proposal = receiver.check_broadcast_suitability(Some(FeeRate::MIN), |_| {
            Err(ImplementationError::new(Error::Implementation("mock error".into())))
        });

        match unchecked_proposal {
            MaybeFatalTransition(Err(Rejection::Transient(RejectTransient(
                Error::Implementation(error),
                current_state,
            )))) => {
                assert_eq!(
                    error.to_string(),
                    Error::Implementation("mock error".into()).to_string()
                );
                assert_eq!(current_state, expected_state);
            }
            _ => panic!("Expected Implementation error"),
        }

        Ok(())
    }

    #[test]
    fn test_unchecked_proposal_fatal_error() -> Result<(), BoxError> {
        let persister = InMemoryPersister::default();
        let unchecked_proposal = unchecked_proposal_v2_from_test_vector();
        let receiver =
            v2::Receiver { state: unchecked_proposal, session_context: SHARED_CONTEXT.clone() };

        let unchecked_proposal_err = receiver
            .check_broadcast_suitability(Some(FeeRate::MIN), |_| Ok(false))
            .save(&persister)
            .expect_err("should have replyable error");
        let has_error = unchecked_proposal_err.fatal_state().expect("should have state");

        let _err_req = has_error.create_error_request(EXAMPLE_URL)?;
        Ok(())
    }

    #[test]
    fn test_maybe_inputs_seen_transient_error() -> Result<(), BoxError> {
        let persister = InMemoryPersister::default();
        let unchecked_proposal = unchecked_proposal_v2_from_test_vector();
        let receiver =
            v2::Receiver { state: unchecked_proposal, session_context: SHARED_CONTEXT.clone() };

        let maybe_inputs_owned = receiver
            .assume_interactive_receiver()
            .save(&persister)
            .expect("Persister shouldn't fail");
        let expected_state = maybe_inputs_owned.clone();
        let maybe_inputs_seen = maybe_inputs_owned.check_inputs_not_owned(&mut |_| {
            Err(ImplementationError::new(Error::Implementation("mock error".into())))
        });

        match maybe_inputs_seen {
            MaybeFatalTransition(Err(Rejection::Transient(RejectTransient(
                Error::Implementation(error),
                current_state,
            )))) => {
                assert_eq!(
                    error.to_string(),
                    Error::Implementation("mock error".into()).to_string()
                );
                assert_eq!(current_state, expected_state);
            }
            _ => panic!("Expected Implementation error"),
        }

        Ok(())
    }

    #[test]
    fn test_outputs_unknown_transient_error() -> Result<(), BoxError> {
        let persister = InMemoryPersister::default();
        let unchecked_proposal = unchecked_proposal_v2_from_test_vector();
        let receiver =
            v2::Receiver { state: unchecked_proposal, session_context: SHARED_CONTEXT.clone() };

        let maybe_inputs_owned = receiver
            .assume_interactive_receiver()
            .save(&persister)
            .expect("Persister shouldn't fail");
        let maybe_inputs_seen = maybe_inputs_owned
            .check_inputs_not_owned(&mut |_| Ok(false))
            .save(&persister)
            .expect("Persister shouldn't fail");
        let expected_state = maybe_inputs_seen.clone();
        let outputs_unknown = maybe_inputs_seen.check_no_inputs_seen_before(&mut |_| {
            Err(ImplementationError::new(Error::Implementation("mock error".into())))
        });
        match outputs_unknown {
            MaybeFatalTransition(Err(Rejection::Transient(RejectTransient(
                Error::Implementation(error),
                current_state,
            )))) => {
                assert_eq!(
                    error.to_string(),
                    Error::Implementation("mock error".into()).to_string()
                );
                assert_eq!(current_state, expected_state);
            }
            _ => panic!("Expected Implementation error"),
        }

        Ok(())
    }

    #[test]
    fn test_wants_outputs_transient_error() -> Result<(), BoxError> {
        let persister = InMemoryPersister::default();
        let unchecked_proposal = unchecked_proposal_v2_from_test_vector();
        let receiver =
            v2::Receiver { state: unchecked_proposal, session_context: SHARED_CONTEXT.clone() };

        let maybe_inputs_owned = receiver
            .assume_interactive_receiver()
            .save(&persister)
            .expect("Persister shouldn't fail");
        let maybe_inputs_seen = maybe_inputs_owned
            .check_inputs_not_owned(&mut |_| Ok(false))
            .save(&persister)
            .expect("Persister should not fail");
        let outputs_unknown = maybe_inputs_seen
            .check_no_inputs_seen_before(&mut |_| Ok(false))
            .save(&persister)
            .expect("Persister should not fail");
        let expected_state = outputs_unknown.clone();
        let wants_outputs = outputs_unknown.identify_receiver_outputs(&mut |_| {
            Err(ImplementationError::new(Error::Implementation("mock error".into())))
        });
        match wants_outputs {
            MaybeFatalTransition(Err(Rejection::Transient(RejectTransient(
                Error::Implementation(error),
                current_state,
            )))) => {
                assert_eq!(
                    error.to_string(),
                    Error::Implementation("mock error".into()).to_string()
                );
                assert_eq!(current_state, expected_state);
            }
            _ => panic!("Expected Implementation error"),
        }

        Ok(())
    }

    #[test]
    fn transient_error_can_be_retried_from_returned_state() -> Result<(), BoxError> {
        let persister = InMemoryPersister::default();
        let receiver = receiver(unchecked_proposal_v2_from_test_vector());

        let err = receiver
            .check_broadcast_suitability(None, |_| Err("mock transient error".into()))
            .save(&persister)
            .expect_err("implementation failure should be transient");
        assert!(err.is_transient());
        assert!(!err.is_fatal());

        let receiver =
            err.transient_state().expect("transient error should return the current state");
        let _maybe_inputs_owned = receiver
            .check_broadcast_suitability(None, |_| Ok(true))
            .save(&persister)
            .expect("retry from the returned state should succeed");

        // The event log is identical to that of a run that never failed.
        assert_events(&persister, &[SessionEvent::CheckedBroadcastSuitability()], false);
        Ok(())
    }

    #[test]
    fn transient_state_matches_replay() -> Result<(), BoxError> {
        let persister = InMemoryPersister::default();
        persister.save_event(SessionEvent::Created(SHARED_CONTEXT.clone()))?;
        persister.save_event(SessionEvent::RetrievedOriginalPayload {
            original: unchecked_proposal_v2_from_test_vector().original,
            reply_key: None,
        })?;

        let (session, _history) = replay_event_log(&persister)?;
        let live_receiver = match session {
            ReceiveSession::UncheckedOriginalPayload(receiver) => receiver,
            other => panic!("Expected UncheckedOriginalPayload, got {other:?}"),
        };

        let err = live_receiver
            .check_broadcast_suitability(None, |_| Err("mock transient error".into()))
            .save(&persister)
            .expect_err("implementation failure should be transient");
        let state_from_error =
            err.transient_state().expect("transient error should return the current state");

        // Nothing was persisted, so replaying yields the same state the error carries.
        let (replayed, _history) = replay_event_log(&persister)?;
        assert_eq!(replayed, ReceiveSession::UncheckedOriginalPayload(state_from_error));
        Ok(())
    }

    #[test]
    fn test_create_error_request() -> Result<(), BoxError> {
        let mock_err = mock_err();
        let expected_json = serde_json::json!({
            "errorCode": "unavailable",
            "message": "Receiver error"
        });

        assert_eq!(mock_err.to_json(), expected_json);

        let receiver = Receiver {
            state: HasReplyableError {
                error_reply: mock_err.clone(),
                fallback_tx: Some(mock_fallback_tx()),
            },
            session_context: SHARED_CONTEXT.clone(),
        };

        let (_req, _ctx) = receiver.create_error_request(EXAMPLE_URL)?;

        Ok(())
    }

    /// A BIP 78 sender gets its error reply the way it gets a proposal, by a PUT to the
    /// receiver's mailbox. A v2 sender gets it in its reply mailbox.
    #[test]
    fn create_error_request_targets_sender_version() -> Result<(), BoxError> {
        use crate::ohttp::test::answer_classic;

        let gateway = payjoin_test_utils::ohttp_server();
        let error_request = |session_context: SessionContext| {
            let receiver = Receiver {
                state: HasReplyableError { error_reply: mock_err(), fallback_tx: None },
                session_context,
            };
            let (req, _ctx) = receiver.create_error_request(EXAMPLE_URL)?;
            Ok::<_, BoxError>(answer_classic(&gateway, &req.body, 200, &[]).0)
        };
        let mailbox_path =
            |id: ShortId| mailbox_endpoint(&SHARED_CONTEXT.directory, &id).path().to_string();

        let v1 = error_request(SHARED_CONTEXT.clone())?;
        assert_eq!(v1.control().method(), Some(&b"PUT"[..]));
        assert_eq!(
            v1.control().path(),
            Some(mailbox_path(SHARED_CONTEXT.proposal_mailbox_id()).as_bytes())
        );
        let reply: serde_json::Value = serde_json::from_slice(v1.content())?;
        assert_eq!(reply["errorCode"], "unavailable");

        let reply_key = HpkeKeyPair::gen_keypair().public_key().clone();
        let v2 = error_request(SessionContext {
            reply_key: Some(reply_key.clone()),
            ..SHARED_CONTEXT.clone()
        })?;
        assert_eq!(v2.control().method(), Some(&b"POST"[..]));
        assert_eq!(v2.control().path(), Some(mailbox_path(ShortId::from(&reply_key)).as_bytes()));
        Ok(())
    }

    #[test]
    fn test_create_error_request_expiration() -> Result<(), BoxError> {
        let now = crate::time::Time::now();
        let context = SessionContext { expiration: now, ..SHARED_CONTEXT.clone() };
        let receiver = Receiver {
            state: HasReplyableError {
                error_reply: mock_err(),
                fallback_tx: Some(mock_fallback_tx()),
            },
            session_context: context.clone(),
        };

        let expiration = receiver.create_error_request(EXAMPLE_URL);

        match expiration {
            Err(error) => assert_eq!(
                error.to_string(),
                CreateRequestError::from(InternalCreateRequestError::Expired(now)).to_string()
            ),
            Ok(_) => panic!("Expected session expiration error, got success"),
        }
        Ok(())
    }

    #[test]
    fn process_error_response_success_with_fallback_enters_pending_fallback() -> Result<(), BoxError>
    {
        let expected_tx = mock_fallback_tx();
        let receiver = receiver(HasReplyableError {
            error_reply: mock_err(),
            fallback_tx: Some(expected_tx.clone()),
        });
        let (req, ctx) = receiver.create_error_request(EXAMPLE_URL)?;
        let response = ohttp_gateway_status_response(&req.body, http::StatusCode::OK.as_u16());
        let persister = InMemoryPersister::<SessionEvent>::default();

        let pending_fallback = receiver
            .process_error_response(&response, ctx)
            .save(&persister)?
            .expect("pending fallback should be returned");

        assert_eq!(pending_fallback.fallback_tx(), &expected_tx);
        assert_events(&persister, &[SessionEvent::ProtocolFailed], false);
        Ok(())
    }

    /// A conflict means the sender's reply mailbox already holds a message, most likely the
    /// error reply from an earlier post, so the error counts as delivered.
    #[test]
    fn process_error_response_conflict_is_delivered() -> Result<(), BoxError> {
        let receiver = receiver(HasReplyableError {
            error_reply: mock_err(),
            fallback_tx: Some(mock_fallback_tx()),
        });
        let (req, ctx) = receiver.create_error_request(EXAMPLE_URL)?;
        let response =
            ohttp_gateway_status_response(&req.body, http::StatusCode::CONFLICT.as_u16());
        let persister = InMemoryPersister::<SessionEvent>::default();

        let pending_fallback = receiver.process_error_response(&response, ctx).save(&persister)?;

        assert!(pending_fallback.is_some());
        assert_events(&persister, &[SessionEvent::ProtocolFailed], false);
        Ok(())
    }

    /// A conflict means the sender's reply mailbox already holds a message, most likely the
    /// proposal from an earlier post, so the receiver goes on to monitor for the payjoin
    /// transaction.
    #[test]
    fn conflict_response_to_payjoin_proposal_monitors() -> Result<(), BoxError> {
        let psbt_context = PsbtContext {
            original_psbt: PARSED_ORIGINAL_PSBT.clone(),
            payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
        };
        let proposal = receiver(PayjoinProposal { psbt_context });
        let (req, ctx) = proposal.create_post_request(EXAMPLE_URL)?;
        let response =
            ohttp_gateway_status_response(&req.body, http::StatusCode::CONFLICT.as_u16());
        let persister = InMemoryPersister::<SessionEvent>::default();

        proposal.process_response(&response, ctx).save(&persister)?;

        assert_events(&persister, &[SessionEvent::PostedPayjoinProposal()], false);
        Ok(())
    }

    #[test]
    fn process_error_response_success_without_fallback_closes_session() -> Result<(), BoxError> {
        let receiver = receiver(HasReplyableError { error_reply: mock_err(), fallback_tx: None });
        let (req, ctx) = receiver.create_error_request(EXAMPLE_URL)?;
        let response = ohttp_gateway_status_response(&req.body, http::StatusCode::OK.as_u16());
        let persister = InMemoryPersister::<SessionEvent>::default();

        let pending_fallback = receiver.process_error_response(&response, ctx).save(&persister)?;

        assert!(pending_fallback.is_none());
        assert_events(&persister, &[SessionEvent::Closed(SessionOutcome::Aborted)], true);
        Ok(())
    }

    #[test]
    fn process_error_response_fatal_with_fallback_enters_pending_fallback() -> Result<(), BoxError>
    {
        let expected_tx = mock_fallback_tx();
        let receiver = receiver(HasReplyableError {
            error_reply: mock_err(),
            fallback_tx: Some(mock_fallback_tx()),
        });
        let (req, ctx) = receiver.create_error_request(EXAMPLE_URL)?;
        let response =
            ohttp_gateway_status_response(&req.body, http::StatusCode::BAD_REQUEST.as_u16());
        let persister = InMemoryPersister::<SessionEvent>::default();

        let err = receiver
            .process_error_response(&response, ctx)
            .save(&persister)
            .expect_err("fatal response should error");

        assert!(err.api_error_ref().is_some());
        let pending_fallback = err.fatal_state().expect("pending fallback should be carried");
        assert_eq!(pending_fallback.fallback_tx(), &expected_tx);
        assert_events(&persister, &[SessionEvent::ProtocolFailed], false);
        Ok(())
    }

    #[test]
    fn process_error_response_fatal_without_fallback_closes_session() -> Result<(), BoxError> {
        let receiver = receiver(HasReplyableError { error_reply: mock_err(), fallback_tx: None });
        let (req, ctx) = receiver.create_error_request(EXAMPLE_URL)?;
        let response =
            ohttp_gateway_status_response(&req.body, http::StatusCode::BAD_REQUEST.as_u16());
        let persister = InMemoryPersister::<SessionEvent>::default();

        let err = receiver
            .process_error_response(&response, ctx)
            .save(&persister)
            .expect_err("fatal response should error");

        assert!(err.api_error_ref().is_some());
        assert_events(&persister, &[SessionEvent::Closed(SessionOutcome::Aborted)], true);
        Ok(())
    }

    #[test]
    fn process_error_response_transient_leaves_session_open() -> Result<(), BoxError> {
        let receiver = receiver(HasReplyableError {
            error_reply: mock_err(),
            fallback_tx: Some(mock_fallback_tx()),
        });
        let (req, ctx) = receiver.create_error_request(EXAMPLE_URL)?;
        let response = ohttp_gateway_status_response(
            &req.body,
            http::StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
        );
        let persister = InMemoryPersister::<SessionEvent>::default();

        let err = receiver
            .process_error_response(&response, ctx)
            .save(&persister)
            .expect_err("transient response should error");

        let api_error = err.api_error_ref().expect("rejection should carry an api error");
        assert!(!api_error.is_ohttp_decapsulation_failure());
        assert_events(&persister, &[], false);
        Ok(())
    }

    /// A right-sized response that fails OHTTP decapsulation, as a relay could
    /// return in place of the directory's response.
    fn undecapsulatable_response() -> Vec<u8> {
        vec![0u8; crate::directory::ENCAPSULATED_MESSAGE_BYTES]
    }

    #[test]
    fn undecapsulatable_response_to_poll_is_transient() -> Result<(), BoxError> {
        let receiver = receiver(Initialized {});
        let (_, ctx) = receiver.create_poll_request(EXAMPLE_URL)?;
        let persister = InMemoryPersister::<SessionEvent>::default();

        let err = receiver
            .process_response(&undecapsulatable_response(), ctx)
            .save(&persister)
            .expect_err("response should be rejected");

        assert!(err.is_transient());
        let api_error = err.api_error_ref().expect("rejection should carry an api error");
        assert!(api_error.is_ohttp_decapsulation_failure());
        assert_events(&persister, &[], false);
        Ok(())
    }

    #[test]
    fn directory_server_error_to_poll_is_transient() -> Result<(), BoxError> {
        let receiver = receiver(Initialized {});
        let (req, ctx) = receiver.create_poll_request(EXAMPLE_URL)?;
        let response = ohttp_gateway_status_response(
            &req.body,
            http::StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
        );
        let persister = InMemoryPersister::<SessionEvent>::default();

        let err = receiver
            .process_response(&response, ctx)
            .save(&persister)
            .expect_err("response should be rejected");

        assert!(err.is_transient());
        let api_error = err.api_error_ref().expect("rejection should carry an api error");
        assert!(!api_error.is_ohttp_decapsulation_failure());
        assert_events(&persister, &[], false);
        Ok(())
    }

    #[test]
    fn undecapsulatable_response_to_payjoin_proposal_is_transient() -> Result<(), BoxError> {
        let psbt_context = PsbtContext {
            original_psbt: PARSED_ORIGINAL_PSBT.clone(),
            payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
        };
        let proposal = receiver(PayjoinProposal { psbt_context });
        let (_, ctx) = proposal.create_post_request(EXAMPLE_URL)?;
        let persister = InMemoryPersister::<SessionEvent>::default();

        let err = proposal
            .process_response(&undecapsulatable_response(), ctx)
            .save(&persister)
            .expect_err("response should be rejected");

        assert!(err.is_transient());
        let api_error = err.api_error_ref().expect("rejection should carry an api error");
        assert!(api_error.is_ohttp_decapsulation_failure());
        assert_events(&persister, &[], false);
        Ok(())
    }

    #[test]
    fn undecapsulatable_response_to_error_reply_is_transient() -> Result<(), BoxError> {
        let receiver = receiver(HasReplyableError {
            error_reply: mock_err(),
            fallback_tx: Some(mock_fallback_tx()),
        });
        let (_, ctx) = receiver.create_error_request(EXAMPLE_URL)?;
        let persister = InMemoryPersister::<SessionEvent>::default();

        let err = receiver
            .process_error_response(&undecapsulatable_response(), ctx)
            .save(&persister)
            .expect_err("response should be rejected");

        assert!(err.is_transient());
        let api_error = err.api_error_ref().expect("rejection should carry an api error");
        assert!(api_error.is_ohttp_decapsulation_failure());
        assert_events(&persister, &[], false);
        Ok(())
    }

    #[test]
    fn payjoin_proposal_fatal_response_enters_pending_fallback() -> Result<(), BoxError> {
        let expected_tx = mock_fallback_tx();
        let psbt_context = PsbtContext {
            original_psbt: PARSED_ORIGINAL_PSBT.clone(),
            payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
        };
        let proposal = receiver(PayjoinProposal { psbt_context });
        let (req, ctx) = proposal.create_post_request(EXAMPLE_URL)?;
        let response =
            ohttp_gateway_status_response(&req.body, http::StatusCode::BAD_REQUEST.as_u16());
        let persister = InMemoryPersister::<SessionEvent>::default();

        let err = proposal
            .process_response(&response, ctx)
            .save(&persister)
            .expect_err("fatal response should error");
        let pending_fallback = err.fatal_state().expect("pending fallback should be carried");

        assert_eq!(pending_fallback.fallback_tx(), &expected_tx);
        assert_events(&persister, &[SessionEvent::ProtocolFailed], false);
        Ok(())
    }

    #[test]
    fn test_create_post_request_expiration() -> Result<(), BoxError> {
        let now = crate::time::Time::now();
        let context = SessionContext { expiration: now, ..SHARED_CONTEXT.clone() };
        let psbt_context = PsbtContext {
            original_psbt: PARSED_ORIGINAL_PSBT.clone(),
            payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
        };
        let receiver =
            Receiver { state: PayjoinProposal { psbt_context }, session_context: context };

        let expiration = receiver.create_post_request(EXAMPLE_URL);

        match expiration {
            Err(error) => assert!(error.is_expired()),
            Ok(_) => panic!("Expected session expiration error, got success"),
        }
        Ok(())
    }

    #[test]
    fn default_max_fee_rate() {
        let persister = InMemoryPersister::default();
        let receiver = ReceiverBuilder::new(
            SHARED_CONTEXT.address.clone(),
            SHARED_CONTEXT.directory.as_str(),
            SHARED_CONTEXT.ohttp_keys.clone(),
        )
        .expect("constructor on test vector should not fail")
        .build()
        .save(&persister)
        .expect("Persister shouldn't fail");

        assert_eq!(receiver.session_context.max_fee_rate, FeeRate::BROADCAST_MIN);

        let non_default_max_fee_rate =
            FeeRate::from_sat_per_vb(1000).expect("Fee rate should be valid");
        let receiver = ReceiverBuilder::new(
            SHARED_CONTEXT.address.clone(),
            SHARED_CONTEXT.directory.as_str(),
            SHARED_CONTEXT.ohttp_keys.clone(),
        )
        .expect("constructor on test vector should not fail")
        .with_max_fee_rate(non_default_max_fee_rate)
        .build()
        .save(&persister)
        .expect("Persister shouldn't fail");
        assert_eq!(receiver.session_context.max_fee_rate, non_default_max_fee_rate);
    }

    #[test]
    fn default_expiration() {
        let persister = InMemoryPersister::default();

        let with_default_expiration = ReceiverBuilder::new(
            SHARED_CONTEXT.address.clone(),
            SHARED_CONTEXT.directory.as_str(),
            SHARED_CONTEXT.ohttp_keys.clone(),
        )
        .expect("constructor on test vector should not fail")
        .build()
        .save(&persister)
        .expect("Persister shouldn't fail");

        let short_expiration = Duration::from_secs(60);
        let with_short_expiration = ReceiverBuilder::new(
            SHARED_CONTEXT.address.clone(),
            SHARED_CONTEXT.directory.as_str(),
            SHARED_CONTEXT.ohttp_keys.clone(),
        )
        .expect("constructor on test vector should not fail")
        .with_expiration(short_expiration)
        .build()
        .save(&persister)
        .expect("Persister shouldn't fail");

        assert_ne!(
            with_short_expiration.session_context.expiration,
            with_default_expiration.session_context.expiration
        );
        assert!(
            with_short_expiration.session_context.expiration
                < with_default_expiration.session_context.expiration
        );
    }

    #[test]
    fn test_v2_pj_uri() {
        let uri =
            Receiver { state: Initialized {}, session_context: SHARED_CONTEXT.clone() }.pj_uri();
        assert_ne!(uri.extras().pj_param().endpoint().as_str(), EXAMPLE_URL);
        assert_eq!(uri.extras().output_substitution(), OutputSubstitution::Disabled);
    }

    #[test]
    /// Ensures output substitution is disabled for v1 proposals in v2 logic.
    fn test_unchecked_from_payload_disables_output_substitution_for_v1() {
        let base64 = ORIGINAL_PSBT;
        let query = "v=1";
        let payload = format!("{base64}\n{query}");
        let receiver = Receiver { state: Initialized {}, session_context: SHARED_CONTEXT.clone() };
        let proposal = receiver
            .unchecked_from_payload(&payload, Version::One)
            .expect("unchecked_from_payload should parse valid v1 PSBT payload");
        assert_eq!(proposal.params.output_substitution, OutputSubstitution::Disabled);
    }

    #[test]
    fn test_getting_psbt_to_sign() {
        let provisional_proposal = ProvisionalProposal {
            psbt_context: PsbtContext {
                payjoin_psbt: PARSED_PAYJOIN_PROPOSAL.clone(),
                original_psbt: PARSED_ORIGINAL_PSBT.clone(),
            },
        };
        let receiver =
            Receiver { state: provisional_proposal, session_context: SHARED_CONTEXT.clone() };
        let psbt = receiver.psbt_to_sign();
        assert_eq!(psbt, PARSED_PAYJOIN_PROPOSAL.clone());
    }

    #[test]
    fn test_builder_with_amount() {
        let persister = InMemoryPersister::default();
        let amount = Amount::from_sat(100_000);
        let receiver = ReceiverBuilder::new(
            SHARED_CONTEXT.address.clone(),
            SHARED_CONTEXT.directory.as_str(),
            SHARED_CONTEXT.ohttp_keys.clone(),
        )
        .expect("constructor on test vector should not fail")
        .with_amount(amount)
        .build()
        .save(&persister)
        .expect("Persister shouldn't fail");

        assert_eq!(receiver.session_context.amount, Some(amount));

        let receiver = ReceiverBuilder::new(
            SHARED_CONTEXT.address.clone(),
            SHARED_CONTEXT.directory.as_str(),
            SHARED_CONTEXT.ohttp_keys.clone(),
        )
        .expect("constructor on test vector should not fail")
        .build()
        .save(&persister)
        .expect("Persister shouldn't fail");

        assert_eq!(receiver.session_context.amount, None);
    }

    /// A builder offering the post-quantum layer at the directory of
    /// [`crate::ohttp::test::gateway`], and that directory's gateway.
    fn pq_builder() -> (ohttp::Server, PqReceiverBuilder) {
        let (gateway, ohttp_keys) = crate::ohttp::test::gateway();
        let builder = ReceiverBuilder(SessionContext { ohttp_keys, ..SHARED_CONTEXT.clone() })
            .with_post_quantum();
        (gateway, builder)
    }

    /// A session offering the post-quantum layer, and its directory's gateway.
    pub(crate) fn pq_session() -> (ohttp::Server, SessionContext) {
        let (gateway, builder) = pq_builder();
        (gateway, builder.session_context)
    }

    /// A directory that refuses the key message with a client error status will refuse it again,
    /// so the error is fatal.
    #[test]
    fn process_key_response_refused_is_fatal() -> Result<(), BoxError> {
        use crate::ohttp::test::answer_classic;
        use crate::ohttp::DirectoryResponseError;

        let (gateway, builder) = pq_builder();
        let (request, ohttp_ctx) = builder.create_key_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&gateway, &request.body, 400, &[]);
        let err = builder
            .process_key_response(&response, ohttp_ctx)
            .expect_err("a refused key message is a fatal error");
        assert!(!err.is_ohttp_decapsulation_failure());
        assert!(matches!(
            err,
            ProtocolError::V2(SessionError(InternalSessionError::DirectoryResponse(
                DirectoryResponseError::UnexpectedStatusCode(http::StatusCode::BAD_REQUEST)
            )))
        ));
        Ok(())
    }

    /// A key mailbox holding a different key message would not give a sender this session's key,
    /// so a conflict is fatal.
    #[test]
    fn process_key_response_conflict_is_fatal() -> Result<(), BoxError> {
        use crate::ohttp::test::answer_classic;

        let (gateway, builder) = pq_builder();
        let (request, ohttp_ctx) = builder.create_key_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&gateway, &request.body, 409, &[]);
        let err = builder
            .process_key_response(&response, ohttp_ctx)
            .expect_err("a conflicting key message is a fatal error");
        assert!(matches!(
            err,
            ProtocolError::V2(SessionError(InternalSessionError::DirectoryResponse(
                DirectoryResponseError::UnexpectedStatusCode(http::StatusCode::CONFLICT)
            )))
        ));
        Ok(())
    }

    /// A response the relay corrupted says nothing about the key message, so the same one can be
    /// posted again through another relay.
    #[test]
    fn process_key_response_retries_relay_corruption() -> Result<(), BoxError> {
        use crate::ohttp::test::{answer_classic, relay_corruptions};

        let (gateway, mut builder) = pq_builder();
        let key_message = builder.key_message.clone();
        for corrupt in relay_corruptions() {
            let (request, ohttp_ctx) = builder.create_key_request(EXAMPLE_URL)?;
            let (_, response) = answer_classic(&gateway, &request.body, 200, &[]);
            builder = match builder.process_key_response(&corrupt(response), ohttp_ctx)? {
                PqKeyPostStep::Retry(builder, error) => {
                    assert!(error.is_ohttp_decapsulation_failure(), "{error}");
                    builder
                }
                PqKeyPostStep::Stored(_) => panic!("the response can't be read"),
            };
            assert_eq!(builder.key_message, key_message);
        }
        Ok(())
    }

    /// After a server error the same key message can be posted again, and once it is stored the
    /// session starts and replays as `Initialized` with a URI that offers the post-quantum layer.
    #[test]
    fn process_key_response_retries_server_error() -> Result<(), BoxError> {
        use crate::ohttp::test::answer_classic;
        use crate::ohttp::DirectoryResponseError;

        let (gateway, builder) = pq_builder();
        let key_message = builder.key_message.clone();
        let (request, ohttp_ctx) = builder.create_key_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&gateway, &request.body, 503, &[]);
        let builder = match builder.process_key_response(&response, ohttp_ctx)? {
            PqKeyPostStep::Retry(builder, error) => {
                assert!(!error.is_ohttp_decapsulation_failure());
                assert!(matches!(
                    error,
                    ProtocolError::V2(SessionError(InternalSessionError::DirectoryResponse(
                        DirectoryResponseError::UnexpectedStatusCode(
                            http::StatusCode::SERVICE_UNAVAILABLE
                        )
                    )))
                ));
                builder
            }
            PqKeyPostStep::Stored(_) => panic!("a server error did not store the key message"),
        };
        assert_eq!(builder.key_message, key_message);

        let (request, ohttp_ctx) = builder.create_key_request(EXAMPLE_URL)?;
        let (inner, response) = answer_classic(&gateway, &request.body, 200, &[]);
        let session_context = builder.session_context.clone();
        let initialized = match builder.process_key_response(&response, ohttp_ctx)? {
            PqKeyPostStep::Stored(initialized) => initialized,
            PqKeyPostStep::Retry(_, e) => panic!("the key message was stored: {e}"),
        };
        assert_eq!(inner.control().method(), Some(&b"POST"[..]));
        let key_mailbox =
            crate::pq::key_mailbox_id(session_context.receiver_key.public_key()).to_string();
        let path = inner.control().path().expect("a request has a path");
        assert!(path.ends_with(key_mailbox.as_bytes()));
        assert_eq!(inner.content(), key_message);

        let persister = InMemoryPersister::default();
        let receiver = initialized.save(&persister)?;
        assert_eq!(receiver.session_context, session_context);
        assert!(receiver.pj_uri().to_string().contains("-PQ1"));
        assert_eq!(replay_event_log(&persister)?.0, ReceiveSession::Initialized(receiver));
        Ok(())
    }

    /// The amount, expiration and maximum fee rate set on the builder before the post-quantum
    /// layer reach the session that storing the key message starts.
    #[test]
    fn stored_key_message_keeps_builder_settings() -> Result<(), BoxError> {
        use crate::ohttp::test::answer_classic;

        let (gateway, ohttp_keys) = crate::ohttp::test::gateway();
        let amount = Amount::from_sat(21_000);
        let max_fee_rate = FeeRate::from_sat_per_vb_u32(7);
        let builder = ReceiverBuilder(SessionContext { ohttp_keys, ..SHARED_CONTEXT.clone() })
            .with_amount(amount)
            .with_max_fee_rate(max_fee_rate)
            .with_expiration(Duration::from_secs(600));
        let expiration = builder.0.expiration;
        let builder = builder.with_post_quantum();
        let (request, ohttp_ctx) = builder.create_key_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&gateway, &request.body, 200, &[]);
        let receiver = match builder.process_key_response(&response, ohttp_ctx)? {
            PqKeyPostStep::Stored(initialized) => initialized.save(&InMemoryPersister::default())?,
            PqKeyPostStep::Retry(_, e) => panic!("the key message was stored: {e}"),
        };
        assert_eq!(receiver.session_context.amount, Some(amount));
        assert_eq!(receiver.session_context.max_fee_rate, max_fee_rate);
        assert_eq!(receiver.session_context.expiration, expiration);
        assert!(receiver.session_context.pq.is_some());
        Ok(())
    }

    /// An expired session has no use for its key message.
    #[test]
    fn create_key_request_expired() {
        let (_, mut builder) = pq_builder();
        builder.session_context.expiration =
            Time::from_now(Duration::ZERO).expect("now is a valid time");
        let err = builder.create_key_request(EXAMPLE_URL).err().expect("the session has expired");
        assert_eq!(err.to_string(), "session expired");
    }

    /// The session's receiver key is the internal key tweaked to commit to the ML-KEM key, so a
    /// sender holding only it can open the key message.
    #[test]
    fn with_post_quantum_tweaks_receiver_key() -> Result<(), BoxError> {
        let (_, builder) = pq_builder();
        let session_context = &builder.session_context;
        let pq = session_context.pq.as_ref().expect("the session offers the post-quantum layer");
        let receiver_key = session_context.receiver_key.public_key();

        let ek = crate::pq::open_key_message(&builder.key_message, receiver_key)?
            .expect("the key message holds an ML-KEM-768 key");
        assert_eq!(ek, pq.mlkem_key.encapsulation_key());
        Ok(())
    }

    /// The key message shows its internal key to anyone holding the URI, so each post-quantum
    /// session takes a fresh one. Otherwise two URIs from clones of one builder, or a classic URI
    /// and a post-quantum URI from it, would share a key and could be linked.
    #[test]
    fn with_post_quantum_takes_a_fresh_internal_key() -> Result<(), BoxError> {
        let builder = ReceiverBuilder(SHARED_CONTEXT.clone());
        let internal_key = |pq: PqReceiverBuilder| {
            crate::pq::key_message_internal_key(
                &pq.key_message,
                pq.session_context.receiver_key.public_key(),
            )
        };
        let first = internal_key(builder.clone().with_post_quantum())?;
        let second = internal_key(builder.clone().with_post_quantum())?;
        assert_ne!(first, second);
        assert_ne!(&first, builder.0.receiver_key.public_key());
        assert_ne!(&second, builder.0.receiver_key.public_key());
        Ok(())
    }

    /// A post-quantum Message A makes every reply of the session post-quantum, live and when the
    /// session is replayed through serde from its event log.
    #[test]
    fn process_pq_message_a() -> Result<(), BoxError> {
        use crate::ohttp::test::answer_classic;
        use crate::persist::SessionPersister;

        let (gateway, session_context) = pq_session();
        let persister = InMemoryPersister::default();
        persister.save_event(SessionEvent::Created(session_context.clone()))?;
        let receiver = Receiver { state: Initialized {}, session_context: session_context.clone() };
        let (request, ohttp_ctx) = receiver.create_poll_request(EXAMPLE_URL)?;

        let receiver_key = session_context.receiver_key.public_key();
        let ek = session_context.pq.as_ref().expect("post-quantum").mlkem_key.encapsulation_key();
        let reply = HpkeKeyPair::gen_keypair();
        let body = crate::pq::message_a_body(&PARSED_ORIGINAL_PSBT.serialize(), QUERY_PARAMS)?;
        let (message_a, reply_secret) = crate::pq::encrypt_message_a(
            body,
            reply.public_key(),
            receiver_key,
            &ek,
            [1; 32],
            &mut hpke::rand_core::OsRng,
        )?;
        let (_, response) = answer_classic(&gateway, &request.body, 200, &message_a);

        let unchecked = match receiver.process_response(&response, ohttp_ctx).save(&persister)? {
            OptionalTransitionOutcome::Progress(unchecked) => unchecked,
            OptionalTransitionOutcome::Stasis(_) => panic!("the mailbox holds a Message A"),
        };
        assert_eq!(unchecked.state.original.psbt, PARSED_ORIGINAL_PSBT.clone());
        assert_eq!(unchecked.session_context.reply_key.as_ref(), Some(reply.public_key()));
        let message_b = unchecked
            .session_context
            .encrypt_reply(b"reply".to_vec())?
            .expect("the sender gave a reply key");
        let opened = crate::pq::decrypt_message_b(
            &message_b,
            &reply_secret,
            receiver_key,
            reply.secret_key(),
        )?;
        assert_eq!(&opened[..5], b"reply");

        // InMemoryPersister keeps Rust values, so replay from events that went through JSON.
        let restored = InMemoryPersister::<SessionEvent>::default();
        for event in persister.load()? {
            restored.save_event(serde_json::from_str(&serde_json::to_string(&event)?)?)?;
        }
        let (replayed, _) = replay_event_log(&restored)?;
        assert_eq!(replayed, ReceiveSession::UncheckedOriginalPayload(unchecked));
        Ok(())
    }

    /// A BIP 78 request body: the base64 Original PSBT and the query parameters, in plaintext.
    fn bip78_body() -> Vec<u8> { format!("{ORIGINAL_PSBT}\n{QUERY_PARAMS}").into_bytes() }

    /// A session offering the post-quantum layer refuses a plaintext BIP 78 body and closes.
    #[test]
    fn pq_session_refuses_bip78_body() -> Result<(), BoxError> {
        use crate::ohttp::test::answer_classic;

        let (gateway, session_context) = pq_session();
        let receiver = Receiver { state: Initialized {}, session_context };
        let (request, ohttp_ctx) = receiver.create_poll_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&gateway, &request.body, 200, &bip78_body());

        let persister = InMemoryPersister::default();
        let err = receiver
            .process_response(&response, ohttp_ctx)
            .save(&persister)
            .expect_err("a post-quantum session refuses a BIP 78 body");
        assert!(err.is_fatal(), "{err:?}");
        assert!(matches!(
            err.api_error_ref(),
            Some(ProtocolError::V2(SessionError(InternalSessionError::Bip78Refused)))
        ));
        assert_events(&persister, &[SessionEvent::Closed(SessionOutcome::Aborted)], true);
        Ok(())
    }

    /// A classic session still accepts a plaintext BIP 78 body.
    #[test]
    fn classic_session_accepts_bip78_body() -> Result<(), BoxError> {
        let unchecked = poll_classic_mailbox(&bip78_body())?;
        assert_eq!(unchecked.state.original.psbt, PARSED_ORIGINAL_PSBT.clone());
        assert_eq!(unchecked.session_context.reply_key, None);
        Ok(())
    }

    /// Poll a classic session and answer with a mailbox holding `body`.
    fn poll_classic_mailbox(body: &[u8]) -> Result<Receiver<UncheckedOriginalPayload>, BoxError> {
        let persister = InMemoryPersister::default();
        match process_classic_mailbox(body)?.save(&persister)? {
            OptionalTransitionOutcome::Progress(unchecked) => Ok(unchecked),
            OptionalTransitionOutcome::Stasis(_) => panic!("the mailbox holds an Original PSBT"),
        }
    }

    /// Poll a classic session and process the answer of a mailbox holding `body`.
    fn process_classic_mailbox(
        body: &[u8],
    ) -> Result<
        MaybeFatalTransitionWithNoResults<
            SessionEvent,
            Receiver<UncheckedOriginalPayload>,
            Receiver<Initialized>,
            ProtocolError,
        >,
        BoxError,
    > {
        let receiver = receiver(Initialized {});
        let (request, ohttp_ctx) = receiver.create_poll_request(EXAMPLE_URL)?;
        let mut message = bhttp::Message::response(bhttp::StatusCode::OK);
        message.write_content(body);
        let mut bhttp = Vec::new();
        message.write_bhttp(bhttp::Mode::KnownLength, &mut bhttp)?;
        let response = payjoin_test_utils::ohttp_gateway_response(&request.body, &bhttp);
        Ok(receiver.process_response(&response, ohttp_ctx))
    }

    /// A Message A that leaves out `v` is still v2, so output substitution stays enabled.
    #[test]
    fn message_a_without_v_is_v2() -> Result<(), BoxError> {
        let reply = HpkeKeyPair::gen_keypair();
        let body = format!("{ORIGINAL_PSBT}\n{QUERY_PARAMS}").into_bytes();
        let message_a = crate::hpke::encrypt_message_a(
            body,
            reply.public_key(),
            SHARED_CONTEXT.receiver_key.public_key(),
        )?;

        let unchecked = poll_classic_mailbox(&message_a)?;
        assert_eq!(unchecked.session_context.reply_key.as_ref(), Some(reply.public_key()));
        let params = &unchecked.state.original.params;
        assert_eq!(params.v, Version::Two);
        assert_eq!(params.output_substitution, OutputSubstitution::Enabled);
        Ok(())
    }

    /// Arriving encrypted makes a Message A v2, but does not make an unknown `v` acceptable: the
    /// receiver still refuses it as `version-unsupported` and closes the session.
    #[test]
    fn message_a_with_unknown_v_is_refused() -> Result<(), BoxError> {
        let reply = HpkeKeyPair::gen_keypair();
        let body = format!("{ORIGINAL_PSBT}\nv=3&{QUERY_PARAMS}").into_bytes();
        let message_a = crate::hpke::encrypt_message_a(
            body,
            reply.public_key(),
            SHARED_CONTEXT.receiver_key.public_key(),
        )?;

        let persister = InMemoryPersister::default();
        let err = process_classic_mailbox(&message_a)?
            .save(&persister)
            .expect_err("an unknown version is refused");
        assert!(err.is_fatal(), "{err:?}");
        let api_error = err.api_error().expect("the refusal is an api error");
        assert_eq!(JsonReply::from(&api_error).to_json()["errorCode"], "version-unsupported");
        assert_events(&persister, &[SessionEvent::Closed(SessionOutcome::Aborted)], true);
        Ok(())
    }

    /// A plaintext body is BIP 78 even when it claims `v=2`, so output substitution is disabled.
    #[test]
    fn bip78_body_claiming_v2_is_v1() -> Result<(), BoxError> {
        let body = format!("{ORIGINAL_PSBT}\nv=2&{QUERY_PARAMS}").into_bytes();

        let unchecked = poll_classic_mailbox(&body)?;
        assert_eq!(unchecked.session_context.reply_key, None);
        let params = &unchecked.state.original.params;
        assert_eq!(params.v, Version::One);
        assert_eq!(params.output_substitution, OutputSubstitution::Disabled);
        Ok(())
    }

    #[test]
    fn cancel_initialized_closes_session() {
        let persister = InMemoryPersister::<SessionEvent>::default();
        receiver(Initialized {}).cancel().save(&persister).expect("save should succeed");

        assert_events(&persister, &[SessionEvent::Closed(SessionOutcome::Aborted)], true);
    }

    #[test]
    fn cancel_unchecked_original_payload_closes_session() {
        let original = OriginalPayload::new(PARSED_ORIGINAL_PSBT.clone(), Params::default());
        let persister = InMemoryPersister::<SessionEvent>::default();
        receiver(UncheckedOriginalPayload { original })
            .cancel()
            .save(&persister)
            .expect("save should succeed");

        assert_events(&persister, &[SessionEvent::Closed(SessionOutcome::Aborted)], true);
    }

    #[test]
    fn cancel_has_fallback_enters_pending_fallback() {
        let original = OriginalPayload::new(PARSED_ORIGINAL_PSBT.clone(), Params::default());
        let expected_tx = PARSED_ORIGINAL_PSBT.clone().extract_tx_unchecked_fee_rate();
        let persister = InMemoryPersister::<SessionEvent>::default();
        let pending_fallback = receiver(MaybeInputsOwned { original })
            .cancel()
            .save(&persister)
            .expect("save should succeed");

        assert_eq!(pending_fallback.fallback_tx(), &expected_tx);
        assert_events(&persister, &[SessionEvent::Cancelled], false);
    }

    #[test]
    fn cancel_replyable_error_with_fallback_enters_pending_fallback() {
        let expected_tx = mock_fallback_tx();
        let persister = InMemoryPersister::<SessionEvent>::default();
        let pending_fallback = receiver(HasReplyableError {
            error_reply: mock_err(),
            fallback_tx: Some(expected_tx.clone()),
        })
        .cancel()
        .save(&persister)
        .expect("save should succeed")
        .expect("pending fallback should be returned");

        assert_eq!(pending_fallback.fallback_tx(), &expected_tx);
        assert_events(&persister, &[SessionEvent::Cancelled], false);
    }

    #[test]
    fn cancel_replyable_error_without_fallback_closes_session() {
        let persister = InMemoryPersister::<SessionEvent>::default();
        let pending_fallback =
            receiver(HasReplyableError { error_reply: mock_err(), fallback_tx: None })
                .cancel()
                .save(&persister)
                .expect("save should succeed");

        assert!(pending_fallback.is_none());
        assert_events(&persister, &[SessionEvent::Closed(SessionOutcome::Aborted)], true);
    }

    #[test]
    fn replaying_cancel_event_sequences_reaches_expected_states() {
        let original = OriginalPayload::new(PARSED_ORIGINAL_PSBT.clone(), Params::default());
        let expected_tx = PARSED_ORIGINAL_PSBT.clone().extract_tx_unchecked_fee_rate();
        let replyable_error = mock_err();

        let test_cases = vec![
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::Closed(SessionOutcome::Aborted),
                ],
                ReceiveSession::Closed(SessionOutcome::Aborted),
            ),
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::RetrievedOriginalPayload {
                        original: original.clone(),
                        reply_key: None,
                    },
                    SessionEvent::Closed(SessionOutcome::Aborted),
                ],
                ReceiveSession::Closed(SessionOutcome::Aborted),
            ),
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::RetrievedOriginalPayload {
                        original: original.clone(),
                        reply_key: None,
                    },
                    SessionEvent::CheckedBroadcastSuitability(),
                    SessionEvent::Cancelled,
                ],
                ReceiveSession::PendingFallback(Receiver {
                    state: PendingFallback { fallback_tx: expected_tx.clone() },
                    session_context: SHARED_CONTEXT.clone(),
                }),
            ),
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::RetrievedOriginalPayload {
                        original: original.clone(),
                        reply_key: None,
                    },
                    SessionEvent::CheckedBroadcastSuitability(),
                    SessionEvent::GotReplyableError(replyable_error.clone()),
                    SessionEvent::Cancelled,
                ],
                ReceiveSession::PendingFallback(Receiver {
                    state: PendingFallback { fallback_tx: expected_tx.clone() },
                    session_context: SHARED_CONTEXT.clone(),
                }),
            ),
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::RetrievedOriginalPayload {
                        original: original.clone(),
                        reply_key: None,
                    },
                    SessionEvent::CheckedBroadcastSuitability(),
                    SessionEvent::ProtocolFailed,
                ],
                ReceiveSession::PendingFallback(Receiver {
                    state: PendingFallback { fallback_tx: expected_tx.clone() },
                    session_context: SHARED_CONTEXT.clone(),
                }),
            ),
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::RetrievedOriginalPayload {
                        original: original.clone(),
                        reply_key: None,
                    },
                    SessionEvent::CheckedBroadcastSuitability(),
                    SessionEvent::GotReplyableError(replyable_error.clone()),
                    SessionEvent::ProtocolFailed,
                ],
                ReceiveSession::PendingFallback(Receiver {
                    state: PendingFallback { fallback_tx: expected_tx },
                    session_context: SHARED_CONTEXT.clone(),
                }),
            ),
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::RetrievedOriginalPayload {
                        original: original.clone(),
                        reply_key: None,
                    },
                    SessionEvent::GotReplyableError(replyable_error.clone()),
                    SessionEvent::Closed(SessionOutcome::Aborted),
                ],
                ReceiveSession::Closed(SessionOutcome::Aborted),
            ),
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::RetrievedOriginalPayload {
                        original: original.clone(),
                        reply_key: None,
                    },
                    SessionEvent::CheckedBroadcastSuitability(),
                    SessionEvent::Cancelled,
                    SessionEvent::Closed(SessionOutcome::Aborted),
                ],
                ReceiveSession::Closed(SessionOutcome::Aborted),
            ),
            (
                vec![
                    SessionEvent::Created(SHARED_CONTEXT.clone()),
                    SessionEvent::RetrievedOriginalPayload { original, reply_key: None },
                    SessionEvent::CheckedBroadcastSuitability(),
                    SessionEvent::ProtocolFailed,
                    SessionEvent::Closed(SessionOutcome::Aborted),
                ],
                ReceiveSession::Closed(SessionOutcome::Aborted),
            ),
        ];

        for (events, expected_state) in test_cases {
            let persister = InMemoryPersister::<SessionEvent>::default();
            for event in events {
                persister.save_event(event).expect("save should succeed");
            }
            let (state, _) = replay_event_log(&persister).expect("replay should succeed");
            assert_eq!(state, expected_state);
        }
    }

    #[test]
    fn replaying_replyable_error_from_unchecked_captures_no_fallback() {
        let state = unchecked_proposal_v2_from_test_vector();
        let error = mock_err();
        let session = ReceiveSession::UncheckedOriginalPayload(Receiver {
            state,
            session_context: SHARED_CONTEXT.clone(),
        });

        let replayed = session
            .process_event(SessionEvent::GotReplyableError(error.clone()))
            .expect("replyable error should replay");

        match replayed {
            ReceiveSession::HasReplyableError(receiver) => {
                assert_eq!(receiver.state.error_reply, error);
                assert_eq!(receiver.state.fallback_tx, None);
            }
            other => panic!("Expected HasReplyableError, got {other:?}"),
        }
    }

    #[test]
    fn replaying_replyable_error_from_initialized_captures_no_fallback() {
        let error = mock_err();
        let session = ReceiveSession::Initialized(Receiver {
            state: Initialized {},
            session_context: SHARED_CONTEXT.clone(),
        });

        let replayed = session
            .process_event(SessionEvent::GotReplyableError(error.clone()))
            .expect("replyable error should replay");

        match replayed {
            ReceiveSession::HasReplyableError(receiver) => {
                assert_eq!(receiver.state.error_reply, error);
                assert_eq!(receiver.state.fallback_tx, None);
            }
            other => panic!("Expected HasReplyableError, got {other:?}"),
        }
    }

    #[test]
    fn replaying_replyable_error_from_replyable_error_carries_some_fallback() {
        let expected_fallback = mock_fallback_tx();
        let error = mock_err();
        let session = ReceiveSession::HasReplyableError(Receiver {
            state: HasReplyableError {
                error_reply: mock_err(),
                fallback_tx: Some(expected_fallback.clone()),
            },
            session_context: SHARED_CONTEXT.clone(),
        });

        let replayed = session
            .process_event(SessionEvent::GotReplyableError(error.clone()))
            .expect("replyable error should replay");

        match replayed {
            ReceiveSession::HasReplyableError(receiver) => {
                assert_eq!(receiver.state.error_reply, error);
                assert_eq!(receiver.state.fallback_tx, Some(expected_fallback));
            }
            other => panic!("Expected HasReplyableError, got {other:?}"),
        }
    }

    #[test]
    fn replaying_replyable_error_from_replyable_error_carries_no_fallback() {
        let error = mock_err();
        let session = ReceiveSession::HasReplyableError(Receiver {
            state: HasReplyableError { error_reply: mock_err(), fallback_tx: None },
            session_context: SHARED_CONTEXT.clone(),
        });

        let replayed = session
            .process_event(SessionEvent::GotReplyableError(error.clone()))
            .expect("replyable error should replay");

        match replayed {
            ReceiveSession::HasReplyableError(receiver) => {
                assert_eq!(receiver.state.error_reply, error);
                assert_eq!(receiver.state.fallback_tx, None);
            }
            other => panic!("Expected HasReplyableError, got {other:?}"),
        }
    }
}
