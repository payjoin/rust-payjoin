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
//! ## Post-quantum layer
//! A URI may offer BIP 77's post-quantum layer. To use it, fetch the receiver's keys with
//! [`PqKeyFetch`] before step 2, and pass them to [`SenderBuilder::with_pq_keys`]. A sender that
//! doesn't fetch the keys pays such a URI as classic BIP 77.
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
pub use pq_keys::{PqKeyFetch, PqKeyFetchStep, PqKeys};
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
use crate::ohttp::{ohttp_encapsulate, process_get_res, process_post_res, OhttpResponse, Posted};
use crate::persist::{
    MaybeFatalTransition, MaybeSuccessTransitionWithNoResults, NextStateTransition,
    TerminalTransition,
};
use crate::pq::ReplySecret;
use crate::uri::v2::PjParam;
use crate::{HpkeKeyPair, IntoUrl, PjUri, Request};

mod error;
mod pq_keys;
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
    pq_keys: Option<PqKeys>,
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
            pq_keys: None,
        }
    }

    /// Use BIP 77's post-quantum layer in this session, with the receiver's keys from a
    /// [`PqKeyFetch`].
    ///
    /// The Message A that carries the Original PSBT then has the ML-KEM-768 layer inside its
    /// secp256k1 HPKE encryption. The receiver's replies are secp256k1 HPKE encryptions keyed with
    /// a secret exported from that layer. A session built without this call is classic, also when
    /// the URI offers the layer. Keys passed in a later call replace those of an earlier one.
    ///
    /// The session can't be downgraded: a classic reply fails it. To pay as classic instead, start
    /// from a new [`SenderBuilder`].
    ///
    /// Fails if the keys were checked against the receiver key of another URI.
    pub fn with_pq_keys(self, keys: PqKeys) -> Result<SenderBuilder, BuildSenderError> {
        if &keys.receiver_key != self.pj_param.receiver_pubkey() {
            return Err(InternalBuildSenderError::PqKeysMismatch.into());
        }
        Ok(Self { pq_keys: Some(keys), ..self })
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
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields a
    /// [`Sender<WithReplyKey>`].
    pub fn build_recommended(
        self,
        min_fee_rate: FeeRate,
    ) -> Result<NextStateTransition<SessionEvent, Sender<WithReplyKey>>, BuildSenderError> {
        let psbt_ctx =
            self.psbt_ctx_builder.build_recommended(min_fee_rate, self.output_substitution)?;
        Self::v2_transition_from_psbt_ctx(self.pj_param, psbt_ctx, self.pq_keys)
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
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields a
    /// [`Sender<WithReplyKey>`].
    pub fn build_with_additional_fee(
        self,
        max_fee_contribution: bitcoin::Amount,
        change_index: Option<usize>,
        min_fee_rate: FeeRate,
        clamp_fee_contribution: bool,
    ) -> Result<NextStateTransition<SessionEvent, Sender<WithReplyKey>>, BuildSenderError> {
        let psbt_ctx = self.psbt_ctx_builder.build_with_additional_fee(
            max_fee_contribution,
            change_index,
            min_fee_rate,
            clamp_fee_contribution,
            self.output_substitution,
        )?;
        Self::v2_transition_from_psbt_ctx(self.pj_param, psbt_ctx, self.pq_keys)
    }

    /// Perform Payjoin without incentivizing the payee to cooperate.
    ///
    /// While it's generally better to offer some contribution some users may wish not to.
    /// This function disables contribution.
    ///
    /// Returns a [`NextStateTransition`] that, once successfully persisted, yields a
    /// [`Sender<WithReplyKey>`].
    pub fn build_non_incentivizing(
        self,
        min_fee_rate: FeeRate,
    ) -> Result<NextStateTransition<SessionEvent, Sender<WithReplyKey>>, BuildSenderError> {
        let psbt_ctx = self
            .psbt_ctx_builder
            .build_non_incentivizing(min_fee_rate, self.output_substitution)?;
        Self::v2_transition_from_psbt_ctx(self.pj_param, psbt_ctx, self.pq_keys)
    }

    /// Helper function that takes a V1 sender build result and wraps it in a V2 Sender,
    /// returning the appropriate state transition.
    fn v2_transition_from_psbt_ctx(
        pj_param: PjParam,
        psbt_ctx: PsbtContext,
        pq_keys: Option<PqKeys>,
    ) -> Result<NextStateTransition<SessionEvent, Sender<WithReplyKey>>, BuildSenderError> {
        let sender = Sender::new(pj_param, psbt_ctx, pq_keys)
            .map_err(InternalBuildSenderError::PqMessageA)?;
        Ok(NextStateTransition::success(
            SessionEvent::Created(Box::new(sender.session_context.clone())),
            sender,
        ))
    }
}

mod sealed {
    pub trait State {}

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
    /// Present when the session uses BIP 77's post-quantum layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pq: Option<SenderPq>,
}

fn full_relay_url(
    pj_param: &PjParam,
    ohttp_relay: impl IntoUrl,
) -> Result<Url, InternalCreateRequestError> {
    let relay_base = ohttp_relay.into_url().map_err(InternalCreateRequestError::Url)?;

    // Only reveal scheme and authority to the relay
    let directory_base =
        pj_param.endpoint().join("/").map_err(|e| InternalCreateRequestError::Url(e.into()))?;

    // Append that information as a path to the relay URL
    relay_base
        .join(&format!("/{directory_base}"))
        .map_err(|e| InternalCreateRequestError::Url(e.into()))
}

/// The receiver's ML-KEM-768 encapsulation key, as checked against the URI's receiver key, with
/// the seed of this sender's ML-KEM encapsulation to that key and the reply secret that Message A
/// exports.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SenderPq {
    ek: Vec<u8>,
    /// Drawn when the session is created and stored with the keys. It must not be derived from any
    /// secp256k1 secret: whoever recovers such a secret could then recompute the ML-KEM shared
    /// secret and open the post-quantum layer.
    encapsulation_seed: [u8; 32],
    /// The PSK of every reply to this session's Message A. It is computed from Message A when the
    /// session is created and stored, so opening a reply never depends on rebuilding Message A.
    reply_secret: ReplySecret,
}

impl SenderPq {
    /// The state of a new session to the holder of `keys`, with a fresh encapsulation seed, for
    /// the Message A that carries `body` and `reply_pk`.
    fn new(
        keys: PqKeys,
        body: Vec<u8>,
        reply_pk: &crate::HpkePublicKey,
        receiver_pk: &crate::HpkePublicKey,
    ) -> Result<Self, crate::hpke::HpkeError> {
        use hpke::rand_core::RngCore;

        let mut encapsulation_seed = [0; 32];
        hpke::rand_core::OsRng.fill_bytes(&mut encapsulation_seed);
        let (_, reply_secret) =
            seeded_message_a(&keys.ek, encapsulation_seed, body, reply_pk, receiver_pk)?;
        Ok(Self { ek: keys.ek, encapsulation_seed, reply_secret })
    }

    /// Message A, whose inner layer is the same on every call so that any copy the receiver
    /// reads exports [`SenderPq::reply_secret`].
    fn encrypt_message_a(
        &self,
        body: Vec<u8>,
        reply_pk: &crate::HpkePublicKey,
        receiver_pk: &crate::HpkePublicKey,
    ) -> Result<(Vec<u8>, ReplySecret), crate::hpke::HpkeError> {
        seeded_message_a(&self.ek, self.encapsulation_seed, body, reply_pk, receiver_pk)
    }
}

/// A post-quantum Message A whose ML-KEM encapsulation randomness comes from `seed`, `body` and
/// `reply_pk`.
fn seeded_message_a(
    ek: &[u8],
    seed: [u8; 32],
    body: Vec<u8>,
    reply_pk: &crate::HpkePublicKey,
    receiver_pk: &crate::HpkePublicKey,
) -> Result<(Vec<u8>, ReplySecret), crate::hpke::HpkeError> {
    crate::pq::encrypt_message_a(body, reply_pk, receiver_pk, ek, seed, &mut hpke::rand_core::OsRng)
}

/// Leaves out the encapsulation seed, which opens the post-quantum layer of this session's
/// Message A to whoever reads it, and the reply secret.
impl std::fmt::Debug for SenderPq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderPq").finish_non_exhaustive()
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
    WithReplyKey(Sender<WithReplyKey>),
    PollingForProposal(Sender<PollingForProposal>),
    PendingFallback(Sender<PendingFallback>),
    Closed(SessionOutcome),
}

impl SendSession {
    fn new(session_context: SessionContext) -> Self {
        SendSession::WithReplyKey(Sender { state: WithReplyKey, session_context })
    }

    fn process_event(
        self,
        event: SessionEvent,
    ) -> Result<SendSession, ReplayError<Self, SessionEvent>> {
        match (self, event) {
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

/// Initial state, ready to post the Original PSBT to the Payjoin Directory.
///
/// See [`Sender<WithReplyKey>`] for further documentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithReplyKey;

/// The initial typestate of a Payjoin v2 sender session.
///
/// After building the sender with [`SenderBuilder`], post the Original PSBT to the Payjoin
/// Directory: build a request with [`Sender<WithReplyKey>::create_v2_post_request`], then pass
/// the response to [`Sender<WithReplyKey>::process_response`] to advance to
/// [`Sender<PollingForProposal>`].
impl Sender<WithReplyKey> {
    fn new(
        pj_param: PjParam,
        psbt_ctx: PsbtContext,
        pq_keys: Option<PqKeys>,
    ) -> Result<Self, crate::hpke::HpkeError> {
        let HpkeKeyPair(reply_key, reply_pk) = HpkeKeyPair::gen_keypair();
        let pq = match pq_keys {
            Some(keys) => Some(SenderPq::new(
                keys,
                pq_message_a_body(&psbt_ctx)?,
                &reply_pk,
                pj_param.receiver_pubkey(),
            )?),
            None => None,
        };
        Ok(Sender {
            state: WithReplyKey,
            session_context: SessionContext { pj_param, psbt_ctx, reply_key, pq },
        })
    }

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

        let psbt_ctx = &self.session_context.psbt_ctx;
        let body = match &self.session_context.pq {
            Some(_) => pq_message_a_body(psbt_ctx).map_err(InternalCreateRequestError::Hpke)?,
            None => {
                let mut sanitized_psbt = psbt_ctx.original_psbt.clone();
                clear_unneeded_fields(&mut sanitized_psbt);
                serialize_v2_body(
                    &sanitized_psbt,
                    psbt_ctx.output_substitution,
                    psbt_ctx.fee_contribution,
                    psbt_ctx.min_fee_rate,
                )?
            }
        };
        let (request, ohttp_ctx) = extract_request(&self.session_context, ohttp_relay, body)?;
        Ok((request, ohttp_ctx))
    }

    /// Process the Payjoin directory response to the posted Original PSBT.
    ///
    /// This function decapsulates the response using the provided OHTTP context. A
    /// successful encapsulated response status indicates that the Original PSBT has been
    /// accepted. So does `409 Conflict`, which means the receiver's mailbox already holds a
    /// message, such as one from an earlier post whose response was lost, so the sender keeps
    /// polling. Otherwise, it returns an error with the encapsulated response status code.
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
            Ok(Posted::Stored | Posted::Conflict) => {}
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

pub(crate) fn extract_request(
    session_context: &SessionContext,
    ohttp_relay: impl IntoUrl,
    body: Vec<u8>,
) -> Result<(Request, OhttpResponse), CreateRequestError> {
    let reply_pk = HpkeKeyPair::from_secret_key(&session_context.reply_key).1;
    let receiver_pk = session_context.pj_param.receiver_pubkey();
    let body = match &session_context.pq {
        Some(pq) => pq.encrypt_message_a(body, &reply_pk, receiver_pk).map(|(body, _)| body),
        None => encrypt_message_a(body, &reply_pk, receiver_pk),
    }
    .map_err(InternalCreateRequestError::Hpke)?;

    let (body, ohttp_ctx) = ohttp_encapsulate(
        session_context.pj_param.ohttp_keys(),
        "POST",
        session_context.pj_param.endpoint().as_str(),
        Some(&body),
    )
    .map_err(InternalCreateRequestError::OhttpEncapsulation)?;
    let full_relay_url = full_relay_url(&session_context.pj_param, ohttp_relay)?;
    tracing::debug!("ohttp_relay_url: {full_relay_url:?}");
    let request = Request::new_v2(&full_relay_url, &body);
    Ok((request, ohttp_ctx))
}

/// The body of a post-quantum Message A: the Original PSBT, cleared of the fields the receiver
/// doesn't need, in binary form, followed by the query string.
fn pq_message_a_body(psbt_ctx: &PsbtContext) -> Result<Vec<u8>, crate::hpke::HpkeError> {
    let mut sanitized_psbt = psbt_ctx.original_psbt.clone();
    clear_unneeded_fields(&mut sanitized_psbt);
    crate::pq::message_a_body(
        &sanitized_psbt.serialize(),
        &v2_query_params(
            psbt_ctx.output_substitution,
            psbt_ctx.fee_contribution,
            psbt_ctx.min_fee_rate,
        ),
    )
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
        let body = match &self.session_context.pq {
            // A poll body is never decrypted. It takes the shape of a fresh Message A so that a
            // poll looks like any other request, and its randomness comes from a fresh seed, not
            // the session seed.
            Some(pq) => {
                use hpke::rand_core::RngCore;

                let mut seed = [0; 32];
                hpke::rand_core::OsRng.fill_bytes(&mut seed);
                crate::pq::encrypt_message_a(
                    Vec::new(),
                    &reply_pk,
                    receiver_pk,
                    &pq.ek,
                    seed,
                    &mut hpke::rand_core::OsRng,
                )
                .map(|(message_a, _)| message_a)
            }
            None => encrypt_message_a(Vec::new(), &reply_pk, receiver_pk),
        }
        .map_err(InternalCreateRequestError::Hpke)?;
        let (body, ohttp_ctx) = ohttp_encapsulate(
            self.session_context.pj_param.ohttp_keys(),
            "GET",
            url.as_str(),
            Some(&body),
        )
        .map_err(InternalCreateRequestError::OhttpEncapsulation)?;

        Ok((
            Request::new_v2(&full_relay_url(&self.session_context.pj_param, ohttp_relay)?, &body),
            ohttp_ctx,
        ))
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
                crate::pq::decrypt_message_b(&body, &pq.reply_secret, &receiver_pk, reply_sk),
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

    use super::pq_keys::test::offering_pj_param;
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

    /// A conflict means the receiver's mailbox already holds a message, such as the Original
    /// PSBT from an earlier post whose response was lost, so the sender goes on to poll.
    #[test]
    fn conflict_response_to_original_psbt_polls() -> Result<(), BoxError> {
        let expiration = Time::from_now(Duration::from_secs(60))?;
        let sender = create_sender_context(expiration)?;
        let (req, ctx) = sender.create_v2_post_request(EXAMPLE_URL)?;
        let response =
            ohttp_gateway_status_response(&req.body, http::StatusCode::CONFLICT.as_u16());
        let persister = InMemoryPersister::default();

        sender.process_response(&response, ctx).save(&persister)?;

        let inner = persister.inner.lock().expect("Shouldn't be poisoned");
        assert_eq!(inner.events, vec![SessionEvent::PostedOriginalPsbt()]);
        assert!(!inner.is_closed);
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
            .pj_uri();
        let req_ctx = SenderBuilder::new(PARSED_ORIGINAL_PSBT.clone(), pj_uri.clone())
            .build_recommended(FeeRate::BROADCAST_MIN)
            .expect("build on test vector should succeed")
            .save(&InMemoryPersister::default())
            .expect("sender should succeed");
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
            .expect("sender should succeed");
        assert_eq!(
            req_ctx.session_context.psbt_ctx.output_substitution,
            OutputSubstitution::Enabled
        );
        let req_ctx = SenderBuilder::new(PARSED_ORIGINAL_PSBT.clone(), pj_uri.clone())
            .build_with_additional_fee(Amount::ZERO, Some(0), FeeRate::BROADCAST_MIN, false)
            .expect("build on test vector should succeed")
            .save(&InMemoryPersister::default())
            .expect("sender should succeed");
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
            .expect("sender should succeed");
        assert_eq!(
            req_ctx.session_context.psbt_ctx.output_substitution,
            OutputSubstitution::Disabled
        );
    }

    /// A sender whose URI offers the post-quantum layer, built with the keys of a receiver that
    /// holds the returned secret keys.
    fn pq_sender(
        persister: &InMemoryPersister<SessionEvent>,
    ) -> Result<(Sender<WithReplyKey>, HpkeKeyPair, crate::pq::MlKemSecretKey), BoxError> {
        let receiver = HpkeKeyPair::gen_keypair();
        let mlkem_key = crate::pq::MlKemSecretKey::generate();
        let keys =
            PqKeys { receiver_key: receiver.1.clone(), ek: mlkem_key.encapsulation_key().to_vec() };
        let expiration = Time::from_now(Duration::from_secs(60))?;
        let sender = pq_uri_builder(&receiver.1, expiration)?
            .with_pq_keys(keys)?
            .build_with_additional_fee(Amount::from_sat(182), Some(0), FeeRate::ZERO, false)?
            .save(persister)?;
        Ok((sender, receiver, mlkem_key))
    }

    /// A builder for [`PARSED_ORIGINAL_PSBT`] and a URI that offers the post-quantum layer.
    fn pq_uri_builder(
        receiver_key: &crate::HpkePublicKey,
        expiration: Time,
    ) -> Result<SenderBuilder, BoxError> {
        let address = Address::from_str("2N47mmrWXsNBvQR6k78hWJoTji57zXwNcU7")?.assume_checked();
        let pj_param = offering_pj_param(receiver_key.clone(), expiration);
        Ok(SenderBuilder::from_parts(PARSED_ORIGINAL_PSBT.clone(), &pj_param, &address, None))
    }

    /// A session built with the receiver's keys posts a post-quantum Message A and opens the
    /// post-quantum Message B that answers it, also when it is replayed from its event log in
    /// between.
    #[test]
    fn session_with_pq_keys_is_post_quantum() -> Result<(), BoxError> {
        use payjoin_test_utils::PARSED_PAYJOIN_PROPOSAL;

        use crate::ohttp::test::{answer_classic, gateway};
        use crate::persist::OptionalTransitionOutcome;

        let (gateway, _) = gateway();
        let persister = InMemoryPersister::default();
        let (sender, receiver, mlkem_key) = pq_sender(&persister)?;

        let (request, ctx) = sender.create_v2_post_request(EXAMPLE_URL)?;
        let (post, response) = answer_classic(&gateway, &request.body, 200, &[]);
        let (body, reply_pk, reply_secret) =
            crate::pq::decrypt_message_a(post.content(), &receiver.0, &mlkem_key)?;
        let (psbt, _) = crate::pq::split_message_a_body(&body).expect("a length and a PSBT");
        assert_eq!(Psbt::deserialize(psbt)?.unsigned_tx, PARSED_ORIGINAL_PSBT.unsigned_tx);
        let reply_secret = reply_secret.expect("the message is post-quantum");
        let sender = sender.process_response(&response, ctx).save(&persister)?;

        let (replayed, _) = replay_event_log(&persister)?;
        assert_eq!(replayed, SendSession::PollingForProposal(sender));
        let sender = match replayed {
            SendSession::PollingForProposal(sender) => sender,
            other => panic!("expected PollingForProposal, got {other:?}"),
        };
        let message_b = crate::pq::encrypt_message_b(
            PARSED_PAYJOIN_PROPOSAL.serialize(),
            &reply_secret,
            &receiver,
            &reply_pk,
            &mut hpke::rand_core::OsRng,
        )?;
        let (request, ctx) = sender.create_poll_request(EXAMPLE_URL)?;
        let (_, response) = answer_classic(&gateway, &request.body, 200, &message_b);
        match sender.process_response(&response, ctx).save(&persister)? {
            OptionalTransitionOutcome::Progress(proposal) =>
                assert_eq!(proposal.unsigned_tx, PARSED_PAYJOIN_PROPOSAL.unsigned_tx),
            OptionalTransitionOutcome::Stasis(_) => panic!("the proposal is there"),
        }
        Ok(())
    }

    /// Each session draws its own encapsulation seed, even for the same keys and Message A.
    #[test]
    fn each_session_draws_a_fresh_seed() -> Result<(), BoxError> {
        let receiver_pk = HpkeKeyPair::gen_keypair().1;
        let reply_pk = HpkeKeyPair::gen_keypair().1;
        let keys = PqKeys {
            receiver_key: receiver_pk.clone(),
            ek: crate::pq::MlKemSecretKey::generate().encapsulation_key().to_vec(),
        };
        let new = || SenderPq::new(keys.clone(), b"body".to_vec(), &reply_pk, &receiver_pk);
        let (first, second) = (new()?, new()?);
        assert_ne!(first.encapsulation_seed, [0; 32]);
        assert_ne!(first.encapsulation_seed, second.encapsulation_seed);
        assert_ne!(first.reply_secret, second.reply_secret);
        Ok(())
    }

    /// The reply secret stored when the session is created is the one that the posted
    /// Message A exports, and the Created event persists it through serde.
    #[test]
    fn session_stores_the_reply_secret_of_its_message_a() -> Result<(), BoxError> {
        use crate::ohttp::test::{answer_classic, gateway};
        use crate::persist::SessionPersister;

        let (gateway, _) = gateway();
        let persister = InMemoryPersister::default();
        let (sender, receiver, mlkem_key) = pq_sender(&persister)?;
        let stored = sender.session_context.pq.as_ref().expect("post-quantum").reply_secret.clone();
        for _ in 0..2 {
            let (request, _) = sender.create_v2_post_request(EXAMPLE_URL)?;
            let (post, _) = answer_classic(&gateway, &request.body, 200, &[]);
            let (_, _, secret) =
                crate::pq::decrypt_message_a(post.content(), &receiver.0, &mlkem_key)?;
            assert_eq!(secret.as_ref(), Some(&stored));
        }
        // InMemoryPersister keeps Rust values, so replay from events that went through JSON.
        let restored = InMemoryPersister::<SessionEvent>::default();
        for event in persister.load()? {
            restored.save_event(serde_json::from_str(&serde_json::to_string(&event)?)?)?;
        }
        let (replayed, _) = replay_event_log(&restored)?;
        assert_eq!(replayed, SendSession::WithReplyKey(sender));
        Ok(())
    }

    /// A sender that doesn't pass keys pays a URI that offers the post-quantum layer as classic
    /// BIP 77, and its event log holds nothing for the layer but the URI's own parameter.
    #[test]
    fn session_without_pq_keys_is_classic() -> Result<(), BoxError> {
        let expiration = Time::from_now(Duration::from_secs(60))?;
        let persister = InMemoryPersister::default();
        let sender = pq_uri_builder(&HpkeKeyPair::gen_keypair().1, expiration)?
            .build_recommended(FeeRate::BROADCAST_MIN)?
            .save(&persister)?;
        let (request, _) = sender.create_v2_post_request(EXAMPLE_URL)?;
        assert_eq!(request.body.len(), crate::directory::ENCAPSULATED_MESSAGE_BYTES);
        let created = SessionEvent::Created(Box::new(sender.session_context.clone()));
        assert_eq!(serde_json::to_value(&created)?["Created"].get("pq"), None);
        let (replayed, _) = replay_event_log(&persister)?;
        assert_eq!(replayed, SendSession::WithReplyKey(sender));
        Ok(())
    }

    /// Keys checked against one URI can't be used for another.
    #[test]
    fn pq_keys_of_another_uri_are_refused() -> Result<(), BoxError> {
        let keys =
            PqKeys { receiver_key: HpkeKeyPair::gen_keypair().1, ek: vec![0; crate::pq::EK_BYTES] };
        let expiration = Time::from_now(Duration::from_secs(60))?;
        let error = pq_uri_builder(&HpkeKeyPair::gen_keypair().1, expiration)?
            .with_pq_keys(keys)
            .err()
            .expect("the keys are for another receiver key");
        assert_eq!(
            error.to_string(),
            BuildSenderError::from(InternalBuildSenderError::PqKeysMismatch).to_string()
        );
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

    /// `Debug` shows nothing of the encapsulation seed, which opens the post-quantum layer of the
    /// session's Message A, or of the reply secret, which has the same bytes here.
    #[test]
    fn sender_pq_debug_leaves_out_the_seed() {
        use bitcoin::hex::DisplayHex;

        let compact = |s: String| s.split_whitespace().collect::<String>();
        let seed = [0xa5; 32];
        let keys = SenderPq {
            ek: vec![0; crate::pq::EK_BYTES],
            encapsulation_seed: seed,
            reply_secret: crate::pq::ReplySecret::from_bytes([0xa5; 32]),
        };
        for debug in [format!("{keys:?}"), format!("{keys:#?}")].map(compact) {
            assert!(debug.starts_with("SenderPq"), "{debug}");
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
}
