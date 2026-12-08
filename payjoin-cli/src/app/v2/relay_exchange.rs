//! One request through an OHTTP relay and the processing of the
//! directory's response.
//!
//! [`RelayExchange`] is implemented for each session state that talks to
//! the directory. `MailroomManager::post_via_relay` drives it through the
//! relays in turn: it calls `build` for a relay, sends the request, and hands
//! the response to `process`, which consumes the state and hands it back on
//! a transient rejection so the request can be retried.
use std::convert::Infallible;
use std::fmt;

use payjoin::bitcoin::Psbt;
use payjoin::persist::{OptionalTransitionOutcome, PersistedError};
use payjoin::receive::v2::{
    HasReplyableError, Initialized, Monitor, PayjoinProposal, PendingFallback, PublishingPqKey,
    Receiver, ReceiverBuilder, UncheckedOriginalPayload,
};
use payjoin::send::v2::{FetchingPqKeys, PollingForProposal, Sender, WithReplyKey};
use payjoin::{DirectoryPqKeyConfig, OhttpResponse};

use crate::db::v2::{ReceiverPersister, SenderPersister};

/// A request-construction error that can report whether it was caused by
/// session expiry. Implemented by the sender/receiver request-building error
/// types so `post_via_relay` can hand expiry back to the caller (which owns the
/// typestate needed to react) instead of flattening it into `anyhow::Error`.
pub(crate) trait RequestExpiry {
    fn expired(&self) -> bool;
}

impl RequestExpiry for payjoin::send::v2::CreateRequestError {
    fn expired(&self) -> bool { self.is_expired() }
}

impl RequestExpiry for payjoin::receive::v2::CreateRequestError {
    fn expired(&self) -> bool { self.is_expired() }
}

/// An error from processing a directory response that can report whether
/// the response failed OHTTP decapsulation. The relay may have produced such
/// a response.
pub(crate) trait ResponseDecapsulation {
    fn decapsulation_failed(&self) -> bool;
}

impl ResponseDecapsulation for payjoin::send::v2::DecapsulationError {
    fn decapsulation_failed(&self) -> bool { self.is_ohttp_decapsulation_failure() }
}

impl ResponseDecapsulation for payjoin::send::ResponseError {
    fn decapsulation_failed(&self) -> bool { self.is_ohttp_decapsulation_failure() }
}

impl ResponseDecapsulation for payjoin::receive::ProtocolError {
    fn decapsulation_failed(&self) -> bool { self.is_ohttp_decapsulation_failure() }
}

/// An HTTP POST to send through an OHTTP relay.
pub(crate) struct RelayRequest {
    pub(crate) url: String,
    pub(crate) content_type: &'static str,
    pub(crate) body: Vec<u8>,
}

impl From<payjoin::Request> for RelayRequest {
    fn from(req: payjoin::Request) -> Self {
        RelayRequest { url: req.url, content_type: req.content_type, body: req.body }
    }
}

/// The result of a session processing a directory response.
pub(crate) enum Processed<S, T, E> {
    /// The session accepted the response.
    Done(T),
    /// The response failed OHTTP decapsulation, so the relay may have produced
    /// it. The session can be retried from `S` through another relay.
    DecapsulationFailure(S, String),
    /// The session rejected the directory's response but can be retried from
    /// `S` later.
    Transient(S, String),
    /// The session rejected the response and persisted a fatal outcome.
    Fatal(E),
    /// Persisting the outcome failed, so the session state is unknown.
    Storage(E),
}

impl<S, T, A, St, Es> From<Result<T, PersistedError<A, St, Es, S>>>
    for Processed<S, T, PersistedError<A, St, Es, S>>
where
    A: std::error::Error + ResponseDecapsulation,
    St: std::error::Error,
    Es: fmt::Debug,
    S: fmt::Debug,
{
    fn from(result: Result<T, PersistedError<A, St, Es, S>>) -> Self {
        match result {
            Ok(output) => Processed::Done(output),
            Err(e) if e.is_transient() => {
                let message = e.to_string();
                let decapsulation_failed =
                    e.api_error_ref().is_some_and(ResponseDecapsulation::decapsulation_failed);
                let state = e.transient_state().expect("transient error carries current state");
                if decapsulation_failed {
                    Processed::DecapsulationFailure(state, message)
                } else {
                    Processed::Transient(state, message)
                }
            }
            Err(e) if e.is_fatal() => Processed::Fatal(e),
            Err(e) => Processed::Storage(e),
        }
    }
}

/// A session state that sends one request through an OHTTP relay and
/// processes the directory's response.
pub(crate) trait RelayExchange: Sized {
    type Persister;
    /// What `build` hands to `process` to decrypt the response.
    type Ctx;
    type Output;
    type Error: fmt::Display;
    type BuildError: RequestExpiry + Into<anyhow::Error>;

    fn build(&self, relay: &str) -> Result<(RelayRequest, Self::Ctx), Self::BuildError>;

    fn process(
        self,
        body: &[u8],
        ctx: Self::Ctx,
        persister: &Self::Persister,
    ) -> Processed<Self, Self::Output, Self::Error>;
}

/// The outcome of [`MailroomManager::post_via_relay`](super::ohttp::MailroomManager::post_via_relay).
pub(crate) enum RelayOutcome<S: RelayExchange> {
    /// The session accepted a response.
    Done(S::Output),
    /// The session rejected the directory's response transiently, or every
    /// relay failed. Retry later from this state. The message says why.
    Transient(S, String),
    /// The session expired before a request could be built.
    Expired,
    /// The session failed fatally, or persisting its outcome failed.
    Failed(S::Error),
}

/// Implement [`RelayExchange`] for a session state whose `$build` method
/// creates the request and whose `$process` method handles the response.
/// `$api_error` and `$error_state` are the error and fatal state of the
/// transition that `$process` returns.
macro_rules! impl_relay_exchange {
    (
        $state:ty,
        $persister:ty,
        $output:ty,
        $api_error:ty,
        $error_state:ty,
        $build_error:ty,
        $build:ident,
        $process:ident
    ) => {
        impl RelayExchange for $state {
            type Persister = $persister;
            type Ctx = OhttpResponse;
            type Output = $output;
            type Error = PersistedError<$api_error, crate::db::error::Error, $error_state, $state>;
            type BuildError = $build_error;

            fn build(
                &self,
                relay: &str,
            ) -> std::result::Result<(RelayRequest, OhttpResponse), Self::BuildError> {
                self.$build(relay).map(|(req, ctx)| (req.into(), ctx))
            }

            fn process(
                self,
                body: &[u8],
                ctx: OhttpResponse,
                persister: &$persister,
            ) -> Processed<Self, Self::Output, Self::Error> {
                self.$process(body, ctx).save(persister).into()
            }
        }
    };
}

/// A receiver asking its directory whether it serves a post-quantum OHTTP
/// configuration. Nothing is persisted: the builder comes back offering the
/// post-quantum layer if it does, and unchanged if it doesn't.
pub(crate) struct PqConfigQuery(pub(crate) ReceiverBuilder);

impl RelayExchange for PqConfigQuery {
    type Persister = ();
    type Ctx = OhttpResponse;
    type Output = ReceiverBuilder;
    type Error = Infallible;
    type BuildError = payjoin::receive::v2::CreateRequestError;

    fn build(&self, relay: &str) -> Result<(RelayRequest, OhttpResponse), Self::BuildError> {
        self.0.create_pq_config_request(relay).map(|(req, ctx)| (req.into(), ctx))
    }

    fn process(
        self,
        body: &[u8],
        ctx: OhttpResponse,
        _: &(),
    ) -> Processed<Self, ReceiverBuilder, Infallible> {
        match self.0.clone().process_pq_config_response(body, ctx) {
            Ok(builder) => Processed::Done(builder),
            Err(e) => {
                let e = payjoin::receive::ProtocolError::V2(e);
                if e.is_ohttp_decapsulation_failure() {
                    Processed::DecapsulationFailure(self, e.to_string())
                } else {
                    Processed::Transient(self, e.to_string())
                }
            }
        }
    }
}

/// A sender asking the directory for its post-quantum OHTTP key
/// configurations, the first step of fetching the receiver's keys. Nothing
/// is persisted: the configurations are held for the second step only.
pub(crate) struct DirectoryPqKeyConfigQuery(pub(crate) Sender<FetchingPqKeys>);

impl RelayExchange for DirectoryPqKeyConfigQuery {
    type Persister = ();
    type Ctx = OhttpResponse;
    type Output = (Sender<FetchingPqKeys>, DirectoryPqKeyConfig);
    type Error = Infallible;
    type BuildError = payjoin::send::v2::CreateRequestError;

    fn build(&self, relay: &str) -> Result<(RelayRequest, OhttpResponse), Self::BuildError> {
        self.0.create_directory_pq_key_config_request(relay).map(|(req, ctx)| (req.into(), ctx))
    }

    fn process(
        self,
        body: &[u8],
        ctx: OhttpResponse,
        _: &(),
    ) -> Processed<Self, Self::Output, Infallible> {
        match self.0.process_directory_pq_key_config_response(body, ctx) {
            Ok(directory) => Processed::Done((self.0, directory)),
            Err(e) if e.is_ohttp_decapsulation_failure() =>
                Processed::DecapsulationFailure(self, e.to_string()),
            Err(e) => Processed::Transient(self, e.to_string()),
        }
    }
}

/// A sender asking for the receiver's key message, nested inside the
/// directory's post-quantum configuration, the second step of fetching the
/// receiver's keys.
pub(crate) struct PqKeyQuery<'a>(
    pub(crate) Sender<FetchingPqKeys>,
    pub(crate) &'a DirectoryPqKeyConfig,
);

impl RelayExchange for PqKeyQuery<'_> {
    type Persister = SenderPersister;
    type Ctx = OhttpResponse;
    type Output = OptionalTransitionOutcome<Sender<WithReplyKey>, Sender<FetchingPqKeys>>;
    type Error = PersistedError<
        payjoin::send::v2::DecapsulationError,
        crate::db::error::Error,
        (),
        Sender<FetchingPqKeys>,
    >;
    type BuildError = payjoin::send::v2::CreateRequestError;

    fn build(&self, relay: &str) -> Result<(RelayRequest, OhttpResponse), Self::BuildError> {
        self.0.create_pq_key_request(relay, self.1).map(|(req, ctx)| (req.into(), ctx))
    }

    fn process(
        self,
        body: &[u8],
        ctx: OhttpResponse,
        persister: &SenderPersister,
    ) -> Processed<Self, Self::Output, Self::Error> {
        let PqKeyQuery(sender, directory) = self;
        let processed: Processed<Sender<FetchingPqKeys>, _, _> =
            sender.process_pq_key_response(body, ctx, directory).save(persister).into();
        match processed {
            Processed::Done(outcome) => Processed::Done(outcome),
            Processed::DecapsulationFailure(sender, message) =>
                Processed::DecapsulationFailure(PqKeyQuery(sender, directory), message),
            Processed::Transient(sender, message) =>
                Processed::Transient(PqKeyQuery(sender, directory), message),
            Processed::Fatal(e) => Processed::Fatal(e),
            Processed::Storage(e) => Processed::Storage(e),
        }
    }
}

impl_relay_exchange!(
    Sender<WithReplyKey>,
    SenderPersister,
    Sender<PollingForProposal>,
    payjoin::send::v2::DecapsulationError,
    (),
    payjoin::send::v2::CreateRequestError,
    create_v2_post_request,
    process_response
);
impl_relay_exchange!(
    Sender<PollingForProposal>,
    SenderPersister,
    OptionalTransitionOutcome<Psbt, Sender<PollingForProposal>>,
    payjoin::send::ResponseError,
    (),
    payjoin::send::v2::CreateRequestError,
    create_poll_request,
    process_response
);
impl_relay_exchange!(
    Receiver<PublishingPqKey>,
    ReceiverPersister,
    Receiver<Initialized>,
    payjoin::receive::ProtocolError,
    (),
    payjoin::receive::v2::CreateRequestError,
    create_pq_key_request,
    process_pq_key_response
);
impl_relay_exchange!(
    Receiver<Initialized>,
    ReceiverPersister,
    OptionalTransitionOutcome<Receiver<UncheckedOriginalPayload>, Receiver<Initialized>>,
    payjoin::receive::ProtocolError,
    (),
    payjoin::receive::v2::CreateRequestError,
    create_poll_request,
    process_response
);
impl_relay_exchange!(
    Receiver<PayjoinProposal>,
    ReceiverPersister,
    Receiver<Monitor>,
    payjoin::receive::ProtocolError,
    Receiver<PendingFallback>,
    payjoin::receive::v2::CreateRequestError,
    create_post_request,
    process_response
);
impl_relay_exchange!(
    Receiver<HasReplyableError>,
    ReceiverPersister,
    Option<Receiver<PendingFallback>>,
    payjoin::receive::ProtocolError,
    Receiver<PendingFallback>,
    payjoin::receive::v2::CreateRequestError,
    create_error_request,
    process_error_response
);
