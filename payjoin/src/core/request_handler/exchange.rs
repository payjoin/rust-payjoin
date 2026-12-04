//! One request through an OHTTP relay and the processing of the
//! directory's response.
//!
//! [`RelayExchange`] is implemented for each session typestate that talks
//! to the directory. A caller drives it through the relays of a
//! [`DirectoryHandle`](super::DirectoryHandle) in turn: it calls
//! [`RelayExchange::create_request`] for a relay, sends the request, and
//! hands the response to [`RelayExchange::process`], which consumes the
//! state and hands it back on a transient rejection so the next relay can
//! be tried.
//!
//! With the `io` feature, `RequestHandler::post` runs that loop. Without
//! it, an application with its own HTTP client runs the same loop itself
//! using these sans-IO pieces.
use std::fmt;

use bitcoin::Psbt;

use crate::persist::{OptionalTransitionOutcome, PersistedError, SessionPersister};
use crate::receive::v2::{
    HasReplyableError, Initialized, Monitor, PayjoinProposal, PendingFallback, Receiver,
    UncheckedOriginalPayload,
};
use crate::send::v2::{PollingForProposal, Sender, WithReplyKey};
use crate::{OhttpResponse, Request, Url};

pub(crate) mod sealed {
    /// Restricts [`super::RelayExchange`] to the session typestates in this
    /// crate.
    pub trait Sealed {}

    /// A request-construction error that can report session expiry.
    pub trait Expiring {
        /// Only the `io` relay loop needs this; without `io` it exists to
        /// keep `RelayExchange` the same across features.
        #[cfg_attr(not(feature = "io"), allow(dead_code))]
        fn expired(&self) -> bool;
    }

    impl Expiring for crate::send::v2::CreateRequestError {
        fn expired(&self) -> bool { self.is_expired() }
    }

    impl Expiring for crate::receive::v2::CreateRequestError {
        fn expired(&self) -> bool { self.is_expired() }
    }
}

/// The result of a session processing a directory response received via a
/// relay.
#[derive(Debug)]
pub enum Processed<S, T, E> {
    /// The session accepted the response. The relay delivered it.
    Done(T),
    /// The session rejected the response but can be retried from `S`.
    /// Nothing was persisted, so try the next relay.
    Transient(S, String),
    /// The session rejected the response and persisted a fatal outcome.
    ///
    /// A relay can cause this by forging a correctly sized body that fails
    /// OHTTP decapsulation, so it counts against the relay, but no other
    /// relay is tried since the session has already moved on.
    Fatal(E),
    /// Persisting the outcome failed, so the session state is unknown. This
    /// says nothing about the relay.
    Storage(E),
}

impl<S, T, A, St, Es> From<Result<T, PersistedError<A, St, Es, S>>>
    for Processed<S, T, PersistedError<A, St, Es, S>>
where
    A: std::error::Error,
    St: std::error::Error,
    Es: fmt::Debug,
    S: fmt::Debug,
{
    fn from(result: Result<T, PersistedError<A, St, Es, S>>) -> Self {
        match result {
            Ok(output) => Processed::Done(output),
            Err(e) if e.is_fatal() => Processed::Fatal(e),
            Err(e) => {
                let message = e.to_string();
                match e.into_transient_state() {
                    Ok(state) => Processed::Transient(state, message),
                    Err(e) => Processed::Storage(e),
                }
            }
        }
    }
}

/// A session typestate that sends one request through an OHTTP relay and
/// processes the directory's response, persisting the outcome with `P`.
///
/// This trait is sealed: it is implemented for every session typestate
/// that talks to the directory and cannot be implemented elsewhere.
pub trait RelayExchange<P>: Sized + sealed::Sealed {
    /// What [`Self::create_request`] hands to [`Self::process`] to decrypt
    /// the response.
    type Ctx;
    /// What the session yields once it accepts a response.
    type Output;
    /// The error returned when the session rejects a response fatally or
    /// persisting its outcome fails.
    type Error: std::error::Error;
    /// The error returned when the request cannot be built.
    type CreateRequestError: std::error::Error + Send + Sync + 'static + sealed::Expiring;

    /// The payjoin directory carrying this session.
    fn directory(&self) -> &Url;

    /// Build the request to send through `ohttp_relay`.
    fn create_request(
        &self,
        ohttp_relay: &Url,
    ) -> Result<(Request, Self::Ctx), Self::CreateRequestError>;

    /// Process the response `body` and persist the outcome.
    fn process(
        self,
        body: &[u8],
        ctx: Self::Ctx,
        persister: &P,
    ) -> Processed<Self, Self::Output, Self::Error>;
}

/// The outcome of sending a session's request through the relays.
#[derive(Debug)]
pub enum RelayOutcome<S, T, E> {
    /// The session accepted a response.
    Done(T),
    /// No relay produced a response the session accepted, and at least one
    /// rejection was transient. Retry later from this state.
    Transient(S),
    /// The session expired before a request could be built.
    Expired,
    /// The session failed fatally, or persisting its outcome failed.
    Failed(E),
}

/// Implement [`RelayExchange`] for a session state whose `$create` method
/// builds the request and whose `$process` method handles the response.
/// `$api_error` and `$error_state` are the error and fatal state of the
/// transition that `$process` returns.
macro_rules! impl_relay_exchange {
    (
        $state:ty,
        $event:ty,
        $output:ty,
        $api_error:ty,
        $error_state:ty,
        $create_error:ty,
        $create:ident,
        $process:ident
    ) => {
        impl sealed::Sealed for $state {}

        impl<P> RelayExchange<P> for $state
        where
            P: SessionPersister<SessionEvent = $event>,
        {
            type Ctx = OhttpResponse;
            type Output = $output;
            type Error = PersistedError<$api_error, P::InternalStorageError, $error_state, $state>;
            type CreateRequestError = $create_error;

            fn directory(&self) -> &Url { <$state>::directory(self) }

            fn create_request(
                &self,
                ohttp_relay: &Url,
            ) -> Result<(Request, OhttpResponse), $create_error> {
                self.$create(ohttp_relay.as_str())
            }

            fn process(
                self,
                body: &[u8],
                ctx: OhttpResponse,
                persister: &P,
            ) -> Processed<Self, Self::Output, Self::Error> {
                self.$process(body, ctx).save(persister).into()
            }
        }
    };
}

impl_relay_exchange!(
    Sender<WithReplyKey>,
    crate::send::v2::SessionEvent,
    Sender<PollingForProposal>,
    crate::send::v2::DecapsulationError,
    (),
    crate::send::v2::CreateRequestError,
    create_v2_post_request,
    process_response
);
impl_relay_exchange!(
    Sender<PollingForProposal>,
    crate::send::v2::SessionEvent,
    OptionalTransitionOutcome<Psbt, Sender<PollingForProposal>>,
    crate::send::ResponseError,
    (),
    crate::send::v2::CreateRequestError,
    create_poll_request,
    process_response
);
impl_relay_exchange!(
    Receiver<Initialized>,
    crate::receive::v2::SessionEvent,
    OptionalTransitionOutcome<Receiver<UncheckedOriginalPayload>, Receiver<Initialized>>,
    crate::receive::ProtocolError,
    (),
    crate::receive::v2::CreateRequestError,
    create_poll_request,
    process_response
);
impl_relay_exchange!(
    Receiver<PayjoinProposal>,
    crate::receive::v2::SessionEvent,
    Receiver<Monitor>,
    crate::receive::ProtocolError,
    Receiver<PendingFallback>,
    crate::receive::v2::CreateRequestError,
    create_post_request,
    process_response
);
impl_relay_exchange!(
    Receiver<HasReplyableError>,
    crate::receive::v2::SessionEvent,
    Option<Receiver<PendingFallback>>,
    crate::receive::ProtocolError,
    Receiver<PendingFallback>,
    crate::receive::v2::CreateRequestError,
    create_error_request,
    process_error_response
);
