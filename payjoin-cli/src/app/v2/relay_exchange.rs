//! One request through an OHTTP relay and the processing of the
//! directory's response.
//!
//! [`RelayExchange`] is implemented for each session state, and each exchange
//! before a session exists, that talks to the directory. `MailroomManager::post_via_relay` drives it through the
//! relays in turn: it calls `build` for a relay, sends the request, and hands
//! the response to `process`, which consumes the state and hands it back on
//! a transient rejection so the request can be retried.
use std::fmt;

use payjoin::bitcoin::Psbt;
use payjoin::persist::{NextStateTransition, OptionalTransitionOutcome, PersistedError};
use payjoin::receive::v2::{
    HasReplyableError, Initialized, Monitor, PayjoinProposal, PendingFallback, PqKeyPostStep,
    PqReceiverBuilder, Receiver, SessionEvent, UncheckedOriginalPayload,
};
use payjoin::send::v2::{
    PollingForProposal, PqKeyFetch, PqKeyFetchStep, PqKeys, Sender, WithReplyKey,
};
use payjoin::OhttpResponse;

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

fn append_error_sources(
    formatted: &mut String,
    mut source: Option<&(dyn std::error::Error + 'static)>,
) {
    while let Some(err) = source {
        formatted.push_str(": ");
        formatted.push_str(&err.to_string());
        source = err.source();
    }
}

/// Format an error together with its full `Error::source` chain.
fn format_error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut formatted = e.to_string();
    append_error_sources(&mut formatted, e.source());
    formatted
}

impl<S, T, E> Processed<S, T, E> {
    /// A response that left `state` as it was, for `error`. An exchange before
    /// a session exists persists nothing, so it has no [`PersistedError`] to
    /// convert.
    fn retry<A: std::error::Error + ResponseDecapsulation + 'static>(state: S, error: A) -> Self {
        let message = format_error_chain(&error);
        if error.decapsulation_failed() {
            Processed::DecapsulationFailure(state, message)
        } else {
            Processed::Transient(state, message)
        }
    }
}

/// Format a [`PersistedError`] together with its underlying API error source
/// chain. `PersistedError::fmt` embeds the top-level API error but does not
/// implement `Error::source`, so walking from `api_error.source()` appends the
/// remaining causes without repeating the top-level message.
fn format_persisted_error<A, St, Es, S>(e: &PersistedError<A, St, Es, S>) -> String
where
    A: std::error::Error,
    St: std::error::Error,
    Es: fmt::Debug,
    S: fmt::Debug,
{
    let mut formatted = e.to_string();
    append_error_sources(&mut formatted, e.api_error_ref().and_then(std::error::Error::source));
    formatted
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
                let message = format_persisted_error(&e);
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

/// The keys a sender builds its session with.
pub(crate) enum ReceiverKeys {
    PostQuantum(PqKeys),
    /// The receiver offers no keys that this client supports.
    Classic,
}

/// A receiver storing its post-quantum key message at the directory. Its
/// session, to be saved, comes back once the key message is stored.
impl RelayExchange for PqReceiverBuilder {
    type Persister = ();
    type Ctx = OhttpResponse;
    type Output = NextStateTransition<SessionEvent, Receiver<Initialized>>;
    type Error = payjoin::receive::ProtocolError;
    type BuildError = payjoin::receive::v2::CreateRequestError;

    fn build(&self, relay: &str) -> Result<(RelayRequest, OhttpResponse), Self::BuildError> {
        self.create_key_request(relay).map(|(req, ctx)| (req.into(), ctx))
    }

    fn process(
        self,
        body: &[u8],
        ctx: OhttpResponse,
        _: &(),
    ) -> Processed<Self, Self::Output, Self::Error> {
        match self.process_key_response(body, ctx) {
            Ok(PqKeyPostStep::Stored(session)) => Processed::Done(session),
            Ok(PqKeyPostStep::Retry(builder, e)) => Processed::retry(builder, e),
            Err(e) => Processed::Fatal(e),
        }
    }
}

impl RelayExchange for PqKeyFetch {
    type Persister = ();
    type Ctx = OhttpResponse;
    type Output = ReceiverKeys;
    type Error = payjoin::send::v2::DecapsulationError;
    type BuildError = payjoin::send::v2::CreateRequestError;

    fn build(&self, relay: &str) -> Result<(RelayRequest, OhttpResponse), Self::BuildError> {
        self.create_request(relay).map(|(req, ctx)| (req.into(), ctx))
    }

    fn process(
        self,
        body: &[u8],
        ctx: OhttpResponse,
        _: &(),
    ) -> Processed<Self, Self::Output, Self::Error> {
        match self.process_response(body, ctx) {
            Ok(PqKeyFetchStep::Ready(keys)) => Processed::Done(ReceiverKeys::PostQuantum(keys)),
            Ok(PqKeyFetchStep::UnsupportedSuite) => Processed::Done(ReceiverKeys::Classic),
            Ok(PqKeyFetchStep::Retry(e)) => Processed::retry(self, e),
            Err(e) => Processed::Fatal(e),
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

#[cfg(test)]
mod tests {
    use payjoin::bitcoin::{Address, Network, ScriptBuf};
    use payjoin::directory::ENCAPSULATED_MESSAGE_BYTES;
    use payjoin::persist::InMemoryPersister;
    use payjoin::receive::v2::{ReceiverBuilder, SessionEvent};
    use payjoin::OhttpKeys;
    use payjoin_test_utils::{ohttp_gateway_status_response, ohttp_key_config_bytes, EXAMPLE_URL};

    use super::*;

    #[test]
    fn persisted_error_formatting_includes_full_cause_chain_once() {
        let keys = OhttpKeys::decode(&ohttp_key_config_bytes()).expect("test keys should decode");
        let address = Address::p2wsh(&ScriptBuf::new(), Network::Regtest);
        let persister = InMemoryPersister::<SessionEvent>::default();
        let receiver = ReceiverBuilder::new(address, EXAMPLE_URL, keys)
            .expect("builder should accept example URL")
            .build()
            .save(&persister)
            .expect("in-memory persister is infallible");

        let (_req, ctx) = receiver.create_poll_request(EXAMPLE_URL).expect("valid poll request");
        let undersized = receiver.clone().process_response(&[0u8; 1], ctx).save(&persister);
        match Processed::from(undersized) {
            Processed::DecapsulationFailure(_, message) => {
                assert_eq!(
                    message,
                    format!(
                        "Transient error: Directory response error: Unexpected response size 1, expected {ENCAPSULATED_MESSAGE_BYTES} bytes"
                    )
                );
            }
            _ => panic!("undersized directory response should be a decapsulation failure"),
        }

        let (_req, ctx) = receiver.create_poll_request(EXAMPLE_URL).expect("valid poll request");
        let forged = receiver
            .clone()
            .process_response(&[0u8; ENCAPSULATED_MESSAGE_BYTES], ctx)
            .save(&persister);
        match Processed::from(forged) {
            Processed::DecapsulationFailure(_, message) => {
                assert!(
                    message.starts_with(
                        "Transient error: Directory response error: OHTTP Decapsulation Error: "
                    ),
                    "unexpected decapsulation failure chain: {message}"
                );
                assert_eq!(message.matches("Directory response error").count(), 1);
                assert_eq!(message.matches("OHTTP Decapsulation Error").count(), 1);
            }
            _ => panic!("forged directory response should be a decapsulation failure"),
        }

        let (req, ctx) = receiver.create_poll_request(EXAMPLE_URL).expect("valid poll request");
        let gateway_503 = ohttp_gateway_status_response(&req.body, 503);
        let transient = receiver.process_response(&gateway_503, ctx).save(&persister);
        match Processed::from(transient) {
            Processed::Transient(_, message) => {
                assert_eq!(
                    message,
                    "Transient error: Directory response error: Unexpected status code: 503 Service Unavailable"
                );
            }
            _ => panic!("503 directory response should be transient"),
        }

        let pq_builder = ReceiverBuilder::new(
            Address::p2wsh(&ScriptBuf::new(), Network::Regtest),
            EXAMPLE_URL,
            OhttpKeys::decode(&ohttp_key_config_bytes()).expect("test keys should decode"),
        )
        .expect("builder should accept example URL")
        .with_post_quantum();
        let (req, ctx) = pq_builder.build(EXAMPLE_URL).expect("valid PQ key post request");
        let gateway_503 = ohttp_gateway_status_response(&req.body, 503);
        match pq_builder.process(&gateway_503, ctx, &()) {
            Processed::Transient(_, message) => {
                assert_eq!(
                    message,
                    "Directory response error: Unexpected status code: 503 Service Unavailable"
                );
            }
            _ => panic!("503 PQ key post response should be transient"),
        }
    }
}
