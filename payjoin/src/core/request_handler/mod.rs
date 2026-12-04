//! OHTTP relay selection and failover.
//!
//! [`RequestHandler`] holds the configured OHTTP relays. It is immutable once
//! built, so one handler can be shared across every session of an
//! application, whatever directory each session uses.
//!
//! No failures are remembered: every failure is assumed transient. Each
//! request tries relays in a fresh random order and gives up once all of
//! them have failed, so a relay that fails one request is still tried by the
//! next one, and no failure state needs clearing or expiring. An application
//! that wants to track relay health registers a [`RelayObserver`], which is
//! told the outcome of every attempt.
//!
//! Every failure counts against the relay that carried the request,
//! including an unexpected status or an oversized body that look like the
//! directory's fault. An honest, working relay only sees those when every
//! other relay does too, so a directory is not blamed until every relay has
//! failed. This keeps a single misbehaving relay from making a receiver give
//! up on a working directory.
//!
//! A relay counts as successful only once the session has accepted its
//! response: a relay that returns a success status with a truncated or
//! transiently rejected body counts as failing, and the next relay is tried.
//! See [`RelayExchange`] and [`Processed`].
//!
//! With the `io` feature, a relay that does not deliver its whole response
//! to a POST within 60 seconds fails too, so one that stalls cannot hold up
//! the request, as does one that sends a body longer than an OHTTP response
//! can be. BIP 77 says a directory should hold a poll on an empty mailbox
//! open for 30 seconds, so the limit leaves room for that and for the
//! relay's own latency. The OHTTP key fetch sets its own 10 second timeout.
//!
//! A session's directory is fixed: the receiver chooses it and embeds it in
//! the BIP21 URI at session creation, and both parties recover it from the
//! session on resume. Requests for a session go through a [`DirectoryHandle`]
//! obtained from [`RequestHandler::for_directory`], which binds that
//! directory once so relay selection can never be pointed at the wrong one.
//! With the `io` feature the handle also fetches OHTTP keys from its
//! directory, [`RequestHandler::post`] sends a session's requests to the
//! session's own directory, and [`RequestHandler::fetch_ohttp_keys_from`]
//! falls back across candidate directories when a receiver creates a new
//! session.
use std::fmt;
use std::sync::Arc;
#[cfg(feature = "io")]
use std::time::Duration;

use bitcoin::secp256k1::rand::seq::SliceRandom;
use bitcoin::secp256k1::rand::Rng;

use crate::Url;

mod exchange;
#[cfg(feature = "io")]
use exchange::sealed::Expiring;
pub use exchange::{Processed, RelayExchange, RelayOutcome};

/// How long one POST through a relay may take, from connecting until the
/// whole response has arrived, before the relay counts as failed.
///
/// BIP 77 says a directory should hold a poll on an empty mailbox open for
/// 30 seconds, so this leaves room for that and for the relay's own latency.
#[cfg(feature = "io")]
const RELAY_TIMEOUT: Duration = Duration::from_secs(60);

/// The size of every OHTTP response from a directory. A longer body cannot
/// be one, so reading stops there.
#[cfg(feature = "io")]
const MAX_RESPONSE_BYTES: usize = crate::directory::ENCAPSULATED_MESSAGE_BYTES;

/// Told the outcome of every request attempted through a relay.
///
/// [`RequestHandler`] keeps no record of failures itself. Implement this to
/// keep statistics, for example to spot relays to drop from the
/// configuration. Both methods default to doing nothing.
pub trait RelayObserver: Send + Sync {
    /// `relay` carried a request and the session accepted its response.
    fn relay_succeeded(&self, relay: &Url) { let _ = relay; }

    /// A request through `relay` failed with `error`.
    fn relay_failed(&self, relay: &Url, error: &dyn fmt::Display) { let _ = (relay, error); }
}

/// The configured OHTTP relays, shared across sessions.
///
/// Holds no mutable state, so it can be shared across tasks (for example
/// via `Arc`) without locking.
#[derive(Clone)]
pub struct RequestHandler {
    relays: Vec<Url>,
    observer: Option<Arc<dyn RelayObserver>>,
    #[cfg(feature = "_manual-tls")]
    cert_der: Option<Vec<u8>>,
    #[cfg(feature = "io")]
    relay_timeout: Duration,
}

impl fmt::Debug for RequestHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestHandler")
            .field("relays", &self.relays)
            .field("observer", &self.observer.is_some())
            .finish_non_exhaustive()
    }
}

impl RequestHandler {
    /// Deduplicates `relays` (preserving order) so uniform selection isn't
    /// skewed by a relay listed more than once.
    pub fn new(relays: Vec<Url>) -> Self {
        let mut deduped: Vec<Url> = Vec::new();
        for relay in relays {
            if !deduped.contains(&relay) {
                deduped.push(relay);
            }
        }
        Self {
            relays: deduped,
            observer: None,
            #[cfg(feature = "_manual-tls")]
            cert_der: None,
            #[cfg(feature = "io")]
            relay_timeout: RELAY_TIMEOUT,
        }
    }

    /// Report the outcome of every relay attempt to `observer`.
    pub fn with_observer(mut self, observer: impl RelayObserver + 'static) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    /// Use a DER-encoded certificate for local HTTPS connections.
    #[cfg(feature = "_manual-tls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "_manual-tls")))]
    pub fn with_cert_der(mut self, cert_der: Vec<u8>) -> Self {
        self.cert_der = Some(cert_der);
        self
    }

    /// Scope requests to the session directory `directory`.
    ///
    /// Take `directory` from the session itself
    /// ([`crate::uri::v2::PjParam::directory`],
    /// [`crate::send::v2::Sender::directory`] or
    /// [`crate::receive::v2::Receiver::directory`]), or, for a new receiver
    /// session, the directory the caller has chosen for it. It need not be
    /// known to this handler in advance.
    pub fn for_directory(&self, directory: Url) -> DirectoryHandle<'_> {
        DirectoryHandle { handler: self, directory, ohttp_keys: None }
    }

    /// Fetch OHTTP keys for a new receiver session, falling back across
    /// `directories`.
    ///
    /// Directories are tried in random order, each with its own relay
    /// failover, until one yields keys. A directory is passed over only once
    /// every relay has failed to fetch its keys. Returns that directory
    /// alongside its keys: the receiver embeds it in the BIP21 URI, and it
    /// carries the session from then on.
    #[cfg(feature = "io")]
    #[cfg_attr(docsrs, doc(cfg(feature = "io")))]
    pub async fn fetch_ohttp_keys_from<R: Rng>(
        &self,
        directories: &[Url],
        rng: &mut R,
    ) -> Result<(Url, crate::OhttpKeys), Error> {
        let mut directories = directories.to_vec();
        directories.shuffle(rng);
        for directory in directories {
            match self.for_directory(directory.clone()).fetch_ohttp_keys(rng).await {
                Ok(keys) => return Ok((directory, keys)),
                Err(e) => tracing::debug!("Directory {directory} unavailable: {e}"),
            }
        }
        Err(Error::NoDirectoriesAvailable)
    }

    /// Send `state`'s request to its session directory through the relays
    /// in random order until the session accepts a response, persisting the
    /// outcome with `persister`.
    ///
    /// The directory is taken from the session itself, so the request can
    /// never be routed with another session's directory in mind.
    ///
    /// A relay fails when the HTTP request fails, the body cannot be read,
    /// or the session rejects the response transiently, and the next relay
    /// is tried. A fatal rejection stops, since the session has already
    /// persisted it, and counts as a failure for the relay. A storage error
    /// stops without counting for or against the relay.
    ///
    /// Returns [`RelayOutcome::Transient`] when no relay produced a response
    /// the session accepted and at least one rejection was transient, and
    /// [`RelayOutcome::Expired`] when the session expired. Returns an error
    /// only if building the request fails for a reason other than expiry,
    /// or if every relay fails before reaching the session.
    #[cfg(feature = "io")]
    #[cfg_attr(docsrs, doc(cfg(feature = "io")))]
    pub async fn post<S, P, R>(
        &self,
        state: S,
        persister: &P,
        rng: &mut R,
    ) -> Result<RelayOutcome<S, S::Output, S::Error>, Error>
    where
        S: RelayExchange<P>,
        R: Rng,
    {
        let mailroom = self.for_directory(state.directory().clone());
        let relays = mailroom.relays(rng);
        mailroom.post_via(relays, state, persister).await
    }

    fn relay_succeeded(&self, relay: &Url) {
        if let Some(observer) = &self.observer {
            observer.relay_succeeded(relay);
        }
    }

    fn relay_failed(&self, relay: &Url, error: &dyn fmt::Display) {
        tracing::debug!("Request via relay {relay} failed: {error}");
        if let Some(observer) = &self.observer {
            observer.relay_failed(relay, error);
        }
    }

    #[cfg(feature = "io")]
    async fn fetch_via_relay(
        &self,
        relay: &Url,
        directory: &Url,
    ) -> Result<crate::OhttpKeys, crate::io::Error> {
        #[cfg(feature = "_manual-tls")]
        if let Some(cert_der) = self.cert_der.as_ref() {
            return crate::io::fetch_ohttp_keys_with_cert(
                relay.as_str(),
                directory.as_str(),
                cert_der,
            )
            .await;
        }
        crate::io::fetch_ohttp_keys(relay.as_str(), directory.as_str()).await
    }

    /// The HTTP client used to post session requests to relays.
    #[cfg(feature = "io")]
    fn http_client(&self) -> Result<reqwest::Client, crate::io::Error> {
        let builder = reqwest::Client::builder().http1_only();
        #[cfg(feature = "_manual-tls")]
        let builder = match self.cert_der.as_ref() {
            Some(cert_der) => builder
                .use_rustls_tls()
                .add_root_certificate(reqwest::tls::Certificate::from_der(cert_der)?),
            None => builder,
        };
        Ok(builder.build()?)
    }
}

/// A [`RequestHandler`] scoped to one session directory.
///
/// Cheap to create: obtain one per session (or per request) with
/// [`RequestHandler::for_directory`].
#[derive(Debug)]
pub struct DirectoryHandle<'a> {
    handler: &'a RequestHandler,
    directory: Url,
    ohttp_keys: Option<crate::OhttpKeys>,
}

impl DirectoryHandle<'_> {
    /// The session directory this handle reaches.
    pub fn directory(&self) -> &Url { &self.directory }

    /// Pin user-supplied OHTTP keys for this directory so
    /// [`DirectoryHandle::fetch_ohttp_keys`] returns them without contacting
    /// the directory.
    pub fn with_ohttp_keys(mut self, ohttp_keys: crate::OhttpKeys) -> Self {
        self.ohttp_keys = Some(ohttp_keys);
        self
    }

    /// The order in which to try relays for one request to this directory.
    ///
    /// A fresh uniform-random order on every call: try each relay in turn,
    /// moving to the next on a failure, and give up once the order is
    /// exhausted. Nothing is remembered between calls, so a relay that
    /// failed once is tried again by the next request.
    ///
    /// A relay equal to the directory is never included, since a server
    /// serving as both relay and directory rejects the self-loop request.
    ///
    /// This is the single relay selection path, so a future topology-aware
    /// ordering (for example AS-aware relay selection) lands here once.
    pub fn relays<R: Rng>(&self, rng: &mut R) -> Vec<Url> {
        let mut relays: Vec<Url> =
            self.handler.relays.iter().filter(|r| **r != self.directory).cloned().collect();
        relays.shuffle(rng);
        relays
    }

    /// Report that `relay` carried a request whose response the session
    /// accepted.
    ///
    /// For applications that drive [`RelayExchange`] with their own HTTP
    /// client; [`RequestHandler::post`] reports for itself.
    pub fn relay_succeeded(&self, relay: &Url) { self.handler.relay_succeeded(relay) }

    /// Report that a request through `relay` failed.
    ///
    /// For applications that drive [`RelayExchange`] with their own HTTP
    /// client; [`RequestHandler::post`] reports for itself.
    pub fn relay_failed(&self, relay: &Url, error: &dyn fmt::Display) {
        self.handler.relay_failed(relay, error)
    }

    /// Return the pinned OHTTP keys, or fetch them from this directory,
    /// failing over to the next relay on any error.
    ///
    /// Returns [`Error::AllRelaysFailed`] once every relay has failed, which
    /// may equally mean the directory is unreachable or misbehaving: the
    /// caller should then choose another directory.
    #[cfg(feature = "io")]
    #[cfg_attr(docsrs, doc(cfg(feature = "io")))]
    pub async fn fetch_ohttp_keys<R: Rng>(&self, rng: &mut R) -> Result<crate::OhttpKeys, Error> {
        if let Some(ohttp_keys) = &self.ohttp_keys {
            return Ok(ohttp_keys.clone());
        }
        let relays = self.relays(rng);
        self.fetch_ohttp_keys_via(relays).await
    }

    /// [`Self::fetch_ohttp_keys`], trying `relays` in the given order.
    #[cfg(feature = "io")]
    async fn fetch_ohttp_keys_via(&self, relays: Vec<Url>) -> Result<crate::OhttpKeys, Error> {
        let attempts = relays.len();
        let mut last_error = None;
        for relay in relays {
            match self.handler.fetch_via_relay(&relay, &self.directory).await {
                Ok(keys) => {
                    self.handler.relay_succeeded(&relay);
                    return Ok(keys);
                }
                Err(e) => {
                    self.handler.relay_failed(&relay, &ErrorChain(&e));
                    last_error = Some(e.into());
                }
            }
        }
        Err(Error::all_relays_failed(attempts, last_error))
    }

    /// [`RequestHandler::post`], trying `relays` in the given order.
    #[cfg(feature = "io")]
    async fn post_via<S, P>(
        &self,
        relays: Vec<Url>,
        mut state: S,
        persister: &P,
    ) -> Result<RelayOutcome<S, S::Output, S::Error>, Error>
    where
        S: RelayExchange<P>,
    {
        let http = self.handler.http_client().map_err(Error::HttpClient)?;
        let attempts = relays.len();
        let mut last_error = None;
        let mut transient = false;
        for relay in relays {
            let (req, ctx) = match state.create_request(&relay) {
                Ok(r) => r,
                Err(e) if e.expired() => return Ok(RelayOutcome::Expired),
                Err(e) => return Err(Error::CreateRequest(Box::new(e))),
            };
            let body = match post_request(&http, req, self.handler.relay_timeout).await {
                Ok(body) => body,
                Err(e) => {
                    self.handler.relay_failed(&relay, &ErrorChain(&e));
                    last_error = Some(e.into());
                    continue;
                }
            };
            match state.process(&body, ctx, persister) {
                Processed::Done(output) => {
                    self.handler.relay_succeeded(&relay);
                    return Ok(RelayOutcome::Done(output));
                }
                Processed::Transient(current, message) => {
                    self.handler.relay_failed(&relay, &message);
                    state = current;
                    transient = true;
                    last_error = Some(message.into());
                }
                // A relay can cause a fatal rejection by sending a body of
                // the right size that fails OHTTP decapsulation, which the
                // session treats as fatal. A rejection from the directory or
                // the other party lands on whichever relay was picked at
                // random, so it spreads across the relays and does not
                // single one out.
                Processed::Fatal(e) => {
                    self.handler.relay_failed(&relay, &e);
                    return Ok(RelayOutcome::Failed(e));
                }
                // A local storage error says nothing about the relay.
                Processed::Storage(e) => return Ok(RelayOutcome::Failed(e)),
            }
        }
        if transient {
            return Ok(RelayOutcome::Transient(state));
        }
        Err(Error::all_relays_failed(attempts, last_error))
    }
}

/// POST `req` and read the whole response body, giving up after `timeout`.
#[cfg(feature = "io")]
async fn post_request(
    http: &reqwest::Client,
    req: crate::Request,
    timeout: Duration,
) -> Result<Vec<u8>, PostError> {
    let response = http
        .post(req.url)
        .header(http::header::CONTENT_TYPE, req.content_type)
        .body(req.body)
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| PostError::Http(e.into()))?;
    if !response.status().is_success() {
        return Err(PostError::Http(crate::io::Error::UnexpectedStatusCode(response.status())));
    }
    read_limited_body(response).await
}

/// Read `response`'s body, failing once it is longer than
/// [`MAX_RESPONSE_BYTES`] instead of buffering whatever the relay sends.
#[cfg(feature = "io")]
async fn read_limited_body(mut response: reqwest::Response) -> Result<Vec<u8>, PostError> {
    if response.content_length().is_some_and(|len| len > MAX_RESPONSE_BYTES as u64) {
        return Err(PostError::BodyTooLong);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| PostError::Http(e.into()))? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(PostError::BodyTooLong);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Why a POST through a relay failed before reaching the session.
#[cfg(feature = "io")]
#[derive(Debug)]
enum PostError {
    Http(crate::io::Error),
    BodyTooLong,
}

#[cfg(feature = "io")]
impl fmt::Display for PostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PostError::Http(e) => e.fmt(f),
            PostError::BodyTooLong =>
                write!(f, "Response body is longer than {MAX_RESPONSE_BYTES} bytes"),
        }
    }
}

#[cfg(feature = "io")]
impl std::error::Error for PostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PostError::Http(e) => e.source(),
            PostError::BodyTooLong => None,
        }
    }
}

/// Displays an error followed by each error in its source chain, so a
/// [`RelayObserver`] learns the cause (such as a timeout) and not only the
/// outermost message.
#[cfg(feature = "io")]
struct ErrorChain<'a>(&'a dyn std::error::Error);

#[cfg(feature = "io")]
impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = self.0.source();
        while let Some(e) = source {
            write!(f, ": {e}")?;
            source = e.source();
        }
        Ok(())
    }
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Errors returned by [`RequestHandler`] and [`DirectoryHandle`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// No relays are configured other than the directory itself.
    NoRelaysAvailable,
    /// Every relay failed. This may equally mean the directory is
    /// unreachable or misbehaving.
    AllRelaysFailed {
        /// How many relays were tried.
        attempts: usize,
        /// The error from the last relay tried.
        last_error: BoxError,
    },
    /// Every candidate directory failed.
    NoDirectoriesAvailable,
    /// The session could not build its request.
    CreateRequest(BoxError),
    /// The HTTP client could not be built.
    #[cfg(feature = "io")]
    #[cfg_attr(docsrs, doc(cfg(feature = "io")))]
    HttpClient(crate::io::Error),
}

impl Error {
    #[cfg(feature = "io")]
    fn all_relays_failed(attempts: usize, last_error: Option<BoxError>) -> Self {
        match last_error {
            Some(last_error) => Error::AllRelaysFailed { attempts, last_error },
            None => Error::NoRelaysAvailable,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoRelaysAvailable => write!(f, "No valid relays available"),
            Error::AllRelaysFailed { attempts, last_error } =>
                write!(f, "Request failed via all {attempts} relays, last error: {last_error}"),
            Error::NoDirectoriesAvailable => write!(f, "No valid directories available"),
            Error::CreateRequest(e) => write!(f, "Failed to create request: {e}"),
            #[cfg(feature = "io")]
            Error::HttpClient(e) => write!(f, "Failed to build HTTP client: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::NoRelaysAvailable | Error::NoDirectoriesAvailable => None,
            Error::AllRelaysFailed { last_error, .. } => Some(last_error.as_ref()),
            Error::CreateRequest(e) => Some(e.as_ref()),
            #[cfg(feature = "io")]
            Error::HttpClient(e) => Some(e),
        }
    }
}

#[cfg(test)]
mod tests;
