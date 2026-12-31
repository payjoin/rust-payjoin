use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::error::Error;
use std::io::Read;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use byteorder::{BigEndian, ReadBytesExt};
use bytes::BytesMut;
use futures::future::{self, FutureExt};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::sync::{oneshot, RwLock};
use tokio::time::Instant;

use super::gateway_uri::GatewayUri;

const MAGIC_BIP77_PURPOSE: &[u8] = b"BIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e";
const ALLOWED_PURPOSES_CONTENT_TYPE: &str = "application/x-ohttp-allowed-purposes";
const DEFAULT_CAPACITY: usize = 1000;
const DEFAULT_MAX_IN_FLIGHT: usize = 64;
/// How many probes one client may have in flight at once, so a single client
/// cannot take every probe slot. Requests that join a probe already in
/// flight do not count.
const MAX_PROBES_PER_CLIENT: usize = 2;
/// Upper bound on a single probe: connecting, the TLS handshake, the response
/// head and the bounded body. A probe that runs out of time is not cached, so
/// a slow gateway is probed again on its next request, and while it runs it
/// holds a probe slot. Pinned gateways are never probed on demand, so this
/// only limits how long an unpinned gateway may take to be found.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Upper bound on a probe's TCP connection attempt. Unlike running out of
/// `PROBE_TIMEOUT`, failing to connect is cached as a connection error, so a
/// gateway that drops connection attempts holds a probe slot only this long
/// and is not probed again until that result expires.
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Largest `allowed_purposes` response body the relay reads. A gateway
/// declares a few purposes of at most 255 bytes each, far below this.
const MAX_ALLOWED_PURPOSES_LEN: usize = 8 * 1024;
/// How many times `check_opt_in` retries after finding an abandoned probe.
const MAX_PROBE_ATTEMPTS: usize = 2;

/// What a probe learned about a gateway's opt-in.
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub(crate) enum OptIn {
    /// The gateway lists one of the relay's purposes.
    Yes,
    /// The gateway answered without opting in.
    No,
    /// The gateway could not be reached, or answered with an error such as
    /// 429 or 503, so whether it opts in is not known until the policy
    /// expires.
    Unknown,
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub(crate) struct Policy {
    pub(crate) opt_in: OptIn,
    pub(crate) expires: Instant,
}

impl Policy {
    fn always_opted_in() -> Self {
        // Rationale for thirty years is same as tokio's Instant::far_future,
        // this value is portable and will not overflow for foreseeable future
        const THIRTY_YEARS: Duration = Duration::from_secs(30 * 365 * 24 * 60 * 60);
        let expires = Instant::now() + THIRTY_YEARS;
        Self { opt_in: OptIn::Yes, expires }
    }

    pub(crate) fn opted_in(&self) -> bool { self.opt_in == OptIn::Yes }

    /// How long a client should wait before asking again: the time left
    /// until the gateway is probed again, rounded up to whole seconds and at
    /// least one second.
    pub(crate) fn retry_after(&self) -> Duration {
        let left = self.expires.saturating_duration_since(Instant::now());
        let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
        Duration::from_secs(secs.max(1))
    }
}

/// The result of a probe passed to requests waiting on it: `None` if the
/// gateway did not answer within `PROBE_TIMEOUT`.
type ProbeResult = Option<Policy>;

#[derive(Debug)]
enum Status {
    InFlight(future::Shared<oneshot::Receiver<ProbeResult>>),
    Known(Policy),
}

/// Why a gateway's policy could not be determined, so the relay cannot yet
/// tell whether to forward to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unavailable {
    /// Every probe slot is taken.
    TooManyProbes,
    /// The client already has as many probes in flight as one client may.
    TooManyClientProbes,
    /// The gateway did not answer its probe within `PROBE_TIMEOUT`.
    TimedOut,
    /// The probe repeatedly ended without a result.
    ProbeFailed,
}

impl Unavailable {
    /// How long a client should wait before retrying. In-flight probes
    /// resolve within `PROBE_TIMEOUT`, and a gateway that just timed out is
    /// not worth probing again sooner.
    pub(crate) fn retry_after(self) -> Duration { PROBE_TIMEOUT }
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooManyProbes => "too many probes in flight",
            Self::TooManyClientProbes => "too many probes in flight for this client",
            Self::TimedOut => "gateway did not answer its probe in time",
            Self::ProbeFailed => "probe ended without a result",
        })
    }
}

/// The gateway purposes a relay forwards to.
///
/// A gateway is reached only if its `allowed_purposes` response lists one of
/// these. BIP77 is always included; operators may add others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedPurposes(Vec<Vec<u8>>);

impl Default for AllowedPurposes {
    fn default() -> Self { Self(vec![MAGIC_BIP77_PURPOSE.to_vec()]) }
}

impl AllowedPurposes {
    /// BIP77 plus `extra`. Each purpose must be 1 to 255 bytes, the most an
    /// `allowed_purposes` entry can hold.
    pub fn new<S: AsRef<str>>(extra: impl IntoIterator<Item = S>) -> Result<Self, InvalidPurpose> {
        let mut purposes = Self::default();
        for purpose in extra {
            let bytes = purpose.as_ref().as_bytes();
            if bytes.is_empty() || bytes.len() > usize::from(u8::MAX) {
                return Err(InvalidPurpose(bytes.len()));
            }
            if !purposes.0.iter().any(|p| p == bytes) {
                purposes.0.push(bytes.to_vec());
            }
        }
        Ok(purposes)
    }

    /// Whether any purpose a gateway declared is one of these.
    fn any_of(&self, declared: &[Vec<u8>]) -> bool { declared.iter().any(|d| self.0.contains(d)) }
}

/// A configured purpose that can't be declared in `allowed_purposes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidPurpose(usize);

impl std::fmt::Display for InvalidPurpose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "an OHTTP relay purpose must be 1 to 255 bytes, not {}", self.0)
    }
}

impl Error for InvalidPurpose {}

#[derive(Debug)]
pub(crate) struct Prober {
    /// Shared with spawned probe tasks, which must outlive the request that
    /// started them.
    gateways: Arc<RwLock<KnownGateways>>,
    ttl_config: TTLConfig,
    client: super::HttpClient,
    purposes: AllowedPurposes,
    probes_by_client: ClientProbes,
}

/// How many probes each client has in flight.
#[derive(Debug, Clone, Default)]
pub(super) struct ClientProbes(Arc<Mutex<HashMap<IpAddr, usize>>>);

impl ClientProbes {
    /// The key a client's probes, and its bootstrap tunnels, are counted
    /// under, or `None` if its address does not identify one client.
    ///
    /// An IPv6 client usually controls a whole /64, so all of its addresses
    /// count as one client. A peer on a loopback or private address is most
    /// likely a reverse proxy or container gateway that every client's
    /// connection passes through, and limiting it would limit the whole
    /// relay to a client's share of probes.
    pub(super) fn key(ip: IpAddr) -> Option<IpAddr> {
        if !super::address::is_public(ip) {
            return None;
        }
        Some(match ip {
            IpAddr::V4(_) => ip,
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
            },
        })
    }

    /// Count a probe under `key`, unless it already has
    /// `MAX_PROBES_PER_CLIENT` in flight. The probe counts until the
    /// returned slot is dropped.
    fn acquire(&self, key: IpAddr) -> Option<ClientProbeSlot> {
        let mut counts = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(key).or_default();
        if *count >= MAX_PROBES_PER_CLIENT {
            return None;
        }
        *count += 1;
        Some(ClientProbeSlot { probes: self.clone(), key })
    }
}

/// One client's probe in flight, released on drop, including when the probe
/// task panics.
#[derive(Debug)]
struct ClientProbeSlot {
    probes: ClientProbes,
    key: IpAddr,
}

impl Drop for ClientProbeSlot {
    fn drop(&mut self) {
        let mut counts = self.probes.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// Cached gateway policies.
///
/// Probe results are bounded by `capacity` and evicted when it is reached, so
/// arbitrary gateway names cannot stop the relay from probing new gateways.
/// Results that are not opted in are evicted first, earliest expiry first,
/// then opted-in results the same way. An evicted gateway is probed again on
/// its next request.
///
/// In-flight probes are bounded separately by `max_in_flight`, the only limit
/// that makes the relay refuse a request. Pinned gateways (see
/// [`Self::insert_pinned`]) never expire, are never evicted, and do not count
/// against either limit.
#[derive(Debug)]
struct KnownGateways {
    /// Maximum number of cached probe results.
    capacity: usize,
    /// Maximum number of concurrent probes.
    max_in_flight: usize,
    by_url: HashMap<GatewayUri, Status>,
    /// Expiry of every cached opted-in result, one entry per key.
    opted_in_by_expiry: BinaryHeap<HeapEntry>,
    /// Expiry of every cached result that is not opted in, one entry per key.
    opted_out_by_expiry: BinaryHeap<HeapEntry>,
    pinned: HashSet<GatewayUri>,
}

#[derive(PartialEq, Eq, Debug)]
struct HeapEntry {
    expires: Instant,
    key: GatewayUri,
}

impl Ord for HeapEntry {
    /// Reverse ordering by expires for min-heap semantics
    fn cmp(&self, other: &Self) -> Ordering { Reverse(self.expires).cmp(&Reverse(other.expires)) }
}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(other)) }
}

impl Default for KnownGateways {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_CAPACITY,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            by_url: HashMap::default(),
            opted_in_by_expiry: BinaryHeap::default(),
            opted_out_by_expiry: BinaryHeap::default(),
            pinned: HashSet::default(),
        }
    }
}

impl KnownGateways {
    fn get(&mut self, url: &GatewayUri) -> Option<&Status> {
        self.prune();
        self.by_url.get(url)
    }

    fn prune(&mut self) {
        for heap in [&mut self.opted_in_by_expiry, &mut self.opted_out_by_expiry] {
            while let Some(entry) = heap.peek() {
                if entry.expires.elapsed().is_zero() {
                    break;
                }

                self.by_url.remove(&entry.key);
                heap.pop();
            }
        }
        self.debug_check();
    }

    /// Number of cached probe results, excluding pinned gateways.
    fn known_len(&self) -> usize { self.opted_in_by_expiry.len() + self.opted_out_by_expiry.len() }

    fn in_flight_len(&self) -> usize { self.by_url.len() - self.known_len() - self.pinned.len() }

    fn debug_check(&self) {
        debug_assert!(self.known_len() + self.pinned.len() <= self.by_url.len());
    }

    /// Whether another probe may start.
    fn has_capacity(&mut self) -> bool {
        self.prune();
        self.in_flight_len() < self.max_in_flight
    }

    /// Remove `url` if it is an in-flight entry whose probe ended without
    /// reporting a result, so it can be probed again.
    fn remove_abandoned(&mut self, url: &GatewayUri) {
        if let Some(Status::InFlight(receiver)) = self.by_url.get(url) {
            if let Some(Err(_)) = receiver.clone().now_or_never() {
                self.by_url.remove(url);
            }
        }
    }

    fn allocate_in_flight(&mut self, uri: &GatewayUri) -> Option<oneshot::Sender<ProbeResult>> {
        if !self.has_capacity() {
            return None;
        }

        if self.by_url.contains_key(uri) {
            return None;
        }

        let (sender, receiver) = oneshot::channel::<ProbeResult>();
        _ = self.by_url.insert(uri.clone(), Status::InFlight(receiver.shared()));

        Some(sender)
    }

    /// Evict one cached result, preferring results that are not opted in.
    /// Returns false if there was nothing to evict.
    fn evict_one(&mut self) -> bool {
        for heap in [&mut self.opted_out_by_expiry, &mut self.opted_in_by_expiry] {
            if let Some(entry) = heap.pop() {
                self.by_url.remove(&entry.key);
                return true;
            }
        }
        false
    }

    /// Remove `url` if it is an in-flight entry.
    fn remove_in_flight(&mut self, url: &GatewayUri) {
        if let Some(Status::InFlight(_)) = self.by_url.get(url) {
            self.by_url.remove(url);
        }
    }

    /// Cache a probe result, replacing an in-flight entry for `url` and
    /// evicting other results if at capacity. Fails if `url` already has a
    /// cached result, or if `policy` has already expired, in which case any
    /// in-flight entry for `url` is removed.
    fn insert(&mut self, url: &GatewayUri, policy: Policy) -> Option<()> {
        // Duplicate known entries are refused because updating a TTL would
        // require scanning the heap or keeping several heap entries per key.
        // An in-flight entry is overwritten exactly once, by its probe.
        if let Some(Status::Known(_)) = self.by_url.get(url) {
            return None;
        }

        // A result that is already expired, such as a timeout with a zero
        // TTL, would be pruned at once, so caching it would only evict a live
        // entry from a full cache.
        if policy.expires <= Instant::now() {
            self.remove_in_flight(url);
            return None;
        }

        self.prune();
        while self.known_len() >= self.capacity {
            if !self.evict_one() {
                // Zero capacity: nothing can be cached.
                self.remove_in_flight(url);
                return None;
            }
        }

        _ = self.by_url.insert(url.clone(), Status::Known(policy));
        let entry = HeapEntry { expires: policy.expires, key: url.clone() };
        if policy.opted_in() {
            self.opted_in_by_expiry.push(entry);
        } else {
            self.opted_out_by_expiry.push(entry);
        }
        self.debug_check();

        Some(())
    }

    /// Permanently cache a policy for `url`. Fails if `url` already has a
    /// cached result.
    fn insert_pinned(&mut self, url: &GatewayUri, policy: Policy) -> Option<()> {
        if let Some(Status::Known(_)) = self.by_url.get(url) {
            return None;
        }

        _ = self.by_url.insert(url.clone(), Status::Known(policy));
        self.pinned.insert(url.clone());
        self.debug_check();

        Some(())
    }
}

impl Prober {
    pub(crate) fn new_with_client(client: super::HttpClient, purposes: AllowedPurposes) -> Self {
        Self {
            gateways: Arc::default(),
            ttl_config: TTLConfig::default(),
            client: client.with_connect_timeout(PROBE_CONNECT_TIMEOUT),
            purposes,
            probes_by_client: ClientProbes::default(),
        }
    }

    /// Permanently mark a gateway authority as allowed. Fails if the gateway
    /// is already known.
    pub(crate) async fn assert_opt_in(&self, url: &GatewayUri) -> Option<()> {
        let mut locked_map = self.gateways.write().await;
        locked_map.insert_pinned(url, Policy::always_opted_in())
    }

    /// [`Self::check_opt_in_for`] a request whose client address is not
    /// known, so only the relay-wide probe limit applies.
    #[cfg(test)]
    pub(crate) async fn check_opt_in(&self, url: &GatewayUri) -> Result<Policy, Unavailable> {
        self.check_opt_in_for(url, None).await
    }

    /// Check whether a gateway is allowed, for a request from `client`. If
    /// the policy is not known, the gateway will be probed.
    ///
    /// Fails if too many probes are in flight, in total or for `client`, if
    /// the gateway did not answer its probe in time, or if the probe
    /// repeatedly ended without a result. Without a client address, or with
    /// one that does not identify a single client (see
    /// [`ClientProbes::key`]), only the relay-wide limit applies.
    pub(crate) async fn check_opt_in_for(
        &self,
        url: &GatewayUri,
        client: Option<IpAddr>,
    ) -> Result<Policy, Unavailable> {
        let client = client.and_then(ClientProbes::key);
        for _ in 0..MAX_PROBE_ATTEMPTS {
            let inflight = {
                let mut locked_map = self.gateways.write().await;
                locked_map.remove_abandoned(url);
                match locked_map.get(url) {
                    Some(Status::Known(policy)) => return Ok(*policy),
                    Some(Status::InFlight(receiver)) => Ok(receiver.clone()),
                    None => {
                        // Only actually query the url if this is the first
                        // lookup and few enough probes are in flight
                        let slot = match client {
                            Some(ip) => Some(
                                self.probes_by_client
                                    .acquire(ip)
                                    .ok_or(Unavailable::TooManyClientProbes)?,
                            ),
                            None => None,
                        };
                        let sender =
                            locked_map.allocate_in_flight(url).ok_or(Unavailable::TooManyProbes)?;
                        Err((sender, slot))
                    }
                }
            };

            let result = match inflight {
                // An error means the probe ended without sending a result;
                // the entry is removed and the gateway probed again.
                Ok(receiver) => receiver.await.ok(),
                // The probe runs in its own task so that cancelling this
                // request cannot leave the in-flight entry behind. A join
                // error means that task panicked.
                Err((sender, slot)) =>
                    tokio::spawn(self.probe_and_record(url.clone(), sender, slot)).await.ok(),
            };

            match result {
                Some(Some(policy)) => return Ok(policy),
                Some(None) => return Err(Unavailable::TimedOut),
                None => {}
            }
        }

        Err(Unavailable::ProbeFailed)
    }

    /// Probe `url`, record the result, and pass it to any waiting requests.
    /// `slot` counts the probe against its client until the probe ends.
    fn probe_and_record(
        &self,
        url: GatewayUri,
        sender: oneshot::Sender<ProbeResult>,
        slot: Option<ClientProbeSlot>,
    ) -> impl std::future::Future<Output = ProbeResult> + Send + 'static {
        let gateways = self.gateways.clone();
        let client = self.client.clone();
        let ttls = self.ttl_config.clone();
        let purposes = self.purposes.clone();

        async move {
            let result = Self::probe_within_timeout(&client, &ttls, &purposes, &url).await;

            {
                let mut gateways = gateways.write().await;
                match result {
                    Some(policy) => _ = gateways.insert(&url, policy),
                    // Nothing was learned, so nothing is cached and the next
                    // request probes again.
                    None => gateways.remove_in_flight(&url),
                }
            }
            drop(slot);
            _ = sender.send(result);

            result
        }
    }

    /// Probe a pinned gateway once, without caching the result, and warn if
    /// it does not opt in. Pinned gateways are forwarded to regardless, so
    /// this only surfaces configuration mistakes.
    pub(crate) fn check_pinned(
        &self,
        url: GatewayUri,
    ) -> impl std::future::Future<Output = bool> + Send + 'static {
        let client = self.client.clone();
        let ttls = self.ttl_config.clone();
        let purposes = self.purposes.clone();

        async move {
            match Self::probe_within_timeout(&client, &ttls, &purposes, &url).await {
                Some(Policy { opt_in: OptIn::Yes, .. }) => true,
                Some(Policy { opt_in: OptIn::No, .. }) => {
                    tracing::warn!(
                        gateway = ?url,
                        "pinned gateway does not opt in; the relay forwards to it anyway"
                    );
                    false
                }
                Some(Policy { opt_in: OptIn::Unknown, .. }) => {
                    tracing::warn!(
                        gateway = ?url,
                        "pinned gateway could not be asked whether it opts in; \
                         the relay forwards to it anyway"
                    );
                    false
                }
                None => {
                    tracing::warn!(
                        gateway = ?url,
                        "pinned gateway did not answer its opt-in probe in time; \
                         the relay forwards to it anyway"
                    );
                    false
                }
            }
        }
    }

    /// [`Self::probe`], or `None` if it takes longer than `PROBE_TIMEOUT`.
    ///
    /// A timeout says nothing about the gateway's opt-in, so it is not
    /// reported as a refusal: the relay answers `503` and the client retries.
    async fn probe_within_timeout(
        client: &super::HttpClient,
        ttls: &TTLConfig,
        purposes: &AllowedPurposes,
        url: &GatewayUri,
    ) -> ProbeResult {
        tokio::time::timeout(PROBE_TIMEOUT, Self::probe(client, ttls, purposes, url)).await.ok()
    }

    async fn is_explicit_opt_in(
        res: &mut hyper::Response<Incoming>,
        purposes: &AllowedPurposes,
    ) -> Option<()> {
        if res.status() != hyper::StatusCode::OK {
            return None;
        }

        // Any gateway a client names is probed, so its answer is untrusted:
        // check the type before reading, and read at most what a list of
        // purposes needs.
        if res.headers().get(hyper::header::CONTENT_TYPE)?
            != hyper::header::HeaderValue::from_static(ALLOWED_PURPOSES_CONTENT_TYPE)
        {
            return None;
        }

        let mut body = BytesMut::new();
        while let Some(next) = res.frame().await {
            let frame = next.ok()?;
            if let Some(chunk) = frame.data_ref() {
                if body.len() + chunk.len() > MAX_ALLOWED_PURPOSES_LEN {
                    return None;
                }
                body.extend_from_slice(chunk)
            }
        }

        let declared = parse_alpn_encoded(&body).or_else(|_| parse_alpn_entry_count(&body)).ok()?;
        if purposes.any_of(&declared) {
            return Some(());
        }

        None
    }

    fn retry_after_or<B>(res: &hyper::Response<B>, default: Duration) -> Duration {
        // Only the seconds form of Retry-After is handled (RFC 7231 §7.1.3).
        // The HTTP-date form is not parsed and silently falls back to `default`.
        res.headers()
            .get(hyper::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .map(Duration::from_secs)
            .map(|d| d.min(MAX_RETRY_AFTER_TTL))
            .unwrap_or(default)
    }

    /// Probes a target gateway by attempting to send a GET request.
    async fn probe(
        client: &super::HttpClient,
        ttls: &TTLConfig,
        purposes: &AllowedPurposes,
        base_url: &GatewayUri,
    ) -> Policy {
        // Create a GET request without a body
        let req = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(base_url.probe_url())
            .body(http_body_util::combinators::BoxBody::<bytes::Bytes, hyper::Error>::new(
                http_body_util::Empty::new().map_err(|_| {
                    panic!("infallible error type should never produce an actual error to map")
                }),
            ))
            .expect("creating GET request must succeed");

        let mut res = client.request(req).await;

        // A gateway that answers, other than with 429 or a 5xx, has said
        // whether it opts in. Errors leave that unknown, so clients are told
        // to retry rather than that the gateway refuses them.
        let (opt_in, ttl) = match &mut res {
            Ok(res) => {
                // TODO handle Cache-Control
                let status = res.status();

                if status.is_success() {
                    if Self::is_explicit_opt_in(res, purposes).await.is_some() {
                        (OptIn::Yes, ttls.opt_in)
                    } else {
                        (OptIn::No, ttls.http_2xx)
                    }
                } else if status == hyper::StatusCode::GATEWAY_TIMEOUT {
                    (OptIn::Unknown, ttls.http_504_gateway_timeout)
                } else if status == hyper::StatusCode::TOO_MANY_REQUESTS {
                    (OptIn::Unknown, Self::retry_after_or(res, ttls.http_4xx))
                } else if status.is_client_error() {
                    (OptIn::No, ttls.http_4xx)
                } else if status == hyper::StatusCode::SERVICE_UNAVAILABLE {
                    (OptIn::Unknown, Self::retry_after_or(res, ttls.http_5xx))
                } else if status.is_server_error() {
                    (OptIn::Unknown, ttls.http_5xx)
                } else {
                    (OptIn::No, ttls.default)
                }
            }
            // DNS failures, refused or reset connections and TCP timeouts are
            // not told apart: hyper-util wraps them so that a DNS failure has
            // no distinct io::ErrorKind, and all are equally transient.
            Err(_) => (OptIn::Unknown, ttls.connect_error),
        };

        Policy { opt_in, expires: Instant::now() + ttl }
    }
}

/// Parses a TLS ALPN protocol list (RFC 7301 section 3.1): a u16 byte length
/// followed by that many bytes of u8-length-prefixed entries. The list and
/// each entry must be non-empty.
fn parse_alpn_encoded(input: &[u8]) -> std::io::Result<Vec<Vec<u8>>> {
    let invalid = |msg| std::io::Error::new(std::io::ErrorKind::InvalidData, msg);
    let mut input = input;
    let len = usize::from(input.read_u16::<BigEndian>()?);
    if len != input.len() {
        return Err(invalid("Declared list length does not match the input"));
    }
    if input.is_empty() {
        return Err(invalid("Empty protocol list"));
    }
    let mut output: Vec<Vec<u8>> = Vec::new();

    while !input.is_empty() {
        let entry_len = input.read_u8()?;
        if entry_len == 0 {
            return Err(invalid("Empty protocol name"));
        }
        let mut buf = vec![0u8; entry_len.into()];
        input.read_exact(&mut buf)?;
        output.push(buf);
    }

    Ok(output)
}

/// Parses the form directories served before they wrote [`parse_alpn_encoded`]'s:
/// a u16 count of the entries, rather than their byte length, followed by
/// entries that use up the input. Accepted so that a relay can still forward to
/// a directory that has not upgraded. A list of non-empty entries never reads
/// as both forms, since the count is less than the length.
// TODO: remove once directories no longer serve the count form.
fn parse_alpn_entry_count(input: &[u8]) -> std::io::Result<Vec<Vec<u8>>> {
    let invalid = |msg| std::io::Error::new(std::io::ErrorKind::InvalidData, msg);
    let mut input = input;
    let count = usize::from(input.read_u16::<BigEndian>()?);
    let mut output: Vec<Vec<u8>> = Vec::new();
    while !input.is_empty() {
        let entry_len = input.read_u8()?;
        if entry_len == 0 {
            return Err(invalid("Empty protocol name"));
        }
        let mut buf = vec![0u8; entry_len.into()];
        input.read_exact(&mut buf)?;
        output.push(buf);
    }
    if output.is_empty() || output.len() != count {
        return Err(invalid("Declared entry count does not match the input"));
    }
    Ok(output)
}

#[derive(Debug, Clone)]
struct TTLConfig {
    /// Explicit opt-in, defaults to LONG.
    opt_in: Duration,

    // everything else is an opt-out
    /// Any other 2xx response, for example ohttp-keys which indicate no
    /// opt-in. Defaults to MEDIUM, see `http_4xx`.
    http_2xx: Duration,
    /// Any 4xx response, for example 404. Defaults to MEDIUM: long enough to
    /// avoid probing a server on every request, short enough that a gateway
    /// that opts in later, or briefly answered without its opt-in (e.g.
    /// during a deploy), is not refused for long.
    http_4xx: Duration,
    /// TTL for 504 gateway timeout. Defaults to NONE assuming that is transient.
    http_504_gateway_timeout: Duration,
    /// Any other 5xx response, for example internal server error. Defaults to
    /// SHORT.
    http_5xx: Duration,

    /// Any error reaching the gateway, such as a DNS failure or a refused,
    /// reset or timed out connection. Defaults to SHORT: transient, but
    /// cached so an unreachable host is not probed on every request.
    connect_error: Duration,

    /// Any other response, such as a redirect. Defaults to SHORT.
    default: Duration,
}

/// Maximum TTL allowed from a server-supplied Retry-After header.
const MAX_RETRY_AFTER_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Different probing results/conditions and the time to live when caching that
/// information.
impl Default for TTLConfig {
    fn default() -> Self {
        /// A week
        const LONG: Duration = Duration::from_secs(7 * 24 * 60 * 60);
        /// An hour
        const MEDIUM: Duration = Duration::from_secs(60 * 60);
        /// 5 seconds
        const SHORT: Duration = Duration::from_secs(5);
        /// 0 seconds
        const NONE: Duration = Duration::ZERO;

        Self {
            opt_in: LONG,
            http_2xx: MEDIUM,
            http_4xx: MEDIUM,
            http_504_gateway_timeout: NONE,
            http_5xx: SHORT,
            connect_error: SHORT,
            default: SHORT,
        }
    }
}

/// A prober for tests, whose gateways listen on loopback.
#[cfg(test)]
impl Default for Prober {
    fn default() -> Self {
        Self::new_with_client(super::HttpClient::reaching_any_address(), AllowedPurposes::default())
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use mockito::Server;
    use tokio::time::advance;

    use super::*;
    use crate::ohttp_relay::gateway_uri::RFC_9540_GATEWAY_PATH;

    const BIP77_OPT_IN_RESPONSE: &[u8] = b"\x00\x2b\x2aBIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e";
    const TIMESTEP: Duration = Duration::from_secs(1); // only used with advance()
    const EPSILON: Duration = Duration::from_millis(1); // only used with advance()

    #[tokio::test(start_paused = true)]
    async fn test_known_gateways() {
        let mut db = KnownGateways { capacity: 1, ..Default::default() };

        let url = GatewayUri::from_static("https://payjo.in");

        assert!(db.has_capacity(), "known gateway set should be empty");
        assert!(db.get(&url).is_none(), "mock gateway should not yet be known");

        let policy = Policy { opt_in: OptIn::Yes, expires: Instant::now() + TIMESTEP };

        assert!(db.insert(&url, policy).is_some(), "insertion of gateway policy should succeed");
        if let Some(Status::Known(got)) = db.get(&url) {
            assert_eq!(*got, policy, "initially inserted policy should be retrievable");
        } else {
            panic!("initially inserted policy should be retrievable");
        }

        // No overwriting
        assert!(
            db.allocate_in_flight(&url).is_none(),
            "allocating inflight future for known gateway should fail"
        );
        assert!(
            db.insert(&url, Policy { opt_in: OptIn::No, expires: Instant::now() + TIMESTEP })
                .is_none(),
            "inserting a duplicate policy entry should fail"
        );
        if let Some(Status::Known(got)) = db.get(&url) {
            assert_eq!(*got, policy, "initially inserted policy should be retrievable");
        } else {
            panic!("initially inserted policy should be retrievable");
        }

        // A full cache still allows probing
        assert!(db.has_capacity(), "a full cache should not stop new probes");

        // Pruning
        advance(TIMESTEP + EPSILON).await;
        assert!(db.get(&url).is_none(), "expired entry should be pruned");
        assert_eq!(db.known_len(), 0, "expired entry should not be counted");

        // Expired results are not cached
        assert!(
            db.insert(&url, Policy { opt_in: OptIn::No, expires: Instant::now() }).is_none(),
            "inserting an expired entry should be refused"
        );
        assert!(db.get(&url).is_none(), "an expired entry should not be cached");

        // In-flight entries resolve to known ones
        let inflight =
            db.allocate_in_flight(&url).expect("allocating inflight entry should succeed");

        if let Some(Status::InFlight(got)) = db.get(&url) {
            assert!(got.peek().is_none(), "inflight entry future should still be pending");

            inflight.send(Some(policy)).expect("oneshot channel should accept a value");

            assert_eq!(
                got.clone().await.expect("inflight future should have been resolved"),
                Some(policy)
            );
        } else {
            panic!("inflight entry should be retrievable");
        }
        assert!(
            db.insert(&url, Policy { opt_in: OptIn::Yes, expires: Instant::now() + TIMESTEP })
                .is_some(),
            "inserting known entry to overwrite inflight one should succeed"
        );
        assert_eq!(db.in_flight_len(), 0, "the inflight entry should have been replaced");
    }

    #[tokio::test(start_paused = true)]
    async fn test_eviction_prefers_entries_not_opted_in() {
        let mut db = KnownGateways { capacity: 2, ..Default::default() };
        let later = |n: u32| Instant::now() + n * TIMESTEP;

        let opted_in = GatewayUri::from_static("https://opted-in.example");
        let opted_out_a = GatewayUri::from_static("https://a.example");
        let opted_out_b = GatewayUri::from_static("https://b.example");
        let opted_out_c = GatewayUri::from_static("https://c.example");

        // Expires first, but is opted in, so is evicted last
        db.insert(&opted_in, Policy { opt_in: OptIn::Yes, expires: later(1) }).unwrap();
        db.insert(&opted_out_a, Policy { opt_in: OptIn::No, expires: later(3) }).unwrap();
        db.insert(&opted_out_b, Policy { opt_in: OptIn::No, expires: later(2) }).unwrap();
        assert!(db.get(&opted_in).is_some(), "an opted-in entry should outlast opted-out ones");
        assert!(db.get(&opted_out_b).is_some(), "the newest entry should be cached");
        assert!(db.get(&opted_out_a).is_none(), "an opted-out entry should have been evicted");

        db.insert(&opted_out_c, Policy { opt_in: OptIn::No, expires: later(3) }).unwrap();
        assert!(db.get(&opted_in).is_some(), "an opted-in entry should outlast opted-out ones");
        assert!(db.get(&opted_out_b).is_none(), "the earliest expiring entry should be evicted");
        assert!(db.get(&opted_out_c).is_some());

        // With only opted-in entries left, those are evicted too
        let opted_in_2 = GatewayUri::from_static("https://opted-in-2.example");
        let opted_in_3 = GatewayUri::from_static("https://opted-in-3.example");
        db.insert(&opted_in_2, Policy { opt_in: OptIn::Yes, expires: later(5) }).unwrap();
        assert!(db.get(&opted_out_c).is_none());
        db.insert(&opted_in_3, Policy { opt_in: OptIn::Yes, expires: later(5) }).unwrap();
        assert!(db.get(&opted_in).is_none(), "the earliest expiring opt-in should be evicted");
        assert!(db.get(&opted_in_2).is_some());
        assert!(db.get(&opted_in_3).is_some());
        assert_eq!(db.known_len(), 2);
    }

    /// A result that expires at once, such as a timeout, must not evict a live
    /// entry from a full cache.
    #[tokio::test(start_paused = true)]
    async fn test_expired_result_does_not_evict() {
        let mut db = KnownGateways { capacity: 1, ..Default::default() };
        let cached = GatewayUri::from_static("https://cached.example");
        let timed_out = GatewayUri::from_static("https://timed-out.example");

        db.insert(&cached, Policy { opt_in: OptIn::Yes, expires: Instant::now() + TIMESTEP })
            .unwrap();
        let _sender = db.allocate_in_flight(&timed_out).expect("probe should start");

        assert!(db
            .insert(&timed_out, Policy { opt_in: OptIn::No, expires: Instant::now() })
            .is_none());
        assert!(db.get(&cached).is_some(), "the cached entry should not be evicted");
        assert!(db.get(&timed_out).is_none(), "the expired result should not be cached");
        assert_eq!(db.in_flight_len(), 0, "the in-flight entry should be removed");
    }

    #[tokio::test(start_paused = true)]
    async fn test_pinned_gateways_are_never_evicted() {
        let mut db = KnownGateways { capacity: 1, ..Default::default() };
        let pinned = GatewayUri::from_static("https://payjo.in");
        db.insert_pinned(&pinned, Policy::always_opted_in()).unwrap();
        assert!(db.insert_pinned(&pinned, Policy::always_opted_in()).is_none());

        for host in ["https://a.example", "https://b.example", "https://c.example"] {
            let url = GatewayUri::from_str(host).unwrap();
            db.insert(&url, Policy { opt_in: OptIn::Yes, expires: Instant::now() + TIMESTEP })
                .unwrap();
            assert!(db.get(&url).is_some(), "pinned entries should not use up capacity");
        }
        assert!(db.get(&pinned).is_some(), "pinned entry should never be evicted");
        assert_eq!(db.in_flight_len(), 0);
    }

    /// Pinned gateways are answered while every probe slot is taken, when an
    /// unknown gateway is refused.
    #[tokio::test(start_paused = true)]
    async fn test_pinned_gateways_ignore_the_in_flight_limit() {
        let prober = Prober::default();
        let pinned = GatewayUri::from_static("https://pinned.example");
        prober.assert_opt_in(&pinned).await.unwrap();

        let _slot = {
            let mut gateways = prober.gateways.write().await;
            gateways.max_in_flight = 1;
            gateways
                .allocate_in_flight(&GatewayUri::from_static("https://slow.example"))
                .expect("probe should start")
        };

        let policy = prober.check_opt_in(&pinned).await.expect("pinned gateway must be answered");
        assert!(policy.opted_in());
        assert_eq!(
            prober.check_opt_in(&GatewayUri::from_static("https://unknown.example")).await,
            Err(Unavailable::TooManyProbes),
            "an unknown gateway should be refused while every slot is taken"
        );
    }

    #[tokio::test]
    async fn test_check_pinned_reports_opt_in() {
        let mut server = Server::new_async().await;
        let url = GatewayUri::from_str(&server.url()).unwrap();
        let prober = Prober::default();

        let opt_in = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header(hyper::header::CONTENT_TYPE.as_str(), ALLOWED_PURPOSES_CONTENT_TYPE)
            .with_body(BIP77_OPT_IN_RESPONSE)
            .create_async()
            .await;
        assert!(prober.check_pinned(url.clone()).await);
        opt_in.remove_async().await;

        server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_status(404)
            .create_async()
            .await;
        assert!(!prober.check_pinned(url.clone()).await);
        assert!(prober.gateways.write().await.get(&url).is_none(), "results must not be cached");
    }

    #[tokio::test(start_paused = true)]
    async fn test_in_flight_limit() {
        let mut db = KnownGateways { max_in_flight: 2, ..Default::default() };
        let a = GatewayUri::from_static("https://a.example");
        let b = GatewayUri::from_static("https://b.example");
        let c = GatewayUri::from_static("https://c.example");

        let sender_a = db.allocate_in_flight(&a).expect("first probe should start");
        let _sender_b = db.allocate_in_flight(&b).expect("second probe should start");
        assert!(db.allocate_in_flight(&c).is_none(), "third probe should be refused");
        assert!(!db.has_capacity());

        let policy = Policy { opt_in: OptIn::No, expires: Instant::now() + TIMESTEP };
        _ = sender_a.send(Some(policy));
        db.insert(&a, policy).unwrap();
        assert!(db.has_capacity(), "a finished probe should free a slot");
        assert!(db.allocate_in_flight(&c).is_some(), "third probe should now start");
    }

    /// Filling the cache with gateways that are not opted in must not stop the
    /// relay from probing a new gateway.
    #[tokio::test]
    async fn test_full_cache_still_probes_new_gateways() {
        let mut junk_server = Server::new_async().await;
        let _junk = junk_server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_status(404)
            .expect_at_least(1)
            .create_async()
            .await;

        let prober = Prober::default();
        prober.gateways.write().await.capacity = 3;

        // Distinct gateways resolving to the same server, as with wildcard DNS
        let junk_port = junk_server.socket_address().port();
        for host in ["127.0.0.1", "localhost", "[::ffff:127.0.0.1]", "127.0.0.2", "127.1"] {
            let url = GatewayUri::from_str(&format!("http://{host}:{junk_port}")).unwrap();
            let status = prober.check_opt_in(&url).await.expect("junk probe must not be refused");
            assert!(!status.opted_in());
        }
        assert_eq!(prober.gateways.read().await.known_len(), 3, "cache should be bounded");

        let mut server = Server::new_async().await;
        let url = GatewayUri::from_str(&server.url()).unwrap();
        let mock_opt_in = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header(hyper::header::CONTENT_TYPE.as_str(), ALLOWED_PURPOSES_CONTENT_TYPE)
            .with_body(BIP77_OPT_IN_RESPONSE)
            .create_async()
            .await;

        let status = prober.check_opt_in(&url).await.expect("a full cache must not refuse probes");
        assert!(status.opted_in());
        mock_opt_in.assert_async().await;
    }

    #[tokio::test]
    async fn test_mock_opt_in() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");

        let prober = Prober::default();

        let mock_opt_in = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header(hyper::header::CONTENT_TYPE.as_str(), ALLOWED_PURPOSES_CONTENT_TYPE)
            .with_body(BIP77_OPT_IN_RESPONSE)
            .create();

        // test happy path
        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        assert!(status.opted_in(), "mock gateway opt-in should have been detected");
        mock_opt_in.assert();
        drop(mock_opt_in);

        // test cached result, mockit server will cause failure if another GET query is sent
        let status = prober.check_opt_in(&url).await.expect("second probe must succeed");
        assert!(status.opted_in(), "gateway opt-in should be cached");
    }

    /// An `allowed_purposes` response listing `purposes`.
    fn purposes_response(purposes: &[&[u8]]) -> Vec<u8> {
        let mut entries = Vec::new();
        for p in purposes {
            entries.push(p.len() as u8);
            entries.extend_from_slice(p);
        }
        let mut body = (entries.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(&entries);
        body
    }

    const OTHER_PURPOSE: &str = "Example v0 5f0a2b6e-6c1d-4f8a-9d3e-2b7c1a0e4d5f";

    async fn probe_gateway_declaring(purposes: &[&[u8]], prober: &Prober) -> bool {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");
        let mock = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header(hyper::header::CONTENT_TYPE.as_str(), ALLOWED_PURPOSES_CONTENT_TYPE)
            .with_body(purposes_response(purposes))
            .create();
        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        mock.assert();
        status.opted_in()
    }

    #[tokio::test]
    async fn test_other_purposes_need_the_operator_to_opt_in() {
        let other = OTHER_PURPOSE.as_bytes();

        // By default, only BIP77 gateways are reached.
        assert!(!probe_gateway_declaring(&[other], &Prober::default()).await);
        assert!(probe_gateway_declaring(&[other, MAGIC_BIP77_PURPOSE], &Prober::default()).await);

        // An operator who accepts the other purpose reaches both kinds.
        let purposes = AllowedPurposes::new([OTHER_PURPOSE]).expect("valid purpose");
        let prober = || {
            Prober::new_with_client(
                super::super::HttpClient::reaching_any_address(),
                purposes.clone(),
            )
        };
        assert!(probe_gateway_declaring(&[other], &prober()).await);
        assert!(probe_gateway_declaring(&[MAGIC_BIP77_PURPOSE], &prober()).await);
        assert!(!probe_gateway_declaring(&[b"Unrelated v1"], &prober()).await);
    }

    #[test]
    fn test_allowed_purposes_always_include_bip77_and_reject_bad_lengths() {
        assert_eq!(AllowedPurposes::default(), AllowedPurposes::new(Vec::<String>::new()).unwrap());
        assert_eq!(
            AllowedPurposes::new(["BIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e", OTHER_PURPOSE])
                .unwrap(),
            AllowedPurposes::new([OTHER_PURPOSE, OTHER_PURPOSE]).unwrap(),
            "purposes are deduplicated, and BIP77 is always present"
        );
        assert_eq!(AllowedPurposes::new([""]), Err(InvalidPurpose(0)));
        assert_eq!(AllowedPurposes::new(["x".repeat(256)]), Err(InvalidPurpose(256)));
        assert!(AllowedPurposes::new(["x".repeat(255)]).is_ok());
    }

    #[tokio::test]
    async fn test_assert_opt_in() {
        // no mock handlers, so any request should fail
        let server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");

        let prober = Prober::default();

        prober.assert_opt_in(&url).await.expect("asserting opt in should succeed");
        assert!(
            prober.assert_opt_in(&url).await.is_none(),
            "asserting opt in a second time should fail"
        );

        // test happy path
        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        assert!(status.opted_in(), "asserted opt-in should be cached");
    }

    #[tokio::test]
    async fn test_mock_no_opt_in() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");

        let prober = Prober::default();

        let mock_only_rfc_9540 = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header(hyper::header::CONTENT_TYPE.as_str(), "application/ohttp-keys")
            .with_body(b"\x00") // note: not actually a valid ohttp-keys encoding
            .create();

        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        mock_only_rfc_9540.assert();
        assert!(
            !status.opted_in(),
            "RFC 9540 gateway which doesn't signal should not be considered opted-in"
        );
    }

    #[tokio::test]
    async fn test_mock_404() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");

        let prober = Prober::default();

        let mock_not_found = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_status(404)
            .with_body("not found")
            .create();

        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        mock_not_found.assert();
        assert_eq!(status.opt_in, OptIn::No, "a 404 is an answer without an opt-in");
    }

    /// A gateway that answers without opting in is probed again after an
    /// hour, so one that opts in later is not refused for long.
    #[tokio::test]
    async fn test_opt_out_expires_after_an_hour() {
        const HOUR: Duration = Duration::from_secs(60 * 60);

        for (status, content_type) in [(404, "text/plain"), (200, "application/ohttp-keys")] {
            let mut server = Server::new_async().await;
            let url =
                GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");
            let prober = Prober::default();

            let mock = server
                .mock("GET", RFC_9540_GATEWAY_PATH)
                .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
                .with_status(status)
                .with_header(hyper::header::CONTENT_TYPE.as_str(), content_type)
                .create_async()
                .await;

            // Probe with the clock running, see test_mock_429_retry_after
            let policy = prober.check_opt_in(&url).await.expect("probing must succeed");
            mock.assert_async().await;
            assert!(!policy.opted_in(), "{status} should not be an opt-in");

            tokio::time::pause();
            advance(HOUR - TIMESTEP).await;
            assert!(
                prober.gateways.write().await.get(&url).is_some(),
                "{status} should still be cached just before an hour"
            );
            advance(2 * TIMESTEP).await;
            assert!(
                prober.gateways.write().await.get(&url).is_none(),
                "{status} should expire after an hour"
            );
            tokio::time::resume();
        }
    }

    #[tokio::test]
    async fn test_inflight_deduplication() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");

        let prober = Prober::default();

        let counter = Arc::new(Mutex::new(0));
        let condvar = Arc::new(std::sync::Condvar::new());
        let cvmutex = Arc::new(Mutex::new(false));

        let mock_delayed = {
            let counter = counter.clone();
            let condvar = condvar.clone();
            let cvmutex = cvmutex.clone();

            server
                .mock("GET", RFC_9540_GATEWAY_PATH)
                .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
                .with_header(hyper::header::CONTENT_TYPE.as_str(), ALLOWED_PURPOSES_CONTENT_TYPE)
                .with_chunked_body(move |w| {
                    // track how many requests have been received
                    let mut c = counter.lock().unwrap();
                    *c += 1;

                    // wait until both probe tasks were started
                    let mut guard = cvmutex.lock().unwrap();
                    while !*guard {
                        guard = condvar.wait(guard).unwrap();
                    }

                    w.write_all(BIP77_OPT_IN_RESPONSE)
                })
                .create()
        };

        let check_a = prober.check_opt_in(&url);
        let check_b = prober.check_opt_in(&url);

        let ensure_both_inflight = async {
            // wait until both probe tasks are in flight
            loop {
                std::thread::yield_now();
                let mut guard = prober.gateways.write().await;
                if let Some(Status::InFlight(fut)) = guard.get(&url) {
                    if fut.strong_count().expect("inflight future should not yet be resolved") == 2
                    {
                        break;
                    }
                }

                // avoid spinlock, let probe tasks make progress
                tokio::time::sleep(Duration::from_micros(10)).await;
            }

            // release the server
            {
                let mut guard = cvmutex.lock().unwrap();
                *guard = true; // Set the condition to true
            }
            condvar.notify_one();
        };

        let (a, b, _) = tokio::join!(check_a, check_b, ensure_both_inflight);

        mock_delayed.assert();
        assert!(
            a.expect("probe must succeed").opted_in(),
            "first concurrent request should detect opt-in"
        );
        assert!(
            b.expect("probe must succeed").opted_in(),
            "second concurrent request should detect opt-in"
        );
        assert_eq!(*counter.lock().unwrap(), 1, "requests should have been deduplicated");
    }

    /// A request cancelled while its probe is in flight must not leave the
    /// gateway poisoned: the probe finishes, and later requests use its result.
    #[tokio::test]
    async fn test_cancelled_probe_completes() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");

        let prober = Prober::default();

        let counter = Arc::new(Mutex::new(0));
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));

        let mock_delayed = {
            let counter = counter.clone();
            let release = release.clone();
            server
                .mock("GET", RFC_9540_GATEWAY_PATH)
                .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
                .with_header(hyper::header::CONTENT_TYPE.as_str(), ALLOWED_PURPOSES_CONTENT_TYPE)
                .with_chunked_body(move |w| {
                    *counter.lock().unwrap() += 1;
                    let (lock, cvar) = &*release;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = cvar.wait(released).unwrap();
                    }
                    w.write_all(BIP77_OPT_IN_RESPONSE)
                })
                .create()
        };

        // Start a check and drop it once its probe has reached the server,
        // as happens when the client disconnects.
        {
            let check = prober.check_opt_in(&url);
            tokio::pin!(check);
            loop {
                tokio::select! {
                    _ = &mut check => panic!("probe should be blocked by the server"),
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                if *counter.lock().unwrap() == 1 {
                    break;
                }
            }
        }

        {
            let (lock, cvar) = &*release;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }

        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        assert!(status.opted_in(), "the cancelled request's probe should still be used");
        mock_delayed.assert();
        assert_eq!(*counter.lock().unwrap(), 1, "the gateway should be probed only once");
    }

    /// An in-flight entry whose probe ended without a result is replaced by a
    /// new probe rather than panicking.
    #[tokio::test]
    async fn test_abandoned_in_flight_entry_is_reprobed() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");

        let prober = Prober::default();
        let sender = prober
            .gateways
            .write()
            .await
            .allocate_in_flight(&url)
            .expect("allocating inflight entry should succeed");
        drop(sender);

        let mock_opt_in = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header(hyper::header::CONTENT_TYPE.as_str(), ALLOWED_PURPOSES_CONTENT_TYPE)
            .with_body(BIP77_OPT_IN_RESPONSE)
            .create();

        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        assert!(status.opted_in(), "the gateway should be probed again");
        mock_opt_in.assert();
    }

    /// A gateway that accepts connections but never answers times out instead
    /// of holding the in-flight entry forever. The timeout is reported as
    /// unavailable, not as a refusal, to every request waiting on the probe.
    #[tokio::test(start_paused = true)]
    async fn test_unresponsive_gateway_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(Mutex::new(0));
        let _accept = {
            let connections = connections.clone();
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    *connections.lock().unwrap() += 1;
                    held.push(stream);
                }
            })
        };

        let url = GatewayUri::from_str(&format!("http://{addr}")).unwrap();
        let prober = Prober::default();

        let start = Instant::now();
        let (a, b) = tokio::join!(prober.check_opt_in(&url), prober.check_opt_in(&url));
        assert_eq!(a, Err(Unavailable::TimedOut), "a timed out probe is not a refusal");
        assert_eq!(b, Err(Unavailable::TimedOut), "waiting requests share the timeout");
        assert!(start.elapsed() >= PROBE_TIMEOUT, "the probe should wait for the timeout");
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "a probe should give up within three seconds, not {:?}",
            start.elapsed()
        );
        assert_eq!(*connections.lock().unwrap(), 1, "the gateway should be probed only once");

        let mut gateways = prober.gateways.write().await;
        assert!(gateways.get(&url).is_none(), "a timed out probe should not stay cached");
        assert_eq!(gateways.in_flight_len(), 0, "a timed out probe should free its slot");
    }

    /// A gateway that drops connection attempts holds a probe slot only for
    /// the connect timeout, and the failure is cached briefly so the next
    /// request does not probe it again at once.
    #[tokio::test(start_paused = true)]
    async fn test_unconnectable_gateway_gives_up_on_connecting() {
        // A listener that never accepts and whose accept queue is full drops
        // further SYNs, so a connection attempt to it never completes.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(Ok(stream)) =
            tokio::time::timeout(Duration::from_millis(50), tokio::net::TcpStream::connect(addr))
                .await
        {
            queued.push(stream);
        }

        let url = GatewayUri::from_str(&format!("http://{addr}")).unwrap();
        let prober = Prober::default();

        let start = Instant::now();
        let policy = prober.check_opt_in(&url).await.expect("a connect failure is a result");
        assert_eq!(policy.opt_in, OptIn::Unknown, "an unreachable gateway is not a refusal");
        assert_eq!(start.elapsed(), PROBE_CONNECT_TIMEOUT, "the probe stops connecting at once");
        assert_eq!(PROBE_CONNECT_TIMEOUT, Duration::from_secs(2));

        let mut gateways = prober.gateways.write().await;
        assert!(
            matches!(gateways.get(&url), Some(Status::Known(_))),
            "the connect failure should be cached"
        );
        assert_eq!(gateways.in_flight_len(), 0, "the probe should free its slot");
        drop((listener, queued));
    }

    /// Starts a gateway that accepts connections and never answers, and
    /// returns its URL. The gateway stops when the test's runtime does.
    async fn silent_gateway() -> GatewayUri {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            GatewayUri::from_str(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        url
    }

    /// One client naming gateways that never answer cannot take every probe
    /// slot: past its own limit it is refused, and other clients' gateways
    /// are still probed.
    #[tokio::test]
    async fn test_one_client_cannot_take_every_probe_slot() {
        let attacker: IpAddr = "8.8.8.8".parse().unwrap();
        let other: IpAddr = "1.1.1.1".parse().unwrap();
        let prober = Arc::new(Prober::default());
        prober.gateways.write().await.max_in_flight = MAX_PROBES_PER_CLIENT + 1;

        for _ in 0..MAX_PROBES_PER_CLIENT {
            let gateway = silent_gateway().await;
            let prober = prober.clone();
            tokio::spawn(async move { prober.check_opt_in_for(&gateway, Some(attacker)).await });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(prober.gateways.write().await.in_flight_len(), MAX_PROBES_PER_CLIENT);

        let refused = prober.check_opt_in_for(&silent_gateway().await, Some(attacker)).await;
        assert_eq!(refused, Err(Unavailable::TooManyClientProbes));

        let mut server = Server::new_async().await;
        let _opt_in = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header(hyper::header::CONTENT_TYPE.as_str(), ALLOWED_PURPOSES_CONTENT_TYPE)
            .with_body(BIP77_OPT_IN_RESPONSE)
            .create_async()
            .await;
        let good = GatewayUri::from_str(&server.url()).unwrap();
        let policy = prober
            .check_opt_in_for(&good, Some(other))
            .await
            .expect("another client's gateway must still be probed");
        assert!(policy.opted_in());
    }

    /// A client's probes count against it only while they run, and a
    /// request that joins a probe already in flight does not count.
    #[tokio::test(start_paused = true)]
    async fn test_client_probe_slots_are_released() {
        let client: IpAddr = "8.8.8.8".parse().unwrap();
        let prober = Arc::new(Prober::default());
        let gateways: Vec<_> =
            futures::future::join_all((0..MAX_PROBES_PER_CLIENT).map(|_| silent_gateway())).await;

        let joined = gateways.iter().map(|g| prober.check_opt_in_for(g, Some(client)));
        let joining = gateways.iter().map(|g| prober.check_opt_in_for(g, Some(client)));
        let results = futures::future::join_all(joined.chain(joining)).await;
        assert!(
            results.iter().all(|r| *r == Err(Unavailable::TimedOut)),
            "requests joining a probe in flight must not be refused: {results:?}"
        );
        assert!(prober.probes_by_client.0.lock().unwrap().is_empty(), "slots must be released");

        let again = prober.check_opt_in_for(&gateways[0], Some(client)).await;
        assert_eq!(again, Err(Unavailable::TimedOut), "the client may probe again");
    }

    /// Without a client address, or behind a proxy on a loopback or private
    /// address, only the relay-wide limit applies.
    #[tokio::test]
    async fn test_requests_without_a_client_address_share_the_global_limit() {
        for client in [None, Some("127.0.0.1"), Some("::1"), Some("172.17.0.1"), Some("10.0.0.2")] {
            let client: Option<IpAddr> = client.map(|ip| ip.parse().unwrap());
            let prober = Arc::new(Prober::default());
            prober.gateways.write().await.max_in_flight = MAX_PROBES_PER_CLIENT + 1;
            for _ in 0..=MAX_PROBES_PER_CLIENT {
                let gateway = silent_gateway().await;
                let prober = prober.clone();
                tokio::spawn(async move { prober.check_opt_in_for(&gateway, client).await });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            let refused = prober.check_opt_in_for(&silent_gateway().await, client).await;
            assert_eq!(refused, Err(Unavailable::TooManyProbes), "client {client:?}");
        }
    }

    #[test]
    fn test_ipv6_clients_are_counted_per_64() {
        let key = |ip: &str| ClientProbes::key(ip.parse().unwrap()).expect("public address");
        assert_eq!(key("2a00:1:2:3::1"), key("2a00:1:2:3:ffff::9"));
        assert_ne!(key("2a00:1:2:3::1"), key("2a00:1:2:4::1"));
        assert_eq!(key("::ffff:8.8.8.8"), key("8.8.8.8"));
        assert_ne!(key("8.8.8.8"), key("8.8.4.4"));
    }

    /// Probes that time out must not empty a full cache, as they would if
    /// each one evicted an entry before expiring itself.
    #[tokio::test(start_paused = true)]
    async fn test_timed_out_probes_do_not_evict() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _accept = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let prober = Prober::default();
        let cached = GatewayUri::from_static("https://cached.example");
        {
            let mut gateways = prober.gateways.write().await;
            gateways.capacity = 1;
            gateways
                .insert(
                    &cached,
                    Policy { opt_in: OptIn::Yes, expires: Instant::now() + 2 * PROBE_TIMEOUT },
                )
                .unwrap();
        }

        let url = GatewayUri::from_str(&format!("http://{addr}")).unwrap();
        assert_eq!(prober.check_opt_in(&url).await, Err(Unavailable::TimedOut));

        let mut gateways = prober.gateways.write().await;
        assert!(gateways.get(&cached).is_some(), "a timed out probe should not evict");
        assert_eq!(gateways.in_flight_len(), 0);
    }

    #[test]
    fn test_unavailable_advertises_nonzero_retry() {
        for reason in [
            Unavailable::TooManyProbes,
            Unavailable::TooManyClientProbes,
            Unavailable::TimedOut,
            Unavailable::ProbeFailed,
        ] {
            assert!(!reason.retry_after().is_zero(), "{reason} must not advertise Retry-After: 0");
        }
    }

    #[test]
    fn test_parse_alpn_encoded() {
        let result = parse_alpn_encoded(b"");
        assert!(result.is_err(), "empty string should not be valid");

        let result = parse_alpn_encoded(b"\x00");
        assert!(result.is_err(), "null byte should not be valid");

        let result = parse_alpn_encoded(b"\x00\x00");
        assert!(result.is_err(), "an empty list should be invalid");

        let result = parse_alpn_encoded(b"\x00\x00\x00");
        assert!(result.is_err(), "trailing data should be invalid");

        let result = parse_alpn_encoded(b"\x00\x01");
        assert!(result.is_err(), "a truncated list of length 1 should be invalid");

        let result = parse_alpn_encoded(b"\x00\x01\x00");
        assert!(result.is_err(), "an empty entry should be invalid");

        let result = parse_alpn_encoded(b"\x00\x02\x01a")
            .expect("a list with one element of length 1 should parse without error");
        assert_eq!(result.len(), 1, "should contain 1 element");
        assert_eq!(result[0].len(), 1, "element length should be 1");
        assert_eq!(result[0][0], b'a', "the element value should be the single byte 'a'");

        let result = parse_alpn_encoded(b"\x00\x04\x01\x00\x01b")
            .expect("list with two elements should parse correctly");
        assert_eq!(result.len(), 2, "two element list should be valid");
        assert_eq!(result[0], b"\x00", "the first element should be a null byte");
        assert_eq!(result[1], b"b", "the second element should be the single byte 'b'");

        let result = parse_alpn_encoded(b"\x00\x03\x01a\x00");
        assert!(result.is_err(), "an empty entry after a valid one should be invalid");

        let result = parse_alpn_encoded(b"\x00\x02\x02a");
        assert!(result.is_err(), "an entry overrunning the list should be invalid");

        let result = parse_alpn_encoded(b"\xff\xff\x00");
        assert!(result.is_err(), "a length larger than the input should be invalid");

        // The entry-count form deployed before is not a valid list.
        let count_form = b"\x00\x01\x2aBIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e";
        let result = parse_alpn_encoded(count_form);
        assert!(result.is_err(), "a u16 entry count should be invalid");

        let result = parse_alpn_encoded(BIP77_OPT_IN_RESPONSE)
            .expect("stock BIP 77 opt in response should parse correctly");
        assert_eq!(result.len(), 1, "pre canned BIP 77 opt-in response should have 1 element");
        assert_eq!(
            result[0], MAGIC_BIP77_PURPOSE,
            "the element should be the bip77 opt-in magic string"
        );
    }

    #[test]
    fn test_parse_alpn_entry_count() {
        let result =
            parse_alpn_entry_count(b"\x00\x01\x2aBIP77 454403bb-9f7b-4385-b31f-acd2dae20b7e")
                .expect("the count form directories served before should parse");
        assert_eq!(result, [MAGIC_BIP77_PURPOSE.to_vec()]);

        let result = parse_alpn_entry_count(b"\x00\x02\x01a\x01b").expect("two entries");
        assert_eq!(result, [b"a".to_vec(), b"b".to_vec()]);

        for (input, why) in [
            (&b""[..], "empty input"),
            (b"\x00\x00", "an empty list"),
            (b"\x00\x02\x01a", "too few entries"),
            (b"\x00\x01\x01a\x01b", "too many entries"),
            (b"\x00\x01\x00", "an empty entry"),
            (b"\x00\x01\x02a", "an entry overrunning the input"),
            (BIP77_OPT_IN_RESPONSE, "the length form"),
        ] {
            assert!(parse_alpn_entry_count(input).is_err(), "{why} should be invalid");
        }
    }

    // Probes run with the clock unpaused: a paused clock auto-advances to
    // PROBE_TIMEOUT while the runtime waits on the mock server's I/O, timing
    // the probe out before the request arrives. The clock is paused only to
    // advance past TTLs.
    #[tokio::test]
    async fn test_mock_429_retry_after() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");
        let prober = Prober::default();

        let retry_after_secs = 120u64;
        let mock_429 = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_status(429)
            .with_header("Retry-After", &retry_after_secs.to_string())
            .create_async()
            .await;

        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        mock_429.assert_async().await;
        assert_eq!(status.opt_in, OptIn::Unknown, "a rate-limited gateway has not answered");

        // Advance time by less than Retry-After — should use cached result (no new request)
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(retry_after_secs - 1)).await;
        let status = prober.check_opt_in(&url).await.expect("cached probe must succeed");
        assert_eq!(
            status.opt_in,
            OptIn::Unknown,
            "result should still be cached before Retry-After expires"
        );
        assert_eq!(status.retry_after(), Duration::from_secs(1), "clients wait out the rest");

        // Advance past Retry-After — cache should be expired, new request would be sent
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::time::resume();
        let mock_429_again = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_status(429)
            .with_header("Retry-After", &retry_after_secs.to_string())
            .create_async()
            .await;
        let _ = prober.check_opt_in(&url).await;
        mock_429_again.assert_async().await;
    }

    #[tokio::test]
    async fn test_mock_503_retry_after() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");
        let prober = Prober::default();

        let mock_503 = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_status(503)
            .with_header("Retry-After", "30")
            .create_async()
            .await;

        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        mock_503.assert_async().await;
        assert_eq!(status.opt_in, OptIn::Unknown, "an unavailable gateway has not answered");
        assert_eq!(
            status.retry_after(),
            Duration::from_secs(30),
            "the gateway's Retry-After is passed on"
        );
    }

    /// A gateway that cannot be reached, whether its name does not resolve or
    /// its port refuses connections, is unknown for a few seconds: clients
    /// are told to retry, and the host is not probed on every request.
    #[tokio::test]
    async fn test_unreachable_gateway_is_unknown_briefly() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused = GatewayUri::from_str(&format!("http://{}", closed.local_addr().unwrap()))
            .expect("valid gateway");
        drop(closed);
        // RFC 6761 guarantees .invalid never resolves
        let unresolvable = GatewayUri::from_static("https://gateway.invalid");

        let prober = Prober::default();
        let connect_error = TTLConfig::default().connect_error;
        for url in [refused, unresolvable] {
            let policy = prober.check_opt_in(&url).await.expect("probing must return a policy");
            assert_eq!(policy.opt_in, OptIn::Unknown, "{url:?} should be unknown, not refused");
            assert_eq!(policy.retry_after(), connect_error, "{url:?}");
            assert!(prober.gateways.write().await.get(&url).is_some(), "{url:?} should be cached");
        }
    }

    #[tokio::test]
    async fn test_mock_429_no_retry_after_uses_default() {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");
        let prober = Prober::default();

        let mock_429 = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_status(429)
            .create_async()
            .await;

        let status = prober.check_opt_in(&url).await.expect("probing must succeed");
        mock_429.assert_async().await;
        assert_eq!(status.opt_in, OptIn::Unknown, "a rate-limited gateway has not answered");

        // Should be cached — no new request sent
        let status = prober.check_opt_in(&url).await.expect("cached probe must succeed");
        assert_eq!(status.opt_in, OptIn::Unknown, "result should be cached with default TTL");
    }

    /// Probes a gateway answering 200 with `content_type` and a body that
    /// never ends. Returns the policy, or `None` if the probe was still
    /// reading after two seconds.
    async fn probe_endless_body(content_type: &'static str) -> Option<Policy> {
        let mut server = Server::new_async().await;
        let url =
            GatewayUri::from_str(&server.url()).expect("must be able to parse mock server URL");
        let _mock = server
            .mock("GET", RFC_9540_GATEWAY_PATH)
            .match_query(mockito::Matcher::Regex("^allowed_purposes$".into()))
            .with_header(hyper::header::CONTENT_TYPE.as_str(), content_type)
            .with_chunked_body(|w| loop {
                w.write_all(&[0; 64 * 1024])?;
            })
            .create_async()
            .await;

        let prober = Prober::default();
        tokio::time::timeout(Duration::from_secs(2), prober.check_opt_in(&url))
            .await
            .ok()
            .map(|policy| policy.expect("probing must return a policy"))
    }

    #[tokio::test]
    async fn probe_body_of_another_type_is_not_read() {
        let policy = probe_endless_body("text/html").await.expect("probe must not read the body");
        assert_eq!(policy.opt_in, OptIn::No);
    }

    #[tokio::test]
    async fn probe_body_is_read_up_to_a_limit() {
        let policy = probe_endless_body(ALLOWED_PURPOSES_CONTENT_TYPE)
            .await
            .expect("probe must stop reading at the limit");
        assert_eq!(policy.opt_in, OptIn::No);
    }
}
