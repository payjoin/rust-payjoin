use std::collections::HashMap;
use std::fmt::Debug;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::combinators::BoxBody;
use hyper::body::Bytes;
use hyper::{Request, Response};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::instrument;

use crate::metrics::MetricsService;
use crate::ohttp_relay::address::AddressPolicy;
use crate::ohttp_relay::error::Error;
use crate::ohttp_relay::gateway_prober::ClientProbes;
use crate::ohttp_relay::GatewayUri;

#[cfg(feature = "connect-bootstrap")]
pub mod connect;

#[cfg(feature = "ws-bootstrap")]
pub mod ws;

/// Maximum number of concurrent OHTTP bootstrap tunnels. Each tunnel pins two
/// file descriptors (the inbound upgraded socket and the outbound TCP stream),
/// so an unbounded number of them can exhaust the process descriptor limit.
pub(crate) const MAX_CONCURRENT_TUNNELS: usize = 1024;

/// Maximum number of concurrent bootstrap tunnels of one client, counted
/// under the same key as its gateway probes (see [`ClientProbes::key`]).
///
/// A client needs one tunnel per key fetch, and a fetch ends after a TLS
/// handshake and one request. Sixteen leaves room for the clients of a
/// household, office or carrier-grade NAT behind one address fetching keys at
/// the same time, while one address can hold no more than a sixty-fourth of
/// [`MAX_CONCURRENT_TUNNELS`], so keeping every other client from bootstrapping
/// takes as many addresses.
pub(crate) const MAX_TUNNELS_PER_CLIENT: usize = 16;

/// Maximum lifetime of a single bootstrap tunnel. OHTTP key bootstrap is a
/// short request/response exchange, so a tunnel still open after this is
/// assumed stalled and is torn down to release its descriptors.
pub(crate) const TUNNEL_TIMEOUT: Duration = Duration::from_secs(60);

/// Resource bounds shared by the CONNECT and WebSocket bootstrap tunnels.
///
/// Bootstrap tunnels are the only relay path that holds descriptors open for an
/// unbounded time without these limits: a stalled or malicious client can pin
/// two descriptors per tunnel indefinitely. The semaphore caps concurrency and
/// the timeout caps lifetime, so total descriptor use stays bounded. The
/// per-client count keeps one client from holding every permit.
#[derive(Debug, Clone)]
pub(crate) struct TunnelLimits {
    /// Caps the number of concurrent tunnels.
    pub(crate) semaphore: Arc<Semaphore>,
    /// Caps the lifetime of each tunnel.
    pub(crate) timeout: Duration,
    /// Caps the number of concurrent tunnels of each client.
    pub(crate) by_client: ClientTunnels,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_TUNNELS)),
            timeout: TUNNEL_TIMEOUT,
            by_client: ClientTunnels::default(),
        }
    }
}

impl TunnelLimits {
    /// Take a tunnel permit for a request from `client`: first one of the
    /// client's own, then one of the relay-wide ones. Without a client
    /// address, or with one that does not identify a single client (see
    /// [`ClientProbes::key`]), only the relay-wide limit applies.
    ///
    /// Returns `None` if either limit is reached. The tunnel counts against
    /// both until the returned permit is dropped.
    pub(crate) fn acquire(&self, client: Option<IpAddr>) -> Option<TunnelPermit> {
        let client = match client.and_then(ClientProbes::key) {
            Some(key) => Some(self.by_client.acquire(key)?),
            None => None,
        };
        let global = self.semaphore.clone().try_acquire_owned().ok()?;
        Some(TunnelPermit { _client: client, _global: global })
    }
}

/// How many bootstrap tunnels each client has open.
#[derive(Debug, Clone)]
pub(crate) struct ClientTunnels {
    max_per_client: usize,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Default for ClientTunnels {
    fn default() -> Self { Self::new(MAX_TUNNELS_PER_CLIENT) }
}

impl ClientTunnels {
    pub(crate) fn new(max_per_client: usize) -> Self {
        Self { max_per_client, counts: Arc::default() }
    }

    /// Count a tunnel under `key`, unless it already has `max_per_client`
    /// open. The tunnel counts until the returned slot is dropped.
    fn acquire(&self, key: IpAddr) -> Option<ClientTunnelSlot> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(key).or_default();
        if *count >= self.max_per_client {
            return None;
        }
        *count += 1;
        Some(ClientTunnelSlot { tunnels: self.clone(), key })
    }

    /// How many tunnels are counted under `key`.
    #[cfg(test)]
    fn count(&self, key: IpAddr) -> usize {
        self.counts.lock().unwrap_or_else(|e| e.into_inner()).get(&key).copied().unwrap_or(0)
    }
}

/// One client's open tunnel, released on drop.
#[derive(Debug)]
struct ClientTunnelSlot {
    tunnels: ClientTunnels,
    key: IpAddr,
}

impl Drop for ClientTunnelSlot {
    fn drop(&mut self) {
        let mut counts = self.tunnels.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// A tunnel's place under the per-client and the relay-wide limit, both
/// released on drop. Holding it inside the tunnel task releases them however
/// the tunnel ends.
#[derive(Debug)]
pub(crate) struct TunnelPermit {
    _client: Option<ClientTunnelSlot>,
    _global: OwnedSemaphorePermit,
}

/// Records a bootstrap tunnel as open for as long as it is held, and records it
/// closed on drop. Holding the guard inside the tunnel task means the close is
/// recorded however the tunnel ends -- normal close, I/O error, timeout
/// teardown, or panic -- so the active-tunnel gauge cannot drift.
pub(crate) struct TunnelGuard {
    metrics: MetricsService,
}

impl TunnelGuard {
    pub(crate) fn open(metrics: MetricsService) -> Self {
        metrics.record_tunnel_open();
        Self { metrics }
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) { self.metrics.record_tunnel_close(); }
}

/// Drive a bootstrap tunnel to completion, tearing it down if it stays open
/// longer than `timeout`. The deadline covers the whole tunnel lifecycle (DNS,
/// HTTP upgrade, outbound connect, and byte proxying), so a stalled client
/// cannot pin its descriptors past the deadline. Returns `Some(output)` when
/// the tunnel finished on its own and `None` when the deadline tore it down.
pub(crate) async fn run_tunnel_within<F: std::future::Future>(
    timeout: Duration,
    tunnel: F,
) -> Option<F::Output> {
    tokio::time::timeout(timeout, tunnel).await.ok()
}

/// Take a tunnel permit for a request from `client`, or refuse the request
/// for as long as a tunnel may live.
pub(crate) fn acquire_tunnel(
    limits: &TunnelLimits,
    client: Option<IpAddr>,
    metrics: &MetricsService,
) -> Result<TunnelPermit, Error> {
    limits.acquire(client).ok_or_else(|| {
        metrics.record_tunnel_shed();
        Error::Unavailable(limits.timeout)
    })
}

#[instrument(skip(limits, metrics))]
pub(crate) async fn handle_ohttp_keys<B>(
    req: Request<B>,
    gateway_origin: GatewayUri,
    address_policy: AddressPolicy,
    limits: &TunnelLimits,
    metrics: &MetricsService,
    client: Option<IpAddr>,
) -> Result<Response<BoxBody<Bytes, hyper::Error>>, Error>
where
    B: Send + Debug + 'static,
{
    #[cfg(feature = "connect-bootstrap")]
    if connect::is_connect_request(&req) {
        return connect::try_upgrade(req, gateway_origin, address_policy, limits, metrics, client)
            .await;
    }

    #[cfg(feature = "ws-bootstrap")]
    if ws::is_websocket_request(&req) {
        return ws::try_upgrade(req, gateway_origin, address_policy, limits, metrics, client).await;
    }

    Err(Error::BadRequest("Not a supported proxy upgrade request".to_string()))
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::{IpAddr, SocketAddr};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    use hyper::body::Incoming;
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;

    use super::{
        handle_ohttp_keys, run_tunnel_within, ClientTunnels, TunnelLimits, MAX_TUNNELS_PER_CLIENT,
    };
    use crate::metrics::MetricsService;
    use crate::ohttp_relay::address::AddressPolicy;
    use crate::ohttp_relay::GatewayUri;

    fn ip(s: &str) -> IpAddr { s.parse().expect("valid address") }

    fn limits(global: usize, per_client: usize, timeout: Duration) -> TunnelLimits {
        TunnelLimits {
            semaphore: Arc::new(Semaphore::new(global)),
            timeout,
            by_client: ClientTunnels::new(per_client),
        }
    }

    /// Whether every permit, relay-wide and of `client`, is back.
    fn all_released(limits: &TunnelLimits, global: usize, client: IpAddr) -> bool {
        limits.semaphore.available_permits() == global && limits.by_client.count(client) == 0
    }

    #[test]
    fn one_client_cannot_take_a_permit_beyond_its_limit() {
        let limits = limits(64, MAX_TUNNELS_PER_CLIENT, Duration::from_secs(60));
        let held: Vec<_> = (0..MAX_TUNNELS_PER_CLIENT)
            .map(|_| limits.acquire(Some(ip("8.8.8.8"))).expect("within the client's limit"))
            .collect();
        assert!(limits.acquire(Some(ip("8.8.8.8"))).is_none(), "past the client's limit");
        assert!(limits.acquire(Some(ip("9.9.9.9"))).is_some(), "another client gets one");
        drop(held);
        assert!(limits.acquire(Some(ip("8.8.8.8"))).is_some(), "released on drop");
        assert!(all_released(&limits, 64, ip("8.8.8.8")));
    }

    #[test]
    fn a_refused_client_takes_no_relay_wide_permit() {
        let limits = limits(4, 1, Duration::from_secs(60));
        let _held = limits.acquire(Some(ip("8.8.8.8"))).expect("first tunnel");
        assert!(limits.acquire(Some(ip("8.8.8.8"))).is_none());
        assert_eq!(limits.semaphore.available_permits(), 3);
    }

    #[test]
    fn a_refused_relay_wide_permit_takes_no_client_permit() {
        let limits = limits(0, 1, Duration::from_secs(60));
        assert!(limits.acquire(Some(ip("8.8.8.8"))).is_none());
        assert_eq!(limits.by_client.count(ip("8.8.8.8")), 0);
    }

    #[test]
    fn an_ipv6_client_is_counted_per_64() {
        let limits = limits(64, 1, Duration::from_secs(60));
        let _held = limits.acquire(Some(ip("2606:4700:1:2::1"))).expect("first tunnel");
        assert!(limits.acquire(Some(ip("2606:4700:1:2::ffff"))).is_none(), "same /64");
        assert!(limits.acquire(Some(ip("2606:4700:1:3::1"))).is_some(), "another /64");
    }

    /// Without a client address, or behind a proxy on a loopback or private
    /// address, only the relay-wide limit applies.
    #[test]
    fn requests_without_a_client_address_share_the_global_limit() {
        for client in [None, Some("127.0.0.1"), Some("::1"), Some("172.17.0.1"), Some("10.0.0.2")] {
            let client = client.map(ip);
            let limits = limits(4, 1, Duration::from_secs(60));
            let held: Vec<_> = (0..4)
                .map(|_| limits.acquire(client).expect("within the relay-wide limit"))
                .collect();
            assert!(limits.acquire(client).is_none(), "client {client:?}");
            drop(held);
        }
    }

    /// The two ways a client opens a bootstrap tunnel.
    #[derive(Clone, Copy, Debug)]
    enum Kind {
        #[cfg(feature = "connect-bootstrap")]
        Connect,
        #[cfg(feature = "ws-bootstrap")]
        WebSocket,
    }

    const KINDS: &[Kind] = &[
        #[cfg(feature = "connect-bootstrap")]
        Kind::Connect,
        #[cfg(feature = "ws-bootstrap")]
        Kind::WebSocket,
    ];

    /// Serve bootstrap tunnels to `gateway` under `limits`, taking each
    /// request's client address from its `x-client` header.
    async fn relay(limits: TunnelLimits, gateway: SocketAddr) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let addr = listener.local_addr().expect("relay address");
        let gateway = GatewayUri::from_str(&format!("http://{gateway}")).expect("gateway uri");
        let metrics = MetricsService::new(None);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let (limits, gateway, metrics) = (limits.clone(), gateway.clone(), metrics.clone());
                let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let (limits, gateway, metrics) =
                        (limits.clone(), gateway.clone(), metrics.clone());
                    async move {
                        let client = req
                            .headers()
                            .get("x-client")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.parse().ok());
                        let res = handle_ohttp_keys(
                            req,
                            gateway,
                            AddressPolicy::Any,
                            &limits,
                            &metrics,
                            client,
                        )
                        .await;
                        Ok::<_, Infallible>(res.unwrap_or_else(|e| e.to_response()))
                    }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades(),
                );
            }
        });
        addr
    }

    /// Open a tunnel of `kind` through `relay` as `client`, and return the
    /// status the relay answered and the connection.
    async fn open(kind: Kind, relay: SocketAddr, client: IpAddr) -> (u16, TcpStream) {
        let mut stream = TcpStream::connect(relay).await.expect("connect to relay");
        let head = match kind {
            #[cfg(feature = "connect-bootstrap")]
            Kind::Connect => format!(
                "CONNECT gateway.example:443 HTTP/1.1\r\nHost: gateway.example:443\r\n\
                 x-client: {client}\r\n\r\n"
            ),
            #[cfg(feature = "ws-bootstrap")]
            Kind::WebSocket => format!(
                "GET / HTTP/1.1\r\nHost: relay.example\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nx-client: {client}\r\n\r\n"
            ),
        };
        stream.write_all(head.as_bytes()).await.expect("send request");
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            let byte = stream.read_u8().await.expect("read response head");
            response.push(byte);
        }
        let status = std::str::from_utf8(&response[9..12]).expect("status").parse().expect("code");
        (status, stream)
    }

    /// A gateway that reads each connection to its end and then closes it,
    /// as a TLS server does when its client goes away.
    async fn gateway() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gateway");
        let addr = listener.local_addr().expect("gateway address");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let mut sink = Vec::new();
                    let _ = stream.read_to_end(&mut sink).await;
                });
            }
        });
        addr
    }

    /// A local address nothing listens on.
    async fn unreachable_gateway() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("address")
    }

    async fn wait_until_released(limits: &TunnelLimits, global: usize, client: IpAddr) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !all_released(limits, global, client) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("every permit must be released");
    }

    fn opened(kind: Kind) -> u16 {
        match kind {
            #[cfg(feature = "connect-bootstrap")]
            Kind::Connect => 200,
            #[cfg(feature = "ws-bootstrap")]
            Kind::WebSocket => 101,
        }
    }

    #[tokio::test]
    async fn one_client_cannot_open_a_tunnel_beyond_its_limit() {
        for &kind in KINDS {
            let limits = limits(3, 2, Duration::from_secs(60));
            let relay = relay(limits.clone(), gateway().await).await;

            let (first, _a1) = open(kind, relay, ip("8.8.8.8")).await;
            let (second, _a2) = open(kind, relay, ip("8.8.8.8")).await;
            let (third, _) = open(kind, relay, ip("8.8.8.8")).await;
            let (other, _b) = open(kind, relay, ip("9.9.9.9")).await;

            assert_eq!([first, second], [opened(kind); 2], "{kind:?} within the client's limit");
            assert_eq!(third, 503, "{kind:?} past the client's limit");
            assert_eq!(other, opened(kind), "{kind:?} another client still gets a tunnel");
        }
    }

    #[tokio::test]
    async fn permits_are_released_when_the_tunnel_closes() {
        for &kind in KINDS {
            let limits = limits(4, 2, Duration::from_secs(60));
            let relay = relay(limits.clone(), gateway().await).await;
            let (status, mut stream) = open(kind, relay, ip("8.8.8.8")).await;
            assert_eq!(status, opened(kind));
            match kind {
                #[cfg(feature = "connect-bootstrap")]
                Kind::Connect => {
                    stream.write_all(b"hello").await.expect("send");
                    stream.shutdown().await.expect("close");
                    let mut rest = Vec::new();
                    stream.read_to_end(&mut rest).await.expect("relay closes");
                }
                #[cfg(feature = "ws-bootstrap")]
                Kind::WebSocket => {
                    use futures::{SinkExt, StreamExt};
                    use tokio_tungstenite::tungstenite::protocol::{Message, Role};
                    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                        stream,
                        Role::Client,
                        None,
                    )
                    .await;
                    ws.send(Message::Binary(b"hello".to_vec().into())).await.expect("send");
                    ws.close(None).await.expect("close");
                    while let Some(Ok(_)) = ws.next().await {}
                }
            }
            wait_until_released(&limits, 4, ip("8.8.8.8")).await;
        }
    }

    #[tokio::test]
    async fn permits_are_released_when_the_tunnel_fails() {
        for &kind in KINDS {
            let limits = limits(4, 2, Duration::from_secs(60));
            let relay = relay(limits.clone(), unreachable_gateway().await).await;
            let (status, _stream) = open(kind, relay, ip("8.8.8.8")).await;
            assert_eq!(status, opened(kind));
            // The connection stays open: only the failed gateway connection
            // ends the tunnel.
            wait_until_released(&limits, 4, ip("8.8.8.8")).await;
        }
    }

    #[tokio::test]
    async fn permits_are_released_when_the_tunnel_times_out() {
        for &kind in KINDS {
            let limits = limits(4, 2, Duration::from_millis(500));
            let relay = relay(limits.clone(), gateway().await).await;
            let (status, _stream) = open(kind, relay, ip("8.8.8.8")).await;
            assert_eq!(status, opened(kind));
            // Neither the client nor the gateway ends the tunnel.
            wait_until_released(&limits, 4, ip("8.8.8.8")).await;
        }
    }

    #[tokio::test]
    async fn permits_are_released_when_the_client_hangs_up() {
        for &kind in KINDS {
            let limits = limits(4, 2, Duration::from_secs(60));
            let relay = relay(limits.clone(), gateway().await).await;
            let (status, stream) = open(kind, relay, ip("8.8.8.8")).await;
            assert_eq!(status, opened(kind));
            drop(stream);
            wait_until_released(&limits, 4, ip("8.8.8.8")).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_tunnel_is_torn_down_at_deadline() {
        // A tunnel future that never makes progress must be torn down once the
        // timeout elapses, so its descriptors are released rather than pinned.
        let never = std::future::pending::<std::io::Result<()>>();
        let outcome = run_tunnel_within(Duration::from_secs(30), never).await;
        assert!(outcome.is_none(), "stalled tunnel must time out");
    }

    #[tokio::test(start_paused = true)]
    async fn completed_tunnel_returns_its_result() {
        // A tunnel that finishes before the deadline returns its own result
        // untouched.
        let done = std::future::ready(Ok::<(), std::io::Error>(()));
        let outcome = run_tunnel_within(Duration::from_secs(30), done).await;
        assert!(matches!(outcome, Some(Ok(()))), "completed tunnel returns its result");
    }
}
