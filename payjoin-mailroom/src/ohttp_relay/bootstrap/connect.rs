use std::fmt::Debug;
use std::net::{IpAddr, SocketAddr};

use http_body_util::combinators::BoxBody;
use hyper::body::Bytes;
use hyper::upgrade::Upgraded;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tracing::{debug, error, instrument};

use crate::metrics::MetricsService;
use crate::ohttp_relay::address::AddressPolicy;
use crate::ohttp_relay::bootstrap::{
    acquire_tunnel, run_tunnel_within, TunnelGuard, TunnelLimits, TunnelPermit,
};
use crate::ohttp_relay::error::Error;
use crate::ohttp_relay::{empty, GatewayUri};

pub(crate) fn is_connect_request<B>(req: &Request<B>) -> bool { Method::CONNECT == req.method() }

#[instrument(skip(limits, metrics))]
pub(crate) async fn try_upgrade<B>(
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
    // Reject before doing any work (including DNS resolution) when the
    // client's or the relay's tunnel budget is exhausted, so a flood of
    // bootstrap requests cannot pin an unbounded number of file descriptors.
    let permit = acquire_tunnel(limits, client, metrics)?;

    let timeout = limits.timeout;
    let guard = TunnelGuard::open(metrics.clone());
    tokio::task::spawn(async move {
        let _guard = guard;
        match run_tunnel_within(
            timeout,
            tunnel_after_upgrade(req, gateway_origin, address_policy, permit),
        )
        .await
        {
            Some(Ok(())) => {}
            Some(Err(e)) => error!("server io error: {}", e),
            None => debug!("tunnel exceeded {timeout:?}, closing"),
        }
    });

    Ok(Response::new(empty()))
}

async fn tunnel_after_upgrade<B>(
    req: Request<B>,
    gateway_origin: GatewayUri,
    address_policy: AddressPolicy,
    permit: TunnelPermit,
) -> std::io::Result<()>
where
    B: Send + Debug + 'static,
{
    // Hold the permit for the entire tunnel lifecycle: DNS, HTTP upgrade,
    // outbound connect, and byte proxying.
    let _permit = permit;
    let addr = gateway_origin.resolve(address_policy).await?;
    let upgraded = hyper::upgrade::on(req).await.map_err(std::io::Error::other)?;
    tunnel(upgraded, addr).await
}

/// Create a TCP connection to host:port, build a tunnel between the connection and
/// the upgraded connection
#[instrument]
async fn tunnel(upgraded: Upgraded, addr: SocketAddr) -> std::io::Result<()> {
    let mut server = TcpStream::connect(addr).await?;
    let mut upgraded = TokioIo::new(upgraded);
    tokio::io::copy_bidirectional(&mut upgraded, &mut server).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    use hyper::{Method, Request};
    use tokio::sync::Semaphore;

    use super::try_upgrade;
    use crate::metrics::MetricsService;
    use crate::ohttp_relay::address::AddressPolicy;
    use crate::ohttp_relay::bootstrap::TunnelLimits;
    use crate::ohttp_relay::error::Error;
    use crate::ohttp_relay::GatewayUri;

    #[tokio::test]
    async fn rejects_when_tunnel_budget_exhausted() {
        // No permits available: the next bootstrap request must be rejected
        // before any upgrade or gateway connection is attempted.
        let limits = TunnelLimits {
            semaphore: Arc::new(Semaphore::new(0)),
            timeout: Duration::from_secs(60),
            by_client: Default::default(),
        };
        let metrics = MetricsService::new(None);
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .expect("valid request");
        let gateway = GatewayUri::from_str("https://example.com").expect("valid gateway");

        let err = try_upgrade(req, gateway, AddressPolicy::PublicOnly, &limits, &metrics, None)
            .await
            .expect_err("should be rejected");

        assert!(matches!(err, Error::Unavailable(_)));
    }
}
