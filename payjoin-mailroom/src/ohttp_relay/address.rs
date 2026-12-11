//! Which network addresses the relay may connect to on a client's behalf.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use http::Uri;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

use super::error::BoxError;

/// Which addresses the relay may connect to.
///
/// Clients name the gateways the relay connects to, so a relay that connected
/// anywhere would let them reach services on the relay's own host, cloud
/// metadata endpoints and private networks. Addresses are checked after DNS
/// resolution, and the connection is made to an address that was checked, so
/// a name that resolves differently by the time of the connection cannot get
/// around the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressPolicy {
    /// Only publicly routable unicast addresses.
    PublicOnly,
    /// Any address, as local test networks need.
    #[cfg(any(test, feature = "_manual-tls"))]
    Any,
}

impl AddressPolicy {
    pub(crate) fn permits(self, ip: IpAddr) -> bool {
        match self {
            #[cfg(any(test, feature = "_manual-tls"))]
            Self::Any => true,
            Self::PublicOnly => is_public(ip),
        }
    }

    /// Resolve `authority` (`host:port`) to the first address this policy
    /// permits.
    #[cfg(any(feature = "connect-bootstrap", feature = "ws-bootstrap"))]
    pub(crate) async fn resolve(self, authority: &str) -> io::Result<SocketAddr> {
        let mut any = false;
        for addr in tokio::net::lookup_host(authority).await? {
            any = true;
            if self.permits(addr.ip()) {
                return Ok(addr);
            }
        }
        Err(if any {
            not_public()
        } else {
            io::Error::new(io::ErrorKind::NotFound, "gateway resolved to no addresses")
        })
    }
}

fn not_public() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "gateway address is not publicly routable")
}

pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0 // "this network"
        || a == 10
        || a == 127
        || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT)
        || (a == 169 && b == 254) // link-local, including cloud metadata
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // documentation
        || (a == 192 && b == 168)
        || (a == 198 && (18..20).contains(&b)) // benchmarking
        || (a == 198 && b == 51 && c == 100) // documentation
        || (a == 203 && b == 0 && c == 113) // documentation
        || a >= 224) // multicast, reserved and broadcast
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let s = ip.segments();
    // NAT64 (RFC 6052): on an IPv6-only host behind DNS64, public IPv4
    // gateways resolve into this prefix, and the translator reaches the
    // embedded IPv4 address, which must be public too.
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return is_public_v4(embedded_v4(s[6], s[7]));
    }
    // 6to4 (RFC 3056) carries an IPv4 address the same way.
    if s[0] == 0x2002 {
        return is_public_v4(embedded_v4(s[1], s[2]));
    }
    // Only global unicast (2000::/3), minus the special-purpose block
    // 2001::/23 (Teredo, benchmarking, ORCHID) and the documentation blocks
    // 2001:db8::/32 and 3fff::/20.
    (s[0] & 0xe000) == 0x2000
        && !(s[0] == 0x2001 && s[1] < 0x200)
        && !(s[0] == 0x2001 && s[1] == 0xdb8)
        && !(s[0] == 0x3fff && s[1] < 0x1000)
}

fn embedded_v4(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

/// Resolves names to the addresses a policy permits, failing if none are.
#[derive(Debug, Clone)]
pub(crate) struct PolicyResolver(AddressPolicy);

impl tower::Service<Name> for PolicyResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let policy = self.0;
        Box::pin(async move {
            // The connector replaces port 0 with the gateway's port.
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|addr| policy.permits(addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(not_public());
            }
            Ok(addrs.into_iter())
        })
    }
}

/// A TCP connector that only connects to addresses its policy permits.
#[derive(Debug, Clone)]
pub(crate) struct PolicyConnector {
    http: HttpConnector<PolicyResolver>,
    policy: AddressPolicy,
}

impl PolicyConnector {
    pub(crate) fn new(policy: AddressPolicy, connect_timeout: Option<std::time::Duration>) -> Self {
        let mut http = HttpConnector::new_with_resolver(PolicyResolver(policy));
        // The TLS connector wrapping this one enforces the scheme.
        http.enforce_http(false);
        http.set_connect_timeout(connect_timeout);
        Self { http, policy }
    }
}

impl tower::Service<Uri> for PolicyConnector {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        // HttpConnector connects to a literal address without asking the
        // resolver, so literals are checked here.
        let literal = dst
            .host()
            .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
            .and_then(|host| host.parse::<IpAddr>().ok());
        if literal.is_some_and(|ip| !self.policy.permits(ip)) {
            return Box::pin(async { Err(not_public().into()) });
        }
        let connecting = self.http.call(dst);
        Box::pin(async move { connecting.await.map_err(Into::into) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_permitted() {
        for refused in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "127.1.2.3",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
            "3fff::1",
            "3fff:fff::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ] {
            let ip: IpAddr = refused.parse().unwrap();
            assert!(!AddressPolicy::PublicOnly.permits(ip), "{refused} must be refused");
            assert!(AddressPolicy::Any.permits(ip), "{refused} is permitted for tests");
        }
        for permitted in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::",
            "2606:4700::1111",
            "3ffe::1",
            "3fff:1000::1",
        ] {
            let ip: IpAddr = permitted.parse().unwrap();
            assert!(AddressPolicy::PublicOnly.permits(ip), "{permitted} must be permitted");
        }
    }

    #[cfg(any(feature = "connect-bootstrap", feature = "ws-bootstrap"))]
    #[tokio::test]
    async fn names_resolving_to_loopback_are_refused() {
        let err = AddressPolicy::PublicOnly.resolve("localhost:443").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(AddressPolicy::Any.resolve("localhost:443").await.unwrap().ip().is_loopback());
    }
}
