//! Connect-time destination guard: refuse to hand the connector a private address.
//!
//! ## Why this lives at the resolver, not at the caller
//!
//! The obvious place to check a destination is where the target is accepted, and
//! for a control plane that is right. It is not sufficient for an engine, for two
//! reasons that a pre-check structurally cannot cover:
//!
//!   * **Redirects.** A public host the caller was allowed to reach can answer
//!     `302 http://10.0.0.5:8080/`. The pre-check saw the first hostname and
//!     nothing else. Following that redirect reaches an arbitrary internal host
//!     AND port, once per request.
//!   * **Rebinding.** A pre-check resolves once; the connector resolves again.
//!     A name whose record flips between the two passes the check and connects
//!     somewhere else.
//!
//! A resolver hook has neither gap, because it is the thing the connector asks
//! for an address, on every connection, including every redirect hop. Whatever
//! it does not return cannot be dialled.
//!
//! The connector does not ask it about a host that is already an address, so a
//! redirect to `http://10.0.0.5/` is refused by the client's redirect policy
//! instead. The policy applies the same rule as the resolver: what `block_internal`,
//! `block_metadata` and `keep_out` of [`crate::ClientConfig`] refuse between them.
//!
//! ## Why filtering rather than rejecting
//!
//! A name that resolves to both a public and a private address is not
//! necessarily hostile: split-horizon DNS and dual-homed hosts do this. Handing
//! back only the public addresses is both more permissive for those and STRICTER
//! against an attacker, because the connector never receives an internal address
//! to try. Rejecting the whole name would be the weaker choice dressed up as the
//! stricter one.
//!
//! ## Scope
//!
//! Off by default. Engines are supposed to reach arbitrary customer targets, and
//! a customer scanning their own RFC1918 network from a node inside it is the
//! product working. This is for the paths where the caller is anonymous and the
//! egress is shared: the free public tools. `ClientConfig::block_internal` turns
//! it on for a client and `dial`'s `block_internal` for a raw connection, and
//! nothing else should.
//!
//! A client that sends through a proxy never asks this resolver about a
//! destination, since the proxy looks names up. Such a client cannot have the
//! filter; see [`crate::egress`] for which combinations are refused.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

/// The one refusal message. Generic on purpose: the precise reason is a useful
/// oracle for mapping an internal network, which is the thing being prevented.
pub(crate) const NOT_PERMITTED: &str = "destination is not a permitted address";

/// Addresses an untrusted caller must never be able to reach through us. It lives in
/// `cfx_tunnel` because the node's gateway applies the same ranges and does not link
/// this crate.
pub use cfx_tunnel::is_internal;

/// Is `host`, as a URL spells it, an internal address? A name is not: names are
/// filtered when they are resolved. IPv6 may come with or without its brackets.
pub fn is_internal_literal(host: &str) -> bool {
    literal(host).is_some_and(|ip| is_internal(&ip))
}

/// Is `host`, as a URL spells it, a cloud metadata address? A name is not, as for
/// [`is_internal_literal`].
pub fn is_metadata_literal(host: &str) -> bool {
    literal(host).is_some_and(|ip| is_metadata(&ip))
}

/// The address `host` spells out, if it is one. IPv6 may come with or without its
/// brackets.
pub(crate) fn literal(host: &str) -> Option<IpAddr> {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .parse()
        .ok()
}

/// Does `host`, as a URL spells it, name this machine or its network outright: an
/// internal address, or `localhost` and the names under it, which a browser and most
/// resolvers answer with loopback without asking any DNS server. A trailing dot names
/// the same host.
pub fn is_internal_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    is_internal_literal(&host) || host == "localhost" || host.ends_with(".localhost")
}

/// Cloud instance metadata. Refused even where private addresses are allowed, because
/// reaching one through a name is how a scan of a web app turns into credentials for the
/// account it runs in. A scope file that lists the address itself still reaches it.
///
/// An IPv6 address that carries one of the IPv4 addresses is one too, in every form
/// [`is_internal`] unwraps (mapped, IPv4-compatible, NAT64's well-known prefix, 6to4),
/// and wherever NAT64's local-use prefix may carry it.
pub fn is_metadata(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            *v4 == Ipv4Addr::new(169, 254, 169, 254) || *v4 == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(v6) => {
            *v6 == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
                || carried(v6).any(|m| is_metadata(&IpAddr::V4(m)))
        }
    }
}

/// The exclusion of `scope` that keeps `ip` out on `port`, or on every port when none is
/// given, as [`cfx_scope::Scope::excluding`] names it. For an address a name resolved to:
/// the scope admits the name without knowing where it leads. An IPv6 address that carries
/// an IPv4 one, in the forms [`is_metadata`] reads, is kept out with it, since a connection
/// to it ends at that address.
pub fn excluding(scope: &cfx_scope::Scope, ip: &IpAddr, port: Option<u16>) -> Option<String> {
    let inner = match ip {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => Some(carried(v6).map(IpAddr::V4)),
    };
    std::iter::once(*ip)
        .chain(inner.into_iter().flatten())
        .find_map(|a| scope.excluding(&a.to_string(), port))
}

/// The IPv4 addresses `v6` stands for or may stand for.
fn carried(v6: &Ipv6Addr) -> impl Iterator<Item = Ipv4Addr> + use<> {
    cfx_tunnel::carried_v4(v6)
        .into_iter()
        .chain(local_nat64_v4(v6))
}

/// The IPv4 addresses an address in `64:ff9b:1::/48`, NAT64's prefix for use inside one
/// network, may carry. RFC 6052 puts it at a place that depends on the length of the
/// prefix the network chose, /48, /56, /64 or /96, which the address does not say, so
/// each place is read.
fn local_nat64_v4(v6: &Ipv6Addr) -> Vec<Ipv4Addr> {
    if v6.segments()[..3] != [0x64, 0xff9b, 1] {
        return Vec::new();
    }
    let o = v6.octets();
    [
        [o[6], o[7], o[9], o[10]],
        [o[7], o[9], o[10], o[11]],
        [o[9], o[10], o[11], o[12]],
        [o[12], o[13], o[14], o[15]],
    ]
    .into_iter()
    .map(Ipv4Addr::from)
    .collect()
}

/// Resolve `host` and keep only the addresses that are safe to dial.
///
/// For [`crate::dial`]. The addresses come back on port 0, for the caller to set.
pub(crate) async fn resolve_public(host: &str) -> io::Result<Vec<SocketAddr>> {
    resolve_except(host, is_internal).await
}

/// Resolve `host` and drop the addresses `refused` says no to, refusing it when none is
/// left. The addresses come back on port 0.
async fn resolve_except(
    host: &str,
    refused: impl Fn(&IpAddr) -> bool,
) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("could not resolve {host}: {e}")))?
        .filter(|a| !refused(&a.ip()))
        .collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            NOT_PERMITTED,
        ));
    }
    Ok(addrs)
}

/// Says whether an address may not be connected to.
pub type Refused = Arc<dyn Fn(&IpAddr) -> bool + Send + Sync>;

/// A DNS resolver that leaves out the addresses its rule refuses.
///
/// Implements the resolver trait of whichever backend(s) are compiled, so one
/// value can be installed on a `reqwest` or a `wreq` client.
#[derive(Clone)]
pub(crate) struct FilteringResolver(pub(crate) Refused);

impl reqwest::dns::Resolve for FilteringResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let refused = Arc::clone(&self.0);
        Box::pin(async move {
            let addrs = resolve_except(&host, |ip| refused(ip)).await?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(feature = "impersonate")]
impl wreq::dns::Resolve for FilteringResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        let host = name.as_str().to_string();
        let refused = Arc::clone(&self.0);
        Box::pin(async move {
            let addrs = resolve_except(&host, |ip| refused(ip)).await?;
            Ok(Box::new(addrs.into_iter()) as wreq::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A metadata address is refused where private ones are let through. Both are
    /// literals, which resolve without a query.
    #[tokio::test]
    async fn only_a_metadata_address_is_refused_when_private_ones_are_allowed() {
        let resolve = |host| resolve_except(host, is_metadata);
        assert!(resolve("169.254.169.254").await.is_err());
        assert!(resolve("100.100.100.200").await.is_err());
        let loopback = resolve("127.0.0.1").await.unwrap();
        assert_eq!(loopback[0].ip().to_string(), "127.0.0.1");
    }

    /// An exclusion takes in an address however a lookup gives it: as itself, or inside an
    /// IPv6 one that leads to it. One written with a port holds on that port alone.
    #[test]
    fn an_excluded_address_is_named_by_the_exclusion_that_takes_it_in() {
        let (scope, _) = cfx_scope::parse(&[
            "*.example.test".to_string(),
            "!203.0.113.0/24".to_string(),
            "!198.51.100.7:22".to_string(),
            "!2001:db8::/32".to_string(),
        ]);
        let ex = |ip: &str, port| excluding(&scope, &ip.parse().unwrap(), port);
        for ip in [
            "203.0.113.9",
            "::ffff:203.0.113.9",
            "64:ff9b::203.0.113.9",
            "64:ff9b:1::203.0.113.9",
            "2002:cb00:7109::1",
        ] {
            assert_eq!(ex(ip, Some(80)).as_deref(), Some("!203.0.113.0/24"), "{ip}");
            assert_eq!(ex(ip, None).as_deref(), Some("!203.0.113.0/24"), "{ip}");
        }
        assert_eq!(
            ex("2001:db8::1", Some(80)).as_deref(),
            Some("!2001:db8::/32")
        );
        assert_eq!(
            ex("198.51.100.7", Some(22)).as_deref(),
            Some("!198.51.100.7:22")
        );
        assert_eq!(ex("198.51.100.7", Some(80)), None);
        assert_eq!(ex("198.51.100.7", None), None);
        assert_eq!(ex("93.184.216.34", Some(80)), None);
        assert_eq!(ex("::ffff:93.184.216.34", Some(80)), None);
    }

    #[tokio::test]
    async fn a_name_resolving_only_inward_is_refused() {
        // localhost resolves to 127.0.0.1 and/or ::1, all of which are filtered,
        // leaving nothing to dial.
        assert!(resolve_public("localhost").await.is_err());
    }

    #[tokio::test]
    async fn the_error_does_not_name_the_address() {
        // The message must not become an oracle for what is on the inside.
        if let Err(e) = resolve_public("localhost").await {
            let e = e.to_string();
            assert!(!e.contains("127.0.0.1"), "error leaked the address: {e}");
            assert!(!e.contains("::1"), "error leaked the address: {e}");
        }
    }

    #[test]
    fn metadata_addresses() {
        for a in [
            "169.254.169.254",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
        ] {
            assert!(is_metadata(&a.parse().unwrap()), "{a}");
        }
        assert!(!is_metadata(&"169.254.1.1".parse().unwrap()));
    }

    fn metadata(a: &str) -> bool {
        is_metadata(&a.parse().unwrap())
    }

    /// NAT64's well-known prefix, which a translator on the path dials as the IPv4
    /// address it carries.
    #[test]
    fn a_metadata_address_behind_nat64_is_one() {
        assert!(metadata("64:ff9b::a9fe:a9fe"));
        assert!(metadata("64:ff9b::100.100.100.200"));
        assert!(!metadata("64:ff9b::808:808"));
    }

    /// NAT64's local-use prefix, at each place RFC 6052 may put the IPv4 address.
    #[test]
    fn a_metadata_address_behind_local_nat64_is_one() {
        for a in [
            "64:ff9b:1::a9fe:a9fe",       // /96
            "64:ff9b:1:0:a9:fea9:fe00:0", // /64
            "64:ff9b:1:a9:fe:a9fe::",     // /56
            "64:ff9b:1:a9fe:a9:fe00::",   // /48
        ] {
            assert!(metadata(a), "{a}");
        }
        assert!(!metadata("64:ff9b:1::808:808"));
    }

    #[test]
    fn a_metadata_address_in_6to4_is_one() {
        assert!(metadata("2002:a9fe:a9fe::"));
        assert!(metadata("2002:a9fe:a9fe:1::1"));
        assert!(!metadata("2002:808:808::"));
    }

    #[test]
    fn a_metadata_address_written_ipv4_compatible_is_one() {
        assert!(metadata("::a9fe:a9fe"));
        assert!(metadata("::100.100.100.200"));
        assert!(!metadata("::808:808"));
    }
}

#[cfg(test)]
mod client_tests {
    use crate::{ClientConfig, Egress, Redirect, build_client};

    /// End-to-end through a real built client: the guard must stop the request
    /// at resolution, not merely exist as a filter function.
    ///
    /// Uses `localhost` because it resolves offline and only ever to loopback,
    /// so this asserts real behaviour without needing the network.
    #[tokio::test]
    async fn a_guarded_client_cannot_reach_loopback() {
        let client = build_client(
            ClientConfig {
                block_internal: true,
                redirect: Redirect::None,
                timeout: Some(std::time::Duration::from_secs(5)),
                ..Default::default()
            },
            &Egress::Direct,
        )
        .expect("client builds");

        let err = client
            .get("http://localhost/")
            .send()
            .await
            .expect_err("request to loopback must fail");
        let msg = err.to_string().to_lowercase();
        // Whatever the backend wraps it in, it must not have connected.
        assert!(
            !msg.contains("404") && !msg.contains("status"),
            "looks like it actually connected: {msg}"
        );
    }

    /// The same client with the guard off is unchanged, so enabling the flag is
    /// what changes behaviour and nothing else does.
    #[tokio::test]
    async fn an_unguarded_client_still_resolves_loopback() {
        let client = build_client(
            ClientConfig {
                block_internal: false,
                redirect: Redirect::None,
                timeout: Some(std::time::Duration::from_millis(1500)),
                ..Default::default()
            },
            &Egress::Direct,
        )
        .expect("client builds");

        // Nothing is listening, so this fails to CONNECT rather than failing to
        // RESOLVE. Either way it errors; what matters is that the failure is not
        // the guard's, which is why the message is checked.
        if let Err(e) = client.get("http://localhost:1/").send().await {
            assert!(
                !e.to_string().contains("not a permitted address"),
                "guard fired while disabled: {e}"
            );
        }
    }
}
