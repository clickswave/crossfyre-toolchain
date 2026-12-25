//! Origin discovery: find a target's real origin IP behind a CDN/WAF.
//!
//! The highest-ROI evasion move. If we can reach the origin directly the WAF is
//! bypassed outright, and the exposure is itself a reportable finding. This is a
//! collector + validator, not a hosted browser:
//!   1. gather candidate hostnames (cert-transparency SANs + the apex + common
//!      non-proxied prefixes),
//!   2. resolve them to IPs,
//!   3. drop a CDN's or WAF's edges (see [`crate::scanners::cdn`]) and the addresses
//!      the site itself is served from,
//!   4. validate each remaining IP by requesting it directly with the target's
//!      real SNI + Host and comparing the response to the site's own page.
//!
//! The page compared is the one the domain's redirects end on, while they stay on the
//! domain: it is asked of each candidate by its own URL, and no redirect of a candidate is
//! followed, as the hop after it would go wherever DNS says, back to the CDN.
//!
//! A direct response that is byte-identical to the fronted one is a confirmed
//! origin; one that serves the same app on the same status is a likely origin. Where
//! nothing shows a CDN in front of the site no address is confirmed, as there is nothing
//! it would be the origin behind.

use crate::libs::dns::{Asked, create_resolver};
use crate::scanners::cdn;
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::HashSet;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use transport::{Redirect, Url};

/// Cap on hostnames resolved and IPs validated, so a target with thousands of
/// certs cannot turn discovery into an unbounded sweep. Excess is logged, never
/// silently dropped.
const MAX_HOSTS: usize = 600;
const MAX_CANDIDATE_IPS: usize = 120;

#[derive(Debug, Clone)]
pub struct OriginFinding {
    pub ip: IpAddr,
    /// The hostname that resolved to this IP.
    pub host: String,
    /// "confirmed" (the page a CDN fronts, byte for byte), "likely" (the same page where
    /// that says less, or the same app + status), or "reachable".
    pub confidence: &'static str,
    pub note: String,
}

#[derive(Deserialize)]
struct CrtEntry {
    name_value: String,
}

fn hash_body(bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

/// Why origin discovery does not run with this egress, or `None` when it does.
///
/// Validating a candidate means connecting to that address and nowhere else, with
/// the target's name pinned to it. Through a proxy the proxy would look the name up
/// again and reach the CDN, so every candidate would be measured against the very
/// thing it is meant to get around. Refused rather than run from this machine's
/// own address instead.
pub fn refused(egress: &transport::Egress) -> Option<&'static str> {
    egress.is_proxied().then_some(
        "Origin discovery connects to candidate addresses directly and cannot run through \
         a proxy",
    )
}

/// The client for one origin probe. `resolve` pins the target host to a candidate IP so
/// the request keeps the real SNI + Host while hitting that IP. It follows no redirect: the
/// pin holds for one name, and a hop to another is looked up as anyone would.
fn probe_config(
    evasive: bool,
    timeout_ms: u64,
    resolve: Vec<(String, SocketAddr)>,
) -> transport::ClientConfig {
    transport::ClientConfig {
        timeout: Some(Duration::from_millis(timeout_ms)),
        redirect: Redirect::None,
        accept_invalid_certs: true,
        user_agent: Some(
            adaptive::identity::resolve(&adaptive::identity::Mode::Evasive, None).user_agent,
        ),
        emulate: evasive,
        resolve,
        ..Default::default()
    }
}

/// Cert-transparency SAN hostnames for the domain, via crt.sh.
async fn crt_sh_hosts(c: &transport::Client, domain: &str) -> HashSet<String> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    if let Ok(resp) = c.get(&url).send().await
        && let Ok(entries) = resp.json::<Vec<CrtEntry>>().await
    {
        return hosts_in(&entries, domain);
    }
    HashSet::new()
}

/// The host names `entries` give that are `domain` or under it.
fn hosts_in(entries: &[CrtEntry], domain: &str) -> HashSet<String> {
    let dot = format!(".{domain}");
    entries
        .iter()
        .flat_map(|e| e.name_value.split(['\n', '\r']))
        .map(|raw| raw.trim().trim_start_matches("*.").to_lowercase())
        .filter(|h| crate::scanners::passive_scan::is_host_name(h))
        .filter(|h| h == domain || h.ends_with(&dot))
        .collect()
}

/// The most of a page that is read to compare it: one longer is compared by its start.
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// How many redirects of the domain are followed to the page that is compared.
const MAX_HOPS: usize = 5;

/// What one request was answered with.
struct Page {
    status: u16,
    hash: u64,
    len: usize,
    /// Where a redirect points.
    location: Option<String>,
    /// The answer says it comes from a CDN's edge.
    edge: bool,
    /// The address that answered.
    from: Option<IpAddr>,
}

impl Page {
    fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }
}

/// Fetch `url` through `c`, for comparison.
async fn fetch(c: &transport::Client, url: &Url) -> Option<Page> {
    let resp = c.get(url.as_str()).send().await.ok()?;
    let status = resp.status().as_u16();
    let location = resp.headers().get(transport::header::LOCATION);
    let location = location.and_then(|l| Some(l.to_str().ok()?.to_string()));
    let edge = cdn::answered(resp.headers());
    let from = resp.remote_addr().map(|a| a.ip());
    let (body, Ok(())) = transport::read_capped(resp, MAX_BODY_BYTES).await else {
        return None;
    };
    Some(Page {
        status,
        hash: hash_body(&body),
        len: body.len(),
        location,
        edge,
        from,
    })
}

/// The page `url` ends on, asked through `c`, which follows no redirect itself. A redirect
/// is followed to `domain` or a name under it, on the same scheme and port. One that goes
/// elsewhere is itself what the site answers.
async fn front_page(c: &transport::Client, mut url: Url, domain: &str) -> Option<(Url, Page)> {
    let mut page = fetch(c, &url).await?;
    for _ in 0..MAX_HOPS {
        let to = page.location.as_deref().filter(|_| page.is_redirect());
        let Some(next) = to.and_then(|l| url.join(l).ok()).filter(|n| {
            let under = |h: &str| h == domain || h.ends_with(&format!(".{domain}"));
            n.host_str().is_some_and(under)
                && n.scheme() == url.scheme()
                && n.port_or_known_default() == url.port_or_known_default()
        }) else {
            break;
        };
        page = fetch(c, &next).await?;
        url = next;
    }
    Some((url, page))
}

/// What `got`, a candidate's own answer, says of it beside `front`, the page the site
/// answers with, which a CDN is known to front or not.
fn judge(front: Option<&Page>, fronted: bool, got: &Page) -> Option<(&'static str, String)> {
    let Page { status, len, .. } = got;
    // A redirect serves no page: any server set to send visitors on gives the same one.
    // Neither does an empty answer.
    let page = |p: &Page| !p.is_redirect() && p.len > 0;
    let front = front.filter(|f| page(f) && page(got) && f.status == *status);
    let same = front.is_some_and(|f| f.len == *len && f.hash == got.hash);
    if same && !fronted {
        let note = format!(
            "serves the same page as the site (HTTP {status}), which shows no CDN in front of it"
        );
        return Some(("likely", note));
    }
    if same && *status >= 400 {
        let note = format!("gives the same error page as the fronted site (HTTP {status})");
        return Some(("likely", note));
    }
    if same {
        let note = format!("direct response byte-identical to the fronted site (HTTP {status})");
        return Some(("confirmed", note));
    }
    if *status >= 400 {
        return None;
    }
    if front.is_some() && fronted {
        let note = format!("serves the app directly (HTTP {status}, {len} bytes)");
        return Some(("likely", note));
    }
    let note = format!("responds directly (HTTP {status}, {len} bytes)");
    Some(("reachable", note))
}

/// Run origin discovery for `domain`. `log` receives progress lines; the return
/// value is the confirmed / likely / reachable origins, most-confident first.
pub async fn discover(
    domain: &str,
    timeout_ms: u64,
    evasive: bool,
    egress: &transport::Egress,
    log: &(dyn Fn(String) + Send + Sync),
) -> Vec<OriginFinding> {
    if let Some(why) = refused(egress) {
        log(why.to_string());
        return vec![];
    }
    let domain = domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_lowercase();
    let tmo = timeout_ms.max(8000);
    let probe = |resolve| transport::build_client(probe_config(evasive, tmo, resolve), egress);
    // The lists of names and ranges can move, so for them redirects are followed.
    let lists = transport::ClientConfig {
        redirect: Redirect::Limited(5),
        ..probe_config(evasive, tmo, vec![])
    };
    let (Ok(lists), Ok(unpinned)) = (transport::build_client(lists, egress), probe(vec![])) else {
        return vec![];
    };

    // 1. Candidate hostnames: cert SANs + apex + common non-proxied prefixes.
    let mut hosts: HashSet<String> = crt_sh_hosts(&lists, &domain).await;
    hosts.insert(domain.clone());
    for p in [
        "www",
        "mail",
        "direct",
        "origin",
        "origin-www",
        "dev",
        "staging",
        "test",
        "cpanel",
        "ftp",
        "webmail",
        "admin",
        "api",
        "vpn",
        "remote",
        "server",
        "host",
        "portal",
    ] {
        hosts.insert(format!("{p}.{domain}"));
    }
    let mut hosts: Vec<String> = hosts.into_iter().collect();
    if hosts.len() > MAX_HOSTS {
        log(format!(
            "capping candidate hostnames {} -> {} (rest skipped)",
            hosts.len(),
            MAX_HOSTS
        ));
        hosts.truncate(MAX_HOSTS);
    }
    log(format!("candidate hostnames: {}", hosts.len()));

    // 2. Resolve to IPs. Use an explicit public resolver rather than the host's
    // resolv.conf so discovery behaves identically on any node image.
    let resolver = match create_resolver(Some("1.1.1.1")) {
        Ok(r) => r,
        Err(e) => {
            log(format!("resolver init failed: {e}"));
            return vec![];
        }
    };
    let mut found = addresses(&resolver, &hosts).await;
    // Fallback: if public-resolver DNS returned nothing at all (raw DNS blocked,
    // e.g. an egress that only allows 443), resolve via the OS resolver instead so
    // discovery still works wherever the HTTP client can reach the network.
    let os_resolver = found.is_empty();
    if os_resolver {
        log("public DNS returned nothing; falling back to the OS resolver".to_string());
        found = os_addresses(&hosts).await;
    }

    // 3. The page the site answers with, and the addresses it is served from.
    let Ok(url) = Url::parse(&format!("https://{domain}/")) else {
        log(format!("{domain} is not a host name"));
        return vec![];
    };
    let (url, front) = match front_page(&unpinned, url.clone(), &domain).await {
        Some((url, page)) => (url, Some(page)),
        None => (url, None),
    };
    let own_host = [url.host_str().unwrap_or(&domain).to_string()];
    let own = match os_resolver {
        true => os_addresses(&own_host).await,
        false => addresses(&resolver, &own_host).await,
    };
    let ranges = cdn::ranges(&lists).await;
    let site = Site::new(url, front, &own, &ranges);
    if !site.fronted {
        log(format!(
            "nothing shows a CDN in front of {}: no address is confirmed",
            own_host[0]
        ));
    }
    if site.front.as_ref().is_some_and(Page::is_redirect) {
        log("the site only redirects elsewhere: there is no page to compare".to_string());
    }

    // 4. Leave out CDN/WAF edges, dedupe by IP.
    let mut candidates = candidates(found, &ranges, &site);
    if candidates.len() > MAX_CANDIDATE_IPS {
        log(format!(
            "capping candidate IPs {} -> {} (rest skipped)",
            candidates.len(),
            MAX_CANDIDATE_IPS
        ));
        candidates.truncate(MAX_CANDIDATE_IPS);
    }
    log(format!("non-CDN candidate IPs: {}", candidates.len()));

    // 5. Validate each candidate directly, keeping real SNI + Host.
    let pinned = |to| probe(vec![to]).ok();
    validate(&site, candidates, &pinned, log).await
}

/// The addresses among `found` that may be an origin, each once: not a CDN's edge, also
/// when only another host shows it to be one, and not where the site itself is served.
fn candidates(found: Vec<Address>, ranges: &[IpNet], site: &Site) -> Vec<(IpAddr, String)> {
    let edges: HashSet<IpAddr> = found
        .iter()
        .filter(|a| a.is_edge(ranges))
        .map(|a| a.ip)
        .collect();
    let mut seen = HashSet::new();
    found
        .into_iter()
        .filter(|a| !edges.contains(&a.ip) && !site.serves(&a.ip) && seen.insert(a.ip))
        .map(|a| (a.ip, a.host))
        .collect()
}

/// What candidates are compared with: the site as everyone reaches it.
struct Site {
    /// The page the domain ends on, and what was answered for it, when anything was.
    url: Url,
    front: Option<Page>,
    /// The addresses that page is served from. They are where everyone is sent, so none is
    /// an origin something else hides.
    own: HashSet<IpAddr>,
    /// A CDN is known to stand in front of it.
    fronted: bool,
}

impl Site {
    /// The site at `url`, which `front` was answered for, with `own` the addresses its host
    /// has. A CDN stands in front of it when one of those is an edge or the answer says so.
    fn new(url: Url, front: Option<Page>, own: &[Address], ranges: &[IpNet]) -> Self {
        Self {
            fronted: front.as_ref().is_some_and(|p| p.edge)
                || own.iter().any(|a| a.is_edge(ranges)),
            own: own.iter().map(|a| a.ip).collect(),
            url,
            front,
        }
    }

    fn serves(&self, ip: &IpAddr) -> bool {
        self.own.contains(ip) || self.front.as_ref().and_then(|p| p.from) == Some(*ip)
    }
}

/// Ask each of `candidates` for the site's page, through a client `pinned` gives for the
/// site's host at that address, and say what each answer shows, most confident first.
async fn validate(
    site: &Site,
    candidates: Vec<(IpAddr, String)>,
    pinned: &(dyn Fn((String, SocketAddr)) -> Option<transport::Client> + Send + Sync),
    log: &(dyn Fn(String) + Send + Sync),
) -> Vec<OriginFinding> {
    let mut findings: Vec<OriginFinding> = Vec::new();
    let name = site.url.host_str().unwrap_or_default();
    let port = site.url.port_or_known_default().unwrap_or(443);
    for (ip, host) in candidates {
        let Some(c) = pinned((name.to_string(), SocketAddr::new(ip, port))) else {
            continue;
        };
        let Some(got) = fetch(&c, &site.url).await else {
            continue;
        };
        if got.edge {
            log(format!("{ip} via {host} is a CDN's edge, by its answer"));
            continue;
        }
        let Some((confidence, note)) = judge(site.front.as_ref(), site.fronted, &got) else {
            continue;
        };
        log(format!("[{confidence}] {ip} via {host} - {note}"));
        findings.push(OriginFinding {
            ip,
            host,
            confidence,
            note,
        });
    }

    // Most confident first.
    let rank = |c: &str| match c {
        "confirmed" => 0,
        "likely" => 1,
        _ => 2,
    };
    findings.sort_by_key(|f| rank(f.confidence));
    findings
}

/// An address a host resolved to.
#[derive(Debug, PartialEq)]
struct Address {
    ip: IpAddr,
    host: String,
    /// The lookup went through a CDN's name.
    cdn: bool,
}

impl Address {
    fn is_edge(&self, ranges: &[IpNet]) -> bool {
        self.cdn || cdn::holds(ranges, &self.ip)
    }
}

/// Every address `resolver` gives for `hosts`, each with the host it is for.
async fn addresses(resolver: &TokioResolver, hosts: &[String]) -> Vec<Address> {
    let mut out = Vec::new();
    for h in hosts {
        if let Ok(lookup) = resolver.lookup_ip(Asked(h)).await {
            let cdn = lookup.as_lookup().answers().iter().any(|r| match &r.data {
                RData::CNAME(to) => cdn::names(&to.0.to_utf8()),
                _ => false,
            });
            out.extend(lookup.iter().map(|ip| Address {
                ip,
                host: h.clone(),
                cdn,
            }));
        }
    }
    out
}

/// The same from the machine's own resolver, which does not say what names it went through.
async fn os_addresses(hosts: &[String]) -> Vec<Address> {
    let mut out = Vec::new();
    for h in hosts {
        if let Ok(addrs) = tokio::net::lookup_host(format!("{h}:443")).await {
            out.extend(addrs.map(|a| Address {
                ip: a.ip(),
                host: h.clone(),
                cdn: false,
            }));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A candidate with an underscore inside a label is looked up like any other.
    #[tokio::test]
    async fn a_candidate_with_an_underscore_inside_a_label_is_looked_up() {
        use crate::delegation::lab::{Lab, Rec};
        let at = "203.0.113.7".parse().unwrap();
        let lab = Lab::with_zone(&[("my_app.corp.test", Rec::A(at))]).await;
        let host = "my_app.corp.test".to_string();
        assert_eq!(
            addresses(&lab.resolver(), std::slice::from_ref(&host)).await,
            [Address {
                ip: IpAddr::V4(at),
                host,
                cdn: false
            }]
        );
    }

    /// An address found through a CDN's name is known for its edge.
    #[tokio::test]
    async fn an_address_reached_through_a_cdn_s_name_is_its_edge() {
        use crate::delegation::lab::{Lab, Rec};
        let lab = Lab::with_zone(&[
            ("www.corp.test", Rec::Cname("www.corp.test.edgekey.net")),
            (
                "www.corp.test.edgekey.net",
                Rec::A("203.0.113.7".parse().unwrap()),
            ),
            ("app.corp.test", Rec::Cname("lb.corp.test")),
            ("lb.corp.test", Rec::A("203.0.113.8".parse().unwrap())),
        ])
        .await;
        let hosts = ["www.corp.test", "app.corp.test"].map(String::from);
        let got = addresses(&lab.resolver(), &hosts).await;
        let cdn: Vec<_> = got.iter().map(|a| (a.host.as_str(), a.cdn)).collect();
        assert_eq!(cdn, [("www.corp.test", true), ("app.corp.test", false)]);
    }

    fn probe(resolve: Vec<(String, SocketAddr)>) -> Option<transport::Client> {
        transport::build_client(
            probe_config(false, 8000, resolve),
            &transport::Egress::Direct,
        )
        .ok()
    }

    /// What everyone reaches the site at, and another server, on the same port.
    const FRONT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
    const OTHER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 21));

    /// The answer a server gives for a request's host and path, on its port.
    type Answers = fn(&str, &str, u16) -> String;

    fn reply(status: &str, headers: &str, body: &str) -> String {
        let len = body.len();
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {len}\r\nConnection: close\r\n\r\n{body}"
        )
    }

    /// The site's page, on its www host only: the bare domain and a path of it lead there.
    fn shop(host: &str, path: &str, port: u16) -> String {
        match (host, path) {
            ("www.app.test", "/en") => reply("200 OK", "", "<h1>shop</h1>"),
            _ => to_www("", "", port),
        }
    }

    fn to_www(_: &str, _: &str, port: u16) -> String {
        let to = format!("Location: http://www.app.test:{port}/en\r\n");
        reply("301 Moved Permanently", &to, "moved")
    }

    async fn serve(at: IpAddr, port: u16, answers: Answers) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind((at, port)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let asked = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let path = asked.split(' ').nth(1).unwrap_or_default();
                let host = asked.split("host: ").nth(1).unwrap_or_default();
                let host = host.split([':', '\r']).next().unwrap_or_default();
                let _ = s.write_all(answers(host, path, port).as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });
        port
    }

    /// What is said of `FRONT` and `OTHER`, both found under app.test, when the site is
    /// what `front` answers and the other server gives `other`. Names under app.test but
    /// the pinned one are at `FRONT`, as DNS says.
    async fn said(front: Answers, other: Answers, fronted: bool) -> Vec<(IpAddr, &'static str)> {
        let port = serve(FRONT, 0, front).await;
        serve(OTHER, port, other).await;
        let dns = |besides: &str| -> Vec<(String, SocketAddr)> {
            let names = ["app.test", "www.app.test", "m.app.test"].into_iter();
            names
                .filter(|n| *n != besides)
                .map(|n| (n.to_string(), SocketAddr::new(FRONT, port)))
                .collect()
        };
        let start = Url::parse(&format!("http://app.test:{port}/")).unwrap();
        let (url, page) = front_page(&probe(dns("")).unwrap(), start, "app.test")
            .await
            .expect("the site answers");
        // What the site's host resolves to, which says whether a CDN is in front.
        let own = [Address {
            ip: "203.0.113.9".parse().unwrap(),
            host: "www.app.test".into(),
            cdn: fronted,
        }];
        let site = Site::new(url, Some(page), &own, &[]);
        let found = [FRONT, OTHER].map(|ip| Address {
            ip,
            host: "old.app.test".into(),
            cdn: false,
        });
        let pinned = |to: (String, SocketAddr)| {
            let mut pins = dns(&to.0);
            pins.push(to);
            probe(pins)
        };
        let candidates = candidates(found.into(), &[], &site);
        validate(&site, candidates, &pinned, &|_| {})
            .await
            .into_iter()
            .map(|f| (f.ip, f.confidence))
            .collect()
    }

    /// The origin behind a CDN is confirmed by the page the domain's redirects end on.
    #[tokio::test]
    async fn a_server_with_the_fronted_site_s_page_is_confirmed() {
        assert_eq!(said(shop, shop, true).await, [(OTHER, "confirmed")]);
    }

    /// Where no CDN is known to be in front the same page at another address is only
    /// likely, and the site's own address is never an origin of it.
    #[tokio::test]
    async fn nothing_is_confirmed_of_a_site_no_cdn_fronts() {
        assert_eq!(said(shop, shop, false).await, [(OTHER, "likely")]);
    }

    /// A server that sends visitors on to the site does not serve it, whether it gives the
    /// site's own redirect or one to another name of it, which leads back to the CDN.
    #[tokio::test]
    async fn a_server_that_only_redirects_to_the_site_is_no_origin() {
        let reachable = [(OTHER, "reachable")];
        assert_eq!(said(shop, to_www, true).await, reachable);
        fn anywhere(_: &str, _: &str, _: u16) -> String {
            reply("200 OK", "", "<h1>shop</h1>")
        }
        fn to_mobile(_: &str, _: &str, port: u16) -> String {
            let to = format!("Location: http://m.app.test:{port}/\r\n");
            reply("302 Found", &to, "")
        }
        assert_eq!(said(anywhere, to_mobile, true).await, reachable);
        // The site itself only sends visitors to another domain, as the other server does.
        fn away(_: &str, _: &str, _: u16) -> String {
            let to = "Location: http://elsewhere.test/\r\n";
            reply("301 Moved Permanently", to, "moved")
        }
        assert_eq!(said(away, away, true).await, reachable);
    }

    /// An empty body is nobody's page, and an error page the site gives says less than its
    /// app does.
    #[tokio::test]
    async fn an_empty_answer_or_an_error_page_confirms_nothing() {
        fn forbidden(_: &str, _: &str, _: u16) -> String {
            reply("403 Forbidden", "", "")
        }
        fn broken(_: &str, _: &str, _: u16) -> String {
            reply("500 Internal Server Error", "", "")
        }
        fn empty(_: &str, _: &str, _: u16) -> String {
            reply("200 OK", "", "")
        }
        fn denied(_: &str, _: &str, _: u16) -> String {
            reply("403 Forbidden", "", "<h1>403 Forbidden</h1>")
        }
        assert_eq!(said(forbidden, broken, true).await, []);
        assert_eq!(said(forbidden, forbidden, true).await, []);
        assert_eq!(said(empty, empty, true).await, [(OTHER, "reachable")]);
        assert_eq!(said(denied, denied, true).await, [(OTHER, "likely")]);
    }

    /// An answer that says it is an edge's shows a CDN in front of the site, and is not the
    /// origin's when a candidate gives it, whatever its address.
    #[tokio::test]
    async fn an_edge_outside_the_ranges_known_is_left_out() {
        fn page(_: &str, _: &str, _: u16) -> String {
            reply("200 OK", "", "<h1>shop</h1>")
        }
        fn edge(_: &str, _: &str, _: u16) -> String {
            reply("200 OK", "X-Amz-Cf-Id: abc\r\n", "<h1>shop</h1>")
        }
        assert_eq!(said(edge, edge, false).await, []);
        assert_eq!(said(edge, page, false).await, [(OTHER, "confirmed")]);
    }

    /// An address one host shows to be an edge is not a candidate under another, and an
    /// address in a CDN's range is none under any.
    #[test]
    fn edges_and_the_site_s_own_addresses_are_no_candidates() {
        let at = |ip: &str, host: &str, cdn: bool| Address {
            ip: ip.parse().unwrap(),
            host: host.into(),
            cdn,
        };
        let ranges = ["198.51.100.0/24".parse().unwrap()];
        let url = Url::parse("https://www.app.test/").unwrap();
        let site = Site::new(
            url,
            None,
            &[at("203.0.113.9", "www.app.test", false)],
            &ranges,
        );
        assert!(!site.fronted);
        let found = vec![
            at("203.0.113.5", "old.app.test", false),
            at("203.0.113.5", "cdn.app.test", true),
            at("198.51.100.1", "api.app.test", false),
            at("203.0.113.9", "www.app.test", false),
            at("203.0.113.7", "direct.app.test", false),
            at("203.0.113.7", "mail.app.test", false),
        ];
        let got = candidates(found, &ranges, &site);
        let direct = (
            "203.0.113.7".parse().unwrap(),
            "direct.app.test".to_string(),
        );
        assert_eq!(got, [direct]);
    }

    /// A page compared with another is read to its cap and no further: one that never
    /// ends has its marker as soon as that much came, where reading all of it would wait
    /// for the client's timeout and give none.
    #[tokio::test]
    async fn a_page_that_never_ends_is_compared_by_its_start() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let _ = s.read(&mut [0u8; 4096]).await;
                    let head = "HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n";
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&vec![b'a'; MAX_BODY_BYTES + 1024]).await;
                    std::future::pending::<()>().await;
                });
            }
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let page = fetch(&probe(vec![]).unwrap(), &url).await.unwrap();
        assert_eq!(
            (page.status, page.hash, page.len),
            (200, hash_body(&vec![b'a'; MAX_BODY_BYTES]), MAX_BODY_BYTES)
        );
    }

    /// Only the host names a certificate lists under the domain are candidates.
    #[test]
    fn a_certificate_name_that_is_not_a_host_name_is_no_candidate() {
        let entries = [CrtEntry {
            name_value: "WWW.example.com\n*.my_app.example.com\nexample.com\nother.test\n\
                         x@169.254.169.254:80/#.example.com\na b.example.com"
                .into(),
        }];
        let mut hosts: Vec<String> = hosts_in(&entries, "example.com").into_iter().collect();
        hosts.sort();
        assert_eq!(
            hosts,
            ["example.com", "my_app.example.com", "www.example.com"]
        );
    }
}
