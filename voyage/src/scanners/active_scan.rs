use crate::scanners::techniques;
use crate::scanners::wildcard::{Family, Whose, Wildcards};
use hickory_resolver::TokioResolver;
use transport::Client;

/// The names `--exclude-active-technique` takes. They live next to the scan that
/// reads them, so a technique added below and the list the CLI validates against
/// cannot drift apart: the same constant is the technique's exclusion check and
/// its entry in `TECHNIQUES`.
pub const IPV4_LOOKUP: &str = "ipv4_lookup";
pub const IPV6_LOOKUP: &str = "ipv6_lookup";
pub const HTTP_PROBING: &str = "http_probing";
pub const HTTPS_PROBING: &str = "https_probing";

/// Every active technique, in the order `execute` tries them.
pub const TECHNIQUES: [&str; 4] = [IPV4_LOOKUP, IPV6_LOOKUP, HTTP_PROBING, HTTPS_PROBING];

pub struct NegativeResult {
    pub level: String,
    pub description: String,
    /// Why the lookup failed, for one that did: the name may have the address it asked for.
    pub failed: Option<String>,
}

pub struct ActiveScanResult {
    pub found: bool,
    pub source: String,
    pub negatives: Vec<NegativeResult>,
    /// The name whose wildcard record answered in its place, for one that is not found
    /// because of that.
    pub wildcard: Option<String>,
    /// Whether the name is found with no telling whether a wildcard answered in its place.
    pub untold: bool,
}

impl ActiveScanResult {
    /// Why a lookup of the name failed, for one not found that may exist all the same.
    pub fn failed(&self) -> Option<&str> {
        let mut lookups = self.negatives.iter().filter(|_| !self.found);
        lookups.find_map(|n| n.failed.as_deref())
    }

    /// Take in that `technique` got an answer, and whose it is. Gives back whether that
    /// finds the name.
    fn answered(&mut self, technique: &str, whose: Whose) -> bool {
        self.untold = whose == Whose::Untold;
        self.wildcard = match whose {
            Whose::Wildcard(under) => Some(under),
            Whose::Own | Whose::Untold => None,
        };
        self.found = self.wildcard.is_none();
        if self.found {
            self.source = technique.to_string();
        }
        self.found
    }
}

/// Whether the operator asked for `technique` to be skipped.
fn excluded(exclude_techniques: &[String], technique: &str) -> bool {
    exclude_techniques.iter().any(|t| t == technique)
}

/// The URL a probe of `name` over `scheme` goes to on each port of `ports`, for the ports
/// whose URL goes to `name` itself on that port and, when there is a scope, to a host and
/// port it admits, with a line for each port left out.
fn admitted(
    scope: Option<&cfx_scope::Scope>,
    scheme: &str,
    name: &str,
    ports: &[u16],
    negatives: &mut Vec<NegativeResult>,
) -> Vec<(u16, String)> {
    ports
        .iter()
        .filter_map(|&port| {
            let url = crate::fence::url_to(scheme, name, Some(port), scope);
            if url.is_none() {
                let why = if scope.is_some() {
                    "outside the scope given"
                } else {
                    "its URL would go to another host"
                };
                negatives.push(NegativeResult {
                    level: "debug".to_string(),
                    description: format!("{name}:{port} not probed: {why}"),
                    failed: None,
                });
            }
            url.map(|url| (port, url))
        })
        .collect()
}

/// Try `full_subdomain` with each technique `config` does not exclude, in order, until
/// one finds it. A probe goes only to a name and port the scope admits. A name that gets
/// only what a wildcard in `wildcards` gives every name beside it is not found, and not
/// probed, as whatever answers for the wildcard would answer.
pub async fn execute(
    resolver: &TokioResolver,
    reqwest_client: &Client,
    config: &crate::scanner::EnumConfig,
    wildcards: &Wildcards,
    full_subdomain: &str,
) -> ActiveScanResult {
    let exclude_techniques = &config.exclude_active_techniques;
    let domain = full_subdomain.to_string();
    let mut scan_result = ActiveScanResult {
        found: false,
        source: String::new(),
        negatives: vec![],
        wildcard: None,
        untold: false,
    };

    // ipv4 lookup
    if !excluded(exclude_techniques, IPV4_LOOKUP) {
        let ipv4_lookup = techniques::ipv4_lookup::execute(resolver, &domain).await;
        match ipv4_lookup {
            Ok(lookup) => {
                let whose = wildcards
                    .whose(resolver, &domain, Family::V4, &lookup)
                    .await;
                if scan_result.answered(IPV4_LOOKUP, whose) {
                    return scan_result;
                }
            }
            Err(e) => scan_result.negatives.push(e),
        }
    }

    // ipv6 lookup
    if !excluded(exclude_techniques, IPV6_LOOKUP) {
        let ipv6_lookup = techniques::ipv6_lookup::execute(resolver, &domain).await;
        match ipv6_lookup {
            Ok(lookup) => {
                let whose = wildcards
                    .whose(resolver, &domain, Family::V6, &lookup)
                    .await;
                if scan_result.answered(IPV6_LOOKUP, whose) {
                    return scan_result;
                }
            }
            Err(e) => scan_result.negatives.push(e),
        }
    }

    if scan_result.wildcard.is_some() {
        return scan_result;
    }

    // http probing
    let http_probing_ports = admitted(
        config.scope.as_ref(),
        "http",
        &domain,
        &config.http_probing_ports,
        &mut scan_result.negatives,
    );
    if !excluded(exclude_techniques, HTTP_PROBING) && !http_probing_ports.is_empty() {
        let http_probing =
            techniques::http_probing::execute(reqwest_client, &domain, &http_probing_ports).await;
        match http_probing {
            Ok(_) => {
                let whose = whose_probed(resolver, wildcards, &domain).await;
                scan_result.answered(HTTP_PROBING, whose);
                return scan_result;
            }
            Err(e) => scan_result.negatives.extend(e),
        }
    }

    // https probing
    let https_probing_ports = admitted(
        config.scope.as_ref(),
        "https",
        &domain,
        &config.https_probing_ports,
        &mut scan_result.negatives,
    );
    if !excluded(exclude_techniques, HTTPS_PROBING) && !https_probing_ports.is_empty() {
        let https_probing =
            techniques::https_probing::execute(reqwest_client, &domain, &https_probing_ports).await;
        match https_probing {
            Ok(_) => {
                let whose = whose_probed(resolver, wildcards, &domain).await;
                scan_result.answered(HTTPS_PROBING, whose);
                return scan_result;
            }
            Err(e) => scan_result.negatives.extend(e),
        }
    }

    scan_result
}

/// Whose answer led a probe to `name`: its own when it has one for either family. A probe
/// comes after the lookups, so the ones here are of a name whose lookups were excluded or
/// failed. A name they do not answer for has nothing to be compared by.
async fn whose_probed(resolver: &TokioResolver, wildcards: &Wildcards, name: &str) -> Whose {
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Whose::Own;
    }
    let mut probed = None;
    for family in [Family::V4, Family::V6] {
        if let Ok(lookup) = family.lookup(resolver, name).await {
            match wildcards.whose(resolver, name, family, &lookup).await {
                Whose::Own => return Whose::Own,
                Whose::Untold => probed = Some(Whose::Untold),
                wildcard => probed = probed.or(Some(wildcard)),
            }
        }
    }
    probed.unwrap_or(Whose::Own)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::EnumConfig;
    use cfx_tunnel::recorder::Fixture;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn config(port: u16, scope: Option<&[&str]>, follow_redirects: bool) -> EnumConfig {
        EnumConfig {
            scan_id: "s".into(),
            tasks: 1,
            interval_ms: 0,
            // The lookups go to resolvers, which a test does not reach.
            exclude_active_techniques: vec![IPV4_LOOKUP.into(), IPV6_LOOKUP.into()],
            http_probing_ports: vec![port],
            https_probing_ports: vec![],
            active_user_agent: "voyage-test".into(),
            active_random_user_agent: false,
            dns_server: String::new(),
            adaptive_rate: false,
            adaptive_resilience: false,
            posture: "balanced".into(),
            evasive: false,
            identify: None,
            block_internal: false,
            scope: scope
                .map(|s| cfx_scope::parse(&s.iter().map(|e| e.to_string()).collect::<Vec<_>>()).0),
            words_excluded: 0,
            names_dropped: 0,
            sources_failed: Vec::new(),
            follow_redirects,
            egress: transport::Egress::Direct,
            rate_cap: None,
            resolve_names: false,
        }
    }

    /// A guess with an underscore inside a label is looked up like any other: found by
    /// either address, and said not to exist, rather than to have failed, when it does not.
    #[tokio::test]
    async fn a_guess_with_an_underscore_inside_a_label_is_looked_up() {
        use crate::delegation::lab::{Lab, Rec};
        let lab = Lab::with_zone(&[
            ("my_app.corp.test", Rec::A("203.0.113.7".parse().unwrap())),
            (
                "my_six.corp.test",
                Rec::Aaaa("2001:db8::7".parse().unwrap()),
            ),
        ])
        .await;
        let mut config = config(1, None, false);
        config.exclude_active_techniques = vec![HTTP_PROBING.into(), HTTPS_PROBING.into()];
        let client = crate::scanner::probe_client(&config, "voyage-test").unwrap();
        let mut got = Vec::new();
        for name in ["my_app.corp.test", "my_six.corp.test", "no_app.corp.test"] {
            let wildcards = Wildcards::default();
            let r = execute(&lab.resolver(), &client, &config, &wildcards, name).await;
            let failed: Vec<_> = r.negatives.into_iter().map(|n| n.failed).collect();
            got.push((r.source, failed));
        }
        assert_eq!(
            got,
            [
                (IPV4_LOOKUP.to_string(), vec![]),
                (IPV6_LOOKUP.to_string(), vec![None]),
                (String::new(), vec![None, None]),
            ]
        );
    }

    /// Probes of a host a rate cap holds start no closer than the cap allows, however
    /// many workers probe it at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn probes_of_a_capped_host_keep_to_the_cap() {
        let l = tokio::net::TcpListener::bind("127.0.0.16:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let at = std::sync::Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let at = std::sync::Arc::clone(&at);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let said = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    at.lock().unwrap().push((std::time::Instant::now(), said));
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        let cap = transport::limit::Cap::new(5, 1, &["127.0.0.16".to_string()])
            .and_then(|c| c.with_headers(vec![("X-Research".into(), "r-1".into())]))
            .unwrap();
        let _held = transport::limit::hold(cap);
        let config = std::sync::Arc::new(config(port, None, true));
        let mut probes = tokio::task::JoinSet::new();
        for _ in 0..6 {
            let config = std::sync::Arc::clone(&config);
            probes.spawn(async move { probed(&config, "127.0.0.16").await.found });
        }
        while let Some(found) = probes.join_next().await {
            assert!(found.unwrap());
        }
        let kept = seen.lock().unwrap().clone();
        assert!(
            kept.iter().all(|(_, s)| s.contains("x-research: r-1")),
            "{kept:?}"
        );
        let mut at: Vec<std::time::Instant> = kept.iter().map(|(t, _)| *t).collect();
        assert_eq!(at.len(), 6);
        at.sort();
        spaced(&at, std::time::Duration::from_millis(200));
    }

    /// With the lookups excluded, a name that answers a probe is found only when what
    /// answered is not there for every name beside it. The proxy takes every name to the
    /// same listener.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_probe_of_a_name_a_wildcard_answers_for_finds_nothing() {
        use crate::delegation::lab::{Lab, Rec};
        use cfx_tunnel::recorder::{Recorder, to_loopback};
        let lab = Lab::with_zone(&[
            ("*.corp.test", Rec::A("203.0.113.5".parse().unwrap())),
            ("www.corp.test", Rec::A("203.0.113.9".parse().unwrap())),
            ("only.plain.test", Rec::A("203.0.113.5".parse().unwrap())),
        ])
        .await;
        let fx = Fixture::http("text/html", "ok".into()).await;
        let proxy = Recorder::start(to_loopback).await;
        let mut config = config(fx.port, None, false);
        config.egress = transport::Egress::Proxy(proxy.url());
        let client = crate::scanner::probe_client(&config, "voyage-test").unwrap();
        let (resolver, wildcards) = (lab.resolver(), Wildcards::default());
        for (name, wildcard) in [
            ("word.corp.test", Some("corp.test")),
            ("www.corp.test", None),
            ("only.plain.test", None),
            // Known to the proxy alone, so nothing says a wildcard answered.
            ("inside.plain.test", None),
        ] {
            let before = fx.connections();
            let got = execute(&resolver, &client, &config, &wildcards, name).await;
            assert_eq!(fx.connections(), before + 1, "{name} was not probed");
            assert_eq!(got.wildcard.as_deref(), wildcard, "{name}");
            assert_eq!(got.found, wildcard.is_none(), "{name}");
        }
    }

    async fn probed(config: &EnumConfig, name: &str) -> ActiveScanResult {
        let resolver = crate::libs::dns::create_resolver(Some("127.0.0.1:9")).unwrap();
        let client = crate::scanner::probe_client(config, "voyage-test").unwrap();
        execute(&resolver, &client, config, &Wildcards::default(), name).await
    }

    /// Arrival times, sorted, of requests a cap let go `every` apart. The cap spaces
    /// them where they leave, and one can then spend longer on its connection than
    /// the next, so two may arrive a little closer than `every`. What has to hold is
    /// the rate across the run, which that jitter moves by at most half a step at its
    /// ends, and that no two arrive anywhere near together.
    fn spaced<T: Copy + Ord + std::ops::Sub<Output = std::time::Duration>>(
        at: &[T],
        every: std::time::Duration,
    ) {
        let span = *at.last().unwrap() - at[0];
        let least = every * (at.len() as u32 - 1) - every / 2;
        assert!(
            span >= least,
            "{} requests in {span:?}, under {least:?}",
            at.len()
        );
        let closest = at.windows(2).map(|w| w[1] - w[0]).min().unwrap();
        assert!(closest >= every * 2 / 5, "two requests {closest:?} apart");
    }

    /// A name the scope does not admit is not probed, and one it admits is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_probe_goes_only_to_a_name_and_port_in_the_scope() {
        let fx = Fixture::http("text/html", "ok".into()).await;
        let outside = probed(&config(fx.port, Some(&["other.test"]), true), "localhost").await;
        assert!(!outside.found);
        assert!(outside.negatives.iter().any(|n| {
            n.description
                .contains("not probed: outside the scope given")
        }));
        let other_port = probed(&config(fx.port, Some(&["localhost:1"]), true), "localhost").await;
        assert!(!other_port.found);
        assert_eq!(fx.connections(), 0, "a name outside the scope was probed");

        let inside = probed(&config(fx.port, Some(&["localhost"]), true), "localhost").await;
        assert!(inside.found);
        let unfenced = probed(&config(fx.port, None, true), "localhost").await;
        assert!(unfenced.found);
        assert_eq!(fx.connections(), 2);
    }

    /// A name the scope admits is not probed at an address it excludes, on every port or on
    /// one the probes go to. An address excluded on another port is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_name_is_not_probed_at_an_excluded_address() {
        let fx = Fixture::http("text/html", "ok".into()).await;
        let on = |port: u16| [format!("!127.0.0.1:{port}"), format!("![::1]:{port}")];
        let probe = async |exclude: &[String]| {
            let mut scope = vec!["localhost"];
            scope.extend(exclude.iter().map(String::as_str));
            probed(&config(fx.port, Some(&scope), true), "localhost").await
        };
        for exclude in [["!127.0.0.0/8", "!::1"].map(String::from), on(fx.port)] {
            let r = probe(&exclude).await;
            assert!(!r.found, "{exclude:?}");
            assert_eq!(fx.connections(), 0, "{exclude:?} was probed");
        }
        assert!(probe(&on(1)).await.found);
        assert_eq!(fx.connections(), 1);
    }

    /// A probe told not to follow redirects follows none, and one left to follows it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_probe_follows_no_redirect_when_told_not_to() {
        let landing = Fixture::http("text/html", "ok".into()).await;
        let to = format!("http://localhost:{}/", landing.port);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let to = to.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let reply = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                });
            }
        });
        assert!(probed(&config(port, None, false), "localhost").await.found);
        assert_eq!(landing.connections(), 0, "a redirect was followed");
        assert!(probed(&config(port, None, true), "localhost").await.found);
        assert_eq!(landing.connections(), 1);
    }
}
