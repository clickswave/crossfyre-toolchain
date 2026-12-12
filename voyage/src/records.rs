//! What the resolvers say of a name: its A, AAAA and CNAME records, and whether it
//! resolves at all. An enum asks this of each name its passive sources found, as most
//! of those are stale, and a CNAME into a name that no longer exists is the one DNS
//! result a program pays for.
//!
//! Every query goes to the enum's resolvers, as its other lookups do; none goes to the
//! name, and there is no HTTP. The addresses are what the name's zone says, so whoever
//! runs it can point a name anywhere, a CNAME included, into a name only the network
//! sending the queries can resolve. So an address is shown only where a send to it
//! would be allowed, by the rule every send of the toolchain keeps: one the scope lists
//! by itself is shown; otherwise a cloud metadata address never is, and a private,
//! loopback or link-local one is not when internal addresses are blocked. The addresses
//! left out are counted, and still make the name one that resolves.

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, Record};
use serde::{Deserialize, Serialize};

/// The longest one name is asked about, all of its queries together.
const NAME_TIMEOUT: Duration = Duration::from_secs(15);

/// What the resolvers said of a name, in a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// It has at least one A or AAAA record.
    Resolves,
    /// Its CNAMEs end in a name that does not exist.
    Dangling,
    /// It does not exist.
    Nxdomain,
    /// It exists, with no A or AAAA record.
    NoAddress,
    /// The resolvers answered SERVFAIL for it: a broken zone, or a delegation to name
    /// servers that will not answer for it.
    Servfail,
    /// Nothing came back in time, or what came back could not be read.
    Unanswered,
}

/// A name's records, as an enum's result carries them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Records {
    pub answer: Answer,
    /// The CNAME chain from the name, in order.
    pub cname: Vec<String>,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    /// How many addresses were left out, as a send to them would not be allowed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub withheld: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Which addresses may be shown: those a send could go to.
pub struct Fence<'a> {
    /// The entries a send is admitted by, when there are any. One that lists an address
    /// by itself, or a range it is in, shows it whatever it is.
    pub scope: Option<&'a cfx_scope::Scope>,
    /// Private, loopback and link-local addresses are refused.
    pub block_internal: bool,
}

impl Fence<'_> {
    fn shows(&self, ip: &IpAddr) -> bool {
        if self.scope.is_some_and(|s| s.admits(&ip.to_string(), None)) {
            return true;
        }
        if transport::guard::is_metadata(ip) {
            return false;
        }
        !self.block_internal || !transport::guard::is_internal(ip)
    }
}

/// How one address lookup ended.
enum Looked {
    Found(Vec<IpAddr>),
    Nxdomain,
    NoRecords,
    Servfail,
    Failed,
}

/// The addresses among `answers`, which carry the CNAMEs followed to them too.
fn addresses(answers: &[Record]) -> Vec<IpAddr> {
    answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .collect()
}

fn looked(got: Result<Vec<IpAddr>, NetError>) -> Looked {
    match got {
        Ok(ips) if !ips.is_empty() => Looked::Found(ips),
        Ok(_) => Looked::NoRecords,
        Err(e) if e.is_nx_domain() => Looked::Nxdomain,
        Err(e) if e.is_no_records_found() => Looked::NoRecords,
        Err(e) if crate::delegation::is_servfail(&e) => Looked::Servfail,
        Err(_) => Looked::Failed,
    }
}

/// Ask `resolver` for `name`'s records, showing the addresses `fence` lets through.
pub async fn resolve(resolver: &TokioResolver, name: &str, fence: &Fence<'_>) -> Records {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    tokio::time::timeout(NAME_TIMEOUT, asked(resolver, &name, fence))
        .await
        .unwrap_or(Records {
            answer: Answer::Unanswered,
            cname: Vec::new(),
            a: Vec::new(),
            aaaa: Vec::new(),
            withheld: 0,
        })
}

async fn asked(resolver: &TokioResolver, name: &str, fence: &Fence<'_>) -> Records {
    // Asked as an absolute name: otherwise a name that does not exist is asked again
    // under each domain of the machine's search list, and one of those can answer.
    let name = format!("{name}.");
    let name = name.as_str();
    let (cname, servfail) = crate::takeover::cname_chain(resolver, name).await;
    let mut records = Records {
        answer: Answer::Servfail,
        cname,
        a: Vec::new(),
        aaaa: Vec::new(),
        withheld: 0,
    };
    if servfail {
        return records;
    }
    let v4 = looked(
        resolver
            .ipv4_lookup(name)
            .await
            .map(|l| addresses(l.answers())),
    );
    let v6 = looked(
        resolver
            .ipv6_lookup(name)
            .await
            .map(|l| addresses(l.answers())),
    );
    let mut any = false;
    for (got, into) in [(&v4, &mut records.a), (&v6, &mut records.aaaa)] {
        if let Looked::Found(ips) = got {
            any = true;
            for ip in ips {
                if fence.shows(ip) {
                    into.push(ip.to_string());
                } else {
                    records.withheld += 1;
                }
            }
        }
    }
    records.answer = if any {
        Answer::Resolves
    } else if let Some(last) = records.cname.last()
        && crate::takeover::is_nxdomain(resolver, last).await
    {
        Answer::Dangling
    } else {
        match (&v4, &v6) {
            (Looked::Nxdomain, Looked::Nxdomain) => Answer::Nxdomain,
            (Looked::Servfail, _) | (_, Looked::Servfail) => Answer::Servfail,
            (Looked::Failed, _) | (_, Looked::Failed) => Answer::Unanswered,
            _ => Answer::NoAddress,
        }
    };
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::lab::{Lab, Rec};

    fn open() -> Fence<'static> {
        Fence {
            scope: None,
            block_internal: false,
        }
    }

    #[tokio::test]
    async fn a_name_with_addresses_resolves_and_shows_its_records() {
        let lab = Lab::with_zone(&[
            ("www.corp.test", Rec::Cname("edge.cdn.test")),
            ("edge.cdn.test", Rec::A("203.0.113.7".parse().unwrap())),
            ("edge.cdn.test", Rec::Aaaa("2001:db8::7".parse().unwrap())),
        ])
        .await;
        let r = resolve(&lab.resolver(), "WWW.corp.test.", &open()).await;
        assert_eq!(r.answer, Answer::Resolves, "{r:?}");
        assert_eq!(r.cname, ["edge.cdn.test"]);
        assert_eq!(r.a, ["203.0.113.7"]);
        assert_eq!(r.aaaa, ["2001:db8::7"]);
        assert_eq!(r.withheld, 0);
    }

    #[tokio::test]
    async fn a_cname_into_a_name_that_does_not_exist_is_dangling() {
        let lab = Lab::with_zone(&[
            ("shop.corp.test", Rec::Cname("gone.herokuapp.test")),
            ("www.corp.test", Rec::A("203.0.113.7".parse().unwrap())),
        ])
        .await;
        let r = resolve(&lab.resolver(), "shop.corp.test", &open()).await;
        assert_eq!(r.answer, Answer::Dangling, "{r:?}");
        assert_eq!(r.cname, ["gone.herokuapp.test"]);
        assert!(r.a.is_empty() && r.aaaa.is_empty());
    }

    #[tokio::test]
    async fn names_that_do_not_resolve_say_why() {
        let lab = Lab::with_zone(&[
            ("txt.corp.test", Rec::Other),
            ("www.corp.test", Rec::A("203.0.113.7".parse().unwrap())),
        ])
        .await;
        let resolver = lab.resolver();
        let r = resolve(&resolver, "old.corp.test", &open()).await;
        assert_eq!(r.answer, Answer::Nxdomain, "{r:?}");
        assert!(r.cname.is_empty());
        let r = resolve(&resolver, "txt.corp.test", &open()).await;
        assert_eq!(r.answer, Answer::NoAddress, "{r:?}");
        // Under the delegation whose name servers fail.
        let r = resolve(&resolver, "api.sea.corp.test", &open()).await;
        assert_eq!(r.answer, Answer::Servfail, "{r:?}");
    }

    /// A name is asked as it is, never under the machine's search domains.
    #[tokio::test]
    async fn a_name_is_not_asked_under_the_search_domains() {
        let lab = Lab::with_zone(&[
            (
                "old.corp.test.home.test",
                Rec::A("93.184.216.34".parse().unwrap()),
            ),
            (
                "gone.cdn.test.home.test",
                Rec::A("93.184.216.34".parse().unwrap()),
            ),
            ("shop.corp.test", Rec::Cname("gone.cdn.test")),
        ])
        .await;
        let resolver = lab.resolver_searching(&["home.test"]);
        let r = resolve(&resolver, "old.corp.test", &open()).await;
        assert_eq!(r.answer, Answer::Nxdomain, "{r:?}");
        let r = resolve(&resolver, "shop.corp.test", &open()).await;
        assert_eq!(r.answer, Answer::Dangling, "{r:?}");
    }

    /// Each hop of a CNAME chain is asked as it is too, so a CNAME under a search domain
    /// takes no part in the chain, the takeover check's included.
    #[tokio::test]
    async fn a_cname_hop_is_not_asked_under_the_search_domains() {
        let lab = Lab::with_zone(&[
            ("shop.corp.test", Rec::Cname("gone.cdn.test")),
            ("gone.cdn.test.home.test", Rec::Cname("lb.home.test")),
            ("lb.home.test", Rec::A("10.0.0.9".parse().unwrap())),
        ])
        .await;
        let resolver = lab.resolver_searching(&["home.test"]);
        let r = resolve(&resolver, "shop.corp.test", &open()).await;
        assert_eq!(r.answer, Answer::Dangling, "{r:?}");
        assert_eq!(r.cname, ["gone.cdn.test"]);
        let report = crate::takeover::check(&resolver, &lab.probe(), "shop.corp.test", |_| async {
            None
        })
        .await;
        assert_eq!(report.chain, ["gone.cdn.test"], "{report:?}");
        assert_eq!(
            report.verdict,
            crate::takeover::Verdict::DanglingNxdomain,
            "{report:?}"
        );
    }

    #[tokio::test]
    async fn an_address_a_send_could_not_go_to_is_counted_and_not_shown() {
        let lab = Lab::with_zone(&[
            ("in.corp.test", Rec::A("10.0.0.5".parse().unwrap())),
            ("in.corp.test", Rec::A("93.184.216.34".parse().unwrap())),
            ("meta.corp.test", Rec::A("169.254.169.254".parse().unwrap())),
            ("lo.corp.test", Rec::Aaaa("::1".parse().unwrap())),
        ])
        .await;
        let resolver = lab.resolver();
        let blocked = Fence {
            scope: None,
            block_internal: true,
        };
        let r = resolve(&resolver, "in.corp.test", &blocked).await;
        assert_eq!(r.answer, Answer::Resolves, "{r:?}");
        assert_eq!(
            (r.a.as_slice(), r.withheld),
            (&["93.184.216.34".to_string()][..], 1)
        );
        let r = resolve(&resolver, "lo.corp.test", &blocked).await;
        assert_eq!(r.answer, Answer::Resolves, "{r:?}");
        assert!(r.aaaa.is_empty() && r.withheld == 1, "{r:?}");

        // Internal addresses allowed: a private one is shown, a metadata one still not.
        let r = resolve(&resolver, "in.corp.test", &open()).await;
        assert_eq!((r.a.len(), r.withheld), (2, 0), "{r:?}");
        let r = resolve(&resolver, "meta.corp.test", &open()).await;
        assert!(r.a.is_empty() && r.withheld == 1, "{r:?}");

        // An address the scope lists by itself is its own permission.
        let (scope, _) =
            cfx_scope::parse(&["*.corp.test".to_string(), "169.254.169.254".to_string()]);
        let listed = Fence {
            scope: Some(&scope),
            block_internal: true,
        };
        let r = resolve(&resolver, "meta.corp.test", &listed).await;
        assert_eq!(
            (r.a.as_slice(), r.withheld),
            (&["169.254.169.254".to_string()][..], 0)
        );
        let r = resolve(&resolver, "in.corp.test", &listed).await;
        assert_eq!(
            (r.a.as_slice(), r.withheld),
            (&["93.184.216.34".to_string()][..], 1)
        );
    }
}
