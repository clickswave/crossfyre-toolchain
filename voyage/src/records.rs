//! What the resolvers say of a name: its A, AAAA and CNAME records, and whether it
//! resolves at all. An enum asks this of each name its passive sources found, as most
//! of those are stale, and a CNAME into a name that no longer exists is the one DNS
//! result a program pays for.
//!
//! Every query goes to the enum's resolvers, as its other lookups do; none goes to the
//! name, and there is no HTTP. The addresses are what the name's zone says, so whoever
//! runs it can point a name anywhere, a CNAME included, into a name only the network
//! sending the queries can resolve. So an address is shown only where a send to it
//! would be allowed, by the rule every send of the toolchain keeps: one the scope excludes
//! is not shown, and one it lists by itself is; otherwise a cloud metadata address never is, and a private,
//! loopback or link-local one is not when internal addresses are blocked. The addresses
//! left out are counted, and still make the name one that resolves.

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, Record};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, timeout_at};

use crate::libs::dns::Asked;
use crate::takeover::{There, Walked};

/// The longest one name is asked about, all of its queries together.
pub const NAME_TIMEOUT: Duration = Duration::from_secs(15);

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
    /// A query it rests on got nothing back in time, or an error that says nothing of the
    /// name.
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
    /// It resolves, and one of the queries for its records was not answered, so there may be
    /// more of them than these.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Which addresses may be shown: those a send could go to.
pub struct Fence<'a> {
    /// The entries a send is admitted by, when there are any. One that lists an address
    /// by itself, or a range it is in, shows it whatever it is, unless an exclusion takes
    /// the address in on every port.
    pub scope: Option<&'a cfx_scope::Scope>,
    /// Private, loopback and link-local addresses are refused.
    pub block_internal: bool,
}

impl Fence<'_> {
    fn shows(&self, ip: &IpAddr) -> bool {
        if let Some(scope) = self.scope {
            if transport::guard::excluding(scope, ip, None).is_some() {
                return false;
            }
            if scope.admits(&ip.to_string(), None) {
                return true;
            }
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

/// Ask `resolver` for `name`'s records until `by`, showing the addresses `fence` lets
/// through. The CNAMEs, the A records and the AAAA records are asked for side by side,
/// so one of them that is never answered costs only itself.
pub async fn resolve(
    resolver: &TokioResolver,
    name: &str,
    fence: &Fence<'_>,
    by: Instant,
) -> Records {
    // Asked as an absolute name: otherwise a name that does not exist is asked again
    // under each domain of the machine's search list, and one of those can answer.
    let name = format!(
        "{}.",
        name.trim().trim_end_matches('.').to_ascii_lowercase()
    );
    let name = name.as_str();
    let mut cname = Vec::new();
    let (walked, v4, v6) = tokio::join!(
        timeout_at(by, crate::takeover::cname_chain(resolver, name, &mut cname)),
        timeout_at(by, resolver.ipv4_lookup(Asked(name))),
        timeout_at(by, resolver.ipv6_lookup(Asked(name))),
    );
    let v4 = v4.map_or(Looked::Failed, |l| {
        looked(l.map(|l| addresses(l.answers())))
    });
    let v6 = v6.map_or(Looked::Failed, |l| {
        looked(l.map(|l| addresses(l.answers())))
    });
    let mut records = Records {
        answer: Answer::Resolves,
        cname,
        a: Vec::new(),
        aaaa: Vec::new(),
        withheld: 0,
        partial: false,
    };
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
    // A chain cut short by a query with no answer is not said to end anywhere.
    let cut = matches!(walked, Err(_) | Ok(Walked::Cut));
    if any {
        let failed = |got: &Looked| matches!(got, Looked::Failed | Looked::Servfail);
        records.partial = cut || walked == Ok(Walked::Servfail) || failed(&v4) || failed(&v6);
        return records;
    }
    let dangling = match records.cname.last() {
        Some(last) if !cut => {
            // An A query for the name follows its CNAMEs, so NXDOMAIN is about their end.
            matches!(v4, Looked::Nxdomain)
                || timeout_at(by, crate::takeover::there(resolver, last)).await == Ok(There::No)
        }
        _ => false,
    };
    records.answer = if dangling {
        Answer::Dangling
    } else {
        match (&v4, &v6) {
            _ if walked == Ok(Walked::Servfail) => Answer::Servfail,
            (Looked::Servfail, _) | (_, Looked::Servfail) => Answer::Servfail,
            (Looked::Failed, _) | (_, Looked::Failed) => Answer::Unanswered,
            (Looked::Nxdomain, Looked::Nxdomain) if cut => Answer::Unanswered,
            (Looked::Nxdomain, Looked::Nxdomain) => Answer::Nxdomain,
            _ => Answer::NoAddress,
        }
    };
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::lab::{Lab, Rec};

    fn by() -> Instant {
        Instant::now() + NAME_TIMEOUT
    }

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
        let r = resolve(&lab.resolver(), "WWW.corp.test.", &open(), by()).await;
        assert_eq!(r.answer, Answer::Resolves, "{r:?}");
        assert_eq!(r.cname, ["edge.cdn.test"]);
        assert_eq!(r.a, ["203.0.113.7"]);
        assert_eq!(r.aaaa, ["2001:db8::7"]);
        assert_eq!(r.withheld, 0);
        assert!(!r.partial);
    }

    #[tokio::test]
    async fn a_cname_into_a_name_that_does_not_exist_is_dangling() {
        let lab = Lab::with_zone(&[
            ("shop.corp.test", Rec::Cname("gone.herokuapp.test")),
            ("www.corp.test", Rec::A("203.0.113.7".parse().unwrap())),
        ])
        .await;
        let r = resolve(&lab.resolver(), "shop.corp.test", &open(), by()).await;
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
        let r = resolve(&resolver, "old.corp.test", &open(), by()).await;
        assert_eq!(r.answer, Answer::Nxdomain, "{r:?}");
        assert!(r.cname.is_empty());
        let r = resolve(&resolver, "txt.corp.test", &open(), by()).await;
        assert_eq!(r.answer, Answer::NoAddress, "{r:?}");
        // Under the delegation whose name servers fail.
        let r = resolve(&resolver, "api.sea.corp.test", &open(), by()).await;
        assert_eq!(r.answer, Answer::Servfail, "{r:?}");
    }

    /// A name with an underscore inside a label is looked up like any other, as is a CNAME
    /// into one.
    #[tokio::test]
    async fn a_name_with_an_underscore_inside_a_label_is_looked_up() {
        let lab = Lab::with_zone(&[
            ("my_app.corp.test", Rec::Cname("gone.cdn.test")),
            ("www.corp.test", Rec::Cname("my_gone.cdn.test")),
            ("my_edge.cdn.test", Rec::A("203.0.113.7".parse().unwrap())),
            (
                "my_edge.cdn.test",
                Rec::Aaaa("2001:db8::7".parse().unwrap()),
            ),
        ])
        .await;
        let resolver = lab.resolver();
        let r = resolve(&resolver, "my_app.corp.test", &open(), by()).await;
        assert_eq!(r.answer, Answer::Dangling, "{r:?}");
        assert_eq!(r.cname, ["gone.cdn.test"]);
        let r = resolve(&resolver, "www.corp.test", &open(), by()).await;
        assert_eq!(r.answer, Answer::Dangling, "{r:?}");
        assert_eq!(r.cname, ["my_gone.cdn.test"]);
        let r = resolve(&resolver, "old_app.corp.test", &open(), by()).await;
        assert_eq!(r.answer, Answer::Nxdomain, "{r:?}");
        let r = resolve(&resolver, "my_edge.cdn.test", &open(), by()).await;
        assert_eq!(r.answer, Answer::Resolves, "{r:?}");
        assert_eq!(
            (r.a, r.aaaa),
            (owned(&["203.0.113.7"]), owned(&["2001:db8::7"]))
        );
    }

    /// A query for a name that is never answered costs its own records, and none of the
    /// name's others.
    #[tokio::test]
    async fn a_query_left_unanswered_leaves_the_other_answers_in() {
        use hickory_resolver::proto::rr::RecordType;
        let lab = Lab::with_zone(&[
            ("a.corp.test", Rec::A("203.0.113.7".parse().unwrap())),
            ("a.corp.test", Rec::Silent(RecordType::AAAA)),
            ("six.corp.test", Rec::Aaaa("2001:db8::7".parse().unwrap())),
            ("six.corp.test", Rec::Silent(RecordType::A)),
            ("both.corp.test", Rec::A("203.0.113.8".parse().unwrap())),
            ("both.corp.test", Rec::Aaaa("2001:db8::8".parse().unwrap())),
            ("both.corp.test", Rec::Silent(RecordType::CNAME)),
            ("hop.corp.test", Rec::Cname("edge.cdn.test")),
            ("edge.cdn.test", Rec::A("203.0.113.9".parse().unwrap())),
            ("edge.cdn.test", Rec::Silent(RecordType::CNAME)),
            ("shop.corp.test", Rec::Cname("gone.cdn.test")),
            ("shop.corp.test", Rec::Silent(RecordType::AAAA)),
            ("mute.corp.test", Rec::Silent(RecordType::A)),
            ("mute.corp.test", Rec::Silent(RecordType::AAAA)),
        ])
        .await;
        let resolver = lab.resolver();
        // (name, answer, its CNAMEs, its A records, its AAAA records)
        type Said<'a> = (&'a str, Answer, &'a [&'a str], &'a [&'a str], &'a [&'a str]);
        let expected: [Said; 6] = [
            ("a.corp.test", Answer::Resolves, &[], &["203.0.113.7"], &[]),
            (
                "six.corp.test",
                Answer::Resolves,
                &[],
                &[],
                &["2001:db8::7"],
            ),
            (
                "both.corp.test",
                Answer::Resolves,
                &[],
                &["203.0.113.8"],
                &["2001:db8::8"],
            ),
            (
                "hop.corp.test",
                Answer::Resolves,
                &["edge.cdn.test"],
                &["203.0.113.9"],
                &[],
            ),
            (
                "shop.corp.test",
                Answer::Dangling,
                &["gone.cdn.test"],
                &[],
                &[],
            ),
            ("mute.corp.test", Answer::Unanswered, &[], &[], &[]),
        ];
        let mut wrong = Vec::new();
        for (name, answer, cname, a, aaaa) in expected {
            let by = Instant::now() + Duration::from_millis(500);
            let r = resolve(&resolver, name, &open(), by).await;
            // Each of these had a query that was never answered.
            let partial = answer == Answer::Resolves;
            if (r.answer, &r.cname[..], &r.a[..], &r.aaaa[..], r.partial)
                != (
                    answer,
                    &owned(cname)[..],
                    &owned(a)[..],
                    &owned(aaaa)[..],
                    partial,
                )
            {
                wrong.push(format!("{name}: {r:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A CNAME query that gives no answer, whether nothing comes back or an error does,
    /// leaves the chain's end unknown. The addresses' NXDOMAIN is about that end, so
    /// neither the last name found nor the name itself is said not to exist.
    #[tokio::test]
    async fn a_chain_cut_short_is_not_called_dangling_or_nonexistent() {
        use hickory_resolver::proto::rr::RecordType::CNAME;
        let lab = Lab::with_zone(&[
            ("shop.corp.test", Rec::Cname("mid.cdn.test")),
            ("mid.cdn.test", Rec::Cname("gone.cdn.test")),
            ("mid.cdn.test", Rec::Silent(CNAME)),
            ("old.corp.test", Rec::Cname("gone.cdn.test")),
            ("old.corp.test", Rec::Silent(CNAME)),
            ("shop2.corp.test", Rec::Cname("mid2.cdn.test")),
            ("mid2.cdn.test", Rec::Cname("gone.cdn.test")),
            ("mid2.cdn.test", Rec::Refused(CNAME)),
            ("old2.corp.test", Rec::Cname("gone.cdn.test")),
            ("old2.corp.test", Rec::Refused(CNAME)),
        ])
        .await;
        let resolver = lab.resolver();
        let mut got = Vec::new();
        for name in ["shop", "old", "shop2", "old2"] {
            let by = Instant::now() + Duration::from_millis(500);
            let r = resolve(&resolver, &format!("{name}.corp.test"), &open(), by).await;
            got.push((name, r.answer, r.cname));
        }
        assert_eq!(
            got,
            [
                ("shop", Answer::Unanswered, owned(&["mid.cdn.test"])),
                ("old", Answer::Unanswered, vec![]),
                ("shop2", Answer::Unanswered, owned(&["mid2.cdn.test"])),
                ("old2", Answer::Unanswered, vec![]),
            ]
        );
    }

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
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
        let r = resolve(&resolver, "old.corp.test", &open(), by()).await;
        assert_eq!(r.answer, Answer::Nxdomain, "{r:?}");
        let r = resolve(&resolver, "shop.corp.test", &open(), by()).await;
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
        let r = resolve(&resolver, "shop.corp.test", &open(), by()).await;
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
        let r = resolve(&resolver, "in.corp.test", &blocked, by()).await;
        assert_eq!(r.answer, Answer::Resolves, "{r:?}");
        assert_eq!(
            (r.a.as_slice(), r.withheld),
            (&["93.184.216.34".to_string()][..], 1)
        );
        let r = resolve(&resolver, "lo.corp.test", &blocked, by()).await;
        assert_eq!(r.answer, Answer::Resolves, "{r:?}");
        assert!(r.aaaa.is_empty() && r.withheld == 1, "{r:?}");

        // Internal addresses allowed: a private one is shown, a metadata one still not.
        let r = resolve(&resolver, "in.corp.test", &open(), by()).await;
        assert_eq!((r.a.len(), r.withheld), (2, 0), "{r:?}");
        let r = resolve(&resolver, "meta.corp.test", &open(), by()).await;
        assert!(r.a.is_empty() && r.withheld == 1, "{r:?}");

        // An address the scope lists by itself is its own permission.
        let (scope, _) =
            cfx_scope::parse(&["*.corp.test".to_string(), "169.254.169.254".to_string()]);
        let listed = Fence {
            scope: Some(&scope),
            block_internal: true,
        };
        let r = resolve(&resolver, "meta.corp.test", &listed, by()).await;
        assert_eq!(
            (r.a.as_slice(), r.withheld),
            (&["169.254.169.254".to_string()][..], 0)
        );

        // One the scope excludes is not, public or not, whatever lists it. One excluded on
        // a single port still is.
        let (scope, _) = cfx_scope::parse(
            &[
                "*.corp.test",
                "10.0.0.0/24",
                "!93.184.216.0/24",
                "!10.0.0.5:22",
            ]
            .map(String::from),
        );
        let excluding = Fence {
            scope: Some(&scope),
            block_internal: true,
        };
        let r = resolve(&resolver, "in.corp.test", &excluding, by()).await;
        assert_eq!(r.answer, Answer::Resolves, "{r:?}");
        assert_eq!(
            (r.a.as_slice(), r.withheld),
            (&["10.0.0.5".to_string()][..], 1)
        );
        let r = resolve(&resolver, "in.corp.test", &listed, by()).await;
        assert_eq!(
            (r.a.as_slice(), r.withheld),
            (&["93.184.216.34".to_string()][..], 1)
        );
    }
}
