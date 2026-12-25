//! The names a wildcard record answers for. In a zone with `*.example.com` every word of
//! a list resolves under `example.com`, so a guess that resolves shows nothing by itself:
//! it is compared with what names nobody would have made get beside it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use hickory_resolver::TokioResolver;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::RData;
use tokio::sync::OnceCell;

use crate::libs::dns::Asked;

/// Made-up names are asked for until this many in a row are answered as earlier ones were,
/// so that a wildcard whose answers take turns is known by all of them.
const SAME_IN_A_ROW: usize = 3;

/// The most made-up names asked for under one name, for each kind of address.
const MOST_ASKED: usize = 20;

/// Which addresses a name is looked up for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// Ask `resolver` for `name`'s addresses of this family.
    pub async fn lookup(self, resolver: &TokioResolver, name: &str) -> Result<Lookup, NetError> {
        match self {
            Family::V4 => resolver.ipv4_lookup(Asked(name)).await,
            Family::V6 => resolver.ipv6_lookup(Asked(name)).await,
        }
    }
}

/// What a lookup of a name gave: its CNAME, or else its addresses. Where a CNAME leads can
/// change from one lookup to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Cname(String),
    Addresses(Vec<IpAddr>),
}

impl Answer {
    fn of(lookup: &Lookup) -> Self {
        let mut cnames = Vec::new();
        let mut addresses = Vec::new();
        for r in lookup.answers() {
            match &r.data {
                RData::CNAME(to) => cnames.push((&r.name, &to.0)),
                RData::A(a) => addresses.push(IpAddr::V4(a.0)),
                RData::AAAA(a) => addresses.push(IpAddr::V6(a.0)),
                _ => {}
            }
        }
        // The name's own is the one no other leads to.
        let own = cnames
            .iter()
            .find(|(from, _)| !cnames.iter().any(|(_, to)| to == from));
        match own {
            Some((_, to)) => Answer::Cname(to.to_utf8().to_ascii_lowercase()),
            None => Answer::Addresses(addresses),
        }
    }
}

/// What made-up names beside each other are answered: nothing, where there is no wildcard.
#[derive(Debug, Default)]
struct Given {
    cnames: HashSet<String>,
    addresses: HashSet<IpAddr>,
}

impl Given {
    /// Take in one more answer, and say whether it holds anything new.
    fn add(&mut self, answer: Answer) -> bool {
        match answer {
            Answer::Cname(to) => self.cnames.insert(to),
            Answer::Addresses(ips) => {
                let before = self.addresses.len();
                self.addresses.extend(ips);
                self.addresses.len() > before
            }
        }
    }

    /// Whether `answer` is one of these, and so says nothing of the name it is for.
    fn holds(&self, answer: &Answer) -> bool {
        match answer {
            Answer::Cname(to) => self.cnames.contains(to),
            Answer::Addresses(ips) => {
                !ips.is_empty() && ips.iter().all(|ip| self.addresses.contains(ip))
            }
        }
    }

    /// What names nobody would have made get under `parent`.
    async fn under(resolver: &TokioResolver, parent: &str, family: Family) -> Self {
        let mut given = Self::default();
        let mut same = 0;
        for _ in 0..MOST_ASKED {
            let made_up = uuid::Uuid::new_v4().simple().to_string();
            let name = format!("{}.{parent}", &made_up[..16]);
            match family.lookup(resolver, &name).await {
                Ok(l) if given.add(Answer::of(&l)) => same = 0,
                // No such name: nothing answers for names that are not there.
                Err(e) if e.is_no_records_found() => break,
                Ok(_) | Err(_) => same += 1,
            }
            if same == SAME_IN_A_ROW {
                break;
            }
        }
        given
    }
}

/// What made-up names under one name are given, asked for by the first worker to need it.
type Shared = Arc<OnceCell<Given>>;

/// The wildcards an enumeration has met, each asked about once, and how many names were
/// left out for each. Shared by its workers.
#[derive(Default)]
pub struct Wildcards {
    met: Mutex<HashMap<(String, Family), Shared>>,
    left_out: Mutex<BTreeMap<String, usize>>,
}

impl Wildcards {
    /// The name whose wildcard gave `name` the answer `lookup`, or none when the answer is
    /// `name`'s own. A name with a record of its own that says the same as the wildcard
    /// cannot be told from one with none.
    pub async fn behind(
        &self,
        resolver: &TokioResolver,
        name: &str,
        family: Family,
        lookup: &Lookup,
    ) -> Option<String> {
        let (_, parent) = name.trim_end_matches('.').split_once('.')?;
        let parent = parent.to_ascii_lowercase();
        let given = Arc::clone(
            self.met
                .lock()
                .unwrap()
                .entry((parent.clone(), family))
                .or_default(),
        );
        given
            .get_or_init(|| Given::under(resolver, &parent, family))
            .await
            .holds(&Answer::of(lookup))
            .then_some(parent)
    }

    /// Count a name left out for the wildcard under `parent`.
    pub fn left_out(&self, parent: &str) {
        *self
            .left_out
            .lock()
            .unwrap()
            .entry(parent.to_string())
            .or_default() += 1;
    }

    /// Each name whose wildcard names were left out for, with how many, the most first.
    pub fn counts(&self) -> Vec<(String, usize)> {
        let mut counts: Vec<_> = self.left_out.lock().unwrap().clone().into_iter().collect();
        counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::lab::{Lab, Rec};

    fn a(ip: &str) -> Rec {
        Rec::A(ip.parse().unwrap())
    }

    async fn behind(lab: &Lab, family: Family, name: &str) -> Option<String> {
        let resolver = lab.resolver();
        let lookup = family.lookup(&resolver, name).await.expect(name);
        Wildcards::default()
            .behind(&resolver, name, family, &lookup)
            .await
    }

    /// A name is a wildcard's when its answer is the one made-up names beside it get, by
    /// its CNAME when it has one and by its addresses when it has none.
    #[tokio::test]
    async fn a_name_with_the_wildcard_s_answer_is_the_wildcard_s() {
        let lab = Lab::with_zone(&[
            ("*.corp.test", a("203.0.113.5")),
            ("*.corp.test", a("203.0.113.6")),
            ("www.corp.test", a("203.0.113.9")),
            ("both.corp.test", a("203.0.113.5")),
            ("both.corp.test", a("203.0.113.9")),
            ("alias.corp.test", Rec::Cname("anything.corp.test")),
            ("*.apps.test", Rec::Cname("edge.cdn.test")),
            ("shop.apps.test", Rec::Cname("shop.cdn.test")),
            ("own.apps.test", a("203.0.113.7")),
            ("edge.cdn.test", a("203.0.113.7")),
            ("shop.cdn.test", a("203.0.113.7")),
            ("*.six.test", Rec::Aaaa("2001:db8::5".parse().unwrap())),
            ("www.six.test", Rec::Aaaa("2001:db8::9".parse().unwrap())),
            ("www.plain.test", a("203.0.113.5")),
        ])
        .await;
        for (family, name, wildcard) in [
            (Family::V4, "word.corp.test", Some("corp.test")),
            (Family::V4, "Two.Words.Corp.test", Some("words.corp.test")),
            (Family::V4, "www.corp.test", None),
            (Family::V4, "both.corp.test", None),
            // Its own record, though it leads to the wildcard's addresses.
            (Family::V4, "alias.corp.test", None),
            (Family::V4, "word.apps.test", Some("apps.test")),
            (Family::V4, "shop.apps.test", None),
            (Family::V4, "own.apps.test", None),
            (Family::V6, "word.six.test", Some("six.test")),
            (Family::V6, "www.six.test", None),
            (Family::V4, "www.plain.test", None),
        ] {
            let got = behind(&lab, family, name).await;
            assert_eq!(got.as_deref(), wildcard, "{name}");
        }
    }

    /// A wildcard whose answers take turns is known by all of those seen.
    #[test]
    fn an_answer_is_held_when_every_address_in_it_was_given() {
        let ips = |last: &[u8]| {
            Answer::Addresses(
                last.iter()
                    .map(|n| IpAddr::from([203, 0, 113, *n]))
                    .collect(),
            )
        };
        let mut given = Given::default();
        assert!(!given.holds(&ips(&[])) && !given.holds(&ips(&[1])));
        assert!(given.add(ips(&[1, 2])));
        assert!(given.add(ips(&[2, 3])));
        assert!(!given.add(ips(&[3, 1])));
        assert!(given.holds(&ips(&[1])) && given.holds(&ips(&[3, 2])));
        assert!(!given.holds(&ips(&[1, 4])) && !given.holds(&ips(&[])));
        assert!(!given.holds(&Answer::Cname("edge.cdn.test.".into())));
    }
}
