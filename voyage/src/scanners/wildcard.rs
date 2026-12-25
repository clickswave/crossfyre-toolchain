//! The names a wildcard record answers for. In a zone with `*.example.com` every word of
//! a list resolves under `example.com`, so a guess that resolves shows nothing by itself:
//! it is compared with what names nobody would have made get beside it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_resolver::TokioResolver;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::RData;

use crate::libs::dns::Asked;

/// How many made-up names in a row, for each different answer a wildcard has given, have to
/// bring no other before an answer they never got is taken for the name's own. A wildcard
/// can give one of several addresses at random.
const SAME_IN_A_ROW: usize = 10;

/// The fewest made-up names asked for before an answer is taken for a name's own, however
/// many came before it, as a wildcard can give one of its addresses seldom.
const FEWEST_ASKED: usize = 3;

/// The most different answers a wildcard is followed through.
const MOST_ANSWERS: usize = 50;

/// How many lookups of made-up names in a row may fail before the check fails: the name they
/// were for goes without it, and so does every name that waited for it. The next name asks
/// again.
const MOST_FAILED: usize = 3;

/// How many checks in a row may fail under one name before the names after them go without
/// one for `PAUSE`. A failed check of lookups that time out takes most of a minute.
const MOST_FAILED_CHECKS: usize = 3;

/// How long no made-up name is asked for once that many checks failed.
const PAUSE: Duration = Duration::from_secs(300);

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

/// Whose answer a name got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whose {
    /// The name's own.
    Own,
    /// That of the wildcard under this name.
    Wildcard(String),
    /// A wildcard may have given it: the lookups of made-up names failed, or gave more
    /// different answers than are followed.
    Untold,
}

/// What made-up names beside each other were answered so far.
#[derive(Debug, Default)]
struct Given {
    cnames: HashSet<String>,
    addresses: HashSet<IpAddr>,
    /// How many answers held something new.
    different: usize,
    /// How many since the last of those did not.
    same: usize,
    /// Whether the first was that there is no such name, so that there is no wildcard.
    nothing: bool,
}

impl Given {
    /// Take in what one more made-up name was answered, or none when it has no records.
    fn add(&mut self, answer: Option<Answer>) {
        let new = match answer {
            Some(Answer::Cname(to)) => self.cnames.insert(to),
            Some(Answer::Addresses(ips)) => {
                let before = self.addresses.len();
                self.addresses.extend(ips);
                self.addresses.len() > before
            }
            None => {
                self.nothing |= self.different == 0;
                false
            }
        };
        if new {
            self.different += 1;
            self.same = 0;
        } else {
            self.same += 1;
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

    /// Whose `answer` is, to a name under `parent` that `asked` made-up names were asked
    /// for, or none when it takes more of them to tell.
    fn whose(&self, answer: &Answer, parent: &str, asked: usize) -> Option<Whose> {
        if self.nothing {
            Some(Whose::Own)
        } else if self.holds(answer) {
            Some(Whose::Wildcard(parent.to_string()))
        } else if self.different >= MOST_ANSWERS {
            Some(Whose::Untold)
        } else if asked >= FEWEST_ASKED && self.same >= SAME_IN_A_ROW * self.different.max(1) {
            Some(Whose::Own)
        } else {
            None
        }
    }
}

/// The made-up names asked for under one name.
#[derive(Default)]
struct MadeUp {
    given: Mutex<Given>,
    failing: Mutex<Failing>,
    /// Held by the worker that asks for more of them, so that the others wait for what it
    /// learns rather than ask the same.
    asking: tokio::sync::Mutex<()>,
}

/// The checks under one name that failed.
#[derive(Default)]
struct Failing {
    /// How many in all, by which a worker that waited knows that one failed meanwhile.
    checks: usize,
    /// How many since a made-up name was last answered.
    in_a_row: usize,
    /// When the names after them ask again.
    until: Option<Instant>,
}

impl Failing {
    /// One more check failed.
    fn add(&mut self) {
        self.checks += 1;
        self.in_a_row += 1;
        if self.in_a_row >= MOST_FAILED_CHECKS {
            self.until = Some(Instant::now() + PAUSE);
        }
    }

    fn paused(&self) -> bool {
        self.until.is_some_and(|until| Instant::now() < until)
    }
}

/// The wildcards an enumeration has met, how many names were left out for each, and how
/// many were listed with no telling whether one gave their answer. Shared by its workers.
#[derive(Default)]
pub struct Wildcards {
    met: Mutex<HashMap<(String, Family), Arc<MadeUp>>>,
    left_out: Mutex<BTreeMap<String, usize>>,
    untold: AtomicUsize,
}

impl Wildcards {
    /// Whose answer `lookup` is, which `name` got. A name with a record of its own that
    /// says the same as the wildcard cannot be told from one with none.
    pub async fn whose(
        &self,
        resolver: &TokioResolver,
        name: &str,
        family: Family,
        lookup: &Lookup,
    ) -> Whose {
        let Some((_, parent)) = name.trim_end_matches('.').split_once('.') else {
            return Whose::Own;
        };
        let parent = parent.to_ascii_lowercase();
        let made_up = Arc::clone(
            self.met
                .lock()
                .unwrap()
                .entry((parent.clone(), family))
                .or_default(),
        );
        let answer = Answer::of(lookup);
        let whose = |asked| {
            let given = made_up.given.lock().unwrap();
            given.whose(&answer, &parent, asked)
        };
        if let Some(whose) = whose(0) {
            return whose;
        }
        let failed_before = made_up.failing.lock().unwrap().checks;
        let _asking = made_up.asking.lock().await;
        if let Some(whose) = whose(0) {
            return whose;
        }
        {
            let failing = made_up.failing.lock().unwrap();
            if failing.checks > failed_before || failing.paused() {
                return Whose::Untold;
            }
        }
        let (mut asked, mut failed) = (0, 0);
        loop {
            if let Some(whose) = whose(asked) {
                return whose;
            }
            let label = uuid::Uuid::new_v4().simple().to_string();
            let nobody_s = format!("{}.{parent}", &label[..16]);
            let given = match family.lookup(resolver, &nobody_s).await {
                Ok(l) => Some(Answer::of(&l)),
                Err(e) if e.is_no_records_found() => None,
                Err(_) => {
                    failed += 1;
                    if failed == MOST_FAILED {
                        made_up.failing.lock().unwrap().add();
                        return Whose::Untold;
                    }
                    continue;
                }
            };
            made_up.given.lock().unwrap().add(given);
            made_up.failing.lock().unwrap().in_a_row = 0;
            (asked, failed) = (asked + 1, 0);
        }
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

    /// Count a name listed with no telling whether a wildcard gave its answer.
    pub fn listed_untold(&self) {
        self.untold.fetch_add(1, Ordering::Relaxed);
    }

    /// How many names were listed so.
    pub fn untold(&self) -> usize {
        self.untold.load(Ordering::Relaxed)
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
    use crate::delegation::lab::{Lab, Rec, Turns};
    use hickory_resolver::proto::rr::RecordType;

    fn a(ip: &str) -> Rec {
        Rec::A(ip.parse().unwrap())
    }

    /// What `wildcards` says of each of `names` in turn.
    async fn whose(wildcards: &Wildcards, lab: &Lab, family: Family, names: &[&str]) -> Vec<Whose> {
        let resolver = lab.resolver();
        let mut got = Vec::new();
        for name in names {
            let lookup = family.lookup(&resolver, name).await.expect(name);
            got.push(wildcards.whose(&resolver, name, family, &lookup).await);
        }
        got
    }

    /// A wildcard that gives one address at each query: `203.0.113.` and the next of
    /// `last`, or REFUSED for a zero.
    fn turns(last: impl IntoIterator<Item = u8>) -> Arc<Turns> {
        let at = |n| (n > 0).then(|| IpAddr::from([203, 0, 113, n]));
        Turns::of(last.into_iter().map(at).collect())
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
            let got = whose(&Wildcards::default(), &lab, family, &[name]).await;
            let expected = wildcard.map_or(Whose::Own, |w| Whose::Wildcard(w.into()));
            assert_eq!(got, [expected], "{name}");
        }
    }

    /// A name that gets an address the wildcard has not given yet is the wildcard's when
    /// more made-up names get it too, and one with an address of its own is still its own.
    #[tokio::test]
    async fn a_wildcard_that_gives_one_of_several_addresses_answers_for_no_name() {
        let given = turns([5, 5, 5, 5, 5, 6, 5, 5, 5, 6, 7, 5, 6, 6, 5, 7, 6]);
        let lab = Lab::with_zone(&[
            ("*.corp.test", Rec::Turns(RecordType::A, given)),
            ("www.corp.test", a("203.0.113.9")),
        ])
        .await;
        let names: Vec<String> = (0..9).map(|n| format!("w{n}.corp.test")).collect();
        let mut names: Vec<&str> = names.iter().map(String::as_str).collect();
        names.push("www.corp.test");
        let mut expected = vec![Whose::Wildcard("corp.test".into()); 9];
        expected.push(Whose::Own);
        let got = whose(&Wildcards::default(), &lab, Family::V4, &names).await;
        assert_eq!(got, expected);
    }

    /// A wildcard gives one of its addresses seldom, or a third long after its second. A name
    /// that gets it is still the wildcard's.
    #[tokio::test]
    async fn an_address_a_wildcard_gives_seldom_is_not_taken_for_a_name_s_own() {
        let wildcard = Whose::Wildcard("corp.test".into());
        // Ten made-up names got what the first word did, so www is its own. The next word gets
        // an address nobody had, and so does the second made-up name after it.
        let seldom = [&[5, 5][..], &[5; 10], &[6, 5, 6]].concat();
        // Two addresses are known when a word gets a third, which the made-up names get after
        // more than ten that did not.
        let late = [&[5, 5, 6, 6, 7][..], &[5; 12], &[7]].concat();
        for (given, names, expected) in [
            (
                seldom,
                ["w0.corp.test", "www.corp.test", "w1.corp.test"],
                [wildcard.clone(), Whose::Own, wildcard.clone()],
            ),
            (
                late,
                ["w0.corp.test", "w1.corp.test", "w2.corp.test"],
                [wildcard.clone(), wildcard.clone(), wildcard.clone()],
            ),
        ] {
            let lab = Lab::with_zone(&[
                ("*.corp.test", Rec::Turns(RecordType::A, turns(given))),
                ("www.corp.test", a("203.0.113.9")),
            ])
            .await;
            let got = whose(&Wildcards::default(), &lab, Family::V4, &names).await;
            assert_eq!(got, expected);
        }
    }

    /// The names that wait for a check share its failure, and after a few failed ones the
    /// names that come later ask for none for a while. Each used to make one of its own.
    #[tokio::test]
    async fn a_failed_check_is_not_made_again_by_every_name_that_waited() {
        let given = turns([5; 8].into_iter().chain([0; 200]));
        let lab =
            Lab::with_zone(&[("*.corp.test", Rec::Turns(RecordType::A, Arc::clone(&given)))]).await;
        let resolver = lab.resolver();
        let names: Vec<String> = (0..8).map(|n| format!("w{n}.corp.test")).collect();
        let mut found = Vec::new();
        for name in &names {
            let lookup = Family::V4.lookup(&resolver, name).await.expect(name);
            found.push((name, lookup));
        }
        let wildcards = Wildcards::default();
        let asked = || given.taken.load(Ordering::Relaxed) - names.len();
        let a_check = MOST_FAILED * Turns::FAIL_A_LOOKUP;

        let checks = found
            .iter()
            .map(|(name, lookup)| wildcards.whose(&resolver, name, Family::V4, lookup));
        let got = futures_util::future::join_all(checks).await;
        assert_eq!(got, vec![Whose::Untold; names.len()]);
        assert_eq!(asked(), a_check, "one check for all that waited");

        for (name, lookup) in &found {
            let got = wildcards.whose(&resolver, name, Family::V4, lookup).await;
            assert_eq!(got, Whose::Untold);
        }
        assert_eq!(asked(), MOST_FAILED_CHECKS * a_check);
    }

    /// A wildcard with a new address for every query is followed only so far, and nothing
    /// is made of the names after that.
    #[tokio::test]
    async fn a_wildcard_of_too_many_addresses_is_not_followed_for_ever() {
        let given = turns(1..=250);
        let zone = [("*.corp.test", Rec::Turns(RecordType::A, Arc::clone(&given)))];
        let lab = Lab::with_zone(&zone).await;
        let names = ["one.corp.test", "two.corp.test", "three.corp.test"];
        let got = whose(&Wildcards::default(), &lab, Family::V4, &names).await;
        assert_eq!(got, [Whose::Untold, Whose::Untold, Whose::Untold]);
        let asked = given.taken.load(Ordering::Relaxed);
        assert_eq!(asked, names.len() + MOST_ANSWERS);
    }

    /// Lookups of made-up names that fail say nothing: the name they were for is not told
    /// from a wildcard's, and the next one asks again.
    #[tokio::test]
    async fn the_check_is_made_again_after_its_lookups_failed() {
        let failed = [0; MOST_FAILED * Turns::FAIL_A_LOOKUP];
        let given = turns([5].into_iter().chain(failed).chain([5]));
        let zone = [("*.corp.test", Rec::Turns(RecordType::A, given))];
        let lab = Lab::with_zone(&zone).await;
        let names = ["one.corp.test", "two.corp.test", "three.corp.test"];
        let got = whose(&Wildcards::default(), &lab, Family::V4, &names).await;
        let wildcard = Whose::Wildcard("corp.test".into());
        assert_eq!(got, [Whose::Untold, wildcard.clone(), wildcard]);
    }

    /// An answer is a wildcard's when made-up names got every address in it.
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
        for (last, different, same) in [(&[1, 2], 1, 0), (&[2, 3], 2, 0), (&[3, 1], 2, 1)] {
            given.add(Some(ips(last)));
            assert_eq!((given.different, given.same), (different, same), "{last:?}");
        }
        assert!(given.holds(&ips(&[1])) && given.holds(&ips(&[3, 2])));
        assert!(!given.holds(&ips(&[1, 4])) && !given.holds(&ips(&[])));
        assert!(!given.holds(&Answer::Cname("edge.cdn.test.".into())));
        // No records for one name does not undo what the others got.
        given.add(None);
        assert_eq!((given.nothing, given.same), (false, 2));
    }
}
