//! Destinations the operator has asserted they are allowed to test.
//!
//! A scan's scope has always been one target, and `inject::in_scope` derives
//! everything from its hostname. That is the right default and it is why a
//! crawled `https://www.paypal.com/cgi-bin/webscr` form action stopped receiving
//! SQL injection payloads.
//!
//! It is also too narrow for anything that follows a finding somewhere. An SSRF
//! confirmed on the app reaches an internal service on another address by
//! definition, and refusing to look is refusing to report the thing that makes
//! the SSRF matter.
//!
//! So: an explicit list, and every word of that is load-bearing.
//!
//! * **Explicit.** The operator writes it down. Nothing a scan discovers is ever
//!   added to it, because "the scanner found an internal range" is not the same
//!   sentence as "you may attack this internal range", and conflating them is
//!   how a tool ends up probing somebody else's network.
//! * **A list.** Not a switch. "Allow internal addresses" would authorise every
//!   internal address, including the ones belonging to whoever shares the host.
//! * **Fail closed.** An entry that does not parse is refused, named, and
//!   dropped. It is never treated as a wildcard, and a malformed list is an
//!   empty list rather than a permissive one.
//!
//! Empty scope reproduces today's behaviour exactly, so every existing scan is
//! unaffected by this file existing.
//!
//! This started inside `plessor` and moved out when the workbench proxy needed it. The
//! proxy is where the stakes are highest: a scanner that probes out of scope sends some
//! requests somewhere it should not, while a proxy that carries out of scope records
//! somebody else's traffic and signs the operator's name to it. `Guard` below is the
//! half that was added for that, and it is what every egress point in the product calls.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// One thing the operator said they may test.
#[derive(Debug, Clone, PartialEq)]
pub enum Rule {
    /// A hostname, any port. `api.example.com`
    Host(String),
    /// A hostname on one port. `api.example.com:8443`
    HostPort(String, u16),
    /// Subdomains of a name. `*.example.com`
    ///
    /// Subdomains only. `*.example.com` does not admit `example.com`, because an
    /// authorisation list should mean exactly what it says and someone who wants
    /// the apex can write the apex. The alternative is a rule whose reach
    /// depends on which convention the reader has in mind.
    Suffix(String),
    /// An address range. `10.0.0.0/8`, `fd00::/8`
    Net(IpAddr, u8),
}

impl std::fmt::Display for Rule {
    /// The entry text a rule came from, so a list can be written back out exactly as it
    /// would have to be typed again. Round tripping matters: this is what gets saved with
    /// the project and shown in the window, and a rule that printed differently from the
    /// way it parses would quietly change meaning the next time it was loaded.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rule::Host(h) => write!(f, "{h}"),
            // `::1:8080` would read back as an address on every port.
            Rule::HostPort(h, p) if h.parse::<std::net::Ipv6Addr>().is_ok() => {
                write!(f, "[{h}]:{p}")
            }
            Rule::HostPort(h, p) => write!(f, "{h}:{p}"),
            Rule::Suffix(b) => write!(f, "*.{b}"),
            Rule::Net(n, bits) => write!(f, "{n}/{bits}"),
        }
    }
}

/// A parsed authorisation list.
///
/// An entry written with a leading `!` is an exclusion, in the same syntax as any other
/// entry: `!admin.example.com`, `!*.corp.example.com`, `!10.0.0.5`, `!api.example.com:8443`.
/// An exclusion wins over every entry, whatever the order, so `*.example.com` with
/// `!admin.example.com` admits every subdomain but that one. This is how programs write
/// their scope: a wildcard in, and a list of names under it out. Exclusions on their own
/// admit nothing.
#[derive(Debug, Default, Clone)]
pub struct Scope {
    rules: Vec<Rule>,
    excluded: Vec<Rule>,
}

/// Parse a list, returning what was understood and what was refused.
///
/// The refused entries are returned rather than dropped silently: a scan running
/// with two of an operator's five rules misunderstood is a scan whose results
/// mean something different from what they think it means.
pub fn parse(entries: &[String]) -> (Scope, Vec<String>) {
    let mut rules = Vec::new();
    let mut excluded = Vec::new();
    let mut refused = Vec::new();
    for raw in entries {
        let (list, text) = match raw.trim().strip_prefix('!') {
            Some(rest) => (&mut excluded, rest),
            None => (&mut rules, raw.as_str()),
        };
        match parse_one(text) {
            Some(r) => list.push(r),
            None => refused.push(raw.clone()),
        }
    }
    (Scope { rules, excluded }, refused)
}

/// Does `rule` take in `h` on `port`? `addr` is `h` read as an address, when it is one.
fn takes_in(rule: &Rule, h: &str, addr: Option<IpAddr>, port: Option<u16>) -> bool {
    match rule {
        Rule::Host(name) => *name == h,
        Rule::HostPort(name, p) => *name == h && port == Some(*p),
        // The leading dot is what stops `*.example.com` admitting
        // `evil-example.com`, which is the whole reason suffix rules are
        // dangerous when written as a plain `ends_with`. An address is never a
        // subdomain of anything, whatever its digits happen to end with.
        Rule::Suffix(base) => {
            addr.is_none() && h.len() > base.len() + 1 && h.ends_with(&format!(".{base}"))
        }
        Rule::Net(net, bits) => addr.is_some_and(|ip| in_net(&ip, net, *bits)),
    }
}

fn parse_one(raw: &str) -> Option<Rule> {
    let e = raw.trim().to_lowercase();
    if e.is_empty() || e.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    // A scope entry is a destination, not a URL. Refusing these outright avoids
    // guessing what someone meant by `https://example.com/admin`.
    if e.contains("://") || e.contains('@') || e.contains('?') || e.contains('#') {
        return None;
    }

    if let Some((addr, bits)) = e.split_once('/') {
        let ip: IpAddr = addr.parse().ok()?;
        let bits: u8 = bits.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return None;
        }
        return Some(Rule::Net(ip, bits));
    }
    // Any other slash is a path, which a destination does not have.
    if e.contains('/') {
        return None;
    }

    if let Some(rest) = e.strip_prefix("*.") {
        // `*.com` is not an authorisation, it is an accident. Nor is `*.0.0.1`: a
        // host ending in a number is an address to a URL parser, so that base could
        // only ever match addresses, whichever network they are on.
        let base = name_in(rest)?;
        if !base.contains('.') || misspells_an_address(base) {
            return None;
        }
        return Some(Rule::Suffix(base.to_string()));
    }
    if e.contains('*') {
        return None;
    }

    // A bare address, including IPv6 which is full of colons and must not be
    // mistaken for host:port.
    if let Ok(ip) = e.parse::<IpAddr>() {
        return Some(Rule::Host(ip.to_string()));
    }
    if let Some(inner) = e.strip_prefix('[') {
        // [::1] or [::1]:8080
        let (addr, rest) = inner.split_once(']')?;
        let ip: IpAddr = addr.parse().ok()?;
        return match rest {
            "" => Some(Rule::Host(ip.to_string())),
            _ => {
                let port: u16 = rest.strip_prefix(':')?.parse().ok()?;
                Some(Rule::HostPort(ip.to_string(), port))
            }
        };
    }
    if let Some((host, port)) = e.rsplit_once(':') {
        let port: u16 = port.parse().ok()?;
        return Some(Rule::HostPort(host_in(host)?.to_string(), port));
    }
    // A single label is a destination. `jira`, `intranet`, `wiki`, `gitlab`: on an
    // internal engagement these are the most common scope entries there are, and
    // refusing them made the fence unusable on exactly the networks it matters most on.
    //
    // This used to be refused on the grounds that a single label is almost always a typo
    // and a typo in an authorisation list should be loud. That reasoning was written for
    // a scanner, where the operator names one target they have already resolved. It is
    // wrong here, and it is wrong in the direction that blocks work rather than the
    // direction that leaks: a label that IS a typo becomes a rule matching nothing, which
    // narrows the fence and can never widen it. Refusing it, by contrast, left an
    // operator on an internal network with no way to write their scope down at all.
    //
    // The loudness moves to where it belongs, which is a list the operator reads back.
    Some(Rule::Host(host_in(&e)?.to_string()))
}

/// The name or IPv4 address an entry holds, or `None` when it is an address in a form no
/// host is asked about by, which would match nothing.
fn host_in(text: &str) -> Option<&str> {
    let host = name_in(text)?;
    (host.parse::<IpAddr>().is_ok() || !misspells_an_address(host)).then_some(host)
}

/// Is this name, which is not an address as one is written, meant as one? `010.0.0.5` is
/// 8.0.0.5 to a URL parser and `10.5` is 10.0.0.5, so neither is ever a host asked about,
/// and `10.0.0.5-20` is a run of addresses, which is written as a range.
fn misspells_an_address(name: &str) -> bool {
    ends_in_number(name)
        || name.contains('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || b".-".contains(&b))
}

/// The name an entry holds, without the one dot that can end it, or `None` when it is not
/// a name a host is asked about by. A rule keeping anything else, such as the port in
/// `*.example.com:8443` or letters outside ASCII, would match nothing, and an exclusion
/// that matches nothing leaves in what it was written to keep out.
fn name_in(text: &str) -> Option<&str> {
    let name = text.strip_suffix('.').unwrap_or(text);
    let label = |l: &str| {
        !l.is_empty()
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    name.split('.').all(label).then_some(name)
}

/// Does this name end in a label a URL parser reads as a number, decimal or hex
/// after `0x`? Such a host is parsed as an IPv4 address, not looked up as a name.
fn ends_in_number(name: &str) -> bool {
    let last = name.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())))
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len() + self.excluded.len()
    }

    /// Every rule as the text it parsed from, the exclusions last with their `!`.
    pub fn entries(&self) -> Vec<String> {
        self.rules
            .iter()
            .map(|r| r.to_string())
            .chain(self.excluded.iter().map(|r| format!("!{r}")))
            .collect()
    }

    /// The exclusion that keeps `ip/bits` from being admitted whole, with its `!`, or
    /// `None`. Whatever reaches a range reaches every address and port in it, so an
    /// excluded address inside it, or an excluded range overlapping it, keeps it out.
    pub fn excluding_range(&self, ip: IpAddr, bits: u8) -> Option<String> {
        self.excluded
            .iter()
            .find(|r| match r {
                Rule::Net(net, nb) => in_net(&ip, net, (*nb).min(bits)),
                Rule::Host(name) | Rule::HostPort(name, _) => {
                    name.parse::<IpAddr>().is_ok_and(|a| in_net(&a, &ip, bits))
                }
                Rule::Suffix(_) => false,
            })
            .map(|r| format!("!{r}"))
    }

    /// The exclusion that refuses this host and port, as it would be typed with its `!`,
    /// or `None`. When several do, the first in list order is named.
    pub fn excluding(&self, host: &str, port: Option<u16>) -> Option<String> {
        let h = bare(host);
        if h.is_empty() {
            return None;
        }
        let addr = h.parse::<IpAddr>().ok();
        self.excluded
            .iter()
            .find(|r| takes_in(r, &h, addr, port))
            .map(|r| format!("!{r}"))
    }

    /// Every `host:port` exclusion that keeps one of the ports `reached` says yes to out of
    /// `host`, with its `!`, in list order. [`Scope::matching`] asked about no port in
    /// particular cannot see one, so whatever goes on to reach several ports of a host
    /// admitted that way has to ask this as well.
    pub fn excluding_a_port(&self, host: &str, reached: impl Fn(u16) -> bool) -> Vec<String> {
        let h = bare(host);
        let addr = h.parse::<IpAddr>().ok();
        self.excluded_where(|r| match r {
            Rule::HostPort(_, p) => reached(*p) && takes_in(r, &h, addr, Some(*p)),
            _ => false,
        })
    }

    /// Every exclusion that names `domain` or a name under it, with its `!`, in list order.
    /// [`Scope::matching_zone`] admits a domain with such a name under it, which is
    /// refused where it would be contacted, so whatever contacts the names under the
    /// domain without that check has to ask this as well.
    pub fn excluding_in_zone(&self, domain: &str) -> Vec<String> {
        let d = bare(domain);
        let under = |n: &str| *n == d || n.ends_with(&format!(".{d}"));
        self.excluded_where(|r| match r {
            Rule::Host(n) | Rule::HostPort(n, _) | Rule::Suffix(n) => under(n),
            Rule::Net(..) => false,
        })
    }

    /// Every exclusion written as an address or a range, on every port or on one, with its
    /// `!`, in list order. A name can resolve to such an address, which no question asked
    /// about the name alone shows, so whatever contacts names nobody has looked up has to
    /// ask this as well.
    pub fn excluding_an_address(&self) -> Vec<String> {
        self.excluded_where(|r| match r {
            Rule::Host(n) | Rule::HostPort(n, _) => n.parse::<IpAddr>().is_ok(),
            Rule::Net(..) => true,
            Rule::Suffix(_) => false,
        })
    }

    /// The exclusions `wanted` says yes to, each as it would be typed with its `!`.
    fn excluded_where(&self, wanted: impl Fn(&Rule) -> bool) -> Vec<String> {
        self.excluded
            .iter()
            .filter(|r| wanted(r))
            .map(|r| format!("!{r}"))
            .collect()
    }

    /// Is this destination one the operator listed?
    ///
    /// `host` is the bare hostname or address with no port and no brackets;
    /// `port` is the URL's port, explicit or defaulted from its scheme.
    pub fn admits(&self, host: &str, port: Option<u16>) -> bool {
        self.matching(host, port).is_some()
    }

    /// The entry that admits this host and port, as it would be typed, or `None`.
    ///
    /// The same question as [`Scope::admits`], answered with the entry that admitted
    /// it, so a launch can say which line of the list it rests on and a person can
    /// check that line or remove it. When several entries admit, the first in list
    /// order is named.
    pub fn matching(&self, host: &str, port: Option<u16>) -> Option<String> {
        let h = bare(host);
        if h.is_empty() {
            return None;
        }
        let addr = h.parse::<IpAddr>().ok();
        if self.excluded.iter().any(|r| takes_in(r, &h, addr, port)) {
            return None;
        }
        self.rules
            .iter()
            .find(|r| takes_in(r, &h, addr, port))
            .map(|r| r.to_string())
    }

    /// The entry that admits every address in `ip/bits`, or `None`.
    ///
    /// A range entry admits a range it contains whole. A single address entry admits
    /// only the range that is that one address, a /32 or a /128. A `host:port` entry
    /// never does, because whatever reaches a range reaches every port on it. Families
    /// never mix, and a prefix longer than the family has is not a range.
    pub fn matching_range(&self, ip: IpAddr, bits: u8) -> Option<String> {
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if bits > max {
            return None;
        }
        if self.excluding_range(ip, bits).is_some() {
            return None;
        }
        self.rules
            .iter()
            .find(|r| match r {
                // A wider prefix than the rule's would reach addresses the rule does not
                // list, however the two happen to line up.
                Rule::Net(net, nb) => *nb <= bits && in_net(&ip, net, *nb),
                Rule::Host(name) => bits == max && name.parse::<IpAddr>().is_ok_and(|a| a == ip),
                Rule::HostPort(..) | Rule::Suffix(_) => false,
            })
            .map(|r| r.to_string())
    }

    /// The entry that admits working under a domain, or `None`.
    ///
    /// `active` means names under `domain` are going to be contacted, so only a `*.`
    /// entry whose base is `domain` or a parent of it covers it: that is the one form of
    /// entry that says every name below is in. Passive enumeration contacts none of
    /// them, so the domain written down on its own (with or without a port) is also
    /// enough there.
    ///
    /// An address is never a zone, and nor is a name that ends in a number, since a URL
    /// parser reads that as an address.
    pub fn matching_zone(&self, domain: &str, active: bool) -> Option<String> {
        let d = bare(domain);
        if d.is_empty() || d.parse::<IpAddr>().is_ok() || ends_in_number(&d) {
            return None;
        }
        // A zone every name of which is excluded is not one to work under. A name
        // excluded under an admitted zone is refused where it would be contacted.
        let all_out = self.excluded.iter().any(|r| match r {
            Rule::Suffix(base) => d == *base || d.ends_with(&format!(".{base}")),
            _ => false,
        });
        if all_out {
            return None;
        }
        self.rules
            .iter()
            .find(|r| match r {
                // The leading dot again: `*.example.com` does not cover
                // `evil-example.com` or anything under it.
                Rule::Suffix(base) => d == *base || d.ends_with(&format!(".{base}")),
                Rule::Host(name) | Rule::HostPort(name, _) => !active && *name == d,
                Rule::Net(..) => false,
            })
            .map(|r| r.to_string())
    }

    pub fn admits_range(&self, ip: IpAddr, bits: u8) -> bool {
        self.matching_range(ip, bits).is_some()
    }

    pub fn admits_zone(&self, domain: &str, active: bool) -> bool {
        self.matching_zone(domain, active).is_some()
    }
}

/// A host as the rules hold one: trimmed, lowercased, without the one dot that can end a
/// name, and an IPv6 address out of its brackets.
fn bare(host: &str) -> String {
    let host = host.trim();
    host.strip_suffix('.')
        .unwrap_or(host)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase()
}

/// Containment, per family. A v4 address is never inside a v6 range and the
/// reverse, which matters because the two are trivially confusable once both
/// have been widened to integers.
fn in_net(ip: &IpAddr, net: &IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let (a, n) = (u32::from(*a), u32::from(*n));
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            a & mask == n & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let (a, n) = (u128::from(*a), u128::from(*n));
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            a & mask == n & mask
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// The guard
//
// `Scope` answers a question. `Guard` is the thing every egress point in the product
// actually holds: it carries the current policy, it can be retuned while a proxy is
// running, and it writes down what it refused.
//
// The recording is not a nicety. An authorisation boundary that silently drops traffic
// leaves an operator with a target that looks down, and leaves nobody able to answer the
// question the boundary exists for: months later, from the project file alone, did this
// tool ever touch something it should not have.
// ---------------------------------------------------------------------------

/// What the operator has said, as the three states that actually exist.
///
/// An empty `Scope` admits nothing, which is right for a scan and wrong as the default
/// for a proxy: a project that has never had a scope set must carry everything, or
/// turning this on bricks every project anybody already has.
///
/// Collapsing "unset" and "empty" into one is the trap. A list whose five entries all
/// failed to parse also produces an empty `Scope`, and if empty meant allow, one typo
/// would run an unrestricted proxy with the operator believing it was fenced.
#[derive(Debug, Clone, Default)]
pub enum Policy {
    /// Nothing was written down. Everything is carried, which is what every front end
    /// did before this existed.
    #[default]
    Unrestricted,
    /// Something was written down. Only what it admits is reached, and an entry that did
    /// not parse is absent from it rather than widening it.
    Restricted(Scope),
}

impl Policy {
    /// Blank entries are not a policy. A list that is all blanks gives `Unrestricted`;
    /// any non-blank entry gives `Restricted`, even when every one of them was refused,
    /// so a list of typos fails closed instead of becoming an open proxy.
    ///
    /// Returns the policy and the entries that were not understood, named rather than
    /// dropped.
    pub fn from_entries(entries: &[String]) -> (Self, Vec<String>) {
        let present: Vec<String> = entries
            .iter()
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty())
            .collect();
        if present.is_empty() {
            return (Policy::Unrestricted, Vec::new());
        }
        let (scope, rejected) = parse(&present);
        (Policy::Restricted(scope), rejected)
    }

    /// The port is known at every call site in the proxy: CONNECT defaults it to 443,
    /// absolute form to 80, and a flow always has one. So it is a `u16` here and not an
    /// `Option`, because a call site that dropped it would turn every `host:8443` rule
    /// into a refusal with nothing on screen to explain why.
    pub fn admits(&self, host: &str, port: u16) -> bool {
        match self {
            Policy::Unrestricted => true,
            Policy::Restricted(s) => s.admits(host, Some(port)),
        }
    }

    pub fn is_restricted(&self) -> bool {
        matches!(self, Policy::Restricted(_))
    }

    /// How many rules are in force. `None` when nothing was written down, which is a
    /// different thing from zero and has to read differently on screen.
    pub fn rules(&self) -> Option<usize> {
        match self {
            Policy::Unrestricted => None,
            Policy::Restricted(s) => Some(s.len()),
        }
    }

    pub fn entries(&self) -> Vec<String> {
        match self {
            Policy::Unrestricted => Vec::new(),
            Policy::Restricted(s) => s.entries(),
        }
    }
}

/// Where a destination was refused. Each is a different moment with a different cost of
/// getting it wrong, which is why they are named separately in the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Point {
    /// A CONNECT authority, before anything was dialled or any certificate minted.
    Connect,
    /// One request on the plaintext path, which has no CONNECT to be gated at.
    Request,
    /// A Repeater send, which egresses with no proxy running at all.
    Repeater,
    /// A send made on the operator's behalf as one of several identities, rather than one
    /// request they typed and watched. Named apart because several go out from one click,
    /// so a refusal here is one of a set and reads differently from a single send.
    Replay,
    /// A send an agent asked for through `crossfyre mcp`, rather than one the operator
    /// typed. Named apart so the record can answer which sends no person made, which is
    /// the first question anyone asks of a refusal on that path.
    Agent,
}

impl Point {
    pub fn as_str(self) -> &'static str {
        match self {
            Point::Connect => "connect",
            Point::Request => "request",
            Point::Repeater => "repeater",
            Point::Replay => "replay",
            Point::Agent => "agent",
        }
    }

    /// Not `FromStr`: an unknown value is not an error worth a type, and the one caller
    /// is reading a column this crate wrote.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "connect" => Some(Point::Connect),
            "request" => Some(Point::Request),
            "repeater" => Some(Point::Repeater),
            "replay" => Some(Point::Replay),
            "agent" => Some(Point::Agent),
            _ => None,
        }
    }
}

/// One destination that was not reached.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Refusal {
    pub at_ms: i64,
    pub host: String,
    pub port: u16,
    pub point: Point,
    /// `GET /admin` for a request, or the name the client asked for when it differed
    /// from the destination. `None` when there is nothing to add.
    pub detail: Option<String>,
}

/// Somewhere durable a refusal is written.
///
/// Synchronous and infallible, for the same reason `ExchangeSink::record` is: this is
/// called from a path that cannot await and must not be able to fail the refusal.
pub trait RefusalSink: Send + Sync {
    fn refused(&self, r: &Refusal);
}

/// The live policy, shared by every egress point.
///
/// Behind locks rather than passed by value because the scope changes while a proxy is
/// running. An operator narrows a scope the moment they realise they are seeing traffic
/// they should not be, and making them stop and restart the proxy to do it means the
/// traffic keeps flowing while they work out how.
pub struct Guard {
    policy: RwLock<Policy>,
    sink: RwLock<Option<Arc<dyn RefusalSink>>>,
    recent: Mutex<VecDeque<Refusal>>,
    total: AtomicU64,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("policy", &self.policy.read().map(|p| p.rules()).ok())
            .field("refused", &self.total.load(Ordering::Relaxed))
            .finish()
    }
}

impl Guard {
    /// How many refusals are kept for the window to show. A ring, because this is a
    /// display convenience: the durable answer is the sink's.
    pub const RECENT_MAX: usize = 200;

    pub fn new(policy: Policy) -> Arc<Self> {
        Arc::new(Self {
            policy: RwLock::new(policy),
            sink: RwLock::new(None),
            recent: Mutex::new(VecDeque::new()),
            total: AtomicU64::new(0),
        })
    }

    pub fn unrestricted() -> Arc<Self> {
        Self::new(Policy::Unrestricted)
    }

    pub fn set_policy(&self, p: Policy) {
        if let Ok(mut w) = self.policy.write() {
            *w = p;
        }
    }

    pub fn policy(&self) -> Policy {
        self.policy.read().map(|p| p.clone()).unwrap_or_default()
    }

    pub fn is_restricted(&self) -> bool {
        self.policy
            .read()
            .map(|p| p.is_restricted())
            .unwrap_or(false)
    }

    /// `None` when nothing was written down.
    pub fn rules(&self) -> Option<usize> {
        self.policy.read().ok().and_then(|p| p.rules())
    }

    pub fn entries(&self) -> Vec<String> {
        self.policy.read().map(|p| p.entries()).unwrap_or_default()
    }

    pub fn set_sink(&self, sink: Option<Arc<dyn RefusalSink>>) {
        if let Ok(mut w) = self.sink.write() {
            *w = sink;
        }
    }

    /// The one call every egress point makes.
    ///
    /// `true` carries on. `false` means it was refused AND recorded, so no caller has to
    /// remember to report it: a boundary whose reporting is the caller's job is one that
    /// eventually has a caller that forgot.
    ///
    /// A poisoned lock refuses. The alternative is an unrestricted proxy following a
    /// panic somewhere else entirely, which is the one failure mode this must not have.
    pub fn admit(&self, host: &str, port: u16, point: Point, detail: Option<&str>) -> bool {
        let allowed = match self.policy.read() {
            Ok(p) => p.admits(host, port),
            Err(_) => false,
        };
        if allowed {
            return true;
        }
        let r = Refusal {
            at_ms: now_ms(),
            host: host.to_string(),
            port,
            point,
            detail: detail.map(|d| d.to_string()),
        };
        self.total.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut q) = self.recent.lock() {
            q.push_back(r.clone());
            while q.len() > Self::RECENT_MAX {
                q.pop_front();
            }
        }
        // Cloned out of the lock before calling, so a sink that blocks cannot hold the
        // guard shut against every other flow on the proxy.
        let sink = self.sink.read().ok().and_then(|s| s.clone());
        if let Some(s) = sink {
            s.refused(&r);
        }
        false
    }

    /// The newest first, which is the order somebody reads them in.
    pub fn recent(&self, limit: usize) -> Vec<Refusal> {
        self.recent
            .lock()
            .map(|q| q.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    pub fn refused_total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The one wording, so a refusal reads the same sentence wherever it surfaced: in a 403
/// body a browser renders, in the window, and in the log.
///
/// It names the destination and says what to do about it. "Forbidden" on its own sends
/// somebody looking for a bug in the target.
pub fn refusal_text(host: &str, port: u16) -> String {
    format!(
        "Out of scope: {host}:{port}\n\n         Crossfyre did not send this anywhere. The scope for this project does not list \n         this destination, so nothing was dialled and nothing was recorded against it.\n\n         Add it to the scope if you are authorised to test it."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(entries: &[&str]) -> Scope {
        parse(&entries.iter().map(|s| s.to_string()).collect::<Vec<_>>()).0
    }

    // ----- Exclusions -----

    #[test]
    fn a_port_or_a_name_kept_out_under_what_is_admitted_is_named() {
        let s = scope(&[
            "app.example.com",
            "10.0.0.0/24",
            "*.example.org",
            "!app.example.com:22",
            "!app.example.com:3306",
            "![::1]:8080",
            "!10.0.0.5:22",
            "!admin.example.org",
            "!*.corp.dev.example.org",
        ]);
        // Admitted with no port in particular, and still one port out.
        assert!(s.admits("app.example.com", None));
        let any = |host| s.excluding_a_port(host, |_| true);
        assert_eq!(
            any("APP.example.com"),
            ["!app.example.com:22", "!app.example.com:3306"]
        );
        assert_eq!(any("10.0.0.5"), ["!10.0.0.5:22"]);
        assert_eq!(any("[::1]"), ["![::1]:8080"]);
        assert!(any("10.0.0.6").is_empty());
        assert!(any("api.example.com").is_empty());
        // Only the ports reached count.
        let app = |port| s.excluding_a_port("app.example.com", move |p| p == port);
        assert_eq!(app(22), ["!app.example.com:22"]);
        assert!(app(443).is_empty());
        // A zone admitted for active work, with names under it kept out.
        assert!(s.admits_zone("example.org", true));
        assert_eq!(
            s.excluding_in_zone("example.org"),
            ["!admin.example.org", "!*.corp.dev.example.org"]
        );
        assert!(s.admits_zone("admin.example.org", true));
        assert_eq!(
            s.excluding_in_zone("admin.example.org"),
            ["!admin.example.org"]
        );
        assert_eq!(
            s.excluding_in_zone("dev.example.org"),
            ["!*.corp.dev.example.org"]
        );
        assert!(s.excluding_in_zone("www.example.org").is_empty());
        assert!(s.excluding_in_zone("xadmin.example.org").is_empty());
    }

    #[test]
    fn every_exclusion_written_as_an_address_is_named() {
        let s = scope(&[
            "*.example.org",
            "!10.0.0.5",
            "!10.0.0.5:22",
            "!admin.example.org",
            "!10.0.0.0/24",
            "![::1]:8080",
        ]);
        assert_eq!(
            s.excluding_an_address(),
            ["!10.0.0.5", "!10.0.0.5:22", "!10.0.0.0/24", "![::1]:8080"]
        );
        let names = scope(&[
            "*.example.org",
            "10.0.0.5",
            "!admin.example.org",
            "!www.example.org:22",
            "!*.corp.example.org",
        ]);
        assert!(names.excluding_an_address().is_empty());
    }

    /// An exclusion that could match nothing is refused, not kept.
    #[test]
    fn an_exclusion_no_host_could_match_is_refused() {
        for bad in [
            "!*.example.com:8443",
            "!*.example.com,b.test",
            "!*.b\u{fc}cher.example.com",
            "!b\u{fc}cher.example.com:8080",
            "!a:b:80",
            "!.example.com",
            "!admin..example.com",
            "!admin.example.com..",
            "!*.com.",
            "!.",
            "!010.0.0.5",
            "!010.0.0.5:22",
            "!10.0.5",
            "!0x0a.0.0.5",
            "!167772165",
            "!10.0.0.256",
            "!10.0.0.5-20",
            "!10.0.0.5-10.0.0.20",
            "!10.0.0.5-20:22",
            "!*.10.0.0-5",
        ] {
            let (s, refused) = parse(&["*.example.com".to_string(), bad.to_string()]);
            assert_eq!(refused, [bad]);
            assert_eq!(s.entries(), ["*.example.com"]);
        }
    }

    /// Digits and hyphens are not always an address.
    #[test]
    fn a_name_with_numbers_in_it_is_still_a_name() {
        let names = ["10-0-0-5", "web-1.example.com", "1.example.com", "5-20.a1"];
        assert_eq!(scope(&names).entries(), names);
    }

    /// `admin.example.com.` is the same name as `admin.example.com`.
    #[test]
    fn a_dot_that_ends_a_name_in_an_entry_is_not_kept() {
        let s = scope(&[
            "*.example.com.",
            "example.org.",
            "10.0.0.0/24",
            "!admin.example.com.",
            "!*.corp.example.com.",
            "!api.example.com.:8443",
            "!10.0.0.5.",
        ]);
        assert_eq!(
            s.entries(),
            [
                "*.example.com",
                "example.org",
                "10.0.0.0/24",
                "!admin.example.com",
                "!*.corp.example.com",
                "!api.example.com:8443",
                "!10.0.0.5",
            ]
        );
        assert!(s.admits("example.org", Some(443)));
        assert!(s.admits("api.example.com", Some(443)));
        assert!(!s.admits("api.example.com", Some(8443)));
        assert!(!s.admits("admin.example.com", Some(443)));
        assert!(!s.admits("git.corp.example.com", Some(443)));
        assert!(!s.admits("10.0.0.5", Some(443)));
        // Nor is it in a host asked about, whichever list answers.
        assert!(s.admits("example.org.", Some(443)));
        assert!(s.admits("api.example.com.", Some(443)));
        assert!(!s.admits("api.example.com.", Some(8443)));
        assert!(!s.admits("admin.example.com.", Some(443)));
        assert!(!s.admits("git.corp.example.com.", Some(443)));
        assert!(!s.admits("10.0.0.5.", Some(443)));
        assert_eq!(
            s.excluding_in_zone("example.com."),
            [
                "!admin.example.com",
                "!*.corp.example.com",
                "!api.example.com:8443"
            ]
        );
    }

    #[test]
    fn an_exclusion_wins_over_the_wildcard_it_sits_under() {
        let s = scope(&["*.example.com", "!admin.example.com", "!*.corp.example.com"]);
        assert!(s.admits("api.example.com", Some(443)));
        assert!(!s.admits("admin.example.com", Some(443)));
        assert!(!s.admits("ADMIN.example.com.", None));
        assert!(!s.admits("git.corp.example.com", Some(443)));
        assert!(
            s.admits("corp.example.com", Some(443)),
            "the base of a !*. stays in"
        );
        assert_eq!(
            s.excluding("git.corp.example.com", Some(443)).as_deref(),
            Some("!*.corp.example.com")
        );
        assert_eq!(s.excluding("api.example.com", Some(443)), None);
        // Order does not matter: an exclusion written first still wins.
        let first = scope(&["!admin.example.com", "*.example.com"]);
        assert!(!first.admits("admin.example.com", None));
    }

    #[test]
    fn an_excluded_port_leaves_the_other_ports_in() {
        let s = scope(&["api.example.com", "!api.example.com:8443"]);
        assert!(s.admits("api.example.com", Some(443)));
        assert!(!s.admits("api.example.com", Some(8443)));
    }

    #[test]
    fn a_range_with_an_excluded_address_in_it_is_not_admitted_whole() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let s = scope(&["10.0.0.0/24", "!10.0.0.5", "!10.0.0.128/25"]);
        assert!(s.admits("10.0.0.6", None));
        assert!(!s.admits("10.0.0.5", None));
        assert!(!s.admits("10.0.0.200", None));
        assert!(
            !s.admits_range(ip("10.0.0.0"), 24),
            "it holds an excluded address"
        );
        assert!(!s.admits_range(ip("10.0.0.0"), 29), "10.0.0.5 is inside");
        assert!(s.admits_range(ip("10.0.0.8"), 29));
        assert!(
            !s.admits_range(ip("10.0.0.192"), 26),
            "inside the excluded half"
        );
    }

    #[test]
    fn a_zone_wholly_excluded_is_not_one_to_work_under() {
        let s = scope(&["*.example.com", "!*.corp.example.com", "!admin.example.com"]);
        assert!(s.admits_zone("example.com", true));
        assert!(!s.admits_zone("corp.example.com", true));
        assert!(!s.admits_zone("dev.corp.example.com", false));
        // One excluded name under a zone is refused when it is contacted, not the zone.
        assert!(s.admits_zone("admin.example.com", false));
    }

    #[test]
    fn exclusions_alone_admit_nothing_and_round_trip_with_their_mark() {
        let s = scope(&["!admin.example.com"]);
        assert!(s.is_empty());
        assert!(!s.admits("anything.example.com", None));
        let (p, bad) = Policy::from_entries(&["!admin.example.com".to_string()]);
        assert!(bad.is_empty());
        assert!(!p.admits("other.example.com", 443), "fails closed");

        let written = [
            "*.example.com",
            "!admin.example.com",
            "!10.0.0.0/8",
            "![::1]:8080",
        ];
        let s = scope(&written);
        assert_eq!(s.entries(), written);
        let (_, bad) = parse(&[
            "!".to_string(),
            "!!a.test".to_string(),
            "!https://a.test".to_string(),
        ]);
        assert_eq!(bad.len(), 3, "{bad:?}");
    }

    // ----- Policy: the three states, and why two of them must not be one -----

    #[test]
    fn a_single_label_internal_name_is_a_destination() {
        // The names an engagement on an internal network is actually written against.
        // Refusing these left an operator there unable to write a scope down at all,
        // which is a worse failure than the typo this once guarded against: a label that
        // IS a typo becomes a rule matching nothing, and a rule matching nothing narrows
        // the fence and can never widen it.
        for name in [
            "jira",
            "intranet",
            "wiki",
            "gitlab",
            "build-01",
            "app_server",
        ] {
            let (p, rejected) = Policy::from_entries(&[name.to_string()]);
            assert!(rejected.is_empty(), "{name} was refused: {rejected:?}");
            assert!(
                p.admits(name, 443),
                "{name} is not admitted by its own rule"
            );
            assert!(p.admits(name, 8080), "any port, since none was named");
        }
        // And it is still exactly what it says. A bare label does not become a suffix.
        let (p, _) = Policy::from_entries(&["jira".to_string()]);
        assert!(!p.admits("jira.example.com", 443));
        assert!(!p.admits("notjira", 443));
    }

    #[test]
    fn an_entry_that_is_not_a_hostname_is_still_refused() {
        // Loosening the single-label rule must not turn this into a parser that accepts
        // anything. What it takes is a destination, and these are not destinations.
        for bad in [
            "hello world",
            "https://x",
            "a/b",
            "*",
            "*.com",
            "x:notaport",
            "name!",
            "a,b",
            "<script>",
        ] {
            let (_, rejected) = Policy::from_entries(&[bad.to_string()]);
            assert_eq!(rejected, vec![bad.to_string()], "{bad} should be refused");
        }
    }

    #[test]
    fn a_wildcard_never_admits_an_address() {
        // A URL parser reads any host whose last label is a number as an IPv4
        // address, so `*.0.0.1` could only ever match addresses: 127.0.0.1, 10.0.0.1
        // and every other one ending in .0.0.1, private or not.
        for bad in ["*.0.0.1", "*.168.1.1", "*.example.123", "*.a.0x7f"] {
            let (_, rejected) = Policy::from_entries(&[bad.to_string()]);
            assert_eq!(rejected, vec![bad.to_string()], "{bad} should be refused");
        }
        // And a suffix rule does not match an address however it was made.
        let s = Scope {
            rules: vec![Rule::Suffix("0.1".into())],
            excluded: Vec::new(),
        };
        assert!(!s.admits("127.0.0.1", Some(80)));
        assert!(!s.admits("10.0.0.1", Some(80)));
        assert!(!s.admits("::ffff:10.0.0.1", Some(80)));
        // Names with numbers in them are still names.
        let s = scope(&["*.10.example.com", "*.example.com"]);
        assert!(s.admits("a.10.example.com", Some(443)));
        assert!(s.admits("1.example.com", Some(443)));
    }

    #[test]
    fn nothing_written_down_admits_everything() {
        // A project that has never had a scope set must carry everything. If this
        // refused, turning the feature on would brick every project anybody already has
        // and the symptom would be a proxy that looks broken rather than one that is
        // fenced.
        let (p, rejected) = Policy::from_entries(&[]);
        assert!(!p.is_restricted());
        assert_eq!(p.rules(), None, "unset is not zero rules");
        assert!(p.admits("anything.example", 443));
        assert!(p.admits("10.0.0.1", 8080));
        assert!(rejected.is_empty());
    }

    #[test]
    fn blank_lines_are_not_a_policy() {
        // A textarea somebody pressed enter in twice is not an assertion about what they
        // may test.
        let (p, _) = Policy::from_entries(&["".into(), "   ".into(), "\t".into()]);
        assert!(!p.is_restricted());
        assert!(p.admits("anything.example", 443));
    }

    #[test]
    fn a_list_of_typos_refuses_everything_rather_than_allowing_it() {
        // THE one that matters. These five entries all fail to parse, so the Scope they
        // produce is empty, and an empty Scope is indistinguishable from an unset one if
        // the two states are collapsed. Collapsed the wrong way, one typo runs an
        // unrestricted proxy with the operator believing it is fenced.
        let bad = [
            "https://x".into(),
            "*.com".into(),
            "a b".into(),
            "::::".into(),
            "/8".into(),
        ];
        let (p, rejected) = Policy::from_entries(&bad);
        assert!(p.is_restricted(), "something was written down");
        assert_eq!(p.rules(), Some(0));
        assert!(!p.admits("x", 443));
        assert!(!p.admits("anything.example", 443));
        assert_eq!(rejected.len(), 5, "and every one is named: {rejected:?}");
    }

    #[test]
    fn a_partly_understood_list_keeps_what_parsed_and_names_the_rest() {
        let (p, rejected) = Policy::from_entries(&[
            "api.example.com".into(),
            "*.com".into(),
            "10.0.0.0/8".into(),
        ]);
        assert!(p.admits("api.example.com", 443));
        assert!(p.admits("10.1.2.3", 80));
        assert!(!p.admits("other.example.com", 443));
        assert_eq!(rejected, vec!["*.com".to_string()]);
    }

    #[test]
    fn a_port_rule_needs_the_port_and_the_port_is_never_dropped() {
        // `Scope::admits` takes an Option and never matches a HostPort rule against None.
        // Policy takes a u16 precisely so no call site can reach that arm by accident:
        // every one of them knows the port, and a dropped one would turn this rule into a
        // refusal with nothing on screen to explain it.
        let (p, _) = Policy::from_entries(&["api.example.com:8443".into()]);
        assert!(p.admits("api.example.com", 8443));
        assert!(!p.admits("api.example.com", 443));
    }

    #[test]
    fn entries_round_trip_through_their_text() {
        // What is shown is what is saved is what parses back. A rule that printed
        // differently from the way it reads would change meaning on the next load.
        let written = [
            "api.example.com".to_string(),
            "x.test:8443".into(),
            "*.example.com".into(),
            "10.0.0.0/8".into(),
        ];
        let (p, rejected) = Policy::from_entries(&written);
        assert!(rejected.is_empty());
        assert_eq!(p.entries(), written);
        let (again, _) = Policy::from_entries(&p.entries());
        assert_eq!(again.entries(), written);
    }

    #[test]
    fn an_ipv6_entry_with_a_port_keeps_its_brackets() {
        // Without them `::1:8080` is itself an IPv6 address, so the entry would come back
        // as a different host on every port rather than ::1 on port 8080.
        let written = [
            "[::1]:8080".to_string(),
            "[fd00::5]:443".into(),
            "::2".into(),
            "fd00::/8".into(),
        ];
        let (p, rejected) = Policy::from_entries(&written);
        assert!(rejected.is_empty());
        assert_eq!(p.entries(), written);
        let (again, rejected) = Policy::from_entries(&p.entries());
        assert!(rejected.is_empty());
        assert_eq!(again.entries(), written);
        assert!(again.admits("::1", 8080));
        assert!(!again.admits("::1", 80));
        assert!(!again.admits("::1:8080", 8080));
        let s = scope(&["[::1]:8080"]);
        assert_eq!(
            s.matching("[::1]", Some(8080)).as_deref(),
            Some("[::1]:8080")
        );
    }

    // ----- Guard: refusing is also recording -----

    #[derive(Default)]
    struct Spy(Mutex<Vec<Refusal>>);
    impl RefusalSink for Spy {
        fn refused(&self, r: &Refusal) {
            self.0.lock().unwrap().push(r.clone());
        }
    }

    #[test]
    fn a_refusal_is_recorded_without_the_caller_doing_anything() {
        // The caller must not have to remember. A boundary whose reporting is the call
        // site's job is one that eventually has a call site that forgot, and the forgotten
        // one is invisible by construction.
        let g = Guard::new(Policy::from_entries(&["in.example".into()]).0);
        let spy = Arc::new(Spy::default());
        g.set_sink(Some(spy.clone()));

        assert!(g.admit("in.example", 443, Point::Connect, None));
        assert!(!g.admit("out.example", 8080, Point::Request, Some("GET /admin")));

        let seen = spy.0.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "the admitted one is not a refusal");
        assert_eq!(seen[0].host, "out.example");
        assert_eq!(seen[0].port, 8080);
        assert_eq!(seen[0].point, Point::Request);
        assert_eq!(seen[0].detail.as_deref(), Some("GET /admin"));
        assert_eq!(g.refused_total(), 1);
        assert_eq!(g.recent(10).len(), 1);
    }

    #[test]
    fn the_scope_can_be_narrowed_while_traffic_is_flowing() {
        // Without this the operator has to stop the proxy to fence it, and the traffic
        // they are trying to stop keeps flowing while they work out how.
        let g = Guard::unrestricted();
        assert!(g.admit("anywhere.example", 443, Point::Connect, None));
        g.set_policy(Policy::from_entries(&["in.example".into()]).0);
        assert!(!g.admit("anywhere.example", 443, Point::Connect, None));
        assert!(g.admit("in.example", 443, Point::Connect, None));
    }

    #[test]
    fn the_recent_ring_is_bounded_and_newest_first() {
        let g = Guard::new(Policy::from_entries(&["in.example".into()]).0);
        for i in 0..(Guard::RECENT_MAX + 50) {
            g.admit(&format!("h{i}.example"), 443, Point::Connect, None);
        }
        assert_eq!(g.refused_total() as usize, Guard::RECENT_MAX + 50);
        let recent = g.recent(1000);
        assert_eq!(recent.len(), Guard::RECENT_MAX, "a display ring, not a log");
        assert_eq!(
            recent[0].host,
            format!("h{}.example", Guard::RECENT_MAX + 49)
        );
    }

    #[test]
    fn a_poisoned_guard_refuses_rather_than_opening() {
        // A panic somewhere else in the process must not turn this into an open proxy.
        // It is the one failure direction that cannot be allowed: everything else here
        // fails loudly, and this one would fail by quietly carrying traffic.
        let g = Guard::new(Policy::from_entries(&["in.example".into()]).0);
        let g2 = g.clone();
        let _ = std::thread::spawn(move || {
            let _w = g2.policy.write().unwrap();
            panic!("something else went wrong");
        })
        .join();
        assert!(g.policy.is_poisoned(), "the lock really is poisoned");
        assert!(
            !g.admit("in.example", 443, Point::Connect, None),
            "a destination that WOULD be in scope is refused, because the policy can no \
             longer be read and the safe answer to that is no"
        );
        assert_eq!(g.refused_total(), 1, "and it is still recorded");
    }

    #[test]
    fn every_point_survives_the_round_trip_through_its_text() {
        // The text is what goes in a column and comes back out of one. A variant added
        // without its string reads back as something else, and the audit record then says
        // the wrong thing about where a destination was refused.
        for p in [
            Point::Connect,
            Point::Request,
            Point::Repeater,
            Point::Replay,
            Point::Agent,
        ] {
            assert_eq!(Point::parse(p.as_str()), Some(p), "{p:?} round trips");
        }
        assert_eq!(Point::parse("agent"), Some(Point::Agent));
        assert_eq!(Point::parse("something-else"), None);
    }

    #[test]
    fn the_refusal_text_names_the_destination_and_says_nothing_was_sent() {
        // What a browser renders. "Forbidden" on its own sends somebody looking for a bug
        // in the target.
        let t = refusal_text("out.example", 8443);
        assert!(t.contains("out.example:8443"));
        assert!(t.to_lowercase().contains("did not send"));
        assert!(t.to_lowercase().contains("scope"));
    }

    #[test]
    fn an_empty_list_admits_nothing() {
        let s = scope(&[]);
        assert!(s.is_empty());
        assert!(!s.admits("example.com", Some(443)));
        assert!(!s.admits("10.0.0.1", None));
    }

    #[test]
    fn a_wildcard_matches_on_a_dot_and_not_on_a_prefix() {
        let s = scope(&["*.example.com"]);
        assert!(s.admits("api.example.com", Some(443)));
        assert!(s.admits("a.b.example.com", None));
        // The one that matters: a plain ends_with would admit this.
        assert!(!s.admits("evil-example.com", Some(443)));
        assert!(!s.admits("exampleXcom", None));
        // Subdomains only, as documented.
        assert!(!s.admits("example.com", Some(443)));
    }

    #[test]
    fn a_port_rule_needs_the_port() {
        let s = scope(&["api.example.com:8443"]);
        assert!(s.admits("api.example.com", Some(8443)));
        assert!(!s.admits("api.example.com", Some(443)));
        assert!(!s.admits("api.example.com", None));
    }

    #[test]
    fn a_host_rule_ignores_the_port() {
        let s = scope(&["api.example.com"]);
        assert!(s.admits("api.example.com", Some(443)));
        assert!(s.admits("api.example.com", Some(9999)));
        assert!(s.admits("api.example.com", None));
    }

    #[test]
    fn ranges_contain_what_they_should_and_nothing_else() {
        let s = scope(&["10.0.0.0/8", "192.168.1.0/24"]);
        assert!(s.admits("10.255.3.4", None));
        assert!(s.admits("192.168.1.7", Some(6379)));
        assert!(!s.admits("192.168.2.7", None));
        assert!(!s.admits("11.0.0.1", None));
        // A name that is not an address is not in a range.
        assert!(!s.admits("ten.example.com", None));
    }

    #[test]
    fn families_do_not_cross() {
        let s = scope(&["::/0"]);
        // Everything in v6, nothing in v4, even though /0 is "all" in its family.
        assert!(s.admits("fd00::1", None));
        assert!(!s.admits("10.0.0.1", None));
    }

    #[test]
    fn nonsense_is_refused_rather_than_widened() {
        let (s, refused) = parse(
            &[
                "https://example.com", // a URL
                "example.com/admin",   // a path
                "*",                   // everything
                "*.com",               // a TLD
                "10.0.0.0/99",         // impossible prefix
                "not a host",          // whitespace
                "",                    // empty
                "localhost:notaport",  // bad port
                "name!",               // not a hostname
            ]
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        );
        assert!(s.is_empty(), "nothing in that list is an authorisation");
        assert_eq!(refused.len(), 9, "and every one of them is reported");
        // `admin` used to be in this list, on the grounds that a bare label is almost
        // always a typo. It is also `jira`, `intranet` and every other internal name an
        // engagement is written against, and refusing those left an operator on such a
        // network unable to write a scope at all. See
        // `a_single_label_internal_name_is_a_destination` for why the trade runs the
        // other way: a label that is a typo matches nothing, and a rule that matches
        // nothing can only narrow a fence.
    }

    #[test]
    fn the_forms_an_operator_actually_writes_all_parse() {
        let (s, refused) = parse(
            &[
                "example.com",
                "*.example.com",
                "10.0.0.0/8",
                "localhost",
                "127.0.0.1:6379",
                "[::1]",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        );
        assert!(refused.is_empty(), "refused: {refused:?}");
        assert_eq!(s.len(), 6);
        assert!(s.admits("127.0.0.1", Some(6379)));
        assert!(s.admits("::1", None));
        assert!(s.admits("localhost", Some(3000)));
    }

    #[test]
    fn entries_are_case_insensitive_and_trimmed() {
        let s = scope(&["  API.Example.COM  "]);
        assert!(s.admits("api.example.com", None));
    }

    // ----- Which entry: the lookups that name the line of the list -----

    #[test]
    fn matching_names_the_entry_and_admits_agrees_with_it() {
        let s = scope(&[
            "api.example.com",
            "x.test:8443",
            "*.example.com",
            "10.0.0.0/8",
            "[::1]",
            "jira",
        ]);
        let cases: &[(&str, Option<u16>, Option<&str>)] = &[
            ("api.example.com", Some(443), Some("api.example.com")),
            ("API.Example.com", None, Some("api.example.com")),
            ("x.test", Some(8443), Some("x.test:8443")),
            ("x.test", Some(443), None),
            ("x.test", None, None),
            ("a.example.com", Some(80), Some("*.example.com")),
            ("example.com", Some(443), None),
            ("evil-example.com", Some(443), None),
            ("10.1.2.3", Some(22), Some("10.0.0.0/8")),
            ("11.0.0.1", None, None),
            ("[::1]", Some(80), Some("::1")),
            ("::1", None, Some("::1")),
            ("jira", Some(443), Some("jira")),
            ("jira.example.org", Some(443), None),
            ("", None, None),
        ];
        for (host, port, want) in cases {
            assert_eq!(s.matching(host, *port).as_deref(), *want, "{host} {port:?}");
            assert_eq!(
                s.admits(host, *port),
                want.is_some(),
                "admits says the same for {host} {port:?}"
            );
        }
    }

    #[test]
    fn the_entry_named_is_the_first_that_admits() {
        let s = scope(&["*.example.com", "api.example.com"]);
        assert_eq!(
            s.matching("api.example.com", Some(443)).as_deref(),
            Some("*.example.com")
        );
    }

    #[test]
    fn a_range_is_admitted_only_by_an_entry_that_holds_all_of_it() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        let s = scope(&["10.9.0.0/16"]);
        assert_eq!(
            s.matching_range(ip("10.9.1.0"), 24).as_deref(),
            Some("10.9.0.0/16"),
            "a /24 inside a /16"
        );
        assert!(s.admits_range(ip("10.9.0.0"), 16), "the rule's own range");
        assert!(
            s.admits_range(ip("10.9.1.77"), 24),
            "host bits past the prefix do not matter"
        );
        assert!(!s.admits_range(ip("10.0.0.0"), 8), "a /8 around the /16");
        assert!(
            !s.admits_range(ip("10.9.1.0"), 8),
            "the same /8 written with an address inside the /16"
        );
        assert!(!s.admits_range(ip("10.10.0.0"), 24), "a /24 beside it");

        let s = scope(&["192.168.1.0/24"]);
        assert!(
            !s.admits_range(ip("192.168.0.0"), 16),
            "a /16 against a /24 rule reaches addresses the rule does not list"
        );
        assert!(
            !s.admits_range(ip("192.168.1.0"), 16),
            "however the /16 is written"
        );
        assert!(s.admits_range(ip("192.168.1.128"), 25));

        let s = scope(&["10.0.0.5", "10.0.0.6:22", "fd00::7"]);
        assert_eq!(
            s.matching_range(ip("10.0.0.5"), 32).as_deref(),
            Some("10.0.0.5"),
            "a /32 against the single address"
        );
        assert!(
            !s.admits_range(ip("10.0.0.4"), 31),
            "a single address is not a /31"
        );
        assert!(
            !s.admits_range(ip("10.0.0.6"), 32),
            "a host:port entry is one port, and a range reaches all of them"
        );
        assert!(s.admits_range(ip("fd00::7"), 128));
        assert!(!s.admits_range(ip("fd00::7"), 127));

        let s = scope(&["::/0"]);
        assert!(
            !s.admits_range(ip("10.0.0.0"), 8),
            "a v4 range against a v6 rule"
        );
        assert!(s.admits_range(ip("fd00::"), 8));

        let s = scope(&["0.0.0.0/0"]);
        assert!(s.admits_range(ip("203.0.113.0"), 24));
        assert!(s.admits_range(ip("0.0.0.0"), 0), "all of v4");
        assert!(!s.admits_range(ip("::"), 0), "and none of v6");
        assert!(
            !s.admits_range(ip("10.0.0.0"), 33),
            "a prefix longer than the family is not a range"
        );

        let s = scope(&["*.example.com", "example.com"]);
        assert!(
            !s.admits_range(ip("93.184.216.34"), 32),
            "names are not ranges"
        );
    }

    #[test]
    fn a_zone_is_covered_by_a_wildcard_and_passively_by_its_own_name() {
        let s = scope(&["*.example.com"]);
        assert_eq!(
            s.matching_zone("example.com", true).as_deref(),
            Some("*.example.com"),
            "the wildcard's own base, active"
        );
        assert!(s.admits_zone("a.example.com", true), "a zone below it");
        assert!(s.admits_zone("example.com", false), "and passive as well");
        for outside in [
            "example.com.evil.net",
            "evil-example.com",
            "com",
            "xexample.com",
        ] {
            assert!(!s.admits_zone(outside, true), "{outside} active");
            assert!(!s.admits_zone(outside, false), "{outside} passive");
        }

        let s = scope(&["example.com"]);
        assert_eq!(
            s.matching_zone("example.com", false).as_deref(),
            Some("example.com"),
            "the name alone allows passive enumeration"
        );
        assert!(
            !s.admits_zone("example.com", true),
            "and never active, since that contacts every name found"
        );
        assert!(
            !s.admits_zone("a.example.com", false),
            "a name covers only itself"
        );

        let s = scope(&["example.com:443"]);
        assert!(s.admits_zone("example.com", false));
        assert!(!s.admits_zone("example.com", true));

        let s = scope(&["a.example.com"]);
        assert!(
            !s.admits_zone("example.com", false),
            "a name does not cover its parent"
        );
    }

    #[test]
    fn an_address_is_never_a_zone() {
        let s = scope(&["10.0.0.0/8", "10.0.0.1", "[::1]", "1.2.3", "*.example.com"]);
        for addr in [
            "10.0.0.1", "10.2.3.4", "::1", "[::1]", "1.2.3", "a.0x7f", "",
        ] {
            assert!(!s.admits_zone(addr, false), "{addr} passive");
            assert!(!s.admits_zone(addr, true), "{addr} active");
        }
    }
}
