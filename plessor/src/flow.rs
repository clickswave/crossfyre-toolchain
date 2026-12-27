//! Multi-step flows: skipping a step, and repeating a step that should happen once.
//!
//! A checkout is five requests in an order. The order is the control, and plenty
//! of applications enforce it only by virtue of the browser doing them in order.
//! Ask for step five without step three and the discount is never charged, the
//! address is never validated, the approval never happens.
//!
//! # Why this needs a recording rather than a crawl
//!
//! A crawler sees endpoints. A flow is endpoints plus an ORDER plus the state
//! each step leaves behind, and none of that is recoverable from a list of URLs.
//! Guessing which requests form a checkout from their paths is the kind of
//! inference this codebase refuses, because the guess is invisible in the output
//! and a wrong one produces a confident finding about a flow that never existed.
//!
//! So the input is a recording: an ordered span of real exchanges that a person
//! marked as one flow. The Web Tracer already captures exactly this.
//!
//! # The control, which is not optional
//!
//! Before any conclusion, the unmodified flow must replay successfully from a
//! fresh session.
//!
//! Without that, "step three is skippable" and "my replay broke" are the same
//! observation, and the second is far more likely: tokens rotate, ids are
//! per-session, a captured `Cookie` header belongs to a session that ended. A
//! flow whose clean replay does not reproduce is reported as UNTESTABLE, by
//! name, rather than skipped quietly.
//!
//! # Replaying something recorded earlier
//!
//! Two things make a recording replayable:
//!
//!   * **A fresh cookie jar, and the captured `Cookie` header dropped.** Sending
//!     the recorded cookie would replay the original session, which is precisely
//!     the thing that must not happen: every experiment here asks what a caller
//!     who did NOT perform the earlier steps can do.
//!   * **Re-correlation.** A CSRF token or a cart id in step four came out of
//!     step two's response. On replay step two produces a different one, so the
//!     recorded value is found in the later request and replaced with the fresh
//!     one. That is mechanical, and where it cannot be done the clean replay
//!     fails and the flow is called untestable instead of being guessed at.
//!   * **No recorded credential header.** An `Authorization` or API key header is
//!     the recorded session as much as a cookie is, so one goes out only with a
//!     value an earlier step of this replay handed out.
//!   * **No redirect followed.** The browser's next request is the next step of
//!     the recording. Following one here would turn an answer of "sign in first"
//!     into the 200 of the sign-in page.

use crate::inject::{current_value, query_param_names};
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// One captured exchange, as the control plane recorded it.
#[derive(Debug, Clone, Deserialize)]
pub struct Step {
    #[serde(default = "get")]
    pub method: String,
    pub url: String,
    /// Ordered, as captured.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
    /// What the recording saw. The replay is compared against this.
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub response: String,
}

fn get() -> String {
    "GET".to_string()
}

/// Headers never replayed.
///
/// `cookie` is the important one and the reason this list exists: replaying it
/// would carry the original session into every experiment, so a step that only
/// "works" because the recorded user was already past step three would look
/// skippable to anyone.
///
/// The rest are transport details the client owns; sending a recorded
/// `content-length` with a re-correlated body is a good way to truncate it.
pub const DROP_HEADERS: &[&str] = &[
    "cookie",
    "content-length",
    "host",
    "connection",
    "transfer-encoding",
    "accept-encoding",
    "upgrade",
    "keep-alive",
    "proxy-authorization",
];

pub fn replayable_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    !DROP_HEADERS.contains(&n.as_str())
}

/// Does this header say who is calling? A CSRF header does not: it is a value to
/// re-correlate, and one with no fresh source is the server's to refuse.
fn carries_a_credential(name: &str) -> bool {
    if crate::inject::is_anti_forgery(name) {
        return false;
    }
    let n = name.to_ascii_lowercase();
    [
        "auth",
        "session",
        "api-key",
        "apikey",
        "access-token",
        "jwt",
    ]
    .iter()
    .any(|w| n.contains(w))
        || names_a_token(name)
        || names_a_session(name)
}

/// Is this a token of some kind, such as `client_token` or `PRIVATE-TOKEN`, and not a form's own?
fn names_a_token(name: &str) -> bool {
    !crate::inject::is_anti_forgery(name)
        && crate::inject::path_words(name)
            .last()
            .is_some_and(|w| w.ends_with("token"))
}

/// Did this replay hand out the credential in a header's recorded `value`?
///
/// See [`is_the_secret_of`] for which part of it that is.
fn handed_out(value: &str, links: &[Link], fresh: &HashMap<(usize, String), String>) -> bool {
    links
        .iter()
        .any(|l| is_the_secret_of(value, &l.original) && l.resolve(fresh).is_some())
}

/// Is `original` the secret in a credential header's `value`?
///
/// The scheme word is not, since an answer that says `"token_type": "Bearer"` has handed
/// out no token, and neither is a value that is only a small part of it, such as the user id
/// in front of a key.
fn is_the_secret_of(value: &str, original: &str) -> bool {
    let secret = value.split_once(' ').map_or(value, |(_, s)| s);
    secret.contains(original) && original.len() * 2 >= secret.len()
}

/// Does a value called `name` say who is calling, whichever part of a request carries it? A
/// `checkout_session_id` does not, and a `token` may be a cart's: see [`Sessions::holds`].
fn names_a_session(name: &str) -> bool {
    let words = crate::inject::path_words(name);
    let whole = words.concat();
    let end = words[words.len().saturating_sub(2)..].concat();
    [
        "session",
        "sessionid",
        "sessid",
        "sid",
        "phpsessid",
        "jsessionid",
        "jwt",
        "refresh",
    ]
    .contains(&whole.as_str())
        || [Some(&end), words.last()].into_iter().flatten().any(|w| {
            [
                "accesstoken",
                "refreshtoken",
                "authtoken",
                "idtoken",
                "sessiontoken",
                "sessionkey",
                "bearertoken",
                "apitoken",
                "apikey",
            ]
            .contains(&w.as_str())
        })
}

/// Which values of a recorded flow are the caller's session, or what one is traded for,
/// rather than an object of theirs. Whoever sends one is that caller, so carrying it over to
/// another user signs that user in as the first and says nothing about objects.
struct Sessions {
    /// What each step sends of the answers before it.
    links: Vec<Vec<Link>>,
    /// What each step is signed with: the values its credential headers carry, and those it
    /// sends as a session or that a sign-in answered with as a token, wherever it sends them.
    signed: Vec<Vec<Link>>,
    /// Whether each step sends a password. A token of any name that it answers with is the
    /// session.
    signs_in: Vec<bool>,
    /// The values, by step and name, that a later step sends as a session.
    sent: HashSet<(usize, String)>,
}

impl Sessions {
    fn of(steps: &[Step]) -> Self {
        let links: Vec<Vec<Link>> = (0..steps.len()).map(|j| links_for(steps, j)).collect();
        let named: Vec<Vec<(String, String)>> = steps.iter().map(values_named).collect();
        let signs_in: Vec<bool> = named
            .iter()
            .map(|sent| {
                sent.iter()
                    .any(|(n, _)| crate::inject::is_credential_field(n))
            })
            .collect();
        let signs = |j: usize, l: &Link| {
            let in_a_header = steps[j].headers.iter().any(|(k, v)| {
                replayable_header(k) && carries_a_credential(k) && is_the_secret_of(v, &l.original)
            });
            in_a_header
                || named[j]
                    .iter()
                    .any(|(n, v)| names_a_session(n) && is_the_secret_of(v, &l.original))
                || l.sources
                    .iter()
                    .any(|(from, key)| signs_in[*from] && names_a_token(key))
        };
        let signed: Vec<Vec<Link>> = links
            .iter()
            .enumerate()
            .map(|(j, links)| links.iter().filter(|l| signs(j, l)).cloned().collect())
            .collect();
        let mut sent = HashSet::new();
        for (j, links) in links.iter().enumerate() {
            // A caller not signed in yet sends it to a step that hands out what a later one
            // is signed with, as a ticket is. Where that step takes a password, the password
            // says who signs in, and a guest's cart may come along.
            let traded = signed[j].is_empty()
                && !signs_in[j]
                && signed[j..]
                    .iter()
                    .flatten()
                    .any(|l| l.sources.last().is_some_and(|(from, _)| *from == j));
            for l in links {
                let named_so = named[j]
                    .iter()
                    .any(|(n, v)| names_a_session(n) && v.contains(&l.original));
                if traded || named_so || signed[j].contains(l) {
                    sent.extend(l.sources.iter().cloned());
                }
            }
        }
        Self {
            links,
            signed,
            signs_in,
            sent,
        }
    }

    /// Did a replay that answered `answers` and produced `fresh` trade `value` for a session
    /// cookie? The caller is not signed in when they send it, by a credential, by a password
    /// or by a cookie set since the last password, and the answer sets one.
    fn traded_for_a_cookie(
        &self,
        value: &String,
        answers: &[Answer],
        fresh: &HashMap<(usize, String), String>,
    ) -> bool {
        (0..answers.len()).any(|j| {
            let last_sign_in = (0..j).rev().find(|i| self.signs_in[*i]).unwrap_or(0);
            answers[j].sets_a_cookie
                && self.signed[j].is_empty()
                && !self.signs_in[j]
                && !answers[last_sign_in..j].iter().any(|a| a.sets_a_cookie)
                && self.links[j]
                    .iter()
                    .any(|l| l.resolve(fresh) == Some(value))
        })
    }

    /// Is the value step `step` answered with under `key` one?
    fn holds(&self, step: usize, key: &str) -> bool {
        names_a_session(key)
            || (self.signs_in[step] && names_a_token(key))
            || self.sent.contains(&(step, key.to_string()))
    }
}

/// The named values a step sends in its query and in its body, a form or JSON.
fn values_named(s: &Step) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s.body) {
        collect_json(&v, &mut |k, v| out.push((k.to_string(), v.to_string())));
    } else {
        out.extend(form_pairs(&s.body));
    }
    let query = s.url.split_once('?').map_or("", |(_, q)| q);
    out.extend(form_pairs(query));
    out
}

fn form_pairs(text: &str) -> Vec<(String, String)> {
    text.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (probe::pct_decode(k), v.to_string()))
        .collect()
}

/// A value a later request carries that an earlier response produced.
#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    /// Every earlier response that produced this value, nearest first, each with
    /// the name it appeared under.
    ///
    /// Every one, not just the nearest, and that is the whole point. A CSRF
    /// token is echoed by each step that renders a form, so the nearest source
    /// for the final step is usually the step immediately before it. Record only
    /// that one and the moment an experiment SKIPS that step the substitution
    /// has nowhere to read from, the stale recorded token goes out, the server
    /// answers 403, and the flow looks like it enforces an order it does not.
    /// That is a false negative produced by the test's own mechanics, and the
    /// fixture found it.
    pub sources: Vec<(usize, String)>,
    /// What it was in the recording.
    pub original: String,
}

impl Link {
    /// The freshest value this replay actually has for it.
    pub fn resolve<'a>(&self, fresh: &'a HashMap<(usize, String), String>) -> Option<&'a String> {
        self.sources.iter().find_map(|s| fresh.get(s))
    }
}

/// Named values a response hands to the steps after it.
///
/// Three sources, because these are the three ways a server passes state
/// forward in a form-and-JSON application: a JSON field, a hidden input, and an
/// attribute pair in markup. Cookies are absent on purpose - the jar carries
/// those, and re-correlating them by hand would fight it.
pub fn values_from(body: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |k: &str, v: &str| {
        // Short values are not identifiers, they are "1", "on" and "true", and
        // substituting those corrupts every request they appear in.
        if v.len() >= MIN_VALUE && !out.iter().any(|(_, ov)| ov == v) {
            out.push((k.to_string(), v.to_string()));
        }
    };

    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        collect_json(&v, &mut push);
    }
    for (k, v) in html_pairs(body) {
        push(&k, &v);
    }
    out
}

/// Shortest value worth correlating.
///
/// Tokens, ids and nonces are longer than this; flags and counts are not.
pub const MIN_VALUE: usize = 6;

fn collect_json(v: &serde_json::Value, push: &mut impl FnMut(&str, &str)) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, val) in m {
                match val {
                    serde_json::Value::String(s) => push(k, s),
                    serde_json::Value::Number(n) => push(k, &n.to_string()),
                    other => collect_json(other, push),
                }
            }
        }
        serde_json::Value::Array(a) => {
            for val in a {
                collect_json(val, push);
            }
        }
        _ => {}
    }
}

/// `name="x" ... value="y"` pairs out of markup, in either order.
fn html_pairs(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for tag in body.split('<') {
        let Some(end) = tag.find('>') else { continue };
        let tag = &tag[..end];
        let lower = tag.to_ascii_lowercase();
        if !lower.starts_with("input") && !lower.starts_with("meta") {
            continue;
        }
        let name = attr(tag, "name").or_else(|| attr(tag, "id"));
        let value = attr(tag, "value").or_else(|| attr(tag, "content"));
        if let (Some(n), Some(v)) = (name, value) {
            out.push((n, v));
        }
    }
    out
}

fn attr(tag: &str, key: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0usize;
    loop {
        let i = lower[from..].find(key)? + from;
        let after = &tag[i + key.len()..];
        let after_trim = after.trim_start();
        // Make sure this is the attribute and not a suffix of another one.
        let before_ok = i == 0
            || !tag[..i]
                .chars()
                .next_back()
                .map(|c| c.is_alphanumeric() || c == '-' || c == '_')
                .unwrap_or(false);
        if before_ok && after_trim.starts_with('=') {
            let v = after_trim[1..].trim_start();
            let (quote, rest) = match v.chars().next() {
                Some(q @ ('"' | '\'')) => (Some(q), &v[1..]),
                _ => (None, v),
            };
            let endq = match quote {
                Some(q) => rest.find(q)?,
                None => rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len()),
            };
            return Some(rest[..endq].to_string());
        }
        from = i + key.len();
    }
}

/// Which earlier responses step `k`'s request depends on.
///
/// Sources are collected newest-first so the freshest copy is preferred, but
/// every source is kept: see [`Link::sources`].
pub fn links_for(steps: &[Step], k: usize) -> Vec<Link> {
    let request = request_text(&steps[k]);
    let mut out: Vec<Link> = Vec::new();
    for from in (0..k).rev() {
        for (key, value) in values_from(&steps[from].response) {
            if !request.contains(&value) {
                continue;
            }
            match out.iter_mut().find(|l| l.original == value) {
                Some(l) => l.sources.push((from, key)),
                None => out.push(Link {
                    sources: vec![(from, key)],
                    original: value,
                }),
            }
        }
    }
    out
}

/// Everything of a step that can carry a correlated value.
pub fn request_text(s: &Step) -> String {
    let mut t = format!("{} {}", s.method, s.url);
    for (k, v) in &s.headers {
        if replayable_header(k) {
            t.push('\n');
            t.push_str(k);
            t.push(':');
            t.push_str(v);
        }
    }
    t.push('\n');
    t.push_str(&s.body);
    t
}

/// Swap recorded values for the ones this replay actually produced.
pub fn substitute(text: &str, links: &[Link], fresh: &HashMap<(usize, String), String>) -> String {
    let mut out = text.to_string();
    for l in links {
        if let Some(v) = l.resolve(fresh) {
            out = out.replace(&l.original, v);
        }
    }
    out
}

/// A word with a digit in it: an id, a count, a time, most tokens.
static GENERATED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_-]*[0-9][A-Za-z0-9_-]*").unwrap());
/// A long run of base64, which `+` and `/` would otherwise cut into words.
static BASE64: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_-]{20,}={0,2}").unwrap());

/// Text without the parts a second run of the same request would not repeat.
fn fixed_text(text: &str) -> String {
    GENERATED.replace_all(text, "#").into_owned()
}

/// [`fixed_text`] of a body, where a token may be base64. Not for a `Location`, where a
/// long path would read as one.
fn fixed_page(body: &str) -> String {
    let body = BASE64.replace_all(body, |c: &regex::Captures| {
        let run = &c[0];
        let has = |kind: fn(&u8) -> bool| run.as_bytes().iter().any(kind);
        if has(u8::is_ascii_digit) && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase) {
            "#".to_string()
        } else {
            run.to_string()
        }
    });
    fixed_text(&body)
}

/// What a replayed step was answered with, reduced to what two replays can be compared on.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Answer {
    /// Zero for a step that was left out.
    pub status: u16,
    /// The address of the step itself in this replay, also of one that was left out.
    pub address: String,
    /// The address it redirects to.
    pub target: String,
    /// Where it redirects to, as [`fixed_text`].
    pub place: String,
    /// The body, as [`fixed_page`].
    pub page: String,
    /// Whether the body asks for a password.
    pub signs_in: bool,
    /// Whether it sets a cookie.
    pub sets_a_cookie: bool,
    /// The recorded headers the step went out without: see [`Replay::held_back`]. Only
    /// [`replay`] says them.
    pub held_back: Vec<String>,
}

impl Answer {
    /// What the step sent to `url` was answered with.
    fn of(url: &str, r: &probe::Resp) -> Self {
        let to = r.location.as_deref();
        Self {
            status: r.status,
            address: address(url, ""),
            target: to.map(|to| address(url, to)).unwrap_or_default(),
            place: fixed_text(to.unwrap_or_default()),
            page: fixed_page(&r.body),
            signs_in: asks_for_a_password(&r.body),
            sets_a_cookie: r.header("set-cookie").is_some(),
            held_back: Vec::new(),
        }
    }
}

/// Where `to`, read on the page at `url`, leads. Without the fragment, which is not sent.
fn address(url: &str, to: &str) -> String {
    let Ok(mut there) = reqwest::Url::parse(url).and_then(|u| u.join(to)) else {
        return to.to_string();
    };
    there.set_fragment(None);
    there.into()
}

/// The first step, up to and including step `i`, that step `i` redirects to.
fn sent_back_to(run: &[Answer], i: usize) -> Option<usize> {
    run[..=i].iter().position(|a| a.address == run[i].target)
}

/// Did step `i` go where it did in the clean replay? The same status class and the same
/// place to go next: a redirect to the sign-in page is not the redirect to the receipt.
///
/// Two places that differ in a number are the same one, since an order gets a new number
/// each time. `/checkout/step1` and `/checkout/step4` differ in no more than that, so a
/// redirect back to a step of the flow has to go back to the same step in both.
fn went_alike(clean: &[Answer], run: &[Answer], i: usize) -> bool {
    same_outcome(clean[i].status, run[i].status)
        && clean[i].place == run[i].place
        && sent_back_to(clean, i) == sent_back_to(run, i)
}

fn asks_for_a_password(body: &str) -> bool {
    body.split('<').any(|tag| {
        let tag = tag.split('>').next().unwrap_or(tag);
        tag.get(..5)
            .is_some_and(|name| name.eq_ignore_ascii_case("input"))
            && attr(tag, "type").is_some_and(|t| t.eq_ignore_ascii_case("password"))
    })
}

/// Did this replay of a step land where the recording did?
///
/// Compared by class rather than exact code: a recording that saw `200` and a
/// replay that sees `201` did the same thing, and one that sees `403` did not.
pub fn same_outcome(recorded: u16, replayed: u16) -> bool {
    class(recorded) == class(replayed)
}

fn class(status: u16) -> u8 {
    match status {
        0 => 0,
        100..=199 => 1,
        // The page is the one the browser already had.
        200..=299 | 304 => 2,
        // Not a success of the same kind as a page: a form that redirects when it is
        // accepted was recorded redirecting, and a page that now redirects is most
        // often sending a signed-out caller to sign in.
        300..=399 => 3,
        400..=499 => 4,
        _ => 5,
    }
}

fn accepted(status: u16) -> bool {
    matches!(class(status), 2 | 3)
}

/// Does a request of this method leave the application as it was? Leaving such a step out
/// skips nothing, and sending it twice repeats nothing.
fn only_reads(method: &str) -> bool {
    ["GET", "HEAD", "OPTIONS", "QUERY"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m))
}

/// Where a replay stopped being the recorded flow, and what it got there.
#[derive(Debug, PartialEq)]
pub struct Diverged {
    pub step: usize,
    pub how: String,
}

/// Was the flow reproduced well enough to draw conclusions from?
///
/// Every step has to land where the recording did. Anything less and a later
/// "this step was skippable" is indistinguishable from the replay having broken
/// at that point, which is the failure this whole module is arranged to avoid.
///
/// A recording that begins after its sign-in is the case to catch, since every step of it
/// can still answer 200 or 302 to a session that is signed out.
pub fn reproduced(steps: &[Step], replayed: &[Answer]) -> Result<(), Diverged> {
    let nothing = Answer::default();
    for (i, s) in steps.iter().enumerate() {
        let got = replayed.get(i).unwrap_or(&nothing);
        let how = if !same_outcome(s.status, got.status) {
            let to = if got.place.is_empty() {
                String::new()
            } else {
                format!(" to {}", got.place)
            };
            format!(
                "answered {}{to} where the recording saw {}",
                got.status, s.status
            )
        } else if got.signs_in && !s.response.is_empty() && !asks_for_a_password(&s.response) {
            "answered with a sign-in form where the recording saw none".to_string()
        } else {
            continue;
        };
        return Err(Diverged { step: i, how });
    }
    // The recording does not say where its redirects went, so a session that is signed out
    // shows in a flow of nothing else only by every one going to the same place, whatever
    // page the query says to come back to and whatever session id follows a `;`. Numbers
    // count, since a form in steps goes to /step2 and then to /step3, and so does the query
    // in a flow where every step redirects to the next one, which may be ?step=2 and then
    // ?step=3. One step that does may be a guest sent to a sign-in that is the next step.
    // Where steps of the flow are themselves at that place, what tells them apart there, as
    // ?route= does, tells it from a sign-in as well, which is one page for all of them.
    let path = |address: &str| {
        let path = address.split(['?', ';']).next();
        path.unwrap_or_default().to_string()
    };
    if let [first, rest @ ..] = replayed
        && !rest.is_empty()
        && class(first.status) == 3
    {
        let place = path(&first.target);
        let in_the_flow = replayed.windows(2).all(|w| w[0].target == w[1].address);
        let there: Vec<&str> = replayed
            .iter()
            .map(|a| a.address.as_str())
            .filter(|at| path(at) == place)
            .collect();
        let mut fields: Vec<String> = there.iter().flat_map(|at| query_param_names(at)).collect();
        fields.retain(|f| {
            let of_the_first = current_value(there[0], f);
            there.iter().any(|at| current_value(at, f) != of_the_first)
        });
        let one_page = |a: &Answer| {
            path(&a.target) == place
                && fields
                    .iter()
                    .all(|f| current_value(&a.target, f) == current_value(&first.target, f))
        };
        let same = |a: &Answer| a.target == first.target || (!in_the_flow && one_page(a));
        if rest.iter().all(|a| class(a.status) == 3 && same(a)) {
            return Err(Diverged {
                step: 0,
                how: format!(
                    "answered with a redirect to {place}, as every other step was, which is \
                     what a session that is not signed in gets"
                ),
            });
        }
    }
    Ok(())
}

/// What the steps after a skipped one did, against the clean replay.
#[derive(Debug, PartialEq)]
pub enum After {
    /// All of them answered as they did there.
    Same,
    /// All of them were accepted, and this one showed another page.
    OtherPage(usize),
    /// One of them was refused or sent somewhere else, or there are none.
    Changed,
}

/// With step `k` left out, did the steps after it still land where they did in
/// the clean replay?
///
/// Compared against the CLEAN REPLAY rather than against the recording, because
/// the clean replay is what this engine established it can reproduce. Comparing
/// against the recording would re-admit every difference the replay itself
/// introduces.
pub fn steps_after(k: usize, clean: &[Answer], variant: &[Answer]) -> After {
    let mut seen = After::Changed;
    for (i, (c, v)) in clean.iter().zip(variant).enumerate().skip(k + 1) {
        if !accepted(c.status) || !went_alike(clean, variant, i) {
            return After::Changed;
        }
        if seen == After::Changed {
            seen = After::Same;
        }
        if seen == After::Same && v.page != c.page {
            seen = After::OtherPage(i);
        }
    }
    seen
}

/// Values that differ between two identities' runs of the same flow.
///
/// These are the per-identity objects: the cart id, the order number, the
/// account reference. A value that is the SAME in both runs is site furniture
/// and carries no authorization, so substituting it would prove nothing.
///
/// Keyed by (step, name) so a substitution can be aimed at one place rather than
/// at every occurrence of a string that might also be a coincidence elsewhere.
pub fn per_identity_values(
    a: &HashMap<(usize, String), String>,
    b: &HashMap<(usize, String), String>,
) -> Vec<(usize, String, String, String)> {
    let mut out: Vec<(usize, String, String, String)> = a
        .iter()
        .filter_map(|((step, key), av)| {
            let bv = b.get(&(*step, key.clone()))?;
            // Present in both runs, different in each: that is what an object
            // reference looks like. Equal means furniture.
            (av != bv).then(|| (*step, key.clone(), av.clone(), bv.clone()))
        })
        .collect();
    // Deterministic order so two runs of the same scan report the same way.
    out.sort_by(|x, y| (x.0, &x.1).cmp(&(y.0, &y.1)));
    out
}

/// Is this (step, name) actually read by a later step?
///
/// A response echoes plenty of values that nothing downstream consumes. Swapping
/// one of those changes nothing that is ever sent, so the replay is identical to
/// a clean one and reports as "accepted" while having tested nothing at all.
/// That is a no-op dressed as a negative result, and it showed up the first time
/// this ran: a cart id echoed by step two, where only step ONE reads it.
pub fn is_consumed(steps: &[Step], step: usize, key: &str) -> bool {
    (step + 1..steps.len()).any(|j| {
        links_for(steps, j)
            .iter()
            .any(|l| l.sources.iter().any(|(s, k)| *s == step && k == key))
    })
}

/// Values that only identity A ever produced, for corroborating that A's object
/// actually came back.
///
/// This is the half that makes a cross-identity finding a finding. A request
/// being ACCEPTED after an id was swapped proves only that it was accepted; the
/// application may have ignored the id, or silently fallen back to the caller's
/// own object. Seeing something that belongs to A in the answer is what proves
/// the object was reached.
pub fn only_in_a(
    a: &HashMap<(usize, String), String>,
    b: &HashMap<(usize, String), String>,
) -> Vec<String> {
    let b_values: HashSet<&String> = b.values().collect();
    let mut out: Vec<String> = a
        .values()
        .filter(|v| v.len() >= MIN_VALUE && !b_values.contains(*v))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Is `value` only another way of writing `sent`, the value the swap put in the request?
///
/// An application that ignores the id it was given still prints it back, on its own, in a
/// link, or as the part it read out of it, and none of those came from the first user's
/// object.
fn restates(value: &str, sent: &str) -> bool {
    let (value, sent) = (plain(value), plain(sent));
    value.contains(&sent) || sent.contains(&value)
}

/// `s` with its layers of percent and HTML encoding taken off, so that two ways of writing
/// one value read the same. A `+` comes out as a space on both sides, whichever it was.
///
/// No page writes a value under more than a few of them, and a target can write one that
/// takes a round for every three characters.
fn plain(s: &str) -> String {
    const LAYERS: usize = 5;
    let mut s = s.to_string();
    for _ in 0..LAYERS {
        s = probe::pct_decode(&without_references(&s));
    }
    s
}

/// `s` with its HTML character references read: the numbered ones, and the names of the
/// characters an escaping template engine replaces.
fn without_references(s: &str) -> String {
    let mut parts = s.split('&');
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let read = part
            .split_once(';')
            .and_then(|(name, rest)| Some((referenced(name)?, rest)));
        let (c, rest) = read.unwrap_or(('&', part));
        out.push(c);
        out.push_str(rest);
    }
    out
}

/// The character the HTML reference `&name;` stands for.
fn referenced(name: &str) -> Option<char> {
    if let Some(number) = name.strip_prefix('#') {
        let code = match number.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => number.parse(),
        };
        return char::from_u32(code.ok()?);
    }
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "plus" => '+',
        "sol" => '/',
        "equals" => '=',
        _ => return None,
    })
}

/// How many per-identity values are worth testing in one run.
///
/// Each is a full replay of the flow, so this is the same quadratic cost the
/// skip experiment has, against a real application.
pub const MAX_IDENTITY_TESTS: usize = 4;

/// The most replays the comparison of two users makes: the first user's flow once, the
/// second's twice, and each value swapped, then swapped again to confirm it.
const MAX_IDENTITY_REPLAYS: usize = 3 + 2 * MAX_IDENTITY_TESTS;

/// How many steps a single flow is allowed to carry.
///
/// Each skippable step costs a whole replay of the flow, so the work is
/// quadratic in this number and every request is a real state change on
/// somebody's application.
pub const MAX_STEPS: usize = 12;

/// How many steps are actually tested for being skippable.
pub const MAX_SKIP_TESTS: usize = 6;

#[cfg(test)]
mod tests {
    use super::*;

    fn step(url: &str, body: &str, status: u16, response: &str) -> Step {
        Step {
            method: "POST".into(),
            url: url.into(),
            headers: vec![("Cookie".into(), "session=abc".into())],
            body: body.into(),
            status,
            response: response.into(),
        }
    }

    #[test]
    fn the_recorded_session_cookie_is_never_replayed() {
        // The single most important line in this file: replaying it would carry
        // the original session into every experiment.
        assert!(!replayable_header("Cookie"));
        assert!(!replayable_header("cookie"));
        assert!(!replayable_header("Content-Length"));
        assert!(replayable_header("X-CSRF-Token"));
        assert!(replayable_header("Content-Type"));
    }

    #[test]
    fn a_csrf_token_in_markup_is_found() {
        let body = r#"<form><input type="hidden" name="csrf" value="tok-2f8a91bc"><input name="qty" value="1"></form>"#;
        let v = values_from(body);
        assert!(v.contains(&("csrf".to_string(), "tok-2f8a91bc".to_string())));
        // "1" is too short to be an identifier and substituting it would corrupt
        // every request it appears in.
        assert!(!v.iter().any(|(_, val)| val == "1"));
    }

    #[test]
    fn a_json_id_is_found_at_any_depth() {
        let body =
            r#"{"data":{"cart":{"id":"cart-77281f","items":[{"sku":"ABC-99213"}]}},"ok":true}"#;
        let v = values_from(body);
        assert!(v.iter().any(|(k, val)| k == "id" && val == "cart-77281f"));
        assert!(v.iter().any(|(k, val)| k == "sku" && val == "ABC-99213"));
    }

    #[test]
    fn a_later_step_links_to_the_response_that_produced_its_token() {
        let steps = vec![
            step("/login", "", 200, r#"{"session_note":"ignored"}"#),
            step(
                "/cart",
                "",
                200,
                r#"<input type="hidden" name="csrf" value="tok-2f8a91bc">"#,
            ),
            step("/checkout", "csrf=tok-2f8a91bc&pay=now", 200, "done"),
        ];
        let links = links_for(&steps, 2);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].sources, vec![(1usize, "csrf".to_string())]);
        assert_eq!(links[0].original, "tok-2f8a91bc");
    }

    #[test]
    fn the_nearest_response_wins_when_a_value_repeats() {
        let steps = vec![
            step("/a", "", 200, r#"{"token":"shared-value-1"}"#),
            step("/b", "", 200, r#"{"token":"shared-value-1"}"#),
            step("/c", "token=shared-value-1", 200, "ok"),
        ];
        let links = links_for(&steps, 2);
        // Nearest first...
        assert_eq!(links[0].sources[0].0, 1, "prefer the freshest copy");
        // ...but the earlier one is kept, so skipping step 1 does not strand the
        // substitution. This is the false negative the fixture found.
        assert_eq!(links[0].sources.len(), 2);
        assert_eq!(links[0].sources[1].0, 0);

        let mut fresh = HashMap::new();
        fresh.insert((0usize, "token".to_string()), "fresh-from-a".to_string());
        assert_eq!(
            links[0].resolve(&fresh).map(String::as_str),
            Some("fresh-from-a"),
            "with step 1 skipped it must fall back to step 0"
        );
    }

    #[test]
    fn substitution_swaps_the_recorded_value_for_the_replayed_one() {
        let links = vec![Link {
            sources: vec![(1usize, "csrf".to_string())],
            original: "tok-2f8a91bc".into(),
        }];
        let mut fresh = HashMap::new();
        fresh.insert((1usize, "csrf".to_string()), "tok-NEWNEW99".to_string());
        let out = substitute("csrf=tok-2f8a91bc&pay=now", &links, &fresh);
        assert_eq!(out, "csrf=tok-NEWNEW99&pay=now");
    }

    fn page(status: u16, body: &str) -> Answer {
        Answer {
            status,
            page: fixed_page(body),
            signs_in: asks_for_a_password(body),
            ..Answer::default()
        }
    }

    fn sent_to(place: &str) -> Answer {
        Answer {
            status: 302,
            target: address("http://shop.test/", place),
            place: fixed_text(place),
            ..Answer::default()
        }
    }

    #[test]
    fn a_page_that_now_redirects_is_another_outcome() {
        assert!(same_outcome(200, 201));
        assert!(same_outcome(302, 303));
        // The browser's cached copy of the page.
        assert!(same_outcome(304, 200));
        assert!(!same_outcome(200, 302));
        assert!(!same_outcome(200, 403));
        assert!(!same_outcome(403, 200));
    }

    #[test]
    fn a_flow_that_did_not_reproduce_names_the_step_that_failed() {
        let steps = vec![step("/a", "", 302, ""), step("/b", "", 200, "a cart")];
        let failed = |replayed: &[Answer]| reproduced(&steps, replayed).err().map(|d| d.step);
        assert_eq!(failed(&[sent_to("/b"), page(200, "")]), None);
        assert_eq!(failed(&[sent_to("/b"), page(403, "")]), Some(1));
        assert_eq!(failed(&[sent_to("/b"), sent_to("/login")]), Some(1));
        assert_eq!(
            failed(&[sent_to("/b"), page(200, "<INPUT name=p type='password'>")]),
            Some(1)
        );
        // A step that never answered is a failure to reproduce, not a pass.
        assert_eq!(failed(&[sent_to("/b")]), Some(1));

        // Nothing but redirects, all of them to sign in and come back.
        let steps = vec![step("/a", "", 302, ""), step("/b", "", 302, "")];
        let to_sign_in = [sent_to("/login?next=/a"), sent_to("/login?next=/b")];
        assert!(reproduced(&steps, &to_sign_in).is_err());
        assert!(reproduced(&steps, &[sent_to("/b"), sent_to("/done")]).is_ok());
        let to_sign_in = [
            sent_to("/login;jsessionid=8A21"),
            sent_to("/login;jsessionid=7C04"),
        ];
        assert!(reproduced(&steps, &to_sign_in).is_err());
        // A form in numbered steps, where each redirect goes on to the next.
        let onwards = [sent_to("/checkout/step2"), sent_to("/checkout/step3")];
        assert_eq!(reproduced(&steps, &onwards), Ok(()));
        // One address for everything: the query tells the steps apart, or the sign-in.
        let posted_to = |step: &str, place: &str| Answer {
            address: address("http://shop.test/", step),
            ..sent_to(place)
        };
        let onwards = [
            posted_to("/checkout?step=1", "/checkout?step=2"),
            posted_to("/checkout?step=2", "/checkout?step=3"),
        ];
        assert_eq!(reproduced(&steps, &onwards), Ok(()));
        let to_sign_in = [
            posted_to("/index.php?route=address", "/index.php?route=login"),
            posted_to("/index.php?route=pay", "/index.php?route=login"),
        ];
        assert!(reproduced(&steps, &to_sign_in).is_err());
        // A sign-in recorded with the rest, which failed this time.
        let steps = ["/login", "/address", "/pay"].map(|at| step(at, "", 302, ""));
        let to_sign_in = [
            posted_to("/login", "/login?error"),
            posted_to("/address", "/login?next=/address"),
            posted_to("/pay", "/login?next=/pay"),
        ];
        assert!(reproduced(&steps, &to_sign_in).is_err());
        // The step before it sends a guest to it, or it is posted in two halves.
        let to_sign_in = [
            posted_to("/cart", "/login"),
            posted_to("/login", "/login?error"),
            posted_to("/pay", "/login?next=/pay"),
        ];
        assert!(reproduced(&steps, &to_sign_in).is_err());
        let to_sign_in = [
            posted_to("/login", "/login"),
            posted_to("/login", "/login?error"),
            posted_to("/pay", "/login?next=/pay"),
        ];
        assert!(reproduced(&steps, &to_sign_in).is_err());
        let onwards = [
            posted_to("/checkout?step=1", "/checkout?step=2"),
            posted_to("/checkout?step=2", "/checkout?step=3"),
            posted_to("/checkout?step=3", "/checkout?step=4"),
        ];
        assert_eq!(reproduced(&steps, &onwards), Ok(()));
        // The pages between the posts were left out, or one of the posts is elsewhere.
        for onwards in [
            [
                posted_to("/index.php?route=cart/add", "/index.php?route=cart"),
                posted_to("/index.php?route=address", "/index.php?route=pay"),
                posted_to("/index.php?route=pay", "/index.php?route=confirm"),
            ],
            [
                posted_to("/checkout?cart=7&step=1", "/checkout?cart=7&step=2"),
                posted_to("/address", "/checkout?cart=7&step=3"),
                posted_to("/checkout?cart=7&step=3", "/checkout?cart=7&step=4"),
            ],
        ] {
            assert_eq!(reproduced(&steps, &onwards), Ok(()), "{onwards:?}");
        }
        // One sign-in for all of them, whatever else its address says.
        let to_sign_in = [
            posted_to("/index.php?route=login", "/index.php?route=login&error=1"),
            posted_to(
                "/index.php?route=address",
                "/index.php?route=login&next=address",
            ),
            posted_to("/index.php?route=pay", "/index.php?route=login&next=pay"),
        ];
        assert!(reproduced(&steps, &to_sign_in).is_err());
    }

    #[test]
    fn a_page_is_compared_without_what_changes_between_two_runs() {
        assert_eq!(
            fixed_page("<p>Order 1042 paid</p><input value=\"Zm9+vYmFy/QmF6cXV4eHl6eg==\">"),
            fixed_page("<p>Order 1043 paid</p><input value=\"aGVsbG8/d29y+GQhISEhIQ1x\">")
        );
        assert_ne!(
            fixed_page("Order 1042 paid"),
            fixed_page("Order 1042 refused")
        );
        // A long path is not a token, whatever its case and digits.
        assert_ne!(
            sent_to("/Shop2/Account/SignIn").place,
            sent_to("/Shop2/Checkout/Complete").place
        );
        assert_eq!(sent_to("/orders/1042").place, sent_to("/orders/1043").place);
    }

    #[test]
    fn a_credential_header_counts_as_handed_out_only_with_its_own_value() {
        for n in ["Authorization", "X-Api-Key", "apikey", "X-Auth-Token"] {
            assert!(carries_a_credential(n), "{n}");
        }
        for n in ["X-CSRF-Token", "X-XSRF-TOKEN", "Content-Type", "Accept"] {
            assert!(!carries_a_credential(n), "{n}");
        }
        let link = |original: &str| Link {
            sources: vec![(0, original.to_string())],
            original: original.to_string(),
        };
        let links = [link("Bearer"), link("user-7"), link("tok-2f8a91bc")];
        let fresh_for = |original: &str| {
            HashMap::from([((0usize, original.to_string()), "fresh-value".to_string())])
        };
        let bearer = "Bearer tok-2f8a91bc";
        assert!(handed_out(bearer, &links, &fresh_for("tok-2f8a91bc")));
        assert!(!handed_out(bearer, &links, &fresh_for("Bearer")));
        assert!(!handed_out(
            "user-7:0a1b2c3d4e5f",
            &links,
            &fresh_for("user-7")
        ));
    }

    #[test]
    fn a_header_with_a_token_or_a_session_in_its_name_is_a_credential() {
        for name in [
            "Authorization",
            "X-Api-Key",
            "Token",
            "X-Vault-Token",
            "PRIVATE-TOKEN",
            "usertoken",
            "SID",
        ] {
            assert!(carries_a_credential(name), "{name}");
        }
        for name in [
            "X-CSRF-Token",
            "X-XSRF-TOKEN",
            "RequestVerificationToken",
            "X-Request-Id",
            "X-Cart-Id",
            "Content-Type",
        ] {
            assert!(!carries_a_credential(name), "{name}");
        }
    }

    #[test]
    fn only_values_that_differ_between_two_people_are_object_references() {
        let mut a = HashMap::new();
        let mut b = HashMap::new();
        // An object: different for each of them.
        a.insert((2usize, "cart_id".to_string()), "cart-aaaa11".to_string());
        b.insert((2usize, "cart_id".to_string()), "cart-bbbb22".to_string());
        // Furniture: the same for both, so swapping it proves nothing.
        a.insert((2usize, "currency".to_string()), "GBP-STERLING".to_string());
        b.insert((2usize, "currency".to_string()), "GBP-STERLING".to_string());
        // Only one of them has it, so there is nothing to compare.
        a.insert((3usize, "promo".to_string()), "SPRING-ONLY-A".to_string());

        let c = per_identity_values(&a, &b);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].0, 2);
        assert_eq!(c[0].1, "cart_id");
        assert_eq!(
            (c[0].2.as_str(), c[0].3.as_str()),
            ("cart-aaaa11", "cart-bbbb22")
        );
    }

    #[test]
    fn a_value_nothing_downstream_reads_is_not_worth_swapping() {
        let steps = vec![
            step(
                "/login",
                "",
                200,
                r#"<input name="cart_id" value="cart-aaaa11">"#,
            ),
            step(
                "/cart",
                "cart_id=cart-aaaa11",
                200,
                r#"<input name="cart_id" value="cart-aaaa11">"#,
            ),
            step("/place", "confirm=yes", 200, "done"),
        ];
        // Step 0's cart_id is read by step 1, so swapping it tests something.
        assert!(is_consumed(&steps, 0, "cart_id"));
        // Step 1 echoes the same id, but nothing after step 1 carries it, so
        // swapping THAT is a no-op that would look like a clean negative.
        assert!(!is_consumed(&steps, 1, "cart_id"));
    }

    #[test]
    fn corroborating_values_are_the_ones_the_other_user_never_saw() {
        let mut a = HashMap::new();
        let mut b = HashMap::new();
        a.insert(
            (1usize, "owner".to_string()),
            "alice-account-91".to_string(),
        );
        a.insert((1usize, "brand".to_string()), "ACME-STORE".to_string());
        b.insert((1usize, "owner".to_string()), "bob-account-22".to_string());
        b.insert((1usize, "brand".to_string()), "ACME-STORE".to_string());

        let only = only_in_a(&a, &b);
        assert!(only.contains(&"alice-account-91".to_string()));
        // Shared furniture cannot corroborate anything.
        assert!(!only.contains(&"ACME-STORE".to_string()));
    }

    #[test]
    fn skipping_matters_only_when_the_later_steps_still_succeed() {
        let done = [
            sent_to("/home"),
            page(200, "cart"),
            page(200, "review"),
            sent_to("/orders/7"),
        ];
        let without_1 = |third: Answer, fourth: Answer| {
            let ran = [done[0].clone(), Answer::default(), third, fourth];
            steps_after(1, &done, &ran)
        };
        // Everything succeeded, so the order is not enforced.
        let same = without_1(page(200, "review"), sent_to("/orders/8"));
        assert_eq!(same, After::Same);
        // Refused, or sent somewhere else: it is enforced.
        let refused = without_1(page(403, "review"), page(403, ""));
        assert_eq!(refused, After::Changed);
        let elsewhere = without_1(page(200, "review"), sent_to("/login"));
        assert_eq!(elsewhere, After::Changed);
        // Accepted, but not the page the flow shows.
        let other = without_1(page(200, "sign in"), sent_to("/orders/8"));
        assert_eq!(other, After::OtherPage(2));
        // The last step has nothing after it, so there is nothing to conclude.
        assert_eq!(steps_after(3, &done, &done), After::Changed);
    }

    #[test]
    fn a_step_that_failed_in_the_clean_replay_proves_nothing_when_skipped() {
        // Step 2 was already failing before anything was skipped, so its
        // "success" without step 1 cannot mean the order is unenforced.
        let clean = [200, 200, 403, 200].map(|status| page(status, ""));
        let mut variant = clean.clone();
        variant[1] = Answer::default();
        assert_eq!(steps_after(1, &clean, &variant), After::Changed);
    }
}

// ---------------------------------------------------------------------------
// The operation
// ---------------------------------------------------------------------------

use crate::probe::{self, ClientOpts};
use cfx_finding::Finding;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use transport::Client;

/// Note the absence of an `auth` field, which every other plessor operation has.
/// A recorded flow that begins with a login establishes its own session, and
/// handing one in up front would hide the thing being tested: whether a caller
/// who did NOT perform the earlier steps can reach the later ones. A credential
/// in the payload is accepted by serde and ignored.
#[derive(Debug, Deserialize)]
pub struct FlowParams {
    #[serde(default)]
    pub target: String,
    /// Destinations beyond the target that the operator authorised, as on the
    /// injection pass. A flow with a step anywhere else is not run.
    #[serde(default, deserialize_with = "crate::probe::de_null_seq")]
    pub scope: Vec<String>,
    /// The flow, in the order it was recorded.
    #[serde(default)]
    pub steps: Vec<Step>,
    /// The SAME flow recorded again as a different user, when the operator has
    /// one. Its only purpose is to tell a per-identity object reference apart
    /// from site furniture: a value that differs between two people doing the
    /// same thing is an object, and a value that does not is decoration.
    ///
    /// Absent means the cross-identity experiment does not run, and the pass
    /// says so rather than scoring a silent pass.
    #[serde(default)]
    pub other_steps: Vec<Step>,
    /// What the operator called it, for the finding to name.
    #[serde(default)]
    pub name: String,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub evasive: bool,
    #[serde(default)]
    pub identify: Option<String>,
    #[serde(default)]
    pub block_internal: bool,
    /// Where this op's connections go. Never read from the op's own fields: the
    /// daemon sets it from the egress wrapper the request came in, and a request
    /// without one gets `Inherit`.
    #[serde(skip)]
    pub egress: transport::Egress,
}

fn d_timeout() -> u64 {
    15_000
}

/// Why a replay stopped before its last step.
#[derive(Debug)]
enum Stopped {
    /// No client, or a step the target did not answer.
    Unanswered,
    /// Step `step` would have gone to `to`, off the origin it was recorded on: a value it
    /// takes from an earlier response came back as another host.
    LeftOrigin { step: usize, to: String },
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stopped::Unanswered => write!(f, "the target stopped answering"),
            Stopped::LeftOrigin { step, to } => write!(
                f,
                "a value the target answered with would have sent step {} to {to}, which is not \
                 the origin it was recorded on, so it was not sent",
                step + 1
            ),
        }
    }
}

/// One replay of a recorded flow, a step at a time.
struct Replay<'a> {
    /// Its own, which is what makes it a fresh session: the jar starts empty, so the flow's
    /// own login is the only thing that can authenticate it.
    client: Client,
    steps: &'a [Step],
    /// What each step's response produced this time round, keyed the same way the links
    /// are, so a later step can find the fresh value.
    fresh: HashMap<(usize, String), String>,
}

impl<'a> Replay<'a> {
    fn new(p: &FlowParams, steps: &'a [Step]) -> Result<Self, Stopped> {
        let opts = ClientOpts {
            evasive: p.evasive,
            identify: p.identify.clone(),
            // Deliberately no auth. A recorded flow that begins with a login
            // establishes its own session, and handing it one up front would hide
            // the very thing being tested.
            auth: None,
            target: &p.target,
            timeout_ms: p.timeout_ms,
            min_timeout_ms: 0,
            block_internal: p.block_internal,
            egress: &p.egress,
            verify_certs: false,
        };
        let client = probe::build_client_with(opts, transport::Redirect::None, Vec::new())
            .ok_or(Stopped::Unanswered)?;
        Ok(Self {
            client,
            steps,
            fresh: HashMap::new(),
        })
    }

    /// The URL of step `i`, with the values this replay has for the recorded ones.
    fn url(&self, i: usize) -> String {
        substitute(&self.steps[i].url, &links_for(self.steps, i), &self.fresh)
    }

    /// The headers of step `i` that say who is calling and hold nothing an earlier step of
    /// this replay handed out, so that they are not sent.
    fn held_back(&self, i: usize) -> Vec<String> {
        let links = links_for(self.steps, i);
        self.steps[i]
            .headers
            .iter()
            .filter(|(k, v)| {
                replayable_header(k)
                    && carries_a_credential(k)
                    && !handed_out(v, &links, &self.fresh)
            })
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Send step `i`, with the values this replay has for the recorded ones, and keep what
    /// it answers for the steps after it.
    ///
    /// The step's scheme, host and port stay the recorded ones. A recorded value can cover
    /// any part of a URL, a `next` link all of it, and whoever writes it at replay time
    /// would otherwise pick where the step's method, headers and body go.
    async fn send(&mut self, i: usize) -> Result<probe::Resp, Stopped> {
        let s = &self.steps[i];
        let links = links_for(self.steps, i);
        let url = self.url(i);
        let origin = crate::verify::origin_of(&url);
        if origin != crate::verify::origin_of(&s.url) {
            return Err(Stopped::LeftOrigin {
                step: i,
                to: origin.unwrap_or(url),
            });
        }
        let body = substitute(&s.body, &links, &self.fresh);
        let held_back = self.held_back(i);
        let headers: Vec<(String, String)> = s
            .headers
            .iter()
            .filter(|(k, _)| replayable_header(k) && !held_back.contains(k))
            .map(|(k, v)| (k.clone(), substitute(v, &links, &self.fresh)))
            .collect();
        let ctype = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "application/x-www-form-urlencoded".to_string());
        let body_arg = (!body.is_empty()).then_some((body.as_str(), ctype.as_str()));
        let r = probe::send_with(&self.client, &s.method, &url, body_arg, &headers)
            .await
            .ok_or(Stopped::Unanswered)?;
        for (k, v) in values_from(&r.body) {
            self.fresh.insert((i, k), v);
        }
        Ok(r)
    }
}

/// A single replay of the flow, optionally with one step left out.
///
/// Returns the answer to every step, one with only an address for the omitted step.
async fn replay(p: &FlowParams, skip: Option<usize>) -> Result<Vec<Answer>, Stopped> {
    let mut run = Replay::new(p, &p.steps)?;
    let mut answers = vec![Answer::default(); p.steps.len()];
    for (i, answer) in answers.iter_mut().enumerate() {
        let url = run.url(i);
        if Some(i) == skip {
            answer.address = address(&url, "");
        } else {
            let held_back = run.held_back(i);
            *answer = Answer {
                held_back,
                ..Answer::of(&url, &run.send(i).await?)
            };
        }
    }
    Ok(answers)
}

/// What a replay of one identity's steps came to: the answer to each, every value each
/// produced, and the body of each.
type Values = (Vec<Answer>, HashMap<(usize, String), String>, Vec<String>);

/// Replay a flow and return both its answers and every value each step
/// produced, so two identities' runs can be compared.
///
/// `swap` poisons one correlated value: after step `.0` answers, whatever it
/// produced under name `.1` is replaced with `.2` before any later step reads
/// it. That is how identity B is made to carry identity A's object reference.
///
/// Keyed on (step, name) rather than on the string, and that distinction is the
/// whole mechanism. The first version replaced one RECORDED value with another
/// recorded value, which finds nothing to replace: by the time a request goes
/// out it carries the value THIS session just produced, not the one in the
/// recording. The swap silently did nothing and every flow looked authorized.
async fn replay_values(
    p: &FlowParams,
    steps: &[Step],
    swap: Option<(usize, &str, &str)>,
) -> Result<Values, Stopped> {
    let mut run = Replay::new(p, steps)?;
    let mut answers = Vec::new();
    let mut bodies = Vec::new();
    for i in 0..steps.len() {
        let url = run.url(i);
        let r = run.send(i).await?;
        answers.push(Answer::of(&url, &r));
        bodies.push(r.body);
        // Poison the one value under test, so every later step that correlates
        // against it carries the other identity's object instead of its own.
        if let Some((step, key, value)) = swap
            && step == i
        {
            run.fresh.insert((i, key.to_string()), value.to_string());
        }
    }
    Ok((answers, run.fresh, bodies))
}

/// Run the flow experiments and stream what they found.
pub async fn run(p: FlowParams, tx: mpsc::UnboundedSender<Value>) {
    let _ = tx.send(json!({"type":"ack","target": p.target}));
    let label = if p.name.is_empty() {
        "this flow".to_string()
    } else {
        format!("`{}`", p.name)
    };

    if p.steps.len() < 2 || p.steps.len() > MAX_STEPS {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label} has {} step(s); a flow is tested between 2 and {MAX_STEPS}. Nothing was \
                 run, so this is not a clean result.",
                p.steps.len()
            )
        }));
        let _ = tx.send(json!({"type":"done","found":0}));
        return;
    }

    // A recording can hold a step at a payment or identity provider nobody put in scope.
    // Leaving that step out would test a flow that was never recorded, so nothing is run.
    let (authorised, _) = crate::scope::parse(&p.scope);
    let mut outside: Vec<String> = p
        .steps
        .iter()
        .chain(&p.other_steps)
        .filter(|s| !crate::inject::in_scope(&p.target, &s.url, &authorised))
        .map(|s| crate::verify::origin_of(&s.url).unwrap_or_else(|| s.url.clone()))
        .collect();
    if !outside.is_empty() {
        outside.sort();
        outside.dedup();
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label} is UNTESTABLE: it has a step at {}, which is neither the scan target ({}) \
                 nor on the workspace scope list, so nothing was sent. The flow without that step \
                 is not the one recorded. Add the host to the scope list if you may test it, or \
                 mark a span that keeps to the target.",
                outside.join(", "),
                p.target
            )
        }));
        let _ = tx.send(json!({"type":"done","found":0}));
        return;
    }

    // The control. Everything below depends on it.
    let clean = match replay(&p, None).await {
        Ok(clean) => clean,
        Err(stopped) => {
            let _ = tx.send(json!({
                "type": "log",
                "message": format!(
                    "{label} could not be replayed: {stopped}. No conclusion was drawn, and the \
                     absence of findings here is not evidence."
                )
            }));
            let _ = tx.send(json!({"type":"done","found":0}));
            return;
        }
    };
    if let Err(bad) = reproduced(&p.steps, &clean) {
        let held = match clean[bad.step].held_back.join(", ") {
            none if none.is_empty() => none,
            names => format!(" Here step {} went out without its {names}.", bad.step + 1),
        };
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label} is UNTESTABLE: replaying it unchanged from a fresh session diverged at \
                 step {} ({} {}), which was {}. Every experiment below it would be measuring the \
                 broken replay rather than the application, so none were run. Usually this is a \
                 recording that begins after its sign-in, since a recorded cookie, Authorization \
                 or API key header, and any other named after a token or a session, is not sent as \
                 recorded: it goes out only with a value an earlier step of the replay handed \
                 out.{held} It can also be a token in a header the capture did not record, or a \
                 step the span leaves out, a redirect included.",
                bad.step + 1,
                p.steps[bad.step].method,
                p.steps[bad.step].url,
                bad.how
            )
        }));
        let _ = tx.send(json!({"type":"done","found":0}));
        return;
    }
    let _ = tx.send(json!({
        "type": "log",
        "message": format!(
            "{label} replayed cleanly from a fresh session across {} steps, so the experiments \
             below are measuring the application.",
            p.steps.len()
        )
    }));
    // What the operator consented to is replaying a flow they recorded. What
    // they may not have worked out is the multiplier: the control plus one
    // replay per step tested, and if the flow is a checkout then each of those
    // is an order. The constant's own comment says every request here is a real
    // state change on somebody's application, and the run never said so. The
    // race probe announces exactly this and this did not.
    let last = p.steps.len() - 1;
    let skips: Vec<usize> = (0..last)
        .filter(|&k| !only_reads(&p.steps[k].method))
        .take(MAX_SKIP_TESTS)
        .collect();
    let repeats = !only_reads(&p.steps[last].method);
    let compared = if p.other_steps.len() == p.steps.len() {
        MAX_IDENTITY_REPLAYS
    } else {
        0
    };
    let replays = 1 + skips.len() + usize::from(repeats) + compared;
    let _ = tx.send(json!({
        "type": "log",
        "message": format!(
            "this will replay the flow up to {replays} time(s) in total: the control, one for \
             each of the {} step(s) tested for being skippable, {} that sends the final step \
             twice, and up to {compared} to compare the two users of a second recording. The \
             final step is sent up to {} time(s). Every request in every replay is a real change \
             on the application: if the final step places an order, that is as many orders. There \
             is no version of this experiment that asks the question without doing so. A step \
             that only reads a page is not tested, since leaving it out skips nothing.",
            skips.len(),
            if repeats { "one" } else { "none" },
            replays + usize::from(repeats)
        )
    }));

    let mut found = 0i64;

    // Experiment one: leave a step out.
    for k in skips {
        let variant = match replay(&p, Some(k)).await {
            Ok(variant) => variant,
            Err(stopped) => {
                let _ = tx.send(json!({
                    "type": "log",
                    "message": format!(
                        "{label}: whether step {} can be skipped was not tested: {stopped}.",
                        k + 1
                    )
                }));
                continue;
            }
        };
        match steps_after(k, &clean, &variant) {
            After::Changed => continue,
            After::OtherPage(i) => {
                // What a sign-in form or an error served as 200 looks like, and also a
                // page that names what the skipped step saved.
                let _ = tx.send(json!({
                    "type": "log",
                    "message": format!(
                        "{label}: without step {} every later step was accepted, but step {} \
                         showed a different page than it does in the full flow. Not reported as \
                         a finding, and worth a look by hand.",
                        k + 1,
                        i + 1
                    )
                }));
                continue;
            }
            // A thank-you page, or the shell of a single-page application, is the same
            // for everybody: that it was shown does not say the step was needed for it.
            After::Same if p.steps[k + 1..].iter().all(|s| only_reads(&s.method)) => {
                let _ = tx.send(json!({
                    "type": "log",
                    "message": format!(
                        "{label}: without step {} every later step showed the same page as in \
                         the full flow, but all of them only read a page, and a page anyone may \
                         see would do the same. Not reported as a finding, and worth a look by \
                         hand if one of them should need step {}.",
                        k + 1,
                        k + 1
                    )
                }));
                continue;
            }
            After::Same => {}
        }
        let f = Finding::new(
            "plessor-flow",
            "workflow",
            "Business logic: a required step in a flow can be skipped",
            "high",
            &p.steps[last].url,
        )
        .method(&p.steps[last].method)
        .describe(format!(
            "Replaying {label} from a fresh session WITHOUT step {} ({} {}) left every later step \
             working exactly as it did in the unmodified replay, including the final one. The \
             application does not enforce its own order here: it accepts the outcome of a flow \
             whose middle was never performed. Whatever step {} exists to do - charge the card, \
             validate the address, take the approval, apply the limit - can be left out by anyone \
             issuing the requests directly, because nothing but the browser was making it happen. \
             The unmodified flow was replayed first and reproduced, so this is the application \
             accepting the shortcut rather than a broken replay.",
            k + 1,
            p.steps[k].method,
            p.steps[k].url,
            k + 1
        ))
        .with("skipped_step", json!(k + 1))
        .with("skipped_url", json!(p.steps[k].url))
        .with("flow_steps", json!(p.steps.len()))
        .build();
        let _ = tx.send(json!({"type":"finding","data":f}));
        found += 1;
    }

    // Experiment two: do the last step twice.
    //
    // The sequential sibling of the race check. That one asks whether a limit
    // survives concurrency; this asks whether there is a limit at all.
    let twice = if repeats {
        replay_with_repeat(&p)
            .await
            .inspect_err(|stopped| {
                let _ = tx.send(json!({
                    "type": "log",
                    "message": format!(
                        "{label}: whether its final step is accepted twice was not tested: \
                         {stopped}."
                    )
                }));
            })
            .ok()
    } else {
        None
    };
    // Accepted means answered both times as in the clean replay. A second order that is
    // sent back to the cart, or told it was already placed, was not.
    if let Some([once, again]) = twice
        && accepted(clean[last].status)
        && [&once, &again]
            .iter()
            .all(|run| went_alike(&clean, run, last) && run[last].page == clean[last].page)
    {
        let f = Finding::new(
            "plessor-flow",
            "workflow",
            "Business logic: a flow's final step is accepted twice",
            "medium",
            &p.steps[last].url,
        )
        .method(&p.steps[last].method)
        .describe(format!(
            "After {label} completed, its final step ({} {}) was sent once more on the same \
             session and accepted again ({} then {}). A terminal step is usually meant to happen \
             once per flow: submitting the order, redeeming the code, confirming the transfer. \
             Accepted twice, it can be accepted as many times as it is sent. This is the \
             sequential case; whether the same limit survives concurrent requests is what the \
             `race` class asks, and the two have different fixes.",
            p.steps[last].method, p.steps[last].url, once[last].status, again[last].status
        ))
        .with("repeated_step", json!(last + 1))
        .build();
        let _ = tx.send(json!({"type":"finding","data":f}));
        found += 1;
    }

    // Experiment three: carry one identity's object reference into another's
    // session. See `per_identity_values` and `only_in_a`.
    found += cross_identity(&p, &label, &tx).await;

    let _ = tx.send(json!({"type":"done","found":found}));
}

/// Replay the flow as two different people and see whether one can act on the
/// other's object.
///
/// This is the authorization matrix applied to a SEQUENCE rather than to an
/// endpoint, and the sequence is what makes it different: the object under test
/// is one the flow itself created a moment earlier, so there is no need to guess
/// an id or to have been handed one.
async fn cross_identity(p: &FlowParams, label: &str, tx: &mpsc::UnboundedSender<Value>) -> i64 {
    if p.other_steps.is_empty() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label}: no second recording, so whether one user can act on another's objects \
                 inside this flow was NOT tested. Record the same flow as a second user to \
                 enable it; absence of a finding here is not evidence."
            )
        }));
        return 0;
    }
    if p.other_steps.len() != p.steps.len() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label}: the second recording has {} steps against the first's {}, so the two \
                 are not the same flow and were not compared. Record the same sequence as both \
                 users.",
                p.other_steps.len(),
                p.steps.len()
            )
        }));
        return 0;
    }

    // Both identities have to replay cleanly, for the same reason the first
    // experiment needs a clean replay: otherwise a swap that "works" is
    // indistinguishable from a replay that was already broken.
    let not_run = |whose: &str, stopped: Stopped| {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label}: the {whose} user's flow was not replayed: {stopped}. The cross-identity \
                 experiment was not run."
            )
        }));
    };
    let (a_status, a_vals, _) = match replay_values(p, &p.steps, None).await {
        Ok(ran) => ran,
        Err(stopped) => {
            not_run("first", stopped);
            return 0;
        }
    };
    if let Err(bad) = reproduced(&p.steps, &a_status) {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label}: the first user's recording did not replay (diverged at step {}), so the \
                 cross-identity experiment was not run.",
                bad.step + 1
            )
        }));
        return 0;
    }
    // The second user's twice. What either of their own runs shows is not the first user's
    // alone, and one run would miss a value that comes and goes, such as the name of the
    // server that answered.
    let mut b_vals = HashMap::new();
    let mut b_bodies = Vec::new();
    for _ in 0..2 {
        let (status, vals, bodies) = match replay_values(p, &p.other_steps, None).await {
            Ok(ran) => ran,
            Err(stopped) => {
                not_run("second", stopped);
                return 0;
            }
        };
        if let Err(bad) = reproduced(&p.other_steps, &status) {
            let _ = tx.send(json!({
                "type": "log",
                "message": format!(
                    "{label}: the second user's recording did not replay (diverged at step {}), \
                     so the cross-identity experiment was not run.",
                    bad.step + 1
                )
            }));
            return 0;
        }
        b_vals = vals;
        b_bodies.extend(bodies);
    }

    let sessions = Sessions::of(&p.other_steps);
    let credentials: Vec<&String> = a_vals
        .iter()
        .filter(|((step, key), _)| sessions.holds(*step, key))
        .map(|(_, v)| v)
        .collect();
    let shows_a_session = |v: &String| credentials.iter().any(|c| v.contains(*c));
    // Only values a later step actually reads. Swapping anything else is a
    // no-op that would report as an untested "accepted". And not the session, which makes
    // the second user the first.
    let candidates: Vec<_> = per_identity_values(&a_vals, &b_vals)
        .into_iter()
        .filter(|(step, key, a_val, _)| {
            is_consumed(&p.other_steps, *step, key) && !shows_a_session(a_val)
        })
        .collect();
    let first_users = only_in_a(&a_vals, &b_vals);
    // What came back other than a session goes first, since a session is not printed: whoever
    // reads it can use it.
    let mut a_only = first_users.clone();
    a_only.retain(|v| !b_bodies.iter().any(|b| b.contains(v)));
    a_only.sort_by_key(shows_a_session);
    let printed = |v: &String| {
        if !shows_a_session(v) {
            return v.clone();
        }
        let named = a_vals.iter().filter(|(_, held)| *held == v);
        let name = named.map(|((_, key), _)| key.as_str()).min();
        format!("{} (a session, not shown)", name.unwrap_or_default())
    };
    if candidates.is_empty() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label}: the two users' runs produced no differing value that a later step \
                 reads, other than what signs them in, so this flow exposes no per-identity \
                 object reference to swap. Nothing to test."
            )
        }));
        return 0;
    }

    let mut found = 0i64;
    let mut accepted_without_evidence: Vec<String> = Vec::new();
    let tried = candidates.len().min(MAX_IDENTITY_TESTS);
    let mut untested = 0usize;
    for (step, key, a_val, b_val) in candidates.into_iter().take(MAX_IDENTITY_TESTS) {
        // Replay as the SECOND user, carrying the FIRST user's object.
        let (sw_status, sw_vals, sw_bodies) =
            match replay_values(p, &p.other_steps, Some((step, &key, &a_val))).await {
                Ok(ran) => ran,
                Err(stopped) => {
                    let _ = tx.send(json!({
                        "type": "log",
                        "message": format!(
                            "{label}: swapping `{key}` was not tested: {stopped}."
                        )
                    }));
                    untested += 1;
                    continue;
                }
            };
        // A later step signed with something of the first user's was sent as the first user.
        let signed_as_the_first = sessions.signed[step + 1..]
            .iter()
            .flatten()
            .filter_map(|l| l.resolve(&sw_vals))
            .any(|v| first_users.contains(v))
            || sessions.traded_for_a_cookie(&a_val, &sw_status, &sw_vals);
        if signed_as_the_first {
            let _ = tx.send(json!({
                "type": "log",
                "message": format!(
                    "{label}: carrying the first user's `{key}` got the second user a credential \
                     of the first user's or a session cookie, which the later steps were sent \
                     with, so what they answered says nothing about object authorization. Not reported as a \
                     finding, and worth a look by hand."
                )
            }));
            untested += 1;
            continue;
        }
        // It has to be accepted exactly where the second user's own run was.
        if reproduced(&p.other_steps, &sw_status).is_err() {
            continue;
        }
        // And the answer has to carry something that belongs to the first user.
        // Acceptance alone proves only acceptance: the application may have
        // ignored the id, or quietly fallen back to the caller's own object.
        // The id itself is no such thing, since this replay sent it.
        let mut corroboration: Vec<&String> = a_only
            .iter()
            .filter(|v| sw_bodies.iter().skip(step + 1).any(|b| b.contains(*v)))
            .filter(|v| !restates(v, &a_val))
            .collect();
        // Once more, so that a value which came up by chance is not reported. Being turned
        // away the second time does not count against the rest: an order can be placed only
        // once. No answer at all is not being turned away, and proves nothing.
        if !corroboration.is_empty() {
            match replay_values(p, &p.other_steps, Some((step, &key, &a_val))).await {
                Ok((status, _, bodies)) => {
                    if reproduced(&p.other_steps, &status).is_ok() {
                        corroboration
                            .retain(|v| bodies.iter().skip(step + 1).any(|b| b.contains(*v)));
                    }
                }
                Err(stopped) => {
                    let _ = tx.send(json!({
                        "type": "log",
                        "message": format!(
                            "{label}: swapping `{key}` was accepted and brought back `{}`, which \
                             only the first user's run had shown, but it could not be done a \
                             second time to confirm it: {stopped}. Not reported as a finding, and \
                             worth a look by hand.",
                            printed(corroboration[0])
                        )
                    }));
                    untested += 1;
                    continue;
                }
            }
        }
        let Some(evidence) = corroboration.first().map(|v| printed(v)) else {
            // Accepted, but nothing in the answer belonged to the first user.
            // Not reported, and not silent either: this is the shape a real
            // finding has minus its evidence, and an operator looking at a flow
            // they suspect should be told it came up.
            accepted_without_evidence.push(key.clone());
            continue;
        };

        let f = Finding::new(
            "plessor-flow",
            "bola",
            "Broken object authorization inside a flow",
            "critical",
            &p.other_steps[step].url,
        )
        .method(&p.other_steps[step].method)
        .param(&key)
        .describe(format!(
            "Two users were walked through {label} separately. Step {} handed each of them a \
             different `{key}` ({} and {}), which is what an object reference looks like. \
             Replaying the second user's flow while carrying the FIRST user's `{key}` was \
             accepted exactly as their own run was, and the response came back carrying `{}` - a \
             value that appeared only in the first user's run and that the replay did not send. \
             So the second user did not merely have their request accepted, they were handed the \
             first user's object. The flow \
             creates the object a moment earlier, so an attacker needs no id from anywhere: they \
             run the flow themselves and then change one field. Authorize the object against the \
             caller at the point it is used, not at the point it is issued.",
            step + 1,
            a_val,
            b_val,
            evidence
        ))
        .with("step", json!(step + 1))
        .with("owner_value", json!(a_val))
        .with("caller_value", json!(b_val))
        .with("evidence", json!(evidence))
        .build();
        let _ = tx.send(json!({"type":"finding","data":f}));
        found += 1;
    }
    if found == 0 && untested < tried {
        let msg = if accepted_without_evidence.is_empty() && untested > 0 {
            format!(
                "{label}: {} per-identity value(s) were swapped between the two users and \
                 refused, and {untested} could not be settled, as said above. Whether object \
                 authorization holds inside this flow is not known.",
                tried - untested
            )
        } else if accepted_without_evidence.is_empty() {
            format!(
                "{label}: {tried} per-identity value(s) were swapped between the two users and \
                 every one was refused. Object authorization holds inside this flow."
            )
        } else {
            format!(
                "{label}: swapping {} was ACCEPTED, but nothing belonging to the first user came \
                 back, so the application may be ignoring the value or falling back to the \
                 caller's own object. Not reported as a finding, and worth a look by hand.",
                accepted_without_evidence.join(", ")
            )
        };
        let _ = tx.send(json!({"type": "log", "message": msg}));
    }
    found
}

/// Replay the flow, then send its last step a second time on the same session.
/// Returns the answers of the replay, and the same with the second answer to that final
/// step in place of the first.
async fn replay_with_repeat(p: &FlowParams) -> Result<[Vec<Answer>; 2], Stopped> {
    let mut run = Replay::new(p, &p.steps)?;
    let last = p.steps.len() - 1;
    let mut once = Vec::new();
    for i in 0..=last {
        let url = run.url(i);
        once.push(Answer::of(&url, &run.send(i).await?));
    }
    // Same session, same body, immediately again.
    let mut again = once.clone();
    again[last] = Answer::of(&run.url(last), &run.send(last).await?);
    Ok([once, again])
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// A loopback listener that answers every request with `reply` and keeps the
    /// request heads it read.
    fn listener(reply: String) -> (u16, Arc<Mutex<Vec<String>>>) {
        app(move |_| reply.clone())
    }

    /// A loopback listener that answers a request with what `handle` makes of its head,
    /// lowercased, and keeps the heads it read.
    fn app(handle: impl Fn(&str) -> String + Send + 'static) -> (u16, Arc<Mutex<Vec<String>>>) {
        app_that_reads(move |head, _| handle(head))
    }

    /// [`app`], where `handle` is given the body as well.
    fn app_that_reads(
        handle: impl Fn(&str, &str) -> String + Send + 'static,
    ) -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                let mut more = |got: &mut Vec<u8>| match s.read(&mut buf) {
                    Ok(0) | Err(_) => false,
                    Ok(n) => {
                        got.extend_from_slice(&buf[..n]);
                        true
                    }
                };
                let end = |got: &[u8]| got.windows(4).position(|w| w == b"\r\n\r\n");
                while end(&got).is_none() && more(&mut got) {}
                let end = end(&got).map_or(got.len(), |at| at + 4);
                let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                // The body too: closing on one that was not read resets the connection.
                let body = header(&head, "content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                while got.len() < end + body && more(&mut got) {}
                let reply = handle(&head, &String::from_utf8_lossy(&got[end..]));
                log.lock().unwrap().push(head);
                let _ = s.write_all(reply.as_bytes());
            }
        });
        (port, seen)
    }

    fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
    }

    fn reply(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn redirect(to: &str) -> String {
        reply("302 Found", &format!("Location: {to}\r\n"), "")
    }

    const SIGN_IN: &str = "<form action=/login><input name=pw type=password></form>";

    /// Run a flow of (method, path, headers, recorded status, recorded response) against
    /// `port`, and return the skipped steps and the repeated ones it reported, and what it
    /// said.
    async fn run_steps(
        port: u16,
        steps: &[(&str, &str, Value, u16, &str)],
    ) -> (Vec<u64>, Vec<u64>, String) {
        let at = format!("http://127.0.0.1:{port}");
        let steps: Vec<Value> = steps
            .iter()
            .map(|(method, path, headers, status, response)| {
                json!({
                    "method": method, "url": format!("{at}{path}"), "headers": headers,
                    "status": status, "response": response,
                    "body": if *method == "POST" { "go=now" } else { "" },
                })
            })
            .collect();
        let mut p: FlowParams =
            serde_json::from_value(json!({"target": at, "steps": steps, "timeout_ms": 5000}))
                .unwrap();
        p.egress = transport::Egress::Direct;
        let (tx, mut rx) = mpsc::unbounded_channel();
        run(p, tx).await;
        let (mut skipped, mut repeated, mut said) = (Vec::new(), Vec::new(), String::new());
        while let Ok(event) = rx.try_recv() {
            said.push_str(event["message"].as_str().unwrap_or_default());
            said.push('\n');
            let found = event["data"].to_string();
            let number = |key: &str| {
                let after = found.split_once(&format!("\"{key}\":"))?.1;
                let digits = after.split(|c: char| !c.is_ascii_digit()).next()?;
                digits.parse::<u64>().ok()
            };
            skipped.extend(number("skipped_step"));
            repeated.extend(number("repeated_step"));
        }
        (skipped, repeated, said)
    }

    /// A shop with a session cookie. Signed out, `refuse` answers every page but the
    /// sign-in. Signed in, nothing checks that an address was given before paying.
    fn shop(refuse: fn() -> String) -> u16 {
        let orders = std::sync::atomic::AtomicUsize::new(1000);
        app(move |head| {
            let path = head.split(' ').nth(1).unwrap_or_default();
            if path == "/login" {
                return if head.starts_with("post ") {
                    reply(
                        "302 Found",
                        "Location: /home\r\nSet-Cookie: sid=in; Path=/\r\n",
                        "",
                    )
                } else {
                    reply("200 OK", "Content-Type: text/html\r\n", SIGN_IN)
                };
            }
            if !header(head, "cookie").is_some_and(|c| c.contains("sid=in")) {
                return refuse();
            }
            let n = orders.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match path {
                "/address" => redirect("/cart"),
                "/pay" => redirect(&format!("/done/{n}")),
                _ => reply("200 OK", "", &format!("<p>your cart, request {n}</p>")),
            }
        })
        .0
    }

    /// An application that sends a signed-out caller to its sign-in page answers every step
    /// without the sign-in, and enforces it. The step it does not enforce is still found.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_redirect_to_the_sign_in_page_is_not_a_step_that_worked() {
        let port = shop(|| redirect("/login"));
        let none = json!([]);
        let (skipped, repeated, said) = run_steps(
            port,
            &[
                ("POST", "/login", none.clone(), 302, ""),
                ("GET", "/cart", none.clone(), 200, "<p>your cart</p>"),
                ("POST", "/address", none.clone(), 302, ""),
                ("POST", "/pay", none.clone(), 302, ""),
            ],
        )
        .await;
        assert_eq!(skipped, [3], "{said}");
        // Two orders out of one flow.
        assert_eq!(repeated, [4], "{said}");
    }

    /// The same shop answering a signed-out caller with the sign-in form itself, as a 200.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sign_in_form_in_place_of_the_page_is_not_a_step_that_worked() {
        let port = shop(|| reply("200 OK", "", SIGN_IN));
        let none = json!([]);
        let (skipped, _, said) = run_steps(
            port,
            &[
                ("POST", "/login", none.clone(), 302, ""),
                ("GET", "/cart", none.clone(), 200, "<p>your cart</p>"),
            ],
        )
        .await;
        assert_eq!(skipped, [] as [u64; 0], "{said}");
        assert!(said.contains("showed a different page"), "{said}");
    }

    /// A page view shows nothing by being left out or sent twice.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_step_that_only_reads_is_neither_skipped_nor_repeated() {
        let (port, _) = listener(reply("200 OK", "", "a page"));
        let none = json!([]);
        let (skipped, repeated, said) = run_steps(
            port,
            &[
                ("GET", "/cart", none.clone(), 200, "a page"),
                ("GET", "/done", none.clone(), 200, "a page"),
            ],
        )
        .await;
        assert_eq!(skipped, [] as [u64; 0], "{said}");
        assert_eq!(repeated, [] as [u64; 0], "{said}");
    }

    /// A recording that begins after its sign-in replays signed out, whichever way the
    /// application says so, and nothing is concluded from it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_flow_recorded_after_its_sign_in_is_untestable() {
        let none = json!([]);
        let cart = ("GET", "/cart", none.clone(), 200, "<p>your cart</p>");
        let address = ("POST", "/address", none.clone(), 302, "");
        let pay = ("POST", "/pay", none.clone(), 302, "");
        let to_sign_in = || redirect("/login");
        for (refuse, steps) in [
            (
                to_sign_in as fn() -> String,
                vec![address.clone(), cart.clone()],
            ),
            (to_sign_in, vec![address, pay]),
            (|| reply("200 OK", "", SIGN_IN), vec![cart.clone(), cart]),
        ] {
            let (skipped, repeated, said) = run_steps(shop(refuse), &steps).await;
            assert!(said.contains("UNTESTABLE"), "{said}");
            assert!(skipped.is_empty() && repeated.is_empty(), "{said}");
        }
    }

    /// A form that redirects to a page anyone may see: the page is the same without it, which
    /// does not say that the charge could be left out.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_thank_you_page_shown_without_the_payment_is_not_a_step_that_worked() {
        let (port, _) = app(|head| {
            if head.starts_with("post ") {
                redirect("/thanks")
            } else {
                reply("200 OK", "", "<p>thank you</p>")
            }
        });
        let none = json!([]);
        let cart = ("GET", "/cart", none.clone(), 200, "<p>your cart</p>");
        let pay = ("POST", "/pay", none.clone(), 302, "");
        let thanks = ("GET", "/thanks", none.clone(), 200, "<p>thank you</p>");
        let (skipped, _, said) = run_steps(port, &[cart, pay.clone(), thanks.clone()]).await;
        assert_eq!(skipped, [] as [u64; 0], "{said}");
        assert!(said.contains("only read a page"), "{said}");

        // A later step that changes something and is accepted is what says so.
        let address = ("POST", "/address", none, 302, "");
        let (skipped, _, said) = run_steps(port, &[address, pay, thanks]).await;
        assert_eq!(skipped, [1], "{said}");
    }

    /// A checkout in numbered steps. One that sends the caller back to the step that is
    /// missing enforces its order, although only the number in the address says so.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_redirect_back_to_a_numbered_step_is_not_a_step_that_worked() {
        for enforced in [true, false] {
            for at in ["/checkout/step", "/checkout?step="] {
                let (port, _) = app(move |head| {
                    let path = head.split(' ').nth(1).unwrap_or_default();
                    let n: usize = path.trim_start_matches(at).parse().unwrap();
                    let done = header(head, "cookie")
                        .and_then(|c| c.strip_prefix("done="))
                        .and_then(|c| c.parse::<usize>().ok())
                        .unwrap_or(0);
                    // After the third the cart is empty, and the first is next again.
                    let next = done % 3 + 1;
                    if enforced && n != next {
                        return redirect(&format!("{at}{next}"));
                    }
                    let on = format!("Location: {at}{}\r\nSet-Cookie: done={n}\r\n", n + 1);
                    reply("302 Found", &on, "")
                });
                let paths = [1, 2, 3].map(|n| format!("{at}{n}"));
                let steps = [0, 1, 2].map(|i| ("POST", paths[i].as_str(), json!([]), 302, ""));
                let (skipped, repeated, said) = run_steps(port, &steps).await;
                assert!(said.contains("replayed cleanly"), "{said}");
                let (skippable, twice): (&[u64], &[u64]) = if enforced {
                    (&[], &[])
                } else {
                    (&[1, 2], &[3])
                };
                assert_eq!(skipped, skippable, "enforced: {enforced}, {at}: {said}");
                assert_eq!(repeated, twice, "enforced: {enforced}, {at}: {said}");
            }
        }
    }

    /// The operator reads the announced number to decide whether the target can take it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_announced_number_of_final_steps_is_the_number_sent() {
        let (port, seen) = app(|head| {
            let path = head.split(' ').nth(1).unwrap_or_default();
            redirect(&format!("{path}/next"))
        });
        let none = json!([]);
        let address = ("POST", "/address", none.clone(), 302, "");
        let pay = ("POST", "/pay", none, 302, "");
        let (_, _, said) = run_steps(port, &[address, pay]).await;
        let paid = |heads: &[String]| heads.iter().filter(|h| h.starts_with("post /pay ")).count();
        let sent = paid(&seen.lock().unwrap());
        let announced = format!("The final step is sent up to {sent} time(s).");
        assert!(said.contains(&announced), "{sent}: {said}");
    }

    /// A bearer token is the recorded session. Without the step that hands one out, the
    /// recorded one is not sent in its place, although the application would still take it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_recorded_bearer_token_does_not_stand_in_for_a_skipped_sign_in() {
        let (port, seen) = app(|head| {
            if head.starts_with("post /login ") {
                return reply(
                    "200 OK",
                    "",
                    r#"{"token_type":"Bearer","token":"tok-fresh-22"}"#,
                );
            }
            match header(head, "authorization") {
                Some("bearer tok-fresh-22" | "bearer tok-recorded-11") => {
                    reply("200 OK", "", r#"{"paid":true}"#)
                }
                _ => reply("401 Unauthorized", "", ""),
            }
        });
        let bearer = json!([["Authorization", "Bearer tok-recorded-11"]]);
        let handed = r#"{"token_type":"Bearer","token":"tok-recorded-11"}"#;
        let pay = ("POST", "/pay", bearer, 200, r#"{"paid":true}"#);
        let steps = [("POST", "/login", json!([]), 200, handed), pay.clone()];
        let (skipped, repeated, said) = run_steps(port, &steps).await;
        assert_eq!(skipped, [] as [u64; 0], "{said}");
        // The clean replay ran, on the token it was handed.
        assert_eq!(repeated, [2], "{said}");
        let heads = seen.lock().unwrap().concat();
        assert!(heads.contains("tok-fresh-22"), "{heads}");
        assert!(!heads.contains("tok-recorded-11"), "{heads}");

        // With no step that hands one out there is no session to test.
        let (_, _, said) = run_steps(port, &[pay.clone(), pay]).await;
        assert!(said.contains("UNTESTABLE"), "{said}");
    }

    /// A header named after a token that no step hands out, such as a constant of the
    /// application's script, is held back, and the flow that breaks on it says so by name.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_flow_that_breaks_on_a_header_held_back_names_it() {
        let (port, _) = app(|head| match header(head, "x-client-token") {
            Some("app-constant-77") => reply("200 OK", "", r#"{"ok":true}"#),
            _ => reply("401 Unauthorized", "", ""),
        });
        let constant = json!([
            ["X-Client-Token", "app-constant-77"],
            ["Accept", "*/*"],
            ["X-App-Token", "app-constant-78"],
        ]);
        let step = |path| ("POST", path, constant.clone(), 200, r#"{"ok":true}"#);
        let (_, _, said) = run_steps(port, &[step("/address"), step("/pay")]).await;
        assert!(said.contains("UNTESTABLE"), "{said}");
        let named = "Here step 1 went out without its X-Client-Token, X-App-Token.";
        assert!(said.contains(named), "{said}");
        assert!(!said.contains("app-constant"), "{said}");
    }

    /// A second order the application answers with "already placed" was not accepted.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_repeat_the_application_turns_away_is_not_accepted_twice() {
        let paid = std::sync::atomic::AtomicBool::new(false);
        let (port, _) = app(move |head| {
            use std::sync::atomic::Ordering::Relaxed;
            if head.starts_with("post /pay ") {
                let again = paid.swap(true, Relaxed);
                return redirect(if again { "/cart" } else { "/done" });
            }
            paid.store(false, Relaxed);
            reply("200 OK", "", "a page")
        });
        let none = json!([]);
        let (_, repeated, said) = run_steps(
            port,
            &[
                ("GET", "/cart", none.clone(), 200, "a page"),
                ("POST", "/pay", none.clone(), 302, ""),
            ],
        )
        .await;
        assert_eq!(repeated, [] as [u64; 0], "{said}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_recorded_header_stays_on_the_origin_it_was_recorded_for() {
        let (b, b_seen) =
            listener("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into());
        let (a, _) = listener(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{b}/c\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        ));
        let mut p: FlowParams = serde_json::from_value(json!({
            "target": format!("http://127.0.0.1:{a}/"),
            "steps": [{
                "method": "GET",
                "url": format!("http://127.0.0.1:{a}/out"),
                "headers": [["X-Tenant", "recorded-tenant"]],
                "status": 302,
            }],
            "timeout_ms": 5000,
        }))
        .unwrap();
        p.egress = transport::Egress::Direct;

        let answers = replay(&p, None).await.expect("the replay ran");

        assert!(
            b_seen.lock().unwrap().is_empty(),
            "another origin got the recorded header: {:?}",
            b_seen.lock().unwrap()
        );
        assert_eq!(answers[0].status, 302);
    }

    /// A step's URL recorded out of an earlier response goes where the target's answer says
    /// now, and never off the origin the step was recorded on: not in a replay, nor in the
    /// ones that compare two users' values and repeat the last step.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_response_does_not_move_a_later_step_to_another_origin() {
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let (b, b_seen) = listener(ok.into());
        let answers = |next: String| {
            let body = json!({"next": next}).to_string();
            listener(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            ))
        };
        let flow = |a: u16| {
            let at = |path: &str| format!("http://127.0.0.1:{a}/{path}");
            let mut p: FlowParams = serde_json::from_value(json!({
                "target": at(""),
                "steps": [
                    {"method": "GET", "url": at("start"), "status": 200,
                     "response": json!({"next": at("step2")}).to_string()},
                    {"method": "POST", "url": at("step2"), "status": 200,
                     "headers": [["X-Api-Key", "recorded-key"]], "body": "pay=now"},
                ],
                "timeout_ms": 5000,
            }))
            .unwrap();
            p.egress = transport::Egress::Direct;
            p
        };
        let (a, a_seen) = answers(format!("http://127.0.0.1:{b}/x"));
        let p = flow(a);

        for stopped in [
            replay(&p, None).await.err(),
            replay_values(&p, &p.steps, None).await.err(),
            replay_with_repeat(&p).await.err(),
        ] {
            assert!(
                matches!(&stopped, Some(Stopped::LeftOrigin { step: 1, to })
                    if *to == format!("http://127.0.0.1:{b}")),
                "{stopped:?}"
            );
        }
        assert!(
            b_seen.lock().unwrap().is_empty(),
            "another origin got the step: {:?}",
            b_seen.lock().unwrap()
        );
        // Each replay got as far as the first step, and no further.
        let seen = a_seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert!(seen.iter().all(|r| r.starts_with("get /start")), "{seen:?}");

        // On the same origin the step goes where the answer says.
        let (a, a_seen) = answers("fresh2".into());
        let mut p = flow(a);
        p.steps[0].response = json!({"next": "step-2"}).to_string();
        p.steps[1].url = p.steps[1].url.replace("step2", "step-2");
        let answers = replay(&p, None).await.unwrap();
        assert_eq!([answers[0].status, answers[1].status], [200, 200]);
        assert!(a_seen.lock().unwrap()[1].starts_with("post /fresh2"));
    }

    /// Run a two step flow recorded as alice and as bob: `/start/<user>` hands out a cart,
    /// its id with the characters of base64 that an encoding changes,
    /// and `/pay` takes it. `pay` answers `/pay` from who is signed in, the cart asked for
    /// and how many times it was asked before. Returns what the pass found and said.
    async fn as_two_users(
        pay: impl Fn(&str, &str, usize) -> String + Send + 'static,
    ) -> (Vec<Value>, String) {
        let paid = std::sync::atomic::AtomicUsize::new(0);
        let start = |who: &str| format!("<input name=cart_id value=\"cart-{who}-1+1/q==\">");
        let (port, _) = app(move |head| {
            let path = head.split(' ').nth(1).unwrap_or_default();
            if let Some(who) = path.strip_prefix("/start/") {
                let cookie = format!("Set-Cookie: sid={who}; Path=/\r\n");
                return reply("200 OK", &cookie, &start(who));
            }
            let who = header(head, "cookie")
                .and_then(|c| c.strip_prefix("sid="))
                .unwrap_or_default();
            let cart = path.strip_prefix("/pay?cart=").unwrap_or_default();
            let n = paid.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            pay(who, cart, n)
        });
        let at = format!("http://127.0.0.1:{port}");
        let steps = |who: &str| {
            json!([
                {"method": "GET", "url": format!("{at}/start/{who}"), "status": 200,
                 "response": start(who)},
                {"method": "GET", "url": format!("{at}/pay?cart=cart-{who}-1+1/q=="), "status": 200},
            ])
        };
        compared(&at, steps("alice"), steps("bob")).await
    }

    /// What the pass found and said of the flow recorded as `steps` and as `other_steps`.
    async fn compared(at: &str, steps: Value, other_steps: Value) -> (Vec<Value>, String) {
        let mut p: FlowParams = serde_json::from_value(json!({
            "target": at, "timeout_ms": 5000, "steps": steps, "other_steps": other_steps,
        }))
        .unwrap();
        p.egress = transport::Egress::Direct;
        let (tx, mut rx) = mpsc::unbounded_channel();
        run(p, tx).await;
        let (mut found, mut said) = (Vec::new(), String::new());
        while let Ok(event) = rx.try_recv() {
            said.push_str(event["message"].as_str().unwrap_or_default());
            if event["type"] == "finding" {
                found.push(event["data"].clone());
            }
        }
        (found, said)
    }

    /// An API where each user signs in for a token. `/me` shows whoever the token names, and
    /// so does everything else but `/cart/<id>`, which shows the cart's owner to any user, and
    /// `/viewed/<id>`, which does that and sets a cookie that signs nobody in.
    /// The token is taken from a header that carries one, the query or the body. `/session`
    /// takes a grant for a cookie that holds one, which every later answer sets again.
    fn api_with_tokens() -> String {
        let signed_in = std::sync::atomic::AtomicUsize::new(10);
        let (port, _) = app_that_reads(move |head, body| {
            let cookie = header(head, "cookie").unwrap_or_default();
            let again = match cookie {
                "" => String::new(),
                set => format!("Set-Cookie: {set}; Path=/\r\n"),
            };
            let ok = |answer: Value| reply("200 OK", &again, &answer.to_string());
            // `<kind>-<user>-<number>`, wherever the request has it. The recorded ones are
            // number 0 and have run out.
            let user_of = |text: &str, kind: &str| {
                let (user, number) = text.split_once(&format!("{kind}-"))?.1.split_once('-')?;
                (!number.starts_with('0')).then(|| user.to_string())
            };
            let path = head.split(' ').nth(1).unwrap_or_default();
            let n = signed_in.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(user) = path.strip_prefix("/login/") {
                return ok(json!({
                    "token": format!("a-tok-{user}-{n}"), "refresh_token": format!("ref-{user}-{n}"),
                    "client_token": format!("a-tok-{user}-2{n}"),
                    "grant": format!("gra-{user}-{n}"), "key": format!("a-tok-{user}-1{n}"),
                    "profile": format!("pro-{user}-77"),
                }));
            }
            let signs_in = match path.strip_prefix("/cookie/") {
                Some(user) => Some(user.to_string()),
                None if path == "/session" => user_of(body, "gra"),
                None => None,
            };
            if let Some(user) = signs_in {
                let cookie = format!("Set-Cookie: sid=a-tok-{user}-{n}; Path=/\r\n");
                return reply("200 OK", &cookie, "{}");
            }
            if let Some(guest) = path.strip_prefix("/guest/") {
                return ok(json!({"cart_id": format!("cart-{guest}-{n}")}));
            }
            if path == "/renew" {
                return match user_of(body, "ref").or_else(|| user_of(body, "gra")) {
                    Some(user) => ok(json!({"key": format!("a-tok-{user}-{n}")})),
                    None => reply("401 Unauthorized", "", ""),
                };
            }
            let query = path.split_once('?').map_or("", |(_, q)| q);
            let signed = ["authorization", "x-vault-token", "private-token", "cookie"]
                .iter()
                .find_map(|name| header(head, name))
                .unwrap_or_default();
            let Some(user) = [signed, query, body]
                .iter()
                .find_map(|part| user_of(part, "a-tok"))
            else {
                return reply("401 Unauthorized", "", "");
            };
            if path == "/switch" {
                let owner = user_of(body, "pro").unwrap_or_default();
                return ok(json!({"key": format!("a-tok-{owner}-77")}));
            }
            if path.split('?').next() == Some("/cart") {
                return ok(json!({"cart_id": format!("cart-{user}-{n}")}));
            }
            let shown = user_of(path, "cart").unwrap_or(user);
            if path.starts_with("/viewed/") {
                let page = json!({"email": format!("{shown}@shop.test")}).to_string();
                return reply("200 OK", "Set-Cookie: last=1; Path=/\r\n", &page);
            }
            if path.starts_with("/pass/") {
                return ok(json!({"access_token": format!("a-tok-{shown}-77")}));
            }
            ok(json!({
                "email": format!("{shown}@shop.test"),
                "access_token": format!("a-tok-{shown}-77"),
            }))
        });
        format!("http://127.0.0.1:{port}")
    }

    /// The second user carrying the first user's session is the first user, so what comes
    /// back is no evidence, whatever the session is called and wherever it is sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_users_session_is_not_another_users_object() {
        let at = api_with_tokens();
        let bearer = |token: &str| json!([["Authorization", format!("Bearer {token}")]]);
        let login = |user: &str, answer: Value| {
            json!({"method": "POST", "url": format!("{at}/login/{user}"), "status": 200,
                   "body": "password=x", "response": answer.to_string()})
        };
        let me = |query: String, headers: Value| {
            json!({"method": "GET", "url": format!("{at}/me{query}"), "status": 200,
                   "headers": headers})
        };
        let post = |path: &str, headers: Value, body: String, answer: Value| {
            json!({"method": "POST", "url": format!("{at}{path}"), "status": 200,
                   "headers": headers, "body": body, "response": answer.to_string()})
        };
        type Flow<'a> = &'a dyn Fn(&str) -> Value;
        let in_a_header: Flow = &|user| {
            let token = format!("a-tok-{user}-0");
            json!([
                login(user, json!({"key": token})),
                me(String::new(), bearer(&token))
            ])
        };
        let in_the_query: Flow = &|user| {
            let token = format!("a-tok-{user}-0");
            json!([
                login(user, json!({"token": token})),
                me(format!("?t={token}"), json!([]))
            ])
        };
        // In a header that has a name of the application's own. The sign-in calls the first a
        // key, so that only the header says so.
        let in_a_header_of_its_own: Flow = &|user| {
            let token = format!("a-tok-{user}-0");
            json!([
                login(user, json!({"key": token})),
                me(String::new(), json!([["X-Vault-Token", token]]))
            ])
        };
        let in_a_header_in_capitals: Flow = &|user| {
            let token = format!("a-tok-{user}-0");
            json!([
                login(user, json!({"key": token})),
                me(String::new(), json!([["PRIVATE-TOKEN", token]]))
            ])
        };
        // Sent under a name that says nothing.
        let a_client_token: Flow = &|user| {
            let token = format!("a-tok-{user}-0");
            json!([
                login(user, json!({"client_token": token})),
                me(format!("?t={token}"), json!([]))
            ])
        };
        // Neither the sign-in nor what it calls the value says so, and what takes it does.
        let by_the_name_it_is_sent_as: Flow = &|user| {
            let token = format!("a-tok-{user}-0");
            let mut first = login(user, json!({"token": token}));
            first["body"] = json!("");
            json!([first, me(format!("?session_id={token}"), json!([]))])
        };
        // By a caller who is signed in, so that only the name says what is renewed.
        let renewed: Flow = &|user| {
            let (token, old) = (format!("a-tok-{user}-0"), format!("ref-{user}-0"));
            let new = format!("a-tok-{user}-01");
            let taken = json!({"value": old}).to_string();
            json!([
                login(user, json!({"token": token, "refresh_token": old})),
                post("/renew", bearer(&token), taken, json!({"key": new})),
                me(String::new(), bearer(&new)),
            ])
        };
        let traded: Flow = &|user| {
            let (grant, new) = (format!("gra-{user}-0"), format!("a-tok-{user}-1"));
            json!([
                login(user, json!({"grant": grant})),
                post(
                    "/renew",
                    json!([]),
                    format!("g={grant}"),
                    json!({"key": new})
                ),
                me(String::new(), bearer(&new)),
            ])
        };
        // The ticket is traded for a session that goes in the query.
        let traded_for_one_in_the_query: Flow = &|user| {
            let (grant, new) = (format!("gra-{user}-0"), format!("a-tok-{user}-1"));
            let taken = format!("g={grant}");
            json!([
                login(user, json!({"grant": grant})),
                post("/renew", json!([]), taken, json!({"key": new})),
                me(format!("?session_id={new}"), json!([])),
            ])
        };
        for flow in [
            traded_for_one_in_the_query,
            in_a_header,
            in_a_header_of_its_own,
            in_a_header_in_capitals,
            in_the_query,
            a_client_token,
            by_the_name_it_is_sent_as,
            renewed,
            traded,
        ] {
            let (found, said) = compared(&at, flow("alice"), flow("bob")).await;
            assert_eq!(found, [] as [Value; 0], "{}: {said}", flow("alice"));
            assert!(said.contains("replayed cleanly"), "{said}");
            assert!(said.contains("other than what signs them in"), "{said}");
            assert!(!said.contains("-alice-"), "{said}");
        }

        // Here the first user's profile gets the second user the first user's session.
        let switched: Flow = &|user| {
            let (token, new) = (format!("a-tok-{user}-0"), format!("a-tok-{user}-77"));
            let profile = format!("pro-{user}-77");
            json!([
                login(user, json!({"token": token, "profile": profile})),
                post(
                    "/switch",
                    bearer(&token),
                    format!("p={profile}"),
                    json!({"key": new})
                ),
                me(String::new(), bearer(&new)),
            ])
        };
        let (found, said) = compared(&at, switched("alice"), switched("bob")).await;
        assert_eq!(found, [] as [Value; 0], "{said}");
        assert!(said.contains("got the second user a credential"), "{said}");

        // And here the sign-in hands out a ticket that gets whoever sends it a cookie.
        let ticket_for_a_cookie: Flow = &|user| {
            let ticket = format!("gra-{user}-0");
            json!([
                login(user, json!({"grant": ticket})),
                post("/session", json!([]), format!("t={ticket}"), json!({})),
                me(String::new(), json!([])),
            ])
        };
        let (alice, bob) = (ticket_for_a_cookie("alice"), ticket_for_a_cookie("bob"));
        let (found, said) = compared(&at, alice, bob).await;
        assert_eq!(found, [] as [Value; 0], "{said}");
        assert!(said.contains("or a session cookie"), "{said}");
    }

    /// The cart of a flow with bearer tokens, or with a cookie that every answer sets again, is
    /// still an object, and the finding holds no token as it leaves the engine, though the
    /// answer to the swap does.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_users_cart_is_reported_without_a_token() {
        let at = api_with_tokens();
        let flow = |user: &str, by: &str| {
            let (token, cart) = (format!("a-tok-{user}-0"), format!("cart-{user}-1"));
            let bearer = json!([["Authorization", format!("Bearer {token}")]]);
            let login = |body: String| {
                json!({"method": "POST", "url": format!("{at}/login/{user}"), "status": 200,
                       "body": body, "response": json!({"token": token}).to_string()})
            };
            let create = |path: String, headers: &Value| {
                json!({"method": "POST", "url": format!("{at}{path}"), "status": 200,
                       "body": "new=1", "headers": headers,
                       "response": json!({"cart_id": cart}).to_string()})
            };
            let open = json!({"method": "GET", "url": format!("{at}/cart/{cart}"), "status": 200,
                              "headers": bearer});
            match by {
                "a guest" => {
                    let guest = create(format!("/guest/{user}"), &json!([]));
                    json!([guest, login(format!("password=x&cart={cart}")), open])
                }
                "a cookie" => json!([
                    {"method": "POST", "url": format!("{at}/cookie/{user}"), "status": 200,
                     "body": "password=x", "response": "{}"},
                    create("/cart".into(), &json!([])),
                    {"method": "GET", "url": format!("{at}/cart/{cart}"), "status": 200},
                ]),
                "a token, for a page that sets a cookie" => json!([
                    login("password=x".into()),
                    create("/cart".into(), &bearer),
                    {"method": "GET", "url": format!("{at}/viewed/{cart}"), "status": 200,
                     "headers": bearer},
                ]),
                "a token in the query, for a page that sets a cookie" => json!([
                    login("password=x".into()),
                    create(format!("/cart?token={token}"), &json!([])),
                    {"method": "GET", "url": format!("{at}/viewed/{cart}?token={token}"),
                     "status": 200},
                ]),
                _ => json!([
                    login("password=x".into()),
                    create("/cart".into(), &bearer),
                    open
                ]),
            }
        };
        for by in [
            "a token",
            "a guest",
            "a cookie",
            "a token, for a page that sets a cookie",
            "a token in the query, for a page that sets a cookie",
        ] {
            let flow = |user: &str| flow(user, by);
            let (found, said) = compared(&at, flow("alice"), flow("bob")).await;
            let found: Vec<&Value> = found.iter().filter(|f| f["vuln_class"] == "bola").collect();
            assert_eq!(found.len(), 1, "{by}: {found:?} {said}");
            assert_eq!(found[0]["param"], "cart_id");
            assert_eq!(found[0]["evidence"], "alice@shop.test");
            let sent = cfx_db::scans::safe_stream(found[0]).to_string();
            assert!(!sent.contains("a-tok-"), "{sent}");
        }
    }

    /// An answer that holds the first user's session and nothing else of theirs is reported, by
    /// the name of what it holds.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_users_session_that_comes_back_is_reported_without_it() {
        let at = api_with_tokens();
        let flow = |user: &str| {
            let (token, cart) = (format!("a-tok-{user}-0"), format!("cart-{user}-1"));
            let bearer = json!([["Authorization", format!("Bearer {token}")]]);
            json!([
                {"method": "POST", "url": format!("{at}/login/{user}"), "status": 200,
                 "body": "password=x", "response": json!({"token": token}).to_string()},
                {"method": "POST", "url": format!("{at}/cart"), "status": 200, "body": "new=1",
                 "headers": bearer, "response": json!({"cart_id": cart}).to_string()},
                {"method": "GET", "url": format!("{at}/pass/{cart}"), "status": 200,
                 "headers": bearer},
            ])
        };
        let (found, said) = compared(&at, flow("alice"), flow("bob")).await;
        let found: Vec<&Value> = found.iter().filter(|f| f["vuln_class"] == "bola").collect();
        assert_eq!(found.len(), 1, "{found:?} {said}");
        assert_eq!(found[0]["evidence"], "access_token (a session, not shown)");
        assert!(!found[0].to_string().contains("a-tok-"), "{found:?}");
    }

    const NOTHING_CAME_BACK: &str = "nothing belonging to the first user came back";

    /// An application that pays the caller's own cart and prints the submitted id, on its
    /// own and in a link, has handed out nothing of the first user's, however it encodes
    /// what it prints.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_swapped_id_printed_back_is_not_another_users_object() {
        let by = |written: [&'static str; 3]| {
            move |id: &str| {
                id.replace('+', written[0])
                    .replace('/', written[1])
                    .replace('=', written[2])
            }
        };
        for printed in [
            by(["+", "/", "="]),
            by(["%2B", "%2F", "%3D"]),
            by(["%2b", "/", "%3d"]),
            by(["%252B", "%252F", "%253D"]),
            by(["&#43;", "&#x2F;", "&#x3D;"]),
            by(["&plus;", "&sol;", "&equals;"]),
            by(["&#37;2B", "&#37;2F", "&#37;3D"]),
        ] {
            let (found, said) = as_two_users(move |who, cart, _| {
                let cart = printed(cart);
                let page = format!(
                    "<input name=cart value=\"{cart}\">\
                     <input name=next value=\"/done?cart={cart}&amp;step=3\">\
                     <input name=owner value=\"owner-of-{who}\">"
                );
                reply("200 OK", "", &page)
            })
            .await;
            let as_printed = printed("1+1/q==");
            assert_eq!(found, [] as [Value; 0], "{as_printed}: {said}");
            assert!(said.contains(NOTHING_CAME_BACK), "{as_printed}: {said}");
        }
    }

    /// A value the first user's run shows is compared whatever characters are in it.
    #[test]
    fn a_value_with_a_percent_sign_in_its_text_is_compared() {
        for value in [
            "50%\u{4f18}\u{60e0}",
            "100% \u{e9}lev\u{e9}",
            "5 & 6; &#x110000;",
        ] {
            assert!(!restates(value, "cart-alice"), "{value}");
            assert!(restates(value, value), "{value}");
        }
    }

    /// A target can write a value that is encoded without end. A few layers are taken off it.
    #[test]
    fn a_value_under_many_layers_of_encoding_is_read_a_few_layers_deep() {
        assert_eq!(plain(&format!("%{}41", "25".repeat(4))), "A");
        assert_eq!(plain(&format!("%{}41", "25".repeat(9))), "%2525252541");
        assert_eq!(
            plain(&format!("&{}lt;", "amp;".repeat(9))),
            format!("&{}lt;", "amp;".repeat(4))
        );
    }

    /// A value that comes and goes by itself, here the name of the server that answered, is
    /// not the first user's: a second clean run as the second user shows it, or a second
    /// swap does not.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_value_that_comes_and_goes_is_not_another_users_object() {
        // The control, alice, bob, bob, the swap, the swap again.
        for servers in [
            ["one", "one", "two", "one", "one", "one"],
            ["one", "one", "two", "two", "one", "two"],
        ] {
            let (found, said) = as_two_users(move |_, _, n| {
                let page = format!("<input name=server value=\"server-{}\">", servers[n]);
                reply("200 OK", "", &page)
            })
            .await;
            assert_eq!(found, [] as [Value; 0], "{servers:?}: {said}");
            assert!(said.contains(NOTHING_CAME_BACK), "{servers:?}: {said}");
        }
    }

    /// A value that came up by chance next to the first user's object does not hide it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_value_that_comes_and_goes_does_not_hide_another_users_object() {
        // The control, alice, bob, bob, the swap, the swap again.
        let servers = ["one", "one", "two", "two", "one", "two"];
        let (found, said) = as_two_users(move |_, cart, n| {
            let page = format!(
                "<input name=server value=\"a-server-{}\">\
                 <input name=owner value=\"owner-of-{}\">",
                servers[n],
                cart.split('-').nth(1).unwrap_or_default()
            );
            reply("200 OK", "", &page)
        })
        .await;
        assert_eq!(found.len(), 1, "{said}");
        assert_eq!(found[0]["evidence"], "owner-of-alice");
    }

    /// A second swap the target does not answer confirms nothing, and that is said.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_swap_without_an_answer_is_not_a_confirmation() {
        let (found, said) = as_two_users(move |_, cart, n| {
            if n >= 5 {
                return String::new();
            }
            let owner = cart.split('-').nth(1).unwrap_or_default();
            let page = format!("<input name=owner value=\"owner-of-{owner}\">");
            reply("200 OK", "", &page)
        })
        .await;
        assert_eq!(found, [] as [Value; 0], "{said}");
        assert!(said.contains("could not be done a second time"), "{said}");
        assert!(said.contains("the target stopped answering"), "{said}");
        assert!(!said.contains(NOTHING_CAME_BACK), "{said}");
    }

    /// One value refused does not say that authorization holds when another was accepted and
    /// could not be confirmed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_swap_beside_an_unconfirmed_one_settles_nothing() {
        let swaps = std::sync::atomic::AtomicUsize::new(0);
        let start = |who: &str| {
            format!(
                "<input name=cart_id value=\"cart-{who}-1234\">\
                 <input name=order_id value=\"order-{who}-1234\">"
            )
        };
        let (port, _) = app(move |head| {
            let path = head.split(' ').nth(1).unwrap_or_default();
            if let Some(who) = path.strip_prefix("/start/") {
                let cookie = format!("Set-Cookie: sid={who}; Path=/\r\n");
                return reply("200 OK", &cookie, &start(who));
            }
            let who = header(head, "cookie")
                .and_then(|c| c.strip_prefix("sid="))
                .unwrap_or_default();
            if !path.contains(&format!("order-{who}-")) {
                return reply("403 Forbidden", "", "");
            }
            let own = path.contains(&format!("cart-{who}-"));
            if !own && swaps.fetch_add(1, std::sync::atomic::Ordering::Relaxed) > 0 {
                return String::new();
            }
            let owner = if own { who } else { "alice" };
            let page = format!("<input name=owner value=\"owner-of-{owner}\">");
            reply("200 OK", "", &page)
        });
        let at = format!("http://127.0.0.1:{port}");
        let steps = |who: &str| {
            json!([
                {"method": "GET", "url": format!("{at}/start/{who}"), "status": 200,
                 "response": start(who)},
                {"method": "GET", "status": 200,
                 "url": format!("{at}/pay?cart=cart-{who}-1234&order=order-{who}-1234")},
            ])
        };
        let (found, said) = compared(&at, steps("alice"), steps("bob")).await;
        assert_eq!(found, [] as [Value; 0], "{said}");
        assert!(said.contains("could not be done a second time"), "{said}");
        assert!(!said.contains("Object authorization holds"), "{said}");
        assert!(
            said.contains("1 per-identity value(s) were swapped"),
            "{said}"
        );
        assert!(said.contains("1 could not be settled"), "{said}");
    }

    /// An application that opens whichever cart it is asked for is still reported, whether
    /// or not the cart can be paid a second time.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_users_object_that_comes_back_is_reported() {
        for paid_once in [false, true] {
            let (found, said) = as_two_users(move |_, cart, n| {
                if paid_once && n == 5 {
                    return reply("409 Conflict", "", "already paid");
                }
                let owner = cart.split('-').nth(1).unwrap_or_default();
                let page = format!(
                    "<input name=cart value=\"{cart}\">\
                     <input name=owner value=\"owner-of-{owner}\">"
                );
                reply("200 OK", "", &page)
            })
            .await;
            assert_eq!(found.len(), 1, "paid once: {paid_once}: {said}");
            assert_eq!(found[0]["vuln_class"], "bola");
            assert_eq!(found[0]["evidence"], "owner-of-alice");
            // The replays of both users are in the number announced before any of them.
            assert!(said.contains("the flow up to 12 time(s)"), "{said}");
        }
    }
}
