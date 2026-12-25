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

use serde::Deserialize;
use std::collections::HashMap;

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
        // 2xx and 3xx are both "the application accepted this": a form POST that
        // redirects on success is the overwhelmingly common shape, and treating
        // its 302 as a different outcome from a 200 would make almost every
        // recorded flow untestable.
        200..=399 => 2,
        400..=499 => 4,
        _ => 5,
    }
}

/// Was the flow reproduced well enough to draw conclusions from?
///
/// Every step has to land where the recording did. Anything less and a later
/// "this step was skippable" is indistinguishable from the replay having broken
/// at that point, which is the failure this whole module is arranged to avoid.
pub fn reproduced(steps: &[Step], replayed: &[u16]) -> Result<(), usize> {
    for (i, s) in steps.iter().enumerate() {
        let got = replayed.get(i).copied().unwrap_or(0);
        if !same_outcome(s.status, got) {
            return Err(i);
        }
    }
    Ok(())
}

/// With step `k` left out, did the steps after it still land where they did in
/// the clean replay?
///
/// Compared against the CLEAN REPLAY rather than against the recording, because
/// the clean replay is what this engine established it can reproduce. Comparing
/// against the recording would re-admit every difference the replay itself
/// introduces.
pub fn steps_after_still_worked(k: usize, clean: &[u16], variant: &[u16]) -> bool {
    let after: Vec<usize> = (k + 1..clean.len()).collect();
    if after.is_empty() {
        return false;
    }
    after.iter().all(|&i| {
        let c = clean.get(i).copied().unwrap_or(0);
        let v = variant.get(i).copied().unwrap_or(0);
        class(c) == 2 && same_outcome(c, v)
    })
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
    let b_values: std::collections::HashSet<&String> = b.values().collect();
    let mut out: Vec<String> = a
        .values()
        .filter(|v| v.len() >= MIN_VALUE && !b_values.contains(*v))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// How many per-identity values are worth testing in one run.
///
/// Each is a full replay of the flow, so this is the same quadratic cost the
/// skip experiment has, against a real application.
pub const MAX_IDENTITY_TESTS: usize = 4;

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

    #[test]
    fn a_redirect_on_success_is_the_same_outcome_as_a_page() {
        // A form POST that 302s on success is the common shape; calling that a
        // different outcome from 200 would make most flows untestable.
        assert!(same_outcome(200, 302));
        assert!(!same_outcome(200, 403));
        assert!(!same_outcome(403, 200));
    }

    #[test]
    fn a_flow_that_did_not_reproduce_names_the_step_that_failed() {
        let steps = vec![step("/a", "", 200, ""), step("/b", "", 200, "")];
        assert!(reproduced(&steps, &[200, 302]).is_ok());
        assert_eq!(reproduced(&steps, &[200, 403]), Err(1));
        // A step that never answered is a failure to reproduce, not a pass.
        assert_eq!(reproduced(&steps, &[200]), Err(1));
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
        // Clean replay: everything succeeded.
        let clean = vec![200, 200, 200, 200];
        // Without step 1, the rest still succeed: the order is not enforced.
        assert!(steps_after_still_worked(1, &clean, &[200, 0, 200, 200]));
        // Without step 1 the rest are refused: it is enforced.
        assert!(!steps_after_still_worked(1, &clean, &[200, 0, 403, 403]));
        // The last step has nothing after it, so there is nothing to conclude.
        assert!(!steps_after_still_worked(3, &clean, &[200, 200, 200, 0]));
    }

    #[test]
    fn a_step_that_failed_in_the_clean_replay_proves_nothing_when_skipped() {
        // Step 2 was already failing before anything was skipped, so its
        // "success" without step 1 cannot mean the order is unenforced.
        let clean = vec![200, 200, 403, 200];
        assert!(!steps_after_still_worked(1, &clean, &[200, 0, 403, 200]));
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
        let client = probe::build_client_keeping_origin(ClientOpts {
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
        })
        .ok_or(Stopped::Unanswered)?;
        Ok(Self {
            client,
            steps,
            fresh: HashMap::new(),
        })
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
        let url = substitute(&s.url, &links, &self.fresh);
        let origin = crate::verify::origin_of(&url);
        if origin != crate::verify::origin_of(&s.url) {
            return Err(Stopped::LeftOrigin {
                step: i,
                to: origin.unwrap_or(url),
            });
        }
        let body = substitute(&s.body, &links, &self.fresh);
        let headers: Vec<(String, String)> = s
            .headers
            .iter()
            .filter(|(k, _)| replayable_header(k))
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
/// Returns the status of every step, `0` for the omitted one.
async fn replay(p: &FlowParams, skip: Option<usize>) -> Result<Vec<u16>, Stopped> {
    let mut run = Replay::new(p, &p.steps)?;
    let mut statuses = vec![0u16; p.steps.len()];
    for (i, status) in statuses.iter_mut().enumerate() {
        if Some(i) != skip {
            *status = run.send(i).await?.status;
        }
    }
    Ok(statuses)
}

/// What a replay of one identity's steps came to: the status of each, every value each
/// produced, and the body of each.
type Values = (Vec<u16>, HashMap<(usize, String), String>, Vec<String>);

/// Replay a flow and return both its statuses and every value each step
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
    let mut statuses = Vec::new();
    let mut bodies = Vec::new();
    for i in 0..steps.len() {
        let r = run.send(i).await?;
        statuses.push(r.status);
        bodies.push(r.body);
        // Poison the one value under test, so every later step that correlates
        // against it carries the other identity's object instead of its own.
        if let Some((step, key, value)) = swap
            && step == i
        {
            run.fresh.insert((i, key.to_string()), value.to_string());
        }
    }
    Ok((statuses, run.fresh, bodies))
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
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label} is UNTESTABLE: replaying it unchanged from a fresh session diverged at \
                 step {} ({} {}), which answered {} where the recording saw {}. Every experiment \
                 below it would be measuring the broken replay rather than the application, so \
                 none were run. Usually this is a value the recording carried that is not \
                 re-derivable from the responses: a token in a header the capture did not record, \
                 or a step performed outside the browser.",
                bad + 1,
                p.steps[bad].method,
                p.steps[bad].url,
                clean.get(bad).copied().unwrap_or(0),
                p.steps[bad].status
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
    let replays = 1 + (p.steps.len() - 1).min(MAX_SKIP_TESTS);
    let _ = tx.send(json!({
        "type": "log",
        "message": format!(
            "this will replay the flow {replays} time(s) in total, the control plus one per step \
             tested for being skippable, and every request in every replay is a real change on \
             the application. If the recording is a checkout, that is {replays} checkouts. There \
             is no version of this experiment that asks the question without doing so."
        )
    }));

    let mut found = 0i64;

    // Experiment one: leave a step out.
    let last = p.steps.len() - 1;
    for k in 0..last.min(MAX_SKIP_TESTS) {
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
        if !steps_after_still_worked(k, &clean, &variant) {
            continue;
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
    let twice = replay_with_repeat(&p).await;
    if let Err(stopped) = &twice {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label}: whether its final step is accepted twice was not tested: {stopped}."
            )
        }));
    }
    if let Ok(twice) = twice
        && class(twice.0) == 2
        && class(twice.1) == 2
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
            p.steps[last].method, p.steps[last].url, twice.0, twice.1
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
                bad + 1
            )
        }));
        return 0;
    }
    let (b_status, b_vals, _) = match replay_values(p, &p.other_steps, None).await {
        Ok(ran) => ran,
        Err(stopped) => {
            not_run("second", stopped);
            return 0;
        }
    };
    if let Err(bad) = reproduced(&p.other_steps, &b_status) {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label}: the second user's recording did not replay (diverged at step {}), so \
                 the cross-identity experiment was not run.",
                bad + 1
            )
        }));
        return 0;
    }

    // Only values a later step actually reads. Swapping anything else is a
    // no-op that would report as an untested "accepted".
    let candidates: Vec<_> = per_identity_values(&a_vals, &b_vals)
        .into_iter()
        .filter(|(step, key, _, _)| is_consumed(&p.other_steps, *step, key))
        .collect();
    let a_only = only_in_a(&a_vals, &b_vals);
    if candidates.is_empty() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{label}: the two users' runs produced no differing values, so this flow exposes \
                 no per-identity object reference to swap. Nothing to test."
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
        let (sw_status, _, sw_bodies) =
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
        // It has to be accepted exactly where the second user's own run was.
        if reproduced(&p.other_steps, &sw_status).is_err() {
            continue;
        }
        // And the answer has to carry something that belongs to the first user.
        // Acceptance alone proves only acceptance: the application may have
        // ignored the id, or quietly fallen back to the caller's own object.
        let corroboration = sw_bodies
            .iter()
            .skip(step)
            .find_map(|b| a_only.iter().find(|v| b.contains(*v)).cloned());
        let Some(evidence) = corroboration else {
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
             value that appeared only in the first user's run. So the second user did not merely \
             have their request accepted, they were handed the first user's object. The flow \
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
        let msg = if accepted_without_evidence.is_empty() {
            format!(
                "{label}: {} per-identity value(s) were swapped between the two users and \
                 every one was refused. Object authorization holds inside this flow.",
                tried - untested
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
/// Returns the two statuses of that final step.
async fn replay_with_repeat(p: &FlowParams) -> Result<(u16, u16), Stopped> {
    let mut run = Replay::new(p, &p.steps)?;
    let last = p.steps.len() - 1;
    for i in 0..last {
        run.send(i).await?;
    }
    let first = run.send(last).await?.status;
    // Same session, same body, immediately again.
    Ok((first, run.send(last).await?.status))
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// A loopback listener that answers every request with `reply` and keeps the
    /// request heads it read.
    fn listener(reply: String) -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).to_ascii_lowercase());
                let _ = s.write_all(reply.as_bytes());
            }
        });
        (port, seen)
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
                "headers": [["X-Api-Key", "recorded-key"]],
                "status": 302,
            }],
            "timeout_ms": 5000,
        }))
        .unwrap();
        p.egress = transport::Egress::Direct;

        let statuses = replay(&p, None).await.expect("the replay ran");

        assert!(
            b_seen.lock().unwrap().is_empty(),
            "another origin got the recorded header: {:?}",
            b_seen.lock().unwrap()
        );
        assert_eq!(statuses, vec![302]);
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
        assert_eq!(replay(&p, None).await.unwrap(), [200, 200]);
        assert!(a_seen.lock().unwrap()[1].starts_with("post /fresh2"));
    }
}
