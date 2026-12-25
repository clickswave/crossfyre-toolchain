//! `extract_saved`: what a body `send_http_request` saved says about an API, without the
//! body. A single-page app keeps its endpoints and operations in bundles of hundreds of
//! kilobytes, and only the matches need to reach the model.
//!
//! A save is read only while the origin it came from is in the loaded scope file, as a
//! scan of another engagement's target is not shown (see `kept`).

use super::{in_range, parse_args, result_size};
use crate::core::{Done, Mcp, Reason, Refusal};
use crate::untrusted::{self, RESULT_CAP};
use crate::{redact, saved};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// What can be asked for, in the order it is returned.
const KINDS: [&str; 4] = ["urls", "paths", "graphql", "keys"];

/// The most characters of one match returned.
const MATCH_CAP: usize = 500;
const PATTERN_MAX: usize = 300;

/// How far a caller's pattern is run over a save. Its time can grow with the square of the
/// text, as `a+b|a` over a run of `a` does, and a search cannot be stopped once it has
/// begun, so each search is given at most `window` bytes past where the last match ended,
/// and the run stops between searches after `time` or `matches` matches. A match is
/// looked for within `window` bytes, so one longer than that is cut at its end.
struct Bounds {
    time: Duration,
    matches: usize,
    window: usize,
}

const PATTERN_BOUNDS: Bounds = Bounds {
    time: Duration::from_secs(5),
    matches: 100_000,
    window: 64 << 10,
};

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:https?|wss?)://[^\s"'`<>\\^{}|]{1,2000}"#).expect("url pattern")
});

/// A quoted string that starts with one `/` and something after it.
static PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`](/[A-Za-z0-9_$~@{.:-][^"'`\s<>\\]{0,500})["'`]"#).expect("path pattern")
});

/// An operation or fragment as written, or as a compiled document keeps it.
static GRAPHQL: LazyLock<[Regex; 3]> = LazyLock::new(|| {
    let ws = r"(?:\s|\\n|\\t)";
    [
        Regex::new(&format!(
            r"\b(query|mutation|subscription){ws}+([A-Za-z_][A-Za-z0-9_]{{0,100}}){ws}*[({{@]"
        )),
        Regex::new(&format!(
            r"\b(fragment){ws}+([A-Za-z_][A-Za-z0-9_]{{0,100}}){ws}+on{ws}+[A-Za-z_]"
        )),
        Regex::new(
            r#""?operation"?\s*:\s*"(query|mutation|subscription)"\s*,\s*"?name"?\s*:\s*\{\s*"?kind"?\s*:\s*"Name"\s*,\s*"?value"?\s*:\s*"([A-Za-z_][A-Za-z0-9_]{0,100})""#,
        ),
    ]
    .map(|r| r.expect("graphql pattern"))
});

/// A quoted member name followed by a colon: every key of a JSON body, and the quoted
/// ones of a script's objects.
static KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["']([A-Za-z_$][A-Za-z0-9_$.-]{0,100})["']\s*:"#).expect("key pattern")
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    saved_id: String,
    #[serde(default)]
    kinds: Option<Vec<String>>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    limit: Option<u64>,
}

/// Each distinct match, in the order first seen.
#[derive(Default)]
struct Found {
    seen: HashSet<String>,
    list: Vec<String>,
}

impl Found {
    fn add(&mut self, m: &str) {
        let m = m.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']']);
        if !m.is_empty() && self.seen.insert(m.to_string()) {
            self.list.push(m.to_string());
        }
    }
}

/// Each match of `re` in `text` within `bounds`, its first group when that took part, and
/// why it stopped before the end of the text, if it did.
fn run_pattern(re: &Regex, text: &str, bounds: &Bounds, f: &mut Found) -> Option<&'static str> {
    let started = Instant::now();
    let (mut at, mut matches) = (0, 0);
    // Half a window on from `at`, for a window that ends before the text does.
    let half_on = |at: usize| {
        let mut on = at + bounds.window / 2;
        while !text.is_char_boundary(on) {
            on += 1;
        }
        on
    };
    while at <= text.len() {
        if matches >= bounds.matches {
            return Some("matches");
        }
        if started.elapsed() >= bounds.time {
            return Some("time");
        }
        let mut end = (at + bounds.window).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let Some(c) = re.captures_at(&text[..end], at) else {
            if end == text.len() {
                return None;
            }
            // Nothing in this window: on by half of it, so a match that began in its second
            // half and ran past it is looked for again whole.
            at = half_on(at);
            continue;
        };
        let whole = c.get(0).expect("a match");
        // A match that reaches the window's end may run on past it, and one that ends before
        // it may be the short form of one that does, its optional tail or longer alternative
        // not fitting in the window. So one that reaches the end, or begins in the window's
        // second half, is looked for again in a window that begins where it does, or half a
        // window on when that comes first. Only one longer than half a window can be given
        // short.
        if end < text.len()
            && whole.start() > at
            && (whole.end() == end || whole.start() >= half_on(at))
        {
            at = whole.start().min(half_on(at));
            continue;
        }
        matches += 1;
        f.add(c.get(1).unwrap_or(whole).as_str());
        at = whole.end();
        if whole.is_empty() {
            at += text[at..].chars().next().map_or(1, char::len_utf8);
        }
    }
    None
}

/// What `text` holds of each of `kinds` and of `pattern`, with why the pattern stopped
/// before the end of the text, if it did.
fn extract(
    text: &str,
    kinds: &[&str],
    pattern: Option<&Regex>,
    bounds: &Bounds,
) -> (Vec<(&'static str, Found)>, Option<&'static str>) {
    let mut out: Vec<(&'static str, Found)> = Vec::new();
    for kind in KINDS.iter().filter(|k| kinds.contains(k)) {
        let mut f = Found::default();
        match *kind {
            "urls" => URL.find_iter(text).for_each(|m| f.add(m.as_str())),
            "paths" => PATH.captures_iter(text).for_each(|c| f.add(&c[1])),
            "graphql" => {
                for re in GRAPHQL.iter() {
                    for c in re.captures_iter(text) {
                        f.add(&format!("{} {}", &c[1], &c[2]));
                    }
                }
            }
            _ => KEY.captures_iter(text).for_each(|c| f.add(&c[1])),
        }
        out.push((kind, f));
    }
    let mut stopped = None;
    if let Some(re) = pattern {
        let mut f = Found::default();
        stopped = run_pattern(re, text, bounds, &mut f);
        out.push(("pattern", f));
    }
    (out, stopped)
}

pub(crate) async fn extract_saved(mcp: &Mcp, args: &Value) -> Result<Done, Refusal> {
    let a: Args = parse_args(args)?;
    if !saved::id_ok(&a.saved_id) {
        return Err(Refusal::invalid(
            "saved_id is the id send_http_request returned for a save_to: a label, - and \
             eight hex digits",
        ));
    }
    let offset = in_range("offset", a.offset.unwrap_or(0), 0, 1_000_000)? as usize;
    let limit = in_range("limit", a.limit.unwrap_or(200), 1, 1000)? as usize;
    let pattern = match &a.pattern {
        Some(p) if p.is_empty() || p.chars().count() > PATTERN_MAX => {
            return Err(Refusal::invalid(format!(
                "pattern is 1 to {PATTERN_MAX} characters"
            )));
        }
        Some(p) => Some(
            RegexBuilder::new(p)
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 22)
                .build()
                .map_err(|e| {
                    Refusal::invalid(format!(
                        "pattern is not a regular expression this server reads: {}",
                        untrusted::clean(&e.to_string(), 300)
                    ))
                })?,
        ),
        None => None,
    };
    let kinds: Vec<&'static str> = match &a.kinds {
        Some(asked) => {
            let mut kinds = Vec::new();
            for k in asked {
                let Some(kind) = KINDS.iter().find(|x| **x == k) else {
                    return Err(Refusal::invalid(format!(
                        "kinds holds {}; each is one of {}",
                        untrusted::clean(k, 40),
                        KINDS.join(", ")
                    )));
                };
                kinds.push(*kind);
            }
            kinds
        }
        None if pattern.is_some() => Vec::new(),
        None => KINDS.to_vec(),
    };
    if kinds.is_empty() && pattern.is_none() {
        return Err(Refusal::invalid("give kinds, a pattern, or both"));
    }

    let not_found = || {
        Refusal::new(
            Reason::NotFound,
            format!(
                "No body is saved as {} for a destination in this scope file. \
                 send_http_request with save_to saves one.",
                a.saved_id
            ),
        )
    };
    let dir = mcp.dir.clone();
    let id = a.saved_id.clone();
    let (body, about) = tokio::task::spawn_blocking(move || saved::read_body(&dir, &id))
        .await
        .ok()
        .flatten()
        .ok_or_else(not_found)?;
    let origin = about["origin"].as_str().unwrap_or_default();
    if !crate::kept::in_scope(mcp, origin) {
        return Err(not_found());
    }
    let bytes = body.len();
    let (found, stopped) = tokio::task::spawn_blocking(move || {
        let text = String::from_utf8_lossy(&body);
        extract(&text, &kinds, pattern.as_ref(), &PATTERN_BOUNDS)
    })
    .await
    .map_err(|_| Refusal::new(Reason::NotFound, "the saved body could not be read"))?;

    let stopped = stopped.map(|why| match why {
        "time" => format!(
            "the pattern was stopped after {} seconds, before the end of the save; its \
             matches are those found until then",
            PATTERN_BOUNDS.time.as_secs()
        ),
        _ => format!(
            "the pattern was stopped at {} matches, before the end of the save",
            PATTERN_BOUNDS.matches
        ),
    });
    let redact = mcp.settings.redact;
    let shown: Vec<(&str, usize, Vec<String>)> = found
        .into_iter()
        .map(|(kind, f)| {
            let total = f.list.len();
            let page = f
                .list
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|m| {
                    let m = untrusted::clean(&m, MATCH_CAP).replace(['\n', '\t'], " ");
                    match (redact, kind) {
                        (false, _) => m,
                        (true, "urls") => redact::redact_url(&m),
                        (true, "paths") => redact::redact_path(&m),
                        (true, _) => redact::redact_text(&m),
                    }
                })
                .collect();
            (kind, total, page)
        })
        .collect();
    let build = |k: usize| {
        let mut td = Map::new();
        td.insert("untrusted".into(), json!(true));
        let mut totals = Map::new();
        let mut more = false;
        for (kind, total, page) in &shown {
            let page = &page[..page.len().min(k)];
            more |= offset + page.len() < *total;
            td.insert((*kind).into(), json!(page));
            totals.insert((*kind).into(), json!(total));
        }
        let mut value = json!({
            "saved_id": a.saved_id,
            "bytes": bytes,
            "totals": totals,
            "more": more,
            "target_data": td,
        });
        if let Some(why) = &stopped {
            value["pattern_stopped"] = json!(why);
        }
        let counts: Vec<String> = shown
            .iter()
            .map(|(kind, total, _)| format!("{total} {kind}"))
            .collect();
        let summary = format!(
            "{}, {bytes} bytes: {} distinct; up to {k} of each from offset {offset} shown{}{}.",
            a.saved_id,
            counts.join(", "),
            if more {
                "; pass offset, or narrow with kinds or pattern, for the rest"
            } else {
                ""
            },
            match &stopped {
                Some(why) => format!("; {why}"),
                None => String::new(),
            }
        );
        (summary, value)
    };
    let mut k = limit;
    let (summary, value) = loop {
        let (summary, value) = build(k);
        if k <= 1 || result_size(&summary, &value) <= RESULT_CAP {
            break (summary, value);
        }
        k -= (k / 10).max(1);
    };
    Ok(Done { value, summary })
}

#[cfg(test)]
mod unit {
    use super::*;

    fn of(text: &str, kind: &str) -> Vec<String> {
        extract(text, &[kind], None, &PATTERN_BOUNDS)
            .0
            .remove(0)
            .1
            .list
    }

    #[test]
    fn a_bundle_gives_its_urls_paths_operations_and_keys() {
        let js = r#"var a="https://api.example.test/v2/orgs?x=1",b='wss://rt.example.test/socket';
fetch("/api/v1/orgs/"+id+"/members"),fetch(`/graphql`),c="/",d="//cdn.example.test/x.js";
const Q=gql`
  query GetOrgs($first: Int) { orgs(first: $first) { ...OrgFields } }
  fragment OrgFields on Org { id name }
`,M="mutation DeleteOrg($id: ID!) {\n deleteOrg(id: $id) }";
const D={kind:"Document",definitions:[{kind:"OperationDefinition",operation:"query",name:{kind:"Name",value:"Viewer"}}]};
var cfg={"apiKey":"k","sentry.dsn":1,'x-client':2},t="query string is long",u="see https://docs.example.test/a).";
"#;
        assert_eq!(
            of(js, "urls"),
            [
                "https://api.example.test/v2/orgs?x=1",
                "wss://rt.example.test/socket",
                "https://docs.example.test/a"
            ]
        );
        assert_eq!(of(js, "paths"), ["/api/v1/orgs/", "/members", "/graphql"]);
        assert_eq!(
            of(js, "graphql"),
            [
                "query GetOrgs",
                "mutation DeleteOrg",
                "fragment OrgFields",
                "query Viewer"
            ]
        );
        assert_eq!(of(js, "keys"), ["apiKey", "sentry.dsn", "x-client"]);
    }

    #[test]
    fn a_pattern_gives_its_first_group_or_the_whole_match() {
        let text = "AIzaSyA1 AIzaSyB2 AIzaSyA1 token=abc token=def";
        let re = Regex::new(r"AIza\w+").unwrap();
        let (got, stopped) = extract(text, &[], Some(&re), &PATTERN_BOUNDS);
        assert_eq!(got[0].0, "pattern");
        assert_eq!(got[0].1.list, ["AIzaSyA1", "AIzaSyB2"]);
        assert_eq!(stopped, None);
        let re = Regex::new(r"token=(\w+)").unwrap();
        assert_eq!(
            extract(text, &[], Some(&re), &PATTERN_BOUNDS).0[0].1.list,
            ["abc", "def"]
        );
    }

    /// The pattern's matches are found across windows: one that runs past a window's end
    /// is found whole in the next, and an empty one moves the search on.
    #[test]
    fn a_pattern_finds_matches_across_its_windows() {
        let small = Bounds {
            window: 16,
            ..PATTERN_BOUNDS
        };
        let text = format!(
            "{}key=abcdefgh;é{}key=ijklmnop;",
            "x".repeat(10),
            "y".repeat(40)
        );
        let re = Regex::new(r"key=(\w+);").unwrap();
        let (got, stopped) = extract(&text, &[], Some(&re), &small);
        assert_eq!(got[0].1.list, ["abcdefgh", "ijklmnop"]);
        assert_eq!(stopped, None);
        let re = Regex::new(r"z*").unwrap();
        let (_, stopped) = extract("ééé", &[], Some(&re), &small);
        assert_eq!(stopped, None);
    }

    /// A match that reaches a window's end may run on past it. It is looked for again from
    /// where it begins and given whole, not cut where the window happened to end. Only one
    /// longer than a window is cut.
    #[test]
    fn a_match_that_reaches_a_windows_end_is_given_whole() {
        let small = Bounds {
            window: 16,
            ..PATTERN_BOUNDS
        };
        let re = Regex::new(r"key=(\w+)").unwrap();
        let text = format!("{}key=abcdefgh {}", "x".repeat(10), "y".repeat(40));
        let (got, stopped) = extract(&text, &[], Some(&re), &small);
        assert_eq!(got[0].1.list, ["abcdefgh"]);
        assert_eq!(stopped, None);
        let text = format!("{}key={} ", "x".repeat(10), "a".repeat(40));
        let (got, _) = extract(&text, &[], Some(&re), &small);
        assert_eq!(got[0].1.list, ["a".repeat(12)]);
    }

    /// A match whose optional tail, or longer alternative, runs past a window's end is given
    /// with it, not in the short form that fits the window.
    #[test]
    fn a_match_whose_longer_form_crosses_a_windows_end_is_given_in_it() {
        let small = Bounds {
            window: 32,
            ..PATTERN_BOUNDS
        };
        let text = format!("{}/a/orgs?page=12 {}", " ".repeat(20), "y".repeat(60));
        for pattern in [
            r"/a/[a-z]+(?:\?[a-z]+=[0-9]+)?",
            r"/a/[a-z]+\?page=[0-9]+|/a/[a-z]+",
        ] {
            let re = Regex::new(pattern).unwrap();
            let (got, stopped) = extract(&text, &[], Some(&re), &small);
            assert_eq!(got[0].1.list, ["/a/orgs?page=12"], "{pattern}");
            assert_eq!(stopped, None);
        }
    }

    /// A pattern whose time grows with the square of the text is stopped, with the
    /// matches found until then and why it stopped. Without a bound, `a+b|a` over 256 KiB
    /// of `a` runs for about a minute.
    #[test]
    fn a_slow_pattern_is_stopped_with_what_it_found() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let text = "a".repeat(256 << 10);
            let re = Regex::new("a+b|a").unwrap();
            let bounds = Bounds {
                time: Duration::from_millis(300),
                ..PATTERN_BOUNDS
            };
            let _ = tx.send(extract(&text, &[], Some(&re), &bounds));
        });
        let (got, stopped) = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the pattern was not stopped");
        assert_eq!(stopped, Some("time"));
        assert_eq!(got[0].1.list, ["a"]);

        let bounds = Bounds {
            matches: 3,
            ..PATTERN_BOUNDS
        };
        let re = Regex::new("a").unwrap();
        let (_, stopped) = extract("aaaa", &[], Some(&re), &bounds);
        assert_eq!(stopped, Some("matches"));
    }
}
