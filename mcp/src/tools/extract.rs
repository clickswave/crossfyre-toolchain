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

/// What can be asked for, in the order it is returned.
const KINDS: [&str; 4] = ["urls", "paths", "graphql", "keys"];

/// The most characters of one match returned.
const MATCH_CAP: usize = 500;
const PATTERN_MAX: usize = 300;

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

fn extract(text: &str, kinds: &[&str], pattern: Option<&Regex>) -> Vec<(&'static str, Found)> {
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
    if let Some(re) = pattern {
        let mut f = Found::default();
        for c in re.captures_iter(text) {
            if let Some(m) = c.get(1).or_else(|| c.get(0)) {
                f.add(m.as_str());
            }
        }
        out.push(("pattern", f));
    }
    out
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
    let found = tokio::task::spawn_blocking(move || {
        let text = String::from_utf8_lossy(&body);
        extract(&text, &kinds, pattern.as_ref())
    })
    .await
    .map_err(|_| Refusal::new(Reason::NotFound, "the saved body could not be read"))?;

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
        let value = json!({
            "saved_id": a.saved_id,
            "bytes": bytes,
            "totals": totals,
            "more": more,
            "target_data": td,
        });
        let counts: Vec<String> = shown
            .iter()
            .map(|(kind, total, _)| format!("{total} {kind}"))
            .collect();
        let summary = format!(
            "{}, {bytes} bytes: {} distinct; up to {k} of each from offset {offset} shown{}.",
            a.saved_id,
            counts.join(", "),
            if more {
                "; pass offset, or narrow with kinds or pattern, for the rest"
            } else {
                ""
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
        extract(text, &[kind], None).remove(0).1.list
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
        let got = extract(text, &[], Some(&re));
        assert_eq!(got[0].0, "pattern");
        assert_eq!(got[0].1.list, ["AIzaSyA1", "AIzaSyB2"]);
        let re = Regex::new(r"token=(\w+)").unwrap();
        assert_eq!(extract(text, &[], Some(&re))[0].1.list, ["abc", "def"]);
    }
}
