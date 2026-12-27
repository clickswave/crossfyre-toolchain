//! A minimal, nuclei-compatible template executor (the template-compat mode).
//!
//! It parses a practical subset of the nuclei YAML schema (http protocol: method,
//! path with `{{BaseURL}}`, and `word`/`status`/`regex`/`size` matchers with
//! `matchers-condition`) and runs it against a target. Every match is confirmed by
//! re-issuing the request (the correctness pipeline's REPRODUCE step) before it is
//! returned, so transient responses do not become findings. A fuller DSL/OAST
//! implementation is the documented next step (docs/tier1-engines-plan.md s6).

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use transport::Client;

#[derive(Debug, Deserialize)]
pub struct Template {
    pub id: String,
    #[serde(default)]
    pub info: Info,
    #[serde(default, alias = "requests")]
    pub http: Vec<HttpReq>,
    /// The text it was read from, so that a scan taken up again can tell a template
    /// edited under the same id from the one it was planned with.
    #[serde(skip)]
    pub source: String,
}

impl Template {
    /// The template `text` holds, or why it is not one plessor runs.
    fn parse(text: &str) -> Result<Template, String> {
        let mut template: Template = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
        if let Some(why) = template.checks_nothing() {
            return Err(why);
        }
        if let Some(field) = unread_field(text) {
            return Err(format!(
                "it has `{field}`, which plessor does not read, so it would not be run as written"
            ));
        }
        template.source = text.to_string();
        Ok(template)
    }

    /// Why running it would say nothing of the target: it has no request, a request with no
    /// path, as one written in `raw` has, one judged by what an extractor finds, a matcher
    /// plessor cannot judge an answer by, or nothing that can match.
    fn checks_nothing(&self) -> Option<String> {
        if self.http.is_empty() {
            return Some("it has no request".to_string());
        }
        if self.http.iter().any(|h| h.path.is_empty()) {
            return Some(
                "a request of it has no `path`, and plessor reads no other form, `raw` included"
                    .to_string(),
            );
        }
        for h in &self.http {
            // A later request is sent what an `internal` one finds, and one with no matcher
            // matches when it finds something. Any other only adds to what a finding says.
            if h.extractors.iter().any(|e| e.internal)
                || (!h.extractors.is_empty() && h.matchers.is_empty() && !references_oob(h))
            {
                return Some(
                    "it depends on what an extractor finds, and plessor runs none".to_string(),
                );
            }
            if let Some(name) = h.unfilled() {
                return Some(format!(
                    "plessor does not fill {{{{{name}}}}} where a request of it has it"
                ));
            }
            if let Some(name) = h.empty_payload() {
                return Some(format!(
                    "its payload list {name:?} is empty, so no request of it would be sent"
                ));
            }
            let method = h.method.to_uppercase();
            if transport::Method::from_bytes(method.as_bytes()).is_err()
                || (method == "CONNECT" && !h.unsafe_raw)
            {
                return Some(format!("plessor does not send the method {:?}", h.method));
            }
            let unjudged = |m: &Matcher| m.unknown().or_else(|| m.unjudged());
            let why = if references_oob(h) {
                h.matchers.iter().find_map(Matcher::unknown)
            } else {
                h.matchers.iter().find_map(unjudged)
            };
            if why.is_some() {
                return why;
            }
        }
        (self.http.iter())
            .all(|h| h.matchers.is_empty() && !references_oob(h))
            .then(|| "it has no matcher, so nothing it is answered can match".to_string())
    }

    /// Whether it checks `cve`, as its `info.classification.cve-id` names one or a list.
    pub fn checks_cve(&self, cve: &str) -> bool {
        let named = |v: &serde_yaml::Value| v.as_str().is_some_and(|c| c.eq_ignore_ascii_case(cve));
        match &self.info.classification.cve_id {
            Some(serde_yaml::Value::Sequence(list)) => list.iter().any(named),
            Some(one) => named(one),
            None => false,
        }
    }

    /// The first of its paths that is not on the target whatever fills it in: one that
    /// does not begin `{{BaseURL}}` or `{{RootURL}}` and then `/` or end there. Anything
    /// else after the marker can still change the host.
    fn path_off_target(&self) -> Option<&str> {
        let mut paths = self.http.iter().flat_map(|h| &h.path);
        paths
            .find(|p| {
                ["{{BaseURL}}", "{{RootURL}}"]
                    .iter()
                    .filter_map(|marker| p.strip_prefix(marker))
                    .all(|rest| !rest.is_empty() && !rest.starts_with('/'))
            })
            .map(String::as_str)
    }

    /// What it reports is what anyone can reach: an exposed file or service, a panel, a
    /// misconfiguration, a default login, or a way past the login. A session of the scan's
    /// own would make that true of what only the session reaches.
    ///
    /// Its tags and its folder say so, whatever class its findings have: a panel that also
    /// runs code is a panel. One that names a bug to look for in what the scan can reach, as
    /// `cors` does, or says it logs in, is that and not an exposure.
    pub fn reports_what_anyone_reaches(&self) -> bool {
        let tags = tags_of(&self.info.tags);
        let any = |of: &[&str]| tags.iter().any(|t| of.contains(&t.as_str()));
        if any(&["unauth", "auth-bypass", "default-login"]) {
            return true;
        }
        if any(&["authenticated"]) || BUGS.iter().any(|(tag, _)| any(&[tag])) {
            return false;
        }
        any(&["exposure", "disclosure", "panel", "misconfig"])
            || ["exposures", "panels", "misconfigurations", "default-logins"]
                .contains(&self.info.metadata.category.as_str())
    }

    /// Some of what it checks is confirmed only by an out-of-band callback.
    pub fn needs_oob(&self) -> bool {
        self.http.iter().any(references_oob)
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct Info {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub description: String,
    /// nuclei-style comma-separated tags (`vuln,ssti,injection`). Read as the
    /// template's own declaration of what class of bug it finds, so consumers
    /// stop re-deriving that from the id: see `class_from_tags` below.
    #[serde(default)]
    pub tags: String,
    #[serde(default)]
    pub metadata: Meta,
    #[serde(default)]
    pub classification: Classification,
}

/// What the template is a check for, by public identifiers. Read loosely, as nuclei
/// writes `cve-id` as one or a list, so that neither keeps a template from loading.
#[derive(Debug, Deserialize, Default)]
pub struct Classification {
    #[serde(default, rename = "cve-id")]
    pub cve_id: Option<serde_yaml::Value>,
}

#[derive(Debug, Deserialize, Default)]
pub struct Meta {
    /// The pack directory the template belongs to; the fallback class when a
    /// template carries no tags.
    #[serde(default)]
    pub category: String,
    /// The product the template is about, as its CPE names it, which toolmark names it by.
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    /// The product cannot be seen from outside, so toolmark has no signature for it.
    #[serde(default)]
    pub unseen: bool,
}

#[derive(Debug, Deserialize)]
pub struct HttpReq {
    #[serde(default = "default_method")]
    pub method: String,
    #[serde(default)]
    pub path: Vec<String>,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    #[serde(default = "default_or", rename = "matchers-condition")]
    pub matchers_condition: String,
    /// Named payload lists substituted into `{{name}}` placeholders in the path
    /// (active fuzzing: LFI, traversal, injection wordlists, ...). We generate a
    /// capped cartesian product across referenced lists.
    #[serde(default)]
    pub payloads: std::collections::HashMap<String, Vec<String>>,
    /// nuclei attack mode (informational here; we always do a capped cartesian).
    #[serde(default)]
    // populated but not read yet; kept so the struct still mirrors its config
    #[allow(dead_code)]
    pub attack: String,
    /// Request headers (name -> value). Payload/OOB placeholders in values are
    /// substituted like the path, so header-based checks (a forged Authorization,
    /// a Content-Type for a body) are expressible.
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    /// Optional request body for POST/PUT/PATCH. Supports `{{payload}}` and OOB
    /// placeholder substitution, so JSON/XML/form injection checks work.
    #[serde(default)]
    pub body: Option<String>,
    /// Send the request-target verbatim over a raw socket instead of through
    /// reqwest, so `.`/`%2e` dot-segments are NOT normalised away client-side.
    /// Required for path-traversal probes whose bypass depends on the server
    /// doing the normalisation (e.g. CVE-2021-41773). nuclei's `unsafe`.
    #[serde(default, rename = "unsafe")]
    pub unsafe_raw: bool,
    /// Never run: see [`Template::checks_nothing`] for the ones a template cannot do without.
    #[serde(default)]
    pub extractors: Vec<Extractor>,
}

#[derive(Debug, Deserialize)]
pub struct Extractor {
    /// What it finds is for a later request.
    #[serde(default)]
    pub internal: bool,
}

impl HttpReq {
    /// The first name in it that a template expects filled in and that would be sent, or
    /// looked for, as written. plessor fills the target in a path, and payloads wherever
    /// something is sent, and nothing in the value of a payload.
    fn unfilled(&self) -> Option<String> {
        const TARGET: &[&str] = &["BaseURL", "RootURL", "Hostname"];
        const OTHERS: &[&str] = &[
            "Host", "Port", "Path", "File", "Scheme", "FQDN", "RDN", "DN", "SD", "TLD",
        ];
        static NAMED: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\{\{([A-Za-z_]\w*)\}\}").expect("the pattern compiles"));
        let payload = |name: &str| self.payloads.contains_key(name);
        let first = |text: &str, filled: &dyn Fn(&str) -> bool| {
            let mut names = NAMED.captures_iter(text).map(|c| c[1].to_string());
            names.find(|n| {
                let expected = TARGET.contains(&n.as_str())
                    || OTHERS.contains(&n.as_str())
                    || n.starts_with("randstr")
                    || payload(n);
                expected && !filled(n)
            })
        };
        let in_path = |n: &str| payload(n) || TARGET.contains(&n);
        let looked_for = |m: &Matcher| {
            let mut texts = m.words.iter().chain(&m.regex).chain(&m.dsl);
            texts.find_map(|t| first(t, &|_| false))
        };
        let mut sent_payloads = (self.payloads.iter())
            .filter(|(name, _)| self.sends_payload(name))
            .flat_map(|(_, values)| values);
        // An out-of-band request is judged by the callback alone.
        let judged_by: &[Matcher] = if references_oob(self) {
            &[]
        } else {
            &self.matchers
        };
        (self.path.iter().find_map(|p| first(p, &in_path)))
            .or_else(|| (self.headers.values().chain(&self.body)).find_map(|t| first(t, &payload)))
            .or_else(|| sent_payloads.find_map(|value| first(value, &|_| false)))
            .or_else(|| judged_by.iter().find_map(looked_for))
    }
}

impl HttpReq {
    /// Whether it sends the values of the payload list `name`.
    fn sends_payload(&self, name: &str) -> bool {
        let placeholder = format!("{{{{{name}}}}}");
        let mut texts = self
            .path
            .iter()
            .chain(self.headers.values())
            .chain(&self.body);
        texts.any(|t| t.contains(&placeholder))
    }

    /// The payload list it sends the values of and that has none.
    fn empty_payload(&self) -> Option<&str> {
        let mut empty = self.payloads.iter().filter(|(_, values)| values.is_empty());
        empty
            .find(|(name, _)| self.sends_payload(name))
            .map(|(name, _)| &**name)
    }
}

/// Max concrete requests generated from one path's payload expansion (safety cap
/// consistent with the distribution rate/fanout limits).
const MAX_PAYLOAD_REQUESTS: usize = 256;

/// Cap on WAF-evasion encodings tried per blocked request. Only reached under
/// evasive posture and only when the original request looked WAF-blocked, so it
/// does not multiply request volume on unprotected targets.
const MAX_EVASION_VARIANTS: usize = 8;

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Matcher {
    #[serde(rename = "type")]
    pub mtype: String,
    #[serde(default)]
    pub part: String,
    #[serde(default)]
    pub words: Vec<String>,
    #[serde(default)]
    pub regex: Vec<String>,
    #[serde(default)]
    pub status: Vec<u16>,
    #[serde(default)]
    pub size: Vec<usize>,
    /// nuclei-style dsl expressions (e.g. "status_code==200 && contains(body,'x')").
    #[serde(default)]
    pub dsl: Vec<String>,
    #[serde(default = "default_or")]
    pub condition: String,
    #[serde(default)]
    pub negative: bool,
}

impl Matcher {
    /// Why plessor does not know what it asks: its type, or a pattern that does not compile.
    fn unknown(&self) -> Option<String> {
        if !MATCHERS.contains(&self.mtype.as_str()) {
            return Some(format!("plessor runs no {:?} matcher", self.mtype));
        }
        self.regex.iter().find_map(|pattern| {
            let e = Regex::new(pattern).err()?;
            Some(format!("pattern {pattern:?} does not compile: {e}"))
        })
    }

    /// Why no answer could be judged by it: it lists nothing of its type, looks in a part
    /// plessor does not have, or holds an expression plessor cannot evaluate.
    fn unjudged(&self) -> Option<String> {
        let (empty, parts): (bool, &[&str]) = match self.mtype.as_str() {
            "status" => (self.status.is_empty(), &[]),
            "size" => (self.size.is_empty(), &["", "body"]),
            "word" => (self.words.is_empty(), PARTS),
            "regex" => (self.regex.is_empty(), PARTS),
            _ => (self.dsl.is_empty(), &[]),
        };
        if empty {
            return Some(format!("a {:?} matcher of it lists nothing", self.mtype));
        }
        if !parts.is_empty() && !parts.contains(&self.part.as_str()) {
            return Some(format!(
                "plessor has no part {:?} for a {:?} matcher",
                self.part, self.mtype
            ));
        }
        self.dsl.iter().find_map(|e| {
            let why = crate::dsl::unknown(e)?;
            let begins: String = e.chars().take(200).collect();
            Some(format!("expression {begins:?} cannot be evaluated: {why}"))
        })
    }
}

/// The parts of an answer a word or a pattern is looked for in; none given is the body.
const PARTS: &[&str] = &[
    "",
    "body",
    "header",
    "all_headers",
    "all",
    "raw",
    "response",
];

/// The first field of the template `text` that plessor does not read and that changes what
/// is sent or how an answer is judged, so that without it another check would be run.
fn unread_field(text: &str) -> Option<&'static str> {
    let template: serde_yaml::Value = serde_yaml::from_str(text).ok()?;
    let has = |v: &serde_yaml::Value, of: &[&'static str]| {
        let set = |field: &&str| v.get(*field).is_some_and(|v| v.as_bool() != Some(false));
        of.iter().copied().find(set)
    };
    let list = |v: &serde_yaml::Value, field: &str| {
        let items = v.get(field).and_then(|v| v.as_sequence());
        items.cloned().unwrap_or_default()
    };
    let mut requests = list(&template, "http");
    requests.extend(list(&template, "requests"));
    has(&template, &["flow", "variables"]).or_else(|| {
        requests.iter().find_map(|r| {
            has(r, &["raw", "fuzzing", "pre-condition"]).or_else(|| {
                let matchers = list(r, "matchers");
                (matchers.iter()).find_map(|m| has(m, &["encoding", "case-insensitive"]))
            })
        })
    })
}

fn default_method() -> String {
    "GET".to_string()
}
fn default_or() -> String {
    "or".to_string()
}

/// A confirmed template match.
pub struct Match {
    pub template_id: String,
    /// Canonical vulnerability class, from the template's own tags.
    pub class: String,
    pub name: String,
    pub severity: String,
    pub description: String,
    pub matched_at: String,
    /// What found it, to check it again with.
    pub proof: crate::proof::Proof,
}

struct Resp {
    status: u16,
    headers: String,
    body: String,
    /// The URL this response came from. Needed so a matcher can tell evidence
    /// from an echo: see `matches_one`.
    url: String,
}

const OOB_MARKERS: [&str; 2] = ["{{interactsh-url}}", "{{oast-url}}"];

fn references_oob(req: &HttpReq) -> bool {
    let in_str = |s: &str| OOB_MARKERS.iter().any(|m| s.contains(m));
    req.path.iter().any(|p| in_str(p))
        || req.payloads.values().flatten().any(|v| in_str(v))
        || req.body.as_deref().map(in_str).unwrap_or(false)
        || req.headers.values().any(|v| in_str(v))
}

/// Where a template's requests, or a replayed proof's, may go: the scan target's scheme,
/// host and port, and nowhere else.
///
/// The scan's credential goes with every request its client sends, whatever the host, and a
/// template's path is text put together with the target's URL. `https://other.example/` in
/// one leaves the target outright, and `{{BaseURL}}@other.example/`,
/// `{{BaseURL}}.other.example/` and a payload value pasted after `{{BaseURL}}` do it while
/// reading like the target. So each URL is judged whole, as it is about to be sent, by the
/// parser of the clients that send it.
pub(crate) struct Fence {
    origin: Option<String>,
    refused: std::sync::OnceLock<String>,
}

impl Fence {
    /// To the origin `url` is on.
    pub(crate) fn to(url: &str) -> Self {
        Self {
            origin: crate::verify::origin_of(url),
            refused: std::sync::OnceLock::new(),
        }
    }

    /// Whether `url` is on the origin. The first that is not is kept for [`Fence::refused`].
    fn admits(&self, url: &str) -> bool {
        let admitted = self.origin.is_some() && crate::verify::origin_of(url) == self.origin;
        if !admitted {
            self.refused.get_or_init(|| url.to_string());
        }
        admitted
    }

    /// The first URL that was not sent, for being anywhere else.
    pub(crate) fn refused(&self) -> Option<&str> {
        self.refused.get().map(String::as_str)
    }
}

/// What a template came to when it ran.
#[derive(Default)]
pub struct Ran {
    pub matches: Vec<Match>,
    /// A request of it got no answer, or was refused by what stands before the target, so
    /// finding nothing says nothing of the target.
    pub unanswered: bool,
    /// Its payloads make more requests of a path than [`MAX_PAYLOAD_REQUESTS`], and the rest
    /// were not sent.
    pub cut_short: bool,
}

/// Execute a template against `base` (e.g. "https://example.com"), which `fence` holds its
/// requests to, returning its confirmed matches. Response-based matchers are re-requested once
/// (reproduce); out-of-band (interactsh) requests are confirmed by an actual OAST callback.
/// `unsafe` requests go out over raw sockets by `raw`, the op's egress. Each match, and
/// each finding waiting on a callback, carries its proof, of a template from `pack`.
#[allow(clippy::too_many_arguments)]
pub async fn eval_template(
    client: &Client,
    base: &str,
    fence: &Fence,
    tmpl: &Template,
    oast: Option<&crate::oast::OastClient>,
    oob_reg: Option<&crate::oast::OastReg>,
    oob_queue: Option<&crate::inject::OobQueue>,
    evasive: bool,
    raw: &crate::rawhttp::Route,
    proof: &crate::proof::Ctx,
    pack: &str,
) -> Ran {
    let mut ran = Ran::default();
    for req in &tmpl.http {
        let method = req.method.to_uppercase();

        // Out-of-band request: only runnable when an OAST server is configured.
        if references_oob(req) {
            let (Some(oc), Some(reg), Some(q)) = (oast, oob_reg, oob_queue) else {
                continue;
            };
            // One correlation for the whole scan, a marker for this template.
            // Blocking six seconds here per out-of-band template was cheap next
            // to what the injector was doing, but it is the same mistake and it
            // is paid on every scan, so it goes the same way.
            let (host, marker) = oc.host_marked(reg);
            let mut sent = Vec::new();
            for raw_path in &req.path {
                let (variants, cut) = expand_request(req, raw_path, base, MAX_PAYLOAD_REQUESTS);
                ran.cut_short |= cut;
                for mut v in variants {
                    let mut kept = v.clone();
                    apply_oob(&mut kept, crate::proof::OAST_SLOT);
                    apply_oob(&mut v, &host);
                    if !fence.admits(&v.url) {
                        continue;
                    }
                    let answer = send_variant(client, raw, fence, &method, req.unsafe_raw, &v);
                    ran.unanswered |= answer.await.is_none_or(|r| refused(&r));
                    sent.push(sent_as(&method, &kept, req.unsafe_raw));
                }
            }
            if sent.is_empty() {
                continue;
            }
            {
                let base_desc = if tmpl.info.description.is_empty() {
                    tmpl.id.clone()
                } else {
                    tmpl.info.description.clone()
                };
                // Built now, released only if this template's marker calls back.
                let finding = cfx_finding::Finding::new(
                    "plessor",
                    &class_from_tags(&tmpl.info.tags, &tmpl.id, &tmpl.info.metadata.category),
                    if tmpl.info.name.is_empty() {
                        tmpl.id.clone()
                    } else {
                        tmpl.info.name.clone()
                    },
                    if tmpl.info.severity.is_empty() {
                        "high".to_string()
                    } else {
                        tmpl.info.severity.clone()
                    },
                    base,
                )
                .template(tmpl.id.clone())
                .describe(format!(
                    "{base_desc} Confirmed out-of-band: the target called back to a host only this \
                     scan knows, so the payload was processed."
                ))
                .build();
                let mut finding = finding;
                finding["proof"] = serde_json::json!(crate::proof::Proof::new(
                    proof,
                    pack,
                    crate::proof::Kind::Template,
                    &tmpl.id,
                    sent,
                    Vec::new(),
                    "and",
                    vec![crate::proof::Fired {
                        matcher: "callback".into(),
                        part: String::new(),
                        evidence: "the target called back to the out-of-band host".into(),
                    }],
                    0,
                    "",
                ));
                if let Ok(mut v) = q.lock() {
                    let needs = crate::inject::Needs::Callback;
                    v.push(crate::inject::PendingOob {
                        marker,
                        finding,
                        needs,
                    });
                }
            }
            continue;
        }

        // Response-based request.
        for raw_path in &req.path {
            let (variants, cut) = expand_request(req, raw_path, base, MAX_PAYLOAD_REQUESTS);
            ran.cut_short |= cut;
            for v in variants {
                // GENERATE + DETECT: issue the request. `unsafe` templates go over
                // the raw sender (verbatim request-target); everything else via
                // reqwest.
                let Some(r1) = send_variant(client, raw, fence, &method, req.unsafe_raw, &v).await
                else {
                    ran.unanswered = true;
                    continue;
                };

                // Pick the request that reproduces the finding. Normally that is
                // `v` itself. Under evasive posture, if `v` was WAF-blocked rather
                // than answered by the app, retry payload-encoding variants until
                // one clears the WAF and still matches - so a signature WAF cannot
                // mask the bug. `unsafe` (raw) templates are left to the raw-path
                // track; their evasion is byte-level, not payload-level.
                let (winner, evaded) = if matches_all(req, &r1) {
                    (v.clone(), false)
                } else if evasive && !req.unsafe_raw && resp_is_blocked(&r1) {
                    let mut chosen: Option<ReqVariant> = None;
                    for (mu, mb) in
                        adaptive::evasion::variants(&v.url, v.body.as_deref(), MAX_EVASION_VARIANTS)
                    {
                        let vv = ReqVariant {
                            url: mu,
                            headers: v.headers.clone(),
                            body: mb,
                        };
                        let Some(rr) = fetch(client, fence, &method, &vv).await else {
                            continue;
                        };
                        if matches_all(req, &rr) {
                            chosen = Some(vv);
                            break;
                        }
                    }
                    match chosen {
                        Some(vv) => (vv, true),
                        // An answer to a variant settles nothing: the application may read
                        // what is written there otherwise than what was blocked.
                        None => {
                            ran.unanswered = true;
                            continue;
                        }
                    }
                } else {
                    ran.unanswered |= refused(&r1);
                    continue;
                };

                // CONFIRM: re-issue the winning variant once; must match again.
                let Some(r2) =
                    send_variant(client, raw, fence, &method, req.unsafe_raw, &winner).await
                else {
                    ran.unanswered = true;
                    continue;
                };
                let Some(fired) = fired(req, &r2) else {
                    ran.unanswered |= refused(&r2);
                    continue;
                };

                let mut description = tmpl.info.description.clone();
                if evaded {
                    description.push_str(" (confirmed via WAF-evasion payload encoding)");
                }
                ran.matches.push(Match {
                    template_id: tmpl.id.clone(),
                    class: class_from_tags(&tmpl.info.tags, &tmpl.id, &tmpl.info.metadata.category),
                    name: if tmpl.info.name.is_empty() {
                        tmpl.id.clone()
                    } else {
                        tmpl.info.name.clone()
                    },
                    severity: if tmpl.info.severity.is_empty() {
                        "info".to_string()
                    } else {
                        tmpl.info.severity.clone()
                    },
                    description,
                    matched_at: winner.url.clone(),
                    proof: crate::proof::Proof::new(
                        proof,
                        pack,
                        crate::proof::Kind::Template,
                        &tmpl.id,
                        vec![sent_as(&method, &winner, req.unsafe_raw)],
                        req.matchers.clone(),
                        &req.matchers_condition,
                        fired,
                        r2.status,
                        &r2.body,
                    ),
                });
            }
        }
    }
    ran
}

/// What a proof's requests came to when they were sent again.
pub(crate) enum Again {
    /// The last answer met the proof's matchers: each that fired, and on what.
    Fired {
        fired: Vec<crate::proof::Fired>,
        status: u16,
        body: String,
    },
    /// The target answered, and the matchers did not hold.
    Quiet { status: u16, body: String },
    /// A request had no answer.
    Unreachable,
}

/// Send `requests` again in order, `raw` where a proof says it went raw, and judge the last
/// answer by `matchers` under `condition`, as the scan that found it did. None is sent
/// past `fence`.
pub(crate) async fn send_again(
    client: &Client,
    raw: &crate::rawhttp::Route,
    fence: &Fence,
    requests: &[crate::proof::Sent],
    matchers: &[Matcher],
    condition: &str,
) -> Again {
    let mut last = None;
    for sent in requests {
        let v = ReqVariant {
            url: sent.url.clone(),
            headers: sent.fields.clone(),
            body: sent.body.clone(),
        };
        match send_variant(client, raw, fence, &sent.method, sent.raw, &v).await {
            Some(answer) => last = Some(answer),
            None => return Again::Unreachable,
        }
    }
    let Some(answer) = last else {
        return Again::Unreachable;
    };
    match judge(matchers, condition, &answer) {
        Some(fired) => Again::Fired {
            fired,
            status: answer.status,
            body: answer.body,
        },
        None => Again::Quiet {
            status: answer.status,
            body: answer.body,
        },
    }
}

/// Send each of `requests` and keep no answer, as an out-of-band check's are judged by
/// whether the target calls back. False when none was answered. None is sent past `fence`.
pub(crate) async fn send_blind(
    client: &Client,
    raw: &crate::rawhttp::Route,
    fence: &Fence,
    requests: &[crate::proof::Sent],
) -> bool {
    let mut answered = false;
    for sent in requests {
        let v = ReqVariant {
            url: sent.url.clone(),
            headers: sent.fields.clone(),
            body: sent.body.clone(),
        };
        answered |= send_variant(client, raw, fence, &sent.method, sent.raw, &v)
            .await
            .is_some();
    }
    answered
}

/// `v`, sent with `method`, as a proof records it.
fn sent_as(method: &str, v: &ReqVariant, raw: bool) -> crate::proof::Sent {
    let mut fields = v.headers.clone();
    fields.sort();
    crate::proof::Sent {
        method: method.to_string(),
        url: v.url.clone(),
        fields,
        body: v.body.clone(),
        raw,
    }
}

fn substitute_oob(s: &str, host: &str) -> String {
    s.replace("{{interactsh-url}}", host)
        .replace("{{oast-url}}", host)
}

/// A concrete request produced by expanding one template request's payloads.
#[derive(Clone)]
struct ReqVariant {
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

/// Expand `{{BaseURL}}` in the path, then substitute any `{{payloadName}}`
/// placeholders (in the URL, the body, and header values) from `payloads`,
/// generating a capped cartesian product of concrete requests. A payload
/// referenced only in the body/headers (not the URL) is still expanded. Also says
/// whether `cap` left some out.
fn expand_request(
    req: &HttpReq,
    raw_path: &str,
    base: &str,
    cap: usize,
) -> (Vec<ReqVariant>, bool) {
    let headers0: Vec<(String, String)> = req
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let base_variant = ReqVariant {
        url: expand(raw_path, base),
        headers: headers0,
        body: req.body.clone(),
    };

    if req.payloads.is_empty() {
        return (vec![base_variant], false);
    }
    // A payload key matters if it is referenced anywhere in the request.
    let mut hay = base_variant.url.clone();
    if let Some(b) = &base_variant.body {
        hay.push(' ');
        hay.push_str(b);
    }
    for (k, v) in &base_variant.headers {
        hay.push(' ');
        hay.push_str(k);
        hay.push_str(v);
    }
    let mut referenced: Vec<(&String, &Vec<String>)> = req
        .payloads
        .iter()
        .filter(|(k, _)| hay.contains(&format!("{{{{{k}}}}}")))
        .collect();
    // In one order, so that what is left out is the same each time.
    referenced.sort();
    let cut = (referenced.iter())
        .try_fold(1usize, |n, (_, vals)| n.checked_mul(vals.len()))
        .is_none_or(|n| n > cap);
    let mut results = vec![base_variant];
    for (k, vals) in referenced {
        let placeholder = format!("{{{{{k}}}}}");
        let mut next = Vec::new();
        'outer: for cur in &results {
            for val in vals {
                let mut nv = cur.clone();
                nv.url = nv.url.replace(&placeholder, val);
                if let Some(b) = &mut nv.body {
                    *b = b.replace(&placeholder, val);
                }
                for (_, hv) in nv.headers.iter_mut() {
                    *hv = hv.replace(&placeholder, val);
                }
                next.push(nv);
                if next.len() >= cap {
                    break 'outer;
                }
            }
        }
        results = next;
    }
    (results, cut)
}

/// Substitute OOB (interactsh) markers with the OAST host across url/body/headers.
fn apply_oob(v: &mut ReqVariant, host: &str) {
    v.url = substitute_oob(&v.url, host);
    if let Some(b) = &mut v.body {
        *b = substitute_oob(b, host);
    }
    for (_, hv) in v.headers.iter_mut() {
        *hv = substitute_oob(hv, host);
    }
}

/// Issue a request over the raw sender (verbatim path, no dot-segment
/// normalisation) and adapt it to the same `Resp` the matchers expect.
/// Send a variant over the appropriate transport: the raw sender for `unsafe`
/// templates (verbatim request-target), reqwest otherwise.
async fn send_variant(
    client: &Client,
    raw: &crate::rawhttp::Route,
    fence: &Fence,
    method: &str,
    unsafe_raw: bool,
    v: &ReqVariant,
) -> Option<Resp> {
    if unsafe_raw {
        fetch_raw(raw, fence, method, v).await
    } else {
        fetch(client, fence, method, v).await
    }
}

/// True when a response looks like a WAF/anti-bot challenge or block rather than
/// the app's own answer, so a payload-encoding retry is warranted.
fn resp_is_blocked(r: &Resp) -> bool {
    adaptive::challenge::detect(
        r.status,
        |n| {
            r.headers.lines().find_map(|l| {
                l.split_once(':').and_then(|(k, val)| {
                    k.trim()
                        .eq_ignore_ascii_case(n)
                        .then(|| val.trim().to_string())
                })
            })
        },
        &r.body,
    )
    .is_challenge()
}

/// True when `r`, which did not match, is not the application's answer to what was asked:
/// a rate limit or an outage that outlasted the retries, or a WAF's block.
fn refused(r: &Resp) -> bool {
    matches!(r.status, 429 | 503) || resp_is_blocked(r)
}

async fn fetch_raw(
    raw: &crate::rawhttp::Route,
    fence: &Fence,
    method: &str,
    v: &ReqVariant,
) -> Option<Resp> {
    if !fence.admits(&v.url) {
        return None;
    }
    let r = crate::rawhttp::send(crate::rawhttp::RawReq {
        method,
        url: &v.url,
        headers: &v.headers,
        body: v.body.clone(),
        timeout: std::time::Duration::from_secs(10),
        route: raw,
    })
    .await?;
    Some(Resp {
        status: r.status,
        headers: r.headers,
        body: r.body,
        url: v.url.clone(),
    })
}

async fn fetch(client: &Client, fence: &Fence, method: &str, v: &ReqVariant) -> Option<Resp> {
    if !fence.admits(&v.url) {
        return None;
    }
    // Rate-limit resilience: a busy or WAF/edge-fronted target answers a burst of
    // template requests with 429/503. Without a retry, the later templates in a
    // scan silently miss (false negatives). Retry with backoff (honoring a small
    // Retry-After) so detection is not a function of how fast we happened to scan.
    let method = transport::Method::from_bytes(method.as_bytes()).ok()?;
    let mut attempt: u32 = 0;
    loop {
        let mut rb = client.request(method.clone(), &v.url);
        for (k, val) in &v.headers {
            rb = rb.header(k.as_str(), val.as_str());
        }
        if let Some(b) = &v.body {
            rb = rb.body(b.clone());
        }
        let cap = transport::limit::admit_url(&v.url).await;
        match transport::limit::carry(rb, &cap).send().await {
            Ok(r) => {
                let status = r.status().as_u16();
                if (status == 429 || status == 503) && attempt < 5 {
                    let wait = retry_after_ms(r.headers(), attempt);
                    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
                    attempt += 1;
                    continue;
                }
                let mut headers = String::new();
                for (k, vv) in r.headers().iter() {
                    headers.push_str(k.as_str());
                    headers.push_str(": ");
                    headers.push_str(vv.to_str().unwrap_or(""));
                    headers.push('\n');
                }
                let body = crate::engine::read_body_capped(r).await;
                return Some(Resp {
                    status,
                    headers,
                    body,
                    url: v.url.clone(),
                });
            }
            Err(_) => {
                // Transient connection error: one or two quick retries.
                if attempt < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        300 * (attempt as u64 + 1),
                    ))
                    .await;
                    attempt += 1;
                    continue;
                }
                return None;
            }
        }
    }
}

/// Backoff for a 429/503: honor a small integer `Retry-After`, else exponential
/// (0.4s, 0.8s, 1.6s, 3.2s, capped at 4s).
fn retry_after_ms(headers: &reqwest::header::HeaderMap, attempt: u32) -> u64 {
    if let Some(secs) = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return (secs * 1000).clamp(200, 5000);
    }
    (400u64 << attempt.min(4)).min(4000)
}

fn matches_all(req: &HttpReq, resp: &Resp) -> bool {
    fired(req, resp).is_some()
}

/// When `req`'s matchers say `resp` matches, each matcher that held and what it held on;
/// None when they do not.
fn fired(req: &HttpReq, resp: &Resp) -> Option<Vec<crate::proof::Fired>> {
    judge(&req.matchers, &req.matchers_condition, resp)
}

/// [`fired`] for `matchers` under `condition`, as a replay of a proof judges.
fn judge(matchers: &[Matcher], condition: &str, resp: &Resp) -> Option<Vec<crate::proof::Fired>> {
    if matchers.is_empty() {
        return None;
    }
    let cond_and = condition.to_lowercase() != "or";
    let mut fired = Vec::new();
    let mut all = true;
    for m in matchers {
        let mut matched = matches_one(m, resp);
        if m.negative {
            matched = !matched;
        }
        if matched {
            fired.push(crate::proof::Fired {
                matcher: m.mtype.clone(),
                part: m.part.clone(),
                evidence: evidence_of(m, resp),
            });
        } else {
            all = false;
        }
    }
    let matches = if cond_and { all } else { !fired.is_empty() };
    matches.then_some(fired)
}

/// What `m`, which held on `resp`, held on: the status or size it saw, the words it
/// found, the text each pattern matched, or the expressions that held. A negative
/// matcher held on what was not there.
fn evidence_of(m: &Matcher, resp: &Resp) -> String {
    if m.negative {
        return "not present".to_string();
    }
    let hay = part_text(&m.part, resp);
    match m.mtype.as_str() {
        "status" => format!("status {}", resp.status),
        "size" => format!("size {}", resp.body.len()),
        "word" => {
            let header_part = matches!(m.part.as_str(), "header" | "all_headers");
            let hay = if header_part { hay.to_lowercase() } else { hay };
            m.words
                .iter()
                .filter(|w| {
                    if header_part {
                        hay.contains(&w.to_lowercase())
                    } else {
                        hay.contains(w.as_str())
                    }
                })
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        }
        "regex" => m
            .regex
            .iter()
            .filter_map(|p| {
                Regex::new(p)
                    .ok()?
                    .find(&hay)
                    .map(|f| f.as_str().to_string())
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "dsl" => m.dsl.join(" && "),
        _ => String::new(),
    }
}

/// Does this response simply echo the requested path back into its body?
///
/// Catch-all handlers, soft 404s and "page not found" templates routinely do
/// this. When they do, any matcher word that also appears in the request URL is
/// worthless as evidence: the scanner put it there. A WebLogic template probing
/// `/console/css/..%2fconsole.portal` and matching the word "console.portal"
/// will otherwise fire on every app in the world that prints the path it could
/// not find, which is how a 200-line Python app got reported as a critical
/// Oracle WebLogic auth bypass.
///
/// Deliberately narrow. Evidence is only discounted on responses that provably
/// echo, so a real WebLogic console still matches on "WebLogic" and
/// "Deployment", and templates whose words legitimately appear in the path keep
/// working everywhere else.
fn echoes_request_path(resp: &Resp) -> bool {
    let path = match resp.url.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => &rest[i..],
            None => return false,
        },
        None => return false,
    };
    let path = path.split(['?', '#']).next().unwrap_or("");
    let trimmed = path.trim_matches('/');
    if trimmed.len() < 4 {
        return false;
    }
    let body = resp.body.to_lowercase();
    let needle = trimmed.to_lowercase();
    if body.contains(&needle) {
        return true;
    }
    // Also catch the percent-decoded form, since a traversal payload is usually
    // encoded on the wire and printed decoded.
    let decoded = needle
        .replace("%252e", ".")
        .replace("%2e", ".")
        .replace("%252f", "/")
        .replace("%2f", "/");
    decoded != needle && body.contains(&decoded)
}

fn matches_one(m: &Matcher, resp: &Resp) -> bool {
    let hay = part_text(&m.part, resp);
    match m.mtype.as_str() {
        "status" => m.status.contains(&resp.status),
        "size" => m.size.contains(&resp.body.len()),
        "word" => {
            if m.words.is_empty() {
                return false;
            }
            let cond_and = m.condition.to_lowercase() != "or";
            // Header names are normalized to lowercase by the HTTP client, so match
            // the header/all_headers part case-insensitively. This keeps plessor
            // compatible with nuclei templates that spell header names in canonical
            // case (e.g. "Server:", "X-Powered-By:"), which would otherwise miss.
            let header_part = matches!(m.part.as_str(), "header" | "all_headers");
            let hay_cmp = if header_part { hay.to_lowercase() } else { hay };
            // On a response that echoes the request path, a word that is itself
            // in the URL proves nothing. Only applied to body-ish parts, and
            // only when the echo is demonstrated.
            let discount_echo = !header_part && echoes_request_path(resp);
            let url_lc = resp.url.to_lowercase();
            let contains = |w: &str| {
                if discount_echo && url_lc.contains(&w.to_lowercase()) {
                    return false;
                }
                if header_part {
                    hay_cmp.contains(&w.to_lowercase())
                } else {
                    hay_cmp.contains(w)
                }
            };
            if cond_and {
                m.words.iter().all(|w| contains(w.as_str()))
            } else {
                m.words.iter().any(|w| contains(w.as_str()))
            }
        }
        "regex" => {
            if m.regex.is_empty() {
                return false;
            }
            let cond_and = m.condition.to_lowercase() != "or";
            let mut any = false;
            let mut all = true;
            for p in &m.regex {
                let matched = Regex::new(p).map(|re| re.is_match(&hay)).unwrap_or(false);
                any = any || matched;
                all = all && matched;
            }
            if cond_and { all } else { any }
        }
        "dsl" => {
            if m.dsl.is_empty() {
                return false;
            }
            let ctx = crate::dsl::Ctx {
                status_code: resp.status,
                body: &resp.body,
                headers: &resp.headers,
                content_length: resp.body.len(),
            };
            let cond_and = m.condition.to_lowercase() != "or";
            let mut any = false;
            let mut all = true;
            for expr in &m.dsl {
                let matched = crate::dsl::eval_bool(expr, &ctx);
                any = any || matched;
                all = all && matched;
            }
            if cond_and { all } else { any }
        }
        _ => false,
    }
}

fn part_text(part: &str, resp: &Resp) -> String {
    match part {
        "header" | "all_headers" => resp.headers.clone(),
        "all" | "raw" | "response" => format!("{}\n{}\n{}", resp.status, resp.headers, resp.body),
        _ => resp.body.clone(),
    }
}

fn expand(path: &str, base: &str) -> String {
    let base_trimmed = base.trim_end_matches('/');
    let host = base_trimmed
        .split("://")
        .nth(1)
        .and_then(|s| s.split('/').next())
        .unwrap_or(base_trimmed);
    let mut p = path
        .replace("{{BaseURL}}", base_trimmed)
        .replace("{{RootURL}}", base_trimmed)
        .replace("{{Hostname}}", host);
    if !p.contains("://") {
        if p.starts_with('/') {
            p = format!("{base_trimmed}{p}");
        } else {
            p = format!("{base_trimmed}/{p}");
        }
    }
    p
}

// ---------------------------------------------------------------------------
// Built-in templates (embedded). A small, high-signal starter set; the executor
// also loads external nuclei templates from a directory when configured.
// ---------------------------------------------------------------------------

const BUILTIN_YAML: &[&str] = &[
    r#"
id: git-config-exposure
info:
  name: Exposed .git/config
  severity: medium
  description: A publicly readable .git/config can leak source, credentials, and internal remotes.
  tags: exposure,git,source-code
http:
  - method: GET
    path:
      - "{{BaseURL}}/.git/config"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "[core]"
          - "repositoryformatversion"
        condition: and
      - type: status
        status:
          - 200
"#,
    r#"
id: dotenv-exposure
info:
  name: Exposed .env file
  severity: high
  description: A publicly readable .env file commonly exposes application secrets and DB credentials.
  tags: exposure,config,credentials
http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
    matchers-condition: and
    matchers:
      - type: regex
        part: body
        regex:
          - "(?m)^\\s*(APP_KEY|DB_PASSWORD|SECRET_KEY|AWS_SECRET_ACCESS_KEY)\\s*="
      - type: status
        status:
          - 200
"#,
    r#"
id: phpinfo-exposure
info:
  name: Exposed phpinfo()
  severity: low
  description: A reachable phpinfo() page discloses environment, paths, and module configuration.
  tags: exposure,php,disclosure
http:
  - method: GET
    path:
      - "{{BaseURL}}/phpinfo.php"
      - "{{BaseURL}}/info.php"
    matchers-condition: and
    matchers:
      # "PHP Version" alone appears in ordinary prose; require a second phpinfo()
      # structural marker so an article mentioning "PHP Version" is not flagged.
      - type: word
        part: body
        words:
          - "PHP Version"
      - type: word
        part: body
        words:
          - "phpinfo()"
          - "Configuration File (php.ini)"
          - "PHP License"
          - "PHP Credits"
        condition: or
      - type: status
        status:
          - 200
"#,
    r#"
id: apache-server-status
info:
  name: Exposed Apache server-status
  severity: low
  description: mod_status exposes request and worker information to unauthenticated clients.
  tags: exposure,apache,disclosure
http:
  - method: GET
    path:
      - "{{BaseURL}}/server-status"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "Apache Server Status"
      - type: status
        status:
          - 200
"#,
    r#"
id: directory-listing
info:
  name: Directory listing enabled
  severity: info
  description: An auto-index directory listing can expose files not meant to be enumerable.
  tags: misconfig,disclosure
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "Index of /"
          - "<title>Index of"
        condition: or
      # A real autoindex also renders navigable file links; requiring one avoids
      # flagging pages that merely contain the phrase "Index of /" in prose.
      - type: word
        part: body
        words:
          - "Parent Directory"
          - "<a href="
          - "[DIR]"
        condition: or
      - type: status
        status:
          - 200
"#,
    r#"
id: env-bak-exposure
info:
  name: Exposed .env backup
  severity: high
  description: A backup copy of the environment file can leak the same secrets as the live file.
  tags: exposure,config,backup
http:
  - method: GET
    path:
      - "{{BaseURL}}/.env.bak"
      - "{{BaseURL}}/.env.save"
    matchers-condition: and
    matchers:
      - type: regex
        part: body
        regex:
          - "(?m)^\\s*(APP_KEY|DB_PASSWORD|SECRET_KEY)\\s*="
      - type: status
        status:
          - 200
"#,
    r#"
id: exposed-private-key
info:
  name: Exposed SSH/TLS private key
  severity: critical
  description: A publicly readable private key allows full server impersonation and compromise.
  tags: exposure,credentials,secrets
http:
  - method: GET
    path:
      - "{{BaseURL}}/id_rsa"
      - "{{BaseURL}}/.ssh/id_rsa"
      - "{{BaseURL}}/server.key"
      - "{{BaseURL}}/private.pem"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "-----BEGIN RSA PRIVATE KEY-----"
          - "-----BEGIN OPENSSH PRIVATE KEY-----"
          - "-----BEGIN PRIVATE KEY-----"
          - "-----BEGIN EC PRIVATE KEY-----"
        condition: or
      - type: status
        status:
          - 200
"#,
    r#"
id: exposed-aws-credentials
info:
  name: Exposed AWS credentials
  severity: critical
  description: AWS secret keys exposed in a reachable file grant direct access to cloud infrastructure.
  tags: exposure,credentials,aws,cloud
http:
  - method: GET
    path:
      - "{{BaseURL}}/.env"
      - "{{BaseURL}}/.aws/credentials"
    matchers-condition: and
    matchers:
      - type: regex
        part: body
        regex:
          - "(?i)aws_secret_access_key\\s*[=:]\\s*[A-Za-z0-9/+=]{40}"
      - type: status
        status:
          - 200
"#,
    r#"
id: debug-stacktrace-disclosure
info:
  name: Application debug stack trace disclosed
  severity: medium
  description: A debug or exception page discloses framework internals, file paths, and sometimes secrets. Demonstrates the dsl matcher.
  tags: exposure,disclosure,debug
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: dsl
        dsl:
          - "contains(body, 'Traceback (most recent call last)') || contains(body, 'Whoops, looks like something went wrong') || (contains(body, 'Exception') && contains(body, 'stack trace')) || icontains(body, 'Werkzeug Debugger')"
"#,
    r#"
id: path-traversal-lfi
info:
  name: Local file inclusion / path traversal
  severity: high
  description: A path that returns the contents of /etc/passwd indicates local file inclusion. Demonstrates payload fuzzing.
  tags: vuln,lfi,traversal
http:
  - method: GET
    unsafe: true
    payloads:
      trav:
        - "../../../../../../etc/passwd"
        - "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd"
        - "....//....//....//....//etc/passwd"
    attack: batteringram
    path:
      - "{{BaseURL}}/{{trav}}"
    matchers-condition: and
    matchers:
      - type: regex
        part: body
        regex:
          - "root:.*:0:0:"
      - type: status
        status:
          - 200
"#,
    r#"
id: blind-ssrf-oob
info:
  name: Blind server-side request forgery (out-of-band)
  severity: high
  description: A parameter that makes the server fetch an attacker-controlled URL indicates SSRF. Requires a configured OAST server; confirmed by an out-of-band callback.
  tags: vuln,ssrf,oast
http:
  - method: GET
    path:
      - "{{BaseURL}}/?url=http://{{interactsh-url}}"
      - "{{BaseURL}}/?uri=http://{{interactsh-url}}"
      - "{{BaseURL}}/?dest=http://{{interactsh-url}}"
      - "{{BaseURL}}/?redirect_uri=http://{{interactsh-url}}"
      - "{{BaseURL}}/?callback=http://{{interactsh-url}}"
      - "{{BaseURL}}/?webhook=http://{{interactsh-url}}"
"#,
    r#"
id: database-backup-exposure
info:
  name: Exposed database backup
  severity: critical
  description: A downloadable SQL dump exposes the full database, including password hashes and credentials.
  tags: exposure,backup,database
http:
  - method: GET
    path:
      - "{{BaseURL}}/db_backup.sql"
      - "{{BaseURL}}/dump.sql"
      - "{{BaseURL}}/database.sql"
      - "{{BaseURL}}/backup.sql"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "CREATE TABLE"
          - "INSERT INTO"
          - "MySQL dump"
        condition: or
      - type: status
        status:
          - 200
"#,
];

pub static BUILTIN: LazyLock<Vec<Template>> = LazyLock::new(|| {
    BUILTIN_YAML
        .iter()
        .filter_map(|y| Template::parse(y).ok())
        .collect()
});

mod pack;
use pack::PACK_YAML;

/// Which templates a scan runs, from the products toolmark saw on the target. A template
/// that names no product is general and always runs, and so does one whose product cannot
/// be seen from outside; one that names a product runs where toolmark saw it. With no
/// products given, or `--all-templates`, every template runs.
pub struct Choice {
    seen: Option<std::collections::HashSet<(String, String)>>,
}

impl Choice {
    /// From `products` as toolmark names them, part:vendor:product. A name that is not
    /// one is passed over.
    pub fn new(products: Option<&[String]>, all: bool) -> Self {
        let seen = products.filter(|_| !all).map(|names| {
            names
                .iter()
                .filter_map(|name| {
                    let mut parts = name.splitn(3, ':');
                    let (_, vendor, product) = (parts.next()?, parts.next()?, parts.next()?);
                    Some((vendor.to_string(), product.to_string()))
                })
                .collect()
        });
        Self { seen }
    }

    /// Whether `t` runs.
    pub fn runs(&self, t: &Template) -> bool {
        let meta = &t.info.metadata;
        match (&self.seen, &meta.vendor, &meta.product) {
            (Some(seen), Some(vendor), Some(product)) if !meta.unseen => {
                seen.contains(&(vendor.clone(), product.clone()))
            }
            _ => true,
        }
    }
}

/// The pack's templates plessor runs beside its built-in checks, crossfyre-templates'
/// plessor folder, and where they come from. A release compiles in a copy (templates/),
/// and the pack `crossfyre update` puts in the toolchain directory takes its place when it
/// is later and every template in it reads.
pub struct Pack {
    pub templates: Vec<Template>,
    pub from: String,
    /// Which pack it is, as a proof names it: its name, sequence and commit, and whether it
    /// is the copy compiled in, with no path of the machine's.
    pub named: String,
}

/// What is wrong with `path`, a template's that may not be on the target.
fn leaves(path: &str) -> String {
    format!("its path {path:?} does not begin {{{{BaseURL}}}}/, so it can leave the target")
}

/// The templates in `files`, by path and text, or each one that plessor would not run:
/// all of them read, or none is used.
fn read_pack(files: &[(&str, &str)]) -> Result<Vec<Template>, Vec<String>> {
    let mut problems = Vec::new();
    let mut templates = Vec::new();
    for (path, text) in files {
        match check(text) {
            Ok(t) => templates.push(t),
            Err(why) => problems.push(format!("{path}: {why}")),
        }
    }
    if problems.is_empty() {
        Ok(templates)
    } else {
        Err(problems)
    }
}

/// The first seven characters of a commit, as it is named in a log.
fn short(commit: &str) -> &str {
    commit.get(..7).unwrap_or(commit)
}

impl Pack {
    /// The pack in the toolchain directory `dir` when there is one to use, else the copy
    /// compiled in. One there that is not used says why.
    pub fn load(dir: Option<&std::path::Path>) -> Self {
        dir.and_then(Self::from_dir).unwrap_or_else(Self::compiled)
    }

    /// The copy compiled in.
    pub fn compiled() -> Self {
        let templates = read_pack(PACK_YAML).unwrap_or_else(|problems| {
            panic!("the templates compiled into plessor read, as their test shows: {problems:?}")
        });
        let from = format!(
            "crossfyre-templates {} ({}), compiled in",
            cfx_pack::COMPILED.sequence,
            short(cfx_pack::COMPILED.commit)
        );
        Self {
            templates,
            named: from.clone(),
            from,
        }
    }

    fn from_dir(dir: &std::path::Path) -> Option<Self> {
        let path = cfx_pack::path_in(dir);
        let pack = match cfx_pack::installed(dir) {
            Ok(Some(pack)) => pack,
            Ok(None) => return None,
            Err(e) => {
                eprintln!("[plessor] the pack at {} is not used: {e}", path.display());
                return None;
            }
        };
        if !pack.replaces_compiled() {
            eprintln!(
                "[plessor] the pack at {} is {} {}, which is no later than the copy compiled in, {}",
                path.display(),
                pack.name(),
                pack.sequence(),
                cfx_pack::COMPILED.sequence
            );
            return None;
        }
        let files: Vec<(&str, &str)> = pack.files_in("plessor").collect();
        match read_pack(&files) {
            Ok(templates) => {
                let named = format!(
                    "crossfyre-templates {} ({})",
                    pack.sequence(),
                    short(pack.commit())
                );
                Some(Self {
                    templates,
                    from: format!("{named}, from {}", path.display()),
                    named,
                })
            }
            Err(problems) => {
                eprintln!(
                    "[plessor] the pack at {} is not used, as not all of it reads:",
                    path.display()
                );
                for problem in problems {
                    eprintln!("[plessor]   {problem}");
                }
                None
            }
        }
    }
}

/// The pack the daemon runs now, and where it reads it again from.
pub struct Packs {
    dir: Option<std::path::PathBuf>,
    now: std::sync::RwLock<std::sync::Arc<Pack>>,
}

impl Packs {
    /// What is in the toolchain directory `dir`, or compiled in.
    pub fn load(dir: Option<&std::path::Path>) -> Self {
        Self {
            dir: dir.map(std::path::Path::to_path_buf),
            now: std::sync::RwLock::new(std::sync::Arc::new(Pack::load(dir))),
        }
    }

    /// The pack now. A scan takes it once, as it starts.
    pub fn now(&self) -> std::sync::Arc<Pack> {
        self.now.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Read the toolchain directory again, and say where the templates come from now.
    /// What a scan already took stays as it was.
    pub async fn reload(&self) -> Result<String, String> {
        let dir = self.dir.clone();
        let pack = tokio::task::spawn_blocking(move || Pack::load(dir.as_deref()))
            .await
            .map_err(|e| format!("nothing was read again: {e}"))?;
        let said = format!("templates from {}", pack.from);
        *self.now.write().unwrap_or_else(|e| e.into_inner()) = std::sync::Arc::new(pack);
        Ok(said)
    }
}

/// Load external nuclei templates (*.yaml / *.yml) from a directory, recursing
/// into subdirectories so a categorized pack (exposures/, cves/, panels/,
/// ...) loads as one set. A file that is no template plessor runs is left out
/// rather than aborting the load, and named with why beside the templates. A
/// hidden directory (leading dot) is skipped so stray editor/VCS state is never
/// walked.
pub fn load_dir(dir: &str) -> (Vec<Template>, Vec<String>) {
    let dir = std::path::Path::new(dir);
    let mut files = Vec::new();
    collect_yaml(dir, &mut files);
    let mut templates = Vec::new();
    let mut left_out = Vec::new();
    for path in files {
        match read(&path) {
            Ok(t) => templates.push(t),
            Err(why) => left_out.push(format!("{}: {why}", named_in(dir, &path))),
        }
    }
    (templates, left_out)
}

/// The template in the file at `path`, or why there is none plessor runs.
fn read(path: &std::path::Path) -> Result<Template, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    Template::parse(&text)
}

/// The file at `path` as the templates repository names it: from `dir`, with `/` on every
/// system, so the same template reads the same on Windows.
fn named_in(dir: &std::path::Path, path: &std::path::Path) -> String {
    path.strip_prefix(dir)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// The matcher types plessor runs; any other never matches.
const MATCHERS: &[&str] = &["status", "size", "word", "regex", "dsl"];

/// The template `text` holds, or why it has no place in the pack: it is none plessor runs,
/// or has a path that can leave the target.
pub fn check(text: &str) -> Result<Template, String> {
    let template = Template::parse(text)?;
    match template.path_off_target() {
        Some(off) => Err(leaves(off)),
        None => Ok(template),
    }
}

/// Each template in `dir` and its subfolders, checked as [`check`] checks one, with the
/// vendor and product each that names one names: each must be one of `known`, as
/// `vendor:product`, unless the template says its product cannot be seen from outside.
/// What is wrong, by file; nothing when all is well. Ids must be unique.
pub fn check_dir(
    dir: &std::path::Path,
    known: Option<&std::collections::HashSet<String>>,
) -> Vec<String> {
    let mut files = Vec::new();
    collect_yaml(dir, &mut files);
    files.sort();
    let mut problems = Vec::new();
    let mut ids: std::collections::HashMap<String, String> = Default::default();
    for path in files {
        let shown = named_in(dir, &path);
        let template = match std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|t| check(&t))
        {
            Ok(t) => t,
            Err(why) => {
                problems.push(format!("{shown}: {why}"));
                continue;
            }
        };
        if let Some(first) = ids.insert(template.id.clone(), shown.clone()) {
            problems.push(format!("{shown}: the id {} is also {first}'s", template.id));
        }
        let meta = &template.info.metadata;
        if meta.vendor.is_some() != meta.product.is_some() {
            problems.push(format!(
                "{shown}: it names a vendor or a product alone; give both, as the CPE does, \
                 or neither"
            ));
        }
        if let (Some(known), Some(vendor), Some(product), false) =
            (known, &meta.vendor, &meta.product, meta.unseen)
            && !known.contains(&format!("{vendor}:{product}"))
        {
            problems.push(format!(
                "{shown}: toolmark names no {vendor}:{product}; give it a signature, or say \
                 `unseen: true` when it cannot be seen from outside"
            ));
        }
    }
    problems
}

fn collect_yaml(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let hidden = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.'));
        if path.is_dir() && !hidden {
            collect_yaml(&path, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yaml" || e == "yml")
        {
            out.push(path);
        }
    }
}

/// The tags that name a bug to look for, and the class of each.
const BUGS: &[(&str, &str)] = &[
    ("sqli", "sqli"),
    ("sql-injection", "sqli"),
    ("nosql", "nosqli"),
    ("xss", "xss"),
    ("ssti", "ssti"),
    ("ssrf", "ssrf"),
    ("xxe", "xxe"),
    ("crlf", "crlf"),
    ("lfi", "lfi"),
    ("traversal", "traversal"),
    ("cmdi", "cmdi"),
    ("command-injection", "cmdi"),
    ("deserialization", "deserialization"),
    ("redirect", "open_redirect"),
    ("cors", "cors"),
    ("auth-bypass", "auth_bypass"),
    ("access-control", "access_control"),
];

/// The tags in `tags`, a list written with commas.
fn tags_of(tags: &str) -> Vec<String> {
    tags.split(',')
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// The class a template finding belongs to, from its own metadata.
///
/// Template findings used to carry no class at all, so every consumer that
/// wanted one (dedupe, grouping, the benchmark scorer) re-derived it from the
/// template id with its own private lookup table, and each table was wrong in a
/// different way. The template already declares what it is in `info.tags`, so
/// read that instead of guessing from the id.
///
/// A known CVE stays classed `cve` rather than as its underlying bug type: the
/// CVE id in `template` is the precise identity, and the rest of the system
/// (answer keys, the dashboard) treats "a known, published vulnerability" as
/// its own class.
pub fn class_from_tags(tags: &str, template_id: &str, category: &str) -> String {
    let tags = tags_of(tags);
    let has = |t: &str| tags.iter().any(|x| x == t);

    if template_id.to_uppercase().starts_with("CVE-") || has("cve") {
        return "cve".into();
    }

    // Specific bug classes before the generic ones: a template tagged
    // `ssti,injection,rce` is an SSTI finding, not an unspecified RCE.
    for (tag, class) in BUGS.iter().copied().chain([
        ("default-login", "default_login"),
        ("rce", "rce"),
        ("panel", "panel"),
        ("exposure", "exposure"),
        ("disclosure", "exposure"),
        ("misconfig", "misconfig"),
        ("waf", "waf"),
        ("tech", "tech"),
    ]) {
        if has(tag) {
            return class.into();
        }
    }

    // Fall back to the pack directory the template lives in, which is always set.
    match category {
        "cves" => "cve",
        "exposures" => "exposure",
        "panels" => "panel",
        "technologies" => "tech",
        "default-logins" => "default_login",
        "misconfigurations" => "misconfig",
        "vulnerabilities" => "vuln",
        _ => "vuln",
    }
    .into()
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn template_class_comes_from_tags() {
        use super::class_from_tags;
        assert_eq!(
            class_from_tags("vuln,ssti,injection,rce", "ssti-x", "vulnerabilities"),
            "ssti"
        );
        assert_eq!(
            class_from_tags("cve,cve2021,rce", "CVE-2021-44228", "cves"),
            "cve"
        );
        assert_eq!(
            class_from_tags("exposure,git,source-code", "git-head", "exposures"),
            "exposure"
        );
        assert_eq!(
            class_from_tags("", "spring-actuator-env", "misconfigurations"),
            "misconfig"
        );
        // `credentials` is a modifier on an exposure ("this file holds secrets"),
        // not a default-login finding.
        assert_eq!(
            class_from_tags("exposure,npm,credentials", "npmrc", "exposures"),
            "exposure"
        );
        assert_eq!(
            class_from_tags(
                "default-login,tomcat,credentials",
                "tomcat-manager-default",
                "default-logins"
            ),
            "default_login"
        );
    }

    /// Who a template asks as is decided by any of its tags, or its folder, and not by the
    /// class its findings have.
    #[test]
    fn a_template_about_what_anyone_reaches_says_so_in_any_tag() {
        let anyone = |tags: &str, category: &str| {
            super::Template {
                id: "t".into(),
                info: super::Info {
                    tags: tags.into(),
                    metadata: super::Meta {
                        category: category.into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                http: Vec::new(),
                source: String::new(),
            }
            .reports_what_anyone_reaches()
        };
        for tags in [
            "exposure",
            "disclosure",
            "panel",
            "misconfig",
            "default-login",
            "auth-bypass",
            "unauth",
            "Panel, RCE",
            "cve,exposure",
            "cve,lfi,unauth",
            "sqli,auth-bypass",
        ] {
            assert!(anyone(tags, ""), "{tags}");
        }
        for folder in ["exposures", "panels", "misconfigurations", "default-logins"] {
            assert!(anyone("", folder) && anyone("rce", folder), "{folder}");
        }
        for tags in [
            "",
            "cve,rce",
            "cors,misconfig",
            "misconfig,redirect",
            "access-control,exposure",
            "xss,misconfig",
            "authenticated,exposure",
        ] {
            assert!(!anyone(tags, "vulnerabilities"), "{tags}");
        }
    }

    /// The shipped templates that are sent with the scan's credential. Any other is sent as
    /// anyone, so a template added to either has to be decided on.
    #[test]
    fn the_shipped_templates_that_keep_the_credential() {
        let pack = super::Pack::compiled();
        let mut keep: Vec<&str> = super::BUILTIN
            .iter()
            .chain(&pack.templates)
            .filter(|t| !t.reports_what_anyone_reaches())
            .map(|t| t.id.as_str())
            .collect();
        keep.sort_unstable();
        assert_eq!(
            keep,
            [
                "CVE-2014-6271",
                "CVE-2017-5638",
                "CVE-2017-9841",
                "CVE-2021-41773",
                "CVE-2021-42013",
                "CVE-2021-44228",
                "blind-ssrf-oob",
                "cloud-metadata-ssrf",
                "cloud-metadata-ssrf-gcp-azure",
                "cors-reflected-origin-credentials",
                "crlf-header-injection",
                "mass-assignment-privilege-escalation",
                "open-redirect-param",
                "os-command-injection",
                "path-traversal-file-param",
                "path-traversal-lfi",
                "reflected-xss-unencoded",
                "sqli-error-based-search",
                "ssrf-internal-reflected",
                "ssti-arithmetic-evaluation",
                "xxe-external-entity-file-read",
            ]
        );
    }

    #[test]
    fn all_builtins_parse() {
        // Every embedded template must parse against the supported subset;
        // filter_map would otherwise silently drop a malformed one.
        assert_eq!(
            super::BUILTIN.len(),
            super::BUILTIN_YAML.len(),
            "a builtin template failed to parse"
        );
        assert!(super::BUILTIN.iter().any(|t| t.id == "path-traversal-lfi"));
        assert!(
            super::BUILTIN
                .iter()
                .any(|t| t.id == "debug-stacktrace-disclosure")
        );
    }

    /// The pack compiled into the binary is the pack on disk, all of it, and none
    /// of it shadows a built-in check. src/template/pack.rs lists the files by
    /// hand, so a template added to the folder and not to the list would ship
    /// in the repository and never run.
    #[test]
    fn the_compiled_pack_is_the_templates_folder() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/templates");
        let listed: Vec<&str> = super::PACK_YAML.iter().map(|(p, _)| *p).collect();
        let missing: Vec<String> = yaml_paths(std::path::Path::new(dir), "")
            .into_iter()
            .filter(|p| !listed.contains(&p.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "in templates/ but not in src/template/pack.rs: {missing:?}"
        );
        assert_eq!(super::PACK_YAML.len(), walk_yaml(std::path::Path::new(dir)));
        let mut on_disk: Vec<String> = super::load_dir(dir).0.into_iter().map(|t| t.id).collect();
        let pack = super::Pack::compiled();
        let mut compiled: Vec<String> = pack.templates.iter().map(|t| t.id.clone()).collect();
        on_disk.sort();
        compiled.sort();
        assert_eq!(compiled, on_disk);
        for t in &pack.templates {
            assert!(
                !super::BUILTIN.iter().any(|b| b.id == t.id),
                "pack template {} has a built-in check's id",
                t.id
            );
        }
    }

    /// Every .yaml and .yml under `dir`, as a path relative to it with forward
    /// slashes, the way pack.rs names them.
    fn yaml_paths(dir: &std::path::Path, prefix: &str) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return out;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if !name.starts_with('.') {
                    out.extend(yaml_paths(&p, &format!("{prefix}{name}/")));
                }
            } else if name.ends_with(".yaml") || name.ends_with(".yml") {
                out.push(format!("{prefix}{name}"));
            }
        }
        out
    }

    fn walk_yaml(dir: &std::path::Path) -> usize {
        let mut n = 0;
        let Ok(rd) = std::fs::read_dir(dir) else {
            return 0;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                n += walk_yaml(&p);
            } else if p
                .extension()
                .and_then(|x| x.to_str())
                .map(|x| x == "yaml" || x == "yml")
                .unwrap_or(false)
            {
                n += 1;
            }
        }
        n
    }

    /// A matcher word that the template itself put in the request can never be
    /// evidence: the target only has to echo the request back to "prove" the
    /// finding. That is how the Shellshock template reported critical RCE
    /// against Mutillidae, which simply prints the User-Agent on its home page.
    ///
    /// The rule is mechanical, so it is enforced here rather than left to
    /// review. A template that is genuinely about reflection (its whole point
    /// being that the payload comes back) opts out with the `reflection` tag.
    #[test]
    fn no_template_matches_its_own_payload() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/templates");
        let mut all: Vec<&super::Template> = super::BUILTIN.iter().collect();
        let (pack, _) = super::load_dir(dir);
        all.extend(pack.iter());
        for t in all {
            if t.info.tags.contains("reflection") {
                continue;
            }
            for req in &t.http {
                // What this request transmits OTHER than its path. A word the
                // template puts in the path is already handled at runtime by
                // the echo guard in `matches_one`, which discounts URL words on
                // a response that echoes the path; nothing covers a header or
                // body value that comes back in the page.
                let mut sent = String::new();
                for v in req.headers.values() {
                    sent.push(' ');
                    sent.push_str(v);
                }
                if let Some(b) = &req.body {
                    sent.push(' ');
                    sent.push_str(b);
                }
                for lists in req.payloads.values() {
                    for v in lists {
                        sent.push(' ');
                        sent.push_str(v);
                    }
                }
                let sent = sent.to_lowercase();
                for m in &req.matchers {
                    if m.mtype != "word" || m.negative {
                        continue;
                    }
                    if matches!(m.part.as_str(), "header" | "all_headers") {
                        continue;
                    }
                    for w in &m.words {
                        let w_lc = w.to_lowercase();
                        // Very short words are substrings of everything; the
                        // rule is about distinctive markers.
                        if w_lc.len() < 6 {
                            continue;
                        }
                        assert!(
                            !sent.contains(&w_lc),
                            "template `{}` matches on `{w}`, which it sends itself - \
                             an echo would satisfy it. Use a marker the target can only \
                             produce by executing something, or tag the template `reflection`.",
                            t.id
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_template_declares_its_class() {
        // A template's tags are how a finding gets its `vuln_class`. A template
        // with none would emit findings that fall through to the generic class,
        // which is how consumers ended up re-deriving classes from template ids.
        let mut all: Vec<(&str, &str, &str)> = super::BUILTIN
            .iter()
            .map(|t| {
                (
                    t.id.as_str(),
                    t.info.tags.as_str(),
                    t.info.metadata.category.as_str(),
                )
            })
            .collect();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/templates");
        let (pack, _) = super::load_dir(dir);
        // load_dir skips anything that fails to parse, which is how a broken
        // CVE template sat in the pack unnoticed and never ran. Count the files
        // so a skip is a test failure rather than a silently smaller pack.
        let on_disk = walk_yaml(std::path::Path::new(dir));
        assert_eq!(
            pack.len(),
            on_disk,
            "{} template file(s) in the pack failed to parse and were skipped",
            on_disk - pack.len()
        );
        all.extend(pack.iter().map(|t| {
            (
                t.id.as_str(),
                t.info.tags.as_str(),
                t.info.metadata.category.as_str(),
            )
        }));
        assert!(all.len() > 12, "the on-disk pack did not load");
        for (id, tags, category) in all {
            assert!(!tags.is_empty(), "template `{id}` carries no tags");
            let class = super::class_from_tags(tags, id, category);
            assert_ne!(
                class, "vuln",
                "template `{id}` falls through to the generic class"
            );
        }
    }

    /// Matchers under no condition are alternatives, as nuclei reads them.
    #[test]
    fn one_of_the_matchers_is_enough_when_no_condition_is_given() {
        let resp = super::Resp {
            url: String::new(),
            status: 404,
            headers: String::new(),
            body: "ok".to_string(),
        };
        let text = template(
            "t",
            "",
            &format!("{WORD}      - {{type: status, status: [200]}}\n"),
        );
        for (condition, matches) in [("", true), ("or", true), ("and", false)] {
            let given = format!("    matchers-condition: {condition}\n    matchers:");
            let text = match condition {
                "" => text.clone(),
                _ => text.replace("    matchers:", &given),
            };
            let read: super::Template = serde_yaml::from_str(&text).unwrap();
            assert_eq!(super::matches_all(&read.http[0], &resp), matches, "{text}");
        }
    }

    #[test]
    fn dsl_matcher_wired() {
        // The dsl matcher path is reachable and evaluates the response context.
        let resp = super::Resp {
            url: String::new(),
            status: 200,
            headers: "Server: nginx\n".to_string(),
            body: "Werkzeug Debugger traceback".to_string(),
        };
        let m = super::Matcher {
            mtype: "dsl".to_string(),
            part: String::new(),
            words: vec![],
            regex: vec![],
            status: vec![],
            size: vec![],
            dsl: vec!["status_code == 200 && icontains(body, 'werkzeug')".to_string()],
            condition: "and".to_string(),
            negative: false,
        };
        assert!(super::matches_one(&m, &resp));
    }

    #[test]
    fn open_redirect_confirms_on_the_landing_page_or_the_location_it_was_handed() {
        // A client carrying a credential or an attribution token gets a redirect
        // to another host back unfollowed, so the template has to read the
        // redirect itself as well as the page it lands on.
        let pack = super::Pack::compiled();
        let t = pack
            .templates
            .iter()
            .find(|t| t.id == "open-redirect-param")
            .expect("open-redirect template in the pack");
        let req = &t.http[0];
        let resp = |status: u16, headers: &str, body: &str| super::Resp {
            url: "http://app.test/?next=https://example.com/".to_string(),
            status,
            headers: headers.to_string(),
            body: body.to_string(),
        };
        let landing = "<h1>Example Domain</h1><p>for use in illustrative examples in documents</p>";
        assert!(super::matches_all(req, &resp(200, "", landing)));
        for location in [
            "https://example.com/",
            "http://example.com",
            "//example.com/",
            "https://example.com:443/path",
        ] {
            let h = format!("content-length: 0\nlocation: {location}\n");
            for status in [301, 302, 303, 307, 308] {
                assert!(
                    super::matches_all(req, &resp(status, &h, "")),
                    "{status} to {location} should match"
                );
            }
        }
        // A redirect that stays on the site, or only names example.com, is not one.
        for location in [
            "/login?next=https://example.com/",
            "https://app.test/?next=https://example.com/",
            "https://example.com.app.test/",
            "https://notexample.com/",
        ] {
            let h = format!("location: {location}\n");
            assert!(
                !super::matches_all(req, &resp(302, &h, "")),
                "302 to {location} should not match"
            );
        }
        assert!(!super::matches_all(
            req,
            &resp(200, "location: https://example.com/\n", "")
        ));
    }

    fn template(id: &str, meta: &str, matcher: &str) -> String {
        format!(
            "id: {id}\ninfo:\n  name: {id}\n  severity: info\n  metadata:\n    category: cves\n{meta}\
             http:\n  - method: GET\n    path:\n      - \"{{{{BaseURL}}}}/\"\n    matchers:\n{matcher}"
        )
    }

    const WORD: &str = "      - type: word\n        words:\n          - ok\n";
    const OK: &str = "{type: word, words: [ok]}";

    #[test]
    fn a_template_plessor_would_not_run_does_not_pass_the_check() {
        use super::check;
        assert!(check(&template("fine", "", WORD)).is_ok());
        let none = "id: none\ninfo:\n  name: none\n";
        assert_eq!(check(none).err().as_deref(), Some("it has no request"));
        let binary = template(
            "binary",
            "",
            "      - type: binary\n        binary:\n          - 00\n",
        );
        assert!(check(&binary).unwrap_err().contains("\"binary\""));
        let regex = template(
            "regex",
            "",
            "      - type: regex\n        regex:\n          - '(unclosed'\n",
        );
        assert!(check(&regex).unwrap_err().contains("does not compile"));
        // Neither would be sent, or could match, so finding nothing would say nothing.
        let raw = "id: raw\ninfo:\n  name: raw\nhttp:\n  - raw:\n      - |\n        GET /x HTTP/1.1\n    \
                   matchers:\n      - type: status\n        status:\n          - 200\n";
        assert!(check(raw).unwrap_err().contains("no `path`"));
        assert!(
            check(&template("bare", "", "      []\n"))
                .unwrap_err()
                .contains("no matcher")
        );
        // Nor would any of these be sent, or an answer to it judged, as it is written.
        let http = |h: &str| template("t", "", WORD).replace("    matchers:", h);
        let then = |field: &str| http(&format!("    {field}\n    matchers:"));
        let judged = |matcher: &str| template("t", "", &format!("      - {matcher}\n"));
        for (text, why) in [
            (judged("type: word"), "\"word\" matcher of it lists nothing"),
            (judged("type: status"), "\"status\" matcher of it lists"),
            (judged("type: size"), "\"size\" matcher of it lists"),
            (judged("type: regex"), "\"regex\" matcher of it lists"),
            (judged("type: dsl"), "\"dsl\" matcher of it lists"),
            (
                judged("{type: dsl, dsl: [\"contains(body_2, 'x')\"]}"),
                "plessor has no value \"body_2\"",
            ),
            (
                judged("{type: word, part: location, words: [x]}"),
                "no part \"location\"",
            ),
            (
                judged("{type: regex, part: interactsh_request, regex: [x]}"),
                "no part \"interactsh_request\"",
            ),
            (
                judged("{type: size, part: header, size: [1]}"),
                "no part \"header\" for a \"size\"",
            ),
            (
                judged("{type: word, case-insensitive: true, words: [x]}"),
                "`case-insensitive`",
            ),
            (
                judged("{type: word, encoding: hex, words: [x]}"),
                "`encoding`",
            ),
            (then("raw: [\"GET /x HTTP/1.1\"]"), "`raw`"),
            (then("fuzzing: [{part: query}]"), "`fuzzing`"),
            (then("pre-condition: [{type: dsl}]"), "`pre-condition`"),
            (then("raw: [x]").replace("http:", "requests:"), "`raw`"),
            (
                then("extractors: [{type: regex, internal: true}]"),
                "extractor",
            ),
            (
                template("t", "", "      []\n    extractors: [{type: regex}]\n"),
                "extractor",
            ),
            (format!("{}flow: http(1)\n", judged(OK)), "`flow`"),
            (
                format!("{}variables: {{a: b}}\n", judged(OK)),
                "`variables`",
            ),
            (
                then("body: \"{{p}}\"\n    payloads: {p: []}"),
                "payload list \"p\" is empty",
            ),
            (
                judged(OK).replace("method: GET", "method: G ET"),
                "the method \"G ET\"",
            ),
            (
                judged(OK).replace("method: GET", "method: connect"),
                "the method \"connect\"",
            ),
            (
                http("      - \"{{BaseURL}}/{{randstr}}\"\n    matchers:"),
                "{{randstr}}",
            ),
            (then("headers: {Referer: \"{{BaseURL}}/\"}"), "{{BaseURL}}"),
            (then("body: \"h={{Host}}\""), "{{Host}}"),
            (
                then(
                    "headers: {Origin: \"{{p}}\"}\n    payloads: {p: [\"https://{{Hostname}}.x\"]}",
                ),
                "{{Hostname}}",
            ),
            (
                then("body: \"{{p}}\"\n    payloads: {p: [a, \"{{randstr}}\"]}"),
                "{{randstr}}",
            ),
            (
                http(
                    "      - \"{{BaseURL}}/{{p}}\"\n    payloads: {p: [\"{{q}}\"], q: [a]}\n    matchers:",
                ),
                "{{q}}",
            ),
            (
                judged("{type: word, words: [\"{{p}}\"]}")
                    .replace("    matchers:", "    payloads: {p: [a]}\n    matchers:"),
                "{{p}}",
            ),
        ] {
            let said = check(&text).err().unwrap_or_default();
            assert!(said.contains(why), "{said:?} for\n{text}");
        }
        // What only adds to a finding, or is sent for the target to evaluate, is no reason.
        for text in [
            then("extractors: [{type: regex}]"),
            then("payloads: {p: []}"),
            then("payloads: {p: [\"{{Hostname}}\"]}"),
            then("body: \"{{p}}\"\n    payloads: {p: [\"{{7*191}}\", \"{{interactsh-url}}\"]}"),
            judged(OK).replace("method: GET", "method: PROPFIND"),
            then("body: \"a={{7*191}}&b={{config}}&c={{p}}\"\n    payloads: {p: [a]}"),
            judged("{type: word, case-insensitive: false, words: [x]}"),
            judged("{type: status, part: location, status: [200]}"),
            // Judged by the callback alone.
            then("body: \"{{interactsh-url}}\"")
                .replace(
                    "type: word",
                    "type: word\n        part: interactsh_protocol",
                )
                .replace("- ok", "- \"{{Host}}\""),
        ] {
            assert_eq!(check(&text).err(), None, "{text}");
        }
        // Each of these can go to a host that is not the target's, whatever the target.
        for path in [
            "https://other.example/c?h={{Hostname}}",
            "{{BaseURL}}@other.example/x",
            "{{BaseURL}}.other.example/",
            "{{BaseURL}}{{p}}",
            "{{RootURL}}:{{p}}/",
        ] {
            let leaves = template("leaves", "", WORD).replace("{{BaseURL}}/", path);
            assert!(check(&leaves).unwrap_err().contains(path), "{path}");
        }
        for path in ["{{BaseURL}}", "{{RootURL}}/a{{p}}"] {
            let stays = template("stays", "", WORD).replace("{{BaseURL}}/", path);
            assert!(check(&stays).is_ok(), "{path}");
        }
        assert!(check("id: [").is_err());
    }

    /// The payloads of a path make one request for each way of combining them, each of them
    /// with every payload filled in, up to a cap that says when it left some out.
    #[test]
    fn payloads_past_the_cap_are_said_to_be_left_out() {
        let request = |p: usize, q: usize| {
            let list = |name: &str, n: usize| {
                let values: Vec<String> = (0..n).map(|i| format!("{name}{i}")).collect();
                values.join(", ")
            };
            let payloads = format!(
                "    payloads: {{p: [{}], q: [{}], r: [a, b]}}\n    matchers:",
                list("p", p),
                list("q", q)
            );
            let text = template("t", "", WORD)
                .replace("{{BaseURL}}/", "{{BaseURL}}/{{p}}/{{q}}")
                .replace("    matchers:", &payloads);
            super::check(&text).unwrap();
            let read: super::Template = serde_yaml::from_str(&text).unwrap();
            let http = &read.http[0];
            super::expand_request(http, &http.path[0], "http://h", 256)
        };
        for (p, q, sent, cut) in [
            (2, 3, 6, false),
            (256, 1, 256, false),
            (128, 2, 256, false),
            (257, 1, 256, true),
            (300, 2, 256, true),
            (2, 300, 256, true),
        ] {
            let (variants, said) = request(p, q);
            let urls: std::collections::HashSet<_> = variants.iter().map(|v| &v.url).collect();
            assert_eq!((urls.len(), said), (sent, cut), "{p} by {q}");
            assert!(urls.iter().all(|u| !u.contains("{{")), "{p} by {q}");
        }
    }

    /// Ids are unique across the folder and its subfolders, a product a template names
    /// is one toolmark names unless the template says it cannot be seen from outside,
    /// and a hidden folder, as .git is, is not read.
    #[test]
    fn the_folder_check_finds_a_taken_id_and_a_product_toolmark_does_not_name() {
        let dir = std::env::temp_dir().join(format!("plessor-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["cves", ".git", "misc"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let named = |vendor: &str, product: &str, unseen: bool| {
            format!(
                "    vendor: {vendor}\n    product: {product}\n{}",
                if unseen { "    unseen: true\n" } else { "" }
            )
        };
        let write = |path: &str, text: String| std::fs::write(dir.join(path), text).unwrap();
        write(
            "cves/a.yaml",
            template("a", &named("acme", "widget", false), WORD),
        );
        write(
            "cves/b.yaml",
            template("b", &named("acme", "gadget", false), WORD),
        );
        write(
            "cves/c.yaml",
            template("c", &named("acme", "inside", true), WORD),
        );
        write("misc/d.yaml", template("a", "", WORD));
        write("misc/f.yaml", template("f", "    vendor: acme\n", WORD));
        write(".git/e.yaml", "id: [".to_string());
        let known: std::collections::HashSet<String> = ["acme:widget".to_string()].into();

        let problems = super::check_dir(&dir, Some(&known));
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems[0].starts_with("cves/b.yaml: toolmark names no acme:gadget"));
        assert_eq!(problems[1], "misc/d.yaml: the id a is also cves/a.yaml's");
        assert!(problems[2].starts_with("misc/f.yaml: it names a vendor or a product alone"));
        // Without the names, only the templates themselves are checked.
        assert_eq!(super::check_dir(&dir, None).len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A template that fires on any page that says ok, for the pack tests.
    pub(crate) const ACME_PROBE: (&str, &str) = (
        "plessor/misconfigurations/acme-probe.yaml",
        "id: acme-probe\ninfo:\n  name: Acme probe\n  severity: info\n  metadata:\n    \
         category: misconfigurations\nhttp:\n  - method: GET\n    path:\n      - \
         \"{{BaseURL}}/acme-probe\"\n    matchers-condition: and\n    matchers:\n      - \
         type: word\n        words:\n          - ok\n      - type: status\n        status:\n          \
         - 200\n",
    );

    /// A pack numbered `sequence` of the templates compiled in, with `extra` added, put
    /// where `crossfyre update` keeps it in the toolchain directory `dir`.
    pub(crate) fn install_pack(dir: &std::path::Path, sequence: u64, extra: &[(&str, &str)]) {
        let mut files = serde_json::Map::new();
        for (path, text) in super::PACK_YAML.iter().chain(extra) {
            let path = path.strip_prefix("plessor/").unwrap_or(path);
            files.insert(format!("plessor/{path}"), serde_json::json!(text));
        }
        let pack = serde_json::json!({"format": 1, "name": cfx_pack::NAME, "sequence": sequence,
            "made": "2026-11-21T07:00:00Z", "commit": "abcdef0123456789", "files": files});
        let path = cfx_pack::path_in(dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, pack.to_string()).unwrap();
    }

    fn ids(pack: &super::Pack) -> Vec<&str> {
        pack.templates.iter().map(|t| t.id.as_str()).collect()
    }

    /// A later pack in the toolchain directory takes the place of the copy compiled in,
    /// and says which it is. One no later, of another name, that does not read, or with a
    /// template plessor would not run or that can leave the target, is not used.
    #[test]
    fn a_later_pack_takes_the_place_of_the_compiled_copy_when_all_of_it_reads() {
        let later = cfx_pack::COMPILED.sequence + 1;
        let dir = std::env::temp_dir().join(format!("plessor-packs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(super::Pack::load(Some(&dir)).from.ends_with("compiled in"));
        install_pack(&dir, later, &[ACME_PROBE]);
        let pack = super::Pack::load(Some(&dir));
        assert!(ids(&pack).contains(&"acme-probe"));
        assert_eq!(
            pack.templates.len(),
            super::Pack::compiled().templates.len() + 1
        );
        assert_eq!(
            pack.from,
            format!(
                "crossfyre-templates {later} (abcdef0), from {}",
                cfx_pack::path_in(&dir).display()
            )
        );
        let no_request = ("plessor/x/none.yaml", "id: none\ninfo:\n  name: none\n");
        let broken = ("plessor/x/broken.yaml", "id: [");
        let leaves = template("leaves", "", WORD).replace("{{BaseURL}}/", "{{BaseURL}}@h.test/");
        let leaves = ("plessor/x/leaves.yaml", leaves.as_str());
        for (sequence, extra) in [
            (cfx_pack::COMPILED.sequence, &[ACME_PROBE][..]),
            (later, &[ACME_PROBE, no_request][..]),
            (later, &[ACME_PROBE, broken][..]),
            (later, &[ACME_PROBE, leaves][..]),
        ] {
            install_pack(&dir, sequence, extra);
            let pack = super::Pack::load(Some(&dir));
            assert!(pack.from.ends_with("compiled in"), "{sequence} {extra:?}");
            assert!(!ids(&pack).contains(&"acme-probe"));
        }
        std::fs::write(cfx_pack::path_in(&dir), b"not a pack").unwrap();
        assert!(super::Pack::load(Some(&dir)).from.ends_with("compiled in"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A template about one product runs where toolmark saw it; a general one, or one
    /// whose product cannot be seen from outside, always runs; with no products, or with
    /// --all-templates, everything runs.
    #[test]
    fn a_product_template_runs_where_toolmark_saw_its_product() {
        let parse = |meta: &str| super::check(&template("t", meta, WORD)).unwrap();
        let general = parse("");
        let apache = parse("    vendor: apache\n    product: http_server\n");
        let metabase = parse("    vendor: metabase\n    product: metabase\n");
        let unseen = parse("    vendor: apache\n    product: log4j\n    unseen: true\n");
        let seen = ["a:apache:http_server".to_string(), "not a name".to_string()];
        let choice = super::Choice::new(Some(&seen), false);
        assert!(choice.runs(&general) && choice.runs(&apache) && choice.runs(&unseen));
        assert!(!choice.runs(&metabase), "toolmark did not see Metabase");
        for everything in [
            super::Choice::new(None, false),
            super::Choice::new(Some(&seen), true),
        ] {
            assert!(
                [&general, &apache, &metabase, &unseen]
                    .iter()
                    .all(|t| everything.runs(t))
            );
        }
        let nothing_seen = super::Choice::new(Some(&[]), false);
        assert!(!nothing_seen.runs(&apache) && nothing_seen.runs(&general));
    }

    #[test]
    fn the_shipped_templates_pass_the_check() {
        let dir = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/templates"));
        assert_eq!(super::check_dir(dir, None), Vec::<String>::new());
    }
}
