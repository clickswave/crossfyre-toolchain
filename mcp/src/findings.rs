//! One finding shape for both engines, with what the target wrote kept apart.
//!
//! The fields at the top level are the ones the engine decided: which class, how
//! severe, where. Anything the target supplied (a description quoting its page,
//! evidence, a version string read from a header) goes under `target_data`, which
//! says `untrusted: true` on every finding so a client never has to guess which half
//! is which.

use crate::redact;
use crate::untrusted::{self, DESCRIPTION_CAP, EVIDENCE_MAX, LIST_DESCRIPTION_CAP, NAME_CAP};
use serde_json::{Map, Value, json};

/// The fields of a stored finding that are not the engine's own.
const EXTRA_CAP: usize = 8 * 1024;

pub(crate) struct Stamp<'a> {
    pub id: String,
    pub scan_id: &'a str,
    pub seq: u64,
    pub recorded_ms: i64,
}

pub(crate) fn severity(s: &str) -> &'static str {
    match s.trim().to_ascii_lowercase().as_str() {
        "info" | "informational" => "info",
        "low" => "low",
        "medium" | "moderate" => "medium",
        "high" => "high",
        "critical" => "critical",
        _ => "unknown",
    }
}

pub(crate) fn severity_rank(s: &str) -> u8 {
    match severity(s) {
        "info" => 1,
        "low" => 2,
        "medium" => 3,
        "high" => 4,
        "critical" => 5,
        _ => 0,
    }
}

fn top(v: Option<&Value>) -> Value {
    match v {
        Some(Value::String(s)) if !s.is_empty() => Value::String(untrusted::clean(s, NAME_CAP)),
        Some(Value::Number(n)) => Value::String(n.to_string()),
        _ => Value::Null,
    }
}

fn text_of(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn target_data(description: &str, evidence: &str, extra: Map<String, Value>) -> Value {
    let (description, d_cut) = untrusted::sanitize(description, DESCRIPTION_CAP);
    let (evidence, e_cut) = untrusted::sanitize(evidence, EVIDENCE_MAX);
    let (evidence, b_cut) = untrusted::cap_bytes(&evidence, EVIDENCE_MAX);
    let extra = untrusted::sanitize_value(&Value::Object(extra), 1000, 4);
    let extra = if extra.to_string().len() > EXTRA_CAP {
        json!({"omitted": "the engine's extra fields were larger than 8 KB"})
    } else {
        extra
    };
    json!({
        "untrusted": true,
        "description": description,
        "evidence": evidence,
        "extra": extra,
        "truncated": d_cut || e_cut || b_cut,
    })
}

fn base(st: Stamp<'_>, source: &str) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("id".into(), json!(st.id));
    o.insert("scan_id".into(), json!(st.scan_id));
    o.insert("seq".into(), json!(st.seq));
    o.insert("recorded_ms".into(), json!(st.recorded_ms));
    o.insert("source".into(), json!(source));
    o.insert("verifiable".into(), json!(false));
    o
}

/// A plessor finding, which already comes in the shared `finding` crate shape.
pub(crate) fn from_plessor(data: &Value, st: Stamp<'_>) -> Value {
    const KNOWN: &[&str] = &[
        "type",
        "vuln_class",
        "name",
        "severity",
        "confidence",
        "description",
        "source",
        "target",
        "url",
        "matched_at",
        "method",
        "param",
        "location",
        "template",
        "evidence",
    ];
    let mut o = base(st, "plessor");
    o.insert("source_detail".into(), top(data.get("source")));
    o.insert("vuln_class".into(), top(data.get("vuln_class")));
    o.insert("name".into(), top(data.get("name")));
    let sev = severity(data.get("severity").and_then(|s| s.as_str()).unwrap_or(""));
    o.insert("severity".into(), json!(sev));
    o.insert("confidence".into(), top(data.get("confidence")));
    o.insert(
        "url".into(),
        top(data.get("url").or_else(|| data.get("matched_at"))),
    );
    o.insert("method".into(), top(data.get("method")));
    o.insert("param".into(), top(data.get("param")));
    o.insert("location".into(), top(data.get("location")));
    o.insert("template".into(), top(data.get("template")));
    // Kept with the proof verify_finding sends again.
    o.insert(
        "verifiable".into(),
        json!(data.get("proof").is_some_and(Value::is_object)),
    );
    let extra: Map<String, Value> = data
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| !KNOWN.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    o.insert(
        "target_data".into(),
        target_data(
            &text_of(data.get("description")),
            &text_of(data.get("evidence")),
            extra,
        ),
    );
    Value::Object(o)
}

/// A toolmark technology or version-matched CVE lead. Service and environment
/// records are summaries of the run rather than findings, and are not stored.
pub(crate) fn from_toolmark(data: &Value, st: Stamp<'_>) -> Option<Value> {
    let kind = data.get("type").and_then(|t| t.as_str())?;
    let mut o = base(st, "toolmark");
    o.insert("source_detail".into(), top(data.get("source")));
    o.insert("url".into(), top(data.get("target")));
    o.insert("method".into(), json!("GET"));
    o.insert("param".into(), Value::Null);
    o.insert("location".into(), Value::Null);
    o.insert("template".into(), Value::Null);
    let mut extra = Map::new();
    match kind {
        "technology" => {
            o.insert("vuln_class".into(), json!("technology"));
            o.insert("name".into(), top(data.get("name")));
            o.insert("severity".into(), json!("info"));
            o.insert("confidence".into(), top(data.get("confidence")));
            for k in [
                "category",
                "version",
                "cpe",
                "candidates",
                "version_range",
                "distro",
            ] {
                if let Some(v) = data.get(k) {
                    extra.insert(k.into(), v.clone());
                }
            }
            o.insert(
                "target_data".into(),
                target_data("", &text_of(data.get("evidence")), extra),
            );
        }
        "vulnerability" => {
            o.insert("vuln_class".into(), json!("cve"));
            o.insert("name".into(), top(data.get("name")));
            let sev = severity(data.get("severity").and_then(|s| s.as_str()).unwrap_or(""));
            o.insert("severity".into(), json!(sev));
            o.insert("confidence".into(), json!("version-inferred"));
            for k in [
                "cve",
                "cvss",
                "kev",
                "epss",
                "product",
                "version",
                "possible",
                "backport",
                "cve_data",
                "reference",
            ] {
                if let Some(v) = data.get(k) {
                    extra.insert(k.into(), v.clone());
                }
            }
            o.insert(
                "target_data".into(),
                target_data(&text_of(data.get("description")), "", extra),
            );
        }
        _ => return None,
    }
    Some(Value::Object(o))
}

/// A takeover voyage found. What voyage decided is at the top: the kind, how severe, how
/// sure, and the name. What it read from DNS and the name's pages, its description, the
/// records it followed and what each name server answered, goes under `target_data`.
fn from_takeover(data: &Value, st: Stamp<'_>) -> Value {
    const SHOWN: &[&str] = &[
        "type",
        "source",
        "severity",
        "name",
        "confidence",
        "target",
        "matched_at",
        "description",
        "evidence",
    ];
    let mut o = base(st, "voyage");
    o.insert("source_detail".into(), top(data.get("source")));
    o.insert("vuln_class".into(), json!("takeover"));
    o.insert("name".into(), top(data.get("name")));
    let sev = severity(data.get("severity").and_then(|s| s.as_str()).unwrap_or(""));
    o.insert("severity".into(), json!(sev));
    o.insert("confidence".into(), top(data.get("confidence")));
    o.insert("url".into(), top(data.get("target")));
    o.insert("method".into(), Value::Null);
    o.insert("param".into(), Value::Null);
    o.insert("location".into(), Value::Null);
    o.insert("template".into(), Value::Null);
    let extra: Map<String, Value> = data
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| !SHOWN.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    o.insert(
        "target_data".into(),
        target_data(
            &text_of(data.get("description")),
            &text_of(data.get("evidence")),
            extra,
        ),
    );
    Value::Object(o)
}

/// What voyage, doorward or ambulo found: a name, an open port, a path. Each is said as
/// a finding of `info` severity unless the engine gave it one, with the rest of what the
/// engine kept as what the target said. A takeover voyage found is shaped by
/// `from_takeover`.
pub(crate) fn from_result(engine: &str, data: &Value, st: Stamp<'_>) -> Value {
    if engine == "voyage" && data.get("type").and_then(|t| t.as_str()) == Some("takeover") {
        return from_takeover(data, st);
    }
    let text = |k: &str| {
        data.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let mut description = String::new();
    let mut next = None;
    let (class, name, url, evidence) = match engine {
        "voyage" => {
            let host = text("subdomain");
            if let Some(dns) = data.get("dns") {
                description = resolved(dns);
                next = next_step(dns);
            }
            ("subdomain", host.clone(), host, String::new())
        }
        "doorward" => {
            let at = format!(
                "{}:{}",
                text("host"),
                data.get("port").cloned().unwrap_or_default()
            );
            let service = text("service");
            let name = if service.is_empty() {
                format!("{at} open")
            } else {
                format!("{at} open ({service})")
            };
            ("open-port", name, at, text("banner"))
        }
        _ => {
            let url = text("url");
            ("content", url.clone(), url, String::new())
        }
    };
    let mut o = base(st, engine);
    o.insert("source_detail".into(), top(data.get("source")));
    o.insert("vuln_class".into(), json!(class));
    o.insert("name".into(), top(Some(&json!(name))));
    let sev = severity(
        data.get("severity")
            .and_then(|s| s.as_str())
            .unwrap_or("info"),
    );
    o.insert("severity".into(), json!(sev));
    o.insert("confidence".into(), json!("observed"));
    o.insert("url".into(), top(Some(&json!(url))));
    o.insert("method".into(), Value::Null);
    o.insert("param".into(), Value::Null);
    o.insert("location".into(), Value::Null);
    o.insert("template".into(), Value::Null);
    if let Some(n) = next {
        o.insert("next_step".into(), json!(n));
    }
    let extra: Map<String, Value> = data
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| !["type", "banner", "severity"].contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    o.insert(
        "target_data".into(),
        target_data(&description, &evidence, extra),
    );
    Value::Object(o)
}

/// The most CNAMEs voyage follows from a name. A chain that long may go on past its last.
const CNAME_HOPS: usize = 8;

/// What voyage's resolvers said of a name, in a line that a list of findings keeps: the
/// answer first, then the records. The records are what the name's zone says.
fn resolved(dns: &Value) -> String {
    let list = |k: &str| -> Vec<String> {
        dns[k]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (cname, a, aaaa) = (list("cname"), list("a"), list("aaaa"));
    let withheld = dns["withheld"].as_u64().unwrap_or(0);
    let via = match cname.as_slice() {
        [] => String::new(),
        chain => format!(" through CNAME {}", chain.join(" > ")),
    };
    match dns["answer"].as_str().unwrap_or_default() {
        "resolves" => {
            let mut parts = Vec::new();
            if !a.is_empty() {
                parts.push(format!("A {}", a.join(", ")));
            }
            if !aaaa.is_empty() {
                parts.push(format!("AAAA {}", aaaa.join(", ")));
            }
            match withheld {
                0 => {}
                1 => parts.push(
                    "1 address withheld, which the scope file would not let a send reach"
                        .to_string(),
                ),
                n => parts.push(format!(
                    "{n} addresses withheld, which the scope file would not let a send reach"
                )),
            }
            format!("Resolves{via}: {}.", parts.join("; "))
        }
        "dangling" if cname.len() >= CNAME_HOPS => format!(
            "Dangling: its CNAME chain ends in a name that does not exist, at or past the \
             last of the {} names followed ({}).",
            cname.len(),
            cname.join(" > ")
        ),
        "dangling" => format!(
            "Dangling: its CNAME chain ends in a name that does not exist ({}).",
            cname.join(" > ")
        ),
        "nxdomain" => "Does not resolve: the name does not exist.".to_string(),
        "no_address" => format!("Does not resolve: the name exists{via} with no A or AAAA record."),
        "servfail" => "Does not resolve: the resolvers answered SERVFAIL, which a lame NS \
                       delegation gives too."
            .to_string(),
        "unanswered" => "Not known: the resolvers did not answer every query about it.".to_string(),
        _ => String::new(),
    }
}

/// What to do next with a name voyage looked up, when there is something: said outside
/// `target_data`, since it is the toolchain's own advice and not what the target wrote.
fn next_step(dns: &Value) -> Option<&'static str> {
    match dns["answer"].as_str()? {
        "dangling" => Some("A takeover lead: check the name with check_takeover."),
        "servfail" => Some("check_takeover asks the name servers whether the delegation is lame."),
        _ => None,
    }
}

fn redact_strings(v: &mut Value) {
    match v {
        Value::String(s) => *s = redact::redact_text(s),
        Value::Array(a) => a.iter_mut().for_each(redact_strings),
        Value::Object(o) => {
            for (k, x) in o.iter_mut() {
                match x.as_str() {
                    Some(s) if redact::sensitive_name(k) => *x = json!(redact::hidden_under(k, s)),
                    _ => redact_strings(x),
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn redact_finding(f: &mut Value) {
    if let Some(u) = f.get("url").and_then(|u| u.as_str()) {
        let r = redact::redact_url(u);
        f["url"] = json!(r);
    }
    if let Some(td) = f.get_mut("target_data") {
        redact_strings(td);
    }
}

/// A finding in a list: description shortened, no evidence and no extra fields.
pub(crate) fn list_view(stored: &Value, redact: bool) -> Value {
    let mut f = stored.clone();
    if let Some(o) = f.as_object_mut() {
        o.remove("recorded_ms");
    }
    if let Some(td) = f.get_mut("target_data").and_then(|t| t.as_object_mut()) {
        let d = td
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .to_string();
        let (d, cut) = untrusted::sanitize(&d, LIST_DESCRIPTION_CAP);
        let was = td
            .get("truncated")
            .and_then(|t| t.as_bool())
            .unwrap_or(false);
        td.insert("description".into(), json!(d));
        td.remove("evidence");
        td.remove("extra");
        td.insert("truncated".into(), json!(was || cut));
    }
    if redact {
        redact_finding(&mut f);
    }
    f
}

/// One finding in full, with evidence cut to what the caller asked for.
pub(crate) fn full_view(stored: &Value, evidence_bytes: usize, redact: bool) -> Value {
    let mut f = stored.clone();
    if let Some(o) = f.as_object_mut() {
        o.remove("recorded_ms");
    }
    if let Some(td) = f.get_mut("target_data").and_then(|t| t.as_object_mut()) {
        let e = td
            .get("evidence")
            .and_then(|d| d.as_str())
            .unwrap_or("")
            .to_string();
        let (e, cut) = untrusted::cap_bytes(&e, evidence_bytes.min(EVIDENCE_MAX));
        let was = td
            .get("truncated")
            .and_then(|t| t.as_bool())
            .unwrap_or(false);
        td.insert("evidence".into(), json!(e));
        td.insert("truncated".into(), json!(was || cut));
    }
    if redact {
        redact_finding(&mut f);
    }
    f
}

/// Shorten the evidence of a full finding until the result fits.
pub(crate) fn shrink_evidence(f: &mut Value) -> bool {
    let Some(td) = f.get_mut("target_data").and_then(|t| t.as_object_mut()) else {
        return false;
    };
    let e = td
        .get("evidence")
        .and_then(|d| d.as_str())
        .unwrap_or("")
        .to_string();
    if e.is_empty() {
        return false;
    }
    let (e, _) = untrusted::cap_bytes(&e, e.len() / 2);
    td.insert("evidence".into(), json!(e));
    td.insert("truncated".into(), json!(true));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain voyage stopped following names the end it reached, which still exists, so
    /// the text says the name that does not exist is that one or past it.
    #[test]
    fn a_dangling_chain_cut_at_the_hop_limit_says_where_it_was_cut() {
        let chain: Vec<String> = (1..=CNAME_HOPS)
            .map(|n| format!("c{n}.corp.test"))
            .collect();
        let said = resolved(&json!({"answer": "dangling", "cname": chain, "a": [], "aaaa": []}));
        assert_eq!(
            said,
            "Dangling: its CNAME chain ends in a name that does not exist, at or past the last \
             of the 8 names followed (c1.corp.test > c2.corp.test > c3.corp.test > c4.corp.test \
             > c5.corp.test > c6.corp.test > c7.corp.test > c8.corp.test)."
        );
        let said = resolved(&json!({"answer": "dangling", "cname": ["c1.corp.test"]}));
        assert_eq!(
            said,
            "Dangling: its CNAME chain ends in a name that does not exist (c1.corp.test)."
        );
    }
}
