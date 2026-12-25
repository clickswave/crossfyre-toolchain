//! Reading scans and findings back, as the engines keep them, and stopping a scan. Nothing
//! here sends traffic. Only scans of targets inside the loaded scope file are shown: one
//! outside it, or an id of one, is answered as none (see `kept`).

use super::engine_scan::scan_view;
use super::{in_range, parse_args, result_size};
use crate::core::{CallNote, Done, Mcp, Reason, Refusal};
use crate::findings;
use crate::jobs::{self, JobMeta};
use crate::kept::{self, FindingsCursor};
use crate::untrusted::{self, EVIDENCE_DEFAULT, EVIDENCE_MAX, RESULT_CAP};
use crate::{redact, saved};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;

const STATUSES: [&str; 5] = [
    jobs::RUNNING,
    jobs::COMPLETED,
    jobs::FAILED,
    jobs::CANCELLED,
    jobs::INTERRUPTED,
];
const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

fn scan_id_arg(id: &str) -> Result<(), Refusal> {
    if jobs::valid_scan_id(id) {
        Ok(())
    } else {
        Err(Refusal::invalid(
            "scan_id is s_, an engine's name, _ and the engine's id for the scan",
        ))
    }
}

fn not_found(what: &str) -> Refusal {
    Refusal::new(Reason::NotFound, format!("no {what} with that id"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListScansArgs {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
}

pub(crate) fn scan_row(m: &JobMeta, redact: bool) -> Value {
    let target = untrusted::clean(&m.target, 200);
    json!({
        "scan_id": m.id,
        "tool": m.tool,
        "target": if redact { redact::redact_url(&target) } else { target },
        "status": m.status,
        "created_at": m.created_at,
        "counts": {"findings": m.counts.findings, "by_severity": m.counts.by_severity},
    })
}

pub(crate) async fn list_scans(mcp: &Mcp, args: &Value) -> Result<Done, Refusal> {
    let a: ListScansArgs = parse_args(args)?;
    let limit = in_range("limit", a.limit.unwrap_or(20), 1, 50)? as usize;
    if let Some(s) = &a.status
        && !STATUSES.contains(&s.as_str())
    {
        return Err(Refusal::invalid(format!(
            "status must be one of {}",
            STATUSES.join(", ")
        )));
    }
    let after = match &a.cursor {
        Some(c) => Some(
            jobs::parse_scan_cursor(c)
                .ok_or_else(|| Refusal::invalid("cursor is not one this server returned"))?,
        ),
        None => None,
    };
    let mut all: Vec<JobMeta> = kept::scans(mcp)
        .await
        .into_iter()
        .filter(|m| a.status.as_deref().is_none_or(|s| m.status == s))
        .filter(|m| {
            after
                .as_ref()
                .is_none_or(|(ms, id)| (m.created_ms, &m.id) < (*ms, id))
        })
        .collect();
    all.sort_by(|x, y| (y.created_ms, &y.id).cmp(&(x.created_ms, &x.id)));
    let more = all.len() > limit;
    all.truncate(limit);
    let rows: Vec<Value> = all
        .iter()
        .map(|m| scan_row(m, mcp.settings.redact))
        .collect();
    let (summary, value) = fit(rows.len(), |k| {
        let mut value = json!({"scans": rows[..k]});
        if (more || k < rows.len()) && k > 0 {
            value["next_cursor"] = json!(jobs::scan_cursor(&all[k - 1]));
        }
        (format!("{k} scan(s), newest first."), value)
    });
    Ok(Done { value, summary })
}

/// Build a page of the first `k` items for the largest `k` that fits the result cap.
/// A list drops items from its end, and the cursor it returns points at the last
/// item kept, so nothing is skipped.
fn fit(n: usize, build: impl Fn(usize) -> (String, Value)) -> (String, Value) {
    let mut k = n;
    loop {
        let (summary, value) = build(k);
        if k <= 1 || result_size(&summary, &value) <= RESULT_CAP {
            return (summary, value);
        }
        k -= 1;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanIdArgs {
    scan_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetScanArgs {
    scan_id: String,
    #[serde(default)]
    cursor: Option<String>,
}

pub(crate) async fn get_scan(mcp: &Mcp, args: &Value) -> Result<Done, Refusal> {
    let a: GetScanArgs = parse_args(args)?;
    scan_id_arg(&a.scan_id)?;
    let after = match &a.cursor {
        Some(c) => Some(
            super::fingerprint::parse_cursor(c)
                .ok_or_else(|| Refusal::invalid("cursor is not one this server returned"))?,
        ),
        None => None,
    };
    let m = kept::scan(mcp, &a.scan_id)
        .await
        .ok_or_else(|| not_found("scan"))?;
    if after.is_some() && !super::fingerprint::has_rows(&m) {
        return Err(Refusal::invalid(
            "cursor reads on through the rows of a fingerprint, and this scan is not one",
        ));
    }
    let mut value = scan_view(&m, mcp.settings.redact);
    // Back off with each poll of the same scan: 5, 10, 20, then 30 s.
    let polls = mcp
        .polls
        .lock()
        .map(|mut p| {
            let n = p.entry(m.id.clone()).or_insert(0);
            *n += 1;
            *n
        })
        .unwrap_or(1);
    if !jobs::is_terminal(&m.status) {
        value["poll_after_seconds"] = json!(match polls {
            1 => 5,
            2 => 10,
            3 => 20,
            _ => 30,
        });
    }
    let target = untrusted::clean(&m.target, 200);
    value["tool"] = json!(m.tool);
    value["target"] = json!(if mcp.settings.redact {
        redact::redact_url(&target)
    } else {
        target
    });
    value["created_at"] = json!(m.created_at);
    value["finished_at"] = json!(m.finished_at);
    value["cancel"] = json!(m.cancel);
    let summary = format!(
        "Scan {} ({}) is {}: {} of {} done, {} findings.",
        m.id, m.tool, m.status, m.progress.done, m.progress.total, m.counts.findings
    );
    // A fingerprint's targets, one row each, read on from the cursor.
    if super::fingerprint::has_rows(&m) {
        let said = |rows: usize, more: bool| {
            format!(
                "{summary} {rows} target row(s) under hosts{}.",
                if more {
                    "; pass next_cursor for more"
                } else {
                    "; pass next_cursor later for the targets done since"
                }
            )
        };
        let summary = super::fingerprint::with_rows(mcp, &mut value, &m.id, after, said).await;
        return Ok(Done { value, summary });
    }
    Ok(Done { value, summary })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFindingsArgs {
    #[serde(default)]
    scan_id: Option<String>,
    #[serde(default)]
    severity_min: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
}

pub(crate) async fn list_findings(mcp: &Mcp, args: &Value) -> Result<Done, Refusal> {
    let a: ListFindingsArgs = parse_args(args)?;
    let limit = in_range("limit", a.limit.unwrap_or(20), 1, 50)? as usize;
    let min = match &a.severity_min {
        Some(s) if SEVERITIES.contains(&s.as_str()) => findings::severity_rank(s),
        Some(_) => {
            return Err(Refusal::invalid(format!(
                "severity_min must be one of {}",
                SEVERITIES.join(", ")
            )));
        }
        None => 0,
    };
    let after = match &a.cursor {
        Some(c) => FindingsCursor::parse(c)
            .ok_or_else(|| Refusal::invalid("cursor is not one this server returned"))?,
        None => FindingsCursor::default(),
    };
    let scan = match &a.scan_id {
        Some(id) => {
            scan_id_arg(id)?;
            Some(kept::scan(mcp, id).await.ok_or_else(|| not_found("scan"))?)
        }
        None => None,
    };
    // Oldest first, after the cursor: the cursor from the last page always returns only
    // what was kept since, which is how a running scan is followed. A page is read on
    // until it holds enough at the severity asked for, or nothing more is kept. The cursor
    // stands after the last finding looked at, so those past the limit are left for the
    // next page.
    let mut items: Vec<Value> = Vec::new();
    let mut at = after.clone();
    let (more, unread) = loop {
        let page = kept::findings(mcp, scan.as_ref(), &mut at, limit).await;
        let mut found = page.found.into_iter();
        for f in found.by_ref() {
            at.pass(&f);
            if findings::severity_rank(f["severity"].as_str().unwrap_or("")) >= min {
                items.push(f);
                if items.len() == limit {
                    break;
                }
            }
        }
        let more = page.more || found.len() > 0;
        if items.len() == limit || !more {
            break (more, page.unread);
        }
    };
    let shown: Vec<Value> = items
        .iter()
        .map(|f| findings::list_view(f, mcp.settings.redact))
        .collect();
    let (summary, value) = fit(shown.len(), |k| {
        let mut next = after.clone();
        for f in &items[..k] {
            next.pass(f);
        }
        if k == shown.len() {
            next = at.clone();
        }
        for engine in at.0.keys() {
            next.place(engine);
        }
        let more = more || k < shown.len();
        let mut value = json!({
            "findings": shown[..k],
            "next_cursor": next.text(),
            "more": more || !unread.is_empty(),
        });
        let mut summary = format!(
            "{k} finding(s){}. Pass next_cursor to read on, or later to see only newer ones.",
            if more { ", more available" } else { "" }
        );
        if !unread.is_empty() {
            value["unread"] = unread_json(&unread);
            summary.push_str(&format!(
                " Not every engine could be read to the end: {}. next_cursor reads the rest once it \
                 can be.",
                unread_text(&unread)
            ));
        }
        (summary, value)
    });
    Ok(Done { value, summary })
}

/// The engines whose findings could not all be read, and why, as a result lists them.
fn unread_json(unread: &[(&'static str, String)]) -> Value {
    unread
        .iter()
        .map(|(engine, why)| json!({"engine": engine, "why": why}))
        .collect()
}

/// [`unread_json`], as a summary says it.
fn unread_text(unread: &[(&'static str, String)]) -> String {
    let each: Vec<String> = unread
        .iter()
        .map(|(engine, why)| format!("{engine} ({why})"))
        .collect();
    each.join(", ")
}

/// The fields `export_findings` gives, one string a finding.
const FIELDS: [&str; 6] = ["name", "url", "host", "vuln_class", "param", "template"];
/// Findings one read of the scan's list gives, and the most one export reads.
const EXPORT_PAGE: usize = 1000;
const EXPORT_MAX: usize = 100_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportArgs {
    scan_id: String,
    field: String,
    #[serde(default)]
    severity_min: Option<String>,
    #[serde(default)]
    distinct: Option<bool>,
    #[serde(default)]
    save_to: Option<String>,
}

/// The host a finding names: `https://a.test:8443/x`, `a.test:22`, `[::1]:22` and
/// `a.test` name `a.test` and `::1`, as voyage, doorward and the URL engines keep them.
fn host_of(at: &str) -> Option<String> {
    let host = if at.contains("://") {
        transport::Url::parse(at).ok()?.host_str()?.to_string()
    } else {
        let h = at.split(['/', '?', '#']).next()?;
        match h.strip_prefix('[') {
            Some(rest) => rest.split(']').next()?.to_string(),
            None => match h.rsplit_once(':') {
                Some((name, port))
                    if !name.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    name.into()
                }
                _ => h.to_string(),
            },
        }
    };
    let host = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// `field` of finding `f`, as `export_findings` gives it, or None when it has none.
fn field_of(f: &Value, field: &str, redact: bool) -> Option<String> {
    let text = |k: &str| f[k].as_str().filter(|s| !s.trim().is_empty());
    let raw = match field {
        "host" => host_of(text("url").or_else(|| text("name"))?)?,
        _ => text(field)?.to_string(),
    };
    let v = untrusted::clean(&raw, untrusted::NAME_CAP).replace(['\n', '\t'], " ");
    Some(match (redact, field) {
        (false, _) => v,
        (true, "url") => redact::redact_url(&v),
        (true, _) => redact::redact_text(&v),
    })
}

/// One field of every finding of a scan, in one call: inline while it fits a result, or
/// written to a file with `save_to`, one value a line.
pub(crate) async fn export_findings(mcp: &Mcp, args: &Value) -> Result<Done, Refusal> {
    let a: ExportArgs = parse_args(args)?;
    scan_id_arg(&a.scan_id)?;
    let Some(field) = FIELDS.iter().find(|f| **f == a.field) else {
        return Err(Refusal::invalid(format!(
            "field must be one of {}",
            FIELDS.join(", ")
        )));
    };
    let min = match &a.severity_min {
        Some(s) if SEVERITIES.contains(&s.as_str()) => findings::severity_rank(s),
        Some(_) => {
            return Err(Refusal::invalid(format!(
                "severity_min must be one of {}",
                SEVERITIES.join(", ")
            )));
        }
        None => 0,
    };
    if let Some(l) = &a.save_to
        && !saved::label_ok(l)
    {
        return Err(Refusal::invalid(
            "save_to is a label of 1 to 40 characters of a-z, 0-9 and -",
        ));
    }
    let distinct = a.distinct.unwrap_or(true);
    let scan = kept::scan(mcp, &a.scan_id)
        .await
        .ok_or_else(|| not_found("scan"))?;

    let redact = mcp.settings.redact;
    let mut at = FindingsCursor::default();
    let (mut read, mut matched, mut without) = (0usize, 0usize, 0usize);
    let mut seen = HashSet::new();
    let mut values: Vec<String> = Vec::new();
    let (more, unread) = loop {
        let page = kept::findings(mcp, Some(&scan), &mut at, EXPORT_PAGE).await;
        read += page.found.len();
        for f in &page.found {
            at.pass(f);
            if findings::severity_rank(f["severity"].as_str().unwrap_or("")) < min {
                continue;
            }
            matched += 1;
            match field_of(f, field, redact) {
                Some(v) if !distinct || seen.insert(v.clone()) => values.push(v),
                Some(_) => {}
                None => without += 1,
            }
        }
        if !page.more || read >= EXPORT_MAX {
            break (page.more || !page.unread.is_empty(), page.unread);
        }
    };

    let what = format!(
        "{matched} finding(s) of {}{}: {} {}{field} value(s){}{}{}.",
        a.scan_id,
        match &a.severity_min {
            Some(s) => format!(" at {s} or above"),
            None => String::new(),
        },
        values.len(),
        if distinct { "distinct " } else { "" },
        if without > 0 {
            format!(", {without} finding(s) with none")
        } else {
            String::new()
        },
        if more {
            format!("; only the first {read} findings kept were read")
        } else {
            String::new()
        },
        if unread.is_empty() {
            String::new()
        } else {
            format!(", as the rest could not be: {}", unread_text(&unread))
        }
    );
    let mut value = json!({
        "scan_id": a.scan_id,
        "field": field,
        "findings": matched,
        "count": values.len(),
        "more": more,
    });
    if !unread.is_empty() {
        value["unread"] = unread_json(&unread);
    }
    if let Some(label) = &a.save_to {
        let mut text = values.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        // What was masked went into the file, and the result says so as it would of
        // values it held.
        let hid = redact::note(&json!({ "saved": text }), redact);
        let (dir, label) = (mcp.dir.clone(), label.clone());
        let written = tokio::task::spawn_blocking(move || {
            saved::write(&dir, &label, "txt", text.as_bytes(), None)
        })
        .await;
        let s = match written {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Err(Refusal::new(
                    Reason::RequestFailed,
                    format!("The values could not be saved: {e}."),
                ));
            }
            Err(_) => {
                return Err(Refusal::new(
                    Reason::RequestFailed,
                    "The values could not be saved.",
                ));
            }
        };
        value["saved"] = s.json();
        if let Some(n) = hid {
            value["redacted"] = n;
        }
        let summary = format!("{what} Saved one a line as {}.", s.id);
        return Ok(Done { value, summary });
    }

    let mut k = values.len();
    loop {
        value["target_data"] = json!({
            "untrusted": true,
            "values": values[..k],
            "truncated": k < values.len(),
        });
        let summary = if k < values.len() {
            format!("{what} The first {k} fit a result; save_to writes them all to a file.")
        } else {
            what.clone()
        };
        if k == 0 || result_size(&summary, &value) <= RESULT_CAP {
            return Ok(Done { value, summary });
        }
        k -= (k / 10).max(1);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetFindingArgs {
    finding_id: String,
    #[serde(default)]
    evidence_bytes: Option<u64>,
}

pub(crate) async fn get_finding(mcp: &Mcp, args: &Value) -> Result<Done, Refusal> {
    let a: GetFindingArgs = parse_args(args)?;
    if !jobs::valid_finding_id(&a.finding_id) {
        return Err(Refusal::invalid(
            "finding_id is f_, an engine's name, _ and the engine's id for the finding",
        ));
    }
    let bytes = in_range(
        "evidence_bytes",
        a.evidence_bytes.unwrap_or(EVIDENCE_DEFAULT as u64),
        0,
        EVIDENCE_MAX as u64,
    )? as usize;
    let stored = kept::finding(mcp, &a.finding_id)
        .await
        .ok_or_else(|| not_found("finding"))?;
    let mut value = findings::full_view(&stored, bytes, mcp.settings.redact);
    let summary = format!(
        "Finding {} from scan {}: {} ({}).",
        a.finding_id,
        value["scan_id"].as_str().unwrap_or(""),
        value["vuln_class"].as_str().unwrap_or(""),
        value["severity"].as_str().unwrap_or("")
    );
    while result_size(&summary, &value) > RESULT_CAP && findings::shrink_evidence(&mut value) {}
    Ok(Done { value, summary })
}

pub(crate) async fn cancel_scan(
    mcp: &Mcp,
    args: &Value,
    note: &mut CallNote,
) -> Result<Done, Refusal> {
    let a: ScanIdArgs = parse_args(args)?;
    scan_id_arg(&a.scan_id)?;
    note.set_scan(a.scan_id.clone());
    let running = mcp
        .running
        .lock()
        .ok()
        .and_then(|r| r.get(&a.scan_id).cloned());
    let (status, cancel, note_text) = match running {
        Some(job) => {
            let how = mcp.cancel_running(&job).await;
            let status = job
                .meta
                .lock()
                .map(|m| m.status.clone())
                .unwrap_or_else(|_| jobs::CANCELLED.into());
            let text = (how == "requested").then_some(
                "the engine did not confirm it, and stops the scan once it finds its \
                 connection closed",
            );
            (status, Some(how), text)
        }
        None => {
            let m = kept::scan(mcp, &a.scan_id)
                .await
                .ok_or_else(|| not_found("scan"))?;
            if m.status == jobs::RUNNING && m.owner.session != mcp.session {
                return Err(Refusal::new(
                    Reason::OtherProcess,
                    format!(
                        "scan {} belongs to another crossfyre mcp process (pid {}); cancel it \
                         from the client that started it",
                        m.id, m.owner.pid
                    ),
                ));
            }
            // Running, ours, and not a scan with a handle: a fingerprint whose call is
            // still open. It ends when that call returns.
            if m.status == jobs::RUNNING {
                return Err(Refusal::invalid(format!(
                    "scan {} is a {} call still in progress; it ends when that call returns \
                     and cannot be cancelled on its own",
                    m.id, m.tool
                )));
            }
            (m.status, None, None)
        }
    };
    note.result = Some(json!({"status": status, "cancel": cancel}));
    let summary = match cancel {
        Some(c) => format!("Scan {}: cancel {c}; status {status}.", a.scan_id),
        None => format!("Scan {} had already ended: {status}.", a.scan_id),
    };
    let mut value = json!({"scan_id": a.scan_id, "status": status, "cancel": cancel});
    if let Some(t) = note_text {
        value["note"] = json!(t);
    }
    Ok(Done { value, summary })
}

#[cfg(test)]
mod unit {
    use super::host_of;

    #[test]
    fn a_host_is_read_however_an_engine_keeps_where_it_found_something() {
        for (at, host) in [
            ("https://API.a.test:8443/x?q=1", Some("api.a.test")),
            ("http://[::1]:8080/", Some("::1")),
            ("a.test", Some("a.test")),
            ("A.Test.", Some("a.test")),
            ("a.test:22", Some("a.test")),
            ("10.0.0.5:3306", Some("10.0.0.5")),
            ("[2001:db8::1]:22", Some("2001:db8::1")),
            ("2001:db8::1", Some("2001:db8::1")),
            ("a.test/path?x=1", Some("a.test")),
            ("", None),
            ("https://", None),
        ] {
            assert_eq!(host_of(at).as_deref(), host, "{at}");
        }
    }
}
