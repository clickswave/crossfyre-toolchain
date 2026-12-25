//! `fingerprint`: toolmark's `fingerprint` operation on one target, inline, or on a list
//! of them, run as a scan with a handle (see `engine_scan`) whose rows, one a target, are
//! read back from what toolmark keeps.

use super::engine_scan::{Counting, EngineRun, Plan, Run, start_scan};
use super::{in_range, parse_args, result_size};
use crate::core::{CallNote, Done, Intent, Mcp, Reason, Refusal, RefusedDest, TrafficRequest};
use crate::engine::{self, Line, event_type};
use crate::findings;
use crate::guard::Dest;
use crate::peer::ClientPeer;
use crate::untrusted::RESULT_CAP;
use crate::{guard, kept, redact, untrusted};
use cfx_scope::Point;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// How many CVE leads a fingerprint shows; the count says how many there were.
const LEADS_SHOWN: usize = 10;

/// The most URLs one list may hold.
const URLS_MAX: usize = 500;

/// How many of a list's rows one answer reads before it says there are more.
const ROWS_READ: usize = 1000;

/// How many of the URLs a list left out are named; the count says how many there were.
const NOT_SENT_SHOWN: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    urls: Option<Vec<String>>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    wait_seconds: Option<u64>,
}

fn cancelled() -> Refusal {
    Refusal::new(
        Reason::Cancelled,
        "The call was cancelled before it finished.",
    )
}

pub(crate) async fn run(
    mcp: &Mcp,
    args: &Value,
    peer: &dyn ClientPeer,
    ct: &CancellationToken,
    note: &mut CallNote,
) -> Result<Done, Refusal> {
    let a: Args = parse_args(args)?;
    let timeout = in_range("timeout_seconds", a.timeout_seconds.unwrap_or(8), 1, 60)?;
    match (a.url, a.urls) {
        (Some(url), None) if a.wait_seconds.is_none() => {
            one(mcp, &url, timeout, peer, ct, note).await
        }
        (Some(_), None) => Err(Refusal::invalid(
            "wait_seconds is for a list: one url is fingerprinted before the call returns",
        )),
        (None, Some(urls)) => {
            let wait = in_range("wait_seconds", a.wait_seconds.unwrap_or(0), 0, 50)?;
            list(mcp, &urls, timeout, wait, peer, ct, note).await
        }
        _ => Err(Refusal::invalid(
            "give exactly one of url (one target, answered inline) or urls (a list, run as a \
             scan)",
        )),
    }
}

/// Fingerprint one target, and answer with what toolmark found once it has finished.
async fn one(
    mcp: &Mcp,
    url: &str,
    timeout: u64,
    peer: &dyn ClientPeer,
    ct: &CancellationToken,
    note: &mut CallNote,
) -> Result<Done, Refusal> {
    let dest = guard::parse_target(url).map_err(|e| Refusal::invalid(format!("url: {e}")))?;

    let pending = mcp
        .precheck(TrafficRequest {
            tool: "fingerprint",
            dests: vec![dest.clone()],
            intent: Intent::Read,
            point: Point::Request,
            pace: true,
            requests: 1,
            scan_start: false,
        })
        .await?;
    let port = mcp.engine("toolmark")?.port;
    let mut conn = engine::connect(port)
        .await
        .map_err(|_| mcp.engine_down("toolmark", port))?;
    let pacing = mcp
        .require(
            &mut conn,
            "toolmark",
            port,
            "fingerprint",
            &[
                "resolve",
                "block_internal",
                "rate_cap",
                "scope",
                "allow_private",
            ],
        )
        .await?;
    let clearance = mcp.confirm(pending, peer, None, note, ct).await?;
    if ct.is_cancelled() {
        return Err(cancelled());
    }
    peer.progress(0.0, Some(3.0), "connecting to toolmark")
        .await;

    // toolmark follows the landing page's redirects only while each hop is inside the
    // scope file, which it is sent, and checks a hop's address as this server would. A
    // name is pinned to the address the guard cleared, so toolmark does not look it up
    // again and get another one. A hop's address is held to the file's allow_private, as
    // this server's own guard holds it, whatever block_internal says for the targets. What
    // this server says of the scan, which toolmark keeps with it.
    let op = json!({
        "operation": "fingerprint",
        "response": "stream",
        "target": dest.url,
        "follow_redirects": true,
        "scope": mcp.scope.fence(),
        "resolve": clearance.pins(),
        "block_internal": clearance.block_internal(mcp.scope.allow_private),
        "allow_private": mcp.scope.allow_private,
        "timeout_ms": timeout * 1000,
        "rate_cap": mcp.scope.rate_cap(),
        "mcp": {"tool": "fingerprint", "process": mcp.session, "pid": std::process::id(),
                "scope_sha256": mcp.scope.sha256},
    });
    // The id toolmark kept the scan as, from its ack, which the scan is read back by.
    let mut scan_id: Option<String> = None;

    let (mut reader, _writer) = conn.start(&clearance, &op).await.map_err(|e| {
        Refusal::new(
            Reason::EngineError,
            format!("could not send to toolmark: {e}"),
        )
    })?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout + 10);
    let mut events: Vec<Value> = Vec::new();
    let mut error: Option<String> = None;
    let mut finished = false;
    loop {
        let next = tokio::select! {
            _ = ct.cancelled() => return Err(cancelled()),
            r = tokio::time::timeout_at(deadline, reader.next()) => r,
        };
        match next {
            Err(_) => {
                error = Some("toolmark did not finish in time".into());
                break;
            }
            Ok(Err(_)) | Ok(Ok(None)) => break,
            Ok(Ok(Some(Line::Event(v)))) => match event_type(&v) {
                "ack" => {
                    if let Some(kept) = v.get("scan").and_then(|s| s.as_str()) {
                        let id = crate::kept::scan_id("toolmark", kept);
                        note.set_scan(id.clone());
                        scan_id = Some(id);
                    }
                    peer.progress(1.0, Some(3.0), "fetching the target").await
                }
                "finding" => {
                    if events.len() < 500 {
                        events.push(v.get("data").cloned().unwrap_or(Value::Null));
                    }
                }
                "error" => {
                    let m = v.get("message").and_then(|m| m.as_str()).unwrap_or("");
                    error = Some(untrusted::clean(m, untrusted::NOTE_CAP));
                }
                "done" => {
                    finished = true;
                    break;
                }
                _ => {}
            },
            Ok(Ok(Some(_))) => {}
        }
    }
    peer.progress(2.0, Some(3.0), "reading the results").await;

    let service = events
        .iter()
        .find(|e| e.get("type").and_then(|t| t.as_str()) == Some("service"));
    if service.is_none() {
        let why = error.unwrap_or_else(|| {
            if finished {
                "toolmark finished without describing the service".into()
            } else {
                "toolmark closed the connection before finishing".into()
            }
        });
        return Err(Refusal::new(
            Reason::EngineError,
            format!("toolmark reported: {why}"),
        ));
    }

    let redact = mcp.settings.redact;
    let shown = |s: &str, cap: usize| {
        let (t, cut) = untrusted::sanitize(s, cap);
        (if redact { redact::redact_text(&t) } else { t }, cut)
    };
    let mut truncated = false;
    let mut technologies = Vec::new();
    let mut versions = Map::new();
    let mut evidence = Vec::new();
    let mut cve_leads = Vec::new();
    for e in &events {
        let kind = e.get("type").and_then(|t| t.as_str()).unwrap_or("");
        let name = untrusted::clean(e.get("name").and_then(|n| n.as_str()).unwrap_or(""), 200);
        match kind {
            "technology" => {
                // What refines it and could not be told apart from it.
                let candidates: Vec<String> = e
                    .get("candidates")
                    .and_then(|c| c.as_array())
                    .map(|c| {
                        c.iter()
                            .filter_map(|n| n.as_str())
                            .take(20)
                            .map(|n| untrusted::clean(n, 200))
                            .collect()
                    })
                    .unwrap_or_default();
                technologies.push(json!({
                    "name": name,
                    "category": untrusted::clean(e.get("category").and_then(|c| c.as_str()).unwrap_or(""), 200),
                    "cpe": untrusted::clean(e.get("cpe").and_then(|c| c.as_str()).unwrap_or(""), 200),
                    "confidence": e.get("confidence").filter(|c| c.is_number()).cloned().unwrap_or(Value::Null),
                    "candidates": candidates,
                    "version_range": untrusted::sanitize_value(
                        e.get("version_range").unwrap_or(&Value::Null),
                        200,
                        2,
                    ),
                    "distro": e
                        .get("distro")
                        .and_then(|d| d.as_str())
                        .map(|d| untrusted::clean(d, 200)),
                }));
                if let Some(v) = e
                    .get("version")
                    .and_then(|v| v.as_str())
                    .filter(|v| !v.is_empty())
                {
                    let (v, cut) = shown(v, 200);
                    truncated |= cut;
                    versions.insert(name.clone(), json!(v));
                }
                // toolmark sends each piece of evidence as an item of a list.
                let said: Vec<&str> = match e.get("evidence") {
                    Some(Value::Array(items)) => items.iter().filter_map(|i| i.as_str()).collect(),
                    Some(Value::String(s)) => vec![s.as_str()],
                    _ => Vec::new(),
                };
                let said = said.join("; ");
                if !said.is_empty() && evidence.len() < 20 {
                    let (ev, cut) = shown(&said, 500);
                    truncated |= cut;
                    evidence.push(json!({"technology": name, "evidence": ev}));
                }
            }
            "vulnerability" => {
                let num = |k: &str| {
                    e.get(k)
                        .filter(|v| v.is_number())
                        .cloned()
                        .unwrap_or(Value::Null)
                };
                let s = |k: &str| {
                    untrusted::clean(e.get(k).and_then(|v| v.as_str()).unwrap_or(""), 200)
                };
                let flag = |k: &str| e.get(k).and_then(Value::as_bool).unwrap_or(false);
                cve_leads.push(json!({
                    "cve": s("cve"),
                    "severity": findings::severity(&s("severity")),
                    "cvss": num("cvss"),
                    "kev": flag("kev"),
                    "epss": num("epss"),
                    "product": s("product"),
                    "confidence": "version-inferred",
                    "possible": flag("possible"),
                    "backport": flag("backport"),
                    "cve_data": s("cve_data"),
                    "reference": s("reference"),
                }));
            }
            _ => continue,
        }
    }
    let svc = service.cloned().unwrap_or(Value::Null);
    let status_code = svc.get("status_code").and_then(|s| s.as_u64());
    let mut text = |k: &str| -> Value {
        match svc.get(k).and_then(|v| v.as_str()) {
            Some(s) => {
                let (t, cut) = shown(s, 200);
                truncated |= cut;
                json!(t)
            }
            None => Value::Null,
        }
    };
    let title = text("title");
    let server = text("server");
    let mut target_data = json!({
        "untrusted": true,
        "title": title,
        "server": server,
        "versions": versions,
        "waf": untrusted::sanitize_value(svc.get("waf").unwrap_or(&Value::Null), 200, 3),
        "cdn": untrusted::sanitize_value(svc.get("cdn").unwrap_or(&Value::Null), 200, 3),
        "favicon": untrusted::sanitize_value(svc.get("favicon").unwrap_or(&Value::Null), 200, 3),
        "evidence": evidence,
        "truncated": truncated,
    });

    peer.progress(3.0, Some(3.0), "done").await;

    // A version string can match dozens of CVEs, most of which a distribution's build has
    // patched, and the whole list would crowd out everything else the agent reads. The
    // count is given, and the leads most likely to matter: known exploited first, then
    // by EPSS, then by CVSS. get_inventory has every one.
    let total = cve_leads.len();
    let backport = cve_leads.iter().filter(|l| l["backport"] == true).count();
    let rank = |l: &Value| {
        let f = |k: &str| l[k].as_f64().unwrap_or(0.0);
        (l["kev"] == true, f("epss"), f("cvss"))
    };
    cve_leads.sort_by(|a, b| {
        rank(b)
            .partial_cmp(&rank(a))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    cve_leads.truncate(LEADS_SHOWN);
    let mut value = json!({
        "scan_id": scan_id,
        "url": if redact { redact::redact_url(&dest.url) } else { dest.url.clone() },
        "status_code": status_code,
        "technologies": technologies,
        "cve_leads": cve_leads,
        "cve_leads_total": total,
        "cve_leads_backport": backport,
        "redirect_count": 0,
    });
    let redirected = Redirected::of(&svc, redact);
    redirected.show(&mut value, &mut target_data);
    if let Some((_, refused)) = &redirected.refused {
        note.refused.extend(refused.iter().cloned());
        value["note"] = json!(
            "toolmark stopped at a redirect it may not follow; target_data.refused_location \
             says where it pointed."
        );
    }
    value["target_data"] = target_data;
    note.result = Some(json!({
        "status": status_code,
        "technologies": value["technologies"].as_array().map(|a| a.len()),
        "cve_leads": total,
        "redirects": redirected.count,
    }));
    // Which pacing toolmark runs, as it said before the scan was sent.
    let paced = match &pacing {
        Some(p) => {
            value["pacing"] = json!(p);
            format!(" pacing: {p}.")
        }
        None => String::new(),
    };
    let leads = match (total, backport) {
        (0, _) => "no CVE leads".to_string(),
        (n, 0) => format!(
            "{n} CVE leads inferred from versions{}, so verify the build",
            if n > LEADS_SHOWN {
                format!(", the {LEADS_SHOWN} most likely to be exploited shown")
            } else {
                String::new()
            }
        ),
        (n, b) => format!(
            "{n} CVE leads inferred from versions{}, {b} of them on a distribution's build that \
             may carry the fix, so verify the build",
            if n > LEADS_SHOWN {
                format!(" (the {LEADS_SHOWN} most likely to be exploited shown)")
            } else {
                String::new()
            }
        ),
    };
    let hops = match (redirected.count, &redirected.refused) {
        (_, Some((reason, _))) => format!(" stopped at a redirect ({reason}),"),
        (0, None) => String::new(),
        (n, None) => format!(" after {n} redirect(s),"),
    };
    let summary = format!(
        "toolmark fingerprinted {}:{hops} HTTP {}, {} technologies, {leads}.{paced}",
        untrusted::clean(&dest.origin(), 200),
        status_code
            .map(|s| s.to_string())
            .unwrap_or_else(|| "?".into()),
        value["technologies"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0),
    );
    Ok(Done { value, summary })
}

/// Fingerprint each of `urls`, one target at a time, as a toolmark scan: answered with its
/// handle at once, or after `wait` seconds, and the rows of the targets it has finished.
/// A URL on a host and port the list already holds is left out, since a fingerprint is of
/// the host and port. A name that does not resolve, or only to addresses that may not be
/// dialled, is left out and said to be; one out of scope refuses the whole list.
async fn list(
    mcp: &Mcp,
    urls: &[String],
    timeout: u64,
    wait: u64,
    peer: &dyn ClientPeer,
    ct: &CancellationToken,
    note: &mut CallNote,
) -> Result<Done, Refusal> {
    if urls.is_empty() || urls.len() > URLS_MAX {
        return Err(Refusal::invalid(format!(
            "urls holds between 1 and {URLS_MAX} URLs"
        )));
    }
    let mut dests: Vec<Dest> = Vec::new();
    let mut repeated = 0;
    for u in urls {
        let d = guard::parse_target(u)
            .map_err(|e| Refusal::invalid(format!("urls: {}: {e}", untrusted::clean(u, 200))))?;
        // toolmark keeps a list's targets as one line, comma separated, which is how the
        // scan is found in scope again.
        if d.url.contains([',', ' ']) {
            return Err(Refusal::invalid(format!(
                "urls: {} has a comma in it, which a list cannot hold; fingerprint it on its \
                 own with url",
                untrusted::clean(u, 200)
            )));
        }
        if dests.iter().any(|x| x.key() == d.key()) {
            repeated += 1;
        } else {
            dests.push(d);
        }
    }

    let (pending, left_out) = mcp
        .precheck_list(TrafficRequest {
            tool: "fingerprint",
            dests,
            intent: Intent::Read,
            point: Point::Request,
            pace: false,
            requests: 0,
            scan_start: true,
        })
        .await?;
    let redact = mcp.settings.redact;
    let shown_url = |u: &str| {
        let u = untrusted::clean(u, 300);
        if redact { redact::redact_url(&u) } else { u }
    };
    let not_sent: Vec<Value> = left_out
        .iter()
        .take(NOT_SENT_SHOWN)
        .map(|(d, r)| json!({"url": shown_url(&d.url), "reason": r.reason.as_str()}))
        .collect();
    for (_, r) in &left_out {
        note.refused.extend(r.refused.iter().cloned());
    }
    let targets: Vec<String> = pending
        .cleared()
        .iter()
        .map(|c| c.dest.url.clone())
        .collect();
    let mut fields = Map::new();
    fields.insert("targets".into(), json!(targets));
    fields.insert("follow_redirects".into(), json!(true));
    fields.insert("timeout_ms".into(), json!(timeout * 1000));
    let plan = Plan {
        tool: "fingerprint",
        target: format!("{} targets", targets.len()),
        run: Run::Engine(EngineRun {
            engine: "toolmark",
            operation: "fingerprint",
            options: &[
                "resolve",
                "block_internal",
                "rate_cap",
                "targets",
                "scope",
                "allow_private",
            ],
            fields,
            words: Vec::new(),
            ack_wait: Duration::from_secs(5),
            phase: "fingerprinting targets",
            unit: "targets",
            counting: Counting::Progress,
        }),
        shown_endpoints: targets.clone(),
        test_writes: false,
        source: None,
        wait,
        write: None,
        on_start: None,
    };
    let mut value = start_scan(mcp, pending, plan, peer, ct, note).await?.value;
    value["not_sent"] = json!(not_sent);
    value["not_sent_count"] = json!(left_out.len());
    let scan = value["scan_id"].as_str().unwrap_or_default().to_string();
    let said = |rows: usize, more: bool| {
        let mut s = format!(
            "toolmark scan {scan} fingerprints {} target(s) one at a time and is {}: {} done, \
             {rows} row(s) under hosts{}.",
            targets.len(),
            value["status"].as_str().unwrap_or_default(),
            value["progress"]["done"],
            if more {
                ", more from get_scan with next_cursor"
            } else {
                ""
            },
        );
        if let Some(p) = value["pacing"].as_str() {
            s.push_str(&format!(" pacing: {p}."));
        }
        if repeated > 0 {
            s.push_str(&format!(
                " {repeated} URL(s) on a host and port listed already were left out."
            ));
        }
        if !left_out.is_empty() {
            s.push_str(&format!(
                " {} were sent nothing, as not_sent says: their names do not resolve, or \
                 resolve only to addresses the scope file does not allow.",
                left_out.len()
            ));
        }
        s.push_str(
            " Poll get_scan with next_cursor for the rows of the targets done since; \
             list_findings has every technology and CVE lead found.",
        );
        s
    };
    let mut out = value.clone();
    let summary = with_rows(mcp, &mut out, &scan, None, said).await;
    Ok(Done {
        value: out,
        summary,
    })
}

/// Whether scan `m` is a toolmark fingerprint, whose targets [`with_rows`] reads.
pub(crate) fn has_rows(m: &crate::jobs::JobMeta) -> bool {
    m.engine == "toolmark" && (m.tool == "fingerprint" || m.tool == "toolmark fingerprint")
}

/// A cursor into a fingerprint's rows: the id toolmark kept the last one read under.
fn cursor_text(id: i64) -> String {
    format!("h{id}")
}

/// The id a cursor of [`cursor_text`]'s names, when it is one.
pub(crate) fn parse_cursor(c: &str) -> Option<i64> {
    let digits = c.strip_prefix('h')?;
    if digits.is_empty() || digits.len() > 18 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Add to `value`, the answer about toolmark scan `scan_id`, the rows of the targets it has
/// finished after `after`, oldest first, with `next_cursor` and `more`: as many as fit a
/// result beside the summary `said` gives for that many rows and whether more are kept,
/// which is returned.
pub(crate) async fn with_rows(
    mcp: &Mcp,
    value: &mut Value,
    scan_id: &str,
    after: Option<i64>,
    said: impl Fn(usize, bool) -> String,
) -> String {
    let own = kept::parse_scan_id(scan_id).map(|(_, own)| own.to_string());
    let (rows, read_to, more) = match &own {
        Some(own) => rows(mcp, own, after.unwrap_or(0)).await,
        None => (Vec::new(), after.unwrap_or(0), false),
    };
    let mut k = rows.len();
    loop {
        value["hosts"] = json!(rows[..k].iter().map(|(_, r)| r).collect::<Vec<_>>());
        let at = match k {
            n if n == rows.len() => read_to,
            0 => after.unwrap_or(0),
            n => rows[n - 1].0,
        };
        let left = more || k < rows.len();
        value["next_cursor"] = json!(cursor_text(at));
        value["more"] = json!(left);
        let summary = said(k, left);
        if k == 0 || result_size(&summary, value) <= RESULT_CAP {
            return summary;
        }
        k -= (k / 10).max(1);
    }
}

/// The rows of toolmark scan `own`'s targets kept after finding `after`, each with the id
/// it was kept under, oldest first; the id of the last finding read; and whether toolmark
/// keeps more than were read.
async fn rows(mcp: &Mcp, own: &str, after: i64) -> (Vec<(i64, Value)>, i64, bool) {
    const PAGE: usize = 500;
    let redact = mcp.settings.redact;
    let mut out = Vec::new();
    let mut from = after;
    loop {
        let op = json!({"operation": "findings", "response": "instant", "scan": own,
                        "after": from, "limit": PAGE});
        let Some(answer) = kept::ask(mcp, "toolmark", op).await else {
            return (out, from, false);
        };
        let page = answer["findings"].as_array().cloned().unwrap_or_default();
        for f in &page {
            let Some(id) = f["id"].as_i64() else { continue };
            from = id;
            if let Some(row) = row(&f["data"], redact) {
                out.push((id, row));
            }
        }
        if page.len() < PAGE {
            return (out, from, false);
        }
        if out.len() >= ROWS_READ {
            return (out, from, true);
        }
    }
}

/// The reasons toolmark gives for a target it skipped, which go out as they are.
const SKIPPED: [&str; 5] = [
    "timed_out",
    "refused",
    "not_permitted",
    "failed",
    "fetch_failed",
];

/// One target of a fingerprint as a row: the URL asked, its status, the technologies found
/// and, under target_data, what its page said of itself; or why it was skipped. None for a
/// record that is not a target's.
fn row(d: &Value, redact: bool) -> Option<Value> {
    let shown = |v: &Value, cap: usize| -> Value {
        match v.as_str() {
            Some(s) => {
                let t = untrusted::sanitize(s, cap).0;
                json!(if redact { redact::redact_text(&t) } else { t })
            }
            None => Value::Null,
        }
    };
    let asked = d
        .get("asked")
        .and_then(Value::as_str)
        .or_else(|| d["target"].as_str())
        .unwrap_or_default();
    let url = untrusted::clean(asked, 300);
    let url = if redact {
        redact::redact_url(&url)
    } else {
        url
    };
    match d["type"].as_str()? {
        "unreachable" => {
            let reason = d["reason"].as_str().unwrap_or_default();
            Some(json!({
                "url": url,
                "status_code": null,
                "skipped": SKIPPED.iter().find(|s| **s == reason).copied().unwrap_or("failed"),
                "technologies": [],
                "target_data": {"untrusted": true, "detail": shown(&d["detail"], 300)},
            }))
        }
        "service" => {
            let mut names = Vec::new();
            let mut versions = Map::new();
            for t in d["tech"].as_array().into_iter().flatten().take(30) {
                let name = untrusted::clean(t["name"].as_str().unwrap_or_default(), 200);
                if let Some(v) = t["version"].as_str().filter(|v| !v.is_empty()) {
                    versions.insert(name.clone(), shown(&json!(v), 100));
                }
                names.push(name);
            }
            let mut row = json!({
                "url": url,
                "status_code": d["status_code"].as_u64(),
                "skipped": null,
                "technologies": names,
            });
            let mut target_data = json!({
                "untrusted": true,
                "title": shown(&d["title"], 200),
                "server": shown(&d["server"], 200),
                "versions": versions,
                "waf": untrusted::sanitize_value(&d["waf"], 200, 3),
                "cdn": untrusted::sanitize_value(&d["cdn"], 200, 3),
            });
            // A row stays short: where the redirects ended, or why they stopped, and only
            // when there were any.
            let redirected = Redirected::of(d, redact);
            if let Some(f) = &redirected.final_url {
                target_data["final_url"] = json!(f);
            }
            if let Some((reason, _)) = &redirected.refused {
                row["redirect_refused"] = json!(reason);
            }
            row["target_data"] = target_data;
            Some(row)
        }
        _ => None,
    }
}

/// What a service record says of the landing page's redirects, as send_http_request says
/// its own: how many were followed, where each went and where they ended, and where a
/// chain stopped, why, and the host that was refused, for the audit line.
struct Redirected {
    count: usize,
    final_url: Option<String>,
    hops: Vec<Value>,
    refused: Option<(&'static str, Vec<RefusedDest>)>,
    refused_location: Option<String>,
}

impl Redirected {
    fn of(svc: &Value, redact: bool) -> Self {
        let url = |u: &str| {
            let u = untrusted::clean(u, 300);
            if redact { redact::redact_url(&u) } else { u }
        };
        let hops: Vec<Value> = svc["redirects"]
            .as_array()
            .into_iter()
            .flatten()
            .take(5)
            .map(|h| {
                json!({"status": h["status"].as_u64(),
                       "location": url(h["location"].as_str().unwrap_or_default())})
            })
            .collect();
        let final_url = (!hops.is_empty())
            .then(|| svc["target"].as_str().map(url))
            .flatten();
        // A chain that reached the limit just ends, as send_http_request's does.
        let reason = match svc["redirect_stopped"]["reason"].as_str() {
            Some("out_of_scope") => Some(Reason::RedirectOutOfScope.as_str()),
            Some("not_http") => Some(Reason::InvalidArguments.as_str()),
            Some("private_address") => Some(Reason::PrivateAddress.as_str()),
            Some("metadata_address") => Some(Reason::MetadataAddress.as_str()),
            Some("unresolvable") => Some(Reason::Unresolvable.as_str()),
            _ => None,
        };
        let location = svc["redirect_stopped"]["location"]
            .as_str()
            .unwrap_or_default();
        let refused = reason.map(|r| {
            let at = guard::parse_target(location)
                .ok()
                .filter(|_| r != "invalid_arguments");
            let dests = at
                .map(|d| RefusedDest {
                    host: untrusted::clean(&d.host, 200),
                    port: d.port,
                    at: "redirect_hop",
                })
                .into_iter()
                .collect();
            (r, dests)
        });
        Self {
            count: hops.len(),
            final_url,
            hops,
            refused_location: refused.as_ref().map(|_| url(location)),
            refused,
        }
    }

    /// Put it in a single fingerprint's answer.
    fn show(&self, value: &mut Value, target_data: &mut Value) {
        value["redirect_count"] = json!(self.count);
        target_data["redirects"] = json!(self.hops);
        if let Some(f) = &self.final_url {
            target_data["final_url"] = json!(f);
        }
        if let (Some((reason, _)), Some(loc)) = (&self.refused, &self.refused_location) {
            value["redirect_refused"] = json!({"reason": reason});
            target_data["refused_location"] = json!(loc);
        }
    }
}
