//! What the engines kept, read back through their daemons: the scans and what they found,
//! wherever they were started from (this server, another one, the command line or the
//! Workbench). The server keeps no file of its own about them.
//!
//! Only what is inside the loaded scope file is ever shown. A session works under one
//! engagement's scope, and a scan of a target outside it is another engagement's: it is
//! not listed, and an id of one is answered as if there were none.

use crate::budget::ScanSent;
use crate::core::Mcp;
use crate::jobs::{self, Counts, JobMeta, Owner, Progress};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The engines whose daemons keep scans, as MCP reads them.
pub(crate) const ENGINES: [&str; 5] = ["plessor", "toolmark", "voyage", "doorward", "ambulo"];

/// What `engine`'s daemon answers `op` with, or None when it is not running or does not
/// answer it.
pub(crate) async fn ask(mcp: &Mcp, engine: &str, op: Value) -> Option<Value> {
    answered(mcp, engine, op).await.ok().flatten()
}

/// What `engine`'s daemon answers `op` with, None when it is not installed or not running,
/// or why there is no answer to read from one that is running. It is not running when
/// another account listens on its port.
async fn answered(mcp: &Mcp, engine: &str, op: Value) -> Result<Option<Value>, String> {
    let Some(port) = port_of(mcp, engine) else {
        return Ok(None);
    };
    let Ok(conn) = crate::engine::connect(port).await else {
        return Ok(None);
    };
    let answer = match conn.local(&op).await {
        Ok(answer) => answer,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if answer["status"] == "completed" {
        return Ok(Some(answer));
    }
    let why = answer["message"]
        .as_str()
        .unwrap_or("its answer was not one");
    Err(crate::untrusted::clean(why, 300))
}

/// The port of `engine`'s daemon, or None when it is not installed.
fn port_of(mcp: &Mcp, engine: &str) -> Option<u16> {
    let installed = |e: &&crate::EngineInfo| e.name == engine && e.installed;
    mcp.settings.engines.iter().find(installed).map(|e| e.port)
}

/// Whether `target`, a scan's as its engine kept it, is inside the loaded scope file: each
/// of the hosts it names is admitted by an entry.
pub(crate) fn in_scope(mcp: &Mcp, target: &str) -> bool {
    let hosts: Vec<(String, Option<u16>)> = target
        .split([',', ' '])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .filter_map(|t| {
            if t.contains("://") {
                crate::guard::parse_target(t)
                    .ok()
                    .map(|d| (d.host, Some(d.port)))
            } else {
                match t.rsplit_once(':') {
                    Some((h, p)) if p.parse::<u16>().is_ok() && !h.contains(':') => {
                        Some((h.to_ascii_lowercase(), p.parse().ok()))
                    }
                    _ => Some((t.trim_matches(['[', ']']).to_ascii_lowercase(), None)),
                }
            }
        })
        .collect();
    !hosts.is_empty()
        && hosts.iter().all(|(host, port)| {
            mcp.scope
                .per_entry
                .iter()
                .any(|(_, s)| s.admits(host, *port))
        })
}

/// The ports `settings` say a scan tried, as `[first, last]` ranges, or None when they name
/// none. A list of scans says ranges, and a scan read alone its ports one by one.
fn ports_tried(settings: &Value) -> Option<Vec<(u64, u64)>> {
    let ports = settings["ports"].as_array().filter(|p| !p.is_empty())?;
    // One that does not read is a port no file admits.
    let port = |v: &Value| v.as_u64().unwrap_or(u64::MAX);
    Some(
        ports
            .iter()
            .map(|p| match p.as_array() {
                Some(r) => (port(&r[0]), r.get(1).map_or(u64::MAX, port)),
                None => (port(p), port(p)),
            })
            .collect(),
    )
}

/// Whether `row`, a scan as `engine` kept it, is inside the loaded scope file. voyage's
/// target is a domain, which is inside when the file lists it or a `*.` entry covers it.
/// doorward's is a host, inside when every port the scan tried there is admitted, as
/// the file can admit a host on some ports only. Every other target is inside when
/// [`in_scope`] says so.
fn row_in_scope(mcp: &Mcp, engine: &str, row: &Value) -> bool {
    let target = row["target"].as_str().unwrap_or_default();
    match (engine, ports_tried(&row["settings"])) {
        // An enumeration's domain, or the names a takeover check was given.
        ("voyage", _) => {
            let names: Vec<&str> = target
                .split([',', ' '])
                .map(|t| t.trim().trim_end_matches('.'))
                .filter(|t| !t.is_empty())
                .collect();
            !names.is_empty()
                && names.iter().all(|name| {
                    mcp.scope
                        .per_entry
                        .iter()
                        .any(|(_, s)| s.admits_zone(name, false))
                })
        }
        ("doorward", Some(ports)) => {
            let hosts: Vec<&str> = target
                .split([',', ' '])
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            !hosts.is_empty()
                && hosts.iter().all(|host| {
                    ports.iter().all(|(first, last)| {
                        (*first..=*last).all(|p| {
                            u16::try_from(p).is_ok_and(|port| {
                                mcp.scope
                                    .per_entry
                                    .iter()
                                    .any(|(_, s)| s.admits(host, Some(port)))
                            })
                        })
                    })
                })
        }
        _ => in_scope(mcp, target),
    }
}

/// A scan's id here, from its engine and the engine's own id.
pub(crate) fn scan_id(engine: &str, id: &str) -> String {
    format!("s_{engine}_{id}")
}

/// A finding's id here, from its engine and the engine's own id.
pub(crate) fn finding_id(engine: &str, id: i64) -> String {
    format!("f_{engine}_{id}")
}

/// The engine and the engine's own id an id here names, when it is one.
pub(crate) fn parse_scan_id(id: &str) -> Option<(&'static str, &str)> {
    if !jobs::valid_scan_id(id) {
        return None;
    }
    let rest = id.strip_prefix("s_")?;
    let (engine, own) = rest.split_once('_')?;
    Some((ENGINES.iter().find(|e| **e == engine)?, own))
}

pub(crate) fn parse_finding_id(id: &str) -> Option<(&'static str, i64)> {
    if !jobs::valid_finding_id(id) {
        return None;
    }
    let rest = id.strip_prefix("f_")?;
    let (engine, own) = rest.split_once('_')?;
    Some((ENGINES.iter().find(|e| **e == engine)?, own.parse().ok()?))
}

fn millis(at: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(at)
        .map(|d| d.timestamp_millis())
        .unwrap_or(0)
}

/// The words a scan's state is said in here. A scan its engine stopped is cancelled when
/// this server stopped it, and interrupted otherwise: its daemon went away, or a client
/// gone with its connection took it with it.
fn status(mcp: &Mcp, id: &str, engine_status: &str) -> String {
    match engine_status {
        "queued" | "running" => jobs::RUNNING,
        "completed" => jobs::COMPLETED,
        "failed" => jobs::FAILED,
        _ if mcp.was_cancelled(id) => jobs::CANCELLED,
        _ => jobs::INTERRUPTED,
    }
    .to_string()
}

/// A scan as its engine keeps it, in the shape this server shows one: what this server
/// said of it when it started it is under the `mcp` of its settings.
fn meta_of(mcp: &Mcp, engine: &str, row: &Value) -> JobMeta {
    let own = row["id"].as_str().unwrap_or_default();
    let id = scan_id(engine, own);
    let settings = &row["settings"];
    let said = &settings["mcp"];
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let created_at = text(&row["created_at"]);
    let updated_at = text(&row["updated_at"]);
    let status = status(mcp, &id, row["status"].as_str().unwrap_or_default());
    let by_severity: BTreeMap<String, u64> = row["by_severity"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_u64().unwrap_or(0)))
                .collect()
        })
        .unwrap_or_default();
    let progress = &row["progress"];
    JobMeta {
        tool: said["tool"].as_str().map_or_else(
            || {
                format!(
                    "{engine} {}",
                    settings["operation"].as_str().unwrap_or("scan")
                )
            },
            str::to_string,
        ),
        engine: engine.to_string(),
        target: text(&row["target"]),
        endpoints: said["endpoints"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        finished_at: jobs::is_terminal(&status).then(|| updated_at.clone()),
        status,
        cancel: None,
        created_ms: millis(&created_at),
        updated_ms: millis(&updated_at),
        created_at,
        updated_at,
        owner: Owner {
            session: text(&said["process"]),
            pid: said["pid"].as_u64().unwrap_or(0) as u32,
        },
        progress: Progress {
            done: progress["processed"].as_u64().unwrap_or(0),
            total: progress["total"].as_u64().unwrap_or(0),
            phase: text(&progress["phase"]),
        },
        counts: Counts {
            findings: row["findings"].as_u64().unwrap_or(0),
            by_severity,
        },
        error: None,
        notes: Vec::new(),
        scope_sha256: said["scope_sha256"].as_str().map(str::to_string),
        cancellable: said["cancellable"].as_bool().unwrap_or(false),
        test_writes: said["test_writes"].as_bool().unwrap_or(false),
        source: said.get("source").filter(|s| !s.is_null()).cloned(),
        scan_start: said["scan_start"].as_bool().unwrap_or(false),
        id,
    }
}

/// What the engines answered when asked to list their scans.
pub(crate) struct Listed {
    /// The scans whose target is in scope, newest first.
    pub scans: Vec<JobMeta>,
    /// Each engine that is running and whose list could not be read, and why.
    pub unread: Vec<(&'static str, String)>,
    /// The engines that are not installed or not running.
    pub stopped: Vec<&'static str>,
}

impl Listed {
    /// Say in a list of [`Listed::scans`] which installed engines it holds none of, and why.
    pub(crate) fn say_missing(&self, mcp: &Mcp, value: &mut Value, summary: &mut String) {
        if !self.unread.is_empty() {
            value["unread"] = unread_json(&self.unread);
            summary.push_str(&format!(
                " Not every engine's scans could be read: {}.",
                unread_text(&self.unread)
            ));
        }
        let mut stopped = self.stopped.clone();
        stopped.retain(|e| port_of(mcp, e).is_some());
        say_stopped(&stopped, value, summary);
    }
}

/// The engines that did not give all they keep, and why, as a result lists them.
pub(crate) fn unread_json(unread: &[(&'static str, String)]) -> Value {
    unread
        .iter()
        .map(|(engine, why)| json!({"engine": engine, "why": why}))
        .collect()
}

/// [`unread_json`], as a summary says it.
pub(crate) fn unread_text(unread: &[(&'static str, String)]) -> String {
    let each: Vec<String> = unread
        .iter()
        .map(|(engine, why)| format!("{engine} ({why})"))
        .collect();
    each.join(", ")
}

/// Say in a result which installed engines are not running, so that a list without what
/// they keep is not read as whole. Nothing is left to read until a person starts them, so
/// this is apart from `unread`, which a cursor reads on from.
pub(crate) fn say_stopped(stopped: &[&'static str], value: &mut Value, summary: &mut String) {
    if stopped.is_empty() {
        return;
    }
    let start = |engine: &str| format!("crossfyre extension start {engine}");
    value["not_running"] = stopped
        .iter()
        .map(|engine| json!({"engine": engine, "start": start(engine)}))
        .collect();
    let starts: Vec<String> = stopped.iter().map(|e| format!("`{}`", start(e))).collect();
    summary.push_str(&format!(
        " Not running, so anything they keep is left out: {}. Start with {}.",
        stopped.join(", "),
        starts.join(", ")
    ));
}

/// The scans the engines list whose target is in scope, and the engines that did not list
/// theirs.
pub(crate) async fn listed(mcp: &Mcp) -> Listed {
    // The engines are asked together, so one that is not running costs one refused
    // connect and not one each. On Windows a refused connect is tried again before it
    // fails, which took half a second an engine when they were asked in turn.
    let list = |engine: &'static str| async move {
        let op = json!({"operation": "scans", "response": "instant"});
        (engine, answered(mcp, engine, op).await)
    };
    let [a, b, c, d, e] = ENGINES;
    let (a, b, c, d, e) = tokio::join!(list(a), list(b), list(c), list(d), list(e));
    let mut all = Vec::new();
    let mut unread = Vec::new();
    let mut stopped = Vec::new();
    for (engine, answer) in [a, b, c, d, e] {
        let answer = match answer {
            Ok(Some(answer)) => answer,
            Ok(None) => {
                stopped.push(engine);
                continue;
            }
            Err(why) => {
                unread.push((engine, why));
                continue;
            }
        };
        for row in answer["scans"].as_array().into_iter().flatten() {
            if row_in_scope(mcp, engine, row) {
                all.push(meta_of(mcp, engine, row));
            }
        }
    }
    all.sort_by(|x, y| (y.created_ms, &y.id).cmp(&(x.created_ms, &x.id)));
    Listed {
        scans: all,
        unread,
        stopped,
    }
}

/// What the scans of each installed engine sent, in scope or not, or None for an engine
/// that did not say.
pub(crate) async fn sent(mcp: &Mcp) -> Vec<(&'static str, Option<Vec<ScanSent>>)> {
    let said = |engine: &'static str| async move { (engine, sent_by(mcp, engine).await) };
    let [a, b, c, d, e] = ENGINES;
    let (a, b, c, d, e) = tokio::join!(said(a), said(b), said(c), said(d), said(e));
    [a, b, c, d, e]
        .into_iter()
        .filter(|(engine, _)| port_of(mcp, engine).is_some())
        .collect()
}

/// What each scan `engine` keeps a count for sent, or None when it did not say all of it.
/// A count that is no whole number is as large as one gets, and a time that does not read
/// is now, so neither counts for less than it was.
async fn sent_by(mcp: &Mcp, engine: &str) -> Option<Vec<ScanSent>> {
    let mut all: Vec<ScanSent> = Vec::new();
    loop {
        let after = all.last().map(|s| s.id.clone());
        let op = json!({"operation": "sent", "response": "instant", "after": after});
        let answer = ask(mcp, engine, op).await?;
        for row in answer["sent"].as_array()? {
            all.push(ScanSent {
                engine: engine.to_string(),
                id: row["id"].as_str()?.to_string(),
                requests: row["requests"].as_u64().unwrap_or(u64::MAX),
                updated_ms: row["updated_at"]
                    .as_str()
                    .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
                    .map_or_else(jobs::now_ms, |at| at.timestamp_millis()),
                target: row["target"].clone(),
                ports: row["ports"].clone(),
            });
        }
        if !answer["more"].as_bool()? {
            return Some(all);
        }
        if all.last().map(|s| &s.id) == after.as_ref() {
            return None;
        }
    }
}

/// Whether a scan the request budget keeps is inside the loaded scope file, as its row is.
pub(crate) fn sent_in_scope(mcp: &Mcp, s: &ScanSent) -> bool {
    let row = json!({"target": s.target, "settings": {"ports": s.ports}});
    row_in_scope(mcp, &s.engine, &row)
}

/// Scan `id` as its engine keeps it, with what it said, or None when there is none in
/// scope by that id.
pub(crate) async fn scan(mcp: &Mcp, id: &str) -> Option<JobMeta> {
    let (engine, own) = parse_scan_id(id)?;
    let answer = ask(
        mcp,
        engine,
        json!({"operation": "scan_info", "response": "instant", "id": own}),
    )
    .await?;
    let row = &answer["scan"];
    if !row_in_scope(mcp, engine, row) {
        return None;
    }
    let mut meta = meta_of(mcp, engine, row);
    if let Some(said) = mcp.cancelled(&meta.id) {
        meta.cancel = said.how.map(str::to_string);
        if let Some(why) = said.why {
            meta.note(why);
        }
    }
    for note in row["notes"].as_array().into_iter().flatten() {
        let message = note["message"].as_str().unwrap_or_default().to_string();
        if note["level"] == "error" {
            meta.error = Some(message);
        } else {
            meta.note(message);
        }
    }
    Some(meta)
}

/// A finding as its engine kept it, in the shape this server shows one, marked as what
/// the target said, or None for a kind that is no finding here.
fn shown(engine: &str, row: &Value) -> Option<Value> {
    let own = row["id"].as_i64()?;
    let scan = scan_id(engine, row["scan"].as_str()?);
    let id = finding_id(engine, own);
    let stamp = crate::findings::Stamp {
        id,
        scan_id: &scan,
        seq: own as u64,
        recorded_ms: millis(row["found"].as_str().unwrap_or_default()),
    };
    let data = &row["data"];
    match engine {
        "plessor" => Some(crate::findings::from_plessor(data, stamp)),
        "toolmark" => crate::findings::from_toolmark(data, stamp),
        _ => Some(crate::findings::from_result(engine, data, stamp)),
    }
}

/// `f`, a finding of scan `of`, masked when `of` tested a request captured somewhere
/// else: it was the captured URL and session that were tested, which the model never saw
/// unmasked, whatever `--no-redact` says about results.
fn captured(of: &JobMeta, mut f: Value) -> Value {
    if of.source.is_some() {
        crate::findings::redact_finding(&mut f);
    }
    f
}

/// Where a list of findings stands in each engine's: the last finding read of each, or 0
/// for one with none read yet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FindingsCursor(pub BTreeMap<&'static str, i64>);

impl FindingsCursor {
    pub(crate) fn text(&self) -> String {
        let mut s = String::from("k");
        for (engine, id) in &self.0 {
            s.push_str(&format!("_{engine}-{id}"));
        }
        s
    }

    pub(crate) fn parse(c: &str) -> Option<Self> {
        let rest = c.strip_prefix('k')?;
        if rest.len() > 200 {
            return None;
        }
        let mut at = BTreeMap::new();
        for part in rest.split('_').skip(1) {
            let (engine, id) = part.split_once('-')?;
            let engine = ENGINES.iter().find(|e| **e == engine)?;
            at.insert(*engine, id.parse::<i64>().ok().filter(|n| *n >= 0)?);
        }
        Some(Self(at))
    }

    /// Where the list stands in `engine`'s findings, which has a place in it from now on.
    pub(crate) fn place(&mut self, engine: &'static str) -> i64 {
        *self.0.entry(engine).or_insert(0)
    }

    /// Stand after `f`, a finding as this server shows it.
    pub(crate) fn pass(&mut self, f: &Value) {
        if let Some((engine, id)) = f["id"].as_str().and_then(parse_finding_id) {
            self.0.insert(engine, id);
        }
    }
}

/// What one read of the findings kept gave.
pub(crate) struct FindingsPage {
    pub found: Vec<Value>,
    /// Whether more were read than `found` holds.
    pub more: bool,
    /// Each engine whose findings in scope could not all be read, and why.
    pub unread: Vec<(&'static str, String)>,
    /// The installed engines that are not running and are not in `unread`, whose findings,
    /// if they kept any in scope, are not in `found`.
    pub stopped: Vec<&'static str>,
}

/// The most findings an engine answers one `findings` request with, as `cfx_db` caps it.
const ENGINE_FINDINGS_AT_MOST: usize = 500;

/// Why the findings of an engine a list was reading could not be read on.
const STOPPED: &str = "it is no longer running";

/// The findings of `scan`, or of every scan listed in scope, oldest first, after `at`, at
/// most `limit`, each as this server shows it. Each engine that has a scan to read, or that
/// could not say, is given a place in `at`, so a later read from there says so when the
/// engine has stopped, and with it whatever it still had to give.
pub(crate) async fn findings(
    mcp: &Mcp,
    scan: Option<&JobMeta>,
    at: &mut FindingsCursor,
    limit: usize,
) -> FindingsPage {
    // The scans in scope, so a finding of one out of it is never shown, and those of a
    // request captured somewhere else, whose findings stay masked (see [`captured`]). A
    // scan asked for is not looked for on its engine's list, as an old one is on none.
    let (all, mut unread, stopped) = match scan {
        Some(_) => (Vec::new(), Vec::new(), Vec::new()),
        None => {
            let Listed {
                scans,
                mut unread,
                stopped,
            } = listed(mcp).await;
            for (engine, _) in &unread {
                at.place(engine);
            }
            let (read_before, mut stopped): (Vec<_>, Vec<_>) =
                stopped.into_iter().partition(|e| at.0.contains_key(e));
            unread.extend(read_before.into_iter().map(|e| (e, STOPPED.to_string())));
            stopped.retain(|e| port_of(mcp, e).is_some());
            (scans, unread, stopped)
        }
    };
    let in_scope = scan.map_or(all.as_slice(), std::slice::from_ref);
    let own = scan.and_then(|m| parse_scan_id(&m.id)).map(|(_, own)| own);
    let mut found: Vec<(i64, &'static str, i64, Value)> = Vec::new();
    let mut more = false;
    // An engine with no scan in scope has no finding to show.
    for engine in ENGINES {
        if !in_scope.iter().any(|m| m.engine == engine) {
            continue;
        }
        let mut from = at.place(engine);
        // How many to ask for at once: no more than an engine answers one request with, so
        // an answer shorter than asked for is the end, and fewer when an answer was too long
        // to read, as one of findings this large can be.
        let mut batch = (limit + 1).min(ENGINE_FINDINGS_AT_MOST);
        // Read on past findings out of scope until enough are in.
        loop {
            let mut op = json!({"operation": "findings", "response": "instant",
                                "after": from, "limit": batch});
            if let Some(own) = own {
                op["scan"] = json!(own);
            }
            let answer = match answered(mcp, engine, op).await {
                Ok(Some(answer)) => answer,
                Err(_) if batch > 1 => {
                    batch /= 2;
                    continue;
                }
                Err(why) => {
                    unread.push((engine, why));
                    break;
                }
                Ok(None) => {
                    unread.push((engine, STOPPED.to_string()));
                    break;
                }
            };
            let rows = answer["findings"].as_array().cloned().unwrap_or_default();
            let got = rows.len();
            for row in rows {
                let Some(id) = row["id"].as_i64() else {
                    continue;
                };
                from = id;
                let scan = scan_id(engine, row["scan"].as_str().unwrap_or_default());
                let Some(of) = in_scope.iter().find(|m| m.id == scan) else {
                    continue;
                };
                if let Some(f) = shown(engine, &row).map(|f| captured(of, f)) {
                    let ms = f["recorded_ms"].as_i64().unwrap_or(0);
                    found.push((ms, engine, id, f));
                }
            }
            if got < batch || found.len() > limit {
                break;
            }
        }
    }
    found.sort_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
    if found.len() > limit {
        more = true;
        found.truncate(limit);
    }
    FindingsPage {
        found: found.into_iter().map(|(.., f)| f).collect(),
        more,
        unread,
        stopped,
    }
}

/// Finding `id` as its engine kept it, with the scan it is of, or None when there is none
/// in scope by that id.
pub(crate) async fn kept_finding(mcp: &Mcp, id: &str) -> Option<(&'static str, Value, JobMeta)> {
    let (engine, own) = parse_finding_id(id)?;
    let mut answer = ask(
        mcp,
        engine,
        json!({"operation": "finding", "response": "instant", "id": own}),
    )
    .await?;
    let row = answer["finding"].take();
    let of = scan(
        mcp,
        &scan_id(engine, row["scan"].as_str().unwrap_or_default()),
    )
    .await?;
    Some((engine, row, of))
}

/// Finding `id`, as this server shows it, or None when there is none in scope by that id.
pub(crate) async fn finding(mcp: &Mcp, id: &str) -> Option<Value> {
    let (engine, row, of) = kept_finding(mcp, id).await?;
    shown(engine, &row).map(|f| captured(&of, f))
}

/// What a finding of scan `of` shows of the target, masked as its finding is.
pub(crate) fn masked(of: &JobMeta, text: &str, redact: bool) -> String {
    if redact || of.source.is_some() {
        crate::redact::redact_text(text)
    } else {
        text.to_string()
    }
}

/// How many of `scans` this scope file's servers started that are running now.
pub(crate) fn running(mcp: &Mcp, scans: &[JobMeta]) -> usize {
    scans
        .iter()
        .filter(|m| m.status == jobs::RUNNING && m.scope_sha256 == mcp.scope.sha256)
        .count()
}

/// How many of `scans` this scope file's servers started as scans since `since_ms`.
pub(crate) fn starts_since(mcp: &Mcp, scans: &[JobMeta], since_ms: i64) -> usize {
    scans
        .iter()
        .filter(|m| m.scan_start && m.created_ms >= since_ms && m.scope_sha256 == mcp.scope.sha256)
        .count()
}
