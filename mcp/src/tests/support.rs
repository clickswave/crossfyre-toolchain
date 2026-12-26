//! Fixtures for the rails: listeners that count what reaches them, an engine daemon
//! that records what it was asked, a client that answers on cue, and a resolver that
//! says what a name points at without DNS.

use crate::audit::Audit;
use crate::core::{CallOutput, Mcp, Settings, ToolResult};
use crate::guard::{BoxFut, Resolver};
use crate::peer::{Answer, ClientPeer, Question};
use crate::scope_file;
use crate::{EngineInfo, WorkbenchMode};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        // Short: a fake Workbench's socket goes in control/ under it, and macOS refuses a
        // socket path over 103 bytes, 49 of which its temp directory already takes.
        let id = uuid::Uuid::new_v4().simple().to_string();
        let p = std::env::temp_dir().join(format!("cfx-mcp-{}", &id[..16]));
        std::fs::create_dir(&p).expect("temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        TempDir(p)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

/// Write a file only its owner can change, whatever the umask, as the server
/// requires of a scope file.
pub(crate) fn write_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// A target

pub(crate) enum Reply {
    Ok {
        headers: Vec<(String, String)>,
        body: String,
    },
    Redirect(String),
    /// A 307 to here, which keeps the method and the body.
    Temporary(String),
    /// Read the request and never answer.
    Silent,
}

impl Reply {
    pub(crate) fn ok(body: &str) -> Self {
        Reply::Ok {
            headers: Vec::new(),
            body: body.into(),
        }
    }
}

/// A local HTTP listener that counts connections and keeps the last request it read.
pub(crate) struct Listener {
    pub port: u16,
    conns: Arc<AtomicUsize>,
    last: Arc<Mutex<String>>,
}

impl Listener {
    pub(crate) fn conns(&self) -> usize {
        self.conns.load(Ordering::SeqCst)
    }
    pub(crate) fn last_request(&self) -> String {
        self.last.lock().unwrap().clone()
    }
}

pub(crate) async fn listener(reply: Reply) -> Listener {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().unwrap().port();
    let conns = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(Mutex::new(String::new()));
    let response = match reply {
        Reply::Ok { headers, body } => {
            let mut h = String::from("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
            for (k, v) in headers {
                h.push_str(&format!("{k}: {v}\r\n"));
            }
            format!("{h}Content-Length: {}\r\n\r\n{body}", body.len())
        }
        Reply::Redirect(loc) => {
            format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\n\r\n")
        }
        Reply::Temporary(loc) => format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {loc}\r\nContent-Length: 0\r\n\r\n"
        ),
        Reply::Silent => String::new(),
    };
    let (c, la) = (Arc::clone(&conns), Arc::clone(&last));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else {
                return;
            };
            c.fetch_add(1, Ordering::SeqCst);
            let (la, response) = (Arc::clone(&la), response.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            *la.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                            if response.is_empty() {
                                continue;
                            }
                            if sock.write_all(response.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    Listener { port, conns, last }
}

// ---------------------------------------------------------------------------
// An engine daemon

#[derive(Default, Clone)]
pub(crate) struct StubOpts {
    /// Sent after the ack.
    pub events: Vec<Value>,
    /// The ack says so, and the cancel line is answered with a cancelled done.
    pub cancellable: bool,
    /// After the events, wait for a cancel line or the connection to close instead
    /// of sending `done`.
    pub hold: bool,
    /// Play the engine: send one GET to the op's `target` and to every
    /// `endpoints[].url`, with names looked up here. Absent means send nothing.
    pub simulate: Option<HashMap<String, IpAddr>>,
    /// Play a daemon from before the `capabilities` operation, which answers it with
    /// `Unknown operation` and ignores the options it does not know.
    pub old: bool,
    /// Play a plessor from 0.1.42, which honours `follow_redirects` and `resolve` but
    /// cannot be told to check certificates.
    pub no_verify_certs: bool,
    /// Play a plessor from 0.1.44, whose template scan and verify cannot be told to
    /// dial only the addresses given or to leave redirects alone.
    pub no_scan_pins: bool,
    /// Play an engine from before scans could be held to a rate cap.
    pub no_rate_cap: bool,
    /// Play a toolmark from before it took a list of targets.
    pub no_targets: bool,
    /// What a `verify` is answered with. Absent means a reproduced finding.
    pub verify: Option<Value>,
    /// A pause before each of `events`, so a client sees them arrive one at a time.
    pub delay_ms: u64,
}

#[derive(Clone)]
pub(crate) struct Stub {
    pub port: u16,
    ops: Arc<Mutex<Vec<Value>>>,
    cancels: Arc<AtomicUsize>,
    /// What the engine keeps, as an engine's tables would: the scans it ran, and what
    /// was seeded into it.
    pub kept: Arc<Mutex<FakeKept>>,
}

/// An engine's kept scans and findings, answering the reads an engine daemon answers
/// (`scans`, `sent`, `scan_info`, `findings`, `finding`) in the shapes cfx_db gives them, and
/// toolmark's `inventory` and `lead_answers`.
#[derive(Default)]
pub(crate) struct FakeKept {
    pub scans: Vec<Value>,
    pub findings: Vec<Value>,
    pub notes: Vec<(String, String, String)>,
    /// toolmark's inventory rows.
    pub inventory: Vec<Value>,
    /// The words that followed an operation, as voyage and ambulo read them.
    pub words: Vec<String>,
    /// The `lead_answers` requests toolmark was handed.
    pub lead_answers: Vec<Value>,
    /// The most scans one `sent` answer holds, 0 for all of them.
    pub sent_page: usize,
    /// The scans cannot be listed, as when the engine's database is away.
    pub no_list: bool,
    /// No answer can hold a finding past this id, as when one is too large to read.
    pub unread_past: Option<i64>,
    /// How many more reads are answered before the engine stops, when it does.
    pub answers_left: Option<usize>,
    /// The task that takes the engine's connections.
    accepting: Option<tokio::task::AbortHandle>,
}

impl FakeKept {
    /// Keep a scan of `target`, as `status`, made at `created_at`, with `settings`; its id.
    pub(crate) fn scan(
        &mut self,
        target: &str,
        status: &str,
        settings: Value,
        created_at: &str,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        self.scans.push(json!({
            "id": id, "target": target, "status": status, "created_at": created_at,
            "updated_at": created_at, "settings": settings, "progress": {},
        }));
        id
    }

    /// Keep `data` as a finding of scan `scan`, found at `found`; its id.
    pub(crate) fn finding(&mut self, scan: &str, data: Value, found: &str) -> i64 {
        let id = self.findings.len() as i64 + 1;
        self.findings.push(json!({
            "id": id, "scan": scan, "kind": data["type"].as_str().unwrap_or(""),
            "check": data["template"].as_str().unwrap_or(""), "data": data, "found": found,
        }));
        id
    }

    fn set(&mut self, scan: &str, key: &str, value: Value) {
        if let Some(s) = self.scans.iter_mut().find(|s| s["id"] == scan) {
            s[key] = value;
        }
    }

    fn row(&self, s: &Value) -> Value {
        let mine: Vec<&Value> = self
            .findings
            .iter()
            .filter(|f| f["scan"] == s["id"])
            .collect();
        let mut by = serde_json::Map::new();
        for f in &mine {
            if let Some(sev) = f["data"]["severity"].as_str() {
                let n = by.get(sev).and_then(|v| v.as_u64()).unwrap_or(0);
                by.insert(sev.to_string(), json!(n + 1));
            }
        }
        let mut row = s.clone();
        row["findings"] = json!(mine.len());
        row["by_severity"] = Value::Object(by);
        row
    }

    /// What an engine answers `op`, an operation that sends nothing anywhere, with.
    pub(crate) fn answer(&mut self, op: &Value) -> Value {
        match op["operation"].as_str().unwrap_or_default() {
            "inventory" => json!({"status": "completed", "inventory": self.inventory,
                                  "cve_data": "the test's CVE data"}),
            "lead_answers" => {
                self.lead_answers.push(op.clone());
                json!({"status": "completed", "kept": op["answers"].as_array().map(Vec::len)})
            }
            "scans" if self.no_list => {
                json!({"status": "error", "message": "could not list the scans: no database"})
            }
            "scans" => {
                // The latest 200, those of the last hour and those not over, each with the
                // settings a list says, as an engine's store answers.
                let mut rows: Vec<Value> = self.scans.iter().map(|s| self.row(s)).collect();
                rows.sort_by_key(|s| s["created_at"].as_str().unwrap_or_default().to_string());
                rows.reverse();
                let hour_ago = (chrono::Utc::now() - chrono::Duration::hours(1))
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                let mut place = 0;
                rows.retain(|s| {
                    place += 1;
                    place <= 200
                        || s["created_at"].as_str().is_some_and(|at| *at > *hour_ago)
                        || s["status"] == "running"
                });
                for s in &mut rows {
                    if let Some(settings) = s["settings"].as_object_mut() {
                        settings.retain(|k, _| ["operation", "mcp", "ports"].contains(&k.as_str()));
                    }
                }
                json!({"status": "completed", "scans": rows})
            }
            "sent" => {
                let after = op["after"].as_str().unwrap_or_default();
                let mut rows: Vec<Value> = self
                    .scans
                    .iter()
                    .filter(|s| !s["progress"]["requests"].is_null())
                    .filter(|s| s["id"].as_str().unwrap_or_default() > after)
                    .map(|s| {
                        json!({"id": s["id"], "target": s["target"],
                               "updated_at": s["updated_at"],
                               "requests": s["progress"]["requests"],
                               "ports": s["port_ranges"]})
                    })
                    .collect();
                rows.sort_by_key(|r| r["id"].as_str().unwrap_or_default().to_string());
                let all = rows.len();
                if self.sent_page > 0 {
                    rows.truncate(self.sent_page);
                }
                json!({"status": "completed", "more": rows.len() < all, "sent": rows})
            }
            "scan_info" => match self.scans.iter().find(|s| s["id"] == op["id"]) {
                Some(s) => {
                    let mut row = self.row(s);
                    row["notes"] = self
                        .notes
                        .iter()
                        .filter(|(scan, ..)| op["id"] == scan.as_str())
                        .map(|(_, level, message)| json!({"level": level, "message": message}))
                        .collect();
                    json!({"status": "completed", "scan": row})
                }
                None => json!({"status": "error", "message": "no scan is kept here"}),
            },
            "findings" => {
                let after = op["after"].as_i64().unwrap_or(0);
                // At most 500, as an engine's store answers.
                let limit = (op["limit"].as_u64().unwrap_or(200) as usize).min(500);
                let rows: Vec<Value> = self
                    .findings
                    .iter()
                    .filter(|f| f["id"].as_i64().unwrap_or(0) > after)
                    .filter(|f| {
                        op.get("scan")
                            .is_none_or(|s| s.is_null() || f["scan"] == *s)
                    })
                    .take(limit)
                    .cloned()
                    .collect();
                let last = rows.last().and_then(|f| f["id"].as_i64());
                if self.unread_past.is_some_and(|n| last > Some(n)) {
                    return json!({"status": "error", "message": "could not read the findings"});
                }
                json!({"status": "completed", "findings": rows})
            }
            "finding" => match self.findings.iter().find(|f| f["id"] == op["id"]) {
                Some(f) => json!({"status": "completed", "finding": f}),
                None => json!({"status": "error", "message": "no finding is kept here"}),
            },
            other => json!({"status": "error", "message": format!("Unknown operation: {other}")}),
        }
    }
}

/// When the test runs, as an engine says it.
pub(crate) fn now_utc() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Stop the engine that keeps `kept`: once this returns, its port takes no connection.
async fn stop(kept: &Mutex<FakeKept>) {
    let accepting = kept.lock().unwrap().accepting.take();
    let Some(accepting) = accepting else { return };
    accepting.abort();
    while !accepting.is_finished() {
        tokio::task::yield_now().await;
    }
}

impl Stub {
    pub(crate) async fn stop(&self) {
        stop(&self.kept).await;
    }
    pub(crate) fn ops(&self) -> Vec<Value> {
        self.ops.lock().unwrap().clone()
    }
    pub(crate) fn cancels(&self) -> usize {
        self.cancels.load(Ordering::SeqCst)
    }
}

async fn simulated_get(url: &str, map: &HashMap<String, IpAddr>) {
    let Ok(u) = transport::Url::parse(url) else {
        return;
    };
    let Some(host) = u.host_str() else { return };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let Some(port) = u.port_or_known_default() else {
        return;
    };
    let ip = match map.get(host) {
        Some(ip) => *ip,
        None => match host.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => return,
        },
    };
    let Ok(Ok(mut s)) =
        tokio::time::timeout(Duration::from_secs(2), TcpStream::connect((ip, port))).await
    else {
        return;
    };
    let mut target = u.path().to_string();
    if let Some(q) = u.query() {
        target.push('?');
        target.push_str(q);
    }
    let req = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let _ = s.write_all(req.as_bytes()).await;
    let mut buf = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await;
}

pub(crate) async fn stub_engine(opts: StubOpts) -> Stub {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().unwrap().port();
    let ops = Arc::new(Mutex::new(Vec::new()));
    let cancels = Arc::new(AtomicUsize::new(0));
    let kept = Arc::new(Mutex::new(FakeKept::default()));
    let (o, c, k) = (Arc::clone(&ops), Arc::clone(&cancels), Arc::clone(&kept));
    let accepting = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = l.accept().await else {
                return;
            };
            let (o, c, k, opts) = (Arc::clone(&o), Arc::clone(&c), Arc::clone(&k), opts.clone());
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut lines = BufReader::new(r).lines();
                // The capabilities question, any number of times, then the operation.
                let op = loop {
                    let Ok(Some(line)) = lines.next_line().await else {
                        return;
                    };
                    let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                    if v["operation"] != "capabilities" {
                        break v;
                    }
                    let mut answer = if opts.old {
                        json!({"type": "error", "message": "Unknown operation: capabilities"})
                    } else if opts.no_verify_certs {
                        json!({"type": "capabilities", "cancel": true,
                               "inject": ["follow_redirects", "resolve", "rate_cap"],
                               "fingerprint": ["resolve", "block_internal", "rate_cap", "targets", "scope", "allow_private"]})
                    } else {
                        json!({"type": "capabilities", "cancel": true,
                               "inject": ["follow_redirects", "resolve", "verify_certs", "rate_cap"],
                               "fingerprint": ["resolve", "block_internal", "rate_cap", "targets", "scope", "allow_private"]})
                    };
                    if !opts.old {
                        answer["pacing"] = json!("module stub 1");
                    }
                    if !opts.old && !opts.no_scan_pins {
                        // What plessor, doorward and ambulo each list under `scan`, together.
                        answer["scan"] = json!([
                            "follow_redirects",
                            "resolve",
                            "block_internal",
                            "rate_cap",
                            "challenge_solver"
                        ]);
                        answer["verify"] = json!(["follow_redirects", "resolve", "rate_cap"]);
                        answer["enum"] =
                            json!(["scope", "follow_redirects", "block_internal", "rate_cap"]);
                        answer["takeover"] =
                            json!(["scope", "follow_redirects", "block_internal", "rate_cap"]);
                    }
                    if opts.no_rate_cap
                        && let Some(lists) = answer.as_object_mut()
                    {
                        for list in lists.values_mut().filter_map(Value::as_array_mut) {
                            list.retain(|o| o != "rate_cap");
                        }
                    }
                    if opts.no_targets
                        && let Some(list) = answer["fingerprint"].as_array_mut()
                    {
                        list.retain(|o| o != "targets");
                    }
                    let mut a = answer.to_string();
                    a.push('\n');
                    if w.write_all(a.as_bytes()).await.is_err() {
                        return;
                    }
                };
                let local = [
                    "scans",
                    "sent",
                    "scan_info",
                    "findings",
                    "finding",
                    "inventory",
                    "lead_answers",
                ]
                .contains(&op["operation"].as_str().unwrap_or_default());
                if local {
                    let (mut a, last) = {
                        let mut k = k.lock().unwrap();
                        k.answers_left = k.answers_left.map(|n| n.saturating_sub(1));
                        (k.answer(&op).to_string(), k.answers_left == Some(0))
                    };
                    a.push('\n');
                    if last {
                        stop(&k).await;
                    }
                    let _ = w.write_all(a.as_bytes()).await;
                    return;
                }
                o.lock().unwrap().push(op.clone());
                // Words that follow the operation are read before it is acknowledged.
                if op["wordlist_follows"].is_string() {
                    while let Ok(Some(l)) = lines.next_line().await {
                        let v: Value = serde_json::from_str(&l).unwrap_or(Value::Null);
                        let chunk: Vec<String> = v["words"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|w| w.as_str().map(str::to_string))
                            .collect();
                        if chunk.is_empty() {
                            break;
                        }
                        k.lock().unwrap().words.extend(chunk);
                    }
                }
                // A verify is answered once, as plessor answers it, and keeps no scan.
                if op["operation"] == "verify" {
                    let answer = opts.verify.clone().unwrap_or_else(|| {
                        json!({"status": "completed", "answer": "reproduced",
                               "fired": [{"matcher": "word", "part": "body", "evidence": "ok"}],
                               "http_status": 200, "response_sha256": "5d41402abc4b2a76",
                               "finding": op["finding"]})
                    });
                    let mut a = answer.to_string();
                    a.push('\n');
                    let _ = w.write_all(a.as_bytes()).await;
                    return;
                }
                // Kept as an engine keeps a scan, with what the request said of itself and,
                // for a port scan, the ports it tries.
                let target = ["target", "endpoint", "domain"]
                    .iter()
                    .find_map(|k| op[*k].as_str().map(str::to_string))
                    .or_else(|| {
                        ["targets", "hosts"].iter().find_map(|k| {
                            op[*k].as_array().map(|t| {
                                t.iter()
                                    .filter_map(|h| h.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                        })
                    })
                    .unwrap_or_default();
                let scan = k.lock().unwrap().scan(
                    &target,
                    "running",
                    json!({"operation": op["operation"], "mcp": op["mcp"], "ports": op["ports"]}),
                    &now_utc(),
                );
                if let Some(map) = &opts.simulate {
                    if let Some(t) = op.get("target").and_then(|t| t.as_str())
                        && op.get("endpoints").is_none()
                    {
                        simulated_get(t, map).await;
                    }
                    for e in op["endpoints"].as_array().cloned().unwrap_or_default() {
                        if let Some(u) = e.get("url").and_then(|u| u.as_str()) {
                            simulated_get(u, map).await;
                        }
                    }
                }
                let send = |v: Value| {
                    let mut s = v.to_string();
                    s.push('\n');
                    s
                };
                let mut ack = json!({"type": "ack", "target": op.get("target"), "scan": scan});
                if opts.cancellable {
                    ack["cancellable"] = json!(true);
                }
                let mut out = send(ack);
                for e in &opts.events {
                    if e["type"] == "finding" {
                        k.lock()
                            .unwrap()
                            .finding(&scan, e["data"].clone(), &now_utc());
                    }
                    if opts.delay_ms > 0 {
                        if w.write_all(out.as_bytes()).await.is_err() {
                            return;
                        }
                        out.clear();
                        tokio::time::sleep(Duration::from_millis(opts.delay_ms)).await;
                    }
                    out.push_str(&send(e.clone()));
                }
                if w.write_all(out.as_bytes()).await.is_err() {
                    return;
                }
                if !opts.hold {
                    k.lock().unwrap().set(&scan, "status", json!("completed"));
                    let _ = w.write_all(send(json!({"type": "done"})).as_bytes()).await;
                    return;
                }
                while let Ok(Some(l)) = lines.next_line().await {
                    let v: Value = serde_json::from_str(&l).unwrap_or(Value::Null);
                    if v["operation"] == "cancel" {
                        c.fetch_add(1, Ordering::SeqCst);
                        k.lock().unwrap().set(&scan, "status", json!("stopped"));
                        if opts.cancellable {
                            let _ = w
                                .write_all(
                                    send(json!({"type": "done", "cancelled": true})).as_bytes(),
                                )
                                .await;
                            return;
                        }
                    }
                }
            });
        }
    });
    kept.lock().unwrap().accepting = Some(accepting.abort_handle());
    Stub {
        port,
        ops,
        cancels,
        kept,
    }
}

/// What toolmark sends for a page it fingerprinted.
pub(crate) fn toolmark_events(title: &str, server: &str) -> Vec<Value> {
    vec![
        json!({"type": "finding", "data": {
            "type": "technology", "source": "toolmark", "severity": "info",
            "name": "nginx", "category": "web-server", "version": "1.18.0",
            "cpe": "cpe:2.3:a:f5:nginx", "confidence": 90,
            "evidence": ["header server: nginx/1.18.0"], "candidates": [],
            "version_range": null}}),
        json!({"type": "finding", "data": {
            "type": "vulnerability", "source": "toolmark-cve", "severity": "HIGH",
            "name": "nginx 1.18.0: CVE-2021-23017", "cve": "CVE-2021-23017", "cvss": 7.7,
            "product": "nginx", "version": "1.18.0", "confidence": "version-inferred",
            "kev": false, "epss": 0.5, "possible": false, "backport": true,
            "cve_data": "built-in known-exploited snapshot",
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017",
            "description": "resolver off-by-one"}}),
        json!({"type": "finding", "data": {
            "type": "service", "source": "toolmark", "severity": "info", "status_code": 200,
            "title": title, "server": server, "favicon": null, "waf": null, "cdn": null}}),
        json!({"type": "finding", "data": {"type": "environment", "source": "toolmark"}}),
    ]
}

// ---------------------------------------------------------------------------
// A client

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Elicit {
    /// Cannot show a form.
    None,
    Accept,
    Decline,
    /// Closes the form without answering it.
    Dismiss,
    /// Shows the form and never answers.
    Hang,
}

pub(crate) struct FakePeer {
    pub elicit: Elicit,
    /// The name the client gave in `initialize`.
    pub label: String,
    asked: AtomicUsize,
    pub questions: Mutex<Vec<String>>,
    pub progress: Mutex<Vec<(f64, Option<f64>)>>,
    /// The message of each progress notification.
    pub progress_messages: Mutex<Vec<String>>,
    /// How many times the server said its tool list changed.
    pub list_changed: AtomicUsize,
    /// How the client answers a request to open a URL; `None` cannot be asked.
    pub url: Elicit,
    /// Every URL a person was sent to.
    pub urls: Mutex<Vec<String>>,
    /// What each was sent there with.
    pub url_messages: Mutex<Vec<String>>,
    /// How long a person takes to answer a confirmation. None, unless a test sets it.
    pub answer_after: Duration,
}

impl FakePeer {
    pub(crate) fn new(elicit: Elicit) -> Self {
        FakePeer {
            elicit,
            label: "fake-client 1.0".into(),
            asked: AtomicUsize::new(0),
            questions: Mutex::new(Vec::new()),
            progress: Mutex::new(Vec::new()),
            progress_messages: Mutex::new(Vec::new()),
            list_changed: AtomicUsize::new(0),
            url: Elicit::None,
            urls: Mutex::new(Vec::new()),
            url_messages: Mutex::new(Vec::new()),
            answer_after: Duration::ZERO,
        }
    }
    pub(crate) fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl ClientPeer for FakePeer {
    fn label(&self) -> String {
        self.label.clone()
    }
    fn can_elicit_form(&self) -> bool {
        self.elicit != Elicit::None
    }
    fn confirm<'a>(
        &'a self,
        question: Question,
        _: &'static str,
        _: &'static str,
    ) -> BoxFut<'a, Answer> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.questions.lock().unwrap().push(question.into_text());
            if self.elicit == Elicit::Hang {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(self.answer_after).await;
            match self.elicit {
                Elicit::Accept => Answer::Yes,
                Elicit::Dismiss => Answer::Dismissed,
                _ => Answer::No,
            }
        })
    }
    fn progress<'a>(&'a self, done: f64, total: Option<f64>, m: &'a str) -> BoxFut<'a, ()> {
        Box::pin(async move {
            self.progress.lock().unwrap().push((done, total));
            self.progress_messages.lock().unwrap().push(m.to_string());
        })
    }
    fn tool_list_changed<'a>(&'a self) -> BoxFut<'a, ()> {
        Box::pin(async move {
            self.list_changed.fetch_add(1, Ordering::SeqCst);
        })
    }
    fn can_elicit_url(&self) -> bool {
        self.url != Elicit::None
    }
    fn open_url<'a>(&'a self, message: Question, url: String, _: String) -> BoxFut<'a, Answer> {
        Box::pin(async move {
            self.url_messages.lock().unwrap().push(message.into_text());
            self.urls.lock().unwrap().push(url);
            if self.url == Elicit::Hang {
                std::future::pending::<()>().await;
            }
            match self.url {
                Elicit::Accept => Answer::Yes,
                Elicit::Decline => Answer::No,
                _ => Answer::Dismissed,
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Names

#[derive(Default, Clone)]
pub(crate) struct FakeResolver(pub HashMap<String, Vec<IpAddr>>);

impl FakeResolver {
    pub(crate) fn with(mut self, name: &str, ips: &[&str]) -> Self {
        self.0.insert(
            name.into(),
            ips.iter().map(|i| i.parse().unwrap()).collect(),
        );
        self
    }
}

impl Resolver for FakeResolver {
    fn lookup<'a>(&'a self, host: &'a str) -> BoxFut<'a, std::io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            self.0.get(host).cloned().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "no such test name")
            })
        })
    }
}

// ---------------------------------------------------------------------------
// The server

pub(crate) struct TestMcp {
    pub dir: TempDir,
    pub mcp: Arc<Mcp>,
    /// What a stub plessor this server reads from keeps, when the test gave it one to
    /// seed scans into.
    pub kept: Option<Arc<Mutex<FakeKept>>>,
    /// The closed ports the engines default to, kept closed while the server runs.
    _closed: Vec<ClosedPort>,
}

/// Opens the audit log a test server writes to.
type AuditOpener = Box<dyn FnOnce(&Path) -> Audit>;

pub(crate) struct Build {
    scope: Option<String>,
    toolmark: u16,
    plessor: u16,
    /// voyage, doorward and ambulo, each on the port a test gave it.
    others: Vec<(&'static str, u16)>,
    resolver: FakeResolver,
    redact: bool,
    burst: u32,
    per_minute: u32,
    audit: Option<AuditOpener>,
    workbench: WorkbenchMode,
    workbench_dir: Option<PathBuf>,
    closed: Vec<ClosedPort>,
    oast: Option<crate::oast::Endpoint>,
}

/// A scope file with these entries and any extra lines.
pub(crate) fn scope(entries: &[String], extra: &str) -> Build {
    let list: Vec<String> = entries.iter().map(|e| format!("{e:?}")).collect();
    Build::with_file(Some(format!("entries = [{}]\n{extra}\n", list.join(", "))))
}

impl Build {
    pub(crate) fn with_file(text: Option<String>) -> Self {
        let (toolmark, plessor) = (closed_port(), closed_port());
        Build {
            scope: text,
            toolmark: toolmark.port,
            plessor: plessor.port,
            others: Vec::new(),
            resolver: FakeResolver::default(),
            redact: true,
            burst: 100_000,
            per_minute: 6_000_000,
            audit: None,
            workbench: WorkbenchMode::Auto,
            workbench_dir: None,
            closed: vec![toolmark, plessor],
            oast: None,
        }
    }
    /// The OAST server the oast tools register with.
    pub(crate) fn oast(mut self, domains: &[&str], api: &str) -> Self {
        self.oast = Some(crate::oast::Endpoint {
            domains: domains.iter().map(|d| d.to_string()).collect(),
            api: api.trim_end_matches('/').to_string(),
        });
        self
    }
    pub(crate) fn toolmark(mut self, port: u16) -> Self {
        self.toolmark = port;
        self
    }
    pub(crate) fn plessor(mut self, port: u16) -> Self {
        self.plessor = port;
        self
    }
    /// voyage, doorward or ambulo on `port`.
    pub(crate) fn engine(mut self, name: &'static str, port: u16) -> Self {
        self.others.push((name, port));
        self
    }
    pub(crate) fn resolver(mut self, r: FakeResolver) -> Self {
        self.resolver = r;
        self
    }
    pub(crate) fn calls(mut self, burst: u32, per_minute: u32) -> Self {
        self.burst = burst;
        self.per_minute = per_minute;
        self
    }
    pub(crate) fn workbench_mode(mut self, mode: WorkbenchMode) -> Self {
        self.workbench = mode;
        self
    }
    /// As `--no-redact`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn no_redact(mut self) -> Self {
        self.redact = false;
        self
    }
    /// The Workbench data directory the server looks in, as the CLI would pass it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn workbench_dir(mut self, dir: &Path) -> Self {
        self.workbench_dir = Some(dir.to_path_buf());
        self
    }
    pub(crate) fn audit(mut self, f: impl FnOnce(&Path) -> Audit + 'static) -> Self {
        self.audit = Some(Box::new(f));
        self
    }
    pub(crate) fn build(self) -> TestMcp {
        let dir = TempDir::new();
        let path = dir.path().join("scope.toml");
        if let Some(text) = &self.scope {
            write_private(&path, text);
        }
        let scope = scope_file::load(&path).expect("scope loads");
        let audit_path = dir.path().join("audit.jsonl");
        let audit = match self.audit {
            Some(f) => f(&audit_path),
            None => Audit::open(&audit_path).unwrap(),
        };
        let settings = Settings {
            version: "0.0.0-test".into(),
            redact: self.redact,
            engines: [("toolmark", self.toolmark), ("plessor", self.plessor)]
                .into_iter()
                .chain(self.others)
                .map(|(name, port)| EngineInfo {
                    name: name.into(),
                    port,
                    installed: true,
                })
                .collect(),
            postgres_port: None,
            workbench: self.workbench,
            workbench_dir: self.workbench_dir,
            // The test's own directory, so a test writes the machine's policy.toml there.
            policy_dir: dir.path().to_path_buf(),
            call_burst: self.burst,
            calls_per_minute: self.per_minute,
            oast: self.oast,
        };
        let mcp = Mcp::new(
            settings,
            dir.path().to_path_buf(),
            scope,
            audit,
            Arc::new(self.resolver),
        );
        TestMcp {
            dir,
            mcp: Arc::new(mcp),
            kept: None,
            _closed: self.closed,
        }
    }
}

/// A port with nothing listening on it, for as long as this lives.
///
/// The port stays bound without listening, so a connection to it is refused and no
/// listener is given it meanwhile, in this process or another. A port freed at once
/// could go to the listener of a test running alongside, which then counted a
/// connection meant for a closed port as one it was sent. macOS drops a connection to
/// a socket that is bound and not listening unanswered, so a connect there waits for
/// its timeout instead of being refused; on macOS the port is the local end of a
/// connection to a listener of its own, which refuses a new connection at once.
pub(crate) struct ClosedPort {
    pub port: u16,
    #[cfg(not(target_os = "macos"))]
    _held: tokio::net::TcpSocket,
    #[cfg(target_os = "macos")]
    _held: (std::net::TcpStream, std::net::TcpStream),
}

impl std::fmt::Display for ClosedPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.port)
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn closed_port() -> ClosedPort {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.bind((std::net::Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let port = s.local_addr().unwrap().port();
    ClosedPort { port, _held: s }
}

#[cfg(target_os = "macos")]
pub(crate) fn closed_port() -> ClosedPort {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let near = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (far, _) = l.accept().unwrap();
    let port = near.local_addr().unwrap().port();
    ClosedPort {
        port,
        _held: (near, far),
    }
}

impl TestMcp {
    pub(crate) async fn call(&self, peer: &FakePeer, tool: &str, args: Value) -> ToolResult {
        self.call_ct(peer, tool, args, CancellationToken::new())
            .await
    }

    pub(crate) async fn call_ct(
        &self,
        peer: &FakePeer,
        tool: &str,
        args: Value,
        ct: CancellationToken,
    ) -> ToolResult {
        // The list the client called from. A call can change it, as one refused for a
        // key whose owner may no longer launch does, and its result still answers to
        // the definition the client had.
        let listed = self.mcp.backends();
        match self.mcp.call(tool, args, peer, ct).await {
            CallOutput::Result(r) => {
                if let (false, Some(v)) = (r.is_error, &r.structured) {
                    if self.mcp.cloud.on().is_some() {
                        assert_listed_schema(&listed, tool, v);
                    } else {
                        assert_schema(tool, v);
                    }
                }
                r
            }
            CallOutput::InvalidParams(m) => ToolResult {
                structured: None,
                text: format!(
                    "protocol error\n{}",
                    json!({"reason": "unknown_tool", "message": m})
                ),
                is_error: true,
            },
        }
    }

    pub(crate) fn audit_lines(&self) -> Vec<Value> {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
            .collect()
    }

    pub(crate) fn audit_text(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap_or_default()
    }
}

/// The refusal code of an error result.
pub(crate) fn reason(r: &ToolResult) -> String {
    assert!(r.is_error, "expected a refusal, got {}", r.text);
    assert!(
        r.structured.is_none(),
        "a refusal carries no structured content"
    );
    let last = r.text.lines().last().unwrap_or("");
    let v: Value = serde_json::from_str(last).expect("refusal ends in JSON");
    v["reason"].as_str().unwrap_or("").to_string()
}

/// A refusal whose sentence reaches the client whole, with nothing said to be hidden.
pub(crate) fn assert_said_whole(r: &ToolResult, sentence: &str) {
    assert_eq!(r.text.lines().next(), Some(sentence), "{}", r.text);
    let last = r.text.lines().last().unwrap_or("");
    let v: Value = serde_json::from_str(last).expect("refusal ends in JSON");
    assert!(v.get("redacted").is_none(), "{v}");
}

pub(crate) fn refused_list(r: &ToolResult) -> Vec<Value> {
    let last = r.text.lines().last().unwrap_or("");
    let v: Value = serde_json::from_str(last).unwrap_or(Value::Null);
    v["refused"].as_array().cloned().unwrap_or_default()
}

pub(crate) fn ok(r: &ToolResult) -> &Value {
    assert!(!r.is_error, "expected success, got {}", r.text);
    r.structured.as_ref().expect("structured content")
}

pub(crate) fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), port)
}

pub(crate) async fn eventually(what: &str, secs: u64, f: impl Fn() -> bool) {
    for _ in 0..(secs * 20) {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// [`assert_schema`] against the definition the server listed, which for a shared tool
/// with a Cloud key is the Cloud one.
pub(crate) fn assert_listed_schema(listed: &crate::tools::Backends, tool: &str, v: &Value) {
    let def = crate::server::tool_list(listed)
        .into_iter()
        .find(|t| t.name == tool)
        .map(|t| serde_json::to_value(t).unwrap())
        .unwrap_or_else(|| panic!("{tool} answered without being listed"));
    check_schema(tool, &def, v);
}

/// The structured result has every field its outputSchema requires, with the type it
/// says. A client checks this, so a mismatch is a broken tool.
pub(crate) fn assert_schema(tool: &str, v: &Value) {
    let mut tools: Vec<Value> = serde_json::from_str(crate::tools::TOOLS_JSON).unwrap();
    let more: Vec<Value> = serde_json::from_str(crate::tools::TOOLS_WORKBENCH_JSON).unwrap();
    tools.extend(more);
    let def = tools
        .iter()
        .find(|t| t["name"] == tool)
        .unwrap_or_else(|| panic!("no definition for {tool}"));
    check_schema(tool, def, v);
}

fn check_schema(tool: &str, def: &Value, v: &Value) {
    let schema = &def["outputSchema"];
    for req in schema["required"].as_array().cloned().unwrap_or_default() {
        let k = req.as_str().unwrap();
        assert!(v.get(k).is_some(), "{tool} result lacks {k}: {v}");
    }
    let props = schema["properties"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    for (k, p) in props {
        let Some(x) = v.get(&k) else { continue };
        let types: Vec<String> = match &p["type"] {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a
                .iter()
                .filter_map(|t| t.as_str().map(String::from))
                .collect(),
            _ => continue,
        };
        let actual = match x {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        let fits = types
            .iter()
            .any(|t| t == actual || (t == "number" && actual == "integer"));
        assert!(fits, "{tool}.{k} is {actual}, schema says {types:?}: {x}");
    }
}
