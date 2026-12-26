use crate::libs::ambulo_db::{AmbuloDb, ScanStore};
use crate::libs::cli_args::{Args, HttpMethod, LogLevel};
use crate::scanner::{Scanner, StreamEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, tcp::OwnedReadHalf, tcp::OwnedWriteHalf};
use tokio::sync::mpsc;
use transport::Client;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// Top-level request sent over the TCP connection (newline-delimited JSON).
#[derive(Debug, Deserialize)]
struct DaemonRequest {
    operation: String,
    /// "instant" - wait for completion and return results
    /// "queue"   - ack immediately with operation_id, run in background
    /// "stream"  - stream events as they occur (used by `ambulo fuzz`)
    #[serde(default = "default_response_mode")]
    response: String,
    #[serde(default)]
    save: bool,
    #[serde(flatten)]
    params: Value,
    /// From the egress wrapper, never from the request's own fields.
    #[serde(skip)]
    egress: transport::Egress,
}

fn default_response_mode() -> String {
    "queue".to_string()
}

/// One request line: the operation it asks for, unwrapped, with the egress its
/// wrapper names. An error is the message the client is answered with, and nothing
/// is sent anywhere.
fn parse_request(line: &str) -> Result<DaemonRequest, String> {
    let v: Value = serde_json::from_str(line).map_err(|e| format!("Invalid JSON: {e}"))?;
    let (inner, wire) = dguard::split_egress(v)?;
    let egress = transport::Egress::from_request(wire)?;
    let mut req: DaemonRequest =
        serde_json::from_value(inner).map_err(|e| format!("Invalid request: {e}"))?;
    req.egress = egress;
    Ok(req)
}

#[derive(Debug, Serialize)]
struct DaemonResponse {
    operation_id: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

/// Scan-specific parameters.
#[derive(Debug, Deserialize, Serialize, Clone)]
struct ScanParams {
    endpoint: String,
    /// A wordlist file, which is read only inside the permitted directories.
    #[serde(default)]
    wordlist: String,
    /// In place of `wordlist`: the name of a list whose words follow the request on
    /// the connection (see [`dguard::WordChunks`]). Only a stream scan takes them.
    #[serde(default)]
    wordlist_follows: Option<String>,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default = "default_tasks")]
    tasks: usize,
    /// Per-task wait between requests, in ms. Same semantic as doorward's
    /// `delay` and as ambulo's CLI `--interval`. cfx_node passes this from
    /// the wizard's "Delay between probes" setting.
    #[serde(default)]
    delay: u64,
    /// The longest one request may take, in ms, its body included.
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default)]
    follow_redirects: bool,
    #[serde(default = "default_follow_redirects_depth")]
    follow_redirects_depth: u64,
    #[serde(default)]
    fresh_start: bool,
    #[serde(default = "default_fuzz_marker")]
    fuzz_marker: String,
    #[serde(default = "default_success_codes")]
    success_status_codes: Vec<u16>,
    /// Adaptive rate limiting: controller sets concurrency + delay from target
    /// health. When false, the fixed `tasks`/`delay` above are used (current
    /// behaviour, unchanged).
    #[serde(default)]
    adaptive_rate: bool,
    /// Adaptive resilience: retry policy follows the live health signal.
    #[serde(default)]
    adaptive_resilience: bool,
    /// Hard limits per host, and the headers every request carries, as
    /// [`transport::limit::Cap::from_request`] reads them. They hold every request of the
    /// scan to the hosts the entries admit, calibration and retries included, whatever
    /// `tasks`, `delay` and the adaptive settings say.
    #[serde(default)]
    rate_cap: Option<Value>,
    /// Controller posture: stealth | balanced | throughput.
    #[serde(default = "default_posture")]
    posture: String,
    /// Optional request auth for an authenticated scan: custom headers plus a
    /// Cookie string, resolved from a credential by the node. Absent for an
    /// anonymous scan.
    /// Evasiveness posture: present as a real browser (default) vs neutral.
    #[serde(default = "default_evasive")]
    evasive: bool,
    /// Attribution token for authorized programs (sent as X-Bug-Bounty).
    #[serde(default)]
    identify: Option<String>,
    #[serde(default)]
    auth: ScanAuth,
    /// Keep the cookies the target sets, and send them back.
    #[serde(default)]
    store_cookies: bool,
    /// One random User-Agent for the whole scan, or a new one for every request.
    #[serde(default)]
    random_user_agent_scan: bool,
    #[serde(default)]
    random_user_agent_request: bool,
    /// Put a `/` at the end of every URL.
    #[serde(default)]
    append_slash: bool,
    /// The User-Agent to send, in place of the one the identity mode picks.
    #[serde(default)]
    user_agent: Option<String>,
    /// The least important lines the scan's log keeps: debug, info, warn or error.
    #[serde(default)]
    log_level: Option<String>,
    /// The id of a stopped scan this request takes up again, asking for it with its
    /// settings, credentials included: how one given credentials, which are not kept, is
    /// taken up. Not one of the scan's settings.
    #[serde(default, skip_serializing)]
    resume: Option<String>,
    /// Names pinned to addresses, `[["app.example.com", "203.0.113.7:443"], ...]`, which
    /// every request of the scan dials. A caller that has already decided which addresses
    /// of a name may be dialled sends them, so the name is not looked up again here and
    /// answered with somewhere else.
    #[serde(default)]
    resolve: Vec<(String, std::net::SocketAddr)>,
    /// Refuse to dial a private, loopback, link-local or reserved address that a name
    /// resolves to, or that a redirect names. A pinned address, and an address written
    /// as the target, are the caller's to have checked.
    #[serde(default)]
    block_internal: bool,
    /// Set by the daemon from the egress wrapper. See `DaemonRequest::egress`.
    #[serde(skip)]
    egress: transport::Egress,
}

fn default_evasive() -> bool {
    true
}

/// Auth applied to every probe in an authenticated content-discovery scan. Same
/// shape the crawler receives (`AuthContext::to_json` on the node side).
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
struct ScanAuth {
    #[serde(default)]
    headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    cookies: String,
    /// `username:password`, sent as basic auth.
    #[serde(default)]
    basic_auth: String,
}

impl ScanAuth {
    /// Whether the scan authenticates to its target with these.
    fn carries_credentials(&self) -> bool {
        !self.headers.is_empty() || !self.cookies.trim().is_empty() || !self.basic_auth.is_empty()
    }

    /// Flatten into the `headers` list the prober consumes ("Key: Value"). The
    /// Cookie header carries the resolved cookie string verbatim rather than
    /// going through the prober's `cookies` list, which reparses `k:v` pairs and
    /// would mangle an already-formed Cookie value.
    fn to_header_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        if !self.cookies.is_empty() {
            lines.push(format!("Cookie: {}", self.cookies));
        }
        lines
    }
}

fn default_posture() -> String {
    "balanced".to_string()
}
fn default_method() -> String {
    "get".to_string()
}
fn default_tasks() -> usize {
    4
}
fn default_timeout_ms() -> u64 {
    crate::libs::cli_args::REQUEST_TIMEOUT_MS
}
fn default_follow_redirects_depth() -> u64 {
    5
}
fn default_fuzz_marker() -> String {
    "::FUZZ::".to_string()
}
fn default_success_codes() -> Vec<u16> {
    vec![
        200, 201, 202, 203, 204, 205, 206, 207, 208, 226, 300, 301, 302, 303, 304, 305, 306, 307,
        308,
    ]
}

/// Params for the lightweight single-URL probe operation.
#[derive(Debug, Deserialize)]
pub(crate) struct ProbeParams {
    operation_id: String,
    url: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default = "default_success_codes")]
    success_codes: Vec<u16>,
    /// 0 = don't store; 1-8766 = store and delete after this many hours
    #[serde(default)]
    volatility: u32,
    /// Whether to follow HTTP redirects (wizard toggle). Defaults to true to
    /// preserve the daemon's historical behaviour for direct callers.
    #[serde(default = "default_follow_redirects")]
    follow_redirects: bool,
}

fn default_follow_redirects() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Serve on an already-bound listener.
///
/// The only entry point: `main` binds before opening the database so a database
/// problem does not present as "extension not running", which is
/// indistinguishable from a crashed engine and made every web_crawl fail with
/// nothing useful attached. It owns the bind because it answers on the socket
/// while it waits, so there is deliberately no variant here that binds for you.
pub async fn run_on(
    listener: TcpListener,
    gate: dguard::Gate,
    db: AmbuloDb,
) -> Result<(), Box<dyn std::error::Error>> {
    dguard::announce("Ambulo", listener.local_addr()?);
    dguard::exit_when_idle("ambulo");
    eprintln!("[ambulo] {}", cfx_pacing::load().say());

    let db = Arc::new(db);
    // Shared by every probe that comes without an egress wrapper. A wrapped probe
    // gets clients of its own, built with its egress.
    let probe_client = Arc::new(build_probe_client(true, &transport::Egress::Inherit)?);
    // Second client that does NOT follow redirects, for the wizard's
    // "Follow Redirects = off" probes (reqwest sets redirect policy per-client).
    let probe_client_noredirect = Arc::new(build_probe_client(false, &transport::Egress::Inherit)?);

    // Background task: delete expired probe_results + GC old scans every 5 min.
    {
        let db_cleanup = Arc::clone(&db);
        // Scans that have not changed for this long are deleted, unless they run (see
        // AmbuloDb::delete_old_scans). Default 7 days. Tunable per node.
        let retention_hours: i64 = std::env::var("CROSSFYRE_AMBULO_SCAN_RETENTION_HOURS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&h| h > 0)
            .unwrap_or(168);
        tokio::spawn(async move {
            let interval = std::time::Duration::from_secs(300);
            loop {
                tokio::time::sleep(interval).await;
                if let Ok(n) = db_cleanup.delete_expired_probe_results().await
                    && n > 0
                {
                    println!("Cleaned up {n} expired probe result(s)");
                }
                match db_cleanup.delete_old_scans(retention_hours).await {
                    Ok(n) if n > 0 => {
                        println!("GC: deleted {n} scan(s) unchanged for {retention_hours}h")
                    }
                    Err(e) => eprintln!("GC: scan sweep failed: {e}"),
                    _ => {}
                }
            }
        });
    }

    loop {
        let (stream, addr) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let gate_clone = gate.clone();
        let db_clone = Arc::clone(&db);
        let client_clone = Arc::clone(&probe_client);
        let client_noredir_clone = Arc::clone(&probe_client_noredirect);
        dguard::spawn_busy(async move {
            if let Err(e) = handle_connection(
                stream,
                gate_clone,
                db_clone,
                client_clone,
                client_noredir_clone,
            )
            .await
            {
                eprintln!("Connection error from {addr}: {e}");
            }
        });
    }
}

/// The client the single-URL probe sends with.
///
/// It follows a redirect only on the origin it was sent to. Anywhere else would
/// report another host's status and length as the probed URL's, and a 307 or
/// 308 would re-send a PUT, POST or DELETE there.
fn build_probe_client(
    follow_redirects: bool,
    egress: &transport::Egress,
) -> Result<Client, transport::BuildError> {
    transport::build_client(
        transport::ClientConfig {
            timeout: Some(std::time::Duration::from_secs(10)),
            redirect: if follow_redirects {
                transport::Redirect::Limited(10)
            } else {
                transport::Redirect::None
            },
            accept_invalid_certs: false,
            cookie_store: false,
            user_agent: Some(
                adaptive::identity::resolve(&adaptive::identity::Mode::Evasive, None).user_agent,
            ),
            browser_headers: transport::HeaderMap::new(),
            extra_headers: transport::HeaderMap::new(),
            emulate: true,
            resolve: Vec::new(),
            same_origin_redirects: true,
            ..Default::default()
        },
        egress,
    )
}

// ---------------------------------------------------------------------------
// Connection handler
// ---------------------------------------------------------------------------

async fn handle_connection(
    stream: TcpStream,
    gate: dguard::Gate,
    db: Arc<AmbuloDb>,
    probe_client: Arc<Client>,
    probe_client_noredirect: Arc<Client>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = dguard::Lines::new(BufReader::new(reader));

    while let Some(line) = lines.next_line().await? {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }

        // A line that is not a JSON object is not from a client (an HTTP request
        // from a web page starts that way), and a request without the configured
        // token is not from an authorised one. Either ends the connection, so
        // nothing written after that line is ever read as a request.
        if let Some(reply) = gate.refusal(&line) {
            let _ = writer.write_all(reply.as_bytes()).await;
            break;
        }

        let req = match parse_request(&line) {
            Err(message) => {
                write_json(
                    &mut writer,
                    &serde_json::json!({
                        "type": "error",
                        "operation_id": Uuid::new_v4().to_string(),
                        "status": "error",
                        "message": message,
                    }),
                )
                .await?;
                continue;
            }
            Ok(r) => r,
        };

        // What this daemon honours beyond the original protocol, asked before an
        // operation is sent. The connection stays open for the one that follows.
        if req.operation == "capabilities" {
            write_json(
                &mut writer,
                &serde_json::json!({
                    "type": "capabilities",
                    "scan": ["resolve", "block_internal", "follow_redirects", "rate_cap"],
                    // The version of the egress wrapper this daemon reads.
                    "egress": transport::WIRE_VERSION,
                    // Which pacing this daemon runs: `module <version>`, or `baseline (<why>)`.
                    "pacing": cfx_pacing::load().label(),
                    // Which process answers, for the client that started it.
                    "pid": std::process::id(),
                }),
            )
            .await?;
            continue;
        }

        // The scans this daemon keeps, the latest first, one as it was kept, and what they
        // found, oldest first.
        if req.operation == "scans" {
            let answer = cfx_db::scans::answer_scans(db.pool(), cfx_db::scans::Listed::why_not);
            write_json(&mut writer, &answer.await).await?;
            continue;
        }
        // What every scan that kept a count of its requests sent, for a request budget.
        if req.operation == "sent" {
            let after = req.params["after"].as_str();
            write_json(
                &mut writer,
                &cfx_db::scans::answer_sent(db.pool(), after).await,
            )
            .await?;
            continue;
        }
        if req.operation == "scan_info" {
            let id = req.params["id"].as_str().unwrap_or_default();
            write_json(
                &mut writer,
                &cfx_db::found::answer_scan(db.pool(), id).await,
            )
            .await?;
            continue;
        }
        if req.operation == "finding" {
            let id = req.params["id"].as_i64().unwrap_or(0);
            write_json(
                &mut writer,
                &cfx_db::found::answer_finding(db.pool(), id).await,
            )
            .await?;
            continue;
        }
        if req.operation == "findings" {
            let answer = cfx_db::found::answer_findings(
                db.pool(),
                req.params["scan"].as_str(),
                req.params["after"].as_i64(),
                req.params["limit"].as_i64().unwrap_or(200),
            );
            write_json(&mut writer, &answer.await).await?;
            continue;
        }

        // Every operation from here on sends: say which pacing it runs with.
        eprintln!("[ambulo] {}: {}", req.operation, cfx_pacing::load().say());

        // Stream mode takes over the connection for the duration of the operation. A
        // stopped scan taken up again streams as the scan did.
        if req.response == "stream" {
            match req.operation.as_str() {
                "crawl" => handle_stream_crawl(req, writer).await?,
                _ => handle_stream_scan(req, writer, &mut lines, &gate, Arc::clone(&db)).await?,
            }
            return Ok(());
        }

        let response = dispatch(
            req,
            Arc::clone(&db),
            Arc::clone(&probe_client),
            Arc::clone(&probe_client_noredirect),
        )
        .await;
        write_json(&mut writer, &response).await?;
    }

    Ok(())
}

/// Send `value` to the client, made safe to leave the engine (see
/// [`cfx_db::scans::safe_stream`]): the node relays it to Cloud as it is.
async fn write_json<W, T>(
    writer: &mut W,
    value: &T,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let mut s = serde_json::to_string(&cfx_db::scans::safe_stream(&serde_json::to_value(value)?))?;
    s.push('\n');
    writer.write_all(s.as_bytes()).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Stream mode: owned writer, forward events as JSON lines
// ---------------------------------------------------------------------------

async fn handle_stream_scan(
    req: DaemonRequest,
    mut writer: OwnedWriteHalf,
    lines: &mut dguard::Lines<BufReader<OwnedReadHalf>>,
    gate: &dguard::Gate,
    db: Arc<AmbuloDb>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let operation_id = Uuid::new_v4().to_string();

    // The scan as asked for, or a stopped one taken up again with the settings it was
    // kept with.
    let asked = match req.operation.as_str() {
        "resume" => taken_up(&req, &db)
            .await
            .map(|(p, running)| (p, Some(running))),
        _ => serde_json::from_value::<ScanParams>(req.params.clone())
            .map(|p| (p, None))
            .map_err(|e| format!("Invalid scan params: {e}")),
    };
    let (scan_params, taken) = match asked {
        Ok((p, taken)) => (
            ScanParams {
                egress: req.egress.clone(),
                ..p
            },
            taken,
        ),
        Err(message) => {
            write_json(
                &mut writer,
                &serde_json::json!({
                    "type": "error",
                    "operation_id": operation_id,
                    "message": message,
                }),
            )
            .await?;
            return Ok(());
        }
    };

    if req.save {
        let _ = cfx_db::scans::record_operation(
            db.pool(),
            &operation_id,
            "scan",
            None,
            &req.params.to_string(),
        )
        .await;
    }

    // Set up the scan: its wordlist, and its entries, or those of the stopped scan it
    // takes up again.
    let begin = match (taken, &scan_params.wordlist_follows) {
        (Some(running), _) => Begin::TakenUp(running),
        (None, Some(name)) => Begin::Asked(ScanWords::Following {
            name,
            chunks: dguard::WordChunks::new(lines, gate),
        }),
        (None, None) => Begin::Asked(ScanWords::Named(&scan_params.wordlist)),
    };
    let (scanner, total, running) = match prepare_scan(&scan_params, &db, begin).await {
        Ok(v) => v,
        Err(e) => {
            write_json(
                &mut writer,
                &serde_json::json!({
                    "type": "error",
                    "operation_id": operation_id,
                    "message": e.to_string(),
                }),
            )
            .await?;
            return Ok(());
        }
    };

    // Send "ack" with operation_id, total entry count, and the scan it is kept as
    let mut ack = serde_json::to_value(StreamEvent {
        kind: "ack".to_string(),
        operation_id: Some(operation_id.clone()),
        total: Some(total),
        tested: None,
        retries: None,
        url: None,
        status: None,
        code: None,
        body_length: None,
        headers_length: None,
        found: None,
        not_found: None,
        error: None,
        log_level: None,
        message: None,
        concurrency: None,
        delay_ms: None,
        posture: None,
        score: None,
        final_url: None,
    })?;
    ack["scan"] = serde_json::json!(running.id);
    write_json(&mut writer, &ack).await?;

    let ran = run_kept(scanner, running, &db, &operation_id, Some(&mut writer)).await;
    if req.save {
        let why = ran.results.as_ref().err().map(String::as_str);
        let _ = cfx_db::scans::finish_operation(db.pool(), &operation_id, ran.status, why).await;
    }
    ran.served
}

/// How a scan that was run and kept ended.
struct Ran {
    /// What it found, or why it broke off.
    results: Result<crate::scanner::ScanResults, String>,
    /// How its row says it ended.
    status: cfx_db::scans::Status,
    /// Whether the client got all of it.
    served: Result<(), Box<dyn std::error::Error + Send + Sync>>,
}

/// Run `scanner` as the scan `running` and keep what it finds and how far it got, as every
/// engine does: a path found is a finding, one tried and not found is not. Its log lines the
/// scan keeps itself. Each event goes to `writer` too, when somebody waits for them.
async fn run_kept(
    scanner: Scanner<ScanStore>,
    running: cfx_db::scans::Running,
    db: &Arc<AmbuloDb>,
    operation_id: &str,
    mut writer: Option<&mut OwnedWriteHalf>,
) -> Ran {
    let (tx, mut rx) = mpsc::unbounded_channel::<StreamEvent>();
    // The scanner holds its cap itself. This hold of the same cap only counts what the
    // scan sends, for its row, and ends with the scan.
    let counted = scanner.rate_cap().cloned().map(transport::limit::hold);
    let mut keeper = cfx_db::found::Keeper::new(db.pool(), Some(running.id.as_str()))
        .counting(counted.as_ref().map(transport::limit::Held::sends));

    let scan = dguard::spawn_busy(async move {
        let _counted = counted;
        scanner.run_headless_stream(tx).await
    });

    // Forward all events to the client. One that went away closes the channel, which stops
    // the scan, and what it still says is kept.
    let mut served = Ok(());
    while let Some(event) = keeper.next(&mut rx).await {
        if kept(&event) {
            keeper.event(&serde_json::json!(event)).await;
        }
        if let (Some(writer), Ok(())) = (&mut writer, &served) {
            served = write_json(writer, &event).await;
            if served.is_err() {
                rx.close();
            }
        }
    }
    let results = scan.await.unwrap_or_else(|e| Err(e.to_string()));
    // A scan that broke off sent no `done`: whoever reads it is told why, as an answer
    // that only ended would look like a scan cut short on its way.
    if let Err(why) = &results {
        let error = serde_json::json!({
            "type": "error",
            "operation_id": operation_id,
            "message": why,
        });
        keeper.event(&error).await;
        if let (Some(writer), Ok(())) = (&mut writer, &served) {
            served = write_json(writer, &error).await;
        }
    }
    // Once nothing more is sent, and before the scan can be taken up again, which adds
    // to the count its row has.
    keeper.flush().await;
    // Stopped when the caller went away before every request was sent, so that the
    // same scan again takes it up where it was.
    let ended = db.end_scan(running, results.is_err()).await;
    Ran {
        results,
        status: ended.unwrap_or(cfx_db::scans::Status::Failed),
        served,
    }
}

/// Whether `event` is kept with its scan as every engine keeps one: a path found, and
/// everything but a result and a log line, which the scan keeps itself.
fn kept(event: &StreamEvent) -> bool {
    match event.kind.as_str() {
        "log" => false,
        "result" => event.status.as_deref() == Some("found"),
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// Stream mode: web crawl. Forwards each CrawlEvent as a JSON line.
// ---------------------------------------------------------------------------

async fn handle_stream_crawl(
    req: DaemonRequest,
    mut writer: OwnedWriteHalf,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let params: crate::crawler::CrawlParams = match serde_json::from_value(req.params.clone()) {
        Ok(p) => crate::crawler::CrawlParams {
            egress: req.egress.clone(),
            ..p
        },
        Err(e) => {
            write_json(
                &mut writer,
                &serde_json::json!({
                    "type": "error",
                    "message": format!("Invalid crawl params: {}", e),
                }),
            )
            .await?;
            return Ok(());
        }
    };

    let (tx, mut rx) = crate::crawler::events();
    dguard::spawn_busy(async move {
        crate::crawler::run_stream(params, tx).await;
    });

    while let Some(event) = rx.recv().await {
        write_json(&mut writer, &event).await?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Regular (non-stream) dispatch
// ---------------------------------------------------------------------------

async fn dispatch(
    req: DaemonRequest,
    db: Arc<AmbuloDb>,
    probe_client: Arc<Client>,
    probe_client_noredirect: Arc<Client>,
) -> DaemonResponse {
    let operation_id = Uuid::new_v4().to_string();

    match req.operation.as_str() {
        "scan" => {
            let scan_params: ScanParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => ScanParams {
                    egress: req.egress.clone(),
                    ..p
                },
                Err(e) => {
                    return DaemonResponse {
                        operation_id,
                        status: "error".to_string(),
                        results: None,
                        message: Some(format!("Invalid scan params: {e}")),
                    };
                }
            };

            if req.save
                && let Err(e) = cfx_db::scans::record_operation(
                    db.pool(),
                    &operation_id,
                    "scan",
                    None,
                    &req.params.to_string(),
                )
                .await
            {
                eprintln!("Failed to save operation: {e}");
            }

            match req.response.as_str() {
                "instant" => run_scan_instant(operation_id, scan_params, db, req.save).await,
                _ => {
                    let oid = operation_id.clone();
                    dguard::spawn_busy(async move {
                        run_scan_background(oid, scan_params, db).await;
                    });
                    DaemonResponse {
                        operation_id,
                        status: "queued".to_string(),
                        results: None,
                        message: None,
                    }
                }
            }
        }
        "probe" => {
            let probe_params: ProbeParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    return DaemonResponse {
                        operation_id,
                        status: "error".to_string(),
                        results: None,
                        message: Some(format!("Invalid probe params: {e}")),
                    };
                }
            };
            // Pick the client whose redirect policy matches the request. The shared
            // clients send the way an unwrapped request always has; a wrapped one
            // gets its own, with its egress.
            let client = if req.egress != transport::Egress::Inherit {
                match build_probe_client(probe_params.follow_redirects, &req.egress) {
                    Ok(c) => Arc::new(c),
                    Err(e) => {
                        return DaemonResponse {
                            operation_id: probe_params.operation_id,
                            status: "error".to_string(),
                            results: None,
                            message: Some(format!("client build failed: {e}")),
                        };
                    }
                }
            } else if probe_params.follow_redirects {
                probe_client
            } else {
                probe_client_noredirect
            };
            run_probe(probe_params, client, db).await
        }
        "db_reset" => {
            match cfx_db::scans::reset(db.pool(), &crate::libs::ambulo_db::ENGINE).await {
                Ok(_) => DaemonResponse {
                    operation_id,
                    status: "completed".to_string(),
                    results: None,
                    message: Some("All tables truncated.".to_string()),
                },
                Err(e) => DaemonResponse {
                    operation_id,
                    status: "error".to_string(),
                    results: None,
                    message: Some(format!("DB reset failed: {e}")),
                },
            }
        }
        "purge" => match cfx_db::scans::purge_operation(db.pool(), &req.params).await {
            Ok(done) => DaemonResponse {
                operation_id,
                status: "completed".to_string(),
                results: None,
                message: Some(done),
            },
            Err(why) => DaemonResponse {
                operation_id,
                status: "error".to_string(),
                results: None,
                message: Some(why),
            },
        },
        unknown => DaemonResponse {
            operation_id,
            status: "error".to_string(),
            results: None,
            message: Some(format!("Unknown operation: {unknown}")),
        },
    }
}

async fn run_scan_instant(
    operation_id: String,
    params: ScanParams,
    db: Arc<AmbuloDb>,
    save: bool,
) -> DaemonResponse {
    match run_scan(&params, &db, &operation_id).await {
        Ok((results, ended)) => {
            let result_json = serde_json::to_value(&results.found).unwrap_or(Value::Null);
            if save {
                let s = serde_json::to_string(&result_json).unwrap_or_default();
                let _ = cfx_db::scans::finish_operation(db.pool(), &operation_id, ended, Some(&s))
                    .await;
            }
            DaemonResponse {
                operation_id,
                status: "completed".to_string(),
                results: Some(result_json),
                message: None,
            }
        }
        Err(e) => {
            if save {
                let _ = cfx_db::scans::finish_operation(
                    db.pool(),
                    &operation_id,
                    cfx_db::scans::Status::Failed,
                    Some(&e.to_string()),
                )
                .await;
            }
            DaemonResponse {
                operation_id,
                status: "error".to_string(),
                results: None,
                message: Some(e.to_string()),
            }
        }
    }
}

async fn run_scan_background(operation_id: String, params: ScanParams, db: Arc<AmbuloDb>) {
    match run_scan(&params, &db, &operation_id).await {
        Ok((results, ended)) => {
            let s = serde_json::to_string(&results.found).unwrap_or_default();
            let _ =
                cfx_db::scans::finish_operation(db.pool(), &operation_id, ended, Some(&s)).await;
        }
        Err(e) => {
            let _ = cfx_db::scans::finish_operation(
                db.pool(),
                &operation_id,
                cfx_db::scans::Status::Failed,
                Some(&e.to_string()),
            )
            .await;
        }
    }
}

// ---------------------------------------------------------------------------
// Shared scan setup → returns (Scanner, total_entries)
// ---------------------------------------------------------------------------

/// Where the words of a scan come from.
enum ScanWords<'a> {
    /// The wordlist file at this path.
    Named(&'a str),
    /// The connection, after the request: the list `name`, chunk by chunk.
    Following {
        name: &'a str,
        chunks: dguard::WordChunks<'a, BufReader<OwnedReadHalf>>,
    },
}

/// How a scan begins.
enum Begin<'a> {
    /// As its request asks, with its words.
    Asked(ScanWords<'a>),
    /// A stopped scan taken up again with the settings it was kept with, its requests
    /// queued already.
    TakenUp(cfx_db::scans::Running),
}

/// The stopped scan a `resume` request names, taken up again, with the settings it was
/// kept with: or why it cannot be.
async fn taken_up(
    req: &DaemonRequest,
    db: &AmbuloDb,
) -> Result<(ScanParams, cfx_db::scans::Running), String> {
    let id = req.params["scan"]
        .as_str()
        .ok_or("a resume names the scan to take up again")?;
    let (running, settings) = cfx_db::scans::take_up(db.pool(), id, None)
        .await
        .map_err(|e| e.to_string())?;
    match serde_json::from_value(settings) {
        Ok(params) => Ok((params, running)),
        Err(e) => {
            let _ = cfx_db::scans::finish(running, cfx_db::scans::Status::Stopped).await;
            Err(format!(
                "scan {id} was kept with settings this ambulo cannot read: {e}"
            ))
        }
    }
}

/// Set up a scan of `params` as it begins: its wordlist, kept once, and the scan
/// itself. A stopped scan with the same URLs, words and method, or the one the request
/// names to take up, is taken up again with the requests it had not sent, unless the
/// request asks for a fresh start; otherwise every request is queued for a new scan.
/// Two of the same scan at once are two scans.
async fn prepare_scan(
    params: &ScanParams,
    db: &Arc<AmbuloDb>,
    begin: Begin<'_>,
) -> Result<
    (Scanner<ScanStore>, usize, cfx_db::scans::Running),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let http_method = parse_method(&params.method);

    let mut endpoint = params.endpoint.clone();
    if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
        endpoint = format!("http://{endpoint}");
    }
    if !endpoint.contains(&params.fuzz_marker) {
        if endpoint.ends_with('/') {
            endpoint.push_str(&params.fuzz_marker);
        } else {
            endpoint.push_str(&format!("/{}", params.fuzz_marker));
        }
    }

    let mut config = build_args(params, endpoint, http_method);
    // Before anything is queued or sent, so a cap that cannot be kept stops the scan.
    config.rate_cap = transport::limit::Cap::from_request(params.rate_cap.as_ref())?;
    let words = match begin {
        Begin::TakenUp(running) => return scan_on(params, db, config, running, None).await,
        Begin::Asked(words) => words,
    };

    // Every scan path reaches here, so this is the one place a wordlist file has to
    // be contained. `wordlist` is a filesystem path from the request and the
    // scanner emits one request per line to a target the same request names,
    // which made an arbitrary file readable one line at a time by anyone who
    // could reach this daemon. FileWords opens it once, inside the permitted
    // directories, and reads only through that handle. Words that follow the
    // request come from the client, which read a file it may read itself.
    let wordlist = match words {
        ScanWords::Named(path) => {
            let mut file = crate::libs::wordlist_source::FileWords::open(path)
                .map_err(|e| format!("Wordlist error: {e}"))?;
            let name = file.name.clone();
            db.store_wordlist(&name, &mut file).await
        }
        ScanWords::Following { name, mut chunks } => {
            if !params.wordlist.is_empty() {
                return Err("a scan names a wordlist or sends its words, not both".into());
            }
            db.store_wordlist(name, &mut chunks).await
        }
    }
    .map_err(|e| format!("Wordlist error: {e}"))?;

    // A scan that authenticates (headers, cookies, basic auth, or a user, a password or a
    // token in a URL) is known by its id alone, and keeps nothing derived from them; one
    // that does not, by what it asks for. Its own marker is no credential.
    let authenticated = params.auth.carries_credentials()
        || config
            .url
            .iter()
            .any(|u| cfx_db::scans::safe_url_keeping(u, &params.fuzz_marker) != *u);
    let scan_config_hash = if authenticated {
        None
    } else {
        let scan_config = serde_json::json!({
            "urls": &config.url,
            "wordlist_hash": &wordlist.hash,
            "method": &config.http_method.to_string(),
        });
        Some(
            crate::libs::sha::sha512_from_string(serde_json::to_string(&scan_config)?)
                .await
                .map_err(|e| format!("Hash: {e}"))?,
        )
    };
    let key = match &scan_config_hash {
        Some(hash) => cfx_db::scans::Key::Settings(hash),
        None => cfx_db::scans::Key::Authenticated,
    };
    let settings = serde_json::to_string(params)?;
    let target = config.url.join(", ");
    let asked = cfx_db::scans::Asked::new(&target, &settings).keeping(&params.fuzz_marker);
    let running = match &params.resume {
        Some(id) => {
            cfx_db::scans::take_up(db.pool(), id, Some(asked))
                .await
                .map_err(|e| e.to_string())?
                .0
        }
        None => cfx_db::scans::start(db.pool(), asked, key, params.fresh_start)
            .await
            .map_err(|e| format!("DB: {e}"))?,
    };
    scan_on(params, db, config, running, Some(wordlist.id)).await
}

/// The scanner of `running`, a scan of `params` with `config`: a new one's requests,
/// one for each word of wordlist `words`, queued, or those a scan taken up again had
/// not sent queued again.
async fn scan_on(
    params: &ScanParams,
    db: &Arc<AmbuloDb>,
    config: crate::libs::cli_args::Args,
    running: cfx_db::scans::Running,
    words: Option<i64>,
) -> Result<
    (Scanner<ScanStore>, usize, cfx_db::scans::Running),
    Box<dyn std::error::Error + Send + Sync>,
> {
    // What fails from here on ends the scan as failed, rather than leaving it running.
    let queued = async {
        match (running.resumed, words) {
            (false, Some(words)) => {
                db.queue_scan(&running.id, &config.url, words, &params.fuzz_marker)
                    .await?
            }
            _ => db.requeue_unfinished(&running.id).await?,
        }
        db.entries(&running.id).await
    }
    .await;
    let total = match queued {
        Ok(total) => total,
        Err(e) => {
            let _ = cfx_db::scans::finish(running, cfx_db::scans::Status::Failed).await;
            return Err(format!("DB: {e}").into());
        }
    };

    let store = db.scan_store(running.id.clone(), &config);
    let scanner = Scanner::new(config, store);

    Ok((scanner, total as usize, running))
}

/// Run a scan nobody reads as it goes: what it found, and how it ended.
async fn run_scan(
    params: &ScanParams,
    db: &Arc<AmbuloDb>,
    operation_id: &str,
) -> Result<
    (crate::scanner::ScanResults, cfx_db::scans::Status),
    Box<dyn std::error::Error + Send + Sync>,
> {
    if params.wordlist_follows.is_some() {
        return Err("words can follow only a stream scan's request".into());
    }
    let (scanner, _, running) =
        prepare_scan(params, db, Begin::Asked(ScanWords::Named(&params.wordlist))).await?;
    let ran = run_kept(scanner, running, db, operation_id, None).await;
    let results = ran.results.map_err(|e| format!("Scan: {e}"))?;
    Ok((results, ran.status))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_method(method: &str) -> HttpMethod {
    match method.to_lowercase().as_str() {
        "post" => HttpMethod::Post,
        "put" => HttpMethod::Put,
        "delete" => HttpMethod::Delete,
        "head" => HttpMethod::Head,
        _ => HttpMethod::Get,
    }
}

fn build_args(params: &ScanParams, endpoint: String, http_method: HttpMethod) -> Args {
    Args {
        url: vec![endpoint],
        wordlist_path: params.wordlist.clone(),
        fuzz_marker: params.fuzz_marker.clone(),
        cookies: vec![],
        // Authenticated scan: the credential's headers + Cookie land here so the
        // prober sends every probe as the logged-in user. Empty for anonymous.
        headers: params.auth.to_header_lines(),
        basic_auth: params.auth.basic_auth.clone(),
        store_cookies: params.store_cookies,
        success_status_codes: params.success_status_codes.clone(),
        follow_redirects: params.follow_redirects,
        follow_redirects_depth: params.follow_redirects_depth,
        http_method,
        interval: params.delay,
        timeout: params.timeout_ms,
        tasks: params.tasks,
        fresh_start: params.fresh_start,
        resume: params.resume.clone(),
        random_user_agent_scan: params.random_user_agent_scan,
        random_user_agent_request: params.random_user_agent_request,
        append_slash: params.append_slash,
        user_agent: params.user_agent.clone().unwrap_or_else(|| {
            adaptive::identity::resolve(&adaptive::identity::Mode::Evasive, None).user_agent
        }),
        launch_delay: 0,
        log_level: params
            .log_level
            .as_deref()
            .and_then(|level| <LogLevel as clap::ValueEnum>::from_str(level, true).ok())
            .unwrap_or(LogLevel::Info),
        event_poll_timeout: crate::libs::cli_args::EVENT_POLL_TIMEOUT_MS,
        interactive: false,
        adaptive_rate: params.adaptive_rate,
        adaptive_resilience: params.adaptive_resilience,
        posture: params.posture.clone(),
        evasive: params.evasive,
        identify: params.identify.clone(),
        egress: params.egress.clone(),
        resolve: params.resolve.clone(),
        block_internal: params.block_internal,
        rate_cap: None,
    }
}

async fn run_probe(params: ProbeParams, client: Arc<Client>, db: Arc<AmbuloDb>) -> DaemonResponse {
    let builder = match params.method.to_lowercase().as_str() {
        "post" => client.post(&params.url),
        "put" => client.put(&params.url),
        "delete" => client.delete(&params.url),
        "head" => client.head(&params.url),
        _ => client.get(&params.url),
    };

    match builder.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let status = if params.success_codes.is_empty() || params.success_codes.contains(&code)
            {
                "found"
            } else {
                "not_found"
            };
            let headers_length = resp.headers().len() as i64;
            let body_length = resp.content_length().unwrap_or(0) as i64;

            let volatility = params.volatility.min(8766);
            if volatility > 0 {
                let _ = db
                    .save_probe_result(
                        &params.operation_id,
                        &params.url,
                        status,
                        code as i32,
                        body_length,
                        headers_length,
                        volatility as i32,
                    )
                    .await;
            }

            DaemonResponse {
                operation_id: params.operation_id,
                status: status.to_string(),
                results: Some(serde_json::json!({
                    "code": code,
                    "body_length": body_length,
                    "headers_length": headers_length,
                })),
                message: None,
            }
        }
        Err(e) => DaemonResponse {
            operation_id: params.operation_id,
            status: "error".to_string(),
            results: None,
            message: Some(e.to_string()),
        },
    }
}

/// Answer a caller while the database is not ready: one error line, and then the end of
/// the connection. A request `gate` lets through is told `why`, which can name the
/// database's address, user and configuration file; any other line gets the gate's
/// refusal, and a caller that sends none in a few seconds gets nothing. What else the
/// caller sent is read meanwhile, until it hangs up or a few seconds pass: a connection
/// closed with any of it unread is reset, and Windows then gives the caller the reset in
/// place of the line.
pub(crate) async fn answer_not_ready(sock: TcpStream, gate: dguard::Gate, why: String) {
    use tokio::io::AsyncReadExt;
    const WAIT: std::time::Duration = std::time::Duration::from_secs(5);
    let (mut reader, mut writer) = sock.into_split();
    let mut lines = dguard::Lines::new(BufReader::new(&mut reader));
    let Ok(Ok(Some(line))) = tokio::time::timeout(WAIT, lines.next_line()).await else {
        return;
    };
    let reply = match gate.refusal(&line) {
        Some(refusal) => refusal.to_string(),
        None => {
            let msg = serde_json::json!({
                "type": "error",
                "message": format!("ambulo is not ready, waiting for its database: {why}"),
            });
            format!("{}\n", cfx_db::scans::safe_stream(&msg))
        }
    };
    let _ = writer.write_all(reply.as_bytes()).await;
    let _ = writer.shutdown().await;
    let mut sent = [0u8; 8192];
    let _ = tokio::time::timeout(WAIT, async {
        while matches!(reader.read(&mut sent).await, Ok(n) if n > 0) {}
    })
    .await;
}

#[cfg(test)]
mod kept_tests {
    //! What a content discovery found, kept as every engine keeps it, and read back.
    use super::*;

    /// What a daemon on `port` answers `ask` with.
    async fn answer(port: u16, ask: serde_json::Value) -> serde_json::Value {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (r, mut w) = stream.into_split();
        w.write_all(format!("{ask}\n").as_bytes()).await.unwrap();
        let line = BufReader::new(r)
            .lines()
            .next_line()
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn event(kind: &str, status: Option<&str>) -> StreamEvent {
        StreamEvent {
            kind: kind.into(),
            url: Some("http://app.test/admin".into()),
            status: status.map(str::to_string),
            ..Default::default()
        }
    }

    /// A daemon on `pool`, and its port.
    async fn serving(pool: &sqlx::PgPool) -> u16 {
        let db = Arc::new(AmbuloDb::new(pool.clone()));
        let follow = Arc::new(build_probe_client(true, &transport::Egress::Inherit).unwrap());
        let stay = Arc::new(build_probe_client(false, &transport::Egress::Inherit).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                    Arc::clone(&follow),
                    Arc::clone(&stay),
                ));
            }
        });
        port
    }

    /// A content discovery that cannot begin sends no `done`. It says why in place of one,
    /// without the credential, which is what was wrong with it, and keeps no more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_scan_that_breaks_off_says_why() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::ambulo_db::ENGINE).await;
        let port = serving(&scratch.pool).await;
        for (auth, wrong) in [
            (
                serde_json::json!({"headers": {"X-Api-Key": "saved\nsecret"}}),
                "X-Api-Key",
            ),
            (serde_json::json!({"basic_auth": "secret"}), "basic_auth"),
            (
                serde_json::json!({"headers": {"Authorization Bearer secret": "a"}}),
                "header name",
            ),
        ] {
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let (r, mut w) = stream.into_split();
            let ask = serde_json::json!({
                "operation": "scan", "response": "stream", "save": true,
                "endpoint": "http://127.0.0.1:9/::FUZZ::", "wordlist_follows": "words",
                "auth": auth,
            });
            for line in [
                ask,
                serde_json::json!({"words": ["admin"]}),
                serde_json::json!({"words": []}),
            ] {
                w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
            }
            let mut lines = BufReader::new(r).lines();
            let mut events: Vec<Value> = Vec::new();
            while let Ok(Ok(Some(l))) =
                tokio::time::timeout(std::time::Duration::from_secs(60), lines.next_line()).await
            {
                events.push(serde_json::from_str(&l).unwrap());
            }
            assert_eq!(events[0]["type"], "ack", "{events:?}");
            let last = events.last().unwrap();
            assert_eq!(last["type"], "error", "{events:?}");
            let why = last["message"].as_str().unwrap();
            assert!(why.contains(wrong), "{why}");
            assert!(!why.contains("secret"), "{why}");
        }
        let kept: String = sqlx::query_scalar(
            "SELECT string_agg(t, ' ') FROM (SELECT l::text t FROM logs l \
             UNION ALL SELECT o::text FROM operations o UNION ALL SELECT s::text FROM scans s) k",
        )
        .fetch_one(&scratch.pool)
        .await
        .unwrap();
        assert!(kept.contains("basic_auth"), "{kept}");
        assert!(!kept.contains("secret"), "{kept}");
        scratch.done().await;
    }

    /// A path found is kept with its scan; one not found, and a log line, which the scan
    /// keeps itself, are not.
    #[test]
    fn only_a_path_found_is_kept() {
        assert!(kept(&event("result", Some("found"))));
        assert!(!kept(&event("result", Some("not_found"))));
        assert!(!kept(&event("log", None)));
        assert!(kept(&event("progress", None)));
    }

    /// A target that answers 200 for `/admin` and 404 for any other path, and nothing for one
    /// that says `held`. Its address.
    async fn target() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) = match head.split_whitespace().nth(1) {
                    Some(path) if path.contains("held") => {
                        held.push(sock);
                        continue;
                    }
                    Some("/admin") => ("200 OK", "the console"),
                    _ => ("404 Not Found", "no"),
                };
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(answer.as_bytes()).await;
            }
        });
        base
    }

    /// A wordlist file of `words` in a directory of the test's own, where a daemon reads one.
    fn wordlist(test: &str, words: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let of = format!(
            "{}ambulo-{test}-{}",
            dguard::HANDOFF_PREFIX,
            std::process::id()
        );
        let dir = std::env::temp_dir().join(of);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("wl.txt");
        std::fs::write(&file, words).unwrap();
        (dir, file)
    }

    /// Whether `of` comes true in the database within ten seconds.
    async fn comes_true(pool: &sqlx::PgPool, of: &str) -> bool {
        for _ in 0..100 {
            if sqlx::query_scalar(of).fetch_one(pool).await.unwrap() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    }

    /// What a scan nobody reads finds is kept with it, whether it is answered at the end or
    /// left to run, and why it broke off when it did.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_scan_nobody_reads_keeps_what_it_found_and_why_it_broke_off() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::ambulo_db::ENGINE).await;
        let port = serving(&scratch.pool).await;
        let base = target().await;
        let (dir, words) = wordlist("found", "admin\nother\n");
        for (response, answered) in [("instant", "completed"), ("queue", "queued")] {
            let ask = |auth: Value| {
                serde_json::json!({
                    "operation": "scan", "response": response, "save": true, "fresh_start": true,
                    "endpoint": format!("{base}/::FUZZ::"), "wordlist": words,
                    "evasive": false, "auth": auth,
                })
            };
            let said = answer(port, ask(serde_json::json!({}))).await;
            assert_eq!(said["status"], answered, "{said}");
            // A header no request can hold breaks the scan off.
            answer(
                port,
                ask(serde_json::json!({"headers": {"X-Api-Key": "a\nb"}})),
            )
            .await;
        }
        for of in [
            "SELECT count(*) = 2 FROM findings WHERE data->>'url' LIKE '%/admin'",
            "SELECT count(*) = 2 FROM operations WHERE status = 'completed'",
            "SELECT count(*) = 2 FROM operations WHERE status = 'failed' \
             AND result LIKE '%X-Api-Key%'",
            "SELECT count(*) = 2 AND count(DISTINCT scan_id) = 2 FROM logs \
             WHERE level = 'error' AND message LIKE '%X-Api-Key%'",
        ] {
            assert!(comes_true(&scratch.pool, of).await, "{of}");
        }
        std::fs::remove_dir_all(dir).unwrap();
        scratch.done().await;
    }

    /// The row of a scan left to run says that it is still at it, so that the clean-up, which
    /// goes by when a row last changed, does not take it for an old one when it breaks off.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_scan_left_to_run_marks_its_row() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::ambulo_db::ENGINE).await;
        // Every start of a scan is eight days ago here.
        sqlx::raw_sql(
            "CREATE FUNCTION long_ago() RETURNS trigger LANGUAGE plpgsql AS \
             'BEGIN NEW.updated_at := now() - interval ''8 days''; RETURN NEW; END'; \
             CREATE TRIGGER long_ago BEFORE INSERT OR UPDATE OF status ON scans \
             FOR EACH ROW EXECUTE FUNCTION long_ago()",
        )
        .execute(&scratch.pool)
        .await
        .unwrap();
        let port = serving(&scratch.pool).await;
        let base = target().await;
        let (dir, words) = wordlist("marked", "held\n");
        let ask = serde_json::json!({
            "operation": "scan", "response": "queue", "endpoint": format!("{base}/::FUZZ::"),
            "wordlist": words, "evasive": false, "timeout_ms": 60000,
        });
        assert_eq!(answer(port, ask).await["status"], "queued");
        let marked = "SELECT coalesce(bool_and(status = 'running' \
                      AND updated_at > now() - interval '1 day'), false) FROM scans";
        assert!(comes_true(&scratch.pool, marked).await);
        std::fs::remove_dir_all(dir).unwrap();
        scratch.done().await;
    }

    /// A capped content discovery keeps on its row how many requests its cap let through,
    /// calibration included, which is what the target was sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_capped_scan_keeps_its_request_count_on_its_row() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::ambulo_db::ENGINE).await;
        let port = serving(&scratch.pool).await;
        let fx = cfx_tunnel::recorder::Fixture::http("text/html", "<html>x</html>".into()).await;
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (r, mut w) = stream.into_split();
        let ask = serde_json::json!({
            "operation": "scan", "response": "stream",
            "endpoint": format!("{}/::FUZZ::", fx.base()),
            "wordlist_follows": "words", "evasive": false,
            "rate_cap": {"per_second": 50, "parallel": 2,
                         "hosts": [format!("127.0.0.1:{}", fx.port)]},
        });
        for line in [
            ask,
            serde_json::json!({"words": ["admin", "login", "backup"]}),
            serde_json::json!({"words": []}),
        ] {
            w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
        }
        let mut lines = BufReader::new(r).lines();
        let mut id = String::new();
        while let Ok(Ok(Some(l))) =
            tokio::time::timeout(std::time::Duration::from_secs(60), lines.next_line()).await
        {
            let ev: Value = serde_json::from_str(&l).unwrap_or(Value::Null);
            if let Some(scan) = ev["scan"].as_str() {
                id = scan.to_string();
            }
            if ev["type"] == "done" || ev["type"] == "error" {
                break;
            }
        }
        assert!(!id.is_empty(), "the ack named no scan");
        let mut row = Value::Null;
        for _ in 0..50 {
            let scans = answer(port, serde_json::json!({"operation": "scans"})).await;
            row = scans["scans"]
                .as_array()
                .and_then(|a| a.iter().find(|r| r["id"] == id.as_str()))
                .cloned()
                .unwrap_or(Value::Null);
            if row["status"] == "completed" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(row["status"], "completed", "{row}");
        let sent = fx.requests().len();
        assert!(sent >= 3, "the target was sent {sent}");
        assert_eq!(row["progress"]["requests"], sent, "{row}");
        // The same count is in what the daemon answers a request budget with.
        let said = answer(port, serde_json::json!({"operation": "sent"})).await;
        assert_eq!(
            (
                &said["more"],
                &said["sent"][0]["id"],
                &said["sent"][0]["requests"]
            ),
            (&false.into(), &id.as_str().into(), &sent.into()),
            "{said}"
        );
        scratch.done().await;
    }

    /// A daemon on `pool`, with a capped content discovery of 200 words started on it: its
    /// port, the scan's id, and the client's connection. At 20 requests a second the scan
    /// takes ten seconds.
    async fn discovering(
        pool: &sqlx::PgPool,
        fx: &cfx_tunnel::recorder::Fixture,
    ) -> (u16, String, tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let port = serving(pool).await;
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let words: Vec<String> = (0..200).map(|n| format!("w{n}")).collect();
        let ask = serde_json::json!({
            "operation": "scan", "response": "stream", "save": true,
            "endpoint": format!("{}/::FUZZ::", fx.base()),
            "wordlist_follows": "words", "evasive": false,
            "rate_cap": {"per_second": 20, "parallel": 2,
                         "hosts": [format!("127.0.0.1:{}", fx.port)]},
        });
        for line in [
            ask,
            serde_json::json!({"words": words}),
            serde_json::json!({"words": []}),
        ] {
            stream
                .write_all(format!("{line}\n").as_bytes())
                .await
                .unwrap();
        }
        let mut ack = Vec::new();
        while ack.last() != Some(&b'\n') {
            ack.push(stream.read_u8().await.unwrap());
        }
        let ack: Value = serde_json::from_slice(&ack).unwrap();
        let id = ack["scan"].as_str().expect("the scan is kept").to_string();
        (port, id, stream)
    }

    /// Scan `id` as the daemon on `port` gives it back.
    async fn scan_of(port: u16, id: &str) -> Value {
        let ask = serde_json::json!({"operation": "scan_info", "id": id});
        answer(port, ask).await["scan"].clone()
    }

    /// A running content discovery has what it sent so far on its row, though it says no
    /// progress until it is done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_running_scan_has_its_request_count_on_its_row() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::ambulo_db::ENGINE).await;
        let fx = cfx_tunnel::recorder::Fixture::http("text/html", "<html>x</html>".into()).await;
        let (port, id, client) = discovering(&scratch.pool, &fx).await;
        let mut scan = Value::Null;
        for _ in 0..60 {
            scan = scan_of(port, &id).await;
            if scan["progress"]["requests"].as_u64() >= Some(20) || scan["status"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(scan["status"], "running", "{scan}");
        let counted = scan["progress"]["requests"].as_u64().unwrap_or(0);
        assert!(counted >= 20, "{scan}");
        drop(client);
        for _ in 0..100 {
            if scan_of(port, &id).await["status"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        scratch.done().await;
    }

    /// A content discovery whose client goes away part way, as crossfyre mcp's does when
    /// its scan is cancelled, is kept as stopped with the count of all it sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_scan_left_part_way_keeps_its_request_count() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::ambulo_db::ENGINE).await;
        let fx = cfx_tunnel::recorder::Fixture::http("text/html", "<html>x</html>".into()).await;
        let (port, id, client) = discovering(&scratch.pool, &fx).await;
        while fx.requests().len() < 10 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        drop(client);
        let mut scan = Value::Null;
        for _ in 0..100 {
            scan = scan_of(port, &id).await;
            if scan["status"] != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(scan["status"], "stopped", "{scan}");
        // So is the operation that asked for it.
        let operation = "SELECT status = 'stopped' FROM operations";
        assert!(comes_true(&scratch.pool, operation).await);
        // Long enough for ten more, had it gone on.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let sent = fx.requests().len();
        assert!((10..200).contains(&sent), "{sent} requests, {scan}");
        assert_eq!(scan["progress"]["requests"], sent, "{scan}");
        scratch.done().await;
    }

    /// The paths a scan kept are what the daemon's `findings` and `scan_info` answers give
    /// back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn the_paths_kept_are_read_back() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::ambulo_db::ENGINE).await;
        let running = cfx_db::scans::start(
            &scratch.pool,
            cfx_db::scans::Asked::new("http://app.test", r#"{"endpoint":"http://app.test"}"#),
            cfx_db::scans::Key::Settings("k"),
            true,
        )
        .await
        .unwrap();
        let mut keeper = cfx_db::found::Keeper::new(&scratch.pool, Some(&running.id));
        for ev in [
            event("result", Some("found")),
            event("result", Some("not_found")),
        ] {
            if kept(&ev) {
                keeper.event(&serde_json::to_value(&ev).unwrap()).await;
            }
        }
        cfx_db::scans::finish(running, cfx_db::scans::Status::Completed)
            .await
            .unwrap();
        let port = serving(&scratch.pool).await;
        let found = answer(port, serde_json::json!({"operation": "findings"})).await;
        let rows = found["findings"].as_array().expect("rows");
        assert_eq!(rows.len(), 1, "{found}");
        assert_eq!(rows[0]["data"]["url"], "http://app.test/admin");
        let scan = answer(
            port,
            serde_json::json!({"operation": "scan_info", "id": rows[0]["scan"]}),
        )
        .await;
        assert_eq!(scan["scan"]["findings"], 1, "{scan}");
        scratch.done().await;
    }
}

#[cfg(test)]
mod not_ready_tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    /// A caller that sends its request, and words after it as a scan with a wordlist
    /// does, reads why the daemon cannot serve it yet. Closed with the request unread, the
    /// connection was reset, and on Windows the caller saw only that.
    #[tokio::test]
    async fn a_caller_while_the_database_is_not_ready_reads_why() {
        let line =
            first_line("{\"operation\":\"scan\",\"wordlist_follows\":true,\"token\":\"sekrit\"}\n")
                .await;
        assert!(
            line.contains(
                "ambulo is not ready, waiting for its database: PostgreSQL is not installed here"
            ),
            "{line}"
        );
    }

    /// The reason can hold the database's address and user, which are not for another
    /// account on the machine.
    #[tokio::test]
    async fn a_caller_without_the_token_is_not_told_why() {
        for (request, answer) in [
            ("{\"operation\":\"capabilities\"}\n", "unauthorized"),
            (
                "{\"operation\":\"capabilities\",\"token\":\"guess\"}\n",
                "unauthorized",
            ),
            ("POST / HTTP/1.1\r\n", "not a JSON request"),
        ] {
            let line = first_line(request).await;
            assert!(line.contains(answer), "{request}: {line}");
            assert!(!line.contains("PostgreSQL"), "{request}: {line}");
        }
    }

    /// The one line a daemon that holds a token answers `request` with, sent with many
    /// lines of words after it.
    async fn first_line(request: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let gate = dguard::Gate::with_token("sekrit".to_string());
            answer_not_ready(sock, gate, "PostgreSQL is not installed here".to_string()).await;
        });
        let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (reader, mut writer) = client.into_split();
        writer.write_all(request.as_bytes()).await.unwrap();
        let words = tokio::spawn(async move {
            let chunk = format!("{{\"words\":[{}]}}\n", vec!["\"word\""; 512].join(","));
            for _ in 0..64 {
                if writer.write_all(chunk.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("the answer");
        // And then the end of the connection, not a reset, which Windows reports in place
        // of the line it discards.
        let mut rest = String::new();
        assert_eq!(
            reader.read_line(&mut rest).await.map_err(|e| e.kind()),
            Ok(0)
        );
        words.await.unwrap();
        server.await.unwrap();
        line
    }
}

#[cfg(test)]
mod egress_tests {
    //! The egress wrapper. A fixture that counts its connections sits behind a
    //! recording SOCKS5 proxy; every connection the fixture accepts has to be one
    //! the proxy opened, so a connection made around the proxy shows up as the
    //! difference.
    use super::*;
    use cfx_tunnel::recorder::{Fixture, Recorder, to_loopback};
    use std::time::Duration;
    use tokio::io::AsyncBufReadExt;

    const PAGE: &str = "<html><body><a href=\"/a\">a</a> <a href=\"/b\">b</a></body></html>";

    async fn daemon() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let db = Arc::new(AmbuloDb::unconnected());
        let follow = Arc::new(build_probe_client(true, &transport::Egress::Inherit).unwrap());
        let stay = Arc::new(build_probe_client(false, &transport::Egress::Inherit).unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                    Arc::clone(&follow),
                    Arc::clone(&stay),
                ));
            }
        });
        port
    }

    /// Send one line and read until `done`, a reply that is not a stream event, or
    /// the connection closing.
    async fn exchange(dport: u16, op: &Value) -> Vec<Value> {
        let stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        let mut line = op.to_string();
        line.push('\n');
        w.write_all(line.as_bytes()).await.unwrap();
        let mut events = Vec::new();
        while let Ok(Ok(Some(l))) =
            tokio::time::timeout(Duration::from_secs(60), lines.next_line()).await
        {
            let Ok(ev) = serde_json::from_str::<Value>(&l) else {
                continue;
            };
            let last = ev.get("type").is_none()
                || ["done", "error", "capabilities"].contains(&ev["type"].as_str().unwrap_or(""));
            events.push(ev);
            if last {
                break;
            }
        }
        events
    }

    fn wrapped(inner: Value, proxy: &Recorder) -> Value {
        dguard::wrap_egress(&inner, &serde_json::json!({"v": 1, "proxy": proxy.url()}))
    }

    fn assert_all_through(fx: &Fixture, proxy: &Recorder, events: &[Value]) {
        assert!(
            fx.connections() > 0,
            "nothing reached the target: {events:?}"
        );
        assert_eq!(
            fx.connections(),
            proxy.joined(),
            "the target accepted connections the proxy did not open"
        );
        assert!(proxy.seen().iter().all(|t| t.port == fx.port));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wrapped_probe_reaches_the_target_only_through_the_proxy() {
        let fx = Fixture::http("text/html", PAGE.into()).await;
        let proxy = Recorder::start(to_loopback).await;
        let dport = daemon().await;
        for follow in [true, false] {
            let op = serde_json::json!({
                "operation": "probe",
                "response": "instant",
                "operation_id": "op-1",
                "url": format!("{}/admin", fx.base()),
                "follow_redirects": follow,
            });
            let events = exchange(dport, &wrapped(op, &proxy)).await;
            assert_eq!(
                events.last().map(|e| &e["status"]),
                Some(&"found".into()),
                "{events:?}"
            );
        }
        assert_all_through(&fx, &proxy, &[]);
    }

    /// A site whose page links on to another with the same query, and that keeps each
    /// request it was sent.
    async fn recording_site() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::AsyncReadExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let kept = Arc::clone(&kept);
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        kept.lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                        let body = "<html><body><a href=\"/next?token=am-secret-1\">next</a></body></html>";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        if sock.write_all(head.as_bytes()).await.is_err()
                            || sock.write_all(body.as_bytes()).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    /// A crawl from a seed with a secret in its query, sent with a credential header,
    /// reaches the target with both, and nothing that comes out carries either, though
    /// the page links on with the same secret.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_crawl_sends_no_secret_out() {
        let (tport, seen) = recording_site().await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "crawl",
            "response": "stream",
            "seed": format!("http://127.0.0.1:{tport}/?token=am-secret-1&x=1"),
            "max_pages": 5,
            "evasive": false,
            "auth": {"headers": {"X-Api-Key": "am-secret-2"}, "cookies": ""},
        });
        let events = exchange(dport, &op).await;
        let sent = seen.lock().unwrap().join("\n");
        for secret in ["am-secret-1", "am-secret-2"] {
            assert!(sent.contains(secret), "the target was never sent {secret}");
        }
        assert!(
            sent.contains("GET /next?"),
            "the crawl did not follow the link: {sent}"
        );
        let out = serde_json::to_string(&events).unwrap();
        assert!(
            out.contains("/next"),
            "the crawl said nothing of what it found: {out}"
        );
        for secret in ["am-secret-1", "am-secret-2"] {
            assert!(!out.contains(secret), "{secret} went out: {out}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wrapped_crawl_reaches_the_target_only_through_the_proxy() {
        let fx = Fixture::http("text/html", PAGE.into()).await;
        let proxy = Recorder::start(to_loopback).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "crawl",
            "response": "stream",
            "seed": fx.base(),
            "max_pages": 5,
            "evasive": false,
        });
        let events = exchange(dport, &wrapped(op, &proxy)).await;
        assert!(
            fx.requests().iter().any(|l| l.starts_with("GET /a ")),
            "the crawl did not follow a link: {:?}",
            fx.requests()
        );
        assert_all_through(&fx, &proxy, &events);
    }

    /// A site whose every page links to ten pages nobody has asked for yet, so a crawl
    /// of it never runs out. Returns its port and how many requests it has had.
    async fn endless_site() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let (r, mut w) = s.into_split();
                    let mut lines = BufReader::new(r).lines();
                    let Ok(Some(first)) = lines.next_line().await else {
                        return;
                    };
                    while let Ok(Some(l)) = lines.next_line().await {
                        if l.is_empty() {
                            break;
                        }
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    let base = path.trim_end_matches('/');
                    let links: String = (0..10)
                        .map(|i| format!("<a href=\"{base}/p{i}\">p{i}</a> "))
                        .collect();
                    let body = format!("<html><body>{links}</body></html>");
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = w.write_all(reply.as_bytes()).await;
                });
            }
        });
        (port, count)
    }

    /// A crawl stops once the client that asked for it is gone: the node closes the
    /// connection when it stops an op, and a crawl nobody reads is only traffic at
    /// somebody's site, from wherever this engine sends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_crawl_stops_when_its_client_goes_away() {
        use std::sync::atomic::Ordering;
        let (port, count) = endless_site().await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "crawl",
            "response": "stream",
            "seed": format!("http://127.0.0.1:{port}/"),
            "max_pages": 100000,
            "max_depth": 20,
            "tasks": 2,
            "delay": 10,
            "evasive": false,
        });
        let stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        w.write_all(format!("{op}\n").as_bytes()).await.unwrap();
        let mut fetched = 0;
        while fetched < 5 {
            let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
                .await
                .expect("the crawl went quiet")
                .unwrap()
                .expect("the crawl ended");
            // A fetched page is reported with the status it answered.
            if line.contains("\"status_code\"") {
                fetched += 1;
            }
        }
        drop(lines);
        drop(w);
        // Requests already in flight finish; after them, nothing more is asked for.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let settled = count.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let later = count.load(Ordering::SeqCst);
        assert!(
            later <= settled + 2,
            "the crawl went on without its client: {settled} requests, then {later} a second later"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proxied_crawl_skips_the_headless_tier_and_says_so() {
        let fx = Fixture::http("text/html", PAGE.into()).await;
        let proxy = Recorder::start(to_loopback).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "crawl",
            "response": "stream",
            "seed": fx.base(),
            "max_pages": 2,
            "evasive": false,
            "browser": true,
        });
        let events = exchange(dport, &wrapped(op, &proxy)).await;
        assert!(
            events.iter().any(|e| e["message"]
                .as_str()
                .is_some_and(|m| m.starts_with("headless tier skipped"))),
            "{events:?}"
        );
        assert_all_through(&fx, &proxy, &events);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wrapped_op_with_an_unknown_egress_version_is_refused_unsent() {
        let fx = Fixture::http("text/html", PAGE.into()).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "crawl",
            "response": "stream",
            "seed": fx.base(),
        });
        let events = exchange(
            dport,
            &dguard::wrap_egress(&op, &serde_json::json!({"v": 2, "proxy": null})),
        )
        .await;
        assert!(dguard::is_error(&events[0].to_string()), "{events:?}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(fx.connections(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrapped_capabilities_name_the_egress_version() {
        let dport = daemon().await;
        let events = exchange(
            dport,
            &dguard::wrap_egress(
                &serde_json::json!({"operation": "capabilities"}),
                &serde_json::json!({"v": 1, "proxy": null}),
            ),
        )
        .await;
        assert_eq!(events[0]["type"], "capabilities", "{events:?}");
        // Which pacing runs, as the engine said it when it started.
        assert_eq!(events[0]["pacing"], cfx_pacing::load().label().as_str());
        assert_eq!(events[0]["egress"], 1, "{events:?}");
        assert_eq!(events[0]["pid"], std::process::id(), "{events:?}");
        assert_eq!(
            events[0]["scan"],
            serde_json::json!(["resolve", "block_internal", "follow_redirects", "rate_cap"]),
            "{events:?}"
        );
    }

    /// A scan's prober dials a name pinned to an address there, and with block_internal
    /// it dials no internal address a name resolves to. `pinned.invalid` never resolves,
    /// so a request that arrives for it came through the pin; `localhost` resolves to
    /// loopback.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn content_discovery_dials_the_pins_and_no_internal_address_on_request() {
        let fx = Fixture::http("text/html", PAGE.into()).await;
        let prober = |host: &str, extra: Value| {
            let mut asked = serde_json::json!({
                "endpoint": format!("http://{host}:{}/::FUZZ::", fx.port),
                "wordlist": "/dev/null",
                "evasive": false,
            });
            for (k, v) in extra.as_object().unwrap() {
                asked[k] = v.clone();
            }
            let params: ScanParams = serde_json::from_value(asked).unwrap();
            build_args(&params, params.endpoint.clone(), HttpMethod::Get)
        };
        let work = |host: &str| crate::store::Work {
            url: format!("http://{host}:{}/admin", fx.port),
            entry_id: 1,
            method: "get".into(),
        };
        let pin =
            serde_json::json!({"resolve": [["pinned.invalid", format!("127.0.0.1:{}", fx.port)]]});
        let pinned = crate::prober::Prober::new(&prober("pinned.invalid", pin))
            .await
            .unwrap();
        assert!(
            pinned
                .probe_url(&work("pinned.invalid"), false)
                .await
                .is_ok()
        );
        assert_eq!(fx.requests().len(), 1);

        let fenced = crate::prober::Prober::new(&prober(
            "localhost",
            serde_json::json!({"block_internal": true}),
        ))
        .await
        .unwrap();
        assert!(fenced.probe_url(&work("localhost"), false).await.is_err());
        assert_eq!(fx.requests().len(), 1, "an internal address was dialled");
        let open = crate::prober::Prober::new(&prober("localhost", serde_json::json!({})))
            .await
            .unwrap();
        assert!(open.probe_url(&work("localhost"), false).await.is_ok());
        assert_eq!(fx.requests().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn content_discovery_probes_go_through_the_scan_egress() {
        // The content-discovery scan keeps its state in the database, so its
        // prober is driven here directly, built from the arguments a wrapped
        // scan gets.
        let fx = Fixture::http("text/html", PAGE.into()).await;
        let proxy = Recorder::start(to_loopback).await;
        let params: ScanParams = serde_json::from_value(serde_json::json!({
            "endpoint": format!("{}/::FUZZ::", fx.base()),
            "wordlist": "/dev/null",
            "evasive": false,
        }))
        .unwrap();
        let params = ScanParams {
            egress: transport::Egress::Proxy(proxy.url()),
            ..params
        };
        let args = build_args(&params, params.endpoint.clone(), HttpMethod::Get);
        let prober = crate::prober::Prober::new(&args).await.unwrap();
        let work = crate::store::Work {
            url: format!("{}/admin", fx.base()),
            entry_id: 1,
            method: "get".into(),
        };
        let got = prober.probe_url(&work, false).await;
        assert!(got.is_ok(), "the probe did not arrive");
        assert_eq!(fx.requests(), ["GET /admin HTTP/1.1"]);
        assert_all_through(&fx, &proxy, &[]);
    }
}

#[cfg(test)]
mod http_request_tests {
    //! A web page open in the operator's browser can POST to this port. The browser
    //! writes a request line and headers before the body the page chose, so the
    //! connection has to end at the request line, before the body is read.
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn daemon() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let db = Arc::new(AmbuloDb::unconnected());
        let follow = Arc::new(build_probe_client(true, &transport::Egress::Inherit).unwrap());
        let stay = Arc::new(build_probe_client(false, &transport::Egress::Inherit).unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                    Arc::clone(&follow),
                    Arc::clone(&stay),
                ));
            }
        });
        port
    }

    /// Sends `raw` and returns the lines the daemon wrote back, and whether it
    /// closed the connection.
    async fn send(port: u16, raw: &str) -> (Vec<String>, bool) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let closed = loop {
            match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break true,
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                Err(_) => break false,
            }
        };
        let lines = String::from_utf8_lossy(&got)
            .lines()
            .map(str::to_string)
            .collect();
        (lines, closed)
    }

    #[tokio::test]
    async fn an_http_post_is_closed_at_its_request_line() {
        let port = daemon().await;
        let body = "{\"operation\":\"capabilities\"}\n";
        let raw = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://page.test\r\n\
             Content-Type: text/plain;charset=UTF-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (lines, closed) = send(port, &raw).await;
        assert!(closed, "the connection stayed open: {lines:?}");
        assert!(
            lines.len() <= 1,
            "answered the HTTP lines one by one: {lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains("capabilities")),
            "read the body as a request: {lines:?}"
        );
    }

    #[tokio::test]
    async fn a_line_that_is_json_but_not_an_object_closes_too() {
        let port = daemon().await;
        let (lines, closed) = send(port, "[1]\n{\"operation\":\"capabilities\"}\n").await;
        assert!(closed, "the connection stayed open: {lines:?}");
        assert!(
            !lines.iter().any(|l| l.contains("capabilities")),
            "read on past the first line: {lines:?}"
        );
    }
}

#[cfg(test)]
mod probe_redirect_tests {
    //! The single-URL probe follows a redirect only on the origin it was sent to.
    //! Anywhere else, the 3xx is the answer: nothing is sent to the other host,
    //! and its status and length are not reported as the probed URL's.
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Mutex;

    fn listener(ip: &str, reply: impl Fn() -> String + Send + 'static) -> (u16, Arc<Mutex<u32>>) {
        let l = std::net::TcpListener::bind((ip, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(Mutex::new(0u32));
        let count = Arc::clone(&hits);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut buf = [0u8; 4096];
                if matches!(s.read(&mut buf), Ok(n) if n > 0) {
                    *count.lock().unwrap() += 1;
                    let _ = s.write_all(reply().as_bytes());
                }
            }
        });
        (port, hits)
    }

    async fn probe(url: &str, method: &str) -> DaemonResponse {
        let params: ProbeParams = serde_json::from_value(serde_json::json!({
            "operation_id": "op", "url": url, "method": method, "follow_redirects": true,
        }))
        .unwrap();
        let client = Arc::new(build_probe_client(true, &transport::Egress::Inherit).unwrap());
        let db = Arc::new(AmbuloDb::unconnected());
        run_probe(params, client, db).await
    }

    fn redirect_to(location: String) -> impl Fn() -> String + Send + 'static {
        move || {
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        }
    }

    fn ok() -> String {
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_string()
    }

    #[tokio::test]
    async fn a_redirect_to_another_origin_is_reported_and_not_followed() {
        let (b, b_hits) = listener("127.0.0.2", ok);
        let (a, _) = listener("127.0.0.1", redirect_to(format!("http://127.0.0.2:{b}/x")));
        let r = probe(&format!("http://127.0.0.1:{a}/"), "put").await;
        assert_eq!(
            *b_hits.lock().unwrap(),
            0,
            "the probe was re-sent to another host"
        );
        assert_eq!(r.results.as_ref().unwrap()["code"], 307, "{:?}", r.results);
    }

    #[tokio::test]
    async fn a_redirect_on_the_same_origin_is_still_followed() {
        let (a, _) = listener("127.0.0.1", {
            let first = Arc::new(Mutex::new(true));
            move || {
                let mut f = first.lock().unwrap();
                if std::mem::replace(&mut *f, false) {
                    "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                        .to_string()
                } else {
                    ok()
                }
            }
        });
        let r = probe(&format!("http://127.0.0.1:{a}/"), "get").await;
        assert_eq!(r.results.as_ref().unwrap()["code"], 200, "{:?}", r.results);
    }
}

#[cfg(test)]
mod flag_tests {
    use super::*;
    use clap::Parser;

    /// A scan taken up again from what was kept runs with the settings it was asked for.
    #[test]
    fn what_is_kept_of_a_scans_settings_reads_back_as_them() {
        let params: ScanParams = serde_json::from_value(serde_json::json!({
            "endpoint": "https://app.example/api?key=::FUZZ::",
            "wordlist_follows": "words.txt",
            "auth": {"headers": {}, "cookies": "", "basic_auth": ""},
            "store_cookies": true,
        }))
        .unwrap();
        let kept = cfx_db::scans::Asked::new("", &serde_json::to_string(&params).unwrap())
            .keeping(&params.fuzz_marker)
            .kept_params();
        let back: ScanParams = serde_json::from_str(&kept).unwrap();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&params).unwrap()
        );
    }

    /// Every flag of `ambulo scan` the scanner can honour, from the command line through
    /// the request the client sends and the daemon reads, into the scanner's settings.
    #[test]
    fn every_scan_flag_reaches_the_scanner() {
        let cli = crate::libs::cli_args::Cli::try_parse_from([
            "ambulo",
            "scan",
            "https://app.example/::FUZZ::",
            "-w",
            "words.txt",
            "--headers",
            "X-Team: red",
            "--cookies",
            "sid: abc",
            "--basic-auth",
            "u:p",
            "--store-cookies",
            "-i",
            "250",
            "--random-user-agent-scan",
            "--random-user-agent-request",
            "--append-slash",
            "--user-agent",
            "ua-1",
            "--identify",
            "team-7",
            "--log-level",
            "warn",
            "--adaptive-rate",
            "--adaptive-resilience",
            "--posture",
            "gentle",
            "--resume",
            "s-1",
        ])
        .unwrap();
        let Some(crate::libs::cli_args::Commands::Scan(args)) = cli.command else {
            panic!("not a scan");
        };
        let request = crate::scan_request(&args, &args.url[0]);
        let params: ScanParams = serde_json::from_value(request).unwrap();
        let config = build_args(
            &params,
            params.endpoint.clone(),
            parse_method(&params.method),
        );
        assert_eq!(config.headers, ["X-Team: red", "Cookie: sid=abc"]);
        assert_eq!(config.basic_auth, "u:p");
        assert!(config.store_cookies);
        assert_eq!(config.interval, 250);
        assert!(config.random_user_agent_scan);
        assert!(config.random_user_agent_request);
        assert!(config.append_slash);
        assert_eq!(config.user_agent, "ua-1");
        assert_eq!(config.identify.as_deref(), Some("team-7"));
        assert!(matches!(config.log_level, LogLevel::Warn));
        assert!(config.adaptive_rate);
        assert!(config.adaptive_resilience);
        assert_eq!(config.posture, "gentle");
        assert!(params.auth.carries_credentials());
        assert_eq!(params.resume.as_deref(), Some("s-1"));
        assert!(
            !serde_json::to_string(&params).unwrap().contains("s-1"),
            "the scan to take up is not one of its settings"
        );
    }
}
