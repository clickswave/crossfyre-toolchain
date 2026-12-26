use crate::libs::voyage_db::VoyageDb;
use crate::scanner::{EnumConfig, Scanner, StreamEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, tcp::OwnedReadHalf, tcp::OwnedWriteHalf};
use tokio::sync::mpsc;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DaemonRequest {
    operation: String,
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

#[derive(Debug, Deserialize, Serialize, Clone)]
struct EnumParams {
    domain: String,
    /// Evasiveness posture: present as a real browser (default) vs neutral.
    #[serde(default = "default_true")]
    evasive: bool,
    /// Attribution token for authorized programs (sent as X-Bug-Bounty).
    #[serde(default)]
    identify: Option<String>,
    /// A wordlist file, which is read only inside the permitted directories.
    #[serde(default)]
    wordlist: String,
    /// In place of `wordlist`: the name of a list whose words follow the request on
    /// the connection (see [`dguard::WordChunks`]). Only a stream enum takes them.
    #[serde(default)]
    wordlist_follows: Option<String>,
    #[serde(default = "default_tasks")]
    tasks: usize,
    /// Per-task wait between requests in ms. Same semantic as doorward's
    /// `delay` and as voyage's CLI `--interval`. cfx_node passes this from
    /// the wizard's "Delay between probes" setting.
    #[serde(default)]
    delay: u64,
    #[serde(default)]
    fresh_start: bool,
    #[serde(default)]
    disable_passive: bool,
    #[serde(default)]
    disable_active: bool,
    #[serde(default)]
    exclude_passive_sources: Vec<String>,
    #[serde(default)]
    exclude_active_techniques: Vec<String>,
    #[serde(default = "default_http_ports")]
    http_probing_ports: Vec<u16>,
    #[serde(default = "default_https_ports")]
    https_probing_ports: Vec<u16>,
    #[serde(default = "default_active_ua")]
    active_user_agent: String,
    /// A new random User-Agent for every active request.
    #[serde(default)]
    active_random_user_agent: bool,
    #[serde(default = "default_passive_ua")]
    passive_user_agent: String,
    /// Explicit DNS server IP to resolve against. Empty = use the node's
    /// default resolver config.
    #[serde(default)]
    dns_server: String,
    /// Adaptive rate limiting for the active brute-force (default off).
    #[serde(default)]
    adaptive_rate: bool,
    /// Adaptive resilience: retry transient DNS failures (default off).
    #[serde(default)]
    adaptive_resilience: bool,
    /// Controller posture: stealth | balanced | throughput.
    #[serde(default = "default_posture")]
    posture: String,
    /// Refuse to connect to private / reserved addresses when probing. Set by
    /// the public free tools; absent = false, which is what a customer-
    /// authorised enum gets.
    #[serde(default)]
    block_internal: bool,
    /// Scope entries, in cfx_scope's syntax, that an HTTP or HTTPS probe of a name found
    /// has to be admitted by. Empty probes every name. A name they exclude is not looked
    /// up either.
    #[serde(default)]
    scope: Vec<String>,
    /// Follow a probe's redirects. Absent = true, as an enum always has.
    #[serde(default = "default_true")]
    follow_redirects: bool,
    /// Hard limits on the HTTP and HTTPS probes of names found, per host, and the
    /// headers each carries, as [`transport::limit::Cap::from_request`] reads them, for
    /// the hosts the entries admit. DNS lookups go to the resolvers and are not held.
    #[serde(default)]
    rate_cap: Option<Value>,
    /// Ask the resolvers for the records of each name found, and send them with its
    /// result. Absent = false: only DNS queries, but one name takes three or four of
    /// them, which an enum did not use to send.
    #[serde(default)]
    resolve_names: bool,
    /// Set by the daemon from the egress wrapper. See `DaemonRequest::egress`.
    #[serde(skip)]
    egress: transport::Egress,
}

fn default_posture() -> String {
    "balanced".to_string()
}

fn default_true() -> bool {
    true
}

fn default_tasks() -> usize {
    4
}
fn default_http_ports() -> Vec<u16> {
    vec![80]
}
fn default_https_ports() -> Vec<u16> {
    vec![443]
}
fn default_active_ua() -> String {
    format!("voyage/{}", env!("CARGO_PKG_VERSION"))
}
fn default_passive_ua() -> String {
    format!("voyage/{}", env!("CARGO_PKG_VERSION"))
}

#[derive(Debug, Deserialize, Clone)]
struct OriginParams {
    domain: String,
    /// Present as a real browser for the origin probes (default on).
    #[serde(default = "default_true")]
    evasive: bool,
    /// Per-request timeout in ms.
    #[serde(default = "default_origin_timeout")]
    timeout_ms: u64,
}

fn default_origin_timeout() -> u64 {
    12000
}

#[derive(Debug, Deserialize)]
pub(crate) struct ProbeParams {
    operation_id: String,
    domain: String,
    /// 0 = don't store; 1-8766 = store and delete after this many hours
    #[serde(default)]
    volatility: u32,
    #[serde(default)]
    dns_server: String,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub async fn run(port: u16, db: VoyageDb) -> Result<(), Box<dyn std::error::Error>> {
    let addr = dguard::bind_addr(port);
    let gate = dguard::Gate::of_the_toolchain()?;
    let listener = TcpListener::bind(addr).await?;
    dguard::announce("Voyage", addr);
    dguard::exit_when_idle("voyage");
    eprintln!("[voyage] {}", cfx_pacing::load().say());

    let db = Arc::new(db);

    // Background task: delete expired probe_results every 5 minutes
    {
        let db_cleanup = Arc::clone(&db);
        tokio::spawn(async move {
            let interval = std::time::Duration::from_secs(300);
            loop {
                tokio::time::sleep(interval).await;
                if let Ok(n) = db_cleanup.delete_expired_probe_results().await
                    && n > 0
                {
                    println!("Cleaned up {n} expired probe result(s)");
                }
            }
        });
    }

    loop {
        let (stream, addr) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let gate_clone = gate.clone();
        let db_clone = Arc::clone(&db);
        dguard::spawn_busy(async move {
            if let Err(e) = handle_connection(stream, gate_clone, db_clone).await {
                eprintln!("Connection error from {addr}: {e}");
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Connection handler
// ---------------------------------------------------------------------------

async fn handle_connection(
    stream: TcpStream,
    gate: dguard::Gate,
    db: Arc<VoyageDb>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = dguard::Lines::new(BufReader::new(reader));

    while let Ok(Some(line)) = lines.next_line().await {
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
                    "enum": ["scope", "follow_redirects", "block_internal", "rate_cap"],
                    "takeover": ["scope", "follow_redirects", "block_internal", "rate_cap"],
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

        // The enumerations this daemon keeps, the latest first, one as it was kept, and what
        // they found, oldest first.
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
        eprintln!("[voyage] {}: {}", req.operation, cfx_pacing::load().say());

        // Stream mode takes over the connection for the duration of the scan.
        // Routed by operation first: each stream handler parses its own params,
        // so takeover requests must not reach the enum parser. A stopped enumeration
        // taken up again streams as it did.
        if req.response == "stream" {
            match req.operation.as_str() {
                "takeover" => {
                    handle_stream_takeover(req, writer, &mut lines, &gate, Arc::clone(&db)).await?
                }
                // Zone transfer: when a nameserver answers it, the zone lists
                // every name it holds and the brute-force phase is redundant.
                "axfr" => handle_stream_axfr(req, writer).await?,
                _ => handle_stream_enum(req, writer, &mut lines, &gate, Arc::clone(&db)).await?,
            }
            return Ok(());
        }

        let response = dispatch(req, Arc::clone(&db)).await;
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
// Stream mode: forward events as JSON lines
// ---------------------------------------------------------------------------

async fn handle_stream_enum(
    req: DaemonRequest,
    mut writer: OwnedWriteHalf,
    lines: &mut dguard::Lines<BufReader<OwnedReadHalf>>,
    gate: &dguard::Gate,
    db: Arc<VoyageDb>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let operation_id = Uuid::new_v4().to_string();

    // The enumeration as asked for, or a stopped one taken up again with the settings it
    // was kept with.
    let asked = match req.operation.as_str() {
        "resume" => taken_up(&req, &db)
            .await
            .map(|(p, running)| (p, Some(running))),
        _ => serde_json::from_value::<EnumParams>(req.params.clone())
            .map(|p| (p, None))
            .map_err(|e| format!("Invalid enum params: {e}")),
    };
    let (params, taken) = match asked {
        Ok((p, taken)) => (
            EnumParams {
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
            "enum",
            None,
            &req.params.to_string(),
        )
        .await;
    }

    let following = params
        .wordlist_follows
        .is_some()
        .then(|| dguard::WordChunks::new(lines, gate));
    let (scanner, total, running) = match prepare_enum(&params, &db, following, taken).await {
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
        subdomain: None,
        status: None,
        source: None,
        found: None,
        not_found: None,
        log_level: None,
        message: None,
        error: None,
        ..Default::default()
    })?;
    ack["scan"] = serde_json::json!(running.id);
    write_json(&mut writer, &ack).await?;

    let ran = run_kept(scanner, running, &db, &operation_id, Some(&mut writer)).await;
    if req.save {
        let why = ran.result.as_ref().err().map(String::as_str);
        let _ = cfx_db::scans::finish_operation(db.pool(), &operation_id, ran.status, why).await;
    }
    ran.served
}

/// How an enumeration that was run and kept ended.
struct Ran {
    /// Why it broke off, when it did.
    result: Result<(), String>,
    /// How its row says it ended.
    status: cfx_db::scans::Status,
    /// Whether the client got all of it.
    served: Result<(), Box<dyn std::error::Error + Send + Sync>>,
}

/// Run `scanner` as the enumeration `running` and keep what it finds, says and how far it
/// got, as every engine does: a name found is a finding, one tried and not found is not.
/// Each event goes to `writer` too, when somebody waits for them.
async fn run_kept(
    scanner: Scanner<VoyageDb>,
    running: cfx_db::scans::Running,
    db: &Arc<VoyageDb>,
    operation_id: &str,
    mut writer: Option<&mut OwnedWriteHalf>,
) -> Ran {
    let (tx, mut rx) = mpsc::unbounded_channel::<StreamEvent>();
    // The scanner holds its cap itself. This hold of the same cap only counts what the
    // enumeration sends, for its row, and ends with it.
    let counted = scanner.rate_cap().cloned().map(transport::limit::hold);
    let mut keeper = cfx_db::found::Keeper::new(db.pool(), Some(running.id.as_str()))
        .counting(counted.as_ref().map(transport::limit::Held::sends))
        .learning(RECORDS);

    let scan = dguard::spawn_busy(async move {
        let _counted = counted;
        scanner.run_headless_stream(tx).await
    });

    // Forward all events to the client. One that went away closes the channel, which stops
    // the enumeration, and what it still says is kept.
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
    let ran = scan.await.unwrap_or_else(|e| Err(e.to_string()));
    // An enumeration that broke off sent no `done`: whoever reads it is told why, as an answer
    // that only ended would look like one cut short on its way.
    if let Err(why) = &ran {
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
    // Once nothing more is sent, and before the enumeration can be taken up again, which
    // adds to the count its row has.
    keeper.end().await;
    let ended = match ran {
        // Every word tried, and the names the passive sources gave not all looked up.
        Ok(false) => {
            let stopped = cfx_db::scans::Status::Stopped;
            let done = cfx_db::scans::finish(running, stopped).await;
            done.map(|()| stopped)
        }
        _ => db.end_scan(running, ran.is_err()).await,
    };
    Ran {
        result: ran.map(|_| ()),
        status: ended.unwrap_or(cfx_db::scans::Status::Failed),
        served,
    }
}

/// What the resolvers said of a name found, and its grade by that. An enumeration taken up
/// again sends its passive names again, and can hear otherwise of them, or ask for their
/// records for the first time.
const RECORDS: cfx_db::found::Learned = cfx_db::found::Learned {
    fields: &["dns", "severity"],
    gives_way: |kept, found| {
        let (was, is) = (&kept["dns"], &found["dns"]);
        // Records that may not be all of them take none away.
        is["answer"] != "unanswered" && !(is["partial"] == true && was["answer"] == "resolves")
    },
};

/// Whether `event` is kept with its enumeration: a name found, and everything but a result.
fn kept(event: &StreamEvent) -> bool {
    event.kind != "result" || event.status.as_deref() == Some("found")
}

// ---------------------------------------------------------------------------
// Regular (non-stream) dispatch
// ---------------------------------------------------------------------------

async fn dispatch(req: DaemonRequest, db: Arc<VoyageDb>) -> DaemonResponse {
    let operation_id = Uuid::new_v4().to_string();

    match req.operation.as_str() {
        "enum" => {
            let params: EnumParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => EnumParams {
                    egress: req.egress.clone(),
                    ..p
                },
                Err(e) => {
                    return DaemonResponse {
                        operation_id,
                        status: "error".to_string(),
                        results: None,
                        message: Some(format!("Invalid enum params: {e}")),
                    };
                }
            };

            if req.save {
                let _ = cfx_db::scans::record_operation(
                    db.pool(),
                    &operation_id,
                    "enum",
                    None,
                    &req.params.to_string(),
                )
                .await;
            }

            match req.response.as_str() {
                "instant" => match run_enum_instant(&params, &db, &operation_id).await {
                    Ok((found, ended)) => {
                        let result_json = serde_json::to_value(&found).unwrap_or(Value::Null);
                        if req.save {
                            let s = serde_json::to_string(&result_json).unwrap_or_default();
                            let _ = cfx_db::scans::finish_operation(
                                db.pool(),
                                &operation_id,
                                ended,
                                Some(&s),
                            )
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
                        if req.save {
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
                },
                _ => {
                    let oid = operation_id.clone();
                    let db2 = Arc::clone(&db);
                    dguard::spawn_busy(async move {
                        let (status, why) = match run_enum_instant(&params, &db2, &oid).await {
                            Ok((_, ended)) => (ended, None),
                            Err(e) => (cfx_db::scans::Status::Failed, Some(e.to_string())),
                        };
                        let _ = cfx_db::scans::finish_operation(
                            db2.pool(),
                            &oid,
                            status,
                            why.as_deref(),
                        )
                        .await;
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
            run_probe(probe_params, db).await
        }
        "origin" => {
            let params: OriginParams = match serde_json::from_value(req.params.clone()) {
                Ok(p) => p,
                Err(e) => {
                    return DaemonResponse {
                        operation_id,
                        status: "error".to_string(),
                        results: None,
                        message: Some(format!("Invalid origin params: {e}")),
                    };
                }
            };
            if let Some(why) = crate::scanners::origin::refused(&req.egress) {
                return DaemonResponse {
                    operation_id,
                    status: "error".to_string(),
                    results: None,
                    message: Some(why.to_string()),
                };
            }
            let noop = |_: String| {};
            let findings = crate::scanners::origin::discover(
                &params.domain,
                params.timeout_ms,
                params.evasive,
                &req.egress,
                &noop,
            )
            .await;
            let results: Vec<Value> = findings
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "ip": f.ip.to_string(),
                        "host": f.host,
                        "confidence": f.confidence,
                        "note": f.note,
                    })
                })
                .collect();
            DaemonResponse {
                operation_id,
                status: "completed".to_string(),
                results: Some(Value::Array(results)),
                message: None,
            }
        }
        "db_reset" => {
            match cfx_db::scans::reset(db.pool(), &crate::libs::voyage_db::ENGINE).await {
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

// ---------------------------------------------------------------------------
// Shared enum setup → returns (Scanner, total_entries)
// ---------------------------------------------------------------------------

/// The scope an enum's probes keep to: None for no entries, or the entries parsed, all
/// of them or the enum is refused, as one misread entry would probe names nobody listed.
fn probe_scope(entries: &[String]) -> Result<Option<cfx_scope::Scope>, String> {
    if entries.is_empty() {
        return Ok(None);
    }
    let (scope, refused) = cfx_scope::parse(entries);
    if !refused.is_empty() {
        return Err(format!(
            "scope entries that do not parse: {}",
            refused.join(", ")
        ));
    }
    Ok(Some(scope))
}

/// The wordlist an enum reads, if it reads one, contained as ambulo contains its own.
/// `wordlist` is a path from the request, and the enum sends one DNS query per line for
/// a domain the same request names, so without the check any file the daemon can read
/// went out a line at a time to whoever answers for that domain.
///
/// Opened here, once, and read later through this handle: a name checked now and
/// opened again after the passive sources have run can by then be another file.
fn active_wordlist(params: &EnumParams) -> Result<Option<std::fs::File>, String> {
    if params.disable_active || params.wordlist.is_empty() {
        return Ok(None);
    }
    dguard::open_wordlist(&params.wordlist).map(|(_, file)| Some(file))
}

/// What a saved scan is found again by. Without an active wordlist it is the domain
/// and the wordlist argument, as it always was. With one it is the domain and the
/// words themselves, the way ambulo finds a wordlist by its content: the node hands
/// each op its wordlist under a new directory, so a key built from the path would
/// start a new scan, and leave all of its rows behind, on every op.
fn scan_key(domain: &str, wordlist: &str, words: Option<&[String]>) -> String {
    use sha2::Digest;
    let config = match words {
        None => serde_json::json!({ "domain": domain, "wordlist": wordlist }),
        Some(words) => {
            let mut digest = sha2::Sha512::new();
            for word in words {
                digest.update(word.as_bytes());
                digest.update(b"\n");
            }
            serde_json::json!({ "domain": domain, "words": format!("{:x}", digest.finalize()) })
        }
    };
    crate::libs::sha::sha512(config.to_string())
}

/// The stopped enumeration a `resume` request names, taken up again with the settings it
/// was kept with: or why it cannot be. Its names are queued already, so no words follow.
async fn taken_up(
    req: &DaemonRequest,
    db: &VoyageDb,
) -> Result<(EnumParams, cfx_db::scans::Running), String> {
    let id = req.params["scan"]
        .as_str()
        .ok_or("a resume names the enumeration to take up again")?;
    let (running, settings) = cfx_db::scans::take_up(db.pool(), id, None)
        .await
        .map_err(|e| e.to_string())?;
    match serde_json::from_value::<EnumParams>(settings) {
        Ok(params) => Ok((
            EnumParams {
                wordlist_follows: None,
                ..params
            },
            running,
        )),
        Err(e) => {
            let _ = cfx_db::scans::finish(running, cfx_db::scans::Status::Stopped).await;
            Err(format!(
                "scan {id} was kept with settings this voyage cannot read: {e}"
            ))
        }
    }
}

/// Set up an enumeration of `params.domain`, or `taken`, a stopped one taken up again by
/// its id. Its words are those of the wordlist file the request names, or, when
/// `following` is given, the chunks that follow the request on the connection. They are
/// held once, and made into entries a batch at a time.
async fn prepare_enum(
    params: &EnumParams,
    db: &Arc<VoyageDb>,
    following: Option<dguard::WordChunks<'_, BufReader<OwnedReadHalf>>>,
    taken: Option<cfx_db::scans::Running>,
) -> Result<
    (Scanner<VoyageDb>, usize, cfx_db::scans::Running),
    Box<dyn std::error::Error + Send + Sync>,
> {
    // Before anything is sent, so an entry misread never reaches the sources or a probe.
    let scope = probe_scope(&params.scope)?;
    // Before anything is queued or sent, so a cap that cannot be kept stops the enum.
    let rate_cap = transport::limit::Cap::from_request(params.rate_cap.as_ref())?;
    let mut words = match following {
        Some(mut chunks) => {
            if !params.wordlist.is_empty() || params.disable_active {
                return Err(
                    "an enum that sends its words names no wordlist file, and has \
                            active enumeration on"
                        .into(),
                );
            }
            let mut words = Vec::new();
            while let Some(chunk) = chunks
                .next()
                .await
                .map_err(|e| format!("Wordlist error: {e}"))?
            {
                words.extend(chunk);
            }
            Some(words)
        }
        None => match active_wordlist(params)? {
            Some(file) => Some(
                crate::libs::wordlist::read_lines_from(file)
                    .await
                    .map_err(|e| format!("Wordlist error: {e}"))?,
            ),
            None => None,
        },
    };
    // Before the scan is keyed by its words, so that one stopped with other exclusions,
    // whose queued names were let through by those, is not taken up again for this one.
    let words_excluded = match &mut words {
        Some(words) => {
            let given = words.len();
            words
                .retain(|w| !crate::fence::excluded(&word_name(w, &params.domain), scope.as_ref()));
            given - words.len()
        }
        None => 0,
    };
    let running = match taken {
        Some(running) => running,
        None => {
            let config_hash = scan_key(&params.domain, &params.wordlist, words.as_deref());
            let asked =
                serde_json::to_string(params).map_err(|e| format!("Invalid params: {e}"))?;
            db.start_scan(&params.domain, &config_hash, &asked, params.fresh_start)
                .await
                .map_err(|e| format!("DB error: {e}"))?
        }
    };
    let scan_id = running.id.clone();
    // What fails from here on ends the scan as failed, rather than leaving it running.
    let ready = async {
        let (mut names_dropped, mut sources_failed) = (0, Vec::new());
        // Passive scan - insert results with status="found"
        if !params.disable_passive {
            let found = crate::scanners::passive_scan::execute(
                &params.domain,
                &params.passive_user_agent,
                &params.exclude_passive_sources,
                &params.egress,
            )
            .await;
            (names_dropped, sources_failed) = (found.dropped, found.failed);
            let entries: Vec<(String, String, String, String)> = found
                .names
                .into_iter()
                .map(|(subdomain, source)| {
                    (
                        subdomain,
                        "passive".to_string(),
                        source,
                        "found".to_string(),
                    )
                })
                .collect();
            db.insert_entries_batch(&scan_id, &entries)
                .await
                .map_err(|e| format!("DB error: {e}"))?;
        }

        // Active wordlist - insert entries with status="queued", a batch at a time, so the
        // words are never held a second time as entries
        if let Some(words) = words {
            for batch in words.chunks(dguard::CHUNK_WORDS) {
                let entries: Vec<(String, String, String, String)> = batch
                    .iter()
                    .filter(|w| !w.trim().is_empty())
                    .map(|word| {
                        (
                            word_name(word, &params.domain),
                            "active".to_string(),
                            String::new(),
                            "queued".to_string(),
                        )
                    })
                    .collect();
                db.insert_entries_batch(&scan_id, &entries)
                    .await
                    .map_err(|e| format!("DB error: {e}"))?;
            }
        }

        db.reset_halted_entries(&scan_id)
            .await
            .map_err(|e| format!("DB error: {e}"))?;

        let total = db
            .get_scan_entry_total(&scan_id)
            .await
            .map_err(|e| format!("DB error: {e}"))? as usize;

        let config = EnumConfig {
            scan_id,
            tasks: params.tasks,
            interval_ms: params.delay,
            exclude_active_techniques: params.exclude_active_techniques.clone(),
            block_internal: params.block_internal,
            scope,
            words_excluded,
            names_dropped,
            sources_failed,
            follow_redirects: params.follow_redirects,
            http_probing_ports: params.http_probing_ports.clone(),
            https_probing_ports: params.https_probing_ports.clone(),
            active_user_agent: params.active_user_agent.clone(),
            active_random_user_agent: params.active_random_user_agent,
            dns_server: params.dns_server.clone(),
            adaptive_rate: params.adaptive_rate,
            adaptive_resilience: params.adaptive_resilience,
            posture: params.posture.clone(),
            evasive: params.evasive,
            identify: params.identify.clone(),
            egress: params.egress.clone(),
            rate_cap,
            resolve_names: params.resolve_names,
        };
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((config, total))
    }
    .await;
    match ready {
        Ok((config, total)) => Ok((Scanner::new(config, Arc::clone(db)), total, running)),
        Err(e) => {
            let _ = cfx_db::scans::finish(running, cfx_db::scans::Status::Failed).await;
            Err(e)
        }
    }
}

/// Run an enumeration nobody reads as it goes: the names it found, and how it ended.
async fn run_enum_instant(
    params: &EnumParams,
    db: &Arc<VoyageDb>,
    operation_id: &str,
) -> Result<(Vec<String>, cfx_db::scans::Status), Box<dyn std::error::Error + Send + Sync>> {
    if params.wordlist_follows.is_some() {
        return Err("words can follow only a stream enum's request".into());
    }
    let (scanner, _, running) = prepare_enum(params, db, None, None).await?;
    let scan_id = running.id.clone();
    let ran = run_kept(scanner, running, db, operation_id, None).await;
    // What an enumeration that broke off had found is not the answer to it.
    ran.result?;
    let found = db.get_found_subdomains(&scan_id).await?;
    Ok((found, ran.status))
}

// ---------------------------------------------------------------------------
// Probe: single subdomain DNS lookup
// ---------------------------------------------------------------------------

async fn run_probe(params: ProbeParams, db: Arc<VoyageDb>) -> DaemonResponse {
    let resolver = match crate::libs::dns::create_resolver(Some(params.dns_server.as_str())) {
        Ok(r) => r,
        Err(e) => {
            return DaemonResponse {
                operation_id: params.operation_id,
                status: "error".to_string(),
                results: None,
                message: Some(format!("DNS resolver error: {e}")),
            };
        }
    };

    // ipv4 lookup is the fastest check for subdomain existence
    let found = resolver
        .ipv4_lookup(crate::libs::dns::Asked(&params.domain))
        .await
        .is_ok();

    let volatility = params.volatility.min(8766);
    if volatility > 0 {
        let _ = db
            .save_probe_result(
                &params.operation_id,
                &params.domain,
                found,
                "ipv4_lookup",
                volatility as i32,
            )
            .await;
    }

    DaemonResponse {
        operation_id: params.operation_id,
        status: if found { "found" } else { "not_found" }.to_string(),
        results: Some(serde_json::json!({ "found": found })),
        message: None,
    }
}

// ---------------------------------------------------------------------------
// Stream mode: subdomain takeover
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TakeoverParams {
    /// Hosts to check. Takes precedence over `domain`.
    #[serde(default)]
    hosts: Vec<String>,
    /// Enumerate this domain passively first, then check what it finds. Ignored
    /// when `hosts` is non-empty.
    #[serde(default)]
    domain: String,
    /// Ceiling on hosts checked in one run. A takeover check is a DNS lookup
    /// plus at most one GET, but a domain with 40k names in CT is a real thing,
    /// and an unbounded run behind an interactive request is a hang.
    #[serde(default = "default_max_hosts")]
    max_hosts: usize,
    #[serde(default = "default_takeover_tasks")]
    tasks: usize,
    #[serde(default = "default_takeover_timeout")]
    timeout_ms: u64,
    /// Outbound User-Agent. The public tools set an identifying string that
    /// points at the scanning-policy page, so an admin reading their logs can
    /// find out who we are.
    #[serde(default)]
    user_agent: String,
    /// DNS server to query. Empty uses the host's resolver.
    #[serde(default)]
    dns_server: String,
    /// Refuse to connect to private / reserved addresses.
    ///
    /// Set by the public free tools. A takeover check follows a CNAME chain
    /// chosen by whoever typed the domain, so without this an anonymous caller
    /// can aim the confirmation fetch at our own network by pointing a record
    /// inward, or a delegation's name servers at it.
    #[serde(default)]
    block_internal: bool,
    /// Scope entries, in cfx_scope's syntax, that a confirmation fetch has to be
    /// admitted by, host and port. A name they exclude is left out before anything is
    /// looked up. Empty checks and fetches from every host. The name servers a
    /// delegation names are asked whatever it says: they are DNS servers the domain's
    /// own records name, asked about its names, as a resolver asks them.
    #[serde(default)]
    scope: Vec<String>,
    /// Follow a confirmation fetch's redirects, at most three. Absent = true, as a
    /// takeover check always has; off whatever this says with `block_internal`.
    #[serde(default = "default_true")]
    follow_redirects: bool,
    /// Hard limits on the confirmation fetches, per host, and the headers each
    /// carries, as [`transport::limit::Cap::from_request`] reads them.
    #[serde(default)]
    rate_cap: Option<Value>,
}

fn default_max_hosts() -> usize {
    250
}
fn default_takeover_tasks() -> usize {
    24
}
fn default_takeover_timeout() -> u64 {
    6000
}

/// Largest response body we will read when confirming a fingerprint.
///
/// The match strings all appear in a provider's small error page. Reading more
/// than this buys nothing and hands a hostile target a cheap way to tie up the
/// engine, which is the same reason the raw HTTP sender caps its reads.
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, serde::Deserialize)]
struct AxfrParams {
    /// The zone to ask for.
    domain: String,
    /// `ip` or `ip:port`. Empty asks the zone's own authoritative servers,
    /// which is the usual case; naming one is how you reach an internal
    /// resolver or a lab.
    #[serde(default)]
    dns_server: String,
    #[serde(default = "default_axfr_timeout")]
    timeout_ms: u64,
}
fn default_axfr_timeout() -> u64 {
    8000
}

async fn handle_stream_axfr(
    req: DaemonRequest,
    mut writer: OwnedWriteHalf,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let operation_id = Uuid::new_v4().to_string();
    let params: AxfrParams = match serde_json::from_value(req.params.clone()) {
        Ok(p) => p,
        Err(e) => {
            write_json(
                &mut writer,
                &serde_json::json!({
                    "type": "error",
                    "operation_id": operation_id,
                    "message": format!("Invalid axfr params: {}", e),
                }),
            )
            .await?;
            return Ok(());
        }
    };

    let zone = params.domain.trim().trim_end_matches('.').to_string();
    let timeout = std::time::Duration::from_millis(params.timeout_ms.clamp(500, 60_000));
    // `map_err` to a String BEFORE any await: create_resolver's error is a bare
    // `Box<dyn Error>`, which is not Send, and holding one across an await stops
    // the whole connection future being spawnable.
    let built = crate::libs::dns::create_resolver(if params.dns_server.trim().is_empty() {
        None
    } else {
        Some(params.dns_server.as_str())
    })
    .map_err(|e| format!("DNS resolver error: {e}"));
    let resolver = match built {
        Ok(r) => r,
        Err(msg) => {
            write_json(
                &mut writer,
                &serde_json::json!({"type":"error","operation_id":operation_id,
                                    "message": msg}),
            )
            .await?;
            return Ok(());
        }
    };

    write_json(
        &mut writer,
        &serde_json::json!({"type":"ack","operation_id":operation_id,"domain":zone}),
    )
    .await?;

    // An explicitly named server is asked directly; otherwise ask the zone's
    // own authoritative servers, which is what a transfer is normally against.
    let port = crate::libs::dns::server_addr(&params.dns_server)
        .map(|a| a.port())
        .unwrap_or(53);
    let mut servers: Vec<(String, std::net::SocketAddr)> = Vec::new();
    if let Some(explicit) = crate::libs::dns::server_addr(&params.dns_server) {
        servers.push((params.dns_server.trim().to_string(), explicit));
    }
    for (host, addr) in crate::axfr::authoritative(&resolver, &zone, port).await {
        if !servers.iter().any(|(_, a)| *a == addr) {
            servers.push((host, addr));
        }
    }
    if servers.is_empty() {
        write_json(
            &mut writer,
            &serde_json::json!({"type":"error","operation_id":operation_id,
                                "message": format!("no nameservers found for {zone}")}),
        )
        .await?;
        return Ok(());
    }

    let mut total = 0usize;
    for (label, addr) in servers {
        let t = crate::axfr::transfer(&zone, addr, timeout, &req.egress).await;
        if let Some(why) = &t.refused {
            write_json(
                &mut writer,
                &serde_json::json!({"type":"log","operation_id":operation_id,
                                    "message": format!("{label} ({addr}): {why}")}),
            )
            .await?;
            continue;
        }
        total += t.names.len();
        // The transfer itself is the finding: a zone anyone can copy.
        write_json(
            &mut writer,
            &serde_json::json!({"type":"finding","data": {
                "type": "vulnerability",
                "vuln_class": "misconfig",
                "name": "DNS zone transfer (AXFR) allowed",
                "severity": "medium",
                "confidence": "confirmed",
                "source": "voyage-axfr",
                "target": format!("{addr}"),
                "url": format!("{addr}"),
                "matched_at": format!("{addr}"),
                "location": "service",
                "description": format!(
                    "The nameserver at {addr} transferred the whole `{zone}` zone to an \
                     unauthenticated request: {} records, {} distinct names. That is the \
                     complete internal inventory - hosts nobody links to, staging and admin \
                     names, mail and VPN endpoints - handed over without a wordlist. Restrict \
                     allow-transfer to the secondaries that need it.",
                    t.names.len(), t.names.len()
                ),
            }}),
        )
        .await?;
        for name in &t.names {
            write_json(
                &mut writer,
                &serde_json::json!({"type":"result","operation_id":operation_id,
                                    "subdomain": name, "source": "axfr",
                                    "server": label}),
            )
            .await?;
        }
        // One successful transfer is the whole zone; asking the secondaries too
        // would just repeat it.
        break;
    }

    write_json(
        &mut writer,
        &serde_json::json!({"type":"done","operation_id":operation_id,"found":total}),
    )
    .await?;
    Ok(())
}

/// The confirmation fetch's client.
///
/// An explicit User-Agent and no browser emulation, deliberately. This path serves
/// the public free tools, which reach hosts whose owners have not asked us to scan
/// them; the only defensible posture there is to say who we are. Evasion belongs to
/// scans a customer authorised on their own property.
///
/// It goes out the way the op's egress says, like every other client: a takeover
/// check is an op a node runs too, and a proxied node's must not go out from its own
/// address. Without a wrapper it inherits, which with `block_internal` uses no proxy
/// from the environment. Without `block_internal` it takes one from `HTTP_PROXY` and the
/// like, as every client that inherits does, and whichever proxy it goes through looks
/// the names up, where neither `block_metadata` nor `keep_out` can see what they resolve
/// to. A redirect to an address either refuses, written as one, is refused either way.
fn takeover_client(
    params: &TakeoverParams,
    scope: Option<&cfx_scope::Scope>,
    ua: &str,
    egress: &transport::Egress,
) -> Result<transport::Client, transport::BuildError> {
    transport::build_client(
        transport::ClientConfig {
            timeout: Some(std::time::Duration::from_millis(params.timeout_ms)),
            // No redirects on the guarded path: a followed redirect is a second
            // destination the caller chose and we did not check. The confirmation
            // fetch only needs the provider's own not-configured page, which is
            // served directly, so nothing legitimate is lost.
            redirect: if params.block_internal || !params.follow_redirects {
                transport::Redirect::None
            } else {
                transport::Redirect::Limited(3)
            },
            user_agent: Some(ua.to_string()),
            emulate: false,
            block_internal: params.block_internal,
            // A name that resolves to a cloud metadata address is not fetched, also
            // where private addresses are allowed.
            block_metadata: true,
            // Nor one that resolves to an address the scope excludes, on the ports of the
            // URLs it is fetched from.
            keep_out: crate::fence::kept_out(scope, vec![80, 443]),
            ..Default::default()
        },
        egress,
    )
}

/// The name an enum tries for `word` from its wordlist under `domain`.
pub(crate) fn word_name(word: &str, domain: &str) -> String {
    format!("{}.{}", word.trim(), domain)
}

/// Send `event` to the client and keep it with the scan, when the scan is kept.
async fn relay(
    writer: &mut OwnedWriteHalf,
    keeper: &mut cfx_db::found::Keeper,
    event: Value,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    keeper.event(&event).await;
    write_json(writer, &event).await
}

/// Whether `line` asks for the operation on its connection to be stopped.
fn is_cancel(line: &str, gate: &dguard::Gate) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
        return false;
    };
    v.get("operation").and_then(|o| o.as_str()) == Some("cancel")
        && gate.allows(v.get("token").and_then(|t| t.as_str()))
}

/// Ends when a cancel line comes on the connection. A client that closes it instead
/// stops the check at its next write.
async fn cancel_asked(lines: &mut dguard::Lines<BufReader<OwnedReadHalf>>, gate: &dguard::Gate) {
    loop {
        match lines.next_line().await {
            Ok(Some(l)) if is_cancel(&l, gate) => return,
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => std::future::pending::<()>().await,
        }
    }
}

/// A takeover check, streamed. Its `ack` says `"cancellable": true`: a cancel line on
/// the connection stops it and is answered with `{"type":"done","cancelled":true}`.
async fn handle_stream_takeover(
    req: DaemonRequest,
    mut writer: OwnedWriteHalf,
    lines: &mut dguard::Lines<BufReader<OwnedReadHalf>>,
    gate: &dguard::Gate,
    db: Arc<VoyageDb>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let operation_id = Uuid::new_v4().to_string();

    let params: TakeoverParams = match serde_json::from_value(req.params.clone()) {
        Ok(p) => p,
        Err(e) => {
            write_json(
                &mut writer,
                &serde_json::json!({
                    "type": "error",
                    "operation_id": operation_id,
                    "message": format!("Invalid takeover params: {}", e),
                }),
            )
            .await?;
            return Ok(());
        }
    };

    // Before anything is sent, so an entry misread or a cap that cannot be kept never
    // lets a fetch out unfenced.
    let fenced = probe_scope(&params.scope).and_then(|scope| {
        transport::limit::Cap::from_request(params.rate_cap.as_ref()).map(|cap| (scope, cap))
    });
    let (scope, rate_cap) = match fenced {
        Ok(v) => v,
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
    let scope = Arc::new(scope);
    let held = rate_cap.map(transport::limit::hold);

    let ua = if params.user_agent.trim().is_empty() {
        "Mozilla/5.0 (compatible; crossfyre)".to_string()
    } else {
        params.user_agent.trim().to_string()
    };

    let client = match takeover_client(&params, scope.as_ref().as_ref(), &ua, &req.egress) {
        Ok(c) => c,
        Err(e) => {
            write_json(
                &mut writer,
                &serde_json::json!({
                    "type": "error",
                    "operation_id": operation_id,
                    "message": format!("client build failed: {}", e),
                }),
            )
            .await?;
            return Ok(());
        }
    };

    if params.hosts.is_empty() && params.domain.trim().is_empty() {
        write_json(
            &mut writer,
            &serde_json::json!({
                "type": "error",
                "operation_id": operation_id,
                "message": "takeover needs either `hosts` or `domain`",
            }),
        )
        .await?;
        return Ok(());
    }

    // `map_err` to a String before any await: create_resolver's error is a bare
    // `Box<dyn Error>`, which is not Send, and holding one across the write below
    // makes the whole connection future non-Send.
    let built = crate::libs::dns::create_resolver(if params.dns_server.trim().is_empty() {
        None
    } else {
        Some(params.dns_server.trim())
    })
    .map_err(|e| e.to_string());
    let resolver = match built {
        Ok(r) => Arc::new(r),
        Err(e) => {
            write_json(
                &mut writer,
                &serde_json::json!({
                    "type": "error",
                    "operation_id": operation_id,
                    "message": format!("resolver build failed: {}", e),
                }),
            )
            .await?;
            return Ok(());
        }
    };

    // A delegation's name servers are asked on the port the resolver is (53 but in a
    // lab), as a zone transfer asks them, with a third of the fetch's timeout a query.
    let probe = Arc::new(crate::delegation::Probe::new(
        crate::libs::dns::server_addr(&params.dns_server).map_or(53, |a| a.port()),
        std::time::Duration::from_millis((params.timeout_ms / 3).clamp(500, 3000)),
        req.egress.clone(),
        params.block_internal,
    ));

    // Kept as every engine keeps a scan, so what it finds is read back by the id the
    // ack gives, as crossfyre mcp reads it. It runs whether or not it could be kept:
    // the node's and the public tools' checks need no database.
    let target = if params.hosts.is_empty() {
        params.domain.trim().to_lowercase()
    } else {
        params.hosts.join(", ")
    };
    let running = db.start_takeover(&target, &req.params).await;
    // What the cap lets through is kept on the check's row as its request count.
    let mut keeper = cfx_db::found::Keeper::new(db.pool(), running.as_ref().map(|r| r.id.as_str()))
        .counting(held.as_ref().map(transport::limit::Held::sends));
    // A client that goes away part way ends the check at the next line it is sent,
    // which is kept as stopped rather than left running.
    let mut checks = tokio::task::JoinSet::new();
    let ran = async {
        let mut ack = serde_json::json!({
            "type": "ack",
            "operation_id": operation_id,
            "cancellable": true,
        });
        if let Some(r) = &running {
            ack["scan"] = serde_json::json!(r.id);
        }
        write_json(&mut writer, &ack).await?;

        // Resolve the host list. An explicit list wins; otherwise enumerate the
        // domain passively, which is what makes "check my whole domain" one call.
        let mut dropped = 0usize;
        let mut sources_failed = Vec::new();
        let mut hosts: Vec<String> = if !params.hosts.is_empty() {
            params.hosts.clone()
        } else {
            let domain = crate::takeover::plain_name(&params.domain);
            let passive =
                crate::scanners::passive_scan::execute(&domain, &ua, &[], &req.egress).await;
            (dropped, sources_failed) = (passive.dropped, passive.failed);
            let mut found: Vec<String> = passive.names.into_keys().collect();
            // The apex is checked too: a dangling CNAME on the apex is rarer but
            // strictly worse than one on a subdomain.
            found.push(domain);
            found
        };

        // One name written two ways is checked and counted once.
        for h in hosts.iter_mut() {
            *h = crate::takeover::plain_name(h);
        }
        hosts.sort();
        hosts.dedup();

        // A name the scope excludes is neither looked up nor reported, whether it was
        // given or found under the domain.
        let listed = hosts.len();
        hosts.retain(|h| !crate::fence::excluded(h, scope.as_ref().as_ref()));
        let excluded = listed - hosts.len();

        let truncated = hosts.len().saturating_sub(params.max_hosts);
        hosts.truncate(params.max_hosts);

        let total = hosts.len();
        relay(
            &mut writer,
            &mut keeper,
            serde_json::json!({
                "type": "progress",
                "operation_id": operation_id,
                "processed": 0,
                "total": total,
                // Reported, never silent: a run that checked 250 of 900 names must
                // not read as "your domain is clean".
                "truncated": truncated,
            }),
        )
        .await?;
        // And said in a note, which a client keeps with the scan where the count above
        // is only a number.
        if truncated > 0 {
            relay(
                &mut writer,
                &mut keeper,
                serde_json::json!({
                    "type": "log",
                    "operation_id": operation_id,
                    "log_level": "warn",
                    "message": format!(
                        "checked {total} of {} names; at most {} are checked in one run",
                        total + truncated,
                        params.max_hosts
                    ),
                }),
            )
            .await?;
        }

        if excluded > 0 {
            relay(
                &mut writer,
                &mut keeper,
                serde_json::json!({
                    "type": "log",
                    "operation_id": operation_id,
                    "log_level": "info",
                    "message": format!("names the scope excludes, not checked: {excluded}"),
                }),
            )
            .await?;
        }
        if dropped > 0 {
            relay(
                &mut writer,
                &mut keeper,
                serde_json::json!({
                    "type": "log",
                    "operation_id": operation_id,
                    "log_level": "warn",
                    "message": format!(
                        "not checked, as they are not host names: {dropped} of the names \
                         the passive sources gave"
                    ),
                }),
            )
            .await?;
        }
        if let Some(line) = crate::scanners::passive_scan::without(&sources_failed) {
            relay(
                &mut writer,
                &mut keeper,
                serde_json::json!({
                    "type": "log",
                    "operation_id": operation_id,
                    "log_level": "warn",
                    "message": line,
                }),
            )
            .await?;
        }

        let mut processed = 0usize;
        let mut found_count = 0usize;
        let mut unknown = 0usize;

        // Bounded concurrency: `tasks` in flight at a time. DNS dominates the wall
        // clock here and it parallelises well, which is what keeps a 250-host run
        // inside an interactive request.
        for chunk in hosts.chunks(params.tasks.clamp(1, 64)) {
            for host in chunk {
                let host = host.clone();
                let resolver = Arc::clone(&resolver);
                let probe = Arc::clone(&probe);
                let client = client.clone();
                let scope = Arc::clone(&scope);
                let block_internal = params.block_internal;
                checks.spawn(async move {
                    crate::takeover::check(&resolver, &probe, &host, |h| async move {
                        // The client's resolver is never asked about an address
                        // written into a URL, and its redirect policy sees only the
                        // hops after the first. A name to check that is itself a cloud
                        // metadata address, or with `block_internal` a private or
                        // reserved one, is refused here, before the first request.
                        if transport::guard::is_metadata_literal(&h)
                            || block_internal && transport::guard::is_internal_literal(&h)
                        {
                            return None;
                        }
                        // https first, then http: a host whose TLS is broken is
                        // exactly the kind that has been abandoned, so falling back
                        // is the difference between finding it and missing it.
                        for scheme in ["https", "http"] {
                            let Some(url) =
                                crate::fence::url_to(scheme, &h, None, scope.as_ref().as_ref())
                            else {
                                continue;
                            };
                            let cap = transport::limit::admit_url(&url).await;
                            let fetch = transport::limit::carry(client.get(url), &cap);
                            let Ok(resp) = fetch.send().await else {
                                continue;
                            };
                            let (body, Ok(())) = transport::read_capped(resp, MAX_BODY_BYTES).await
                            else {
                                continue;
                            };
                            return Some(String::from_utf8_lossy(&body).into_owned());
                        }
                        None
                    })
                    .await
                });
            }

            while let Some(joined) = checks.join_next().await {
                processed += 1;
                let Ok(report) = joined else { continue };

                // A name not settled either way is not a finding, and not clean either,
                // so it goes with the findings at `info`, where it is read.
                if report.is_finding() {
                    found_count += 1;
                } else if report.verdict == crate::takeover::Verdict::Unknown {
                    unknown += 1;
                }
                if report.is_shown() {
                    relay(
                        &mut writer,
                        &mut keeper,
                        serde_json::json!({
                            "type": "finding",
                            "operation_id": operation_id,
                            "data": {
                                "target": report.host,
                                "type": "takeover",
                                "source": "voyage",
                                "severity": report.severity(),
                                "name": report.title(),
                                "matched_at": report.host,
                                "description": report.detail,
                                "evidence": report.evidence(),
                                "confidence": report.confidence(),
                                "verdict": report.verdict.as_str(),
                                "service": report.service,
                                "claimability": report.status.map(|s| s.as_str()),
                                "cname_chain": report.chain,
                                "delegation": report.delegation.as_ref().map(|d| serde_json::json!({
                                    "zone": d.zone,
                                    "parent": d.parent,
                                    "referred_by": d.referred_by,
                                    "name_servers": d.servers.iter().map(|s| serde_json::json!({
                                        "name": s.name,
                                        "address": s.addr.map(|a| a.to_string()),
                                        "answer": s.said.text(),
                                    })).collect::<Vec<_>>(),
                                })),
                            }
                        }),
                    )
                    .await?;
                }

                relay(
                    &mut writer,
                    &mut keeper,
                    serde_json::json!({
                        "type": "progress",
                        "operation_id": operation_id,
                        "processed": processed,
                        "total": total,
                    }),
                )
                .await?;
            }
        }

        relay(
            &mut writer,
            &mut keeper,
            serde_json::json!({
                "type": "done",
                "operation_id": operation_id,
                "found": found_count,
                "unknown": unknown,
                "processed": processed,
                "total": total,
                "truncated": truncated,
            }),
        )
        .await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let ran = tokio::select! {
        ran = ran => Some(ran),
        () = cancel_asked(lines, gate) => None,
    };
    let cancelled = serde_json::json!({
        "type": "done",
        "operation_id": operation_id,
        "cancelled": true,
    });
    // However it ended, what it sent is on its row once nothing more goes. A cancel is
    // answered after that, but does not wait for a database that is away or slow.
    checks.shutdown().await;
    let mut told = None;
    if ran.is_none() && !keeper.flush().await {
        told = Some(write_json(&mut writer, &cancelled).await);
    }
    keeper.end().await;
    if let Some(r) = running {
        let status = if matches!(ran, Some(Ok(()))) {
            cfx_db::scans::Status::Completed
        } else {
            cfx_db::scans::Status::Stopped
        };
        let _ = cfx_db::scans::finish(r, status).await;
    }
    match ran.or(told) {
        Some(ended) => ended,
        None => write_json(&mut writer, &cancelled).await,
    }
}

#[cfg(test)]
mod kept_tests {
    //! What an enumeration found, kept as every engine keeps it, and read back.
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

    fn result(name: &str, status: &str) -> StreamEvent {
        StreamEvent {
            kind: "result".into(),
            subdomain: Some(name.into()),
            status: Some(status.into()),
            ..Default::default()
        }
    }

    /// A name found is kept with its enumeration, one tried and not found is not.
    #[test]
    fn only_a_name_found_is_kept() {
        assert!(kept(&result("a.app.test", "found")));
        assert!(!kept(&result("b.app.test", "not_found")));
        assert!(kept(&StreamEvent {
            kind: "progress".into(),
            ..Default::default()
        }));
    }

    /// The names an enumeration kept are what the daemon's `findings` and `scan_info`
    /// answers give back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn the_names_kept_are_read_back() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let running = cfx_db::scans::start(
            &scratch.pool,
            cfx_db::scans::Asked::new("app.test", r#"{"domain":"app.test"}"#),
            cfx_db::scans::Key::Settings("k"),
            true,
        )
        .await
        .unwrap();
        let mut keeper = cfx_db::found::Keeper::new(&scratch.pool, Some(&running.id));
        for ev in [
            result("a.app.test", "found"),
            result("b.app.test", "not_found"),
        ] {
            if kept(&ev) {
                keeper.event(&serde_json::to_value(&ev).unwrap()).await;
            }
        }
        cfx_db::scans::finish(running, cfx_db::scans::Status::Completed)
            .await
            .unwrap();
        let db = Arc::new(VoyageDb::new(scratch.pool.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                ));
            }
        });
        let found = answer(port, serde_json::json!({"operation": "findings"})).await;
        let rows = found["findings"].as_array().expect("rows");
        assert_eq!(rows.len(), 1, "{found}");
        assert_eq!(rows[0]["data"]["subdomain"], "a.app.test");
        let scan = answer(
            port,
            serde_json::json!({"operation": "scan_info", "id": rows[0]["scan"]}),
        )
        .await;
        assert_eq!(scan["scan"]["findings"], 1, "{scan}");
        assert_eq!(scan["scan"]["status"], "completed", "{scan}");
        scratch.done().await;
    }

    /// A takeover check is kept as a scan, and what it found is read back by the id its
    /// ack gave, as crossfyre mcp reads it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_takeover_check_is_kept_and_read_back() {
        use crate::delegation::lab::{Delegated, Lab};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let lab = Lab::start(
            &["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"],
            Delegated::Answer(hickory_resolver::proto::op::ResponseCode::Refused),
            true,
        )
        .await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let db = Arc::new(VoyageDb::new(scratch.pool.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                ));
            }
        });
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (r, mut w) = stream.into_split();
        let op = serde_json::json!({
            "operation": "takeover", "response": "stream",
            "hosts": ["api.sea.corp.test"], "dns_server": lab.dns_server(),
        });
        w.write_all(format!("{op}\n").as_bytes()).await.unwrap();
        let mut lines = BufReader::new(r).lines();
        let ack: serde_json::Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(ack["type"], "ack", "{ack}");
        let id = ack["scan"].as_str().expect("the scan is kept").to_string();
        while let Ok(Some(l)) = lines.next_line().await {
            if l.contains("\"done\"") {
                break;
            }
        }
        let found = answer(
            port,
            serde_json::json!({"operation": "findings", "scan": id}),
        )
        .await;
        let rows = found["findings"].as_array().expect("rows");
        assert_eq!(rows.len(), 1, "{found}");
        assert_eq!(rows[0]["data"]["verdict"], "lame_delegation", "{found}");
        assert_eq!(rows[0]["data"]["severity"], "high", "{found}");
        let scan = answer(
            port,
            serde_json::json!({"operation": "scan_info", "id": id}),
        )
        .await;
        assert_eq!(scan["scan"]["status"], "completed", "{scan}");
        assert_eq!(scan["scan"]["target"], "api.sea.corp.test", "{scan}");
        assert_eq!(scan["scan"]["progress"]["processed"], 1, "{scan}");
        scratch.done().await;
    }

    /// A word whose name the scope excludes is neither queued nor tried, also when a
    /// stopped scan of the same words, whose scope let the name through, still has it
    /// queued.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_word_the_scope_excludes_is_not_tried() {
        use crate::delegation::lab::{Lab, Rec};
        let at = || Rec::A("93.184.216.34".parse().unwrap());
        let lab = Lab::with_zone(&[("www.corp.test", at()), ("admin.corp.test", at())]).await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let db = Arc::new(VoyageDb::new(scratch.pool.clone()));
        let dir = std::env::temp_dir().join(format!(
            "{}voyage-excluded-{}",
            dguard::HANDOFF_PREFIX,
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wl = dir.join("wl.txt");
        std::fs::write(&wl, "www\nadmin\n").unwrap();
        let params = |scope: &[&str]| -> EnumParams {
            serde_json::from_value(serde_json::json!({
                "domain": "corp.test",
                "wordlist": wl,
                "disable_passive": true,
                "exclude_active_techniques": ["http_probing", "https_probing"],
                "dns_server": lab.dns_server(),
                "scope": scope,
            }))
            .unwrap()
        };
        // Queued with nothing excluded, and stopped before a name was tried.
        let (_, total, running) = prepare_enum(&params(&["*.corp.test"]), &db, None, None)
            .await
            .unwrap();
        assert_eq!(total, 2);
        db.end_scan(running, false).await.unwrap();

        let fenced = params(&["*.corp.test", "!admin.corp.test"]);
        let (scanner, total, running) = prepare_enum(&fenced, &db, None, None).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(total, 1, "an excluded name was queued");
        let (tx, mut rx) = mpsc::unbounded_channel();
        scanner.run_headless_stream(tx).await.unwrap();
        db.end_scan(running, false).await.unwrap();
        let events: Vec<StreamEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let tried: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == "result")
            .filter_map(|e| e.subdomain.as_deref())
            .collect();
        assert_eq!(tried, ["www.corp.test"]);
        let line = "words not tried, as the scope excludes their names: 1";
        assert!(
            events.iter().any(|e| e.message.as_deref() == Some(line)),
            "{events:?}"
        );
        scratch.done().await;
    }

    /// The count of the words left out is among the lines a scan is read back with, after
    /// more words not found than those lines hold.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn the_count_of_words_left_out_is_read_back_after_many_words() {
        use crate::delegation::lab::{Lab, Rec};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let lab =
            Lab::with_zone(&[("www.corp.test", Rec::A("93.184.216.34".parse().unwrap()))]).await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let db = Arc::new(VoyageDb::new(scratch.pool.clone()));
        let dir = std::env::temp_dir().join(format!(
            "{}voyage-counted-{}",
            dguard::HANDOFF_PREFIX,
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wl = dir.join("wl.txt");
        let words: String = (0..60).map(|i| format!("nope{i}\n")).collect();
        std::fs::write(&wl, format!("admin\n{words}")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                ));
            }
        });
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (r, mut w) = stream.into_split();
        let op = serde_json::json!({
            "operation": "enum", "response": "stream",
            "domain": "corp.test", "wordlist": wl, "disable_passive": true,
            "exclude_active_techniques": ["http_probing", "https_probing"],
            "dns_server": lab.dns_server(), "scope": ["*.corp.test", "!admin.corp.test"],
        });
        w.write_all(format!("{op}\n").as_bytes()).await.unwrap();
        let mut lines = BufReader::new(r).lines();
        let ack: serde_json::Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(ack["type"], "ack", "{ack}");
        let mut said = 0;
        while let Ok(Some(l)) = lines.next_line().await {
            said += usize::from(l.contains("\"log\""));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(said > 60, "{said} lines");
        let scan = answer(
            port,
            serde_json::json!({"operation": "scan_info", "id": ack["scan"]}),
        )
        .await;
        let notes = scan["scan"]["notes"].as_array().expect("notes");
        assert!(notes.len() < said, "{scan}");
        assert_eq!(
            notes.last().unwrap()["message"],
            "words not tried, as the scope excludes their names: 1",
            "{scan}"
        );
        scratch.done().await;
    }

    /// A stopped enumeration carried on with its names' records asked for keeps each
    /// passive name once, with its records.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_name_sent_again_with_its_records_is_kept_once() {
        use crate::delegation::lab::{Lab, Rec};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let lab = Lab::with_zone(&[
            ("www.corp.test", Rec::A("93.184.216.34".parse().unwrap())),
            ("shop.corp.test", Rec::Cname("gone.cdn.test")),
        ])
        .await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let db = Arc::new(VoyageDb::new(scratch.pool.clone()));
        let ask = |resolve_names: bool| {
            serde_json::json!({
                "operation": "enum", "response": "stream",
                "domain": "corp.test", "disable_passive": true, "disable_active": true,
                "dns_server": lab.dns_server(), "resolve_names": resolve_names,
            })
        };
        // As the passive sources would have left it.
        let params: EnumParams = serde_json::from_value(ask(false)).unwrap();
        let (_, _, running) = prepare_enum(&params, &db, None, None).await.unwrap();
        let id = running.id.clone();
        let names = ["www.corp.test", "shop.corp.test"].map(|name| {
            (
                name.to_string(),
                "passive".to_string(),
                "crtsh".to_string(),
                "found".to_string(),
            )
        });
        db.insert_entries_batch(&id, &names).await.unwrap();
        cfx_db::scans::finish(running, cfx_db::scans::Status::Stopped)
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let serving = Arc::clone(&db);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&serving),
                ));
            }
        });
        for resolve_names in [false, true] {
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let (r, mut w) = stream.into_split();
            w.write_all(format!("{}\n", ask(resolve_names)).as_bytes())
                .await
                .unwrap();
            let mut lines = BufReader::new(r).lines();
            let ack: serde_json::Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(ack["scan"], id.as_str(), "taken up again: {ack}");
            while let Ok(Some(_)) = lines.next_line().await {}
            // It has ended once its lock is let go of. It tried every name, so it ended
            // completed; stopped is what it is when it is left before its end.
            let mut tx = scratch.pool.begin().await.unwrap();
            for sql in [
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                "UPDATE scans SET status = 'stopped' WHERE id = $1",
            ] {
                sqlx::query(sql).bind(&id).execute(&mut *tx).await.unwrap();
            }
            tx.commit().await.unwrap();
        }
        let found = answer(
            port,
            serde_json::json!({"operation": "findings", "scan": id}),
        )
        .await;
        let rows = found["findings"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{found}");
        assert_eq!(rows[0]["data"]["dns"]["answer"], "resolves", "{found}");
        assert_eq!(rows[1]["data"]["dns"]["answer"], "dangling", "{found}");
        let scan = answer(
            port,
            serde_json::json!({"operation": "scan_info", "id": id}),
        )
        .await;
        assert_eq!(scan["scan"]["by_severity"]["low"], 1, "{scan}");
        scratch.done().await;
    }

    /// A takeover check whose client goes away part way, as crossfyre mcp's does when its
    /// scan is cancelled, is kept as stopped, and not left running until the daemon next
    /// starts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_takeover_check_left_part_way_is_kept_as_stopped() {
        use crate::delegation::lab::{Delegated, Lab};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        // Name servers that never answer hold the first name for a second, by which time
        // the client has gone.
        let lab = Lab::start(&["ns1.dns.example"], Delegated::Silent, true).await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let db = Arc::new(VoyageDb::new(scratch.pool.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                ));
            }
        });
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (r, mut w) = stream.into_split();
        let op = serde_json::json!({
            "operation": "takeover", "response": "stream", "tasks": 1, "timeout_ms": 1500,
            "hosts": ["a.sea.corp.test", "b.sea.corp.test", "c.sea.corp.test"],
            "dns_server": lab.dns_server(),
        });
        w.write_all(format!("{op}\n").as_bytes()).await.unwrap();
        let mut lines = BufReader::new(r).lines();
        let ack: serde_json::Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let id = ack["scan"].as_str().expect("the scan is kept").to_string();
        drop((lines, w));

        let mut status = String::new();
        for _ in 0..100 {
            let scan = answer(
                port,
                serde_json::json!({"operation": "scan_info", "id": id}),
            )
            .await;
            status = scan["scan"]["status"].as_str().unwrap_or_default().into();
            if status != "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(status, "stopped");
        scratch.done().await;
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;

    /// What voyage sends its client leaves the engine with no credential in it: a probed
    /// URL's userinfo and secret query value, and a session cookie a page set.
    #[tokio::test]
    async fn a_line_voyage_sends_carries_no_secret() {
        let event = serde_json::json!({"type": "result", "data": {
            "subdomain": "app.test",
            "url": "https://u:vy-secret-1@app.test/?token=vy-secret-2",
            "headers": {"Set-Cookie": "sid=vy-secret-3", "Server": "nginx"},
        }});
        let mut out: Vec<u8> = Vec::new();
        write_json(&mut out, &event).await.unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("app.test") && out.contains("nginx"), "{out}");
        for secret in ["vy-secret-1", "vy-secret-2", "vy-secret-3"] {
            assert!(!out.contains(secret), "{secret} went out: {out}");
        }
    }
}

#[cfg(test)]
mod wordlist_tests {
    use super::*;

    fn lines(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    // The node writes the same list to a new path for every op. Keyed by the path,
    // each op made a scan of its own and none of them was ever removed.
    #[test]
    fn the_same_words_under_another_path_find_the_same_scan() {
        let words = lines(&["www", "api"]);
        assert_eq!(
            scan_key(
                "example.com",
                "/tmp/cfx-handoff-a/cfx-wl-sub-x.txt",
                Some(&words)
            ),
            scan_key(
                "example.com",
                "/tmp/cfx-handoff-b/cfx-wl-sub-x.txt",
                Some(&words)
            ),
        );
        assert_ne!(
            scan_key("example.com", "/tmp/a.txt", Some(&words)),
            scan_key("example.org", "/tmp/a.txt", Some(&words)),
        );
    }

    #[test]
    fn other_words_under_the_same_path_are_another_scan() {
        assert_ne!(
            scan_key("example.com", "/srv/wl.txt", Some(&lines(&["www"]))),
            scan_key("example.com", "/srv/wl.txt", Some(&lines(&["www", "api"]))),
        );
    }

    // A passive-only scan saved by an earlier release is still found.
    #[test]
    fn without_an_active_wordlist_the_key_is_unchanged() {
        let before = serde_json::json!({ "domain": "example.com", "wordlist": "/srv/wl.txt" });
        assert_eq!(
            scan_key("example.com", "/srv/wl.txt", None),
            crate::libs::sha::sha512(before.to_string()),
        );
    }

    /// An enum looks names up only when it is asked to, by the field crossfyre mcp sets.
    #[test]
    fn an_enum_looks_names_up_only_when_asked() {
        let asked = |extra: serde_json::Value| {
            let mut v = serde_json::json!({"domain": "example.com"});
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<EnumParams>(v)
                .expect("enum params")
                .resolve_names
        };
        assert!(!asked(serde_json::json!({})));
        assert!(asked(serde_json::json!({"resolve_names": true})));
        assert!(!asked(serde_json::json!({"resolve_names": false})));
    }

    fn enum_params(wordlist: &str, disable_active: bool) -> EnumParams {
        serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "wordlist": wordlist,
            "disable_active": disable_active,
        }))
        .expect("enum params")
    }

    /// A word in an operator's wordlist that makes a name such as
    /// `localhost:<port>\.example.com` is read by the scope as a name under
    /// `example.com`, and by the URL parser as `localhost` on that port. It is not
    /// probed there, or anywhere else outside the scope.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wordlist_name_is_probed_only_where_its_url_goes_in_the_scope() {
        use cfx_tunnel::recorder::Fixture;
        let fx = Fixture::http("text/html", "ok".into()).await;
        let dir = std::env::temp_dir().join(format!(
            "{}voyage-backslash-{}",
            dguard::HANDOFF_PREFIX,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let wl = dir.join("wl.txt");
        std::fs::write(&wl, format!("localhost:{}\\\nwww\n", fx.port)).expect("write");
        let params = enum_params(&wl.to_string_lossy(), false);
        let opened = active_wordlist(&params)
            .expect("contained")
            .expect("active");
        let words = crate::libs::wordlist::read_lines_from(opened)
            .await
            .expect("read");
        let _ = std::fs::remove_dir_all(&dir);
        let names: Vec<String> = words.iter().map(|w| word_name(w, &params.domain)).collect();
        let odd = format!("localhost:{}\\.example.com", fx.port);
        assert_eq!(names, [odd.as_str(), "www.example.com"]);

        let scope = probe_scope(&["*.example.com".to_string()]).unwrap();
        assert!(scope.as_ref().unwrap().admits(&odd, Some(fx.port)));
        let config = crate::scanner::EnumConfig {
            scan_id: "s".into(),
            tasks: 1,
            interval_ms: 0,
            // The lookups go to resolvers, which a test does not reach.
            exclude_active_techniques: vec![
                crate::scanners::active_scan::IPV4_LOOKUP.into(),
                crate::scanners::active_scan::IPV6_LOOKUP.into(),
            ],
            http_probing_ports: vec![fx.port],
            https_probing_ports: vec![fx.port],
            active_user_agent: "voyage-test".into(),
            active_random_user_agent: false,
            dns_server: String::new(),
            adaptive_rate: false,
            adaptive_resilience: false,
            posture: "balanced".into(),
            evasive: false,
            identify: None,
            block_internal: false,
            scope,
            words_excluded: 0,
            names_dropped: 0,
            sources_failed: Vec::new(),
            follow_redirects: false,
            egress: transport::Egress::Direct,
            rate_cap: None,
            resolve_names: false,
        };
        let resolver = crate::libs::dns::create_resolver(Some("127.0.0.1:9")).unwrap();
        let client = crate::scanner::probe_client(&config, "voyage-test").unwrap();
        let wildcards = crate::scanners::wildcard::Wildcards::default();
        let got = crate::scanners::active_scan::execute(
            &resolver, &client, &config, &wildcards, &names[0],
        )
        .await;
        assert!(!got.found);
        assert!(
            got.negatives.iter().any(|n| n
                .description
                .contains("not probed: outside the scope given")),
            "{:?}",
            got.negatives
                .iter()
                .map(|n| &n.description)
                .collect::<Vec<_>>()
        );
        assert_eq!(fx.connections(), 0, "probed at a host outside the scope");
    }

    #[test]
    fn a_wordlist_outside_the_permitted_directories_is_refused() {
        // This crate's own manifest: a readable file that is in none of the roots.
        let outside = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let err = active_wordlist(&enum_params(outside, false)).expect_err("refused");
        assert!(err.contains(dguard::WORDLIST_ROOTS_ENV), "{err}");
    }

    #[test]
    fn a_handed_over_wordlist_is_read_and_none_is_needed_without_active_enum() {
        let dir = std::env::temp_dir().join(format!(
            "{}voyage-{}",
            dguard::HANDOFF_PREFIX,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let inside = dir.join("cfx-wl-sub-1.txt");
        std::fs::write(&inside, "www\n").expect("write");
        let got = active_wordlist(&enum_params(&inside.to_string_lossy(), false));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(got, Ok(Some(_))), "{got:?}");
        let outside = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        assert!(matches!(
            active_wordlist(&enum_params(outside, true)),
            Ok(None)
        ));
        assert!(matches!(active_wordlist(&enum_params("", false)), Ok(None)));
        // An enum's probe scope is all of its entries or nothing sent.
        assert!(matches!(probe_scope(&[]), Ok(None)));
        let scope = probe_scope(&["*.example.com".to_string()])
            .unwrap()
            .unwrap();
        assert!(scope.admits("www.example.com", Some(80)));
        let refused = probe_scope(&["*.example.com".to_string(), "*.0.0.1".to_string()]);
        assert!(refused.is_err_and(|e| e.contains("*.0.0.1")));
    }

    // The enum reads its words after the passive sources have run, long after the
    // check. What it reads then has to be the file that was checked, not whatever
    // the name has been pointed at since.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_words_come_from_the_file_that_was_checked_not_from_its_name() {
        let dir = std::env::temp_dir().join(format!(
            "{}voyage-swap-{}",
            dguard::HANDOFF_PREFIX,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let wl = dir.join("wl.txt");
        std::fs::write(&wl, "www\n").expect("write");
        let opened = active_wordlist(&enum_params(&wl.to_string_lossy(), false))
            .expect("contained")
            .expect("active");
        let link = dir.join("link");
        std::os::unix::fs::symlink(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"), &link)
            .expect("symlink");
        std::fs::rename(&link, &wl).expect("swap");
        let words = crate::libs::wordlist::read_lines_from(opened)
            .await
            .expect("read");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(words, ["www"]);
    }
}

#[cfg(test)]
mod egress_tests {
    //! The egress wrapper. Fixtures that count their connections sit behind a
    //! recording SOCKS5 proxy; every connection a fixture accepts has to be one the
    //! proxy opened, so a connection made around the proxy shows up as the
    //! difference. DNS goes to a server on loopback that knows no names, so nothing
    //! here leaves the machine.
    use super::*;
    use cfx_tunnel::recorder::{Fixture, Recorder, name_of, to_loopback};
    use std::time::Duration;
    use tokio::io::AsyncBufReadExt;

    const ONLY_THE_PROXY: &str = "only-the-proxy-knows.invalid";

    async fn daemon() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let db = Arc::new(VoyageDb::unconnected());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                ));
            }
        });
        port
    }

    /// A probe of a name with an underscore inside a label looks it up.
    #[tokio::test]
    async fn a_probe_looks_up_a_name_with_an_underscore_inside_a_label() {
        use crate::delegation::lab::{Lab, Rec};
        let at = Rec::A("203.0.113.7".parse().unwrap());
        let lab = Lab::with_zone(&[("my_app.corp.test", at)]).await;
        let params = ProbeParams {
            operation_id: "p".into(),
            domain: "my_app.corp.test".into(),
            volatility: 0,
            dns_server: lab.dns_server(),
        };
        let said = run_probe(params, Arc::new(VoyageDb::unconnected())).await;
        assert_eq!(said.status, "found");
    }

    /// A DNS server on loopback that answers every query "no such name", so a
    /// lookup ends at once and none goes anywhere else.
    async fn local_dns() -> String {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("127.0.0.1:{}", s.local_addr().unwrap().port());
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                if n < 12 {
                    continue;
                }
                // A response (QR), recursion available, NXDOMAIN.
                buf[2] |= 0x80;
                buf[3] = 0x80 | 3;
                let _ = s.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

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

    fn proxied(proxy: &Recorder) -> transport::Egress {
        transport::Egress::Proxy(proxy.url())
    }

    fn wrapped(inner: Value, proxy: &Recorder) -> Value {
        dguard::wrap_egress(&inner, &serde_json::json!({"v": 1, "proxy": proxy.url()}))
    }

    fn assert_all_through(fx: &Fixture, proxy: &Recorder) {
        assert!(fx.connections() > 0, "nothing reached the target");
        assert_eq!(
            fx.connections(),
            proxy.joined(),
            "the target accepted connections the proxy did not open"
        );
    }

    /// That one warning among `events` names every passive source as one that did not
    /// answer, in the 300 characters MCP shows of it, and says why.
    fn assert_names_every_source(events: &[Value]) {
        let said: Vec<&str> = events
            .iter()
            .filter(|e| e["type"] == "log" && e["log_level"] == "warn")
            .filter_map(|e| e["message"].as_str())
            .filter(|m| m.starts_with("passive sources that did not answer"))
            .collect();
        assert_eq!(said.len(), 1, "{events:?}");
        let shown: String = said[0].chars().take(300).collect();
        let every = crate::scanners::passive_scan::SOURCES.join(", ");
        let why = format!("{every}. Why: it could not be reached ({every})");
        assert!(shown.ends_with(&why), "{shown}");
    }

    /// The passive providers, as the sources name their hosts.
    fn providers(proxy: &Recorder) -> Vec<String> {
        let mut v: Vec<String> = proxy
            .seen()
            .iter()
            .filter_map(|t| name_of(t).map(str::to_string))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wrapped_takeover_asks_its_passive_sources_through_the_proxy() {
        // Every provider is joined to a listener that hangs up, so each source
        // fails fast and nothing is fetched from anywhere real.
        let fx = Fixture::banner(b"").await;
        let to = fx.port;
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], to).into())).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "domain": "example.test",
            "dns_server": local_dns().await,
            "timeout_ms": 3000,
        });
        let events = exchange(dport, &wrapped(op, &proxy)).await;
        assert!(
            events.iter().any(|e| e["type"] == "done"),
            "the check did not finish: {events:?}"
        );
        let asked = providers(&proxy);
        assert!(asked.iter().any(|h| h == "crt.sh"), "{asked:?}");
        assert!(asked.len() >= 5, "{asked:?}");
        assert_all_through(&fx, &proxy);
        // Only the domain itself was checked, and the check says which sources failed it.
        assert_names_every_source(&events);
    }

    #[tokio::test]
    async fn the_passive_sources_go_through_the_egress_they_are_given() {
        let fx = Fixture::banner(b"").await;
        let to = fx.port;
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], to).into())).await;
        let found = crate::scanners::passive_scan::execute(
            "example.test",
            "voyage-test",
            &[],
            &proxied(&proxy),
        )
        .await;
        assert!(found.names.is_empty());
        assert!(providers(&proxy).iter().any(|h| h == "crt.sh"));
        assert_all_through(&fx, &proxy);
    }

    #[tokio::test]
    async fn enum_http_probing_goes_through_the_egress() {
        let fx = Fixture::http("text/html", "ok".into()).await;
        let proxy = Recorder::start(to_loopback).await;
        let config = EnumConfig {
            scan_id: "s".into(),
            tasks: 1,
            interval_ms: 0,
            exclude_active_techniques: vec![],
            http_probing_ports: vec![fx.port],
            https_probing_ports: vec![],
            active_user_agent: "voyage-test".into(),
            active_random_user_agent: false,
            dns_server: local_dns().await,
            adaptive_rate: false,
            adaptive_resilience: false,
            posture: "balanced".into(),
            evasive: false,
            identify: None,
            block_internal: false,
            scope: None,
            words_excluded: 0,
            names_dropped: 0,
            sources_failed: Vec::new(),
            follow_redirects: true,
            egress: proxied(&proxy),
            rate_cap: None,
            resolve_names: false,
        };
        let client = crate::scanner::probe_client(&config, "voyage-test").unwrap();
        let url = crate::fence::url_to("http", ONLY_THE_PROXY, Some(fx.port), None).unwrap();
        let got = crate::scanners::techniques::http_probing::execute(
            &client,
            ONLY_THE_PROXY,
            &[(fx.port, url)],
        )
        .await;
        assert!(got.is_ok(), "the probe did not arrive");
        assert_eq!(fx.requests().len(), 1);
        assert_eq!(
            proxy.seen().iter().filter_map(name_of).collect::<Vec<_>>(),
            [ONLY_THE_PROXY]
        );
        assert_all_through(&fx, &proxy);
    }

    #[tokio::test]
    async fn the_takeover_fetch_goes_through_the_egress() {
        let fx = Fixture::http("text/html", "ok".into()).await;
        let proxy = Recorder::start(to_loopback).await;
        let params: TakeoverParams = serde_json::from_value(serde_json::json!({
            "hosts": [ONLY_THE_PROXY],
            "block_internal": true,
        }))
        .unwrap();
        let client = takeover_client(&params, None, "voyage-test", &proxied(&proxy)).unwrap();
        let r = client
            .get(format!("http://{ONLY_THE_PROXY}:{}/", fx.port))
            .send()
            .await
            .expect("through the proxy");
        assert_eq!(r.status().as_u16(), 200);
        assert_all_through(&fx, &proxy);
    }

    /// The scope admits a name to fetch from before anyone knows where it leads, and the
    /// client keeps it off the addresses the scope excludes.
    #[tokio::test]
    async fn the_takeover_client_fetches_from_no_excluded_address() {
        let fx = Fixture::http("text/html", "ok".into()).await;
        let params: TakeoverParams =
            serde_json::from_value(serde_json::json!({"hosts": ["localhost"]})).unwrap();
        let get = async |entries: &[&str]| {
            let entries: Vec<String> = entries.iter().map(|e| e.to_string()).collect();
            let scope = probe_scope(&entries).unwrap();
            takeover_client(
                &params,
                scope.as_ref(),
                "voyage-test",
                &transport::Egress::Direct,
            )
            .unwrap()
            .get(format!("http://localhost:{}/", fx.port))
            .send()
            .await
        };
        assert!(get(&["localhost", "!127.0.0.0/8", "!::1"]).await.is_err());
        assert_eq!(fx.connections(), 0, "an excluded address was fetched from");
        assert!(get(&["localhost", "!10.0.0.0/8"]).await.is_ok());
    }

    /// The check's own client, as its default parameters build it, refuses a redirect to a
    /// cloud metadata address before the hop is asked for, and follows one to another
    /// name. The proxy joins every destination to loopback, so nothing leaves the machine
    /// either way. That a name which resolves to such an address is refused too has no
    /// test here: it takes a resolver that gives one.
    #[tokio::test]
    async fn the_takeover_client_follows_no_redirect_to_a_metadata_address() {
        let landing = Fixture::http("text/html", "ok".into()).await;
        let params: TakeoverParams =
            serde_json::from_value(serde_json::json!({"hosts": [ONLY_THE_PROXY]})).unwrap();
        for (to, followed) in [
            ("http://169.254.169.254/latest/meta-data/", false),
            ("http://100.100.100.200/latest/meta-data/", false),
            ("http://[::ffff:169.254.169.254]/", false),
            ("http://landing.voyage.test/", true),
        ] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let first = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                while let Ok((mut s, _)) = l.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let reply = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\
                         Connection: close\r\n\r\n"
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                }
            });
            let landed = landing.port;
            let proxy = Recorder::start(move |t| {
                let port = if t.port == first { first } else { landed };
                Some(([127, 0, 0, 1], port).into())
            })
            .await;
            let client = takeover_client(&params, None, "voyage-test", &proxied(&proxy)).unwrap();
            let got = client
                .get(format!("http://{ONLY_THE_PROXY}:{first}/"))
                .send()
                .await;
            let hops = proxy.seen().len();
            if followed {
                assert_eq!(got.expect(to).status().as_u16(), 200, "{to}");
                assert_eq!(hops, 2, "{to}: {:?}", proxy.seen());
            } else {
                let e = got.expect_err(to);
                assert!(e.is_redirect(), "{to}: {e:?}");
                assert_eq!(hops, 1, "{to}: {:?}", proxy.seen());
            }
        }
    }

    #[tokio::test]
    async fn a_zone_transfer_dials_the_nameserver_through_the_egress() {
        let fx = Fixture::banner(b"").await;
        let proxy = Recorder::start(to_loopback).await;
        let ns: std::net::SocketAddr = ([127, 0, 0, 1], fx.port).into();
        let t = crate::axfr::transfer("example.test", ns, Duration::from_secs(2), &proxied(&proxy))
            .await;
        assert!(t.refused.is_some());
        assert_eq!(proxy.seen().len(), 1);
        assert_eq!(proxy.seen()[0].port, fx.port);
        assert_all_through(&fx, &proxy);
    }

    /// A lame delegation is reported with what each name server said, and the name
    /// servers are asked through the op's egress, as a zone transfer is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_asks_a_delegations_name_servers_through_the_egress() {
        use crate::delegation::lab::{Delegated, Lab};
        let lab = Lab::start(
            &["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"],
            Delegated::Answer(hickory_resolver::proto::op::ResponseCode::Refused),
            true,
        )
        .await;
        let proxy = Recorder::start(to_loopback).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "hosts": ["api.sea.corp.test"],
            "dns_server": lab.dns_server(),
            "timeout_ms": 3000,
        });
        let events = exchange(dport, &wrapped(op, &proxy)).await;
        // Acknowledged first, with no scan id where there is no database to keep it in.
        assert_eq!(events[0]["type"], "ack", "{events:?}");
        assert!(events[0].get("scan").is_none(), "{events:?}");
        let found: Vec<&Value> = events.iter().filter(|e| e["type"] == "finding").collect();
        assert_eq!(found.len(), 1, "{events:?}");
        let data = &found[0]["data"];
        assert_eq!(data["verdict"], "lame_delegation", "{data}");
        assert_eq!(data["severity"], "high", "{data}");
        assert_eq!(data["confidence"], "firm", "{data}");
        assert_eq!(data["claimability"], "vulnerable", "{data}");
        assert_eq!(
            data["name"], "Dangling NS delegation to AWS Route 53",
            "{data}"
        );
        assert_eq!(data["delegation"]["zone"], "sea.corp.test", "{data}");
        assert_eq!(
            data["delegation"]["name_servers"][1]["answer"], "REFUSED",
            "{data}"
        );
        assert!(
            data["evidence"]
                .as_str()
                .is_some_and(|e| e.contains("SERVFAIL for api.sea.corp.test")),
            "{data}"
        );
        // The referral and both servers: three queries, every one through the proxy.
        assert_eq!(lab.asked().len(), 3, "{:?}", lab.asked());
        let via = proxy.seen().iter().filter(|t| t.port == lab.port).count();
        assert_eq!(via, 3, "{:?}", proxy.seen());
    }

    /// An HTTP server that answers every GET with `body` and keeps each request's
    /// head, headers and all. Anything else, such as a TLS handshake, is hung up on.
    async fn heads(body: &'static str) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::AsyncReadExt;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
        let k = Arc::clone(&kept);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let k = Arc::clone(&k);
                tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                        if !got.starts_with(&b"GET "[..got.len().min(4)]) {
                            return;
                        }
                    }
                    k.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&got).into_owned());
                    let reply = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                });
            }
        });
        (port, kept)
    }

    /// The confirmation fetch goes only to a host and port the op's scope admits, and
    /// carries the headers its rate cap names, as every other send under a cap does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_fetch_keeps_to_the_scope_and_carries_the_caps_headers() {
        use crate::delegation::lab::Lab;
        let lab = Lab::with_cname("shop.corp.test", "gone.herokuapp.com").await;
        let (port, kept) = heads("No such app").await;
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], port).into())).await;
        let dport = daemon().await;
        let op = |scope: &[&str]| {
            serde_json::json!({
                "operation": "takeover",
                "response": "stream",
                "hosts": ["shop.corp.test"],
                "dns_server": lab.dns_server(),
                "timeout_ms": 3000,
                "scope": scope,
                "follow_redirects": false,
                "rate_cap": {"per_second": 50, "parallel": 2, "hosts": ["*.corp.test"],
                             "headers": {"X-Research": "voyage-lab"}},
            })
        };

        let events = exchange(dport, &wrapped(op(&["other.test"]), &proxy)).await;
        assert!(events.iter().any(|e| e["type"] == "done"), "{events:?}");
        assert!(!events.iter().any(|e| e["type"] == "finding"), "{events:?}");
        assert_eq!(proxy.joined(), 0, "a host outside the scope was fetched");

        let events = exchange(dport, &wrapped(op(&["*.corp.test"]), &proxy)).await;
        let found: Vec<&Value> = events.iter().filter(|e| e["type"] == "finding").collect();
        assert_eq!(found.len(), 1, "{events:?}");
        assert_eq!(found[0]["data"]["verdict"], "unclaimed_service");
        assert_eq!(found[0]["data"]["confidence"], "confirmed");
        let heads = kept.lock().unwrap().clone();
        assert_eq!(heads.len(), 1, "{heads:?}");
        assert!(
            heads[0]
                .to_ascii_lowercase()
                .contains("x-research: voyage-lab"),
            "{}",
            heads[0]
        );
    }

    /// The confirmation fetch reads a page as decoded to its cap and no further, so one
    /// that never ends is judged by its start. Reading all of it would hold as much as the
    /// other side cares to send, and end here at the timeout with no page at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_fetch_reads_a_page_no_further_than_its_cap() {
        use crate::delegation::lab::Lab;
        use tokio::io::AsyncReadExt;
        // A gzip stream of stored blocks with no last one: the page's text, then more
        // filler than the cap.
        let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        for part in [
            b"No such app".to_vec(),
            vec![b' '; 60_000],
            vec![b' '; 60_000],
        ] {
            let len = part.len() as u16;
            gzip.push(0);
            gzip.extend_from_slice(&len.to_le_bytes());
            gzip.extend_from_slice(&(!len).to_le_bytes());
            gzip.extend_from_slice(&part);
        }
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let gzip = gzip.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if !buf[..n].starts_with(b"GET ") {
                        return;
                    }
                    let head = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Encoding: gzip\r\n\
                         Transfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                        gzip.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(&gzip).await;
                    let _ = s.write_all(b"\r\n").await;
                    std::future::pending::<()>().await;
                });
            }
        });
        let lab = Lab::with_cname("shop.corp.test", "gone.herokuapp.com").await;
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], port).into())).await;
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "hosts": ["shop.corp.test"],
            "dns_server": lab.dns_server(),
            "timeout_ms": 5000,
        });
        let events = exchange(daemon().await, &wrapped(op, &proxy)).await;
        let found: Vec<&Value> = events.iter().filter(|e| e["type"] == "finding").collect();
        assert_eq!(found.len(), 1, "{events:?}");
        assert_eq!(found[0]["data"]["verdict"], "unclaimed_service");
    }

    /// What a check of `address`, given as the name to check, makes of it: its events,
    /// and where the proxy was asked to go. The resolver gives the address a CNAME to a
    /// service with an unclaimed page, which is what makes a check fetch at all, and the
    /// proxy joins every destination to a server on loopback that serves that page.
    async fn checked_as_a_name(address: &str, block_internal: bool) -> (Vec<Value>, String) {
        use crate::delegation::lab::Lab;
        let lab = Lab::with_cname(address, "gone.herokuapp.com").await;
        let (port, _) = heads("No such app").await;
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], port).into())).await;
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "hosts": [address],
            "dns_server": lab.dns_server(),
            "timeout_ms": 3000,
            "block_internal": block_internal,
        });
        let events = exchange(daemon().await, &wrapped(op, &proxy)).await;
        (events, format!("{:?}", proxy.seen()))
    }

    /// A name to check that is itself a cloud metadata address is never fetched. A
    /// private address given the same way is, private addresses being allowed, which
    /// also shows that a check of an address gets as far as its fetch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_never_fetches_a_metadata_address_given_as_a_name() {
        for address in ["169.254.169.254", "100.100.100.200"] {
            let (events, seen) = checked_as_a_name(address, false).await;
            assert_eq!(seen, "[]", "{address}: {events:?}");
            assert!(events.iter().any(|e| e["type"] == "done"), "{events:?}");
            assert!(!events.iter().any(|e| e["type"] == "finding"), "{events:?}");
        }
        let (events, seen) = checked_as_a_name("10.0.0.5", false).await;
        let found: Vec<&Value> = events.iter().filter(|e| e["type"] == "finding").collect();
        assert_eq!(found.len(), 1, "{events:?}");
        assert_eq!(
            found[0]["data"]["verdict"], "unclaimed_service",
            "{events:?}"
        );
        assert!(seen.contains("10.0.0.5"), "{seen}");
    }

    /// With `block_internal`, a name to check that is itself a private, loopback or
    /// link-local address is not fetched either. A public address given the same way
    /// is, which the proxy joins to loopback like every other destination here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_refusing_internal_addresses_fetches_none_given_as_a_name() {
        for address in ["10.0.0.5", "127.0.0.1", "192.168.1.1", "169.254.1.1"] {
            let (events, seen) = checked_as_a_name(address, true).await;
            assert_eq!(seen, "[]", "{address}: {events:?}");
            assert!(events.iter().any(|e| e["type"] == "done"), "{events:?}");
            assert!(!events.iter().any(|e| e["type"] == "finding"), "{events:?}");
        }
        let (events, seen) = checked_as_a_name("93.184.216.34", true).await;
        let found: Vec<&Value> = events.iter().filter(|e| e["type"] == "finding").collect();
        assert_eq!(found.len(), 1, "{events:?}");
        assert!(seen.contains("93.184.216.34"), "{seen}");
    }

    /// A capped takeover check keeps on its row how many requests its cap let through,
    /// which is what the target was sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_capped_takeover_keeps_its_request_count_on_its_row() {
        use crate::delegation::lab::Lab;
        // A cap counts every send to its hosts in this process, so no other test uses them.
        let lab = Lab::with_cname("shop.taken.test", "gone.herokuapp.com").await;
        let (port, kept) = heads("No such app").await;
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], port).into())).await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let db = Arc::new(VoyageDb::new(scratch.pool.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dport = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                ));
            }
        });
        let op = serde_json::json!({
            "operation": "takeover", "response": "stream",
            "hosts": ["shop.taken.test"], "dns_server": lab.dns_server(),
            "timeout_ms": 3000, "scope": ["*.taken.test"], "follow_redirects": false,
            "rate_cap": {"per_second": 50, "parallel": 2, "hosts": ["*.taken.test"]},
        });
        let events = exchange(dport, &wrapped(op, &proxy)).await;
        let ack = events.iter().find(|e| e["type"] == "ack").expect("an ack");
        let id = ack["scan"].as_str().expect("the scan id").to_string();
        let mut row = Value::Null;
        for _ in 0..50 {
            let scans = exchange(dport, &serde_json::json!({"operation": "scans"})).await;
            row = scans[0]["scans"]
                .as_array()
                .and_then(|a| a.iter().find(|r| r["id"] == id.as_str()))
                .cloned()
                .unwrap_or(Value::Null);
            if row["status"] == "completed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(row["status"], "completed", "{row}");
        // The fetch, and the HTTPS attempt before it that the target hung up on: each is
        // a connection of its own through the proxy.
        assert_eq!(kept.lock().unwrap().len(), 1, "{row}");
        let sent = proxy.joined();
        assert!(sent >= 1, "the target was sent nothing");
        assert_eq!(row["progress"]["requests"], sent, "{row}");
        // The same count is in what the daemon answers a request budget with.
        let said = &exchange(dport, &serde_json::json!({"operation": "sent"})).await[0];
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

    /// A capped enumeration keeps on its row how many requests its cap let through: the
    /// HTTP probes of the names it found.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_capped_enumeration_keeps_its_request_count_on_its_row() {
        use crate::delegation::lab::Lab;
        use tokio::io::AsyncWriteExt;
        // A cap counts every send to its hosts in this process, so no other test uses them.
        let lab = Lab::with_cname("shop.probed.test", "gone.herokuapp.com").await;
        // Counts each request it reads, whatever its method, and answers each.
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counting = Arc::clone(&seen);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = target.accept().await {
                let counting = Arc::clone(&counting);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        let got = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let requests = got.matches(" HTTP/1.1\r\n").count();
                        counting.fetch_add(requests, std::sync::atomic::Ordering::SeqCst);
                        let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        for _ in 0..requests {
                            if s.write_all(reply.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        // The probe's name is the lab's, which only the proxy knows the way to.
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], port).into())).await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let db = Arc::new(VoyageDb::new(scratch.pool.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dport = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                ));
            }
        });
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", dport))
            .await
            .unwrap();
        let (r, mut w) = stream.into_split();
        for line in [
            wrapped(
                serde_json::json!({
                    "operation": "enum", "response": "stream", "domain": "probed.test",
                    "dns_server": lab.dns_server(), "disable_passive": true,
                    "wordlist_follows": "words", "http_probing_ports": [port],
                    "https_probing_ports": [], "scope": ["*.probed.test"], "evasive": false,
                    "rate_cap": {"per_second": 50, "parallel": 2, "hosts": ["*.probed.test"]},
                }),
                &proxy,
            ),
            serde_json::json!({"words": ["shop"]}),
            serde_json::json!({"words": []}),
        ] {
            w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
        }
        let mut lines = BufReader::new(r).lines();
        let mut id = String::new();
        while let Ok(Ok(Some(l))) =
            tokio::time::timeout(Duration::from_secs(60), lines.next_line()).await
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
            let scans = exchange(dport, &serde_json::json!({"operation": "scans"})).await;
            row = scans[0]["scans"]
                .as_array()
                .and_then(|a| a.iter().find(|r| r["id"] == id.as_str()))
                .cloned()
                .unwrap_or(Value::Null);
            if row["status"] == "completed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(row["status"], "completed", "{row}");
        let sent = seen.load(std::sync::atomic::Ordering::SeqCst);
        assert!(sent >= 1, "the found name was not probed: {row}");
        assert_eq!(row["progress"]["requests"], sent, "{row}");
        // The same count is in what the daemon answers a request budget with.
        let said = &exchange(dport, &serde_json::json!({"operation": "sent"})).await[0];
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

    /// A daemon on `pool`, and its port.
    async fn daemon_on(pool: &sqlx::PgPool) -> u16 {
        let db = Arc::new(VoyageDb::new(pool.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dport = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
                ));
            }
        });
        dport
    }

    /// Send `ask` to the daemon on `dport`: the id its ack says the scan is kept under, and
    /// the connection.
    async fn begun(dport: u16, ask: &[Value]) -> (String, TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        for line in ask {
            let line = format!("{line}\n");
            stream.write_all(line.as_bytes()).await.unwrap();
        }
        let mut ack = Vec::new();
        while ack.last() != Some(&b'\n') {
            ack.push(stream.read_u8().await.unwrap());
        }
        let ack: Value = serde_json::from_slice(&ack).unwrap();
        let id = ack["scan"].as_str().expect("the scan is kept").to_string();
        (id, stream)
    }

    /// Scan `id` as the daemon on `dport` gives it back, once `until` holds for it or ten
    /// seconds have gone.
    async fn scan_when(dport: u16, id: &str, until: impl Fn(&Value) -> bool) -> Value {
        let ask = serde_json::json!({"operation": "scan_info", "id": id});
        let mut scan = Value::Null;
        for _ in 0..100 {
            scan = exchange(dport, &ask).await[0]["scan"].clone();
            if until(&scan) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        scan
    }

    /// An enumeration that breaks off, here as its database gives a name it cannot read,
    /// sends no `done` and says why in place of one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn an_enumeration_that_breaks_off_says_why() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        for sql in [
            "ALTER TABLE scan_entries ALTER COLUMN source DROP NOT NULL",
            "CREATE FUNCTION spoil() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN NEW.method := 'passive'; NEW.source := NULL; RETURN NEW; END $$",
            "CREATE TRIGGER spoil BEFORE INSERT ON scan_entries \
             FOR EACH ROW EXECUTE FUNCTION spoil()",
        ] {
            sqlx::query(sql).execute(&scratch.pool).await.unwrap();
        }
        let dport = daemon_on(&scratch.pool).await;
        let ask = [
            serde_json::json!({
                "operation": "enum", "response": "stream", "domain": "broken.test",
                "dns_server": local_dns().await, "disable_passive": true,
                "wordlist_follows": "words",
            }),
            serde_json::json!({"words": ["www"]}),
            serde_json::json!({"words": []}),
        ];
        let (id, client) = begun(dport, &ask).await;
        let mut lines = BufReader::new(client).lines();
        let mut last = Value::Null;
        while let Ok(Ok(Some(l))) =
            tokio::time::timeout(Duration::from_secs(60), lines.next_line()).await
        {
            last = serde_json::from_str(&l).unwrap();
        }
        assert_eq!(last["type"], "error", "{last}");
        let why = last["message"].as_str().unwrap_or_default();
        assert!(why.contains("unexpected null"), "{last}");
        // It is kept with the scan too, for whoever reads it back.
        let scan = scan_when(dport, &id, |s| s["status"] == "failed").await;
        assert_eq!(scan["status"], "failed", "{scan}");
        assert!(
            scan["notes"].to_string().contains("unexpected null"),
            "{scan}"
        );
        scratch.done().await;
    }

    /// An enumeration whose passive sources all failed is told from one of a domain that
    /// has no names: its log, streamed and kept, says which did not answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn an_enumeration_says_which_passive_sources_did_not_answer() {
        // Every source is joined to a listener that hangs up.
        let fx = Fixture::banner(b"").await;
        let to = fx.port;
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], to).into())).await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let dport = daemon_on(&scratch.pool).await;
        let ask = |left_out: &[&str]| {
            let op = serde_json::json!({
                "operation": "enum", "response": "stream", "domain": "down.test",
                "wordlist": "", "disable_active": true, "fresh_start": true,
                "exclude_passive_sources": left_out,
            });
            wrapped(op, &proxy)
        };
        let events = exchange(dport, &ask(&[])).await;
        assert_eq!(events.last().unwrap()["type"], "done", "{events:?}");
        assert_names_every_source(&events);
        let id = events[0]["scan"].as_str().expect("the scan is kept");
        let scan = scan_when(dport, id, |s| s["status"] != "running").await;
        assert!(
            scan["notes"]
                .to_string()
                .contains("it could not be reached (crt.sh"),
            "{scan}"
        );
        // One left out was not asked, so it did not fail.
        let all = crate::scanners::passive_scan::SOURCES;
        let events = exchange(dport, &ask(&all)).await;
        assert_eq!(events.last().unwrap()["type"], "done", "{events:?}");
        assert!(events.iter().all(|e| e["type"] != "log"), "{events:?}");
        scratch.done().await;
    }

    /// Records that may not be all a name has do not take the place of ones that resolve,
    /// and do of anything less.
    #[test]
    fn a_partly_answered_lookup_takes_no_record_away() {
        let said = |answer: &str, partial: bool| {
            let mut dns = serde_json::json!({"answer": answer});
            if partial {
                dns["partial"] = Value::Bool(true);
            }
            serde_json::json!({"dns": dns})
        };
        let whole = said("resolves", false);
        let part = said("resolves", true);
        for (kept, found, gives_way) in [
            (&whole, &part, false),
            (&part, &part, false),
            (&part, &whole, true),
            (&whole, &whole, true),
            (&said("dangling", false), &part, true),
            (&said("unanswered", false), &part, true),
            (&said("no_address", false), &part, true),
            (&whole, &said("dangling", false), true),
            (&whole, &said("unanswered", false), false),
        ] {
            assert_eq!(
                (RECORDS.gives_way)(kept, found),
                gives_way,
                "{kept} {found}"
            );
        }
    }

    /// An enumeration that cannot look a name up, as its DNS server is not one, tried
    /// nothing: it is a failed one, streamed, answered at once or asked for in the
    /// background, and its row and its operation keep why.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn an_enumeration_with_no_dns_server_to_ask_fails() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let dport = daemon_on(&scratch.pool).await;
        let dir = std::env::temp_dir().join(format!(
            "{}voyage-nodns-{}",
            dguard::HANDOFF_PREFIX,
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wl = dir.join("wl.txt");
        std::fs::write(&wl, "www\nmail\n").unwrap();
        for response in ["stream", "instant", "queue"] {
            let ask = serde_json::json!({
                "operation": "enum", "response": response, "save": true, "domain": "nodns.test",
                "dns_server": "not-an-ip", "disable_passive": true, "fresh_start": true,
                "wordlist": wl,
            });
            let said = exchange(dport, &ask).await;
            let last = said.last().unwrap();
            // A stream's events have a type, an answer given at once a status.
            let ended = last.get("type").unwrap_or(&last["status"]);
            if response == "queue" {
                assert_eq!(ended, "queued", "{said:?}");
                continue;
            }
            assert_eq!(ended, "error", "{response}: {said:?}");
            let why = last["message"].as_str().unwrap_or_default();
            assert!(why.contains("invalid DNS server"), "{response}: {said:?}");
        }
        let kept = async |of: &str| -> i64 {
            sqlx::query_scalar(of)
                .fetch_one(&scratch.pool)
                .await
                .unwrap()
        };
        // The last of them answered before it ran.
        tokio::time::timeout(Duration::from_secs(20), async {
            let failed = "SELECT count(*) FROM operations WHERE status = 'failed'";
            while kept(failed).await < 3 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("each ends as failed");
        for of in [
            "SELECT count(*) FROM operations WHERE result LIKE '%invalid DNS server%'",
            "SELECT count(DISTINCT scan_id) FROM logs WHERE level = 'error' \
             AND message LIKE '%invalid DNS server%'",
        ] {
            assert_eq!(kept(of).await, 3, "{of}");
        }
        std::fs::remove_dir_all(dir).unwrap();
        scratch.done().await;
    }

    /// A capped enumeration has what it sent so far on its row while it runs, though it
    /// says no progress until it is done. When its client goes away part way, as crossfyre
    /// mcp's does when its scan is cancelled, it tries no further name and is kept as
    /// stopped, with the count of all it sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn an_enumeration_counts_its_requests_while_it_runs_and_when_it_is_left() {
        use crate::delegation::lab::Lab;
        // A cap counts every send to its hosts in this process, so no other test uses them.
        const NAMES: usize = 200;
        let words: Vec<String> = (0..NAMES).map(|n| format!("w{n}")).collect();
        // The probes only, which the proxy knows the way for.
        let lab = Lab::with_zone(&[]).await;
        let fx = Fixture::http("text/html", "x".into()).await;
        let to = fx.port;
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], to).into())).await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let dport = daemon_on(&scratch.pool).await;
        let op = serde_json::json!({
            "operation": "enum", "response": "stream", "save": true, "domain": "left.test",
            "dns_server": lab.dns_server(), "disable_passive": true,
            "wordlist_follows": "words", "http_probing_ports": [to],
            "https_probing_ports": [], "scope": ["*.left.test"], "evasive": false,
            "exclude_active_techniques": ["ipv4_lookup", "ipv6_lookup"],
            // Four at a time, so five seconds and more: a cap paces each name on its own.
            "tasks": 4, "delay": 100,
            "rate_cap": {"per_second": 50, "parallel": 2, "hosts": ["*.left.test"]},
        });
        let ask = [
            wrapped(op, &proxy),
            serde_json::json!({"words": words}),
            serde_json::json!({"words": []}),
        ];
        let (id, client) = begun(dport, &ask).await;
        let scan = scan_when(dport, &id, |s| {
            s["progress"]["requests"].as_u64() >= Some(5) || s["status"] != "running"
        })
        .await;
        assert_eq!(scan["status"], "running", "{scan}");
        assert!(scan["progress"]["requests"].as_u64() >= Some(5), "{scan}");

        drop(client);
        let scan = scan_when(dport, &id, |s| s["status"] != "running").await;
        assert_eq!(scan["status"], "stopped", "{scan}");
        // Long enough for more, had it gone on.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let sent = fx.requests().len();
        assert!((5..NAMES).contains(&sent), "{sent} requests, {scan}");
        assert_eq!(scan["progress"]["requests"], sent, "{scan}");
        // The operation that asked for it is kept as ended the same way.
        let operation: String = sqlx::query_scalar("SELECT status FROM operations")
            .fetch_one(&scratch.pool)
            .await
            .unwrap();
        assert_eq!(operation, "stopped");
        scratch.done().await;
    }

    /// A takeover check stopped by a cancel line keeps the count of what it had sent, the
    /// fetch it was waiting on included.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_cancelled_takeover_keeps_its_request_count() {
        use crate::delegation::lab::Lab;
        use tokio::io::AsyncWriteExt;
        // A cap counts every send to its hosts in this process, so no other test uses them.
        let lab = Lab::with_cname("shop.held.test", "gone.herokuapp.com").await;
        // Takes the connection and never answers on it.
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap().port();
        let proxy = Recorder::start(move |_| Some(([127, 0, 0, 1], to).into())).await;
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::voyage_db::ENGINE).await;
        let dport = daemon_on(&scratch.pool).await;
        let op = serde_json::json!({
            "operation": "takeover", "response": "stream",
            "hosts": ["shop.held.test"], "dns_server": lab.dns_server(),
            "timeout_ms": 20000, "scope": ["*.held.test"], "follow_redirects": false,
            "rate_cap": {"per_second": 50, "parallel": 2, "hosts": ["*.held.test"]},
        });
        let (id, mut client) = begun(dport, &[wrapped(op, &proxy)]).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while proxy.joined() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the target was sent a request");
        client
            .write_all(b"{\"operation\":\"cancel\"}\n")
            .await
            .unwrap();
        let scan = scan_when(dport, &id, |s| s["status"] != "running").await;
        assert_eq!(scan["status"], "stopped", "{scan}");
        assert_eq!(scan["progress"]["requests"], proxy.joined(), "{scan}");
        scratch.done().await;
    }

    /// A scope entry that does not parse, or a cap that cannot be kept, is answered
    /// with an error before anything is sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_it_cannot_fence_sends_nothing() {
        use crate::delegation::lab::{Delegated, Lab};
        let lab = Lab::start(
            &["ns-1.awsdns-01.org"],
            Delegated::Answer(hickory_resolver::proto::op::ResponseCode::Refused),
            true,
        )
        .await;
        let dport = daemon().await;
        for (key, value) in [
            ("scope", serde_json::json!(["*.0.0.1"])),
            (
                "rate_cap",
                serde_json::json!({"per_second": 0, "parallel": 1, "hosts": ["*.corp.test"]}),
            ),
        ] {
            let mut op = serde_json::json!({
                "operation": "takeover",
                "response": "stream",
                "hosts": ["api.sea.corp.test"],
                "dns_server": lab.dns_server(),
            });
            op[key] = value;
            let events = exchange(dport, &op).await;
            assert_eq!(events.len(), 1, "{key}: {events:?}");
            assert_eq!(events[0]["type"], "error", "{key}: {events:?}");
        }
        assert!(lab.asked().is_empty(), "{:?}", lab.asked());
    }

    /// A name the scope excludes is not asked about and not reported, and the check
    /// says how many it left out. A name given twice, once with the root's dot or in
    /// other letter case, is one name, checked or left out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_leaves_out_the_names_the_scope_excludes() {
        use crate::delegation::lab::{Delegated, Lab};
        let lab = Lab::start(
            &["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"],
            Delegated::Answer(hickory_resolver::proto::op::ResponseCode::Refused),
            true,
        )
        .await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "hosts": ["a.sea.corp.test", "A.sea.corp.test.", "b.sea.corp.test", "B.sea.corp.test."],
            "dns_server": lab.dns_server(),
            "timeout_ms": 3000,
            "scope": ["*.corp.test", "!b.sea.corp.test"],
        });
        let events = exchange(dport, &op).await;
        let found: Vec<&str> = events
            .iter()
            .filter(|e| e["type"] == "finding")
            .filter_map(|e| e["data"]["target"].as_str())
            .collect();
        assert_eq!(found, ["a.sea.corp.test"], "{events:?}");
        assert!(
            !lab.asked().iter().any(|(n, _)| n == "b.sea.corp.test"),
            "{:?}",
            lab.asked()
        );
        assert!(
            events
                .iter()
                .any(|e| e["message"] == "names the scope excludes, not checked: 1"),
            "{events:?}"
        );
        let done = events.iter().find(|e| e["type"] == "done").unwrap();
        assert_eq!(done["total"], 1, "{done}");
    }

    /// A name whose delegation nobody answered about is shown with the findings at
    /// `info`, as not settled, and counted apart from them, rather than left to read as
    /// clean.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_says_which_names_it_could_not_settle() {
        use crate::delegation::lab::{Delegated, Lab};
        let lab = Lab::start(&["ns1.dns.example"], Delegated::Silent, true).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "hosts": ["api.sea.corp.test"],
            "dns_server": lab.dns_server(),
            "timeout_ms": 1500,
        });
        let events = exchange(dport, &op).await;
        let shown: Vec<&Value> = events.iter().filter(|e| e["type"] == "finding").collect();
        assert_eq!(shown.len(), 1, "{events:?}");
        let data = &shown[0]["data"];
        assert_eq!(data["target"], "api.sea.corp.test", "{data}");
        assert_eq!(data["verdict"], "unknown", "{data}");
        assert_eq!(data["severity"], "info", "{data}");
        assert_eq!(data["confidence"], "tentative", "{data}");
        assert_eq!(data["name"], "Takeover check not settled", "{data}");
        assert!(
            data["description"]
                .as_str()
                .is_some_and(|d| d.contains("is not known")),
            "{data}"
        );
        let done = events.iter().find(|e| e["type"] == "done").unwrap();
        assert_eq!(
            (done["found"].as_u64(), done["unknown"].as_u64()),
            (Some(0), Some(1)),
            "{done}"
        );
    }

    /// A check says it can be cancelled, and a cancel line stops it at once and is
    /// answered with a done that says so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_stops_on_a_cancel_line() {
        use crate::delegation::lab::{Delegated, Lab};
        // Name servers that never answer hold each name for a second and more.
        let lab = Lab::start(&["ns1.dns.example"], Delegated::Silent, true).await;
        let dport = daemon().await;
        let stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "tasks": 1,
            "timeout_ms": 1500,
            "hosts": ["a.sea.corp.test", "b.sea.corp.test", "c.sea.corp.test"],
            "dns_server": lab.dns_server(),
        });
        w.write_all(format!("{op}\n").as_bytes()).await.unwrap();
        let ack: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(ack["type"], "ack", "{ack}");
        assert_eq!(ack["cancellable"], true, "{ack}");
        let asked = std::time::Instant::now();
        w.write_all(b"{\"operation\":\"cancel\"}\n").await.unwrap();
        let mut done = Value::Null;
        while let Ok(Ok(Some(l))) =
            tokio::time::timeout(Duration::from_secs(10), lines.next_line()).await
        {
            let ev: Value = serde_json::from_str(&l).unwrap();
            if ev["type"] == "done" {
                done = ev;
                break;
            }
        }
        assert_eq!(done["cancelled"], true, "{done}");
        assert!(
            asked.elapsed() < Duration::from_secs(1),
            "{:?}",
            asked.elapsed()
        );
    }

    /// A check given more names than it takes says, in a note its client keeps, how many
    /// it checked, so what it found does not read as all of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_takeover_that_leaves_names_unchecked_says_so() {
        use crate::delegation::lab::{Delegated, Lab};
        let lab = Lab::start(&["ns1.dns.example"], Delegated::Serve, false).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "max_hosts": 2,
            "hosts": ["a.sea.corp.test", "b.sea.corp.test", "c.sea.corp.test"],
            "dns_server": lab.dns_server(),
        });
        let events = exchange(dport, &op).await;
        let notes: Vec<&str> = events
            .iter()
            .filter(|e| e["type"] == "log")
            .filter_map(|e| e["message"].as_str())
            .collect();
        assert_eq!(
            notes,
            ["checked 2 of 3 names; at most 2 are checked in one run"],
            "{events:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proxied_origin_op_is_refused_with_a_note() {
        let proxy = Recorder::start(to_loopback).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "origin",
            "response": "instant",
            "domain": "example.test",
        });
        let events = exchange(dport, &wrapped(op, &proxy)).await;
        assert_eq!(events[0]["status"], "error", "{events:?}");
        assert!(
            events[0]["message"]
                .as_str()
                .unwrap_or("")
                .contains("cannot run through a proxy"),
            "{events:?}"
        );
        assert_eq!(proxy.connections(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wrapped_op_with_an_unknown_egress_version_is_refused_unsent() {
        let proxy = Recorder::start(to_loopback).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "takeover",
            "response": "stream",
            "hosts": ["example.test"],
            "dns_server": local_dns().await,
        });
        let events = exchange(
            dport,
            &dguard::wrap_egress(&op, &serde_json::json!({"v": 2, "proxy": proxy.url()})),
        )
        .await;
        assert!(dguard::is_error(&events[0].to_string()), "{events:?}");
        assert_eq!(proxy.connections(), 0);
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
        for op in ["enum", "takeover"] {
            assert_eq!(
                events[0][op],
                serde_json::json!(["scope", "follow_redirects", "block_internal", "rate_cap"]),
                "{events:?}"
            );
        }
        assert_eq!(events[0]["egress"], 1, "{events:?}");
        assert_eq!(events[0]["pid"], std::process::id(), "{events:?}");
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
        let db = Arc::new(VoyageDb::unconnected());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    Arc::clone(&db),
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

    /// The token is inside the line, so a line is read before anyone is known to
    /// be allowed to send it. One that never ends must end the connection, not be
    /// held in memory for as long as the sender keeps sending.
    #[tokio::test]
    async fn a_line_with_no_end_closes_the_connection() {
        let port = daemon().await;
        let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut r, mut w) = s.into_split();
        let sending = tokio::spawn(async move {
            let chunk = vec![b'a'; 64 * 1024];
            let mut sent = 0usize;
            while sent < 2 * dguard::MAX_LINE {
                if w.write_all(&chunk).await.is_err() {
                    break;
                }
                sent += chunk.len();
            }
            w
        });
        let mut buf = [0u8; 4096];
        let closed = loop {
            match tokio::time::timeout(Duration::from_secs(10), r.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break true,
                Ok(Ok(_)) => continue,
                Err(_) => break false,
            }
        };
        drop(sending.await);
        assert!(closed, "the daemon kept reading a line with no end");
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
mod flag_tests {
    use super::*;
    use clap::Parser;

    /// Every flag `voyage scan` takes reaches the daemon, from the command line through
    /// the request the client sends, into what the daemon reads: all but the log level,
    /// which the client applies to what it shows, and the dashboard's poll timeout and
    /// --interactive, which are the client's own. The wordlist's words follow the
    /// request, so it asks for the active part.
    #[test]
    fn every_scan_flag_reaches_the_daemon() {
        let cli = crate::libs::cli_args::Cli::try_parse_from([
            "voyage",
            "scan",
            "example.com",
            "-w",
            "words.txt",
            "--tasks",
            "9",
            "--interval",
            "250",
            "--fresh-start",
            "--disable-passive-enum",
            "--exclude-passive-source",
            crate::scanners::passive_scan::SOURCES[0],
            "--exclude-active-technique",
            crate::scanners::active_scan::TECHNIQUES[0],
            "--http-probing-port",
            "8080",
            "--https-probing-port",
            "8443",
            "--active-user-agent",
            "ua-active",
            "--passive-user-agent",
            "ua-passive",
            "--active-random-user-agent",
            "--resolve-names",
            "--log-level",
            "warn",
        ])
        .unwrap();
        let Some(crate::libs::cli_args::Commands::Scan(args)) = cli.command else {
            panic!("not a scan");
        };
        let request = crate::enum_request(&args, "example.com", !args.wordlist_path.is_empty());
        let params: EnumParams = serde_json::from_value(request).unwrap();
        assert_eq!(params.domain, "example.com");
        assert!(!params.disable_active, "the words follow");
        assert_eq!(params.tasks, 9);
        assert_eq!(params.delay, 250);
        assert!(params.fresh_start);
        assert!(params.disable_passive);
        assert_eq!(
            params.exclude_passive_sources,
            [crate::scanners::passive_scan::SOURCES[0]]
        );
        assert_eq!(
            params.exclude_active_techniques,
            [crate::scanners::active_scan::TECHNIQUES[0]]
        );
        assert_eq!(params.http_probing_ports, [8080]);
        assert_eq!(params.https_probing_ports, [8443]);
        assert_eq!(params.active_user_agent, "ua-active");
        assert_eq!(params.passive_user_agent, "ua-passive");
        assert!(params.active_random_user_agent);
        assert!(params.resolve_names);
        let line = |level: &str| format!(r#"{{"type":"log","log_level":"{level}","message":"m"}}"#);
        assert!(!crate::shown(&line("info"), &args.log_level));
        assert!(crate::shown(&line("warn"), &args.log_level));
        assert!(crate::shown(&line("error"), &args.log_level));
        assert!(crate::shown(
            r#"{"type":"result","subdomain":"a.example.com"}"#,
            &args.log_level
        ));
    }
}
