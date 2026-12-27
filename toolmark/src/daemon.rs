use crate::fingerprint::{self, FpParams};
use crate::knowledge::{Knowledge, Known};
use crate::libs::toolmark_db::ToolmarkDb;
use cfx_db::scans::Status;
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// Top-level request over the TCP connection (newline-delimited JSON).
#[derive(Debug, Deserialize)]
struct DaemonRequest {
    operation: String,
    #[serde(flatten)]
    params: Value,
    /// From the egress wrapper, never from the request's own fields.
    #[serde(skip)]
    egress: transport::Egress,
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

pub async fn run(
    port: u16,
    gate: dguard::Gate,
    db: ToolmarkDb,
    dir: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr = dguard::bind_addr(port);
    // Bound before the data is read: `crossfyre update` takes a refused connection for a
    // daemon that is yet to read it, and a reload sent meanwhile waits here to be answered.
    let listener = TcpListener::bind(addr).await?;
    dguard::announce("Toolmark", addr);
    dguard::exit_when_idle("toolmark");
    eprintln!("[toolmark] {}", cfx_pacing::load().say());

    // What `crossfyre update` put in the toolchain directory, or what is compiled in.
    let knowledge = std::sync::Arc::new(Knowledge::load(dir));
    eprintln!("[toolmark] {}", knowledge.now().said());

    loop {
        let (stream, addr) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let gate_clone = gate.clone();
        let db = db.clone();
        let knowledge = knowledge.clone();
        dguard::spawn_busy(async move {
            if let Err(e) = handle_connection(stream, gate_clone, db, knowledge).await {
                eprintln!("Connection error from {addr}: {e}");
            }
        });
    }
}

async fn handle_connection(
    stream: TcpStream,
    gate: dguard::Gate,
    db: ToolmarkDb,
    knowledge: std::sync::Arc<Knowledge>,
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
            Ok(r) => r,
            Err(message) => {
                write_line(
                    &mut writer,
                    &serde_json::json!({"type": "error", "message": message}),
                )
                .await?;
                continue;
            }
        };

        match req.operation.as_str() {
            "fingerprint" => {
                eprintln!("[toolmark] fingerprint: {}", cfx_pacing::load().say());
                let known = knowledge.now();
                let to = Client {
                    writer: &mut writer,
                    lines: &mut lines,
                    gate: &gate,
                };
                handle_fingerprint(req.params, req.egress, to, &db, known).await?;
                return Ok(());
            }
            // Non-HTTP service identification: what is really listening on a
            // port, and whether it lets anyone in.
            "services" => {
                eprintln!("[toolmark] services: {}", cfx_pacing::load().say());
                let known = knowledge.now();
                let to = Client {
                    writer: &mut writer,
                    lines: &mut lines,
                    gate: &gate,
                };
                handle_services(req.params, req.egress, to, &db, known).await?;
                return Ok(());
            }
            // The scans this daemon keeps, the latest first, one as it was kept, and what
            // they found, oldest first.
            "scans" => write_line(&mut writer, &db.scans().await).await?,
            // What every scan that kept a count of its requests sent, for a request budget.
            "sent" => {
                let after = req.params["after"].as_str();
                write_line(
                    &mut writer,
                    &cfx_db::scans::answer_sent(db.pool(), after).await,
                )
                .await?
            }
            "scan_info" => {
                let id = req.params["id"].as_str().unwrap_or_default();
                write_line(
                    &mut writer,
                    &cfx_db::found::answer_scan(db.pool(), id).await,
                )
                .await?
            }
            "finding" => {
                let id = req.params["id"].as_i64().unwrap_or(0);
                write_line(
                    &mut writer,
                    &cfx_db::found::answer_finding(db.pool(), id).await,
                )
                .await?
            }
            "findings" => {
                let answer = cfx_db::found::answer_findings(
                    db.pool(),
                    req.params["scan"].as_str(),
                    req.params["after"].as_i64(),
                    req.params["limit"].as_i64().unwrap_or(200),
                )
                .await;
                write_line(&mut writer, &answer).await?
            }
            // What it knows runs where.
            "inventory" => {
                let answer = crate::inventory::with_leads(
                    db.inventory().await,
                    &knowledge.now(),
                    &db.answered().await,
                );
                write_line(&mut writer, &answer).await?
            }
            // What a plessor scan's templates said of the leads it was given for one host,
            // written back by the client that gave them.
            "lead_answers" => {
                let reply =
                    match serde_json::from_value::<cfx_cve::inventory::AnswersBack>(req.params) {
                        Ok(asked) => match db
                            .answer_leads(&asked.host, asked.port, &asked.scan, &asked.answers)
                            .await
                        {
                            Ok(kept) => serde_json::json!({"status": "completed", "kept": kept}),
                            Err(e) => serde_json::json!({"status": "error",
                            "message": format!("could not keep the answers: {e}")}),
                        },
                        Err(e) => serde_json::json!({"status": "error",
                        "message": format!("Invalid lead_answers: {e}")}),
                    };
                write_line(&mut writer, &reply).await?;
            }
            // Read the pack and the CVE dataset in the toolchain directory again, as
            // `crossfyre update` asks after it writes new ones. A scan running goes on
            // with what it started with.
            "reload" => {
                let reply = match knowledge.reload().await {
                    Ok(said) => serde_json::json!({"status": "completed", "message": said}),
                    Err(why) => serde_json::json!({"status": "error", "message": why}),
                };
                write_line(&mut writer, &reply).await?;
            }
            // The signatures and CVE data it has now, over the pages and products it
            // kept, and nothing sent.
            "rematch" => {
                let to = Client {
                    writer: &mut writer,
                    lines: &mut lines,
                    gate: &gate,
                };
                handle_rematch(to, &db, knowledge.now()).await?;
                return Ok(());
            }
            "resume" => {
                write_line(
                    &mut writer,
                    &serde_json::json!({
                        "type": "error",
                        "message": crate::libs::toolmark_db::NOTHING_TO_TAKE_UP,
                    }),
                )
                .await?;
            }
            "db_reset" | "purge" => {
                let done = match req.operation.as_str() {
                    "db_reset" => {
                        cfx_db::scans::reset(db.pool(), &crate::libs::toolmark_db::ENGINE)
                            .await
                            .map(|()| "All tables truncated.".to_string())
                            .map_err(|e| format!("DB reset failed: {e}"))
                    }
                    _ => cfx_db::scans::purge_operation(db.pool(), &req.params).await,
                };
                let reply = match done {
                    Ok(message) => serde_json::json!({"status": "completed", "message": message}),
                    Err(message) => serde_json::json!({"status": "error", "message": message}),
                };
                write_line(&mut writer, &reply).await?;
            }
            // What this daemon honours beyond the original protocol. A caller that
            // must not run on a daemon that would ignore an option asks first, and an
            // older daemon answers `Unknown operation` before anything is sent. The
            // connection stays open for the operation that follows.
            "capabilities" => {
                write_line(
                    &mut writer,
                    &serde_json::json!({
                        "type": "capabilities",
                        "fingerprint": ["resolve", "block_internal", "rate_cap", "targets", "scope", "allow_private"],
                        // The version of the egress wrapper this daemon reads.
                        "egress": transport::WIRE_VERSION,
                        // Which pacing this daemon runs: `module <version>`, or `baseline (<why>)`.
                        "pacing": cfx_pacing::load().label(),
                        // Which process answers, for the client that started it.
                        "pid": std::process::id(),
                    }),
                )
                .await?;
            }
            other => {
                write_line(
                    &mut writer,
                    &serde_json::json!({
                        "type": "error",
                        "message": format!("Unknown operation: {}", other),
                    }),
                )
                .await?;
            }
        }
    }

    Ok(())
}

/// The `rate_cap` a request names, as every engine reads one.
fn rate_cap(params: &Value) -> Result<Option<transport::limit::Cap>, String> {
    transport::limit::Cap::from_request(params.get("rate_cap"))
}

/// The client an operation answers: where its events go, and the lines it sends after
/// the request, one of which can cancel it.
struct Client<'a> {
    writer: &'a mut OwnedWriteHalf,
    lines: &'a mut dguard::Lines<BufReader<OwnedReadHalf>>,
    gate: &'a dguard::Gate,
}

async fn handle_fingerprint(
    params: Value,
    egress: transport::Egress,
    to: Client<'_>,
    db: &ToolmarkDb,
    known: std::sync::Arc<Known>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let fp: FpParams = match serde_json::from_value(params.clone()) {
        Ok(p) => FpParams { egress, ..p },
        Err(e) => {
            write_line(
                to.writer,
                &serde_json::json!({
                    "type": "error",
                    "message": format!("Invalid fingerprint params: {}", e),
                }),
            )
            .await?;
            return Ok(());
        }
    };

    // Hard limits per host, `{"per_second": n, "parallel": n, "hosts": [entry]}`, held
    // over every request the fingerprint sends, follow-up paths and favicon included.
    let held = match rate_cap(&params) {
        Ok(cap) => cap.map(transport::limit::hold),
        Err(message) => {
            write_line(
                to.writer,
                &serde_json::json!({"type": "error", "message": message}),
            )
            .await?;
            return Ok(());
        }
    };
    // A list is kept as a scan of every target it names, as `services` keeps its own.
    let target = if fp.targets.is_empty() {
        fp.target.clone()
    } else {
        fp.targets.join(", ")
    };
    let scan = db.start("fingerprint", &target, &params).await;
    let observer = std::sync::Arc::new(db.observer(scan.as_ref(), &params));
    let (tx, rx) = mpsc::unbounded_channel::<Value>();
    let sends = held.as_ref().map(transport::limit::Held::sends);
    let op = dguard::spawn_busy(async move {
        let _held = held;
        fingerprint::run(fp, tx, observer, known).await;
    });
    forward(op, rx, to, db, scan, sends).await
}

/// Run the signatures toolmark has now over the pages it kept, and keep what is new as
/// a fingerprint's findings are kept.
async fn handle_rematch(
    to: Client<'_>,
    db: &ToolmarkDb,
    known: std::sync::Arc<Known>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let scan = db
        .start("rematch", "the pages toolmark kept", &serde_json::json!({}))
        .await;
    let (tx, rx) = mpsc::unbounded_channel::<Value>();
    let kept = db.clone();
    let op = dguard::spawn_busy(async move {
        crate::rematch::run(&kept, &known, tx).await;
    });
    forward(op, rx, to, db, scan, None).await
}

/// Whether `line` asks for the operation running to stop, from a client the gate allows.
fn is_cancel(line: &str, gate: &dguard::Gate) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
        return false;
    };
    v.get("operation").and_then(|o| o.as_str()) == Some("cancel")
        && gate.allows(v.get("token").and_then(|t| t.as_str()))
}

/// Write the events of scan `op` as they come, and keep what they found. The scan is
/// kept to its end, after a caller that went away too. A `{"operation":"cancel"}` line
/// from the client stops it, kept as stopped, and is answered with
/// `{"type":"done","cancelled":true}`; the `ack` says `"cancellable": true` so a client
/// can tell. The end of the client's input does not stop it, since a client that pipes
/// a request in closes its side once the request is written.
async fn forward(
    op: tokio::task::JoinHandle<()>,
    mut rx: mpsc::UnboundedReceiver<Value>,
    to: Client<'_>,
    db: &ToolmarkDb,
    scan: Option<cfx_db::scans::Running>,
    sends: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (out, mut written) = mpsc::unbounded_channel::<Value>();
    let keeping = db.clone();
    let stop = op.abort_handle();
    let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asked = std::sync::Arc::clone(&stopped);
    dguard::spawn_busy(async move {
        let id = scan.as_ref().map(|s| s.id.clone());
        // What the scan found, said and how far it got, as every engine keeps it, beside
        // the inventory toolmark keeps of its own.
        let inventory = keeping.clone();
        let mut keeper = cfx_db::found::Keeper::new(keeping.pool(), id.as_deref())
            .counting(sends)
            .with_own(Box::new(move |ev| {
                let (inventory, ev) = (inventory.clone(), ev.clone());
                Box::pin(async move { inventory.event(&ev).await })
            }));
        while let Some(mut ev) = rx.recv().await {
            keeper.event(&ev).await;
            // The ack names the scan it is kept as, for a client to read it back by.
            if ev["type"] == "ack" {
                ev["cancellable"] = Value::Bool(true);
                if let Some(id) = &id {
                    ev["scan"] = Value::String(id.clone());
                }
            }
            let _ = out.send(ev);
        }
        let ended = match op.await {
            Ok(()) => Status::Completed,
            Err(_) if asked.load(std::sync::atomic::Ordering::SeqCst) => Status::Stopped,
            Err(_) => Status::Failed,
        };
        // The client's answer ends with `out`, once the scan is let go, but does not wait for
        // a database that is away or slow.
        let _out = keeper.flush().await.then_some(out);
        keeper.end().await;
        keeping.finish(scan, ended).await;
    });
    let Client {
        writer,
        lines,
        gate,
    } = to;
    let mut reading = true;
    let mut ended = false;
    loop {
        tokio::select! {
            ev = written.recv() => match ev {
                Some(ev) => {
                    ended |= ev["type"] == "done";
                    write_line(writer, &ev).await?;
                }
                None => break,
            },
            line = lines.next_line(), if reading => match line {
                Ok(Some(l)) => {
                    if is_cancel(&l, gate) {
                        stopped.store(true, std::sync::atomic::Ordering::SeqCst);
                        stop.abort();
                    }
                }
                Ok(None) | Err(_) => reading = false,
            },
        }
    }
    if stopped.load(std::sync::atomic::Ordering::SeqCst) && !ended {
        write_line(
            writer,
            &serde_json::json!({"type": "done", "cancelled": true}),
        )
        .await?;
    }
    Ok(())
}

async fn handle_services(
    params: Value,
    egress: transport::Egress,
    to: Client<'_>,
    db: &ToolmarkDb,
    known: std::sync::Arc<Known>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let sp: crate::services::SvcParams = match serde_json::from_value(params.clone()) {
        Ok(p) => crate::services::SvcParams { egress, ..p },
        Err(e) => {
            write_line(
                to.writer,
                &serde_json::json!({
                    "type": "error",
                    "message": format!("Invalid services params: {}", e),
                }),
            )
            .await?;
            return Ok(());
        }
    };

    let scan = db.start("services", &sp.targets.join(", "), &params).await;
    let (tx, rx) = mpsc::unbounded_channel::<Value>();
    let op = dguard::spawn_busy(async move {
        crate::services::run(sp, tx, known).await;
    });
    forward(op, rx, to, db, scan, None).await
}

/// Send `v` to the client, made safe to leave the engine (see
/// [`cfx_db::scans::safe_stream`]): the node relays it to Cloud as it is.
async fn write_line(
    writer: &mut OwnedWriteHalf,
    v: &Value,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut s = serde_json::to_string(&cfx_db::scans::safe_stream(v))?;
    s.push('\n');
    writer.write_all(s.as_bytes()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The options a caller that fences toolmark's traffic relies on, counted at a
    //! socket.
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, Lines};
    use tokio::net::tcp::OwnedReadHalf;

    /// `reload`, as `crossfyre update` sends it after it writes new data, reads the
    /// toolchain directory again and says what toolmark knows now.
    #[tokio::test]
    async fn reload_is_answered_with_what_is_known_now() {
        let dport = daemon().await;
        let stream = TcpStream::connect(("127.0.0.1", dport))
            .await
            .expect("connect");
        let (reader, mut writer) = stream.into_split();
        writer
            .write_all(b"{\"operation\":\"reload\"}\n")
            .await
            .expect("send");
        let mut lines = BufReader::new(reader).lines();
        let line = lines.next_line().await.expect("read").expect("an answer");
        let answer: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(answer["status"], "completed", "{answer}");
        assert_eq!(
            answer["message"],
            Knowledge::load(None).now().said(),
            "{answer}"
        );
    }

    /// A reload sent while the daemon still reads the data it starts with is not refused,
    /// and is answered once that is done. The pack is a pipe here, which holds the daemon
    /// at reading it.
    #[cfg(unix)]
    #[test]
    fn a_reload_waits_for_a_daemon_that_is_still_starting() {
        use std::io::{BufRead, Write};
        let dir = tempfile::tempdir().expect("a directory");
        let pack = cfx_pack::path_in(dir.path());
        std::fs::create_dir_all(pack.parent().unwrap()).expect("its folder");
        let made = std::process::Command::new("mkfifo").arg(&pack).status();
        assert!(made.expect("mkfifo").success());
        let free = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = free.local_addr().expect("addr").port();
        drop(free);
        let of_the_daemon = dir.path().to_path_buf();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("a runtime");
            let _ = runtime.block_on(async {
                let db = ToolmarkDb::unconnected();
                super::run(port, dguard::Gate::default(), db, Some(&of_the_daemon))
                    .await
                    .map_err(|e| eprintln!("{e}"))
            });
        });

        // Opens when the daemon has the other end open.
        let held = std::fs::File::options()
            .write(true)
            .open(&pack)
            .expect("the pipe");
        let mut asked = std::net::TcpStream::connect(("127.0.0.1", port))
            .expect("a daemon that reads its data takes connections");
        asked
            .set_read_timeout(Some(Duration::from_secs(60)))
            .expect("a time limit");
        asked
            .write_all(b"{\"operation\":\"reload\"}\n")
            .expect("send");
        std::fs::remove_file(&pack).expect("the pack goes");
        drop(held);
        let mut line = String::new();
        std::io::BufReader::new(asked)
            .read_line(&mut line)
            .expect("an answer");
        let answer: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(answer["status"], "completed", "{answer}");
    }

    /// An answer that is not one of the three is refused before anything is written, so
    /// no client can keep a lead as "not exploitable".
    #[tokio::test]
    async fn lead_answers_take_only_the_three_answers() {
        let dport = daemon().await;
        let stream = TcpStream::connect(("127.0.0.1", dport))
            .await
            .expect("connect");
        let (reader, mut writer) = stream.into_split();
        let ask = serde_json::json!({"operation": "lead_answers", "response": "instant",
            "host": "app.test", "port": 80, "scan": "s1",
            "answers": [{"cve": "CVE-2021-41773", "product": "Apache HTTP Server",
                         "answer": "not exploitable"}]});
        writer
            .write_all(format!("{ask}\n").as_bytes())
            .await
            .expect("send");
        let mut lines = BufReader::new(reader).lines();
        let line = lines.next_line().await.expect("read").expect("an answer");
        let answer: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(answer["status"], "error", "{answer}");
        assert!(
            answer["message"]
                .as_str()
                .unwrap()
                .starts_with("Invalid lead_answers"),
            "{answer}"
        );
    }

    /// A page that answers every request and counts them.
    async fn target() -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let seen = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        seen.fetch_add(1, Ordering::SeqCst);
                        let body = b"<html><head><title>pinned</title></head></html>";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                             Content-Length: {}\r\n\r\n",
                            body.len()
                        );
                        if sock.write_all(head.as_bytes()).await.is_err()
                            || sock.write_all(body).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    async fn daemon() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    ToolmarkDb::unconnected(),
                    std::sync::Arc::new(Knowledge::load(None)),
                ));
            }
        });
        port
    }

    async fn next_event(lines: &mut Lines<BufReader<OwnedReadHalf>>) -> Option<Value> {
        loop {
            let l = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
                .await
                .ok()?
                .ok()??;
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                return Some(v);
            }
        }
    }

    /// Ask for the capabilities, then send `op` on the same connection, and read
    /// everything up to `done`.
    async fn ask_then_run(dport: u16, op: Value) -> (Value, Vec<Value>) {
        let stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        w.write_all(b"{\"operation\":\"capabilities\"}\n")
            .await
            .unwrap();
        let caps = next_event(&mut lines).await.expect("an answer");
        let mut line = op.to_string();
        line.push('\n');
        w.write_all(line.as_bytes()).await.unwrap();
        let mut events = Vec::new();
        while let Some(ev) = next_event(&mut lines).await {
            let done = ev["type"] == "done";
            events.push(ev);
            if done {
                break;
            }
        }
        (caps, events)
    }

    /// A page that names itself as nginx with a version, answers with a session cookie of
    /// its own, and keeps each request it was sent.
    async fn recording_page() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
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
                        let body = b"<html><head><title>x</title></head><body>ok</body></html>";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\
                             Set-Cookie: sid=page-secret-3; Path=/\r\n\
                             Content-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        if sock.write_all(head.as_bytes()).await.is_err()
                            || sock.write_all(body).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    /// A page on `ip` that names itself as nginx, and when each request to it arrived.
    async fn timed_page(
        ip: &str,
    ) -> (
        u16,
        Arc<std::sync::Mutex<Vec<(std::time::Instant, String)>>>,
    ) {
        let listener = TcpListener::bind((ip, 0)).await.expect("bind");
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
                        let said = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                        kept.lock().unwrap().push((std::time::Instant::now(), said));
                        let body = b"<html><head><title>x</title></head><body>ok</body></html>";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\
                             Content-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        if sock.write_all(head.as_bytes()).await.is_err()
                            || sock.write_all(body).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    /// Every request a fingerprint sends, the landing page, the paths it asks after and
    /// the favicon, keeps to a rate cap, and one place at a time is enough for it to end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fingerprint_keeps_to_its_rate_cap() {
        let (tport, seen) = timed_page("127.0.0.17").await;
        let dport = daemon().await;
        let (caps, events) = ask_then_run(
            dport,
            serde_json::json!({
                "operation": "fingerprint",
                "target": format!("http://127.0.0.17:{tport}/"),
                "evasive": false,
                "rate_cap": {"per_second": 4, "parallel": 1, "hosts": ["127.0.0.17"],
                             "headers": {"X-Research": "r-1"}},
            }),
        )
        .await;
        assert!(
            caps["fingerprint"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o == "rate_cap"),
            "{caps}"
        );
        assert_eq!(events.last().unwrap()["type"], "done", "{events:?}");
        let kept = seen.lock().unwrap().clone();
        assert!(
            kept.iter().all(|(_, s)| s.contains("x-research: r-1")),
            "{kept:?}"
        );
        let mut at: Vec<std::time::Instant> = kept.iter().map(|(t, _)| *t).collect();
        assert!(at.len() >= 2, "only {} requests", at.len());
        at.sort();
        spaced(&at, Duration::from_millis(250));
    }

    /// The service records of `events`, by the target each describes.
    fn services(events: &[Value]) -> Vec<&Value> {
        events
            .iter()
            .filter(|e| e["type"] == "finding" && e["data"]["type"] == "service")
            .map(|e| &e["data"])
            .collect()
    }

    /// A list is fingerprinted one target at a time: every request to one is sent before
    /// the next is sent anything, and the requests of the whole run keep to the rate cap.
    /// Each target ends in a service record of its own. The cap names each page's port,
    /// so no other test's requests to 127.0.0.1 are held to it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_list_is_fingerprinted_one_target_at_a_time_within_its_cap() {
        let mut pages = Vec::new();
        for _ in 0..3 {
            pages.push(timed_page("127.0.0.1").await);
        }
        let urls: Vec<String> = pages
            .iter()
            .map(|(p, _)| format!("http://127.0.0.1:{p}/"))
            .collect();
        let held: Vec<String> = pages
            .iter()
            .map(|(p, _)| format!("127.0.0.1:{p}"))
            .collect();
        let dport = daemon().await;
        let (caps, events) = ask_then_run(
            dport,
            serde_json::json!({
                "operation": "fingerprint",
                "targets": urls,
                "evasive": false,
                "rate_cap": {"per_second": 4, "parallel": 1, "hosts": held},
            }),
        )
        .await;
        assert!(
            caps["fingerprint"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o == "targets"),
            "{caps}"
        );
        assert_eq!(events.last().unwrap()["type"], "done", "{events:?}");
        let ack = events.iter().find(|e| e["type"] == "ack").expect("an ack");
        assert_eq!(ack["total"], 3, "{ack}");
        let described: Vec<&str> = services(&events)
            .iter()
            .map(|s| s["target"].as_str().unwrap())
            .collect();
        assert_eq!(described, urls, "{events:?}");
        let last = events
            .iter()
            .rev()
            .find(|e| e["type"] == "progress")
            .expect("progress");
        assert_eq!(
            (last["processed"].as_u64(), last["total"].as_u64()),
            (Some(3), Some(3))
        );

        let spans: Vec<(std::time::Instant, std::time::Instant)> = pages
            .iter()
            .map(|(_, seen)| {
                let at: Vec<std::time::Instant> =
                    seen.lock().unwrap().iter().map(|(t, _)| *t).collect();
                (*at.iter().min().unwrap(), *at.iter().max().unwrap())
            })
            .collect();
        for w in spans.windows(2) {
            assert!(w[0].1 < w[1].0, "two targets were sent requests at once");
        }
        let mut at: Vec<std::time::Instant> = pages
            .iter()
            .flat_map(|(_, seen)| {
                seen.lock()
                    .unwrap()
                    .iter()
                    .map(|(t, _)| *t)
                    .collect::<Vec<_>>()
            })
            .collect();
        at.sort();
        // The rate across the run. Not the gap between any two: one request can spend
        // longer on its connection than the next and arrive closer to it than a step.
        let every = Duration::from_millis(250);
        let span = *at.last().unwrap() - at[0];
        let least = every * (at.len() as u32 - 1) - every / 2;
        assert!(
            span >= least,
            "{} requests in {span:?}, under {least:?}",
            at.len()
        );
    }

    /// A port on 127.0.0.1 that answers no new connection, refused or taken, as a gateway
    /// that drops connections from outside does, with what keeps it so. On Linux a listener
    /// that never takes a connection, its queue full, drops the next one's SYN; macOS drops
    /// it at a socket that is bound and not listening.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn dropping_port() -> (u16, Vec<Box<dyn std::any::Any + Send>>) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = socket.local_addr().unwrap().port();
        if cfg!(target_os = "macos") {
            return (port, vec![Box::new(socket)]);
        }
        let listener = socket.listen(1).unwrap();
        let mut held: Vec<Box<dyn std::any::Any + Send>> = vec![Box::new(listener)];
        for _ in 0..64 {
            let connect = TcpStream::connect(("127.0.0.1", port));
            match tokio::time::timeout(Duration::from_millis(300), connect).await {
                Ok(Ok(s)) => held.push(Box::new(s)),
                Ok(Err(e)) => panic!("the full listener refused a connection: {e}"),
                Err(_) => return (port, held),
            }
        }
        panic!("the listener's queue never filled");
    }

    /// A target that drops connections is skipped once a connection to it has not been
    /// made within the connect check's two seconds, not after the request's own timeout,
    /// and the list goes on to the next.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_target_that_drops_connections_is_skipped_at_the_connect_check() {
        let (dropping, _held) = dropping_port().await;
        let (live, _) = timed_page("127.0.0.1").await;
        let dport = daemon().await;
        let (gone, up) = (
            format!("http://127.0.0.1:{dropping}/"),
            format!("http://127.0.0.1:{live}/"),
        );
        let started = std::time::Instant::now();
        let (_, events) = ask_then_run(
            dport,
            serde_json::json!({
                "operation": "fingerprint",
                "targets": [gone, up],
                "evasive": false,
                "timeout_ms": 8000,
            }),
        )
        .await;
        let took = started.elapsed();
        let skipped = events
            .iter()
            .find(|e| e["data"]["type"] == "unreachable")
            .unwrap_or_else(|| panic!("nothing was skipped: {events:?}"));
        assert_eq!(skipped["data"]["target"], gone, "{skipped}");
        assert_eq!(skipped["data"]["reason"], "timed_out", "{skipped}");
        let described: Vec<&str> = services(&events)
            .iter()
            .map(|s| s["target"].as_str().unwrap())
            .collect();
        assert_eq!(described, [up.as_str()], "{events:?}");
        assert!(
            took < Duration::from_secs(6),
            "the list took {took:?}, as long as a request's own timeout"
        );
    }

    /// A `cancel` line stops a list where it is: the daemon answers it with a cancelled
    /// `done`, and the targets after the one it was on are never sent anything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_list_stops_when_it_is_cancelled() {
        // Takes each connection and reads it, and never answers.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sport = silent.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((mut s, _)) = silent.accept().await {
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await;
                held.push(s);
            }
        });
        let (next, seen) = timed_page("127.0.0.1").await;
        let dport = daemon().await;
        let stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        let op = serde_json::json!({
            "operation": "fingerprint",
            "targets": [format!("http://127.0.0.1:{sport}/"), format!("http://127.0.0.1:{next}/")],
            "evasive": false,
            "timeout_ms": 8000,
        });
        w.write_all(format!("{op}\n").as_bytes()).await.unwrap();
        let ack = next_event(&mut lines).await.expect("an ack");
        assert_eq!(ack["type"], "ack", "{ack}");
        assert_eq!(ack["cancellable"], true, "{ack}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        w.write_all(b"{\"operation\":\"cancel\"}\n").await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                match next_event(&mut lines).await {
                    Some(ev) if ev["type"] == "done" => return ev,
                    Some(_) => continue,
                    None => panic!("the connection ended without a done"),
                }
            }
        })
        .await
        .expect("no done within 4 s of the cancel");
        assert_eq!(ended["cancelled"], true, "{ended}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            seen.lock().unwrap().is_empty(),
            "the next target was sent requests"
        );
    }

    /// A cap that cannot be kept stops the fingerprint before anything is sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fingerprint_with_a_cap_that_cannot_be_kept_sends_nothing() {
        let (tport, seen) = timed_page("127.0.0.18").await;
        let dport = daemon().await;
        let (_, events) = ask_then_run(
            dport,
            serde_json::json!({
                "operation": "fingerprint",
                "target": format!("http://127.0.0.18:{tport}/"),
                "rate_cap": {"per_second": 4, "parallel": 1},
            }),
        )
        .await;
        assert_eq!(events[0]["type"], "error", "{events:?}");
        assert!(seen.lock().unwrap().is_empty());
    }

    /// Arrival times, sorted, of requests a cap let go `every` apart. The cap spaces
    /// them where they leave, and one can then spend longer on its connection than
    /// the next, so two may arrive a little closer than `every`. What has to hold is
    /// the rate across the run, which that jitter moves by at most half a step at its
    /// ends, and that no two arrive anywhere near together.
    fn spaced<T: Copy + Ord + std::ops::Sub<Output = std::time::Duration>>(
        at: &[T],
        every: std::time::Duration,
    ) {
        let span = *at.last().unwrap() - at[0];
        let least = every * (at.len() as u32 - 1) - every / 2;
        assert!(
            span >= least,
            "{} requests in {span:?}, under {least:?}",
            at.len()
        );
        let closest = at.windows(2).map(|w| w[1] - w[0]).min().unwrap();
        assert!(closest >= every * 2 / 5, "two requests {closest:?} apart");
    }

    /// A fingerprint of a target with a secret in its query, sent with a credential
    /// header, reaches the target with both, and nothing that comes out carries either,
    /// nor the session cookie the target gave.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fingerprint_sends_no_secret_out() {
        let (tport, seen) = recording_page().await;
        let dport = daemon().await;
        let (_, events) = ask_then_run(
            dport,
            serde_json::json!({
                "operation": "fingerprint",
                "target": format!("http://127.0.0.1:{tport}/?token=tm-secret-1&x=1"),
                "evasive": false,
                "auth": {"headers": {"X-Api-Key": "tm-secret-2"}, "cookies": ""},
            }),
        )
        .await;
        let sent = seen.lock().unwrap().join("\n");
        for secret in ["tm-secret-1", "tm-secret-2"] {
            assert!(sent.contains(secret), "the target was never sent {secret}");
        }
        assert!(
            events
                .iter()
                .any(|e| e["type"] == "finding" && e["data"]["name"] == "Nginx"),
            "nginx was not found: {events:?}"
        );
        let out = serde_json::to_string(&events).unwrap();
        for secret in ["tm-secret-1", "tm-secret-2", "page-secret-3"] {
            assert!(!out.contains(secret), "{secret} went out: {out}");
        }
    }

    /// What a fingerprint found is kept as every engine keeps it, beside the inventory, and
    /// the `findings` and `scan_info` answers give it back. The pages it read are kept with
    /// their bodies, as the daemon's token on the request is no credential of the scan's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_fingerprint_is_kept_and_read_back() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::toolmark_db::ENGINE).await;
        let db = ToolmarkDb::new(scratch.pool.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dport = listener.local_addr().expect("addr").port();
        let serving = db.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    serving.clone(),
                    std::sync::Arc::new(Knowledge::load(None)),
                ));
            }
        });
        let (tport, _) = recording_page().await;
        let (_, events) = ask_then_run(
            dport,
            serde_json::json!({"operation": "fingerprint",
                "target": format!("http://127.0.0.1:{tport}/"), "evasive": false,
                "token": "the daemon's own"}),
        )
        .await;
        let answer = |op: Value| async move {
            let stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
            let (r, mut w) = stream.into_split();
            w.write_all(format!("{op}\n").as_bytes()).await.unwrap();
            let line = BufReader::new(r)
                .lines()
                .next_line()
                .await
                .unwrap()
                .unwrap();
            serde_json::from_str::<Value>(&line).unwrap()
        };
        let found = answer(serde_json::json!({"operation": "findings"})).await;
        let rows = found["findings"].as_array().expect("rows");
        let nginx = rows
            .iter()
            .find(|r| r["data"]["name"] == "Nginx")
            .unwrap_or_else(|| panic!("{found}"));
        assert_eq!(nginx["kind"], "technology");
        let ack = events.iter().find(|e| e["type"] == "ack").expect("an ack");
        assert_eq!(
            ack["scan"], nginx["scan"],
            "the ack names the scan it is kept as"
        );
        // The scan is finished as its last event goes out, so it may be a moment after.
        let mut scan = Value::Null;
        for _ in 0..50 {
            scan = answer(serde_json::json!({"operation": "scan_info", "id": nginx["scan"]})).await;
            if scan["scan"]["status"] == "completed" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(scan["scan"]["status"], "completed", "{scan}");
        assert_eq!(scan["scan"]["findings"], rows.len(), "{scan}");
        let bodies: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM observations WHERE body_length > 0 AND body IS NOT NULL",
        )
        .fetch_one(&scratch.pool)
        .await
        .unwrap();
        assert!(bodies > 0, "no page's body was kept to be matched again");
        scratch.done().await;
    }

    /// What a scan finds is passed on while the database is away, and a cancel is answered,
    /// and once the database is back the products are in the inventory, whether the scan
    /// ended or was cancelled.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn the_inventory_is_written_once_the_database_is_back() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::toolmark_db::ENGINE).await;
        let kept = ToolmarkDb::new(scratch.pool.clone());
        for (host, cancelled) in [("ended.test", false), ("cancelled.test", true)] {
            let params = serde_json::json!({"target": host});
            let scan = kept.start("fingerprint", host, &params).await;
            let id = scan.as_ref().expect("kept").id.clone();
            // A pool with its one connection taken gets none, as while the server is away.
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .connect_lazy_with((*scratch.pool.connect_options()).clone());
            let held = pool.acquire().await.unwrap();
            let db = ToolmarkDb::new(pool);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let to = listener.local_addr().unwrap();
            let (client, served) = tokio::join!(TcpStream::connect(to), listener.accept());
            tokio::spawn(async move {
                let (reader, mut writer) = served.unwrap().0.into_split();
                let mut lines = dguard::Lines::new(BufReader::new(reader));
                let (tx, rx) = mpsc::unbounded_channel();
                let op = tokio::spawn(async move {
                    for n in 0..10 {
                        let found = serde_json::json!({"type": "finding", "data": {
                            "type": "technology", "host": host, "port": 443, "scheme": "https",
                            "name": format!("Product {n}"), "version": "1", "evidence": []}});
                        tx.send(found).unwrap();
                    }
                    if cancelled {
                        std::future::pending::<()>().await;
                    }
                    tx.send(serde_json::json!({"type": "done"})).unwrap();
                });
                let gate = dguard::Gate::default();
                let to = Client {
                    writer: &mut writer,
                    lines: &mut lines,
                    gate: &gate,
                };
                let _ = forward(op, rx, to, &db, scan, None).await;
            });
            let (reader, mut writer) = client.unwrap().into_split();
            let mut said = BufReader::new(reader).lines();
            let all = async {
                for _ in 0..10 {
                    let line = said.next_line().await.unwrap().unwrap();
                    assert!(line.contains("Product"), "{line}");
                }
                if cancelled {
                    let ask = b"{\"operation\":\"cancel\"}\n";
                    writer.write_all(ask).await.unwrap();
                }
                said.next_line().await.unwrap().unwrap()
            };
            let last = tokio::time::timeout(Duration::from_secs(12), all)
                .await
                .expect("all of it while the database is away");
            assert!(last.contains("done"), "{last}");
            assert_eq!(last.contains("cancelled"), cancelled, "{last}");
            drop(held);
            let mut status = String::new();
            for _ in 0..100 {
                status = sqlx::query_scalar("SELECT status FROM scans WHERE id = $1")
                    .bind(&id)
                    .fetch_one(&scratch.pool)
                    .await
                    .unwrap();
                if status != "running" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(status, if cancelled { "stopped" } else { "completed" });
            for (table, of) in [
                ("findings WHERE scan_id = $1", id.as_str()),
                ("inventory WHERE host = $1", host),
            ] {
                let rows: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
                    .bind(of)
                    .fetch_one(&scratch.pool)
                    .await
                    .unwrap();
                assert_eq!(rows, 10, "{host}: {table}");
            }
        }
        scratch.done().await;
    }

    /// A capped fingerprint keeps on its row how many requests its cap let through, which
    /// is what the target was sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_capped_fingerprint_keeps_its_request_count_on_its_row() {
        let scratch = cfx_db::testing::Scratch::new(&crate::libs::toolmark_db::ENGINE).await;
        let db = ToolmarkDb::new(scratch.pool.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dport = listener.local_addr().expect("addr").port();
        let serving = db.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    serving.clone(),
                    std::sync::Arc::new(Knowledge::load(None)),
                ));
            }
        });
        let (tport, seen) = recording_page().await;
        let (_, events) = ask_then_run(
            dport,
            serde_json::json!({"operation": "fingerprint",
                "target": format!("http://127.0.0.1:{tport}/"), "evasive": false,
                "rate_cap": {"per_second": 50, "parallel": 2,
                             "hosts": [format!("127.0.0.1:{tport}")]}}),
        )
        .await;
        let ack = events.iter().find(|e| e["type"] == "ack").expect("an ack");
        let id = ack["scan"].as_str().expect("the scan id").to_string();
        let answer = |op: Value| async move {
            let stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
            let (r, mut w) = stream.into_split();
            w.write_all(format!("{op}\n").as_bytes()).await.unwrap();
            let line = BufReader::new(r)
                .lines()
                .next_line()
                .await
                .unwrap()
                .unwrap();
            serde_json::from_str::<Value>(&line).unwrap()
        };
        let mut row = Value::Null;
        for _ in 0..50 {
            let scans = answer(serde_json::json!({"operation": "scans"})).await;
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
        let sent = seen
            .lock()
            .unwrap()
            .join("")
            .matches(" HTTP/1.1\r\n")
            .count();
        assert!(sent >= 1, "the target was sent nothing");
        assert_eq!(row["progress"]["requests"], sent, "{row}");
        // The same count is in what the daemon answers a request budget with.
        let said = answer(serde_json::json!({"operation": "sent"})).await;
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pinned_name_is_fetched_at_the_pinned_address() {
        let (tport, seen) = target().await;
        let dport = daemon().await;
        // `.invalid` never resolves, so a request that arrives came through the pin.
        let (caps, events) = ask_then_run(
            dport,
            serde_json::json!({
                "operation": "fingerprint",
                "target": format!("http://pinned.invalid:{tport}/"),
                "evasive": false,
                "follow_redirects": false,
                "block_internal": true,
                "resolve": [["pinned.invalid", format!("127.0.0.1:{tport}")]],
            }),
        )
        .await;
        assert_eq!(caps["type"], "capabilities", "{caps}");
        // Which pacing runs, as the engine said it when it started.
        assert_eq!(caps["pacing"], cfx_pacing::load().label().as_str());
        for want in ["resolve", "block_internal", "scope"] {
            assert!(
                caps["fingerprint"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == want)),
                "{caps}"
            );
        }
        assert!(seen.load(Ordering::SeqCst) > 0, "the pin was not used");
        let service = events
            .iter()
            .find(|e| e["data"]["type"] == "service")
            .unwrap_or_else(|| panic!("no service record: {events:?}"));
        assert_eq!(service["data"]["title"], "pinned");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn block_internal_refuses_a_name_that_resolves_to_loopback() {
        let (tport, seen) = target().await;
        let dport = daemon().await;
        let (_, events) = ask_then_run(
            dport,
            serde_json::json!({
                "operation": "fingerprint",
                "target": format!("http://localhost:{tport}/"),
                "evasive": false,
                "follow_redirects": false,
                "block_internal": true,
            }),
        )
        .await;
        assert_eq!(seen.load(Ordering::SeqCst), 0, "{events:?}");
        assert!(events.iter().any(|e| e["type"] == "error"), "{events:?}");
    }

    // -----------------------------------------------------------------------
    // The egress wrapper. The fixture sits behind a recording SOCKS5 proxy; every
    // connection it accepts has to be one the proxy opened, so a connection made
    // around the proxy shows up as the difference.

    use cfx_tunnel::recorder::{Fixture, Recorder, to_loopback};

    fn wrapped(inner: Value, egress: Value) -> Value {
        dguard::wrap_egress(&inner, &egress)
    }

    fn through(proxy: &Recorder) -> Value {
        serde_json::json!({"v": 1, "proxy": proxy.url()})
    }

    /// Send `op` and read everything up to `done`, an error, or the end.
    async fn run(dport: u16, op: Value) -> Vec<Value> {
        let stream = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        let mut line = op.to_string();
        line.push('\n');
        w.write_all(line.as_bytes()).await.unwrap();
        let mut events = Vec::new();
        while let Some(ev) = next_event(&mut lines).await {
            let last =
                ["done", "error", "capabilities"].contains(&ev["type"].as_str().unwrap_or(""));
            events.push(ev);
            if last {
                break;
            }
        }
        events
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
    async fn a_wrapped_fingerprint_reaches_the_target_only_through_the_proxy() {
        let fx = Fixture::http(
            "text/html",
            "<html><head><title>proxied</title></head></html>".into(),
        )
        .await;
        let proxy = Recorder::start(to_loopback).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "fingerprint",
            "target": fx.base(),
            "evasive": false,
        });
        let events = run(dport, wrapped(op, through(&proxy))).await;
        let service = events
            .iter()
            .find(|e| e["data"]["type"] == "service")
            .unwrap_or_else(|| panic!("no service record: {events:?}"));
        assert_eq!(service["data"]["title"], "proxied");
        assert_all_through(&fx, &proxy, &events);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrapped_service_probes_reach_the_target_only_through_the_proxy() {
        let fx = Fixture::banner(b"SSH-2.0-OpenSSH_9.6\r\n").await;
        let proxy = Recorder::start(to_loopback).await;
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "services",
            "targets": [format!("127.0.0.1:{}", fx.port)],
            "timeout_ms": 2000,
        });
        let events = run(dport, wrapped(op, through(&proxy))).await;
        let service = events
            .iter()
            .find(|e| e["type"] == "service")
            .unwrap_or_else(|| panic!("no service record: {events:?}"));
        assert_eq!(service["service"], "ssh", "{service}");
        assert_all_through(&fx, &proxy, &events);
    }

    /// A port that refuses every connection for the rest of this test process. A socket is
    /// bound to it and never listens, so no other test is given the port, and no connect can
    /// be given it as its own end and meet itself, as one to a freed port can, and then wait
    /// forever. macOS drops a connection to such a socket unanswered, so there the port is the
    /// local end of a connection to a listener of its own instead.
    fn closed_port() -> u16 {
        static HELD: std::sync::Mutex<Vec<Box<dyn std::any::Any + Send>>> =
            std::sync::Mutex::new(Vec::new());
        #[cfg(not(target_os = "macos"))]
        let (port, held): (u16, Box<dyn std::any::Any + Send>) = {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
            (socket.local_addr().unwrap().port(), Box::new(socket))
        };
        #[cfg(target_os = "macos")]
        let (port, held): (u16, Box<dyn std::any::Any + Send>) = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let near = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (far, _) = l.accept().unwrap();
            (near.local_addr().unwrap().port(), Box::new((near, far)))
        };
        HELD.lock().unwrap().push(held);
        port
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dead_proxy_fails_the_fingerprint_and_nothing_goes_direct() {
        let fx = Fixture::http("text/html", "ok".into()).await;
        let port = closed_port();
        let dport = daemon().await;
        let op = serde_json::json!({
            "operation": "fingerprint",
            "target": fx.base(),
            "evasive": false,
            "favicon": false,
        });
        let egress =
            serde_json::json!({"v": 1, "proxy": format!("socks5h://u:p@127.0.0.1:{port}")});
        let events = run(dport, wrapped(op, egress)).await;
        assert!(
            !events.iter().any(|e| e["data"]["type"] == "service"),
            "{events:?}"
        );
        assert_eq!(
            fx.connections(),
            0,
            "the fingerprint went around a dead proxy"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wrapped_op_with_an_unknown_egress_version_is_refused_unsent() {
        let fx = Fixture::http("text/html", "ok".into()).await;
        let dport = daemon().await;
        let op = serde_json::json!({"operation": "fingerprint", "target": fx.base()});
        let events = run(
            dport,
            wrapped(op, serde_json::json!({"v": 2, "proxy": null})),
        )
        .await;
        assert_eq!(events[0]["type"], "error", "{events:?}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(fx.connections(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrapped_capabilities_name_the_egress_version() {
        let dport = daemon().await;
        let events = run(
            dport,
            wrapped(
                serde_json::json!({"operation": "capabilities"}),
                serde_json::json!({"v": 1, "proxy": null}),
            ),
        )
        .await;
        assert_eq!(events[0]["type"], "capabilities", "{events:?}");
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
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(handle_connection(
                    stream,
                    dguard::Gate::default(),
                    ToolmarkDb::unconnected(),
                    std::sync::Arc::new(Knowledge::load(None)),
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
