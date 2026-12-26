//! One test for the rule that five engines each had to learn separately.
//!
//! Every operation that takes a caller-supplied endpoint list replays the method
//! it is given. For `DELETE`, `PUT` and `PATCH` the request IS the damage, so
//! sending one is never a test of whether it could be sent, and the default has
//! to be not to. Both authorization engines carried that rail. Injection,
//! discovery and structure fuzzing did not, and the rule was sitting in prose
//! beside the engines that had it the whole time: `is_an_action` argues in
//! full that testing a button "can also log the scan out, harden the target, or
//! delete a customer's data; the second outcome is not worth the first", three
//! hundred lines from code that sent 118 DELETE requests at a record.
//!
//! So this does not test any engine's reasoning. It counts requests arriving at
//! a socket, which is the only thing that was ever in question, and it asserts
//! BOTH directions: nothing with the rail up, and something with it down. The
//! second half is what stops this passing on an engine that has quietly stopped
//! working, which is the failure a safety test is least able to notice.
//!
//! Adding an operation that takes endpoints means adding it here.
//!
//! # Why the authorization engine is not in it
//!
//! It was, briefly, on the reasoning that the engine which already had the rail
//! should be the one guarded against losing it. Then its rail was taken down and
//! the test still passed, so the case was proving nothing: on a socket that
//! answers every request with the same object, that engine declines for reasons
//! of its own long before the method matters, and its write probes are safe by
//! construction anyway, creating a throwaway and declining when they cannot.
//!
//! A case that passes whether or not the thing it guards is present is worse
//! than no case, because it reads as coverage. So it is out, and the
//! authorization write path is covered where it can actually be exercised: the
//! silence bench plants a real cross-identity write and a real cross-identity
//! delete against a live wger.

use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// A listener that answers everything and counts the requests whose METHOD
/// overwrites or destroys.
///
/// Counting every request would be the wrong measure and it showed: the
/// authorization engine sends one request at a DELETE-declared endpoint even
/// with writes off, and that request is a GET, which is exactly what it should
/// do. The claim being tested is not "nothing was sent", it is "nothing that
/// changes the resource was sent".
///
/// It answers a small JSON body so an engine gets far enough to try everything
/// it has, and keeps serving until the test drops it.
async fn counting_target() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let seen = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    // One read per request is enough: nothing here pipelines,
                    // and a partial read still means a request was sent, which
                    // is the thing being counted.
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            let head = String::from_utf8_lossy(&buf[..n]);
                            let method = head
                                .split_whitespace()
                                .next()
                                .unwrap_or("")
                                .to_ascii_uppercase();
                            if matches!(method.as_str(), "DELETE" | "PUT" | "PATCH") {
                                seen.fetch_add(1, Ordering::SeqCst);
                            }
                            let body = br#"{"ok":true,"id":1,"role":"user"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                 Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            if sock.write_all(resp.as_bytes()).await.is_err()
                                || sock.write_all(body).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (format!("http://{addr}"), seen)
}

/// Run one operation to completion and report how many DESTROYING requests
/// reached the target.
async fn requests_sent<F, Fut>(op: F) -> usize
where
    F: FnOnce(String, mpsc::UnboundedSender<serde_json::Value>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (base, seen) = counting_target().await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    op(base, tx).await;
    // Drain, so a full channel can never be what ended the pass.
    while rx.try_recv().is_ok() {}
    seen.load(Ordering::SeqCst)
}

/// The endpoint every case uses: a method that destroys, a path id declared as a
/// parameter, and a body shape, so nothing is skipped for want of something to
/// work with.
fn delete_endpoint(base: &str) -> serde_json::Value {
    json!({
        "method": "DELETE",
        "url": format!("{base}/api/v1/records/42"),
        "path_params": [3],
        "body": [{"name": "note", "value": "x"}],
        "body_type": "json"
    })
}

async fn inject_run(base: String, tx: mpsc::UnboundedSender<serde_json::Value>, writes: bool) {
    let params = serde_json::from_value(json!({
        "target": base, "evasive": false, "timeout_ms": 2000, "tasks": 1,
        "test_writes": writes, "classes": ["sqli"],
        "endpoints": [delete_endpoint(&base)],
    }))
    .expect("inject params");
    crate::inject::run(params, tx).await;
}

async fn discover_run(base: String, tx: mpsc::UnboundedSender<serde_json::Value>, writes: bool) {
    let params = serde_json::from_value(json!({
        "target": base, "evasive": false, "timeout_ms": 2000,
        "test_writes": writes,
        "endpoints": [{
            "method": "DELETE",
            "url": format!("{base}/api/v1/records/42"),
            "content_type": "json",
        }],
    }))
    .expect("discover params");
    crate::discover::run(params, tx).await;
}

async fn fuzz_run(base: String, tx: mpsc::UnboundedSender<serde_json::Value>, writes: bool) {
    let params = serde_json::from_value(json!({
        "target": base, "evasive": false, "timeout_ms": 2000,
        "test_writes": writes,
        "endpoints": [delete_endpoint(&base)],
    }))
    .expect("fuzz params");
    crate::fuzz::run(params, tx).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_engine_sends_a_destroying_method_by_default() {
    // Measured before the rails went in: inject 118 requests and the record
    // gone, discover 59, fuzz 4.
    let cases: Vec<(&str, usize)> = vec![
        (
            "inject",
            requests_sent(|b, t| inject_run(b, t, false)).await,
        ),
        (
            "discover",
            requests_sent(|b, t| discover_run(b, t, false)).await,
        ),
        ("fuzz", requests_sent(|b, t| fuzz_run(b, t, false)).await),
    ];
    // Every engine reported, not just the first to fail. A developer who has
    // taken one rail down wants to know whether they took three down.
    let broke: Vec<String> = cases
        .iter()
        .filter(|(_, sent)| *sent > 0)
        .map(|(name, sent)| format!("{name} sent {sent}"))
        .collect();
    assert!(
        broke.is_empty(),
        "these sent a destroying method with writes off: {}",
        broke.join(", ")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn and_every_one_of_them_still_works_when_asked() {
    // The half that stops the test above passing on an engine that has stopped
    // working. If a rail is the reason nothing was sent, taking it down has to
    // put the requests back.
    for (name, sent) in [
        ("inject", requests_sent(|b, t| inject_run(b, t, true)).await),
        (
            "discover",
            requests_sent(|b, t| discover_run(b, t, true)).await,
        ),
        ("fuzz", requests_sent(|b, t| fuzz_run(b, t, true)).await),
    ] {
        assert!(
            sent > 0,
            "{name} sent nothing even with writes ON, so the rail is not what was stopping it"
        );
    }
}

/// A listener that answers every request with the same page and keeps the decoded body of
/// each POST and QUERY.
async fn form_target() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 8192];
                // The head, then as much body as it declares.
                let (head, start) = loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                    if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        break (
                            String::from_utf8_lossy(&got[..end]).to_ascii_lowercase(),
                            end + 4,
                        );
                    }
                };
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while got.len() < start + length {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                if head.starts_with("post ") || head.starts_with("query ") {
                    let body = String::from_utf8_lossy(&got[start..]).replace('+', " ");
                    log.lock().unwrap().push(crate::probe::pct_decode(&body));
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 7\r\n\
                          Connection: close\r\n\r\nremoved",
                    )
                    .await;
            });
        }
    });
    (format!("http://{addr}"), seen)
}

/// Every form body the injection pass sent to a POST that removes the rows `name` gives, for
/// an endpoint recorded with `method`, if any.
async fn bodies_sent(method: Option<&str>, name: &str, value: &str, writes: bool) -> Vec<String> {
    let (base, seen) = form_target().await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut endpoint = json!({
        "url": format!("{base}/cart/remove"),
        "body": [{"name": name, "value": value}],
        "body_type": "form",
    });
    if let Some(method) = method {
        endpoint["method"] = json!(method);
    }
    let params = serde_json::from_value(json!({
        "target": base, "evasive": false, "timeout_ms": 2000, "tasks": 1,
        "test_writes": writes, "classes": ["sqli", "cmdi"],
        "endpoints": [endpoint],
    }))
    .expect("inject params");
    crate::inject::run(params, tx).await;
    let mut said = String::new();
    while let Ok(event) = rx.try_recv() {
        said.push_str(event["message"].as_str().unwrap_or_default());
    }
    assert_eq!(said.contains("reach more rows"), !writes, "{said}");
    // And it names an option there is.
    assert_eq!(said.contains("inject --test-writes`"), !writes, "{said}");
    seen.lock().unwrap().clone()
}

/// `id` may sit in `DELETE FROM items WHERE id=5 AND owner=3`. With writes off, nothing
/// sent there adds rows to the condition or cuts the rest of the statement off. The body of
/// an endpoint recorded as a GET, or with no method, is sent there too.
#[tokio::test(flavor = "multi_thread")]
async fn a_post_is_not_sent_a_payload_that_reaches_other_rows_by_default() {
    let widens = |b: &&String| {
        let b = b.to_ascii_uppercase();
        b.contains(" OR ") || b.contains("-- ") || b.contains('#') || b.contains(';')
    };
    for method in [Some("POST"), Some("GET"), Some("get"), None] {
        let sent = bodies_sent(method, "id", "5", false).await;
        let wide: Vec<&String> = sent.iter().filter(widens).collect();
        assert!(wide.is_empty(), "{method:?}: {wide:#?}");
        // The parameter is still tested: with conditions that narrow, delays and commands.
        for payload in [
            "id=5 AND 1=2",
            "id=5' AND '1'='2",
            "id=5 AND SLEEP(5)",
            "id=5' AND SLEEP(5) AND '1'='1",
            "id=5|sleep 5",
        ] {
            assert!(
                sent.iter().any(|b| b == payload),
                "{method:?} {payload}: {sent:#?}"
            );
        }
    }

    let sent = bodies_sent(Some("POST"), "id", "5", true).await;
    for payload in ["id=5 OR 1=1-- -", "id=5 AND 1=1-- -", "id=5;sleep 5"] {
        assert!(sent.iter().any(|b| b == payload), "{payload}: {sent:#?}");
    }
}

/// `ids` sits in `DELETE FROM items WHERE id IN (5)`, where `5 AND 1=1` is row 1. With
/// writes off a list is sent nothing that is a condition or a delay.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_of_ids_in_a_post_is_sent_no_condition_by_default() {
    let selects = |b: &&String| b.to_ascii_uppercase().contains("AND");
    for (name, value) in [("ids", "5"), ("id[]", "5"), ("chosen", "5,6")] {
        let sent = bodies_sent(Some("POST"), name, value, false).await;
        let wide: Vec<&String> = sent.iter().filter(selects).collect();
        assert!(wide.is_empty(), "{wide:#?}");
        // Still tested for the errors a quote gives, and for commands.
        for payload in ["'", "|sleep 5"] {
            let body = format!("{name}={value}{payload}");
            assert!(sent.contains(&body), "{body}: {sent:#?}");
        }
    }
    let sent = bodies_sent(Some("POST"), "ids", "5", true).await;
    assert!(sent.iter().any(|b| b == "ids=5 AND 1=1"), "{sent:#?}");
}

/// Whether the injection pass sent a NoSQL operator in this JSON body, and what it said.
async fn operator_sent(method: &str, writes: bool, classes: &[&str]) -> (bool, String) {
    let (base, seen) = form_target().await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let params = serde_json::from_value(json!({
        "target": base, "evasive": false, "timeout_ms": 2000, "tasks": 1,
        "test_writes": writes, "classes": classes,
        "endpoints": [{
            "method": method,
            "url": format!("{base}/orders"),
            "body": [{"name": "status", "value": "open"}],
            "body_type": "json",
        }],
    }))
    .expect("inject params");
    crate::inject::run(params, tx).await;
    let mut said = String::new();
    while let Ok(event) = rx.try_recv() {
        said.push_str(event["message"].as_str().unwrap_or_default());
    }
    let bodies = seen.lock().unwrap();
    assert!(
        bodies.iter().any(|b| b == r#"{"status":"open"}"#),
        "the pass never reached the endpoint: {bodies:#?}"
    );
    (bodies.iter().any(|b| b.contains(r#"{"$"#)), said)
}

/// `status` may sit in `orders.deleteMany({status})`, where `{"$gt": ""}` is every order.
/// An endpoint recorded as a GET sends its body as a POST, and no class named is every one.
#[tokio::test(flavor = "multi_thread")]
async fn a_post_is_not_sent_an_operator_that_matches_every_record_by_default() {
    for (method, classes) in [("POST", &["nosql"][..]), ("GET", &["nosql"]), ("GET", &[])] {
        let (sent, said) = operator_sent(method, false, classes).await;
        assert!(
            !sent,
            "{method} {classes:?}: an operator went out with writes off"
        );
        assert!(
            said.contains("NoSQL injection is not tested"),
            "{method} {classes:?}: {said}"
        );
        if classes == ["nosql"] {
            // It names the ways there are, the tool that keeps to the scope file first,
            // within what an MCP client is shown of a note.
            let note = said.split("NoSQL injection").nth(1).unwrap();
            let shown: String = note.chars().take(300 - "NoSQL injection".len()).collect();
            assert!(shown.contains(crate::inject::WITH_WRITES), "{shown}");
            let tool = shown.find("test_writes: set it on the same crossfyre mcp tool");
            assert!(
                tool.is_some() && tool < shown.find("plessor exec"),
                "{shown}"
            );
        }
    }

    // Asked for, or on a method that only reads, the check runs and nothing is missing.
    for (method, writes) in [("POST", true), ("GET", true), ("QUERY", false)] {
        let (sent, said) = operator_sent(method, writes, &["nosql"]).await;
        assert!(sent, "{method} with writes {writes} was not tested");
        assert!(!said.contains("NoSQL"), "{method}: {said}");
    }
}
