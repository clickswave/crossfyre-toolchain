//! Ship captured events to the control plane. Batches privacy-safe [`TraceEvent`]s and POSTs them to
//! the same nodeless, workspace-scoped ingest endpoint the desktop tracer uses:
//! `POST {api_url}/api/v1/web-trace/ingest` with `{workflow_id, token, events, ended}`. The app itself
//! is excluded from the VPN, so this egress traffic is never re-captured. reqwest uses rustls (no
//! native-tls) so it cross-compiles to Android.
//!
//! A 401 means the server no longer takes the session's token: the session ended, or whoever armed
//! it was removed from the workspace or lost the role that lets them capture. No later batch under
//! that token can succeed, so from then on nothing is sent, and the app is told through
//! `token_refused` so it can stop and offer a new pairing.

use std::time::Duration;

use cfx_capture::TraceEvent;
use tokio::sync::mpsc::UnboundedReceiver;

const MAX_BATCH: usize = 50;
const FLUSH_EVERY: Duration = Duration::from_secs(2);

/// Drain events until the channel closes (capture stopped), flushing on size or a timer. Sends a
/// final `ended: true` batch so the server can close the trace session.
pub async fn run(
    mut rx: UnboundedReceiver<TraceEvent>,
    api_url: String,
    workflow_id: String,
    token: String,
) {
    let client = client();
    let url = format!("{}/api/v1/web-trace/ingest", api_url.trim_end_matches('/'));
    let mut batch: Vec<TraceEvent> = Vec::new();
    // The sequence number of the newest event in `batch`, so a delivered batch can be marked sent
    // on the requests the Tracer screen lists.
    let mut last_seq = 0u64;
    let mut ticker = tokio::time::interval(FLUSH_EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The server turned the token away. Events are still counted and kept for the screen, but
    // none is sent: under this token every batch would be turned away again.
    let mut refused = false;

    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(e) => {
                    log::info!("event: {} {} ({:?})", e.method, e.url, e.status);
                    crate::stats::inc(&crate::stats::EVENTS);
                    crate::stats::set_last_event(format!("{} {}", e.method, e.url));
                    last_seq = crate::stats::record_event(&e);
                    if refused {
                        continue;
                    }
                    batch.push(e);
                    if batch.len() >= MAX_BATCH {
                        refused = flush(&client, &url, &workflow_id, &token, &mut batch, last_seq, false).await
                            == Shipped::Refused;
                    }
                }
                None => {
                    // Channel closed: capture stopped. Final flush closes the session, unless the
                    // server has already said the session is not one it takes.
                    if !refused {
                        flush(&client, &url, &workflow_id, &token, &mut batch, last_seq, true).await;
                    }
                    return;
                }
            },
            _ = ticker.tick() => {
                if !refused && !batch.is_empty() {
                    refused = flush(&client, &url, &workflow_id, &token, &mut batch, last_seq, false).await
                        == Shipped::Refused;
                }
            }
        }
    }
}

/// The client batches go out on. Every batch carries the session's token in its body, so
/// it follows no redirect: a 307 or 308 would send that body on to wherever it points.
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default()
}

/// What became of one batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shipped {
    Delivered,
    /// Not delivered this time: kept, and sent again with the next batch.
    Kept,
    /// The server no longer takes the token. Dropped, and nothing more is sent.
    Refused,
}

async fn flush(
    client: &reqwest::Client,
    url: &str,
    workflow_id: &str,
    token: &str,
    batch: &mut Vec<TraceEvent>,
    last_seq: u64,
    ended: bool,
) -> Shipped {
    if batch.is_empty() && !ended {
        return Shipped::Delivered;
    }
    // Parts still to send, the next one last. A part the server finds too large is split in two
    // and both halves go back, so one heavy response costs a few extra requests rather than the
    // whole session: a refused batch used to be kept and grown, so every later one was refused
    // too, and nothing captured after it ever arrived.
    let mut parts = vec![std::mem::take(batch)];
    let mut sent = 0u64;
    while let Some(mut part) = parts.pop() {
        // Only the last part closes the session.
        let closing = ended && parts.is_empty();
        let payload = serde_json::json!({
            "workflow_id": workflow_id,
            "token": token,
            "events": &part,
            "ended": closing,
        });
        match client.post(url).json(&payload).send().await {
            Ok(res) if res.status().is_success() => {
                log::info!("ingested {} events (ended={closing})", part.len());
                sent += part.len() as u64;
            }
            Ok(res) if res.status() == reqwest::StatusCode::UNAUTHORIZED => {
                log::warn!("ingest refused the session token: HTTP 401; sending stops");
                crate::stats::inc(&crate::stats::INGEST_REJECTED);
                crate::stats::TOKEN_REFUSED.store(1, std::sync::atomic::Ordering::Relaxed);
                crate::stats::set_last_error(
                    "the server no longer accepts this session's token (HTTP 401)".into(),
                );
                crate::stats::INGEST_SENT.fetch_add(sent, std::sync::atomic::Ordering::Relaxed);
                return Shipped::Refused;
            }
            Ok(res) if res.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE && part.len() > 1 => {
                log::warn!(
                    "ingest: {} events too large together, sending in halves",
                    part.len()
                );
                let back = part.split_off(part.len() / 2);
                parts.push(back);
                parts.push(part);
            }
            Ok(res)
                if res.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE
                    && cut_bodies(&mut part[0]) =>
            {
                log::warn!(
                    "ingest: {} too large alone, sending it without its bodies",
                    part[0].url
                );
                parts.push(part);
            }
            Ok(res) if res.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE => {
                // Too large even with no bodies: its headers alone. Dropped, so it cannot hold
                // up the rest, and counted so the phone says something did not arrive.
                log::warn!(
                    "ingest: dropped {}, too large even without its bodies",
                    part[0].url
                );
                crate::stats::inc(&crate::stats::INGEST_REJECTED);
                crate::stats::set_last_error(
                    "one request was too large to upload, even without its bodies".into(),
                );
            }
            other => {
                match other {
                    Ok(res) => {
                        log::warn!("ingest rejected: HTTP {}", res.status());
                        crate::stats::inc(&crate::stats::INGEST_REJECTED);
                        crate::stats::set_last_error(format!(
                            "server rejected ingest: HTTP {}",
                            res.status()
                        ));
                    }
                    Err(e) => {
                        log::warn!("ingest post failed: {e}");
                        crate::stats::inc(&crate::stats::INGEST_FAILED);
                        crate::stats::set_last_error(format!("ingest send failed: {e}"));
                    }
                }
                // Kept, in capture order, and sent again with the next batch.
                *batch = part
                    .into_iter()
                    .chain(parts.into_iter().rev().flatten())
                    .collect();
                crate::stats::INGEST_SENT.fetch_add(sent, std::sync::atomic::Ordering::Relaxed);
                return Shipped::Kept;
            }
        }
    }
    crate::stats::INGEST_SENT.fetch_add(sent, std::sync::atomic::Ordering::Relaxed);
    crate::stats::mark_sent(last_seq);
    Shipped::Delivered
}

/// Replace an event's bodies with a note of their size, keeping its URL and headers, which are
/// what replaying it needs. False when there was nothing left to cut.
fn cut_bodies(e: &mut TraceEvent) -> bool {
    let mut cut = false;
    for body in [&mut e.req_body, &mut e.resp_body] {
        if let Some(b) = body
            .as_ref()
            .filter(|b| !b.is_empty() && !b.starts_with("[not uploaded: "))
        {
            *body = Some(format!(
                "[not uploaded: {} bytes, over the upload limit]",
                b.len()
            ));
            cut = true;
        }
    }
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn event(i: usize) -> TraceEvent {
        TraceEvent {
            method: "GET".into(),
            url: format!("https://api.example.test/r/{i}"),
            status: Some(200),
            ..Default::default()
        }
    }

    /// Read one HTTP request off `s` and return its body, or None when the peer went away first.
    async fn read_body(s: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let body_at = loop {
            let k = s.read(&mut chunk).await.ok()?;
            if k == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..k]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..body_at]).to_ascii_lowercase();
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while buf.len() < body_at + len {
            let k = s.read(&mut chunk).await.ok()?;
            if k == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..k]);
        }
        Some(buf.split_off(body_at))
    }

    /// An ingest that answers 413 to any request body over `limit` bytes, as crossfyre.io's
    /// did on 2026-11-30, and otherwise takes the batch. Returns the events it took, in order,
    /// and whether a batch carrying `ended: true` arrived.
    async fn limited(
        limit: usize,
    ) -> (
        String,
        Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
        Arc<AtomicUsize>,
    ) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let took = Arc::new(std::sync::Mutex::new(Vec::new()));
        let ended = Arc::new(AtomicUsize::new(0));
        let (t, e) = (Arc::clone(&took), Arc::clone(&ended));
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (t, e) = (Arc::clone(&t), Arc::clone(&e));
                tokio::spawn(async move {
                    let Some(body) = read_body(&mut s).await else {
                        return;
                    };
                    let status = if body.len() > limit {
                        "413 Payload Too Large"
                    } else {
                        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        if v["ended"] == true {
                            e.fetch_add(1, Ordering::SeqCst);
                        }
                        t.lock()
                            .unwrap()
                            .extend(v["events"].as_array().unwrap().iter().cloned());
                        "200 OK"
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                });
            }
        });
        (url, took, ended)
    }

    /// An ingest that turns every batch away as it does a token it no longer takes, and counts
    /// the requests it reads.
    async fn refusing() -> (String, Arc<AtomicUsize>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let n = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&n);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    if read_body(&mut s).await.is_none() {
                        return;
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                    let body = r#"{"status":401,"message":"Invalid session token","errors":[],"data":null}"#;
                    let reply = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                });
            }
        });
        (url, n)
    }

    /// A listener that answers every request with `reply` and counts those it read.
    async fn answering(reply: String) -> (String, Arc<AtomicUsize>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let n = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&n);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                let mut chunk = [0u8; 8192];
                let _ = s.read(&mut chunk).await;
                let _ = s.write_all(reply.as_bytes()).await;
            }
        });
        (url, n)
    }

    /// A batch carries the token in its body, which a followed 307 or 308 sends on to
    /// wherever the answer points.
    #[tokio::test]
    async fn a_batch_does_not_follow_a_redirect() {
        let ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (elsewhere, asked) = answering(ok.to_string()).await;
        for status in ["307 Temporary Redirect", "308 Permanent Redirect"] {
            let (ingest, _) = answering(format!(
                "HTTP/1.1 {status}\r\nLocation: {elsewhere}/collect\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            ))
            .await;
            let res = client()
                .post(format!("{ingest}/api/v1/web-trace/ingest"))
                .json(&serde_json::json!({ "token": "token-1", "events": [] }))
                .send()
                .await
                .unwrap();
            assert!(res.status().is_redirection(), "{status}: {}", res.status());
        }
        assert_eq!(asked.load(Ordering::SeqCst), 0, "a redirect was followed");
    }

    // The counters are process globals, so this holds the lock the other tests that touch them
    // hold. The runtime is this test's own, so nothing else on it waits for the lock.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_token_the_server_turned_away_is_not_sent_again() {
        let _held = crate::stats::TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        crate::stats::reset();
        let (url, asked) = refusing().await;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let shipper = tokio::spawn(run(rx, url, "wf-1".into(), "token-1".into()));
        let many = MAX_BATCH * 2 + 7;
        for i in 0..many {
            tx.send(event(i)).unwrap();
        }
        // Past the flush timer, so a batch left waiting would have gone out again by now.
        tokio::time::sleep(FLUSH_EVERY + Duration::from_millis(700)).await;
        for i in 0..5 {
            tx.send(event(many + i)).unwrap();
        }
        drop(tx);
        tokio::time::timeout(Duration::from_secs(20), shipper)
            .await
            .expect("the shipper ends when capture stops")
            .unwrap();
        // One batch, turned away, and nothing after it: not the next batch, not the timer's, and
        // not the closing one either.
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let s: serde_json::Value = serde_json::from_str(&crate::stats::snapshot_json()).unwrap();
        assert_eq!(s["token_refused"], true, "{s}");
        assert_eq!(s["ingest_sent"], 0, "{s}");
        assert_eq!(s["ingest_rejected"], 1, "{s}");
        // Still counted as captured, so the phone can say what never left it.
        assert_eq!(s["events"], (many + 5) as u64, "{s}");
        assert!(s["last_error"].as_str().unwrap().contains("401"), "{s}");
        crate::stats::reset();
    }

    /// A full-capture event whose response body is `size` bytes.
    fn heavy(i: usize, size: usize) -> TraceEvent {
        TraceEvent {
            full_url: Some(format!("https://api.example.test/r/{i}")),
            req_headers: Some(vec![["authorization".into(), format!("Bearer t-{i}")]]),
            req_body: Some(String::new()),
            resp_headers: Some(vec![]),
            resp_body: Some("x".repeat(size)),
            ..event(i)
        }
    }

    // Measured on 2026-11-30: the first burst after an app signed in went over the server's
    // limit, the refused batch was kept and grew, and nothing captured after it ever arrived.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn a_batch_too_large_for_the_server_is_split_and_nothing_is_lost() {
        let _held = crate::stats::TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        crate::stats::reset();
        let (url, took, ended) = limited(64 * 1024).await;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let shipper = tokio::spawn(run(rx, url, "wf-1".into(), "token-1".into()));
        // A burst of 50 at 4 KB is one batch of about 200 KB, and one event is too big alone.
        for i in 0..MAX_BATCH {
            tx.send(heavy(i, 4 * 1024)).unwrap();
        }
        tx.send(heavy(MAX_BATCH, 200 * 1024)).unwrap();
        tokio::time::sleep(FLUSH_EVERY + Duration::from_millis(700)).await;
        // Captured after the refusal: these must not be held behind it.
        for i in 0..3 {
            tx.send(heavy(MAX_BATCH + 1 + i, 100)).unwrap();
        }
        drop(tx);
        tokio::time::timeout(Duration::from_secs(20), shipper)
            .await
            .expect("the shipper ends when capture stops")
            .unwrap();
        let took = took.lock().unwrap();
        let urls: Vec<&str> = took
            .iter()
            .map(|e| e["full_url"].as_str().unwrap())
            .collect();
        let want: Vec<String> = (0..MAX_BATCH + 4)
            .map(|i| format!("https://api.example.test/r/{i}"))
            .collect();
        assert_eq!(urls, want, "every event arrives once, in order");
        // The one too big alone arrives with its headers, which replay needs, and without the body.
        let big = &took[MAX_BATCH];
        assert_eq!(big["req_headers"][0][1], format!("Bearer t-{MAX_BATCH}"));
        assert!(
            big["resp_body"].as_str().unwrap().len() < 200,
            "{}",
            big["resp_body"]
        );
        assert_eq!(
            ended.load(Ordering::SeqCst),
            1,
            "the session is closed exactly once"
        );
        let s: serde_json::Value = serde_json::from_str(&crate::stats::snapshot_json()).unwrap();
        assert_eq!(s["ingest_sent"], (MAX_BATCH + 4) as u64, "{s}");
        crate::stats::reset();
    }
}
