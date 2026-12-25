//! The captured requests of a `crossfyre trace` on their way to the control plane.
//!
//! What the server has not taken stays in a queue and goes in capture order. An upload that
//! fails is made again at the next flush. The server reads no upload over 8 MiB, so a batch is
//! bounded by its size, one it still finds too large goes in halves, and a request too large
//! on its own goes without its bodies. What cannot be delivered is said.

use super::trace::{TraceConfig, TraceEvent};
use crate::api::SendApi;
use std::collections::VecDeque;
use std::time::Duration;

/// Most bytes in one upload, unless a single request is larger, and most requests.
const BATCH_BYTES: usize = 4 * 1024 * 1024;
const BATCH_EVENTS: usize = 500;

/// The largest request sent whole: what the server reads, less room for what goes around it.
/// A larger one is not tried first, since a server that stops reading an upload half way is
/// not told from a connection that failed.
const EVENT_BYTES: usize = 8 * 1024 * 1024 - 64 * 1024;

/// Most bytes waiting while the server cannot be reached.
const HELD_BYTES: usize = 256 * 1024 * 1024;

/// How long one upload may take, and the short one that closes the session.
const UPLOAD_WITHIN: Duration = Duration::from_secs(120);
const CLOSE_WITHIN: Duration = Duration::from_secs(10);

/// How often what is left is tried as a trace ends, and the wait in between.
const LAST_TRIES: usize = 3;
const LAST_WAIT: Duration = Duration::from_secs(2);

/// How a body left out of an upload starts. The dashboard finds such requests by it.
const CUT_MARK: &str = "[not uploaded: ";

/// One request waiting, with its size as JSON.
struct Held {
    event: TraceEvent,
    size: usize,
}

impl Held {
    fn new(event: TraceEvent) -> Self {
        let size = size_of(&event);
        Self { event, size }
    }

    /// Put a note of its size and of `why` in place of each body, keeping the URL and the
    /// headers, which are what replaying the request needs. False when there was none to cut.
    fn cut(&mut self, why: &str) -> bool {
        let mut cut = false;
        for body in [&mut self.event.req_body, &mut self.event.resp_body] {
            if let Some(b) = body.as_mut().filter(|b| b.len() > 256) {
                *b = format!("{CUT_MARK}{} bytes, {why}]", b.len());
                cut = true;
            }
        }
        if cut {
            self.size = size_of(&self.event);
        }
        cut
    }
}

fn size_of(event: &TraceEvent) -> usize {
    serde_json::to_vec(event).map_or(0, |json| json.len())
}

/// Why the server did not take an upload.
enum Refusal {
    /// 413.
    TooLarge,
    /// 401: the session has ended, or whoever started it may no longer capture.
    Ended(String),
    /// Refused in a way that sending it again cannot change.
    Denied(String),
    /// Not taken this time.
    Failed(String),
}

/// One upload. `ended` on the last closes the session.
#[derive(serde::Serialize)]
struct Upload<'a> {
    workflow_id: &'a str,
    token: &'a str,
    events: &'a [&'a TraceEvent],
    ended: bool,
}

pub struct Outbox {
    client: reqwest::Client,
    url: String,
    workflow_id: String,
    token: String,
    /// How many waiting requests are sent without waiting for the timer.
    batch: usize,
    held_max: usize,
    queue: VecDeque<Held>,
    /// The size of all of `queue`.
    bytes: usize,
    /// The last upload failed. Until one gets through, only the timer tries again.
    waiting: bool,
    /// The server no longer takes this session. Nothing more is sent.
    over: bool,
    /// Requests the server took, those it never will, and those that went without bodies.
    sent: usize,
    lost: usize,
    cut: usize,
}

impl Outbox {
    pub fn new(cfg: &TraceConfig) -> Self {
        Self {
            client: crate::api::builder()
                .connect_timeout(CLOSE_WITHIN)
                .build()
                .expect("the API client builds"),
            url: format!(
                "{}/api/v1/web-trace/ingest",
                cfg.api_url.trim_end_matches('/')
            ),
            workflow_id: cfg.workflow_id.clone(),
            token: cfg.token.clone(),
            batch: cfg.batch_size.max(1),
            held_max: HELD_BYTES,
            queue: VecDeque::new(),
            bytes: 0,
            waiting: false,
            over: false,
            sent: 0,
            lost: 0,
            cut: 0,
        }
    }

    /// Take a captured request, and send what waits when there is enough of it.
    pub async fn push(&mut self, event: TraceEvent) {
        if self.over {
            self.lost += 1;
            return;
        }
        let mut held = Held::new(event);
        if held.size > EVENT_BYTES && held.cut("over the upload limit") {
            self.cut += 1;
        }
        self.bytes += held.size;
        self.queue.push_back(held);
        self.make_room();
        let enough = self.queue.len() >= self.batch || self.bytes >= BATCH_BYTES;
        if enough && !self.waiting {
            self.flush().await;
        }
    }

    /// Keep what waits within its limit: the bodies of the oldest requests go first, then the
    /// oldest requests.
    fn make_room(&mut self) {
        for held in &mut self.queue {
            if self.bytes <= self.held_max {
                return;
            }
            self.bytes -= held.size;
            if held.cut("left out while the server could not be reached") {
                self.cut += 1;
            }
            self.bytes += held.size;
        }
        while self.bytes > self.held_max {
            self.pop(1);
            self.lost += 1;
        }
    }

    fn pop(&mut self, n: usize) {
        for held in self.queue.drain(..n) {
            self.bytes -= held.size;
        }
    }

    /// Send everything that waits, unless an upload fails: then the rest stays for the next
    /// flush.
    pub async fn flush(&mut self) {
        let mut most = BATCH_EVENTS;
        while !self.queue.is_empty() {
            let mut size = 0;
            let batch: Vec<&TraceEvent> = self
                .queue
                .iter()
                .take(most)
                .take_while(|held| {
                    size += held.size;
                    size <= BATCH_BYTES || size == held.size
                })
                .map(|held| &held.event)
                .collect();
            let n = batch.len();
            let answer = self.post(&batch, false).await;
            let failed = matches!(answer, Err(Refusal::Failed(_)));
            match answer {
                Ok(taken) => {
                    self.pop(n);
                    self.sent += taken;
                    most = BATCH_EVENTS;
                    print!("\r  captured {} endpoints", self.sent);
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
                Err(Refusal::TooLarge) if n > 1 => most = n / 2,
                Err(Refusal::TooLarge) => {
                    let first = &mut self.queue[0];
                    self.bytes -= first.size;
                    let cut = first.cut("over the upload limit");
                    self.bytes += first.size;
                    if cut {
                        self.cut += 1;
                    } else {
                        self.pop(1);
                        self.lost += 1;
                    }
                }
                Err(Refusal::Denied(why)) => {
                    eprintln!("\n  Crossfyre refused {n} captured requests: {why}");
                    self.pop(n);
                    self.lost += n;
                }
                Err(Refusal::Ended(why)) => {
                    eprintln!(
                        "\n  Crossfyre no longer takes this session: {why}. Nothing captured from here on is sent."
                    );
                    self.over = true;
                    self.lost += self.queue.len();
                    self.pop(self.queue.len());
                }
                Err(Refusal::Failed(why)) => {
                    if !self.waiting {
                        eprintln!(
                            "\n  could not send the captured requests to Crossfyre: {why}. They are kept and sent again."
                        );
                    }
                }
            }
            self.waiting = failed;
            if failed {
                return;
            }
        }
    }

    /// Send what is left and close the session, trying a few times and until a Ctrl-C, and say
    /// what did not arrive. Gives how many requests the server took.
    pub async fn finish(mut self) -> usize {
        tokio::select! {
            _ = self.send_the_last() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        self.lost += self.queue.len();
        if self.cut > 0 {
            eprintln!(
                "\n  {} captured requests lost their bodies, which were too large to send or to keep",
                self.cut
            );
        }
        if self.lost > 0 {
            eprintln!(
                "\n  {} captured requests did not reach Crossfyre",
                self.lost
            );
        }
        self.sent
    }

    async fn send_the_last(&mut self) {
        for left in (0..LAST_TRIES).rev() {
            self.flush().await;
            if self.over {
                return;
            }
            if self.queue.is_empty() || left == 0 {
                match self.post(&[], true).await {
                    Ok(_) => return,
                    Err(_) if left > 0 => {}
                    Err(Refusal::Ended(why) | Refusal::Denied(why) | Refusal::Failed(why)) => {
                        eprintln!("\n  could not tell Crossfyre that the session ended: {why}")
                    }
                    Err(Refusal::TooLarge) => {}
                }
            }
            if left > 0 {
                tokio::time::sleep(LAST_WAIT).await;
            }
        }
    }

    /// One upload to the ingest endpoint. Gives how many requests the server took.
    async fn post(&self, events: &[&TraceEvent], ended: bool) -> Result<usize, Refusal> {
        let upload = Upload {
            workflow_id: &self.workflow_id,
            token: &self.token,
            events,
            ended,
        };
        let res = self
            .client
            .post(&self.url)
            .timeout(if ended { CLOSE_WITHIN } else { UPLOAD_WITHIN })
            .json(&upload)
            .send_api()
            .await
            .map_err(|e| Refusal::Failed(e.to_string()))?;
        let status = res.status();
        let body: serde_json::Value = res.json().await.unwrap_or_default();
        if status.is_success() {
            return Ok(body["data"]["accepted"].as_u64().unwrap_or(0) as usize);
        }
        let why = match body["message"].as_str() {
            Some(message) => message.to_string(),
            None => format!("it answered {status}"),
        };
        Err(match status.as_u16() {
            413 => Refusal::TooLarge,
            401 => Refusal::Ended(why),
            408 | 429 => Refusal::Failed(why),
            400..=499 => Refusal::Denied(why),
            _ => Refusal::Failed(why),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// What an ingest was sent: the size of each upload it read, the events it took, and how
    /// often it was told that the session ended.
    #[derive(Default)]
    struct Seen {
        uploads: Vec<usize>,
        took: Vec<serde_json::Value>,
        ended: usize,
    }

    /// An ingest that answers each upload with the status `answer` gives for its number, from
    /// 0, and its size, and takes the events of those it answers with 200.
    async fn ingest(
        answer: impl Fn(usize, usize) -> u16 + Send + 'static,
    ) -> (String, Arc<Mutex<Seen>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut chunk = vec![0u8; 256 * 1024];
                let body = loop {
                    let n = stream.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let len: usize = String::from_utf8_lossy(&buf[..at])
                        .to_ascii_lowercase()
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                        .unwrap();
                    while buf.len() < at + 4 + len {
                        let n = stream.read(&mut chunk).await.unwrap();
                        assert_ne!(n, 0, "the upload was cut off");
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    break Some(buf.split_off(at + 4));
                };
                let Some(body) = body else { continue };
                let reply = {
                    let mut log = log.lock().unwrap();
                    let status = answer(log.uploads.len(), body.len());
                    log.uploads.push(body.len());
                    let mut taken = 0;
                    if status == 200 {
                        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let events = body["events"].as_array().unwrap();
                        taken = events.len();
                        log.took.extend(events.iter().cloned());
                        log.ended += usize::from(body["ended"] == true);
                    }
                    let body = format!(r#"{{"message":"said","data":{{"accepted":{taken}}}}}"#);
                    format!(
                        "HTTP/1.1 {status} x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });
        (url, seen)
    }

    fn outbox(api_url: String) -> Outbox {
        Outbox::new(&TraceConfig {
            api_url,
            workflow_id: "wf-1".into(),
            token: "token-1".into(),
            method: Default::default(),
            proxy_port: 0,
            interface: "any".into(),
            browser: None,
            host_filter: None,
            batch_size: 25,
            flush_secs: 5,
            seed_credentials: false,
        })
    }

    /// Request `n`, captured in full with a response body of `size` bytes.
    fn event(n: usize, size: usize) -> TraceEvent {
        TraceEvent {
            method: "GET".into(),
            url: format!("https://site.example/{n}"),
            status: Some(200),
            req_headers: Some(vec![["authorization".into(), format!("Bearer {n}")]]),
            resp_body: Some("x".repeat(size)),
            ..Default::default()
        }
    }

    fn urls(seen: &Mutex<Seen>) -> Vec<String> {
        let seen = seen.lock().unwrap();
        seen.took
            .iter()
            .map(|e| {
                e["url"]
                    .as_str()
                    .unwrap()
                    .replace("https://site.example/", "")
            })
            .collect()
    }

    fn numbers(n: std::ops::Range<usize>) -> Vec<String> {
        n.map(|n| n.to_string()).collect()
    }

    /// Ten large pages are fewer than a batch and more than the server reads at once. They
    /// go in uploads it reads, and one too large for any goes without its bodies.
    #[tokio::test]
    async fn large_requests_go_in_uploads_the_server_reads() {
        const READS: usize = 8 * 1024 * 1024;
        let (url, seen) = ingest(|_, size| if size > READS { 413 } else { 200 }).await;
        let mut outbox = outbox(url);
        outbox.waiting = true; // Nothing goes before the timer.
        for n in 0..10 {
            outbox.push(event(n, 1024 * 1024)).await;
        }
        outbox.push(event(10, 9 * 1024 * 1024)).await;
        outbox.push(event(11, 10)).await;
        outbox.flush().await;
        assert_eq!(urls(&seen), numbers(0..12), "each arrives once, in order");
        let seen = seen.lock().unwrap();
        assert!(
            seen.uploads.iter().all(|size| *size <= READS),
            "{:?}",
            seen.uploads
        );
        let large = &seen.took[10];
        assert_eq!(large["req_headers"][0][1], "Bearer 10");
        assert_eq!(
            large["resp_body"],
            "[not uploaded: 9437184 bytes, over the upload limit]"
        );
        assert_eq!((outbox.sent, outbox.lost, outbox.cut), (12, 0, 1));
        assert_eq!((outbox.queue.len(), outbox.bytes), (0, 0));
    }

    /// A server that reads less than this expects still gets everything: in halves, the one
    /// too large on its own without its bodies, and one too large even so not at all. The
    /// session is closed once.
    #[tokio::test]
    async fn an_upload_refused_as_too_large_goes_in_halves() {
        let (url, seen) = ingest(|_, size| if size > 64 * 1024 { 413 } else { 200 }).await;
        let mut outbox = outbox(url);
        for n in 0..24 {
            outbox.push(event(n, 4 * 1024)).await;
        }
        outbox.push(event(24, 200 * 1024)).await;
        let mut wide = event(25, 10);
        wide.url = "x".repeat(100 * 1024);
        outbox.push(wide).await;
        outbox.flush().await;
        assert_eq!((outbox.lost, outbox.cut), (1, 1));
        assert_eq!(outbox.finish().await, 25);
        assert_eq!(urls(&seen), numbers(0..25));
        assert_eq!(seen.lock().unwrap().ended, 1);
    }

    /// Uploads that fail for a moment, on the network, at the server or for being too many in
    /// a minute, lose nothing, and are not made again for each request captured meanwhile.
    #[tokio::test]
    async fn an_upload_that_failed_is_made_again_with_what_came_since() {
        for status in [502, 429] {
            let (url, seen) = ingest(move |n, _| if n == 0 { status } else { 200 }).await;
            let mut outbox = outbox(url);
            for n in 0..60 {
                outbox.push(event(n, 10)).await;
            }
            assert_eq!(seen.lock().unwrap().uploads.len(), 1);
            assert_eq!(outbox.queue.len(), 60);
            outbox.flush().await;
            assert_eq!(urls(&seen), numbers(0..60), "{status}");
            assert_eq!(outbox.finish().await, 60);
        }
        let mut outbox = outbox("http://127.0.0.1:1".into());
        outbox.push(event(0, 10)).await;
        outbox.flush().await;
        assert_eq!((outbox.queue.len(), outbox.lost), (1, 0));
    }

    /// The end of a trace waits out a short failure, and closes the session after it.
    #[tokio::test]
    async fn the_last_requests_wait_out_a_short_failure() {
        let (url, seen) = ingest(|n, _| if n == 0 { 502 } else { 200 }).await;
        let mut outbox = outbox(url);
        outbox.push(event(0, 10)).await;
        assert_eq!(outbox.finish().await, 1);
        assert_eq!(urls(&seen), numbers(0..1));
        assert_eq!(seen.lock().unwrap().ended, 1);
    }

    /// One upload the server refuses for what is in it does not hold up those after it, and
    /// nothing more goes to a session the server no longer takes.
    #[tokio::test]
    async fn an_upload_refused_for_good_is_not_made_again() {
        let (url, seen) = ingest(|n, _| if n == 0 { 400 } else { 200 }).await;
        let mut refused = outbox(url);
        for n in 0..26 {
            refused.push(event(n, 10)).await;
        }
        refused.flush().await;
        assert_eq!(urls(&seen), numbers(25..26));
        assert_eq!((refused.sent, refused.lost), (1, 25));

        let (url, seen) = ingest(|_, _| 401).await;
        let mut ended = outbox(url);
        for n in 0..60 {
            ended.push(event(n, 10)).await;
        }
        ended.flush().await;
        assert_eq!(ended.lost, 60);
        assert_eq!(ended.finish().await, 0);
        assert_eq!(seen.lock().unwrap().uploads.len(), 1);
    }

    /// What waits is bounded: the oldest requests lose their bodies first, and then go.
    #[tokio::test]
    async fn what_waits_for_the_server_is_bounded() {
        let mut outbox = outbox("http://127.0.0.1:1".into());
        outbox.waiting = true;
        outbox.held_max = 20_000;
        for n in 0..10 {
            outbox.push(event(n, 4_000)).await;
            assert!(outbox.bytes <= 20_000, "{} bytes", outbox.bytes);
        }
        assert_eq!((outbox.queue.len(), outbox.lost), (10, 0));
        assert!(outbox.cut > 0);
        let last = outbox.queue[9].event.resp_body.as_ref().unwrap();
        assert_eq!(last.len(), 4_000, "the newest is whole");
        for n in 10..300 {
            outbox.push(event(n, 4_000)).await;
            assert!(outbox.bytes <= 20_000, "{} bytes", outbox.bytes);
        }
        assert!(outbox.lost > 0);
        assert_eq!(outbox.queue.len() + outbox.lost, 300);
        let size: usize = outbox.queue.iter().map(|held| held.size).sum();
        assert_eq!(outbox.bytes, size);
        assert!(
            outbox.queue[0]
                .event
                .url
                .ends_with(&outbox.lost.to_string())
        );
    }
}
