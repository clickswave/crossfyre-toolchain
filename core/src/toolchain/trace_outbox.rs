//! The captured requests of a `crossfyre trace` on their way to the control plane.
//!
//! What the server has not taken stays in a queue and goes in capture order, one upload at a
//! time, while more is captured. An upload that fails is made again a while later. The server reads no upload over 8 MiB, so a batch is
//! bounded by its size, one it still finds too large goes in halves, and a request too large
//! on its own goes without its bodies. What cannot be delivered is said.

use super::trace::{TraceConfig, TraceEvent};
use crate::api::SendApi;
use std::collections::VecDeque;
use std::future::Future;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
pub(super) enum Refusal {
    /// 413.
    TooLarge,
    /// 401: the session has ended, or whoever started it may no longer capture. Or the
    /// account's policy is private, under which nothing more is to be sent.
    Ended(String),
    /// Refused in a way that sending it again cannot change.
    Denied(String),
    /// Not taken this time.
    Failed(String),
}

/// The `data` of the server's answer to something sent for the session.
pub(super) async fn answer_of(
    sent: Result<reqwest::Response, impl std::fmt::Display>,
) -> Result<serde_json::Value, Refusal> {
    let res = sent.map_err(|e| Refusal::Failed(e.to_string()))?;
    let status = res.status();
    let mut body: serde_json::Value = res.json().await.unwrap_or_default();
    if status.is_success() {
        return Ok(body["data"].take());
    }
    let why = match body["message"].as_str() {
        Some(message) => message.to_string(),
        None => format!("it answered {status}"),
    };
    Err(match status.as_u16() {
        413 => Refusal::TooLarge,
        401 => Refusal::Ended(why),
        403 if body["data"]["policy"] == "private" => Refusal::Ended(why),
        408 | 429 => Refusal::Failed(why),
        400..=499 => Refusal::Denied(why),
        _ => Refusal::Failed(why),
    })
}

/// Whether anything more is sent for a session, which what sends its captures and what sends
/// its credentials both ask.
pub(super) struct Session {
    data_dir: PathBuf,
    over: AtomicBool,
}

impl Session {
    fn is_over(&self) -> bool {
        self.over.load(Ordering::Relaxed)
    }

    /// Whether something may be sent now. The first time this machine's policy says not,
    /// that is said, and the session is over.
    pub(super) fn may_send(&self) -> bool {
        if !self.is_over()
            && let Some(why) = crate::policy::turned_off(&self.data_dir, "crossfyre trace")
        {
            self.end(&why);
        }
        !self.is_over()
    }

    /// The server takes no more of it.
    pub(super) fn refused(&self, why: &str) {
        self.end(&format!("Crossfyre no longer takes this session: {why}."));
    }

    fn end(&self, why: &str) {
        if !self.over.swap(true, Ordering::Relaxed) {
            eprintln!("\n  {why} Nothing captured from here on is sent.");
        }
    }
}

/// One upload. `ended` on the last closes the session.
#[derive(serde::Serialize)]
struct Upload<'a> {
    workflow_id: &'a str,
    token: &'a str,
    events: &'a [&'a TraceEvent],
    ended: bool,
}

/// The server's answer to an upload under way: how many requests it took.
type Answer = Pin<Box<dyn Future<Output = Result<usize, Refusal>> + Send>>;

/// An upload under way, of the first `events` requests of the queue. They stay there, as they
/// are, until the server answers.
struct Sending {
    events: usize,
    answer: Answer,
}

pub struct Outbox {
    client: reqwest::Client,
    url: String,
    workflow_id: String,
    token: String,
    /// How many waiting requests are sent without waiting for the timer.
    batch: usize,
    /// How often the timer sends what waits.
    every: Duration,
    held_max: usize,
    queue: VecDeque<Held>,
    /// The size of all of `queue`.
    bytes: usize,
    sending: Option<Sending>,
    /// Most requests in the next upload: fewer after one that was too large.
    most: usize,
    /// The last upload failed. Until one gets through, only the timer tries again.
    waiting: bool,
    session: Arc<Session>,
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
            every: Duration::from_secs(cfg.flush_secs.max(1)),
            held_max: HELD_BYTES,
            queue: VecDeque::new(),
            bytes: 0,
            sending: None,
            most: BATCH_EVENTS,
            waiting: false,
            session: Arc::new(Session {
                data_dir: cfg.data_dir.clone(),
                over: AtomicBool::new(false),
            }),
            sent: 0,
            lost: 0,
            cut: 0,
        }
    }

    /// The session, for whatever else sends for it.
    pub(super) fn session(&self) -> Arc<Session> {
        self.session.clone()
    }

    /// Queue each request `next` gives, until it gives none or `stop` is done, and send them
    /// meanwhile: neither waits for an upload. One still under way at the end goes on in
    /// [`Outbox::finish`]. `next` is dropped and called again, so it must lose nothing by it.
    pub async fn run(
        &mut self,
        mut next: impl AsyncFnMut() -> Option<TraceEvent>,
        stop: impl Future,
    ) {
        let mut ticker = tokio::time::interval(self.every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stop = pin!(stop);
        let mut due = false;
        loop {
            if self.sending.is_none() && (due || self.enough()) {
                due = false;
                self.start();
            }
            tokio::select! {
                biased;
                _ = &mut stop => {
                    println!("\n  stopping…");
                    return;
                }
                _ = ticker.tick() => due = true,
                (n, answer) = answered(&mut self.sending) => self.settle(n, answer),
                event = next() => match event {
                    Some(event) => self.push(event),
                    None => return,
                },
            }
        }
    }

    /// Whether an upload is made without waiting for the timer: a batch waits, or what the
    /// server found too large is still to go in smaller ones.
    fn enough(&self) -> bool {
        let batch = self.queue.len() >= self.batch || self.bytes >= BATCH_BYTES;
        !self.waiting && (batch || self.most < BATCH_EVENTS)
    }

    /// Queue a captured request.
    pub fn push(&mut self, event: TraceEvent) {
        if self.session.is_over() {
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
    }

    /// Keep what waits within its limit: the bodies of the oldest requests go first, then the
    /// oldest requests. Those of an upload under way are left alone.
    fn make_room(&mut self) {
        let sending = self.sending.as_ref().map_or(0, |s| s.events);
        for held in self.queue.iter_mut().skip(sending) {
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
            let Some(held) = self.queue.remove(sending) else {
                return;
            };
            self.bytes -= held.size;
            self.lost += 1;
        }
    }

    fn pop(&mut self, n: usize) {
        for held in self.queue.drain(..n) {
            self.bytes -= held.size;
        }
    }

    /// Begin the next upload, if anything waits. Once the session is over, what waits goes.
    fn start(&mut self) {
        if !self.session.may_send() {
            self.lost += self.queue.len();
            self.pop(self.queue.len());
            return;
        }
        let mut size = 0;
        let batch: Vec<&TraceEvent> = self
            .queue
            .iter()
            .take(self.most)
            .take_while(|held| {
                size += held.size;
                size <= BATCH_BYTES || size == held.size
            })
            .map(|held| &held.event)
            .collect();
        if !batch.is_empty() {
            self.sending = Some(Sending {
                events: batch.len(),
                answer: self.post(&batch, false),
            });
        }
    }

    /// Act on the `answer` to the upload of the first `n` requests.
    fn settle(&mut self, n: usize, answer: Result<usize, Refusal>) {
        self.sending = None;
        let failed = matches!(answer, Err(Refusal::Failed(_)));
        match answer {
            Ok(taken) => {
                self.pop(n);
                self.sent += taken;
                self.most = BATCH_EVENTS;
                print!("\r  captured {} endpoints", self.sent);
                let _ = std::io::Write::flush(&mut std::io::stdout());
            }
            Err(Refusal::TooLarge) if n > 1 => self.most = n / 2,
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
                self.session.refused(&why);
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
    }

    /// Send everything that waits, unless an upload fails: then the rest stays.
    async fn flush(&mut self) {
        loop {
            if self.sending.is_none() {
                self.start();
            }
            if self.sending.is_none() {
                return;
            }
            let (n, answer) = answered(&mut self.sending).await;
            self.settle(n, answer);
            if self.waiting {
                return;
            }
        }
    }

    /// Send what is left and close the session, trying a few times and until a Ctrl-C, and say
    /// what did not arrive. Gives how many requests the server took.
    pub async fn finish(mut self) -> usize {
        if self.bytes > BATCH_BYTES {
            println!(
                "\n  sending the last {} captured requests; Ctrl-C ends the trace without them",
                self.queue.len()
            );
        }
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
            if !self.session.may_send() {
                return;
            }
            if self.queue.is_empty() || left == 0 {
                match self.post(&[], true).await {
                    Err(Refusal::Failed(_)) if left > 0 => {}
                    Err(Refusal::Ended(why)) => {
                        self.session.refused(&why);
                        return;
                    }
                    Err(Refusal::Denied(why) | Refusal::Failed(why)) => {
                        eprintln!("\n  could not tell Crossfyre that the session ended: {why}");
                        return;
                    }
                    Ok(_) | Err(Refusal::TooLarge) => return,
                }
            }
            if left > 0 {
                tokio::time::sleep(LAST_WAIT).await;
            }
        }
    }

    /// One upload to the ingest endpoint.
    fn post(&self, events: &[&TraceEvent], ended: bool) -> Answer {
        let upload = Upload {
            workflow_id: &self.workflow_id,
            token: &self.token,
            events,
            ended,
        };
        let request = self
            .client
            .post(&self.url)
            .timeout(if ended { CLOSE_WITHIN } else { UPLOAD_WITHIN })
            .json(&upload);
        Box::pin(async move {
            let data = answer_of(request.send_api().await).await?;
            Ok(data["accepted"].as_u64().unwrap_or(0) as usize)
        })
    }
}

/// Wait for the answer to the upload under way: how many requests it was of, and the answer.
/// With none under way there is nothing to wait for, and this never ends.
async fn answered(sending: &mut Option<Sending>) -> (usize, Result<usize, Refusal>) {
    match sending {
        Some(sending) => (sending.events, sending.answer.as_mut().await),
        None => std::future::pending().await,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// What an ingest was sent: the size of each upload it read, the events it took, and how
    /// often it was told that the session ended.
    #[derive(Default)]
    pub struct Seen {
        pub uploads: Vec<usize>,
        took: Vec<serde_json::Value>,
        ended: usize,
    }

    /// An ingest that answers each upload with the status `answer` gives for its number, from
    /// 0, and its size, and takes the events of those it answers with 200. Its 403 is the one
    /// for an account whose policy is private.
    pub async fn ingest(
        answer: impl Fn(usize, usize) -> u16 + Send + 'static,
    ) -> (String, Arc<Mutex<Seen>>) {
        slow_ingest(Duration::ZERO, answer).await
    }

    /// An [`ingest`] that takes `within` to answer.
    async fn slow_ingest(
        within: Duration,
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
                        let events = body["events"].as_array().into_iter().flatten();
                        let before = log.took.len();
                        log.took.extend(events.cloned());
                        taken = log.took.len() - before;
                        log.ended += usize::from(body["ended"] == true);
                    }
                    let data = match status {
                        403 => r#""policy":"private""#.to_string(),
                        _ => format!(r#""accepted":{taken}"#),
                    };
                    let body = format!(r#"{{"message":"said","data":{{{data}}}}}"#);
                    format!(
                        "HTTP/1.1 {status} x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                tokio::time::sleep(within).await;
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });
        (url, seen)
    }

    fn outbox(api_url: String) -> Outbox {
        // A folder that is not there holds no policy, which is connected.
        Outbox::new(&config(api_url, "no-such-folder".into()))
    }

    pub fn config(api_url: String, data_dir: PathBuf) -> TraceConfig {
        TraceConfig {
            data_dir,
            api_url,
            workflow_id: "wf-1".into(),
            token: "token-1".into(),
            method: Default::default(),
            proxy_port: 0,
            interface: "any".into(),
            browser: None,
            host_filter: None,
            batch_size: 25,
            flush_secs: 1,
            seed_credentials: false,
        }
    }

    /// The policy.toml of a machine that sends nothing about targets, for each such policy.
    pub const SENDS_NOTHING: [&str; 2] = [
        "account = \"private\"\n",
        "[offline]\nreason = \"chosen\"\nsince = \"2026-11-22T05:30:07Z\"\n",
    ];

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

    /// Capture `events` a few milliseconds apart, and then nothing for a moment. The timer is
    /// left out: it goes off as a run begins, and then not for an hour.
    async fn capture(outbox: &mut Outbox, events: impl IntoIterator<Item = TraceEvent>) {
        outbox.every = Duration::from_secs(3600);
        let mut events = events.into_iter().peekable();
        let next = async || {
            let apart = if events.peek().is_some() { 5 } else { 500 };
            tokio::time::sleep(Duration::from_millis(apart)).await;
            events.next()
        };
        outbox.run(next, std::future::pending::<()>()).await;
    }

    /// Ten large pages are fewer than a batch and more than the server reads at once. They
    /// go in uploads it reads, and one too large for any goes without its bodies.
    #[tokio::test]
    async fn large_requests_go_in_uploads_the_server_reads() {
        const READS: usize = 8 * 1024 * 1024;
        let (url, seen) = ingest(|_, size| if size > READS { 413 } else { 200 }).await;
        let mut outbox = outbox(url);
        for n in 0..10 {
            outbox.push(event(n, 1024 * 1024));
        }
        outbox.push(event(10, 9 * 1024 * 1024));
        outbox.push(event(11, 10));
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
        for n in 0..10 {
            outbox.push(event(n, 10 * 1024));
        }
        capture(&mut outbox, []).await;
        assert_eq!(outbox.sent, 5, "a half does not wait for the timer");
        for n in 10..24 {
            outbox.push(event(n, 4 * 1024));
        }
        outbox.push(event(24, 200 * 1024));
        let mut wide = event(25, 10);
        wide.url = "x".repeat(100 * 1024);
        outbox.push(wide);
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
            capture(&mut outbox, (0..60).map(|n| event(n, 10))).await;
            assert_eq!(seen.lock().unwrap().uploads.len(), 1);
            assert_eq!(outbox.queue.len(), 60);
            outbox.flush().await;
            assert_eq!(urls(&seen), numbers(0..60), "{status}");
            assert_eq!(outbox.finish().await, 60);
        }
        let mut outbox = outbox("http://127.0.0.1:1".into());
        outbox.push(event(0, 10));
        outbox.flush().await;
        assert_eq!((outbox.queue.len(), outbox.lost), (1, 0));
    }

    /// The end of a trace waits out a short failure, and closes the session after it.
    #[tokio::test]
    async fn the_last_requests_wait_out_a_short_failure() {
        let (url, seen) = ingest(|n, _| if n == 0 { 502 } else { 200 }).await;
        let mut outbox = outbox(url);
        outbox.push(event(0, 10));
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
        capture(&mut refused, (0..26).map(|n| event(n, 10))).await;
        refused.flush().await;
        assert_eq!(urls(&seen), numbers(25..26));
        assert_eq!((refused.sent, refused.lost), (1, 25));

        let (url, seen) = ingest(|_, _| 401).await;
        let mut ended = outbox(url);
        capture(&mut ended, (0..60).map(|n| event(n, 10))).await;
        ended.flush().await;
        assert_eq!(ended.lost, 60);
        assert_eq!(ended.finish().await, 0);
        assert_eq!(seen.lock().unwrap().uploads.len(), 1);
    }

    /// An account that went private is told so with a 403, which ends the session as a 401
    /// does: what is captured next is not sent only to be refused.
    #[tokio::test]
    async fn an_account_that_went_private_is_sent_nothing_more() {
        let (url, seen) = ingest(|_, _| 403).await;
        let mut private = outbox(url);
        capture(&mut private, (0..60).map(|n| event(n, 10))).await;
        assert_eq!(private.lost, 60);
        assert_eq!(private.finish().await, 0);
        assert_eq!(seen.lock().unwrap().uploads.len(), 1);
    }

    /// The message that closes a session is made once when the server refuses it, and again
    /// only after a failure. A session refused then is over for its credentials too.
    #[tokio::test]
    async fn a_refused_end_of_a_trace_is_not_told_again() {
        for (status, uploads, over) in [
            (401, 1, true),
            (403, 1, true),
            (400, 1, false),
            (413, 1, false),
            (502, LAST_TRIES, false),
        ] {
            let (url, seen) = ingest(move |_, _| status).await;
            let outbox = outbox(url);
            let session = outbox.session();
            assert_eq!(outbox.finish().await, 0);
            assert_eq!(seen.lock().unwrap().uploads.len(), uploads, "{status}");
            assert_eq!(session.is_over(), over, "{status}");
        }
    }

    /// The machine's policy is read before each upload. Once it sends nothing about targets,
    /// what waits is dropped, and the end of the trace is not told to the server either.
    #[tokio::test]
    async fn a_trace_sends_nothing_after_the_machine_goes_offline_or_private() {
        for policy in SENDS_NOTHING {
            let (url, seen) = ingest(|_, _| 200).await;
            let data = tempfile::tempdir().unwrap();
            let mut outbox = Outbox::new(&config(url, data.path().into()));
            outbox.push(event(0, 10));
            outbox.flush().await;
            assert_eq!(urls(&seen), numbers(0..1));

            outbox.push(event(1, 10));
            std::fs::write(crate::policy::path(data.path()), policy).unwrap();
            capture(&mut outbox, (2..60).map(|n| event(n, 10))).await;
            assert_eq!((outbox.queue.len(), outbox.lost), (0, 59), "{policy}");
            assert_eq!(outbox.finish().await, 1);
            assert_eq!(seen.lock().unwrap().uploads.len(), 1, "{policy}");
        }
    }

    /// With nothing waiting, the end is still not told to the server.
    #[tokio::test]
    async fn the_end_of_a_trace_is_not_told_from_a_machine_that_went_offline() {
        let (url, seen) = ingest(|_, _| 200).await;
        let data = tempfile::tempdir().unwrap();
        let outbox = Outbox::new(&config(url, data.path().into()));
        std::fs::write(crate::policy::path(data.path()), SENDS_NOTHING[1]).unwrap();
        outbox.finish().await;
        assert_eq!(seen.lock().unwrap().uploads.len(), 0);
    }

    /// What waits is bounded: the oldest requests lose their bodies first, and then go.
    #[tokio::test]
    async fn what_waits_for_the_server_is_bounded() {
        let mut outbox = outbox("http://127.0.0.1:1".into());
        outbox.held_max = 20_000;
        for n in 0..10 {
            outbox.push(event(n, 4_000));
            assert!(outbox.bytes <= 20_000, "{} bytes", outbox.bytes);
        }
        assert_eq!((outbox.queue.len(), outbox.lost), (10, 0));
        assert!(outbox.cut > 0);
        let last = outbox.queue[9].event.resp_body.as_ref().unwrap();
        assert_eq!(last.len(), 4_000, "the newest is whole");
        for n in 10..300 {
            outbox.push(event(n, 4_000));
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

    /// With a full queue going to a server that does not answer, what the browser asks for is
    /// still taken, nothing under way is touched to make room, and a stop is acted on at once.
    #[tokio::test]
    async fn neither_the_browser_nor_a_stop_waits_for_an_upload() {
        // Connections are made and never read.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut outbox = outbox(format!("http://{}", silent.local_addr().unwrap()));
        for n in 0..12 {
            outbox.push(event(n, 1024 * 1024));
        }
        outbox.held_max = outbox.bytes;
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let browsing = async {
            for n in 12..100 {
                tx.send(event(n, 1024)).await.unwrap();
            }
            // Room for one: the last has been taken once there is room for another.
            drop(tx.reserve().await.unwrap());
            stop.send(()).unwrap();
        };
        let both = async { tokio::join!(outbox.run(async || rx.recv().await, stopped), browsing) };
        tokio::time::timeout(Duration::from_secs(30), both)
            .await
            .expect("both end while the upload is still under way");
        assert_eq!((outbox.queue.len(), outbox.lost, outbox.sent), (100, 0, 0));
        assert!(outbox.bytes <= outbox.held_max);
        let sending = outbox.sending.as_ref().unwrap().events;
        assert_eq!(sending, 3);
        let whole = |held: &Held| held.event.resp_body.as_ref().unwrap().len() == 1024 * 1024;
        assert!(outbox.queue.iter().take(sending).all(whole));
        assert!(!whole(&outbox.queue[sending]), "the oldest after it is cut");
    }

    /// A trace stopped half way through an upload has the rest sent as it ends, and what was
    /// under way is not sent twice.
    #[tokio::test]
    async fn an_upload_under_way_at_a_stop_is_made_once() {
        let (url, seen) = slow_ingest(Duration::from_millis(500), |_, _| 200).await;
        let mut outbox = outbox(url);
        for n in 0..1200 {
            outbox.push(event(n, 10));
        }
        let stop = async {
            while seen.lock().unwrap().uploads.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        outbox
            .run(async || std::future::pending().await, stop)
            .await;
        assert_eq!((outbox.queue.len(), outbox.sent), (1200, 0));
        assert_eq!(outbox.finish().await, 1200);
        assert_eq!(urls(&seen), numbers(0..1200));
        let seen = seen.lock().unwrap();
        assert_eq!((seen.uploads.len(), seen.ended), (4, 1));
    }
}
