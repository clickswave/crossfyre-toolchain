use crate::governor::{Governor, Limits};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Events streamed to the client during a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamEvent {
    #[serde(rename = "type")]
    pub kind: String, // "ack", "result", "log", "done"

    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<usize>,

    // Result fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>, // "open", "closed", "filtered"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,

    // Cumulative probes finished so far (sent with "progress").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processed: Option<usize>,

    // Counters (sent with "done")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filtered: Option<usize>,

    // Logging
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,

    // Governor telemetry (kind == "governor"): live adaptive-rate state so a
    // consumer (node -> api_switch -> UI, or a stream client) can chart how the
    // scan is riding the network. Absent on every other event kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retries: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub srtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loss_pct: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goodput: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
}

impl StreamEvent {
    /// All-`None` event of a given kind; constructors set only what they need.
    fn base(kind: &str) -> Self {
        Self {
            kind: kind.to_string(),
            operation_id: None,
            total: None,
            host: None,
            port: None,
            status: None,
            service: None,
            banner: None,
            latency_ms: None,
            processed: None,
            open: None,
            closed: None,
            filtered: None,
            log_level: None,
            message: None,
            concurrency: None,
            timeout_ms: None,
            retries: None,
            srtt_ms: None,
            min_rtt_ms: None,
            loss_pct: None,
            goodput: None,
            phase: None,
        }
    }

    /// Cumulative progress during a scan: `processed` of `total` probes finished.
    pub fn progress(processed: usize, total: usize) -> Self {
        let mut ev = Self::base("progress");
        ev.processed = Some(processed);
        ev.total = Some(total);
        ev
    }

    pub fn ack(operation_id: &str, total: usize) -> Self {
        let mut ev = Self::base("ack");
        ev.operation_id = Some(operation_id.to_string());
        ev.total = Some(total);
        ev
    }

    pub fn result(host: &str, port: u16, status: &str, latency_ms: u64) -> Self {
        let mut ev = Self::base("result");
        ev.host = Some(host.to_string());
        ev.port = Some(port);
        ev.status = Some(status.to_string());
        ev.latency_ms = Some(latency_ms);
        ev
    }

    pub fn result_with_service(
        host: &str,
        port: u16,
        status: &str,
        latency_ms: u64,
        service: &str,
        banner: Option<String>,
    ) -> Self {
        let mut ev = Self::result(host, port, status, latency_ms);
        ev.service = Some(service.to_string());
        ev.banner = banner;
        ev
    }

    pub fn done(open: usize, closed: usize, filtered: usize) -> Self {
        let mut ev = Self::base("done");
        ev.open = Some(open);
        ev.closed = Some(closed);
        ev.filtered = Some(filtered);
        ev
    }

    pub fn log(level: &str, message: &str) -> Self {
        let mut ev = Self::base("log");
        ev.log_level = Some(level.to_string());
        ev.message = Some(message.to_string());
        ev
    }

    pub fn error(message: &str) -> Self {
        let mut ev = Self::base("error");
        ev.message = Some(message.to_string());
        ev
    }

    /// Adaptive-rate governor snapshot (see `governor::Telemetry`).
    pub fn governor(t: &crate::governor::Telemetry) -> Self {
        let mut ev = Self::base("governor");
        ev.concurrency = Some(t.concurrency);
        ev.timeout_ms = Some(t.timeout_ms);
        ev.retries = Some(t.retries);
        ev.srtt_ms = Some(t.srtt_ms);
        ev.min_rtt_ms = Some(t.min_rtt_ms);
        ev.loss_pct = Some(t.loss_pct);
        ev.goodput = Some(t.goodput);
        ev.phase = Some(t.phase.to_string());
        ev
    }
}

/// Scan parameters parsed from a daemon request.
#[derive(Debug, Clone, Deserialize)]
pub struct ScanParams {
    pub targets: Vec<Target>,
    /// Ports can be an array of numbers [80, 443] or a string spec "top-1000", "22,80,443"
    #[serde(deserialize_with = "deserialize_ports")]
    pub ports: Vec<u16>,
    #[serde(default = "default_tasks")]
    pub tasks: u32,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    /// Per-slot delay in milliseconds. Each concurrent slot waits this long
    /// after acquiring the semaphore before issuing its probe, so the
    /// effective rate is roughly `tasks / (delay + probe_time)`. A scan with a delay
    /// keeps to it and to `tasks`, unless `adaptive` is asked for by name: then it is the
    /// governor that paces the scan, and the delay counts only where it does not run.
    #[serde(default)]
    pub delay: u64,
    #[serde(default)]
    pub service_detection: bool,
    /// Adaptive rate governor: treat `tasks`/`timeout` as seeds and let the
    /// congestion-control loop tune concurrency/timeout/retries live. False pins the
    /// fixed rate. Left out, the governor runs unless there is a `delay`. True runs it
    /// beside one too: Crossfyre sends a delay with every scan, set by the user or not.
    #[serde(default)]
    pub adaptive: Option<bool>,
    /// Hard ceiling on the concurrency of an adaptive scan (defaults to the governor
    /// envelope), held to when a delay or a cap keeps the governor from running too.
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    /// Adaptive posture: gentle | balanced | throughput (stealth is the same as
    /// gentle). Picks how aggressive the governor may get (its concurrency ceiling
    /// + retry budget).
    #[serde(default)]
    pub posture: Option<String>,
    /// Names pinned to addresses, `[["app.example.com", "203.0.113.7:443"], ...]`. A
    /// target that is a pinned name is dialled at its pinned addresses only, on every
    /// port the scan tries; the port written in a pin is not used. A caller that has
    /// already decided which addresses of a name may be dialled sends them, so the name
    /// is not looked up again here and answered with somewhere else.
    #[serde(default)]
    pub resolve: Vec<(String, SocketAddr)>,
    /// Refuse to dial private, loopback, link-local and reserved addresses. A host
    /// left with no other address is not scanned, and the scan says so.
    #[serde(default)]
    pub block_internal: bool,
    /// Hard limits, `{"per_second": n, "parallel": n, "hosts": [entry]}`: at most
    /// `per_second` connections started a second and `parallel` probes at once, retries
    /// included, whatever `tasks`, `delay` and `adaptive` say. A port scan has one host
    /// at a time to hold, so the whole scan is held to them.
    #[serde(default)]
    pub rate_cap: Option<RateCap>,
    /// Where a capped scan counts the connections it starts, retries included, for its
    /// row. Set by the daemon, never read from a request.
    #[serde(skip)]
    pub sends: Option<Arc<AtomicU64>>,
}

/// A scan's `rate_cap`, checked as it is read.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(try_from = "AskedCap")]
pub struct RateCap {
    pub per_second: u32,
    pub parallel: u32,
}

#[derive(Deserialize)]
struct AskedCap {
    per_second: u64,
    parallel: u64,
    hosts: Vec<String>,
}

impl TryFrom<AskedCap> for RateCap {
    type Error = String;
    fn try_from(c: AskedCap) -> Result<Self, String> {
        let ok = |v: u64| (1..=1000).contains(&v);
        if !ok(c.per_second) || !ok(c.parallel) {
            return Err(format!(
                "rate_cap needs per_second and parallel between 1 and 1000, got {} and {}",
                c.per_second, c.parallel
            ));
        }
        if c.hosts.iter().all(|h| h.trim().is_empty()) {
            return Err("rate_cap names no hosts to hold".into());
        }
        Ok(RateCap {
            per_second: c.per_second as u32,
            parallel: c.parallel as u32,
        })
    }
}

/// Spaces the connections of a capped scan: each one starts no sooner than
/// `1 / per_second` after the one before, across every slot.
pub(crate) struct Spacer {
    next: tokio::sync::Mutex<tokio::time::Instant>,
    gap: Duration,
    /// Each connection spaced adds one.
    count: Option<Arc<AtomicU64>>,
}

impl Spacer {
    fn new(per_second: u32, count: Option<Arc<AtomicU64>>) -> Self {
        Spacer {
            next: tokio::sync::Mutex::new(tokio::time::Instant::now()),
            gap: Duration::from_nanos(1_000_000_000 / u64::from(per_second.max(1))),
            count,
        }
    }

    async fn wait(&self) {
        let start = {
            let mut next = self.next.lock().await;
            let start = (*next).max(tokio::time::Instant::now());
            *next = start + self.gap;
            start
        };
        tokio::time::sleep_until(start).await;
        if let Some(c) = &self.count {
            c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

fn default_tasks() -> u32 {
    100
}
fn default_timeout() -> u64 {
    2000
}

fn deserialize_ports<'de, D>(deserializer: D) -> Result<Vec<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de;

    struct PortsVisitor;
    impl<'de> de::Visitor<'de> for PortsVisitor {
        type Value = Vec<u16>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a port array or a port spec string")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<u16>, E> {
            Ok(crate::libs::cli_args::resolve_ports(v))
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u16>, A::Error> {
            let mut ports = Vec::new();
            while let Some(val) = seq.next_element::<u16>()? {
                ports.push(val);
            }
            Ok(ports)
        }
    }

    deserializer.deserialize_any(PortsVisitor)
}

/// The most addresses one range may hold: a /8 in IPv4, a /104 in IPv6.
const RANGE_AT_MOST: u32 = 1 << 24;

/// A target of a scan, checked as it is read: a host name, an address, or a range such as
/// `10.0.0.0/24`, whose addresses are written out one at a time as they are reached.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct Target {
    text: String,
    /// The first address of a range and how many it has.
    range: Option<(IpAddr, u32)>,
}

impl TryFrom<String> for Target {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        let text = text.trim().to_string();
        let Some((address, prefix)) = text.split_once('/') else {
            return Ok(Target { text, range: None });
        };
        let (Ok(address), Ok(prefix)) = (address.parse::<IpAddr>(), prefix.parse::<u32>()) else {
            return Err(format!(
                "{text} is no target: give a host name, an address, or a range such as \
                 10.0.0.0/24 or 2001:db8::/120"
            ));
        };
        let bits: u32 = if address.is_ipv4() { 32 } else { 128 };
        let Some(free) = bits.checked_sub(prefix) else {
            return Err(format!(
                "{text} is no range: its prefix is longer than {bits}"
            ));
        };
        let Some(size) = 1u32.checked_shl(free).filter(|n| *n <= RANGE_AT_MOST) else {
            return Err(format!(
                "{text} is too large a range: one scan target holds at most {RANGE_AT_MOST} \
                 addresses, a /8 in IPv4 and a /104 in IPv6"
            ));
        };
        let range = match address {
            IpAddr::V4(ip) => {
                let network = u32::from(ip) & !(size - 1);
                // The network and broadcast addresses are no hosts, where there are both.
                if size > 2 {
                    (Ipv4Addr::from(network + 1).into(), size - 2)
                } else {
                    (Ipv4Addr::from(network).into(), size)
                }
            }
            IpAddr::V6(ip) => {
                let network = u128::from(ip) & !(u128::from(size) - 1);
                (Ipv6Addr::from(network).into(), size)
            }
        };
        Ok(Target {
            text,
            range: Some(range),
        })
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl Target {
    /// How many hosts it names.
    fn count(&self) -> usize {
        self.range.map_or(1, |(_, n)| n as usize)
    }

    /// Its hosts, each written out when it is asked for.
    fn hosts(&self) -> impl Iterator<Item = String> + '_ {
        (0..self.count() as u32).map(|i| match self.range {
            None => self.text.clone(),
            Some((IpAddr::V4(first), _)) => Ipv4Addr::from(u32::from(first) + i).to_string(),
            Some((IpAddr::V6(first), _)) => {
                Ipv6Addr::from(u128::from(first) + u128::from(i)).to_string()
            }
        })
    }
}

impl ScanParams {
    /// How many ports the scan tries, over all its hosts.
    pub fn probes(&self) -> usize {
        self.targets
            .iter()
            .fold(0usize, |n, t| n.saturating_add(t.count()))
            .saturating_mul(self.ports.len())
    }
}

/// The addresses a scan dials `host` at: those a pin gives it, its own when it is an
/// address, or what it resolves to, looked up once so every port of the host is tried at
/// the same ones. None when the scan may dial none of them, with the reason; an empty
/// list when the name does not resolve, which each probe reports as filtered.
async fn addresses(params: &ScanParams, host: &str) -> Result<Vec<IpAddr>, String> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let pinned: Vec<IpAddr> = params
        .resolve
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(bare))
        .map(|(_, at)| at.ip())
        .collect();
    let found: Vec<IpAddr> = if !pinned.is_empty() {
        pinned
    } else if let Ok(ip) = bare.parse::<IpAddr>() {
        vec![ip]
    } else {
        match tokio::net::lookup_host((bare, 0)).await {
            Ok(addrs) => addrs.map(|a| a.ip()).collect(),
            Err(_) => return Ok(Vec::new()),
        }
    };
    if !params.block_internal {
        return Ok(found);
    }
    let public: Vec<IpAddr> = found
        .iter()
        .copied()
        .filter(|ip| !cfx_tunnel::is_internal(ip))
        .collect();
    if public.is_empty() && !found.is_empty() {
        return Err(format!(
            "{host} was not scanned: it is only at private, loopback, link-local or \
             reserved addresses, which this scan may not dial"
        ));
    }
    Ok(public)
}

/// Below this many probes the adaptive control loop has no room to converge, so
/// we run the simple fixed-rate path (also the DS-per-port and single-probe case).
const ADAPTIVE_MIN: usize = 16;

/// Run a TCP connect scan, streaming results to the channel. Uses the adaptive
/// rate governor when the batch is large enough (see `ScanParams::adaptive`), else a
/// fixed-rate pass. Gives back whether it tried every port: it stops, with no further
/// connection started, once nobody reads `tx`.
pub async fn run_connect_scan(params: &ScanParams, tx: mpsc::UnboundedSender<StreamEvent>) -> bool {
    // A capped scan runs the fixed pass, as does one with a delay that did not ask for the
    // governor: its job is to find how fast a path will go, and either already says how
    // fast it may.
    let adaptive = params.adaptive.unwrap_or(params.delay == 0);
    let tally = if adaptive && params.rate_cap.is_none() && params.probes() >= ADAPTIVE_MIN {
        run_adaptive_scan(params, &tx).await
    } else {
        run_fixed_scan(params, &tx).await
    };
    let _ = tx.send(StreamEvent::progress(tally.received, tally.total));
    let _ = tx.send(StreamEvent::done(tally.open, tally.closed, tally.filtered));
    tally.received == tally.total
}

/// How many probes of a scan ended, and how.
struct Tally {
    open: usize,
    closed: usize,
    filtered: usize,
    received: usize,
    total: usize,
    last_progress: Instant,
}

impl Tally {
    /// Count a probe that ended and send what it found, with the progress about twice a
    /// second, so a fast batch doesn't flood the consumer (the node forwards this ~as-is).
    fn take(
        &mut self,
        ended: Result<StreamEvent, tokio::task::JoinError>,
        tx: &mpsc::UnboundedSender<StreamEvent>,
    ) {
        let Ok(ev) = ended else { return };
        match ev.status.as_deref() {
            Some("open") => self.open += 1,
            Some("filtered") => self.filtered += 1,
            _ => self.closed += 1,
        }
        self.received += 1;
        if ev.status.as_deref() != Some("closed") {
            let _ = tx.send(ev);
        }
        if self.last_progress.elapsed() >= Duration::from_millis(500) {
            self.last_progress = Instant::now();
            let _ = tx.send(StreamEvent::progress(self.received, self.total));
        }
    }
}

/// How a scan spaces its probes.
enum Pace {
    /// Constant concurrency and timeout, 3 attempts a port.
    Fixed {
        slots: Arc<Semaphore>,
        timeout: Duration,
        delay: Duration,
        spacer: Option<Spacer>,
    },
    /// Concurrency, timeout and attempts as the governor has them when a probe starts.
    Governed(Arc<Governor>),
}

impl Pace {
    /// A slot, which a probe holds for as long as it runs.
    async fn slot(&self) -> OwnedSemaphorePermit {
        match self {
            // unwrap: the semaphore is never closed.
            Pace::Fixed { slots, .. } => Arc::clone(slots).acquire_owned().await.unwrap(),
            Pace::Governed(gov) => gov.slot().await,
        }
    }

    async fn probe(&self, host: &str, ips: &[IpAddr], port: u16, detect: bool) -> StreamEvent {
        match self {
            Pace::Fixed {
                timeout,
                delay,
                spacer,
                ..
            } => {
                if !delay.is_zero() {
                    tokio::time::sleep(*delay).await;
                }
                probe_port(host, ips, port, *timeout, 3, detect, spacer.as_ref())
                    .await
                    .event
            }
            Pace::Governed(gov) => {
                let (timeout, attempts) = gov.probe_params();
                let rep = probe_port(host, ips, port, timeout, attempts, detect, None).await;
                gov.record(&rep.sample);
                rep.event
            }
        }
    }
}

/// Try every port of every host at `pace`, one host after another. A host is written out
/// and looked up when it is reached, and a probe is made once there is a slot for it, so a
/// scan holds no more than its slots however large its ranges are. A host the scan may
/// dial at none of its addresses is left out, and said so on `tx`.
async fn try_ports(
    params: &ScanParams,
    pace: Pace,
    tx: &mpsc::UnboundedSender<StreamEvent>,
) -> Tally {
    let pace = Arc::new(pace);
    let mut tally = Tally {
        open: 0,
        closed: 0,
        filtered: 0,
        received: 0,
        total: params.probes(),
        last_progress: Instant::now(),
    };
    let mut probes = JoinSet::new();
    'hosts: for host in params.targets.iter().flat_map(Target::hosts) {
        // A host left out, or with no port to try, waits for nothing below.
        tokio::task::consume_budget().await;
        let found = tokio::select! {
            found = addresses(params, &host) => found,
            () = tx.closed() => break,
        };
        let ips: Arc<[IpAddr]> = match found {
            Ok(ips) => ips.into(),
            Err(why) => {
                tally.total = tally.total.saturating_sub(params.ports.len());
                let _ = tx.send(StreamEvent::log("error", &why));
                continue;
            }
        };
        let host: Arc<str> = host.into();
        for &port in &params.ports {
            // What has ended is taken in first, so it does not pile up behind new probes.
            let slot = loop {
                tokio::select! {
                    biased;
                    () = tx.closed() => break 'hosts,
                    Some(ended) = probes.join_next() => tally.take(ended, tx),
                    slot = pace.slot() => break slot,
                }
            };
            let (pace, host, ips) = (Arc::clone(&pace), Arc::clone(&host), Arc::clone(&ips));
            let detect = params.service_detection;
            probes.spawn(async move {
                let _slot = slot;
                pace.probe(&host, &ips, port, detect).await
            });
        }
    }
    while let Some(ended) = next_probe(&mut probes, tx).await {
        tally.take(ended, tx);
    }
    tally
}

/// The next of `probes` to end, or None when all have. When nobody reads `tx` any more the
/// rest are stopped, and have stopped when this returns.
async fn next_probe(
    probes: &mut JoinSet<StreamEvent>,
    tx: &mpsc::UnboundedSender<StreamEvent>,
) -> Option<Result<StreamEvent, tokio::task::JoinError>> {
    tokio::select! {
        ended = probes.join_next() => ended,
        () = tx.closed() => {
            probes.shutdown().await;
            None
        }
    }
}

/// One completed probe: the streamed event plus its control-loop sample.
struct ProbeReport {
    event: StreamEvent,
    sample: crate::governor::Sample,
}

/// Fixed-rate scan: constant concurrency/timeout, 3-attempt retry. For small batches,
/// single-port probes, scans with a cap or a delay, and `adaptive = false`.
async fn run_fixed_scan(params: &ScanParams, tx: &mpsc::UnboundedSender<StreamEvent>) -> Tally {
    let mut slots = params.tasks as usize;
    if let Some(most) = params
        .max_concurrency
        .filter(|_| params.adaptive != Some(false))
    {
        slots = slots.min(most);
    }
    if let Some(cap) = params.rate_cap {
        slots = slots.min(cap.parallel as usize);
    }
    let pace = Pace::Fixed {
        slots: Arc::new(Semaphore::new(slots.max(1))),
        timeout: Duration::from_millis(params.timeout),
        delay: Duration::from_millis(params.delay),
        spacer: params
            .rate_cap
            .map(|cap| Spacer::new(cap.per_second, params.sends.clone())),
    };
    try_ports(params, pace, tx).await
}

/// Adaptive scan: an `AdaptiveGovernor` drives concurrency, timeout and retries
/// from live loss/RTT so the scan rides the egress knee (fast) without
/// overrunning a thin tunnel into false negatives (reliable).
async fn run_adaptive_scan(params: &ScanParams, tx: &mpsc::UnboundedSender<StreamEvent>) -> Tally {
    let mut limits = Limits::default();
    // Posture caps how hard the governor may push: Stealth stays quiet, Balanced
    // is the middle, Throughput lets it fully open up on a healthy path. It sets
    // the concurrency ceiling and retry budget; the governor still adapts within.
    match params.posture.as_deref() {
        Some("gentle" | "stealth") => {
            limits.conc_ceil = 64;
            limits.retry_ceil = 4;
        }
        Some("throughput") => {
            limits.conc_ceil = 512;
            limits.retry_ceil = 3;
        }
        // balanced (and anything unrecognised)
        _ => {
            limits.conc_ceil = 256;
            limits.retry_ceil = 4;
        }
    }
    if let Some(mc) = params.max_concurrency {
        limits.conc_ceil = mc.max(limits.conc_floor);
    }
    let initial_conc = (params.tasks as usize).clamp(limits.conc_floor, limits.conc_ceil);
    let gov = Governor::new(initial_conc, params.timeout, limits);

    // Control loop: emit a structured telemetry event + a human log line each tick.
    let gov_task = {
        let gov_c = gov.clone();
        let tx_c = tx.clone();
        tokio::spawn(async move {
            gov_c
                .run(|t| {
                    let _ = tx_c.send(StreamEvent::governor(&t));
                    let _ = tx_c.send(StreamEvent::log(
                        "info",
                        &format!(
                            "[adaptive:{}] conc={} timeout={}ms retries={} srtt={}ms min_rtt={}ms loss={}% recovered={} ~{}/s",
                            t.phase, t.concurrency, t.timeout_ms, t.retries,
                            t.srtt_ms, t.min_rtt_ms, t.loss_pct, t.recovered, t.goodput
                        ),
                    ));
                })
                .await;
        })
    };

    let tally = try_ports(params, Pace::Governed(Arc::clone(&gov)), tx).await;
    gov.finish();
    let _ = gov_task.await;
    tally
}

/// Probe a single host:port via TCP connect, at each of `ips`, the host's addresses (see
/// [`addresses`]).
///
/// For hostnames that resolve to multiple addresses (e.g. "localhost" →
/// 127.0.0.1 *and* ::1) we try every one before declaring the port closed.
/// Most local services bind to only IPv4 OR only IPv6, so picking just the
/// first address from the resolver was making the same port look open or
/// closed depending on which family came back first - that's why DS and
/// SB scans of the same `localhost:5432` could disagree.
async fn probe_port(
    host: &str,
    ips: &[IpAddr],
    port: u16,
    timeout_dur: Duration,
    max_attempts: u32,
    detect_service: bool,
    spacer: Option<&Spacer>,
) -> ProbeReport {
    use crate::governor::{Outcome, Sample};
    let addrs: Vec<SocketAddr> = ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
    // A name that resolved to nothing. DNS failure isn't network loss on the probe path;
    // report as delivered-fast so it doesn't drag the governor's loss signal.
    if addrs.is_empty() {
        return ProbeReport {
            event: StreamEvent::result(host, port, "filtered", 0),
            sample: Sample {
                outcome: Outcome::Delivered { rtt_ms: 0 },
                attempts: 1,
            },
        };
    }

    let start = Instant::now();
    let max_attempts = max_attempts.max(1);

    // Retry timed-out probes. A single dropped SYN over a lossy link (a lab
    // VPN, a rate-limiting target) would otherwise turn an open port into a
    // false "filtered" - that's how a full HTB scan "found" only 1 of 3 open
    // ports. A successful connect ("open") or a definitive RST ("closed")
    // returns immediately; only an all-timeout result is retried. The attempt
    // budget is set by the adaptive governor from live loss.
    let mut saw_refused = false;
    let mut attempts_used = 0u32;
    for attempt in 0..max_attempts {
        saw_refused = false;
        attempts_used = attempt + 1;
        for addr in &addrs {
            if let Some(spacer) = spacer {
                spacer.wait().await;
            }
            match timeout(timeout_dur, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let latency = start.elapsed().as_millis() as u64;
                    // RST-close instead of a graceful FIN so the socket doesn't
                    // sit in TIME_WAIT. A full-range scan opens tens of
                    // thousands of connections; without this the local
                    // ephemeral-port pool is exhausted partway through and
                    // connect() stalls (slow tail).
                    // SO_LINGER(0) is an RST close: it returns immediately and is what keeps a
                    // full-range scan from exhausting the ephemeral-port pool via TIME_WAIT.
                    // tokio deprecated set_linger because a NON-ZERO linger blocks the thread on
                    // drop; that hazard does not apply here. Migrating means going through
                    // socket2 on the raw fd, which is not worth the unsafe for the same syscall.
                    #[allow(deprecated)]
                    let _ = stream.set_linger(Some(std::time::Duration::ZERO));
                    let event = if detect_service {
                        let service = identify_service(port);
                        let banner = grab_banner(&stream, timeout_dur).await;
                        StreamEvent::result_with_service(
                            host, port, "open", latency, service, banner,
                        )
                    } else {
                        StreamEvent::result(host, port, "open", latency)
                    };
                    return ProbeReport {
                        event,
                        sample: Sample {
                            outcome: Outcome::Delivered { rtt_ms: latency },
                            attempts: attempt + 1,
                        },
                    };
                }
                Ok(Err(_)) => {
                    saw_refused = true;
                } // RST -> closed (this address)
                Err(_) => {} // timeout -> retry below
            }
        }
        // A definitive RST is a real answer - don't waste retries on it.
        if saw_refused {
            break;
        }
        if attempt + 1 < max_attempts {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    // No address opened across all attempts. Distinguish "closed" (we got RST)
    // from "filtered" (everything timed out, even after retries). A closed port
    // is a delivered answer (RST arrived); an all-timeout is loss for the loop.
    if saw_refused {
        let rtt = start.elapsed().as_millis() as u64;
        ProbeReport {
            event: StreamEvent::result(host, port, "closed", rtt),
            sample: Sample {
                outcome: Outcome::Delivered { rtt_ms: rtt },
                attempts: attempts_used,
            },
        }
    } else {
        ProbeReport {
            event: StreamEvent::result(host, port, "filtered", timeout_dur.as_millis() as u64),
            sample: Sample {
                outcome: Outcome::Lost,
                attempts: max_attempts,
            },
        }
    }
}

/// Basic service identification by well-known port.
fn identify_service(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 => "netbios",
        143 => "imap",
        443 => "https",
        445 => "smb",
        465 => "smtps",
        587 => "submission",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        6443 => "k8s-api",
        8080 => "http-proxy",
        8443 => "https-alt",
        9200 => "elasticsearch",
        27017 => "mongodb",
        _ => "unknown",
    }
}

/// Attempt to grab a service banner (first bytes sent by the server).
async fn grab_banner(stream: &TcpStream, timeout_dur: Duration) -> Option<String> {
    let mut buf = [0u8; 512];
    match timeout(
        Duration::from_millis(timeout_dur.as_millis() as u64 / 2),
        stream.readable(),
    )
    .await
    {
        Ok(Ok(())) => match stream.try_read(&mut buf) {
            Ok(n) if n > 0 => {
                // A greeting in a binary protocol, such as MySQL's, has control characters
                // in it, NUL among them, which no text that is kept can hold.
                let banner = String::from_utf8_lossy(&buf[..n])
                    .trim()
                    .chars()
                    .take(200)
                    .map(|c| match c {
                        '\t' | '\r' | '\n' => c,
                        c if c.is_control() => '.',
                        c => c,
                    })
                    .collect::<String>();
                if banner.is_empty() {
                    None
                } else {
                    Some(banner)
                }
            }
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Twenty listening ports on `ip`, and when each connection to any of them arrived.
    async fn listening(ip: &str) -> (Vec<u16>, std::sync::Arc<std::sync::Mutex<Vec<Instant>>>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut ports = Vec::new();
        for _ in 0..20 {
            let l = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
            ports.push(l.local_addr().unwrap().port());
            let seen = std::sync::Arc::clone(&seen);
            tokio::spawn(async move {
                while let Ok((sock, _)) = l.accept().await {
                    seen.lock().unwrap().push(Instant::now());
                    drop(sock);
                }
            });
        }
        (ports, seen)
    }

    /// The twenty accept times. The scan can report done while a listener has yet to
    /// take its last connection off the queue, so this waits for it, briefly.
    async fn all_twenty(seen: &std::sync::Mutex<Vec<Instant>>) -> Vec<Instant> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let at = seen.lock().unwrap().clone();
            if at.len() >= 20 || Instant::now() > until {
                assert_eq!(at.len(), 20);
                return at;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn scan_of(ip: &str, ports: Vec<u16>, rate_cap: Option<&str>) -> ScanParams {
        let mut asked = serde_json::json!({
            "targets": [ip], "ports": ports, "tasks": 100, "timeout": 1000,
        });
        if let Some(cap) = rate_cap {
            asked["rate_cap"] = serde_json::from_str(cap).unwrap();
        }
        serde_json::from_value(asked).unwrap()
    }

    async fn run(params: ScanParams) {
        let (tx, mut rx) = mpsc::unbounded_channel::<StreamEvent>();
        tokio::spawn(async move { run_connect_scan(&params, tx).await });
        let done = tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(ev) = rx.recv().await {
                if ev.kind == "done" {
                    return;
                }
            }
        });
        done.await.expect("the scan ended");
    }

    /// A capped scan starts its connections no closer than the cap allows, even with
    /// a hundred tasks and the governor asked for (twenty ports is past where it
    /// starts); the same scan uncapped does not, which is what gives the first half
    /// its meaning.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_capped_port_scan_keeps_to_its_cap() {
        let (ports, seen) = listening("127.0.0.13").await;
        let cap = r#"{"per_second": 10, "parallel": 2, "hosts": ["127.0.0.13"]}"#;
        run(scan_of("127.0.0.13", ports, Some(cap))).await;
        let mut at = all_twenty(&seen).await;
        at.sort();
        spaced(&at, Duration::from_millis(100));

        let (ports, seen) = listening("127.0.0.14").await;
        run(scan_of("127.0.0.14", ports, None)).await;
        let mut at = all_twenty(&seen).await;
        at.sort();
        let closest = at.windows(2).map(|w| w[1] - w[0]).min().unwrap();
        assert!(
            closest < Duration::from_millis(80),
            "uncapped, {closest:?} apart at the closest"
        );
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

    /// A scan nobody reads any more starts no further connection, with the governor or
    /// without, and says it did not try every port.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_scan_nobody_reads_stops() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const PORTS: usize = 200;
        for (ip, adaptive) in [("127.0.0.15", true), ("127.0.0.16", false)] {
            // Each port keeps its connection and says nothing, so a probe waits for a banner.
            let seen = std::sync::Arc::new(AtomicUsize::new(0));
            let mut ports = Vec::new();
            for _ in 0..PORTS {
                let l = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
                ports.push(l.local_addr().unwrap().port());
                let seen = std::sync::Arc::clone(&seen);
                tokio::spawn(async move {
                    let mut kept = Vec::new();
                    while let Ok((sock, _)) = l.accept().await {
                        seen.fetch_add(1, Ordering::SeqCst);
                        kept.push(sock);
                    }
                });
            }
            let mut params = scan_of(ip, ports, None);
            (params.adaptive, params.service_detection) = (Some(adaptive), true);
            (params.tasks, params.max_concurrency) = (8, Some(8));
            let (tx, mut rx) = mpsc::unbounded_channel::<StreamEvent>();
            let scan = tokio::spawn(async move { run_connect_scan(&params, tx).await });
            while rx.recv().await.expect("an open port").kind != "result" {}
            drop(rx);
            let ended = tokio::time::timeout(Duration::from_secs(60), scan).await;
            assert!(!ended.expect("the scan ended").unwrap(), "{ip}");
            let tried = seen.load(Ordering::SeqCst);
            assert!(tried < PORTS, "{ip}: {tried} ports tried");
        }
    }

    /// A scan with a delay waits it out before every probe, at no more than its tasks at
    /// once, though twenty ports is past where the governor starts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_scan_with_a_delay_keeps_to_it() {
        // One of these holds the scan to one probe at a time.
        for (ip, tasks, most) in [("127.0.0.17", 1, None), ("127.0.0.18", 100, Some(1))] {
            let (ports, seen) = listening(ip).await;
            let mut params = scan_of(ip, ports, None);
            (params.tasks, params.max_concurrency, params.delay) = (tasks, most, 50);
            assert_eq!(params.adaptive, None);
            run(params).await;
            let mut at = all_twenty(&seen).await;
            at.sort();
            spaced(&at, Duration::from_millis(50));
        }
    }

    /// A scan asked for as Crossfyre asks, with the governor and the 10 ms delay its form
    /// starts with, is paced by the governor: more probes are in flight than its two tasks.
    /// The same scan that turns the governor off, or does not ask for it, keeps to them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_scan_that_asks_for_the_governor_gets_it_beside_a_delay() {
        use std::sync::atomic::Ordering;
        use tokio::io::AsyncReadExt;
        for (ip, adaptive, two) in [
            ("127.0.0.19", Some(true), false),
            ("127.0.0.20", Some(false), true),
            ("127.0.0.21", None, true),
        ] {
            // Each port keeps its connection and says nothing, so a probe waits for a banner
            // and a connection the scan has open is a probe in flight.
            let (open, most) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
            let mut ports = Vec::new();
            for _ in 0..40 {
                let l = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
                ports.push(l.local_addr().unwrap().port());
                let (open, most) = (Arc::clone(&open), Arc::clone(&most));
                tokio::spawn(async move {
                    while let Ok((mut sock, _)) = l.accept().await {
                        most.fetch_max(open.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        let open = Arc::clone(&open);
                        tokio::spawn(async move {
                            let mut sent = [0u8; 1024];
                            while sock.read(&mut sent).await.is_ok_and(|n| n > 0) {}
                            open.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                });
            }
            let mut asked = serde_json::json!({
                "targets": [ip], "ports": ports, "tasks": 2, "delay": 10, "timeout": 2000,
                "service_detection": true, "posture": "balanced",
            });
            if let Some(adaptive) = adaptive {
                asked["adaptive"] = adaptive.into();
            }
            let params: ScanParams = serde_json::from_value(asked).unwrap();
            let (tx, mut rx) = mpsc::unbounded_channel::<StreamEvent>();
            let scan = tokio::spawn(async move { run_connect_scan(&params, tx).await });
            // Enough of them for the slots to have been filled many times over.
            let mut found = 0;
            while found < 12 {
                found += usize::from(rx.recv().await.expect("an open port").kind == "result");
            }
            drop(rx);
            let _ = scan.await;
            let most = most.load(Ordering::SeqCst);
            // One more can seem open for as long as its end takes to be read here. The
            // governor starts at four.
            assert_eq!(most <= 3, two, "{ip}: {most} probes in flight at most");
        }
    }

    fn target(text: &str) -> Result<Target, String> {
        Target::try_from(text.to_string())
    }

    #[test]
    fn a_range_gives_its_hosts_in_either_family() {
        let hosts = |text: &str| target(text).unwrap().hosts().collect::<Vec<_>>();
        assert_eq!(hosts(" example.com "), ["example.com"]);
        assert_eq!(hosts("2001:db8::1"), ["2001:db8::1"]);
        assert_eq!(hosts("192.0.2.9/30"), ["192.0.2.9", "192.0.2.10"]);
        assert_eq!(hosts("192.0.2.9/31"), ["192.0.2.8", "192.0.2.9"]);
        assert_eq!(hosts("255.255.255.255/32"), ["255.255.255.255"]);
        let v6 = hosts("2001:db8::7/120");
        assert_eq!(v6.len(), 256);
        assert_eq!((&*v6[0], &*v6[255]), ("2001:db8::", "2001:db8::ff"));
        for largest in ["10.0.0.0/8", "2001:db8::/104"] {
            let n = target(largest).unwrap().count();
            assert!(n >= (1 << 24) - 2, "{largest}: {n}");
        }
    }

    /// A range too large or misread is refused as the scan is read, by name, rather than
    /// scanned as a host that answers nothing.
    #[test]
    fn a_range_that_cannot_be_scanned_is_refused() {
        for bad in [
            "10.0.0.0/7",
            "0.0.0.0/0",
            "2001:db8::/64",
            "::/0",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0/8",
            "example.com/24",
            "https://example.com/",
        ] {
            let asked = serde_json::json!({"targets": ["127.0.0.1", bad], "ports": [80]});
            let why = serde_json::from_value::<ScanParams>(asked).unwrap_err();
            assert!(why.to_string().contains(bad), "{bad}: {why}");
        }
    }

    /// A scan makes a probe only once there is a slot for it, however many hosts and ports
    /// it has, and stops soon after nobody reads it, with the governor or without.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_large_range_is_not_held_all_at_once() {
        let alive = || {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        };
        for (range, adaptive) in [("127.20.0.0/21", true), ("127.21.0.0/21", false)] {
            let mut params = scan_of(range, (40001..=40100).collect(), None);
            (params.adaptive, params.tasks) = (Some(adaptive), 8);
            params.max_concurrency = Some(8);
            assert_eq!(params.probes(), 204_600);
            let before = alive();
            let (tx, mut rx) = mpsc::unbounded_channel::<StreamEvent>();
            let scan = tokio::spawn(async move { run_connect_scan(&params, tx).await });
            while rx.recv().await.expect("some progress").kind != "progress" {}
            let most = (0..50).map(|_| alive()).max().unwrap();
            // The scan and its governor beside the probes.
            assert!(most <= before + 8 + 4, "{range}: {most} tasks");
            drop(rx);
            let ended = tokio::time::timeout(Duration::from_secs(5), scan).await;
            assert!(!ended.expect("the scan ended").unwrap(), "{range}");
        }
    }

    #[test]
    fn a_rate_cap_that_cannot_be_kept_is_refused_as_it_is_read() {
        for cap in [
            r#"{"per_second": 0, "parallel": 2, "hosts": ["h"]}"#,
            r#"{"per_second": 5, "parallel": 0, "hosts": ["h"]}"#,
            r#"{"per_second": 5, "parallel": 2, "hosts": []}"#,
            r#"{"per_second": 5, "parallel": 2}"#,
        ] {
            let asked = serde_json::json!({
                "targets": ["h"], "ports": [80], "rate_cap": serde_json::from_str::<serde_json::Value>(cap).unwrap(),
            });
            assert!(
                serde_json::from_value::<ScanParams>(asked).is_err(),
                "{cap}"
            );
        }
    }

    /// End-to-end liveness of the adaptive path: probes spawn, the governor loop
    /// ticks and emits telemetry, and the scan shuts down cleanly with a `done`.
    /// Scans a block of almost-certainly-closed localhost ports (RST => fast
    /// "delivered" samples) so it runs in well under a second without depending
    /// on any listening service.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn adaptive_scan_completes_and_emits_telemetry() {
        let ports: Vec<u16> = (52000..52080).collect(); // 80 ports => adaptive path
        let params = ScanParams {
            targets: vec![Target::try_from("127.0.0.1".to_string()).unwrap()],
            ports,
            tasks: 32,
            timeout: 300,
            delay: 0,
            service_detection: false,
            adaptive: None,
            max_concurrency: Some(128),
            posture: None,
            resolve: Vec::new(),
            block_internal: false,
            rate_cap: None,
            sends: None,
        };

        let (tx, mut rx) = mpsc::unbounded_channel::<StreamEvent>();
        let scan = tokio::spawn(async move { run_connect_scan(&params, tx).await });

        let mut saw_done = false;
        let mut saw_governor = false;
        // hard ceiling so a hang fails the test instead of blocking forever
        let collect = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(ev) = rx.recv().await {
                match ev.kind.as_str() {
                    "governor" => saw_governor = true,
                    "done" => {
                        saw_done = true;
                        break;
                    }
                    _ => {}
                }
            }
        })
        .await;

        assert!(collect.is_ok(), "adaptive scan hung (no done within 10s)");
        assert!(saw_done, "scan must emit a done event");
        assert!(
            saw_governor,
            "adaptive scan must emit at least one governor telemetry tick"
        );
        let _ = scan.await;
    }
}
