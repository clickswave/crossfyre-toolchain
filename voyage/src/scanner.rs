use crate::scanners::active_scan;
use crate::scanners::wildcard::Wildcards;
use crate::store::{Store, Work};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep};

/// Configuration for a single enumeration run.
#[derive(Clone)]
pub struct EnumConfig {
    pub scan_id: String,
    pub tasks: usize,
    pub interval_ms: u64,
    pub exclude_active_techniques: Vec<String>,
    pub http_probing_ports: Vec<u16>,
    pub https_probing_ports: Vec<u16>,
    pub active_user_agent: String,
    pub active_random_user_agent: bool,
    pub dns_server: String,
    /// Adaptive rate limiting for the ACTIVE brute-force: tune concurrency from
    /// DNS health (timeout/SERVFAIL rate). Off = fixed `tasks`.
    pub adaptive_rate: bool,
    /// Adaptive resilience: retry transient DNS failures (lossy UDP) to recover
    /// subdomains that would otherwise be dropped.
    pub adaptive_resilience: bool,
    /// Controller posture: stealth | balanced | throughput.
    pub posture: String,
    /// Evasiveness posture: present as a real browser (default) vs neutral.
    pub evasive: bool,
    /// Attribution token for authorized programs (sent as X-Bug-Bounty).
    pub identify: Option<String>,
    /// Refuse to connect to private / reserved addresses when probing.
    ///
    /// Set by the public free tools. Liveness probing dials whatever names the
    /// passive sources returned for a domain the caller chose, so an attacker
    /// who registers a domain with records pointing inward can otherwise aim
    /// those probes at our own network.
    pub block_internal: bool,
    /// The names and ports an HTTP or HTTPS probe may go to. A name it does not list is
    /// still looked up, as that goes to the resolvers, and is not probed; one it excludes
    /// is neither. None probes every name, as an enum always has.
    pub scope: Option<cfx_scope::Scope>,
    /// How many words were left out of the names to try, as the scope excludes the names
    /// they make, for the scan's log.
    pub words_excluded: usize,
    /// How many names the passive sources gave were left out, as they are not host names,
    /// for the scan's log.
    pub names_dropped: usize,
    /// The passive sources that did not answer, for the scan's log.
    pub sources_failed: Vec<crate::scanners::passive_scan::Unanswered>,
    /// Follow a probe's redirects. A caller that checks each destination itself sets it
    /// false, as a hop followed here is one that caller never sees.
    pub follow_redirects: bool,
    /// Where the enum's HTTP probing and passive lookups go. DNS queries are not
    /// HTTP and go to the configured or public resolvers from this machine.
    pub egress: transport::Egress,
    /// Hard limits on the HTTP and HTTPS probes, held while the enum runs.
    pub rate_cap: Option<transport::limit::Cap>,
    /// Ask the resolvers for the A, AAAA and CNAME records of each name found, by the
    /// passive sources or a word, and send them with its result (see [`crate::records`]).
    pub resolve_names: bool,
}

/// How many names' records are asked for at once.
const RESOLVING_AT_ONCE: usize = 16;

/// The longest the names the passive sources found are asked about, all of them
/// together. Resolvers that answer get through tens of thousands of names in it. Ones
/// that do not would otherwise hold the enum for 15 seconds every 16 names.
const PASSIVE_TIMEOUT: Duration = Duration::from_secs(600);

/// Events streamed from the daemon to the enum client over TCP.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamEvent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subdomain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_found: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    // Adaptive-rate telemetry (kind == "governor"): the controller's current
    // operating point, for the pacing strip. The same values the controller
    // hands the engine each tick, read here rather than decided here. Emitted
    // only in tuning builds; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// A found name's records, when the enum asks for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<crate::records::Records>,
    /// Set on a result only when it is more than a name: `low` for one whose CNAMEs end
    /// in a name that does not exist, a takeover lead the takeover check grades.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
}

pub struct Scanner<S: Store> {
    pub config: Arc<EnumConfig>,
    pub store: Arc<S>,
}

impl<S: Store> Scanner<S> {
    pub fn new(config: EnumConfig, store: Arc<S>) -> Self {
        Scanner {
            config: Arc::new(config),
            store,
        }
    }

    /// The cap every request of the enumeration is held to, when it was given one.
    pub fn rate_cap(&self) -> Option<&transport::limit::Cap> {
        self.config.rate_cap.as_ref()
    }

    /// Emit the results the passive sources gave, which the daemon stored before the scan
    /// started, then run the active workers and stream every event. When whoever reads the
    /// events is gone, no further name is looked up or tried. Gives back false when that
    /// left out a name the passive sources found; a word not tried is still queued in the
    /// store. An enum that is read and could not try every word is an error.
    pub async fn run_headless_stream(
        &self,
        tx: mpsc::UnboundedSender<StreamEvent>,
    ) -> Result<bool, String> {
        let arc_tx = Arc::new(tx);
        // Held until the enum ends.
        let _cap = self.config.rate_cap.clone().map(transport::limit::hold);

        // The passive results first, which prepare_enum stored, each with its records
        // when they are asked for.
        let passive_results = self.store.passive_results(&self.config.scan_id).await?;
        let mut left_out = LeftOut {
            words_excluded: self.config.words_excluded,
            names_dropped: self.config.names_dropped,
            sources_failed: self.config.sources_failed.clone(),
            ..Default::default()
        };
        if self.config.resolve_names {
            let by = Instant::now() + PASSIVE_TIMEOUT;
            (left_out.names_excluded, left_out.names_late) =
                resolve_passive(&self.config, passive_results, &arc_tx, by).await;
        } else {
            for r in passive_results {
                let _ = arc_tx.send(passive_event(r, None));
            }
        }
        let all_looked_up = left_out.names_late == 0 || !arc_tx.is_closed();
        let tried = Arc::new(Tried::default());

        // Every worker's resolver and client before the first name, as an enum that cannot
        // have them tries nothing. One with no word to try needs none.
        let max_conc = self.config.tasks.max(1);
        let workers = match self.store.left(&self.config.scan_id).await? {
            0 => 0,
            _ => max_conc,
        };
        let tools = (0..workers)
            .map(|_| Tools::new(&self.config))
            .collect::<Result<Vec<_>, _>>()?;

        // Spawn active worker tasks. When adaptive is on, a controller ticker sizes
        // concurrency/delay from live DNS health and the workers gate + retry; else
        // the fixed pool runs exactly as before.
        let mut join_set = tokio::task::JoinSet::new();
        let adaptive_on = self.config.adaptive_rate || self.config.adaptive_resilience;
        let ticker_handle = if adaptive_on {
            let posture = adaptive::Posture::from_str_lenient(&self.config.posture);
            let max_conc = max_conc as u64;
            let caps = adaptive::Caps {
                min_concurrency: 1,
                max_concurrency: max_conc as u32,
                max_delay_ms: 5_000,
                max_retries: 5,
            };
            let shared = Arc::new(AdaptiveShared {
                window: Mutex::new(adaptive::HealthWindow::new(200, 20)),
                target_conc: AtomicU64::new(if self.config.adaptive_rate {
                    1
                } else {
                    max_conc
                }),
                delay_ms: AtomicU64::new(self.config.interval_ms),
                score_bits: AtomicU64::new(1.0f64.to_bits()),
                rate_on: self.config.adaptive_rate,
                drained: AtomicBool::new(false),
                resilience: adaptive::ResilienceController::new(posture, caps.max_retries),
            });
            let stop = Arc::new(AtomicBool::new(false));
            let ticker = tokio::spawn(controller_tick(
                Arc::clone(&shared),
                posture,
                caps,
                self.config.interval_ms,
                Arc::clone(&stop),
                Some(Arc::clone(&arc_tx)),
            ));
            for (i, tools) in (0..).zip(tools) {
                join_set.spawn(adaptive_task_handle(
                    Arc::clone(&self.config),
                    tools,
                    Arc::clone(&self.store),
                    Arc::clone(&arc_tx),
                    Arc::clone(&shared),
                    Arc::clone(&tried),
                    i,
                ));
            }
            emit_log(
                &Some(Arc::clone(&arc_tx)),
                "info",
                &format!(
                    "Adaptive active enum on: posture={} rate={} resilience={} max_concurrency={}",
                    self.config.posture,
                    self.config.adaptive_rate,
                    self.config.adaptive_resilience,
                    max_conc
                ),
            );
            Some((ticker, stop))
        } else {
            for tools in tools {
                join_set.spawn(task_handle(
                    Arc::clone(&self.config),
                    tools,
                    Arc::clone(&self.store),
                    Arc::clone(&arc_tx),
                    Arc::clone(&tried),
                ));
            }
            None
        };

        while let Some(res) = join_set.join_next().await {
            if let Err(e) = res {
                emit_log(
                    &Some(Arc::clone(&arc_tx)),
                    "error",
                    &format!("Task panicked: {e:?}"),
                );
            }
        }

        if let Some((ticker, stop)) = ticker_handle {
            stop.store(true, Ordering::Relaxed);
            ticker.abort();
        }

        left_out.wildcards = tried.wildcards.counts();
        left_out.untold = tried.wildcards.untold();
        left_out.failed = tried.failed.lock().unwrap().clone();
        for (level, line) in left_out.lines() {
            emit_log(&Some(Arc::clone(&arc_tx)), level, &line);
        }

        // The workers end once every name is tried, or when nobody reads the enum.
        if !arc_tx.is_closed() {
            let left = self.store.left(&self.config.scan_id).await?;
            if left > 0 {
                return Err(format!("the workers ended with names not tried: {left}"));
            }
        }

        // Get final totals and send "done"
        let (found, not_found) = self
            .store
            .totals(&self.config.scan_id)
            .await
            .unwrap_or((0, 0));

        let _ = arc_tx.send(StreamEvent {
            kind: "done".to_string(),
            found: Some(found as usize),
            not_found: Some(not_found as usize),
            total: Some((found + not_found) as usize),
            operation_id: None,
            subdomain: None,
            status: None,
            source: None,
            log_level: None,
            message: None,
            error: None,
            ..Default::default()
        });

        Ok(all_looked_up)
    }
}

/// How many names an enum did not try, look up or check, by why. Said at its end: each word
/// tried has lines of its own, and whoever reads a scan back is given only the latest.
#[derive(Default)]
struct LeftOut {
    words_excluded: usize,
    names_dropped: usize,
    sources_failed: Vec<crate::scanners::passive_scan::Unanswered>,
    names_excluded: usize,
    names_late: usize,
    /// Names not listed for each wildcard, by the name it is under, the most first.
    wildcards: Vec<(String, usize)>,
    /// Names listed with no telling whether a wildcard gave their answer.
    untold: usize,
    failed: Failed,
}

/// What the workers of an enum learn of its words between them.
#[derive(Default)]
struct Tried {
    wildcards: Wildcards,
    failed: Mutex<Failed>,
}

/// The words of an enum not found though a lookup of them failed, so that they may exist.
#[derive(Default, Clone)]
struct Failed {
    words: usize,
    /// Why the first of them did.
    why: String,
}

impl Failed {
    /// Count the word `result` is of, if it is one of them.
    fn note(&mut self, result: &active_scan::ActiveScanResult) {
        let Some(why) = result.failed() else { return };
        if self.words == 0 {
            self.why = why.to_string();
        }
        self.words += 1;
    }
}

/// How many wildcards have a line of their own at an enum's end.
const WILDCARDS_NAMED: usize = 5;

impl LeftOut {
    /// A log line, with its level, for each count that is not zero, and one for the
    /// sources that did not answer.
    fn lines(&self) -> Vec<(&'static str, String)> {
        let named = self.wildcards.len().min(WILDCARDS_NAMED);
        let (named, others) = self.wildcards.split_at(named);
        let others: usize = others.iter().map(|(_, n)| n).sum();
        let named = named.iter().map(|(under, n)| {
            let what = format!("names not listed, as *.{under} gives every name their answer");
            ("warn", what, *n)
        });
        let failed = format!(
            "words counted as not found though a lookup of them failed ({})",
            self.failed.why
        );
        let counts = [
            (
                "info",
                "words not tried, as the scope excludes their names",
                self.words_excluded,
            ),
            (
                "warn",
                "names the passive sources gave that are not host names, left out",
                self.names_dropped,
            ),
            (
                "info",
                "names the scope excludes, listed without being looked up",
                self.names_excluded,
            ),
            (
                "warn",
                "names listed without being looked up, as the time for lookups ran out",
                self.names_late,
            ),
            (
                "warn",
                "names not listed, as other wildcards give every name their answer",
                others,
            ),
            (
                "warn",
                "names listed that a wildcard may have answered for, as the lookups to check \
                 it failed or its answers are too many",
                self.untold,
            ),
            ("warn", &failed, self.failed.words),
        ]
        .map(|(level, what, n)| (level, what.to_string(), n));
        named
            .chain(counts)
            .filter(|(_, _, n)| *n > 0)
            .map(|(level, what, n)| (level, format!("{what}: {n}")))
            .chain(
                crate::scanners::passive_scan::without(&self.sources_failed)
                    .map(|line| ("warn", line)),
            )
            .collect()
    }
}

/// The result a name the passive sources found is sent as.
fn passive_event(
    r: crate::store::PassiveResult,
    dns: Option<crate::records::Records>,
) -> StreamEvent {
    result_event(r.full_subdomain, "found", r.source, dns)
}

/// A name's result, with its records when they were asked for. A name whose CNAMEs end
/// in a name that does not exist is graded low.
fn result_event(
    name: String,
    status: &str,
    source: String,
    dns: Option<crate::records::Records>,
) -> StreamEvent {
    let dangling = dns
        .as_ref()
        .is_some_and(|d| d.answer == crate::records::Answer::Dangling);
    StreamEvent {
        kind: "result".to_string(),
        subdomain: Some(name),
        status: Some(status.to_string()),
        source: Some(source),
        dns,
        severity: dangling.then(|| "low".to_string()),
        ..Default::default()
    }
}

/// The records of `name`, a name found, when the enum asks for them: those that came in
/// the time one name has, or by `by` when that is sooner.
async fn records_of(
    config: &EnumConfig,
    resolver: &hickory_resolver::TokioResolver,
    name: &str,
    by: Option<Instant>,
) -> Option<crate::records::Records> {
    if !config.resolve_names {
        return None;
    }
    let fence = crate::records::Fence {
        scope: config.scope.as_ref(),
        block_internal: config.block_internal,
    };
    let longest = Instant::now() + crate::records::NAME_TIMEOUT;
    let by = by.map_or(longest, |by| by.min(longest));
    Some(crate::records::resolve(resolver, name, &fence, by).await)
}

/// Send each of `found` with its records, asked of the enum's resolvers a few names at a
/// time until `by`, or until nobody reads `tx`. A name is sent as soon as its records are
/// in, so the order is not kept. A name the scope excludes, one not reached, and every name
/// when no resolver can be built, is sent without records. Gives back how many the scope excludes
/// and how many were not reached.
async fn resolve_passive(
    config: &Arc<EnumConfig>,
    found: Vec<crate::store::PassiveResult>,
    tx: &Arc<mpsc::UnboundedSender<StreamEvent>>,
    by: Instant,
) -> (usize, usize) {
    let (left_alone, found): (Vec<_>, Vec<_>) = found
        .into_iter()
        .partition(|r| crate::fence::excluded(&r.full_subdomain, config.scope.as_ref()));
    let excluded = left_alone.len();
    for r in left_alone {
        let _ = tx.send(passive_event(r, None));
    }
    // To a String before any await: the resolver's error is not Send.
    let built = crate::libs::dns::create_resolver(Some(config.dns_server.as_str()))
        .map_err(|e| e.to_string());
    let resolver = match built {
        Ok(r) => Arc::new(r),
        Err(e) => {
            emit_log(
                &Some(Arc::clone(tx)),
                "error",
                &format!("DNS resolver error, so no records were asked for: {e}"),
            );
            for r in found {
                let _ = tx.send(passive_event(r, None));
            }
            return (excluded, 0);
        }
    };
    let mut left = found.into_iter();
    let mut asking = tokio::task::JoinSet::new();
    loop {
        while asking.len() < RESOLVING_AT_ONCE
            && Instant::now() < by
            && !tx.is_closed()
            && let Some(r) = left.next()
        {
            let (config, resolver) = (Arc::clone(config), Arc::clone(&resolver));
            asking.spawn(async move {
                let dns = records_of(&config, &resolver, &r.full_subdomain, Some(by)).await;
                (r, dns)
            });
        }
        match asking.join_next().await {
            Some(Ok((r, dns))) => {
                let _ = tx.send(passive_event(r, dns));
            }
            Some(Err(e)) => emit_log(
                &Some(Arc::clone(tx)),
                "error",
                &format!("asking for a name's records failed: {e}"),
            ),
            None => break,
        }
    }
    let late = left.len();
    for r in left {
        let _ = tx.send(passive_event(r, None));
    }
    (excluded, late)
}

/// What one worker looks names up with, and probes them with.
struct Tools {
    resolver: hickory_resolver::TokioResolver,
    client: transport::Client,
}

impl Tools {
    fn new(config: &EnumConfig) -> Result<Self, String> {
        let resolver = crate::libs::dns::create_resolver(Some(config.dns_server.as_str()))
            .map_err(|e| format!("DNS resolver error: {e}"))?;
        let user_agent = if config.active_random_user_agent {
            crate::libs::rng::user_agent()
        } else {
            config.active_user_agent.clone()
        };
        let client = probe_client(config, &user_agent)
            .map_err(|e| format!("HTTP client build error: {e}"))?;
        Ok(Self { resolver, client })
    }
}

async fn task_handle<S: Store>(
    config: Arc<EnumConfig>,
    Tools { resolver, client }: Tools,
    store: Arc<S>,
    event_tx: Arc<mpsc::UnboundedSender<StreamEvent>>,
    tried: Arc<Tried>,
) {
    loop {
        if config.interval_ms > 0 {
            sleep(Duration::from_millis(config.interval_ms)).await;
        }
        // Whoever asked for the enumeration has gone: the names left stay queued.
        if event_tx.is_closed() {
            return;
        }

        let work: Work = match store.claim(&config.scan_id).await {
            Ok(Some(w)) => w,
            Ok(None) => {
                // No queued work - check if any tasks are still actively scanning
                match store.trying(&config.scan_id).await {
                    Ok(true) => {
                        sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    _ => return,
                }
            }
            Err(e) => {
                emit_log(
                    &Some(event_tx.clone()),
                    "error",
                    &format!("claiming a name failed: {e}"),
                );
                sleep(Duration::from_millis(200)).await;
                continue;
            }
        };

        let name = &work.full_subdomain;
        let scan_result =
            active_scan::execute(&resolver, &client, &config, &tried.wildcards, name).await;

        // Log negative results (debug/info level only)
        for neg in &scan_result.negatives {
            emit_log(&Some(event_tx.clone()), &neg.level, &neg.description);
        }
        note_wildcard(
            &scan_result,
            &work.full_subdomain,
            &tried.wildcards,
            &event_tx,
        );

        let status = if scan_result.found {
            "found"
        } else {
            "not_found"
        };
        let source = &scan_result.source;

        if let Err(e) = store.record(work.entry_id, status, source).await {
            emit_log(
                &Some(event_tx.clone()),
                "error",
                &format!("recording a name failed: {e}"),
            );
            let _ = store.release(work.entry_id).await;
            continue;
        }
        tried.failed.lock().unwrap().note(&scan_result);

        if scan_result.found {
            emit_log(
                &Some(event_tx.clone()),
                "info",
                &format!("FOUND: {} ({})", work.full_subdomain, source),
            );
        }

        let dns = if scan_result.found {
            records_of(&config, &resolver, &work.full_subdomain, None).await
        } else {
            None
        };
        let _ = event_tx.send(result_event(
            work.full_subdomain,
            status,
            source.clone(),
            dns,
        ));
    }
}

/// Say and count that `name` is not listed, when what answered for it is a wildcard, or
/// that it is listed with no telling whether one did.
fn note_wildcard(
    result: &active_scan::ActiveScanResult,
    name: &str,
    wildcards: &Wildcards,
    event_tx: &Arc<mpsc::UnboundedSender<StreamEvent>>,
) {
    if let Some(under) = &result.wildcard {
        wildcards.left_out(under);
        emit_log(
            &Some(Arc::clone(event_tx)),
            "info",
            &format!("{name} gets the answer *.{under} gives every name"),
        );
    } else if result.untold {
        wildcards.listed_untold();
        emit_log(
            &Some(Arc::clone(event_tx)),
            "info",
            &format!("{name} is listed, though a wildcard may have answered for it"),
        );
    }
}

/// The client an enum worker probes found names over HTTP and HTTPS with.
pub(crate) fn probe_client(
    config: &EnumConfig,
    user_agent: &str,
) -> Result<transport::Client, transport::BuildError> {
    let mut extra_headers = transport::HeaderMap::new();
    if let Some(token) = &config.identify {
        if let Ok(val) = transport::HeaderValue::from_str(token) {
            extra_headers.insert(transport::HeaderName::from_static("x-bug-bounty"), val);
        }
    }
    let ports = [&config.http_probing_ports[..], &config.https_probing_ports].concat();
    transport::build_client(
        transport::ClientConfig {
            block_internal: config.block_internal,
            keep_out: crate::fence::kept_out(config.scope.as_ref(), ports),
            redirect: if config.follow_redirects {
                transport::Redirect::Limited(5)
            } else {
                transport::Redirect::None
            },
            timeout: Some(Duration::from_secs(10)),
            user_agent: Some(user_agent.to_string()),
            emulate: config.evasive,
            extra_headers,
            ..Default::default()
        },
        &config.egress,
    )
}

fn emit_log(event_tx: &Option<Arc<mpsc::UnboundedSender<StreamEvent>>>, level: &str, msg: &str) {
    if let Some(tx) = event_tx {
        let _ = tx.send(StreamEvent {
            kind: "log".to_string(),
            log_level: Some(level.to_string()),
            message: Some(msg.to_string()),
            operation_id: None,
            total: None,
            subdomain: None,
            status: None,
            source: None,
            found: None,
            not_found: None,
            error: None,
            ..Default::default()
        });
    }
}

// ---------------------------------------------------------------------------
// Adaptive path (active brute-force): controller-driven concurrency + resilience.
// Only used when adaptive_rate and/or adaptive_resilience is set. The fixed pool
// `task_handle` above is left untouched, so a non-adaptive scan is unchanged.
// ---------------------------------------------------------------------------

/// Classify one active-scan outcome for the health signal. A transient DNS
/// failure (timeout / SERVFAIL / network) is told from an NXDOMAIN, which is a
/// healthy definitive "not found". A name with a
/// wildcard's answer for one family is definitive only when the other's lookup did not
/// fail, as that one may hold an address of its own.
fn classify(res: &active_scan::ActiveScanResult) -> adaptive::ProbeClass {
    use adaptive::ProbeClass;
    if res.found {
        return ProbeClass::Success;
    }
    if res.failed().is_some() {
        ProbeClass::Timeout
    } else if res.wildcard.is_some() {
        ProbeClass::Success
    } else {
        ProbeClass::NotFound
    }
}

struct AdaptiveShared {
    window: Mutex<adaptive::HealthWindow>,
    target_conc: AtomicU64,
    delay_ms: AtomicU64,
    score_bits: AtomicU64,
    rate_on: bool,
    drained: AtomicBool,
    resilience: adaptive::ResilienceController,
}

async fn controller_tick(
    shared: Arc<AdaptiveShared>,
    posture: adaptive::Posture,
    caps: adaptive::Caps,
    start_delay_ms: u64,
    stop: Arc<AtomicBool>,
    // Used only by the tuning build to stream the operating point to the
    // dashboard. Threaded unconditionally so the signature does not fork.
    event_tx: Option<Arc<mpsc::UnboundedSender<StreamEvent>>>,
) {
    let _ = &event_tx;
    let mut rc = adaptive::RateController::new(posture, caps, start_delay_ms);
    #[cfg(feature = "tuning")]
    let mut ticks: u32 = 0;
    loop {
        sleep(Duration::from_millis(250)).await;
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let stats = { shared.window.lock().unwrap().stats() };
        let dir = rc.tick(&stats);
        if shared.rate_on {
            shared
                .target_conc
                .store(dir.concurrency as u64, Ordering::Relaxed);
            shared.delay_ms.store(dir.delay_ms, Ordering::Relaxed);
        }
        shared
            .score_bits
            .store(rc.last_score().to_bits(), Ordering::Relaxed);

        // Publish the operating point about once a second. Compiled only in the
        // tuning build, so a default daemon emits no governor events and its
        // wire is unchanged.
        #[cfg(feature = "tuning")]
        {
            ticks += 1;
            if ticks % 4 == 0
                && let Some(tx) = &event_tx
            {
                let _ = tx.send(StreamEvent {
                    kind: "governor".to_string(),
                    concurrency: Some(dir.concurrency),
                    delay_ms: Some(dir.delay_ms),
                    posture: Some(format!("{:?}", rc.posture()).to_lowercase()),
                    score: Some(rc.last_score()),
                    ..Default::default()
                });
            }
        }
    }
}

async fn adaptive_task_handle<S: Store>(
    config: Arc<EnumConfig>,
    Tools { resolver, client }: Tools,
    store: Arc<S>,
    event_tx: Arc<mpsc::UnboundedSender<StreamEvent>>,
    shared: Arc<AdaptiveShared>,
    tried: Arc<Tried>,
    worker_index: u64,
) {
    loop {
        // Concurrency gate: park while above the controller's current target.
        if shared.rate_on {
            while worker_index >= shared.target_conc.load(Ordering::Relaxed).max(1) {
                if shared.drained.load(Ordering::Relaxed) || event_tx.is_closed() {
                    return;
                }
                sleep(Duration::from_millis(80)).await;
            }
        }
        let delay = if shared.rate_on {
            shared.delay_ms.load(Ordering::Relaxed)
        } else {
            config.interval_ms
        };
        if delay > 0 {
            sleep(Duration::from_millis(delay)).await;
        }
        if event_tx.is_closed() {
            return;
        }

        let work: Work = match store.claim(&config.scan_id).await {
            Ok(Some(w)) => w,
            Ok(None) => match store.trying(&config.scan_id).await {
                Ok(true) => {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }
                _ => {
                    shared.drained.store(true, Ordering::Relaxed);
                    return;
                }
            },
            Err(e) => {
                emit_log(
                    &Some(event_tx.clone()),
                    "error",
                    &format!("claiming a name failed: {e}"),
                );
                sleep(Duration::from_millis(200)).await;
                continue;
            }
        };

        // Resolve with health-gated retries: a timed-out/SERVFAIL query on a real
        // subdomain (lossy UDP) is retried instead of being lost.
        let mut attempt = 0u32;
        let scan_result = loop {
            let name = &work.full_subdomain;
            let res =
                active_scan::execute(&resolver, &client, &config, &tried.wildcards, name).await;
            let class = classify(&res);
            {
                shared.window.lock().unwrap().record(class, 0);
            }
            if adaptive::ResilienceController::retryable(class) {
                let score = if config.adaptive_resilience {
                    f64::from_bits(shared.score_bits.load(Ordering::Relaxed))
                } else {
                    1.0
                };
                let d = shared.resilience.decide(
                    class,
                    attempt,
                    &adaptive::HealthStats::empty(),
                    score,
                    None,
                );
                if d.retry {
                    attempt += 1;
                    if d.backoff_ms > 0 {
                        sleep(Duration::from_millis(d.backoff_ms)).await;
                    }
                    continue;
                }
            }
            break res;
        };

        for neg in &scan_result.negatives {
            emit_log(&Some(event_tx.clone()), &neg.level, &neg.description);
        }
        note_wildcard(
            &scan_result,
            &work.full_subdomain,
            &tried.wildcards,
            &event_tx,
        );
        let status = if scan_result.found {
            "found"
        } else {
            "not_found"
        };
        let source = &scan_result.source;
        if let Err(e) = store.record(work.entry_id, status, source).await {
            emit_log(
                &Some(event_tx.clone()),
                "error",
                &format!("recording a name failed: {e}"),
            );
            let _ = store.release(work.entry_id).await;
            continue;
        }
        tried.failed.lock().unwrap().note(&scan_result);
        if scan_result.found {
            emit_log(
                &Some(event_tx.clone()),
                "info",
                &format!("FOUND: {} ({})", work.full_subdomain, source),
            );
        }
        let dns = if scan_result.found {
            records_of(&config, &resolver, &work.full_subdomain, None).await
        } else {
            None
        };
        let _ = event_tx.send(result_event(
            work.full_subdomain,
            status,
            source.clone(),
            dns,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::lab::{Lab, Rec, Turns};
    use crate::records::Answer;
    use crate::store::PassiveResult;

    /// A store that holds only the names the passive sources found.
    struct Passive(Vec<&'static str>);

    impl Store for Passive {
        async fn passive_results(&self, _: &str) -> Result<Vec<PassiveResult>, String> {
            Ok(self
                .0
                .iter()
                .map(|n| PassiveResult {
                    full_subdomain: n.to_string(),
                    source: "crtsh".into(),
                })
                .collect())
        }
        async fn claim(&self, _: &str) -> Result<Option<Work>, String> {
            Ok(None)
        }
        async fn trying(&self, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        async fn record(&self, _: i64, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        async fn release(&self, _: i64) -> Result<(), String> {
            Ok(())
        }
        async fn left(&self, _: &str) -> Result<i64, String> {
            Ok(0)
        }
        async fn totals(&self, _: &str) -> Result<(i64, i64), String> {
            Ok((self.0.len() as i64, 0))
        }
    }

    fn config(dns_server: String, resolve_names: bool) -> EnumConfig {
        EnumConfig {
            scan_id: "s".into(),
            tasks: 1,
            interval_ms: 0,
            exclude_active_techniques: vec![],
            http_probing_ports: vec![],
            https_probing_ports: vec![],
            active_user_agent: "voyage-test".into(),
            active_random_user_agent: false,
            dns_server,
            adaptive_rate: false,
            adaptive_resilience: false,
            posture: "balanced".into(),
            evasive: false,
            identify: None,
            block_internal: true,
            scope: None,
            words_excluded: 0,
            names_dropped: 0,
            sources_failed: Vec::new(),
            follow_redirects: false,
            egress: transport::Egress::Direct,
            rate_cap: None,
            resolve_names,
        }
    }

    /// What an enum of `names`, all found by the passive sources, sends.
    async fn events(config: EnumConfig, names: Vec<&'static str>) -> Vec<StreamEvent> {
        let scanner = Scanner::new(config, Arc::new(Passive(names)));
        let (tx, mut rx) = mpsc::unbounded_channel();
        scanner.run_headless_stream(tx).await.unwrap();
        std::iter::from_fn(|| rx.try_recv().ok()).collect()
    }

    /// The results among them.
    async fn results(config: EnumConfig, names: Vec<&'static str>) -> Vec<StreamEvent> {
        let mut out = events(config, names).await;
        out.retain(|e| e.kind == "result");
        out
    }

    fn said(events: &[StreamEvent], line: &str) -> bool {
        events.iter().any(|e| e.message.as_deref() == Some(line))
    }

    /// Each result's name, sorted, with the answer it came with, if it was looked up.
    fn answers(events: &[StreamEvent]) -> Vec<(&str, Option<Answer>)> {
        let mut out: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "result")
            .map(|e| {
                let answer = e.dns.as_ref().map(|d| d.answer);
                (e.subdomain.as_deref().unwrap_or_default(), answer)
            })
            .collect();
        out.sort_by_key(|(n, _)| *n);
        out
    }

    /// An enum nobody reads looks no further name up and tries no further word, with the
    /// controller or without, and says when it left out a name the passive sources found.
    #[tokio::test]
    async fn an_enum_nobody_reads_tries_no_further_name() {
        let at = || Rec::A("93.184.216.34".parse().unwrap());
        let lab = Lab::with_zone(&[("www.corp.test", at())]).await;
        for (adaptive_rate, resolve_names) in [(false, true), (true, true), (true, false)] {
            let mut config = config(lab.dns_server(), resolve_names);
            (config.adaptive_rate, config.tasks) = (adaptive_rate, 3);
            let words = Arc::new(Words {
                passive: vec!["www.corp.test"],
                words: Mutex::new(vec!["nope.corp.test"; 5]),
            });
            let (tx, rx) = mpsc::unbounded_channel();
            drop(rx);
            let scanner = Scanner::new(config, Arc::clone(&words));
            let ran =
                tokio::time::timeout(Duration::from_secs(20), scanner.run_headless_stream(tx))
                    .await
                    .expect("the enum ended");
            assert_eq!(ran, Ok(!resolve_names));
            assert_eq!(words.words.lock().unwrap().len(), 5);
        }
    }

    /// What an enum of `words` that finds www.corp.test in the passive sources ends with,
    /// and the events it sent.
    async fn ended(
        config: EnumConfig,
        words: Vec<&'static str>,
    ) -> (Result<bool, String>, Vec<StreamEvent>) {
        let words = Words {
            passive: vec!["www.corp.test"],
            words: Mutex::new(words),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let ran = Scanner::new(config, Arc::new(words))
            .run_headless_stream(tx)
            .await;
        (ran, std::iter::from_fn(|| rx.try_recv().ok()).collect())
    }

    /// An enum whose workers cannot look a name up says why and sends no `done`, with the
    /// controller or without. What the passive sources found is still sent, and is all of
    /// an enum that has no word to try.
    #[tokio::test]
    async fn an_enum_that_cannot_look_a_word_up_is_not_done() {
        for adaptive_rate in [false, true] {
            let mut config = config("not-an-ip".into(), false);
            config.adaptive_rate = adaptive_rate;
            let (ran, sent) = ended(config.clone(), vec!["nope.corp.test"]).await;
            let why = ran.expect_err("the enum tried nothing and said it was done");
            assert!(why.contains("invalid DNS server 'not-an-ip'"), "{why}");
            let kinds: Vec<_> = sent.iter().map(|e| e.kind.as_str()).collect();
            assert_eq!(kinds, ["result"], "{sent:?}");

            let (ran, sent) = ended(config, Vec::new()).await;
            assert_eq!(ran, Ok(true));
            assert_eq!(sent.last().map(|e| e.kind.as_str()), Some("done"));
        }
    }

    /// A store of three words whose workers fail as they take one.
    struct Failing;

    impl Store for Failing {
        async fn passive_results(&self, _: &str) -> Result<Vec<PassiveResult>, String> {
            Ok(Vec::new())
        }
        async fn claim(&self, _: &str) -> Result<Option<Work>, String> {
            panic!("a worker failed, as the test asks")
        }
        async fn trying(&self, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        async fn record(&self, _: i64, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        async fn release(&self, _: i64) -> Result<(), String> {
            Ok(())
        }
        async fn left(&self, _: &str) -> Result<i64, String> {
            Ok(3)
        }
        async fn totals(&self, _: &str) -> Result<(i64, i64), String> {
            Ok((0, 0))
        }
    }

    /// Nor is one whose workers all ended before the last word.
    #[tokio::test]
    async fn an_enum_whose_workers_all_failed_is_not_done() {
        for adaptive_rate in [false, true] {
            let mut config = config("127.0.0.1:9".into(), false);
            config.adaptive_rate = adaptive_rate;
            let (tx, mut rx) = mpsc::unbounded_channel();
            let ran = Scanner::new(config, Arc::new(Failing))
                .run_headless_stream(tx)
                .await;
            assert_eq!(
                ran,
                Err("the workers ended with names not tried: 3".to_string())
            );
            let sent: Vec<StreamEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
            assert!(sent.iter().all(|e| e.kind != "done"), "{sent:?}");
        }
    }

    /// A name the scope excludes is listed and not looked up. One the scope does not
    /// list is looked up, as that goes to the resolvers.
    #[tokio::test]
    async fn a_passive_name_the_scope_excludes_is_not_looked_up() {
        let at = || Rec::A("93.184.216.34".parse().unwrap());
        let lab = Lab::with_zone(&[
            ("www.corp.test", at()),
            ("admin.corp.test", at()),
            ("a.dev.corp.test", at()),
        ])
        .await;
        let mut config = config(lab.dns_server(), true);
        config.scope = Some(
            cfx_scope::parse(&[
                "app.corp.test".to_string(),
                "!admin.corp.test".to_string(),
                "!*.dev.corp.test".to_string(),
            ])
            .0,
        );
        let names = vec!["www.corp.test", "Admin.corp.test.", "a.dev.corp.test"];
        let got = events(config, names).await;
        assert_eq!(
            answers(&got),
            [
                ("Admin.corp.test.", None),
                ("a.dev.corp.test", None),
                ("www.corp.test", Some(Answer::Resolves)),
            ]
        );
        assert!(
            said(
                &got,
                "names the scope excludes, listed without being looked up: 2"
            ),
            "{got:?}"
        );
    }

    /// The names left out as they are not host names are counted in the scan's log, and
    /// an enum that left none out says nothing of them.
    #[tokio::test]
    async fn the_log_says_how_many_passive_names_were_left_out() {
        let line = "names the passive sources gave that are not host names, left out: 3";
        let mut left_out = config("127.0.0.1:9".into(), false);
        left_out.names_dropped = 3;
        assert!(said(&events(left_out, vec!["www.corp.test"]).await, line));

        let none = events(config("127.0.0.1:9".into(), false), vec!["www.corp.test"]).await;
        assert!(
            !none.iter().any(|e| e
                .message
                .as_deref()
                .is_some_and(|m| m.contains("not host names"))),
            "{none:?}"
        );
    }

    /// Names whose lookups are never answered hold an enum up only until its time for
    /// them is over: each is still listed, the ones not reached without records.
    #[tokio::test]
    async fn passive_names_are_all_listed_when_the_time_for_lookups_runs_out() {
        use hickory_resolver::proto::rr::RecordType;
        let names: Vec<&'static str> = (0..RESOLVING_AT_ONCE + 4)
            .map(|i| &*format!("n{i:02}.corp.test").leak())
            .collect();
        let zone: Vec<(&str, Rec)> = names
            .iter()
            .flat_map(|n| {
                [RecordType::CNAME, RecordType::A, RecordType::AAAA].map(|t| (*n, Rec::Silent(t)))
            })
            .collect();
        let lab = Lab::with_zone(&zone).await;
        let config = Arc::new(config(lab.dns_server(), true));
        let found = Passive(names.clone()).passive_results("s").await.unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let by = Instant::now() + Duration::from_millis(500);
        let ended = tokio::time::timeout(
            Duration::from_secs(5),
            resolve_passive(&config, found, &Arc::new(tx), by),
        )
        .await;
        let counts = ended.expect("still looking names up after their time");
        assert_eq!(counts, (0, 4));
        let got: Vec<StreamEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let expected: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, n)| (*n, (i < RESOLVING_AT_ONCE).then_some(Answer::Unanswered)))
            .collect();
        assert_eq!(answers(&got), expected);
    }

    /// The counts of what was left out are the last lines of an enum's log, after those
    /// of every word it tried.
    #[tokio::test]
    async fn the_counts_of_names_left_out_end_the_log() {
        let lab =
            Lab::with_zone(&[("www.corp.test", Rec::A("93.184.216.34".parse().unwrap()))]).await;
        let mut config = config(lab.dns_server(), true);
        config.exclude_active_techniques = vec!["http_probing".into(), "https_probing".into()];
        config.scope = Some(cfx_scope::parse(&["!admin.corp.test".to_string()]).0);
        config.words_excluded = 2;
        config.names_dropped = 3;
        let words = Words {
            passive: vec!["admin.corp.test"],
            words: Mutex::new(vec!["nope.corp.test"; 30]),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        Scanner::new(config, Arc::new(words))
            .run_headless_stream(tx)
            .await
            .unwrap();
        let log: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|e| e.message)
            .collect();
        assert!(log.len() > 30, "{log:?}");
        assert_eq!(
            log[log.len() - 3..],
            [
                "words not tried, as the scope excludes their names: 2",
                "names the passive sources gave that are not host names, left out: 3",
                "names the scope excludes, listed without being looked up: 1",
            ]
        );
        let late = LeftOut {
            names_late: 4,
            ..Default::default()
        };
        let line = "names listed without being looked up, as the time for lookups ran out: 4";
        assert_eq!(late.lines(), [("warn", line.to_string())]);
    }

    #[tokio::test]
    async fn each_passive_name_is_sent_with_its_records_when_they_are_asked_for() {
        let lab = Lab::with_zone(&[
            ("www.corp.test", Rec::A("93.184.216.34".parse().unwrap())),
            ("shop.corp.test", Rec::Cname("gone.herokuapp.test")),
            ("in.corp.test", Rec::A("10.0.0.5".parse().unwrap())),
        ])
        .await;
        let names = vec![
            "www.corp.test",
            "shop.corp.test",
            "old.corp.test",
            "in.corp.test",
        ];
        let got = results(config(lab.dns_server(), true), names.clone()).await;
        assert_eq!(got.len(), names.len(), "{got:?}");
        assert!(got.iter().all(|e| e.status.as_deref() == Some("found")));
        let of = |n: &str| {
            got.iter()
                .find(|e| e.subdomain.as_deref() == Some(n))
                .and_then(|e| e.dns.clone())
                .unwrap_or_else(|| panic!("{n} came without its records: {got:?}"))
        };
        let www = of("www.corp.test");
        assert_eq!(
            (www.answer, www.a.as_slice()),
            (Answer::Resolves, &["93.184.216.34".to_string()][..])
        );
        let shop = of("shop.corp.test");
        assert_eq!(
            (shop.answer, shop.cname.as_slice()),
            (Answer::Dangling, &["gone.herokuapp.test".to_string()][..])
        );
        assert_eq!(of("old.corp.test").answer, Answer::Nxdomain);
        // Only the dangling name is more than a name.
        let graded: Vec<_> = got
            .iter()
            .filter_map(|e| Some((e.subdomain.as_deref()?, e.severity.as_deref()?)))
            .collect();
        assert_eq!(graded, [("shop.corp.test", "low")]);
        // Internal addresses are blocked, so this one is counted and not shown.
        let inside = of("in.corp.test");
        assert_eq!(
            (inside.answer, inside.a.len(), inside.withheld),
            (Answer::Resolves, 0, 1)
        );
        // As the line the daemon sends and keeps says it.
        let shop = got
            .iter()
            .find(|e| e.subdomain.as_deref() == Some("shop.corp.test"))
            .unwrap();
        let line = serde_json::to_value(shop).unwrap();
        assert_eq!(line["dns"]["answer"], "dangling", "{line}");
        assert_eq!(
            line["dns"]["cname"],
            serde_json::json!(["gone.herokuapp.test"]),
            "{line}"
        );
        assert_eq!(line["severity"], "low", "{line}");
        assert!(line["dns"].get("withheld").is_none(), "{line}");
    }

    /// A store with words to try besides the names the passive sources found.
    struct Words {
        passive: Vec<&'static str>,
        words: Mutex<Vec<&'static str>>,
    }

    impl Store for Words {
        async fn passive_results(&self, id: &str) -> Result<Vec<PassiveResult>, String> {
            Passive(self.passive.clone()).passive_results(id).await
        }
        async fn claim(&self, _: &str) -> Result<Option<Work>, String> {
            Ok(self.words.lock().unwrap().pop().map(|n| Work {
                entry_id: 1,
                full_subdomain: n.to_string(),
            }))
        }
        async fn trying(&self, _: &str) -> Result<bool, String> {
            Ok(false)
        }
        async fn record(&self, _: i64, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        async fn release(&self, _: i64) -> Result<(), String> {
            Ok(())
        }
        async fn left(&self, _: &str) -> Result<i64, String> {
            Ok(self.words.lock().unwrap().len() as i64)
        }
        async fn totals(&self, _: &str) -> Result<(i64, i64), String> {
            Ok((1, 1))
        }
    }

    #[tokio::test]
    async fn a_word_found_is_sent_with_its_records_and_one_not_found_without() {
        let lab = Lab::with_zone(&[
            ("www.corp.test", Rec::Cname("edge.cdn.test")),
            ("edge.cdn.test", Rec::A("93.184.216.34".parse().unwrap())),
        ])
        .await;
        let mut config = config(lab.dns_server(), true);
        // The lookups only: a probe would go to the name.
        config.exclude_active_techniques = vec!["http_probing".into(), "https_probing".into()];
        let scanner = Scanner::new(
            config,
            Arc::new(Words {
                passive: Vec::new(),
                words: Mutex::new(vec!["nope.corp.test", "www.corp.test"]),
            }),
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        scanner.run_headless_stream(tx).await.unwrap();
        let mut got = Vec::new();
        while let Ok(e) = rx.try_recv() {
            if e.kind == "result" {
                got.push(e);
            }
        }
        assert_eq!(got.len(), 2, "{got:?}");
        let www = got
            .iter()
            .find(|e| e.subdomain.as_deref() == Some("www.corp.test"))
            .unwrap();
        assert_eq!(www.status.as_deref(), Some("found"));
        let dns = www.dns.as_ref().expect("its records");
        assert_eq!(dns.cname, ["edge.cdn.test"]);
        assert_eq!(dns.a, ["93.184.216.34"]);
        let nope = got
            .iter()
            .find(|e| e.subdomain.as_deref() == Some("nope.corp.test"))
            .unwrap();
        assert_eq!(nope.status.as_deref(), Some("not_found"));
        assert!(nope.dns.is_none());
    }

    /// What an enum of `words` sends, each word's name with whether it was found, sorted,
    /// and the log.
    async fn tried(
        config: EnumConfig,
        words: &[&'static str],
    ) -> (Vec<(String, bool)>, Vec<String>) {
        let words = Words {
            passive: Vec::new(),
            words: Mutex::new(words.to_vec()),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        Scanner::new(config, Arc::new(words))
            .run_headless_stream(tx)
            .await
            .unwrap();
        let (mut names, mut log) = (Vec::new(), Vec::new());
        while let Ok(e) = rx.try_recv() {
            log.extend(e.message);
            if let (Some(name), Some(status)) = (e.subdomain, e.status) {
                names.push((name, status == "found"));
            }
        }
        names.sort();
        (names, log)
    }

    /// In a zone with a wildcard a word is found only when its answer is not the one every
    /// name gets, with the controller or without, and the log says which wildcard it was
    /// and how many names it left out.
    #[tokio::test]
    async fn a_word_a_wildcard_answers_for_is_not_found() {
        let any = Rec::A("203.0.113.5".parse().unwrap());
        let lab = Lab::with_zone(&[
            ("*.corp.test", any.clone()),
            ("www.corp.test", Rec::A("203.0.113.9".parse().unwrap())),
            // The wildcard's address, and one of its own that the wildcard does not have.
            ("six.corp.test", any),
            ("six.corp.test", Rec::Aaaa("2001:db8::9".parse().unwrap())),
        ])
        .await;
        let words = [
            "www.corp.test",
            "six.corp.test",
            "zzqx1.corp.test",
            "zzqx2.corp.test",
        ];
        for adaptive_rate in [false, true] {
            let mut config = config(lab.dns_server(), false);
            config.adaptive_rate = adaptive_rate;
            let (names, log) = tried(config, &words).await;
            let found = |name: &str| (name.to_string(), !name.starts_with("zzqx"));
            let mut expected = words.map(found).to_vec();
            expected.sort();
            assert_eq!(names, expected, "{log:?}");
            assert_eq!(
                log.last().unwrap(),
                "names not listed, as *.corp.test gives every name their answer: 2"
            );
        }
    }

    /// A word whose check for a wildcard could not be made is listed, and the log says so of
    /// the word and at its end.
    #[tokio::test]
    async fn a_word_listed_without_the_check_for_a_wildcard_is_said_to_be() {
        use hickory_resolver::proto::rr::RecordType::A;
        let refused = Rec::Turns(A, Turns::of(vec![None]));
        let at = Rec::A("203.0.113.5".parse().unwrap());
        let lab = Lab::with_zone(&[("*.corp.test", refused), ("www.corp.test", at)]).await;
        let (names, log) = tried(config(lab.dns_server(), false), &["www.corp.test"]).await;
        assert_eq!(names, [("www.corp.test".to_string(), true)], "{log:?}");
        let word = "www.corp.test is listed, though a wildcard may have answered for it";
        assert!(log.iter().any(|l| l == word), "{log:?}");
        assert_eq!(
            log.last().unwrap(),
            "names listed that a wildcard may have answered for, as the lookups to check it \
             failed or its answers are too many: 1"
        );
    }

    /// With the controller, a name that gets the wildcard's address for one family, and
    /// whose lookup for the other failed, is asked for again, and is found by an address of
    /// its own then.
    #[tokio::test]
    async fn a_name_with_a_wildcard_s_answer_and_a_failed_lookup_is_tried_again() {
        use hickory_resolver::proto::rr::RecordType::AAAA;
        let mut answers = vec![None; Turns::FAIL_A_LOOKUP];
        answers.push(Some("2001:db8::9".parse().unwrap()));
        let turns = Turns::of(answers);
        let any = Rec::A("203.0.113.5".parse().unwrap());
        let lab = Lab::with_zone(&[
            ("*.corp.test", any.clone()),
            ("six.corp.test", any),
            ("six.corp.test", Rec::Turns(AAAA, turns)),
        ])
        .await;
        let mut config = config(lab.dns_server(), false);
        config.adaptive_rate = true;
        let (names, log) = tried(config, &["six.corp.test"]).await;
        assert_eq!(names, [("six.corp.test".to_string(), true)], "{log:?}");
    }

    /// The words whose lookup failed are counted at the enum's end, with the controller or
    /// without. No line of their own is above info, as a node passes those on.
    #[tokio::test]
    async fn the_words_whose_lookup_failed_are_counted() {
        use hickory_resolver::proto::rr::RecordType::{A, AAAA};
        let at = Rec::A("203.0.113.5".parse().unwrap());
        let lab = Lab::with_zone(&[
            ("www.corp.test", at),
            // Refused for either address, and for one of them.
            ("api.corp.test", Rec::Refused(A)),
            ("api.corp.test", Rec::Refused(AAAA)),
            ("vpn.corp.test", Rec::Refused(AAAA)),
        ])
        .await;
        for adaptive_rate in [false, true] {
            let mut config = config(lab.dns_server(), false);
            config.exclude_active_techniques = vec!["http_probing".into(), "https_probing".into()];
            config.adaptive_rate = adaptive_rate;
            let words = Words {
                passive: Vec::new(),
                words: Mutex::new(vec![
                    "www.corp.test",
                    "api.corp.test",
                    "vpn.corp.test",
                    "nope.corp.test",
                ]),
            };
            let (tx, mut rx) = mpsc::unbounded_channel();
            Scanner::new(config, Arc::new(words))
                .run_headless_stream(tx)
                .await
                .unwrap();
            let loud: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|e| matches!(e.log_level.as_deref(), Some("warn" | "error")))
                .filter_map(|e| e.message)
                .collect();
            let [line] = &loud[..] else {
                panic!("{loud:?}");
            };
            let what = "words counted as not found though a lookup of them failed (";
            assert!(line.starts_with(what) && line.ends_with("): 2"), "{line}");
            assert!(!line.contains("()"), "{line}");
        }
    }

    /// Without a wildcard, names that share an address are each found, and nothing is said
    /// of one.
    #[tokio::test]
    async fn words_with_one_address_are_found_where_there_is_no_wildcard() {
        let at = || Rec::A("203.0.113.5".parse().unwrap());
        let lab = Lab::with_zone(&[("www.corp.test", at()), ("api.corp.test", at())]).await;
        let words = ["www.corp.test", "api.corp.test", "nope.corp.test"];
        let (names, log) = tried(config(lab.dns_server(), false), &words).await;
        let expected = [("api", true), ("nope", false), ("www", true)];
        assert_eq!(names, expected.map(|(n, f)| (format!("{n}.corp.test"), f)));
        assert!(!log.iter().any(|l| l.contains("*.")), "{log:?}");
    }

    /// The wildcards with the most names have a line each, and the rest one between them.
    #[test]
    fn the_wildcards_with_the_most_names_are_named() {
        let wildcards = (0..7).map(|i| (format!("z{i}.test"), 9 - i)).collect();
        let left_out = LeftOut {
            wildcards,
            ..Default::default()
        };
        let lines = left_out.lines();
        assert_eq!(lines.len(), WILDCARDS_NAMED + 1);
        let first = "names not listed, as *.z0.test gives every name their answer: 9";
        let last = "names not listed, as other wildcards give every name their answer: 7";
        assert_eq!(lines[0], ("warn", first.to_string()));
        assert_eq!(lines[WILDCARDS_NAMED], ("warn", last.to_string()));
    }

    #[tokio::test]
    async fn a_name_is_sent_without_records_when_they_are_not_asked_for() {
        let lab =
            Lab::with_zone(&[("www.corp.test", Rec::A("93.184.216.34".parse().unwrap()))]).await;
        let got = results(config(lab.dns_server(), false), vec!["www.corp.test"]).await;
        assert_eq!(got.len(), 1);
        assert!(got[0].dns.is_none());
        assert!(serde_json::to_value(&got[0]).unwrap().get("dns").is_none());
    }
}
