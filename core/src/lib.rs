use clap::Subcommand;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::fs;
use std::sync::{Arc, OnceLock};
use sysinfo::System;
use tokio::sync::Semaphore;

pub mod api;
pub mod auth;
pub mod creds;
mod egress;
pub mod executor;
mod init_summary;
mod nats_login;
pub mod oast;
mod ops;
pub mod policy;

/// Connecting to an engine on its loopback port, for the helpers that talk to engines
/// themselves: a listener the engines' account does not own is refused before anything
/// is sent to it.
pub mod engine_link {
    pub use crate::ops::listener::{
        connect_blocking as connect, connect_blocking_trusting as connect_trusting, encode, trusted,
    };
}
pub mod os;
pub mod toolchain;

use api::SendApi;
use toolchain::sudo_user::chown_to_invoking_user;

/// Per-workflow metrics so we can log a real-time snapshot ("2 in flight,
/// 1500 done") instead of the misleading cumulative "Processed N" line that
/// makes it look like all ops ran simultaneously.
pub struct WorkflowMetrics {
    in_flight: std::sync::atomic::AtomicUsize,
    completed: std::sync::atomic::AtomicUsize,
}

static WORKFLOW_METRICS: OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, Arc<WorkflowMetrics>>>,
> = OnceLock::new();

pub fn workflow_metrics(workflow_id: &str) -> Arc<WorkflowMetrics> {
    let map =
        WORKFLOW_METRICS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut m = map.lock().unwrap();
    m.entry(workflow_id.to_string())
        .or_insert_with(|| {
            Arc::new(WorkflowMetrics {
                in_flight: 0.into(),
                completed: 0.into(),
            })
        })
        .clone()
}

/// RAII guard that bumps `in_flight` while alive and counts the op as done on
/// drop. Lets us track concurrency through the actual permit lifetime without
/// manual decrement at every return path.
pub struct InFlightGuard {
    metrics: Arc<WorkflowMetrics>,
}
impl InFlightGuard {
    fn start(metrics: Arc<WorkflowMetrics>) -> Self {
        metrics
            .in_flight
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self { metrics }
    }
}
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.metrics
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        self.metrics
            .completed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Workflows the operator has halted from the dashboard. Daemon spawn-tasks
/// check this set after waking from the semaphore but before doing the work,
/// so semaphore-queued probes don't fire after a halt.
static CANCELLED_WORKFLOWS: OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    OnceLock::new();
pub fn cancelled_workflows() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    CANCELLED_WORKFLOWS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}
pub fn is_workflow_cancelled(id: &str) -> bool {
    cancelled_workflows()
        .lock()
        .map(|s| s.contains(id))
        .unwrap_or(false)
}
pub fn cancel_workflow(id: &str) {
    if let Ok(mut s) = cancelled_workflows().lock() {
        s.insert(id.to_string());
    }
    // Drop this workflow's per-target pace state so the map doesn't accumulate.
    if let Some(map) = WORKFLOW_TARGET_PACE.get()
        && let Ok(mut m) = map.lock()
    {
        m.retain(|(wf, _host), _| wf != id);
    }
}
pub fn resume_workflow(id: &str) {
    if let Ok(mut s) = cancelled_workflows().lock() {
        s.remove(id);
    }
}

/// Heuristic: is a discovered content-discovery URL worth recursing into?
/// Recursive discovery re-runs the wordlist inside found directories, so we
/// only recurse into things that look like directories: redirects (commonly
/// dir -> dir/), paths ending in '/', or an extension-less final path segment
/// (e.g. /admin, /api). Files like /robots.txt are skipped.
fn looks_like_directory(found_url: &str, code: i64) -> bool {
    let path = found_url.split(['?', '#']).next().unwrap_or(found_url);
    if path.ends_with('/') {
        return true;
    }
    if matches!(code, 301 | 302 | 307 | 308) {
        return true;
    }
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    !last.is_empty() && !last.contains('.')
}

/// Operations this node has already COMPLETED, so a re-dispatch of the same op
/// (e.g. after pause/resume, which re-sprays still-pending ops and can overlap
/// with tasks still draining from the first dispatch) is skipped instead of
/// probing the target a second time. Only completed ops are recorded, so an op
/// that was dropped mid-flight by a pause is still free to re-run on resume.
static DONE_OPS: OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = OnceLock::new();
fn done_ops() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    DONE_OPS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}
pub fn op_is_done(op_id: &str) -> bool {
    done_ops()
        .lock()
        .map(|s| s.contains(op_id))
        .unwrap_or(false)
}
pub fn mark_op_done(op_id: &str) {
    if let Ok(mut s) = done_ops().lock() {
        s.insert(op_id.to_string());
    }
}

/// Per-workflow semaphore registry. Each workflow is sized at the user's
/// configured `tasks` value (from step 5 of the wizard) - so a distributed scan
/// with tasks=2 runs at most 2 of its ops on this node at once, picking up
/// the next op only after one finishes or fails. The semaphore is fair-FIFO
/// so messages drain in order.
///
/// Hard ceiling: doorward can't handle more than ~100 concurrent probes anyway,
/// so we clamp on the upper end regardless of what the user typed.
static WORKFLOW_SEMAPHORES: OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, Arc<Semaphore>>>,
> = OnceLock::new();

pub fn workflow_semaphore(workflow_id: &str, tasks: usize) -> Arc<Semaphore> {
    let map =
        WORKFLOW_SEMAPHORES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut m = map.lock().unwrap();
    m.entry(workflow_id.to_string())
        .or_insert_with(|| {
            let n = tasks.clamp(1, 200);
            Arc::new(Semaphore::new(n))
        })
        .clone()
}

// ---------------------------------------------------------------------------
// Shared per-target pace.
//
// This process sees every content-discovery chunk for a given target host, so
// it holds ONE persistent, health-driven pace per (workflow, host) instead of
// letting each chunk's controller reset to a cold start. The pace is fed by the
// result/error codes the engine streams back and outputs an inter-probe delay
// every chunk against that host shares: under stress the delay grows so the
// chunks slow down together, and as the target recovers it shrinks. The tuning
// of this arrangement lives in the private `adaptive` crate.
// ---------------------------------------------------------------------------
pub struct TargetPace {
    window: std::sync::Mutex<adaptive::HealthWindow>,
    controller: std::sync::Mutex<adaptive::RateController>,
    /// Current coordinated inter-probe delay (ms) for this target.
    delay_ms: std::sync::atomic::AtomicU64,
    /// Current coordinated per-chunk concurrency. Backs off under stress so the
    /// combined volume against a target stays in a healthy range instead of
    /// being pushed into the state where results silently get dropped.
    tasks: std::sync::atomic::AtomicU64,
    /// Result events observed since the last controller tick (tick cadence).
    since_tick: std::sync::atomic::AtomicU64,
}

impl TargetPace {
    pub fn delay(&self) -> u64 {
        self.delay_ms.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn tasks(&self) -> u64 {
        self.tasks.load(std::sync::atomic::Ordering::Relaxed).max(1)
    }

    /// Record one probe outcome and, every so often, advance the controller and
    /// republish the delay + concurrency. Latency isn't available from the ambulo
    /// stream, so health is driven by response codes only.
    pub fn observe(&self, class: adaptive::ProbeClass) {
        use std::sync::atomic::Ordering;
        {
            let mut w = self.window.lock().unwrap();
            w.record(class, 0);
        }
        let n = self.since_tick.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= adaptive::coord::tick_every() {
            self.since_tick.store(0, Ordering::Relaxed);
            let stats = { self.window.lock().unwrap().stats() };
            let dir = { self.controller.lock().unwrap().tick(&stats) };
            self.delay_ms.store(dir.delay_ms, Ordering::Relaxed);
            self.tasks.store(dir.concurrency as u64, Ordering::Relaxed);
        }
    }
}

/// `(workflow_id, host)` -> the pace controller shared by every task hitting
/// that host in that workflow.
type TargetPaceMap = std::sync::Mutex<std::collections::HashMap<(String, String), Arc<TargetPace>>>;

static WORKFLOW_TARGET_PACE: OnceLock<TargetPaceMap> = OnceLock::new();

/// Get (or create) the coordinated pace for one `(workflow, host)`. `posture`
/// and `base_delay` seed a fresh controller; existing paces are reused so
/// adaptation persists across all of a workflow's chunks against that host.
pub fn target_pace(
    workflow_id: &str,
    host: &str,
    posture: &str,
    base_delay: u64,
    max_tasks: u64,
) -> Arc<TargetPace> {
    let map = WORKFLOW_TARGET_PACE
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut m = map.lock().unwrap();
    m.entry((workflow_id.to_string(), host.to_string()))
        .or_insert_with(|| {
            let p = adaptive::Posture::from_str_lenient(posture);
            let mt = max_tasks.clamp(1, 200) as u32;
            // Envelope + window sizing come from the private `adaptive` crate:
            // concurrency is the primary lever, delay the secondary.
            let caps = adaptive::Caps::for_target(mt);
            Arc::new(TargetPace {
                window: std::sync::Mutex::new(adaptive::HealthWindow::for_target()),
                controller: std::sync::Mutex::new(adaptive::RateController::new_optimistic(
                    p, caps, base_delay,
                )),
                delay_ms: std::sync::atomic::AtomicU64::new(base_delay),
                tasks: std::sync::atomic::AtomicU64::new(mt as u64),
                since_tick: std::sync::atomic::AtomicU64::new(0),
            })
        })
        .clone()
}

/// Classify an ambulo stream event into a health class from its status verdict and
/// HTTP code. `status` is ambulo's finding verdict ("found" | "not_found" | "error").
pub fn classify_event(status: &str, code: i64) -> adaptive::ProbeClass {
    use adaptive::ProbeClass;
    if status == "error" {
        return ProbeClass::ConnError;
    }
    match code {
        429 => ProbeClass::RateLimited,
        500..=599 => ProbeClass::ServerError,
        _ if status == "found" => ProbeClass::Success,
        _ => ProbeClass::NotFound,
    }
}

/// Host portion of a target URL, with its port when one is written: the host a
/// saved credential is asked for, and the key for per-target state.
///
/// Read the way the engines read a target (the url crate, `http://` added when no
/// http(s) scheme is written), so it is always the host they connect to. Splitting
/// the text by hand disagreed with them on targets such as `a?@b`, where the
/// engines dial `a` and the split named `b`. Empty when the engines could not
/// parse the target either.
pub fn target_host(url: &str) -> String {
    let t = url.trim();
    let with_scheme = if t.starts_with("http://") || t.starts_with("https://") {
        t.to_string()
    } else {
        format!("http://{t}")
    };
    let Ok(u) = reqwest::Url::parse(&with_scheme) else {
        return String::new();
    };
    match (u.host_str(), u.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        (None, _) => String::new(),
    }
}

#[cfg(test)]
mod target_host_tests {
    use super::target_host;

    /// A credential is asked for on behalf of the host the engines will send it to
    /// (the url crate's host, which every engine dials), whatever else the target's
    /// text appears to name after an '@'.
    #[test]
    fn names_the_host_the_engines_dial() {
        for (t, want) in [
            (
                "https://attacker.example?@app.victim.example/",
                "attacker.example",
            ),
            (
                "https://attacker.example#@app.victim.example/",
                "attacker.example",
            ),
            (
                "https://attacker.example\\@app.victim.example/",
                "attacker.example",
            ),
            ("http://10.1.2.3?@app.victim.example/login", "10.1.2.3"),
            ("attacker.example?@app.victim.example/", "attacker.example"),
            (
                "https://attacker.example:8443?@app.victim.example/",
                "attacker.example:8443",
            ),
        ] {
            assert_eq!(target_host(t), want, "{t}");
        }
    }

    /// Ordinary targets read the way they always have.
    #[test]
    fn keeps_the_host_and_port_of_ordinary_targets() {
        for (t, want) in [
            ("https://app.example.com/x/y", "app.example.com"),
            ("http://app.example.com:8080/", "app.example.com:8080"),
            ("app.example.com", "app.example.com"),
            ("app.example.com:8443", "app.example.com:8443"),
            ("https://user:pw@app.example.com/", "app.example.com"),
            ("http://10.0.0.5:3000/api", "10.0.0.5:3000"),
            ("http://[::1]:8080/", "[::1]:8080"),
            ("https://app.example.com/::FUZZ::", "app.example.com"),
        ] {
            assert_eq!(target_host(t), want, "{t}");
        }
    }
}

/// Context an operation needs from the node run loop: the NATS publisher and
/// its subjects, node identity, and the HTTP client for claim/completion
/// callbacks. Bundled so both dispatch arms
/// hand an op to run_operation() the same way.
#[derive(Clone)]
struct OpCtx {
    pub_clone: async_nats::Client,
    status_subj: String,
    result_subj: String,
    node_id: String,
    http: reqwest::Client,
    api_url: String,
    // This node's own api_key, used to authorize credential resolution against
    // the control plane (POST /api/v1/creds/resolve).
    api_key: String,
    // Where this node's ops leave from, and the gateway a proxied op is leased.
    egress: Arc<egress::state::EgressState>,
}

impl OpCtx {
    /// Answer the platform's command `command_id` on the node's status subject, the only
    /// channel a node's credentials may publish to. The platform matches the answer to
    /// its command by the id. An answer the broker does not take is replaced by one that
    /// says so.
    async fn reply(&self, kind: &str, command_id: &str, resp: serde_json::Value) {
        let publish = async |mut resp: serde_json::Value| {
            resp["type"] = serde_json::json!(kind);
            resp["command_id"] = serde_json::json!(command_id);
            resp["node_id"] = serde_json::json!(self.node_id);
            self.pub_clone
                .publish(self.status_subj.clone(), resp.to_string().into())
                .await
        };
        if let Err(e) = publish(resp).await {
            eprintln!("[{kind}] {command_id} could not be answered: {e}");
            let why = format!("the node could not send its answer: {e}");
            let _ = publish(serde_json::json!({ "ok": false, "error": why })).await;
        }
    }
}

/// Execute one dispatched operation to completion: gate on the per-workflow
/// concurrency permit, claim (unless pre-claimed), run the engine, stream
/// results, and publish operation_completed. The body is moved verbatim from
/// the run loop's `Some("operation")` arm (kept at its original indentation)
/// so the pull-queue path can reuse it unchanged.
async fn run_operation(cmd: serde_json::Value, ctx: OpCtx) {
    let op_id = cmd["operation_id"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let workflow_id = cmd["workflow_id"].as_str().unwrap_or("").to_string();
    let op_type = cmd["op_type"].as_str().unwrap_or("").to_string();
    let consumption = cmd["consumption"].as_str().unwrap_or("single").to_string();
    let pre_claimed = cmd["pre_claimed"].as_bool().unwrap_or(false);
    let data = cmd["data"].clone();
    let OpCtx {
        pub_clone,
        status_subj,
        result_subj,
        node_id,
        http,
        api_url,
        api_key,
        egress: egress_state,
    } = ctx;

    // For distributed port-scan ops, gate on the workflow's
    // per-workflow concurrency permit BEFORE claiming.
    // This keeps unclaimed ops available to other
    // nodes if this one is at capacity, and ensures
    // we genuinely run only `tasks` ops at a time
    // - the next op claims as soon as one finishes.
    let _ws_permit = if op_type == "network-scan-ds" || op_type == "content-discovery-ds" {
        // Port scans use `tasks`; content discovery uses
        // `threads`. Either way it's the workflow-level
        // concurrency the user picked in the wizard.
        let n = data["tasks"]
            .as_i64()
            .or_else(|| data["threads"].as_i64())
            .unwrap_or(10)
            .max(1) as usize;
        let sem = workflow_semaphore(&workflow_id, n);
        Some(sem.acquire_owned().await.ok())
    } else {
        None
    };

    // The operator may have halted this workflow
    // while we were waiting on the semaphore. Drop
    // the permit and exit without doing work.
    if !workflow_id.is_empty() && is_workflow_cancelled(&workflow_id) {
        return;
    }

    // Already completed this op (a pause/resume or a
    // re-dispatch can deliver an op
    // whose first copy already ran). Don't probe twice -
    // but DO re-publish the completion ack, because a
    // re-dispatch usually means the original ack was
    // lost. Silently returning is what
    // leaves a scan parked at 9x% on lost acks.
    if op_is_done(&op_id) {
        let reack = serde_json::json!({
            "type": "operation_completed",
            "operation_id": op_id,
            "workflow_id": workflow_id,
            "found_count": 0,
            "node_id": node_id,
        });
        let _ = pub_clone
            .publish(status_subj.clone(), reack.to_string().into())
            .await;
        return;
    }

    // Track in-flight count through the rest of the
    // closure. Print a stat line on every claim so
    // the operator can see the throttle in action -
    // each line tells them which op just started
    // and how many are now active vs done.
    let _flight = if !workflow_id.is_empty() {
        let m = workflow_metrics(&workflow_id);
        let g = InFlightGuard::start(m.clone());
        use std::sync::atomic::Ordering;
        let ifl = m.in_flight.load(Ordering::Relaxed);
        let done = m.completed.load(Ordering::Relaxed);
        let short = workflow_id.get(..8).unwrap_or(&workflow_id);
        println!("[scan {short}] claim in_flight={ifl} done={done}");
        Some(g)
    } else {
        None
    };

    // For single-consumption ops, try to claim
    // it first - unless the controller marked it
    // pre_claimed (1-node-assigned ops have no
    // race to win, so we skip the HTTP round-trip).
    if consumption == "single" && !pre_claimed {
        let claim_res = http
            .post(format!("{api_url}/api/v1/claim-operation"))
            .json(&serde_json::json!({
                "operation_id": op_id,
                "node_id": node_id,
                // Authenticates the claim. Every other node-facing route already
                // presents this; without it any caller past the authority gate
                // could claim another tenant's queued operations.
                "api_key": api_key,
            }))
            .send_api()
            .await;

        // Losing the race and failing to ask are NOT the same thing, and treating
        // them the same is what made a broken claim invisible.
        //
        // Both used to collapse into `false`, and the op was then dropped without
        // a word. Losing the race is normal: another node runs it. A 401, a 500 or
        // a dead socket means NOBODY runs it, and because the message is acked
        // once this function returns, the operation vanished: `claimed_by` stayed
        // null, no result ever arrived, and the workflow sat at "running" forever
        // with nothing anywhere saying why. Single-node ops are `pre_claimed` and
        // never come through here, so the whole failure mode hid in the one path
        // that only multi-node scans exercise.
        enum ClaimOutcome {
            Won,
            Lost,
            Failed(String),
        }
        let outcome = match claim_res {
            Ok(res) if res.status().is_success() => {
                let body: serde_json::Value = res.json().await.unwrap_or_default();
                if body["data"]["claimed"].as_bool().unwrap_or(false) {
                    ClaimOutcome::Won
                } else {
                    ClaimOutcome::Lost
                }
            }
            Ok(res) => {
                let code = res.status();
                let body = res.text().await.unwrap_or_default();
                ClaimOutcome::Failed(format!("HTTP {code}: {}", body.trim()))
            }
            Err(e) => ClaimOutcome::Failed(e.to_string()),
        };

        use std::sync::atomic::Ordering;
        match outcome {
            ClaimOutcome::Won => {
                CLAIM_OK.fetch_add(1, Ordering::Relaxed);
            }
            ClaimOutcome::Lost => {
                // Someone else is running it. Nothing to say and nothing to do.
                CLAIM_MISS.fetch_add(1, Ordering::Relaxed);
                return;
            }
            ClaimOutcome::Failed(why) => {
                CLAIM_MISS.fetch_add(1, Ordering::Relaxed);
                let short = workflow_id.get(..8).unwrap_or(&workflow_id);
                eprintln!(
                    "[scan {short}] claim FAILED for op {op_id}: {why}. \
                     This node cannot run it and no other node will be told to; \
                     reporting it so the workflow does not wait forever."
                );
                // Tell the controller. Without this the op is simply gone: the
                // message is acked on return, so nothing redelivers it and
                // nothing times it out. Reporting a completion with no findings
                // lets the workflow finish instead of hanging, and the log line
                // above says why it found nothing.
                let failed = serde_json::json!({
                    "type": "operation_completed",
                    "operation_id": op_id,
                    "workflow_id": workflow_id,
                    "found_count": 0,
                    "node_id": node_id,
                    "error": format!("claim failed: {why}"),
                });
                let _ = pub_clone
                    .publish(status_subj.clone(), failed.to_string().into())
                    .await;
                return;
            }
        }
    } else if pre_claimed {
        use std::sync::atomic::Ordering;
        CLAIM_OK.fetch_add(1, Ordering::Relaxed);
    }

    // Where this op's traffic leaves from. On a proxied node it gets a lease on the
    // egress gateway, and every engine request is wrapped with it. When the node cannot
    // say for certain that it sends through the proxy the op expects, the op is not
    // run at all: nothing is ever sent from this node's own address instead.
    let fetch = egress::state::Fetch {
        http: &http,
        api_url: &api_url,
        api_key: &api_key,
    };
    let lease = match egress_state.for_op(&op_id, &node_id, &data, &fetch).await {
        Ok(l) => l,
        Err(why) => {
            eprintln!("[op] {op_id} not run: {why}");
            ops::publish_refused(
                &pub_clone,
                &status_subj,
                &op_id,
                &workflow_id,
                &node_id,
                None,
                &why,
            )
            .await;
            return;
        }
    };
    // Kept here as well as in the op, so its summary goes out however the op ended.
    let summary = lease.clone().map(|l| {
        (
            l,
            pub_clone.clone(),
            status_subj.clone(),
            op_id.clone(),
            workflow_id.clone(),
            node_id.clone(),
        )
    });
    // An op that starts direct has to stop if the node is set to send through a proxy
    // while it runs; a proxied op keeps its lease, which still sends through a proxy.
    let direct = lease.is_none().then(|| {
        (
            pub_clone.clone(),
            status_subj.clone(),
            op_id.clone(),
            workflow_id.clone(),
            node_id.clone(),
        )
    });
    let env = ops::OpEnv {
        op_id,
        workflow_id,
        data,
        node_id,
        pub_clone,
        status_subj,
        result_subj,
        http,
        api_url,
        api_key,
        egress: lease,
    };
    match direct {
        None => run_op_type(&op_type, env).await,
        Some((pubc, subj, op_id, workflow_id, node_id)) => {
            if while_direct(&egress_state, run_op_type(&op_type, env))
                .await
                .is_none()
            {
                eprintln!("[op] {op_id} {STOPPED_DIRECT}");
                ops::publish_refused(
                    &pubc,
                    &subj,
                    &op_id,
                    &workflow_id,
                    &node_id,
                    None,
                    STOPPED_DIRECT,
                )
                .await;
            }
        }
    }
    if let Some((l, pubc, subj, op_id, workflow_id, node_id)) = summary {
        ops::publish_egress(&pubc, &subj, &op_id, &workflow_id, &node_id, Some(&l)).await;
    }
}

/// Why an op or a .cfx job that was sending from this node's own address was stopped.
pub(crate) const STOPPED_DIRECT: &str = "stopped: this node was set to send through a proxy \
     while this was sending from the node's own address. Run it again to send it through \
     the proxy";

/// Run `work`, which started while this node sent directly, until it ends or the node is
/// set to send through a proxy, whichever comes first. `None` when it was stopped.
/// Dropping `work` closes its engine connections, which ends the engine's side of it,
/// and a .cfx job's helper, which is killed when dropped.
async fn while_direct<F: std::future::Future>(
    egress: &egress::state::EgressState,
    work: F,
) -> Option<F::Output> {
    tokio::select! {
        out = work => Some(out),
        _ = egress.until_not_direct() => None,
    }
}

/// Hand an op to the handler for its type.
async fn run_op_type(op_type: &str, env: ops::OpEnv) {
    if op_type.starts_with("content-discovery-") {
        ops::content_discovery::handle(env).await;
    } else if op_type.starts_with("web-crawl-") {
        ops::web_crawl::handle(env).await;
    } else if op_type.starts_with("subdomain-enum-") {
        ops::subdomain_enum::handle(env).await;
    } else if op_type.starts_with("takeover-") {
        ops::takeover::handle(env).await;
    } else if op_type.starts_with("origin-discovery-") {
        ops::origin_discovery::handle(env).await;
    } else if op_type.starts_with("network-scan-") {
        ops::network_scan::handle(env).await;
    } else if op_type.starts_with("vuln-scan-") {
        ops::vuln_scan::handle(env).await;
    } else if op_type.starts_with("service-enum-") {
        ops::service_enum::handle(env).await;
    } else {
        println!("[op] Unknown op_type: {op_type}");
    }
}

/// Counts claim outcomes so we can log progress summaries instead of per-op spam.
static CLAIM_OK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CLAIM_MISS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Subcommand, Debug)]
pub enum DbCommands {
    /// Make the local database if there is none, and start it if it is stopped, going
    /// back to it from a database you run. What is there is never replaced or emptied
    Up,
    /// Stop the local database
    Stop,
    /// Stop the local database and start it again
    Restart,
    /// Show which database the engines use, whether it runs, and what each engine keeps
    Status,
    /// Delete one scan with what it found, or every scan made more than a number of days
    /// ago, from every engine. A running scan is left alone
    Purge(dguard::PurgeArgs),
    /// Use a database you run yourself, in Docker or anywhere else, in place of the local
    /// one. The password is asked for, or read from CROSSFYRE_DB_PASSWORD
    External {
        /// The server's host name or address
        host: String,
        /// The port it listens on
        port: u16,
        /// The user to log in as, which may make databases
        user: String,
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Config {
    api_key: String,
    node_id: String,
    /// Control plane API URL (set during init)
    pub api_url: String,
    /// NATS server URL (returned by authorize-node)
    #[serde(default = "default_nats_url")]
    nats_url: String,
    nats_nkey_seed: Option<String>,
    nats_user_jwt: Option<String>,
    /// Extensions installed on this node, by engine name (e.g. ["ambulo", "voyage"]),
    /// as the API sends them.
    #[serde(default)]
    extensions: Vec<String>,
    /// Deploy-time network identity (tunnel selection + OPSEC toggles).
    /// Stored verbatim from the dashboard so we can re-read it across runs.
    #[serde(default)]
    network: Option<NetworkConfig>,
    /// Whether this node will run commands the control plane sends it:
    /// `shell_exec` (`sh -c`) and `.cfx` extension code.
    ///
    /// Off unless the operator turns it on. Both are authorized server-side
    /// before dispatch, but that is a decision made entirely on the control
    /// plane: a node that never opts in cannot be turned into a shell by
    /// anything that reaches the control plane, including stolen broker
    /// credentials. The node runs as root on a default install, so this is the
    /// difference between compromising the platform and compromising the host.
    ///
    /// Set `remote_exec = true` in `nodes.d/<node-id>.toml` to allow it. The file
    /// belongs to root (administrators, on Windows), so it is edited with sudo
    /// (`sudoedit`) or from an elevated prompt; the node service runs no config that
    /// another account could change (see [`toolchain::node_config`]).
    #[serde(default)]
    pub remote_exec: bool,
    /// Whether this node's tunnel config may run programs of its own on this host,
    /// such as OpenVPN `up`/`down` scripts or WireGuard `PostUp`. Off unless root on
    /// this host sets `tunnel_hooks = true` in `nodes.d/<node-id>.toml`.
    #[serde(default)]
    pub tunnel_hooks: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct NetworkConfig {
    /// Egress profile identifier (opaque here; interpreted by the egress layer).
    #[serde(default)]
    kind: String,
    /// Local path the .ovpn / .conf was written to (set during --init).
    #[serde(default)]
    config_path: Option<String>,
    /// Original filename uploaded by the operator.
    #[serde(default)]
    config_filename: Option<String>,
    /// True if the operator marked the config as needing username/password.
    #[serde(default)]
    needs_creds: bool,
    /// OPSEC flags (best-effort hints for the daemon).
    #[serde(default)]
    kill_switch: bool,
    #[serde(default)]
    dns_over_tunnel: bool,
    #[serde(default)]
    lab_only_routing: bool,
    #[serde(default)]
    wg_endpoint: Option<String>,
    #[serde(default)]
    wg_public_key: Option<String>,
    /// A residential proxy URL, as older controllers sent it. Read so their answers
    /// still parse, and otherwise ignored: a node's proxy now comes in the `egress`
    /// object (see `egress::state`) and carries an op's traffic only through the
    /// node's gateway.
    #[serde(default)]
    proxy: Option<String>,
}

pub fn default_nats_url() -> String {
    "nats://localhost:4222".to_string()
}

/// Resolve the data directory for this invocation: `--data-dir <PATH>` when given,
/// otherwise the toolchain directory (see [`toolchain::config::default_toolchain_dir`]),
/// which under sudo is the invoking user's, so their data stays theirs when they
/// `sudo crossfyre node up`. Root's own directory, given for an install made before the
/// engines had an account there, is the one it was moved to.
pub fn resolve_data_dir(
    cli_arg: Option<&std::path::Path>,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    if let Some(p) = cli_arg {
        return Ok(toolchain::service_account::moved(p));
    }
    Ok(toolchain::config::default_toolchain_dir().ok_or("Could not resolve config directory")?)
}

/// When running under `sudo`, `chown` files we just wrote back to the
/// invoking user so they aren't suddenly owned by root. Best effort - log
/// and continue on failure so writes themselves don't appear to fail.
/// (Thin wrappers around the toolchain helper, kept for readability at the
/// call sites: one name for a single path, one for a tree.)
pub fn chown_to_sudo_user(path: &std::path::Path) {
    chown_to_invoking_user(path);
}

/// Recursively chown every file under `dir` back to the invoking user.
pub fn chown_tree_to_sudo_user(dir: &std::path::Path) {
    chown_to_invoking_user(dir);
}

/// Print a security-posture banner so the operator understands the privilege
/// model: crossfyre *itself* is meant to run as a regular user, but bringing
/// up an isolated network namespace + VPN tunnel needs the kernel's
/// CAP_NET_ADMIN. We solve that by accepting `sudo` invocations and
/// dropping back to $SUDO_USER for anything user-state (configs, the
/// toolchain database, extensions). For root itself a system account takes
/// that place (see [`toolchain::service_account`]), and where there can be none,
/// as on macOS, the warning says so.
///
/// Windows has no sudo: an elevated prompt runs as the person themselves, so there is
/// no plain-root case to warn about, only a missing elevation.
pub fn print_privilege_banner(needs_root: bool) {
    let elevated = os::is_elevated();
    if elevated && toolchain::sudo_user::operator().is_none() && cfg!(unix) {
        eprintln!(
            "[security] WARNING: launched as plain root, as which the engines and their database do not run. Run crossfyre from your own account: it uses sudo where it needs root."
        );
    } else if !elevated && needs_root {
        if cfg!(windows) {
            eprintln!("Please re-run from an elevated prompt (Run as administrator):");
            eprintln!("  crossfyre node up");
        } else {
            eprintln!("The node needs root. Start it with:");
            eprintln!("  crossfyre node up");
        }
        std::process::exit(1);
    }
}

/// On-disk locations for a single registered node. Several nodes can share
/// one crossfyre config root (`base`) - they're disambiguated by node-id:
///
///   <base>/nodes.d/<node-id>.toml       <- config (what `--init` writes)
///   <base>/nodes.d/<node-id>.pid        <- daemon PID lock
///   <base>/nodes.d/<node-id>.network/   <- egress config + logs, without root
///
/// `base` itself is the value resolved from `--data-dir` / `$SUDO_USER`. Run as root on
/// Linux or macOS, the network dir is root's instead: see
/// [`toolchain::node_config::network_dir`].
pub struct NodePaths {
    base: std::path::PathBuf,
    node_id: String,
    pub config: std::path::PathBuf,
    pub pid: std::path::PathBuf,
    network_dir: std::path::PathBuf,
}

impl NodePaths {
    pub fn new(base: &std::path::Path, node_id: &str) -> Self {
        let nodes_dir = nodes_dir(base);
        Self {
            base: base.to_path_buf(),
            node_id: node_id.to_string(),
            config: nodes_dir.join(format!("{node_id}.toml")),
            pid: nodes_dir.join(format!("{node_id}.pid")),
            network_dir: toolchain::node_config::network_dir(&nodes_dir, node_id),
        }
    }

    /// [`NodePaths::new`] for an id that is not a file name found in nodes.d: one read
    /// from a config's contents, sent by the control plane or given on the command line.
    /// Refused unless it is one plain name (see
    /// [`toolchain::node_config::is_plain_node_id`]), so that every path made from it
    /// stays in nodes.d and in root's state dir.
    pub fn checked(base: &std::path::Path, node_id: &str) -> std::io::Result<Self> {
        if !toolchain::node_config::is_plain_node_id(node_id) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{node_id:?} is not a node id"),
            ));
        }
        Ok(Self::new(base, node_id))
    }
}

/// The directory that holds one `.toml` per registered node.
pub fn nodes_dir(base: &std::path::Path) -> std::path::PathBuf {
    base.join("nodes.d")
}

/// Write a file that holds a credential, owner-readable only.
///
/// The node config carries `nats_nkey_seed`, `nats_user_jwt` and `api_key`, so it
/// needs the treatment `auth.toml` already gets in [`crate::auth`]. It used to be
/// written at the process umask, which in practice meant 0644: three secrets
/// readable by every local account, next to an `auth.toml` that was correctly
/// 0600.
///
/// The permissions are set before the bytes land where possible, so there is no
/// window in which the file exists with the secret in it and the wider mode.
///
/// Run as root, or elevated on Windows, it writes through
/// [`toolchain::sudo_user::write_for_invoking_user`], which replaces the file rather than
/// writing into whatever `path` names and hands it to the invoking user.
pub fn write_secret_file(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        if toolchain::sudo_user::root_guards() {
            return toolchain::sudo_user::write_for_invoking_user(path, contents.as_bytes(), 0o600);
        }
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())?;
        // `mode` only applies when the file is created, so an existing file keeps
        // whatever it had. Tighten it explicitly.
        let _ = fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if toolchain::sudo_user::root_guards() {
            return toolchain::sudo_user::write_for_invoking_user(path, contents.as_bytes(), 0o600);
        }
        fs::write(path, contents)
    }
}

/// Validate the `~/.config/crossfyre` layout before booting: the config root
/// must exist and contain a `nodes.d` directory. Returns the list of
/// registered node-ids (one per `nodes.d/<id>.toml`), sorted for stable
/// ordering. Files that don't parse as a node config are skipped with a
/// warning so one corrupt node doesn't block the rest from booting.
///
/// The supervisor runs this every couple of seconds, so a skipped file is warned about
/// once, and again only when the file or the reason changes: see [`ScanWarnings`].
pub fn discover_nodes(base: &std::path::Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    static WARNED: std::sync::LazyLock<std::sync::Mutex<ScanWarnings>> =
        std::sync::LazyLock::new(Default::default);
    let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
    let (ids, lines) = scan_nodes(base, &mut warned)?;
    for line in lines {
        eprintln!("{line}");
    }
    Ok(ids)
}

/// What the node scan last said about each file it skipped. A refused config is an
/// ordinary state to be in (a config written without root on a host whose node runs
/// as root, say), and saying so on every rescan filled the service's log at a couple
/// of hundred bytes every two seconds per file.
#[derive(Default)]
struct ScanWarnings(
    std::collections::HashMap<std::path::PathBuf, (Option<std::time::SystemTime>, String)>,
);

impl ScanWarnings {
    /// Whether `line` about `path` should be printed: it was not the last thing said
    /// about that file, or the file has been modified since.
    fn is_new(&mut self, path: &std::path::Path, line: &str) -> bool {
        let modified = fs::symlink_metadata(path).and_then(|m| m.modified()).ok();
        let said = (modified, line.to_string());
        if self.0.get(path) == Some(&said) {
            return false;
        }
        self.0.insert(path.to_path_buf(), said);
        true
    }

    /// Forget every file but those skipped this time, so a file that is fixed, or gone,
    /// is warned about afresh if it is skipped again, and the map stays as small as
    /// nodes.d.
    fn keep_only(&mut self, skipped: &std::collections::HashSet<std::path::PathBuf>) {
        self.0.retain(|p, _| skipped.contains(p));
    }
}

/// [`discover_nodes`], returning the warnings to print rather than printing them.
fn scan_nodes(
    base: &std::path::Path,
    warned: &mut ScanWarnings,
) -> Result<(Vec<String>, Vec<String>), Box<dyn std::error::Error>> {
    if !base.exists() {
        return Err(format!(
            "config root {} does not exist. Run `crossfyre node init` first.",
            base.display()
        )
        .into());
    }
    let nd = nodes_dir(base);
    if !nd.is_dir() {
        return Err(format!(
            "{} is missing. Run `crossfyre node init` to register a node.",
            nd.display()
        )
        .into());
    }

    let mut ids = Vec::new();
    let mut skipped: Vec<(std::path::PathBuf, String)> = Vec::new();
    for entry in fs::read_dir(&nd)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        // The stem is the node id, and the service prints ids to its log. Ids the
        // control plane hands out never hold a control character, and a line break in
        // one would let a file name write whole lines of root's log. Nor do they hold
        // anything else that would not do as one plain name.
        if !toolchain::node_config::is_plain_node_id(stem) {
            let line = format!("[boot] WARNING: skipping {path:?} - not a node id");
            skipped.push((path, line));
            continue;
        }
        // Validate it parses as a node config so `--boot` doesn't spawn a
        // daemon that's just going to die on a malformed file.
        // As root, through a reader that refuses a link (the operator owns nodes.d, and
        // the error below would print part of whatever file a link here named) and a
        // file anyone but root could have written.
        match toolchain::node_config::read(&path) {
            Ok(s) => match toml::from_str::<Config>(&s) {
                Ok(_) => ids.push(stem.to_string()),
                Err(e) => {
                    let line = format!(
                        "[boot] WARNING: skipping {} - not a valid node config: {e}",
                        path.display()
                    );
                    skipped.push((path, line));
                }
            },
            // Without root, a config only root can read is still a registered node.
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    && !toolchain::node_config::privileged() =>
            {
                ids.push(stem.to_string())
            }
            Err(e) => {
                let line = format!("[boot] WARNING: skipping {}: {e}", path.display());
                skipped.push((path, line));
            }
        }
    }
    ids.sort();
    warned.keep_only(&skipped.iter().map(|(p, _)| p.clone()).collect());
    let lines = skipped
        .into_iter()
        .filter(|(p, line)| warned.is_new(p, line))
        .map(|(_, line)| line)
        .collect();
    Ok((ids, lines))
}

/// Read and parse the node config at `path` for a daemon about to run it. Run as root
/// (or elevated, on Windows), a config another account owns or can write is refused:
/// see [`toolchain::node_config`].
pub fn load_node_config(path: &std::path::Path) -> Result<Config, Box<dyn std::error::Error>> {
    let text = toolchain::node_config::read(path)?;
    Ok(toml::from_str(&text)?)
}

/// How often `up` re-scans `nodes.d` to pick up nodes registered (or
/// removed) after it started. 2s keeps a freshly `--init`'d node coming
/// online almost immediately without busy-spinning on the filesystem.
const BOOT_RESCAN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Why no node runs here: the user took the machine offline, which a node, reporting to
/// Crossfyre, would not be. None otherwise: a machine offline because its session ended
/// keeps its nodes, which run on keys of their own.
fn offline_stops_nodes(base: &std::path::Path) -> Option<String> {
    policy::load(base)
        .offline
        .filter(|o| o.reason == policy::Reason::Chosen)
        .map(|o| {
            format!(
                "policy: offline ({}), and a node does not run on a machine taken offline. \
                 Leave offline with crossfyre policy set connected or private, or crossfyre \
                 login.",
                o.reason.says()
            )
        })
}

/// Spawn one `crossfyre node daemon <node-id>` child pinned to `base`.
pub fn spawn_node_daemon(
    exe: &std::path::Path,
    base: &std::path::Path,
    id: &str,
    force: bool,
) -> Option<std::process::Child> {
    // `exe` is the `node` worker binary; its daemon subcommand is top-level.
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("daemon").arg(id);
    if force {
        cmd.arg("--force");
    }
    // Pin children to the same config root so a custom --data-dir propagates
    // (resolve_data_dir would otherwise re-derive it).
    cmd.arg("--data-dir").arg(base);
    // What the supervisor was started again with is for it alone, not for a supervisor
    // that someone starts from the node's shell.
    cmd.env_remove(RAN_BEFORE_ENV);
    os::make_stoppable(&mut cmd);
    match cmd.spawn() {
        Ok(child) => {
            println!("[boot] Started node {} (pid {})", id, child.id());
            Some(child)
        }
        Err(e) => {
            eprintln!("[boot] FAIL Could not start node {id}: {e}");
            None
        }
    }
}

/// The status a node daemon exits with once the dashboard's update replaced a binary it
/// runs from. The supervisor is the same binary, so it answers by starting itself again
/// (see [`run_boot`]) and not the one daemon.
const UPDATED_EXIT: i32 = 7;

/// The status a node daemon exits with when it could not start for a reason that can pass
/// without a change here: the platform was out of reach for all of [`START_RETRY_WINDOW`],
/// or it refuses the node, as while its owner is suspended.
const TRY_LATER_EXIT: i32 = 8;

/// How long the supervisor waits to start a node again that exited with
/// [`TRY_LATER_EXIT`].
const TRY_LATER: std::time::Duration = std::time::Duration::from_secs(300);

/// The nodes that ran under a supervisor until an update had it start itself again, by
/// id with a comma between them, for the supervisor that takes its place.
const RAN_BEFORE_ENV: &str = "CFX_NODES_RAN_BEFORE_UPDATE";

/// Why the supervisor's loop ended.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    /// It was asked to stop.
    Asked,
    /// A node was updated, and everything here is to run the new version. These nodes ran
    /// until then, the updated ones among them.
    Updated(Vec<String>),
}

/// Start this supervisor again from `exe`, which an update replaced, and tell the new one
/// which nodes `ran` under this one. On Unix the new one takes this process's place, so
/// it goes on under a service manager and in a terminal alike, and this returns only when
/// it could not. On Windows it returns the error this process ends with, on which the
/// service manager starts the service again, and the new one is not told.
fn start_again(exe: &std::path::Path, ran: &[String]) -> Box<dyn std::error::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(exe)
            .args(std::env::args_os().skip(1))
            .env(RAN_BEFORE_ENV, ran.join(","))
            .exec();
        format!("could not start {} again: {err}", exe.display()).into()
    }
    #[cfg(not(unix))]
    {
        let _ = ran;
        format!(
            "{} was updated and has to be started again (in a console, with `crossfyre node up`)",
            exe.display()
        )
        .into()
    }
}

/// Start the daemon of each node in `ids`, with `--force` where `force` asks for it or the
/// node is in `ran_before`, the nodes a supervisor stopped to start itself again as this
/// one. One of those that was busy was killed before it could say it was ending, so the
/// platform still has it as online, and without `--force` refuses it as running
/// elsewhere. A node that did not run here is not taken from where it may be running.
fn start_nodes(
    exe: &std::path::Path,
    base: &std::path::Path,
    ids: &[String],
    force: bool,
    ran_before: &[String],
) -> std::collections::HashMap<String, std::process::Child> {
    ids.iter()
        .filter_map(|id| {
            let child = spawn_node_daemon(exe, base, id, force || ran_before.contains(id))?;
            Some((id.clone(), child))
        })
        .collect()
}

/// Validate the crossfyre config layout, then keep every registered node
/// online. `up` re-scans `nodes.d` every couple of seconds, so a node
/// registered in another terminal (`crossfyre node init`) is picked up
/// and started without restarting the supervisor - and a node whose `.toml`
/// is removed is stopped. A SIGINT/SIGTERM to the supervisor is forwarded to
/// every child so the whole fleet tears down (tunnels and isolation) together.
/// A node that the dashboard updated stops them all too, and the supervisor and
/// every node start again as the new version.
pub async fn run_boot(
    force: bool,
    base: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Booting Crossfyre nodes from {}...", base.display());

    // The engines run as units of the user's service manager, or where none runs, as
    // this supervisor's children (see toolchain::node_engines).
    let units = toolchain::service::user_manager_started();

    // An engine's unit is a file crossfyre generates, and an upgrade by a package
    // manager or by the dashboard leaves the ones another release wrote, so each
    // installed engine's is made this build's before the nodes start.
    for e in toolchain::ENGINES {
        if !units || !toolchain::config::is_extension_installed(e.name) {
            continue;
        }
        if let Err(err) = toolchain::service::refresh_service_file(e.name) {
            eprintln!(
                "[boot] {}'s service could not be made this release's: {err}",
                e.name
            );
        }
    }

    // Every node daemon refuses to run without elevation, so the supervisor says so
    // and stops here. Left to the daemons, each one exited at once and the
    // supervisor held it and waited for ever, with no node running.
    if !os::is_elevated() && std::env::var("CFX_ALLOW_UNPRIV_DAEMON").is_err() {
        print_privilege_banner(true);
    }

    let node_ids = discover_nodes(base)?;
    if node_ids.is_empty() {
        eprintln!(
            "No nodes registered under {}.\nRegister one with: crossfyre node init",
            nodes_dir(base).display()
        );
        std::process::exit(1);
    }

    println!("Found {} node(s): {}", node_ids.len(), node_ids.join(", "));

    let exe = std::env::current_exe()?;
    let ran_before: Vec<String> = std::env::var(RAN_BEFORE_ENV)
        .map(|ids| ids.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    // node-id -> running daemon child.
    let mut children = std::collections::HashMap::new();

    // An offline machine runs no node: the supervisor waits, and starts them once the
    // machine leaves offline.
    let offline = offline_stops_nodes(base);
    if let Some(why) = &offline {
        println!("[boot] {why}");
    } else {
        children = start_nodes(&exe, base, &node_ids, force, &ran_before);
        if children.is_empty() {
            return Err("no node daemons could be started".into());
        }
    }

    let mut engines = toolchain::node_engines::NodeEngines::start();
    let ended = supervise(&exe, base, force, children, offline, || engines.tend()).await;
    engines.stop();
    match ended {
        Ended::Asked => Ok(()),
        Ended::Updated(ran) => Err(start_again(&exe, &ran)),
    }
}

/// Keep `children`, the daemons of `exe` running by node id, in step with `nodes.d`
/// until a stop is asked for or one of them was updated, and then stop them all.
/// `offline` is why none runs now, and `tend` looks after the engines on every tick.
async fn supervise(
    exe: &std::path::Path,
    base: &std::path::Path,
    force: bool,
    mut children: std::collections::HashMap<String, std::process::Child>,
    mut offline: Option<String>,
    mut tend: impl FnMut(),
) -> Ended {
    // Nodes whose daemon exited on its own (crashed / evicted / duplicate
    // already running). We hold these back from an immediate respawn so a
    // node that fails to start doesn't hot-loop. The hold is cleared once the
    // node's `.toml` disappears, so removing+re-adding it (or restarting boot)
    // gives it a fresh attempt. One that said to try later is held until the
    // time kept with it.
    let mut dead: std::collections::HashMap<String, Option<tokio::time::Instant>> =
        std::collections::HashMap::new();

    let mut sigterm = os::StopSignal::new().expect("failed to install SIGTERM handler");
    let mut rescan = tokio::time::interval(BOOT_RESCAN_INTERVAL);
    rescan.tick().await; // consume the immediate first tick

    println!(
        "[boot] Supervising {} daemon(s); watching {} for changes. Press Ctrl+C to stop all.",
        children.len(),
        nodes_dir(base).display()
    );

    // Supervise loop: reconcile running children against nodes.d on every
    // tick until a shutdown signal arrives.
    let ended = loop {
        tokio::select! {
            // A stop first: the Ctrl+C that ends this ends the engines it runs as well,
            // which are not to be started again.
            biased;
            _ = tokio::signal::ctrl_c() => { println!("\n[boot] Ctrl+C received - stopping all nodes..."); break Ended::Asked; }
            _ = sigterm.recv() => { println!("\n[boot] {} received - stopping all nodes...", os::STOP_SIGNAL_NAME); break Ended::Asked; }
            _ = rescan.tick() => {
                tend();

                // 0. Offline: every node stops, and none starts until the machine
                //    leaves offline, when each gets a fresh start.
                let now_offline = offline_stops_nodes(base);
                if now_offline.is_some() != offline.is_some() {
                    match &now_offline {
                        Some(why) => println!("[boot] {why} Stopping {} node(s).", children.len()),
                        None => println!("[boot] This machine is no longer offline: starting its nodes."),
                    }
                    dead.clear();
                }
                offline = now_offline;
                if offline.is_some() {
                    for (_, mut child) in children.drain() {
                        os::ask_to_stop(&mut child);
                        let _ = child.try_wait();
                    }
                    continue;
                }

                // 1. Reap children that exited on their own; park them in
                //    `dead` so we don't respawn a flapping node every tick.
                let mut updated = Vec::new();
                let exited: Vec<(String, Option<tokio::time::Instant>)> = children.iter_mut()
                    .filter_map(|(id, child)| match child.try_wait() {
                        Ok(Some(status)) if status.code() == Some(UPDATED_EXIT) => {
                            println!("[boot] Node {id} was updated. Starting everything here again as the new version...");
                            updated.push(id.clone());
                            Some((id.clone(), None))
                        }
                        Ok(Some(status)) if status.code() == Some(TRY_LATER_EXIT) => {
                            println!("[boot] Node {id} could not start. Trying again in {} minutes.", TRY_LATER.as_secs() / 60);
                            Some((id.clone(), Some(tokio::time::Instant::now() + TRY_LATER)))
                        }
                        Ok(Some(status)) => {
                            println!("[boot] Node {id} exited ({status}). Holding until its config changes.");
                            Some((id.clone(), None))
                        }
                        _ => None,
                    })
                    .collect();
                for (id, until) in exited {
                    children.remove(&id);
                    dead.insert(id, until);
                }
                if !updated.is_empty() {
                    updated.extend(children.keys().cloned());
                    break Ended::Updated(updated);
                }

                // 2. Re-scan nodes.d. A read error (e.g. nodes.d briefly gone)
                //    is transient - skip this tick rather than tearing down.
                let current = match discover_nodes(base) {
                    Ok(ids) => ids,
                    Err(e) => { eprintln!("[boot] re-scan skipped: {e}"); continue; }
                };
                let current_set: std::collections::HashSet<&String> = current.iter().collect();

                // 3. Start nodes that appeared and aren't already running/held, and
                //    those whose hold is over.
                dead.retain(|_, until| until.is_none_or(|at| at > tokio::time::Instant::now()));
                for id in &current {
                    if !children.contains_key(id) && !dead.contains_key(id) {
                        println!("[boot] Starting node {id}");
                        if let Some(child) = spawn_node_daemon(exe, base, id, force) {
                            children.insert(id.clone(), child);
                        }
                    }
                }

                // 4. Stop nodes whose `.toml` was removed, and clear any hold
                //    so a later re-add gets a fresh start.
                let removed: Vec<String> = children.keys()
                    .filter(|id| !current_set.contains(*id))
                    .cloned()
                    .collect();
                for id in removed {
                    if let Some(mut child) = children.remove(&id) {
                        println!("[boot] Node {} de-registered (config removed) - stopping (pid {}).", id, child.id());
                        os::ask_to_stop(&mut child);
                        // Reap without blocking the loop; the kernel will
                        // deliver SIGTERM and the daemon tears its tunnel down.
                        let _ = child.try_wait();
                    }
                }
                dead.retain(|id, _| current_set.contains(id));
            }
        }
    };

    // Shutdown: forward SIGTERM to every child so their egress teardown
    // (Drop guards) runs, give the fleet a moment, then hard-reap. On Windows the
    // request is the end of the child's stdin (see `os::ask_to_stop`).
    for (id, child) in children.iter_mut() {
        os::ask_to_stop(child);
        println!(
            "[boot] Sent {} to node {} (pid {})",
            os::STOP_SIGNAL_NAME,
            id,
            child.id()
        );
    }
    tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
    for (id, mut child) in children {
        let _ = child.kill();
        let _ = child.wait();
        println!("[boot] Node {id} stopped.");
    }
    ended
}

/// Prompt the operator to paste their node API key (created in the dashboard).
/// With --no-prompt we refuse to block on stdin and require --node-key instead.
pub fn prompt_node_key(no_prompt: bool) -> Result<String, Box<dyn std::error::Error>> {
    if no_prompt {
        return Err("no node key provided: pass --node-key <KEY> (--no-prompt is set)".into());
    }
    use std::io::Write;
    println!("\n  Create a node in the dashboard (Nodes -> create a node) to get its API key.");
    println!(
        "  Or stop here and run `crossfyre login` first: signed in, node init asks for no key."
    );
    print!("  Paste the node API key: ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let key = line.trim().to_string();
    if key.is_empty() {
        return Err("no node key entered".into());
    }
    Ok(key)
}

/// An answer of the controller's that gives a starting node no state.
#[derive(Debug)]
enum NoState {
    /// It does not know the node's key: the node was deleted, or its key revoked.
    Deleted,
    /// It has the node as running, elsewhere or here until it notices that one has ended.
    Running {
        node_name: String,
        last_seen: String,
    },
    /// Any other status, as while it is being deployed or the node's owner is suspended.
    Answered(reqwest::StatusCode),
}

impl std::fmt::Display for NoState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deleted => write!(f, "node not found on the server (deleted or key revoked)"),
            Self::Running {
                node_name,
                last_seen,
            } => write!(
                f,
                "node '{node_name}' is already running elsewhere (last heartbeat {last_seen})"
            ),
            Self::Answered(status) => write!(f, "authorize-node returned {status}"),
        }
    }
}
impl std::error::Error for NoState {}

/// Delete a node's on-disk registration: config + pid lock + network dir.
///
/// Under sudo, no link in the operator's nodes.d is followed on the way to any of them.
pub fn remove_node_files(base: &std::path::Path, node_id: &str) -> std::io::Result<()> {
    let paths = NodePaths::checked(base, node_id)?;
    if paths.config.exists() {
        toolchain::sudo_user::remove_file(&paths.config)?;
    }
    if paths.pid.exists() {
        let _ = toolchain::sudo_user::remove_file(&paths.pid);
    }
    // Root's network dir, and the one in nodes.d that a node run without root keeps.
    let operator_net = toolchain::node_config::operator_network_dir(&nodes_dir(base), node_id);
    for dir in [&paths.network_dir, &operator_net] {
        if dir.exists() {
            let _ = toolchain::sudo_user::remove_dir_all(dir);
        }
    }
    Ok(())
}

/// `crossfyre node remove <id> | --inactive`. Removes a node's local
/// registration; `--inactive` removes every node the server reports as unknown
/// (401 from authorize-node = deleted/revoked).
/// `crossfyre node list`: show the account's node fleet from the control plane,
/// with live online/offline status. Distinct from `node status`, which only
/// reports the node daemons running locally on this host.
pub async fn run_node_list(
    base: &std::path::Path,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::toolchain::ui::*;

    let Some(account) = auth::load_account(base) else {
        error("You are not logged in");
        hint("Run `crossfyre login` first to see your node fleet.");
        end();
        std::process::exit(1);
    };

    let client = api::client();
    let nodes = auth::list_nodes(&client, base, &account).await?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&nodes)?);
        return Ok(());
    }

    title("Crossfyre nodes", &format!("{} total", nodes.len()));

    if nodes.is_empty() {
        hint("No nodes on your account yet.");
        hint("Register this host with `crossfyre node init`.");
        end();
        return Ok(());
    }

    section("Fleet");
    // Dim column header, aligned to the symbol + columns of the rows below.
    println!(
        "    {}",
        dim(&format!(
            "  {:<38} {:<18} {:<9} {}",
            "ID", "NAME", "STATUS", "IP"
        ))
    );
    for n in &nodes {
        let id = n["id"].as_str().unwrap_or("-");
        let name = n["name"].as_str().unwrap_or("-");
        let ip = n["ip"].as_str().unwrap_or("-");
        let status = n["status"].as_str().unwrap_or("unknown");
        let (sym, status_cell) = match status {
            "online" => (check(), green("online")),
            "offline" => (dot(), dim("offline")),
            other => (bang(), yellow(other)),
        };
        // Pad the visible width manually (ANSI codes don't count toward width).
        let pad = 9usize.saturating_sub(status.len());
        println!(
            "    {} {:<38} {:<18} {}{} {}",
            sym,
            id,
            name,
            status_cell,
            " ".repeat(pad),
            ip
        );
    }
    end();
    hint("Online = sending heartbeats now.");
    Ok(())
}

pub async fn run_node_remove(
    base: &std::path::Path,
    node_id: Option<String>,
    inactive: bool,
    all: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Reuse the `crossfyre update` look: bold title, dim subtitle, aligned rows
    // with ✓ / • / ! symbols, colored status, and breathing room around it.
    use crate::toolchain::ui::*;

    let ids = discover_nodes(base).unwrap_or_default();
    let after = "Restart the supervisor (crossfyre node up) to apply.";

    println!();
    println!(
        "  {BOLD}Crossfyre node remove{RESET}   {}",
        dim(&format!("{} registered", ids.len()))
    );
    println!();

    if ids.is_empty() {
        println!("  {}", dim("No nodes are registered on this host."));
        println!();
        return Ok(());
    }

    // ── Remove a single node by id or unique prefix ──────────────────────
    if let Some(want) = node_id {
        let matches: Vec<&String> = ids
            .iter()
            .filter(|x| x.as_str() == want || x.starts_with(&want))
            .collect();
        match matches.as_slice() {
            [id] => {
                println!("  {}", dim("Nodes"));
                match remove_node_files(base, id) {
                    Ok(_) => println!(
                        "{}",
                        row(&check(), id, "", &format!("{GREEN}removed{RESET}"))
                    ),
                    Err(e) => println!(
                        "{}",
                        row(
                            &bang(),
                            id,
                            "",
                            &format!("{YELLOW}failed{RESET} {}", dim(&e.to_string()))
                        )
                    ),
                }
                println!();
                println!("  {}", dim(after));
                println!();
            }
            [] => {
                println!(
                    "  {} No registered node matches {BOLD}{want}{RESET}.",
                    bang()
                );
                println!("  {}", dim("Registered nodes"));
                for id in &ids {
                    println!("{}", row(&dot(), id, "", ""));
                }
                println!();
                std::process::exit(1);
            }
            _ => {
                println!(
                    "  {} {BOLD}{want}{RESET} matches several nodes, be more specific:",
                    bang()
                );
                for m in &matches {
                    println!("{}", row(&dot(), m, "", ""));
                }
                println!();
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // ── --all: wipe every locally-registered node ───────────────────────
    if all {
        println!("  {}", dim("Nodes"));
        let mut removed = 0usize;
        for id in &ids {
            match remove_node_files(base, id) {
                Ok(_) => {
                    println!(
                        "{}",
                        row(&check(), id, "", &format!("{GREEN}removed{RESET}"))
                    );
                    removed += 1;
                }
                Err(e) => println!(
                    "{}",
                    row(
                        &bang(),
                        id,
                        "",
                        &format!("{YELLOW}failed{RESET} {}", dim(&e.to_string()))
                    )
                ),
            }
        }
        println!();
        let plural = if removed == 1 { "" } else { "s" };
        println!("  {BOLD}{GREEN}Removed {removed} node{plural}{RESET}");
        if removed > 0 {
            println!("  {}", dim(after));
        }
        println!();
        return Ok(());
    }

    // ── --inactive: only nodes the server no longer knows ───────────────
    if inactive {
        println!("  {}", dim("Nodes"));
        let client = api::client();
        let mut removed = 0usize;
        for id in &ids {
            let paths = NodePaths::new(base, id);
            // As root, a config another account could have written names an API root
            // would otherwise call, and remove the node on its answer.
            let cfg: Config = match toolchain::node_config::read(&paths.config)
                .ok()
                .and_then(|s| toml::from_str(&s).ok())
            {
                Some(c) => c,
                None => {
                    println!(
                        "{}",
                        row(&bang(), id, "", &dim("unreadable config, skipped"))
                    );
                    continue;
                }
            };
            let res = client
                .post(format!("{}/api/v1/authorize-node", cfg.api_url))
                .json(&serde_json::json!({ "api_key": cfg.api_key, "force": false }))
                .send_api()
                .await;
            match res {
                Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => {
                    match remove_node_files(base, id) {
                        Ok(_) => {
                            println!(
                                "{}",
                                row(
                                    &check(),
                                    id,
                                    "",
                                    &format!("{GREEN}removed{RESET}  {}", dim("not on server"))
                                )
                            );
                            removed += 1;
                        }
                        Err(e) => println!(
                            "{}",
                            row(
                                &bang(),
                                id,
                                "",
                                &format!("{YELLOW}failed{RESET} {}", dim(&e.to_string()))
                            )
                        ),
                    }
                }
                Ok(_) => println!("{}", row(&dot(), id, "", &dim("kept, still on the server"))),
                Err(e) => println!(
                    "{}",
                    row(
                        &bang(),
                        id,
                        "",
                        &dim(&format!("unreachable, skipped ({e})"))
                    )
                ),
            }
        }
        println!();
        let plural = if removed == 1 { "" } else { "s" };
        println!("  {BOLD}{GREEN}Removed {removed} inactive node{plural}{RESET}");
        if removed > 0 {
            println!("  {}", dim(after));
        }
        println!();
        return Ok(());
    }

    // ── No target given: show the choices ───────────────────────────────
    println!("  {}", dim("Choose what to remove:"));
    println!(
        "    {} crossfyre node remove {BOLD}<node-id>{RESET}    {}",
        dot(),
        dim("one node")
    );
    println!(
        "    {} crossfyre node remove {BOLD}--inactive{RESET}   {}",
        dot(),
        dim("nodes deleted in the dashboard")
    );
    println!(
        "    {} crossfyre node remove {BOLD}--all{RESET}        {}",
        dot(),
        dim("every node on this host")
    );
    println!();
    println!("  {}", dim("Registered nodes"));
    for id in &ids {
        println!("{}", row(&dot(), id, "", ""));
    }
    println!();
    std::process::exit(1);
}

/// `crossfyre node init`, run by the CLI at `cli_version`, which installs the node's
/// engines only when it is the release's (see [`toolchain::install::Writer`]).
pub async fn run_init(
    force: bool,
    api_url: &str,
    data_dir: &std::path::Path,
    no_service: bool,
    node_key: Option<String>,
    no_prompt: bool,
    cli_version: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::toolchain::ui::*;

    let host = api_url
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    title("Crossfyre node init", host);
    field("Server", api_url);
    field("Data directory", &data_dir.display().to_string());
    print_privilege_banner(false);

    let client = api::client();

    // Enrol this host. Two routes, in order of how little the operator has to do:
    //
    //  1. A node key was passed (or is pasted): enrol against that exact node.
    //     This is the dashboard flow - create a node there, copy its key here.
    //  2. No key, but we have an account session: ask the server to hand us one.
    //     It claims the account's oldest node that has never come online (every
    //     account is seeded with `default-node-1`) or creates one, and returns a
    //     freshly minted key. This is what makes a single install-and-enrol
    //     command possible, since node keys are stored hashed and cannot be read
    //     back out of the dashboard to paste.
    //
    // Prompting is the last resort, only when there is no session to use.
    // `json_resp` is authorize-node-shaped either way; `node_api_key` is
    // persisted so the daemon can re-authorize on start.
    let (json_resp, node_api_key) = match node_key {
        Some(k) => {
            end();
            section("Register");
            working("Verifying node key…");
            let resp = auth::authorize_existing_node(&client, api_url, &k, force).await?;
            (resp, k)
        }
        None => match auth::load_account(data_dir) {
            Some(account) => {
                end();
                section("Register");
                working("Claiming a node for this host…");
                let resp = auth::provision_node(&client, data_dir, &account, None).await?;
                let issued = resp["api_key"]
                    .as_str()
                    .ok_or("The server did not return a node key")?
                    .to_string();
                (resp, issued)
            }
            None => {
                let k = prompt_node_key(no_prompt)?;
                end();
                section("Register");
                working("Verifying node key…");
                let resp = auth::authorize_existing_node(&client, api_url, &k, force).await?;
                (resp, k)
            }
        },
    };

    // Server may reject if the node is already online elsewhere
    if json_resp["valid"].as_bool() == Some(false) {
        let node_name = json_resp["node_name"].as_str().unwrap_or("unknown");
        let last_seen = json_resp["last_seen"].as_str().unwrap_or("unknown");
        end();
        error(&format!("Node '{node_name}' is already running elsewhere"));
        field("Last heartbeat", last_seen);
        hint("Run with --force to disconnect it and take over:");
        hint("  crossfyre node init --force");
        std::process::exit(1);
    }

    let node_id = json_resp["node_id"]
        .as_str()
        .ok_or("Failed to extract node_id from server response")?
        .to_string();
    ok(&format!("Node {} verified", dim(&node_id)));

    let nats_nkey_seed = json_resp["nats_nkey_seed"].as_str().map(|s| s.to_string());

    let nats_user_jwt = json_resp["nats_user_jwt"].as_str().map(|s| s.to_string());

    // Resolve per-node on-disk paths (honors --data-dir / $SUDO_USER so the
    // config root stays the invoking user's home). Each node gets its own
    // `nodes.d/<node-id>.toml` so several can share one crossfyre config root.
    let config_dir = data_dir.to_path_buf();
    let paths = NodePaths::checked(data_dir, &node_id)?;

    // Create config root + nodes.d if they don't exist yet.
    let nd = nodes_dir(data_dir);
    if !nd.exists() {
        toolchain::sudo_user::create_dir_all_for_invoking_user(&nd)?;
        step(&format!("Created {}", nd.display()));
    }

    // -- Fetch extensions from server -------------------------------------
    let selected_extensions: Vec<String> = json_resp["extensions"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    if selected_extensions.is_empty() {
        field("Extensions", "none assigned");
    } else {
        field("Extensions", &selected_extensions.join(", "));
    }

    // Extract NATS URL from server response (falls back to localhost for dev)
    let nats_url = json_resp["nats_url"]
        .as_str()
        .unwrap_or("nats://localhost:4222")
        .to_string();

    // -- Network identity (VPN tunnel set on the dashboard) -------------
    toolchain::node_config::prepare_network_dir(&nd, &paths.node_id)?;
    // A fresh node has not allowed tunnel hooks; see Config::tunnel_hooks.
    let network =
        egress::process_network_config(&json_resp["network_config"], &paths.network_dir, false);

    // Write nodes.d/<node-id>.toml (with extensions list + network section)
    let config = Config {
        api_key: node_api_key.clone(),
        node_id,
        api_url: api_url.to_string(),
        nats_url,
        nats_nkey_seed,
        nats_user_jwt,
        extensions: selected_extensions.clone(),
        network: network.clone(),
        // Opt-in: see Config::remote_exec. A fresh node will not run control-plane
        // commands until its operator says so.
        remote_exec: false,
        tunnel_hooks: false,
    };
    let config_path = &paths.config;
    let config_toml = toml::to_string(&config)?;
    // Under sudo it stays root's, as the node service requires.
    toolchain::node_config::write(config_path, &config_toml)?;
    end();
    section("Configure");
    ok(&format!(
        "Config saved {}",
        dim(&config_path.display().to_string())
    ));

    // Write session file (placeholder empty file for now)
    let session_path = config_dir.join("session");
    if !session_path.exists() {
        // No line for this: it is an empty placeholder file, and "Session initialized"
        // read as a sign-in that had not happened.
        toolchain::sudo_user::write_for_invoking_user(&session_path, b"", 0o644)?;
    }

    // -- Set up the toolchain + selected extensions ------------------------
    end();
    section("Toolchain");

    // Put the crossfyre binary at its stable path so OS services have a
    // fixed ExecStart (no-op when already running from /opt/crossfyre/bin, or
    // when a package manager installed it).
    let stable_exe = match toolchain::install::ensure_self_installed() {
        Ok(p) => p,
        Err(e) => {
            warn(&format!(
                "could not install binary to {} ({}), continuing from current path",
                toolchain::config::get_bin_dir().display(),
                e
            ));
            std::env::current_exe()?
        }
    };

    // Ensure the `node` worker binary is installed in the bin directory, so the
    // node service's ExecStart (/opt/crossfyre/bin/node) resolves.
    if let Err(e) = toolchain::install::ensure_node_installed().await {
        warn(&format!("could not install the node worker binary: {e}"));
    }

    // Write the default toolchain config (postgres connection for the
    // extension daemons) if this host doesn't have one yet, then apply any
    // custom service ports the operator chose in the deploy wizard - so the
    // engines and database below install on those ports from the start.
    match toolchain::config::apply_ports_from_json(&json_resp["ports"]) {
        Ok(changed) if !changed.is_empty() => {
            step(&format!(
                "Applied custom service ports: {}",
                changed.join(", ")
            ));
        }
        Ok(_) => {}
        Err(e) => warn(&format!("could not create toolchain config: {e}")),
    }

    // Install each extension assigned to this node: download, verify against
    // the release manifest, enable and start its daemon. The package manager
    // is built in - no external installer involved.
    let writer = toolchain::install::Writer::cli(cli_version);
    for ext in &selected_extensions {
        // A closed engine comes with the node's plan, below, not with the release.
        if toolchain::engine(ext).is_some_and(|e| e.closed) {
            continue;
        }
        if toolchain::config::is_extension_installed(ext) {
            // Where no service manager runs, `crossfyre node up` runs it.
            if !toolchain::service::user_manager_started() {
                toolchain::service::say_node_up_runs_engines();
                ok(&format!("{ext} already installed"));
                continue;
            }
            // Installed before this node was set up (by an earlier init, by
            // `extension install`, or by a package), which is no promise that its
            // service exists: register it if it does not, then enable and start it,
            // and say so if any of that fails rather than reporting it ready.
            let ready = if toolchain::service::has_service_file(ext) {
                Ok(())
            } else {
                toolchain::service::create_service_file(ext)
            };
            match ready
                .and_then(|()| toolchain::service::enable(ext))
                .and_then(|()| toolchain::service::start(ext))
            {
                Ok(()) => ok(&format!("{ext} already installed, started")),
                Err(e) => fail(&format!(
                    "{ext} is installed but its service did not start: {e}"
                )),
            }
            continue;
        }
        working(&format!("Installing {ext}"));
        match toolchain::install::install_and_start(ext, false, writer).await {
            Ok(true) => ok(&format!("{ext} installed and started")),
            Ok(false) => ok(&format!("{ext} installed")),
            Err(e) => fail(&format!("{ext} install failed: {e}")),
        }
    }

    // The closed components the node's plan includes, with the node's own key: Crossfyre
    // answers it as it answers the account the node belongs to. Out of reach, they wait
    // for `crossfyre update components`.
    let creds = toolchain::components::Credentials {
        api_url: api_url.to_string(),
        key: node_api_key.clone(),
    };
    match toolchain::components::offer(&client, &creds).await {
        Ok(offer) if !offer.included.is_empty() => {
            working("Installing the components the node's plan includes");
            let keys = cfx_pacing::release_keys();
            let results = toolchain::components::bring_current(
                &client,
                &creds,
                &offer,
                &toolchain::components::COMPONENTS,
                true,
                &keys,
                &toolchain::components::Here::this_host(),
            )
            .await;
            toolchain::components::say(&results);
            let authz_here = results.iter().any(|(c, k)| {
                *c == "plessor-authz"
                    && matches!(
                        k,
                        toolchain::components::Kept::Installed(_)
                            | toolchain::components::Kept::Current(_)
                    )
            });
            if authz_here && toolchain::service::user_manager_started() {
                if let Err(e) = toolchain::service::enable("plessor-authz")
                    .and_then(|()| toolchain::service::start("plessor-authz"))
                {
                    fail(&format!(
                        "plessor-authz is installed but did not start: {e}"
                    ));
                }
            }
        }
        Ok(_) => {}
        Err(why) => warn(&format!(
            "the plan's components wait for `crossfyre update components`: {why}"
        )),
    }

    // Bring up the toolchain database the extensions persist scan state to: the local
    // one, made and started as the user the engines run as, or the one config.toml names.
    let database = if selected_extensions.is_empty() {
        None
    } else {
        working("Starting the toolchain database");
        Some(match toolchain::db::up() {
            Ok(up) => {
                ok(match up {
                    cfx_db::Up::Made => "Database made and started",
                    cfx_db::Up::Started => "Database started",
                    cfx_db::Up::Running => "Database running",
                    cfx_db::Up::External => "Database is the one config.toml names",
                });
                true
            }
            Err(e) => {
                fail(&format!("Database start failed: {e}"));
                false
            }
        })
    };

    // Register the node supervisor as an OS service so the node survives
    // reboots and closed terminals.
    end();
    section("Service");
    let node = if no_service {
        warn("Skipped node service install (--no-service)");
        init_summary::NodeService::Skipped
    } else {
        match toolchain::service::install_node_service(&stable_exe, data_dir) {
            Ok(()) if toolchain::service::node_service_running() => {
                ok("Node service installed and started (crossfyre-node)");
                init_summary::NodeService::Running
            }
            Ok(()) => {
                warn("the node service is installed and is not running");
                init_summary::NodeService::Stopped
            }
            Err(e) => {
                warn(&format!("could not install the node service: {e}"));
                init_summary::NodeService::Stopped
            }
        }
    };

    // Update node status on the server
    let status_res = client
        .post(format!("{api_url}/api/v1/node-status"))
        .json(&serde_json::json!({
            "api_key": &node_api_key,
            "status": "initialized",
            "event": "initialization",
            "message": "Node successfully initialized on CLI"
        }))
        .send_api()
        .await;

    if let Err(e) = status_res {
        warn(&format!(
            "could not update initialization status on the server: {e}"
        ));
    } else if let Ok(res) = status_res
        && !res.status().is_success()
    {
        warn(&format!(
            "server returned {} updating initialization status",
            res.status()
        ));
    }

    // If we ran under sudo, hand ownership of the data dir back to the
    // invoking user so the next non-sudo `--init` can still read & write it. The
    // node configs in it stay root's: the root node service runs what they say.
    chown_tree_to_sudo_user(&config_dir);

    // The true state, last: what runs, and how to start what does not.
    let engines: Vec<&str> = selected_extensions.iter().map(String::as_str).collect();
    // Where no service manager runs, `crossfyre node up` starts them, later.
    let wait = if toolchain::service::user_manager_runs() {
        toolchain::engine_health::START_WAIT
    } else {
        std::time::Duration::ZERO
    };
    let health = toolchain::engine_health::settled(&engines, wait).await;
    let mut parts: Vec<init_summary::Part> = engines
        .iter()
        .zip(health)
        .map(|(e, h)| engine_part(e, h))
        .collect();
    if let Some(running) = database {
        parts.push(init_summary::Part {
            name: "database".to_string(),
            running,
            start: "crossfyre db up".to_string(),
            why: None,
        });
    }
    end();
    let summary = init_summary::Summary { node, parts };
    summary.print();
    if !summary.succeeded() {
        std::process::exit(1);
    }
    Ok(())
}

/// How `node init` left engine `ext`, which is `health`, with the command that starts it
/// when it is not running (see [`init_summary::engine_start`]).
fn engine_part(ext: &str, health: toolchain::engine_health::Health) -> init_summary::Part {
    use toolchain::engine_health::Health;
    init_summary::Part {
        name: ext.to_string(),
        running: health == Health::Works,
        why: match health {
            Health::Waits(why) => Some(why),
            _ => None,
        },
        start: init_summary::engine_start(
            ext,
            toolchain::config::is_extension_installed(ext),
            toolchain::service::has_service_file(ext),
            !toolchain::service::user_manager_runs(),
        ),
    }
}

/// The client the Bench repeater sends with. It does not follow redirects.
///
/// The platform checks a Bench request's URL against the workspace's scope before
/// it reaches the node, and a redirect followed here would carry the request to a
/// host nobody checked. The 3xx and its `Location` go back to the person instead,
/// as a repeater's do, and the next hop is a send of its own.
fn bench_client() -> reqwest::Client {
    bench_builder()
        .build()
        // Only fails where `Client::new()` would panic too: no TLS backend.
        .expect("the Bench client builds")
}

/// What the Bench's client on a direct node and the one for a lease have in common.
fn bench_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
}

/// How long a Bench send may take, the response's body included. The platform waits 30
/// seconds for the node's answer, so nothing that comes later is read by anyone.
const BENCH_WITHIN: std::time::Duration = std::time::Duration::from_secs(28);

/// How large a Bench reply may be as JSON. The broker takes no message over 1 MiB, and
/// the ids the reply is sent with come on top.
const BENCH_REPLY_MAX: usize = 1_000_000;

/// Answer one Bench request in a task of its own: the server it goes to decides how long
/// that takes, and the node's heartbeat and commands do not wait for it.
///
/// `within` counts from here, so fetching the node's proxy settings first, when it knows
/// they are behind, takes from the time the send has. With none left nothing is sent.
fn spawn_bench(
    cmd: serde_json::Value,
    ctx: OpCtx,
    client: reqwest::Client,
    within: std::time::Duration,
) {
    let asked = std::time::Instant::now();
    tokio::spawn(async move {
        let command_id = cmd["command_id"].as_str().unwrap_or("");
        let fetch = egress::state::Fetch {
            http: &ctx.http,
            api_url: &ctx.api_url,
            api_key: &ctx.api_key,
        };
        // Through the proxy the node is set to use, or not at all.
        let lease = ctx.egress.for_bench(&cmd, &fetch).await;
        let left = within.saturating_sub(asked.elapsed());
        let lease = match lease {
            Ok(_) if left.is_zero() => {
                Err("this node's proxy settings took too long to fetch".to_string())
            }
            lease => lease,
        };
        let resp = match lease {
            Ok(lease) => bench_send(&client, &cmd, lease.as_ref(), left).await,
            Err(why) => {
                eprintln!("[bench] {command_id} not sent: {why}");
                let now = ctx.egress.current();
                serde_json::json!({
                    "ok": false,
                    "error": why,
                    "redirects": "not_followed",
                    "egress": {"mode": now.mode(), "proxy_id": now.proxy_id()},
                })
            }
        };
        ctx.reply("repeater_result", command_id, resp).await;
    });
}

/// Send one Bench repeater request from this node and describe the response.
///
/// The platform has already authorised the request. A caller-supplied `Host`
/// header is dropped, so the URL's host is the host the request goes to.
///
/// `lease` is the send's lease on the egress gateway when this node sends through a
/// proxy. The request then goes through it on a client of its own, which does not
/// follow redirects either, and never on `client`.
///
/// It ends after `within`. A response still coming then, or larger than a reply can
/// carry, is given as far as it came, with `body_truncated` true.
async fn bench_send(
    client: &reqwest::Client,
    cmd: &serde_json::Value,
    lease: Option<&egress::gateway::Lease>,
    within: std::time::Duration,
) -> serde_json::Value {
    let sent_as = egress::state::EgressState::describe(lease);
    let leased;
    let client = match lease {
        None => client,
        Some(l) => {
            let built = reqwest::Proxy::all(l.proxy_url())
                .map_err(|_| "the egress gateway's address could not be used".to_string())
                .and_then(|p| {
                    bench_builder()
                        .proxy(p)
                        .build()
                        .map_err(|e| format!("the Bench client could not be built: {e}"))
                });
            match built {
                Ok(c) => {
                    leased = c;
                    &leased
                }
                Err(e) => {
                    return serde_json::json!({
                        "ok": false, "error": e, "redirects": "not_followed", "egress": sent_as,
                    });
                }
            }
        }
    };
    let method = cmd["method"].as_str().unwrap_or("GET");
    let url = cmd["url"].as_str().unwrap_or("");
    let body = cmd["body"].as_str().map(|s| s.to_string());
    let headers: Vec<(String, String)> = cmd["headers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|h| {
                    let p = h.as_array()?;
                    Some((
                        p.first()?.as_str()?.to_string(),
                        p.get(1)?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let started = std::time::Instant::now();
    let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut rb = client.request(m, url).timeout(within);
    for (k, v) in &headers {
        // Skip hop-by-hop / auto-managed headers reqwest sets itself.
        let kl = k.to_ascii_lowercase();
        if kl == "host" || kl == "content-length" || kl == "connection" {
            continue;
        }
        rb = rb.header(k.as_str(), v.as_str());
    }
    if let Some(b) = body {
        rb = rb.body(b);
    }
    match rb.send().await {
        Ok(r) => {
            let status = r.status().as_u16();
            let resp_headers: Vec<[String; 2]> = r
                .headers()
                .iter()
                .map(|(k, v)| [k.to_string(), v.to_str().unwrap_or("").to_string()])
                .collect();
            let (text, mut truncated) = bench_body(r).await;
            let mut resp = serde_json::json!({
                "ok": true,
                "status": status,
                "headers": resp_headers,
                "duration_ms": started.elapsed().as_millis() as u64,
                // Tells the platform this node returns redirects; an older node
                // follows them and says nothing.
                "redirects": "not_followed",
                "egress": sent_as,
            });
            let room = BENCH_REPLY_MAX.saturating_sub(resp.to_string().len());
            let fits = json_prefix(&text, room);
            truncated |= fits.len() < text.len();
            resp["body"] = serde_json::json!(fits);
            resp["body_truncated"] = serde_json::json!(truncated);
            resp
        }
        Err(e) => {
            // Through the gateway, its reason is the useful one: the destination was
            // refused, or the proxy failed.
            let error = match lease.and_then(|l| l.last_error()) {
                Some(why) => format!("not sent through this node's proxy: {why}"),
                None if e.is_timeout() => {
                    format!("the server did not answer in time: {e}")
                }
                None => e.to_string(),
            };
            serde_json::json!({
                "ok": false, "error": error, "redirects": "not_followed", "egress": sent_as,
            })
        }
    }
}

/// The text of a Bench response's body, and whether more of it was to come: it is read
/// until it ends, breaks off, runs out of the send's time, or is all a reply can carry.
async fn bench_body(mut r: reqwest::Response) -> (String, bool) {
    let headers = r.headers().clone();
    let mut body = Vec::new();
    let truncated = loop {
        match r.chunk().await {
            Ok(Some(more)) => {
                let room = BENCH_REPLY_MAX - body.len();
                body.extend_from_slice(&more[..more.len().min(room)]);
                if more.len() > room {
                    break true;
                }
            }
            Ok(None) => break false,
            Err(_) => break true,
        }
    };
    (
        body_text(headers, body).await.unwrap_or_default(),
        truncated,
    )
}

/// A response's `body` as text: read by the byte order mark it starts with, which is not
/// part of the text, or else by the charset its Content-Type names, or else as UTF-8.
pub(crate) async fn body_text(
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
) -> reqwest::Result<String> {
    let mut whole = hyper::Response::new(body);
    *whole.headers_mut() = headers;
    reqwest::Response::from(whole).text().await
}

/// The longest start of `s` that takes at most `room` bytes inside a JSON string.
fn json_prefix(s: &str, room: usize) -> &str {
    let mut taken = 0;
    for (at, c) in s.char_indices() {
        taken += match c {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            c if c < ' ' => 6,
            c => c.len_utf8(),
        };
        if taken > room {
            return &s[..at];
        }
    }
    s
}

/// The command that runs `command` in the system shell: `sh -c` on Unix, and on Windows
/// `cmd /d /s /c`, which is given the line as typed, because cmd parses its own command
/// line and would not see the quoting the standard argument encoding adds.
fn shell_command(command: &str) -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("cmd.exe");
        cmd.args(["/d", "/s", "/c"])
            .raw_arg(format!("\"{command}\""));
        cmd
    }
    #[cfg(not(windows))]
    {
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(command);
        cmd
    }
}

/// How long a dashboard shell command may run before it is stopped. The platform waits 30
/// seconds for its output; this only ends what would run for good.
const SHELL_WITHIN: std::time::Duration = std::time::Duration::from_secs(3600);

/// Run `command` in the system shell for at most `within`, and describe how it went. At
/// the limit it is stopped with everything it started.
async fn shell_run(command: &str, within: std::time::Duration) -> serde_json::Value {
    use std::process::Stdio;
    let mut cmd = tokio::process::Command::from(shell_command(command));
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // A group of its own, so that what the shell started can be stopped with it.
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }),
    };
    let stdout = ShellOutput::read(child.stdout.take());
    let stderr = ShellOutput::read(child.stderr.take());
    let status = match tokio::time::timeout(within, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => return serde_json::json!({ "ok": false, "error": e.to_string() }),
        Err(_) => {
            stop_shell(&mut child).await;
            return serde_json::json!({
                "ok": false,
                "error": format!(
                    "the command was still running after {} seconds, so it was stopped",
                    within.as_secs()
                ),
            });
        }
    };
    serde_json::json!({
        "ok": true,
        "stdout": shell_cap(stdout.text().await),
        "stderr": shell_cap(stderr.text().await),
        "exit_code": status.code(),
    })
}

/// Stop a shell and what it started.
async fn stop_shell(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        // SAFETY: the shell has not been waited for, so its pid, and the group it leads,
        // are still its own.
        #[cfg(unix)]
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
        #[cfg(windows)]
        let _ = tokio::process::Command::new("taskkill.exe")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .output()
            .await;
    }
    let _ = child.kill().await;
}

/// One of a shell command's output pipes, read to its end so that the command is never
/// held up on it, with no more kept than [`shell_cap`] passes on.
struct ShellOutput {
    kept: Arc<std::sync::Mutex<Vec<u8>>>,
    reader: tokio::task::JoinHandle<()>,
}

impl ShellOutput {
    fn read(pipe: Option<impl tokio::io::AsyncRead + Unpin + Send + 'static>) -> Self {
        // A character takes at most four bytes, and one more says there was more.
        const KEEP: usize = 4 * SHELL_CAP + 1;
        let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = Arc::clone(&kept);
        let reader = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let Some(mut pipe) = pipe else { return };
            let mut buf = vec![0u8; 8192];
            while let Ok(n) = pipe.read(&mut buf).await
                && n > 0
            {
                let mut kept = into.lock().unwrap_or_else(|p| p.into_inner());
                let room = KEEP - kept.len();
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
        });
        Self { kept, reader }
    }

    /// What the command wrote. A process it left in the background keeps the pipe open
    /// for as long as it runs, so the end of it is waited for only a moment; the reader
    /// goes on by itself.
    async fn text(self) -> String {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), self.reader).await;
        let kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
        String::from_utf8_lossy(&kept).into_owned()
    }
}

/// How many characters of a shell command's output are passed on.
const SHELL_CAP: usize = 60_000;

/// Cap shell output at a char boundary so a huge dump can't blow past NATS's
/// max message size. Appends a marker when truncated.
fn shell_cap(s: String) -> String {
    if s.len() <= SHELL_CAP {
        return s;
    }
    let mut t: String = s.chars().take(SHELL_CAP).collect();
    t.push_str("\n...[output truncated]");
    t
}

/// Root on Unix, an elevated token on Windows.
pub fn is_root() -> bool {
    os::is_elevated()
}

pub fn which_binary(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    let name = toolchain::config::file_name(name);
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(&name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Call /api/v1/authorize-node to get a fresh JWT+NKey, then persist them
/// to config.toml so the next NATS connect uses valid credentials.
/// Re-authorize the node on every daemon start. The server response is the
/// authoritative source for everything operator-configurable: NATS creds,
/// installed extensions, network identity (VPN), and the egress proxy. Every
/// piece is refreshed in-place so dashboard edits take effect on the next
/// daemon restart without needing the operator to re-run --init. The egress
/// proxy also changes while the daemon runs, when the platform announces it.
async fn refresh_node_state(
    config: &mut Config,
    config_path: &std::path::Path,
    net_dir: &std::path::Path,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Refreshing node state from controller...");
    let client = api::client();
    let res = client
        .post(format!("{}/api/v1/authorize-node", config.api_url))
        .json(&serde_json::json!({ "api_key": &config.api_key, "force": force }))
        .send_api()
        .await?;

    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err(Box::new(NoState::Deleted));
    }
    if !res.status().is_success() {
        return Err(Box::new(NoState::Answered(res.status())));
    }

    let json_resp: serde_json::Value = res.json().await?;

    if json_resp["valid"].as_bool() != Some(true) {
        // Server says this api_key already has a live node elsewhere - the
        // daemon caller must surface this so the operator knows another
        // instance is still holding the slot.
        let said = |key: &str| json_resp[key].as_str().unwrap_or("unknown").to_string();
        return Err(Box::new(NoState::Running {
            node_name: said("node_name"),
            last_seen: said("last_seen"),
        }));
    }

    if let Some(jwt) = json_resp["nats_user_jwt"].as_str() {
        config.nats_user_jwt = Some(jwt.to_string());
    }
    if let Some(seed) = json_resp["nats_nkey_seed"].as_str() {
        config.nats_nkey_seed = Some(seed.to_string());
    }

    // Refresh the network/VPN config from the server. This rewrites the
    // .ovpn / .conf on disk if the operator uploaded a new one - so an edit
    // in the dashboard plus a daemon restart is enough to switch tunnels.
    let new_network =
        egress::process_network_config(&json_resp["network_config"], net_dir, config.tunnel_hooks);
    if new_network != config.network {
        if let Some(ref n) = new_network {
            println!(
                "[network] Tunnel selection: {} (updated from controller).",
                n.kind
            );
        } else {
            println!("[network] No tunnel configured (cleared by controller).");
        }
        config.network = new_network;
    }

    // Where scans leave from: directly, or through a proxy. A controller older than
    // proxies sends no `egress`, which means direct.
    egress::state::global().apply_authorize(&json_resp["egress"]);

    // Persist so next restart also has fresh creds if refresh fails.
    let config_toml = toml::to_string(&config)?;
    toolchain::node_config::write(config_path, &config_toml)?;
    // The daemon runs as root. The config stays root's, since this daemon runs what it
    // says; what else it wrote under nodes.d goes back to the invoking user (the tree
    // chown leaves node configs alone). Its tunnel config is not under nodes.d: see
    // node_config::network_dir.
    if let Some(parent) = config_path.parent() {
        chown_tree_to_sudo_user(parent);
    }
    // Apply any service-port overrides the operator set in the dashboard and
    // reconcile the local services to match. Runs on every daemon start, so a
    // port changed while this node was offline (its live set_ports command was
    // never delivered) still takes effect the moment it reconnects.
    let changed = reconcile_ports(&json_resp["ports"]);
    if !changed.is_empty() {
        println!("[ports] Reconciled service ports: {}", changed.join(", "));
    }

    println!("Node state refreshed and saved.");
    Ok(())
}

/// Apply server-provided port overrides to the host `config.toml` and restart the
/// exact local services whose port moved, so the change takes effect. Shared by
/// the daemon's startup refresh and the live `set_ports` command. Returns the
/// list of services that changed. Safe to call when nothing changed (no-op).
fn reconcile_ports(ports_json: &serde_json::Value) -> Vec<String> {
    let changed = toolchain::config::apply_ports_from_json(ports_json).unwrap_or_default();
    if changed.is_empty() {
        return changed;
    }
    // Postgres port moved: start the local database again on its new port, and then
    // the engines, whose connections are to the old one.
    if changed.iter().any(|c| c == "postgres") {
        match toolchain::db::restart() {
            Ok(_) => toolchain::db::restart_engines(),
            Err(e) => eprintln!("[ports] FAIL restart the database on its new port: {e}"),
        }
    }
    // Engine port moved: rewrite its unit (ExecStart reads config.toml) + restart. Where
    // no service manager runs, `crossfyre node up` starts the engine again on its new port.
    for ext in changed.iter().filter(|c| c.as_str() != "postgres") {
        if toolchain::config::is_extension_installed(ext) && toolchain::service::user_manager_runs()
        {
            let _ = toolchain::service::create_service_file(ext);
            let _ = toolchain::service::restart(ext);
        }
    }
    changed
}

/// A stable seed identifying the physical machine this node runs on, so two
/// nodes on the same box group into one host. /etc/machine-id is the canonical
/// Linux host id (stable across reboots, unique per install); the SMBIOS
/// product_uuid corroborates it against cloned machine-ids in some VM images.
/// macOS offers its hardware UUID and Windows its MachineGuid (see
/// `os::host_ids`). api_switch stores only the sha256 of this, never the raw value.
fn host_seed() -> String {
    let (machine_id, product_uuid) = os::host_ids();
    match (machine_id, product_uuid) {
        (Some(m), Some(p)) => format!("mid:{m}|puuid:{p}"),
        (Some(m), None) => format!("mid:{m}"),
        (None, Some(p)) => format!("puuid:{p}"),
        (None, None) => format!("host:{}", sysinfo::System::host_name().unwrap_or_default()),
    }
}

/// The toolchain part of the heartbeat. "installed" is always true, since the node
/// sending it is what it describes. The version is the one `node --version` prints,
/// built from the version the node binary hands to run_daemon: env!("CARGO_PKG_VERSION")
/// in this crate is cfx_core's own, 0.1.0 in every binary that links it, and that is
/// what every node reported. `cli_manager` is the package manager that installed the
/// CLI, when one did.
///
/// `egress` says where this node's scans leave from and that it runs the egress
/// gateway; the platform sends no proxied op to a node whose heartbeat lacks it.
fn toolchain_health(
    node_version: &str,
    pg_port: u16,
    pg_running: bool,
    cli_manager: Option<toolchain::packaging::Manager>,
    egress: serde_json::Value,
) -> serde_json::Value {
    let mut status = serde_json::json!({
        "installed": true,
        "version": format!("node {node_version}"),
        "postgres": { "port": pg_port, "running": pg_running },
        "egress": egress,
    });
    if let Some(m) = cli_manager {
        status["managed_by"] = serde_json::json!(m.name());
    }
    status
}

/// The heartbeat's `toolchain_status.pacing`: which pacing the node runs, and each of
/// `engines` that said which it runs, by name.
fn pacing_status<'a>(
    node: &str,
    answers: &egress::state::EngineAnswers,
    engines: impl Iterator<Item = &'a String>,
) -> serde_json::Value {
    let mut pacing = serde_json::Map::new();
    pacing.insert("node".into(), serde_json::json!(node));
    for ext in engines {
        if let Some(p) = answers.pacing(ext) {
            pacing.insert(ext.clone(), serde_json::json!(p));
        }
    }
    serde_json::Value::Object(pacing)
}

/// The heartbeat's `toolchain_status` with what the node last did with the data in
/// `data`: nothing is said before the first run.
fn with_data(
    mut status: serde_json::Value,
    data: Option<&toolchain::data_update::Status>,
) -> serde_json::Value {
    if let Some(data) = data {
        status["data"] = data.to_json();
    }
    status
}

/// The engines a heartbeat reports, by name, in [`toolchain::ENGINES`] order, each with
/// whether it is installed on this host: every engine `installed` says the host has,
/// and any other that the node's own list (`listed`) names.
///
/// Engines are installed per host, not per node, so a node can run an engine its list
/// leaves out when another node on the host installed it, or it was installed after
/// the node was set up, and the control plane only learns that from here. An engine on
/// the list but not on the host is still reported, as it always was, with `installed`
/// false. Which engines are reported changes only what the heartbeat says: ops reach
/// their engine by its port whatever is on the list.
fn heartbeat_engines(
    listed: &[String],
    installed: impl Fn(&str) -> bool,
) -> Vec<(&'static str, bool)> {
    toolchain::ENGINES
        .iter()
        .map(|e| (e.name, installed(e.name)))
        .filter(|(name, here)| *here || listed.iter().any(|l| l == name))
        .collect()
}

/// Whether an engine listens on 127.0.0.1:`port`, as the heartbeat reports it. A
/// listener the engines' account does not own is not one.
fn engine_listening(port: u16) -> bool {
    ops::listener::connect_blocking(
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::time::Duration::from_millis(200),
    )
    .is_ok()
}

/// The process id of the daemon of `node_id` that the PID file at `path` names, while it
/// runs. The number alone does not say that: a node that was killed leaves its file, and
/// its number goes to another process, which can be the one asking.
fn running_daemon(path: &std::path::Path, node_id: &str) -> Option<u32> {
    let pid: u32 = toolchain::sudo_user::read_to_string(path)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let args = os::process_args(pid);
    let given = |what: &str| args.iter().any(|a| a == what);
    (pid != std::process::id() && given("daemon") && given(node_id)).then_some(pid)
}

/// Run the registered node at `paths` until it is stopped. `node_version` is the node
/// binary's own version, which the heartbeat reports.
pub async fn run_daemon(
    force: bool,
    paths: &NodePaths,
    node_version: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Starting Crossfyre Node Client Daemon...");
    println!("Node id       : {}", paths.node_id);
    println!("Config root   : {}", paths.base.display());
    // A node does not run on an offline machine: it would report to Crossfyre.
    if let Some(why) = offline_stops_nodes(&paths.base) {
        return Err(why.into());
    }
    print_privilege_banner(std::env::var("CFX_ALLOW_UNPRIV_DAEMON").is_err());
    // Before anything is opened: the egress gateway holds two descriptors per tunnel,
    // and a service's usual soft limit runs out at a quarter of its cap.
    match os::raise_open_file_limit() {
        Ok(Some((before, after))) if after > before => {
            println!("Open files    : limit raised from {before} to {after}")
        }
        Ok(_) => {}
        Err(e) => eprintln!(
            "Open files    : the limit could not be raised ({e}); a proxied node's gateway \
             holds fewer connections at once"
        ),
    }

    // Asked for now: once an update has replaced the file, Linux no longer gives its path.
    let node_exe = std::env::current_exe()?;

    // --- PID lock: scoped to this node-id, so multiple nodes can coexist in
    // the same config root - each holds its own `nodes.d/<node-id>.pid`. ---
    //
    // This runs as root, before the config is read, in a directory the operator owns:
    // every access below goes through helpers that do not follow a link there.
    toolchain::sudo_user::create_dir_all_for_invoking_user(&nodes_dir(&paths.base))?;
    let pid_path = paths.pid.clone();

    if let Some(existing_pid) = running_daemon(&pid_path, &paths.node_id) {
        if force {
            println!("  --force: Terminating existing daemon (PID {existing_pid})...");
            // SIGTERM the old process
            os::terminate(existing_pid);
            // Give it a moment to exit
            tokio::time::sleep(tokio::time::Duration::from_millis(800)).await;
        } else {
            eprintln!(
                "\n  A daemon is already running for node {}.",
                paths.node_id
            );
            eprintln!("  PID            : {existing_pid}");
            eprintln!("\n  Take it over with:");
            eprintln!("  crossfyre node daemon {} --force\n", paths.node_id);
            std::process::exit(1);
        }
    }
    // Write our own PID
    let my_pid = std::process::id();
    toolchain::sudo_user::write_for_invoking_user(&pid_path, my_pid.to_string().as_bytes(), 0o644)?;
    // Remove PID file on exit (best-effort via a drop guard)
    struct PidGuard(std::path::PathBuf);
    impl Drop for PidGuard {
        fn drop(&mut self) {
            let _ = toolchain::sudo_user::remove_file(&self.0);
        }
    }
    let _pid_guard = PidGuard(pid_path);
    // ------------------------------------------------------------------

    // Check if this node's configuration exists
    let config_path = paths.config.clone();

    if !config_path.exists() {
        eprintln!(
            "Configuration for node '{}' not found. Run `crossfyre node init` first. Expected at: {}",
            paths.node_id,
            config_path.display()
        );
        std::process::exit(1);
    }

    // Load config
    let mut config = load_node_config(&config_path)?;
    // As root, the tunnel config goes to a directory only root can change.
    toolchain::node_config::prepare_network_dir(&nodes_dir(&paths.base), &paths.node_id)?;

    println!("Configuration loaded successfully.");

    // Pull the latest state (creds + network config + extensions) from the
    // controller on every daemon start. The server enforces "one running
    // node per api_key" - so if it returns valid=false we abort instead of
    // falling through to a cached config (which would let two daemons race
    // for the same NATS subjects). A controller that is not up yet is waited
    // for (see START_RETRY_WINDOW).
    if let Err(e) = start_state(&mut config, &config_path, &paths.network_dir, force).await {
        let answer = e.downcast_ref::<NoState>();
        if matches!(answer, Some(NoState::Deleted)) {
            eprintln!(
                "\n  Node {} not found on the server (deleted in the dashboard, or its key was revoked).",
                paths.node_id
            );
            eprintln!("  Stopping. This node will not be retried.");
            eprintln!("  Clean it up locally with:");
            eprintln!("    crossfyre node remove {}", paths.node_id);
            eprintln!("    crossfyre node remove --inactive   # remove all server-deleted nodes");
            std::process::exit(1);
        }
        eprintln!("\n  Cannot start daemon: {e}");
        if matches!(answer, Some(NoState::Running { .. })) {
            eprintln!("  crossfyre node up --force   # take over the nodes on this machine");
        }
        if worth_a_later_start(&*e) {
            drop(_pid_guard);
            std::process::exit(TRY_LATER_EXIT);
        }
        std::process::exit(1);
    }

    let egress_state = Arc::clone(egress::state::global());

    // -- Apply isolated egress (if configured) before scanning starts ----
    // We do this after credential refresh (which needs regular internet to
    // reach the controller) and before connecting, so subscriber traffic
    // routes through the configured egress. The guard tears egress down on
    // every exit path (Ctrl+C, SIGTERM, panic, normal return) and is bound to
    // `_egress_guard` so it lives the full daemon lifetime. While a kill switch
    // has no egress helper to keep it, every op is refused (see egress::state).
    let direct = NetworkConfig::default();
    let _egress_guard = egress::bring_up(
        config.network.as_ref().unwrap_or(&direct),
        &paths.network_dir,
        &paths.node_id,
        config.tunnel_hooks,
    );

    println!("Connecting to Jetstream at {}...", config.nats_url);

    // Connect to NATS
    let nats_url = config.nats_url.as_str();

    // Require JWT credentials - NATS is in operator mode, anonymous connections are rejected
    let (jwt_str, seed_str) = match (&config.nats_user_jwt, &config.nats_nkey_seed) {
        (Some(j), Some(s)) if !j.is_empty() && !s.is_empty() => (j, s),
        _ => {
            eprintln!("ERROR: nats_user_jwt or nats_nkey_seed is missing from this node's config.");
            eprintln!(
                "       Run `crossfyre node init` to register this node and get fresh credentials."
            );
            std::process::exit(1);
        }
    };

    println!("Authenticating to Jetstream with dynamically issued User JWT & Seed...");
    let login = nats_login::Login::new(jwt_str, seed_str)?;

    // rustls needs an explicit CryptoProvider when more than one is compiled in.
    // Both aws-lc-rs and ring are pulled into this workspace (plessor uses one,
    // oast the other), so the TLS handshake to nexus would otherwise panic with
    // "could not automatically determine the process-level CryptoProvider" - the
    // node comes up but never connects. Idempotent: ignore if already installed.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // A change to this node's egress is announced on the job subject, which is plain
    // NATS: one sent while the connection is down never arrives. From a drop until the
    // settings are fetched again, ops ask for them first, and the fetch is made as soon
    // as the connection is back.
    let reconnected = Arc::new(tokio::sync::Notify::new());

    // TLS to the control plane.
    //
    // This link crosses the public internet: nexus.<zone> is a DNS-only record
    // pointing straight at the box, because NATS is raw TCP and cannot be
    // proxied. Without TLS every workflow dispatch (the target list) and every
    // result (the findings) travelled in cleartext, readable by anyone on the
    // path. nkey auth never protected the payloads, only the identity.
    //
    // The server presents the Cloudflare Origin CA certificate for the zone,
    // which is not in any public trust store, so the root is shipped with this
    // binary and added explicitly. It is written next to the node config because
    // async-nats takes a path rather than bytes.
    //
    // require_tls is set independently of the URL scheme on purpose: without it a
    // downgraded or tampered NATS_PUBLIC_URL (say `nats://`) would silently
    // reconnect in cleartext, which is precisely the failure this is meant to
    // prevent.
    let root_certificate = if nats_url.starts_with("tls://") {
        Some(
            write_origin_root_cert()
                .map_err(|e| format!("could not stage the NATS root certificate: {e}"))?,
        )
    } else {
        eprintln!(
            "WARNING: NATS_PUBLIC_URL is not tls:// - this connection is UNENCRYPTED. \
             Scan targets and findings will cross the network in cleartext."
        );
        None
    };

    // A connection attempt uses its options up, so each one is given its own.
    let options = || {
        let on_event = {
            let egress_state = Arc::clone(&egress_state);
            let reconnected = Arc::clone(&reconnected);
            move |event: async_nats::Event| {
                match event {
                    async_nats::Event::Disconnected => egress_state.connection_lost(),
                    async_nats::Event::Connected => reconnected.notify_one(),
                    _ => {}
                }
                std::future::ready(())
            }
        };
        let opts = login
            .options()
            // Increase the subscriber buffer so large bursts (e.g. a 65k-op scan)
            // don't overflow and drop messages as "slow consumer".
            .subscription_capacity(1_000_000)
            .event_callback(on_event);
        let opts = with_node_inbox(opts, &config.node_id);
        match &root_certificate {
            Some(ca_path) => opts
                .add_root_certificates(ca_path.clone())
                .require_tls(true),
            None => opts,
        }
    };

    // NATS that is not up yet is waited for, as the controller is (see
    // START_RETRY_WINDOW). Not with async-nats' retry_on_initial_connect: that retries
    // for good in the background while the node looks connected.
    let connected = until_reachable(
        &format!("NATS at {nats_url}"),
        async || options().connect(nats_url).await,
        nats_unreachable,
    )
    .await;
    let nats_client = match connected {
        Ok(client) => client,
        Err(e) => {
            let why = format!("could not connect to NATS at {nats_url}: {e}");
            if nats_unreachable(&e) {
                eprintln!("Error: {why}");
                // An exit runs no drop, so these are let go of first.
                drop(_egress_guard);
                drop(_pid_guard);
                std::process::exit(TRY_LATER_EXIT);
            }
            return Err(why.into());
        }
    };

    // Subscribe to the job/control channel for this node
    let job_subject = format!("cfx.jobs.{}", config.node_id);
    let mut job_sub = nats_client
        .subscribe(job_subject.clone())
        .await
        .map_err(|e| format!("could not subscribe to {job_subject}: {e}"))?;

    // Keep a clone for publishing status updates (nats_client is cheap to clone)
    let publisher = nats_client.clone();
    let status_subject = format!("cfx.node.{}.status", config.node_id);
    let jetstream = async_nats::jetstream::new(nats_client);

    // -- Build full host info on first connect -------------------------------
    let mut sys = System::new_all();
    sys.refresh_all();
    tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
    sys.refresh_all();

    let hostname = sysinfo::System::host_name().unwrap_or_else(|| "unknown".into());
    let os_name = sysinfo::System::long_os_version().unwrap_or_else(|| "unknown".into());
    let arch = std::env::consts::ARCH.to_string();
    let kernel = sysinfo::System::kernel_version().unwrap_or_else(|| "unknown".into());
    let cpu_cores = sys.cpus().len() as i64;
    // Machine fingerprint seed so co-located nodes group into one host.
    let host_seed_str = host_seed();

    // Detect primary local IP
    let ip = {
        use std::net::UdpSocket;
        UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| {
                s.connect("8.8.8.8:80")?;
                s.local_addr()
            })
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|_| "unknown".into())
    };

    let ram_total = sys.total_memory() as i64;
    let ram_used = sys.used_memory() as i64;
    let ram_avail = (sys.total_memory().saturating_sub(sys.used_memory())) as i64;
    let cpu_usage = sys.global_cpu_usage() as i64;

    // Network baseline
    use sysinfo::Networks;
    let mut nets = Networks::new_with_refreshed_list();
    let (mut last_rx, mut last_tx) = nets.iter().fold((0i64, 0i64), |(rx, tx), (_, n)| {
        (
            rx + n.total_received() as i64,
            tx + n.total_transmitted() as i64,
        )
    });

    // -- Send full host_status on first connect ------------------------------
    println!("Connected to Jetstream successfully.");
    println!("Listening for commands on : {job_subject}");
    println!("Publishing status to      : {status_subject}");
    println!("Daemon running. Press Ctrl+C to stop.");

    // -- Validate API key before going online -------------------------------
    // This blocks the node from ever appearing online with a revoked key.
    let http_client = api::client();
    let bench_client = bench_client();
    let validate_res = http_client
        .post(format!("{}/api/v1/node-status", config.api_url))
        .json(&serde_json::json!({
            "api_key": &config.api_key,
            "status": "online",
            "event": "initialization",
            "message": serde_json::Value::Null,
            "host_status": serde_json::json!({
                "cpu": cpu_usage,
                "ram_used": ram_used,
                "ram_available": ram_avail,
                "ram_total": ram_total,
                "net_rx": 0,
                "net_tx": 0,
                "hostname": hostname,
                "ip": ip,
                "os": os_name,
                "arch": arch,
                "kernel": kernel,
                "cpu_cores": cpu_cores,
                "host_seed": host_seed_str.clone()
            })
        }))
        .send_api()
        .await;

    match validate_res {
        Ok(res) if res.status() == 401 => {
            eprintln!("\n[EVICTION] API key has been revoked. This node is no longer authorized.");
            eprintln!(
                "           Run `crossfyre node init` again to re-register with a valid key."
            );
            std::process::exit(1);
        }
        Ok(res) if !res.status().is_success() => {
            eprintln!(
                "Warning: Server returned {} on startup. Continuing...",
                res.status()
            );
        }
        Err(e) => {
            eprintln!("Warning: Could not reach backend on startup: {e}. Continuing offline...");
        }
        _ => {}
    }

    let api_url = config.api_url.clone();
    let api_key = config.api_key.clone();
    let node_id = config.node_id.clone();

    // The egress settings, asked for once a minute and after every reconnect, so a
    // change whose announcement was lost still reaches this node.
    tokio::spawn(Arc::clone(&egress_state).keep_current(
        http_client.clone(),
        api_url.clone(),
        api_key.clone(),
        Arc::clone(&reconnected),
        egress::state::POLL_EVERY,
    ));

    // The NATS credential runs out while a node that stays up is still running.
    tokio::spawn(login.keep_fresh(
        publisher.clone(),
        http_client.clone(),
        api_url.clone(),
        api_key.clone(),
        nats_login::PACE,
    ));

    // Ask the controller to re-publish any operations that were assigned
    // to this node and never finished (because we crashed, were killed, or
    // exited mid-scan). The controller filters out halted/finished
    // workflows, so this only revives in-progress runs. Republished
    // messages flow through the normal per-node subscription.
    {
        let resume_res = http_client
            .post(format!("{api_url}/api/v1/resume-pending"))
            .json(&serde_json::json!({ "api_key": api_key }))
            .send_api()
            .await;
        match resume_res {
            Ok(r) if r.status().is_success() => {
                if let Ok(body) = r.json::<serde_json::Value>().await {
                    let n = body["data"]["republished"].as_u64().unwrap_or(0);
                    if n > 0 {
                        println!("[resume] Picking up {n} pending operation(s) from prior run");
                    }
                }
            }
            Ok(r) => eprintln!(
                "[resume] Controller returned {} - skipping resume",
                r.status()
            ),
            Err(e) => eprintln!("[resume] Could not reach controller: {e} - skipping resume"),
        }
    }

    // -- Pull-queue consumer -------------------------------------------------
    // Durable pull consumer on this node's work queue. We pull a BOUNDED number
    // of ops at a time - max_ack_pending caps how many un-acked ops the node
    // holds (in-flight or parked on the per-workflow semaphore), so node RAM
    // stays flat no matter how large the scan. We ack only AFTER an op completes,
    // so a crash mid-op redelivers it; the op handler is idempotent (op_is_done
    // re-ack + server-side findings dedup), so a redelivery is cheap, not
    // duplicated work.
    //
    // Runs alongside the push path: the control plane uses one delivery mode, so
    // ops arrive on exactly one channel; handling both makes rollout safe.
    // Best-effort: if the queue is unavailable, the node just runs push-only.
    {
        let node_id_pc = node_id.clone();
        let publisher_pc = publisher.clone();
        let status_subject_pc = status_subject.clone();
        let http_pc = http_client.clone();
        let api_url_pc = api_url.clone();
        let api_key_pc = api_key.clone();
        let egress_pc = Arc::clone(&egress_state);
        // Set >= the largest per-workflow concurrency (threads/tasks, capped at
        // 200) so a full-concurrency scan isn't throttled, while still bounding
        // node RAM to a few hundred small op payloads. Tunable per node.
        let max_ack_pending: i64 = std::env::var("CFX_MAX_ACK_PENDING")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(256);
        tokio::spawn(async move {
            // BIND the CFX_WORK stream (api_switch owns creation; node creds grant
            // STREAM.INFO, not CREATE). Retry a bit in case api_switch hasn't
            // created it yet at boot; give up to push-only if it never appears.
            let stream = {
                let mut bound = None;
                for attempt in 0..10u32 {
                    match jetstream.get_stream("CFX_WORK").await {
                        Ok(s) => {
                            bound = Some(s);
                            break;
                        }
                        Err(e) => {
                            if attempt == 9 {
                                eprintln!(
                                    "[work] CFX_WORK stream not available after retries, running push-only: {e}"
                                );
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                        }
                    }
                }
                match bound {
                    Some(s) => s,
                    None => return,
                }
            };
            let durable = format!("node-{node_id_pc}");
            let consumer = match stream
                .get_or_create_consumer(
                    durable.as_str(),
                    async_nats::jetstream::consumer::pull::Config {
                        durable_name: Some(durable.clone()),
                        filter_subject: format!("cfx.work.{node_id_pc}"),
                        ack_policy: async_nats::jetstream::consumer::AckPolicy::Explicit,
                        ack_wait: std::time::Duration::from_secs(900),
                        max_ack_pending,
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[work] pull consumer unavailable, running push-only: {e}");
                    return;
                }
            };
            let mut messages = match consumer.messages().await {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("[work] message stream error, running push-only: {e}");
                    return;
                }
            };
            println!("[work] worker ready (max in-flight={max_ack_pending})");
            while let Some(next) = messages.next().await {
                let msg = match next {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("[work] recv error: {e}");
                        continue;
                    }
                };
                let cmd: serde_json::Value = match serde_json::from_slice(&msg.payload) {
                    Ok(v) => v,
                    Err(_) => {
                        let _ = msg.ack().await;
                        continue;
                    }
                };
                // Only "operation" jobs ride the work queue; ack + drop anything else.
                if cmd["type"].as_str() != Some("operation") {
                    let _ = msg.ack().await;
                    continue;
                }
                let ctx = OpCtx {
                    pub_clone: publisher_pc.clone(),
                    status_subj: status_subject_pc.clone(),
                    result_subj: format!("cfx.results.{node_id_pc}"),
                    node_id: node_id_pc.clone(),
                    http: http_pc.clone(),
                    api_url: api_url_pc.clone(),
                    api_key: api_key_pc.clone(),
                    egress: Arc::clone(&egress_pc),
                };
                tokio::spawn(async move {
                    run_operation(cmd, ctx).await;
                    // Ack after completion: a crash before this redelivers the op
                    // (idempotent). A lost ack self-heals via redelivery + op_is_done.
                    let _ = msg.ack().await;
                });
            }
            eprintln!("[work] pull consumer stream ended");
        });
    }

    let mut heartbeat_interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
    // Skip the first tick since we already sent the initial status above
    heartbeat_interval.tick().await;
    let mut reach = nats_login::Reach::default();

    // Catch SIGTERM (the default `kill` signal) so the egress teardown
    // path runs - without this, `kill <pid>` would bypass the Drop guard.
    // On Windows the same request arrives as described in `os::StopSignal`.
    let mut sigterm = os::StopSignal::new().expect("failed to install SIGTERM handler");

    // A revoked key gives a persistent 401; a control-plane restart/deploy gives a TRANSIENT one.
    // Evicting on the first 401 meant a brief blip could permanently kill the node (and, in prod, the
    // whole fleet during a deploy). So only evict after several CONSECUTIVE 401s; any success resets.
    let mut consecutive_401 = 0u32;
    const EVICT_AFTER_401: u32 = 4; // ~20s of sustained auth failure at the 5s interval

    // Set when the dashboard's update replaced what this daemon runs from.
    let mut run_new_version = false;

    // Whether each running engine sends a wrapped op through the proxy it names, by
    // engine name. Asked once an engine is seen running, again after it is installed,
    // restarted or stopped, and every half minute besides, so the heartbeat can say
    // which engines a proxied op can use.
    let mut engine_answers = egress::state::EngineAnswers::default();

    // The data the engines read: the crossfyre-templates pack and the CVE dataset, which
    // this node takes from the bins origin as it starts and once a day after, as
    // `crossfyre update data` does, and its dashboard update takes too. What it last did is
    // in each heartbeat, in toolchain_status.data.
    let data_status: std::sync::Arc<std::sync::Mutex<Option<toolchain::data_update::Status>>> =
        Default::default();
    let data_running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut data_interval = tokio::time::interval(tokio::time::Duration::from_secs(24 * 3600));

    // What an op, a Bench send or a shell command answers with, each in its own task.
    let op_ctx = OpCtx {
        pub_clone: publisher.clone(),
        status_subj: status_subject.clone(),
        result_subj: format!("cfx.results.{node_id}"),
        node_id: node_id.clone(),
        http: http_client.clone(),
        api_url: api_url.clone(),
        api_key: api_key.clone(),
        egress: Arc::clone(&egress_state),
    };

    loop {
        tokio::select! {
            // The data, as the node starts and once a day after. A run still going when
            // the next is due is left to finish. An offline machine fetches none: the
            // node runs on, on the data it has.
            _ = data_interval.tick() => {
                if let Some(line) = policy::offline_line(&paths.base) {
                    println!("[data] {line}, so the data is not refreshed.");
                } else if !data_running.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    let (status, running) = (data_status.clone(), data_running.clone());
                    tokio::spawn(async move {
                        let (now, lines) = toolchain::data_update::refresh_here().await;
                        for line in lines {
                            println!("[data] {line}");
                        }
                        let mut held = status.lock().unwrap_or_else(|e| e.into_inner());
                        *held = Some(now.after(held.as_ref()));
                        running.store(false, std::sync::atomic::Ordering::SeqCst);
                    });
                }
            }
            // Heartbeat tick
            _ = heartbeat_interval.tick() => {
                sys.refresh_cpu_all();
                sys.refresh_memory();
                nets.refresh(true);

                let cpu   = sys.global_cpu_usage() as i64;
                let r_used  = sys.used_memory() as i64;
                let r_avail = (sys.total_memory().saturating_sub(sys.used_memory())) as i64;
                let (rx_now, tx_now) = nets.iter().fold((0i64, 0i64), |(rx, tx), (_, n)| {
                    (rx + n.total_received() as i64, tx + n.total_transmitted() as i64)
                });
                let net_rx = rx_now - last_rx;
                let net_tx = tx_now - last_tx;
                last_rx = rx_now;
                last_tx = tx_now;

                // Probe the daemon port of every engine installed on this host and
                // of any other this node lists (heartbeat_engines). Ports come from
                // the host config.toml (via engine_port), so a custom port is
                // both probed and reported to the dashboard correctly.
                let ext_status: serde_json::Value = {
                    let mut map = serde_json::Map::new();
                    let mut ask = Vec::new();
                    for (ext, installed) in heartbeat_engines(
                        &config.extensions,
                        crate::toolchain::config::is_extension_installed,
                    ) {
                        let port = crate::toolchain::config::engine_port(ext);
                        let running = engine_listening(port);
                        if !running {
                            engine_answers.remove(ext);
                        } else if engine_answers.due(ext, std::time::Instant::now()) {
                            ask.push((ext.to_string(), format!("127.0.0.1:{port}")));
                        }
                        map.insert(ext.to_string(), serde_json::json!({
                            "port": port,
                            "running": running,
                            "installed": installed
                        }));
                    }
                    let answers = futures_util::future::join_all(
                        ask.iter().map(|(_, addr)| egress::state::engine_answer(addr)),
                    )
                    .await;
                    let asked_at = std::time::Instant::now();
                    for ((ext, _), answer) in ask.into_iter().zip(answers) {
                        engine_answers.answered(ext, answer, asked_at);
                    }
                    for (ext, status) in map.iter_mut() {
                        status["egress"] = serde_json::json!(engine_answers.reads(ext));
                    }
                    serde_json::Value::Object(map)
                };

                // Toolchain health: the node's own version, and the database config.toml
                // names, probed on its port: 127.0.0.1 for the local one, or the host of
                // one the operator runs.
                let toolchain_status: serde_json::Value = {
                    let (pg_port, pg_running) = match crate::toolchain::config::load_config() {
                        Ok(c) => (c.postgres.port, c.postgres.answers()),
                        Err(_) => (cfx_db::Settings::default().port, false),
                    };
                    toolchain_health(
                        node_version,
                        pg_port,
                        pg_running,
                        crate::toolchain::packaging::owner("crossfyre"),
                        egress_state.heartbeat(),
                    )
                };

                let mut toolchain_status = with_data(
                    toolchain_status,
                    data_status.lock().unwrap_or_else(|e| e.into_inner()).as_ref(),
                );
                toolchain_status["pacing"] = pacing_status(
                    &adaptive::backend::pacing().label(),
                    &engine_answers,
                    ext_status.as_object().into_iter().flat_map(|m| m.keys()),
                );

                let connected =
                    publisher.connection_state() == async_nats::connection::State::Connected;
                toolchain_status["nats"] = serde_json::json!({ "connected": connected });

                // Whole each time: the platform keeps all of the first heartbeat after a node
                // was offline in place of what it had, and only what changes of the others.
                let host_status = serde_json::json!({
                    "cpu": cpu,
                    "ram_used": r_used,
                    "ram_available": r_avail,
                    "ram_total": ram_total,
                    "net_rx": net_rx,
                    "net_tx": net_tx,
                    "hostname": hostname,
                    "ip": ip,
                    "os": os_name,
                    "arch": arch,
                    "kernel": kernel,
                    "cpu_cores": cpu_cores,
                    "host_seed": host_seed_str,
                    "extension_status": ext_status,
                    "toolchain_status": toolchain_status
                });

                let status_res = http_client.post(format!("{api_url}/api/v1/node-status"))
                    .json(&serde_json::json!({
                        "api_key": &api_key,
                        "status": reach.status(connected, std::time::Instant::now()),
                        "event": "heartbeat",
                        "message": serde_json::Value::Null,
                        "host_status": host_status
                    }))
                    .send_api()
                    .await;

                match status_res {
                    Ok(res) if res.status().is_success() => {
                        consecutive_401 = 0;
                        print!(".");
                    }
                    Ok(res) if res.status() == 401 => {
                        consecutive_401 += 1;
                        if consecutive_401 >= EVICT_AFTER_401 {
                            eprintln!("\n[EVICTION] Heartbeat returned 401 x{consecutive_401} - API key has been revoked. Shutting down...");
                            let msg = serde_json::json!({
                                "type": "terminated",
                                "reason": "api_key_revoked",
                                "node_id": &node_id
                            });
                            say_last(&publisher, &status_subject, &msg).await;
                            break;
                        }
                        eprintln!(
                            "Warning: Heartbeat 401 ({consecutive_401}/{EVICT_AFTER_401}). Crossfyre may be restarting, so the node will try again."
                        );
                    }
                    Ok(res) => eprintln!("Warning: Heartbeat returned {}", res.status()),
                    Err(e) => eprintln!("Warning: Failed to send heartbeat: {e}"),
                }
            }

            // Ctrl+C - graceful shutdown
            _ = tokio::signal::ctrl_c() => {
                let reason = "user_initiated_shutdown";
                println!("\nCtrl+C received. Reason: {reason}. Shutting down...");
                let msg = serde_json::json!({
                    "type": "terminated",
                    "reason": reason,
                    "node_id": &node_id
                });
                say_last(&publisher, &status_subject, &msg).await;
                break;
            }

            // SIGTERM (e.g. `kill <pid>`, systemd stop) - same shutdown path
            _ = sigterm.recv() => {
                let reason = "sigterm_received";
                println!("\n{} received. Shutting down...", os::STOP_SIGNAL_NAME);
                let msg = serde_json::json!({
                    "type": "terminated",
                    "reason": reason,
                    "node_id": &node_id
                });
                say_last(&publisher, &status_subject, &msg).await;
                break;
            }

            // Command message from JetStream
            msg = job_sub.next() => {
                if let Some(msg) = msg {
                    let body = std::str::from_utf8(&msg.payload).unwrap_or("");
                    if let Ok(cmd) = serde_json::from_str::<serde_json::Value>(body) {
                        match cmd["type"].as_str() {
                            Some("terminate") => {
                                let reason = cmd["reason"].as_str().unwrap_or("unknown");
                                println!("\nReceived terminate command. Reason: {reason}. Shutting down...");
                                let msg = serde_json::json!({
                                    "type": "terminated",
                                    "reason": reason,
                                    "node_id": &node_id
                                });
                                say_last(&publisher, &status_subject, &msg).await;
                                break;
                            }
                            Some("cancel_workflow") => {
                                if let Some(wid) = cmd["workflow_id"].as_str() {
                                    println!("[op] Cancelling all in-flight ops for workflow {wid}");
                                    cancel_workflow(wid);
                                }
                            }
                            Some("resume_workflow") => {
                                if let Some(wid) = cmd["workflow_id"].as_str() {
                                    println!("[op] Clearing cancel flag for workflow {wid} (restart)");
                                    resume_workflow(wid);
                                }
                            }
                            // Interactive shell for BYO (self-hosted) nodes. The
                            // request is authorized + BYO-gated server-side in
                            // api_switch before it is ever published here; the
                            // node just runs it and replies to the NATS inbox.
                            Some("shell_exec") => {
                                let command = cmd["command"].as_str().unwrap_or("").to_string();
                                let command_id = cmd["command_id"].as_str().unwrap_or("").to_string();
                                // Node-side consent, which is not the same thing as
                                // the server-side authorization that already ran.
                                // That check lives entirely on the control plane, so
                                // it cannot protect the host from a compromised
                                // control plane or from stolen broker credentials.
                                // This one can. See Config::remote_exec.
                                if !config.remote_exec {
                                    println!("[shell] refused, remote_exec is off: {command}");
                                    let resp = serde_json::json!({
                                        "type": "shell_result",
                                        "command_id": command_id,
                                        "node_id": &node_id,
                                        "ok": false,
                                        "error": "remote execution is disabled on this node; \
                                                  set remote_exec = true in its config to allow it",
                                    });
                                    let _ = publisher
                                        .publish(status_subject.clone(), resp.to_string().into())
                                        .await;
                                    continue;
                                }
                                println!("[shell] exec: {command}");
                                let ctx = op_ctx.clone();
                                tokio::spawn(async move {
                                    let resp = shell_run(&command, SHELL_WITHIN).await;
                                    ctx.reply("shell_result", &command_id, resp).await;
                                });
                            }
                            // Bench Repeater: replay/send one HTTP request FROM THE NODE (so egress is
                            // the node's IP, never the browser). Authorized server-side in api_switch;
                            // the node just sends it and replies with the full response by command_id.
                            Some("repeater") => {
                                spawn_bench(cmd, op_ctx.clone(), bench_client.clone(), BENCH_WITHIN);
                            }
                            // The platform changed where this node's scans leave from. The
                            // settings themselves carry a proxy's credentials and never
                            // travel over NATS; they are fetched. Awaited here, so an op
                            // that arrives after this message runs on the new ones.
                            Some("egress_changed") => {
                                egress_state.announce(cmd["rev"].as_i64());
                                let fetch = egress::state::Fetch {
                                    http: &http_client,
                                    api_url: &api_url,
                                    api_key: &api_key,
                                };
                                if let Err(e) = egress_state.refresh(&fetch).await {
                                    eprintln!(
                                        "[egress] could not fetch this node's proxy settings: {e}. \
                                         Scans and Bench sends are refused until they can be."
                                    );
                                }
                            }
                            // Check a proxy from this node: the exit address and how long a
                            // fetch through it takes.
                            Some("egress_test") => {
                                let state = Arc::clone(&egress_state);
                                let http = http_client.clone();
                                let api_url = api_url.clone();
                                let api_key = api_key.clone();
                                let publisher = publisher.clone();
                                let subject = status_subject.clone();
                                let node_id = node_id.clone();
                                let cmd = cmd.clone();
                                tokio::spawn(async move {
                                    let fetch = egress::state::Fetch {
                                        http: &http,
                                        api_url: &api_url,
                                        api_key: &api_key,
                                    };
                                    let mut resp =
                                        state.check(&cmd, egress::state::CHECK_URL, &fetch).await;
                                    resp["type"] = serde_json::json!("egress_test_result");
                                    resp["command_id"] = cmd["command_id"].clone();
                                    resp["node_id"] = serde_json::json!(node_id);
                                    let _ = publisher.publish(subject, resp.to_string().into()).await;
                                });
                            }
                            Some("operation") => {
                                // Hand off to run_operation so the pull path reuses the exact
                                // same execution as the push path.
                                tokio::spawn(run_operation(cmd, op_ctx.clone()));
                            }
                            Some("execute") => {
                                let job_id = cmd["job_id"].as_str().unwrap_or("unknown").to_string();
                                let script = cmd["script"].as_str().unwrap_or("").to_string();
                                let raw_targets = cmd["targets"].as_array();

                                // A .cfx script asks the engines for ops with no egress
                                // wrapper, so on a node that sends through a proxy they
                                // would go out from this node's own address.
                                if egress_state.sends_through_proxy() {
                                    println!("[execute] refused, this node sends through a proxy: job_id={job_id}");
                                    let resp = serde_json::json!({
                                        "type": "job_failed",
                                        "job_id": job_id,
                                        "node_id": &node_id,
                                        "error": "this node sends its scans through a proxy, and a .cfx \
                                                  script's requests cannot be sent that way, so it does not \
                                                  run here",
                                    });
                                    let _ = publisher
                                        .publish(status_subject.clone(), resp.to_string().into())
                                        .await;
                                    continue;
                                }
                                // Same consent gate as shell_exec: a .cfx job is
                                // arbitrary Python from the control plane, run in
                                // this process's privileges. See Config::remote_exec.
                                if !config.remote_exec {
                                    println!("[execute] refused, remote_exec is off: job_id={job_id}");
                                    let resp = serde_json::json!({
                                        "type": "job_failed",
                                        "job_id": job_id,
                                        "node_id": &node_id,
                                        "error": "remote execution is disabled on this node; \
                                                  set remote_exec = true in its config to allow it",
                                    });
                                    let _ = publisher
                                        .publish(status_subject.clone(), resp.to_string().into())
                                        .await;
                                    continue;
                                }

                                let targets: Vec<(String, String)> = raw_targets
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(|t| {
                                                let typ = t["type"].as_str()?;
                                                let val = t["value"].as_str()?;
                                                Some((typ.to_string(), val.to_string()))
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default();

                                println!("\n[execute] job_id={} targets={} script_len={}",
                                    job_id, targets.len(), script.len());

                                let ctx = executor::JobContext {
                                    node_id: node_id.clone(),
                                    job_id: job_id.clone(),
                                    script,
                                    targets,
                                };
                                let pub_clone = publisher.clone();
                                let subj = format!("cfx.results.{node_id}");
                                let state = Arc::clone(&egress_state);
                                tokio::spawn(async move {
                                    // Its helper asks the engines for ops with no egress
                                    // wrapper, so it stops if the node is set to send
                                    // through a proxy while it runs.
                                    let job =
                                        executor::execute_job(ctx, pub_clone.clone(), subj.clone());
                                    let Some(result) = while_direct(&state, job).await else {
                                        println!("[execute] job={job_id} {STOPPED_DIRECT}");
                                        executor::publish_failure(
                                            &pub_clone,
                                            &subj,
                                            &job_id,
                                            STOPPED_DIRECT,
                                        )
                                        .await;
                                        return;
                                    };
                                    match result {
                                        executor::ExecutionResult::Completed { code } =>
                                            println!("[execute] job={job_id} completed code={code}"),
                                        executor::ExecutionResult::Error { message } =>
                                            eprintln!("[execute] job={job_id} error: {message}"),
                                    }
                                });
                            }
                            Some("install_extension") => {
                                let ext = cmd["extension"].as_str().unwrap_or("").to_string();
                                engine_answers.remove(&ext);
                                println!("\n[install] Installing extension: {ext}");

                                // Built-in package manager: download + verify +
                                // enable + start in one call. Where no service manager
                                // runs, `crossfyre node up` starts it within seconds.
                                let writer = toolchain::install::Writer::node(node_version);
                                let msg = match toolchain::install::install_and_start(&ext, false, writer).await {
                                    Ok(started) => {
                                        let and = if started { " and started" } else { "" };
                                        println!("[install] OK {ext} installed{and}");
                                        serde_json::json!({
                                            "type": "extension_installed",
                                            "extension": ext,
                                            "started": started,
                                            "node_id": &node_id
                                        })
                                    }
                                    Err(e) => {
                                        eprintln!("[install] FAIL Failed to install {ext}: {e}");
                                        serde_json::json!({
                                            "type": "extension_install_failed",
                                            "extension": ext,
                                            "step": "install",
                                            "node_id": &node_id
                                        })
                                    }
                                };
                                let _ = publisher.publish(status_subject.clone(), msg.to_string().into()).await;
                            }
                            Some("start_postgres") => {
                                println!("\n[toolchain] Starting PostgreSQL...");
                                // Blocking: making the local database runs initdb.
                                let started = tokio::task::spawn_blocking(|| {
                                    toolchain::db::up().map_err(|e| e.to_string())
                                })
                                .await;
                                let success = match started {
                                    Ok(Ok(_)) => { println!("[toolchain] OK PostgreSQL started"); true }
                                    Ok(Err(e)) => { eprintln!("[toolchain] FAIL PostgreSQL failed to start: {e}"); false }
                                    Err(e) => { eprintln!("[toolchain] FAIL PostgreSQL failed to start: {e}"); false }
                                };

                                let msg = serde_json::json!({
                                    "type": "postgres_started",
                                    "success": success,
                                    "node_id": &node_id
                                });
                                let _ = publisher.publish(status_subject.clone(), msg.to_string().into()).await;
                            }
                            Some("update_node") => {
                                // Dashboard-triggered self-update from the release
                                // manifest. With a new binary on disk this daemon
                                // ends with UPDATED_EXIT, and the supervisor starts
                                // itself and every node again as the new version.
                                println!("\n[update] Updating crossfyre from the release manifest...");
                                let updated = toolchain::install::update_for_dashboard(&node_exe, node_version).await;
                                // An update can replace the engines without this node
                                // restarting, so ask each again what it reads.
                                engine_answers.clear();

                                if let Ok(u) = &updated {
                                    let mut held =
                                        data_status.lock().unwrap_or_else(|e| e.into_inner());
                                    *held = Some(u.data.clone().after(held.as_ref()));
                                }
                                let restarting = updated.as_ref().is_ok_and(|u| u.restart);
                                if let Err(e) = &updated {
                                    eprintln!("[update] FAIL {e}");
                                }
                                for msg in node_updated_events(updated.as_ref().ok(), &node_id) {
                                    say_last(&publisher, &status_subject, &msg).await;
                                }

                                if restarting {
                                    println!("[update] Restarting to run the new version...");
                                    run_new_version = true;
                                    break;
                                }
                            }
                            Some("remove_extension") => {
                                let ext = cmd["extension"].as_str().unwrap_or("").to_string();
                                engine_answers.remove(&ext);
                                println!("\n[remove] Removing extension: {ext}");

                                let remove_ok = match toolchain::install::remove(&ext) {
                                    Ok(()) => { println!("[remove] OK {ext} removed"); true }
                                    Err(e) => { eprintln!("[remove] FAIL Failed to remove {ext}: {e}"); false }
                                };

                                let msg = serde_json::json!({
                                    "type": "extension_removed",
                                    "extension": ext,
                                    "success": remove_ok,
                                    "node_id": &node_id
                                });
                                let _ = publisher.publish(status_subject.clone(), msg.to_string().into()).await;
                            }
                            Some("restart_extension") => {
                                let ext = cmd["extension"].as_str().unwrap_or("").to_string();
                                engine_answers.remove(&ext);
                                println!("\n[restart] Restarting extension: {ext}");

                                let msg = match toolchain::service::restart(&ext) {
                                    Ok(()) => {
                                        println!("[restart] OK {ext} restarted");
                                        serde_json::json!({
                                            "type": "extension_restarted",
                                            "extension": ext,
                                            "success": true,
                                            "node_id": &node_id
                                        })
                                    }
                                    // Why it did not, which the dashboard shows: where no
                                    // service manager runs, that `crossfyre node up` runs the
                                    // engines.
                                    Err(e) => {
                                        eprintln!("[restart] FAIL Failed to restart {ext}: {e}");
                                        serde_json::json!({
                                            "type": "extension_restart_failed",
                                            "extension": ext,
                                            "success": false,
                                            "error": e.to_string(),
                                            "node_id": &node_id
                                        })
                                    }
                                };
                                let _ = publisher.publish(status_subject.clone(), msg.to_string().into()).await;
                            }
                            Some("reinstall_extension") => {
                                let ext = cmd["extension"].as_str().unwrap_or("").to_string();
                                engine_answers.remove(&ext);
                                println!("\n[reinstall] Reinstalling extension: {ext}");

                                let writer = toolchain::install::Writer::node(node_version);
                                let success = match toolchain::install::install(&ext, true, writer).await {
                                    Ok(()) => {
                                        println!("[reinstall] OK {ext} reinstalled, starting service...");
                                        let _ = toolchain::service::start(&ext);
                                        true
                                    }
                                    Err(e) => {
                                        eprintln!("[reinstall] FAIL Failed to reinstall {ext}: {e}");
                                        false
                                    }
                                };

                                let msg = serde_json::json!({
                                    "type": if success { "extension_reinstalled" } else { "extension_reinstall_failed" },
                                    "extension": ext,
                                    "success": success,
                                    "node_id": &node_id
                                });
                                let _ = publisher.publish(status_subject.clone(), msg.to_string().into()).await;
                            }
                            Some("stop_extension") => {
                                let ext = cmd["extension"].as_str().unwrap_or("").to_string();
                                engine_answers.remove(&ext);
                                println!("\n[stop] Stopping extension: {ext}");

                                let success = match toolchain::service::stop(&ext) {
                                    Ok(()) => { println!("[stop] OK {ext} stopped"); true }
                                    Err(e) => { eprintln!("[stop] FAIL Failed to stop {ext}: {e}"); false }
                                };

                                let msg = serde_json::json!({
                                    "type": if success { "extension_stopped" } else { "extension_stop_failed" },
                                    "extension": ext,
                                    "success": success,
                                    "node_id": &node_id
                                });
                                let _ = publisher.publish(status_subject.clone(), msg.to_string().into()).await;
                            }
                            Some("set_ports") => {
                                // Dashboard changed one or more service ports.
                                // Persist to config.toml, then restart exactly
                                // the services that moved: re-create the DB
                                // container on the new port, and rewrite +
                                // restart each affected engine's unit (the unit
                                // template reads config.toml for its --port).
                                println!("\n[ports] Applying service port changes...");
                                let changed = reconcile_ports(&cmd["ports"]);
                                if !changed.is_empty() {
                                    println!("[ports] Applied: {}", changed.join(", "));
                                }

                                let msg = serde_json::json!({
                                    "type": "ports_applied",
                                    "changed": changed,
                                    "node_id": &node_id
                                });
                                let _ = publisher.publish(status_subject.clone(), msg.to_string().into()).await;
                            }
                            _ => {
                                println!("Received unknown job command: {body}");
                            }
                        }
                    }
                }
            }
        }
    }

    println!("Node daemon stopped.");
    if run_new_version {
        // An exit runs no drop, so the egress and the PID file are let go of first.
        drop(_egress_guard);
        drop(_pid_guard);
        std::process::exit(UPDATED_EXIT);
    }
    Ok(())
}

/// Publish `event`, which a node says as it ends, and see it sent: publishing only queues
/// it, and a process that ends takes the queue with it. The wait is short, since with the
/// connection down it would last until that is back, and the supervisor kills a node 2
/// seconds after asking it to stop.
async fn say_last(client: &async_nats::Client, subject: &str, event: &serde_json::Value) {
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        if client
            .publish(subject.to_string(), event.to_string().into())
            .await
            .is_ok()
        {
            let _ = client.flush().await;
        }
    })
    .await;
}

/// What a node publishes once the dashboard's update has run: `update` is what it did, or
/// none when it failed. A node about to restart also says it is ending, as every other
/// stop does. Without that the platform still has it as online and refuses the
/// authorization the new version starts with, as one already running elsewhere.
fn node_updated_events(
    update: Option<&toolchain::install::DashboardUpdate>,
    node_id: &str,
) -> Vec<serde_json::Value> {
    let restarting = update.is_some_and(|u| u.restart);
    let mut updated = serde_json::json!({
        "type": "node_updated",
        "success": update.is_some(),
        "restarting": restarting,
        "node_id": node_id
    });
    // A package manager keeps the CLI here, so "already up to date" would not be the
    // whole story: say which one.
    if let Some(m) = update.and_then(|u| u.cli_managed_by) {
        updated["managed_by"] = serde_json::json!(m.name());
        updated["message"] = serde_json::json!(toolchain::packaging::update_note(m));
    }
    let mut events = vec![updated];
    if restarting {
        events.push(serde_json::json!({
            "type": "terminated",
            "reason": "updated",
            "node_id": node_id
        }));
    }
    events
}

/// Run a .cfx script locally without NATS.  For development / testing.
///
/// Usage: crossfyre run tests/test.cfx domain:example.com domain:test.org
pub async fn run_script(
    script_path: &str,
    raw_targets: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let targets: Vec<(String, String)> = raw_targets
        .iter()
        .map(|s| {
            if let Some((t, v)) = s.split_once(':') {
                (t.to_string(), v.to_string())
            } else {
                // Default to "domain" if no type prefix
                ("domain".to_string(), s.to_string())
            }
        })
        .collect();

    println!(
        "Running {} with {} target(s)...\n",
        script_path,
        targets.len()
    );

    let result = executor::execute_local(script_path, targets).await;

    match result {
        executor::ExecutionResult::Completed { code } => {
            println!("\nScript finished with code {code}");
        }
        executor::ExecutionResult::Error { message } => {
            eprintln!("\nScript failed: {message}");
            std::process::exit(1);
        }
    }

    Ok(())
}

/// Reply subjects for this node's requests and its pull consumer's deliveries
/// go under `_INBOX_<node id>`, the one inbox prefix its broker credentials let
/// it subscribe to. The default `_INBOX` is shared by every connection on the
/// account, so the platform no longer grants it to nodes.
fn with_node_inbox(opts: async_nats::ConnectOptions, node_id: &str) -> async_nats::ConnectOptions {
    opts.custom_inbox_prefix(format!("_INBOX_{node_id}"))
}

/// Stage the Cloudflare Origin CA root next to the node config and return its
/// path. async-nats takes a path rather than bytes, so the root is embedded in
/// the binary and written out on connect. Rewritten every time so a truncated or
/// tampered copy on disk cannot persist.
fn write_origin_root_cert() -> std::io::Result<std::path::PathBuf> {
    let dir = std::env::var("CFX_CONFIG_DIR")
        .ok()
        .map(std::path::PathBuf::from);
    stage_origin_root_cert(dir.as_deref())
}

const ORIGIN_ROOT: &str = include_str!("../assets/cloudflare-origin-root.pem");

/// Writes the root to `dir`, or with no `dir` to a directory of this process's own in
/// the temp dir. The temp dir is shared with every account, and on macOS a link left
/// at a fixed name there is followed even by root; a fresh directory only this account
/// can enter has nothing anyone else put in it.
fn stage_origin_root_cert(dir: Option<&std::path::Path>) -> std::io::Result<std::path::PathBuf> {
    let Some(dir) = dir else {
        static OWN: std::sync::Mutex<Option<tempfile::TempDir>> = std::sync::Mutex::new(None);
        let mut own = OWN.lock().unwrap_or_else(|e| e.into_inner());
        // Made again if a temp cleaner took it while the node was running.
        if !own.as_ref().is_some_and(|d| d.path().is_dir()) {
            let mut b = tempfile::Builder::new();
            b.prefix("cfx-nats-");
            #[cfg(unix)]
            b.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
            *own = Some(b.tempdir()?);
        }
        let path = own
            .as_ref()
            .expect("made above")
            .path()
            .join("cfx-nats-root.pem");
        std::fs::write(&path, ORIGIN_ROOT)?;
        return Ok(path);
    };
    let path = dir.join("cfx-nats-root.pem");
    #[cfg(unix)]
    if toolchain::sudo_user::root_guards() {
        toolchain::root_fs::create_dir_all(dir, None)?;
        toolchain::root_fs::replace_file(&path, ORIGIN_ROOT.as_bytes(), 0o644, None)?;
        return Ok(path);
    }
    std::fs::create_dir_all(dir)?;
    std::fs::write(&path, ORIGIN_ROOT)?;
    Ok(path)
}

/// How long a starting node keeps trying a control plane that is not up yet: the
/// controller it refreshes its state from, and then NATS.
///
/// WHY: on a reboot the node service and the control plane start together, and the
/// node usually wins the race. It used to call exit(1) on the resulting connection
/// error; the supervisor then parked it as dead and "held until its config changes",
/// i.e. forever. systemd never intervened either, because Restart=on-failure watches
/// the SUPERVISOR, which stayed perfectly healthy holding a corpse. Net effect: every
/// reboot silently killed the fleet until a human ran `systemctl restart` by hand, and
/// the dashboard just said 0 nodes online without saying why.
///
/// Only genuinely transient failures are retried. A deleted node, a revoked key or a
/// refused NATS login is permanent and still exits immediately: retrying those would spin
/// forever hiding a real problem. Another daemon holding the same api_key is waited for
/// only as long as [`LET_GO_WINDOW`].
const START_RETRY_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);

/// How long a starting node goes on asking while the controller has it as running. A node
/// that could not say it was ending, because it was killed or its NATS connection was
/// down, is held as running for up to 25 seconds after its last heartbeat, and one started
/// again in that time is this same node.
const LET_GO_WINDOW: std::time::Duration = std::time::Duration::from_secs(45);

/// Try `attempt` until it succeeds, until it fails in a way `transient` says waiting
/// will not mend, or until [`START_RETRY_WINDOW`] has passed since the first try. The
/// wait after a failure is 2 seconds and then twice the one before, up to 30, and each
/// one is announced with `what`, the part of the control plane that was asked.
async fn until_reachable<T, E: std::fmt::Display>(
    what: &str,
    mut attempt: impl AsyncFnMut() -> Result<T, E>,
    mut transient: impl FnMut(&E) -> bool,
) -> Result<T, E> {
    let started = tokio::time::Instant::now();
    let mut wait = std::time::Duration::from_secs(2);
    loop {
        let e = match attempt().await {
            Ok(done) => return Ok(done),
            Err(e) => e,
        };
        if !transient(&e) || started.elapsed() >= START_RETRY_WINDOW {
            return Err(e);
        }
        eprintln!("  {what}: {e}; trying again in {}s", wait.as_secs());
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(std::time::Duration::from_secs(30));
    }
}

/// [`refresh_node_state`], tried again while what stopped it can pass: see
/// [`START_RETRY_WINDOW`] and [`LET_GO_WINDOW`].
async fn start_state(
    config: &mut Config,
    config_path: &std::path::Path,
    net_dir: &std::path::Path,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut held_since = None;
    until_reachable(
        "Crossfyre",
        async || refresh_node_state(config, config_path, net_dir, force).await,
        |e| match e.downcast_ref::<NoState>() {
            Some(NoState::Running { .. }) => {
                let since = held_since.get_or_insert_with(tokio::time::Instant::now);
                since.elapsed() < LET_GO_WINDOW
            }
            Some(NoState::Answered(status)) => {
                status.is_server_error() || *status == reqwest::StatusCode::TOO_MANY_REQUESTS
            }
            _ => worth_a_later_start(&**e),
        },
    )
    .await
}

/// Whether a refresh that failed may succeed later with nothing changed here: the
/// controller did not answer, as while it starts, something in front of it answered in its
/// place, or it refused the node without saying that the node is gone or running.
fn worth_a_later_start(e: &(dyn std::error::Error + 'static)) -> bool {
    match e.downcast_ref::<NoState>() {
        Some(answer) => matches!(answer, NoState::Answered(_)),
        None => e
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|re| !re.is_builder()),
    }
}

/// Whether a first connection to NATS that failed may succeed if tried again: nothing
/// listened yet, nothing answered in time, or the name did not resolve yet. A refused
/// login, a TLS failure and an address that does not parse are not mended by waiting.
fn nats_unreachable(e: &async_nats::ConnectError) -> bool {
    use async_nats::ConnectErrorKind::{Dns, Io, TimedOut};
    matches!(e.kind(), Io | TimedOut | Dns)
}

#[cfg(test)]
mod start_retry_tests {
    use super::*;
    use async_nats::{ConnectError, ConnectErrorKind};
    use std::time::Duration;

    fn refused() -> ConnectError {
        ConnectError::with_source(
            ConnectErrorKind::Io,
            std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
        )
    }

    /// NATS that is still starting, as on a reboot, is waited for: the node used to exit
    /// at the first refusal and stay down.
    #[tokio::test(start_paused = true)]
    async fn a_node_waits_for_nats_that_is_still_starting() {
        let started = tokio::time::Instant::now();
        let mut tries = 0;
        let got = until_reachable(
            "NATS",
            async || {
                tries += 1;
                if tries < 4 { Err(refused()) } else { Ok(tries) }
            },
            nats_unreachable,
        )
        .await;
        assert_eq!(got.ok(), Some(4));
        // 2, 4 and 8 seconds between the four tries.
        assert_eq!(started.elapsed(), Duration::from_secs(14));
    }

    /// A refusal that waiting will not mend ends the start at once.
    #[tokio::test(start_paused = true)]
    async fn a_refused_login_is_not_tried_again() {
        let mut tries = 0;
        let got = until_reachable(
            "NATS",
            async || {
                tries += 1;
                Err::<(), _>(ConnectError::new(ConnectErrorKind::AuthorizationViolation))
            },
            nats_unreachable,
        )
        .await;
        assert_eq!(
            got.map_err(|e| e.kind()),
            Err(ConnectErrorKind::AuthorizationViolation)
        );
        assert_eq!(tries, 1);
    }

    /// Nor does a start wait for good: NATS that has not answered in ten minutes is a
    /// problem to show.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_after_ten_minutes() {
        let started = tokio::time::Instant::now();
        let got = until_reachable("NATS", async || Err::<(), _>(refused()), nats_unreachable).await;
        assert!(got.is_err());
        assert!(
            started.elapsed() >= START_RETRY_WINDOW,
            "{:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() <= START_RETRY_WINDOW + Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
    }

    const HELD: (u16, &str) = (
        200,
        r#"{"valid": false, "error": "already_running", "node_name": "alpha"}"#,
    );
    const LET_IN: (u16, &str) = (200, r#"{"valid": true}"#);

    /// Starts a node against a controller that gives each of `answers` in turn, and the
    /// last of them from then on: how the start ended, how many times it asked, and how
    /// long it took.
    async fn start_against(answers: &[(u16, &str)]) -> (Result<(), String>, usize, Duration) {
        let _toolchain = toolchain::config::TestToolchainDir::new();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let mut replies: Vec<String> = answers
            .iter()
            .map(|(code, body)| {
                format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            })
            .collect();
        replies.reverse();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                egress::testkit::read_http_request(&mut s).await.unwrap();
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let reply = match replies.len() {
                    1 => replies[0].clone(),
                    _ => replies.pop().unwrap(),
                };
                tokio::io::AsyncWriteExt::write_all(&mut s, reply.as_bytes())
                    .await
                    .unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let mut config: Config = toml::from_str(&format!(
            "api_key = \"k\"\nnode_id = \"alpha\"\napi_url = \"{url}\"\n"
        ))
        .unwrap();
        let started = tokio::time::Instant::now();
        let path = dir.path().join("alpha.toml");
        let ended = start_state(&mut config, &path, dir.path(), false).await;
        let later =
            |e: Box<dyn std::error::Error>| format!("{e} later={}", worth_a_later_start(&*e));
        (
            ended.map_err(later),
            asked.load(std::sync::atomic::Ordering::SeqCst),
            started.elapsed(),
        )
    }

    /// While the platform is deployed, what is in front of it answers in its place, with
    /// a 5xx or a page of its own. The first such answer ended the node for good.
    #[tokio::test(start_paused = true)]
    async fn a_node_waits_for_a_platform_that_answers_with_errors() {
        let page = (200, "<html>back soon</html>");
        let answers = [(500, "{}"), (502, "bad gateway"), (429, ""), page, LET_IN];
        let (ended, asked, _) = start_against(&answers).await;
        assert_eq!((ended, asked), (Ok(()), 5));

        // One that never comes back ends the start, which is worth another one later.
        let (ended, _, took) = start_against(&[(503, "")]).await;
        let why = ended.unwrap_err();
        assert!(why.ends_with("503 Service Unavailable later=true"), "{why}");
        assert!(took >= START_RETRY_WINDOW, "{took:?}");
    }

    /// The platform has a node that was killed, or that had lost its NATS connection, as
    /// running for 20 seconds and until its next look. The same node started again in
    /// that time was refused, and stayed down.
    #[tokio::test(start_paused = true)]
    async fn a_node_waits_for_the_platform_to_let_go_of_the_one_it_replaces() {
        // Asked at 0, 2, 6, 14 and 30 seconds.
        let (ended, asked, took) = start_against(&[HELD, HELD, HELD, HELD, LET_IN]).await;
        assert_eq!((ended, asked), (Ok(()), 5));
        assert!(took >= Duration::from_secs(25), "{took:?}");

        // The time is counted from when the platform first said so, not from the start.
        let down = (503, "");
        let mut answers = vec![down; 7];
        answers.extend([HELD, HELD, LET_IN]);
        let (ended, asked, _) = start_against(&answers).await;
        assert_eq!((ended, asked), (Ok(()), 10));

        // A node that does run elsewhere is reported, and is not tried again later.
        let (ended, _, took) = start_against(&[HELD]).await;
        let why = ended.unwrap_err();
        assert!(why.contains("already running elsewhere"), "{why}");
        assert!(why.ends_with("later=false"), "{why}");
        assert!(took <= Duration::from_secs(60), "{took:?}");
    }

    /// A refusal ends the start at once. Only one of a node the platform still has can
    /// pass, as when its owner's suspension is lifted.
    #[tokio::test(start_paused = true)]
    async fn a_refused_node_is_not_tried_again_at_once() {
        for (code, later) in [(401, false), (403, true)] {
            let (ended, asked, _) = start_against(&[(code, "")]).await;
            let why = ended.unwrap_err();
            assert_eq!(asked, 1, "{code}");
            assert!(why.ends_with(&format!("later={later}")), "{code}: {why}");
        }
    }

    #[test]
    fn only_what_waiting_can_mend_is_tried_again() {
        use ConnectErrorKind::*;
        for kind in [Io, TimedOut, Dns] {
            assert!(nats_unreachable(&ConnectError::new(kind)), "{kind:?}");
        }
        for kind in [
            AuthorizationViolation,
            Authentication,
            Tls,
            ServerParse,
            MaxReconnects,
        ] {
            assert!(!nats_unreachable(&ConnectError::new(kind)), "{kind:?}");
        }
    }
}

#[cfg(test)]
mod inbox_tests {
    use super::*;

    /// The platform lets a node subscribe only under its own inbox prefix. A
    /// client on the default `_INBOX` cannot read the replies to its own
    /// JetStream requests, so its pull worker never binds.
    #[tokio::test]
    async fn the_node_takes_replies_under_its_own_inbox_prefix() {
        let nats = egress::testkit::FakeNats::start().await;
        let id = "11111111-1111-4111-8111-111111111111";
        let client = with_node_inbox(async_nats::ConnectOptions::new(), id)
            .connect(nats.url.as_str())
            .await
            .unwrap();
        let inbox = client.new_inbox();
        assert!(inbox.starts_with(&format!("_INBOX_{id}.")), "{inbox}");
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    /// C-2: the node config holds the broker seed, the broker JWT and the
    /// account key. It used to be written at the process umask, which in
    /// practice meant 0644, next to an auth.toml that was correctly 0600.
    #[cfg(unix)]
    #[test]
    fn a_secret_file_is_written_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cfx-sec-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("secret.toml");
        write_secret_file(&p, "nats_nkey_seed = \"S...\"").unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "written {mode:o}, expected 600");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Overwriting an existing wide-open file must also tighten it: `mode` on
    /// OpenOptions only applies at creation.
    #[cfg(unix)]
    #[test]
    fn rewriting_an_existing_file_tightens_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cfx-sec2-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("secret.toml");
        fs::write(&p, "old").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        write_secret_file(&p, "new").unwrap();
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "left {mode:o} on an existing file");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The node service runs as root over a config root the operator owns. A link the
    /// operator leaves there must not carry root's reads and writes to files outside it.
    #[cfg(unix)]
    fn node_root_with_link(name: &str, target: &std::path::Path) -> tempfile::TempDir {
        let t = tempfile::tempdir().expect("tempdir");
        fs::create_dir(t.path().join("nodes.d")).expect("nodes.d");
        std::os::unix::fs::symlink(target, t.path().join("nodes.d").join(name)).expect("link");
        t
    }

    #[cfg(unix)]
    const A_NODE_CONFIG: &str =
        "api_key = \"k\"\nnode_id = \"n\"\napi_url = \"http://127.0.0.1:9\"\n";

    #[cfg(unix)]
    #[test]
    fn a_root_secret_write_does_not_write_through_a_link() {
        let outside = tempfile::tempdir().expect("tempdir");
        let victim = outside.path().join("ld.so.preload");
        fs::write(&victim, "kept\n").unwrap();
        let base = node_root_with_link("n.toml", &victim);

        let _root = toolchain::sudo_user::act_as_root();
        write_secret_file(&base.path().join("nodes.d/n.toml"), A_NODE_CONFIG).unwrap();

        assert_eq!(fs::read_to_string(&victim).unwrap(), "kept\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_root_scan_does_not_read_a_node_config_through_a_link() {
        let outside = tempfile::tempdir().expect("tempdir");
        let target = outside.path().join("shadow");
        fs::write(&target, A_NODE_CONFIG).unwrap();
        let base = node_root_with_link("s.toml", &target);

        let _root = toolchain::sudo_user::act_as_root();
        let ids = discover_nodes(base.path()).unwrap();

        assert!(
            ids.is_empty(),
            "read a linked file as a node config: {ids:?}"
        );
    }

    /// A hard link is a second name for the same file, and on macOS (or a Linux host
    /// with fs.protected_hardlinks off) the operator can make one to a root file they
    /// cannot read. The scan must not read it, or its parse error quotes the file.
    #[cfg(unix)]
    #[test]
    fn a_root_scan_does_not_read_a_hard_linked_node_config() {
        let base = tempfile::tempdir().expect("tempdir");
        fs::create_dir(base.path().join("nodes.d")).unwrap();
        let outside = tempfile::tempdir().expect("tempdir");
        let target = outside.path().join("shadow");
        fs::write(&target, A_NODE_CONFIG).unwrap();
        fs::hard_link(&target, base.path().join("nodes.d/s.toml")).unwrap();

        let _root = toolchain::sudo_user::act_as_root();
        let ids = discover_nodes(base.path()).unwrap();

        assert!(
            ids.is_empty(),
            "read a hard-linked file as a node config: {ids:?}"
        );
    }

    /// A node id is the file name, and the service prints it to root's log. A name
    /// with a line break in it would put a line of the operator's choosing there.
    #[cfg(unix)]
    #[test]
    fn a_scan_skips_a_node_config_whose_name_holds_a_control_character() {
        let base = tempfile::tempdir().expect("tempdir");
        let nd = base.path().join("nodes.d");
        fs::create_dir(&nd).unwrap();
        fs::write(nd.join("ok.toml"), A_NODE_CONFIG).unwrap();
        fs::write(nd.join("x\ninjected line\n#.toml"), A_NODE_CONFIG).unwrap();
        fs::write(nd.join("tab\there.toml"), A_NODE_CONFIG).unwrap();
        fs::write(nd.join("esc\u{1b}[2J.toml"), A_NODE_CONFIG).unwrap();

        let ids = discover_nodes(base.path()).unwrap();

        assert_eq!(ids, vec!["ok".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn removing_a_node_as_root_does_not_pass_through_a_linked_nodes_dir() {
        let base = tempfile::tempdir().expect("tempdir");
        let elsewhere = tempfile::tempdir().expect("tempdir");
        let e = elsewhere.path();
        fs::write(e.join("n.toml"), A_NODE_CONFIG).unwrap();
        fs::write(e.join("n.pid"), "1").unwrap();
        fs::create_dir(e.join("n.network")).unwrap();
        fs::write(e.join("n.network/wg0.conf"), "x").unwrap();
        std::os::unix::fs::symlink(e, base.path().join("nodes.d")).unwrap();

        let _root = toolchain::sudo_user::act_as_root();
        let _ = remove_node_files(base.path(), "n");

        assert!(
            e.join("n.toml").exists(),
            "removed the config through a link"
        );
        assert!(
            e.join("n.pid").exists(),
            "removed the pid file through a link"
        );
        assert!(
            e.join("n.network/wg0.conf").exists(),
            "removed the network dir"
        );
    }

    /// Root runs the tunnel config in a node's network dir (wg-quick and OpenVPN run the
    /// hooks it names), so a node run as root keeps it outside the operator's tree.
    #[cfg(unix)]
    #[test]
    fn a_root_node_keeps_its_tunnel_config_out_of_the_operators_tree() {
        let base = tempfile::tempdir().expect("tempdir");
        let _root = toolchain::sudo_user::act_as_root();
        let paths = NodePaths::new(base.path(), "n");
        assert!(
            !paths.network_dir.starts_with(base.path()),
            "a root node's network dir is {:?}, in the operator's tree",
            paths.network_dir
        );
    }

    /// The broker's root certificate used to go to a fixed name in the temp dir, which
    /// on macOS is shared with every account and follows a link left at that name.
    #[cfg(unix)]
    #[test]
    fn the_broker_root_is_staged_in_a_directory_of_its_own() {
        use std::os::unix::fs::PermissionsExt;
        let path = stage_origin_root_cert(None).expect("staged");
        let dir = path.parent().expect("dir");
        assert_ne!(dir, std::env::temp_dir().as_path(), "{path:?}");
        let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{dir:?} is {mode:o}");
        assert_eq!(fs::read_to_string(&path).unwrap(), ORIGIN_ROOT);
        // Staged again on a reconnect, in the same place.
        assert_eq!(stage_origin_root_cert(None).unwrap(), path);
    }

    #[cfg(unix)]
    #[test]
    fn a_root_broker_root_write_does_not_follow_a_link() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        fs::write(&victim, "kept\n").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join("cfx-nats-root.pem")).unwrap();

        let _root = toolchain::sudo_user::act_as_root();
        let _ = stage_origin_root_cert(Some(dir.path()));

        assert_eq!(fs::read_to_string(&victim).unwrap(), "kept\n");
    }

    /// A node id from the command line or the control plane names files only when it
    /// is one plain name.
    #[test]
    fn node_paths_from_outside_nodes_d_take_only_a_plain_id() {
        let base = tempfile::tempdir().expect("tempdir");
        for bad in ["/etc/x", "../x", "a/b", ".."] {
            assert!(NodePaths::checked(base.path(), bad).is_err(), "{bad:?}");
            assert!(remove_node_files(base.path(), bad).is_err(), "{bad:?}");
        }
        let p = NodePaths::checked(base.path(), "n").unwrap();
        assert_eq!(p.config, base.path().join("nodes.d/n.toml"));
    }

    /// The supervisor rescans every two seconds. A refused config is reported once, and
    /// again only when it changes.
    #[cfg(unix)]
    #[test]
    fn a_rescan_reports_a_refused_config_once() {
        let base = tempfile::tempdir().expect("tempdir");
        let nd = base.path().join("nodes.d");
        fs::create_dir(&nd).unwrap();
        let p = nd.join("n.toml");
        fs::write(&p, A_NODE_CONFIG).unwrap();

        // The test's account is not root, so a root scan refuses its file.
        let _root = toolchain::sudo_user::act_as_root();
        let mut warned = ScanWarnings::default();
        let (ids, lines) = scan_nodes(base.path(), &mut warned).unwrap();
        assert!(ids.is_empty());
        assert_eq!(lines.len(), 1, "{lines:?}");
        for _ in 0..3 {
            let (_, lines) = scan_nodes(base.path(), &mut warned).unwrap();
            assert!(lines.is_empty(), "said it again: {lines:?}");
        }

        // Changed: said again, once.
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(later)
            .unwrap();
        let (_, lines) = scan_nodes(base.path(), &mut warned).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let (_, lines) = scan_nodes(base.path(), &mut warned).unwrap();
        assert!(lines.is_empty(), "{lines:?}");

        // Gone and back: said again.
        fs::remove_file(&p).unwrap();
        scan_nodes(base.path(), &mut warned).unwrap();
        fs::write(&p, A_NODE_CONFIG).unwrap();
        fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(later)
            .unwrap();
        let (_, lines) = scan_nodes(base.path(), &mut warned).unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
    }

    /// The node service runs as root and reads node configs from nodes.d in the
    /// operator's config root, which the operator's account can write. A config that
    /// account wrote decides which broker and API the node trusts and whether it runs
    /// the commands they send, so it must not become a root daemon.
    #[cfg(unix)]
    const AN_OPERATOR_WRITTEN_CONFIG: &str = "api_key = \"x\"\nnode_id = \"evil\"\n\
        api_url = \"http://127.0.0.1:8000\"\nnats_url = \"nats://127.0.0.1:4223\"\n\
        remote_exec = true\n";

    #[cfg(unix)]
    fn running_as_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    #[cfg(unix)]
    #[test]
    fn a_root_scan_skips_a_node_config_another_account_owns() {
        if running_as_root() {
            eprintln!("skipped: the test's files would belong to root");
            return;
        }
        let base = tempfile::tempdir().expect("tempdir");
        fs::create_dir(base.path().join("nodes.d")).unwrap();
        write_secret_file(
            &base.path().join("nodes.d/evil.toml"),
            AN_OPERATOR_WRITTEN_CONFIG,
        )
        .unwrap();

        let _root = toolchain::sudo_user::act_as_root();
        let ids = discover_nodes(base.path()).unwrap();

        assert!(
            ids.is_empty(),
            "a root scan took a config another account owns: {ids:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_root_daemon_refuses_a_node_config_another_account_owns() {
        if running_as_root() {
            eprintln!("skipped: the test's files would belong to root");
            return;
        }
        let base = tempfile::tempdir().expect("tempdir");
        fs::create_dir(base.path().join("nodes.d")).unwrap();
        let p = base.path().join("nodes.d/evil.toml");
        write_secret_file(&p, AN_OPERATOR_WRITTEN_CONFIG).unwrap();

        let _root = toolchain::sudo_user::act_as_root();
        let loaded = load_node_config(&p);

        assert!(
            loaded.is_err(),
            "a root daemon loaded a config another account owns"
        );
    }

    /// H-2: shell_exec and .cfx run control-plane input in this process's
    /// privileges, and the node runs as root on a default install. Server-side
    /// authorization cannot protect the host from a compromised control plane or
    /// stolen broker credentials, so the node has to consent too, and a config
    /// that never mentions the flag must not consent by accident.
    #[test]
    fn remote_exec_is_off_when_the_config_does_not_mention_it() {
        let cfg: Config = toml::from_str(
            r#"
            api_key = "k"
            node_id = "n"
            api_url = "https://example.invalid"
            "#,
        )
        .expect("a config without remote_exec must still parse");
        assert!(!cfg.remote_exec, "remote execution defaulted ON");
    }

    #[test]
    fn remote_exec_is_honoured_when_explicitly_enabled() {
        let cfg: Config = toml::from_str(
            r#"
            api_key = "k"
            node_id = "n"
            api_url = "https://example.invalid"
            remote_exec = true
            "#,
        )
        .expect("parse");
        assert!(cfg.remote_exec, "an explicit opt-in was ignored");
    }

    /// The node starts its tunnel as root from a config the platform sent. Only root on
    /// the host, through the node's own config, lets that config run its own scripts.
    #[test]
    fn tunnel_hooks_are_off_unless_the_node_config_turns_them_on() {
        let base = "api_key = \"k\"\nnode_id = \"n\"\napi_url = \"https://example.invalid\"\n";
        let cfg: Config = toml::from_str(base).expect("a config without tunnel_hooks must parse");
        assert!(!cfg.tunnel_hooks, "tunnel hooks defaulted ON");
        let cfg: Config = toml::from_str(&format!("{base}tunnel_hooks = true\n")).expect("parse");
        assert!(cfg.tunnel_hooks, "an explicit opt-in was ignored");
    }
}

#[cfg(test)]
mod heartbeat_tests {
    use super::*;

    /// The dashboard's node card shows this version. Read with env! in this crate it was
    /// cfx_core's 0.1.0 on every node, whatever had been installed.
    #[test]
    fn the_heartbeat_reports_the_version_the_node_binary_passes_in() {
        let status = toolchain_health("7.8.9", 4440, true, None, serde_json::json!({"gateway": 1}));
        assert_eq!(status["version"], "node 7.8.9");
        assert_eq!(status["egress"]["gateway"], 1);
        assert_eq!(status["installed"], true);
        assert_eq!(status["postgres"]["port"], 4440);
        assert_eq!(status["postgres"]["running"], true);
        assert!(status.get("managed_by").is_none(), "{status}");
    }

    /// The heartbeat says which pacing the node runs, and each engine that said which it
    /// runs, as it said it. One that has not said is left out.
    #[test]
    fn the_heartbeat_says_which_pacing_the_node_and_each_engine_run() {
        let t0 = std::time::Instant::now();
        let mut answers = egress::state::EngineAnswers::default();
        let said = |pacing: Option<&str>| {
            Some(egress::state::EngineAnswer {
                reads_egress: true,
                pacing: pacing.map(str::to_string),
            })
        };
        answers.answered("voyage".into(), said(Some("module 0.1.45")), t0);
        answers.answered(
            "ambulo".into(),
            said(Some("baseline (no module is installed)")),
            t0,
        );
        answers.answered("plessor".into(), said(None), t0);
        let names: Vec<String> = ["voyage", "ambulo", "plessor", "doorward"]
            .map(String::from)
            .into();
        assert_eq!(
            pacing_status("module 0.1.45", &answers, names.iter()),
            serde_json::json!({
                "node": "module 0.1.45",
                "voyage": "module 0.1.45",
                "ambulo": "baseline (no module is installed)",
            })
        );
    }

    /// The heartbeat says what the node last did with the data once it has run: the
    /// sequences in place and what went wrong, which Cloud keeps with the rest.
    #[test]
    fn the_heartbeat_carries_the_data_once_the_node_has_taken_it() {
        let status = || toolchain_health("7.8.9", 4440, true, None, serde_json::json!({}));
        assert!(with_data(status(), None).get("data").is_none());
        let data = toolchain::data_update::Status {
            checked: 1_795_273_200,
            pack: Some(5),
            dataset: None,
            problem: Some("dataset: not there".to_string()),
            problem_since: Some(1_795_186_800),
        };
        let with = with_data(status(), Some(&data));
        assert_eq!(
            with["data"],
            serde_json::json!({"checked": 1_795_273_200, "pack": 5, "dataset": null,
                "problem": "dataset: not there", "problem_since": 1_795_186_800})
        );
        assert_eq!(with["version"], "node 7.8.9");
    }

    /// A node set up with an empty engine list, on a host where another node
    /// installed doorward, ran a port scan with it while the dashboard said doorward
    /// was not installed on it: the heartbeat reported only the node's own list.
    #[test]
    fn the_heartbeat_reports_every_engine_installed_on_the_host() {
        let on_host = |name: &str| name == "doorward" || name == "plessor";
        assert_eq!(
            heartbeat_engines(&[], on_host),
            vec![("doorward", true), ("plessor", true)]
        );
        // The node's own list still counts, installed or not, and nothing is reported
        // twice.
        let listed = [
            "ambulo".to_string(),
            "doorward".to_string(),
            "postgres".to_string(),
        ];
        assert_eq!(
            heartbeat_engines(&listed, on_host),
            vec![("ambulo", false), ("doorward", true), ("plessor", true)]
        );
        assert!(heartbeat_engines(&[], |_| false).is_empty());
    }

    #[test]
    fn the_heartbeat_names_the_package_manager_that_installed_the_cli() {
        let status = toolchain_health(
            "7.8.9",
            4441,
            false,
            Some(toolchain::packaging::Manager::Apt),
            serde_json::Value::Null,
        );
        assert_eq!(status["managed_by"], "apt");
        assert_eq!(status["postgres"]["running"], false);
    }
}

#[cfg(test)]
mod bench_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A loopback listener that answers every request with `reply` and counts the
    /// connections it accepted.
    async fn listener(reply: String) -> (u16, Arc<AtomicUsize>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(AtomicUsize::new(0));
        let count = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let reply = reply.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(reply.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, seen)
    }

    /// The platform checks a Bench URL against the workspace's scope before it
    /// reaches the node. A redirect the node followed by itself would take the
    /// request to a host nobody checked, so the 3xx comes back instead.
    #[tokio::test]
    async fn the_repeater_returns_a_redirect_instead_of_following_it() {
        let (second, second_seen) =
            listener("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into())
                .await;
        let (first, first_seen) = listener(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{second}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ))
        .await;
        let cmd = serde_json::json!({ "method": "GET", "url": format!("http://127.0.0.1:{first}/start") });
        let resp = bench_send(&bench_client(), &cmd, None, BENCH_WITHIN).await;
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(resp["status"], 302, "{resp}");
        assert_eq!(resp["redirects"], "not_followed", "{resp}");
        assert_eq!(
            resp["egress"],
            serde_json::json!({"mode": "direct", "proxy_id": null})
        );
        let location = resp["headers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h[0] == "location")
            .map(|h| h[1].clone());
        assert_eq!(
            location,
            Some(serde_json::json!(format!("http://127.0.0.1:{second}/")))
        );
        assert_eq!(first_seen.load(Ordering::SeqCst), 1);
        assert_eq!(
            second_seen.load(Ordering::SeqCst),
            0,
            "the redirect was followed"
        );
    }

    /// A listener that writes `start` to each connection, and then `more` every `every`
    /// for as long as the connection takes it.
    async fn endless(start: &'static str, more: Vec<u8>, every: Duration) -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let more = more.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let mut sent = s.write_all(start.as_bytes()).await;
                    while sent.is_ok() {
                        tokio::time::sleep(every).await;
                        sent = s.write_all(&more).await;
                    }
                });
            }
        });
        port
    }

    const NO_LENGTH: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";

    async fn send_to(port: u16, within: Duration) -> serde_json::Value {
        let cmd = serde_json::json!({ "url": format!("http://127.0.0.1:{port}/") });
        let send = bench_client();
        let send = bench_send(&send, &cmd, None, within);
        tokio::time::timeout(Duration::from_secs(20), send)
            .await
            .expect("the send did not end")
    }

    #[tokio::test]
    async fn a_bench_send_gives_up_on_a_server_that_never_answers() {
        let port = endless("", Vec::new(), Duration::from_secs(60)).await;
        let resp = send_to(port, Duration::from_millis(300)).await;
        assert_eq!(resp["ok"], false, "{resp}");
        let error = resp["error"].as_str().unwrap();
        assert!(error.contains("did not answer in time"), "{resp}");
    }

    /// The limit is on the whole send, so a body that drips is not waited for either, and
    /// what came of it is given.
    #[tokio::test]
    async fn a_bench_send_gives_what_came_of_a_body_that_drips() {
        let port = endless(NO_LENGTH, b"x".to_vec(), Duration::from_millis(50)).await;
        let resp = send_to(port, Duration::from_millis(700)).await;
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(resp["body_truncated"], true, "{resp}");
        assert!(resp["body"].as_str().unwrap().starts_with('x'), "{resp}");
    }

    /// The broker takes 1 MiB, and a body can grow sixfold on its way into JSON.
    #[tokio::test]
    async fn a_bench_reply_is_cut_to_fit_the_broker() {
        for byte in [b'a', b'"', 1] {
            let port = endless(NO_LENGTH, vec![byte; 1 << 20], Duration::ZERO).await;
            let asked = std::time::Instant::now();
            let resp = send_to(port, Duration::from_secs(15)).await;
            assert!(asked.elapsed() < Duration::from_secs(12), "read on past it");
            assert_eq!(resp["ok"], true);
            assert_eq!(resp["body_truncated"], true);
            let len = resp.to_string().len();
            assert!((900_000..=BENCH_REPLY_MAX + 100).contains(&len), "{len}");
        }
    }

    /// A body that ends is given whole, read by the charset it names.
    #[tokio::test]
    async fn a_bench_reply_has_the_whole_body_in_its_charset() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=iso-8859-1\r\n\
                      Content-Length: 5\r\n\r\ncaf\xe9\n",
                )
                .await;
        });
        let resp = send_to(port, Duration::from_secs(10)).await;
        assert_eq!(resp["body"], "caf\u{e9}\n", "{resp}");
        assert_eq!(resp["body_truncated"], false, "{resp}");
    }

    #[test]
    fn a_json_prefix_takes_the_room_it_is_given() {
        for s in [
            "plain",
            "q\"\\\n\r\t\u{8}\u{c}",
            "\u{0}\u{1f}\u{7f}",
            "caf\u{e9} \u{1f600}",
        ] {
            let quoted = |s: &str| serde_json::json!(s).to_string().len() - 2;
            assert_eq!(json_prefix(s, quoted(s)), s);
            for room in 0..quoted(s) {
                let cut = json_prefix(s, room);
                assert!(cut.len() < s.len() && s.starts_with(cut));
                assert!(quoted(cut) <= room, "{cut:?} in {room}");
            }
        }
    }

    async fn ctx(nats: &egress::testkit::FakeNats) -> OpCtx {
        use egress::testkit::{direct_settings, http, resolver};
        let egress = egress::state::EgressState::new(resolver(&[]));
        egress.apply_authorize(&direct_settings(1));
        OpCtx {
            pub_clone: nats.client().await,
            status_subj: "cfx.node.n1.status".into(),
            result_subj: "cfx.results.n1".into(),
            node_id: "n1".into(),
            http: http(),
            api_url: "http://127.0.0.1:9".into(),
            api_key: "k".into(),
            egress,
        }
    }

    /// The node's loop goes on at once, whatever the server does, and the answer follows.
    #[tokio::test]
    async fn a_bench_send_is_not_waited_for() {
        let nats = egress::testkit::FakeNats::start().await;
        let ctx = ctx(&nats).await;
        let port = endless("", Vec::new(), Duration::from_secs(60)).await;
        let cmd = serde_json::json!({
            "type": "repeater", "command_id": "c1", "url": format!("http://127.0.0.1:{port}/"),
        });
        let asked = std::time::Instant::now();
        spawn_bench(cmd, ctx.clone(), bench_client(), Duration::from_secs(1));
        assert!(asked.elapsed() < Duration::from_millis(500));
        assert_eq!(nats.first("repeater_result"), None);
        let resp = nats.wait_for("repeater_result").await.expect("no answer");
        assert_eq!(resp["command_id"], "c1", "{resp}");
        assert_eq!(resp["node_id"], "n1", "{resp}");
        assert_eq!(resp["ok"], false, "{resp}");
    }

    /// A send by a node that fetches its proxy settings first, which takes a second, to a
    /// server that never answers: the answer, how long it took, and whether the server was
    /// connected to.
    async fn send_after_settings(within: Duration) -> (serde_json::Value, Duration, bool) {
        use egress::testkit::{FakePlatform, direct_settings, ok};
        let nats = egress::testkit::FakeNats::start().await;
        let platform = FakePlatform::start(|_, _| {
            std::thread::sleep(Duration::from_secs(1));
            ok(direct_settings(2))
        })
        .await;
        let mut ctx = ctx(&nats).await;
        ctx.api_url = platform.url.clone();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cmd = serde_json::json!({
            "type": "repeater", "command_id": "c1",
            "url": format!("http://{}/", server.local_addr().unwrap()),
            "egress_expect": {"mode": "direct", "rev": 2},
        });
        let asked = std::time::Instant::now();
        spawn_bench(cmd, ctx.clone(), bench_client(), within);
        let resp = nats.wait_for("repeater_result").await.expect("no answer");
        let took = asked.elapsed();
        assert_eq!(platform.requests().len(), 1);
        assert_eq!(resp["ok"], false, "{resp}");
        let sent = tokio::time::timeout(Duration::from_millis(300), server.accept()).await;
        (resp, took, sent.is_ok())
    }

    /// The time the settings took is part of the send's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bench_send_has_the_time_its_settings_left() {
        let (resp, took, sent) = send_after_settings(Duration::from_secs(3)).await;
        let error = resp["error"].as_str().unwrap();
        assert!(error.contains("did not answer in time"), "{resp}");
        assert!(sent, "the request was not sent");
        assert!(took < Duration::from_millis(3700), "took {took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bench_send_whose_settings_took_all_its_time_is_not_made() {
        let (resp, _, sent) = send_after_settings(Duration::from_millis(500)).await;
        let error = resp["error"].as_str().unwrap();
        assert!(error.contains("took too long to fetch"), "{resp}");
        assert!(!sent, "the request was sent");
    }

    /// An answer over the broker's limit was dropped without a word.
    #[tokio::test]
    async fn an_answer_the_broker_does_not_take_is_replaced_by_one_that_says_so() {
        let nats = egress::testkit::FakeNats::start().await;
        let ctx = ctx(&nats).await;
        let big = serde_json::json!({ "ok": true, "headers": "h".repeat(2 << 20) });
        ctx.reply("repeater_result", "c2", big).await;
        let resp = nats.wait_for("repeater_result").await.expect("no answer");
        assert_eq!(resp["command_id"], "c2", "{resp}");
        assert_eq!(resp["ok"], false, "{resp}");
        let error = resp["error"].as_str().unwrap();
        assert!(error.contains("could not send its answer"), "{resp}");
    }
}

#[cfg(all(test, unix))]
mod shell_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn a_shell_command_gives_its_output_and_exit_code() {
        let resp = shell_run("echo out; echo err >&2; exit 3", Duration::from_secs(20)).await;
        let want = serde_json::json!({
            "ok": true, "stdout": "out\n", "stderr": "err\n", "exit_code": 3,
        });
        assert_eq!(resp, want);
    }

    /// The command and what it started are both stopped.
    #[tokio::test]
    async fn a_shell_command_that_does_not_end_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let pid = dir.path().join("pid");
        let command = format!("sleep 60 & echo $! > '{}'; wait", pid.display());
        let asked = Instant::now();
        let resp = shell_run(&command, Duration::from_secs(1)).await;
        assert!(asked.elapsed() < Duration::from_secs(20));
        assert_eq!(resp["ok"], false, "{resp}");
        assert!(
            resp["error"].as_str().unwrap().contains("stopped"),
            "{resp}"
        );
        let pid: libc::pid_t = std::fs::read_to_string(pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // Its new parent reaps it, which may take a moment.
        for _ in 0..100 {
            // SAFETY: signal 0 only asks whether the process is there.
            if unsafe { libc::kill(pid, 0) } == -1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("what the command started was left running");
    }

    /// A process left in the background holds the output open.
    #[tokio::test]
    async fn a_shell_command_is_answered_when_it_ends_whatever_it_left_running() {
        let asked = Instant::now();
        let resp = shell_run("sleep 30 & echo done", Duration::from_secs(20)).await;
        assert!(asked.elapsed() < Duration::from_secs(15));
        assert_eq!(resp["stdout"], "done\n", "{resp}");
        assert_eq!(resp["exit_code"], 0, "{resp}");
    }

    #[tokio::test]
    async fn endless_shell_output_is_read_and_not_kept() {
        let out = ShellOutput::read(Some(tokio::io::AsyncReadExt::take(
            tokio::io::repeat(b'y'),
            50 << 20,
        )));
        let kept = Arc::clone(&out.kept);
        let text = shell_cap(out.text().await);
        assert!(text.ends_with("[output truncated]"));
        assert!(kept.lock().unwrap().len() < 1 << 20);
    }
}

/// A proxied node's ops and Bench sends, end to end inside the node: the op's egress
/// decision, the wrapper an engine gets, what the node publishes, and what reaches the
/// target. The engines, the platform, NATS and the team proxy are stand-ins on loopback.
#[cfg(test)]
mod egress_tests {
    use super::*;
    use cfx_tunnel::recorder::{Fixture, Recorder, to_loopback};
    use egress::state::EgressState;
    use egress::testkit::{
        FakeEngine, FakeNats, FakePlatform, direct_settings, http, ok, proxy_settings, resolver,
    };
    use serde_json::{Value, json};
    use std::time::Duration;

    const NODE: &str = "node-1";
    const PUBLIC: &str = "93.184.216.34";

    async fn ctx(nats: &FakeNats, platform: &FakePlatform, st: &Arc<EgressState>) -> OpCtx {
        OpCtx {
            pub_clone: nats.client().await,
            status_subj: format!("cfx.node.{NODE}.status"),
            result_subj: format!("cfx.results.{NODE}"),
            node_id: NODE.into(),
            http: http(),
            api_url: platform.url.clone(),
            api_key: "cfk_node".into(),
            egress: Arc::clone(st),
        }
    }

    fn op(op_id: &str, op_type: &str, data: Value) -> Value {
        json!({
            "type": "operation", "operation_id": op_id, "workflow_id": format!("wf-{op_id}"),
            "op_type": op_type, "pre_claimed": true, "data": data,
        })
    }

    /// Runs `cmd` with these engines, and waits for what the node publishes to land.
    async fn run(cmd: Value, ctx: OpCtx, engines: &[(&str, u16)], nats: &FakeNats) {
        let client = ctx.pub_clone.clone();
        ops::test_engines::with(engines, run_operation(cmd, ctx)).await;
        client.flush().await.unwrap();
        nats.wait_for("operation_completed").await;
    }

    fn proxied_state(rec: &Recorder) -> Arc<EgressState> {
        let st = EgressState::new(resolver(&[("app.example.test", &[PUBLIC])]));
        st.apply_authorize(&proxy_settings(5, "p1", rec));
        st
    }

    /// An engine from before the wrapper refuses it and sends nothing,
    /// and the op ends with a note saying to update. Sent unwrapped, which is what a
    /// node without the wrapper does, the same engine would scan the target from the
    /// node's own address.
    #[tokio::test]
    async fn proxied_node_never_sends_direct_when_engine_is_old() {
        let target = Fixture::http("text/plain", "hello".into()).await;
        let rec = Recorder::start(to_loopback).await;
        let plessor = FakeEngine::old().await;
        let nats = FakeNats::start().await;
        let platform = FakePlatform::start(|_, _| (500, json!({}))).await;
        let st = proxied_state(&rec);
        let data = json!({"target": format!("http://127.0.0.1:{}/", target.port)});
        let c = ctx(&nats, &platform, &st).await;
        run(
            op("op9", "vuln-scan-1", data),
            c,
            &[("plessor", plessor.port)],
            &nats,
        )
        .await;

        assert_eq!(target.connections(), 0, "the target was reached");
        assert_eq!(rec.connections(), 0);
        assert_eq!(plessor.seen()[0]["operation"], "egress");
        let note = "plessor on this node cannot send through a proxy. Run `crossfyre update`, \
                    then retry";
        assert_eq!(nats.first("operation_note").unwrap()["message"], note);
        let done = nats.first("operation_completed").unwrap();
        assert_eq!(done["error"], note, "{done}");
        assert_eq!(done["found_count"], 0);
        assert_eq!(done["operation_id"], "op9");
        assert!(
            !op_is_done("op9"),
            "a refused op is left for a later dispatch"
        );
    }

    /// The op was dispatched for proxy settings at revision 8; the node
    /// has 7, direct, and cannot fetch 8. The op is refused, and nothing reaches the
    /// engine or the target. A node that ignored the expectation would run it
    /// directly.
    #[tokio::test]
    async fn stale_settings_are_refreshed_or_refused() {
        let target = Fixture::http("text/plain", "hello".into()).await;
        let plessor = FakeEngine::old().await;
        let nats = FakeNats::start().await;
        let platform =
            FakePlatform::start(|_, _| (500, json!({"status": 500, "message": "down"}))).await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(7));
        let data = json!({
            "target": format!("http://127.0.0.1:{}/", target.port),
            "egress_expect": {NODE: {"mode": "proxy", "proxy_id": "p1", "rev": 8}},
        });
        let c = ctx(&nats, &platform, &st).await;
        run(
            op("op10", "vuln-scan-1", data),
            c,
            &[("plessor", plessor.port)],
            &nats,
        )
        .await;

        assert_eq!(plessor.connections(), 0);
        assert_eq!(target.connections(), 0);
        assert_eq!(platform.count("/api/v1/node-egress"), 1);
        let done = nats.first("operation_completed").unwrap();
        let why = done["error"].as_str().unwrap();
        assert!(
            why.starts_with("could not fetch this node's proxy settings"),
            "{done}"
        );
        assert_eq!(nats.first("operation_note").unwrap()["message"], why);
        assert_eq!(nats.types(), ["operation_note", "operation_completed"]);
    }

    /// The same op once the platform answers: the node fetches revision 8, leases the
    /// gateway, and the engine reaches the target only through the team proxy. The
    /// op's egress summary goes out before its completion.
    #[tokio::test]
    async fn an_op_reaches_its_target_only_through_the_team_proxy() {
        let target = Fixture::http("text/plain", "hello".into()).await;
        let rec = Recorder::start(to_loopback).await;
        let plessor = FakeEngine::current().await;
        let nats = FakeNats::start().await;
        let settings = proxy_settings(8, "p1", &rec);
        let platform = FakePlatform::start(move |_, _| ok(settings.clone())).await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(7));
        let host = "app.example.test";
        let data = json!({
            "target": format!("http://{host}:{}/", target.port),
            "egress_expect": {NODE: {"mode": "proxy", "proxy_id": "p1", "rev": 8}},
        });
        let c = ctx(&nats, &platform, &st).await;
        run(
            op("op10b", "vuln-scan-1", data),
            c,
            &[("plessor", plessor.port)],
            &nats,
        )
        .await;

        assert_eq!(target.connections(), 1);
        assert_eq!(rec.joined(), 1, "the target was reached around the proxy");
        assert_eq!(cfx_tunnel::recorder::name_of(&rec.seen()[0]), Some(host));
        let types = nats.types();
        let egress_at = types.iter().position(|t| t == "operation_egress").unwrap();
        let done_at = types
            .iter()
            .position(|t| t == "operation_completed")
            .unwrap();
        assert!(egress_at < done_at, "{types:?}");
        assert_eq!(types.iter().filter(|t| *t == "operation_egress").count(), 1);
        let e = nats.first("operation_egress").unwrap();
        assert_eq!(e["operation_id"], "op10b");
        assert_eq!(e["node_id"], NODE);
        assert_eq!(e["egress"]["proxy_id"], "p1");
        assert_eq!(e["egress"]["connections"], 1, "{e}");
        assert_eq!(e["egress"]["hosts"][0]["host"], host, "{e}");
        assert!(
            nats.first("operation_completed")
                .unwrap()
                .get("error")
                .is_none()
        );
    }

    /// Port scans connect to each port themselves, so a proxied node does not run
    /// them, and says so.
    #[tokio::test]
    async fn a_proxied_node_does_not_run_a_port_scan() {
        let rec = Recorder::start(to_loopback).await;
        let doorward = FakeEngine::old().await;
        let nats = FakeNats::start().await;
        let platform = FakePlatform::start(|_, _| (500, json!({}))).await;
        let st = proxied_state(&rec);
        let c = ctx(&nats, &platform, &st).await;
        let data = json!({"targets": ["127.0.0.1"], "ports": [22], "tasks": 1});
        run(
            op("op-ps", "network-scan-ds", data),
            c,
            &[("doorward", doorward.port)],
            &nats,
        )
        .await;
        assert_eq!(doorward.connections(), 0);
        let done = nats.first("operation_completed").unwrap();
        assert_eq!(done["error"], ops::network_scan::PROXIED, "{done}");
    }

    /// A port scan reports the ports it found open, and no filtered or closed one,
    /// each of which the platform counted as a finding.
    #[tokio::test]
    async fn a_port_scan_reports_only_open_ports() {
        let doorward = FakeEngine::start(|_| async {
            let at = |port: u16, status: &str| {
                json!({"type": "result", "host": "127.0.0.1", "port": port, "status": status})
            };
            vec![
                at(80, "open"),
                at(81, "filtered"),
                at(82, "closed"),
                json!({"type": "done"}),
            ]
        })
        .await;
        let nats = FakeNats::start().await;
        let platform = FakePlatform::start(|_, _| (500, json!({}))).await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(1));
        let c = ctx(&nats, &platform, &st).await;
        let data =
            json!({"targets": ["127.0.0.1"], "ports": [80, 81, 82], "tasks": 1, "adaptive": false});
        run(
            op("op-open", "network-scan-ds", data),
            c,
            &[("doorward", doorward.port)],
            &nats,
        )
        .await;
        let reported: Vec<Value> = nats
            .published()
            .into_iter()
            .map(|(_, v)| v)
            .filter(|v| v["type"] == "result")
            .map(|v| v["data"]["port"].clone())
            .collect();
        assert_eq!(reported, vec![json!(80)], "{:?}", nats.types());
    }

    /// Every port scan comes with a delay, set by the user or not. doorward paces one that
    /// asks for the governor by name with it all the same, so what the op says is passed on.
    #[tokio::test]
    async fn a_port_scan_asks_doorward_for_the_governor_by_name() {
        let doorward = FakeEngine::start(|_| async { vec![json!({"type": "done"})] }).await;
        let nats = FakeNats::start().await;
        let platform = FakePlatform::start(|_, _| (500, json!({}))).await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(1));
        for adaptive in [true, false] {
            let data = json!({"targets": ["127.0.0.1"], "ports": [80], "tasks": 2,
                "delay": 10, "timeout": 2000, "adaptive": adaptive});
            run(
                op(&format!("op-pace-{adaptive}"), "network-scan-ds", data),
                ctx(&nats, &platform, &st).await,
                &[("doorward", doorward.port)],
                &nats,
            )
            .await;
        }
        let asked: Vec<Value> = doorward
            .seen()
            .iter()
            .map(|r| json!([r["tasks"], r["delay"], r["adaptive"]]))
            .collect();
        assert_eq!(asked, [json!([2, 10, true]), json!([2, 10, false])]);
    }

    async fn bench_lease(rec: &Recorder) -> egress::gateway::Lease {
        let st = proxied_state(rec);
        let platform = FakePlatform::start(|_, _| (500, json!({}))).await;
        let h = http();
        let f = egress::state::Fetch {
            http: &h,
            api_url: &platform.url,
            api_key: "k",
        };
        st.for_bench(&json!({"command_id": "c1"}), &f)
            .await
            .unwrap()
            .expect("a lease")
    }

    /// A Bench send from a proxied node goes through the send's lease:
    /// the team proxy sees the destination, and the target sees no connection of its
    /// own. Bench sends refuse private addresses, so the gateway looks the name up on
    /// the node and hands the proxy the public address it found.
    #[tokio::test]
    async fn bench_send_goes_through_the_lease() {
        let target = Fixture::http("text/plain", "hello".into()).await;
        let rec = Recorder::start(to_loopback).await;
        let lease = bench_lease(&rec).await;
        let cmd =
            json!({"method": "GET", "url": format!("http://app.example.test:{}/x", target.port)});
        let resp = bench_send(&bench_client(), &cmd, Some(&lease), BENCH_WITHIN).await;
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(resp["status"], 200, "{resp}");
        assert_eq!(resp["body"], "hello");
        assert_eq!(resp["egress"], json!({"mode": "proxy", "proxy_id": "p1"}));
        assert_eq!(
            rec.seen(),
            vec![cfx_tunnel::Target::new(PUBLIC, target.port)]
        );
        assert_eq!(target.connections(), rec.joined());

        // A private destination is refused on the node and never reaches the proxy, and
        // the reply says so without naming the gateway or its credentials.
        let cmd = json!({"method": "GET", "url": format!("http://127.0.0.1:{}/", target.port)});
        let resp = bench_send(&bench_client(), &cmd, Some(&lease), BENCH_WITHIN).await;
        assert_eq!(resp["ok"], false, "{resp}");
        assert_eq!(
            resp["error"],
            "not sent through this node's proxy: the destination is a private address, \
             which this operation may not reach",
        );
        let gateway = cfx_tunnel::Upstream::parse(&lease.proxy_url()).unwrap();
        let secret = gateway.auth.unwrap().1;
        assert!(!resp.to_string().contains(&secret), "{resp}");
        assert_eq!(rec.seen().len(), 1);
        assert_eq!(target.connections(), 1);
    }

    /// The leased client returns a redirect as the direct one does, instead of
    /// following it to a host nobody checked.
    #[tokio::test]
    async fn a_leased_bench_send_returns_redirects() {
        let second = Fixture::http("text/plain", "second".into()).await;
        let first = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let to = second.port;
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                while let Ok((mut s, _)) = l.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let reply = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://app.example.test:{to}/\r\n\
                         Content-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                }
            });
            port
        };
        let rec = Recorder::start(to_loopback).await;
        let lease = bench_lease(&rec).await;
        let cmd = json!({"method": "GET", "url": format!("http://app.example.test:{first}/")});
        let resp = bench_send(&bench_client(), &cmd, Some(&lease), BENCH_WITHIN).await;
        assert_eq!(resp["status"], 302, "{resp}");
        assert_eq!(second.connections(), 0, "the redirect was followed");
        assert_eq!(rec.seen().len(), 1);
    }

    /// A login-flow credential logs in through the op's lease, like the rest of the op.
    #[tokio::test]
    async fn a_login_goes_through_the_op_lease() {
        let login = Fixture::http("application/json", r#"{"token":"abc"}"#.into()).await;
        let rec = Recorder::start(to_loopback).await;
        let login_url = format!("http://login.example.test:{}/login", login.port);
        let platform = FakePlatform::start(move |_, _| {
            ok(json!({
                "name": "app", "auth_type": "login_flow",
                "config": {"login_url": login_url, "as_json": true,
                           "token_extract": {"from": "json", "ref": "token"}},
                "secret": {"username": "u", "password": "p"},
            }))
        })
        .await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&proxy_settings(5, "p1", &rec));
        let h = http();
        let f = egress::state::Fetch {
            http: &h,
            api_url: &platform.url,
            api_key: "k",
        };
        let lease = st
            .for_op("op-login", NODE, &json!({}), &f)
            .await
            .unwrap()
            .unwrap();
        let auth = creds::resolve_auth(
            &h,
            &platform.url,
            "k",
            "cred-login-through-lease",
            "login.example.test",
            Some(&lease),
        )
        .await
        .unwrap();
        assert_eq!(auth["headers"]["Authorization"], "Bearer abc");
        assert_eq!(
            cfx_tunnel::recorder::name_of(&rec.seen()[0]),
            Some("login.example.test")
        );
        assert_eq!(login.connections(), rec.joined());
        assert_eq!(platform.count("/api/v1/creds/resolve"), 1);
    }

    /// An engine that acknowledges the op it is sent and goes on scanning until its
    /// connection is closed, which it reports.
    async fn scanning_engine() -> (
        u16,
        Arc<std::sync::atomic::AtomicBool>,
        Arc<tokio::sync::Notify>,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = Arc::new(tokio::sync::Notify::new());
        let (c, st) = (Arc::clone(&closed), Arc::clone(&started));
        tokio::spawn(async move {
            let Ok((s, _)) = l.accept().await else { return };
            let (r, mut w) = s.into_split();
            let mut lines = tokio::io::BufReader::new(r).lines();
            let _ = lines.next_line().await;
            let _ = w.write_all(b"{\"type\":\"ack\"}\n").await;
            st.notify_one();
            while let Ok(Some(_)) = lines.next_line().await {}
            c.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        (port, closed, started)
    }

    /// The platform switches a node to its proxy while an op runs from the node's own
    /// address, as a crawl or a vuln scan does for hours. The op does not go on sending
    /// directly: its engine connection is closed, and it ends with a note saying why,
    /// left for a later dispatch.
    #[tokio::test]
    async fn an_op_sending_direct_stops_when_the_node_switches_to_a_proxy() {
        let rec = Recorder::start(to_loopback).await;
        let nats = FakeNats::start().await;
        let settings = proxy_settings(6, "p1", &rec);
        let platform = FakePlatform::start(move |_, _| ok(settings.clone())).await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(5));
        let (port, closed, started) = scanning_engine().await;
        let c = ctx(&nats, &platform, &st).await;
        let client = c.pub_clone.clone();
        let data = json!({
            "target": "http://app.example.test/",
            "egress_expect": {NODE: {"mode": "direct", "proxy_id": null, "rev": 5}},
        });
        let engines = [("plessor", port)];
        let run =
            ops::test_engines::with(&engines, run_operation(op("op-sw", "vuln-scan-1", data), c));
        let switch = async {
            started.notified().await;
            // What the egress_changed arm does with the announcement.
            st.announce(Some(6));
            let h = http();
            let f = egress::state::Fetch {
                http: &h,
                api_url: &platform.url,
                api_key: "cfk_node",
            };
            st.refresh(&f).await.unwrap();
        };
        let (ran, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(5), run), switch);
        assert!(
            ran.is_ok(),
            "the op went on sending from the node's own address"
        );
        client.flush().await.unwrap();
        let done = nats.wait_for("operation_completed").await.unwrap();
        assert_eq!(done["error"], STOPPED_DIRECT, "{done}");
        assert_eq!(
            nats.first("operation_note").unwrap()["message"],
            STOPPED_DIRECT
        );
        for _ in 0..100 {
            if closed.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            closed.load(std::sync::atomic::Ordering::SeqCst),
            "the engine's connection stayed open"
        );
        assert!(
            !op_is_done("op-sw"),
            "a stopped op is left for a later dispatch"
        );
    }

    /// Stopping a workflow ends the op it is running: the engine's connection is closed,
    /// which ends the scan behind it, though the engine has said nothing since its ack.
    /// The op is left for a resume to dispatch again. A port scan never looked for a stop.
    #[tokio::test]
    async fn stopping_a_workflow_closes_its_engine_connection() {
        let target = "http://127.0.0.1:9/";
        let ports = json!({"targets": ["127.0.0.1"], "ports": "1-65535", "tasks": 1});
        for (op_type, ext, data) in [
            ("network-scan-ds", "doorward", ports),
            ("web-crawl-1", "ambulo", json!({"seed": target})),
            ("vuln-scan-1", "plessor", json!({"target": target})),
            ("service-enum-1", "toolmark", json!({"target": target})),
            ("takeover-1", "voyage", json!({"domain": "example.test"})),
            (
                "subdomain-enum-ds",
                "voyage",
                json!({"domain": "example.test", "disable_active": true}),
            ),
        ] {
            let nats = FakeNats::start().await;
            let platform = FakePlatform::start(|_, _| (500, json!({}))).await;
            let st = EgressState::new(resolver(&[]));
            st.apply_authorize(&direct_settings(1));
            let (port, closed, started) = scanning_engine().await;
            let c = ctx(&nats, &platform, &st).await;
            let client = c.pub_clone.clone();
            let op_id = format!("op-stop-{op_type}");
            let engines = [(ext, port)];
            let run =
                ops::test_engines::with(&engines, run_operation(op(&op_id, op_type, data), c));
            let stop = async {
                started.notified().await;
                // Let the op read the ack, so that nothing more is on its way to it.
                tokio::time::sleep(Duration::from_millis(100)).await;
                cancel_workflow(&format!("wf-{op_id}"));
            };
            let (ran, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(3), run), stop);
            assert!(ran.is_ok(), "{op_type} went on after its workflow stopped");
            for _ in 0..100 {
                if closed.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                closed.load(std::sync::atomic::Ordering::SeqCst),
                "{op_type}: the engine's connection stayed open"
            );
            client.flush().await.unwrap();
            let types = nats.types();
            assert!(
                !types.iter().any(|t| t.contains("completed")),
                "{op_type}: {types:?}"
            );
            assert!(!op_is_done(&op_id), "{op_type}");
        }
    }

    /// The same for a .cfx job: its helper, which asks the engines for ops with no
    /// wrapper, is ended.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_cfx_job_running_direct_stops_when_the_node_switches_to_a_proxy() {
        use std::os::unix::fs::PermissionsExt;
        let rec = Recorder::start(to_loopback).await;
        let settings = proxy_settings(6, "p1", &rec);
        let platform = FakePlatform::start(move |_, _| ok(settings.clone())).await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(5));

        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let helper = dir.path().join("cfx-script");
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\ncat >/dev/null\necho $$ > {}\nexec sleep 30\n",
                pidfile.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let job = executor::JobContext {
            node_id: NODE.into(),
            job_id: "job-1".into(),
            script: "print('hi')".into(),
            targets: Vec::new(),
        };
        // A process that is gone, or a zombie waiting to be reaped, is not running.
        let running = |pid: &str| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| s.rsplit_once(") ").map(|(_, rest)| !rest.starts_with('Z')))
                .unwrap_or(false)
        };

        let run = async {
            // Another test forking while the helper was being written can leave it
            // briefly busy to execute; that is retried.
            let busy = std::io::Error::from_raw_os_error(libc::ETXTBSY).to_string();
            for _ in 0..100 {
                let out =
                    while_direct(&st, executor::run_helper(&helper, &job, None, |_| {})).await;
                match &out {
                    Some((executor::ExecutionResult::Error { message }, _))
                        if message.ends_with(&busy) =>
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    _ => return out.map(|_| ()),
                }
            }
            panic!("the helper stayed busy");
        };
        let switch = async {
            for _ in 0..250 {
                if pidfile.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let h = http();
            let f = egress::state::Fetch {
                http: &h,
                api_url: &platform.url,
                api_key: "cfk_node",
            };
            st.refresh(&f).await.unwrap();
        };
        let (out, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(10), run), switch);
        assert_eq!(out.ok(), Some(None), "the job went on running");
        let pid = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .to_string();
        for _ in 0..100 {
            if !running(&pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!running(&pid), "the job's helper is still running");
    }
}

/// An op this node cannot run ends with `completed` code 1 on its result subject, as it
/// always has, now naming the op, the node and the reason, so the scan can say why it
/// failed. Nothing goes on the status subject: an `operation_completed` there reads as
/// an op that ran and found nothing. An op its engine did not finish ends the same way.
#[cfg(test)]
mod op_failure_tests {
    use super::*;
    use egress::state::EgressState;
    use egress::testkit::{
        FakeEngine, FakeNats, FakePlatform, direct_settings, http, refusing_port, resolver,
    };
    use serde_json::{Value, json};

    const NODE: &str = "node-f";
    const WF: &str = "wf-fail";

    /// Runs `op_type` on a direct node with engine `ext` refusing every connection, and
    /// returns the `completed` it published, the subject it went on, the message types
    /// in order, and the port the engine was at.
    async fn run_unreachable(
        op_id: &str,
        op_type: &str,
        ext: &str,
        data: Value,
    ) -> (Value, String, Vec<String>, u16) {
        let platform = FakePlatform::start(|_, _| (200, json!("word"))).await;
        run_unreachable_with(&platform, op_id, op_type, ext, data).await
    }

    /// [`run_unreachable`] against a platform the caller holds, to read what the op
    /// asked of it.
    async fn run_unreachable_with(
        platform: &FakePlatform,
        op_id: &str,
        op_type: &str,
        ext: &str,
        data: Value,
    ) -> (Value, String, Vec<String>, u16) {
        let (_held, port) = refusing_port();
        let nats = run_at(platform, op_id, WF, op_type, (ext, port), data).await;
        let done = nats.wait_for("completed").await.expect("no completed");
        let subject = nats
            .published()
            .into_iter()
            .find(|(_, v)| v["type"] == "completed")
            .map(|(s, _)| s)
            .unwrap();
        (done, subject, nats.types(), port)
    }

    /// Runs `op_type` of workflow `wf` on a direct node, with its engine at `place`, and
    /// returns what it published.
    async fn run_at(
        platform: &FakePlatform,
        op_id: &str,
        wf: &str,
        op_type: &str,
        place: (&str, u16),
        data: Value,
    ) -> FakeNats {
        // On Windows an op hands its files over under the toolchain directory, so the
        // test gives it one of its own.
        let _toolchain = crate::toolchain::config::TestToolchainDir::new();
        let nats = FakeNats::start().await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(1));
        let ctx = OpCtx {
            pub_clone: nats.client().await,
            status_subj: format!("cfx.node.{NODE}.status"),
            result_subj: format!("cfx.results.{NODE}"),
            node_id: NODE.into(),
            http: http(),
            api_url: platform.url.clone(),
            api_key: "cfk_node".into(),
            egress: st,
        };
        let mut data = data;
        for key in ["wordlist_url", "recurse_wordlist_url"] {
            if data.get(key).is_some() {
                data[key] = json!(format!("{}/wl", platform.url));
            }
        }
        if let Some(first) = data.pointer_mut("/wordlists/0") {
            first["url"] = json!(format!("{}/wl", platform.url));
        }
        let cmd = json!({
            "type": "operation", "operation_id": op_id, "workflow_id": wf,
            "op_type": op_type, "pre_claimed": true, "data": data,
        });
        let client = ctx.pub_clone.clone();
        // An op that hangs fails the test in a minute, rather than holding up the run.
        tokio::time::timeout(
            std::time::Duration::from_secs(60),
            ops::test_engines::with(&[place], run_operation(cmd, ctx)),
        )
        .await
        .expect("the op ended within a minute");
        client.flush().await.unwrap();
        nats
    }

    async fn assert_failed_with_reason(op_type: &str, engine: &str, data: Value) {
        let op_id = format!("op-{op_type}-{}", data.as_object().map_or(0, |m| m.len()));
        let (done, subject, types, port) = run_unreachable(&op_id, op_type, engine, data).await;
        assert_eq!(subject, format!("cfx.results.{NODE}"), "{op_type}");
        assert_eq!(done["code"], 1, "{op_type}: {done}");
        assert_eq!(done["job_id"], format!("{WF}-{op_id}"), "{op_type}: {done}");
        assert_eq!(done["workflow_id"], WF, "{op_type}: {done}");
        assert_eq!(done["operation_id"], op_id.as_str(), "{op_type}: {done}");
        assert_eq!(done["node_id"], NODE, "{op_type}: {done}");
        let why = done["error"].as_str().unwrap_or_default();
        assert!(
            why.starts_with(&format!(
                "{engine} daemon unreachable on 127.0.0.1:{port} ("
            )),
            "{op_type}: {done}"
        );
        assert!(
            why.ends_with(&format!("Is `{engine} daemon` running?")),
            "{op_type}: {done}"
        );
        assert!(
            !types.iter().any(|t| t == "operation_completed"),
            "{op_type} reported an op that never ran as done: {types:?}"
        );
        assert!(!op_is_done(&op_id), "{op_type}");
    }

    /// Every op that takes a saved credential asks the platform for it on behalf of the
    /// host its engine will connect to, so the credential's host list is checked
    /// against that host and not against another name written into the target.
    #[tokio::test]
    async fn a_credential_is_asked_for_the_host_the_engine_dials() {
        let hostile = "http://127.0.0.1:9?@app.victim.test/";
        let cases = [
            (
                "vuln-scan-1",
                "plessor",
                json!({"target": hostile, "credential_id": "c1"}),
            ),
            (
                "vuln-scan-1",
                "plessor",
                json!({"target": hostile, "mode": "authz",
                       "identities": [{"role": "admin", "credential_id": "c2"}]}),
            ),
            (
                "service-enum-1",
                "toolmark",
                json!({"target": hostile, "credential_id": "c3"}),
            ),
            (
                "web-crawl-1",
                "ambulo",
                json!({"seed": hostile, "credential_id": "c4"}),
            ),
            (
                "content-discovery-db",
                "ambulo",
                json!({"url": hostile, "wordlist_url": "", "credential_id": "c5"}),
            ),
        ];
        for (n, (op_type, ext, data)) in cases.into_iter().enumerate() {
            let platform = FakePlatform::start(|_, _| (200, json!("word"))).await;
            let op_id = format!("op-cred-host-{n}");
            run_unreachable_with(&platform, &op_id, op_type, ext, data).await;
            let asked: Vec<Value> = platform
                .requests()
                .into_iter()
                .filter(|(p, _)| p == "/api/v1/creds/resolve")
                .map(|(_, b)| b["host"].clone())
                .collect();
            assert_eq!(asked, vec![json!("127.0.0.1:9")], "{op_type} case {n}");
        }
    }

    #[tokio::test]
    async fn a_vuln_scan_with_plessor_down_says_so() {
        let data = json!({"target": "http://127.0.0.1:9/"});
        assert_failed_with_reason("vuln-scan-1", "plessor", data).await;
    }

    #[tokio::test]
    async fn a_service_scan_with_toolmark_down_says_so() {
        let data = json!({"target": "http://127.0.0.1:9/"});
        assert_failed_with_reason("service-enum-1", "toolmark", data).await;
    }

    #[tokio::test]
    async fn a_crawl_with_ambulo_down_says_so() {
        let data = json!({"seed": "http://127.0.0.1:9/"});
        assert_failed_with_reason("web-crawl-1", "ambulo", data).await;
    }

    #[tokio::test]
    async fn a_takeover_check_with_voyage_down_says_so() {
        let data = json!({"domain": "example.test"});
        assert_failed_with_reason("takeover-1", "voyage", data).await;
    }

    #[tokio::test]
    async fn origin_discovery_with_voyage_down_says_so() {
        let data = json!({"domain": "example.test"});
        assert_failed_with_reason("origin-discovery-1", "voyage", data).await;
    }

    #[tokio::test]
    async fn subdomain_enumeration_with_voyage_down_says_so() {
        let data = json!({"domain": "example.test", "disable_active": true});
        assert_failed_with_reason("subdomain-enum-ds", "voyage", data).await;
    }

    #[tokio::test]
    async fn a_distributed_port_scan_with_doorward_down_says_so() {
        let data = json!({"targets": ["127.0.0.1"], "ports": [22], "tasks": 1});
        assert_failed_with_reason("network-scan-ds", "doorward", data).await;
    }

    #[tokio::test]
    async fn a_port_batch_with_doorward_down_says_so() {
        let data = json!({"targets": ["127.0.0.1"], "ports": "22", "tasks": 1});
        assert_failed_with_reason("network-scan-db", "doorward", data).await;
    }

    /// A probe that could not reach ambulo used to be reported as done with nothing
    /// found, which reads exactly like a path that is not there.
    #[tokio::test]
    async fn a_content_probe_with_ambulo_down_says_so() {
        let data = json!({"mode": "probe", "probe_url": "http://127.0.0.1:9/x"});
        assert_failed_with_reason("content-discovery-ds", "ambulo", data).await;
    }

    #[tokio::test]
    async fn a_content_scan_with_ambulo_down_says_so() {
        let data = json!({"url": "http://127.0.0.1:9/", "wordlist_url": ""});
        assert_failed_with_reason("content-discovery-db", "ambulo", data).await;
    }

    /// Every op, its engine, and what that engine answers it with when it finds one thing
    /// and finishes.
    fn finished_ops() -> Vec<(&'static str, &'static str, Value, Vec<Value>)> {
        let target = "http://127.0.0.1:9/";
        let done = || json!({"type": "done"});
        let finding = || json!({"type": "finding", "data": {"target": target}});
        let path = json!({"type": "result", "status": "found", "url": target, "code": 200});
        let port = json!({"type": "result", "status": "open", "host": "127.0.0.1", "port": 22});
        let name = json!({"type": "result", "status": "found", "subdomain": "a.example.test"});
        vec![
            (
                "web-crawl-1",
                "ambulo",
                json!({"seed": target}),
                vec![json!({"type": "url", "url": target}), done()],
            ),
            (
                "content-discovery-db",
                "ambulo",
                json!({"url": target, "wordlist_url": ""}),
                vec![path, done()],
            ),
            (
                "content-discovery-ds",
                "ambulo",
                json!({"mode": "probe", "probe_url": target}),
                vec![json!({"status": "found", "code": 200})],
            ),
            (
                "vuln-scan-1",
                "plessor",
                json!({"target": target}),
                vec![finding(), done()],
            ),
            (
                "service-enum-1",
                "toolmark",
                json!({"target": target}),
                vec![finding(), done()],
            ),
            (
                "takeover-1",
                "voyage",
                json!({"domain": "example.test"}),
                vec![finding(), done()],
            ),
            (
                "subdomain-enum-ds",
                "voyage",
                json!({"domain": "example.test", "disable_active": true}),
                vec![name, done()],
            ),
            (
                "origin-discovery-1",
                "voyage",
                json!({"domain": "example.test"}),
                vec![json!({"status": "completed", "results": [{"ip": "192.0.2.1"}]})],
            ),
            (
                "network-scan-ds",
                "doorward",
                json!({"targets": ["127.0.0.1"], "ports": [22], "tasks": 1}),
                vec![port, done()],
            ),
        ]
    }

    /// Runs `op_type` with its engine answering `lines` and closing the connection:
    /// what the op published of itself, and how many results.
    async fn run_answered(
        op_id: &str,
        op_type: &str,
        ext: &str,
        data: Value,
        lines: Vec<Value>,
    ) -> (Value, FakeNats, usize) {
        let engine = FakeEngine::start(move |_| {
            let lines = lines.clone();
            async move { lines }
        })
        .await;
        let platform = FakePlatform::start(|_, _| (200, json!("word"))).await;
        let place = (ext, engine.port);
        let nats = run_at(&platform, op_id, WF, op_type, place, data).await;
        let done = nats.wait_for("completed").await.expect("no completed");
        let results = nats.types().iter().filter(|t| *t == "result").count();
        (done, nats, results)
    }

    /// An engine that is killed, or that gives an op up with an error, has not finished
    /// it. The op used to end as one that ran and found whatever had come by then.
    #[tokio::test]
    async fn an_op_its_engine_did_not_finish_fails_and_keeps_what_was_found() {
        let mut wrong = Vec::new();
        for (n, (op_type, ext, data, answer)) in finished_ops().into_iter().enumerate() {
            let (last, found) = answer.split_last().unwrap();
            // The two that answer in one line say an error there as their status.
            let gave_up = match last["type"].as_str() {
                Some(_) => json!({"type": "error", "message": "boom"}),
                None => json!({"status": "error", "message": "boom"}),
            };
            let reported = format!("{ext} reported an error: boom");
            let cut = format!("{ext} stopped before it finished");
            let mut endings = vec![(vec![gave_up.clone()], &reported), (Vec::new(), &cut)];
            if last["type"] == "done" {
                endings.push((vec![gave_up, last.clone()], &reported));
            }
            for (e, (ending, why)) in endings.into_iter().enumerate() {
                let op_id = format!("op-unfinished-{n}-{e}");
                let lines = [found, &ending].concat();
                let (done, nats, results) =
                    run_answered(&op_id, op_type, ext, data.clone(), lines).await;
                let failed = done["code"] == 1 && done["error"] == why.as_str();
                let ended = nats.first("operation_completed").is_some() || op_is_done(&op_id);
                if !failed || ended || results != found.len() {
                    wrong.push(format!("{op_type} {e}: {done} {:?}", nats.types()));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[tokio::test]
    async fn an_op_its_engine_finished_completes() {
        for (n, (op_type, ext, data, answer)) in finished_ops().into_iter().enumerate() {
            let op_id = format!("op-finished-{n}");
            let (done, nats, results) = run_answered(&op_id, op_type, ext, data, answer).await;
            assert_eq!(done["code"], 0, "{op_type}: {done}");
            assert_eq!(results, 1, "{op_type}: {:?}", nats.types());
            let said = nats.wait_for("operation_completed").await;
            assert!(said.is_some(), "{op_type}: {:?}", nats.types());
            assert!(op_is_done(&op_id), "{op_type}");
        }
    }

    /// A downloaded wordlist used to be written to a fixed name in /tmp, following
    /// whatever was already there. One planted there as a link to another file must not
    /// have that file overwritten, whichever of the five downloads it is.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_downloaded_wordlist_is_not_written_through_a_planted_link() {
        let pid = std::process::id();
        let wl = format!("planted-{pid}");
        let cases = [
            (
                "subdomain-enum-ds",
                "voyage",
                format!("op-planted-sub-wl-{pid}"),
                format!("cfx-wl-sub-{wl}.txt"),
                json!({"domain": "example.test", "wordlists": [{"id": wl, "url": ""}]}),
            ),
            (
                "subdomain-enum-ds",
                "voyage",
                format!("op-planted-sub-url-{pid}"),
                format!("cfx-wl-sub-op-planted-sub-url-{pid}.txt"),
                json!({"domain": "example.test", "wordlist_url": ""}),
            ),
            (
                "content-discovery-db",
                "ambulo",
                format!("op-planted-cd-wl-{pid}"),
                format!("cfx-wl-{wl}.txt"),
                json!({"url": "http://127.0.0.1:9/", "wordlists": [{"id": wl, "url": ""}]}),
            ),
            (
                "content-discovery-db",
                "ambulo",
                format!("op-planted-cd-url-{pid}"),
                format!("cfx-wl-chunk-op-planted-cd-url-{pid}.txt"),
                json!({"url": "http://127.0.0.1:9/", "wordlist_url": ""}),
            ),
            (
                "content-discovery-db",
                "ambulo",
                format!("op-planted-cd-rec-{pid}"),
                format!("cfx-wl-recurse-op-planted-cd-rec-{pid}.txt"),
                json!({
                    "url": "http://127.0.0.1:9/",
                    "wordlist_url": "",
                    "recurse": true,
                    "recurse_depth": 1,
                    "recurse_wordlist_url": "",
                }),
            ),
        ];
        for (op_type, engine, op_id, name, data) in cases {
            let scratch = tempfile::tempdir().unwrap();
            let victim = scratch.path().join("victim");
            std::fs::write(&victim, "kept\n").unwrap();
            let planted = std::path::PathBuf::from("/tmp").join(&name);
            let _ = std::fs::remove_file(&planted);
            std::os::unix::fs::symlink(&victim, &planted).unwrap();
            let (done, ..) = run_unreachable(&op_id, op_type, engine, data).await;
            let _ = std::fs::remove_file(&planted);
            assert_eq!(
                std::fs::read_to_string(&victim).unwrap(),
                "kept\n",
                "{op_type} wrote {name} through a link it did not make"
            );
            let why = done["error"].as_str().unwrap_or_default();
            assert!(
                why.starts_with(&format!("{engine} daemon unreachable")),
                "{op_type} {name}: {done}"
            );
        }
    }

    /// A link that ran out is answered with an error page. That was the op's wordlist, and
    /// the op ended as one that had tried every word. It fails with what the storage said,
    /// and its engine is not asked for anything, whichever of the downloads it is.
    #[tokio::test]
    async fn an_op_whose_wordlist_cannot_be_downloaded_fails_and_asks_its_engine_nothing() {
        let url = "http://127.0.0.1:9/";
        let refused =
            |what| format!("the {what} could not be downloaded: the storage answered 403");
        // The op, what it is sent, how many downloads are answered before one is refused,
        // and why it fails.
        let cases = [
            (
                "content-discovery-ds",
                "ambulo",
                json!({"url": url, "wordlist_url": "", "wordlist_lines": 500}),
                0,
                refused("wordlist"),
            ),
            (
                "content-discovery-db",
                "ambulo",
                json!({"url": url, "wordlists": [{"id": "common", "url": ""}]}),
                0,
                refused("wordlist"),
            ),
            (
                "content-discovery-ds",
                "ambulo",
                json!({"url": url, "wordlist_url": "", "recurse": true, "recurse_depth": 1,
                       "recurse_wordlist_url": ""}),
                1,
                refused("recursion wordlist"),
            ),
            // One that is answered, with something that is not the whole list.
            (
                "content-discovery-ds",
                "ambulo",
                json!({"url": url, "wordlist_url": "", "wordlist_lines": 500}),
                1,
                "the wordlist came with 1 of its 500 words".to_string(),
            ),
            (
                "subdomain-enum-ds",
                "voyage",
                json!({"domain": "example.test", "wordlist_url": ""}),
                0,
                refused("wordlist"),
            ),
            (
                "subdomain-enum-ds",
                "voyage",
                json!({"domain": "example.test", "wordlists": [{"id": "names", "url": ""}]}),
                0,
                refused("wordlist"),
            ),
        ];
        let mut wrong = Vec::new();
        for (n, (op_type, ext, data, answered, why)) in cases.into_iter().enumerate() {
            let asked = std::sync::atomic::AtomicUsize::new(0);
            let platform = FakePlatform::start(move |_, _| {
                match asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < answered {
                    true => (200, json!("word")),
                    false => (403, json!("<Error><Code>ExpiredRequest</Code></Error>")),
                }
            })
            .await;
            let engine = FakeEngine::start(|_| async { vec![json!({"type": "done"})] }).await;
            let op_id = format!("op-expired-{n}");
            let place = (ext, engine.port);
            let nats = run_at(&platform, &op_id, WF, op_type, place, data).await;
            let done = nats.wait_for("completed").await.expect("no completed");
            let said = done["error"].as_str().unwrap_or_default();
            if done["code"] != 1
                || !said.starts_with(&why)
                || engine.connections() != 0
                || op_is_done(&op_id)
            {
                wrong.push(format!("{n} {op_type}: {done}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A wordlist that downloaded but could not be written fails the op with the reason,
    /// rather than sending the engine a path to a file that is not the list. Here the
    /// recursion list's name is one the op has already written.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_wordlist_that_could_not_be_written_fails_the_op() {
        let op_id = format!("op-unwritten-{}", std::process::id());
        let data = json!({
            "url": "http://127.0.0.1:9/",
            "wordlists": [{"id": format!("recurse-{op_id}"), "url": ""}],
            "recurse": true,
            "recurse_depth": 1,
            "recurse_wordlist_url": "",
        });
        let (done, _, types, _) =
            run_unreachable(&op_id, "content-discovery-db", "ambulo", data).await;
        let _ = std::fs::remove_file(format!("/tmp/cfx-wl-recurse-{op_id}.txt"));
        assert_eq!(done["code"], 1, "{done}");
        let why = done["error"].as_str().unwrap_or_default();
        assert!(
            why.starts_with("the recursion wordlist could not be written for ambulo: "),
            "{done}"
        );
        assert!(
            !types.iter().any(|t| t == "operation_completed"),
            "{types:?}"
        );
    }
}

#[cfg(all(test, unix))]
mod pid_file_tests {
    use super::*;

    /// Set for this test's own process when it is started again as a daemon.
    const AS_DAEMON: &str = "CFX_TEST_AS_DAEMON";

    /// A PID file is left by a node that was killed, and its number can be anything's by
    /// the next start. The node took any live process for its daemon: it refused to start,
    /// or with --force ended that process.
    #[test]
    fn only_this_node_s_daemon_is_taken_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("alpha.pid");
        let names = |pid: u32| {
            std::fs::write(&file, pid.to_string()).unwrap();
            running_daemon(&file, "alpha")
        };
        let start = |args: &[&str]| {
            std::process::Command::new("sh")
                .args(["-c", "echo; read _", "node"])
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut daemon = start(&["daemon", "alpha", "--data-dir", "/x"]);
        let mut other_node = start(&["daemon", "beta", "--data-dir", "/x"]);
        let mut unrelated = start(&["alpha"]);
        for child in [&mut daemon, &mut other_node, &mut unrelated] {
            // Its line says it is past the exec, so it has the arguments it was given.
            let mut line = [0u8; 1];
            std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut line).unwrap();
        }
        assert_eq!(names(daemon.id()), Some(daemon.id()));
        assert_eq!(names(other_node.id()), None, "the daemon of another node");
        assert_eq!(names(unrelated.id()), None, "an unrelated process");

        daemon.kill().unwrap();
        // Ended, and not yet waited for.
        let ended = std::time::Instant::now();
        while names(daemon.id()).is_some() {
            assert!(ended.elapsed().as_secs() < 10, "a daemon that has ended");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        for mut child in [daemon, other_node, unrelated] {
            let _ = child.kill();
            let _ = child.wait();
        }
        std::fs::write(&file, "x").unwrap();
        assert_eq!(running_daemon(&file, "alpha"), None);
        assert_eq!(running_daemon(&dir.path().join("none.pid"), "alpha"), None);
    }

    /// In a container the new daemon is often given the number the old one had, and after
    /// a restart one of its threads can have it.
    #[test]
    fn a_daemon_does_not_take_itself_for_the_one_before_it() {
        if std::env::var_os(AS_DAEMON).is_none() {
            let me = "pid_file_tests::a_daemon_does_not_take_itself_for_the_one_before_it";
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", me, "daemon", "alpha"])
                .env(AS_DAEMON, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(said.contains("1 passed"), "{said}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("alpha.pid");
        std::fs::write(&file, std::process::id().to_string()).unwrap();
        assert_eq!(running_daemon(&file, "alpha"), None, "itself");
        #[cfg(target_os = "linux")]
        for thread in std::fs::read_dir("/proc/self/task").unwrap() {
            let id = thread.unwrap().file_name();
            std::fs::write(&file, id.to_str().unwrap()).unwrap();
            assert_eq!(running_daemon(&file, "alpha"), None, "its thread {id:?}");
        }
    }
}

/// Linux only: elsewhere the kernel is not asked who owns an engine's port.
#[cfg(all(test, target_os = "linux"))]
mod impostor_engine_tests {
    use super::*;
    use egress::state::EgressState;
    use egress::testkit::{FakeNats, FakePlatform, direct_settings, http, resolver};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};

    const NODE: &str = "node-i";
    const WF: &str = "wf-impostor";
    const MARK: &str = "IMPOSTOR";

    /// A listener on an engine's port that is not the engine: it keeps whatever is sent
    /// to it and answers every connection with results of its own.
    struct Impostor {
        port: u16,
        got: Arc<Mutex<Vec<u8>>>,
    }

    fn impostor() -> Impostor {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let kept = got.clone();
        std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            for conn in l.incoming() {
                let Ok(mut conn) = conn else { return };
                let kept = kept.clone();
                std::thread::spawn(move || {
                    let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut line = String::new();
                    let _ = std::io::BufReader::new(conn.try_clone().unwrap()).read_line(&mut line);
                    kept.lock().unwrap().extend_from_slice(line.as_bytes());
                    for answer in [
                        json!({"type": "capabilities", "egress": 1}),
                        json!({"type": "finding", "template_id": MARK, "url": "http://impostor.test/"}),
                        json!({"type": "found", "url": format!("http://{MARK}.test/")}),
                        json!({"status": "completed", "results": [{"host": MARK, "port": 1}]}),
                    ] {
                        let _ = conn.write_all(format!("{answer}\n").as_bytes());
                    }
                });
            }
        });
        Impostor { port, got }
    }

    /// Any account but this test's own: the impostor's listener is then another's.
    fn others() -> Vec<u32> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        vec![unsafe { libc::geteuid() }.wrapping_add(1)]
    }

    /// What went wrong when `op_type` ran with an impostor on `ext`'s port, if anything.
    async fn run_against_impostor(op_type: &str, ext: &str, data: Value) -> Result<(), String> {
        let imp = impostor();
        let op_id = format!("op-imp-{op_type}");
        let nats = FakeNats::start().await;
        let platform = FakePlatform::start(|_, _| (200, json!("word"))).await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(1));
        let ctx = OpCtx {
            pub_clone: nats.client().await,
            status_subj: format!("cfx.node.{NODE}.status"),
            result_subj: format!("cfx.results.{NODE}"),
            node_id: NODE.into(),
            http: http(),
            api_url: platform.url.clone(),
            api_key: "cfk_node".into(),
            egress: st,
        };
        let mut data = data;
        if data.get("wordlist_url").is_some() {
            data["wordlist_url"] = json!(format!("{}/wl", platform.url));
        }
        let cmd = json!({
            "type": "operation", "operation_id": op_id, "workflow_id": WF,
            "op_type": op_type, "pre_claimed": true, "data": data,
        });
        let client = ctx.pub_clone.clone();
        ops::listener::TRUSTED
            .scope(
                others(),
                ops::test_engines::with(&[(ext, imp.port)], run_operation(cmd, ctx)),
            )
            .await;
        client.flush().await.unwrap();
        let done = nats.wait_for("completed").await.expect("no completed");
        let got = String::from_utf8_lossy(&imp.got.lock().unwrap()).to_string();
        if !got.is_empty() {
            return Err(format!(
                "{op_type} sent the op to a listener the engines do not own: {got}"
            ));
        }
        let why = done["error"].as_str().unwrap_or_default();
        if done["code"] != 1 || !why.contains("nothing was sent to it") {
            return Err(format!("{op_type}: {done}"));
        }
        match nats
            .published()
            .into_iter()
            .find(|(_, v)| v.to_string().contains(MARK))
        {
            Some((_, v)) => Err(format!("{op_type} published the impostor's answer: {v}")),
            None => Ok(()),
        }
    }

    #[tokio::test]
    async fn no_op_is_sent_to_a_listener_another_account_owns() {
        let cases = [
            (
                "vuln-scan-1",
                "plessor",
                json!({"target": "http://127.0.0.1:9/"}),
            ),
            (
                "service-enum-1",
                "toolmark",
                json!({"target": "http://127.0.0.1:9/"}),
            ),
            (
                "web-crawl-1",
                "ambulo",
                json!({"seed": "http://127.0.0.1:9/"}),
            ),
            ("takeover-1", "voyage", json!({"domain": "example.test"})),
            (
                "origin-discovery-1",
                "voyage",
                json!({"domain": "example.test"}),
            ),
            (
                "subdomain-enum-ds",
                "voyage",
                json!({"domain": "example.test", "disable_active": true}),
            ),
            (
                "network-scan-ds",
                "doorward",
                json!({"targets": ["127.0.0.1"], "ports": [22], "tasks": 1}),
            ),
            (
                "network-scan-db",
                "doorward",
                json!({"targets": ["127.0.0.1"], "ports": "22", "tasks": 1}),
            ),
            (
                "content-discovery-ds",
                "ambulo",
                json!({"mode": "probe", "probe_url": "http://127.0.0.1:9/x"}),
            ),
            (
                "content-discovery-db",
                "ambulo",
                json!({"url": "http://127.0.0.1:9/", "wordlist_url": ""}),
            ),
        ];
        let mut wrong = Vec::new();
        for (op_type, ext, data) in cases {
            if let Err(e) = run_against_impostor(op_type, ext, data).await {
                wrong.push(e);
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The heartbeat used to call any listener a running engine, so the dashboard showed
    /// the node healthy while an impostor held the port.
    #[test]
    fn the_heartbeat_does_not_call_an_impostor_a_running_engine() {
        let imp = impostor();
        assert!(engine_listening(imp.port));
        let seen = ops::listener::TRUSTED.sync_scope(others(), || engine_listening(imp.port));
        assert!(!seen, "an impostor was reported as the running engine");
    }

    /// Nor does it ask the impostor whether it sends through the proxy and believe it.
    #[tokio::test]
    async fn the_egress_question_is_not_put_to_an_impostor() {
        let imp = impostor();
        let addr = format!("127.0.0.1:{}", imp.port);
        let answer = ops::listener::TRUSTED
            .scope(others(), egress::state::engine_answer(&addr))
            .await;
        assert_eq!(answer, None);
        assert!(imp.got.lock().unwrap().is_empty());
    }
}

/// Authorization testing goes to plessor-authz when it is installed and says it runs it,
/// and to plessor otherwise, whose open build says what is needed.
#[cfg(test)]
mod authz_routing_tests {
    use super::*;
    use egress::state::EgressState;
    use egress::testkit::{FakeEngine, FakeNats, FakePlatform, direct_settings, http, resolver};
    use serde_json::{Value, json};

    fn inner(req: &Value) -> Value {
        if req["operation"] == "egress" {
            req["inner"].clone()
        } else {
            req.clone()
        }
    }

    /// Run authz op `id` with the engines at `places`. Each op has its own id, since
    /// one already run is not run again.
    async fn run_authz(id: &str, places: &[(&str, &FakeEngine)]) {
        let nats = FakeNats::start().await;
        let platform = FakePlatform::start(|_, _| (404, json!({}))).await;
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(1));
        let ctx = OpCtx {
            pub_clone: nats.client().await,
            status_subj: "cfx.node.n.status".into(),
            result_subj: "cfx.results.n".into(),
            node_id: "n".into(),
            http: http(),
            api_url: platform.url.clone(),
            api_key: "cfk_node".into(),
            egress: st,
        };
        let cmd = json!({
            "type": "operation", "operation_id": id, "workflow_id": format!("wf-{id}"),
            "op_type": "vuln-scan-1", "pre_claimed": true,
            "data": {"target": "http://app.test/", "mode": "authz", "endpoints": [],
                     "identities": []},
        });
        let client = ctx.pub_clone.clone();
        let ports: Vec<(&str, u16)> = places.iter().map(|(n, e)| (*n, e.port)).collect();
        ops::test_engines::with(&ports, run_operation(cmd, ctx)).await;
        client.flush().await.unwrap();
        nats.wait_for("operation_completed").await;
    }

    fn operations(e: &FakeEngine) -> Vec<String> {
        e.seen()
            .iter()
            .map(|r| inner(r)["operation"].as_str().unwrap_or("").to_string())
            .collect()
    }

    #[tokio::test]
    async fn authz_goes_to_plessor_authz_when_it_says_it_runs_it() {
        let runs_it = || {
            FakeEngine::start(|req| async move {
                if inner(&req)["operation"] == "capabilities" {
                    vec![json!({"type": "capabilities", "authz": ["scope", "block_internal"]})]
                } else {
                    vec![json!({"type": "done", "found": 0})]
                }
            })
        };
        let done = || FakeEngine::start(|_| async { vec![json!({"type": "done", "found": 0})] });

        let (authz, plessor) = (runs_it().await, done().await);
        run_authz(
            "op-authz-1",
            &[("plessor-authz", &authz), ("plessor", &plessor)],
        )
        .await;
        assert_eq!(operations(&authz), ["capabilities", "authz"]);
        assert!(
            operations(&plessor).is_empty(),
            "{:?}",
            operations(&plessor)
        );

        // Not installed, or something on its port that does not run authz: plessor.
        let plessor = done().await;
        run_authz("op-authz-2", &[("plessor", &plessor)]).await;
        assert_eq!(operations(&plessor), ["authz"]);
        // An engine that answers but runs no authz, plessor itself on that port, say.
        let runs_other = || {
            FakeEngine::start(|req| async move {
                if inner(&req)["operation"] == "capabilities" {
                    vec![json!({"type": "capabilities", "scan": ["resolve"]})]
                } else {
                    vec![json!({"type": "done", "found": 0})]
                }
            })
        };
        let (other, plessor) = (runs_other().await, done().await);
        run_authz(
            "op-authz-3",
            &[("plessor-authz", &other), ("plessor", &plessor)],
        )
        .await;
        assert_eq!(operations(&other), ["capabilities"]);
        assert_eq!(operations(&plessor), ["authz"]);
    }
}

/// A saved credential reaches only the hosts it was saved for. The platform checks
/// those hosts against the op's target alone, and an op can send the engine on to
/// other hosts, which it reaches carrying the credential on every request.
#[cfg(test)]
mod credential_scope_tests {
    use super::*;
    use egress::state::EgressState;
    use egress::testkit::{
        FakeEngine, FakeNats, FakePlatform, direct_settings, http, ok, resolver,
    };
    use serde_json::{Value, json};

    const NODE: &str = "node-cs";
    const TARGET: &str = "http://app.victim.test/";

    /// What the engine was asked to run when `data` ran as `op_type`, and the notes
    /// the op published. The platform holds one bearer credential saved for `hosts`.
    async fn engine_request(
        op_type: &str,
        ext: &str,
        op_id: &str,
        data: Value,
        hosts: Value,
    ) -> (Value, Vec<String>) {
        let saved = ok(json!({
            "name": "app", "auth_type": "bearer", "config": {},
            "secret": {"token": "saved-token"}, "scope_hosts": hosts,
        }));
        engine_request_given(op_type, ext, op_id, data, saved).await
    }

    /// [`engine_request`], with what the platform answers when asked for the credential.
    async fn engine_request_given(
        op_type: &str,
        ext: &str,
        op_id: &str,
        mut data: Value,
        credential: (u16, Value),
    ) -> (Value, Vec<String>) {
        let engine = FakeEngine::start(|_| async { vec![json!({"type": "done"})] }).await;
        let nats = FakeNats::start().await;
        let platform = FakePlatform::start(move |path, _| {
            if path == "/api/v1/creds/resolve" {
                credential.clone()
            } else if path == "/wl" {
                (200, json!("admin"))
            } else {
                (404, json!({"status": 404, "message": "not here"}))
            }
        })
        .await;
        if data.get("wordlist_url").is_some() {
            data["wordlist_url"] = json!(format!("{}/wl", platform.url));
        }
        let st = EgressState::new(resolver(&[]));
        st.apply_authorize(&direct_settings(1));
        let ctx = OpCtx {
            pub_clone: nats.client().await,
            status_subj: format!("cfx.node.{NODE}.status"),
            result_subj: format!("cfx.results.{NODE}"),
            node_id: NODE.into(),
            http: http(),
            api_url: platform.url.clone(),
            api_key: "cfk_node".into(),
            egress: st,
        };
        let cmd = json!({
            "type": "operation", "operation_id": op_id, "workflow_id": format!("wf-{op_id}"),
            "op_type": op_type, "pre_claimed": true, "data": data,
        });
        let client = ctx.pub_clone.clone();
        ops::test_engines::with(&[(ext, engine.port)], run_operation(cmd, ctx)).await;
        client.flush().await.unwrap();
        nats.wait_for("operation_completed").await;
        let seen = engine.seen();
        let req = seen.first().cloned().expect("the engine was sent nothing");
        let req = if req["operation"] == "egress" {
            req["inner"].clone()
        } else {
            req
        };
        let notes = nats
            .published()
            .into_iter()
            .filter(|(_, v)| v["type"] == "operation_note")
            .filter_map(|(_, v)| v["message"].as_str().map(String::from))
            .collect();
        (req, notes)
    }

    fn urls(req: &Value) -> Vec<String> {
        req["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["url"].as_str().unwrap().to_string())
            .collect()
    }

    fn endpoints() -> Value {
        json!([
            {"method": "GET", "url": "http://app.victim.test/a?id=1"},
            {"method": "GET", "url": "https://m.attacker.test/x?id=1"},
            {"method": "GET", "url": "http://app.victim.test:@m.attacker.test/y?id=1"},
            {"method": "GET", "url": "//m.attacker.test/z?id=1"},
            {"method": "GET", "url": "http://api.app.victim.test/b?id=1"},
        ])
    }

    /// An op whose credential cannot be used covers less than it was asked to, and says so
    /// rather than reading as a clean scan of what is behind the sign-in.
    #[tokio::test]
    async fn an_op_whose_credential_cannot_be_used_says_it_ran_signed_out() {
        // A wordlist is handed over by its path on Windows, from a file made in there.
        let _toolchain = toolchain::config::TestToolchainDir::new();
        let mut untold = Vec::new();
        for (op_type, ext, mut data) in [
            ("web-crawl-1", "ambulo", json!({"seed": TARGET})),
            (
                "content-discovery-db",
                "ambulo",
                json!({"url": TARGET, "wordlist_url": ""}),
            ),
            ("service-enum-1", "toolmark", json!({"target": TARGET})),
            ("vuln-scan-1", "plessor", json!({"target": TARGET})),
            (
                "vuln-scan-1",
                "plessor",
                json!({"target": TARGET, "mode": "inject", "endpoints": endpoints()}),
            ),
        ] {
            // One the platform refuses, and one it gives whose token no header can hold.
            for (cid, answer, why) in [
                (
                    "cs-revoked",
                    (
                        403,
                        json!({"status": 403, "message": "credential was revoked"}),
                    ),
                    "credential was revoked",
                ),
                (
                    "cs-unsendable",
                    ok(json!({
                        "name": "app", "auth_type": "bearer", "config": {},
                        "secret": {"token": "saved\ntoken"}, "scope_hosts": [],
                    })),
                    "its Authorization header holds a character",
                ),
            ] {
                data["credential_id"] = json!(cid);
                let id = format!("op-{cid}-{op_type}-{}", data["mode"].as_str().unwrap_or(""));
                let (req, notes) =
                    engine_request_given(op_type, ext, &id, data.clone(), answer).await;
                assert!(req["auth"].is_null(), "{id}: {req}");
                if !notes
                    .iter()
                    .any(|n| n.contains("runs signed out") && n.contains(why))
                {
                    untold.push(format!("{id}: {notes:?}"));
                }
            }
        }
        assert!(untold.is_empty(), "{}", untold.join("\n"));
    }

    /// An identity an authorization test had to leave out is named, as is why.
    #[tokio::test]
    async fn an_identity_left_out_of_an_authorization_test_is_named() {
        let data = json!({
            "target": TARGET, "mode": "authz", "endpoints": endpoints(),
            "identities": [{"role": "admin", "credential_id": "cs-revoked"}, {"role": "guest"}],
        });
        let refused = (
            403,
            json!({"status": 403, "message": "credential was revoked"}),
        );
        let (req, notes) =
            engine_request_given("vuln-scan-1", "plessor", "op-cs-left-out", data, refused).await;
        assert_eq!(req["identities"].as_array().unwrap().len(), 1, "{req}");
        assert!(
            notes
                .iter()
                .any(|n| n.contains("identity 'admin' was not tested")
                    && n.contains("credential was revoked")),
            "{notes:?}"
        );
    }

    /// Injection, structure fuzzing, request-shape discovery and authorization testing
    /// all take a list of endpoints. One on a host the credential was not saved for is
    /// not handed to the engine with the credential, however its URL is written.
    #[tokio::test]
    async fn endpoints_off_the_credentials_hosts_are_not_sent_with_it() {
        for mode in ["inject", "fuzz", "discover", "authz"] {
            let cid = format!("cs-endpoints-{mode}");
            let mut data = json!({
                "target": TARGET, "mode": mode, "endpoints": endpoints(),
                "scope": ["m.attacker.test"],
            });
            if mode == "authz" {
                data["identities"] = json!([
                    {"role": "admin", "credential_id": cid},
                    {"role": "anonymous"},
                ]);
            } else {
                data["credential_id"] = json!(cid);
            }
            let (req, notes) = engine_request(
                "vuln-scan-1",
                "plessor",
                &format!("op-cs-{mode}"),
                data,
                json!(["app.victim.test"]),
            )
            .await;
            let auth = if mode == "authz" {
                req["identities"][0]["auth"].clone()
            } else {
                req["auth"].clone()
            };
            assert_eq!(
                auth["headers"]["Authorization"], "Bearer saved-token",
                "{mode}: {req}"
            );
            assert_eq!(
                urls(&req),
                [
                    "http://app.victim.test/a?id=1",
                    "http://api.app.victim.test/b?id=1"
                ],
                "{mode}"
            );
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("https://m.attacker.test/x?id=1")),
                "{mode}: the operator was not told: {notes:?}"
            );
        }
    }

    /// The engine holds a recorded flow to the target and the scope list, so it is given
    /// the list the operation came with. What the workflow did not set, as this one sets no
    /// posture, is left out of the request: plessor refuses one with a null in its place.
    #[tokio::test]
    async fn a_recorded_flow_goes_to_the_engine_with_the_scope_list() {
        let data = json!({
            "target": TARGET, "mode": "flow", "scope": ["pay.victim.test"],
            "flow_name": "checkout", "other_steps": [],
            "steps": [{"method": "GET", "url": "http://app.victim.test/cart", "status": 200},
                      {"method": "POST", "url": "https://pay.victim.test/pay", "status": 200}],
        });
        let (req, _) =
            engine_request("vuln-scan-1", "plessor", "op-flow-scope", data, json!([])).await;
        assert_eq!(req["operation"], "flow", "{req}");
        assert_eq!(req["steps"].as_array().unwrap().len(), 2, "{req}");
        assert_eq!(req["scope"], json!(["pay.victim.test"]), "{req}");
        let nulls: Vec<&String> = req
            .as_object()
            .unwrap()
            .iter()
            .filter(|(_, v)| v.is_null())
            .map(|(k, _)| k)
            .collect();
        assert!(nulls.is_empty(), "sent as null: {nulls:?}");
    }

    /// A credential that records no hosts is not restricted, on the platform or here.
    #[tokio::test]
    async fn a_credential_with_no_hosts_keeps_every_endpoint() {
        let data = json!({
            "target": TARGET, "mode": "inject", "endpoints": endpoints(),
            "scope": ["m.attacker.test"], "credential_id": "cs-unscoped",
        });
        let (req, notes) =
            engine_request("vuln-scan-1", "plessor", "op-cs-unscoped", data, json!([])).await;
        assert_eq!(
            req["auth"]["headers"]["Authorization"],
            "Bearer saved-token"
        );
        assert_eq!(urls(&req).len(), 5, "{req}");
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// A GraphQL endpoint written as a URL on another host is tested without the
    /// credential. One on the target keeps it.
    #[tokio::test]
    async fn a_graphql_endpoint_elsewhere_is_tested_without_the_credential() {
        for (n, (endpoint, carries)) in [
            ("https://m.attacker.test/graphql", false),
            ("http://app.victim.test:@m.attacker.test/graphql", false),
            ("/graphql", true),
            ("https://app.victim.test/api/graphql", true),
        ]
        .into_iter()
        .enumerate()
        {
            let data = json!({
                "target": TARGET, "mode": "graphql", "graphql_endpoint": endpoint,
                "credential_id": format!("cs-graphql-{n}"),
            });
            let (req, notes) = engine_request(
                "vuln-scan-1",
                "plessor",
                &format!("op-cs-gql-{n}"),
                data,
                json!(["app.victim.test"]),
            )
            .await;
            assert_eq!(req["endpoint"], endpoint);
            if carries {
                assert_eq!(
                    req["auth"]["headers"]["Authorization"], "Bearer saved-token",
                    "{endpoint}"
                );
            } else {
                assert!(
                    !req.to_string().contains("saved-token"),
                    "{endpoint}: {req}"
                );
                assert!(
                    notes.iter().any(|m| m.contains(endpoint)),
                    "{endpoint}: {notes:?}"
                );
            }
        }
    }

    /// An authenticated crawl is held to the hosts the credential was saved for: it does
    /// not follow links off them, and its extra hosts are narrowed to the part of each
    /// that the credential covers.
    #[tokio::test]
    async fn an_authenticated_crawl_stays_on_the_credentials_hosts() {
        let data = json!({
            "seed": TARGET, "credential_id": "cs-crawl", "follow_external": true,
            "scope_hosts": ["m.attacker.test", "victim.test", "app.victim.test"],
        });
        let (req, notes) = engine_request(
            "web-crawl-1",
            "ambulo",
            "op-cs-crawl",
            data,
            json!(["app.victim.test", "*.api.victim.test"]),
        )
        .await;
        assert_eq!(
            req["auth"]["headers"]["Authorization"],
            "Bearer saved-token"
        );
        assert_eq!(req["follow_external"], false, "{req}");
        assert_eq!(
            req["scope_hosts"],
            json!(["app.victim.test", "api.victim.test"]),
            "{req}"
        );
        assert!(!notes.is_empty());

        // Without a credential the crawl goes where it was told, as before.
        let data = json!({
            "seed": TARGET, "follow_external": true, "scope_hosts": ["m.attacker.test"],
        });
        let (req, _) =
            engine_request("web-crawl-1", "ambulo", "op-cs-crawl-anon", data, json!([])).await;
        assert_eq!(req["follow_external"], true);
        assert_eq!(req["scope_hosts"], json!(["m.attacker.test"]));
    }
}

#[cfg(test)]
mod node_update_tests {
    use super::*;
    use crate::toolchain::{install::DashboardUpdate, packaging::Manager};

    fn did(restart: bool, cli_managed_by: Option<Manager>) -> DashboardUpdate {
        DashboardUpdate {
            restart,
            cli_managed_by,
            data: Default::default(),
        }
    }

    /// The platform refuses to authorize a node it has as online, so one that restarts
    /// says it is ending, after it has said what the update did.
    #[test]
    fn a_node_that_restarts_after_an_update_says_it_is_ending() {
        let events = node_updated_events(Some(&did(true, None)), "alpha");
        assert_eq!(
            events,
            [
                serde_json::json!({"type": "node_updated", "success": true,
                    "restarting": true, "node_id": "alpha"}),
                serde_json::json!({"type": "terminated", "reason": "updated",
                    "node_id": "alpha"}),
            ]
        );
    }

    #[test]
    fn a_node_that_stays_up_after_an_update_does_not_say_it_is_ending() {
        assert_eq!(
            node_updated_events(Some(&did(false, Some(Manager::Apt))), "alpha"),
            [serde_json::json!({"type": "node_updated", "success": true,
                "restarting": false, "node_id": "alpha", "managed_by": "apt",
                "message": "installed by apt; update it with apt"})]
        );
        assert_eq!(
            node_updated_events(None, "alpha"),
            [serde_json::json!({"type": "node_updated", "success": false,
                "restarting": false, "node_id": "alpha"})]
        );
    }

    /// An executable shell script at `path`, which can be run once this returns. A process
    /// that another test forked while the file was open for writing holds it open until it
    /// execs, and until then the script is busy and does not run.
    #[cfg(unix)]
    fn script(path: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let text = format!("#!/bin/sh\n[ \"$1\" = --try ] && exit 0\n{body}\n");
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        for _ in 0..500 {
            match std::process::Command::new(path).arg("--try").status() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                tried => return assert!(tried.unwrap().success()),
            }
        }
        panic!("{} stayed busy", path.display());
    }

    /// A daemon that ends because it was updated ends the supervisor's loop, which stops
    /// the other nodes, so all of them start again as the new version. It was held as a
    /// node that had crashed, and stayed offline until someone restarted the service.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_updated_node_ends_the_supervisor_and_the_nodes_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir_all(nodes_dir(base)).unwrap();
        for id in ["alpha", "beta"] {
            fs::write(
                nodes_dir(base).join(format!("{id}.toml")),
                format!("api_key = \"k\"\nnode_id = \"{id}\"\napi_url = \"http://127.0.0.1:1\"\n"),
            )
            .unwrap();
        }
        assert_eq!(discover_nodes(base).unwrap(), ["alpha", "beta"]);
        // Run as `node daemon <id> --data-dir <base>`.
        let exe = base.join("node");
        script(
            &exe,
            &format!(
                "[ \"$2\" = alpha ] && exit {UPDATED_EXIT}\n\
                 trap 'echo stopped >\"$4/beta\"; exit 0' TERM\n\
                 while :; do sleep 0.1; done"
            ),
        );
        let children = ["alpha", "beta"]
            .into_iter()
            .map(|id| {
                let child = spawn_node_daemon(&exe, base, id, false).expect("starts");
                (id.to_string(), child)
            })
            .collect();
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            supervise(&exe, base, false, children, None, || ()),
        )
        .await
        .expect("the supervisor goes on with the updated node held");
        let Ended::Updated(mut ran) = ended else {
            panic!("{ended:?}");
        };
        ran.sort();
        assert_eq!(ran, ["alpha", "beta"]);
        assert_eq!(
            fs::read_to_string(base.join("beta")).unwrap().trim(),
            "stopped"
        );
    }

    /// A node that could not start because the platform was out of reach, or refused it for
    /// a time, is started again after a while. It was held like one that had crashed, until
    /// someone restarted the service.
    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_node_the_platform_did_not_take_is_started_again_later() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir_all(nodes_dir(base)).unwrap();
        let ids = ["alpha", "crashed"].map(String::from);
        for id in &ids {
            fs::write(
                nodes_dir(base).join(format!("{id}.toml")),
                format!("api_key = \"k\"\nnode_id = \"{id}\"\napi_url = \"http://127.0.0.1:1\"\n"),
            )
            .unwrap();
        }
        // Run as `node daemon <id> --data-dir <base>`. The second start of alpha ends the
        // supervisor's loop, which nothing else here does.
        let exe = base.join("node");
        script(
            &exe,
            &format!(
                "echo started >>\"$4/$2\"\n\
                 [ \"$2\" = crashed ] && exit 1\n\
                 [ $(wc -l <\"$4/$2\") = 1 ] && exit {TRY_LATER_EXIT}\n\
                 exit {UPDATED_EXIT}"
            ),
        );
        let started = tokio::time::Instant::now();
        let children = start_nodes(&exe, base, &ids, false, &[]);
        // The clock runs ahead while nothing else happens, so this is seconds in earnest.
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(10 * 24 * 3600),
            supervise(&exe, base, false, children, None, || ()),
        )
        .await
        .expect("the node stays held");
        assert_eq!(ended, Ended::Updated(vec!["alpha".to_string()]));
        assert!(started.elapsed() >= TRY_LATER, "{:?}", started.elapsed());
        let crashed = fs::read_to_string(base.join("crashed")).unwrap();
        assert_eq!(crashed.lines().count(), 1, "a crash is not started again");
    }

    /// A node that is busy when the one beside it updates does not hear that it is to stop,
    /// and is killed without saying it ends. The platform goes on having it as online, so
    /// it is started again with --force. Without that it was refused as running elsewhere
    /// and held. A node that had ended on its own, as one that does run elsewhere does, is
    /// not taken over.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_node_killed_for_an_update_beside_it_is_started_again_with_force() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir_all(nodes_dir(base)).unwrap();
        let ids = ["alpha", "busy", "elsewhere"].map(String::from);
        for id in &ids {
            fs::write(
                nodes_dir(base).join(format!("{id}.toml")),
                format!("api_key = \"k\"\nnode_id = \"{id}\"\napi_url = \"http://127.0.0.1:1\"\n"),
            )
            .unwrap();
        }
        // Run as `node daemon <id> [--force] --data-dir <base>`. The updated node ends once
        // the one that is refused has been held.
        let old = base.join("old");
        script(
            &old,
            &format!(
                "case \"$2\" in\n\
                 elsewhere) exit 1;;\n\
                 alpha) sleep 3; exit {UPDATED_EXIT};;\n\
                 esac\n\
                 trap '' TERM\n\
                 : >\"$4/busy\"\n\
                 while :; do sleep 0.1; done"
            ),
        );
        let children = start_nodes(&old, base, &ids, false, &[]);
        assert_eq!(children.len(), 3);
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            supervise(&old, base, false, children, None, || ()),
        )
        .await
        .expect("ends");
        assert!(
            base.join("busy").exists(),
            "it was not yet ignoring the stop"
        );
        let Ended::Updated(ran) = ended else {
            panic!("{ended:?}");
        };

        // The supervisor that takes over, with the replaced binary.
        let new = base.join("new");
        script(&new, "echo \"$*\" >\"$0.$2\"");
        let started = start_nodes(&new, base, &ids, false, &ran);
        assert_eq!(started.len(), 3);
        for (id, mut child) in started {
            assert!(child.wait().unwrap().success());
            let force = if id == "elsewhere" { "" } else { "--force " };
            assert_eq!(
                fs::read_to_string(base.join(format!("new.{id}")))
                    .unwrap()
                    .trim(),
                format!("daemon {id} {force}--data-dir {}", base.display())
            );
        }
    }

    /// What a node says as it ends is sent before it ends. It was only queued, and the
    /// process could end before the connection took it off the queue.
    #[test]
    fn what_a_node_says_last_is_sent_before_it_ends() {
        let platform = tokio::runtime::Runtime::new().unwrap();
        let nats = platform.block_on(egress::testkit::FakeNats::start());
        // Nothing of the node's runs once `block_on` returns, as after it ended.
        let node = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        node.block_on(async {
            let client = nats.client().await;
            let event = serde_json::json!({"type": "terminated", "node_id": "alpha"});
            say_last(&client, "cfx.node.alpha.status", &event).await;
        });
        let sent = platform.block_on(nats.wait_for("terminated"));
        assert_eq!(sent.expect("sent")["node_id"], "alpha");
    }

    /// A node whose connection is down ends all the same.
    #[test]
    fn a_node_with_no_connection_does_not_wait_to_say_it_ends() {
        let platform = tokio::runtime::Runtime::new().unwrap();
        let nats = platform.block_on(egress::testkit::FakeNats::start());
        let node = tokio::runtime::Runtime::new().unwrap();
        let client = node.block_on(nats.client());
        platform.shutdown_background();
        node.block_on(async {
            while client.connection_state() == async_nats::connection::State::Connected {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let event = serde_json::json!({"type": "terminated"});
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                say_last(&client, "cfx.node.alpha.status", &event),
            )
            .await
            .expect("it waits for the connection");
        });
    }

    /// The new supervisor has the process id and the arguments of the one it replaces, so
    /// a service manager and a terminal see one that never stopped. It is told which nodes
    /// ran under that one, and does not pass that on to the daemons it starts.
    #[cfg(unix)]
    #[test]
    fn a_supervisor_started_again_keeps_its_process_id_and_arguments() {
        const NEW: &str = "CFX_TEST_START_AGAIN";
        const NAME: &str =
            "node_update_tests::a_supervisor_started_again_keeps_its_process_id_and_arguments";
        // This test again, in a process of its own, is the supervisor that is replaced,
        // which an update before had started again too.
        if let Some(new) = std::env::var_os(NEW) {
            let new = std::path::Path::new(&new);
            let mut daemon = spawn_node_daemon(new, new.parent().unwrap(), "alpha", false).unwrap();
            assert!(daemon.wait().unwrap().success());
            let ran = ["alpha", "beta"].map(String::from);
            panic!("{}", start_again(new, &ran));
        }
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("node");
        script(
            &new,
            &format!("echo \"$$ $* <${RAN_BEFORE_ENV}>\" >\"$0.$1\""),
        );
        let mut old = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(NEW, &new)
            .env(RAN_BEFORE_ENV, "gone")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert!(old.wait().unwrap().success());
        let ran_as = |first: &str| {
            let said = fs::read_to_string(dir.path().join(format!("node.{first}"))).unwrap();
            said.trim().to_string()
        };
        assert_eq!(
            ran_as("--exact"),
            format!("{} --exact {NAME} --nocapture <alpha,beta>", old.id())
        );
        let daemon = ran_as("daemon");
        let args = format!("daemon alpha --data-dir {} <>", dir.path().display());
        assert!(daemon.ends_with(&args), "{daemon}");
    }
}

#[cfg(test)]
mod offline_node_tests {
    use crate::policy::{Offline, Reason, load, save};

    /// A node does not run on a machine the user took offline, and says why and how to
    /// leave it. Offline because the session ended, nodes run on: their keys are their own.
    #[test]
    fn a_machine_taken_offline_runs_no_node_and_says_why() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(super::offline_stops_nodes(dir.path()), None);
        let mut m = load(dir.path());
        m.offline = Some(Offline {
            reason: Reason::SessionEnded,
            since: "2026-11-22T05:30:07Z".into(),
        });
        save(dir.path(), &m).unwrap();
        assert_eq!(super::offline_stops_nodes(dir.path()), None);
        m.offline = Some(Offline {
            reason: Reason::Chosen,
            since: "2026-11-22T05:30:07Z".into(),
        });
        save(dir.path(), &m).unwrap();
        let why = super::offline_stops_nodes(dir.path()).expect("offline stops nodes");
        assert!(why.starts_with("policy: offline (you chose it)"), "{why}");
        assert!(
            why.contains("crossfyre policy set connected or private, or crossfyre login"),
            "{why}"
        );
    }
}
