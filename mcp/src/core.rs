//! The server's state, and the one path every tool call takes through it.
//!
//! Every call goes through [`Mcp::call`], which applies the call limit, dispatches,
//! and writes exactly one audit line whatever happened: when it returns, or, for a
//! call still open when the server stops, from [`Mcp::shutdown`]. Every request to a target
//! needs a [`Clearance`], and the only way to get one is [`Mcp::precheck`] followed
//! by [`Mcp::confirm`] (or [`Mcp::clear_hop`] for a redirect). The functions that
//! send take a `&Clearance`, so a tool that skipped the guard would not compile.

use crate::audit::{Audit, now_rfc3339};
use crate::budget::{Budget, Scanned, Spent};
use crate::confirm::{Confirmations, WriteAsk};
use crate::engine::{EngineConn, EngineWriter, Support};
use crate::guard::{self, AddrRefusal, Dest, Resolver};
use crate::jobs::{self, JobMeta};
use crate::limits::{CallBucket, HostPacer};
use crate::peer::ClientPeer;
use crate::scope_file::LoadedScope;
use crate::{EngineInfo, WorkbenchMode};
use crate::{redact, untrusted};
use cfx_scope::{Guard, Point};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// A scan running longer than this is stopped and marked failed.
pub(crate) const SCAN_TIME_LIMIT: Duration = Duration::from_secs(120 * 60);

/// Why a call did not do what it was asked. The string forms are the `reason` codes
/// a client and the audit log see.
///
/// One list for every backend, so a code means one thing whichever backend refused.
/// The Cloud backend's codes are here before that backend is, which is why nothing
/// builds them yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    NoScope,
    OutOfScope,
    PrivateAddress,
    MetadataAddress,
    Unresolvable,
    RedirectOutOfScope,
    WritesNotAllowed,
    NotConfirmed,
    Declined,
    RateLimited,
    ScanLimit,
    /// The scope file's request budget is spent, ever or for this hour.
    BudgetSpent,
    /// The scope file sets a request budget and its count could not be kept.
    BudgetUnavailable,
    /// The scope file sets request headers, and what would send the requests cannot be
    /// given them.
    HeadersUnavailable,
    AuditUnavailable,
    EngineUnavailable,
    EngineError,
    RequestFailed,
    InvalidArguments,
    UnknownTool,
    NotFound,
    /// A finding that cannot be sent again as it was kept: no proof, or a proof that needs
    /// what was not given.
    NotVerifiable,
    OtherProcess,
    Cancelled,
    /// No Workbench with Agent access on answers, or the backend is off.
    WorkbenchUnavailable,
    /// The open project's scope refused the destination.
    #[allow(dead_code)]
    WorkbenchOutOfScope,
    /// A handle or cursor names a project that is no longer the open one.
    #[allow(dead_code)]
    ProjectChanged,
    /// The Workbench answered with an error of its own.
    #[allow(dead_code)]
    WorkbenchError,
    #[allow(dead_code)]
    CloudUnavailable,
    #[allow(dead_code)]
    CloudKeyRejected,
    #[allow(dead_code)]
    PermissionDenied,
    #[allow(dead_code)]
    OutOfLocalScope,
    #[allow(dead_code)]
    ApprovalDenied,
    #[allow(dead_code)]
    ApprovalExpired,
    #[allow(dead_code)]
    ApprovalRequired,
    /// The platform's own reason code, passed on as it was sent.
    #[allow(dead_code)]
    CloudRefused(&'static str),
    /// This machine's policy is private, and the call would carry a target.
    PolicyPrivate,
    /// This machine is offline, and the call would contact Crossfyre.
    PolicyOffline,
}

impl Reason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Reason::NoScope => "no_scope",
            Reason::OutOfScope => "out_of_scope",
            Reason::PrivateAddress => "private_address",
            Reason::MetadataAddress => "metadata_address",
            Reason::Unresolvable => "unresolvable",
            Reason::RedirectOutOfScope => "redirect_out_of_scope",
            Reason::WritesNotAllowed => "writes_not_allowed",
            Reason::NotConfirmed => "not_confirmed",
            Reason::Declined => "declined",
            Reason::RateLimited => "rate_limited",
            Reason::ScanLimit => "scan_limit",
            Reason::BudgetSpent => "budget_spent",
            Reason::BudgetUnavailable => "budget_unavailable",
            Reason::HeadersUnavailable => "headers_unavailable",
            Reason::AuditUnavailable => "audit_unavailable",
            Reason::EngineUnavailable => "engine_unavailable",
            Reason::EngineError => "engine_error",
            Reason::RequestFailed => "request_failed",
            Reason::InvalidArguments => "invalid_arguments",
            Reason::UnknownTool => "unknown_tool",
            Reason::NotFound => "not_found",
            Reason::NotVerifiable => "not_verifiable",
            Reason::OtherProcess => "other_process",
            Reason::Cancelled => "cancelled",
            Reason::WorkbenchUnavailable => "workbench_unavailable",
            Reason::WorkbenchOutOfScope => "workbench_out_of_scope",
            Reason::ProjectChanged => "project_changed",
            Reason::WorkbenchError => "workbench_error",
            Reason::CloudUnavailable => "cloud_unavailable",
            Reason::CloudKeyRejected => "cloud_key_rejected",
            Reason::PermissionDenied => "permission_denied",
            Reason::OutOfLocalScope => "out_of_local_scope",
            Reason::ApprovalDenied => "approval_denied",
            Reason::ApprovalExpired => "approval_expired",
            Reason::ApprovalRequired => "approval_required",
            Reason::CloudRefused(code) => code,
            Reason::PolicyPrivate => "policy_private",
            Reason::PolicyOffline => "policy_offline",
        }
    }

    /// The audit's `decision`: refused by policy, failed, or cancelled.
    fn decision(self) -> &'static str {
        match self {
            Reason::Cancelled => "cancelled",
            Reason::InvalidArguments
            | Reason::UnknownTool
            | Reason::EngineUnavailable
            | Reason::EngineError
            | Reason::RequestFailed
            | Reason::NotFound
            | Reason::WorkbenchUnavailable
            | Reason::ProjectChanged
            | Reason::WorkbenchError
            | Reason::CloudUnavailable => "error",
            _ => "refused",
        }
    }
}

/// A destination that was not reached, and the check that stopped it.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct RefusedDest {
    pub host: String,
    pub port: u16,
    pub at: &'static str,
}

#[derive(Debug, Clone)]
pub(crate) struct Refusal {
    pub reason: Reason,
    pub message: String,
    pub refused: Vec<RefusedDest>,
    /// Extra fields for the client, such as `retry_after_seconds`.
    pub detail: Option<Value>,
}

impl Refusal {
    pub(crate) fn new(reason: Reason, message: impl Into<String>) -> Self {
        Refusal {
            reason,
            message: message.into(),
            refused: Vec::new(),
            detail: None,
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Refusal::new(Reason::InvalidArguments, message)
    }

    pub(crate) fn with_refused(mut self, refused: Vec<RefusedDest>) -> Self {
        self.refused = refused;
        self
    }

    pub(crate) fn with_detail(mut self, detail: Value) -> Self {
        self.detail = Some(detail);
        self
    }
}

/// A tool's successful answer, before it is turned into a result.
pub(crate) struct Done {
    pub value: Value,
    /// One line the server wrote, placed above the untrusted sentence.
    pub summary: String,
}

/// What a call records beyond its outcome.
#[derive(Default)]
pub(crate) struct CallNote {
    pub confirmation: Option<&'static str>,
    pub scan_id: Option<String>,
    pub result: Option<Value>,
    /// Refusals inside a call that otherwise succeeded, such as a redirect hop.
    pub refused: Vec<RefusedDest>,
    /// The Workbench a call went to: `{pid, project_uid}`.
    pub workbench: Option<Value>,
    /// This call's number in the session, as its audit line has it.
    pub seq: u64,
    /// Where the scan id is also kept for a line written at shutdown.
    scan_slot: Option<Arc<Mutex<Option<String>>>>,
    /// What the call did on the Cloud, when it went there.
    pub cloud: Option<crate::cloud::CloudNote>,
    /// Where [`CallNote::cloud`] is also kept for a line written at shutdown.
    cloud_slot: Option<CloudSlot>,
}

type CloudSlot = Arc<Mutex<Option<crate::cloud::CloudNote>>>;

impl CallNote {
    pub(crate) fn set_scan(&mut self, id: String) {
        if let Some(Ok(mut slot)) = self.scan_slot.as_ref().map(|s| s.lock()) {
            *slot = Some(id.clone());
        }
        self.scan_id = Some(id);
    }

    /// Copy [`CallNote::cloud`] where a line written at shutdown finds it. Called
    /// whenever it changes before the call waits on something.
    pub(crate) fn share_cloud(&self) {
        if let Some(Ok(mut slot)) = self.cloud_slot.as_ref().map(|s| s.lock()) {
            slot.clone_from(&self.cloud);
        }
    }
}

/// A call that has started and has not written its audit line yet.
struct OpenCall {
    tool: String,
    client: String,
    args: Value,
    started: Instant,
    scan_id: Arc<Mutex<Option<String>>>,
    cloud: CloudSlot,
}

/// What the protocol layer sends back.
#[derive(Debug, Clone)]
pub(crate) struct ToolResult {
    pub structured: Option<Value>,
    pub text: String,
    pub is_error: bool,
}

pub(crate) enum CallOutput {
    Result(ToolResult),
    /// A protocol-level error, for a tool name the server does not have.
    InvalidParams(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Intent {
    Read,
    /// Can change or destroy data on the target.
    Write,
}

/// One destination that passed the checks, and the addresses it may be dialled at.
#[derive(Debug, Clone)]
pub(crate) struct Cleared {
    pub dest: Dest,
    pub addrs: Vec<SocketAddr>,
}

/// Passed scope, address, intent, limits and audit health; not yet confirmed.
pub(crate) struct Pending {
    cleared: Vec<Cleared>,
    /// The requests counted against the budget once the person has confirmed.
    charge: Vec<(String, u16)>,
}

impl Pending {
    /// The destinations that passed, in the order they were asked for.
    pub(crate) fn cleared(&self) -> &[Cleared] {
        &self.cleared
    }
}

/// How many names a list has looked up at once.
const LOOKUPS_AT_ONCE: usize = 16;

/// Permission to send to these destinations. Only this module can make one.
pub(crate) struct Clearance {
    pub cleared: Vec<Cleared>,
    _seal: (),
}

impl Clearance {
    /// Each cleared name with the address it is to be dialled at, as the engines read
    /// it: `[["app.example.com", "203.0.113.7:443"], ...]`. The same address
    /// `send_http_request` connects to. An address literal needs no pin.
    pub(crate) fn pins(&self) -> Value {
        Value::Array(
            self.cleared
                .iter()
                .filter(|c| c.dest.ip.is_none())
                .filter_map(|c| c.addrs.first().map(|a| json!([c.dest.host, a.to_string()])))
                .collect(),
        )
    }

    /// Whether an engine is asked to refuse internal addresses on its connections:
    /// whenever the file does not allow them, unless a destination is an internal
    /// address the file lists by itself, which the filter would refuse too.
    pub(crate) fn block_internal(&self, allow_private: bool) -> bool {
        !allow_private
            && !self.cleared.iter().any(|c| {
                c.dest
                    .ip
                    .is_some_and(|ip| transport::guard::is_internal(&ip))
            })
    }
}

pub(crate) struct TrafficRequest<'a> {
    pub tool: &'a str,
    pub dests: Vec<Dest>,
    pub intent: Intent,
    pub point: Point,
    /// Hold to the per-destination pace.
    pub pace: bool,
    /// How many requests to each destination count against the budget here. None of a
    /// scan's do, which its engine keeps on the scan's row: it only needs some left.
    pub requests: usize,
    /// Check the scan caps.
    pub scan_start: bool,
}

/// What `status` shows and the engines are reached by.
pub(crate) struct Settings {
    pub version: String,
    pub redact: bool,
    pub engines: Vec<EngineInfo>,
    pub postgres_port: Option<u16>,
    pub workbench: WorkbenchMode,
    /// Where a running Workbench writes its endpoint file. Never from a tool argument.
    pub workbench_dir: Option<PathBuf>,
    /// The CLI's data directory, holding this machine's policy.toml.
    pub policy_dir: PathBuf,
    pub call_burst: u32,
    pub calls_per_minute: u32,
    /// The OAST server the oast tools register with, as plessor is told of it. None
    /// leaves them refusing.
    pub oast: Option<crate::oast::Endpoint>,
}

/// A scan's live state, as the pump publishes it.
#[derive(Debug, Clone)]
pub(crate) struct Snap {
    pub status: String,
    pub done: u64,
    pub total: u64,
}

/// A scan this process started and is still reading.
pub(crate) struct RunningJob {
    pub id: String,
    pub cancellable: bool,
    pub meta: Mutex<JobMeta>,
    pub writer: tokio::sync::Mutex<Option<EngineWriter>>,
    pub snap: watch::Receiver<Snap>,
    pub pump: Mutex<Option<JoinHandle<()>>>,
    pub cancel_requested: AtomicBool,
}

/// The scans a process cancelled, by id: its engine keeps each as stopped, and what is
/// said of the cancel is kept here.
pub(crate) type CancelledSet = Arc<Mutex<HashMap<String, Cancelled>>>;

/// What this process said of a scan it cancelled.
#[derive(Debug, Clone, Default)]
pub(crate) struct Cancelled {
    /// `stopped` when the engine confirmed it stopped, `requested` when it could not.
    pub how: Option<&'static str>,
    /// Why, when something other than a client asked.
    pub why: Option<String>,
}

pub(crate) type RunningMap = Arc<Mutex<HashMap<String, Arc<RunningJob>>>>;

/// What the client was last given as its tool list. One record for every backend, so a
/// change is announced once whichever backend made it and whichever noticed it first.
#[derive(Default)]
struct Told {
    /// The listing the client holds, as far as the server knows. `None` until a backend
    /// has settled or the client has read the list.
    given: Option<crate::tools::Backends>,
    /// The client has read `tools/list` itself, so `given` is what it read or was told
    /// of since.
    listed: bool,
    /// When the client was last told the list changed.
    at: Option<Instant>,
}

pub(crate) struct Mcp {
    pub settings: Settings,
    pub dir: PathBuf,
    pub scope: LoadedScope,
    pub guard: Arc<Guard>,
    pub audit: Audit,
    pub calls: CallBucket,
    pub pacer: HostPacer,
    /// The requests counted against the scope file's budget, when it sets one.
    pub budget: Budget,
    pub confirms: Confirmations,
    pub resolver: Arc<dyn Resolver>,
    pub session: String,
    seq: AtomicU64,
    pub running: RunningMap,
    /// The scans this process cancelled, which their engines keep as stopped, as a scan
    /// that went away is kept too: these are said to be cancelled, the rest interrupted.
    pub cancelled: CancelledSet,
    /// Held from the final cap check to the scan being kept, so two calls cannot both
    /// take the last slot.
    pub scan_start: tokio::sync::Mutex<()>,
    pub polls: Mutex<HashMap<String, u32>>,
    /// The running Workbenches this server is connected to.
    pub workbench: Arc<crate::workbench::Registry>,
    /// Calls that have not written their audit line, by `seq`. Whichever of the call
    /// and the shutdown takes an entry out writes the line, so it is written once.
    open_calls: Mutex<HashMap<u64, OpenCall>>,
    /// A Cloud workspace, when a key is set up.
    pub cloud: crate::cloud::Slot,
    told: Mutex<Told>,
    /// The masked site map last read, which a call that pages on with its cursor reuses.
    pub site_map: Mutex<Option<crate::tools::workbench::MaskedMap>>,
    /// The callback addresses handed out for tests done by hand, kept across restarts.
    pub oast: crate::oast::Hand,
}

impl Mcp {
    pub(crate) fn new(
        settings: Settings,
        dir: PathBuf,
        scope: LoadedScope,
        audit: Audit,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        let guard = scope.guard();
        let pacer = HostPacer::new(scope.requests_per_second_per_host);
        let budget = Budget::new(&dir, scope.max_requests_total, scope.max_requests_per_hour);
        let calls = CallBucket::new(settings.call_burst, settings.calls_per_minute);
        // With the backend off no Workbench is looked for at all.
        let workbench = crate::workbench::Registry::new(
            match settings.workbench {
                WorkbenchMode::Off => None,
                _ => settings.workbench_dir.clone(),
            },
            settings.version.clone(),
        );
        let oast = crate::oast::Hand::open(&dir, settings.oast.clone());
        Mcp {
            oast,
            workbench,
            settings,
            dir,
            guard,
            audit,
            calls,
            pacer,
            budget,
            confirms: Confirmations::new(),
            resolver,
            session: jobs::new_id("m"),
            seq: AtomicU64::new(0),
            running: Arc::new(Mutex::new(HashMap::new())),
            cancelled: Arc::new(Mutex::new(HashMap::new())),
            scan_start: tokio::sync::Mutex::new(()),
            polls: Mutex::new(HashMap::new()),
            open_calls: Mutex::new(HashMap::new()),
            cloud: crate::cloud::Slot::None,
            told: Mutex::new(Told::default()),
            site_map: Mutex::new(None),
            scope,
        }
    }

    /// This machine's policy now, and the policy this run is under. Read on every call,
    /// so a `crossfyre policy set` holds from the next one.
    pub(crate) fn policy(&self) -> (cfx_policy::Machine, cfx_policy::InForce) {
        let machine = cfx_policy::read(&self.settings.policy_dir);
        let run = cfx_policy::in_force_now(&machine);
        (machine, run)
    }

    /// The listing for an answer to `tools/list`, recorded as what the client now holds.
    pub(crate) fn list_for_client(&self) -> crate::tools::Backends {
        let Ok(mut t) = self.told.lock() else {
            return self.backends();
        };
        let now = self.backends();
        t.given = Some(now.clone());
        t.listed = true;
        now
    }

    /// Take the listing as it stands as the one the client starts from, unless the client
    /// has read a list already. A backend calls this once it has settled at start, so
    /// what it found then is not announced as a change.
    pub(crate) fn listing_settled(&self) {
        if let Ok(mut t) = self.told.lock()
            && !t.listed
        {
            t.given = Some(self.backends());
        }
    }

    /// The listing is no longer what the client was last given or told of.
    pub(crate) fn listing_moved(&self) -> bool {
        self.told
            .lock()
            .map(|t| t.given.as_ref().is_some_and(|g| *g != self.backends()))
            .unwrap_or(false)
    }

    /// When the client was last told its list changed.
    pub(crate) fn last_told(&self) -> Option<Instant> {
        self.told.lock().ok().and_then(|t| t.at)
    }

    /// Record the listing as announced when it is not what the client holds. True means
    /// the caller sends `notifications/tools/list_changed`: only one caller is given true
    /// for a change, so the client hears of it once.
    pub(crate) fn listing_to_announce(&self) -> bool {
        let Ok(mut t) = self.told.lock() else {
            return false;
        };
        let now = self.backends();
        match t.given.replace(now.clone()) {
            Some(was) if was != now => {
                t.at = Some(Instant::now());
                true
            }
            _ => false,
        }
    }

    /// What the tool list holds besides the local engines' tools, now.
    pub(crate) fn backends(&self) -> crate::tools::Backends {
        use crate::tools::WORKBENCH_NAMES;
        crate::tools::Backends {
            workbench: match self.settings.workbench {
                WorkbenchMode::Off => None,
                WorkbenchMode::Always => Some(WORKBENCH_NAMES.to_vec()),
                WorkbenchMode::Auto => Some(self.workbench.listed()),
            },
            cloud: crate::cloud::listing(&self.cloud),
        }
    }

    pub(crate) fn engine(&self, name: &str) -> Result<&EngineInfo, Refusal> {
        self.settings
            .engines
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| {
                Refusal::new(
                    Reason::EngineUnavailable,
                    format!("{name} is not an engine this crossfyre knows about"),
                )
            })
    }

    /// Ask the engine whether it honours `options` for `operation`, before anything
    /// is sent that it might run without them, and which pacing it runs, when it says.
    pub(crate) async fn require(
        &self,
        conn: &mut EngineConn,
        name: &str,
        port: u16,
        operation: &str,
        options: &[&str],
    ) -> Result<Option<String>, Refusal> {
        match conn.supports(operation, options).await {
            Support::Yes { pacing } => Ok(pacing),
            Support::Old => Err(Refusal::new(
                Reason::EngineUnavailable,
                format!(
                    "{name} on 127.0.0.1:{port} is older than crossfyre mcp needs: it cannot be \
                     told to dial only the addresses this server checked, {}, so nothing was \
                     sent. Update it with `crossfyre extension update {name}`, restart it with \
                     `crossfyre extension restart {name}`, and call again.",
                    if options.contains(&"verify_certs") {
                        "to leave redirects alone, or to check certificates before it sends a \
                         captured session"
                    } else {
                        "or to leave redirects alone"
                    }
                ),
            )),
            Support::Failed(why) => Err(Refusal::new(
                Reason::EngineUnavailable,
                format!(
                    "{name} on 127.0.0.1:{port} did not answer as an engine daemon ({}), so \
                     nothing was sent. If CFX_DAEMON_TOKEN is set for the daemons, the MCP \
                     server needs it too; otherwise restart it with `crossfyre extension restart \
                     {name}`.",
                    untrusted::clean(&why, 200)
                ),
            )),
        }
    }

    pub(crate) fn engine_down(&self, name: &str, port: u16) -> Refusal {
        Refusal::new(
            Reason::EngineUnavailable,
            format!(
                "{name} is not listening on 127.0.0.1:{port}, so nothing was sent. Start it with \
                 `crossfyre extension start {name}` (or install it with `crossfyre extension \
                 install {name}`) and call again."
            ),
        )
    }

    // -----------------------------------------------------------------------
    // The call path

    pub(crate) async fn call(
        &self,
        tool: &str,
        args: Value,
        peer: &dyn ClientPeer,
        ct: CancellationToken,
    ) -> CallOutput {
        // The masks this server makes are counted as it makes them, so a note on what was
        // hidden counts none a target wrote itself.
        redact::counting(self.answer(tool, args, peer, ct)).await
    }

    async fn answer(
        &self,
        tool: &str,
        args: Value,
        peer: &dyn ClientPeer,
        ct: CancellationToken,
    ) -> CallOutput {
        let started = Instant::now();
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let client = untrusted::clean(&peer.label(), 64);
        let audit_args = redact::audit_args(tool, &args);
        let scan_slot = Arc::new(Mutex::new(None));
        let cloud_slot: CloudSlot = Arc::new(Mutex::new(None));
        if let Ok(mut open) = self.open_calls.lock() {
            open.insert(
                seq,
                OpenCall {
                    tool: untrusted::clean(tool, 64),
                    client: client.clone(),
                    args: audit_args.clone(),
                    started,
                    scan_id: Arc::clone(&scan_slot),
                    cloud: Arc::clone(&cloud_slot),
                },
            );
        }
        let mut note = CallNote {
            scan_slot: Some(scan_slot),
            cloud_slot: Some(cloud_slot),
            seq,
            ..Default::default()
        };
        // A name that is not a tool is the same answer however busy the server is.
        let outcome = if !crate::tools::known(tool, &self.backends()) {
            crate::tools::Dispatched::Unknown
        } else {
            match self.calls.take() {
                Err(retry) => crate::tools::Dispatched::Refused(
                    Refusal::new(
                        Reason::RateLimited,
                        format!(
                            "Too many calls: this server takes {} a minute, in bursts of up to \
                             {}. Try again in {retry} s.",
                            self.settings.calls_per_minute, self.settings.call_burst
                        ),
                    )
                    .with_detail(json!({"retry_after_seconds": retry})),
                ),
                Ok(()) => crate::tools::dispatch(self, tool, &args, peer, &ct, &mut note).await,
            }
        };

        let (decision, reason, message, mut refused) = match &outcome {
            crate::tools::Dispatched::Done(_) => ("ok", None, None, Vec::new()),
            crate::tools::Dispatched::Refused(r) => (
                r.reason.decision(),
                Some(r.reason.as_str()),
                Some(redact::audit_text(&r.message)),
                r.refused.clone(),
            ),
            crate::tools::Dispatched::Unknown => (
                "error",
                Some(Reason::UnknownTool.as_str()),
                Some("unknown tool".to_string()),
                Vec::new(),
            ),
        };
        refused.extend(note.refused.iter().cloned());
        // Gone already when the server stopped while this call was open, and the
        // shutdown wrote its line.
        let still_open = self
            .open_calls
            .lock()
            .map(|mut open| open.remove(&seq).is_some())
            .unwrap_or(true);
        if still_open {
            let mut line = json!({
                "ts": now_rfc3339(),
                "event": "call",
                "session": self.session,
                "seq": seq,
                "pid": std::process::id(),
                "client": client,
                "tool": untrusted::clean(tool, 64),
                "args": audit_args,
                "scope_sha256": self.scope.sha256,
                "decision": decision,
                "reason": reason,
                "message": message,
                "refused": refused,
                "confirmation": note.confirmation,
                "scan_id": note.scan_id,
                "result": note.result,
                "workbench": note.workbench,
                "duration_ms": started.elapsed().as_millis() as u64,
            });
            crate::cloud::audit_fields(self, &note, &mut line);
            self.audit.write(line);
        }

        match outcome {
            crate::tools::Dispatched::Done(mut d) => {
                redact::add_note(&mut d.value, self.settings.redact);
                let text = untrusted::mirror(&d.summary, &d.value);
                CallOutput::Result(ToolResult {
                    structured: Some(d.value),
                    text,
                    is_error: false,
                })
            }
            crate::tools::Dispatched::Refused(r) => {
                CallOutput::Result(refusal_result(&r, self.settings.redact))
            }
            crate::tools::Dispatched::Unknown => {
                CallOutput::InvalidParams(format!("unknown tool: {}", untrusted::clean(tool, 64)))
            }
        }
    }

    /// The line for a `tools/call` the protocol layer could not read: arguments that
    /// are not an object, or no tool name. It never reaches [`Mcp::call`], and is
    /// still a call.
    pub(crate) fn record_unreadable_call(&self, client: &str, params: Option<&Value>) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let tool = params
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(|n| untrusted::clean(n, 64));
        let args = params
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or(Value::Null);
        self.audit.write(json!({
            "ts": now_rfc3339(),
            "event": "call",
            "session": self.session,
            "seq": seq,
            "pid": std::process::id(),
            "client": untrusted::clean(client, 64),
            "tool": tool,
            "args": redact::audit_args(tool.as_deref().unwrap_or(""), &args),
            "scope_sha256": self.scope.sha256,
            "decision": Reason::InvalidArguments.decision(),
            "reason": Reason::InvalidArguments.as_str(),
            "message": "the tools/call parameters could not be read",
            "refused": [],
            "confirmation": null,
            "scan_id": null,
            "result": null,
            "duration_ms": 0,
        }));
    }

    pub(crate) fn audit_event(&self, event: &str, extra: Value) {
        let mut line = json!({
            "ts": now_rfc3339(),
            "event": event,
            "session": self.session,
            "pid": std::process::id(),
            "version": self.settings.version,
            "scope_path": self.scope.path.display().to_string(),
            "scope_sha256": self.scope.sha256,
            "scope_state": self.scope.state.as_str(),
        });
        if let (Some(o), Some(e)) = (line.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                o.insert(k.clone(), v.clone());
            }
        }
        self.audit.write(line);
    }

    // -----------------------------------------------------------------------
    // The guard

    pub(crate) fn no_scope(&self) -> Refusal {
        Refusal::new(
            Reason::NoScope,
            format!(
                "No scope: nothing was sent. The scope file {} is missing or lists no \
                 destinations. Only the person authorised to test the targets should write it \
                 (call get_scope for an example), and the MCP server has to be restarted to \
                 read it.",
                self.scope.path.display()
            ),
        )
    }

    fn address_refusal(&self, d: &Dest, e: AddrRefusal, at: &'static str) -> Refusal {
        let host = untrusted::clean(&d.host, 200);
        let refused = vec![RefusedDest {
            host: host.clone(),
            port: d.port,
            at,
        }];
        // The addresses are not named: which internal address a name points at is
        // worth something to whoever is mapping a network.
        let r = match e {
            AddrRefusal::Excluded(by) => Refusal::new(
                if at == "redirect_hop" {
                    Reason::RedirectOutOfScope
                } else {
                    Reason::OutOfScope
                },
                format!(
                    "Out of scope: {host}:{} resolves to an address the scope file {} excludes \
                     (excluded by {by}) and to none that may be reached, so nothing was sent.",
                    d.port,
                    self.scope.path.display()
                ),
            ),
            AddrRefusal::Private => Refusal::new(
                Reason::PrivateAddress,
                format!(
                    "The host {host}:{} resolves only to private, loopback or link-local \
                     addresses, so nothing was sent. A name reaches such an address only when \
                     the scope file sets allow_private = true or lists the address itself.",
                    d.port
                ),
            ),
            AddrRefusal::Metadata => Refusal::new(
                Reason::MetadataAddress,
                format!(
                    "The host {host}:{} resolves to a cloud metadata address, so nothing was \
                     sent. That is refused even with allow_private unless the scope file lists \
                     the address itself.",
                    d.port
                ),
            ),
            AddrRefusal::Unresolvable(why) => Refusal::new(
                Reason::Unresolvable,
                format!(
                    "{host} could not be resolved ({}), so nothing was sent.",
                    untrusted::clean(&why, 200)
                ),
            ),
        };
        r.with_refused(refused)
    }

    /// Scope, address, intent, limits and audit health, in that order. Nothing is sent
    /// to a target or an engine before this returns `Ok`.
    pub(crate) async fn precheck(&self, req: TrafficRequest<'_>) -> Result<Pending, Refusal> {
        self.check(req, false).await.map(|(pending, _)| pending)
    }

    /// [`Mcp::precheck`] for a list of hosts, where a name that does not resolve, or
    /// resolves only to addresses that may not be dialled, is left out with its refusal
    /// instead of refusing the rest. A wildcard program's names include some that no
    /// longer resolve. Every one is still checked against the scope first, and one out of
    /// it refuses the whole list. The names are looked up several at once.
    pub(crate) async fn precheck_list(
        &self,
        req: TrafficRequest<'_>,
    ) -> Result<(Pending, Vec<(Dest, Refusal)>), Refusal> {
        self.check(req, true).await
    }

    async fn check(
        &self,
        req: TrafficRequest<'_>,
        leave_out: bool,
    ) -> Result<(Pending, Vec<(Dest, Refusal)>), Refusal> {
        if !self.scope.has_entries() {
            return Err(self.no_scope());
        }
        let mut dests: Vec<Dest> = Vec::new();
        for d in req.dests {
            if !dests.iter().any(|x| x.host == d.host && x.port == d.port) {
                dests.push(d);
            }
        }

        // Every destination is checked, not just up to the first refusal, so the
        // answer names all of them and the model is not walked through one at a time.
        let detail = format!("crossfyre mcp {}", req.tool);
        let mut refused = Vec::new();
        let mut list = Vec::new();
        for d in &dests {
            if !self.guard.admit(&d.host, d.port, req.point, Some(&detail)) {
                let host = untrusted::clean(&d.host, 200);
                // An exclusion is named, so the answer says which line keeps it out.
                list.push(match self.scope.scope.excluding(&d.host, Some(d.port)) {
                    Some(ex) => format!("{host}:{} (excluded by {ex})", d.port),
                    None => format!("{host}:{}", d.port),
                });
                refused.push(RefusedDest {
                    host,
                    port: d.port,
                    at: "tool_boundary",
                });
            }
        }
        if !refused.is_empty() {
            return Err(Refusal::new(
                Reason::OutOfScope,
                format!(
                    "Out of scope: {}. Nothing was sent. The scope file {} does not admit {}. \
                     Only the person authorised to test a destination can add it, and the \
                     server reads the file only when it starts.",
                    list.join(", "),
                    self.scope.path.display(),
                    if list.len() == 1 { "it" } else { "them" }
                ),
            )
            .with_refused(refused));
        }

        let mut cleared = Vec::new();
        let mut left_out = Vec::new();
        if leave_out {
            for (d, found) in dests.iter().cloned().zip(self.look_up(&dests).await) {
                match found {
                    Ok(addrs) => cleared.push(Cleared { dest: d, addrs }),
                    Err(e) => {
                        let r = self.address_refusal(&d, e, "address");
                        left_out.push((d, r));
                    }
                }
            }
            if cleared.is_empty()
                && let Some((_, first)) = left_out.first()
            {
                let refused = left_out
                    .iter()
                    .flat_map(|(_, r)| r.refused.clone())
                    .collect();
                return Err(first.clone().with_refused(refused));
            }
        } else {
            for d in dests {
                match guard::resolve_checked(
                    &*self.resolver,
                    &d,
                    &self.scope.scope,
                    self.scope.allow_private,
                )
                .await
                {
                    Ok(addrs) => cleared.push(Cleared { dest: d, addrs }),
                    Err(e) => return Err(self.address_refusal(&d, e, "address")),
                }
            }
        }

        if req.intent == Intent::Write && !self.scope.allow_writes {
            return Err(Refusal::new(
                Reason::WritesNotAllowed,
                "This would send requests that can change or destroy data, and the scope file \
                 does not set allow_writes = true. Nothing was sent.",
            ));
        }
        let charge: Vec<(String, u16)> = cleared
            .iter()
            .flat_map(|c| std::iter::repeat_n((c.dest.host.clone(), c.dest.port), req.requests))
            .collect();
        let scanned = self
            .scan_requests()
            .await
            .map_err(|s| self.budget_refusal(s))?;
        self.budget
            .check(
                &self.scope.scope,
                charge.len() as u64,
                &scanned,
                jobs::now_ms(),
            )
            .map_err(|s| self.budget_refusal(s))?;
        if req.scan_start {
            self.check_scan_caps().await?;
        }
        if req.pace {
            for c in &cleared {
                if let Err(retry) = self.pacer.wait(&c.dest.key()).await {
                    return Err(rate_limited_host(&c.dest, retry));
                }
            }
        }
        if !self.audit.healthy() {
            return Err(audit_down());
        }
        Ok((Pending { cleared, charge }, left_out))
    }

    /// The addresses each of `dests` may be dialled at, in their order, looked up
    /// [`LOOKUPS_AT_ONCE`] at a time.
    async fn look_up(&self, dests: &[Dest]) -> Vec<Result<Vec<SocketAddr>, AddrRefusal>> {
        let scope = Arc::new(self.scope.scope.clone());
        let allow_private = self.scope.allow_private;
        let mut found: Vec<Option<Result<Vec<SocketAddr>, AddrRefusal>>> = vec![None; dests.len()];
        let mut asking = tokio::task::JoinSet::new();
        let mut next = dests.iter().cloned().enumerate();
        loop {
            while asking.len() < LOOKUPS_AT_ONCE {
                let Some((i, d)) = next.next() else { break };
                let (resolver, scope) = (Arc::clone(&self.resolver), Arc::clone(&scope));
                asking.spawn(async move {
                    let r = guard::resolve_checked(&*resolver, &d, &scope, allow_private).await;
                    (i, r)
                });
            }
            match asking.join_next().await {
                Some(Ok((i, r))) => found[i] = Some(r),
                Some(Err(_)) => {}
                None => break,
            }
        }
        found
            .into_iter()
            .map(|r| {
                r.unwrap_or_else(|| Err(AddrRefusal::Unresolvable("the lookup failed".into())))
            })
            .collect()
    }

    /// The person's confirmation, after every other check has passed so nobody is
    /// asked about a destination that would have been refused anyway. A call cancelled
    /// while the question is open ends at once, and counts as nobody having answered.
    pub(crate) async fn confirm(
        &self,
        pending: Pending,
        peer: &dyn ClientPeer,
        write: Option<WriteAsk>,
        note: &mut CallNote,
        ct: &CancellationToken,
    ) -> Result<Clearance, Refusal> {
        let asked = async {
            let kind = match self.confirms.scope(peer, &self.scope).await {
                Ok(kind) => kind,
                Err((kind, r)) => return (Some(kind), Err(r)),
            };
            if let Some(w) = write
                && let Err(r) = self.confirms.write(peer, w).await
            {
                return (Some(kind), Err(r));
            }
            (Some(kind), Ok(()))
        };
        let (kind, answer) = tokio::select! {
            out = asked => out,
            _ = ct.cancelled() => (None, Err(cancelled_before_sending())),
        };
        note.confirmation = kind;
        answer?;
        // Counted only now, so a request nobody confirmed does not spend the budget, and
        // with what the scans sent while the question waited.
        let charge: Vec<(&str, u16)> = pending
            .charge
            .iter()
            .map(|(h, p)| (h.as_str(), *p))
            .collect();
        self.spend(&charge).await?;
        Ok(Clearance {
            cleared: pending.cleared,
            _seal: (),
        })
    }

    /// One redirect hop: scope, address and pace again, plus a confirmation when the
    /// hop carries a write somewhere new.
    pub(crate) async fn clear_hop(
        &self,
        dest: Dest,
        peer: &dyn ClientPeer,
        write: Option<WriteAsk>,
        ct: &CancellationToken,
    ) -> Result<Clearance, Refusal> {
        let refused = || {
            vec![RefusedDest {
                host: untrusted::clean(&dest.host, 200),
                port: dest.port,
                at: "redirect_hop",
            }]
        };
        if !self.guard.admit(
            &dest.host,
            dest.port,
            Point::Repeater,
            Some("crossfyre mcp redirect"),
        ) {
            return Err(Refusal::new(
                Reason::RedirectOutOfScope,
                "the redirect points outside the scope file",
            )
            .with_refused(refused()));
        }
        let addrs = guard::resolve_checked(
            &*self.resolver,
            &dest,
            &self.scope.scope,
            self.scope.allow_private,
        )
        .await
        .map_err(|e| self.address_refusal(&dest, e, "redirect_hop"))?;
        if let Err(retry) = self.pacer.wait(&dest.key()).await {
            return Err(rate_limited_host(&dest, retry));
        }
        if !self.audit.healthy() {
            return Err(audit_down());
        }
        if let Some(w) = write {
            tokio::select! {
                r = self.confirms.write(peer, w) => r?,
                _ = ct.cancelled() => return Err(cancelled_before_sending()),
            }
        }
        self.spend(&[(&dest.host, dest.port)])
            .await
            .map_err(|r| r.with_refused(refused()))?;
        Ok(Clearance {
            cleared: vec![Cleared { dest, addrs }],
            _seal: (),
        })
    }

    /// Count a request to each of `dests` against the scope file's budget, or refuse them
    /// all. With none, as for a scan, it asks only whether the budget has any left.
    async fn spend(&self, dests: &[(&str, u16)]) -> Result<(), Refusal> {
        let take = async {
            let scanned = self.scan_requests().await?;
            self.budget
                .take(&self.scope.scope, dests, &scanned, jobs::now_ms())
        };
        take.await.map_err(|s| self.budget_refusal(s))
    }

    /// What the scans inside the scope sent, as their engines kept it. Each counts the
    /// most it was ever seen here to have sent, so one deleted from its engine still
    /// counts. An installed engine that does not say makes the count unavailable, as it
    /// may have sent more since it last did. Nothing is asked of the engines when the
    /// scope file sets no budget.
    pub(crate) async fn scan_requests(&self) -> Result<Scanned, Spent> {
        if !self.budget.is_set() {
            return Ok(Scanned::default());
        }
        let mut said = Vec::new();
        let mut silent = None;
        for (engine, sent) in crate::kept::sent(self).await {
            match sent {
                Some(sent) => said.extend(sent),
                None => silent = silent.or(Some(engine)),
            }
        }
        // What the others said is kept first, whether or not one said nothing.
        let scanned = self.budget.scans(
            &said,
            |s| crate::kept::sent_in_scope(self, s),
            jobs::now_ms(),
        )?;
        match silent {
            None => Ok(scanned),
            Some(engine) => Err(Spent::Unavailable(format!(
                "{engine} is installed and did not say what its scans sent; start it with \
                 `crossfyre extension start {engine}` and call again"
            ))),
        }
    }

    /// Why the scope file's request budget lets nothing more go.
    pub(crate) fn budget_refusal(&self, spent: Spent) -> Refusal {
        match spent {
            Spent::Total {
                max,
                counted,
                asked,
            } => Refusal::new(
                Reason::BudgetSpent,
                format!(
                    "The request budget is spent: {counted} requests to the scope file's hosts \
                     are counted, in {} and on the scans the engines kept, this needs {asked} \
                     more, and the scope file allows max_requests_total = {max}. \
                     Nothing was sent. Only the person who wrote the scope file can raise it, \
                     and the server reads it only when it starts.",
                    self.budget.path().display()
                ),
            ),
            Spent::Hour {
                max,
                counted,
                asked,
                retry_after,
            } => {
                let said = format!(
                    "{counted} requests to the scope file's hosts were counted in the last hour, \
                     this needs {asked} more, and the scope file allows max_requests_per_hour = \
                     {max}. Nothing was sent."
                );
                match retry_after {
                    Some(s) => {
                        Refusal::new(Reason::BudgetSpent, format!("{said} Try again in {s} s."))
                            .with_detail(json!({"retry_after_seconds": s}))
                    }
                    None => Refusal::new(
                        Reason::BudgetSpent,
                        format!("{said} It is more than an hour ever allows."),
                    ),
                }
            }
            Spent::Unavailable(why) => Refusal::new(
                Reason::BudgetUnavailable,
                format!(
                    "The scope file sets a request budget and the count of requests could not \
                     be kept ({}), so nothing was sent.",
                    untrusted::clean(&why, 300)
                ),
            ),
        }
    }

    /// Whether one more scan may start: how many this scope file's servers have running,
    /// and have started in the last hour, as the engines keep them. None may while a running
    /// engine's list of scans cannot be read, since those on it would not be counted.
    pub(crate) async fn check_scan_caps(&self) -> Result<(), Refusal> {
        let now = jobs::now_ms();
        let crate::kept::Listed { scans, unread, .. } = crate::kept::listed(self).await;
        if let Some((engine, why)) = unread.first() {
            return Err(Refusal::new(
                Reason::EngineError,
                format!(
                    "{engine}'s list of scans could not be read ({why}), so its scans cannot be \
                     counted against max_concurrent_scans and max_scan_starts_per_hour, and no \
                     scan was started. A list that is too long gets shorter once its longest \
                     scans are an hour old and behind 200 later ones, or when the person running \
                     this server deletes them with `crossfyre db purge --scan ID`."
                ),
            ));
        }
        let running = crate::kept::running(self, &scans);
        let max = self.scope.max_concurrent_scans as usize;
        if running >= max {
            return Err(Refusal::new(
                Reason::ScanLimit,
                format!(
                    "{running} scans are running and the scope file allows \
                     max_concurrent_scans = {max}. Wait for one to finish, or cancel one with \
                     cancel_scan."
                ),
            ));
        }
        let starts = crate::kept::starts_since(self, &scans, now - 3_600_000);
        let max = self.scope.max_scan_starts_per_hour as usize;
        if starts >= max {
            return Err(Refusal::new(
                Reason::ScanLimit,
                format!(
                    "{starts} scans were started in the last hour and the scope file allows \
                     max_scan_starts_per_hour = {max}."
                ),
            )
            .with_detail(json!({"retry_after_seconds": 600})));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Running scans

    /// Stop a scan this process owns. `stopped` when the engine confirmed it,
    /// `requested` when it could not say so.
    pub(crate) async fn cancel_running(&self, job: &Arc<RunningJob>) -> &'static str {
        cancel_job(&self.running, &self.cancelled, job).await
    }

    /// Whether this process cancelled scan `id`.
    pub(crate) fn was_cancelled(&self, id: &str) -> bool {
        self.cancelled.lock().is_ok_and(|c| c.contains_key(id))
    }

    /// What this process said of scan `id` when it cancelled it.
    pub(crate) fn cancelled(&self, id: &str) -> Option<Cancelled> {
        self.cancelled.lock().ok()?.get(id).cloned()
    }

    /// On the way out: write the line for every call still open, ask every running
    /// scan to stop, and record it as interrupted.
    pub(crate) async fn shutdown(&self) {
        let open: Vec<(u64, OpenCall)> = self
            .open_calls
            .lock()
            .map(|mut m| m.drain().collect())
            .unwrap_or_default();
        for (seq, c) in open {
            let scan_id = c.scan_id.lock().ok().and_then(|s| s.clone());
            let mut line = json!({
                "ts": now_rfc3339(),
                "event": "call",
                "session": self.session,
                "seq": seq,
                "pid": std::process::id(),
                "client": c.client,
                "tool": c.tool,
                "args": c.args,
                "scope_sha256": self.scope.sha256,
                "decision": "interrupted",
                "reason": null,
                "message": "the server stopped before the call returned",
                "refused": [],
                "confirmation": null,
                "scan_id": scan_id,
                "result": null,
                "duration_ms": c.started.elapsed().as_millis() as u64,
            });
            let note = CallNote {
                cloud: c.cloud.lock().ok().and_then(|n| n.clone()),
                ..Default::default()
            };
            crate::cloud::audit_fields(self, &note, &mut line);
            self.audit.write(line);
        }
        let jobs: Vec<Arc<RunningJob>> = self
            .running
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        for job in jobs {
            // Stop the pump before asking the engine to stop. A pump still reading can
            // take the engine's answer and record the scan as cancelled, as if a client
            // had stopped it, when it was the server going away that interrupted it.
            let pump = job.pump.lock().ok().and_then(|mut p| p.take());
            if let Some(h) = pump {
                h.abort();
                let _ = h.await;
            }
            if let Some(w) = job.writer.lock().await.as_mut() {
                let _ = w.send_cancel().await;
            }
            if let Ok(mut m) = job.meta.lock()
                && !jobs::is_terminal(&m.status)
            {
                m.finish(jobs::INTERRUPTED);
                m.error = Some("server stopped".into());
            }
            job.writer.lock().await.take();
        }
        if let Ok(mut r) = self.running.lock() {
            r.clear();
        }
    }
}

/// Stop a running scan: ask the engine, wait briefly for it to confirm, and otherwise
/// close the connection and record it as cancelled on request.
pub(crate) async fn cancel_job(
    running: &RunningMap,
    cancelled: &CancelledSet,
    job: &Arc<RunningJob>,
) -> &'static str {
    job.cancel_requested.store(true, Ordering::SeqCst);
    if let Ok(mut c) = cancelled.lock() {
        c.entry(job.id.clone()).or_default();
    }
    let how = stop(running, job).await;
    if let Ok(mut c) = cancelled.lock() {
        c.entry(job.id.clone()).or_default().how = Some(how);
    }
    how
}

/// Stop a running scan and say how: `stopped` when the engine confirmed it, `requested`
/// when it could not.
async fn stop(running: &RunningMap, job: &Arc<RunningJob>) -> &'static str {
    let sent = match job.writer.lock().await.as_mut() {
        Some(w) => w.send_cancel().await.is_ok(),
        None => false,
    };
    if job.cancellable && sent {
        let mut rx = job.snap.clone();
        let stopped = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if jobs::is_terminal(&rx.borrow_and_update().status) {
                    return true;
                }
                if rx.changed().await.is_err() {
                    return jobs::is_terminal(&rx.borrow().status);
                }
            }
        })
        .await
        .unwrap_or(false);
        if stopped {
            return "stopped";
        }
    }
    // The engine does not answer a cancel line, or did not confirm it had stopped.
    // Closing the connection stops the scan once the engine finds nobody reads what it
    // sends, which nothing here hears, so this is `requested` and not `stopped`.
    job.writer.lock().await.take();
    let pump = job.pump.lock().ok().and_then(|mut p| p.take());
    if let Some(h) = pump {
        h.abort();
        let _ = h.await;
    }
    if let Ok(mut m) = job.meta.lock()
        && !jobs::is_terminal(&m.status)
    {
        m.finish(jobs::CANCELLED);
        m.cancel = Some("requested".into());
        m.note(
            "cancellation was requested; the engine did not confirm it, and stops the scan \
             once it finds its connection closed"
                .into(),
        );
    }
    if let Ok(mut r) = running.lock() {
        r.remove(&job.id);
    }
    "requested"
}

fn rate_limited_host(d: &Dest, retry: u64) -> Refusal {
    Refusal::new(
        Reason::RateLimited,
        format!(
            "The host {} is being sent requests as fast as the scope file's \
             requests_per_second_per_host allows. Try again in {retry} s.",
            untrusted::clean(&d.key(), 200)
        ),
    )
    .with_detail(json!({"retry_after_seconds": retry}))
}

fn cancelled_before_sending() -> Refusal {
    Refusal::new(
        Reason::Cancelled,
        "The call was cancelled before anything was sent.",
    )
}

fn audit_down() -> Refusal {
    Refusal::new(
        Reason::AuditUnavailable,
        "The audit log could not be written, so no traffic is sent until the MCP server is \
         restarted with a writable audit log. Read-only tools still work.",
    )
}

/// A refusal as the client reads it: the sentence, then its reason and detail as JSON,
/// with a `redacted` note there when either shows a masked value.
pub(crate) fn refusal_result(r: &Refusal, redact_on: bool) -> ToolResult {
    let mut j = json!({"reason": r.reason.as_str(), "refused": r.refused});
    if let (Some(o), Some(Value::Object(d))) = (j.as_object_mut(), &r.detail) {
        for (k, v) in d {
            o.insert(k.clone(), v.clone());
        }
    }
    // The sentence can quote what a Workbench or an engine said, so it is masked as the
    // audit line's is, and read for the note as `message`. What the Cloud said is beside
    // it, in these two.
    let message = if redact_on {
        for said in ["cloud_message", "cloud_errors"] {
            if let Some(v) = j.get_mut(said) {
                crate::cloud::shape::mask(v);
            }
        }
        redact::redact_text(&r.message)
    } else {
        r.message.clone()
    };
    let mut shown = j.clone();
    shown["message"] = json!(message);
    if let (Some(n), Some(o)) = (redact::note(&shown, redact_on), j.as_object_mut()) {
        o.insert("redacted".into(), n);
    }
    let text = if j.get("target_data").is_some() {
        format!("{message}\n{}\n{j}", untrusted::UNTRUSTED_SENTENCE)
    } else {
        format!("{message}\n{j}")
    };
    ToolResult {
        structured: None,
        text,
        is_error: true,
    }
}
