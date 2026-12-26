//! Wordlist-free web crawler - the engine behind the `web_crawl` workflow.
//!
//! Unlike the fuzz path (which guesses hidden paths from a wordlist), the crawler
//! discovers endpoints by following what the app itself reveals: HTML hrefs / form
//! actions / script srcs, plus URL and path patterns inside JavaScript files. It
//! streams one `CrawlEvent` per discovered URL back over the daemon's stream
//! connection; the node (core::run_operation) republishes each as a finding into
//! the shared asset graph.
//!
//! Static regex extraction is the "Standard" depth tier. Headless runtime
//! extraction (executing JS and capturing XHR/fetch + the built DOM) is the later
//! "Deep" tier and is intentionally not implemented here yet.

use regex::Regex;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;
use std::sync::LazyLock;
use tokio::sync::mpsc;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// Parameters for a crawl operation (flattened into the daemon request body).
#[derive(Debug, Deserialize, Clone)]
pub struct CrawlParams {
    /// Seed URL or host to start from.
    pub seed: String,
    /// Evasiveness posture (from the node switch): blend in as a browser (true,
    /// default) vs a neutral honest client (false).
    #[serde(default = "d_true")]
    pub evasive: bool,
    /// Attribution token: when set, advertise it so an authorized program can
    /// allow-list the traffic.
    #[serde(default)]
    pub identify: Option<String>,
    /// Restrict to the seed's exact host. Default true.
    #[serde(default = "d_true")]
    pub same_host: bool,
    /// Also allow subdomains of the seed host (e.g. api.example.com under example.com).
    #[serde(default)]
    pub include_subdomains: bool,
    /// Follow links to any external host. Overrides same_host/include_subdomains.
    #[serde(default)]
    pub follow_external: bool,
    /// Extra in-scope host suffixes.
    #[serde(default)]
    pub scope_hosts: Vec<String>,
    /// Max crawl depth (link hops from the seed).
    #[serde(default = "d_depth")]
    pub max_depth: u32,
    /// Max pages actually fetched.
    #[serde(default = "d_pages")]
    pub max_pages: u32,
    /// Concurrent fetches per wave.
    #[serde(default = "d_tasks")]
    pub tasks: usize,
    /// Per-fetch delay in ms (OPSEC pacing).
    #[serde(default)]
    pub delay: u64,
    /// Per-request timeout in ms.
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    /// Parse JavaScript files/inline scripts for endpoints. Default true.
    #[serde(default = "d_true")]
    pub parse_js: bool,
    /// Also surface static resources (css/json/map/wasm) as inventory so the asset graph can track
    /// them appearing/disappearing. JS is fetched regardless (for endpoint mining + body hashing).
    #[serde(default = "d_true")]
    pub capture_static: bool,
    /// Substring patterns; any discovered URL containing one is skipped.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Optional request auth (headers + cookie) resolved from a credential by the
    /// node. Applied as default headers so every fetched page is authenticated.
    #[serde(default)]
    pub auth: Option<AuthSpec>,
    /// Run the headless tier: drive a real browser and record what the running
    /// application asks for. Off by default, because it needs a browser on the
    /// node and most crawls do not need it. See `browser`.
    #[serde(default)]
    pub browser: bool,
    /// How many pages the headless tier may visit. Each is a real browser
    /// navigation, which costs seconds rather than milliseconds.
    #[serde(default = "d_browser_pages")]
    pub browser_pages: usize,
    /// Where the crawl's connections go. Never read from the request's own fields:
    /// the daemon sets it from the egress wrapper, and a request without one gets
    /// `Inherit`.
    #[serde(skip)]
    pub egress: transport::Egress,
}

fn d_browser_pages() -> usize {
    12
}

/// Request auth resolved from a credential. Shared across all engines via
/// `transport`; re-exported so existing `AuthSpec` references in this module keep
/// resolving.
pub use transport::AuthSpec;

fn d_true() -> bool {
    true
}
fn d_depth() -> u32 {
    3
}
fn d_pages() -> u32 {
    300
}
fn d_tasks() -> usize {
    8
}
fn d_timeout() -> u64 {
    8000
}

/// A single streamed crawl event (newline JSON). The node maps `type:"url"` events
/// into findings and `type:"progress"` into operation_progress.
#[derive(Debug, Serialize)]
pub struct CrawlEvent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub params: Vec<String>,
    /// Body field NAMES for a form/API endpoint that takes a request body (POST/PUT/PATCH). The asset
    /// graph turns these into `location=body` params so the injection engine fuzzes the body, not just
    /// the URL query - which is what reaches SQLi/cmdi/etc. behind HTML form submissions.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub body_params: Vec<String>,
    /// How the body is encoded: "json" when the call declares or sends JSON,
    /// absent for the default form encoding. The injection engine builds the
    /// request from this, and a JSON field fuzzed as a form encoding never
    /// reaches the handler.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovered_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub depth: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processed: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl CrawlEvent {
    fn ack(total: u32) -> Self {
        Self {
            kind: "ack".into(),
            total: Some(total),
            ..Self::blank()
        }
    }
    fn progress(processed: u32, total: u32) -> Self {
        Self {
            kind: "progress".into(),
            processed: Some(processed),
            total: Some(total),
            ..Self::blank()
        }
    }
    fn done(processed: u32) -> Self {
        Self {
            kind: "done".into(),
            processed: Some(processed),
            ..Self::blank()
        }
    }
    /// An operator-facing observation about the crawl itself (not a URL).
    fn note(msg: String) -> Self {
        Self {
            kind: "log".into(),
            message: Some(msg),
            ..Self::blank()
        }
    }
    fn error(msg: String) -> Self {
        Self {
            kind: "error".into(),
            message: Some(msg),
            ..Self::blank()
        }
    }
    fn url_fetched(p: &Page) -> Self {
        Self {
            kind: "url".into(),
            url: Some(p.url.to_string()),
            status_code: Some(p.status),
            method: Some("GET".into()),
            content_type: if p.content_type.is_empty() {
                None
            } else {
                Some(p.content_type.clone())
            },
            content_hash: if p.content_hash.is_empty() {
                None
            } else {
                Some(p.content_hash.clone())
            },
            params: p.params.clone(),
            discovered_from: p.parent.clone(),
            depth: Some(p.depth),
            ..Self::blank()
        }
    }
    fn url_candidate(u: &Url, parent: Option<String>, depth: u32) -> Self {
        Self {
            kind: "url".into(),
            url: Some(u.to_string()),
            method: Some("GET".into()),
            discovered_from: parent,
            depth: Some(depth),
            ..Self::blank()
        }
    }
    /// An HTML `<form>` as a testable operation: its action URL, its method, and its fields as query
    /// params (GET form) or body params (write form) so the engine fuzzes the right location.
    fn form(u: &Url, method: &str, fields: &[String], parent: Option<String>, depth: u32) -> Self {
        let write = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
        Self {
            kind: "url".into(),
            url: Some(u.to_string()),
            method: Some(method.to_string()),
            params: if write { Vec::new() } else { fields.to_vec() },
            body_params: if write { fields.to_vec() } else { Vec::new() },
            discovered_from: parent,
            depth: Some(depth),
            ..Self::blank()
        }
    }
    fn blank() -> Self {
        Self {
            kind: String::new(),
            url: None,
            status_code: None,
            method: None,
            content_type: None,
            content_hash: None,
            params: Vec::new(),
            body_params: Vec::new(),
            body_type: None,
            discovered_from: None,
            depth: None,
            processed: None,
            total: None,
            message: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Extraction regexes (compiled once)
// ---------------------------------------------------------------------------

/// href/src/action attribute values. Skips pure-fragment and inline handlers.
/// How many lazily-loaded chunks one bundle may contribute.
///
/// A chunk map can name hundreds of files, and each is a request against
/// somebody's server. The aim is to reach the parts of the application a crawl
/// cannot see, not to mirror the build output.
const SPA_CHUNK_LIMIT: usize = 40;

static RE_HTML_ATTR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:href|src|action)\s*=\s*["']([^"'][^"']*)["']"#).unwrap());
/// What a page's `<script>` elements hold, up to the end of the page for the last.
static RE_SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<script\b[^>]*>(.*?)(?:</script|\z)").unwrap());
/// `<input name="...">` for parameter collection.
static RE_INPUT_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<(?:input|select|textarea)[^>]*\bname\s*=\s*["']([^"']+)["']"#).unwrap()
});
/// A whole `<form ...> ... </form>` block: attr string + inner HTML.
static RE_FORM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<form\b([^>]*)>(.*?)</form>"#).unwrap());
static RE_ATTR_ACTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\baction\s*=\s*["']([^"']*)["']"#).unwrap());
static RE_ATTR_METHOD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bmethod\s*=\s*["']([^"']*)["']"#).unwrap());
/// Quoted absolute paths or full URLs inside JS/JSON/text.
static RE_JS_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`](https?://[^"'`\s<>]+|/[A-Za-z0-9_./\-]{2,})["'`]"#).unwrap()
});
/// fetch()/axios()/.get()/.post()/.ajax() first string argument (URL only, method-agnostic).
static RE_JS_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|delete|patch|ajax))\s*\(\s*["'`]([^"'`]+)["'`]"#).unwrap()
});

/// A backtick string that looks like a URL path, interpolations and all. Kept
/// separate from `RE_JS_PATH` because that one deliberately excludes `$` and
/// `{`, which is what made every interpolated URL invisible.
static RE_JS_TEMPLATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"`((?:\$\{[^`{}]{0,80}\})?/[A-Za-z0-9_./$\{\}\-]{1,200})`"#).unwrap()
});

/// An interpolation nothing has filled in, as a script writes it or percent-encoded.
static RE_UNRESOLVED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:\$|%24)(?:\{|%7b)").unwrap());

/// Same call sites, but capturing the HTTP verb: `axios.post('/x')`, `http.put('/x')`, `.delete('/x')`.
/// Group 1 or 2 is the verb; group 3 is the URL. `fetch(...)` has no verb here (stays GET).
static RE_JS_CALL_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:\w+\.(get|post|put|delete|patch)|\.(get|post|put|delete|patch))\s*\(\s*["'`]([^"'`]+)["'`]"#).unwrap()
});

/// `xhr.open('POST', '/url')`, where the verb is the FIRST ARGUMENT rather than
/// the method name.
///
/// RE_JS_CALL_METHOD above cannot see this: it keys on `.post(` and friends, so
/// an application that talks to its own API through XMLHttpRequest is mined as
/// nothing at all. Measured against xssmaze, that is the whole postmethod and
/// querymethod surface, and in the wild it is every page that predates fetch or
/// uses a wrapper built on XHR.
static RE_XHR_OPEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\.open\s*\(\s*["'`](GET|POST|PUT|PATCH|DELETE|QUERY)["'`]\s*,\s*["'`]([^"'`]+)["'`]"#,
    )
    .unwrap()
});

/// A JSON request body, declared by a header or betrayed by what is sent.
///
/// Which one matters, because the engine builds the request from it: a field
/// sent as `application/json` and fuzzed as a form encoding never reaches the
/// code under test, and the endpoint reads as clean.
static RE_JSON_BODY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)setRequestHeader\s*\(\s*["']content-type["']\s*,\s*["'][^"']*json|["']content-type["']\s*:\s*["'][^"']*json|JSON\s*\.\s*stringify"#,
    )
    .unwrap()
});

/// The keys of an object literal passed to `JSON.stringify`, which are the body
/// field names. Only the top level, and only plain identifier or quoted keys:
/// anything computed is not a name a scanner can send.
static RE_STRINGIFY_KEYS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)JSON\s*\.\s*stringify\s*\(\s*\{(.{0,400}?)\}"#).unwrap());
static RE_OBJ_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|,)\s*["']?([A-Za-z_$][A-Za-z0-9_$]{0,63})["']?\s*:"#).unwrap()
});

/// How far after a call site to look for the header and body that belong to it.
///
/// An XHR is set up across several statements, so the content type and the
/// payload are near the `open()` rather than inside it. Bounded so the next
/// call's setup cannot be read as this one's: the shape being matched is a
/// handful of lines.
const CALL_WINDOW: usize = 400;

/// How many API calls, forms and client-side routes are kept of one page. The page
/// is the scanned target's to write, and 8 MiB of it can name hundreds of thousands,
/// where the largest applications name a few thousand.
const MAX_MINED: usize = 5000;

/// What one page names of a kind, each once and in the order found, up to [`MAX_MINED`].
#[derive(Debug)]
pub struct Mined<T> {
    list: Vec<T>,
    seen: HashSet<T>,
    /// The page names more than was kept.
    cut: bool,
}

impl<T> Default for Mined<T> {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            seen: HashSet::new(),
            cut: false,
        }
    }
}

impl<T: Clone + Eq + std::hash::Hash> Mined<T> {
    /// Keep `found`, unless it is known. False once there is no more room, when there is
    /// nothing to gain from reading on.
    pub fn add(&mut self, found: T) -> bool {
        if !self.cut && !self.seen.contains(&found) {
            if self.list.len() == MAX_MINED {
                self.cut = true;
            } else {
                self.seen.insert(found.clone());
                self.list.push(found);
            }
        }
        !self.cut
    }
}

impl<T> std::ops::Deref for Mined<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.list
    }
}

/// A `<form>`: its action as written, its method, and the names of its fields.
type Form = (String, String, Vec<String>);

/// One API call mined from JS, with enough of its request shape to be testable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApiCall {
    pub method: String,
    pub url: String,
    /// "json" when the call declares or sends a JSON body; None means the
    /// default form encoding.
    pub body_type: Option<String>,
    /// Body field names, when the call hands an object literal to
    /// `JSON.stringify` where they can be read.
    pub body_params: Vec<String>,
}

/// What the call sends, read from the window of code after it.
fn body_shape(body: &str, after: usize) -> (Option<String>, Vec<String>) {
    let mut end = body.len().min(after + CALL_WINDOW);
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    let win = &body[after..end];
    if !RE_JSON_BODY.is_match(win) {
        return (None, Vec::new());
    }
    let mut fields = Vec::new();
    if let Some(c) = RE_STRINGIFY_KEYS.captures(win) {
        if let Some(inner) = c.get(1) {
            for k in RE_OBJ_KEY.captures_iter(inner.as_str()) {
                if let Some(name) = k.get(1) {
                    let n = name.as_str().to_string();
                    if !fields.contains(&n) {
                        fields.push(n);
                    }
                }
            }
        }
    }
    (Some("json".to_string()), fields)
}

/// Mine API calls that name a non-GET verb, so the SPA's write endpoints are
/// recorded with the right method (a param-less GET is untestable by the
/// fuzz/discover engines) and with the body shape the endpoint expects.
fn extract_js_calls(body: &str, out: &mut Mined<ApiCall>) {
    let mut keep = |method: String, url: String, at: usize| {
        if method == "GET" {
            return true;
        }
        let (body_type, body_params) = body_shape(body, at);
        out.add(ApiCall {
            method,
            url,
            body_type,
            body_params,
        })
    };
    for c in RE_JS_CALL_METHOD.captures_iter(body) {
        let verb = c
            .get(1)
            .or_else(|| c.get(2))
            .map(|m| m.as_str().to_uppercase());
        let url = c.get(3).and_then(|m| quoted_address(body, m));
        let at = c.get(0).map(|m| m.end()).unwrap_or(0);
        if let (Some(v), Some(u)) = (verb, url)
            && !keep(v, u, at)
        {
            return;
        }
    }
    for c in RE_XHR_OPEN.captures_iter(body) {
        let verb = c.get(1).map(|m| m.as_str().to_uppercase());
        let url = c.get(2).and_then(|m| quoted_address(body, m));
        let at = c.get(0).map(|m| m.end()).unwrap_or(0);
        if let (Some(v), Some(u)) = (verb, url)
            && !keep(v, u, at)
        {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Crawl state
// ---------------------------------------------------------------------------

struct Page {
    /// The address that was asked for.
    asked: Url,
    /// The address that answered: `asked`, or where the redirects the client followed
    /// ended. What the page says is resolved against this one.
    url: Url,
    depth: u32,
    parent: Option<String>,
    status: u16,
    /// Why the fetch produced no response, when it produced none. `status`
    /// of 0 says a page came back empty; only this says whether that was
    /// the server's answer or a connection that never delivered one.
    error: Option<String>,
    content_type: String,
    links: Vec<String>,
    params: Vec<String>,
    /// (method, url) pairs mined from `fetch()/axios.post()/.put()...` calls in JS: the SPA's real
    /// API surface with its verb, so a mined `axios.post('/api/x')` becomes a POST operation the
    /// shape-discovery and injection engines can then work, not a param-less GET.
    api_calls: Mined<ApiCall>,
    /// The forms of the page: a form's action becomes a testable
    /// operation carrying its fields as body params (write forms) or query params (GET forms), so the
    /// injection engine reaches SQLi/cmdi/etc. behind form submissions.
    forms: Mined<Form>,
    /// sha256 of the response body for non-HTML text/code (js/json/xml). Empty otherwise. Lets the
    /// asset graph change-monitor JS/config bundles across scans without storing the body.
    content_hash: String,
    /// Client-side routes a router config declared. Kept apart from `links`
    /// because these are the pages the headless tier should NAVIGATE to: a SPA
    /// serves its shell for all of them, so fetching them statically says
    /// nothing, while loading one in a browser makes it fetch its own data.
    client_routes: Mined<String>,
    /// The `Location` of a redirect the client handed back instead of following.
    /// The crawl's client does that for any redirect off the origin it was sent
    /// to. The target is also in `links`, so the crawl's own scope decides
    /// whether to go there.
    redirect: Option<String>,
}

// ---------------------------------------------------------------------------
// Routing parameters
// ---------------------------------------------------------------------------
//
// Dropping query VALUES from the dedup key is right for a data parameter:
// /item?id=1 and /item?id=2 are one endpoint rendered twice, and crawling ten
// thousand of them buys nothing. It is wrong for a ROUTING parameter, where the
// value selects which page is served. Mutillidae hangs ~120 pages off
// index.php?page=, and a value-dropping crawler sees exactly one of them; so do
// plenty of real CMSes, admin consoles and legacy dispatchers.
//
// Neither can be assumed, so the crawler decides from evidence. For a parameter
// it has not judged yet it admits a small probe budget of distinct values,
// fingerprints the STRUCTURE of each response, and then decides:
//
//   same structure every time  -> data. Collapse it, drop the held values.
//   structure differs          -> routing. Release everything it held.
//
// The fingerprint is deliberately structural (status, the set of link paths,
// the set of form actions and field names) and not content, because two product
// pages differ in their text while being the same page, and two dispatcher
// pages differ in their forms and navigation while sharing text.

/// Distinct values admitted for a parameter while its role is unknown. This is
/// the cost of the decision: at most this many extra fetches per parameter.
const ROUTE_PROBE_VALUES: usize = 3;
/// Ceiling on how many values of a confirmed routing parameter we will crawl.
const MAX_ROUTE_VALUES: usize = 200;
/// Values held per parameter while undecided. Bounded so a page linking
/// thousands of variants cannot grow the queue without limit.
const MAX_HELD_VALUES: usize = 400;
/// How many parameters one crawl judges. The site picks their names, and one page can
/// name millions. Every value of a parameter past these is a page of its own.
const MAX_PARAMS: usize = 100_000;

/// What the crawl fetches with: its client, and the seed as it was written when that has a
/// user and password, which every request to the seed's origin signs in with, and to the
/// https one of a seed on http.
#[derive(Clone)]
struct Client {
    http: transport::Client,
    login: Option<Url>,
}

impl Client {
    fn get(&self, mut url: Url) -> transport::RequestBuilder {
        if let Some(login) = &self.login
            && transport::keeps_origin(login, &url)
        {
            let _ = url.set_username(login.username());
            let _ = url.set_password(login.password());
        }
        self.http.get(url)
    }

    /// Ask for `url`. The client follows a move from http to https by itself and leaves the
    /// login behind there, so a page that asks for it after one is asked for again with it.
    async fn send(&self, url: Url) -> Result<transport::Response, transport::Error> {
        let answer = self.get(url.clone()).send().await?;
        if self.login_was_dropped(&url, answer.status().as_u16(), answer.url()) {
            return self.get(answer.url().clone()).send().await;
        }
        Ok(answer)
    }

    /// Whether `answered`, where a request for `asked` ended with `status`, wants a login
    /// it would be given and was not sent.
    fn login_was_dropped(&self, asked: &Url, status: u16, answered: &Url) -> bool {
        status == 401
            && asked.origin() != answered.origin()
            && self
                .login
                .as_ref()
                .is_some_and(|login| transport::keeps_origin(login, answered))
    }
}

/// `seed` without its user and password, and as it was when it has either.
fn without_login(mut seed: Url) -> (Url, Option<Url>) {
    let written = seed.clone();
    let _ = seed.set_username("");
    let _ = seed.set_password(None);
    let login = (seed != written).then_some(written);
    (seed, login)
}

/// Ask for a path nothing could have registered, and see whether the error page
/// is the application's own routing table.
///
/// Two outputs, and the second is not a bonus: an application serving a
/// development error page has published its whole attack surface to anyone who
/// mistypes a URL, and that is worth saying even when the routes turn out to be
/// dull.
async fn harvest_routes(
    client: &Client,
    seed: &Url,
    place: &mut (impl FnMut(&str, &Url) -> Option<Url> + Send),
    visited: &mut HashSet<String>,
    frontier: &mut VecDeque<Queued>,
    routes: &mut RouteSense,
    tx: &mpsc::Sender<CrawlEvent>,
) {
    let Ok(probe) = seed.join(crate::routetable::PROBE_PATH) else {
        return;
    };
    let Ok(resp) = client.send(probe).await else {
        return;
    };
    // A site that answers a made-up path with a 200 is answering everything
    // that way, and nothing it says about routes means anything.
    if resp.status().is_success() {
        return;
    }
    let answered = resp.url().clone();
    let Ok(body) = body_text(resp).await else {
        return;
    };
    let Some(h) = crate::routetable::parse(&body) else {
        return;
    };

    let mut queued = 0usize;
    let mut listed = 0usize;
    for (method, path) in &h.routes {
        let Some(u) = place(path, &answered) else {
            continue;
        };
        listed += 1;
        let mut ev = CrawlEvent::url_candidate(&u, Some("route table".into()), 0);
        if !method.is_empty() {
            ev.method = Some(method.clone());
        }
        let _ = tx.send(ev).await;
        // Only fetchable routes join the frontier. A path with a `:id` segment
        // is a real endpoint and is reported as one, but requesting it
        // literally fetches nothing and costs a page from the budget.
        let fetchable = !path.contains(':') && !path.contains('<');
        let is_get = method.is_empty() || method == "GET";
        if fetchable && is_get && visited.insert(routes.norm_key(&u)) {
            frontier.push_back((u, 0, Some("route table".into())));
            queued += 1;
        }
    }

    let _ = tx.send(CrawlEvent::note(format!(
        "{} published its routing table on an error page: {} in-scope route(s), {} queued to crawl. \
         This is an exposure in its own right - a deployment answering an unknown path with a \
         development error page has told every visitor its entire attack surface, including the \
         endpoints nothing links to.",
        h.framework, listed, queued
    ))).await;
}

/// A URL waiting in (or held back from) the frontier: where, how deep, and what
/// linked to it.
type Queued = (Url, u32, Option<String>);

#[derive(Clone, Copy, Default, PartialEq, Debug)]
enum ParamRole {
    #[default]
    Unknown,
    Routing,
    Data,
}

/// What the crawl knows of one parameter of one endpoint. Its values are held as hashes.
#[derive(Default)]
struct Param {
    role: ParamRole,
    /// value -> structural fingerprint of what that value served
    prints: HashMap<u64, u64>,
    /// distinct values already admitted to the frontier
    admitted: HashSet<u64>,
    /// URLs held back until the role is decided
    held: Vec<Queued>,
}

#[derive(Default)]
struct RouteSense {
    /// Under a hash of endpoint and name, as a link of hundreds of parameters would
    /// otherwise keep its path once for each.
    params: HashMap<u64, Param>,
    hasher: RandomState,
}

impl RouteSense {
    fn role(&self, key: u64) -> ParamRole {
        self.params.get(&key).map_or(ParamRole::Unknown, |p| p.role)
    }

    /// What is known of a parameter, or `None` for a new one past [`MAX_PARAMS`].
    fn param(&mut self, key: u64) -> Option<&mut Param> {
        if self.params.len() >= MAX_PARAMS && !self.params.contains_key(&key) {
            return None;
        }
        Some(self.params.entry(key).or_default())
    }

    /// The query parameters of `url`, each as its key in `params`, its name and its value.
    fn keyed(&self, url: &Url) -> Vec<(u64, String, String)> {
        let endpoint = self.hasher.hash_one((
            url.scheme(),
            url.host_str(),
            url.port(),
            url.path().trim_end_matches('/'),
        ));
        url.query_pairs()
            .map(|(k, v)| {
                let key = self.hasher.hash_one((endpoint, &k));
                (key, k.into_owned(), v.into_owned())
            })
            .collect()
    }

    /// The dedup key. A data parameter contributes its name only (the historical
    /// behaviour); anything else contributes name and value, so two routes are
    /// two endpoints.
    fn norm_key(&self, url: &Url) -> String {
        let scheme = url.scheme();
        let host = url.host_str().unwrap_or("");
        let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let path = url.path().trim_end_matches('/');
        let mut parts: Vec<String> = self
            .keyed(url)
            .into_iter()
            .map(|(key, k, v)| {
                if self.role(key) == ParamRole::Data {
                    k
                } else {
                    format!("{k}={v}")
                }
            })
            .collect();
        parts.sort();
        parts.dedup();
        let q = if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        };
        format!("{scheme}://{host}{port}{path}{q}")
    }

    /// Should this URL enter the frontier now, be held, or be dropped?
    ///
    /// Held rather than dropped, because a parameter that later proves to be
    /// routing must not have lost the 117 pages that were discovered before the
    /// third probe came back.
    fn admit(&mut self, url: &Url, depth: u32, parent: &Option<String>) -> bool {
        for (key, _, v) in self.keyed(url) {
            let value = self.hasher.hash_one(v);
            let Some(param) = self.param(key) else {
                continue;
            };
            let most = match param.role {
                ParamRole::Data => continue,
                ParamRole::Routing => MAX_ROUTE_VALUES,
                ParamRole::Unknown => ROUTE_PROBE_VALUES,
            };
            if param.admitted.contains(&value) || param.admitted.len() < most {
                param.admitted.insert(value);
                continue;
            }
            if param.role == ParamRole::Unknown && param.held.len() < MAX_HELD_VALUES {
                param.held.push((url.clone(), depth, parent.clone()));
            }
            return false;
        }
        true
    }

    /// Record what a fetched page's parameter values served, and decide a role
    /// once the probe budget is spent. Returns the URLs to release, and a note
    /// for each parameter worth telling the operator about.
    fn observe(&mut self, url: &Url, structure: u64) -> (Vec<Queued>, Vec<String>) {
        let mut release: Vec<Queued> = Vec::new();
        let hasher = self.hasher.clone();
        let mut notes = Vec::new();
        for (key, k, v) in self.keyed(url) {
            let Some(param) = self.param(key) else {
                continue;
            };
            if param.role != ParamRole::Unknown {
                continue;
            }
            param.prints.insert(hasher.hash_one(v), structure);
            if param.prints.len() < ROUTE_PROBE_VALUES {
                continue;
            }
            let distinct: HashSet<u64> = param.prints.values().copied().collect();
            if distinct.len() == 1 {
                *param = Param {
                    role: ParamRole::Data,
                    ..Param::default()
                };
                continue;
            }
            param.role = ParamRole::Routing;
            let mut h = std::mem::take(&mut param.held);
            if h.is_empty() {
                notes.push(format!("`{k}` on {} routes content", url.path()));
                continue;
            }
            let seen = &mut param.admitted;
            h.retain(|(u, _, _)| {
                let val = u
                    .query_pairs()
                    .find(|(kk, _)| *kk == k)
                    .map(|(_, vv)| vv)
                    .unwrap_or_default();
                seen.len() < MAX_ROUTE_VALUES && seen.insert(hasher.hash_one(&*val))
            });
            notes.push(format!(
                "`{k}` on {} routes content: {} more value(s) queued",
                url.path(),
                h.len()
            ));
            release.extend(h);
        }
        (release, notes)
    }
}

/// Tell `routes` what `url` served, and queue the values it was holding back if that settles
/// a parameter as one that routes content.
async fn judge_params(
    routes: &mut RouteSense,
    url: &Url,
    structure: u64,
    frontier: &mut VecDeque<Queued>,
    tx: &mpsc::Sender<CrawlEvent>,
) {
    let (release, notes) = routes.observe(url, structure);
    for n in notes {
        let _ = tx.send(CrawlEvent::note(n)).await;
    }
    // Already registered in `visited` when the link was first seen - holding it back was a
    // queueing decision, not a dedup one - so it goes straight to the frontier. `RouteSense`
    // has already dropped duplicate values.
    frontier.extend(release);
}

/// A hash of what a page IS rather than what it says: status, the set of link
/// paths, and the set of form actions and field names. Two renderings of one
/// template hash the same however different their text; two different pages
/// behind a dispatcher do not.
fn structure_print(page: &Page) -> u64 {
    use std::collections::BTreeSet;
    let mut marks: BTreeSet<String> = BTreeSet::new();
    for l in &page.links {
        let raw = l.split('#').next().unwrap_or(l);
        let path = raw.split('?').next().unwrap_or(raw);
        // Keep the query KEYS: a dispatcher's pages differ by which parameters
        // their own links carry, and that is signal.
        let keys: Vec<&str> = raw
            .split_once('?')
            .map(|(_, q)| {
                q.split('&')
                    .filter_map(|kv| kv.split('=').next())
                    .filter(|k| !k.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        marks.insert(format!("l:{path}?{}", keys.join(",")));
    }
    for (action, method, fields) in page.forms.iter() {
        let mut f = fields.clone();
        f.sort();
        marks.insert(format!("f:{method}:{action}:{}", f.join(",")));
    }
    let mut p = page.params.clone();
    p.sort();
    marks.insert(format!("p:{}", p.join(",")));
    let mut h = std::collections::hash_map::DefaultHasher::new();
    use std::hash::{Hash, Hasher};
    page.status.hash(&mut h);
    for m in marks {
        m.hash(&mut h);
    }
    h.finish()
}

const MAX_VISITED: usize = 20_000;

/// The longest address the crawl takes from what a site says. Servers are asked to take
/// 8000 characters, and many take no more. Each result repeats the address it was found
/// at, so a long one costs its length for every link and form of its page.
const MAX_URL: usize = 8000;

/// How many events may wait to be read. A crawl whose reader is slower than the site
/// waits for it, instead of holding what the site makes it say.
const EVENTS_AHEAD: usize = 64;

/// The two ends a crawl's events go through.
pub(crate) fn events() -> (mpsc::Sender<CrawlEvent>, mpsc::Receiver<CrawlEvent>) {
    mpsc::channel(EVENTS_AHEAD)
}

/// Run a crawl, streaming events into `tx`. Returns when the crawl finishes,
/// the page budget is hit, or the frontier drains.
pub async fn run_stream(params: CrawlParams, tx: mpsc::Sender<CrawlEvent>) {
    let seed = match normalize_seed(&params.seed) {
        Some(u) => u,
        None => {
            let _ = tx
                .send(CrawlEvent::error(format!("invalid seed: {}", params.seed)))
                .await;
            return;
        }
    };
    let (seed, login) = without_login(seed);
    let seed_host = seed.host_str().unwrap_or_default().to_lowercase();

    let mode = adaptive::identity::Mode::from_flags(params.evasive, params.identify.clone());
    let ident = adaptive::identity::resolve(&mode, Some(&seed_host));
    let token = if let adaptive::identity::Mode::Identify(t) = &mode {
        Some(t.as_str())
    } else {
        None
    };
    let client = match transport::build_scan_client(
        transport::ScanClient {
            identity_headers: &ident.headers,
            user_agent: &ident.user_agent,
            auth: params.auth.as_ref(),
            attribution_token: token,
            emulate: !matches!(mode, adaptive::identity::Mode::Fast),
            timeout: Some(std::time::Duration::from_millis(
                params.timeout_ms.max(1000),
            )),
            redirect: transport::Redirect::Limited(5),
            accept_invalid_certs: true,
            cookie_store: true,
            resolve: Vec::new(),
            ..Default::default()
        },
        &params.egress,
    ) {
        Ok(http) => Client { http, login },
        Err(e) => {
            let _ = tx
                .send(CrawlEvent::error(format!("client build failed: {e}")))
                .await;
            return;
        }
    };

    let max_pages = params.max_pages.clamp(1, 5000);
    let max_depth = params.max_depth.min(20);
    let tasks = params.tasks.clamp(1, 50);

    let _ = tx.send(CrawlEvent::ack(max_pages)).await;

    let mut visited: HashSet<String> = HashSet::new();
    let mut frontier: VecDeque<Queued> = VecDeque::new();
    // Which query parameters route content and which merely carry data; decided
    // from the responses themselves as the crawl runs.
    let mut routes = RouteSense::default();
    // Client-side routes seen anywhere in the crawl, for the headless tier.
    let mut client_routes: Vec<Url> = Vec::new();
    visited.insert(routes.norm_key(&seed));
    frontier.push_back((seed.clone(), 0, None));
    // The addresses that answered, and what each served. One can be reached by a redirect as
    // well as by a link, and is read once.
    let mut read: HashMap<String, u64> = HashMap::new();

    let mut pages_crawled: u32 = 0;
    // Links that name an action: reported, never requested, and the verbs that
    // gave them away, so the crawl can say what it declined to touch.
    let mut state_skipped: u32 = 0;
    let mut state_verbs: Vec<String> = Vec::new();
    // Fetches that gave nothing to read, by reason. A transport
    // error is not an empty page, and a crawl that cannot tell the two apart
    // reports a clean, confident, wrong result.
    let mut fetch_errors: HashMap<String, u32> = HashMap::new();
    // Redirects to a host outside the crawl's scope, and the first one seen, so
    // a crawl that ends at one can say where it was sent.
    let mut off_scope_redirects: u32 = 0;
    let mut first_off_scope: Option<(String, String)> = None;
    // Links, forms, calls and routes whose address is too long to take.
    let mut long_urls: u32 = 0;
    // Where an address the site names leads, when the crawl takes it. The seed is the
    // operator's to choose, however long it is, and is named here without its fragment.
    let mut start = seed.clone();
    start.set_fragment(None);
    let mut place = |raw: &str, base: &Url| {
        let url = in_scope(raw, base, &params, &seed_host)?;
        if url.as_str().len() > MAX_URL && url != start {
            long_urls += 1;
            return None;
        }
        Some(url)
    };
    // Pages that name more calls, forms or routes than are kept of one, and the first.
    let mut cut_pages: u32 = 0;
    let mut first_cut: Option<String> = None;

    // Before walking the links, ask whether the application will simply hand
    // over its routing table. A crawl finds what is linked, and the routes worth
    // attacking are often the ones nothing links to. See `routetable`.
    harvest_routes(
        &client,
        &seed,
        &mut place,
        &mut visited,
        &mut frontier,
        &mut routes,
        &tx,
    )
    .await;

    while !frontier.is_empty() && pages_crawled < max_pages {
        // Nobody reads the crawl any more: its client went away, or the node stopped
        // the op. Going on would only be traffic at somebody's site.
        if tx.is_closed() {
            return;
        }
        // Take a wave of up to `tasks` URLs without exceeding the page budget.
        let mut wave: Vec<Queued> = Vec::new();
        while wave.len() < tasks && pages_crawled + (wave.len() as u32) < max_pages {
            let Some(next) = frontier.pop_front() else {
                break;
            };
            match read.get(next.0.as_str()) {
                // Read under the address that redirected to it. Its parameter values are
                // still among those admitted, and what they served counts all the same.
                Some(&print) => judge_params(&mut routes, &next.0, print, &mut frontier, &tx).await,
                None => wave.push(next),
            }
        }
        if wave.is_empty() {
            break;
        }

        let mut set = tokio::task::JoinSet::new();
        for (u, d, parent) in wave {
            let client = client.clone();
            let delay = params.delay;
            let parse_js = params.parse_js;
            set.spawn(async move {
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                fetch_page(&client, u, d, parent, parse_js).await
            });
        }

        while let Some(joined) = set.join_next().await {
            let mut page = match joined.and_then(|page| page) {
                Ok(p) => p,
                Err(_) => {
                    pages_crawled += 1;
                    let reason = "lost while the crawler read the page".to_string();
                    *fetch_errors.entry(reason).or_insert(0) += 1;
                    continue;
                }
            };
            pages_crawled += 1;
            if let Some(reason) = &page.error {
                *fetch_errors.entry(reason.clone()).or_insert(0) += 1;
            }
            // A redirect led to another page: the address asked for is an endpoint with
            // parameters of its own, and the page is filed under the one that answered.
            let landed = routes.norm_key(&page.url);
            if landed != routes.norm_key(&page.asked) {
                visited.insert(landed);
                let from = page.parent.replace(page.asked.to_string());
                let mut ev = CrawlEvent::url_candidate(&page.asked, from, page.depth);
                ev.params = query_keys(&page.asked);
                let _ = tx.send(ev).await;
            }
            let print = structure_print(&page);
            let known = read.contains_key(page.url.as_str());
            if !known && page.error.is_none() {
                read.insert(page.url.to_string(), print);
            }
            // The scope was asked about the first address only, and an exclusion can
            // name the other.
            let left_scope =
                page.url != page.asked && place(page.url.as_str(), &page.url).is_none();
            let skip = known || left_scope;
            if !skip {
                let _ = tx.send(CrawlEvent::url_fetched(&page)).await;
            }

            // What did the parameter values asked for actually serve?
            judge_params(&mut routes, &page.asked, print, &mut frontier, &tx).await;
            if skip {
                let _ = tx
                    .send(CrawlEvent::progress(pages_crawled, max_pages))
                    .await;
                continue;
            }

            if let Some(loc) = &page.redirect
                && in_scope(loc, &page.url, &params, &seed_host).is_none()
                && let Ok(to) = page.url.join(loc)
                && matches!(to.scheme(), "http" | "https")
            {
                off_scope_redirects += 1;
                first_off_scope.get_or_insert_with(|| (page.url.to_string(), to.to_string()));
            }

            for raw in &page.links {
                if visited.len() >= MAX_VISITED {
                    break;
                }
                let child = match place(raw, &page.url) {
                    Some(c) => c,
                    None => continue,
                };
                // Never walk out of our own session.
                if params.auth.is_some() && ends_session(&child) {
                    continue;
                }
                let key = routes.norm_key(&child);
                if !visited.insert(key) {
                    continue;
                }
                // A link naming an action is a button someone drew as a link.
                // Report it, so the operator knows the endpoint is there, and do
                // not press it.
                if let Some(verb) = cfx_surface::action::in_url(child.as_str()) {
                    state_skipped += 1;
                    if !state_verbs.contains(&verb) {
                        state_verbs.push(verb);
                    }
                    let _ = tx
                        .send(CrawlEvent::url_candidate(
                            &child,
                            Some(page.url.to_string()),
                            page.depth + 1,
                        ))
                        .await;
                    continue;
                }
                if is_static_asset(&child) {
                    // In-scope static asset: not crawled as a page, but (when capture_static) surfaced
                    // as inventory if it's a trackable code/config file (css/json/map/wasm). Media
                    // (images/fonts/av) stays dropped as noise. JS is not here - it isn't static-listed,
                    // so it's fetched above and its body hashed.
                    if params.capture_static && is_trackable_static(&child) {
                        let _ = tx
                            .send(CrawlEvent::url_candidate(
                                &child,
                                Some(page.url.to_string()),
                                page.depth + 1,
                            ))
                            .await;
                    }
                    continue;
                }
                let child_depth = page.depth + 1;
                let parent = Some(page.url.to_string());
                if child_depth > max_depth {
                    let _ = tx
                        .send(CrawlEvent::url_candidate(&child, parent, child_depth))
                        .await;
                    continue;
                }
                // A value of a parameter we have not judged yet is held rather
                // than queued once the probe budget is spent, and released if
                // the parameter turns out to route content.
                if routes.admit(&child, child_depth, &parent) {
                    frontier.push_back((child, child_depth, parent));
                    // Emitted when fetched (or drained as a candidate below).
                }
            }

            // Client-side routes go to the headless tier rather than being fetched:
            // a SPA answers all of them with the same shell.
            for r in page.client_routes.iter() {
                // The headless tier visits no more than this many.
                if client_routes.len() >= params.browser_pages {
                    break;
                }
                if let Ok(u) = page.url.join(r)
                    && !client_routes.contains(&u)
                {
                    client_routes.push(u);
                }
            }
            if page.api_calls.cut || page.forms.cut || page.client_routes.cut {
                cut_pages += 1;
                first_cut.get_or_insert_with(|| page.url.to_string());
            }

            // Mined write-verb API calls (axios.post/.put/...): surface each with its real method so
            // the asset graph records a POST/PUT/... operation the shape-discovery and injection
            // engines can then exercise, instead of a param-less GET they skip.
            for call in page.api_calls.iter() {
                let Some(child) = place(&call.url, &page.url) else {
                    continue;
                };
                let mut ev =
                    CrawlEvent::url_candidate(&child, Some(page.url.to_string()), page.depth + 1);
                ev.method = Some(call.method.clone());
                // The body shape travels with the call, because a field sent as
                // JSON and fuzzed as a form encoding never reaches the code
                // under test and the endpoint reads as clean.
                ev.body_type = call.body_type.clone();
                ev.body_params = call.body_params.clone();
                let _ = tx.send(ev).await;
            }

            // HTML forms -> testable operations. Resolve the action against the page (empty action =
            // the page's own URL), scope it, and emit with the form's method + fields so the injection
            // engine fuzzes the BODY of a POST form (SQLi/cmdi/XPath behind form submissions).
            for (action, method, fields) in page.forms.iter() {
                let raw = if action.is_empty() {
                    page.url.as_str()
                } else {
                    action.as_str()
                };
                let Some(child) = place(raw, &page.url) else {
                    continue;
                };
                let _ = tx
                    .send(CrawlEvent::form(
                        &child,
                        method,
                        fields,
                        Some(page.url.to_string()),
                        page.depth + 1,
                    ))
                    .await;
            }

            let _ = tx
                .send(CrawlEvent::progress(pages_crawled, max_pages))
                .await;
        }
    }

    // What the crawl declined to touch, and what it could not reach. Both are
    // said out loud: a crawl that quietly returns less than it should is worse
    // than one that returns nothing, because the number it returns gets believed.
    if state_skipped > 0 {
        state_verbs.sort();
        let _ = tx
            .send(CrawlEvent::note(format!(
                "skipped {state_skipped} link(s) that name an action rather than a page ({}). \
             They are reported as endpoints but never requested: following one changes the \
             application, and an application that draws its settings as links will happily let \
             a crawler switch them.",
                state_verbs.join(", ")
            )))
            .await;
    }
    if let Some((from, to)) = &first_off_scope {
        let _ = tx.send(CrawlEvent::note(format!(
            "{off_scope_redirects} page(s) answered with a redirect to a host outside this crawl's \
             scope, the first from {from} to {to}. A crawl does not follow a redirect off the \
             host it asked unless that host is in its scope, so nothing past it was crawled. \
             To crawl that site, start from the address the redirect names or add its \
             host to the crawl's scope.",
        ))).await;
    }
    if let Some(first) = &first_cut {
        let _ = tx.send(CrawlEvent::note(format!(
            "{cut_pages} page(s) name more than {MAX_MINED} API calls, forms or client-side routes, \
             the first {first}. The first {MAX_MINED} of each were kept and the rest left out.",
        ))).await;
    }
    let failed: u32 = fetch_errors.values().sum();
    if failed > 0 {
        let mut by: Vec<(&String, &u32)> = fetch_errors.iter().collect();
        by.sort_by(|a, b| b.1.cmp(a.1));
        let detail = by
            .iter()
            .map(|(r, n)| format!("{n} {r}"))
            .collect::<Vec<_>>()
            .join(", ");
        let share = (failed as f64 / pages_crawled.max(1) as f64 * 100.0).round() as u32;
        let _ = tx.send(CrawlEvent::note(format!(
            "{failed} of {pages_crawled} fetch(es) gave the crawl nothing to read ({share}%): {detail}. \
             Those pages contributed no links, no forms and no parameters, so treat this crawl's \
             coverage as that much short of what it looks like.",
        ))).await;
    }

    // Budget exhausted: surface the remaining known-but-unfetched URLs as candidates.
    // Values still held when the crawl ended (their parameter never got its
    // third probe) are reported as candidates rather than dropped: undecided is
    // not the same as uninteresting.
    let held = routes.params.into_values().flat_map(|p| p.held);
    for (u, d, parent) in frontier.into_iter().chain(held) {
        if !read.contains_key(u.as_str()) {
            let _ = tx.send(CrawlEvent::url_candidate(&u, parent, d)).await;
        }
    }

    if tx.is_closed() {
        return;
    }

    // Probe API-spec locations AFTER the link crawl so the burst of probe requests
    // (some apps rate-limit / serve their SPA for unknown paths) can't perturb the
    // main crawl. A bare REST API exposes no HTML/JS to crawl, but its
    // OpenAPI/Swagger doc lists every route; we harvest the spec's quoted path keys
    // as candidates so spec-defined endpoints still enter the asset graph.
    if params.parse_js {
        probe_specs(&client, &seed, &mut place, &tx).await;
    }

    // The headless tier last, on the routes everything above discovered.
    if params.browser {
        run_browser_tier(
            &seed,
            client.login.as_ref(),
            &seed_host,
            &params,
            &client_routes,
            &mut place,
            &tx,
        )
        .await;
    }

    // Last, as every tier above leaves such addresses out.
    if long_urls > 0 {
        let _ = tx
            .send(CrawlEvent::note(format!(
                "{long_urls} link(s), form(s), call(s) or route(s) name an address longer than \
                 {MAX_URL} characters. They were left out of the crawl's results.",
            )))
            .await;
    }

    let _ = tx.send(CrawlEvent::done(pages_crawled)).await;
}

/// The note a proxied crawl gets in place of the headless tier.
pub(crate) const HEADLESS_SKIPPED: &str = "headless tier skipped: Chrome cannot authenticate to \
     a SOCKS proxy, and this crawl sends through one. Endpoints that only exist once the \
     application is running were NOT looked for.";

/// Drive a real browser over the seed and the client-side routes, and report
/// what the running application asked for.
///
/// Runs last, and never blocks the crawl: a node without a browser gets a note
/// saying the tier did not run, which is a different result from it running and
/// finding nothing. A scan that confuses those two is lying about its coverage.
///
/// `login` is the seed as it was written, when that has a user and password.
async fn run_browser_tier(
    seed: &Url,
    login: Option<&Url>,
    seed_host: &str,
    params: &CrawlParams,
    client_routes: &[Url],
    place: &mut (impl FnMut(&str, &Url) -> Option<Url> + Send),
    tx: &mpsc::Sender<CrawlEvent>,
) {
    // Chrome is started with no proxy of its own, and it cannot authenticate to a
    // SOCKS proxy, so through one it would load every page from this machine's own
    // address. Skipped, and said, as on a machine with no browser.
    if params.egress.is_proxied() {
        let _ = tx
            .send(CrawlEvent::note(HEADLESS_SKIPPED.to_string()))
            .await;
        return;
    }
    let Some(exe) = cfx_browser::find_browser() else {
        let _ = tx
            .send(CrawlEvent::note(
                "the headless tier was requested but no browser was found. Set CFX_BROWSER to a \
             Chrome or Chromium binary. Endpoints that only exist once the application is running \
             were NOT looked for in this crawl."
                    .to_string(),
            ))
            .await;
        return;
    };
    let (browser, mut cdp) =
        match cfx_browser::Browser::launch(&exe, cfx_browser::no_sandbox(), &[]).await {
            Ok(b) => b,
            Err(e) => {
                let _ = tx.send(CrawlEvent::note(format!(
                    "the headless tier could not start a browser ({e}). Endpoints that only exist \
                 once the application is running were NOT looked for in this crawl."
                ))).await;
                return;
            }
        };
    // The seed first, then the routes the static tiers recovered. Those routes
    // are the lazily-loaded sections - the admin area, the reports section - and
    // loading one makes the application fetch its own data, which is the whole
    // reason to run a browser at all.
    let mut plan: Vec<Url> = vec![seed.clone()];
    for r in client_routes {
        if plan.len() >= params.browser_pages {
            break;
        }
        if !plan.contains(r) {
            plan.push(r.clone());
        }
    }

    // The browser loads a document only where the crawl itself may go. A
    // redirect, a script navigation or a frame pointing anywhere else is failed
    // before it is sent, so a hostile page cannot use the browser to reach a host
    // the operator never listed. An address longer than [`MAX_URL`] is in scope, and
    // the page may need it, so it loads and is left out of the results.
    let gate: cfx_browser::Gate = {
        let (base, scope, host) = (seed.clone(), params.clone(), seed_host.to_string());
        std::sync::Arc::new(move |u: &str| in_scope(u, &base, &scope, &host).is_some())
    };

    if let Some(login) = login {
        cdp.sign_in(login.clone());
    }

    let mut seen = Seen::default();
    let mut visited = 0usize;
    let mut refused: Vec<String> = Vec::new();
    for url in &plan {
        let Ok(v) = cfx_browser::visit(&mut cdp, url.as_str(), gate.clone(), false).await else {
            continue;
        };
        for r in v.refused {
            if !refused.contains(&r) {
                refused.push(r);
            }
        }
        // What the browser read belongs to the page it ended on, which a redirect
        // makes different from the one it was sent to. A page off the crawl's
        // scope is dropped whole; one in scope has its links resolved against
        // itself, so nothing it says is filed under the address asked for.
        let Some(page) = v.final_url.as_deref().and_then(|f| place(f, url)) else {
            continue;
        };
        visited += 1;
        // The application filled its templates in before it asked, so an interpolation
        // left in an address here is a script's mistake. One the server itself wrote in
        // a link is in the HTML the static tiers read, and they report it.
        let mut place = |raw: &str| place(raw, &page).filter(|u| !unresolved(u.as_str()));
        for (method, raw) in v.requests {
            let Some(child) = place(&raw) else {
                continue;
            };
            if !seen.is_new(&method, &child) {
                continue;
            }
            let mut ev = CrawlEvent::url_candidate(&child, Some(page.to_string()), 1);
            ev.method = Some(method);
            let _ = tx.send(ev).await;
        }
        // The DOM the application built, which is where a client-rendered
        // page's links live. They are not in the HTML the server sent.
        if !v.dom.is_empty() {
            let mut links = Vec::new();
            extract_html(&v.dom, &scripts(&v.dom), &mut links);
            for raw in links {
                let Some(child) = place(&raw) else {
                    continue;
                };
                if !seen.is_new("GET", &child) {
                    continue;
                }
                let _ = tx
                    .send(CrawlEvent::url_candidate(&child, Some(page.to_string()), 1))
                    .await;
            }
        }
    }
    browser.shutdown().await;
    if let Some(first) = refused.first() {
        let _ = tx.send(CrawlEvent::note(format!(
            "headless tier: the browser was stopped from loading {} page(s) outside this crawl's \
             scope, the first {first}, where a redirect, a script or a frame pointed it. Nothing \
             was sent there. To crawl that site, add its host to the crawl's scope.",
            refused.len()
        ))).await;
    }
    if seen.cut {
        let _ = tx
            .send(CrawlEvent::note(format!(
                "headless tier: its pages name more than {MAX_VISITED} different requests and \
                 links. The first {MAX_VISITED} were kept and the rest left out.",
            )))
            .await;
    }
    let _ = tx.send(CrawlEvent::note(format!(
        "headless tier: loaded {visited} page(s) in a real browser and recorded {} request(s) the \
         running application made. It navigates and never clicks, because a crawler that presses \
         whatever it finds eventually presses \"delete\" on somebody's live data.",
        seen.kept.len()
    ))).await;
}

/// The requests and links the headless tier has reported, each as a hash: a page can build
/// any number of links, and each is as long as the page's own path with it.
#[derive(Default)]
struct Seen {
    kept: HashSet<u64>,
    hasher: RandomState,
    /// Whether one was left out for being past [`MAX_VISITED`].
    cut: bool,
}

impl Seen {
    /// Whether this one is to be reported: it was not yet, and there is room for it.
    fn is_new(&mut self, method: &str, url: &Url) -> bool {
        let hash = self.hasher.hash_one((method, url.as_str()));
        if self.kept.contains(&hash) {
            return false;
        }
        if self.kept.len() >= MAX_VISITED {
            self.cut = true;
            return false;
        }
        self.kept.insert(hash)
    }
}

// ---------------------------------------------------------------------------
// Fetch + extract
// ---------------------------------------------------------------------------

/// The most of a response body the crawler reads, decoded. The body is the
/// scanned target's to write, and a small gzip can inflate to gigabytes.
pub(crate) const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// A response body as text, read no further than [`MAX_BODY_BYTES`].
pub(crate) async fn body_text(mut resp: transport::Response) -> Result<String, transport::Error> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let take = chunk.len().min(MAX_BODY_BYTES - buf.len());
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() == MAX_BODY_BYTES {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

async fn fetch_page(
    client: &Client,
    url: Url,
    depth: u32,
    parent: Option<String>,
    parse_js: bool,
) -> Result<Page, tokio::task::JoinError> {
    let mut page = Page {
        params: query_keys(&url),
        asked: url.clone(),
        url: url.clone(),
        depth,
        parent,
        status: 0,
        error: None,
        content_type: String::new(),
        links: Vec::new(),
        api_calls: Mined::default(),
        forms: Mined::default(),
        content_hash: String::new(),
        client_routes: Mined::default(),
        redirect: None,
    };

    // One retry, then the truth. A small application closing a pooled connection
    // is ordinary and costs nothing to redo; a target that is genuinely gone says
    // so twice. Either way the reason is kept, because a crawl that turns every
    // transport failure into an empty page is the cheapest way to report that a
    // site has nothing on it.
    let mut attempt = client.send(url.clone()).await;
    if attempt.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        attempt = client.send(url).await;
    }

    match attempt {
        Ok(resp) => {
            page.url = resp.url().clone();
            page.url.set_fragment(None);
            page.params = query_keys(&page.url);
            page.status = resp.status().as_u16();
            if resp.status().is_redirection()
                && let Some(loc) = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
            {
                page.links.push(loc.to_string());
                page.redirect = Some(loc.to_string());
            }
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            page.content_type = ct.split(';').next().unwrap_or("").trim().to_lowercase();

            if page.is_texty()
                && let Ok(body) = body_text(resp).await
            {
                // Reading megabytes of it takes long enough to keep everything else on
                // this thread waiting.
                return tokio::task::spawn_blocking(move || {
                    page.read(&body, parse_js);
                    page
                })
                .await;
            }
        }
        Err(e) => {
            page.status = 0;
            page.error = Some(fetch_reason(&e));
        }
    }

    Ok(page)
}

impl Page {
    fn is_html(&self) -> bool {
        self.content_type.contains("html")
    }

    fn is_js(&self) -> bool {
        let path = self.url.path().to_lowercase();
        self.content_type.contains("javascript") || path.ends_with(".js") || path.ends_with(".mjs")
    }

    fn is_source_map(&self) -> bool {
        self.url.path().to_lowercase().ends_with(".map")
    }

    /// Where in the body, one served as HTML, its scripts are. All of a script is, or of
    /// its map, when the server calls it HTML; the page it answers with for one it does
    /// not have begins with a tag.
    fn scripts(&self, body: &str) -> Vec<Range<usize>> {
        let text = body.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
        if (self.is_js() || self.is_source_map()) && !text.starts_with('<') {
            std::iter::once(0..body.len()).collect()
        } else {
            scripts(body)
        }
    }

    /// Whether the body is something to read.
    fn is_texty(&self) -> bool {
        self.is_html()
            || self.is_js()
            || ["json", "xml", "text"]
                .iter()
                .any(|t| self.content_type.contains(t))
    }

    /// Take from the body what it names: links, forms, fields, calls and routes.
    fn read(&mut self, body: &str, parse_js: bool) {
        // The page's own links before what its scripts quote: they are queued in this order,
        // and the page budget can end the crawl before the last of them.
        let html_scripts = self.is_html().then(|| self.scripts(body));
        if let Some(scripts) = &html_scripts {
            extract_html(body, scripts, &mut self.links);
        }
        if parse_js {
            extract_js(body, &mut self.links);
            extract_js_calls(body, &mut self.api_calls);
        }
        if let Some(scripts) = &html_scripts {
            extract_input_names(body, 0..body.len(), scripts, &mut self.params);
            extract_forms(body, scripts, &mut self.forms);
        } else {
            // js / json / xml / text: hash the body so the asset graph can change-monitor it.
            self.content_hash = sha256_hex(body.as_bytes());
            // A source map is the bundle's original source, which is what the minifier
            // folded the readable paths out of. It is queued rather than fetched here so
            // it goes through the same scope, budget and dedup as anything else.
            if parse_js && self.is_js() {
                let here = self.url.as_str();
                self.links.extend(crate::spa::source_map_url(here, body));
                self.links
                    .extend(crate::spa::chunk_urls(here, body, SPA_CHUNK_LIMIT));
                crate::spa::route_paths(body, &mut self.client_routes);
            }
            // A `.map` is JSON, so it is not read as JS above. Mining the sources it
            // carries is the whole point of having fetched it.
            if parse_js && self.is_source_map() {
                for src in crate::spa::sources_from_map(body) {
                    extract_js(&src, &mut self.links);
                    extract_js_calls(&src, &mut self.api_calls);
                    crate::spa::route_paths(&src, &mut self.client_routes);
                }
            }
        }
        self.links.extend(self.client_routes.iter().cloned());
        dedup(&mut self.links);
        dedup(&mut self.params);
    }
}

/// Fetch well-known OpenAPI/Swagger locations and harvest their route keys, so a
/// bare API (no crawlable HTML/JS) still yields its endpoints. Runs before the
/// main crawl and emits candidates directly; it never touches the crawl frontier.
async fn probe_specs(
    client: &Client,
    seed: &Url,
    place: &mut (impl FnMut(&str, &Url) -> Option<Url> + Send),
    tx: &mpsc::Sender<CrawlEvent>,
) {
    const SPEC_PATHS: &[&str] = &[
        "/openapi.json",
        "/swagger.json",
        "/api-docs",
        "/v2/api-docs",
        "/v3/api-docs",
        "/swagger/v1/swagger.json",
        "/api/openapi.json",
        "/api-docs/swagger.json",
        "/swagger/doc.json",
        "/api/swagger.json",
    ];
    // Probe all locations concurrently with a short timeout: on an app that serves
    // its SPA for unknown paths, sequential probing with the full crawl timeout
    // would starve the actual crawl. Capped so the whole pass is a few seconds.
    let mut set = tokio::task::JoinSet::new();
    for p in SPEC_PATHS {
        let url = match seed.join(p) {
            Ok(u) => u,
            Err(_) => continue,
        };
        let client = client.clone();
        set.spawn(async move {
            let resp = tokio::time::timeout(std::time::Duration::from_secs(5), client.send(url))
                .await
                .ok()?
                .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_lowercase();
            if !ct.contains("json") {
                return None;
            }
            let answered = resp.url().clone();
            let body = tokio::time::timeout(std::time::Duration::from_secs(6), body_text(resp))
                .await
                .ok()?
                .ok()?;
            // Only harvest something that actually looks like an API spec.
            if !(body.contains("\"paths\"")
                || body.contains("\"swagger\"")
                || body.contains("\"openapi\""))
            {
                return None;
            }
            Some((answered, body))
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok(Some((url, body))) = joined {
            let mut links = Vec::new();
            extract_js(&body, &mut links);
            dedup(&mut links);
            for raw in &links {
                if let Some(child) = place(raw, &url) {
                    let _ = tx
                        .send(CrawlEvent::url_candidate(&child, Some(url.to_string()), 1))
                        .await;
                }
            }
        }
    }
}

fn extract_html(body: &str, scripts: &[Range<usize>], out: &mut Vec<String>) {
    for c in RE_HTML_ATTR.captures_iter(body) {
        if let Some(m) = c.get(1) {
            out.extend(attr_address(scripts, m.start(), m.as_str()));
        }
    }
}

/// Where in an HTML page its scripts are.
fn scripts(body: &str) -> Vec<Range<usize>> {
    RE_SCRIPT
        .captures_iter(body)
        .filter_map(|c| c.get(1))
        .map(|m| m.range())
        .collect()
}

/// Whether what is at `at` of an HTML page is in one of its scripts.
fn in_script(scripts: &[Range<usize>], at: usize) -> bool {
    let next = scripts.partition_point(|s| s.end <= at);
    scripts.get(next).is_some_and(|s| s.contains(&at))
}

/// The address the attribute at `at` of an HTML page holds. As written where the server
/// wrote it, `${` and all; inside a script it is markup the script builds, as in
/// `` `<a href="/orders/${id}">` ``.
fn attr_address(scripts: &[Range<usize>], at: usize, raw: &str) -> Option<String> {
    if in_script(scripts, at) {
        script_address(raw, true)
    } else {
        Some(raw.to_string())
    }
}

/// Each `<form>` on the page that has a field. Field names come from the inputs
/// INSIDE that form, so a POST form's fields are attributed to the form's action + POST method rather
/// than smeared across the page as query params. Empty action = submits to the page's own URL.
/// A method a script fills in is not known, and the form counts as one without.
fn extract_forms(body: &str, scripts: &[Range<usize>], out: &mut Mined<Form>) {
    for f in RE_FORM.captures_iter(body) {
        let at = f.get(0).map(|m| m.start()).unwrap_or(0);
        let attrs = f.get(1).map(|m| m.as_str()).unwrap_or("");
        let action = RE_ATTR_ACTION
            .captures(attrs)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim())
            .unwrap_or_default();
        let Some(action) = attr_address(scripts, at, action) else {
            continue;
        };
        let method = RE_ATTR_METHOD
            .captures(attrs)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_uppercase())
            .filter(|m| !m.is_empty())
            .filter(|m| !(in_script(scripts, at) && unresolved(m)))
            .unwrap_or_else(|| "GET".into());
        let mut fields = Vec::new();
        if let Some(inner) = f.get(2) {
            extract_input_names(body, inner.range(), scripts, &mut fields);
        }
        dedup(&mut fields);
        if !fields.is_empty() && !out.add((action, method, fields)) {
            return;
        }
    }
}

/// The names of the fields in `part` of an HTML page, without those a script fills in.
fn extract_input_names(
    body: &str,
    part: Range<usize>,
    scripts: &[Range<usize>],
    out: &mut Vec<String>,
) {
    let start = part.start;
    for c in RE_INPUT_NAME.captures_iter(&body[part]) {
        if let Some(m) = c.get(1)
            && !(unresolved(m.as_str()) && in_script(scripts, start + m.start()))
        {
            out.push(m.as_str().to_string());
        }
    }
}

fn extract_js(body: &str, out: &mut Vec<String>) {
    for c in RE_JS_PATH
        .captures_iter(body)
        .chain(RE_JS_CALL.captures_iter(body))
    {
        out.extend(c.get(1).and_then(|m| quoted_address(body, m)));
    }
    extract_js_templates(body, out);
}

/// Template-literal URLs, in a call or not: `` `${API}/users/${id}/orders` ``.
///
/// The other two patterns find such a path only as the argument of a call. This one
/// finds it wherever it is written, as in `` const u = `${API}/users/${id}`; fetch(u) ``:
/// interpolation is how a bundle writes any URL with an id in it, which is most of the
/// interesting ones.
///
/// A leading `${...}` is a base-URL constant and is dropped; the rest has to
/// start with `/` to be a path we can resolve. Interior interpolations become
/// `1`, because a fetchable URL is what the frontier takes: `/users/{id}/orders`
/// describes the endpoint better but nothing downstream of this event carries
/// path-parameter metadata, and a URL nothing can request is worth less than one
/// that answers.
fn extract_js_templates(body: &str, out: &mut Vec<String>) {
    for c in RE_JS_TEMPLATE.captures_iter(body) {
        let Some(raw) = c.get(1).map(|m| m.as_str()) else {
            continue;
        };
        if let Some(u) = template_to_path(raw) {
            out.push(u);
        }
    }
}

/// Whether an address still has an interpolation in it that nothing filled in.
pub(crate) fn unresolved(address: &str) -> bool {
    RE_UNRESOLVED.is_match(address)
}

/// The address between the quotes of a string at `quoted` in a script.
fn quoted_address(body: &str, quoted: regex::Match) -> Option<String> {
    script_address(quoted.as_str(), body[..quoted.start()].ends_with('`'))
}

/// An address as a script writes it, with the interpolations of a template filled in.
/// `None` for a template that is not an address, and for any other string with an
/// interpolation in it, which is not one the script would ever ask for as it stands.
fn script_address(raw: &str, template: bool) -> Option<String> {
    let address = if template && raw.contains("${") {
        template_to_path(raw)?
    } else {
        raw.to_string()
    };
    (!unresolved(&address)).then_some(address)
}

/// `${API}/users/${id}/orders` -> `/users/1/orders`, and `${API}/search?q=${text}` ->
/// `/search?q=1`. `None` when the result is not an address we could ask for.
fn template_to_path(raw: &str) -> Option<String> {
    // Stands for each interpolation until its place in the address is known. The text
    // between them never has one: a template with a brace there is not a URL to begin with.
    const HOLE: char = '{';
    let mut filled = String::with_capacity(raw.len());
    let mut rest = raw.trim();
    loop {
        let at = rest.find("${");
        let text = &rest[..at.unwrap_or(rest.len())];
        if text.contains(['{', '}', ' ', '`']) {
            return None;
        }
        filled.push_str(text);
        let Some(at) = at else { break };
        // It ends at the brace that closes it, past the ones of an object in it.
        let mut open = 0usize;
        let end = rest[at..].find(|c: char| {
            match c {
                '{' => open += 1,
                '}' => open -= 1,
                _ => return false,
            }
            open == 0
        })?;
        // An object is how a call builds a query, `?${qs({page: 1})}`, and no part of a path.
        if rest[at + 2..at + end].contains('{') && !filled.contains('?') {
            return None;
        }
        filled.push(HOLE);
        rest = &rest[at + end + 1..];
    }
    // A leading interpolation is a base-URL constant, not a segment.
    let based = filled.strip_prefix(HOLE);
    let s = based.unwrap_or(&filled);
    if based.is_some() && !s.starts_with('/') {
        return None;
    }
    // A host is taken only when all of it is written there.
    let host = s
        .find("//")
        .filter(|at| !s[..*at].contains(['/', '?', HOLE]))
        .and_then(|at| s[at + 2..].split(['/', '?']).next());
    if host.is_some_and(|h| h.contains(HOLE)) {
        return None;
    }
    let (path, query) = s.split_once('?').unwrap_or((s, ""));
    // `${this.host}/${id}` says nothing of where it goes: the path is in the constant.
    if based.is_some() && !path.contains(char::is_alphanumeric) {
        return None;
    }
    // Neither a path nor a query, as in `key-${id}`.
    if !s.contains(['/', '?']) {
        return None;
    }
    // A parameter whose name is not known here, in whole or in part, is left out.
    let known = |pair: &&str| {
        let name = pair.split('=').next().unwrap_or_default();
        !pair.is_empty() && !name.contains(HOLE)
    };
    let query: Vec<&str> = query.split('&').filter(known).collect();
    let mut out = path.to_string();
    if !query.is_empty() {
        out.push('?');
        out.push_str(&query.join("&"));
    }
    let out = out.replace(HOLE, "1");
    (out.len() >= 2).then_some(out)
}

// ---------------------------------------------------------------------------
// URL helpers
// ---------------------------------------------------------------------------

fn normalize_seed(seed: &str) -> Option<Url> {
    let s = seed.trim();
    if s.is_empty() {
        return None;
    }
    let with_scheme = if s.starts_with("http://") || s.starts_with("https://") {
        s.to_string()
    } else {
        format!("http://{s}")
    };
    Url::parse(&with_scheme).ok()
}

/// Reduce a transport failure to a short, countable reason.
///
/// The wording matters more than it looks. "141 fetches returned nothing" sends
/// someone to read the crawler; "141 fetches failed to connect: TLS" sends them
/// to the one link that switched the session to https on a plaintext port, which
/// is where the fault actually was.
///
/// Takes `transport::Error`, not `reqwest::Error`. Those are the same type only in
/// the default build: with `impersonate` on, `transport` re-exports wreq and
/// naming reqwest here stops ambulo compiling at all. It was written as
/// `&reqwest::Error` on 2026-09-11 and no release build succeeded after that,
/// because the only thing that compiles with the feature is the release script
/// and CI does not.
fn fetch_reason(e: &transport::Error) -> String {
    if e.is_timeout() {
        return "timed out".into();
    }
    if e.is_redirect() {
        return "too many redirects".into();
    }
    if e.is_connect() {
        // A redirect onto https against a port that speaks plain HTTP fails here,
        // and it is worth naming because a crawl can cause it to itself.
        let s = e.to_string().to_ascii_lowercase();
        if s.contains("tls") || s.contains("ssl") || s.contains("handshake") {
            return "TLS handshake failed".into();
        }
        return "could not connect".into();
    }
    if e.is_body() || e.is_decode() {
        return "response body unreadable".into();
    }
    "request failed".into()
}

/// Does this URL end the session we are crawling with?
///
/// An authenticated crawl that follows a logout link destroys its own session
/// and silently finishes the job as an anonymous one. Nothing errors: the
/// remaining pages come back as the login form, they crawl fine, and the run
/// looks successful while covering none of the authenticated surface. Measured
/// against DVWA and bWAPP, that is exactly what happened - the injection pass
/// that followed found 2 and 1 findings where it had found 9 and 7.
///
/// Only consulted when the crawl carries credentials. Without them there is no
/// session to protect and a logout page is an ordinary page.
fn ends_session(url: &Url) -> bool {
    const MARKS: &[&str] = &[
        "logout",
        "log-out",
        "log_out",
        "signout",
        "sign-out",
        "sign_out",
        "logoff",
        "log-off",
        "deauth",
        "session/end",
        "session/destroy",
    ];
    let path = url.path().to_ascii_lowercase();
    let query = url.query().unwrap_or("").to_ascii_lowercase();
    MARKS.iter().any(|m| path.contains(m) || query.contains(m))
}

/// Resolve a raw link against the page URL and apply scope rules. Returns the
/// canonical (fragment-stripped) URL if it is in the crawl's scope, however long it is.
fn in_scope(raw: &str, base: &Url, params: &CrawlParams, seed_host: &str) -> Option<Url> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("mailto:")
        || lower.starts_with("javascript:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
        || lower.starts_with("blob:")
        || raw.starts_with('#')
    {
        return None;
    }

    let mut url = base.join(raw).ok()?;
    match url.scheme() {
        "http" | "https" => {}
        _ => return None,
    }
    url.set_fragment(None);

    let host = url.host_str()?.to_lowercase();
    let listed = host == seed_host
        || (params.include_subdomains && host.ends_with(&format!(".{seed_host}")))
        || params.scope_hosts.iter().any(|s| {
            let s = s.to_lowercase();
            host == s || host.ends_with(&format!(".{s}"))
        });
    // Following external links opens the crawl to hosts nobody listed, but not
    // to the node's own network: a page or a redirect that names a loopback,
    // private or link-local address is not an external site. The operator can
    // still list such a host.
    let in_scope = listed || (params.follow_external && !transport::guard::is_internal_host(&host));
    if !in_scope {
        return None;
    }
    if !params.same_host
        && !params.include_subdomains
        && !params.follow_external
        && host != seed_host
    {
        return None;
    }

    // An exclusion holds for a page whether or not the link to it has a user and password.
    let bare = without_login(url.clone()).0;
    if params.exclude.iter().any(|p| {
        !p.is_empty()
            && [&url, &bare]
                .iter()
                .any(|u| u.as_str().contains(p.as_str()))
    }) {
        return None;
    }

    Some(url)
}

fn query_keys(url: &Url) -> Vec<String> {
    let mut v: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
    dedup(&mut v);
    v
}

fn is_static_asset(url: &Url) -> bool {
    let path = url.path().to_lowercase();
    const EXT: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp", ".css", ".woff",
        ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3", ".wav", ".avi", ".mov", ".pdf",
        ".zip", ".gz", ".tar", ".rar", ".7z",
    ];
    EXT.iter().any(|e| path.ends_with(e))
}

/// A static asset worth inventorying (code/config), as opposed to media noise. These carry attack
/// surface / change signal; images/fonts/audio/video/archives don't.
fn is_trackable_static(url: &Url) -> bool {
    let path = url.path().to_lowercase();
    const EXT: &[&str] = &[".css", ".json", ".map", ".wasm", ".xml"];
    EXT.iter().any(|e| path.ends_with(e))
}

/// Lowercase hex sha256 (no `hex` crate dependency).
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn dedup(v: &mut Vec<String>) {
    let mut seen = HashSet::new();
    v.retain(|s| !s.is_empty() && seen.insert(s.clone()));
}

#[cfg(test)]
mod normalize_seed_tests {
    use super::normalize_seed;

    #[test]
    fn adds_scheme_and_keeps_existing() {
        assert_eq!(
            normalize_seed("example.com").unwrap().as_str(),
            "http://example.com/"
        );
        assert_eq!(normalize_seed("https://x.com/a").unwrap().scheme(), "https");
    }

    #[test]
    fn empty_is_none() {
        assert!(normalize_seed("").is_none());
        assert!(normalize_seed("   ").is_none());
    }
}

#[cfg(test)]
mod session_tests {
    use super::{Url, ends_session};

    #[test]
    fn logout_shapes_are_refused() {
        for u in [
            "http://h/logout.php",
            "http://h/users/sign_out",
            "http://h/account/log-out",
            "http://h/index.php?do=logout",
            "http://h/auth/signout?next=/",
            "http://h/session/destroy",
        ] {
            assert!(
                ends_session(&Url::parse(u).unwrap()),
                "{u} should be refused"
            );
        }
    }

    #[test]
    fn ordinary_pages_are_not() {
        for u in [
            "http://h/products/logoutdoor-furniture",
            "http://h/blog/how-we-handle-sessions",
            "http://h/login",
            "http://h/index.php?page=user-info.php",
        ] {
            let refused = ends_session(&Url::parse(u).unwrap());
            if u.contains("logoutdoor") {
                // A substring match costs us one page on a site that sells
                // outdoor furniture. Recorded rather than hidden: losing a
                // product page is cheaper than losing the whole session.
                assert!(refused);
            } else {
                assert!(!refused, "{u} should be crawled");
            }
        }
    }
}

#[cfg(test)]
mod route_sense_tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn page(url: &str, links: &[&str], status: u16) -> Page {
        Page {
            asked: u(url),
            url: u(url),
            depth: 0,
            parent: None,
            status,
            error: None,
            content_type: "text/html".into(),
            links: links.iter().map(|l| l.to_string()).collect(),
            params: Vec::new(),
            api_calls: Mined::default(),
            forms: Mined::default(),
            content_hash: String::new(),
            client_routes: Mined::default(),
            redirect: None,
        }
    }

    /// What was decided of the one parameter of `url`.
    fn role_of(r: &RouteSense, url: &str) -> ParamRole {
        r.role(r.keyed(&u(url))[0].0)
    }

    #[test]
    fn a_parameter_serving_one_template_collapses() {
        // /item?id=1..3 render the same page with different text: one endpoint.
        let mut r = RouteSense::default();
        for id in ["1", "2", "3"] {
            let url = u(&format!("http://h/item?id={id}"));
            assert!(
                r.admit(&url, 1, &None),
                "probe value {id} should be crawled"
            );
            let p = page(url.as_str(), &["/item?id=9", "/home"], 200);
            r.observe(&url, structure_print(&p));
        }
        assert_eq!(role_of(&r, "http://h/item?id=4"), ParamRole::Data);
        // Now the value stops mattering, so a fourth id is the same endpoint.
        assert_eq!(
            r.norm_key(&u("http://h/item?id=4")),
            r.norm_key(&u("http://h/item?id=5"))
        );
    }

    #[test]
    fn a_parameter_serving_different_pages_is_followed() {
        let mut r = RouteSense::default();
        let probes = [
            ("home.php", vec!["/index.php?page=a", "/logout.php"]),
            ("login.php", vec!["/index.php?page=b"]),
            (
                "lookup.php",
                vec!["/index.php?page=c", "/help.php", "/x.php"],
            ),
        ];
        // Everything discovered past the probe budget is held, not dropped.
        for extra in 0..40 {
            let url = u(&format!("http://h/index.php?page=extra{extra}.php"));
            r.admit(&url, 1, &None);
        }
        let mut released = 0;
        for (val, links) in probes {
            let url = u(&format!("http://h/index.php?page={val}"));
            let p = page(url.as_str(), &links, 200);
            let (rel, _notes) = r.observe(&url, structure_print(&p));
            released += rel.len();
        }
        assert_eq!(role_of(&r, "http://h/index.php?page=z"), ParamRole::Routing);
        assert!(
            released >= 37,
            "held values must be released, got {released}"
        );
        assert_ne!(
            r.norm_key(&u("http://h/index.php?page=a.php")),
            r.norm_key(&u("http://h/index.php?page=b.php"))
        );
    }

    #[test]
    fn the_probe_budget_bounds_the_cost() {
        let mut r = RouteSense::default();
        let admitted = (0..50)
            .filter(|i| r.admit(&u(&format!("http://h/x?q=v{i}")), 1, &None))
            .count();
        assert_eq!(admitted, ROUTE_PROBE_VALUES);
    }

    /// One page can settle two parameters, and what was held for either is released.
    #[test]
    fn a_page_that_settles_two_parameters_releases_the_links_of_both() {
        let mut r = RouteSense::default();
        let link = |cat: u32, id: u32| u(&format!("http://h/view?cat={cat}&id={id}"));
        for n in 1..=3 {
            assert!(r.admit(&link(n, n), 1, &None));
        }
        let held = [link(4, 1), link(5, 2), link(1, 9)];
        for url in &held {
            assert!(!r.admit(url, 1, &None), "{url}");
        }
        let (mut released, mut notes) = (Vec::new(), Vec::new());
        for n in 1..=3 {
            let (urls, said) = r.observe(&link(n, n), n.into());
            released.extend(urls.into_iter().map(|(url, _, _)| url));
            notes.extend(said);
        }
        released.sort();
        let mut held = held.to_vec();
        held.sort();
        assert_eq!(released, held);
        assert_eq!(notes.len(), 2, "{notes:?}");
    }

    #[test]
    fn the_headless_tier_reports_only_so_many_addresses() {
        fn new(seen: &mut Seen) -> usize {
            let links = (0..MAX_VISITED).map(|n| u(&format!("http://h/{n}")));
            links.filter(|link| seen.is_new("GET", link)).count()
        }
        let mut seen = Seen::default();
        assert_eq!(new(&mut seen), MAX_VISITED);
        assert!(!seen.cut);
        assert_eq!(new(&mut seen), 0);
        assert!(!seen.cut, "one reported already is not left out");
        assert!(!seen.is_new("POST", &u("http://h/0")) && seen.cut);
        assert_eq!(seen.kept.len(), MAX_VISITED);
    }

    #[test]
    fn only_so_many_parameters_are_judged() {
        let mut r = RouteSense::default();
        let values = |r: &mut RouteSense, path: &str| {
            let link = |i| u(&format!("http://h/{path}?q=v{i}"));
            (0..50).filter(|i| r.admit(&link(*i), 1, &None)).count()
        };
        assert_eq!(values(&mut r, "early"), ROUTE_PROBE_VALUES);
        for page in 0..11 {
            let names: Vec<String> = (0..MAX_PARAMS / 10).map(|n| n.to_string()).collect();
            let url = u(&format!("http://h/{page}?{}", names.join("&")));
            assert!(r.admit(&url, 1, &None));
            r.observe(&url, 1);
        }
        assert_eq!(r.params.len(), MAX_PARAMS);
        // One already known is still judged, and one past the last is not held to the
        // probe budget, as nothing would ever release what it held.
        assert_eq!(values(&mut r, "early"), ROUTE_PROBE_VALUES);
        assert_eq!(values(&mut r, "late"), 50);
    }

    #[test]
    fn structure_ignores_content_but_not_shape() {
        let a = page("http://h/a", &["/one", "/two"], 200);
        let b = page("http://h/b", &["/one", "/two"], 200);
        let c = page("http://h/c", &["/one", "/two", "/three"], 200);
        assert_eq!(structure_print(&a), structure_print(&b));
        assert_ne!(structure_print(&a), structure_print(&c));
    }
}

#[cfg(test)]
mod template_tests {
    use super::*;

    fn found(js: &str) -> Vec<String> {
        let mut out = Vec::new();
        extract_js_templates(js, &mut out);
        out
    }

    #[test]
    fn an_interpolated_api_url_becomes_a_fetchable_path() {
        let js = "fetch(`${API_BASE}/users/${userId}/orders`)";
        assert_eq!(found(js), vec!["/users/1/orders".to_string()]);
    }

    #[test]
    fn a_plain_template_path_survives_unchanged() {
        assert_eq!(
            found("axios.get(`/api/v2/profile`)"),
            vec!["/api/v2/profile"]
        );
    }

    #[test]
    fn several_interpolations_all_become_values() {
        let js = "`/orgs/${org}/repos/${repo}/issues`";
        assert_eq!(found(js), vec!["/orgs/1/repos/1/issues".to_string()]);
    }

    #[test]
    fn a_template_that_is_not_a_path_is_not_offered_as_one() {
        // Prose, a CSS rule and a relative reference are all backtick strings
        // and none of them is a URL we could request.
        assert!(found("`hello ${name}, welcome`").is_empty());
        assert!(found("`translate(${x}px)`").is_empty());
        assert!(found("`users/${id}`").is_empty());
    }

    fn mined(js: &str) -> Vec<String> {
        let mut out = Vec::new();
        extract_js(js, &mut out);
        dedup(&mut out);
        out
    }

    #[test]
    fn a_call_in_minified_angular_code_gives_the_address_its_template_makes() {
        let js = "class t{hostServer=Z.hostServer;http=m(he);find(t){return \
            this.http.get(`${this.hostServer}/rest/basket/${t}`)}applyCoupon(t,i){return \
            this.http.put(`${this.hostServer}/rest/basket/${t}/coupon/${i}`,{}).pipe(W(e=>\
            e.discount))}setup(e){return this.http.post(`${Z.hostServer}/rest/2fa/setup`,\
            JSON.stringify({password:e}))}search(t){return \
            this.http.get(`${this.hostServer}/rest/products/search?q=${t}`)}}";
        assert_eq!(
            mined(js),
            [
                "/rest/basket/1",
                "/rest/basket/1/coupon/1",
                "/rest/2fa/setup",
                "/rest/products/search?q=1",
            ]
        );
        let mut calls = Mined::default();
        extract_js_calls(js, &mut calls);
        let made: Vec<(&str, &str)> = calls
            .iter()
            .map(|c| (c.method.as_str(), c.url.as_str()))
            .collect();
        assert_eq!(
            made,
            [
                ("PUT", "/rest/basket/1/coupon/1"),
                ("POST", "/rest/2fa/setup"),
            ]
        );
        assert_eq!(calls[1].body_type.as_deref(), Some("json"));
        assert_eq!(calls[1].body_params, ["password"]);
    }

    #[test]
    fn an_xhr_to_a_template_gives_the_address_it_makes() {
        let mut calls = Mined::default();
        extract_js_calls(
            "x.open('DELETE',`${h}/api/items/${id}`);x.send()",
            &mut calls,
        );
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].url, "/api/items/1");
    }

    #[test]
    fn a_template_keeps_what_is_written_of_its_address() {
        for (template, address) in [
            ("${h}/search?q=${t}&page=${p}", "/search?q=1&page=1"),
            ("${h}/search?${rest}&page=${p}", "/search?page=1"),
            ("${h}/search?${k}=${v}", "/search"),
            ("${h}/search?${k}=${a&&b}&page=${p}", "/search?page=1"),
            ("${h}/search?q=${a&&b}&page=${p}", "/search?q=1&page=1"),
            ("${h}/list?sort_${k}=${v}", "/list"),
            ("${h}/list?filter[${k}]=${v}&page=${p}", "/list?page=1"),
            ("${h}/list?ids[]=${a}&${b}", "/list?ids[]=1"),
            ("${h}/odata/Users?$filter=${f}", "/odata/Users?$filter=1"),
            ("${h}/search?${new URLSearchParams({q:t})}", "/search"),
            ("/items?${qs.stringify({page:1,limit:20})}", "/items"),
            ("${h}/list?page=${p}&${qs({a:1})}", "/list?page=1"),
            ("${h}/list?${qs({a:1})}&page=${p}", "/list?page=1"),
            ("${h}/list?${qs({a:{b:{}}})}&page=${p}", "/list?page=1"),
            ("${h}/list?f=${enc({a:1})}&page=${p}", "/list?f=1&page=1"),
            ("api/users/${id}", "api/users/1"),
            ("/${slug}", "/1"),
            ("https://h.test/users/${id}", "https://h.test/users/1"),
            ("//h.test/users/${id}", "//h.test/users/1"),
            ("api/users", "api/users"),
        ] {
            assert_eq!(mined(&format!("fetch(`{template}`)")), [address]);
            for js in [
                format!("this.http.put(`{template}`)"),
                format!("x.open('PUT',`{template}`)"),
            ] {
                let mut calls = Mined::default();
                extract_js_calls(&js, &mut calls);
                let made: Vec<&str> = calls.iter().map(|c| c.url.as_str()).collect();
                assert_eq!(made, [address], "{js}");
            }
        }
    }

    #[test]
    fn a_template_that_does_not_say_where_it_goes_is_dropped() {
        for template in [
            "${this.config.prefix}${e}${this.config.suffix}${i}",
            "${this.host}/${e}",
            "${this.host}/${e}?d=${encodeURIComponent(new Date().toDateString())}",
            "key-${id}",
            "https://${host}/users",
            "https://${region}.h.test/users",
            "${scheme}//${host}/users",
            "/users/${JSON.stringify({a:1})}",
            "/users/${JSON.stringify({a:1})}?page=${p}",
            "${base({v:2})}/users",
            "/users?${qs({a:1)}",
            "/users?${qs(a)}}",
            "/users/${id",
            "/$%7Bthis.host%7D/users/${id}",
        ] {
            for js in [
                format!("this.http.get(`{template}`)"),
                format!("this.http.put(`{template}`)"),
                format!("x.open('PUT',`{template}`)"),
            ] {
                let mut calls = Mined::default();
                extract_js_calls(&js, &mut calls);
                assert!(calls.is_empty(), "{js}: {calls:?}");
                assert!(mined(&js).is_empty(), "{js}: {:?}", mined(&js));
            }
        }
    }

    #[test]
    fn an_interpolation_outside_a_template_is_no_address() {
        // Between ordinary quotes nothing fills it in.
        for address in [
            "/a/${id}",
            "http://h.test/a/${id}",
            "/a/$%7Bid%7D",
            "/a/%24%7bid%7d",
        ] {
            let js = format!("fetch('{address}');let u=\"{address}\"");
            assert!(mined(&js).is_empty(), "{address}: {:?}", mined(&js));
        }
        assert_eq!(mined("fetch('/a/$count')"), ["/a/$count"]);
        assert_eq!(mined("fetch('/a/{id}')"), ["/a/{id}"]);
    }

    #[test]
    fn markup_a_script_builds_is_told_from_what_the_server_wrote() {
        let page = "<a href='/price/${usd}'>p</a><script src='/${v}/app.js'></script>\
            <SCRIPT>r=`<a href=\"/orders/${o.id}\">o</a><form action=\"/orders/${o.id}/pay\">\
            <input name=\"card\"></form><form action=\"${u}\"><input name=\"x\"></form>`</SCRIPT>\
            <form action='/buy/${sku}'><input name='n'></form>\
            <script>r=`<a href=\"/last/${id}\">`";
        let mut links = Vec::new();
        extract_html(page, &scripts(page), &mut links);
        assert_eq!(
            links,
            [
                "/price/${usd}",
                "/${v}/app.js",
                "/orders/1",
                "/orders/1/pay",
                "/buy/${sku}",
                "/last/1",
            ]
        );
        let mut forms = Mined::default();
        extract_forms(page, &scripts(page), &mut forms);
        let actions: Vec<&str> = forms.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(actions, ["/orders/1/pay", "/buy/${sku}"]);
    }

    #[test]
    fn a_form_a_script_builds_keeps_only_the_names_written_in_it() {
        let page = "<script>r=`<form method=\"${m}\" action=\"/orders/${o.id}\">\
            <input name=\"${f.key}\"><input name=\"item_${n}\"><input name=\"note\"></form>\
            <form method=\"post\" action=\"/pay\"><input name=\"${f.key}\"></form>`</script>\
            <form method='post' action='/buy'><input name='${sku}'></form>";
        let mut forms = Mined::default();
        extract_forms(page, &scripts(page), &mut forms);
        let forms: Vec<Form> = forms.iter().cloned().collect();
        let form = |action: &str, method: &str, field: &str| {
            (action.into(), method.into(), vec![field.into()])
        };
        assert_eq!(
            forms,
            [
                form("/orders/1", "GET", "note"),
                form("/buy", "POST", "${sku}"),
            ]
        );
        let mut names = Vec::new();
        extract_input_names(page, 0..page.len(), &scripts(page), &mut names);
        assert_eq!(names, ["note", "${sku}"]);
    }

    #[test]
    fn the_old_patterns_still_do_their_job() {
        let mut out = Vec::new();
        extract_js(
            r#"fetch("/api/plain"); const p = "/static/app.js";"#,
            &mut out,
        );
        assert!(out.iter().any(|u| u == "/api/plain"));
        assert!(out.iter().any(|u| u == "/static/app.js"));
    }

    #[test]
    fn an_xhr_call_is_mined_with_its_verb_and_body() {
        // The exact shape xssmaze serves on /postmethod/level3/, and the shape
        // every page that predates fetch serves. The verb is the first argument
        // to open(), so the axios/fetch pattern cannot see it: this surface was
        // mined as nothing at all.
        let js = r#"
          <form id='f'><input type='text' name='query' value='a'></form>
          <script>function send(){var x=new XMLHttpRequest();
            x.open('POST','/postmethod/level3/');
            x.setRequestHeader('Content-Type','application/json;charset=UTF-8');
            x.send(JSON.stringify({query:document.querySelector('input').value}));}
          </script>"#;
        let mut out = Mined::default();
        extract_js_calls(js, &mut out);
        assert_eq!(out.len(), 1, "one call, got {out:?}");
        assert_eq!(out[0].method, "POST");
        assert_eq!(out[0].url, "/postmethod/level3/");
        assert_eq!(
            out[0].body_type.as_deref(),
            Some("json"),
            "the header says JSON, and a form encoding would never reach the handler"
        );
        assert_eq!(out[0].body_params, vec!["query".to_string()]);
    }

    #[test]
    fn a_form_encoded_call_is_not_marked_json() {
        // No JSON anywhere, so body_type stays absent and the engine uses the
        // default form encoding. Marking this json would break it the other way.
        let js = "var x=new XMLHttpRequest(); x.open('POST','/save'); x.send('a=1&b=2');";
        let mut out = Mined::default();
        extract_js_calls(js, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].body_type, None, "no JSON signal, so no json claim");
        assert!(out[0].body_params.is_empty());
    }

    #[test]
    fn the_axios_and_fetch_shapes_still_work_and_get_is_skipped() {
        let js = r#"
          axios.post('/api/orders', {id: 1});
          fetch('/api/list');
          http.put('/api/items/3');
          xhr.open('GET','/api/noop');
          api.delete('/api/items/4');
        "#;
        let mut out = Mined::default();
        extract_js_calls(js, &mut out);
        let mut got: Vec<(String, String)> = out
            .iter()
            .map(|c| (c.method.clone(), c.url.clone()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("DELETE".to_string(), "/api/items/4".to_string()),
                ("POST".to_string(), "/api/orders".to_string()),
                ("PUT".to_string(), "/api/items/3".to_string()),
            ],
            "write verbs only, and a GET open() is not a finding"
        );
    }

    #[test]
    fn a_later_calls_body_is_not_read_as_this_ones() {
        // Two calls in one file, only the second sending JSON. The window after
        // a call site is bounded so the second one's setup cannot be attributed
        // to the first.
        let filler = " ".repeat(500);
        let js = format!(
            "x.open('POST','/first');x.send('a=1');{filler}             y.open('POST','/second');y.setRequestHeader('Content-Type','application/json');             y.send(JSON.stringify({{note:1}}));"
        );
        let mut out = Mined::default();
        extract_js_calls(&js, &mut out);
        assert_eq!(out.len(), 2, "got {out:?}");
        let first = out.iter().find(|c| c.url == "/first").expect("first");
        let second = out.iter().find(|c| c.url == "/second").expect("second");
        assert_eq!(first.body_type, None, "the far JSON is not this call's");
        assert_eq!(second.body_type.as_deref(), Some("json"));
        assert_eq!(second.body_params, vec!["note".to_string()]);
    }

    #[test]
    fn a_call_is_read_whatever_character_its_window_ends_in() {
        // A bundle with strings in another script: the end of the window falls inside
        // a character of two, three or four bytes, at every offset it can.
        for call in ["api.post('/api/x'", "x.open('POST','/api/x'"] {
            for letter in ["\u{0436}", "\u{0939}", "\u{1f600}"] {
                for ahead in 0..letter.len() {
                    let filler = " ".repeat(CALL_WINDOW - ahead);
                    let js = format!("{call}{filler}{}", letter.repeat(4));
                    let mut out = Mined::default();
                    extract_js_calls(&js, &mut out);
                    assert_eq!(out.len(), 1, "{call} {letter} {ahead}: {out:?}");
                    assert_eq!(out[0].url, "/api/x");
                }
            }
        }
    }
}

#[cfg(test)]
mod redirect_tests {
    //! A crawl gets a redirect to another host back as the 3xx it is, because its
    //! client follows a redirect only on the origin it asked. The crawl reads the
    //! redirect's `Location` as a link, so its own scope decides whether to go
    //! there, with or without a credential to carry.
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<String>>>;

    /// What a client sent up to the end of a request's headers, in lower case.
    fn read_head(s: &mut impl Read) -> String {
        let mut head = Vec::new();
        let mut buf = [0u8; 4096];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&head).to_ascii_lowercase()
    }

    fn listener(ip: &str, reply: impl Fn(&str) -> String + Send + 'static) -> (u16, Seen) {
        let l = std::net::TcpListener::bind((ip, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let head = read_head(&mut s);
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(head);
                let _ = s.write_all(reply(&path).as_bytes());
            }
        });
        (port, seen)
    }

    fn html(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// The seed host, which sends every request to `to`, and the host it sends
    /// them to, which serves a page with one link.
    fn seed_and_target() -> (String, String, Seen) {
        let (b, b_seen) = listener("127.0.0.2", |path| {
            if path == "/home" {
                html(r#"<a href="/about">about</a>"#)
            } else {
                html("about")
            }
        });
        let to = format!("http://127.0.0.2:{b}/home");
        let location = to.clone();
        let (a, _) = listener("127.0.0.1", move |_| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            )
        });
        (format!("http://127.0.0.1:{a}/"), to, b_seen)
    }

    async fn crawl(seed: &str, scope_hosts: &[&str]) -> Vec<CrawlEvent> {
        crawl_as(seed, scope_hosts, true).await
    }

    async fn crawl_as(seed: &str, scope_hosts: &[&str], with_key: bool) -> Vec<CrawlEvent> {
        let mut params = serde_json::json!({
            "seed": seed,
            "evasive": false,
            "parse_js": false,
            "max_pages": 10,
            "timeout_ms": 3000,
            "scope_hosts": scope_hosts,
        });
        if with_key {
            params["auth"] =
                serde_json::json!({"headers": {"X-Api-Key": "saved-key"}, "cookies": ""});
        }
        run(params).await
    }

    /// Every event of a crawl, until it ends.
    async fn read(mut rx: mpsc::Receiver<CrawlEvent>) -> Vec<CrawlEvent> {
        let mut out = Vec::new();
        while let Some(ev) = rx.recv().await {
            out.push(ev);
        }
        out
    }

    async fn run(params: serde_json::Value) -> Vec<CrawlEvent> {
        let params: CrawlParams = serde_json::from_value(params).unwrap();
        let (tx, rx) = events();
        tokio::join!(run_stream(params, tx), read(rx)).1
    }

    #[tokio::test]
    async fn a_page_in_another_script_beside_a_call_is_crawled() {
        let page = format!(
            r#"<a href="/next">n</a><script>api.post('/api/x')</script>{}{}"#,
            " ".repeat(CALL_WINDOW - "</script>)".len() - 1),
            "\u{0436}".repeat(10)
        );
        let (a, seen) = listener("127.0.0.1", move |path| match path {
            "/" => html(&page),
            _ => html("next"),
        });
        let events = run(serde_json::json!({
            "seed": format!("http://127.0.0.1:{a}/"),
            "evasive": false,
            "timeout_ms": 3000,
        }))
        .await;
        let done = events.iter().find(|e| e.kind == "done").expect("done");
        // The page, its link and the call's address.
        assert_eq!(done.processed, Some(3), "{:?}", urls(&events));
        assert!(events.iter().any(|e| e.method.as_deref() == Some("POST")));
        let asked_next = |h: &String| h.starts_with("get /next ");
        assert!(seen.lock().unwrap().iter().any(asked_next));
    }

    fn moved(to: &str) -> String {
        format!(
            "HTTP/1.1 301 Moved Permanently\r\nLocation: {to}\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n"
        )
    }

    fn missing() -> String {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
    }

    fn script(body: &str) -> String {
        html(body).replace("text/html", "application/javascript")
    }

    /// An application that answers every path with its index page, as one built with
    /// Angular does: the crawl asks for the addresses its code makes, and never for the
    /// text of a template, while a link the server wrote with one in it is followed.
    #[tokio::test]
    async fn a_crawl_never_asks_for_the_text_of_a_template() {
        let (port, seen) = listener("127.0.0.1", |path| match path {
            "/main.js" => script(
                "find(t){return this.http.get(`${this.hostServer}/rest/basket/${t}`)}\
                 add(t){return this.http.post(`${this.hostServer}/rest/basket/${t}/items`)}\
                 search(t){return this.http.get(`${this.hostServer}/rest/search?q=${t}`)}\
                 get(t){return this.http.get(`${this.host}/${t}`)}\
                 put(t){return this.http.put(`${this.host}/${t}`)}\
                 raw(){return fetch('/old/${id}')}\n//# sourceMappingURL=${file}.map\n",
            ),
            _ if path.starts_with("/rest/") => script(""),
            _ => html(
                r#"<a href="/sale/$%7Busd%7D">s</a><a href="/set/{a}/$b">b</a>
                   <script src="/main.js"></script>
                   <script>t=`<a href="${u}/more/${id}">m</a>`</script>"#,
            ),
        });
        let urls = paths_from(port, "/", serde_json::json!({})).await;
        for want in [
            got("GET", "/rest/basket/1", Some(200)),
            got("POST", "/rest/basket/1/items", None),
            got("GET", "/rest/search?q=1", Some(200)),
            got("GET", "/more/1", Some(200)),
            got("GET", "/sale/$%7Busd%7D", Some(200)),
            got("GET", "/set/%7Ba%7D/$b", Some(200)),
        ] {
            assert!(urls.contains(&want), "{want:?} is not in {urls:?}");
        }
        let left = |p: &str| unresolved(p) && p != "/sale/$%7Busd%7D";
        assert!(!urls.iter().any(|(_, p, _)| left(p)), "{urls:?}");
        for head in seen.lock().unwrap().iter() {
            let path = head.split_whitespace().nth(1).unwrap();
            assert!(!unresolved(path) || path == "/sale/$%7busd%7d", "{path}");
        }
    }

    /// A script and a source map the server calls HTML are still a script's text, and the
    /// page it answers with for a script it does not have is still a page of its own.
    #[tokio::test]
    async fn a_script_served_as_html_is_not_read_as_what_the_server_wrote() {
        let (port, seen) = listener("127.0.0.1", |path| match path {
            "/" => html(
                r#"<script src="/app.js"></script><script src="/app.js.map"></script>
                   <script src="/gone.js"></script><script src="/gone.mjs"></script>"#,
            ),
            "/app.js" => html(
                r#"t=`<a href="/orders/${id}">x</a><input name="${k}">
                   <form action="/pay"><input name="${n}"></form>`"#,
            ),
            "/app.js.map" => html(r#"{"sourcesContent":["t=`<a href='/items/${id}'>x</a>`"]}"#),
            "/gone.js" => html("\n<a href='/price/${usd}'>p</a><input name='${sku}'>"),
            "/gone.mjs" => html("\u{feff}<a href='/cost/${usd}'>p</a>"),
            _ => html("here"),
        });
        let base = format!("http://127.0.0.1:{port}");
        let events = run(serde_json::json!({
            "seed": base.clone(),
            "evasive": false,
            "timeout_ms": 3000,
        }))
        .await;
        // What was reported, with the names of its fields.
        let mut found: Vec<(&str, &[String])> = events
            .iter()
            .filter(|e| e.kind == "url")
            .map(|e| (e.url.as_deref().unwrap(), e.params.as_slice()))
            .map(|(url, params)| (url.strip_prefix(&base).unwrap_or(url), params))
            .collect();
        found.sort_unstable();
        let none: &[String] = &[];
        assert_eq!(
            found,
            [
                ("/", none),
                ("/app.js", none),
                ("/app.js.map", none),
                ("/cost/$%7Busd%7D", none),
                ("/gone.js", &["${sku}".to_string()]),
                ("/gone.mjs", none),
                ("/items/1", none),
                ("/orders/1", none),
                ("/pay", none),
                ("/price/$%7Busd%7D", none),
            ]
        );
        assert_eq!(asked(&seen, "/orders/$%7bid%7d"), 0);
        assert_eq!(asked(&seen, "/items/$%7bid%7d"), 0);
    }

    /// How often `path` was asked for.
    fn asked(seen: &Seen, path: &str) -> usize {
        let line = format!("get {path} ");
        let seen = seen.lock().unwrap();
        seen.iter().filter(|h| h.starts_with(&line)).count()
    }

    /// The paths a crawl from `from` reported, with the status of each that answered.
    async fn paths_from(
        port: u16,
        from: &str,
        more: serde_json::Value,
    ) -> Vec<(String, String, Option<u16>)> {
        let base = format!("http://127.0.0.1:{port}");
        let mut params = serde_json::json!({
            "seed": format!("{base}{from}"),
            "evasive": false,
            "timeout_ms": 3000,
        });
        for (k, v) in more.as_object().unwrap() {
            params[k] = v.clone();
        }
        run(params)
            .await
            .into_iter()
            .filter(|e| e.kind == "url")
            .map(|e| {
                let url = e.url.unwrap();
                let path = url.strip_prefix(&base).unwrap_or(&url).to_string();
                (e.method.unwrap(), path, e.status_code)
            })
            .collect()
    }

    fn got(method: &str, path: &str, status: Option<u16>) -> (String, String, Option<u16>) {
        (method.into(), path.into(), status)
    }

    #[tokio::test]
    async fn what_a_page_says_is_resolved_against_the_address_that_answered() {
        let (port, seen) = listener("127.0.0.1", |path| match path {
            "/docs" => moved("/docs/"),
            "/docs/" => html(
                r#"<a href="intro.html">i</a><script src="/app.js"></script>
                   <script>api.post('send')</script>
                   <form action="save" method="post"><input name="q"></form>"#,
            ),
            "/app.js" => moved("/static/v2/app.js"),
            "/static/v2/app.js" => script(
                "({12:\"admin.4f2a\"});\nlet r=[{path:\"/users\"}];\n\
                 //# sourceMappingURL=app.js.map\n",
            ),
            "/docs/intro.html" | "/static/v2/admin.4f2a.js" | "/static/v2/app.js.map" => {
                html("here")
            }
            _ => missing(),
        });
        let urls = paths_from(port, "/docs", serde_json::json!({})).await;
        for want in [
            got("GET", "/docs/", Some(200)),
            got("GET", "/docs/intro.html", Some(200)),
            got("POST", "/docs/send", None),
            got("POST", "/docs/save", None),
            got("GET", "/static/v2/admin.4f2a.js", Some(200)),
        ] {
            assert!(urls.contains(&want), "{want:?} is not in {urls:?}");
        }
        for wrong in ["/intro.html", "/send", "/save", "/admin.4f2a.js"] {
            assert!(
                !urls.iter().any(|(_, p, _)| p == wrong),
                "{wrong}: {urls:?}"
            );
        }
        assert_eq!(asked(&seen, "/docs/"), 1);
    }

    /// A user and password written in the seed sign in every request to its origin: the
    /// pages behind a redirect, a relative and a whole link, the routes its error page lists
    /// and the places a spec is looked for. Another host in scope is not sent them, an
    /// excluded address is left out as without them, and no event has them.
    #[tokio::test]
    async fn a_login_in_the_seed_signs_in_every_page_of_its_origin() {
        let (other, other_seen) = listener("127.0.0.2", |_| html("other"));
        let own = Arc::new(std::sync::OnceLock::<u16>::new());
        let port_of = Arc::clone(&own);
        let (port, seen) = listener("127.0.0.1", move |path| match path {
            "/" => moved("/app/"),
            "/app/" => html(&format!(
                r#"<a href="b.html">b</a><a href="http://127.0.0.1:{own}/whole">w</a>
                   <a href="/private/x">p</a><a href="http://x@127.0.0.1:{own}/private/y">y</a>
                   <a href="http://127.0.0.2:{other}/o">o</a>"#,
                own = port_of.get().unwrap()
            )),
            "/app/b.html" => html(r#"<a href="deep">d</a>"#),
            crate::routetable::PROBE_PATH => html(
                "<tr class='route_row'><td data-route-name='x'></td><td>GET</td>\
                 <td data-route-path='/listed(.:format)'></td></tr>",
            )
            .replace("200 OK", "404 Not Found"),
            _ => html("here"),
        });
        own.set(port).unwrap();
        let events = run(serde_json::json!({
            "seed": format!("http://u:p@127.0.0.1:{port}/"),
            "evasive": false,
            "timeout_ms": 3000,
            "same_host": false,
            "follow_external": true,
            "scope_hosts": ["127.0.0.2"],
            "exclude": [format!("http://127.0.0.1:{port}/private")],
        }))
        .await;
        for path in [
            "/",
            "/app/",
            "/app/b.html",
            "/app/deep",
            "/whole",
            "/listed",
            "/openapi.json",
        ] {
            assert!(asked(&seen, path) > 0, "{path} was not asked for");
        }
        assert_eq!(asked(&seen, "/private/x"), 0);
        assert_eq!(asked(&seen, "/private/y"), 0);
        // The base64 of u:p, in lower case as the listener keeps what it is sent.
        let signed_in = |h: &String| h.contains("authorization: basic dtpw");
        let seen = seen.lock().unwrap();
        let signed_out: Vec<&String> = seen.iter().filter(|h| !signed_in(h)).collect();
        assert!(signed_out.is_empty(), "{signed_out:?}");
        let other_seen = other_seen.lock().unwrap();
        assert!(!other_seen.is_empty() && !other_seen.iter().any(signed_in));
        assert!(!urls(&events).iter().any(|u| u.contains("u:p")));
    }

    /// A site that moves http to https keeps the login of a seed on http: its https pages are
    /// asked for with it, and the page the client was moved to without it is asked for again.
    /// Another port or host is not given it, nor is http by a seed on https.
    #[test]
    fn a_login_in_a_seed_on_http_goes_with_the_site_to_https() {
        let client = |seed: &str| Client {
            http: transport::Client::new(),
            login: without_login(Url::parse(seed).unwrap()).1,
        };
        let u = |s: &str| Url::parse(s).unwrap();
        let http = client("http://u:p@h.test/");
        for (login, url, given) in [
            (&http, "http://h.test/x", true),
            (&http, "https://h.test/x", true),
            (&http, "https://h.test:8443/x", false),
            (&http, "http://h.test:8080/x", false),
            (&http, "https://other.test/x", false),
            (&client("https://u:p@h.test/"), "http://h.test/x", false),
            (
                &client("http://u:p@h.test:8080/"),
                "https://h.test/x",
                false,
            ),
        ] {
            let request = login.get(u(url)).build().unwrap();
            assert_eq!(
                request.headers().contains_key("authorization"),
                given,
                "{url}"
            );
        }

        let (asked, moved) = (u("http://h.test/x"), u("https://h.test/x"));
        assert!(http.login_was_dropped(&asked, 401, &moved));
        assert!(!http.login_was_dropped(&asked, 200, &moved));
        assert!(!http.login_was_dropped(&asked, 401, &asked), "it was sent");
        assert!(!client("http://h.test/").login_was_dropped(&asked, 401, &moved));
        let other = u("https://other.test/");
        assert!(!http.login_was_dropped(&other, 401, &u("https://other.test/y")));
    }

    /// A proxy that is all of `h.test`: on http every address moves to https, and there a
    /// request without a login is answered 401. It keeps the requests that came over https.
    fn site_that_moves_to_https() -> (u16, Seen) {
        let key = rcgen::generate_simple_self_signed(["h.test".to_string()]).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(key.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        let config = Arc::new(config);
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in proxy.incoming() {
                let Ok(mut s) = s else { return };
                let (config, log) = (Arc::clone(&config), Arc::clone(&log));
                std::thread::spawn(move || {
                    let head = read_head(&mut s);
                    if !head.starts_with("connect h.test:443 ") {
                        let to = head.split_whitespace().nth(1).unwrap_or_default();
                        let to = to.replacen("http://", "https://", 1);
                        let _ = s.write_all(moved(&to).as_bytes());
                        return;
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                    let mut conn = rustls::ServerConnection::new(config).unwrap();
                    let mut tls = rustls::Stream::new(&mut conn, &mut s);
                    let head = read_head(&mut tls);
                    let answer = if head.contains("authorization: basic dtpw") {
                        html("signed in")
                    } else {
                        html("who?").replace("200 OK", "401 Unauthorized")
                    };
                    if !head.is_empty() {
                        log.lock().unwrap().push(head);
                    }
                    let _ = tls.write_all(answer.as_bytes());
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        (port, seen)
    }

    /// The client follows a move to https without the login, and what it is refused there is
    /// asked for again with it: the seed, the address no route has and the places of a spec.
    /// Runs again in a process of its own, whose proxy is the site.
    #[tokio::test]
    async fn a_crawl_moved_to_https_signs_in_there() {
        if std::env::var_os(transport::EGRESS_PROXY_VAR).is_none() {
            let (port, seen) = site_that_moves_to_https();
            let out = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["a_crawl_moved_to_https_signs_in_there", "--nocapture"])
                .env(
                    transport::EGRESS_PROXY_VAR,
                    format!("http://127.0.0.1:{port}"),
                )
                .output()
                .await
                .unwrap();
            let said = [out.stdout, out.stderr].concat();
            let said = String::from_utf8_lossy(&said);
            assert!(out.status.success(), "{said}");
            assert!(said.contains("1 passed"), "{said}");
            let seen = seen.lock().unwrap();
            for path in ["/", crate::routetable::PROBE_PATH, "/openapi.json"] {
                let line = format!("get {} ", path.to_ascii_lowercase());
                let signed_in: Vec<bool> = seen
                    .iter()
                    .filter(|h| h.starts_with(&line))
                    .map(|h| h.contains("authorization: basic dtpw"))
                    .collect();
                assert_eq!(signed_in, [false, true], "{path}");
            }
            return;
        }
        let events = run(serde_json::json!({
            "seed": "http://u:p@h.test/",
            "evasive": false,
            "timeout_ms": 5000,
        }))
        .await;
        let landed: Vec<_> = events
            .iter()
            .filter(|e| e.url.as_deref() == Some("https://h.test/"))
            .map(|e| e.status_code)
            .collect();
        assert_eq!(landed, [Some(200)], "{:?}", urls(&events));
    }

    #[tokio::test]
    async fn a_crawl_says_which_page_named_more_than_it_kept() {
        let calls: String = (0..=MAX_MINED)
            .map(|n| format!("a.post('/c{n}');"))
            .collect();
        let (port, _) = listener("127.0.0.1", move |path| match path {
            "/" => html(r#"<script src="/app.js"></script>"#),
            "/app.js" => script(&calls),
            _ => missing(),
        });
        let events = run(serde_json::json!({
            "seed": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "max_pages": 2,
            "timeout_ms": 3000,
        }))
        .await;
        let posts = events
            .iter()
            .filter(|e| e.method.as_deref() == Some("POST"));
        assert_eq!(posts.count(), MAX_MINED);
        let mut notes = events.iter().filter_map(|e| e.message.as_deref());
        assert!(
            notes.any(|n| n.starts_with("1 page(s) name more than") && n.contains("/app.js")),
            "no note says calls were left out"
        );
    }

    fn mentions(events: &[CrawlEvent], what: &str) -> bool {
        let mut notes = events.iter().filter_map(|e| e.message.as_deref());
        notes.any(|n| n.contains(what))
    }

    #[tokio::test]
    async fn a_page_of_small_forms_gives_each_form_once_and_only_so_many() {
        let same = "<form><input name='a'></form>".repeat(200_000);
        let others: String = (0..=MAX_MINED)
            .map(|n| format!("<form action='/f{n}'><input name='a'></form>"))
            .collect();
        for (page, forms, cut) in [(same, 1, false), (others, MAX_MINED, true)] {
            let (port, _) = listener("127.0.0.1", move |path| match path {
                "/" => html(&page),
                _ => missing(),
            });
            let events = run(serde_json::json!({
                "seed": format!("http://127.0.0.1:{port}/"),
                "evasive": false,
                "max_pages": 1,
                "timeout_ms": 3000,
            }))
            .await;
            // The page is fetched, with a status, and a form is not.
            let found = events
                .iter()
                .filter(|e| e.params == ["a"] && e.status_code.is_none());
            assert_eq!(found.count(), forms);
            assert_eq!(mentions(&events, "1 page(s) name more than"), cut);
        }
    }

    #[tokio::test]
    async fn a_crawl_waits_for_a_reader_that_is_behind() {
        let forms: String = (0..EVENTS_AHEAD * 2)
            .map(|n| format!("<form action='/f{n}'><input name='a'></form>"))
            .collect();
        let (port, seen) = listener("127.0.0.1", move |path| match path {
            "/" => html(&format!("<a href='/next'>n</a>{forms}")),
            "/next" => html("next"),
            _ => missing(),
        });
        let params = serde_json::from_value(serde_json::json!({
            "seed": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "parse_js": false,
            "timeout_ms": 3000,
        }))
        .unwrap();
        let (tx, rx) = events();
        let crawl = tokio::spawn(run_stream(params, tx));
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!((asked(&seen, "/"), asked(&seen, "/next")), (1, 0));
        assert_eq!(rx.len(), EVENTS_AHEAD);
        let events = read(rx).await;
        crawl.await.unwrap();
        assert_eq!(asked(&seen, "/next"), 1);
        assert_eq!(events.last().unwrap().kind, "done");
    }

    #[tokio::test]
    async fn an_address_too_long_to_take_is_left_out_and_said() {
        let long = "a".repeat(MAX_URL);
        let page = format!(
            "<a href='/{long}'>a</a><a href='/moved'>m</a><script>x.post('/{long}?c')</script>\
             <form action='/{long}?f'><input name='a'></form>"
        );
        let to = format!("/{long}?m");
        let (port, seen) = listener("127.0.0.1", move |path| match path {
            "/" => html(&page),
            "/moved" => moved(&to),
            // An empty action is the page's own address.
            _ => html("<form><input name='own'></form>"),
        });
        let events = run(serde_json::json!({
            "seed": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "timeout_ms": 3000,
        }))
        .await;
        let mut urls = events.iter().filter_map(|e| e.url.as_deref());
        assert!(urls.all(|u| u.len() <= MAX_URL));
        assert_eq!(asked(&seen, &format!("/{long}")), 0);
        // Three links, as the form's action and the call's address are links too, then the
        // call, the form and the page the redirect led to.
        assert!(mentions(
            &events,
            "6 link(s), form(s), call(s) or route(s) name"
        ));
        assert!(!mentions(&events, "outside this crawl's scope"));
    }

    /// The most memory this process has held, in megabytes.
    #[cfg(target_os = "linux")]
    fn peak_memory() -> usize {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        let kilobytes = line.split_whitespace().nth(1).unwrap();
        kilobytes.parse::<usize>().unwrap() / 1024
    }

    /// Runs again in a process of its own, where no other test adds to the peak.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn links_with_many_parameters_do_not_each_keep_their_path() {
        const ALONE: &str = "AMBULO_TEST_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let name = "links_with_many_parameters_do_not_each_keep_their_path";
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([name, "--nocapture"])
                .env(ALONE, "1")
                .output()
                .unwrap();
            let said = [out.stdout, out.stderr].concat();
            let said = String::from_utf8_lossy(&said);
            assert!(out.status.success(), "{said}");
            assert!(said.contains("1 passed"), "{said}");
            return;
        }
        // 150 links of about 1 KB, each under a path of its own of 6000 characters.
        let query: Vec<String> = (0..330).map(|n| format!("{n:x}")).collect();
        let query = query.join("&");
        let links: String = (0..150)
            .map(|n| format!("<a href='{n}?{query}'>a</a>"))
            .collect();
        let (port, _) = listener("127.0.0.1", move |_| html(&links));
        let before = peak_memory();
        let events = run(serde_json::json!({
            "seed": format!("http://127.0.0.1:{port}/{}/", "d".repeat(6000)),
            "evasive": false,
            "parse_js": false,
            "max_pages": 1,
            "timeout_ms": 3000,
        }))
        .await;
        assert_eq!(urls(&events).len(), 151);
        let grew = peak_memory() - before;
        assert!(grew < 100, "the crawl held {grew} MB");
    }

    #[tokio::test]
    async fn a_page_reached_by_a_redirect_is_read_once() {
        // The root redirects to /app/, which links to itself. /old leads there too, and
        // /new is linked beside an address that redirects to it.
        let (port, seen) = listener("127.0.0.1", |path| match path {
            "/" | "/old?from=mail" => moved("/app/"),
            "/app/" => html(
                r#"<a href="/app/">home</a><a href="/old?from=mail">old</a>
                   <a href="/go">go</a><a href="/new">new</a>
                   <form action="save" method="post"><input name="q"></form>"#,
            ),
            "/go" => moved("/new"),
            "/new" => html("new"),
            _ => missing(),
        });
        let urls = paths_from(port, "/", serde_json::json!({"tasks": 1})).await;
        let times = |path: &str| urls.iter().filter(|(_, p, _)| p == path).count();
        assert!(urls.contains(&got("GET", "/app/", Some(200))), "{urls:?}");
        assert!(urls.contains(&got("GET", "/new", Some(200))), "{urls:?}");
        for once in ["/", "/app/", "/old?from=mail", "/go", "/new"] {
            assert_eq!(times(once), 1, "{once}: {urls:?}");
        }
        let posts = urls.iter().filter(|(m, _, _)| m == "POST").count();
        assert_eq!(posts, 1, "{urls:?}");
        // Once from the root and once from /old, which the client follows by itself.
        assert_eq!(asked(&seen, "/app/"), 2);
        assert_eq!(asked(&seen, "/new"), 1);
    }

    #[tokio::test]
    async fn a_redirect_onto_an_excluded_address_adds_nothing_of_its_page() {
        let (port, _) = listener("127.0.0.1", |path| match path {
            "/" => html(r#"<a href="/in">in</a>"#),
            "/in" => moved("/private/"),
            _ => html(r#"<a href="/found">f</a>"#),
        });
        let urls = paths_from(port, "/", serde_json::json!({"exclude": ["/private"]})).await;
        assert!(urls.contains(&got("GET", "/in", None)), "{urls:?}");
        for left_out in ["/private/", "/found"] {
            assert!(!urls.iter().any(|(_, p, _)| p == left_out), "{urls:?}");
        }
    }

    /// A front controller whose pages answer from addresses of their own: its parameter
    /// is judged by what the values asked for led to, and the values held until then are
    /// crawled.
    #[tokio::test]
    async fn a_parameter_that_redirects_is_judged_by_the_values_asked_for() {
        let (port, _) = listener("127.0.0.1", |path| match path {
            "/" => {
                let links = (1..=6).map(|n| format!(r#"<a href="/i?p={n}">{n}</a>"#));
                html(&links.collect::<String>())
            }
            p if p.starts_with("/i?p=") => moved(&format!("/s{}", &p[5..])),
            p if p.starts_with("/s") => html(&format!(r#"<a href="/leaf{}">l</a>"#, &p[2..])),
            _ => html("leaf"),
        });
        let urls = paths_from(port, "/", serde_json::json!({})).await;
        for n in 1..=6 {
            let want = got("GET", &format!("/s{n}"), Some(200));
            assert!(urls.contains(&want), "{want:?} is not in {urls:?}");
        }
    }

    /// A front controller with six pages, whose first is also where `/home` leads.
    #[tokio::test]
    async fn a_probe_value_read_through_a_redirect_still_counts_towards_its_parameter() {
        let (port, seen) = listener("127.0.0.1", |path| match path {
            "/" => {
                let links = (1..=6).map(|n| format!(r#"<a href="/i?p={n}">{n}</a>"#));
                let links = links.collect::<String>();
                html(&format!(r#"<a href="/home">h</a>{links}"#))
            }
            "/home" => moved("/i?p=1"),
            p if p.starts_with("/i?p=") => html(&format!(r#"<a href="/leaf{}">l</a>"#, &p[5..])),
            _ => html("leaf"),
        });
        let urls = paths_from(port, "/", serde_json::json!({"tasks": 1})).await;
        for n in 1..=6 {
            let want = got("GET", &format!("/i?p={n}"), Some(200));
            assert!(urls.contains(&want), "{want:?} is not in {urls:?}");
        }
        assert_eq!(asked(&seen, "/i?p=1"), 1);
    }

    /// Two pages that send a visitor to sign in are two values that served the sign-in page,
    /// not three: where they lead is not a value the crawl asked for.
    #[tokio::test]
    async fn a_value_only_a_redirect_named_is_not_one_of_the_probes() {
        let (port, _) = listener("127.0.0.1", |path| match path {
            "/" => {
                let links = (1..=6).map(|n| format!(r#"<a href="/i?p={n}">{n}</a>"#));
                html(&links.collect::<String>())
            }
            "/i?p=1" | "/i?p=2" => moved("/i?p=login"),
            p if p.starts_with("/i?p=") => html(&format!(r#"<a href="/leaf{}">l</a>"#, &p[5..])),
            _ => html("leaf"),
        });
        let urls = paths_from(port, "/", serde_json::json!({"tasks": 1})).await;
        for n in 3..=6 {
            let want = got("GET", &format!("/i?p={n}"), Some(200));
            assert!(urls.contains(&want), "{want:?} is not in {urls:?}");
        }
    }

    #[tokio::test]
    async fn a_held_value_a_redirect_already_read_is_reported_once() {
        let (port, _) = listener("127.0.0.1", |path| match path {
            "/" => {
                let links = (1..=5).map(|n| format!(r#"<a href="/i?p={n}">{n}</a>"#));
                let links = links.collect::<String>();
                html(&format!(r#"<a href="/old">o</a>{links}"#))
            }
            "/old" => moved("/i?p=5"),
            _ => html("page"),
        });
        // The crawl ends at /old, before any value of the parameter has been asked for.
        let urls = paths_from(port, "/", serde_json::json!({"tasks": 1, "max_pages": 2})).await;
        let of = |path: &str| -> Vec<Option<u16>> {
            let it = urls.iter().filter(|(_, p, _)| p == path);
            it.map(|(_, _, status)| *status).collect()
        };
        assert_eq!(of("/i?p=5"), [Some(200)], "{urls:?}");
        // The other one held was not read, and is still reported.
        assert_eq!(of("/i?p=4"), [None], "{urls:?}");
    }

    #[tokio::test]
    async fn a_pages_own_links_are_crawled_before_what_its_scripts_quote() {
        let (port, _) = listener("127.0.0.1", |path| match path {
            "/" => html(
                r#"<script>let s = {a: "/api/a", b: "/api/b", c: "/api/c"};</script>
                   <a href="intro.html">i</a><a href="/i?p=1">p</a>"#,
            ),
            _ => html("page"),
        });
        let urls = paths_from(port, "/", serde_json::json!({"tasks": 1, "max_pages": 3})).await;
        for want in ["/intro.html", "/i?p=1"] {
            let want = got("GET", want, Some(200));
            assert!(urls.contains(&want), "{want:?} is not in {urls:?}");
        }
        assert!(urls.contains(&got("GET", "/api/a", None)), "{urls:?}");
    }

    #[tokio::test]
    async fn a_specs_routes_are_filed_under_the_address_it_was_served_from() {
        let (port, _) = listener("127.0.0.1", |path| match path {
            "/" => html("nothing"),
            "/openapi.json" => moved("/v3/spec.json"),
            "/v3/spec.json" => html(r#"{"openapi":"3","paths":{"/pets":{}}}"#)
                .replace("text/html", "application/json"),
            _ => missing(),
        });
        let events = run(serde_json::json!({
            "seed": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "timeout_ms": 3000,
        }))
        .await;
        let pets = events
            .iter()
            .find(|e| e.url.as_deref().is_some_and(|u| u.ends_with("/pets")))
            .expect("the spec's route");
        let from = pets.discovered_from.as_deref().unwrap();
        assert!(from.ends_with("/v3/spec.json"), "{from}");
    }

    #[tokio::test]
    async fn a_redirect_to_a_host_in_scope_is_crawled() {
        let (seed, to, b_seen) = seed_and_target();
        let events = crawl(&seed, &["127.0.0.2"]).await;
        let fetched: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == "url" && e.status_code == Some(200))
            .filter_map(|e| e.url.as_deref())
            .collect();
        assert!(fetched.contains(&to.as_str()), "fetched: {fetched:?}");
        assert!(
            fetched.iter().any(|u| u.ends_with("/about")),
            "the page past the redirect was not crawled: {fetched:?}"
        );
        assert!(b_seen.lock().unwrap().len() >= 2);
    }

    #[tokio::test]
    async fn a_redirect_out_of_scope_is_not_followed_and_is_reported() {
        let (seed, to, b_seen) = seed_and_target();
        let events = crawl(&seed, &[]).await;
        assert!(
            b_seen.lock().unwrap().is_empty(),
            "a host outside the crawl's scope was sent the credential"
        );
        let notes: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == "log")
            .filter_map(|e| e.message.as_deref())
            .collect();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("redirect") && n.contains(&to)),
            "no note says why the crawl stopped: {notes:?}"
        );
    }

    #[tokio::test]
    async fn a_crawl_with_no_credential_stays_off_an_unlisted_host() {
        // Nothing to leak, but the host past the redirect is not on the scope list,
        // and what it serves must not be filed as pages of the seed.
        let (seed, to, b_seen) = seed_and_target();
        let events = crawl_as(&seed, &[], false).await;
        assert!(
            b_seen.lock().unwrap().is_empty(),
            "a host outside the crawl's scope was crawled"
        );
        let urls: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == "url")
            .filter_map(|e| e.url.as_deref())
            .collect();
        assert!(
            !urls.iter().any(|u| u.ends_with("/about")),
            "a link from the unlisted host was filed under the seed: {urls:?}"
        );
        let notes: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == "log")
            .filter_map(|e| e.message.as_deref())
            .collect();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("redirect") && n.contains(&to)),
            "no note says why the crawl stopped: {notes:?}"
        );
    }

    /// A crawl with the headless tier on, or `None` when this machine has no
    /// browser to drive.
    async fn browser_crawl(seed: &str, scope_hosts: &[&str]) -> Option<Vec<CrawlEvent>> {
        cfx_browser::find_browser()?;
        Some(
            run(serde_json::json!({
                "seed": seed,
                "evasive": false,
                "parse_js": false,
                "max_pages": 5,
                "timeout_ms": 3000,
                "scope_hosts": scope_hosts,
                "browser": true,
                "browser_pages": 1,
            }))
            .await,
        )
    }

    /// The seed host, which redirects every request to the other host, and the
    /// other host, whose page links to a path with a token in its query.
    fn seed_and_internal_page() -> (String, u16, Seen) {
        let (b, b_seen) = listener("127.0.0.2", |_| {
            html(r#"<html><body><a href="/internal-only?token=s3cr3t">x</a></body></html>"#)
        });
        let location = format!("http://127.0.0.2:{b}/");
        let (a, _) = listener("127.0.0.1", move |_| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            )
        });
        (format!("http://127.0.0.1:{a}/"), b, b_seen)
    }

    fn urls(events: &[CrawlEvent]) -> Vec<&str> {
        events
            .iter()
            .filter(|e| e.kind == "url")
            .filter_map(|e| e.url.as_deref())
            .collect()
    }

    #[tokio::test]
    async fn the_browser_is_not_sent_past_a_redirect_off_the_crawls_scope() {
        let (seed, _, b_seen) = seed_and_internal_page();
        let Some(events) = browser_crawl(&seed, &[]).await else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        let urls = urls(&events);
        assert!(
            !urls.iter().any(|u| u.contains("internal-only")),
            "a link from a host outside the crawl's scope was filed under the seed: {urls:?}"
        );
        assert!(
            b_seen.lock().unwrap().is_empty(),
            "the browser was sent to a host outside the crawl's scope"
        );
        let notes: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == "log")
            .filter_map(|e| e.message.as_deref())
            .collect();
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("headless tier: the browser was stopped")
                    && n.contains("127.0.0.2")),
            "no note says the browser was stopped: {notes:?}"
        );
    }

    #[tokio::test]
    async fn the_browser_loads_a_long_address_in_scope_and_the_crawl_leaves_it_out() {
        // The script builds the addresses, so the static tier sees none of them.
        let page = format!(
            "<html><body><script>const to = '/' + 'a'.repeat({MAX_URL});\
             fetch(to + '?call');\
             const f = document.createElement('iframe');\
             f.src = to + '?frame';\
             document.body.append(f);</script></body></html>"
        );
        let (port, seen) = listener("127.0.0.1", move |path| match path {
            "/" => html(&page),
            _ => html("here"),
        });
        let Some(events) = browser_crawl(&format!("http://127.0.0.1:{port}/"), &[]).await else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        let long = "a".repeat(MAX_URL);
        for path in [format!("/{long}?call"), format!("/{long}?frame")] {
            assert_eq!(asked(&seen, &path), 1, "{}", &path[MAX_URL..]);
        }
        assert!(urls(&events).iter().all(|u| u.len() <= MAX_URL));
        assert!(!mentions(&events, "outside this crawl's scope"));
        // The call, the frame's document and the frame's address in the page.
        assert!(mentions(
            &events,
            "3 link(s), form(s), call(s) or route(s) name"
        ));
    }

    #[tokio::test]
    async fn the_browser_reports_no_address_with_a_template_left_in_it() {
        // What the script asks for and links to is put together as it runs, so the static
        // tier sees none of it.
        let (port, seen) = listener("127.0.0.1", |path| match path {
            "/" => html(
                "<html><body><script>const n = '/ask/', d = '$', id = 7;\
                 fetch(n + d + '{id}');fetch(n + '?q=' + d + '{id}');fetch(n + id);\
                 for (const to of [d + '{id}', '{id}']) {\
                 const a = document.createElement('a');\
                 a.setAttribute('href', '/link/' + to);document.body.append(a);}\
                 </script></body></html>",
            ),
            _ => html("here"),
        });
        let Some(events) = browser_crawl(&format!("http://127.0.0.1:{port}/"), &[]).await else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        assert_eq!(asked(&seen, "/ask/$%7bid%7d"), 1, "the page asks for it");
        let urls = urls(&events);
        assert!(!urls.iter().any(|u| unresolved(u)), "{urls:?}");
        for want in ["/ask/7", "/link/%7Bid%7D"] {
            assert!(urls.iter().any(|u| u.ends_with(want)), "{want}: {urls:?}");
        }
    }

    #[tokio::test]
    async fn a_form_on_a_long_address_the_crawl_started_from_is_kept() {
        let (port, _) = listener("127.0.0.1", |_| html("<form><input name='own'></form>"));
        for end in ["", "#x"] {
            let events = run(serde_json::json!({
                "seed": format!("http://127.0.0.1:{port}/{}{end}", "a".repeat(MAX_URL)),
                "evasive": false,
                "max_pages": 1,
                "timeout_ms": 3000,
            }))
            .await;
            let form = |e: &&CrawlEvent| e.params == ["own"] && e.status_code.is_none();
            assert_eq!(events.iter().filter(form).count(), 1, "{end}");
            assert!(!mentions(&events, "name an address longer than"), "{end}");
        }
    }

    /// A listener that serves `page`, and answers a request whose path `asks` picks with a
    /// challenge until it has `key`, a user and password in base64. The key is in lower case,
    /// as the listener keeps what it is sent.
    fn behind_login(
        page: String,
        asks: impl Fn(&str) -> bool + Send + 'static,
        key: &str,
    ) -> (u16, Seen) {
        let own = Arc::new(std::sync::OnceLock::<Seen>::new());
        let sent = Arc::clone(&own);
        let key = format!("authorization: basic {key}\r\n");
        let (port, seen) = listener("127.0.0.1", move |path| {
            let sent = sent.get().unwrap().lock().unwrap();
            if !asks(path) || sent.last().is_some_and(|head| head.contains(&key)) {
                return html(&page);
            }
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string()
        });
        own.set(Arc::clone(&seen)).unwrap();
        (port, seen)
    }

    /// So it does one with a user and password, which sign it in and are in no event.
    #[tokio::test]
    async fn the_browser_reads_a_long_address_the_crawl_started_from() {
        for login in ["", "u:p@"] {
            let (port, seen) = behind_login(
                "<script>fetch('/' + 'from-script')</script>".into(),
                move |_| !login.is_empty(),
                "dtpw",
            );
            let seed = format!("http://{login}127.0.0.1:{port}/{}", "a".repeat(MAX_URL));
            let Some(events) = browser_crawl(&seed, &[]).await else {
                eprintln!("no browser on PATH; skipped");
                return;
            };
            let from_script = |u: &&str| u.ends_with("/from-script");
            assert!(urls(&events).iter().any(from_script), "{login}");
            assert!(!mentions(&events, "name an address longer than"), "{login}");
            let said = serde_json::to_string(&events).unwrap();
            assert!(!said.contains("u:p@"), "{said}");
            let sent = seen.lock().unwrap();
            let answered = |h: &String| {
                h.starts_with("get /from-script ")
                    && (login.is_empty() || h.contains("authorization: basic dtpw\r\n"))
            };
            assert!(sent.iter().any(answered), "{login}");
        }
    }

    /// The login in the seed signs the browser in where the site asks for it, though the
    /// seed itself is public. One the site refuses is tried once for a request.
    #[tokio::test]
    async fn a_login_in_the_seed_signs_the_browser_in_past_a_public_page() {
        // The keys are those of u:p@ss and u:no.
        for (login, key) in [("u:p%40ss", "dtpwqhnz"), ("u:no", "dtpubw==")] {
            let refused = login == "u:no";
            let (port, seen) = behind_login(
                "<script>if (location.pathname === '/') fetch('/' + 'from-script')</script>".into(),
                |path| path == "/from-script",
                if refused { "another" } else { key },
            );
            let seed = format!("http://{login}@127.0.0.1:{port}/");
            if browser_crawl(&seed, &[]).await.is_none() {
                eprintln!("no browser on PATH; skipped");
                return;
            }
            let sent = seen.lock().unwrap();
            let asked: Vec<&String> = sent
                .iter()
                .filter(|h| h.starts_with("get /from-script "))
                .collect();
            let key = format!("authorization: basic {key}\r\n");
            let with_key = asked.iter().filter(|h| h.contains(&key)).count();
            assert_eq!(with_key, 1, "{login}: {asked:?}");
            assert_eq!(asked.len(), 2, "{login}: {asked:?}");
        }
    }

    /// Another host in scope that asks the browser for a login is not given the seed's.
    #[tokio::test]
    async fn the_browser_gives_the_login_in_the_seed_to_no_other_host() {
        let (other, other_seen) = listener("127.0.0.2", |_| {
            html("asks").replace(
                "200 OK",
                "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"",
            )
        });
        let page = format!("<script>location.href = 'http://127.0.0.2:{other}/o'</script>");
        let (port, _) = listener("127.0.0.1", move |_| html(&page));
        let seed = format!("http://u:p@127.0.0.1:{port}/");
        if browser_crawl(&seed, &["127.0.0.2"]).await.is_none() {
            eprintln!("no browser on PATH; skipped");
            return;
        }
        let sent = other_seen.lock().unwrap();
        assert!(!sent.is_empty());
        assert!(
            !sent.iter().any(|h| h.contains("authorization:")),
            "{sent:?}"
        );
    }

    /// An exclusion written as a full address holds for the browser with a login in the
    /// seed too.
    #[tokio::test]
    async fn the_browser_signed_in_by_the_seed_keeps_to_the_exclusions() {
        if cfx_browser::find_browser().is_none() {
            eprintln!("no browser on PATH; skipped");
            return;
        }
        // The script names them, so the static tier sees neither.
        let page = "<script>for (const to of ['/private/x', '/open/x']) {\
                    const f = document.createElement('iframe');\
                    f.src = to; document.documentElement.append(f); }</script>";
        let (port, seen) = listener("127.0.0.1", move |path| match path {
            "/" => html(page),
            _ => html("here"),
        });
        run(serde_json::json!({
            "seed": format!("http://u:p@127.0.0.1:{port}/"),
            "evasive": false,
            "parse_js": false,
            "timeout_ms": 3000,
            "browser": true,
            "browser_pages": 1,
            "exclude": [format!("http://127.0.0.1:{port}/private")],
        }))
        .await;
        assert!(asked(&seen, "/open/x") > 0);
        assert_eq!(asked(&seen, "/private/x"), 0);
    }

    /// A page can build any number of links. The tier reports so many and says so.
    #[tokio::test]
    async fn a_page_that_builds_links_without_end_is_read_only_so_far() {
        let page = format!(
            "<body><script>for (let n = 0; n < {}; n++) {{ const a = document.createElement('a'); \
             a.setAttribute('href', 'built-' + n); document.body.append(a) }}</script>",
            MAX_VISITED + 500
        );
        let (port, _) = listener("127.0.0.1", move |_| html(&page));
        let seed = format!("http://127.0.0.1:{port}/");
        let Some(events) = browser_crawl(&seed, &[]).await else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        let built = urls(&events)
            .iter()
            .filter(|u| u.contains("/built-"))
            .count();
        assert!(
            (MAX_VISITED - 100..=MAX_VISITED).contains(&built),
            "{built}"
        );
        assert!(mentions(&events, "were kept and the rest left out"));
    }

    #[tokio::test]
    async fn long_addresses_in_a_route_table_or_a_spec_are_left_out_and_said() {
        let long = "a".repeat(MAX_URL);
        let table = format!(
            "<p>Using the URLconf defined in <code>app.urls</code></p>\
             <code>{long}/</code><code>short/</code>"
        );
        let spec = format!(r#"{{"openapi":"3","paths":{{"/{long}":{{}},"/listed":{{}}}}}}"#);
        let (port, _) = listener("127.0.0.1", move |path| match path {
            "/" => html("home"),
            crate::routetable::PROBE_PATH => html(&table).replace("200 OK", "404 Not Found"),
            "/openapi.json" => html(&spec).replace("text/html", "application/json"),
            _ => missing(),
        });
        let events = run(serde_json::json!({
            "seed": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "timeout_ms": 3000,
        }))
        .await;
        let urls = urls(&events);
        assert!(urls.iter().any(|u| u.ends_with("/short/")));
        assert!(urls.iter().any(|u| u.ends_with("/listed")));
        assert!(urls.iter().all(|u| u.len() <= MAX_URL));
        assert!(mentions(
            &events,
            "2 link(s), form(s), call(s) or route(s) name"
        ));
    }

    #[tokio::test]
    async fn a_page_cannot_script_the_browser_onto_a_host_off_the_crawls_scope() {
        let (b, b_seen) = listener("127.0.0.2", |_| html(r#"<a href="/internal-only">x</a>"#));
        let page = format!(
            r#"<html><body><script>location.href = "http://127.0.0.2:{b}/";</script></body></html>"#
        );
        let (a, _) = listener("127.0.0.1", move |_| html(&page));
        let seed = format!("http://127.0.0.1:{a}/");
        let Some(events) = browser_crawl(&seed, &[]).await else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        let urls = urls(&events);
        assert!(
            !urls.iter().any(|u| u.contains("internal-only")),
            "{urls:?}"
        );
        assert!(
            b_seen.lock().unwrap().is_empty(),
            "the page's script took the browser to a host outside the crawl's scope: {:?}",
            b_seen.lock().unwrap()
        );
    }

    #[tokio::test]
    async fn the_browser_files_links_past_an_in_scope_redirect_under_the_page_it_reached() {
        let (seed, b, b_seen) = seed_and_internal_page();
        let Some(events) = browser_crawl(&seed, &["127.0.0.2"]).await else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        let urls = urls(&events);
        let want = format!("http://127.0.0.2:{b}/internal-only?token=s3cr3t");
        assert!(urls.contains(&want.as_str()), "{urls:?}");
        assert!(
            !urls
                .iter()
                .any(|u| u.starts_with(&seed) && u.contains("internal-only")),
            "a link was resolved against the seed rather than the page it came from: {urls:?}"
        );
        assert!(!b_seen.lock().unwrap().is_empty());
    }

    fn external(scope_hosts: &[&str]) -> CrawlParams {
        serde_json::from_value(serde_json::json!({
            "seed": "http://app.example.test/",
            "follow_external": true,
            "scope_hosts": scope_hosts,
        }))
        .unwrap()
    }

    #[test]
    fn following_external_links_never_reaches_an_unlisted_internal_address() {
        let base = Url::parse("http://app.example.test/").unwrap();
        let p = external(&[]);
        for raw in [
            "http://10.0.0.5:8080/",
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://localhost:3000/",
            "http://localhost.:3000/",
            "http://api.localhost/",
        ] {
            assert_eq!(in_scope(raw, &base, &p, "app.example.test"), None, "{raw}");
        }
        assert!(in_scope("https://other.example/x", &base, &p, "app.example.test").is_some());
        // Listed by the operator, so it is theirs to reach.
        let p = external(&["10.0.0.5"]);
        assert!(in_scope("http://10.0.0.5:8080/", &base, &p, "app.example.test").is_some());
    }

    #[tokio::test]
    async fn a_crawl_following_external_links_is_not_redirected_onto_an_internal_address() {
        let (seed, _, b_seen) = seed_and_target();
        let events = run(serde_json::json!({
            "seed": seed,
            "evasive": false,
            "parse_js": false,
            "max_pages": 10,
            "timeout_ms": 3000,
            "follow_external": true,
        }))
        .await;
        assert!(
            b_seen.lock().unwrap().is_empty(),
            "an internal address nobody listed was crawled: {:?}",
            urls(&events)
        );
    }
}

#[cfg(test)]
mod body_cap_tests {
    use super::*;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Run `read` on a thread of its own, and fail when it takes longer than a page may.
    /// A read whose time grows with the square of the page takes many minutes. One that does
    /// not has taken up to twenty seconds, in a debug build on CI's Intel Mac.
    fn in_time<T: Send + 'static>(read: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(read()));
        rx.recv_timeout(Duration::from_secs(60))
            .expect("reading the page takes longer the more it names")
    }

    #[test]
    fn a_page_naming_hundreds_of_thousands_of_calls_and_routes_is_read_only_so_far() {
        let calls: String = (0..400_000)
            .map(|n| format!("a.post(\"/{n:06}\");"))
            .collect();
        let out = in_time(move || {
            let mut out = Mined::default();
            extract_js_calls(&calls, &mut out);
            out
        });
        assert_eq!((out.len(), out.cut), (MAX_MINED, true));
        assert_eq!(out[MAX_MINED - 1].url, format!("/{:06}", MAX_MINED - 1));

        let routes: String = (0..400_000)
            .map(|n| format!("path:\"/r{n:06}\","))
            .collect();
        let out = in_time(move || {
            let mut out = Mined::default();
            crate::spa::route_paths(&routes, &mut out);
            out
        });
        assert_eq!((out.len(), out.cut), (MAX_MINED, true));
    }

    #[test]
    fn a_page_that_repeats_its_calls_gives_each_once_in_order() {
        let round: String = (0..MAX_MINED)
            .map(|n| format!("a.post(\"/{n:06}\");"))
            .collect();
        let mut out = Mined::default();
        extract_js_calls(&round.repeat(3), &mut out);
        assert_eq!((out.len(), out.cut), (MAX_MINED, false));
        let in_order = |(n, c): (usize, &ApiCall)| c.url == format!("/{n:06}");
        assert!(out.iter().enumerate().all(in_order));
    }

    #[test]
    fn a_form_of_a_hundred_thousand_fields_is_read_in_time() {
        let inputs: String = (0..100_000)
            .map(|n| format!("<input name=\"f{n}\">"))
            .collect();
        let page = format!("<form action=\"/save\">{inputs}{inputs}</form>");
        let forms = in_time(move || {
            let mut out = Mined::default();
            extract_forms(&page, &scripts(&page), &mut out);
            out
        });
        assert_eq!(forms[0].2.len(), 100_000);
    }

    /// One script of megabytes, served to a crawl on a runtime of a single thread, with
    /// something else running on it: that goes on while the script is read.
    #[tokio::test]
    async fn reading_a_large_script_keeps_nothing_else_waiting() {
        let one = "a.post('/api/x');b.put('/api/y');\n";
        let script = one.repeat(3 * 1024 * 1024 / one.len());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/app.js", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\n\
                 Content-Length: {}\r\n\r\n",
                script.len()
            );
            s.write_all(head.as_bytes()).await.unwrap();
            s.write_all(script.as_bytes()).await.unwrap();
        });
        let client = Client {
            http: transport::Client::new(),
            login: None,
        };
        let fetch = fetch_page(&client, url, 0, None, true);
        tokio::pin!(fetch);
        let started = Instant::now();
        let (mut last, mut longest) = (started, Duration::ZERO);
        let page = loop {
            tokio::select! {
                page = &mut fetch => break page.unwrap(),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            longest = longest.max(last.elapsed());
            last = Instant::now();
        };
        longest = longest.max(last.elapsed());
        assert_eq!(page.api_calls.len(), 2);
        assert!(
            longest < started.elapsed() / 3,
            "nothing else ran for {longest:?} of {:?}",
            started.elapsed()
        );
    }

    /// A page that never ends: a chunked body that keeps coming, as a small gzip
    /// that inflates without end does once decoded.
    async fn endless() -> Url {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                                Transfer-Encoding: chunked\r\n\r\n";
                    if s.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let chunk = format!("{:x}\r\n{}\r\n", 64 * 1024, "a".repeat(64 * 1024));
                    while s.write_all(chunk.as_bytes()).await.is_ok() {}
                });
            }
        });
        Url::parse(&format!("http://{addr}/")).unwrap()
    }

    /// The page is the scanned target's to write, so how much of it is read is ours
    /// to decide.
    #[tokio::test]
    async fn a_page_that_never_ends_is_read_only_so_far() {
        let url = endless().await;
        let client = Client {
            http: transport::Client::new(),
            login: None,
        };
        let page = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            fetch_page(&client, url, 0, None, false),
        )
        .await
        .expect("the crawler kept reading a page with no end")
        .unwrap();
        assert_eq!(page.status, 200);
    }
}
