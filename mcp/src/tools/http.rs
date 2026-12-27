//! `send_http_request`: one request, sent from here, the way a person would replay it.
//!
//! The connection is pinned to the address the guard cleared, so the name cannot be
//! resolved again to somewhere else between the check and the connect. Redirects are
//! followed only when asked, by this code rather than the client, so every hop goes
//! through the guard before anything is sent to it.

use super::graphql::{self, Carried};
use super::overrides::{self, Asked, Via};
use super::workbench::replay::{
    NAME_MAX, SHOWN_ENTRIES, SHOWN_MAX, forwarded_names, forwarding, names_dest, plain_host, quoted,
};
use super::{in_range, parse_args, result_size};
use crate::confirm::{AskKind, WriteAsk};
use crate::core::{CallNote, Clearance, Done, Intent, Mcp, Reason, Refusal, TrafficRequest};
use crate::guard;
use crate::peer::ClientPeer;
use crate::redact;
use crate::saved;
use crate::untrusted::{self, RESULT_CAP};
use cfx_scope::Point;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

static TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,16}$").expect("method pattern"));

/// Headers the client sets from the request itself, or that change how the
/// connection is used. Taking them from a model would let it frame a second request
/// inside the first.
fn forbidden_header(name: &str) -> bool {
    matches!(
        name,
        "content-length" | "transfer-encoding" | "connection" | "upgrade" | "te" | "trailer"
    ) || name.starts_with("proxy-")
}

/// Whether a header goes with a redirect to another origin. Credentials do not:
/// the standard ones, and anything else named like one.
fn crosses_origins(name: &str) -> bool {
    !matches!(
        name,
        "authorization" | "cookie" | "proxy-authorization" | "host"
    ) && !redact::sensitive_name(name)
}

const HEADER_VALUE_MAX: usize = 1024;
const HEADERS_TOTAL_MAX: usize = 8 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    method: String,
    url: String,
    #[serde(default)]
    headers: Option<Map<String, Value>>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    follow_redirects: Option<bool>,
    #[serde(default)]
    max_redirects: Option<u64>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    #[serde(default)]
    max_body_bytes: Option<u64>,
    #[serde(default)]
    save_to: Option<String>,
}

pub(crate) fn safe(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

/// What the request asks for by override, when that is not a read: a GET carrying
/// `X-HTTP-Method-Override: DELETE`, `_method=DELETE` in its query, or a body that sets
/// `_method`.
pub(crate) fn overriding_write(
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Option<Asked> {
    let from_headers = headers
        .iter()
        .filter_map(|(k, v)| overrides::header(k).map(|h| Asked::new(Via::Header(h), Some(v))));
    let from_query = overrides::in_query(url)
        .into_iter()
        .map(|(_, v)| Asked::new(Via::Query, Some(&v)));
    let from_body = body.map(overrides::in_body).unwrap_or_default();
    overrides::first_write(from_headers.chain(from_query).chain(from_body))
}

/// Whether a request only reads, as this tool counts it.
struct Reading {
    reads: bool,
    /// The override that asks a read method for a write, when one does.
    overridden: Option<Asked>,
    /// Why a POST is not a GraphQL read, when it is a POST and is not one.
    not_graphql: Option<&'static str>,
    /// What a GET, HEAD or OPTIONS carries that makes it a GraphQL write.
    carried: Option<Carried>,
}

impl Reading {
    /// How a write question names the request.
    fn described(&self, method: &str) -> String {
        described(method, self.overridden.as_ref(), self.carried)
    }
}

/// What a request by a method `safe` counts as a read carries, in its query string or
/// its body, that a GraphQL server could run as a write (see `graphql::carried`). Other
/// methods are writes already, so they are not looked at here.
pub(crate) fn graphql_write(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Option<Carried> {
    if safe(method) {
        graphql::carried(url, headers, body)
    } else {
        None
    }
}

/// GET, HEAD and OPTIONS read, and so does a POST of GraphQL queries (see `graphql`),
/// unless the request asks for a write method by override, or a GET, HEAD or OPTIONS
/// carries a GraphQL write in its query string or its body.
fn reading(method: &str, url: &str, headers: &[(String, String)], body: Option<&str>) -> Reading {
    let graphql = (method == "POST").then(|| graphql::reads(url, headers, body));
    let carried = graphql_write(method, url, headers, body);
    let read_method = (safe(method) && carried.is_none()) || graphql == Some(Ok(()));
    let overridden = if safe(method) || graphql == Some(Ok(())) {
        overriding_write(url, headers, body)
    } else {
        None
    };
    Reading {
        reads: read_method && overridden.is_none(),
        overridden,
        not_graphql: graphql.and_then(Result::err),
        carried,
    }
}

/// A request refused as a write says what about GraphQL made it one: for a POST, what
/// would have made it a read, and for a GET, HEAD or OPTIONS, what it carries.
fn with_graphql_hint(mut r: Refusal, method: &str, reading: &Reading) -> Refusal {
    if r.reason != Reason::WritesNotAllowed {
        return r;
    }
    if let Some(why) = reading.not_graphql {
        r.message.push_str(&format!(
            " A POST is a read when it sends only GraphQL queries: to a path ending in \
             /graphql, /graphql.json or /gql with no query string, as application/json, with \
             a body of query, operationName and variables, or a list of them. This one is \
             not: {why}."
        ));
    }
    with_carried(r, method, reading.carried)
}

/// A read method refused as a write says what it carries that made it one.
pub(crate) fn with_carried(mut r: Refusal, method: &str, carried: Option<Carried>) -> Refusal {
    if let (Reason::WritesNotAllowed, Some(Carried { place, what })) = (r.reason, carried) {
        r.message.push_str(&format!(
            " This {method} is a write: its {place} carries {what}."
        ));
    }
    r
}

/// How a write question names the request: `DELETE request`, `GET request that asks
/// for DELETE through the X-HTTP-Method-Override header`, or `GET request whose query
/// string carries a GraphQL mutation or subscription`. A request that does both is named
/// by both, so a yes to it covers nothing the question left out.
pub(crate) fn described(
    method: &str,
    overridden: Option<&Asked>,
    carried: Option<Carried>,
) -> String {
    let asked = overridden.map(|a| a.describe(method));
    match (asked, carried) {
        (Some(asked), Some(Carried { place, what })) => {
            format!("{asked}, and whose {place} carries {what}")
        }
        (Some(asked), None) => asked,
        (None, Some(Carried { place, what })) => {
            format!("{method} request whose {place} carries {what}")
        }
        (None, None) => format!("{method} request"),
    }
}

/// What a write question asks for: the host and port a request goes to, with every other
/// host its Host and forwarding headers name, since a front end routes by those.
struct WriteTo {
    /// The key a yes is remembered under, which holds those headers as they are sent.
    remember: String,
    /// ` with Host "b.example"`, or empty when they name no other host. A forwarding value
    /// that is not a plain host name is said to be one and not shown, so the request cannot
    /// write its own text into the question.
    with: String,
}

impl WriteTo {
    fn of(headers: &[(String, String)], dest: &guard::Dest) -> Result<WriteTo, Refusal> {
        let (mut shown, mut sent) = (Vec::new(), Vec::new());
        for (k, v) in headers {
            let named: Vec<String> = if k.eq_ignore_ascii_case("host") {
                let named = (!names_dest(v, dest, &[])).then(|| format!("Host {}", quoted(v)));
                named.into_iter().collect()
            } else if let Some(f) = forwarding(k) {
                forwarded_names(f, v)
                    .iter()
                    .filter(|name| !names_dest(name, dest, &[]))
                    .map(|name| match plain_host(name) {
                        Some(_) if name.len() <= NAME_MAX => format!("{f} {name}"),
                        _ => format!("{f} (not a plain host name)"),
                    })
                    .collect()
            } else {
                continue;
            };
            if !named.is_empty() {
                sent.push(format!("{k} {}", quoted(v)));
            }
            for n in named {
                if !shown.contains(&n) {
                    shown.push(n);
                }
            }
        }
        if shown.len() > SHOWN_ENTRIES || shown.iter().any(|n| n.len() > SHOWN_MAX) {
            return Err(Refusal::invalid(format!(
                "The Host and forwarding headers name more than a question can show: at most \
                 {SHOWN_ENTRIES} other hosts, of at most {SHOWN_MAX} characters each. Nothing \
                 was sent."
            )));
        }
        Ok(if shown.is_empty() {
            WriteTo {
                remember: dest.key(),
                with: String::new(),
            }
        } else {
            WriteTo {
                remember: format!("{} with {sent:?}", dest.key()),
                with: format!(" with {}", shown.join(", ")),
            }
        })
    }

    /// The sentence a question has beside the host when another is named.
    fn note(&self) -> String {
        if self.with.is_empty() {
            return String::new();
        }
        format!(
            " It goes out{}, so a server that routes by Host or a forwarding header can hand it \
             to another site.",
            self.with
        )
    }
}

struct Sent {
    status: u16,
    headers: Vec<(String, String)>,
    location: Option<String>,
    body: Vec<u8>,
    truncated: bool,
    headers_ms: u64,
}

struct Request<'a> {
    method: &'a str,
    url: &'a str,
    headers: &'a [(String, String)],
    body: Option<&'a str>,
    timeout: Duration,
    max_body: usize,
    /// The browser the engines present to this host, so a hand check is answered as
    /// the scan was. A `User-Agent` or other header the caller set goes on the request
    /// and wins over the identity's.
    identity: &'a adaptive::identity::Identity,
}

/// What went wrong, from the kind of error only. The error's own text carries the
/// request URL, which after a redirect is whatever the target wrote.
fn failure(e: &transport::Error) -> &'static str {
    if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect"
    } else {
        "failed"
    }
}

/// Send one request to a cleared destination, pinned to the address it was cleared at.
/// An error is the end of a sentence that starts "The request to <origin>".
async fn send_once(cleared: &Clearance, r: Request<'_>) -> Result<Sent, String> {
    let c = &cleared.cleared[0];
    let resolve = match c.dest.ip {
        Some(_) => Vec::new(),
        None => vec![(c.dest.host.clone(), c.addrs[0])],
    };
    let client = transport::build_client(
        transport::ClientConfig {
            timeout: Some(r.timeout),
            redirect: transport::Redirect::None,
            accept_invalid_certs: true,
            cookie_store: false,
            user_agent: Some(r.identity.user_agent.clone()),
            browser_headers: transport::headers_from_pairs(&r.identity.headers),
            emulate: true,
            resolve,
            ..Default::default()
        },
        &transport::Egress::Inherit,
    )
    .map_err(|e| match e {
        // Which setting stops it, such as CROSSFYRE_EGRESS_PROXY with a pinned name.
        // The text never quotes a proxy URL.
        transport::BuildError::Egress(why) => format!("was not sent: {why}"),
        transport::BuildError::Backend(_) => "was not sent: no client could be built".to_string(),
    })?;
    let method = transport::Method::from_bytes(r.method.as_bytes())
        .map_err(|_| "was not sent: the method is not valid".to_string())?;
    let mut rb = client.request(method, r.url);
    for (k, v) in r.headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    if let Some(b) = r.body {
        rb = rb.body(b.to_string());
    }
    let t0 = Instant::now();
    let mut resp = rb.send().await.map_err(|e| failure(&e).to_string())?;
    let headers_ms = t0.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let location = headers
        .iter()
        .find(|(k, _)| k == "location")
        .map(|(_, v)| v.clone());
    let mut body = Vec::new();
    let mut truncated = false;
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = r.max_body + 1 - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() > r.max_body {
            body.truncate(r.max_body);
            truncated = true;
            break;
        }
    }
    Ok(Sent {
        status,
        headers,
        location,
        body,
        truncated,
        headers_ms,
    })
}

pub(crate) async fn run(
    mcp: &Mcp,
    args: &Value,
    peer: &dyn ClientPeer,
    ct: &CancellationToken,
    note: &mut CallNote,
) -> Result<Done, Refusal> {
    let a: Args = parse_args(args)?;
    if !TOKEN.is_match(&a.method) {
        return Err(Refusal::invalid(
            "method must be an HTTP method name of at most 16 characters",
        ));
    }
    let method = a.method.to_ascii_uppercase();
    let follow = a.follow_redirects.unwrap_or(false);
    let max_redirects = in_range("max_redirects", a.max_redirects.unwrap_or(5), 1, 5)? as usize;
    let timeout = in_range("timeout_seconds", a.timeout_seconds.unwrap_or(20), 1, 60)?;
    let max_body = match &a.save_to {
        Some(_) if a.max_body_bytes.is_some() => {
            return Err(Refusal::invalid(
                "max_body_bytes is for a body that is returned; with save_to the body is \
                 saved whole, up to 16 MiB",
            ));
        }
        Some(l) if !saved::label_ok(l) => {
            return Err(Refusal::invalid(
                "save_to is a label of 1 to 40 characters of a-z, 0-9 and -",
            ));
        }
        Some(_) => saved::FILE_MAX,
        None => in_range(
            "max_body_bytes",
            a.max_body_bytes.unwrap_or(8192),
            1,
            32_768,
        )? as usize,
    };
    if a.body.as_ref().is_some_and(|b| b.len() > 64 * 1024) {
        return Err(Refusal::invalid("body is limited to 64 KiB"));
    }
    let dest = guard::parse_target(&a.url).map_err(|e| Refusal::invalid(format!("url: {e}")))?;

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut host_header: Option<String> = None;
    if let Some(h) = &a.headers {
        if h.len() > 50 {
            return Err(Refusal::invalid("headers holds at most 50 entries"));
        }
        let mut seen = std::collections::HashSet::new();
        for (k, v) in h {
            let name = k.trim().to_ascii_lowercase();
            // `Host` and `host` are two keys to JSON and one header to HTTP. Both
            // would be sent, and the target, not this server, picks which counts.
            if !seen.insert(name.clone()) {
                return Err(Refusal::invalid(format!(
                    "the {:?} header is given more than once; give each header once",
                    untrusted::clean(&name, 64)
                )));
            }
            let Some(value) = v.as_str() else {
                return Err(Refusal::invalid("every header value must be a string"));
            };
            if value.len() > 8192 {
                return Err(Refusal::invalid("a header value is limited to 8 KB"));
            }
            if transport::HeaderName::from_bytes(name.as_bytes()).is_err()
                || transport::HeaderValue::from_str(value).is_err()
            {
                return Err(Refusal::invalid(format!(
                    "{:?} is not a valid header",
                    untrusted::clean(k, 64)
                )));
            }
            if forbidden_header(&name) {
                return Err(Refusal::invalid(format!(
                    "the {name} header is set by the client and cannot be given"
                )));
            }
            if name == "host" {
                host_header = Some(value.to_string());
            }
            headers.push((name, value.to_string()));
        }
    }
    // The headers the scope file says every request carries, where a program asks for
    // them, unless the call sets the same one.
    for (k, v) in &mcp.scope.request_headers {
        if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) {
            headers.push((k.to_ascii_lowercase(), v.clone()));
        }
    }

    // A framework can be asked to act on another method than the request line's. A GET
    // that asks for DELETE that way is a write here too.
    let first = reading(&method, &dest.url, &headers, a.body.as_deref());
    let intent = if first.reads {
        Intent::Read
    } else {
        Intent::Write
    };
    let pending = mcp
        .precheck(TrafficRequest {
            tool: "send_http_request",
            dests: vec![dest.clone()],
            intent,
            point: Point::Repeater,
            pace: true,
            requests: 1,
            scan_start: false,
        })
        .await
        .map_err(|r| with_graphql_hint(r, &method, &first))?;
    // A Host header names a destination too. A virtual host the file does not list is
    // somebody else's site on a shared address.
    if let Some(h) = &host_header {
        let hd = guard::parse_target(&format!("{}://{}", dest.scheme, h.trim()))
            .map_err(|e| Refusal::invalid(format!("Host header: {e}")))?;
        let port = if h.contains(':') { hd.port } else { dest.port };
        if !mcp.guard.admit(
            &hd.host,
            port,
            Point::Repeater,
            Some("crossfyre mcp send_http_request Host header"),
        ) {
            return Err(Refusal::new(
                Reason::OutOfScope,
                format!(
                    "Out of scope: the Host header names {}:{port}, which the scope file does \
                     not list. Nothing was sent.",
                    untrusted::clean(&hd.host, 200)
                ),
            )
            .with_refused(vec![crate::core::RefusedDest {
                host: untrusted::clean(&hd.host, 200),
                port,
                at: "host_header",
            }]));
        }
    }
    let write = if intent == Intent::Write {
        let to = WriteTo::of(&headers, &dest)?;
        Some(WriteAsk {
            message: format!(
                "send_http_request will send a {} to {}.{} Methods other than GET, HEAD and \
                 OPTIONS can change or destroy data. Allow them to {}{} for the rest of this \
                 session?",
                first.described(&method),
                untrusted::clean(&dest.origin(), 200),
                to.note(),
                untrusted::clean(&dest.key(), 200),
                to.with
            ),
            remember: Some(to.remember),
            kind: AskKind::Write,
        })
    } else {
        None
    };
    let mut clearance = mcp.confirm(pending, peer, write, note, ct).await?;

    // As the engines resolve it, from the pacing module MCP loaded at start when there is
    // one, for the host the request goes to.
    let identity =
        adaptive::identity::resolve(&adaptive::identity::Mode::Evasive, Some(&dest.host));
    let started = Instant::now();
    let mut current = dest.clone();
    let mut method = method;
    let mut body = a.body.clone();
    let mut hops: Vec<Value> = Vec::new();
    let mut refused_hop: Option<(String, &'static str)> = None;
    let redact = mcp.settings.redact;
    let shown_url = |u: &str| {
        let u = untrusted::clean(u, 300);
        if redact { redact::redact_url(&u) } else { u }
    };
    let cancelled = || {
        Refusal::new(
            Reason::Cancelled,
            "The call was cancelled before it finished.",
        )
    };
    let mut sent = loop {
        let request = Request {
            method: &method,
            url: &current.url,
            headers: &headers,
            body: body.as_deref(),
            timeout: Duration::from_secs(timeout),
            max_body,
            identity: &identity,
        };
        let outcome = tokio::select! {
            r = send_once(&clearance, request) => r,
            _ = ct.cancelled() => return Err(cancelled()),
        };
        let sent = match outcome {
            Ok(s) => s,
            Err(kind) if hops.is_empty() => {
                return Err(Refusal::new(
                    Reason::RequestFailed,
                    format!(
                        "The request to {} {kind}.",
                        untrusted::clean(&dest.origin(), 200)
                    ),
                ));
            }
            // The URL that failed came from a redirect, so it goes back as target data.
            Err(kind) => {
                return Err(Refusal::new(
                    Reason::RequestFailed,
                    format!(
                        "The request {kind} after {} redirect(s); the URL it was sent to is \
                         under target_data.",
                        hops.len()
                    ),
                )
                .with_detail(json!({"target_data": {
                    "untrusted": true,
                    "failed_url": shown_url(&current.url),
                    "redirects": hops,
                }})));
            }
        };
        let redirect = matches!(sent.status, 301 | 302 | 303 | 307 | 308);
        if !(follow && redirect && hops.len() < max_redirects) {
            break sent;
        }
        let Some(loc) = sent.location.clone() else {
            break sent;
        };
        let shown_loc = shown_url(&loc);
        let next = transport::Url::parse(&current.url)
            .ok()
            .and_then(|base| base.join(&loc).ok())
            .ok_or("not a URL".to_string())
            .and_then(|u| guard::dest_from_url(&u));
        let next = match next {
            Ok(n) => n,
            Err(_) => {
                refused_hop = Some((shown_loc, "invalid_arguments"));
                break sent;
            }
        };
        // A 301, 302 or 303 after a write turns into a GET with no body, as browsers do.
        if matches!(sent.status, 301..=303) && !safe(&method) {
            method = "GET".into();
            body = None;
        }
        if next.origin() != current.origin() {
            headers.retain(|(k, _)| crosses_origins(k));
        }
        let hop = reading(&method, &next.url, &headers, body.as_deref());
        let hop_writes = !hop.reads;
        // The Location can carry a `_method` of its own, and the file may not allow writes.
        if hop_writes && !mcp.scope.allow_writes {
            refused_hop = Some((shown_loc, "writes_not_allowed"));
            break sent;
        }
        // Asked whenever the hop writes. A yes already given for this host and port, and
        // the Host it goes out under, covers it without asking again, and a plain read
        // before it never did.
        let write = if hop_writes {
            let to = match WriteTo::of(&headers, &next) {
                Ok(to) => to,
                Err(r) => {
                    refused_hop = Some((shown_loc, r.reason.as_str()));
                    break sent;
                }
            };
            Some(WriteAsk {
                message: format!(
                    "A redirect asks to send the {} on to {}.{} Allow write methods to {}{} for \
                     the rest of this session?",
                    hop.described(&method),
                    untrusted::clean(&next.origin(), 200),
                    to.note(),
                    untrusted::clean(&next.key(), 200),
                    to.with
                ),
                remember: Some(to.remember),
                kind: AskKind::Write,
            })
        } else {
            None
        };
        match mcp.clear_hop(next.clone(), peer, write, ct).await {
            Ok(c) => {
                hops.push(json!({"status": sent.status, "location": shown_loc}));
                clearance = c;
                current = next;
            }
            Err(r) => {
                note.refused.extend(r.refused.iter().cloned());
                refused_hop = Some((shown_loc, r.reason.as_str()));
                break sent;
            }
        }
    };
    let total_ms = started.elapsed().as_millis() as u64;
    let body_bytes_read = sent.body.len();

    // Written whole, under a name this server makes, with the origin it came from so it
    // is read back only under a scope file that admits that origin.
    let saved = match &a.save_to {
        Some(label) => {
            let (dir, label) = (mcp.dir.clone(), label.clone());
            let body = std::mem::take(&mut sent.body);
            let about = json!({"origin": current.origin(), "status": sent.status,
                               "saved_at": chrono::Utc::now().to_rfc3339()});
            let written = tokio::task::spawn_blocking(move || {
                saved::write(&dir, &label, saved::BODY, &body, Some(&about))
            })
            .await;
            match written {
                Ok(Ok(s)) => Some(s),
                Ok(Err(e)) => {
                    return Err(Refusal::new(
                        Reason::RequestFailed,
                        format!(
                            "{} answered HTTP {}, but the body could not be saved: {e}.",
                            untrusted::clean(&dest.origin(), 200),
                            sent.status
                        ),
                    ));
                }
                Err(_) => {
                    return Err(Refusal::new(
                        Reason::RequestFailed,
                        format!(
                            "{} answered HTTP {}, but the body could not be saved.",
                            untrusted::clean(&dest.origin(), 200),
                            sent.status
                        ),
                    ));
                }
            }
        }
        None => None,
    };

    let mut header_pairs = Vec::new();
    let mut header_bytes = 0usize;
    let mut truncated = sent.truncated && saved.is_none();
    for (k, v) in &sent.headers {
        let (v, cut) = untrusted::sanitize(v, HEADER_VALUE_MAX);
        truncated |= cut;
        let v = if redact {
            redact::redact_header(k, &v)
        } else {
            v
        };
        header_bytes += k.len() + v.len();
        if header_bytes > HEADERS_TOTAL_MAX {
            truncated = true;
            break;
        }
        header_pairs.push(json!([k, v]));
    }
    let content_type = sent
        .headers
        .iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| untrusted::clean(v, 200));
    let body_text = String::from_utf8_lossy(&sent.body);
    let (body_text, cut) = untrusted::sanitize(&body_text, max_body);
    truncated |= cut;
    let mut body_text = if redact {
        redact::redact_text(&body_text)
    } else {
        body_text
    };

    let mut target_data = json!({
        "untrusted": true,
        "headers": header_pairs,
        "content_type": content_type,
        "body": body_text,
        "body_bytes_read": body_bytes_read,
        "redirects": hops,
        "truncated": truncated,
    });
    let mut value = json!({
        "status": sent.status,
        "timing_ms": {"headers": sent.headers_ms, "total": total_ms},
        "redirect_count": hops.len(),
    });
    if let Some((loc, reason)) = &refused_hop {
        value["redirect_refused"] = json!({"reason": reason});
        target_data["refused_location"] = json!(loc);
    }
    if let Some(s) = &saved {
        let mut v = s.json();
        v["truncated"] = json!(sent.truncated);
        value["saved"] = v;
        if let Some(td) = target_data.as_object_mut() {
            td.remove("body");
        }
    }
    value["target_data"] = target_data;
    // The origin asked for, not the one a redirect ended on: under a wildcard entry
    // the target picks that host name, and this line sits outside target_data.
    let summary = format!(
        "{} {} answered HTTP {} in {} ms{}{}.{}",
        method,
        untrusted::clean(&dest.origin(), 200),
        sent.status,
        total_ms,
        match hops.len() {
            0 => String::new(),
            n => format!(" after {n} redirect(s)"),
        },
        match &refused_hop {
            Some((_, r)) => format!("; a redirect was not followed ({r})"),
            None => String::new(),
        },
        match &saved {
            Some(s) => format!(
                " The body, {} bytes{}, was saved as {}; extract_saved reads it.",
                s.bytes,
                if sent.truncated {
                    ", cut at 16 MiB"
                } else {
                    ""
                },
                s.id
            ),
            None => String::new(),
        }
    );
    // Escaping can make a body longer as JSON than as text; shorten until it fits.
    while result_size(&summary, &value) > RESULT_CAP && !body_text.is_empty() {
        body_text = untrusted::cap_bytes(&body_text, body_text.len() / 2).0;
        value["target_data"]["body"] = json!(body_text);
        value["target_data"]["truncated"] = json!(true);
    }
    note.result = Some(json!({"status": sent.status, "redirects": hops.len()}));
    if let (Some(r), Some(s)) = (note.result.as_mut(), &saved) {
        r["saved"] = json!({"id": s.id, "bytes": s.bytes, "sha256": s.sha256});
    }
    Ok(Done { value, summary })
}
