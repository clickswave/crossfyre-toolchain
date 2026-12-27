//! Web Tracer capture agent - Method 2 (local intercepting proxy, Burp-style).
//!
//! Instead of sniffing packets (Method 1 needs Wireshark + capture privileges), this runs an
//! in-process MITM proxy on `127.0.0.1`: the browser is pointed at it, HTTPS is terminated with a
//! per-host leaf cert minted on the fly from a session CA, and every request/response is reduced to
//! the same redacted [`TraceEvent`] shape and streamed to the control plane. The only prerequisite
//! is a browser - no external tools.
//!
//! The reduction + streaming pipeline (`redact_url` / `shape` / `trace_outbox`) is shared
//! verbatim with Method 1; only the capture front-end differs. Forwarding to the origin uses the
//! crate's existing `reqwest` (redirects disabled so the browser still sees them; no body rewriting).

use std::collections::HashMap;
use std::convert::Infallible;
use std::error::Error;
use std::sync::{Arc, Mutex};

use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use super::trace::{RawCapture, TraceConfig, TraceEvent, host_part, shape};
use super::trace_outbox::{Outbox, Refusal, Session};

type BoxErr = Box<dyn Error + Send + Sync>;
type Body = BoxBody<Bytes, Infallible>;

fn full(b: Bytes) -> Body {
    Full::new(b).boxed()
}
fn empty() -> Body {
    Empty::<Bytes>::new().boxed()
}

// ---------------------------------------------------------------------------
// Session CA + on-the-fly per-host leaf certs
// ---------------------------------------------------------------------------

/// The session CA machinery (mint, reload, per-SNI leaves, MITM acceptor) lives in the shared
/// [`capture`] module so the desktop proxy and the mobile netstack behave identically. This file
/// keeps only the DESKTOP-specific persistence + browser-trust plumbing around it.
use super::capture::{self, SessionCa};

/// On-disk home for the persistent CA: `web-tracer` in the toolchain directory (honors SUDO_USER,
/// same base as the node configs), or in root's own, whatever `--data-dir` names, where the engines
/// have a system account.
fn ca_dir() -> std::path::PathBuf {
    let base = crate::toolchain::config::get_toolchain_dir();
    crate::toolchain::service_account::web_tracer_dir(&base)
}

/// The persistent CA in [`ca_dir`]: (cert path, key path).
fn ca_paths() -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = ca_dir();
    (dir.join("ca-cert.pem"), dir.join("ca-key.pem"))
}

/// Load the persisted CA if present, otherwise mint one and persist it. The key is the half that
/// matters for trust: as long as it is stable, every leaf the proxy mints verifies against the CA
/// the user already installed, so they install it once for the 30 days it is valid.
fn load_or_generate_ca() -> Result<SessionCa, BoxErr> {
    let (cert_path, key_path) = ca_paths();
    load_or_generate_ca_at(&cert_path, &key_path)
}

/// A saved CA with less than this left is replaced: every HTTPS page fails once the CA a browser
/// trusts has expired, and that should not happen in the middle of a trace.
const CA_RENEW_BEFORE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Whether the saved CA certificate is about to expire, or already has.
fn ca_expiring(cert_pem: &str) -> Result<bool, BoxErr> {
    use x509_cert::der::DecodePem;
    let cert = x509_cert::Certificate::from_pem(cert_pem)?;
    let not_after = cert.tbs_certificate.validity.not_after.to_system_time();
    Ok(not_after <= std::time::SystemTime::now() + CA_RENEW_BEFORE)
}

/// Under sudo the directory is the operator's, so the reads and writes here go through
/// the helpers that, as root, follow no link the operator could leave in it.
fn load_or_generate_ca_at(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<SessionCa, BoxErr> {
    use super::sudo_user;
    if cert_path.exists() && key_path.exists() {
        match (
            sudo_user::read_to_string(cert_path),
            sudo_user::read_to_string(key_path),
        ) {
            (Ok(cert_pem), Ok(key_pem)) => match ca_expiring(&cert_pem)
                .and_then(|expiring| Ok((expiring, capture::load_ca(&cert_pem, &key_pem)?)))
            {
                Ok((false, ca)) => return Ok(ca),
                Ok((true, _)) => println!(
                    "Web Tracer: the saved CA is at the end of its 30 days, so a new one replaces it. Install the new one in any browser that trusted the old one, and remove the old one there."
                ),
                // A corrupt or partial file must not wedge tracing: regenerate and let the user
                // re-install the new CA once.
                Err(e) => eprintln!("web tracer: saved CA unreadable ({e}); regenerating"),
            },
            _ => eprintln!("web tracer: saved CA unreadable; regenerating"),
        }
    }
    let ca = capture::generate_ca()?;
    if let Some(parent) = cert_path.parent() {
        let _ = sudo_user::create_dir_all_for_invoking_user(parent);
    }
    let _ = sudo_user::write_for_invoking_user(cert_path, ca.pem.as_bytes(), 0o644);
    // The CA private key can mint a trusted cert for ANY site: keep it owner-only. As
    // root the write sets that mode itself; otherwise it applies only to a new file.
    if sudo_user::write_for_invoking_user(
        key_path,
        ca.issuer.key().serialize_pem().as_bytes(),
        0o600,
    )
    .is_ok()
        && !sudo_user::root_guards()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(ca)
}

// The per-SNI resolver + leaf minting now live in `capture` (shared with the mobile netstack); the
// proxy builds its acceptor via `capture::mitm_acceptor` below.

// ---------------------------------------------------------------------------
// proxy
// ---------------------------------------------------------------------------

/// Headers that must not be forwarded across a proxy hop.
///
/// One list, in `capture`, because the MITM path needs exactly the same one and a second
/// copy here is how the two drift. The browser launcher in this file was two copies for
/// weeks and the drifted one shipped.
use super::capture::flow::is_hop_header;

/// Shared bits every connection/request handler needs.
#[derive(Clone)]
struct Ctx {
    client: reqwest::Client,
    acceptor: TlsAcceptor,
    tx: mpsc::Sender<TraceEvent>,
    scope: Option<String>,
    /// The session CA in PEM, served by the built-in cert portal (http://cfx).
    ca_pem: Arc<String>,
    /// Present only under `--seed-credentials`: the per-host auth material observed so far. When
    /// absent (the default) no secret value is ever read or retained.
    seed: Option<SeedStore>,
    /// The session's capture settings, fetched once at start from the control plane
    /// via the shared `cfx_capture::CaptureConfig`. When `full_capture` is on this
    /// proxy attaches the real bytes to each event, which is what the Requests tab
    /// and the Bench Repeater read.
    ///
    /// This used to be absent entirely: the desktop never asked for the config and
    /// never attached the bytes, so PC captures produced a populated Assets tab and
    /// a permanently empty Requests tab with no error anywhere.
    capture: Arc<cfx_capture::CaptureConfig>,
}

// ---------------------------------------------------------------------------
// Opt-in session-credential capture
// ---------------------------------------------------------------------------

/// The latest auth material seen for one host. Values refresh in place (sessions rotate); only the
/// most recent is kept. Populated exclusively when the operator passed `--seed-credentials`.
#[derive(Default, Clone)]
struct HostAuth {
    cookie: Option<String>,
    authorization: Option<String>,
    /// Original-cased custom auth-header name -> value.
    custom: HashMap<String, String>,
}

type SeedStore = Arc<Mutex<HashMap<String, HostAuth>>>;

/// Request headers (besides Cookie/Authorization) that carry an API credential. Deliberately a small
/// allowlist so ordinary headers (Content-Type, Accept, CSRF tokens, ...) are never captured.
const AUTH_HEADERS: &[&str] = &[
    "x-api-key",
    "apikey",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
];

/// The origin a CONNECT names, as the base URL of every request on its tunnel: the port stays unless
/// it is 443, the default of https.
fn tunnel_base(authority: &hyper::http::uri::Authority) -> String {
    match authority.port_u16() {
        Some(port) if port != 443 => format!("https://{}:{port}", authority.host()),
        _ => format!("https://{}", authority.host()),
    }
}

/// The host[:port] a request targets, keeping a non-default port so it matches the asset graph's
/// host convention (and so two apps on the same host but different ports do not share a credential).
fn target_authority(base: &str, uri: &hyper::Uri) -> String {
    if base.is_empty() {
        let host = uri.host().unwrap_or("");
        match uri.port_u16() {
            Some(p)
                if !matches!(
                    (uri.scheme_str(), p),
                    (Some("http"), 80) | (Some("https"), 443) | (None, 80)
                ) =>
            {
                format!("{host}:{p}")
            }
            _ => host.to_string(),
        }
    } else {
        // MITM https: `tunnel_base` has already left the default :443 out.
        base.trim_start_matches("https://")
            .trim_start_matches("http://")
            .to_string()
    }
}

/// Whether the auth on a request to `target` may be saved. The scope has to be in the URL, as for a
/// capture, and has to name the host the request goes to.
fn seeds(scope: Option<&str>, target: &str, url: &str) -> bool {
    scope.is_none_or(|s| url.contains(s) && host_part(s).is_some_and(|h| names_host(h, target)))
}

/// Whether `target` (host[:port]) is the host `named` or a subdomain of it, on the port `named`
/// gives if it gives one. An address has no subdomains: `10.0.0.1` does not name `10.0.0.12`.
fn names_host(named: &str, target: &str) -> bool {
    use hyper::http::uri::Authority;
    let (Ok(named), Ok(target)) = (named.parse::<Authority>(), target.parse::<Authority>()) else {
        return false;
    };
    let bare = |host: &str| host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let (host, to) = (
        bare(named.host().trim_start_matches('.')),
        bare(target.host()),
    );
    let below = || {
        !host.is_empty()
            && to.ends_with(&format!(".{host}"))
            && to.parse::<std::net::Ipv4Addr>().is_err()
    };
    named
        .port_u16()
        .is_none_or(|p| target.port_u16() == Some(p))
        && (to == host || below())
}

/// Record the auth material on one request against its host. No-op when nothing auth-bearing is present.
fn capture_auth(store: &SeedStore, host: &str, headers: &hyper::HeaderMap) {
    let cookie = headers
        .get(hyper::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let authz = headers
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut custom: Vec<(String, String)> = Vec::new();
    for (name, value) in headers.iter() {
        if AUTH_HEADERS.contains(&name.as_str().to_ascii_lowercase().as_str()) {
            if let Ok(v) = value.to_str() {
                custom.push((name.as_str().to_string(), v.to_string()));
            }
        }
    }
    if cookie.is_none() && authz.is_none() && custom.is_empty() {
        return;
    }
    let mut map = store.lock().unwrap();
    let e = map.entry(host.to_string()).or_default();
    if cookie.is_some() {
        e.cookie = cookie;
    }
    if authz.is_some() {
        e.authorization = authz;
    }
    for (k, v) in custom {
        e.custom.insert(k, v);
    }
}

/// Turn the captured material into the `{host, auth_type, config?, secret}` entries the seed endpoint
/// expects: Cookie -> cookie cred, `Authorization: Bearer x` -> bearer cred, any other Authorization
/// or allowlisted header -> header cred.
fn build_seed_creds(store: &SeedStore) -> Vec<serde_json::Value> {
    use serde_json::json;
    let map = store.lock().unwrap();
    let mut out = Vec::new();
    for (host, auth) in map.iter() {
        if let Some(cookie) = &auth.cookie {
            out.push(
                json!({ "host": host, "auth_type": "cookie", "secret": { "cookie": cookie } }),
            );
        }
        if let Some(a) = &auth.authorization {
            if a.to_ascii_lowercase().starts_with("bearer ") {
                let token = a[7..].trim().to_string();
                out.push(
                    json!({ "host": host, "auth_type": "bearer", "secret": { "token": token } }),
                );
            } else {
                out.push(json!({ "host": host, "auth_type": "header",
                    "config": { "header_name": "Authorization" }, "secret": { "header_value": a } }));
            }
        }
        for (name, val) in auth.custom.iter() {
            out.push(json!({ "host": host, "auth_type": "header",
                "config": { "header_name": name }, "secret": { "header_value": val } }));
        }
    }
    out
}

/// Sends the session credentials the browse presents to the arsenal, live, so they are there
/// while the operator is still browsing and not only at Ctrl-C. An idempotent upsert on the
/// server.
struct Seeding<'a> {
    client: reqwest::Client,
    cfg: &'a TraceConfig,
    store: &'a SeedStore,
    session: Arc<Session>,
    /// The server refused them in a way that sending them again cannot change.
    refused: bool,
}

impl<'a> Seeding<'a> {
    fn new(cfg: &'a TraceConfig, store: &'a SeedStore, session: Arc<Session>) -> Self {
        Self {
            client: crate::api::client(),
            cfg,
            store,
            session,
            refused: false,
        }
    }

    /// Send them every `flush_secs` in which they changed: a new host, or a rotated secret.
    /// Never ends.
    async fn run(&mut self) {
        let every = std::time::Duration::from_secs(self.cfg.flush_secs.max(1));
        let mut last_seeded = Vec::new();
        loop {
            tokio::time::sleep(every).await;
            let creds = build_seed_creds(self.store);
            if creds != last_seeded && self.post(creds.clone()).await.is_some() {
                last_seeded = creds;
            }
        }
    }

    /// Send `creds`, if there are any and the server still takes them: how many it took.
    async fn post(&mut self, creds: Vec<serde_json::Value>) -> Option<usize> {
        if self.refused || creds.is_empty() || !self.session.may_send() {
            return None;
        }
        let why = match super::trace::post_seed_credentials(&self.client, self.cfg, &creds).await {
            Ok(n) => return Some(n),
            Err(Refusal::Ended(why)) => {
                self.session.refused(&why);
                return None;
            }
            Err(Refusal::Failed(why)) => {
                eprintln!("\n  credential seed error: {why}");
                return None;
            }
            Err(Refusal::Denied(why)) => why,
            Err(Refusal::TooLarge) => "they are too large for one upload".to_string(),
        };
        self.refused = true;
        eprintln!(
            "\n  Crossfyre refused the session credentials: {why}. None are sent from here on."
        );
        None
    }
}

/// Whether `target` (host[:port]) is one of the magic hostnames the proxy answers
/// itself (Burp-style) to hand out the CA, instead of forwarding upstream. Reached
/// because the browser sends proxied requests by name without resolving DNS.
fn is_portal(target: &str) -> bool {
    target
        .parse::<hyper::http::uri::Authority>()
        .is_ok_and(|a| {
            matches!(
                a.host().to_ascii_lowercase().as_str(),
                "cfx" | "crossfyre" | "cfx.trace" | "crossfyre.trace"
            )
        })
}

/// The cert portal: a download endpoint for the CA (any `*ca.pem` / `*ca.crt` /
/// `/ca` / `/cert` path) and, for anything else, the install-instructions page.
fn portal_response(path: &str, ca_pem: &str) -> Response<Body> {
    let p = path.trim_end_matches('/').to_ascii_lowercase();
    let wants_cert = p == "/ca"
        || p == "/cert"
        || p == "/download"
        || p.ends_with("ca.pem")
        || p.ends_with("ca.crt");
    if wants_cert {
        return Response::builder()
            .status(200)
            .header("content-type", "application/x-x509-ca-cert")
            .header(
                "content-disposition",
                "attachment; filename=\"crossfyre-ca.pem\"",
            )
            .header("cache-control", "no-store")
            .body(full(Bytes::from(ca_pem.to_string())))
            .unwrap_or_else(|_| Response::new(empty()));
    }
    Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .header("cache-control", "no-store")
        .body(full(Bytes::from(portal_html(&ca_dir()))))
        .unwrap_or_else(|_| Response::new(empty()))
}

/// The install-instructions page, with `ca_dir` as the place the CA and its key are in.
fn portal_html(ca_dir: &std::path::Path) -> String {
    let dir = ca_dir
        .to_string_lossy()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    PORTAL_HTML.replace("{{CA_DIR}}", &dir)
}

/// Forward one request to its origin, relay the response back, and emit a shape. `base` is empty for
/// a plain-HTTP request (the URI is already absolute) or the tunnel's [`tunnel_base`] for a request
/// read off a MITM-terminated CONNECT tunnel (the URI is origin-form).
async fn forward(req: Request<Incoming>, base: &str, ctx: &Ctx) -> Response<Body> {
    let method = req.method().clone();
    let uri = req.uri().clone();

    // Built-in cert portal (Burp-style). A request whose host is one of the magic
    // names is answered here - the CA download + install page - and never
    // forwarded upstream or recorded as a captured endpoint.
    let target = target_authority(base, &uri);
    if is_portal(&target) {
        return portal_response(uri.path(), &ctx.ca_pem);
    }

    let url = if base.is_empty() {
        uri.to_string()
    } else {
        format!("{base}{uri}")
    };
    let authed = req.headers().contains_key(hyper::header::AUTHORIZATION)
        || req.headers().contains_key(hyper::header::COOKIE);

    let (parts, body) = req.into_parts();

    // Opt-in credential capture (never runs unless --seed-credentials armed the store).
    if let Some(store) = &ctx.seed
        && seeds(ctx.scope.as_deref(), &target, &url)
    {
        capture_auth(store, &target, &parts.headers);
    }

    // Content-Type is a structural, non-secret header describing the request contract; keep it.
    let content_type = parts
        .headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let body_bytes = body
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    // Body-side of the capture: field NAMES only (values discarded), mirroring the query-key rule.
    let body_params =
        crate::toolchain::trace::body_param_keys(content_type.as_deref(), &body_bytes);

    // Kept for full capture, which needs the real request bytes and headers. Cloned
    // before the body is moved into the upstream request. Skipped entirely when the
    // session is in shape-only mode, so the default path allocates nothing extra.
    let full_capture = ctx.capture.full_capture;
    let cap_req_headers = if full_capture {
        header_pairs(parts.headers.iter().map(|(n, v)| (n.as_str(), v)))
    } else {
        Vec::new()
    };
    // Raw bytes, not a String: attach_full decodes by content-encoding, and the
    // lossy conversion has to happen after that or a gzip body is destroyed.
    let cap_req_body: Vec<u8> = if full_capture {
        body_bytes.to_vec()
    } else {
        Vec::new()
    };
    let started = std::time::Instant::now();

    let mut rb = ctx.client.request(method.clone(), url.as_str());
    for (name, value) in parts.headers.iter() {
        if !is_hop_header(name.as_str()) {
            rb = rb.header(name.clone(), value.clone());
        }
    }
    rb = rb.body(body_bytes);

    match rb.send().await {
        Ok(resp) => {
            let status = resp.status();
            let server = resp
                .headers()
                .get(reqwest::header::SERVER)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());

            let raw = RawCapture {
                method: Some(method.as_str().to_string()),
                uri: Some(url.clone()),
                status: Some(status.as_u16() as i64),
                server,
                authed,
                content_type: content_type.clone(),
                body_params: body_params.clone(),
            };

            let mut builder = Response::builder().status(status);
            for (name, value) in resp.headers().iter() {
                if !is_hop_header(name.as_str()) {
                    builder = builder.header(name, value);
                }
            }
            let cap_resp_headers = if full_capture {
                header_pairs(resp.headers().iter().map(|(n, v)| (n.as_str(), v)))
            } else {
                Vec::new()
            };

            // The response body has to be read before the event can carry it, so the
            // event is emitted here rather than above. Ordering matters: the browser
            // still gets the identical bytes, we just also keep a copy.
            let bytes = resp.bytes().await.unwrap_or_default();

            // Emit the shape (scope-filtered). Response status + tech are known here, so unlike the
            // packet path this is one correlated event per request.
            if let Some(mut ev) = shape(&raw, ctx.scope.as_deref()) {
                if full_capture {
                    // One shared call rather than six hand-set fields. A half-filled
                    // full-capture event is stored without complaint and surfaces as
                    // an empty Requests tab rather than an error, which is exactly
                    // how this went unnoticed on the desktop path.
                    ev.attach_full(cfx_capture::FullExchange {
                        url: url.clone(),
                        req_headers: cap_req_headers,
                        req_body: cap_req_body,
                        resp_headers: cap_resp_headers,
                        resp_body: bytes.to_vec(),
                        duration_ms: Some(started.elapsed().as_millis() as u64),
                    });
                }
                let _ = ctx.tx.send(ev).await;
            }

            builder
                .body(full(bytes))
                .unwrap_or_else(|_| Response::new(empty()))
        }
        Err(e) => {
            let detail = upstream_error_detail(&e);
            eprintln!("[trace] upstream {method} {url} failed: {detail}");
            let msg = format!("crossfyre trace proxy: upstream error ({detail})");
            Response::builder()
                .status(502)
                .body(full(Bytes::from(msg)))
                .unwrap()
        }
    }
}

/// Fetch this session's capture settings from the control plane.
///
/// Transport only: the endpoint, the request shape, the parsing and the fallback
/// all live in `cfx_capture::CaptureConfig`, shared with the mobile client. That
/// split is deliberate. When the two clients each owned their own copy of "what
/// full capture means", one of them silently stopped implementing it.
async fn fetch_capture_config(
    client: &reqwest::Client,
    api_url: &str,
    workflow_id: &str,
    token: &str,
) -> cfx_capture::CaptureConfig {
    let url = format!(
        "{}{}",
        api_url.trim_end_matches('/'),
        cfx_capture::config::CONFIG_PATH
    );
    let body = cfx_capture::CaptureConfig::request_body(workflow_id, token);
    match client.post(&url).json(&body).send().await {
        Ok(r) => match r.json::<serde_json::Value>().await {
            Ok(v) => cfx_capture::CaptureConfig::parse(&v),
            Err(e) => {
                eprintln!("[trace] capture config unreadable ({e}); using defaults");
                cfx_capture::CaptureConfig::default()
            }
        },
        Err(e) => {
            eprintln!("[trace] capture config fetch failed ({e}); using defaults");
            cfx_capture::CaptureConfig::default()
        }
    }
}

/// Flatten a header map into the ordered `[name, value]` pairs the captured-requests
/// store expects. Generic over the iterator so the same helper serves hyper's request
/// headers and reqwest's response headers; two near-identical copies is how the two
/// sides drift apart.
///
/// Non-UTF-8 header values are lossily decoded rather than dropped: a header that
/// exists is worth showing even if one byte is unprintable, and silently omitting it
/// would misrepresent the request that was actually sent.
fn header_pairs<'a, I>(iter: I) -> Vec<[String; 2]>
where
    I: Iterator<Item = (&'a str, &'a hyper::header::HeaderValue)>,
{
    iter.map(|(n, v)| {
        [
            n.to_string(),
            String::from_utf8_lossy(v.as_bytes()).to_string(),
        ]
    })
    .collect()
}

/// reqwest's `Display` collapses to "error sending request for url (...)" and hides WHY. Walk the
/// source chain (the TLS handshake failure, connection refused, timeout, DNS error, ...) and label
/// the kind, so the operator sees the real cause instead of a dead-end. A common one against old
/// government / enterprise sites is a TLS handshake failure: the server only offers a legacy cipher
/// (RSA key exchange / CBC, e.g. TLS_RSA_WITH_AES_128_CBC_SHA256) that the proxy's rustls stack does
/// not implement - that surfaces here as "connect: ... handshake ...".
fn upstream_error_detail(e: &reqwest::Error) -> String {
    let kind = if e.is_connect() {
        "connect"
    } else if e.is_timeout() {
        "timeout"
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_body() {
        "body"
    } else {
        "request"
    };
    let mut chain: Vec<String> = Vec::new();
    let mut src: Option<&(dyn Error + 'static)> = e.source();
    while let Some(s) = src {
        let m = s.to_string();
        if chain.last().map(|p| p != &m).unwrap_or(true) {
            chain.push(m);
        }
        src = s.source();
    }
    if chain.is_empty() {
        format!("{kind}: {e}")
    } else {
        format!("{kind}: {}", chain.join(": "))
    }
}

/// The service for one browser connection: CONNECT is MITM'd (TLS-terminated, then re-served), any
/// other method is a plain-HTTP proxy request.
async fn handle(req: Request<Incoming>, ctx: Ctx) -> Result<Response<Body>, Infallible> {
    if req.method() == Method::CONNECT {
        let Some(authority) = req.uri().authority().cloned() else {
            return Ok(Response::builder().status(400).body(empty()).unwrap());
        };
        let base = tunnel_base(&authority);
        let ctx2 = ctx.clone();
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                let tls = match ctx2.acceptor.accept(TokioIo::new(upgraded)).await {
                    Ok(t) => t,
                    Err(_) => return, // browser rejected the cert (CA not trusted) or handshake failed
                };
                let inner = ctx2.clone();
                let svc = service_fn(move |r| {
                    let inner = inner.clone();
                    let base = base.clone();
                    async move { Ok::<_, Infallible>(forward(r, &base, &inner).await) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            }
        });
        // 200 lets the browser proceed to the TLS handshake we then intercept.
        Ok(Response::new(empty()))
    } else {
        Ok(forward(req, "", &ctx).await)
    }
}

/// Accept loop: one task per browser connection.
async fn serve(listener: TcpListener, ctx: Ctx) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(s) => s,
            Err(_) => continue,
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| handle(req, ctx.clone()));
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });
    }
}

/// Run a capture session using the local proxy. Mirrors `trace::run`'s batching/flush loop but the
/// events come from the proxy (via a channel) instead of tshark lines.
pub async fn run_proxy(cfg: TraceConfig) -> Result<(), BoxErr> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let ca = Arc::new(load_or_generate_ca()?);
    let acceptor = capture::mitm_acceptor(ca.clone());

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(false)
        // OpenSSL, not rustls, for the upstream leg: a MITM proxy must reach whatever TLS the origin
        // offers, including legacy RSA-kx / CBC ciphers that rustls refuses (e.g. many old gov and
        // enterprise sites). OpenSSL still negotiates those, so browsing through the proxy works
        // wherever the browser itself would. Scoped here only; other clients keep rustls.
        .use_native_tls()
        // Bound the connect/handshake so an unreachable or stalled origin returns a clear 502 to the
        // browser instead of hanging the tab. No overall timeout: large downloads/streams must survive.
        .connect_timeout(std::time::Duration::from_secs(15))
        .build()?;

    let addr = format!("127.0.0.1:{}", cfg.proxy_port);
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("cannot bind proxy on {addr}: {e}"))?;
    let bound = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(addr.clone());

    // Write the CA so a bring-your-own browser can trust it, into a directory of this
    // run's own rather than a fixed name in the shared temp dir, where a link someone
    // left would be followed. The browser profile goes there too. Both go when the run
    // ends.
    let scratch = super::scratch::scratch_dir("cfx-trace-")?;
    let ca_path = scratch.path().join("ca.pem");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&ca_path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, ca.pem.as_bytes()))
        .ok();
    #[cfg(unix)]
    {
        // Another account's browser (the operator's, under sudo) has to read the file,
        // so the directory may be passed through, though not listed or changed.
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o711));
    }

    println!(
        "Web Tracer: local proxy on {bound} (session {})",
        cfg.workflow_id
    );
    println!(
        "  CA cert: {} (install it to trace with your own browser)",
        ca_path.display()
    );
    println!("  or browse to http://cfx through the proxy to download + install it");
    if cfg!(windows) && super::sudo_user::root_guards() {
        println!("  (this prompt is elevated, so the file is open to administrators only)");
    }

    // Armed only under --seed-credentials; otherwise no secret is ever read.
    let seed_store: Option<SeedStore> = if cfg.seed_credentials {
        match cfg.host_filter.as_deref() {
            None => println!(
                "  --seed-credentials: session auth for the hosts you browse will be saved to the arsenal"
            ),
            Some(scope) => match host_part(scope) {
                Some(host) => println!(
                    "  --seed-credentials: session auth for {host} and its subdomains, on URLs in scope, will be saved to the arsenal"
                ),
                None => println!(
                    "  --seed-credentials: --scope {scope} names no host, so no session auth will be saved"
                ),
            },
        }
        Some(Arc::new(Mutex::new(HashMap::new())))
    } else {
        None
    };

    // Ask the control plane what this session wants captured. The desktop never
    // used to do this, which is the entire reason PC traces produced an empty
    // Requests tab: the server was gating on `full_capture` while the client had
    // no idea the setting existed and never sent the bytes it gates.
    //
    // A failed fetch falls back to CaptureConfig::default() (full capture ON), the
    // same default the shared crate documents, so a control plane blip degrades to
    // capturing more rather than to silently capturing nothing useful.
    let capture = fetch_capture_config(&client, &cfg.api_url, &cfg.workflow_id, &cfg.token).await;
    println!(
        "  capture mode: {}",
        if capture.full_capture {
            "full (headers + bodies -> Requests tab)"
        } else {
            "shape only (Assets tab; Requests tab will stay empty)"
        }
    );

    let (tx, mut rx) = mpsc::channel::<TraceEvent>(1024);
    let ctx = Ctx {
        client,
        acceptor,
        tx,
        scope: cfg.host_filter.clone(),
        ca_pem: Arc::new(ca.pem.clone()),
        seed: seed_store.clone(),
        capture: Arc::new(capture),
    };
    tokio::spawn(serve(listener, ctx));

    // Launch a browser pointed at the proxy, in a throwaway profile so it cannot touch
    // the operator's real one. Every detail of how that is done, for both families, lives
    // in `capture::browser`: this used to carry its own copy and the copy had drifted.
    // Firefox only reads `services.settings.server` when an environment variable says it
    // may, so the pref this file set to silence Remote Settings silenced nothing, and a
    // single page of browsing arrived here as twenty-eight captures.
    let mut browser_child = None;
    if let Some(browser) = &cfg.browser {
        let found = capture::browser::Browser::at(super::trace::browser_binary(browser));
        let profile = scratch.path().join("profile");
        let port = bound
            .rsplit(':')
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or_default();
        let launch = capture::browser::Launch {
            browser: &found,
            proxy_port: port,
            ca_pem: &ca_path,
            profile: &profile,
            start_url: "about:blank",
        };
        match capture::browser::prepare(&launch) {
            Ok(p) => {
                let mut cmd = tokio::process::Command::new(&found.binary);
                cmd.args(&p.args);
                for (k, v) in p.env {
                    cmd.env(k, v);
                }
                cmd.stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                match cmd.spawn() {
                    Ok(c) => {
                        println!(
                            "  launched {} through the proxy (isolated profile)",
                            found.binary.display()
                        );
                        match p.trust {
                            capture::browser::Trust::Installed => println!(
                                "  {}: CA trusted in this profile - HTTPS captures immediately, nothing to import",
                                found.name
                            ),
                            capture::browser::Trust::CheckingDisabled => println!(
                                "  {}: certificate checking is OFF in this throwaway profile. It trusts ANY certificate, not only this proxy's. Close it when you are done.",
                                found.name
                            ),
                            capture::browser::Trust::None => println!(
                                "  {}: HTTP captures now; for HTTPS import the CA above (Settings -> Privacy -> Certificates), or install `certutil` (nss) so it auto-trusts next time",
                                found.name
                            ),
                        }
                        browser_child = Some(c);
                    }
                    Err(e) => eprintln!(
                        "  could not launch {} ({e}); point your browser at http://{bound} and trust the CA above",
                        found.binary.display()
                    ),
                }
            }
            Err(e) => eprintln!(
                "  could not prepare a profile for {} ({e}); point your browser at http://{bound} and trust the CA above",
                found.binary.display()
            ),
        }
    } else {
        println!(
            "  point your browser's HTTP/HTTPS proxy at {bound}, trust the CA, then browse your target"
        );
    }
    println!("  browsing captures into the session; Ctrl-C (or close the browser) to end.");

    let mut outbox = Outbox::new(&cfg);
    let mut seeding = seed_store
        .as_ref()
        .map(|store| Seeding::new(&cfg, store, outbox.session()));
    tokio::select! {
        _ = outbox.run(async || rx.recv().await, tokio::signal::ctrl_c()) => {}
        () = async {
            match &mut seeding {
                Some(seeding) => seeding.run().await,
                None => std::future::pending().await,
            }
        } => {}
    }

    // Seed captured credentials while the session is still live (before the final `ended` flush).
    if let Some(seeding) = &mut seeding {
        tokio::select! {
            seeded = seeding.post(build_seed_creds(seeding.store)) => if let Some(n) = seeded {
                println!("\n  seeded {n} session credential(s) to the arsenal");
            },
            _ = tokio::signal::ctrl_c() => {
                eprintln!("\n  the last session credentials were not seeded to the arsenal")
            }
        }
    }

    // What was captured last may still be in the channel.
    while let Ok(ev) = rx.try_recv() {
        outbox.push(ev);
    }
    let total = outbox.finish().await;
    if let Some(mut b) = browser_child {
        let _ = b.start_kill();
    }
    drop(scratch);
    println!("\nWeb Tracer: session ended, {total} endpoints captured.");
    Ok(())
}

/// The cert-install portal served at http://cfx (Burp-style). Self-contained
/// (inline CSS, no external assets) so it renders with the browser offline from
/// everything but this proxy. The download button hits `/crossfyre-ca.pem`,
/// which `portal_response` serves as the CA.
const PORTAL_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Crossfyre Web Tracer - Install CA</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #0b0b0e; color: #e4e4e7; font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  .wrap { max-width: 720px; margin: 0 auto; padding: 2.5rem 1.25rem 4rem; }
  .brand { display: flex; align-items: center; gap: .6rem; font-weight: 800; letter-spacing: .01em; font-size: 1.05rem; }
  .brand .dot { width: 11px; height: 11px; border-radius: 50%; background: #ff6b35; box-shadow: 0 0 14px rgba(255,107,53,.7); }
  .brand .sub { color: #71717a; font-weight: 600; }
  h1 { font-size: 1.7rem; margin: 1.4rem 0 .4rem; font-weight: 800; }
  .lede { color: #a1a1aa; margin: 0 0 1.6rem; }
  .card { background: rgba(255,255,255,.03); border: 1px solid rgba(255,255,255,.09); border-radius: 14px; padding: 1.25rem 1.35rem; margin: 1rem 0; }
  .dl { display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; background: linear-gradient(90deg, rgba(255,107,53,.12), rgba(255,107,53,.03)); border-color: rgba(255,107,53,.3); }
  .dl .txt { flex: 1; min-width: 220px; }
  .dl .txt b { display: block; font-size: 1.05rem; }
  .dl .txt span { color: #a1a1aa; font-size: .85rem; }
  a.btn { display: inline-flex; align-items: center; gap: .5rem; background: #ff6b35; color: #12100e; font-weight: 700; text-decoration: none; padding: .7rem 1.15rem; border-radius: 10px; border: 1px solid #ff6b35; white-space: nowrap; transition: filter .15s; }
  a.btn:hover { filter: brightness(1.08); }
  h2 { font-size: 1.02rem; margin: 1.6rem 0 .6rem; }
  details { border: 1px solid rgba(255,255,255,.09); border-radius: 10px; margin: .5rem 0; background: rgba(255,255,255,.02); }
  summary { cursor: pointer; padding: .7rem .95rem; font-weight: 650; list-style: none; display: flex; align-items: center; gap: .5rem; }
  summary::-webkit-details-marker { display: none; }
  summary::before { content: "+"; color: #ff8c5a; font-weight: 800; }
  details[open] summary::before { content: "-"; }
  .body { padding: 0 .95rem 1rem 2rem; color: #c9c9d1; font-size: .9rem; }
  ol { margin: .3rem 0; padding-left: 1.1rem; }
  li { margin: .3rem 0; }
  code { background: #16161a; border: 1px solid rgba(255,255,255,.1); border-radius: 5px; padding: .05rem .4rem; font-family: ui-monospace, "JetBrains Mono", monospace; font-size: .85em; color: #ffd3bf; }
  pre { background: #16161a; border: 1px solid rgba(255,255,255,.1); border-radius: 8px; padding: .7rem .85rem; overflow-x: auto; font-family: ui-monospace, monospace; font-size: .82rem; color: #d6f9e4; }
  .note { color: #71717a; font-size: .82rem; margin-top: 1.4rem; }
  .kbd { color: #ff8c5a; font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
  <div class="brand"><span class="dot"></span> Crossfyre <span class="sub">/ Web Tracer</span></div>
  <h1>Install the trace CA</h1>
  <p class="lede">You're browsing through the Crossfyre trace proxy. To read <b>HTTPS</b> traffic, your browser needs to trust this session's certificate authority. Crossfyre keeps this CA on your computer and uses it again for up to 30 days, so you install it once in that time.</p>

  <div class="card dl">
    <div class="txt">
      <b>CA certificate</b>
      <span>crossfyre-ca.pem - trust it as a website-identifying authority.</span>
    </div>
    <a class="btn" href="/crossfyre-ca.pem" download>Download CA certificate</a>
  </div>

  <h2>Install it</h2>

  <details open>
    <summary>Chrome / Edge / Brave / Chromium</summary>
    <div class="body">
      <ol>
        <li>Open <span class="kbd">Settings -> Privacy and security -> Security -> Manage certificates</span> (or visit <code>chrome://certificate-manager</code>).</li>
        <li>Go to the <b>Authorities</b> tab and click <b>Import</b>.</li>
        <li>Select the downloaded <code>crossfyre-ca.pem</code>.</li>
        <li>Tick <b>Trust this certificate for identifying websites</b>, then OK.</li>
        <li>Reload your target and keep browsing - HTTPS now captures.</li>
      </ol>
      <p>On macOS/Windows, Chrome and Edge use the OS trust store instead - see those tabs below.</p>
    </div>
  </details>

  <details>
    <summary>Firefox</summary>
    <div class="body">
      <ol>
        <li>Open <span class="kbd">Settings -> Privacy &amp; Security -> Certificates -> View Certificates</span>.</li>
        <li>On the <b>Authorities</b> tab, click <b>Import</b> and pick <code>crossfyre-ca.pem</code>.</li>
        <li>Tick <b>Trust this CA to identify websites</b>, then OK.</li>
      </ol>
      <p>Firefox has its own trust store, so this is needed even if the OS already trusts the CA. The browser Crossfyre launches for you sets the proxy automatically; you still import the CA here for HTTPS.</p>
    </div>
  </details>

  <details>
    <summary>macOS (system trust - Safari, Chrome, Edge)</summary>
    <div class="body">
      <ol>
        <li>Double-click <code>crossfyre-ca.pem</code> to open it in <b>Keychain Access</b> (add to the <b>login</b> or <b>System</b> keychain).</li>
        <li>Find <b>Crossfyre</b> under Certificates, double-click it.</li>
        <li>Expand <b>Trust</b>, set <b>When using this certificate</b> to <b>Always Trust</b>, close, and authenticate.</li>
      </ol>
      <p>Or via terminal:</p>
      <pre>sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain crossfyre-ca.pem</pre>
    </div>
  </details>

  <details>
    <summary>Windows (system trust - Chrome, Edge)</summary>
    <div class="body">
      <ol>
        <li>Rename the file to <code>crossfyre-ca.crt</code> and double-click it.</li>
        <li>Click <b>Install Certificate</b> -> <b>Current User</b> (or Local Machine).</li>
        <li>Choose <b>Place all certificates in the following store</b> -> <b>Trusted Root Certification Authorities</b>.</li>
        <li>Finish and accept the security prompt.</li>
      </ol>
    </div>
  </details>

  <details>
    <summary>Linux (system trust)</summary>
    <div class="body">
      <p>Debian / Ubuntu:</p>
      <pre>sudo cp crossfyre-ca.pem /usr/local/share/ca-certificates/crossfyre-ca.crt
sudo update-ca-certificates</pre>
      <p>Fedora / RHEL:</p>
      <pre>sudo cp crossfyre-ca.pem /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust</pre>
      <p>Chrome/Chromium on Linux keep their own NSS store; the Authorities-tab import above is the reliable path there.</p>
    </div>
  </details>

  <p class="note">Plain <b>HTTP</b> targets capture without any of this - the CA is only for decrypting HTTPS. The CA and its key stay in <code>{{CA_DIR}}</code> after the capture ends. Remove the CA from your trust store when you are done tracing.</p>
</div>
</body>
</html>"#;

#[cfg(all(test, unix))]
mod root_link_tests {
    use super::*;

    /// `sudo crossfyre trace` keeps its CA in the operator's toolchain directory. A link
    /// left there must not carry root's write of the CA key to another file.
    #[test]
    fn a_root_trace_does_not_write_its_ca_through_a_linked_directory() {
        let t = tempfile::tempdir().expect("tempdir");
        let elsewhere = t.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("ca-key.pem"), "kept\n").unwrap();
        std::os::unix::fs::symlink(&elsewhere, t.path().join("web-tracer")).unwrap();

        let _root = crate::toolchain::sudo_user::act_as_root();
        let _ = load_or_generate_ca_at(
            &t.path().join("web-tracer/ca-cert.pem"),
            &t.path().join("web-tracer/ca-key.pem"),
        );

        assert_eq!(
            std::fs::read_to_string(elsewhere.join("ca-key.pem")).unwrap(),
            "kept\n"
        );
        assert!(!elsewhere.join("ca-cert.pem").exists());
    }
}

#[cfg(test)]
mod forward_tests {
    use super::*;
    use crate::toolchain::trace_outbox::tests::{SENDS_NOTHING, config, ingest};

    /// A trace proxy on loopback, which accepts any certificate of the origins it reaches.
    struct Proxy {
        port: u16,
        ca: Arc<SessionCa>,
        events: mpsc::Receiver<TraceEvent>,
    }

    async fn start_proxy() -> Proxy {
        start_proxy_seeding(None, None).await
    }

    async fn start_proxy_seeding(scope: Option<String>, seed: Option<SeedStore>) -> Proxy {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca = Arc::new(capture::generate_ca().unwrap());
        let (tx, events) = mpsc::channel(16);
        let ctx = Ctx {
            client: reqwest::Client::builder()
                .no_proxy()
                .danger_accept_invalid_certs(true)
                .build()
                .unwrap(),
            acceptor: capture::mitm_acceptor(ca.clone()),
            tx,
            scope,
            ca_pem: Arc::new(ca.pem.clone()),
            seed,
            capture: Arc::new(cfx_capture::CaptureConfig::default()),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(serve(listener, ctx));
        Proxy { port, ca, events }
    }

    /// A client that sends everything through the proxy, as the traced browser does.
    fn browser(proxy: &Proxy) -> reqwest::Client {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", proxy.port)).unwrap())
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .unwrap()
    }

    /// An https origin on a port of its own that answers every request with "origin".
    async fn https_origin(ca: Arc<SessionCa>) -> u16 {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let acceptor = capture::mitm_acceptor(ca);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(tls) = acceptor.accept(stream).await else {
                    continue;
                };
                let svc = service_fn(|_req| async {
                    Ok::<_, Infallible>(Response::new(full(Bytes::from("origin"))))
                });
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(tls), svc));
            }
        });
        port
    }

    #[tokio::test]
    async fn https_on_another_port_reaches_that_port() {
        let mut proxy = start_proxy().await;
        let port = https_origin(proxy.ca.clone()).await;
        let url = format!("https://localhost:{port}/in");

        let answer = browser(&proxy).get(&url).send().await.unwrap();

        assert_eq!(answer.status(), 200);
        assert_eq!(answer.text().await.unwrap(), "origin");
        assert_eq!(proxy.events.recv().await.unwrap().url, url);
    }

    #[tokio::test]
    async fn the_certificate_page_answers_on_any_port() {
        let proxy = start_proxy().await;
        for url in ["http://cfx:8080/ca.pem", "https://cfx:8443/ca.pem"] {
            let answer = browser(&proxy).get(url).send().await.unwrap();
            assert_eq!(answer.text().await.unwrap(), proxy.ca.pem, "{url}");
        }
    }

    /// A store with the cookie of one host.
    fn one_cookie() -> SeedStore {
        let store = SeedStore::default();
        let auth = HostAuth {
            cookie: Some("session=1".into()),
            ..Default::default()
        };
        store.lock().unwrap().insert("app.example".into(), auth);
        store
    }

    /// How many times the credentials were sent to a server that answers `status`, over two
    /// turns of the timer and the end of a trace. `before` acts on the outbox and the folder
    /// of the machine's policy first.
    async fn times_seeded(
        status: u16,
        before: impl AsyncFnOnce(&mut Outbox, &std::path::Path),
    ) -> usize {
        let (url, seen) = ingest(move |_, _| status).await;
        let data = tempfile::tempdir().unwrap();
        let cfg = config(url, data.path().into());
        let mut outbox = Outbox::new(&cfg);
        before(&mut outbox, data.path()).await;
        let already = seen.lock().unwrap().uploads.len();
        let store = one_cookie();
        let mut seeding = Seeding::new(&cfg, &store, outbox.session());
        let turns = std::time::Duration::from_millis(2700);
        let _ = tokio::time::timeout(turns, seeding.run()).await;
        seeding.post(build_seed_creds(&store)).await;
        seen.lock().unwrap().uploads.len() - already
    }

    /// Credentials the server took are sent again only at the end, and those it could not
    /// take for a moment on the next turn. Once it refuses them for good, or the session or
    /// the account's part in it is over, they are not sent again, at the end either.
    #[tokio::test]
    async fn credentials_the_server_refused_are_not_sent_again() {
        for (status, times) in [(200, 2), (502, 3), (401, 1), (403, 1), (400, 1), (413, 1)] {
            let sent = times_seeded(status, async |_, _| {}).await;
            assert_eq!(sent, times, "{status}");
        }
    }

    /// Once the uploads have ended the session, or the machine's policy sends nothing about
    /// targets, no credential is sent.
    #[tokio::test]
    async fn no_credential_is_sent_once_the_session_is_over() {
        let ended = async |outbox: &mut Outbox, _: &std::path::Path| {
            outbox.push(TraceEvent::default());
            // The timer goes off as a run begins, and is told that the session is over.
            let turn = tokio::time::sleep(std::time::Duration::from_millis(500));
            outbox
                .run(async || std::future::pending().await, turn)
                .await;
        };
        assert_eq!(times_seeded(401, ended).await, 0);
        for policy in SENDS_NOTHING {
            let set = async |_: &mut Outbox, data: &std::path::Path| {
                std::fs::write(crate::policy::path(data), policy).unwrap();
            };
            assert_eq!(times_seeded(200, set).await, 0, "{policy}");
        }
    }

    /// The hosts whose auth is stored after a browse of two hosts, `localhost` and `127.0.0.1`.
    async fn seeded_hosts(scope: Option<&str>) -> Vec<String> {
        let store = SeedStore::default();
        let proxy = start_proxy_seeding(scope.map(str::to_string), Some(store.clone())).await;
        let browser = browser(&proxy);
        for url in [
            "http://localhost:1/api/me",
            "http://127.0.0.1:1/out",
            // A sign-in page that names the scope as the address to come back to.
            "http://127.0.0.1:1/authorize?redirect_uri=http://localhost:1/api/",
        ] {
            // Nothing listens on port 1: the proxy answers 502 after it has read the request.
            let answer = browser
                .get(url)
                .header("cookie", "session=1")
                .send()
                .await
                .unwrap();
            assert_eq!(answer.status(), 502);
        }
        let mut hosts: Vec<String> = build_seed_creds(&store)
            .iter()
            .map(|c| c["host"].as_str().unwrap().to_string())
            .collect();
        hosts.sort();
        hosts
    }

    #[tokio::test]
    async fn session_auth_is_saved_only_for_the_hosts_in_scope() {
        for scope in ["localhost", "localhost:1/api/", "http://localhost:1/api/"] {
            assert_eq!(seeded_hosts(Some(scope)).await, ["localhost:1"], "{scope}");
        }
        // The scope's host is right and its path is not.
        assert!(seeded_hosts(Some("localhost:1/other/")).await.is_empty());
        // A scope without a host cannot say whose auth to save.
        assert!(seeded_hosts(Some("/api/")).await.is_empty());
        assert_eq!(seeded_hosts(None).await, ["127.0.0.1:1", "localhost:1"]);
    }

    #[test]
    fn a_scope_names_a_host_and_its_subdomains_and_no_neighbour() {
        let saved = |scope: &str, target: &str| {
            seeds(Some(scope), target, &format!("https://{target}/api/me"))
        };
        for (scope, target) in [
            ("10.0.0.1", "10.0.0.1"),
            ("10.0.0.1", "10.0.0.1:8443"),
            ("example.com", "example.com"),
            ("example.com", "app.example.com:8443"),
            (".example.com", "app.example.com"),
            ("example.com:8443", "app.example.com:8443"),
            ("https://example.com/api/", "example.com"),
            ("[::1]:8443", "[::1]:8443"),
            ("jenkins", "jenkins:8080"),
            ("localhost", "app.localhost:3000"),
            ("corp", "wiki.corp."),
        ] {
            assert!(saved(scope, target), "{scope} {target}");
        }
        for (scope, target) in [
            ("10.0.0.1", "10.0.0.12"),
            ("10.0.0.1", "110.0.0.1"),
            ("0.0.1", "10.0.0.1"),
            ("example.com", "notexample.com"),
            ("example.com", "example.com.other.net"),
            ("example.com:844", "example.com:8443"),
            ("example", "www.example.com"),
            ("host", "localhost"),
        ] {
            assert!(!saved(scope, target), "{scope} {target}");
        }
    }

    #[tokio::test]
    async fn a_sign_in_page_that_names_the_scope_is_not_captured() {
        let origin_ca = Arc::new(capture::generate_ca().unwrap());
        let port = https_origin(origin_ca).await;
        let mut proxy = start_proxy_seeding(Some(format!("localhost:{port}")), None).await;
        let browser = browser(&proxy);
        let back = format!("https://localhost:{port}/cb");
        let sign_in = format!("https://127.0.0.1:{port}/authorize?redirect_uri={back}");

        for url in [&sign_in, &back] {
            let answer = browser.get(url).header("cookie", "session=1").send().await;
            assert_eq!(answer.unwrap().status(), 200);
        }

        // An event is sent before its answer, so both would be here by now.
        let event = proxy.events.try_recv().unwrap();
        assert_eq!(event.full_url.as_ref(), Some(&back));
        assert!(proxy.events.try_recv().is_err());
    }

    #[test]
    fn a_tunnel_keeps_its_port_unless_it_is_the_default() {
        for (connect, base, target) in [
            (
                "staging.example.com:8443",
                "https://staging.example.com:8443",
                "staging.example.com:8443",
            ),
            ("example.com:443", "https://example.com", "example.com"),
            ("[::1]:8443", "https://[::1]:8443", "[::1]:8443"),
        ] {
            let made = tunnel_base(&connect.parse().unwrap());
            assert_eq!(made, base);
            assert_eq!(target_authority(&made, &"/x".parse().unwrap()), target);
        }
    }
}

#[cfg(test)]
mod saved_ca_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    /// Save a CA valid until `not_after` in `dir` and load it the way a trace does. Returns the
    /// certificate and key saved, then the certificate the trace uses and what the two files hold.
    fn load_saved(dir: &std::path::Path, not_after: SystemTime) -> ([String; 2], [String; 3]) {
        let (cert_path, key_path) = (dir.join("ca-cert.pem"), dir.join("ca-key.pem"));
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = capture::ca_params().unwrap();
        params.not_before = (not_after - 30 * DAY).into();
        params.not_after = not_after.into();
        let saved = [params.self_signed(&key).unwrap().pem(), key.serialize_pem()];
        std::fs::write(&cert_path, &saved[0]).unwrap();
        std::fs::write(&key_path, &saved[1]).unwrap();

        let used = load_or_generate_ca_at(&cert_path, &key_path).unwrap().pem;
        let now = [
            used,
            std::fs::read_to_string(&cert_path).unwrap(),
            std::fs::read_to_string(&key_path).unwrap(),
        ];
        (saved, now)
    }

    #[test]
    fn a_saved_ca_is_replaced_with_its_key_when_its_days_are_over() {
        let now = SystemTime::now();
        for not_after in [now - 10 * DAY, now + DAY / 2] {
            let t = tempfile::tempdir().unwrap();
            let ([old_cert, old_key], [used, cert, key]) = load_saved(t.path(), not_after);
            assert_ne!(used, old_cert);
            assert_eq!(cert, used);
            assert_ne!(key, old_key);
            assert!(!ca_expiring(&used).unwrap());
            // The next trace keeps the new one.
            let again =
                load_or_generate_ca_at(&t.path().join("ca-cert.pem"), &t.path().join("ca-key.pem"));
            assert_eq!(again.unwrap().pem, used);
        }
    }

    #[test]
    fn a_saved_ca_with_days_left_is_used_again() {
        let t = tempfile::tempdir().unwrap();
        let ([old_cert, old_key], [used, cert, key]) =
            load_saved(t.path(), SystemTime::now() + 5 * DAY);
        assert_eq!((&used, &cert, &key), (&old_cert, &old_cert, &old_key));
    }

    #[test]
    fn the_certificate_page_says_the_ca_is_kept() {
        assert!(!PORTAL_HTML.contains("minted for this capture only"));
        assert!(!PORTAL_HTML.contains("the CA is gone"));
        assert!(PORTAL_HTML.contains("up to 30 days"));
    }

    /// The CA and its key are in root's own directory where the engines have an account, and
    /// not in the toolchain directory, which is that account's or one `--data-dir` names.
    #[cfg(unix)]
    #[test]
    fn the_ca_is_in_root_s_own_directory_where_the_engines_have_an_account() {
        use crate::toolchain::service_account::with_own_dir;
        let toolchain = crate::toolchain::config::TestToolchainDir::new();
        let in_dir = |dir: &std::path::Path| {
            let dir = dir.join("web-tracer");
            (dir.join("ca-cert.pem"), dir.join("ca-key.pem"))
        };
        let own = std::path::Path::new("/root/.config/crossfyre");
        assert_eq!(with_own_dir(own, ca_paths), in_dir(own));
        assert_eq!(ca_paths(), in_dir(toolchain.path()));
    }

    /// The page names the directory the key is in on this system, not the one it has on
    /// another.
    #[tokio::test]
    async fn the_certificate_page_names_the_directory_the_key_is_in() {
        let toolchain = crate::toolchain::config::TestToolchainDir::new();
        let page = portal_response("/", "").into_body().collect().await;
        let page = String::from_utf8(page.expect("a body").to_bytes().to_vec()).unwrap();
        let (_, key) = ca_paths();
        let dir = key.parent().unwrap();
        assert!(dir.starts_with(toolchain.path()), "{}", dir.display());
        assert!(page.contains(&format!("<code>{}</code>", dir.display())));
        assert!(!page.contains("~/.config"));

        let page = portal_html(std::path::Path::new("/home/a&b/<c>/web-tracer"));
        assert!(page.contains("<code>/home/a&amp;b/&lt;c&gt;/web-tracer</code>"));
        assert!(!page.contains("{{"), "a placeholder was left");
    }
}
