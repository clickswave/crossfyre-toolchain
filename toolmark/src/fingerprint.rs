//! The Toolmark fingerprint engine (S1): fetch a target service, collect signals,
//! run the signature engine, hash the favicon, detect WAF/CDN, and stream
//! findings. Each finding is a serde value the node relays verbatim into the
//! shared asset graph.

use crate::signatures::{self, Signatures};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::LazyLock;
use tokio::sync::mpsc;
use transport::Client;

#[derive(Debug, Deserialize)]
pub struct FpParams {
    /// Target URL or host[:port].
    #[serde(default)]
    pub target: String,
    /// A list of targets in place of `target`, each a URL or host[:port], fingerprinted
    /// in turn: one target at a time, each after a connection to it has been made.
    #[serde(default)]
    pub targets: Vec<String>,
    /// How long a target of a list has to take a connection before it is skipped. A
    /// gateway that drops connections from outside would otherwise hold each request for
    /// the whole of `timeout_ms`.
    #[serde(default = "d_connect_timeout")]
    pub connect_timeout_ms: u64,
    /// Evasiveness posture (set by the node's Evasiveness switch): blend in as a
    /// browser (true, default) vs a neutral honest client (false).
    #[serde(default = "d_true")]
    pub evasive: bool,
    /// Attribution token: when set, advertise it so an authorized program can
    /// allow-list the traffic.
    #[serde(default)]
    pub identify: Option<String>,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "d_true")]
    pub follow_redirects: bool,
    /// The scope file's entries, and its exclusions marked `!`, as crossfyre mcp sends them.
    /// With `follow_redirects`, the landing page's redirects are followed while every hop
    /// is inside them, up to five hops, and the chain stops at the first that is not.
    /// Without them a redirect is followed only on the target's own origin.
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default = "d_true")]
    pub favicon: bool,
    /// OPSEC depth tier: 0 passive, 1 quiet (favicon), 2 standard, 3 aggressive, 4
    /// rendered (the landing page built in a browser).
    #[serde(default = "d_tier")]
    pub depth_tier: u8,
    /// Optional request auth (headers + cookie) resolved from a credential by the
    /// node, so fingerprinting sees the authenticated surface.
    #[serde(default)]
    pub auth: Option<AuthSpec>,
    /// Names pinned to addresses, `[["app.example.com", "203.0.113.7:443"], ...]`. A
    /// caller that has already decided which addresses of a name may be dialled sends
    /// them, so the name is not looked up again here and answered with somewhere else.
    #[serde(default)]
    pub resolve: Vec<(String, std::net::SocketAddr)>,
    /// Refuse private and reserved addresses for any name that is not pinned. See
    /// `transport::ClientConfig::block_internal`.
    #[serde(default)]
    pub block_internal: bool,
    /// Whether a landing redirect followed under `scope` may go to a name at a private,
    /// loopback or link-local address the scope does not list, as the scope file's
    /// `allow_private` says. Only this decides it: `block_internal` is off for a whole
    /// op when any of its targets is an internal address the file lists.
    #[serde(default)]
    pub allow_private: bool,
    /// Where the op's connections go. Never read from the request's own fields: the
    /// daemon sets it from the egress wrapper, and a request without one gets
    /// `Inherit`.
    #[serde(skip)]
    pub egress: transport::Egress,
}
fn d_timeout() -> u64 {
    8000
}
fn d_connect_timeout() -> u64 {
    2000
}
fn d_true() -> bool {
    true
}
fn d_tier() -> u8 {
    2
}

/// Why the rendered tier cannot run for an op with this egress, when it cannot. The
/// browser starts with no proxy of its own and cannot authenticate to the node's
/// SOCKS gateway, so through one it would load the page from this machine's address.
fn rendering_refused(egress: &transport::Egress) -> Option<&'static str> {
    egress.is_proxied().then_some(
        "the rendered tier did not run: the browser cannot go through the op's proxy, so it \
         would have loaded the page from this machine's own address",
    )
}

/// The documents the browser may load while rendering `target`: those of its origin.
/// With `block_internal`, the browser itself refuses any of them at an internal address.
fn rendering_gate(target: &transport::Url) -> cfx_browser::Gate {
    let origin = target.origin();
    std::sync::Arc::new(move |u: &str| transport::Url::parse(u).is_ok_and(|u| u.origin() == origin))
}

/// The landing page at `url` as a browser builds it, with names pinned as `pins` says, or
/// why it was not built.
async fn render(
    params: &FpParams,
    pins: &[(String, std::net::SocketAddr)],
    url: &str,
) -> Result<String, String> {
    if let Some(why) = rendering_refused(&params.egress) {
        return Err(why.to_string());
    }
    let Some(exe) = cfx_browser::find_browser() else {
        return Err(
            "the rendered tier did not run: no browser was found. Set CFX_BROWSER to \
                    a Chrome or Chromium binary."
                .to_string(),
        );
    };
    let target = transport::Url::parse(url).map_err(|e| format!("the rendered tier: {e}"))?;
    let (browser, mut cdp) = cfx_browser::Browser::launch(&exe, cfx_browser::no_sandbox(), pins)
        .await
        .map_err(|e| format!("the rendered tier could not start a browser ({e})"))?;
    let gate = rendering_gate(&target);
    let visit = cfx_browser::visit(&mut cdp, url, gate, params.block_internal).await;
    browser.shutdown().await;
    match visit {
        Ok(v) if v.final_url.is_some() => Ok(v.dom),
        Ok(_) => Err("the rendered tier could not load the page in the browser".to_string()),
        Err(e) => Err(format!("the rendered tier could not render the page ({e})")),
    }
}

/// Request auth resolved from a credential. Shared across all engines via
/// `transport`; re-exported so existing `AuthSpec` references in this module keep
/// resolving.
pub use transport::AuthSpec;

/// Fingerprint the target, sending what is found on `tx`, the pages seen to `observer`,
/// and the CVE leads of each technology, with what toolmark knows when it starts.
pub async fn run<O: crate::observe::Observer>(
    params: FpParams,
    tx: mpsc::UnboundedSender<Value>,
    observer: std::sync::Arc<O>,
    known: std::sync::Arc<crate::knowledge::Known>,
) {
    scan(&known.signatures, params, tx, observer, &known).await
}

/// [`run`] with `signatures` in place of the shipped ones.
async fn scan<O: crate::observe::Observer>(
    signatures: &Signatures,
    params: FpParams,
    tx: mpsc::UnboundedSender<Value>,
    observer: std::sync::Arc<O>,
    known: &crate::knowledge::Known,
) {
    let fence = match fence(&params) {
        Ok(f) => f,
        Err(message) => {
            let _ = tx.send(json!({"type": "error", "message": message}));
            return;
        }
    };
    let fence = fence.as_ref();
    if !params.targets.is_empty() {
        return list(signatures, &params, fence, &tx, &observer, known).await;
    }
    match one(
        signatures,
        &params,
        fence,
        &params.target,
        &tx,
        &observer,
        known,
        true,
    )
    .await
    {
        Ok(()) => {
            let _ = tx.send(json!({"type":"done"}));
        }
        Err(Missed::Before(message)) => {
            let _ = tx.send(json!({"type":"error","message": message}));
        }
        Err(Missed::Fetch(message)) => {
            let _ = tx.send(json!({"type":"error","message": message}));
            let _ = tx.send(json!({"type":"done"}));
        }
    }
}

/// What a landing redirect is held to: the op's scope entries when it follows redirects
/// and has any, else nothing, and the redirects are the client's to follow or not.
fn fence(params: &FpParams) -> Result<Option<cfx_scope::Scope>, String> {
    if !params.follow_redirects || params.scope.is_empty() {
        return Ok(None);
    }
    let (fence, bad) = cfx_scope::parse(&params.scope);
    if !bad.is_empty() {
        return Err(format!("scope entries not understood: {}", bad.join(", ")));
    }
    Ok(Some(fence))
}

/// The most targets one list may hold.
pub const MAX_TARGETS: usize = 1000;

/// Fingerprint each of `params.targets` in turn, one at a time. A target is first sent a
/// connection, held to the rate cap as a request is, and one that does not take it in
/// `connect_timeout_ms` is skipped: a gateway that drops connections from outside would
/// otherwise hold the landing request for the whole of `timeout_ms`, and a list of such
/// hosts for that long each. A target skipped, or whose landing page did not answer, is
/// said in an `unreachable` record of its own, and the list goes on.
async fn list<O: crate::observe::Observer>(
    signatures: &Signatures,
    params: &FpParams,
    fence: Option<&cfx_scope::Scope>,
    tx: &mpsc::UnboundedSender<Value>,
    observer: &std::sync::Arc<O>,
    known: &crate::knowledge::Known,
) {
    if !params.target.is_empty() || params.targets.len() > MAX_TARGETS {
        let _ = tx.send(json!({"type": "error", "message": format!(
            "give target or targets, not both, and at most {MAX_TARGETS} targets"
        )}));
        return;
    }
    let mut targets = Vec::new();
    for t in &params.targets {
        match normalize_target(t) {
            Some(n) => targets.push(n),
            None => {
                let _ = tx.send(json!({"type":"error","message":format!("invalid target: {t}")}));
                return;
            }
        }
    }
    let total = targets.len();
    let _ = tx.send(json!({"type": "ack", "targets": total, "total": total}));
    for (done, (scheme, host, port, url)) in targets.iter().enumerate() {
        let _ = tx.send(json!({"type": "progress", "processed": done, "total": total}));
        let missed = match reachable(params, host, *port).await {
            Err(why) => Some(why),
            Ok(()) => match one(signatures, params, fence, url, tx, observer, known, false).await {
                Ok(()) => None,
                Err(Missed::Before(m) | Missed::Fetch(m)) => Some(("fetch_failed", m)),
            },
        };
        if let Some((reason, detail)) = missed {
            let _ = tx.send(json!({
                "type": "finding",
                "data": {
                    "target": url,
                    "host": host, "port": port, "scheme": scheme,
                    "type": "unreachable",
                    "source": "toolmark",
                    "severity": "info",
                    "reason": reason,
                    "detail": detail,
                }
            }));
        }
    }
    let _ = tx.send(json!({"type": "progress", "processed": total, "total": total}));
    let _ = tx.send(json!({"type": "done"}));
}

/// Whether `host`:`port` takes a connection within the list's connect timeout, dialled
/// as the landing request would be: at the address a name is pinned to, through the op's
/// egress, and, for a name looked up here, only at an address `block_internal` allows.
/// When not, why, as a reason and the error.
async fn reachable(params: &FpParams, host: &str, port: u16) -> Result<(), (&'static str, String)> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let pin = pinned_on(&params.resolve, bare, port).map(|(addr, _)| addr);
    // The client the request goes out on filters only the names it looks up itself.
    let filter =
        params.block_internal && pin.is_none() && bare.parse::<std::net::IpAddr>().is_err();
    let wait = std::time::Duration::from_millis(params.connect_timeout_ms.clamp(100, 30_000));
    // A connection is sent to the host as a request is, so it waits for a place under a cap.
    let _place = transport::limit::admit(bare, Some(port)).await;
    match transport::dial(&params.egress, bare, port, filter, wait, pin).await {
        Ok(_) => Ok(()),
        Err(e) => Err((
            match e.kind() {
                std::io::ErrorKind::TimedOut => "timed_out",
                std::io::ErrorKind::ConnectionRefused => "refused",
                std::io::ErrorKind::PermissionDenied => "not_permitted",
                _ => "failed",
            },
            e.to_string(),
        )),
    }
}

/// Which of a name's addresses a hop is pinned to: `first`, or the next of `others` that
/// takes a connection when it does not. A pin is one address, so a name with an IPv6
/// address that does not answer from here would be missed on its IPv4 one.
async fn answering_of(
    params: &FpParams,
    name: &str,
    port: u16,
    first: std::net::SocketAddr,
    others: &[std::net::SocketAddr],
) -> std::net::SocketAddr {
    if others.is_empty() {
        return first;
    }
    let wait = std::time::Duration::from_millis(params.connect_timeout_ms.clamp(100, 30_000));
    for addr in std::iter::once(&first).chain(others) {
        let _place = transport::limit::admit(name, Some(port)).await;
        let took = transport::dial(&params.egress, name, port, false, wait, Some(*addr)).await;
        if took.is_ok() {
            return *addr;
        }
    }
    first
}

/// Where `name` is dialled on `port` when it is pinned, and whether that is its pin for
/// that port, which whoever pinned it cleared, or the address of its first pin moved to
/// the port. A list pins a name once for each port it is asked on, http and https say.
fn pinned_on(
    pins: &[(String, std::net::SocketAddr)],
    name: &str,
    port: u16,
) -> Option<(std::net::SocketAddr, bool)> {
    let mut of_name = pins
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, addr)| *addr)
        .peekable();
    let first = *of_name.peek()?;
    Some(match of_name.find(|addr| addr.port() == port) {
        Some(addr) => (addr, true),
        None => (std::net::SocketAddr::new(first.ip(), port), false),
    })
}

/// Leave `name` the one pin `addr` in `pins`. A client keeps one address a name, the last
/// it is given, and dials that pin's port in place of a URL's default one, so a name with
/// a pin for each of two ports would be dialled on the port of the last. Whether `pins`
/// changed.
fn hold(
    pins: &mut Vec<(String, std::net::SocketAddr)>,
    name: &str,
    addr: std::net::SocketAddr,
) -> bool {
    let mut held = pins.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
    if held.next().is_some_and(|(_, a)| *a == addr) && held.next().is_none() {
        return false;
    }
    pins.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    pins.push((name.to_string(), addr));
    true
}

/// Why a target was not fingerprinted.
enum Missed {
    /// Nothing was sent: the target is not one, or no client could be built for it.
    Before(String),
    /// The landing page did not answer.
    Fetch(String),
}

/// The most landing redirects followed under a fence.
const HOPS_MAX: usize = 5;

/// Where landing redirect `location`, read at `from`, goes when it may be followed under
/// `fence`, with the address its host is to be pinned to when that is a name.
/// The checks are those crossfyre mcp makes of a hop it follows itself: an http or https
/// URL with no user in it, a host and port the fence admits, and for a name, an address
/// the fence does not exclude on that port, and lists or, short of that, one that is not cloud metadata nor, unless the op
/// says `allow_private`, private. A name's pin answers for the port it was pinned for and
/// no other. When it may not be followed, why.
async fn next_hop(
    params: &FpParams,
    fence: &cfx_scope::Scope,
    from: &str,
    location: &str,
    pins: &[(String, std::net::SocketAddr)],
) -> Result<(transport::Url, Option<(String, std::net::SocketAddr)>), &'static str> {
    let next = transport::Url::parse(from)
        .and_then(|f| f.join(location))
        .map_err(|_| "not_http")?;
    if !matches!(next.scheme(), "http" | "https")
        || !next.username().is_empty()
        || next.password().is_some()
    {
        return Err("not_http");
    }
    let (Some(host), Some(port)) = (next.host_str(), next.port_or_known_default()) else {
        return Err("not_http");
    };
    let bare = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if !fence.admits(&bare, Some(port)) {
        return Err("out_of_scope");
    }
    // An address the fence admits is one the scope file lists, its own permission, and a
    // name pinned for this port was cleared for it by whoever pinned it.
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return Ok((next, None));
    }
    // The caller's own pins are asked first: `pins` holds one a name, for the port the name
    // was last dialled on.
    let pinned = pinned_on(&params.resolve, &bare, port)
        .filter(|(_, cleared)| *cleared)
        .or_else(|| pinned_on(pins, &bare, port));
    if let Some((addr, true)) = pinned {
        return Ok((next, Some((bare, addr))));
    }
    // A pin's port is dialled in place of the URL's default one, so a hop to a pinned name
    // on another port, http to https say, is pinned again at the same address on the hop's
    // own port. Nobody cleared the address for that port, so it is held to the rule an
    // address looked up here is.
    let found: Vec<std::net::SocketAddr> = match pinned {
        Some((addr, _)) => vec![addr],
        None => tokio::net::lookup_host((bare.as_str(), port))
            .await
            .map_err(|_| "unresolvable")?
            .collect(),
    };
    if found.is_empty() {
        return Err("unresolvable");
    }
    let (mut excluded, mut metadata) = (false, false);
    let mut kept = found.into_iter().filter(|a| {
        let ip = a.ip();
        if transport::guard::excluding(fence, &ip, Some(port)).is_some() {
            excluded = true;
            return false;
        }
        if fence.admits(&ip.to_string(), Some(port)) {
            return true;
        }
        if transport::guard::is_metadata(&ip) {
            metadata = true;
            return false;
        }
        params.allow_private || !transport::guard::is_internal(&ip)
    });
    let first = kept.next();
    let others: Vec<_> = kept.collect();
    match first {
        Some(first) => {
            let addr = answering_of(params, &bare, port, first, &others).await;
            Ok((next, Some((bare, addr))))
        }
        None if excluded => Err("out_of_scope"),
        None if metadata => Err("metadata_address"),
        None => Err("private_address"),
    }
}

/// Fingerprint `target`, sending what is found on `tx` and the pages seen to `observer`,
/// and the `ack` once its client is built when `ack` says so. The `done` is the caller's.
/// Under `fence` the landing page's redirects are followed while they stay inside it, and
/// the page the chain ends on is the one fingerprinted.
#[allow(clippy::too_many_arguments)]
async fn one<O: crate::observe::Observer>(
    signatures: &Signatures,
    params: &FpParams,
    fence: Option<&cfx_scope::Scope>,
    target: &str,
    tx: &mpsc::UnboundedSender<Value>,
    observer: &std::sync::Arc<O>,
    known: &crate::knowledge::Known,
    ack: bool,
) -> Result<(), Missed> {
    let Some((mut scheme, mut host, mut port, mut url)) = normalize_target(target) else {
        return Err(Missed::Before(format!("invalid target: {target}")));
    };
    let asked = url.clone();

    // Present a coherent browser via the transport layer: the reqwest backend
    // sends UA + hint headers; the impersonate (wreq) backend presents a real
    // browser TLS/HTTP2 fingerprint (the profile owns the fingerprint headers).
    // Fast posture skips emulation. Profile choice = the pacing module's, when installed.
    let mode = adaptive::identity::Mode::from_flags(params.evasive, params.identify.clone());
    let ident = adaptive::identity::resolve(&mode, Some(target));
    let token = if let adaptive::identity::Mode::Identify(t) = &mode {
        Some(t.as_str())
    } else {
        None
    };
    // Under a fence the client follows nothing, and each hop is checked here before it is
    // sent. Without one it follows redirects on the target's own origin, if any at all.
    let redirect = match (fence, params.follow_redirects) {
        (None, true) => transport::Redirect::Limited(HOPS_MAX),
        _ => transport::Redirect::None,
    };
    let build = |resolve: Vec<(String, std::net::SocketAddr)>, auth: Option<&AuthSpec>| {
        transport::build_scan_client(
            transport::ScanClient {
                identity_headers: &ident.headers,
                user_agent: &ident.user_agent,
                auth,
                attribution_token: token,
                emulate: !matches!(mode, adaptive::identity::Mode::Fast),
                timeout: Some(std::time::Duration::from_millis(
                    params.timeout_ms.clamp(1000, 120_000),
                )),
                redirect,
                accept_invalid_certs: true,
                cookie_store: true,
                resolve,
                block_internal: params.block_internal,
            },
            &params.egress,
        )
        .map_err(|e| format!("client build failed: {e}"))
    };
    // Of the pins the target's name has, the one for the target's port is the one dialled.
    let mut pins = params.resolve.clone();
    let name = host.trim_start_matches('[').trim_end_matches(']');
    if let Some((addr, true)) = pinned_on(&pins, name, port) {
        hold(&mut pins, name, addr);
    }
    let mut client = build(pins.clone(), params.auth.as_ref()).map_err(Missed::Before)?;

    if ack {
        let _ = tx.send(json!({"type":"ack","target": url}));
    }

    // Fetch the landing page, and under a fence, each page its redirects lead to while
    // they stay inside it. Credentials go no further than the target's own origin.
    let origin = transport::Url::parse(&url).map(|u| u.origin()).ok();
    let mut authed = params.auth.is_some();
    let mut hops: Vec<Value> = Vec::new();
    let mut stopped = Value::Null;
    let (status, headers, body, cookies, tls) = loop {
        let place = transport::limit::admit_url(&url).await;
        let landing = transport::limit::carry(client.get(&url), &place);
        let r = landing
            .send()
            .await
            .map_err(|e| Missed::Fetch(format!("fetch failed: {e}")))?;
        let status = r.status().as_u16();
        let location = fence
            .filter(|_| matches!(status, 301 | 302 | 303 | 307 | 308))
            .and_then(|f| Some((f, r.headers().get("location")?.to_str().ok()?.to_string())));
        if let Some((fence, location)) = location {
            let next = if hops.len() == HOPS_MAX {
                Err("too_many_redirects")
            } else {
                next_hop(params, fence, &url, &location, &pins).await
            };
            match next {
                Ok((next, pin)) => {
                    drop(r);
                    drop(place);
                    hops.push(json!({"status": status, "location": next.as_str()}));
                    let leaves = origin.as_ref() != Some(&next.origin());
                    let repinned = pin.is_some_and(|(name, addr)| hold(&mut pins, &name, addr));
                    if repinned || (authed && leaves) {
                        authed &= !leaves;
                        let auth = params.auth.as_ref().filter(|_| authed);
                        client = build(pins.clone(), auth).map_err(Missed::Fetch)?;
                    }
                    let Some(n) = normalize_target(next.as_str()) else {
                        return Err(Missed::Fetch(format!("invalid redirect: {next}")));
                    };
                    (scheme, host, port, url) = n;
                    continue;
                }
                Err(reason) => {
                    let location = capped(cfx_db::scans::safe_reference(&location), 2048);
                    stopped = json!({"location": location, "reason": reason});
                }
            }
        }
        // The certificate its server presented, or none when it came over plain HTTP.
        let tls = (r.url().scheme() == "https")
            .then(|| transport::peer_certificate(&r).map(<[u8]>::to_vec));
        let mut hdrs: Vec<(String, String)> = Vec::new();
        let mut cookies: Vec<String> = Vec::new();
        for (k, v) in r.headers().iter() {
            let name = k.as_str().to_lowercase();
            let val = v.to_str().unwrap_or("").to_string();
            if name == "set-cookie" {
                cookies.push(val.clone());
            }
            hdrs.push((name, val));
        }
        let body = String::from_utf8_lossy(&transport::read_capped(r, MAX_BODY_BYTES).await.0)
            .into_owned();
        // The landing request is over: its place under a rate cap goes to the next one.
        drop(place);
        break (status, hdrs, body, cookies, tls);
    };

    observer
        .observed(crate::observe::Observation {
            asked: crate::observe::Asked::Landing,
            url: &url,
            host: &host,
            port,
            scheme: &scheme,
            status,
            headers: &headers,
            body: body.as_bytes(),
            moved: false,
            certificate: tls.as_ref().and_then(|c| c.as_deref()),
        })
        .await;

    let title = extract_title(&body);
    let server = signatures::header_val(&headers, "server");
    // A 3xx here is a redirect that was not followed: the client follows one
    // only on the target's own origin, a fence only while it stays inside, and
    // none at all with follow_redirects off. Where it pointed is reported, so
    // the finding says what the target does rather than reading as a site with
    // nothing on it. It can be relative to the page, and hold the token of a sign-in.
    let redirect_location = (300..400)
        .contains(&status)
        .then(|| signatures::header_val(&headers, "location"))
        .flatten()
        .map(|to| cfx_db::scans::safe_reference(&to));
    let (waf, cdn) = signatures::waf_cdn(&headers, &cookies);

    let favicon = if params.favicon && params.depth_tier >= 1 {
        fetch_favicon(&client, &scheme, &host, port).await
    } else {
        Value::Null
    };

    // What the landing page leaves undecided, from the paths worth asking. Each one asked
    // is kept as what the scan saw, as the landing page is.
    let mut found = signatures::Host::new(
        signatures,
        &url,
        &headers,
        &cookies,
        &body,
        params.depth_tier,
    );
    match &tls {
        None => found.no_tls(),
        Some(Some(der)) => found.certificate(der),
        Some(None) => {}
    }
    let base = transport::Url::parse(&url).ok();
    signatures::ask(&mut found, |path, asked| {
        let target = base.as_ref().map(|b| on_host(b, &path));
        let (client, observer) = (client.clone(), observer.clone());
        let (host, scheme) = (host.clone(), scheme.clone());
        async move {
            let Some(target) = target else {
                return signatures::Answered::none();
            };
            let cap = transport::limit::admit_url(target.as_str()).await;
            let request = transport::limit::carry(client.get(target.as_str()), &cap);
            let Ok(r) = request.send().await else {
                return signatures::Answered::none();
            };
            let status = r.status().as_u16();
            let moved = r.url().as_str() != target.as_str();
            let headers: Vec<(String, String)> = r
                .headers()
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str().to_lowercase(),
                        v.to_str().unwrap_or("").to_string(),
                    )
                })
                .collect();
            let body = transport::read_capped(r, MAX_PATH_BYTES).await.0;
            observer
                .observed(crate::observe::Observation {
                    asked,
                    url: target.as_str(),
                    host: &host,
                    port,
                    scheme: &scheme,
                    status,
                    headers: &headers,
                    body: &body,
                    moved,
                    certificate: None,
                })
                .await;
            signatures::Answered::new(status, moved, &body)
        }
    })
    .await;
    // At the rendered tier, the landing page as a browser builds it.
    if params.depth_tier >= signatures::RENDERED {
        match render(params, &pins, &url).await {
            Ok(dom) => {
                // Read, and kept for rematch, no longer than a fetched page's body.
                let dom = capped(dom, MAX_BODY_BYTES);
                observer
                    .observed(crate::observe::Observation {
                        asked: crate::observe::Asked::Rendered,
                        url: &url,
                        host: &host,
                        port,
                        scheme: &scheme,
                        status,
                        headers: &[],
                        body: dom.as_bytes(),
                        moved: false,
                        certificate: None,
                    })
                    .await;
                found.rendered(dom);
            }
            Err(why) => {
                let _ = tx.send(json!({"type": "log", "message": why}));
            }
        }
    }
    let detections = found.detections();

    // One finding per detected technology.
    let mut cpes: Vec<String> = Vec::new();
    for d in &detections {
        if !d.cpe.is_empty() {
            cpes.push(d.cpe.clone());
        }
        let _ = tx.send(technology(d, &url, &host, port, &scheme));

        send_leads(tx, known, d, &url, &host, port, &scheme);
    }

    // Service summary finding.
    let _ = tx.send(json!({
        "type": "finding",
        "data": {
            "target": url,
            "host": host, "port": port, "scheme": scheme,
            "type": "service",
            "source": "toolmark",
            "severity": "info",
            "status_code": status,
            // The URL asked for, each redirect followed from it to `target` with where it
            // went, and where a chain under a fence stopped and why.
            "asked": asked,
            "redirects": hops,
            "redirect_stopped": stopped,
            "redirect_location": redirect_location,
            "title": title,
            "server": server,
            "favicon": favicon,
            "waf": waf,
            "cdn": cdn,
            "tech": detections.iter().map(|d| json!({
                "name": d.name, "version": d.version, "cpe": d.cpe, "confidence": d.confidence
            })).collect::<Vec<_>>(),
            "tech_count": detections.len(),
        }
    }));

    // Run-level environment record (the Plessor control plane).
    let waf_present = !waf.is_null();
    let _ = tx.send(json!({
        "type": "finding",
        "data": {
            "target": url,
            "host": host, "port": port,
            "type": "environment",
            "source": "toolmark",
            "severity": "info",
            "waf_vendor": waf,
            "cdn": cdn,
            "expect_block_codes": if waf_present { json!([403, 406, 429, 999]) } else { json!([]) },
            "recommended_rate": if waf_present { "low" } else { "normal" },
            "cpes": cpes,
        }
    }));
    Ok(())
}

/// The finding for technology `d`, found at `url` on `host`:`port`.
pub fn technology(
    d: &signatures::Detection,
    url: &str,
    host: &str,
    port: u16,
    scheme: &str,
) -> Value {
    json!({
        "type": "finding",
        "data": {
            "target": url,
            "host": host, "port": port, "scheme": scheme,
            "type": "technology",
            "source": "toolmark",
            "severity": "info",
            "name": d.name,
            "category": d.category,
            "version": d.version,
            "cpe": d.cpe,
            "cpe_names": d.cpe_names.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "confidence": d.confidence,
            "evidence": d.evidence,
            "candidates": d.candidates,
            "version_range": d.version_range.as_ref().map(|r| json!({
                "since": r.since.as_ref().map(ToString::to_string),
                "until": r.until.as_ref().map(ToString::to_string),
            })),
            "distro": d.distro,
        }
    })
}

// ---------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------

static TITLE_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());

fn extract_title(body: &str) -> Option<String> {
    TITLE_RE
        .captures(body)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty())
}

/// What a CVE lead is about: a product at a version, built by a distribution when one was
/// read, and where it was found.
pub(crate) struct Subject<'a> {
    pub product: &'a str,
    pub version: &'a str,
    /// The products it may be, by their CPEs.
    pub cpes: &'a [cfx_cve::Cpe],
    pub distro: Option<&'a str>,
    pub url: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub scheme: &'a str,
}

/// Send the CVE leads for `d` at its version from `known`, each saying which data it came
/// from. A lead is a version match, never confirmed.
pub(crate) fn send_leads(
    tx: &mpsc::UnboundedSender<Value>,
    known: &crate::knowledge::Known,
    d: &signatures::Detection,
    url: &str,
    host: &str,
    port: u16,
    scheme: &str,
) {
    let Some(version) = d.version.as_deref().filter(|v| !v.is_empty()) else {
        return;
    };
    let subject = Subject {
        product: &d.name,
        version,
        cpes: &d.cpe_names,
        distro: d.distro.as_deref(),
        url,
        host,
        port,
        scheme,
    };
    for (_, lead) in leads_for(known, &subject) {
        let _ = tx.send(lead);
    }
}

/// The CVE leads for `s` from `known`, each with its CVE, as findings.
pub(crate) fn leads_for(known: &crate::knowledge::Known, s: &Subject) -> Vec<(String, Value)> {
    if s.cpes.is_empty() {
        return Vec::new();
    }
    let (leads, from) = known.leads(s.cpes, s.version, s.distro);
    leads
        .iter()
        .map(|lead| (lead.cve.clone(), cve_lead(lead, &from, s)))
        .collect()
}

/// One CVE lead as a finding: `s` is in a range `lead` affects, by the data `from` names.
fn cve_lead(lead: &cfx_cve::Lead, from: &str, s: &Subject) -> Value {
    let reference = if lead.cve.starts_with("GHSA-") {
        format!("https://github.com/advisories/{}", lead.cve)
    } else {
        format!("https://nvd.nist.gov/vuln/detail/{}", lead.cve)
    };
    let exploited = if lead.known.kev {
        ", and it is on CISA's known-exploited list"
    } else {
        ""
    };
    let backport = if lead.backport {
        " The distribution that built it may have backported the fix."
    } else {
        ""
    };
    let affected = if lead.short {
        format!(
            "{} affects some {} versions that start with {}, and what was read may be only \
             the start of one{exploited}.",
            lead.cve, s.product, s.version
        )
    } else {
        format!(
            "{} {} is in a version range {} affects{exploited}.",
            s.product, s.version, lead.cve
        )
    };
    json!({
        "type": "finding",
        "data": {
            "target": s.url,
            "host": s.host, "port": s.port, "scheme": s.scheme,
            "type": "vulnerability",
            "source": "toolmark-cve",
            "severity": lead.known.severity.as_deref().unwrap_or("medium"),
            "name": format!("{} {}: {}", s.product, s.version, lead.cve),
            "cve": lead.cve,
            "cvss": lead.known.score,
            "kev": lead.known.kev,
            "epss": lead.known.epss,
            "product": s.product,
            "version": s.version,
            "cpes": lead.affects.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "confidence": "version-inferred",
            "possible": lead.possible,
            "backport": lead.backport,
            "cve_data": from,
            "reference": reference,
            "description": format!(
                "{affected} A version match, not a confirmed finding: check the exact \
                 build.{backport}"
            ),
        }
    })
}

/// Cap on how much of a decoded response we buffer. reqwest's gzip feature
/// auto-decompresses, so without a ceiling a scanned target could serve a small
/// gzip "bomb" that inflates to gigabytes and OOMs the engine. 8 MiB is plenty
/// for fingerprinting a page or hashing a favicon.
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// The same cap for a path a signature asks for, which is held until the scan ends.
const MAX_PATH_BYTES: usize = 1024 * 1024;

/// `path`, with its query when it has one, on the host `landing` is on. A path a page
/// writes can start with `//`, which joined to a URL as text would name another host.
fn on_host(landing: &transport::Url, path: &str) -> transport::Url {
    let (path, query) = match path.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path, None),
    };
    let mut url = landing.clone();
    url.set_path(path);
    url.set_query(query);
    url.set_fragment(None);
    url
}

/// `text` cut to at most `cap` bytes, where a character ends.
fn capped(mut text: String, cap: usize) -> String {
    let mut end = text.len().min(cap);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

fn normalize_target(t: &str) -> Option<(String, String, u16, String)> {
    transport::url::normalize_target(t).map(|tgt| (tgt.scheme, tgt.host, tgt.port, tgt.url))
}

// ---------------------------------------------------------------------------
// Favicon hashing (Shodan-compatible signed mmh3 + md5)
// ---------------------------------------------------------------------------

async fn fetch_favicon(client: &Client, scheme: &str, host: &str, port: u16) -> Value {
    let url = format!("{scheme}://{host}:{port}/favicon.ico");
    let cap = transport::limit::admit_url(&url).await;
    match transport::limit::carry(client.get(&url), &cap).send().await {
        Ok(r) if r.status().is_success() => {
            let b = transport::read_capped(r, MAX_BODY_BYTES).await.0;
            if !b.is_empty() {
                json!({ "mmh3": favicon_mmh3(&b), "md5": format!("{:x}", md5::compute(&b)) })
            } else {
                Value::Null
            }
        }
        _ => Value::Null,
    }
}

/// Shodan `http.favicon.hash`: base64 (MIME, 76-char lines) then MurmurHash3
/// x86_32 seed 0, returned as a signed 32-bit int.
fn favicon_mmh3(bytes: &[u8]) -> i32 {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut wrapped = String::with_capacity(b64.len() + b64.len() / 76 + 2);
    for chunk in b64.as_bytes().chunks(76) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        wrapped.push('\n');
    }
    murmur3_x86_32(wrapped.as_bytes(), 0) as i32
}

fn murmur3_x86_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h1 = seed;
    let nblocks = data.len() / 4;
    for i in 0..nblocks {
        let mut k1 = u32::from_le_bytes([
            data[i * 4],
            data[i * 4 + 1],
            data[i * 4 + 2],
            data[i * 4 + 3],
        ]);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = &data[nblocks * 4..];
    let mut k1: u32 = 0;
    if tail.len() >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k1 ^= tail[0] as u32;
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
    }
    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

#[cfg(test)]
mod normalize_target_tests {
    use super::normalize_target;

    #[test]
    fn infers_scheme_and_port() {
        let (s, h, p, _) = normalize_target("example.com").unwrap();
        assert_eq!((s.as_str(), h.as_str(), p), ("http", "example.com", 80));
        let (s, _, p, _) = normalize_target("example.com:443").unwrap();
        assert_eq!((s.as_str(), p), ("https", 443));
        let (s, _, p, _) = normalize_target("example.com:8080").unwrap();
        assert_eq!((s.as_str(), p), ("http", 8080));
        let (s, _, p, _) = normalize_target("https://x.com/a").unwrap();
        assert_eq!((s.as_str(), p), ("https", 443));
    }

    #[test]
    fn empty_is_none() {
        assert!(normalize_target("").is_none());
        assert!(normalize_target("   ").is_none());
    }
}

#[cfg(test)]
mod redirect_tests {
    //! A redirect off the target's origin is not followed, so the service
    //! finding describes the redirect itself. It says where the redirect
    //! pointed, so a 301 on an apex reads as "this sends you to www" rather
    //! than as an empty site.
    use super::*;
    use crate::observe::{Observation, Observer};
    use std::io::{Read, Write};

    /// What a fingerprint handed on: each page's status, Location header and body length.
    #[derive(Default)]
    struct Seen(std::sync::Mutex<Vec<(u16, Option<String>, usize)>>);

    impl Observer for Seen {
        async fn observed(&self, o: Observation<'_>) {
            let location = o
                .headers
                .iter()
                .find(|(name, _)| name == "location")
                .map(|(_, value)| value.clone());
            self.0
                .lock()
                .unwrap()
                .push((o.status, location, o.body.len()));
        }
    }

    #[tokio::test]
    async fn the_service_finding_names_a_redirect_it_did_not_follow() {
        names_the_redirect("https://www.example.test/", "https://www.example.test/").await;
    }

    /// A sign-in can answer with an address on its own host, and the token in it.
    #[tokio::test]
    async fn the_token_in_a_redirect_not_followed_is_not_in_the_finding() {
        names_the_redirect("/cb#access_token=t-1&state=s", "/cb#access_token=&state=s").await;
        names_the_redirect("cb#access_token=t-1&state=s", "cb#access_token=&state=s").await;
        names_the_redirect("home.php?session_id=t-1", "home.php?session_id=").await;
    }

    /// Scan a site that answers with a redirect to `location`, and check that the finding
    /// says it went to `named`.
    async fn names_the_redirect(location: &'static str, named: &str) {
        let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let answer = format!(
                    "HTTP/1.1 301 Moved Permanently\r\nLocation: {location}\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = s.write_all(answer.as_bytes());
            }
        });
        // A quiet scan, so the landing page is the only page asked for.
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "favicon": false,
            "timeout_ms": 3000,
            "depth_tier": 1,
            "follow_redirects": false,
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let seen = std::sync::Arc::new(Seen::default());
        run(
            params,
            tx,
            seen.clone(),
            crate::knowledge::compiled_for_tests(),
        )
        .await;
        assert_eq!(
            *seen.0.lock().unwrap(),
            [(301, Some(location.to_string()), 0)],
            "the page it saw is handed on to be kept"
        );
        let mut service = None;
        while let Ok(ev) = rx.try_recv() {
            if ev.pointer("/data/type") == Some(&json!("service")) {
                service = Some(ev["data"].clone());
            }
        }
        let service = service.expect("no service finding");
        assert_eq!(service["status_code"], 301);
        assert_eq!(service["redirect_location"], named, "{service}");
    }

    /// A server on 127.0.0.1 answering each request with `answer(path, n)`, n counting from
    /// 1: a status, the headers after the status line, and a body. Also how many requests
    /// it was sent.
    fn serve(
        answer: impl Fn(&str, usize) -> (u16, String, String) + Send + 'static,
    ) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::Ordering;
        let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&request);
                let path = line.split(' ').nth(1).unwrap_or("/").to_string();
                let n = count.fetch_add(1, Ordering::SeqCst) + 1;
                let (status, headers, body) = answer(&path, n);
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {status} X\r\n{headers}Content-Type: text/html\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        (port, asked)
    }

    /// What a quiet fingerprint under `fence` of `target` sends, every event in order. Quiet,
    /// so each page is asked for once and nothing else is.
    async fn fenced(target: String, fence: Vec<String>, block_internal: bool) -> Vec<Value> {
        fenced_private(target, fence, block_internal, false).await
    }

    /// As `fenced`, with the scope file's `allow_private` as `allow_private`.
    async fn fenced_private(
        target: String,
        fence: Vec<String>,
        block_internal: bool,
        allow_private: bool,
    ) -> Vec<Value> {
        fenced_pinned(target, fence, block_internal, allow_private, json!([])).await
    }

    /// As `fenced_private`, with names pinned as `resolve` says.
    async fn fenced_pinned(
        target: String,
        fence: Vec<String>,
        block_internal: bool,
        allow_private: bool,
        resolve: Value,
    ) -> Vec<Value> {
        let params: FpParams = serde_json::from_value(json!({
            "target": target,
            "evasive": false,
            "favicon": false,
            "timeout_ms": 3000,
            "depth_tier": 1,
            "follow_redirects": true,
            "block_internal": block_internal,
            "allow_private": allow_private,
            "scope": fence,
            "resolve": resolve,
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        run(
            params,
            tx,
            std::sync::Arc::new(Seen::default()),
            crate::knowledge::compiled_for_tests(),
        )
        .await;
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        events
    }

    fn service(events: &[Value]) -> Value {
        events
            .iter()
            .find(|e| e.pointer("/data/type") == Some(&json!("service")))
            .map(|e| e["data"].clone())
            .unwrap_or_else(|| panic!("no service finding: {events:?}"))
    }

    fn asked(n: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> usize {
        n.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Under a fence, a redirect to a page inside it is followed. The page it ends on is the
    /// one fingerprinted, and the service finding names it, the URL asked for, and the hops.
    #[tokio::test]
    async fn a_redirect_inside_the_fence_is_followed_to_the_page_it_names() {
        let (b, b_asked) = serve(|_, _| {
            (
                200,
                "Server: nginx/1.18.0\r\n".into(),
                "<title>Landed</title>".into(),
            )
        });
        let (a, _) = serve(move |_, _| {
            (
                302,
                format!("Location: http://127.0.0.1:{b}/home\r\n"),
                String::new(),
            )
        });
        let start = format!("http://127.0.0.1:{a}/");
        let landed = format!("http://127.0.0.1:{b}/home");
        let events = fenced(
            start.clone(),
            vec![format!("127.0.0.1:{a}"), format!("127.0.0.1:{b}")],
            true,
        )
        .await;
        let s = service(&events);
        assert_eq!(s["status_code"], 200, "{s}");
        assert_eq!(s["target"], landed, "{s}");
        assert_eq!(s["port"], b, "{s}");
        assert_eq!(s["asked"], start, "{s}");
        assert_eq!(s["title"], "Landed", "{s}");
        assert_eq!(
            s["redirects"],
            json!([{"status": 302, "location": landed}]),
            "{s}"
        );
        assert_eq!(s["redirect_stopped"], Value::Null, "{s}");
        assert_eq!(asked(&b_asked), 1);
        let techs: Vec<&Value> = events
            .iter()
            .filter(|e| e.pointer("/data/type") == Some(&json!("technology")))
            .collect();
        assert!(!techs.is_empty(), "{events:?}");
        for t in techs {
            assert_eq!(t["data"]["target"], landed, "{t}");
        }
    }

    /// A redirect to somewhere the fence does not admit is not followed: nothing reaches
    /// it, and the service finding is of the redirect, saying where it pointed and why it
    /// stopped there.
    #[tokio::test]
    async fn a_redirect_out_of_the_fence_is_not_followed() {
        let (c, c_asked) = serve(|_, _| (200, String::new(), "<title>Out</title>".into()));
        let (a, _) = serve(move |_, _| {
            (
                302,
                format!("Location: http://127.0.0.1:{c}/\r\n"),
                String::new(),
            )
        });
        let start = format!("http://127.0.0.1:{a}/");
        let events = fenced(start.clone(), vec![format!("127.0.0.1:{a}")], false).await;
        let s = service(&events);
        assert_eq!(asked(&c_asked), 0, "{s}");
        assert_eq!(s["status_code"], 302, "{s}");
        assert_eq!(s["target"], start, "{s}");
        assert_eq!(s["redirects"], json!([]), "{s}");
        assert_eq!(
            s["redirect_stopped"],
            json!({"location": format!("http://127.0.0.1:{c}/"), "reason": "out_of_scope"}),
            "{s}"
        );
    }

    /// A hop to a name the fence admits is still dialled only at an address the op allows:
    /// `localhost` resolves to loopback, which is refused without allow_private when the
    /// fence does not list the address itself.
    #[tokio::test]
    async fn a_redirect_to_a_name_at_a_refused_address_is_not_followed() {
        let (b, b_asked) = serve(|_, _| (200, String::new(), "<title>Inside</title>".into()));
        let (a, _) = serve(move |_, _| {
            (
                302,
                format!("Location: http://localhost:{b}/\r\n"),
                String::new(),
            )
        });
        let events = fenced(
            format!("http://127.0.0.1:{a}/"),
            vec![format!("127.0.0.1:{a}"), "localhost".into()],
            true,
        )
        .await;
        let s = service(&events);
        assert_eq!(asked(&b_asked), 0, "{s}");
        assert_eq!(s["status_code"], 302, "{s}");
        assert_eq!(s["redirect_stopped"]["reason"], "private_address", "{s}");
    }

    /// The hop's address is held to the scope file's allow_private, not to block_internal,
    /// which crossfyre mcp turns off for a whole op when any of its targets is an internal
    /// address the file lists. Here the first target is such an address and the hop's
    /// name is at loopback, which the file does not list.
    #[tokio::test]
    async fn a_hop_at_a_private_address_is_refused_with_block_internal_off() {
        let (b, b_asked) = serve(|_, _| (200, String::new(), "<title>Inside</title>".into()));
        let (a, _) = serve(move |_, _| {
            (
                302,
                format!("Location: http://localhost:{b}/\r\n"),
                String::new(),
            )
        });
        let fence = vec![format!("127.0.0.1:{a}"), "localhost".into()];
        let events = fenced(format!("http://127.0.0.1:{a}/"), fence.clone(), false).await;
        let s = service(&events);
        assert_eq!(asked(&b_asked), 0, "{s}");
        assert_eq!(s["redirect_stopped"]["reason"], "private_address", "{s}");

        // With allow_private the file allows it, and the hop is followed.
        let events = fenced_private(format!("http://127.0.0.1:{a}/"), fence, false, true).await;
        let s = service(&events);
        // Where localhost is ::1 as well, it is connected to once more to see which answers.
        assert!(asked(&b_asked) >= 1, "{s}");
        assert_eq!(s["title"], "Inside", "{s}");
        assert_eq!(s["redirect_stopped"], Value::Null, "{s}");
    }

    /// A hop from http to https on a pinned name goes to the https port, not the pinned
    /// one: the server the name is pinned to here is asked once, in plain HTTP, and is
    /// never sent a TLS handshake. The pin is to loopback, which the op allows on any port.
    #[tokio::test]
    async fn a_hop_to_https_on_a_pinned_name_uses_its_own_port() {
        let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let a = l.local_addr().unwrap().port();
        let firsts = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let seen = firsts.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                seen.lock().unwrap().push(buf[0]);
                if buf[0] == b'G' {
                    let _ = s.write_all(
                        b"HTTP/1.1 301 X\r\nLocation: https://pinned.test/\r\n\
                          Content-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });
        let pin: std::net::SocketAddr = format!("127.0.0.1:{a}").parse().unwrap();
        let fence = cfx_scope::parse(&["pinned.test".to_string()]).0;
        let params: FpParams = serde_json::from_value(json!({
            "target": "http://pinned.test/",
            "evasive": false,
            "favicon": false,
            "timeout_ms": 3000,
            "depth_tier": 1,
            "follow_redirects": true,
            "allow_private": true,
            "scope": ["pinned.test"],
            "resolve": [["pinned.test", pin]],
        }))
        .unwrap();
        let hop = next_hop(
            &params,
            &fence,
            "http://pinned.test/",
            "https://pinned.test/",
            &params.resolve,
        )
        .await
        .unwrap();
        assert_eq!(
            hop.1,
            Some(("pinned.test".to_string(), "127.0.0.1:443".parse().unwrap()))
        );

        let (tx, mut rx) = mpsc::unbounded_channel();
        run(
            params,
            tx,
            std::sync::Arc::new(Seen::default()),
            crate::knowledge::compiled_for_tests(),
        )
        .await;
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert_eq!(*firsts.lock().unwrap(), vec![b'G'], "{events:?}");
    }

    /// A pinned name was cleared for its pin's port. A hop to it on another port is dialled
    /// at the same address, which nobody cleared for that port, so the address is held to
    /// the rule one looked up here is. Here the name is pinned to loopback, which the fence
    /// lists on the first port alone.
    #[tokio::test]
    async fn a_hop_to_a_pinned_name_on_another_port_is_held_to_the_address_rule() {
        let (b, b_asked) = serve(|_, _| (200, String::new(), "<title>Inside</title>".into()));
        let (a, _) = serve(move |_, _| {
            (
                302,
                format!("Location: http://pinned.test:{b}/\r\n"),
                String::new(),
            )
        });
        let target = format!("http://pinned.test:{a}/");
        let pins = json!([["pinned.test", format!("127.0.0.1:{a}")]]);
        let fence = vec!["pinned.test".to_string(), format!("127.0.0.1:{a}")];
        let events = fenced_pinned(target.clone(), fence.clone(), true, false, pins.clone()).await;
        let s = service(&events);
        assert_eq!(asked(&b_asked), 0, "{s}");
        assert_eq!(s["redirect_stopped"]["reason"], "private_address", "{s}");

        // With allow_private the file allows the address on any port, and the hop is followed.
        let events = fenced_pinned(target, fence, false, true, pins).await;
        let s = service(&events);
        assert_eq!(asked(&b_asked), 1, "{s}");
        assert_eq!(s["title"], "Inside", "{s}");
    }

    /// A name whose first address takes no connection is dialled on the next that does, and
    /// one where none does keeps its first, which the error then names.
    #[tokio::test]
    async fn a_hop_is_pinned_to_the_address_that_answers() {
        let (b, _) = serve(|_, _| (200, String::new(), String::new()));
        let params: FpParams =
            serde_json::from_value(json!({"target": "http://127.0.0.1/"})).unwrap();
        let v4: std::net::SocketAddr = ([127, 0, 0, 1], b).into();
        let silent: std::net::SocketAddr = (std::net::Ipv6Addr::LOCALHOST, b).into();
        assert_eq!(answering_of(&params, "a.test", b, silent, &[v4]).await, v4);
        assert_eq!(answering_of(&params, "a.test", b, v4, &[silent]).await, v4);
        let shut = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let shut: std::net::SocketAddr = shut.local_addr().unwrap();
        let other = std::net::SocketAddr::new(silent.ip(), shut.port());
        let kept = answering_of(&params, "a.test", shut.port(), shut, &[other]).await;
        assert_eq!(kept, shut);
    }

    /// A hop to a name the fence admits is not sent to an address the fence excludes, when
    /// the name is looked up here, or pinned for another port.
    #[tokio::test]
    async fn a_hop_to_a_name_at_an_excluded_address_is_not_sent() {
        let (b, b_asked) = serve(|_, _| (200, String::new(), "<title>Inside</title>".into()));
        for name in ["localhost", "pinned.test"] {
            let (a, _) = serve(move |_, _| {
                (
                    302,
                    format!("Location: http://{name}:{b}/\r\n"),
                    String::new(),
                )
            });
            let target = format!("http://pinned.test:{a}/");
            let pins = json!([["pinned.test", format!("127.0.0.1:{a}")]]);
            let fence = |exclude: &[String]| {
                let mut f = vec!["pinned.test".to_string(), "localhost".to_string()];
                f.extend_from_slice(exclude);
                f
            };
            let out = [format!("!127.0.0.1:{b}"), format!("![::1]:{b}")];
            let before = asked(&b_asked);
            let events =
                fenced_pinned(target.clone(), fence(&out), false, true, pins.clone()).await;
            let s = service(&events);
            assert_eq!(asked(&b_asked), before, "{name}: {s}");
            assert_eq!(
                s["redirect_stopped"]["reason"], "out_of_scope",
                "{name}: {s}"
            );
            // Without the exclusions it is followed, so the fixture is sound.
            let events = fenced_pinned(target, fence(&[]), false, true, pins).await;
            assert_eq!(service(&events)["title"], "Inside", "{name}");
        }
    }

    /// A list can pin one name once for each of its ports, http and https say, and a client
    /// keeps one address a name, the last it is given, whose port it dials in place of a
    /// URL's default one. A name is dialled on the port of the URL asked, as a target and
    /// as a hop: the server its other pin points at is sent nothing.
    #[tokio::test]
    async fn a_name_pinned_for_two_ports_is_dialled_on_the_port_asked() {
        let (other, other_asked) =
            serve(|_, _| (200, String::new(), "<title>Other</title>".into()));
        let pins = json!([
            ["pinned.test", "127.0.0.1:80"],
            ["pinned.test", format!("127.0.0.1:{other}")]
        ]);
        let events = fenced_pinned(
            "http://pinned.test/".into(),
            vec!["pinned.test".into()],
            false,
            true,
            pins.clone(),
        )
        .await;
        assert_eq!(asked(&other_asked), 0, "{events:?}");

        let (a, _) = serve(|_, _| {
            (
                302,
                "Location: http://pinned.test/\r\n".to_string(),
                String::new(),
            )
        });
        let events = fenced_pinned(
            format!("http://127.0.0.1:{a}/"),
            vec![format!("127.0.0.1:{a}"), "pinned.test".into()],
            false,
            true,
            pins,
        )
        .await;
        assert_eq!(asked(&other_asked), 0, "{events:?}");
    }

    /// A hop to another port of a name pinned for both ports goes to the pin its own port
    /// was cleared with, though the target was dialled at the other. The pins are to
    /// loopback, which nothing else here allows.
    #[tokio::test]
    async fn a_hop_to_a_names_other_pinned_port_uses_the_pin_for_it() {
        let (b, b_asked) = serve(|_, _| (200, String::new(), "<title>Inside</title>".into()));
        let (a, _) = serve(move |_, _| {
            (
                302,
                format!("Location: http://pinned.test:{b}/\r\n"),
                String::new(),
            )
        });
        let events = fenced_pinned(
            format!("http://pinned.test:{a}/"),
            vec!["pinned.test".into()],
            false,
            false,
            json!([
                ["pinned.test", format!("127.0.0.1:{a}")],
                ["pinned.test", format!("127.0.0.1:{b}")]
            ]),
        )
        .await;
        let s = service(&events);
        assert_eq!(s["redirect_stopped"], Value::Null, "{s}");
        assert_eq!(asked(&b_asked), 1, "{s}");
        assert_eq!(s["title"], "Inside", "{s}");
    }

    /// The connect check of a list dials a target as its request will: at the name's pin
    /// for the target's port, not at the first pin the name has. Here the first is for
    /// another port, at an address where nothing listens on this one.
    #[tokio::test]
    async fn a_lists_connect_check_dials_the_pin_for_the_targets_port() {
        let (b, b_asked) = serve(|_, _| (200, String::new(), "<title>Here</title>".into()));
        let params: FpParams = serde_json::from_value(json!({
            "targets": [format!("http://pinned.test:{b}/")],
            "evasive": false,
            "favicon": false,
            "timeout_ms": 3000,
            "connect_timeout_ms": 1000,
            "depth_tier": 1,
            "resolve": [["pinned.test", "127.0.0.2:9"], ["pinned.test", format!("127.0.0.1:{b}")]],
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        run(
            params,
            tx,
            std::sync::Arc::new(Seen::default()),
            crate::knowledge::compiled_for_tests(),
        )
        .await;
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert_eq!(service(&events)["title"], "Here", "{events:?}");
        // The connect check and the landing request.
        assert_eq!(asked(&b_asked), 2, "{events:?}");
    }

    /// A chain is followed for five hops at most.
    #[tokio::test]
    async fn a_chain_of_redirects_stops_after_five_hops() {
        let (a, a_asked) = serve(|_, n| {
            let token = if n == 6 { "#access_token=t-1" } else { "" };
            let to = format!("Location: hop{n}{token}\r\n");
            (302, to, String::new())
        });
        let events = fenced(
            format!("http://127.0.0.1:{a}/"),
            vec![format!("127.0.0.1:{a}")],
            false,
        )
        .await;
        let s = service(&events);
        assert_eq!(asked(&a_asked), 6, "{s}");
        assert_eq!(s["redirects"].as_array().map(Vec::len), Some(5), "{s}");
        assert_eq!(s["target"], format!("http://127.0.0.1:{a}/hop5"), "{s}");
        assert_eq!(
            s["redirect_stopped"],
            json!({"location": "hop6#access_token=", "reason": "too_many_redirects"}),
            "{s}"
        );
    }
}

#[cfg(test)]
mod path_tests {
    //! The paths a signature asks for, against servers on 127.0.0.1: what is told apart,
    //! what is left a candidate, and how many requests one host is sent.
    use super::*;
    use crate::observe::{Observation, Observer};
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// Keeps nothing.
    struct Nowhere;

    impl Observer for Nowhere {
        async fn observed(&self, _: Observation<'_>) {}
    }

    /// A server answering each request with `route(path, n)`, n counting from 1, and the
    /// paths it was asked for, in order.
    fn serve(
        route: impl Fn(&str, usize) -> (u16, String) + Send + 'static,
    ) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&request);
                let path = line.split(' ').nth(1).unwrap_or("/").to_string();
                let n = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(path.clone());
                    seen.len()
                };
                let (status, body) = route(&path, n);
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        (port, asked)
    }

    /// The path of a page's own script can start with `//` and an address. It is asked of
    /// the page's host, as it is written, and nothing is sent to that address.
    #[tokio::test]
    async fn a_script_path_that_reads_as_another_host_is_asked_of_the_pages_own() {
        let (elsewhere, sent_elsewhere) = serve(|_, _| (200, String::new()));
        let script = format!("//127.0.0.1:{elsewhere}/run?job=1&x=/jquery.js");
        // The first `/.` goes when the page's URL is put before it.
        let page = format!("<script src=\"/.{script}\"></script>");
        let (port, asked) = serve(move |path, _| match path {
            "/" => (200, page.clone()),
            _ => (404, "nothing here".into()),
        });
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "scope": [format!("127.0.0.1:{port}")],
            "block_internal": true,
            "allow_private": true,
            "evasive": false,
            "favicon": false,
            "timeout_ms": 3000,
        }))
        .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        scan(
            crate::knowledge::compiled_signatures_for_tests(),
            params,
            tx,
            Arc::new(Nowhere),
            &crate::knowledge::compiled_for_tests(),
        )
        .await;
        assert_eq!(*sent_elsewhere.lock().unwrap(), Vec::<String>::new());
        let asked = asked.lock().unwrap();
        assert!(asked.contains(&script), "{script} is not in {asked:?}");
    }

    /// The certificate the landing page's server presented reaches the signatures: a
    /// Traefik with no certificate for the name it was asked for shows its own.
    #[tokio::test]
    async fn the_landing_pages_certificate_is_read() {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "TRAEFIK DEFAULT CERT");
        let key = rcgen::KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().to_vec();
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(der)],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap(),
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { return };
                let mut conn = rustls::ServerConnection::new(Arc::clone(&cfg)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut s);
                let mut buf = [0u8; 4096];
                if matches!(tls.read(&mut buf), Ok(n) if n > 0) {
                    let _ = tls.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 18\r\n\
                          Connection: close\r\n\r\n404 page not found",
                    );
                    let _ = tls.flush();
                }
            }
        });
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("https://127.0.0.1:{port}/"),
            "evasive": false,
            "timeout_ms": 3000,
            "depth_tier": 0,
            "favicon": false,
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        scan(
            crate::knowledge::compiled_signatures_for_tests(),
            params,
            tx,
            Arc::new(Nowhere),
            &crate::knowledge::compiled_for_tests(),
        )
        .await;
        let mut named = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if event.pointer("/data/type") == Some(&json!("technology")) {
                named.push((
                    event["data"]["name"].clone(),
                    event["data"]["evidence"].clone(),
                ));
            }
        }
        assert_eq!(
            named,
            [(
                json!("Traefik"),
                json!(["certificate subject: CN=TRAEFIK DEFAULT CERT"])
            )]
        );
    }

    /// At the rendered tier a browser builds the landing page, and a `rendered` leaf
    /// reads what its script made; below the tier nothing is rendered. Skipped where no
    /// browser is found.
    #[tokio::test]
    async fn the_rendered_tier_reads_what_the_pages_script_built() {
        if cfx_browser::find_browser().is_none() {
            eprintln!("no browser on PATH; skipped");
            return;
        }
        let page = "<html><body><div id=\"app\"></div><script>document.getElementById('app')\
                    .innerHTML = '<p id=\"made-by-script\">hi</p>';</script></body></html>";
        let (port, asked) = serve(move |_, _| (200, page.to_string()));
        let (signatures, skipped) = signatures::load_for_tests(&[(
            "spa.yaml",
            "id: spa\ninfo: { name: Spa, category: Test }\n\
             detect: { rendered: { regex: 'id=\"made-by-script\"' } }\n",
        )]);
        assert!(skipped.is_empty(), "{skipped:?}");
        let (rendered, _) = fingerprint(&signatures, port, signatures::RENDERED, &asked).await;
        let (aggressive, _) = fingerprint(&signatures, port, 3, &asked).await;
        assert_eq!(rendered, [("Spa".to_string(), vec![])]);
        assert_eq!(aggressive, []);
    }

    /// What a scan handed on to be kept: what each page was asked for, and its body.
    #[derive(Default)]
    struct Kept(Mutex<Vec<(crate::observe::Asked, String)>>);

    impl Observer for Kept {
        async fn observed(&self, o: Observation<'_>) {
            let body = String::from_utf8_lossy(o.body).into_owned();
            self.0.lock().unwrap().push((o.asked, body));
        }
    }

    /// The page the browser built is handed on with the pages fetched, for rematch to
    /// read again. Skipped where no browser is found.
    #[tokio::test]
    async fn the_rendered_page_is_handed_on_to_be_kept() {
        if cfx_browser::find_browser().is_none() {
            eprintln!("no browser on PATH; skipped");
            return;
        }
        let page = "<html><body><div id=\"app\"></div><script>document.getElementById('app')\
                    .innerHTML = '<p id=\"made-by-script\">hi</p>';</script></body></html>";
        let (port, _) = serve(move |_, _| (200, page.to_string()));
        let (signatures, _) = signatures::load_for_tests(&[]);
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "timeout_ms": 3000,
            "depth_tier": signatures::RENDERED,
        }))
        .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let kept = Arc::new(Kept::default());
        scan(
            &signatures,
            params,
            tx,
            kept.clone(),
            &crate::knowledge::compiled_for_tests(),
        )
        .await;
        let rendered: Vec<String> = kept
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(asked, _)| *asked == crate::observe::Asked::Rendered)
            .map(|(_, body)| body.clone())
            .collect();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert!(
            rendered[0].contains("id=\"made-by-script\""),
            "{}",
            rendered[0]
        );
    }

    /// The browser dials a pinned name at its pin, as the scan's own requests do, rather
    /// than looking it up again. `.invalid` never resolves, so a page that renders came
    /// through the pin. Skipped where no browser is found.
    #[tokio::test]
    async fn the_rendered_tier_loads_a_pinned_name_at_its_pin() {
        if cfx_browser::find_browser().is_none() {
            eprintln!("no browser on PATH; skipped");
            return;
        }
        let page = "<html><body><p id=\"pinned-page\">hi</p></body></html>";
        let (port, _) = serve(move |_, _| (200, page.to_string()));
        let (signatures, _) = signatures::load_for_tests(&[]);
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("http://pinned.invalid:{port}/"),
            "resolve": [["pinned.invalid", format!("127.0.0.1:{port}")]],
            "block_internal": true,
            "evasive": false,
            "timeout_ms": 3000,
            "depth_tier": signatures::RENDERED,
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let kept = Arc::new(Kept::default());
        scan(
            &signatures,
            params,
            tx,
            kept.clone(),
            &crate::knowledge::compiled_for_tests(),
        )
        .await;
        let mut said = Vec::new();
        while let Ok(e) = rx.try_recv() {
            said.push(e);
        }
        let rendered: Vec<String> = kept
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(asked, _)| *asked == crate::observe::Asked::Rendered)
            .map(|(_, body)| body.clone())
            .collect();
        assert_eq!(rendered.len(), 1, "{said:?}");
        assert!(rendered[0].contains("pinned-page"), "{}", rendered[0]);
    }

    /// A rendered page is read and kept no longer than a fetched body, cut where a
    /// character ends.
    #[test]
    fn a_rendered_page_is_cut_at_the_cap_where_a_character_ends() {
        assert_eq!(capped("abcdef".into(), 4), "abcd");
        assert_eq!(capped("ab\u{e9}".into(), 3), "ab");
        assert_eq!(capped("abc".into(), 8), "abc");
    }

    /// The browser loads documents only from the target's origin.
    #[test]
    fn the_browser_renders_only_the_targets_origin() {
        let target = transport::Url::parse("http://app.example.test:8080/").unwrap();
        let gate = rendering_gate(&target);
        assert!(gate("http://app.example.test:8080/dashboard"));
        assert!(!gate("http://app.example.test/"));
        assert!(!gate("https://app.example.test:8080/"));
        assert!(!gate("http://elsewhere.test:8080/"));
    }

    /// Through a proxy the browser would load the page from this machine's own
    /// address, so the rendered tier does not run, and says why.
    #[test]
    fn a_proxied_op_renders_nothing() {
        assert!(rendering_refused(&transport::Egress::Direct).is_none());
        let proxied = transport::Egress::Proxy("socks5h://127.0.0.1:1080".into());
        assert!(rendering_refused(&proxied).is_some_and(|why| why.contains("proxy")));
    }

    /// Framework A is three files. Framework B refines it: the same three and a fourth.
    fn frameworks() -> Signatures {
        let a = "{ path: { path: /a/one.js, regex: 'framework-a' } }, \
                 { path: { path: /a/two.js, regex: 'framework-a' } }, \
                 { path: { path: /a/three.css, regex: 'framework-a' } }";
        let files = [
            (
                "framework-a.yaml",
                format!(
                    "id: framework-a\ninfo: {{ name: Framework A, category: Test }}\n\
                     detect: {{ all: [ {a} ] }}\n"
                ),
            ),
            (
                "framework-b.yaml",
                format!(
                    "id: framework-b\ninfo: {{ name: Framework B, category: Test }}\n\
                     refines: framework-a\n\
                     detect: {{ all: [ {a}, {{ path: {{ path: /b/four.js, regex: 'framework-b' }} }} ] }}\n"
                ),
            ),
        ];
        let files: Vec<(&str, &str)> = files.iter().map(|(f, t)| (*f, t.as_str())).collect();
        let (signatures, skipped) = signatures::load_for_tests(&files);
        assert!(skipped.is_empty(), "{skipped:?}");
        signatures
    }

    /// What A's three files and, when `with_b`, B's fourth answer; anything else gets
    /// `otherwise(n)`.
    fn site(
        with_b: bool,
        otherwise: fn(usize) -> (u16, String),
    ) -> impl Fn(&str, usize) -> (u16, String) {
        move |path, n| match path {
            "/a/one.js" | "/a/two.js" | "/a/three.css" => (200, "/* framework-a */".into()),
            "/b/four.js" if with_b => (200, "/* framework-b */".into()),
            "/" => (200, "<html>home</html>".into()),
            _ => otherwise(n),
        }
    }

    /// Each technology found, with its candidates, and the paths the server was asked.
    async fn fingerprint(
        signatures: &Signatures,
        port: u16,
        tier: u8,
        asked: &Mutex<Vec<String>>,
    ) -> (Vec<(String, Vec<String>)>, Vec<String>) {
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "timeout_ms": 3000,
            "depth_tier": tier,
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        scan(
            signatures,
            params,
            tx,
            Arc::new(Nowhere),
            &crate::knowledge::compiled_for_tests(),
        )
        .await;
        let mut found = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if event.pointer("/data/type") == Some(&json!("technology")) {
                let candidates = event["data"]["candidates"]
                    .as_array()
                    .expect("candidates")
                    .iter()
                    .map(|c| c.as_str().unwrap().to_string())
                    .collect();
                found.push((
                    event["data"]["name"].as_str().unwrap().to_string(),
                    candidates,
                ));
            }
        }
        (found, asked.lock().unwrap().clone())
    }

    fn named(name: &str, candidates: &[&str]) -> (String, Vec<String>) {
        (
            name.into(),
            candidates.iter().map(|c| c.to_string()).collect(),
        )
    }

    fn not_found(_: usize) -> (u16, String) {
        (404, "not found".into())
    }

    #[tokio::test]
    async fn framework_a_and_framework_b_are_told_apart() {
        let signatures = frameworks();

        let (port, asked) = serve(site(false, not_found));
        let (found, paths) = fingerprint(&signatures, port, STANDARD_TIER, &asked).await;
        assert_eq!(found, [named("Framework A", &[])]);
        assert_eq!(paths.len(), 2 + 2 + 4, "{paths:?}");

        let (port, asked) = serve(site(true, not_found));
        let (found, _) = fingerprint(&signatures, port, STANDARD_TIER, &asked).await;
        assert_eq!(found, [named("Framework B", &[])]);
    }

    /// On a server that answers 200 to every path, with a page that changes each time, B's
    /// fourth file cannot be told from what the server says for anything: "A, possibly B".
    /// When it says the same page for everything, the fourth path is that page, and the
    /// answer is A.
    #[tokio::test]
    async fn a_server_that_answers_every_path_leaves_b_a_candidate() {
        let signatures = frameworks();

        let (port, asked) = serve(site(false, |n| (200, format!("<html>request {n}</html>"))));
        let (found, _) = fingerprint(&signatures, port, STANDARD_TIER, &asked).await;
        assert_eq!(found, [named("Framework A", &["Framework B"])]);

        let (port, asked) = serve(site(false, |_| (200, "<html>welcome</html>".into())));
        let (found, _) = fingerprint(&signatures, port, STANDARD_TIER, &asked).await;
        assert_eq!(found, [named("Framework A", &[])]);
    }

    /// A passive scan sends nothing beyond the landing page, and a quiet one adds only the
    /// favicon, whatever the signatures would ask.
    #[tokio::test]
    async fn a_passive_scan_asks_for_the_landing_page_alone() {
        let signatures = frameworks();
        let (port, asked) = serve(site(true, not_found));
        let (found, paths) = fingerprint(&signatures, port, 0, &asked).await;
        assert_eq!(paths, ["/"]);
        assert!(found.is_empty(), "{found:?}");

        let (port, asked) = serve(site(true, not_found));
        let (_, paths) = fingerprint(&signatures, port, 1, &asked).await;
        assert_eq!(paths, ["/", "/favicon.ico"]);
    }

    /// One host is sent at most the landing page, the favicon and [`signatures::MAX_PATHS`]
    /// more, with every shipped signature loaded and with more path signatures than that,
    /// on a server whose every answer leaves them undecided.
    #[tokio::test]
    async fn one_host_is_asked_no_more_than_the_cap() {
        let cap = 2 + signatures::MAX_PATHS;
        let changing = |_: &str, n: usize| (200, format!("<html>request {n}</html>"));

        let (port, asked) = serve(changing);
        let (_, paths) = fingerprint(
            crate::knowledge::compiled_signatures_for_tests(),
            port,
            3,
            &asked,
        )
        .await;
        assert!(paths.len() <= cap, "{} requests: {paths:?}", paths.len());

        let many: Vec<(String, String)> = (0..60)
            .map(|n| {
                (
                    format!("p{n}.yaml"),
                    format!(
                        "id: p{n}\ninfo: {{ name: P{n}, category: Test }}\n\
                         detect: {{ path: {{ path: /p{n}, regex: 'p{n}-marker' }} }}\n"
                    ),
                )
            })
            .collect();
        let files: Vec<(&str, &str)> = many.iter().map(|(f, t)| (f.as_str(), t.as_str())).collect();
        let (signatures, skipped) = signatures::load_for_tests(&files);
        assert!(skipped.is_empty(), "{skipped:?}");
        let (port, asked) = serve(changing);
        let (_, paths) = fingerprint(&signatures, port, 3, &asked).await;
        assert_eq!(paths.len(), cap, "{paths:?}");
        let unique: std::collections::BTreeSet<&String> = paths.iter().collect();
        assert_eq!(unique.len(), paths.len(), "a path asked twice: {paths:?}");
    }

    const STANDARD_TIER: u8 = signatures::STANDARD;
}

#[cfg(test)]
mod cve_lead_tests {
    //! The CVE leads a fingerprint sends for what it found, from the snapshot or from a
    //! dataset in the data folder.
    use super::*;
    use crate::observe::{Observation, Observer};
    use std::io::{Read, Write};

    struct Nowhere;

    impl Observer for Nowhere {
        async fn observed(&self, _: Observation<'_>) {}
    }

    /// A server whose every answer says it is `server`.
    fn server(server: &'static str) -> u16 {
        answering(format!("Server: {server}\r\n"))
    }

    /// A server whose every answer carries the header lines `head`.
    fn answering(head: String) -> u16 {
        page(head, String::new())
    }

    /// A server whose every answer is `body`, with the header lines `head`.
    fn page(head: String, body: String) -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\n{head}Content-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        port
    }

    /// The leads a quiet fingerprint of the server on `port` sends, with `cves`.
    async fn leads(port: u16, cves: &crate::knowledge::Known) -> Vec<Value> {
        findings(port, cves)
            .await
            .into_iter()
            .filter(|f| f["type"] == "vulnerability")
            .collect()
    }

    /// What a quiet fingerprint of the server on `port` finds, with `cves`.
    async fn findings(port: u16, cves: &crate::knowledge::Known) -> Vec<Value> {
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "favicon": false,
            "timeout_ms": 3000,
            "depth_tier": 1,
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        scan(
            crate::knowledge::compiled_signatures_for_tests(),
            params,
            tx,
            std::sync::Arc::new(Nowhere),
            cves,
        )
        .await;
        let mut out = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if event["type"] == "finding" {
                out.push(event["data"].clone());
            }
        }
        out
    }

    fn named(leads: &[Value], cve: &str) -> bool {
        leads.iter().any(|l| l["cve"] == cve)
    }

    /// With no dataset, Apache 2.4.49 gives both of its path traversals from the
    /// snapshot, each a lead that says where it came from, and 2.4.51 gives neither.
    #[tokio::test]
    async fn apache_2_4_49_gives_its_path_traversals_from_the_snapshot() {
        let cves = crate::knowledge::compiled_for_tests();
        let found = leads(server("Apache/2.4.49 (Unix)"), &cves).await;
        assert!(
            named(&found, "CVE-2021-41773") && named(&found, "CVE-2021-42013"),
            "{found:?}"
        );
        let lead = found.iter().find(|l| l["cve"] == "CVE-2021-41773").unwrap();
        assert_eq!(lead["cve_data"], crate::cve::SNAPSHOT_LABEL);
        assert_eq!(lead["confidence"], "version-inferred");
        assert_eq!(lead["cpes"], json!(["a:apache:http_server"]));
        assert_eq!(lead["version"], "2.4.49");
        assert_eq!(
            (lead["kev"].as_bool(), lead["backport"].as_bool()),
            (Some(true), Some(false))
        );
        let later = leads(server("Apache/2.4.51 (Unix)"), &cves).await;
        assert!(!named(&later, "CVE-2021-41773") && !named(&later, "CVE-2021-42013"));
    }

    /// A site that shows only the start of its version, as Drupal's generator does and
    /// Apache told to be brief, gets the CVEs of some of the versions it may be as possible
    /// leads that say so, and those of all of them as before.
    #[tokio::test]
    async fn a_version_shown_in_part_gives_possible_leads() {
        let cves = crate::knowledge::compiled_for_tests();
        let drupal = |major: &str| {
            let tag = format!(
                "<meta name=\"Generator\" content=\"Drupal {major} (https://www.drupal.org)\">"
            );
            page("Content-Type: text/html\r\n".into(), tag)
        };
        for (port, version, cve, possible) in [
            (drupal("10"), "10", "CVE-2026-9082", true),
            (drupal("9"), "9", "CVE-2026-9082", false),
            (drupal("8"), "8", "CVE-2019-6340", true),
            (server("Apache/2.4"), "2.4", "CVE-2024-38475", true),
            (server("Apache/2.4.59"), "2.4.59", "CVE-2024-38475", false),
        ] {
            let found = leads(port, &cves).await;
            let lead = found.iter().find(|l| l["cve"] == cve);
            let lead = lead.unwrap_or_else(|| panic!("{version}: no {cve} in {found:?}"));
            assert_eq!(lead["version"], version);
            assert_eq!(lead["possible"], possible, "{lead}");
            let said = lead["description"].as_str().unwrap();
            assert_eq!(
                said.contains("may be only the start of one"),
                possible,
                "{said}"
            );
            assert!(said.contains("not a confirmed finding"), "{said}");
        }
    }

    /// Apache that a distribution built names the distribution in Server, and each of its
    /// leads says the build may carry a backported fix. Apache built from source, or for
    /// Windows, names none, and its leads say nothing of the kind.
    #[tokio::test]
    async fn apache_a_distribution_built_gives_leads_that_may_be_backported() {
        let cves = crate::knowledge::compiled_for_tests();
        let cases: [(&'static str, Option<&str>); 14] = [
            ("Apache/2.4.49 (Debian)", Some("Debian")),
            ("Apache/2.4.49 (Ubuntu) OpenSSL/3.0.2", Some("Ubuntu")),
            ("Apache/2.4.49 (CentOS)", Some("CentOS")),
            (
                "Apache/2.4.49 (Red Hat Enterprise Linux)",
                Some("Red Hat Enterprise Linux"),
            ),
            ("Apache/2.4.49 (Amazon Linux)", Some("Amazon Linux")),
            ("Apache/2.4.49 (Raspbian)", Some("Raspbian")),
            ("Apache/2.4.49 (Fedora Linux)", Some("Fedora Linux")),
            ("Apache/2.4.49 (Rocky Linux)", Some("Rocky Linux")),
            ("Apache/2.4.49 (AlmaLinux)", Some("AlmaLinux")),
            ("Apache/2.4.49 (Linux/SUSE)", Some("Linux/SUSE")),
            ("Apache/2.4.49", None),
            ("Apache/2.4.49 (Unix)", None),
            ("Apache/2.4.49 (Win64) OpenSSL/1.1.1k", None),
            ("Apache/2.4.49 ()", None),
        ];
        for (header, distro) in cases {
            let found = findings(server(header), &cves).await;
            let apache = found
                .iter()
                .find(|f| f["type"] == "technology" && f["name"] == "Apache HTTP Server")
                .unwrap_or_else(|| panic!("{header}: no Apache in {found:?}"));
            assert_eq!(apache["distro"].as_str(), distro, "{header}: {apache}");
            let leads: Vec<&Value> = found
                .iter()
                .filter(|f| f["type"] == "vulnerability")
                .collect();
            assert!(named(&found, "CVE-2021-41773"), "{header}: {leads:?}");
            for lead in leads {
                assert_eq!(lead["backport"], distro.is_some(), "{header}: {lead}");
            }
        }
    }

    /// nginx that Ubuntu built names Ubuntu in Server and on its error page; nginx that
    /// names nothing after its version is not taken for a distribution's build.
    #[tokio::test]
    async fn nginx_that_ubuntu_built_says_so() {
        let cves = crate::knowledge::compiled_for_tests();
        for (header, distro) in [
            ("nginx/1.18.0 (Ubuntu)", Some("Ubuntu")),
            ("nginx/1.18.0", None),
        ] {
            let found = findings(server(header), &cves).await;
            let nginx = found
                .iter()
                .find(|f| f["type"] == "technology" && f["name"] == "Nginx")
                .unwrap_or_else(|| panic!("{header}: no nginx in {found:?}"));
            assert_eq!(nginx["version"], "1.18.0", "{header}: {nginx}");
            assert_eq!(nginx["distro"].as_str(), distro, "{header}: {nginx}");
        }
    }

    /// Exchange, its build read from X-OWA-Version, gets the known-exploited CVEs of the
    /// cumulative update that build is, from the snapshot.
    #[tokio::test]
    async fn exchange_read_from_its_header_gets_its_known_exploited_cves() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nX-OWA-Version: 15.2.1118.7\r\nContent-Length: 0\r\n\
                      Connection: close\r\n\r\n",
                );
            }
        });
        let found = leads(port, &crate::knowledge::compiled_for_tests()).await;
        assert!(
            found
                .iter()
                .any(|l| l["cve"] == "CVE-2022-41082" && l["kev"] == true),
            "{found:?}"
        );
    }

    /// A dataset in the data folder answers in place of the snapshot, and its leads name
    /// it.
    #[tokio::test]
    async fn a_dataset_in_the_data_folder_gives_the_leads_and_is_named() {
        let cves = crate::knowledge::with_dataset_for_tests(
            r#"{"format": 1, "sequence": 4, "made": "2026-11-22T15:00:00Z",
                "products": [{"part": "a", "vendor": "apache", "product": "http_server",
                  "affected": [{"cve": "CVE-2099-0049", "ranges": [{"eq": "2.4.49"}]}]}],
                "cves": {"CVE-2099-0049": {"severity": "high", "score": 7.5}}}"#,
        );
        let found = leads(server("Apache/2.4.49 (Unix)"), &cves).await;
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0]["cve"], "CVE-2099-0049");
        assert_eq!(found[0]["cve_data"], "CVE dataset 4 of 2026-11-22");
        assert_eq!(
            (found[0]["severity"].as_str(), found[0]["cvss"].as_f64()),
            (Some("high"), Some(7.5))
        );
    }

    /// PHP that Ubuntu built gets the leads of its upstream version, each saying the build
    /// may carry a backported fix. The same version built from source gets them without.
    #[tokio::test]
    async fn php_a_distribution_built_gives_leads_that_may_be_backported() {
        let cves = crate::knowledge::with_dataset_for_tests(
            r#"{"format": 1, "sequence": 4, "made": "2026-11-22T15:00:00Z",
                "products": [{"part": "a", "vendor": "php", "product": "php",
                  "affected": [{"cve": "CVE-2099-0559",
                                "ranges": [{"ge": "5.5.0", "lt": "5.5.10"}]}]}],
                "cves": {"CVE-2099-0559": {"severity": "high", "score": 7.5}}}"#,
        );
        for (powered, backport) in [("PHP/5.5.9-1ubuntu4.14", true), ("PHP/5.5.9", false)] {
            let found = leads(answering(format!("X-Powered-By: {powered}\r\n")), &cves).await;
            assert_eq!(found.len(), 1, "{powered}: {found:?}");
            assert_eq!(found[0]["cve"], "CVE-2099-0559", "{powered}");
            assert_eq!(found[0]["version"], "5.5.9", "{powered}");
            assert_eq!(found[0]["backport"], backport, "{powered}");
        }
    }
}

#[cfg(test)]
mod stamp_tests {
    //! NetScaler's build, from the time in the gzip header of a file every build ships,
    //! asked for only once NetScaler is found.
    use super::*;
    use crate::observe::{Observation, Observer};
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    struct Nowhere;

    impl Observer for Nowhere {
        async fn observed(&self, _: Observation<'_>) {}
    }

    const RDX: &str = "/vpn/js/rdx/core/lang/rdx_en.json.gz";

    /// A host whose landing page is `landing`, and whose rdx_en.json.gz carries `stamp`,
    /// with the paths it was asked for.
    fn host(landing: &'static str, stamp: u32) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = line.split(' ').nth(1).unwrap_or("/").to_string();
                seen.lock().unwrap().push(path.clone());
                let (status, body): (u16, Vec<u8>) = if path == "/" {
                    (200, landing.as_bytes().to_vec())
                } else if path == RDX {
                    let mut gz = vec![0x1f, 0x8b, 0x08, 0x08];
                    gz.extend(stamp.to_le_bytes());
                    gz.extend(b"\x00\x03rdx_en.json\x00compressed");
                    (200, gz)
                } else {
                    (404, b"not here".to_vec())
                };
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        (port, asked)
    }

    /// What a standard fingerprint of `port` sends: its technologies and its leads.
    async fn events(port: u16) -> Vec<Value> {
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "favicon": false,
            "timeout_ms": 3000,
            "depth_tier": 2,
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        scan(
            crate::knowledge::compiled_signatures_for_tests(),
            params,
            tx,
            Arc::new(Nowhere),
            &crate::knowledge::compiled_for_tests(),
        )
        .await;
        let mut out = Vec::new();
        while let Ok(e) = rx.try_recv() {
            out.push(e["data"].clone());
        }
        out
    }

    /// A NetScaler whose stamp names a build before CVE-2023-3519's fix gets that
    /// known-exploited CVE as a lead, from the snapshot toolmark ships.
    #[tokio::test]
    async fn a_netscaler_read_at_a_vulnerable_build_gets_its_known_exploited_cve() {
        let (port, _) = host(GATEWAY, VULNERABLE.0);
        let found = events(port).await;
        assert!(
            found
                .iter()
                .any(|d| d["type"] == "technology" && d["version"] == VULNERABLE.1),
            "{found:?}"
        );
        assert!(
            found.iter().any(|d| d["type"] == "vulnerability"
                && d["cve"] == "CVE-2023-3519"
                && d["kev"] == true),
            "{found:?}"
        );
    }

    /// What a standard fingerprint of `port` names, with each version.
    async fn named(port: u16) -> Vec<(String, Option<String>)> {
        let params: FpParams = serde_json::from_value(json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "favicon": false,
            "timeout_ms": 3000,
            "depth_tier": 2,
        }))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        scan(
            crate::knowledge::compiled_signatures_for_tests(),
            params,
            tx,
            Arc::new(Nowhere),
            &crate::knowledge::compiled_for_tests(),
        )
        .await;
        let mut out = Vec::new();
        while let Ok(e) = rx.try_recv() {
            if e.pointer("/data/type") == Some(&json!("technology")) {
                let d = &e["data"];
                out.push((
                    d["name"].as_str().unwrap().to_string(),
                    d["version"].as_str().map(str::to_string),
                ));
            }
        }
        out
    }

    const GATEWAY: &str = "<html><head><title>NetScaler Gateway</title></head><body></body></html>";

    /// A build before CVE-2023-3519's fix (13.1-49.13), by its stamp in Fox-IT's table.
    const VULNERABLE: (u32, &str) = (1685777750, "13.1-48.47");

    /// A stamp in Fox-IT's table gives NetScaler its build, and leads at it.
    #[tokio::test]
    async fn a_known_stamp_gives_netscaler_its_build() {
        let (port, _) = host(GATEWAY, 1689014191);
        let found = named(port).await;
        assert!(
            found.contains(&(
                "Citrix NetScaler".to_string(),
                Some("13.1-49.13".to_string())
            )),
            "{found:?}"
        );
    }

    /// A stamp the table does not hold gives no version, never a guess.
    #[tokio::test]
    async fn an_unknown_stamp_gives_no_version() {
        let (port, _) = host(GATEWAY, 1_000_000_000);
        let found = named(port).await;
        assert!(
            found.contains(&("Citrix NetScaler".to_string(), None)),
            "{found:?}"
        );
    }

    /// A host that is not NetScaler is never asked for the file.
    #[tokio::test]
    async fn no_other_host_is_asked_for_the_file() {
        let (port, asked) = host("<html><body>a plain page</body></html>", 1689014191);
        let _ = named(port).await;
        let asked = asked.lock().unwrap().clone();
        assert!(!asked.iter().any(|p| p == RDX), "{asked:?}");
    }
}
