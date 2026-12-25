//! Proxy conformance, headless.
//!
//! The capture core is a library, so the behaviour a user calls "the proxy works" can be
//! asserted with no window, no device and no TUN. That matters more here than usual: a
//! proxy that silently stops intercepting looks exactly like a proxy that is working
//! until somebody notices an empty history, and the unit tests next to each module check
//! the pieces rather than the path through them.
//!
//! This drives the public API only (`serve_mitm_flow`, `CaptureCfg`, `Egress`,
//! `InterceptGate`), which is also the claim being tested: that a front-end needs nothing
//! private to run a flow.
//!
//! Two things it deliberately does not cover, so the gap is written down rather than
//! implied:
//!
//! - The UPSTREAM TLS leg. When the client leg is TLS the forward leg is too, and it
//!   validates against the webpki roots, which no loopback origin can satisfy. So the TLS
//!   case here asserts everything up to the origin dial (peek, leaf, handshake, request
//!   parse) and then that the failure is a 502 rather than a dropped connection. The
//!   origin-side half is exercised against real hosts on device.
//! - The out-of-line blob threshold named in the test plan. That belongs to the project
//!   store, which does not exist yet. What is testable today is that a body far larger
//!   than any internal buffer survives the round trip byte for byte, which is below.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use cfx_capture::{
    CaptureCfg, EditedRequest, Egress, InterceptDecision, InterceptGate, SessionCa, TraceEvent,
    generate_ca, serve_mitm_flow,
};

/// Every assertion that could hang instead of failing gets this. A proxy bug whose symptom
/// is "the request never comes back" is the one this suite exists to catch, and a hung test
/// reports as a timed-out CI job rather than as a red assertion.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a test origin waits for a request to stop arriving before it answers.
const ORIGIN_IDLE: Duration = Duration::from_millis(100);

/// How long a client waits for more of a reply after the first byte. Deliberately far
/// larger than [`ORIGIN_IDLE`]: with both at one value, a pipelined second response that
/// was simply behind the first read as a second response that never came, which is a
/// race dressed up as a proxy defect.
const CLIENT_IDLE: Duration = Duration::from_millis(1500);

async fn within<F: Future>(what: &str, f: F) -> F::Output {
    match tokio::time::timeout(PATIENCE, f).await {
        Ok(v) => v,
        Err(_) => panic!("{what} did not finish within {PATIENCE:?}, which counts as a failure"),
    }
}

// ---------------------------------------------------------------------------
// Origins
// ---------------------------------------------------------------------------

/// What a test origin saw and how often it was reached.
#[derive(Default)]
struct OriginLog {
    received: Mutex<Vec<Vec<u8>>>,
    connections: AtomicUsize,
}

impl OriginLog {
    fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
    fn first(&self) -> Vec<u8> {
        self.received
            .lock()
            .unwrap()
            .first()
            .cloned()
            .unwrap_or_default()
    }
}

/// An origin that writes `reply` verbatim to every connection and records what it read
/// first. Writing bytes rather than building a response is the point: several cases below
/// need a reply that no HTTP library would produce, such as a body that stops early or an
/// HTTP/2 preface.
fn origin(reply: Vec<u8>) -> (u16, Arc<OriginLog>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = TcpListener::from_std(listener).unwrap();
    let log = Arc::new(OriginLog::default());
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let reply = reply.clone();
            let log = log2.clone();
            log.connections.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let got = read_until_quiet(&mut s, ORIGIN_IDLE).await;
                log.received.lock().unwrap().push(got);
                let _ = s.write_all(&reply).await;
                let _ = s.flush().await;
                // Dropping here closes the connection, which is what makes a reply with a
                // short body read as "the origin went away mid-body".
            });
        }
    });
    (port, log)
}

/// Read until the peer has been quiet for a moment. Used instead of parsing a request
/// because some cases send bytes that are not a request at all, such as a ClientHello.
async fn read_until_quiet<S: AsyncReadExt + Unpin>(s: &mut S, idle: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match tokio::time::timeout(idle, s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => return out,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(_)) => return out,
        }
    }
}

/// Read a reply: wait up to `PATIENCE` for the first byte, then until the peer has gone
/// quiet. The two timeouts have to differ. The origins here answer only after their own
/// idle period, so one short timeout reads an empty reply and reports it as the proxy
/// having sent nothing, which is a test bug that looks exactly like the bug being hunted.
async fn read_reply<S: AsyncReadExt + Unpin>(s: &mut S) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    match tokio::time::timeout(PATIENCE, s.read(&mut buf)).await {
        Ok(Ok(0)) | Err(_) => return out,
        Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        Ok(Err(_)) => return out,
    }
    out.extend_from_slice(&read_until_quiet(s, CLIENT_IDLE).await);
    out
}

/// The single `Content-Length` the origin was given, as a number.
///
/// Parsed rather than matched as a substring, because a substring is how this check first
/// went vacuous: `"content-length: 4096"` contains `"content-length: 4"`, so a test that
/// asserted a four-byte body had a four-byte length passed while the wire said 4096.
/// Panics on anything other than exactly one header, since two is itself the framing bug.
fn declared_length(raw: &str) -> usize {
    let values: Vec<&str> = raw
        .lines()
        .filter_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then_some(value.trim())
        })
        .collect();
    assert_eq!(
        values.len(),
        1,
        "expected exactly one content-length, saw {values:?} in:\n{raw}"
    );
    values[0]
        .parse()
        .unwrap_or_else(|_| panic!("content-length {:?} is not a number", values[0]))
}

fn ok_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nServer: conformance-origin\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

/// An origin reply carrying the headers that actually matter to a browser.
fn response_with_headers(extra: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut out = String::from("HTTP/1.1 200 OK\r\nServer: conformance-origin\r\n");
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    out.into_bytes()
}

// ---------------------------------------------------------------------------
// The capture front end under test
// ---------------------------------------------------------------------------

/// A listener with `serve_mitm_flow` behind it, pointed at `origin_port`. Returns the port
/// to connect to, the flow's eventual outcome, and the events it emitted.
struct Front {
    port: u16,
    outcome: tokio::task::JoinHandle<Vec<Result<cfx_capture::FlowOutcome, String>>>,
    events: tokio::sync::mpsc::UnboundedReceiver<TraceEvent>,
    ca: Arc<SessionCa>,
}

/// Accept `flows` connections, run each through the capture core, and collect what each
/// one turned out to be.
async fn front(origin_port: u16, cfg: CaptureCfg, flows: usize) -> Front {
    cfx_capture::install_default_crypto_provider();
    let ca = Arc::new(generate_ca().unwrap());
    let (tx, events) = tokio::sync::mpsc::unbounded_channel::<TraceEvent>();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ca2 = ca.clone();
    // Each accepted flow is SPAWNED, not awaited in turn. A front end that served one
    // flow to completion before accepting the next would pass every single-flow test in
    // this file while being useless, and would hide the one property a GUI depends on:
    // that a flow parked on a human does not stop the others.
    let outcome = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..flows {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            let (ca, tx, cfg) = (ca2.clone(), tx.clone(), cfg.clone());
            tasks.push(tokio::spawn(async move {
                serve_mitm_flow(
                    client,
                    "127.0.0.1".into(),
                    origin_port,
                    ca,
                    Egress::Direct,
                    tx,
                    cfg,
                )
                .await
                .map_err(|e| e.to_string())
            }));
        }
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.expect("the flow task did not panic"));
        }
        out
    });
    Front {
        port,
        outcome,
        events,
        ca,
    }
}

/// One plaintext HTTP/1 request through `port`, returning (status, body).
/// Status, response headers and body, for the cases where the headers are the point.
///
/// `plain_request` throws the headers away, which is exactly why nothing in this suite
/// noticed that none of them were reaching the client.
async fn plain_request_full(
    port: u16,
    req: Request<Full<Bytes>>,
) -> (u16, Vec<(String, String)>, Bytes) {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = within("the request", sender.send_request(req))
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

async fn plain_request(port: u16, req: Request<Full<Bytes>>) -> (u16, Bytes) {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = within("the request", sender.send_request(req))
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

fn get(path: &str, host: &str) -> Request<Full<Bytes>> {
    Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

// ---------------------------------------------------------------------------
// 1. TLS and plaintext on the same entry point
// ---------------------------------------------------------------------------

/// A minimal TLS 1.2-shaped ClientHello carrying `host` as SNI. Enough for the first-byte
/// peek and the SNI read, which is all the bypass decision looks at. Not a handshake a
/// real server would complete, which is exactly what makes it a clean probe: if the flow
/// intercepts instead of bypassing, the handshake fails and no bytes reach the origin.
fn client_hello(host: &str) -> Vec<u8> {
    let mut sni = vec![0x00];
    sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni.extend_from_slice(host.as_bytes());
    let mut sni_list = (sni.len() as u16).to_be_bytes().to_vec();
    sni_list.extend_from_slice(&sni);
    let mut ext = vec![0x00, 0x00];
    ext.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni_list);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[tokio::test]
async fn a_plaintext_client_is_forwarded_and_reported_as_plaintext() {
    let (op, olog) = origin(ok_response("plain-ok"));
    let mut f = front(op, CaptureCfg::default(), 1).await;

    let (status, body) = plain_request(f.port, get("/hello", "origin.test")).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"plain-ok");
    assert_eq!(olog.connections(), 1, "the origin was dialled exactly once");

    let ev = within("the event", f.events.recv())
        .await
        .expect("an event");
    assert_eq!(ev.url, "http://origin.test/hello");

    let outcomes = within("the flow", f.outcome).await.unwrap();
    let o = outcomes[0].as_ref().expect("the flow completed");
    assert!(!o.tls, "a plaintext flow must not report itself as TLS");
    assert_eq!(o.requests, 1);
    assert!(!o.bypassed);
}

#[tokio::test]
async fn a_tls_client_on_the_same_entry_point_gets_our_leaf() {
    // No origin reply matters here: the forward leg cannot complete against a loopback
    // origin (see the module note), and what is being asserted is everything before it.
    let (op, _olog) = origin(ok_response("unreachable-over-tls"));
    let mut f = front(op, CaptureCfg::default(), 1).await;

    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut f.ca.pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut ccfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(ccfg));

    let tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("origin.test").unwrap();
    // The handshake is the assertion. It succeeds only if the peek routed 0x16 to the TLS
    // path and the resolver minted a leaf for this SNI that chains to the session CA.
    let tls = within("the TLS handshake", connector.connect(name, tcp))
        .await
        .expect("a client trusting the session CA completes the MITM handshake");

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = within(
        "the request",
        sender.send_request(get("/over-tls", "origin.test")),
    )
    .await
    .unwrap();
    // 502 and not a closed connection: an upstream that cannot be reached must not take
    // the client's connection with it.
    assert_eq!(
        resp.status(),
        502,
        "an unreachable upstream answers 502 through the open client connection"
    );
    // Hyper keeps the connection alive, so the flow is still serving until the client
    // hangs up. Dropping the sender is the client hanging up.
    drop(sender);

    let outcomes = within("the flow", f.outcome).await.unwrap();
    let o = outcomes[0].as_ref().expect("the flow completed");
    assert!(o.tls, "a TLS flow must report itself as TLS");
    assert_eq!(o.requests, 1, "the request parsed over TLS");
    assert!(!o.bypassed);
    // No event: the exchange never completed, and a half-measured request is worse than
    // none in a history a human reads as evidence.
    assert!(f.events.try_recv().is_err());
}

// ---------------------------------------------------------------------------
// 2. Bypass
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_bypassed_host_is_relayed_untouched() {
    let (op, olog) = origin(Vec::new());
    let cfg = CaptureCfg {
        bypass_hosts: vec!["pinned.test".to_string()],
        ..Default::default()
    };
    let mut f = front(op, cfg, 1).await;

    let hello = client_hello("pinned.test");
    let mut tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    tcp.write_all(&hello).await.unwrap();
    tcp.flush().await.unwrap();
    // The relay is a `copy_bidirectional`, which finishes only once both directions have
    // closed. Without this the flow is still correctly relaying when the test gives up.
    tcp.shutdown().await.unwrap();

    let outcomes = within("the flow", f.outcome).await.unwrap();
    let o = outcomes[0].as_ref().expect("the flow completed");
    assert!(o.bypassed, "a host on the bypass list is carried through");
    assert!(o.tls);
    assert_eq!(o.requests, 0, "a bypassed flow is never parsed");

    // Untouched means byte for byte, including the ClientHello that was already read in
    // order to make the decision. Replaying it is what keeps the handshake valid.
    let seen = olog.first();
    assert_eq!(
        seen, hello,
        "the origin received the ClientHello exactly as the client sent it"
    );
    assert!(
        f.events.try_recv().is_err(),
        "a bypassed flow emits no event, because nothing was inspected"
    );
}

#[tokio::test]
async fn a_host_not_on_the_bypass_list_is_intercepted_instead() {
    // The control for the test above. Without it, a bypass that fired for every host
    // would pass just as well, and "bypass works" would mean "interception is off".
    let (op, olog) = origin(Vec::new());
    let cfg = CaptureCfg {
        bypass_hosts: vec!["other.test".to_string()],
        ..Default::default()
    };
    let f = front(op, cfg, 1).await;

    let mut tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    tcp.write_all(&client_hello("pinned.test")).await.unwrap();
    tcp.flush().await.unwrap();

    let outcomes = within("the flow", f.outcome).await.unwrap();
    match outcomes[0].as_ref() {
        // The synthetic hello cannot finish a real handshake, so interception fails here.
        // That it failed at the TLS acceptor rather than being relayed is the point.
        Err(_) => {}
        Ok(o) => assert!(
            !o.bypassed,
            "this host is not on the list and must be intercepted"
        ),
    }
    assert_eq!(
        olog.connections(),
        0,
        "an intercepted flow does not relay the ClientHello to the origin"
    );
}

// ---------------------------------------------------------------------------
// 3. Chunked bodies, both directions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_response_headers_reach_the_client_and_match_what_was_recorded() {
    // The defect this was written for: the forward leg built a reply out of a status and
    // a body and nothing else, so every response through the proxy arrived with no
    // Content-Type, no Set-Cookie and no Location. A browser cannot log in through that,
    // and worse for a tool whose output is evidence, the stored exchange carried headers
    // the client never saw. The record and the behaviour disagreed.
    let reply = response_with_headers(
        &[
            ("Content-Type", "application/json; charset=utf-8"),
            ("Set-Cookie", "session=abc123; HttpOnly; Path=/"),
            ("Location", "/after-login"),
            ("Cache-Control", "no-store"),
            ("X-Request-Id", "7f3c1a9e"),
        ],
        "{\"ok\":true}",
    );
    let (origin_port, _log) = origin(reply);
    // Full capture, because half of this test is that the RECORD agrees with what the
    // client got, and the record only carries headers in that mode.
    let cfg = CaptureCfg {
        full: true,
        ..CaptureCfg::default()
    };
    let mut f = front(origin_port, cfg, 1).await;

    let (status, headers, body) =
        plain_request_full(f.port, get("/login", &format!("127.0.0.1:{origin_port}"))).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"{\"ok\":true}");

    let got = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    assert_eq!(
        got("content-type").as_deref(),
        Some("application/json; charset=utf-8"),
        "without this a browser sniffs the type and often gets it wrong, got: {headers:?}"
    );
    assert_eq!(
        got("set-cookie").as_deref(),
        Some("session=abc123; HttpOnly; Path=/"),
        "without this nobody can log in through the proxy, got: {headers:?}"
    );
    assert_eq!(
        got("location").as_deref(),
        Some("/after-login"),
        "without this redirects do not happen, got: {headers:?}"
    );
    assert_eq!(got("cache-control").as_deref(), Some("no-store"));
    assert_eq!(got("x-request-id").as_deref(), Some("7f3c1a9e"));

    // Hop-by-hop headers belong to the connection we read them on and must not be
    // relayed onto a different one.
    assert!(
        got("connection").is_none() && got("transfer-encoding").is_none(),
        "hop-by-hop headers were relayed, got: {headers:?}"
    );

    // And the length has to describe the body actually being sent, not the one the
    // origin framed, because the body was reassembled on the way through.
    assert_eq!(
        got("content-length").as_deref(),
        Some(body.len().to_string().as_str()),
        "got: {headers:?}"
    );

    // The recorded exchange and the delivered one agree, which is the whole point.
    let ev = f.events.recv().await.expect("an event");
    let recorded = ev.resp_headers.expect("the event carries response headers");
    for name in ["content-type", "set-cookie", "location"] {
        let stored = recorded
            .iter()
            .find(|[k, _]| k.eq_ignore_ascii_case(name))
            .map(|[_, v]| v.clone());
        assert_eq!(
            stored,
            got(name),
            "{name}: the stored evidence disagrees with what the client received"
        );
    }
}

#[tokio::test]
async fn header_names_reach_the_origin_in_the_case_they_were_written() {
    // A proxy that normalises header names cannot be used to find the bugs that live in
    // how servers disagree about parsing them. Smuggling, header injection and a good
    // deal of WAF evasion all turn on exactly which bytes arrive, and real stacks do
    // treat `Content-Length` and `content-length` differently despite the specification
    // saying they must not.
    //
    // The operator types `X-Original-Case` in a Repeater pane; the origin has to see
    // `X-Original-Case`. If the tool silently lowercases it, a negative result means
    // nothing, which is worse than no result because it gets believed.
    //
    // Written as raw bytes on a socket rather than through a client library, because
    // every HTTP client normalises on the way out: a hyper-based client would lowercase
    // these before the proxy ever saw them, and the test would be measuring the test.
    let (origin_port, log) = origin(ok_response("fine"));
    let f = front(origin_port, CaptureCfg::default(), 1).await;

    let mut tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    tcp.write_all(
        format!(
            "GET /casing HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\
             X-Original-Case: kept\r\nsEcOnD-oDdItY: also kept\r\n\
             Connection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    tcp.flush().await.unwrap();
    let _ = read_reply(&mut tcp).await;

    let seen = String::from_utf8_lossy(&log.first()).to_string();
    assert!(
        seen.contains("X-Original-Case"),
        "the origin saw a normalised header name, so byte-exact work is impossible \
         through this proxy. Got:\n{seen}"
    );
    assert!(
        seen.contains("sEcOnD-oDdItY"),
        "and mixed case has to survive too, not just a conventional one. Got:\n{seen}"
    );
    // The Host header is rewritten on the way out by design, so it is not asserted here.
}

#[tokio::test]
async fn an_edited_request_cannot_keep_its_header_casing_yet_and_this_pins_that() {
    // The pass-through path keeps header casing. The EDITED path, which is the one an
    // operator uses when they retype a request by hand, cannot, and that is the path
    // where casing matters most.
    //
    // The reason is not an oversight that can be patched here. hyper keeps original
    // spellings in an extension whose type is `pub(crate)` with no public constructor,
    // even under its `ffi` feature. A forwarded request carries that extension across
    // because it arrived with one. A request assembled from text the operator typed has
    // no such extension and no way to make one.
    //
    // The real answer is to stop going through a client library for edited requests and
    // write the bytes, which is what a raw Repeater mode needs anyway and what
    // `plessor::rawhttp` already does. Until then this test exists so the limitation is
    // visible and so the day it is fixed is a visible change rather than a silent one.
    let (origin_port, log) = origin(ok_response("edited"));
    let (cfg, _seen) = gated(InterceptDecision::ForwardModified(EditedRequest {
        method: "GET".into(),
        path: "/edited".into(),
        headers: vec![
            ("Host".into(), format!("127.0.0.1:{origin_port}")),
            ("X-Operator-Typed".into(), "mixed case".into()),
        ],
        body: Vec::new(),
    }));
    let f = front(origin_port, cfg, 1).await;

    let (status, _body) = plain_request(
        f.port,
        get("/original", &format!("127.0.0.1:{origin_port}")),
    )
    .await;
    assert_eq!(status, 200);

    let seen = String::from_utf8_lossy(&log.first()).to_string();
    assert!(
        seen.contains("/edited"),
        "the edit was applied at all: {seen}"
    );
    assert!(
        seen.to_lowercase().contains("x-operator-typed"),
        "the header reached the origin in some casing: {seen}"
    );
    assert!(
        !seen.contains("X-Operator-Typed"),
        "If this now fails, the edited path has learned to keep casing. That is the \
         intended outcome: delete this test and assert the opposite in the one above. \
         Got:\n{seen}"
    );
}

/// The 101 a WebSocket origin answers a handshake with, carrying the headers a client
/// checks before it trusts the socket.
const WEBSOCKET_101: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: chat\r\n\r\n";

/// Answer one handshake on `s` with `reply`, then send back every byte that follows, the
/// way a WebSocket server answers frames. Bytes rather than frames, because the proxy
/// relays bytes and has no business parsing what they are.
async fn answer_upgrade_then_echo<S>(mut s: S, reply: Vec<u8>, log: Arc<OriginLog>)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let got = read_until_quiet(&mut s, ORIGIN_IDLE).await;
    log.received.lock().unwrap().push(got);
    if s.write_all(&reply).await.is_err() || s.flush().await.is_err() {
        return;
    }
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if s.write_all(&buf[..n]).await.is_err() || s.flush().await.is_err() {
                    return;
                }
            }
        }
    }
}

/// A plaintext origin that switches protocols and then echoes.
fn upgrading_origin(reply: Vec<u8>) -> (u16, Arc<OriginLog>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = TcpListener::from_std(listener).unwrap();
    let log = Arc::new(OriginLog::default());
    let log2 = log.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            log2.connections.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(answer_upgrade_then_echo(s, reply.clone(), log2.clone()));
        }
    });
    (port, log)
}

/// Send a WebSocket handshake for `host` on `s` and read the response head, and only the
/// head: the connection is kept for whatever the head says comes next. Returns the status
/// and the head's headers, names lowercased.
///
/// Written by hand rather than through a client library, because what is under test is
/// that the same socket keeps working after the 101, and a client library that owns the
/// socket would have to be asked to give it back.
async fn websocket_handshake<S>(s: &mut S, host: &str) -> (u16, Vec<(String, String)>)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let req = format!(
        "GET /socket HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: chat\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    read_head(s).await
}

/// Read a response head on `s`, and only the head, so whatever follows it stays on the
/// connection. Returns the status and the head's headers, names lowercased.
async fn read_head<S>(s: &mut S) -> (u16, Vec<(String, String)>)
where
    S: AsyncReadExt + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    // One byte at a time so nothing past the head is consumed. A head is short, and a
    // read that swallowed the first relayed byte would fail the echo for the wrong reason.
    while !head.ends_with(b"\r\n\r\n") {
        match within("the handshake reply", s.read(&mut byte)).await {
            Ok(1) => head.push(byte[0]),
            _ => panic!(
                "the connection ended inside the handshake reply, after:\n{}",
                String::from_utf8_lossy(&head)
            ),
        }
    }
    let text = String::from_utf8_lossy(&head).to_string();
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("no status line in:\n{text}"));
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    (status, headers)
}

/// Write `payload` on an upgraded connection and read until as many bytes come back.
async fn echo_through<S>(s: &mut S, payload: &[u8]) -> Vec<u8>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    s.write_all(payload).await.unwrap();
    s.flush().await.unwrap();
    let mut back = vec![0u8; payload.len()];
    within("the echo", s.read_exact(&mut back))
        .await
        .expect("the relayed bytes came back");
    back
}

/// Keeps every exchange handed to it, so a test can read what the store would have.
#[derive(Default)]
struct KeptExchanges(Mutex<Vec<cfx_capture::RawExchange>>);

impl cfx_capture::ExchangeSink for KeptExchanges {
    fn record(&self, ex: cfx_capture::RawExchange) {
        self.0.lock().unwrap().push(ex);
    }
    fn flush<'a>(&'a self) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

/// What every relayed handshake is checked for, whichever leg carried it.
async fn assert_relayed<S>(s: &mut S, f: &mut Front, kept: &KeptExchanges, host: &str)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let (status, headers) = websocket_handshake(s, host).await;
    let got = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(
        status, 101,
        "the client got the origin's acceptance: {headers:?}"
    );
    // These are the headers a WebSocket client checks before it believes the handshake.
    // The ordinary reply path drops `upgrade` and `connection` as hop-by-hop, and a 101
    // without them is one a browser rejects.
    assert_eq!(got("upgrade"), Some("websocket"), "got: {headers:?}");
    assert!(
        got("connection").is_some_and(|v| v.eq_ignore_ascii_case("upgrade")),
        "got: {headers:?}"
    );
    assert_eq!(
        got("sec-websocket-accept"),
        Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        "got: {headers:?}"
    );
    assert_eq!(
        got("sec-websocket-protocol"),
        Some("chat"),
        "got: {headers:?}"
    );

    // The point of the 101: bytes after it reach the origin and the origin's reach the
    // client, on the same socket. Twice, so a relay that carries one burst and stops
    // does not pass.
    for payload in [
        &b"first bytes after the handshake"[..],
        b"and a second burst",
    ] {
        assert_eq!(echo_through(s, payload).await, payload);
    }

    let ev = within("the event", f.events.recv())
        .await
        .expect("an event");
    assert_eq!(
        ev.status,
        Some(101),
        "the history shows the handshake that happened"
    );
    let recorded = ev
        .resp_headers
        .expect("full capture keeps the origin's headers");
    assert!(
        recorded
            .iter()
            .any(|[k, v]| k.eq_ignore_ascii_case("sec-websocket-accept") && !v.is_empty()),
        "got: {recorded:?}"
    );
    let stored = kept.0.lock().unwrap();
    assert_eq!(stored.len(), 1, "one handshake, one stored exchange");
    assert_eq!(stored[0].status, 101);
    assert!(
        stored[0].resp_body.is_empty(),
        "frames are not recorded, so the stored body is empty rather than invented"
    );
}

#[tokio::test]
async fn a_websocket_upgrade_is_relayed_both_ways() {
    // A WebSocket handshake goes out as an ordinary GET with `Upgrade: websocket`, every
    // request header is forwarded verbatim, and an origin that speaks WebSockets answers
    // 101 and means it. Until the connection after it was relayed, this proxy refused the
    // 101 with a 501 of its own, because passing it back opened a socket in the
    // application that never carried anything.
    let (origin_port, log) = upgrading_origin(WEBSOCKET_101.to_vec());
    let kept = Arc::new(KeptExchanges::default());
    let cfg = CaptureCfg {
        full: true,
        sink: Some(kept.clone()),
        ..CaptureCfg::default()
    };
    let mut f = front(origin_port, cfg, 1).await;

    let mut tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    assert_relayed(&mut tcp, &mut f, &kept, &format!("127.0.0.1:{origin_port}")).await;

    let seen = String::from_utf8_lossy(&log.first()).to_string();
    assert!(
        seen.to_ascii_lowercase().contains("upgrade: websocket"),
        "the origin was asked for the upgrade: {seen}"
    );
    assert_eq!(log.connections(), 1);

    // The flow lasts as long as the relayed connection, not just its handshake: a front
    // end that counts open flows would otherwise show a live WebSocket as closed.
    tokio::time::sleep(ORIGIN_IDLE).await;
    assert!(
        !f.outcome.is_finished(),
        "the flow reported itself finished while its upgraded connection was still open"
    );
    drop(tcp);
    let outcomes = within("the flow", f.outcome).await.unwrap();
    let o = outcomes[0].as_ref().expect("the flow completed");
    assert_eq!(o.requests, 1);
}

#[tokio::test]
async fn a_101_to_a_request_that_asked_for_no_upgrade_is_still_refused() {
    // An origin that switches protocols on a request that did not ask it to leaves the
    // client with nothing to join the origin's socket to: hyper only hands over a client
    // connection that asked for an upgrade. Passing the 101 back would open a socket that
    // never carries anything, so this one is still refused, and recorded as refused.
    let (origin_port, _log) = origin(WEBSOCKET_101.to_vec());
    let cfg = CaptureCfg {
        full: true,
        ..CaptureCfg::default()
    };
    let mut f = front(origin_port, cfg, 1).await;

    let (status, headers, body) =
        plain_request_full(f.port, get("/socket", &format!("127.0.0.1:{origin_port}"))).await;
    assert_eq!(
        status, 501,
        "the refusal has to be ours, not something that looks like the origin's"
    );
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("crossfyre"),
        "the message has to name whose answer this is, or it reads as the target's: {text}"
    );
    assert!(
        text.contains("upgrade") && text.contains("websocket"),
        "and name what was refused, including which protocol: {text}"
    );
    assert!(
        headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-crossfyre-proxy-error")),
        "and be labelled as the proxy's own answer, got: {headers:?}"
    );

    let ev = f.events.recv().await.expect("an event");
    assert_eq!(
        ev.status,
        Some(501),
        "the history must not show a 101 that never became a tunnel"
    );
}

/// What a refused switch is checked for: our 501 on the client's connection, a record
/// that says 501, and a request written behind the handshake held like any other rather
/// than carried straight to the origin.
async fn assert_switch_refused(handshake: &str, reply: &[u8]) {
    let (origin_port, _log) = upgrading_origin(reply.to_vec());
    let kept = Arc::new(KeptExchanges::default());
    let (cfg, held) = gated(InterceptDecision::Forward);
    let cfg = CaptureCfg {
        sink: Some(kept.clone()),
        ..cfg
    };
    let mut f = front(origin_port, cfg, 1).await;

    let mut s = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    s.write_all(handshake.as_bytes()).await.unwrap();
    let (status, _) = read_head(&mut s).await;
    let answer = String::from_utf8_lossy(reply);
    assert_eq!(status, 501, "refused with our own answer, not:\n{answer}");
    let ev = within("the event", f.events.recv())
        .await
        .expect("an event");
    assert_eq!(ev.status, Some(501), "the history shows the refusal");
    assert_eq!(
        kept.0.lock().unwrap()[0].status,
        501,
        "the store shows the refusal, not a 101"
    );

    // Joined sockets would carry this to the origin with nobody asked, and the echoing
    // origin would send it straight back.
    let behind = b"POST /behind HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n";
    s.write_all(behind).await.unwrap();
    s.flush().await.unwrap();
    let back = read_until_quiet(&mut s, CLIENT_IDLE).await;
    assert!(
        !String::from_utf8_lossy(&back).contains("POST /behind"),
        "a request behind the refused switch was relayed to the origin and echoed"
    );
    assert_eq!(
        held.lock().unwrap().last().map(String::as_str),
        Some("POST http://x/behind"),
        "a request behind the refused switch is held like any other"
    );
}

/// A handshake offering `upgrade`, with the headers a WebSocket or an h2c client sends.
fn upgrade_request(upgrade: &str) -> String {
    format!(
        "GET /socket HTTP/1.1\r\nHost: x\r\nUpgrade: {upgrade}\r\n\
         Connection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
}

#[tokio::test]
async fn an_h2c_upgrade_is_refused_and_a_request_behind_it_is_held() {
    let reply = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    assert_switch_refused(&upgrade_request("h2c"), reply).await;
}

#[tokio::test]
async fn an_h2c_request_answered_by_a_websocket_101_is_refused() {
    assert_switch_refused(&upgrade_request("h2c"), WEBSOCKET_101).await;
}

#[tokio::test]
async fn a_request_for_a_protocol_that_only_contains_websocket_is_refused() {
    assert_switch_refused(&upgrade_request("not-websocket"), WEBSOCKET_101).await;
}

#[tokio::test]
async fn an_upgrade_that_connection_does_not_name_is_refused() {
    // `Upgrade` counts only when `Connection` has `upgrade` as a whole token. hyper hands
    // over the client's connection for either of these, so the refusal has to be ours.
    for connection in ["HTTP2-Settings", "not-upgrade, HTTP2-Settings"] {
        let handshake = upgrade_request("websocket").replace(
            "Connection: Upgrade, HTTP2-Settings",
            &format!("Connection: {connection}"),
        );
        assert_switch_refused(&handshake, WEBSOCKET_101).await;
    }
}

#[tokio::test]
async fn a_websocket_request_answered_by_a_101_for_another_protocol_is_refused() {
    let reply = String::from_utf8_lossy(WEBSOCKET_101)
        .replace("Upgrade: websocket", "Upgrade: not-websocket");
    assert_switch_refused(&upgrade_request("websocket"), reply.as_bytes()).await;
}

#[tokio::test]
async fn a_101_that_names_another_protocol_beside_websocket_is_refused() {
    // A 101 lists what the connection now speaks, so neither of these is a plain
    // WebSocket. The client offers both, which it may.
    for named in [
        "Upgrade: h2c, websocket",
        "Upgrade: websocket\r\nUpgrade: h2c",
    ] {
        let reply = String::from_utf8_lossy(WEBSOCKET_101).replace("Upgrade: websocket", named);
        assert_switch_refused(&upgrade_request("h2c, websocket"), reply.as_bytes()).await;
    }
}

#[tokio::test]
async fn a_chunked_response_is_reassembled_for_the_client_and_the_event() {
    let reply = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n1\r\n-\r\n5\r\nworld\r\n0\r\n\r\n";
    let (op, _olog) = origin(reply.as_bytes().to_vec());
    let cfg = CaptureCfg {
        full: true,
        ..Default::default()
    };
    let mut f = front(op, cfg, 1).await;

    let (status, body) = plain_request(f.port, get("/chunked", "origin.test")).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"hello-world", "the chunks arrive reassembled");

    let ev = within("the event", f.events.recv())
        .await
        .expect("an event");
    assert_eq!(
        ev.resp_body.as_deref(),
        Some("hello-world"),
        "full capture records the reassembled body, not the chunk framing"
    );
}

#[tokio::test]
async fn a_chunked_request_body_reaches_the_origin_whole() {
    let (op, olog) = origin(ok_response("got-it"));
    let cfg = CaptureCfg {
        full: true,
        ..Default::default()
    };
    let mut f = front(op, cfg, 1).await;

    // Written as raw bytes rather than handed to a client library, so the chunk framing
    // under test is the framing on the wire. `c` and `9` are the two pieces, 21 bytes in
    // total, split so the field names straddle the boundary: a proxy that reads only the
    // first chunk sees `{"user":"a",` and would find one field name instead of two.
    let wire = "POST /submit HTTP/1.1\r\nHost: origin.test\r\n\
                Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n\
                c\r\n{\"user\":\"a\",\r\n9\r\n\"pw\":\"b\"}\r\n0\r\n\r\n";
    let mut tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    tcp.write_all(wire.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();
    let raw = read_reply(&mut tcp).await;
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "the chunked request was accepted, got:\n{text}"
    );

    let seen = String::from_utf8_lossy(&olog.first()).to_string();
    assert!(
        seen.contains(r#"{"user":"a","pw":"b"}"#),
        "the origin received the whole body in one piece, got:\n{seen}"
    );
    // One chunk of 0x15, where the client sent two. The body is buffered before it is
    // forwarded, so the origin sees the proxy's framing rather than a relay of the
    // client's. The `Transfer-Encoding` header is carried over and the re-framing agrees
    // with it, which is what makes this consistent rather than merely working.
    assert!(
        seen.contains("15\r\n{\"user\":\"a\",\"pw\":\"b\"}\r\n0\r\n\r\n"),
        "the two client chunks were coalesced into one, got:\n{seen}"
    );

    let ev = within("the event", f.events.recv())
        .await
        .expect("an event");
    assert!(
        ev.body_params.contains(&"user".to_string()) && ev.body_params.contains(&"pw".to_string()),
        "field names are read off the reassembled body"
    );
}

// ---------------------------------------------------------------------------
// 4. The three intercept decisions
// ---------------------------------------------------------------------------

struct FixedGate {
    decision: InterceptDecision,
    seen: Arc<Mutex<Vec<String>>>,
}

impl InterceptGate for FixedGate {
    fn decide<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        _headers: &'a [(String, String)],
        _body: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = InterceptDecision> + Send + 'a>> {
        self.seen.lock().unwrap().push(format!("{method} {url}"));
        let d = self.decision.clone();
        Box::pin(async move { d })
    }
}

fn gated(decision: InterceptDecision) -> (CaptureCfg, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let cfg = CaptureCfg {
        full: true,
        gate: Some(Arc::new(FixedGate {
            decision,
            seen: seen.clone(),
        })),
        ..Default::default()
    };
    (cfg, seen)
}

#[tokio::test]
async fn a_gate_that_forwards_changes_nothing() {
    let (op, olog) = origin(ok_response("forwarded"));
    let (cfg, seen) = gated(InterceptDecision::Forward);
    let f = front(op, cfg, 1).await;

    let (status, body) = plain_request(f.port, get("/gated", "origin.test")).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"forwarded");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        ["GET http://origin.test/gated"],
        "the gate saw the request, with the full URL and not the redacted one"
    );
    let got = String::from_utf8_lossy(&olog.first()).to_string();
    assert!(got.starts_with("GET /gated "), "got:\n{got}");
}

#[tokio::test]
async fn a_gate_that_modifies_replaces_what_the_origin_sees() {
    let (op, olog) = origin(ok_response("edited"));
    let (cfg, _seen) = gated(InterceptDecision::ForwardModified(EditedRequest {
        method: "PUT".into(),
        path: "/edited?by=operator".into(),
        headers: vec![
            ("host".into(), "origin.test".into()),
            ("x-added-by".into(), "interceptor".into()),
        ],
        body: b"operator-chose-this".to_vec(),
    }));
    let f = front(op, cfg, 1).await;

    let (status, _body) = plain_request(
        f.port,
        Request::builder()
            .method("GET")
            .uri("/original")
            .header("host", "origin.test")
            .body(Full::new(Bytes::from_static(b"client-sent-this")))
            .unwrap(),
    )
    .await;
    assert_eq!(status, 200);

    let got = String::from_utf8_lossy(&olog.first()).to_string();
    assert!(
        got.starts_with("PUT /edited?by=operator "),
        "the edited request line is what left, got:\n{got}"
    );
    assert!(got.to_ascii_lowercase().contains("x-added-by: interceptor"));
    assert!(got.ends_with("operator-chose-this"), "got:\n{got}");
    assert!(
        !got.contains("client-sent-this") && !got.contains("/original"),
        "nothing of the original request reached the origin, got:\n{got}"
    );
}

#[tokio::test]
async fn a_gate_that_drops_answers_403_and_never_dials_the_origin() {
    let (op, olog) = origin(ok_response("should-never-be-sent"));
    let (cfg, seen) = gated(InterceptDecision::Drop);
    let mut f = front(op, cfg, 1).await;

    let (status, body) = plain_request(f.port, get("/dropped", "origin.test")).await;
    assert_eq!(status, 403);
    assert_eq!(&body[..], b"dropped by interceptor");
    assert_eq!(seen.lock().unwrap().len(), 1, "the gate was consulted");
    assert_eq!(
        olog.connections(),
        0,
        "a dropped request must not reach the origin at all, which is the whole promise"
    );
    assert!(
        f.events.try_recv().is_err(),
        "a dropped request is not an exchange and emits no event"
    );
}

// ---------------------------------------------------------------------------
// 5. A body larger than any internal buffer
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_three_megabyte_response_survives_byte_for_byte() {
    // Not random: a repeating pattern makes a truncation or a doubled buffer visible in
    // the failure message rather than as "3145728 != 3145727".
    let body: Vec<u8> = (0..3 * 1024 * 1024)
        .map(|i| b'a' + (i % 26) as u8)
        .collect();
    let mut reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend_from_slice(&body);

    let (op, _olog) = origin(reply);
    let cfg = CaptureCfg {
        full: true,
        ..Default::default()
    };
    let mut f = front(op, cfg, 1).await;

    let (status, got) = plain_request(f.port, get("/big", "origin.test")).await;
    assert_eq!(status, 200);
    assert_eq!(got.len(), body.len(), "length survived");
    assert_eq!(&got[..], &body[..], "contents survived");

    let ev = within("the event", f.events.recv())
        .await
        .expect("an event");
    assert_eq!(
        ev.resp_body.as_ref().map(|b| b.len()),
        Some(body.len()),
        "full capture recorded the whole body rather than a prefix"
    );
}

// ---------------------------------------------------------------------------
// 6. An origin that goes away mid-body
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_origin_that_stops_mid_body_is_reported_rather_than_hidden() {
    // Declares 4096 bytes, sends 16, closes. The failure this guards against is the proxy
    // waiting for the rest forever, which on a desktop looks like a frozen tab.
    //
    // This used to answer 502 and emit no event, because the whole body was collected
    // before anything went to the client, so a body that stopped early could still be
    // turned into a clean error. Responses stream now, and once `200 OK` has gone out it
    // cannot be retracted: the client sees a response that ends early, which is what
    // actually happened.
    //
    // The better half of the change is the record. A target that declares 4096 and sends
    // 16 is doing something worth knowing about, and the old path threw that away: no
    // event, nothing in the history, nothing to notice. Now the exchange is recorded with
    // what arrived.
    let mut reply = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n".to_vec();
    reply.extend_from_slice(b"only-sixteen-byt");
    let (op, olog) = origin(reply);
    let cfg = CaptureCfg {
        full: true,
        ..CaptureCfg::default()
    };
    let mut f = front(op, cfg, 1).await;

    // Raw, because a client library treats an early close as an error on the whole
    // exchange and this test is about what reached the wire.
    let mut tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    tcp.write_all(b"GET /truncated HTTP/1.1\r\nHost: origin.test\r\n\r\n")
        .await
        .unwrap();
    tcp.flush().await.unwrap();
    // The real assertion: this returns. Before any of this existed it hung forever.
    let raw = within(
        "the truncated reply",
        read_until_quiet(&mut tcp, CLIENT_IDLE),
    )
    .await;
    let text = String::from_utf8_lossy(&raw).to_string();

    assert!(
        text.starts_with("HTTP/1.1 200"),
        "the status line went out before the body stopped, and cannot be taken back: {text}"
    );
    assert!(
        text.contains("only-sixteen-byt"),
        "what did arrive reached the client: {text}"
    );
    assert_eq!(olog.connections(), 1);

    // And it is in the history, which is the part that used to be silently missing.
    let ev = within("the event for a partial transfer", f.events.recv())
        .await
        .expect("a partial transfer is still an exchange");
    assert_eq!(ev.status, Some(200));
    assert_eq!(
        ev.resp_body.as_deref(),
        Some("only-sixteen-byt"),
        "the record says what actually arrived, not what was promised"
    );
}

// ---------------------------------------------------------------------------
// 7. Pipelining
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_pipelined_requests_are_both_served_in_order() {
    let (op, olog) = origin(ok_response("pipelined"));
    let mut f = front(op, CaptureCfg::default(), 1).await;

    // Both requests in one write, before either response is read. A proxy that reads one
    // request and discards the rest of the buffer answers the first and stalls the second.
    let mut tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    let both = "GET /first HTTP/1.1\r\nHost: origin.test\r\n\r\n\
                GET /second HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n";
    tcp.write_all(both.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();

    let raw = read_reply(&mut tcp).await;
    let text = String::from_utf8_lossy(&raw).to_string();
    assert_eq!(
        text.matches("HTTP/1.1 200 OK").count(),
        2,
        "both pipelined requests were answered, got:\n{text}"
    );
    assert_eq!(
        olog.connections(),
        2,
        "each forwarded request dials its own upstream connection"
    );

    let a = within("the first event", f.events.recv())
        .await
        .expect("event 1");
    let b = within("the second event", f.events.recv())
        .await
        .expect("event 2");
    assert_eq!(
        [a.url.as_str(), b.url.as_str()],
        ["http://origin.test/first", "http://origin.test/second"],
        "events are emitted in the order the requests arrived"
    );
}

// ---------------------------------------------------------------------------
// 8. An upstream that answers with HTTP/2
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_upstream_that_answers_with_http2_is_reported_not_hung() {
    // We offer HTTP/1.1 and never negotiate h2, so an origin that replies with an h2
    // preface is misconfigured or doing prior-knowledge h2. Either way the only two
    // acceptable outcomes are a quick error to the client or nothing at all; what must not
    // happen is the client waiting on a response that will never parse.
    let mut reply = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    // An empty SETTINGS frame: length 0, type 0x04, no flags, stream 0.
    reply.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let (op, olog) = origin(reply);
    let mut f = front(op, CaptureCfg::default(), 1).await;

    let (status, _body) = plain_request(f.port, get("/h2-upstream", "origin.test")).await;
    assert_eq!(
        status, 502,
        "an unparseable upstream reply becomes a 502 rather than a stalled request"
    );
    assert_eq!(olog.connections(), 1);
    assert!(f.events.try_recv().is_err());
}

/// An operator who edits a body by hand and leaves the original `Content-Length` behind.
/// This is not a hypothetical: it is what happens every time someone changes a value in an
/// intercept pane, and the header is the one field nobody remembers to recount.
///
/// The edited path forwards `ed.headers` verbatim, so whatever is asserted here is the
/// contract the intercept UI has to meet. Measured before the fix: hyper honours an
/// explicit `Content-Length` by truncating the body to it, so a 25-byte edit behind a
/// stale `content-length: 5` left as five bytes. Not a smuggling primitive, since the
/// remainder is dropped rather than sent, and the connection is new per request. Worse in
/// one way: the request is well formed, the origin answers it, and the operator reads that
/// answer as evidence about the body they typed.
#[tokio::test]
async fn an_edited_body_is_forwarded_with_a_length_that_matches_it() {
    let (op, olog) = origin(ok_response("edited"));
    let body = b"operator-made-this-longer".to_vec();
    let (cfg, _seen) = gated(InterceptDecision::ForwardModified(EditedRequest {
        method: "POST".into(),
        path: "/edited".into(),
        headers: vec![
            ("host".into(), "origin.test".into()),
            // Stale on purpose: the original body was 5 bytes, the new one is 25.
            ("content-length".into(), "5".into()),
        ],
        body: body.clone(),
    }));
    let f = front(op, cfg, 1).await;

    let (status, _) = plain_request(
        f.port,
        Request::builder()
            .method("POST")
            .uri("/original")
            .header("host", "origin.test")
            .body(Full::new(Bytes::from_static(b"short")))
            .unwrap(),
    )
    .await;
    assert_eq!(status, 200);

    let seen = String::from_utf8_lossy(&olog.first()).to_string();
    assert_eq!(
        declared_length(&seen),
        body.len(),
        "the forwarded length describes the forwarded body, got:\n{seen}"
    );
    assert!(
        seen.ends_with(&String::from_utf8_lossy(&body).to_string()),
        "the whole edited body arrived, got:\n{seen}"
    );
}

/// The other direction of the same mistake: a stale length LARGER than the edited body.
/// On the wire that is `content-length: 4096` followed by four bytes, which leaves a real
/// origin waiting for 4092 more until its own read timeout.
///
/// The origin in this file is deliberately lenient and answers once the request stops
/// arriving, so what this asserts is the wire and not how any particular server reacts to
/// it. The assertion is the declared length, for that reason.
#[tokio::test]
async fn an_edited_body_shorter_than_the_stale_length_still_arrives() {
    let (op, olog) = origin(ok_response("edited"));
    let body = b"tiny".to_vec();
    let (cfg, _seen) = gated(InterceptDecision::ForwardModified(EditedRequest {
        method: "POST".into(),
        path: "/edited".into(),
        headers: vec![
            ("host".into(), "origin.test".into()),
            ("content-length".into(), "4096".into()),
        ],
        body: body.clone(),
    }));
    let f = front(op, cfg, 1).await;

    let (status, _) = plain_request(
        f.port,
        Request::builder()
            .method("POST")
            .uri("/original")
            .header("host", "origin.test")
            .body(Full::new(Bytes::from_static(b"x")))
            .unwrap(),
    )
    .await;
    assert_eq!(status, 200, "the exchange completed rather than stalling");

    let seen = String::from_utf8_lossy(&olog.first()).to_string();
    assert_eq!(
        declared_length(&seen),
        body.len(),
        "the forwarded length is the body's, not the operator's leftover, got:\n{seen}"
    );
    assert!(seen.ends_with("tiny"), "got:\n{seen}");
}

/// A gate that parks for `delay` before answering, which is what a GUI gate does: it waits
/// for a human. Appendix B of the desktop plan lists "can `serve_mitm_flow` be driven with
/// a gate that resolves from a GUI without deadlocking the flow" as a claim read off the
/// code once and never run. This is that claim, run.
struct SlowGate {
    delay: Duration,
}

impl InterceptGate for SlowGate {
    fn decide<'a>(
        &'a self,
        _method: &'a str,
        _url: &'a str,
        _headers: &'a [(String, String)],
        _body: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = InterceptDecision> + Send + 'a>> {
        let delay = self.delay;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            InterceptDecision::Forward
        })
    }
}

#[tokio::test]
async fn a_flow_parked_on_the_gate_does_not_hold_up_another_flow() {
    // The desktop case this stands in for: two tabs load at once, the operator is staring
    // at the first request in an intercept pane, and the second request must still be
    // able to reach its own pane rather than queueing behind a decision nobody has made.
    const PARK: Duration = Duration::from_millis(600);
    let (op, olog) = origin(ok_response("concurrent"));
    let cfg = CaptureCfg {
        full: false,
        gate: Some(Arc::new(SlowGate { delay: PARK })),
        ..Default::default()
    };
    let f = front(op, cfg, 2).await;

    let started = std::time::Instant::now();
    let (a, b) = tokio::join!(
        plain_request(f.port, get("/tab-one", "origin.test")),
        plain_request(f.port, get("/tab-two", "origin.test")),
    );
    let elapsed = started.elapsed();

    assert_eq!((a.0, b.0), (200, 200), "both flows completed");
    assert_eq!(olog.connections(), 2);
    // Serialised, this is two parks back to back. The threshold sits between one and two
    // so it fails on serialisation rather than on a slow machine.
    assert!(
        elapsed < PARK * 2,
        "the two flows overlapped: {elapsed:?} against a {PARK:?} park each, so a flow \
         waiting on the gate blocked the other one"
    );
}

/// An origin whose certificate no public CA signed, with the default settings.
///
/// Decided 2026-10-03: refusing stays the DEFAULT, and an operator opts in per project.
/// So this is no longer a placeholder for an undecided question, it is the default half of
/// a deliberate pair, and the opt-in half is the test after it. Both matter. A default
/// that silently accepted anything would make the proxy a machine-in-the-middle that
/// cannot tell an attacker from the origin, and a default that refused with no way out
/// would leave the tool unusable against the corporate-CA internal applications that are
/// a large share of what it is for.
#[tokio::test]
async fn by_default_an_origin_with_a_private_ca_is_refused() {
    let (origin_port, reached) = self_signed_origin(ok_response("internal-app")).await;

    let mut f = front(origin_port, CaptureCfg::default(), 1).await;
    let (status, _) = tls_request_through(&mut f, "/x").await;
    assert_eq!(
        status, 502,
        "the default upstream leg refuses a certificate no public CA signed"
    );
    assert_eq!(
        reached.load(Ordering::Relaxed),
        0,
        "the refusal is at our end: the origin never completed a handshake"
    );

    let outcomes = within("the flow", f.outcome).await.unwrap();
    let o = outcomes[0].as_ref().expect("the flow completed");
    assert!(o.tls);
    assert_eq!(o.requests, 1);
    assert!(f.events.try_recv().is_err(), "no exchange, so no event");
}

#[tokio::test]
async fn with_the_project_setting_on_a_private_ca_origin_is_captured() {
    // The other half. An internal application behind a corporate CA is the case this
    // exists for, and the oracle is that the origin COMPLETES a handshake, which it never
    // does under the default.
    let (origin_port, reached) = self_signed_origin(ok_response("internal-app")).await;
    let cfg = CaptureCfg {
        full: true,
        trust_any_upstream_cert: true,
        ..Default::default()
    };
    let mut f = front(origin_port, cfg, 1).await;

    let (status, body) = tls_request_through(&mut f, "/internal").await;
    assert_eq!(status, 200, "the exchange completed through the private CA");
    assert_eq!(&body[..], b"internal-app");
    assert_eq!(
        reached.load(Ordering::Relaxed),
        1,
        "the origin completed a TLS handshake, which is the whole difference"
    );

    let ev = within("the event", f.events.recv())
        .await
        .expect("an event");
    assert_eq!(ev.status, Some(200));
    assert_eq!(ev.resp_body.as_deref(), Some("internal-app"));
}

/// A TLS acceptor presenting a self-signed leaf for `origin.test`, the way an internal
/// service does.
fn self_signed_acceptor() -> tokio_rustls::TlsAcceptor {
    cfx_capture::install_default_crypto_provider();
    let leaf_key = rcgen::KeyPair::generate().expect("key");
    let mut params =
        rcgen::CertificateParams::new(vec!["origin.test".to_string()]).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "origin.test");
    let leaf = params.self_signed(&leaf_key).expect("self-signed leaf");
    let certs = vec![rustls::pki_types::CertificateDer::from(leaf.der().to_vec())];
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
    let server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg))
}

/// A TLS origin presenting its own self-signed leaf, the way an internal service does.
/// Returns its port and a counter of handshakes it completed.
async fn self_signed_origin(reply: Vec<u8>) -> (u16, Arc<AtomicUsize>) {
    let acceptor = self_signed_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let reached = Arc::new(AtomicUsize::new(0));
    let reached2 = reached.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let reached = reached2.clone();
            let reply = reply.clone();
            tokio::spawn(async move {
                // A completed handshake means the proxy accepted the certificate.
                if let Ok(mut tls) = acceptor.accept(sock).await {
                    reached.fetch_add(1, Ordering::Relaxed);
                    let _ = read_until_quiet(&mut tls, ORIGIN_IDLE).await;
                    let _ = tls.write_all(&reply).await;
                    let _ = tls.flush().await;
                }
            });
        }
    });
    (port, reached)
}

/// A TLS client leg to `f` that trusts its session CA, connected and handshaken.
async fn tls_client(f: &Front) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut f.ca.pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut ccfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(ccfg));
    let tcp = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("origin.test").unwrap();
    within("the client handshake", connector.connect(name, tcp))
        .await
        .expect("the client leg is ours and always succeeds")
}

/// One request over a real TLS client leg that trusts the session CA, returning
/// (status, body). The client half is always ours, so it succeeds either way; what the
/// tests differ on is whether the FORWARD leg does.
async fn tls_request_through(f: &mut Front, path: &str) -> (u16, bytes::Bytes) {
    let tls = tls_client(f).await;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = within("the request", sender.send_request(get(path, "origin.test")))
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    // Hyper keeps the connection alive, so the flow serves until the client hangs up.
    drop(sender);
    (status, body)
}

#[tokio::test]
async fn a_websocket_upgrade_is_relayed_over_tls_on_both_legs() {
    // The same relay with TLS on both legs, which is where every real WebSocket an
    // operator meets lives: the client's leg is ours, terminated with the session CA, and
    // the origin's is a private CA reached with the project setting on. The upgraded
    // connection is the TLS stream on each side, so the frames are decrypted and
    // re-encrypted on the way through, as the requests before them were.
    let acceptor = self_signed_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = listener.local_addr().unwrap().port();
    let log = Arc::new(OriginLog::default());
    let log2 = log.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let log = log2.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(sock).await {
                    log.connections.fetch_add(1, Ordering::Relaxed);
                    answer_upgrade_then_echo(tls, WEBSOCKET_101.to_vec(), log).await;
                }
            });
        }
    });

    let kept = Arc::new(KeptExchanges::default());
    let cfg = CaptureCfg {
        full: true,
        trust_any_upstream_cert: true,
        sink: Some(kept.clone()),
        ..Default::default()
    };
    let mut f = front(origin_port, cfg, 1).await;

    let mut tls = tls_client(&f).await;
    assert_relayed(&mut tls, &mut f, &kept, "origin.test").await;
    assert_eq!(
        log.connections(),
        1,
        "the origin completed one TLS handshake"
    );

    drop(tls);
    let outcomes = within("the flow", f.outcome).await.unwrap();
    let o = outcomes[0].as_ref().expect("the flow completed");
    assert!(o.tls);
    assert_eq!(o.requests, 1);
}

// ---------------------------------------------------------------------------
// The in-process gate, driven through a real flow
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_request_held_by_the_local_gate_can_be_edited_and_released() {
    // The workbench path: a request parks, the operator sees it, changes the body, and
    // forwards. Worth driving through the proxy rather than only through the gate, because
    // what the origin receives is the part that matters and only this can see it.
    let (op, olog) = origin(ok_response("edited-through"));
    let gate = Arc::new(cfx_capture::LocalGate::new());
    let cfg = CaptureCfg {
        full: true,
        gate: Some(gate.clone()),
        ..Default::default()
    };
    let f = front(op, cfg, 1).await;
    let port = f.port;

    // Sent on its own task, because it will not come back until the gate is answered.
    let request = tokio::spawn(async move {
        plain_request(
            port,
            Request::builder()
                .method("POST")
                .uri("/original")
                .header("host", "origin.test")
                .body(Full::new(Bytes::from_static(b"what the client sent")))
                .unwrap(),
        )
        .await
    });

    // What a UI does instead of polling.
    within("the arrival signal", gate.arrival()).await;
    let waiting = gate.pending();
    assert_eq!(waiting.len(), 1, "exactly one request is held");
    assert_eq!(waiting[0].method, "POST");
    assert_eq!(waiting[0].url, "http://origin.test/original");
    assert_eq!(waiting[0].body, b"what the client sent");
    assert_eq!(
        olog.connections(),
        0,
        "and nothing has reached the origin yet"
    );

    assert!(gate.resolve(
        waiting[0].id,
        InterceptDecision::ForwardModified(EditedRequest {
            method: "PUT".into(),
            path: "/edited".into(),
            headers: vec![("host".into(), "origin.test".into())],
            body: b"what the operator sent instead".to_vec(),
        })
    ));

    let (status, body) = within("the response", request).await.expect("no panic");
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"edited-through");

    let seen = String::from_utf8_lossy(&olog.first()).to_string();
    assert!(seen.starts_with("PUT /edited "), "got:\n{seen}");
    assert!(
        seen.ends_with("what the operator sent instead"),
        "got:\n{seen}"
    );
    assert!(
        !seen.contains("what the client sent"),
        "the original body did not also go out, got:\n{seen}"
    );
    // The length describes the edited body, which is the fix the earlier tests pin. Here
    // it is reached through the gate a real operator would use rather than a stub.
    assert_eq!(
        declared_length(&seen),
        "what the operator sent instead".len()
    );
}

#[tokio::test]
async fn a_request_dropped_at_the_local_gate_never_reaches_the_origin() {
    let (op, olog) = origin(ok_response("should-never-be-sent"));
    let gate = Arc::new(cfx_capture::LocalGate::new());
    let cfg = CaptureCfg {
        gate: Some(gate.clone()),
        ..Default::default()
    };
    let f = front(op, cfg, 1).await;
    let port = f.port;

    let request =
        tokio::spawn(async move { plain_request(port, get("/dropped", "origin.test")).await });
    within("the arrival signal", gate.arrival()).await;
    let id = gate.pending()[0].id;
    assert!(gate.resolve(id, InterceptDecision::Drop));

    let (status, body) = within("the response", request).await.expect("no panic");
    assert_eq!(status, 403);
    assert_eq!(&body[..], b"dropped by interceptor");
    assert_eq!(
        olog.connections(),
        0,
        "the whole promise of Drop: the origin was never dialled"
    );
}

#[tokio::test]
async fn the_trace_event_describes_the_request_that_was_actually_sent() {
    // The event feeds the asset graph. Built from the request as it ARRIVED, an edited
    // request is filed against the operation it was retargeted away from, so the graph
    // records an endpoint nobody called and misses the one somebody did.
    let (op, olog) = origin(ok_response("edited-through"));
    let (cfg, _seen) = gated(InterceptDecision::ForwardModified(EditedRequest {
        method: "PUT".into(),
        path: "/retargeted?to=here".into(),
        headers: vec![("host".into(), "elsewhere.test".into())],
        body: b"operator body".to_vec(),
    }));
    let mut f = front(op, cfg, 1).await;

    let (status, _) = plain_request(
        f.port,
        Request::builder()
            .method("GET")
            .uri("/original?from=there")
            .header("host", "origin.test")
            .body(Full::new(Bytes::from_static(b"client body")))
            .unwrap(),
    )
    .await;
    assert_eq!(status, 200);

    let ev = within("the event", f.events.recv())
        .await
        .expect("an event");
    assert_eq!(
        ev.method, "PUT",
        "the method that went, not the one that came"
    );
    assert_eq!(
        ev.url, "http://elsewhere.test/retargeted?to=",
        "the path and host that went, with the query value redacted as always"
    );
    assert_eq!(
        ev.full_url.as_deref(),
        Some("http://elsewhere.test/retargeted?to=here"),
        "and full capture agrees with it"
    );
    assert_eq!(
        ev.req_body.as_deref(),
        Some("operator body"),
        "the body that went"
    );

    // And the origin really did receive that request, so the event is not describing
    // something that never happened either.
    let seen = String::from_utf8_lossy(&olog.first()).to_string();
    assert!(seen.starts_with("PUT /retargeted?to=here "), "got:\n{seen}");
}
