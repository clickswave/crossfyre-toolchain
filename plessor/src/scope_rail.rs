//! Every engine that takes an endpoint list keeps to the scan's scope.
//!
//! The injection pass checked each endpoint's host against the target and the
//! operator's scope list before sending anything at it. Structure fuzzing,
//! request-shape discovery and authorization testing take the same kind of list
//! and checked nothing, so an endpoint on another host was tested as readily as
//! one on the target. The platform builds those lists from recorded operations,
//! and a recording can hold a host the operator never named. A recorded flow is
//! such a list too, in an order.
//!
//! Two listeners: the target, and one reachable under a different host name that
//! is not on any scope list. Each engine is handed one endpoint on each. Nothing
//! may arrive at the second, and something must arrive at the first, so the test
//! cannot pass on an engine that has stopped sending anything.

use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// A listener that answers every request with a small JSON object and counts them.
async fn counting(bind: &str) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(bind).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let seen = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            seen.fetch_add(1, Ordering::SeqCst);
                            let body = br#"{"ok":true,"id":1,"role":"user","email":"a@b.test"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                 Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            if sock.write_all(resp.as_bytes()).await.is_err()
                                || sock.write_all(body).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, seen)
}

/// (requests at the target, requests at the off-scope host) for one engine run.
async fn split<F, Fut>(run: F) -> (usize, usize)
where
    F: FnOnce(String, String, mpsc::UnboundedSender<serde_json::Value>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (tport, tseen) = counting("127.0.0.1:0").await;
    let (oport, oseen) = counting("127.0.0.1:0").await;
    // Same machine, different name: 127.0.0.1 is the target, localhost is not.
    let target = format!("http://127.0.0.1:{tport}");
    let other = format!("http://localhost:{oport}");
    let (tx, mut rx) = mpsc::unbounded_channel();
    run(target, other, tx).await;
    while rx.try_recv().is_ok() {}
    (tseen.load(Ordering::SeqCst), oseen.load(Ordering::SeqCst))
}

fn typed(base: &str) -> serde_json::Value {
    json!({
        "method": "POST",
        "url": format!("{base}/api/v1/profile"),
        "body": [{"name": "name", "value": "x"}, {"name": "age", "value": "3"}],
        "body_type": "json"
    })
}

async fn fuzz(target: String, other: String, tx: mpsc::UnboundedSender<serde_json::Value>) {
    let params = serde_json::from_value(json!({
        "target": target, "evasive": false, "timeout_ms": 2000,
        "endpoints": [typed(&target), typed(&other)],
    }))
    .expect("fuzz params");
    crate::fuzz::run(params, tx).await;
}

async fn discover(target: String, other: String, tx: mpsc::UnboundedSender<serde_json::Value>) {
    let ep = |b: &str| json!({"method": "POST", "url": format!("{b}/api/v1/profile"), "content_type": "json"});
    let params = serde_json::from_value(json!({
        "target": target, "evasive": false, "timeout_ms": 2000,
        "endpoints": [ep(&target), ep(&other)],
    }))
    .expect("discover params");
    crate::discover::run(params, tx).await;
}

async fn authz(target: String, other: String, tx: mpsc::UnboundedSender<serde_json::Value>) {
    let ep = |b: &str| json!({"method": "GET", "url": format!("{b}/api/v1/users/1")});
    let params = serde_json::from_value(json!({
        "target": target, "timeout_ms": 2000, "evasive": false,
        "endpoints": [ep(&target), ep(&other)],
        "identities": [
            {"role": "admin", "auth": {"headers": {"Authorization": "Bearer admin-token"}}},
            {"role": "user", "auth": {"headers": {"Authorization": "Bearer user-token"}}},
        ],
    }))
    .expect("authz params");
    crate::authz::run(params, tx).await;
}

/// A flow of `steps`, and of `other_steps` as a second user, and what the engine said of it.
async fn run_flow(
    target: &str,
    scope: serde_json::Value,
    steps: &[String],
    other_steps: &[String],
) -> Vec<String> {
    let recorded = |urls: &[String]| -> Vec<serde_json::Value> {
        urls.iter()
            .map(|url| json!({"method": "GET", "url": url, "status": 200}))
            .collect()
    };
    let mut params: crate::flow::FlowParams = serde_json::from_value(json!({
        "target": target, "scope": scope, "steps": recorded(steps),
        "other_steps": recorded(other_steps), "timeout_ms": 2000,
    }))
    .expect("flow params");
    params.egress = transport::Egress::Direct;
    let (tx, mut rx) = mpsc::unbounded_channel();
    crate::flow::run(params, tx).await;
    let mut said = Vec::new();
    while let Ok(event) = rx.try_recv() {
        said.extend(event["message"].as_str().map(str::to_string));
    }
    said
}

/// A recorded flow with a step at a host neither the target nor on the scope list is not
/// run at all, whichever user's recording the step is in, and says which host. With the
/// host on the list, every step is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_flow_with_a_step_outside_the_scope_is_not_run() {
    let (tport, tseen) = counting("127.0.0.1:0").await;
    let (oport, oseen) = counting("127.0.0.1:0").await;
    let target = format!("http://127.0.0.1:{tport}");
    let other = format!("http://localhost:{oport}");
    let steps = [format!("{target}/a"), format!("{other}/pay")];
    let on_target = [format!("{target}/a"), format!("{target}/pay")];
    for (first, second) in [(&steps, &[][..]), (&on_target, &steps[..])] {
        // A caller with no scope list sends null, which reads as an empty one.
        let said = run_flow(&target, json!(null), first, second).await;
        assert_eq!(oseen.load(Ordering::SeqCst), 0, "{said:?}");
        assert_eq!(tseen.load(Ordering::SeqCst), 0, "{said:?}");
        assert!(
            said.iter()
                .any(|m| m.contains("UNTESTABLE") && m.contains(&other)),
            "{said:?}"
        );
    }

    let said = run_flow(&target, json!(["localhost"]), &steps, &[]).await;
    assert!(oseen.load(Ordering::SeqCst) > 0, "{said:?}");
    assert!(tseen.load(Ordering::SeqCst) > 0, "{said:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_engine_sends_anything_to_a_host_outside_the_scope() {
    let cases = vec![
        ("fuzz", split(fuzz).await),
        ("discover", split(discover).await),
        ("authz", split(authz).await),
    ];
    let leaked: Vec<String> = cases
        .iter()
        .filter(|(_, (_, off))| *off > 0)
        .map(|(name, (_, off))| format!("{name} sent {off} to the off-scope host"))
        .collect();
    assert!(leaked.is_empty(), "{}", leaked.join(", "));
    for (name, (on, _)) in &cases {
        // The open build's authorization engine is a stub that sends nothing at
        // all, so only its off-scope half means anything there.
        if *name == "authz" && !cfg!(authz_private) {
            continue;
        }
        assert!(
            *on > 0,
            "{name} sent nothing to the target either, so this proves nothing about it"
        );
    }
}

/// What a scan said became of each of its templates.
#[derive(Default)]
struct States(std::sync::Mutex<Vec<(String, crate::ledger::State)>>);

impl crate::ledger::Ledger for States {
    async fn plan(&self, _: &str, _: &[crate::ledger::Planned]) -> crate::ledger::Planning {
        Default::default()
    }

    async fn state(&self, id: &str, state: crate::ledger::State) {
        self.0.lock().expect("lock").push((id.to_string(), state));
    }
}

/// A template's requests go to the scan target's origin and nowhere else, however its path
/// is written, whichever sender carries it: a URL of its own, one that makes the target the
/// user of another host, and a payload pasted after the target's URL. The credential the
/// scan carries stays with it, and each template held back is named. Three spellings of the
/// target itself still arrive.
#[tokio::test(flavor = "multi_thread")]
async fn a_template_sends_only_to_the_scan_target() {
    let (tport, tseen) = counting("127.0.0.1:0").await;
    let (oport, oseen) = counting("127.0.0.1:0").await;
    let dir = std::env::temp_dir().join(format!("plessor-fence-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("templates folder");
    let mut leaving = Vec::new();
    let write = |id: String, path: &str, extra: &str| {
        let text = format!(
            "id: {id}\ninfo:\n  name: {id}\n  severity: info\nhttp:\n  - method: GET\n{extra}    \
             path:\n      - \"{path}\"\n    matchers:\n      - type: status\n        status:\n          \
             - 200\n"
        );
        std::fs::write(dir.join(format!("{id}.yaml")), text).expect("template");
        id
    };
    for (sender, raw) in [("client", ""), ("raw", "    unsafe: true\n")] {
        for (name, path) in [
            (
                "url",
                format!("http://localhost:{oport}/c?h={{{{Hostname}}}}"),
            ),
            ("userinfo", format!("{{{{BaseURL}}}}@localhost:{oport}/x")),
        ] {
            leaving.push(write(format!("leaves-{name}-{sender}"), &path, raw));
        }
        let payload = format!("{raw}    payloads:\n      p:\n        - \"@localhost:{oport}/y\"\n");
        leaving.push(write(
            format!("leaves-payload-{sender}"),
            "{{BaseURL}}{{p}}",
            &payload,
        ));
    }
    let staying = [
        write("stays-base".into(), "{{BaseURL}}/a", ""),
        write("stays-host".into(), "http://{{Hostname}}/b", ""),
        write("stays-path".into(), "/c", ""),
    ];
    let params: crate::engine::ScanParams = serde_json::from_value(json!({
        "target": format!("http://127.0.0.1:{tport}"),
        "templates_dir": dir.to_string_lossy(),
        "only": leaving.iter().chain(&staying).collect::<Vec<_>>(),
        "auth": {"cookies": "session=s3cret", "headers": {}},
        "evasive": false, "timeout_ms": 2000,
    }))
    .expect("scan params");
    let states = Arc::new(States::default());
    let (tx, mut rx) = mpsc::unbounded_channel();
    crate::engine::run(
        params,
        tx,
        Arc::clone(&states),
        Arc::new(crate::template::Pack::compiled()),
    )
    .await;
    let _ = std::fs::remove_dir_all(&dir);
    let mut events = Vec::new();
    while let Ok(event) = rx.try_recv() {
        events.push(event);
    }
    assert_eq!(oseen.load(Ordering::SeqCst), 0, "{events:?}");
    assert!(tseen.load(Ordering::SeqCst) > 0, "{events:?}");
    let mut found: Vec<&str> = events
        .iter()
        .filter(|e| e["type"] == "finding")
        .filter_map(|e| e["data"]["template"].as_str())
        .collect();
    found.sort_unstable();
    assert_eq!(found, staying, "{events:?}");
    for id in &leaving {
        let said = events.iter().filter(|e| {
            e["message"]
                .as_str()
                .is_some_and(|m| m.contains(&format!("template {id} ")))
        });
        assert_eq!(said.count(), 1, "{id}: {events:?}");
        // Nor is it kept as one that ran and found nothing.
        let kept = states.0.lock().expect("lock").clone();
        assert!(
            kept.contains(&(id.clone(), crate::ledger::State::Skipped)),
            "{kept:?}"
        );
    }
}

/// A listener that answers each connection once, closes it, and counts connections.
async fn answering_once() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

/// The smuggling probe opens its own sockets, reading the host out of the URL with
/// its own parser. Whatever URL the scope check let through, the probe has to dial
/// the host that check saw. Each URL below is admitted for the target's host and
/// also has another host name in it.
#[tokio::test(flavor = "multi_thread")]
async fn the_smuggling_probe_dials_only_the_host_the_scope_check_saw() {
    let (tport, tseen) = answering_once().await;
    let (oport, oseen) = answering_once().await;
    let target = format!("http://127.0.0.1:{tport}/");
    let route = crate::rawhttp::Route {
        egress: transport::Egress::Direct,
        block_internal: false,
        resolve: Vec::new(),
    };
    let none = crate::scope::Scope::default();
    for url in [
        format!("http://127.0.0.1:{tport}?@localhost:{oport}/x"),
        format!("http://127.0.0.1:{tport}#@localhost:{oport}/x"),
        format!("http://127.0.0.1:{tport}\\@localhost:{oport}/x"),
    ] {
        // The same order the injection pass uses: the fence, then the probe.
        if crate::inject::in_scope(&target, &url, &none) {
            let _ = crate::smuggle::probe(&url, &route).await;
        }
    }
    assert_eq!(
        oseen.load(Ordering::SeqCst),
        0,
        "the probe connected to a host the scope check never admitted"
    );
    assert!(
        tseen.load(Ordering::SeqCst) > 0,
        "the probe sent nothing to the target either, so this proves nothing"
    );
}
