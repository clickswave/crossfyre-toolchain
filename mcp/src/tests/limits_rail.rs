//! The brakes that do not depend on the model noticing it is in a loop.

use super::support::*;
use serde_json::json;

#[tokio::test]
async fn the_eleventh_call_in_a_burst_is_refused() {
    let t = scope(&["a.test".into()], "").calls(10, 60).build();
    let peer = FakePeer::new(Elicit::None);
    for _ in 0..10 {
        ok(&t.call(&peer, "get_scope", json!({})).await);
    }
    let r = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(reason(&r), "rate_limited");
    assert!(r.text.contains("retry_after_seconds"));
    assert_eq!(
        t.audit_lines().len(),
        11,
        "a refused call is still recorded"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_scans_are_capped() {
    let target = listener(Reply::ok("x")).await;
    let plessor = stub_engine(StubOpts {
        cancellable: true,
        hold: true,
        ..Default::default()
    })
    .await;
    let t = scope(
        &[format!("127.0.0.1:{}", target.port)],
        "max_concurrent_scans = 1",
    )
    .plessor(plessor.port)
    .build();
    let peer = FakePeer::new(Elicit::None);
    let args = json!({"url": format!("http://127.0.0.1:{}/?q=1", target.port)});
    let id = ok(&t.call(&peer, "test_injection", args.clone()).await)["scan_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        reason(&t.call(&peer, "test_injection", args.clone()).await),
        "scan_limit"
    );
    assert_eq!(plessor.ops().len(), 1);
    ok(&t.call(&peer, "cancel_scan", json!({"scan_id": id})).await);
    ok(&t.call(&peer, "test_injection", args).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_starts_are_capped_per_hour() {
    let target = listener(Reply::ok("x")).await;
    let plessor = stub_engine(StubOpts::default()).await;
    let t = scope(
        &[format!("127.0.0.1:{}", target.port)],
        "max_scan_starts_per_hour = 1",
    )
    .plessor(plessor.port)
    .build();
    let peer = FakePeer::new(Elicit::None);
    let args = json!({"url": format!("http://127.0.0.1:{}/?q=1", target.port), "wait_seconds": 5});
    assert_eq!(
        ok(&t.call(&peer, "test_injection", args.clone()).await)["status"],
        "completed"
    );
    assert_eq!(
        reason(&t.call(&peer, "test_injection", args).await),
        "scan_limit"
    );
    assert_eq!(plessor.ops().len(), 1);
}

/// The caps count what the engines list. A list too long to read, or one its engine could
/// not make, counts nothing, so no scan starts while an engine that is running gives one,
/// whichever engine the scan is for. An engine that is not running stops nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_scan_starts_while_an_engines_list_of_scans_cannot_be_read() {
    let target = listener(Reply::ok("x")).await;
    let plessor = stub_engine(StubOpts::default()).await;
    let toolmark = stub_engine(StubOpts::default()).await;
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "")
        .plessor(plessor.port)
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let args = json!({"url": format!("http://127.0.0.1:{}/?q=1", target.port), "wait_seconds": 5});
    let long = "a".repeat(crate::engine::LINE_MAX);
    toolmark
        .kept
        .lock()
        .unwrap()
        .scan(&long, "completed", json!({}), &now_utc());
    let r = t.call(&peer, "test_injection", args.clone()).await;
    assert_eq!(reason(&r), "engine_error", "{}", r.text);
    assert!(
        r.text
            .contains("toolmark's list of scans could not be read"),
        "{}",
        r.text
    );
    {
        let mut kept = toolmark.kept.lock().unwrap();
        kept.scans.clear();
        kept.no_list = true;
    }
    let r = t.call(&peer, "test_injection", args.clone()).await;
    assert_eq!(reason(&r), "engine_error", "{}", r.text);
    assert!(r.text.contains("could not list the scans"), "{}", r.text);
    assert!(plessor.ops().is_empty());
    assert_eq!(target.conns(), 0);

    toolmark.kept.lock().unwrap().no_list = false;
    ok(&t.call(&peer, "test_injection", args.clone()).await);
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "")
        .plessor(plessor.port)
        .build();
    ok(&t.call(&peer, "test_injection", args).await);
}

#[tokio::test]
async fn the_refusal_states_the_limits_in_force() {
    let t = scope(&["a.test".into()], "").calls(5, 30).build();
    let peer = FakePeer::new(Elicit::None);
    for _ in 0..5 {
        ok(&t.call(&peer, "get_scope", json!({})).await);
    }
    let r = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(reason(&r), "rate_limited");
    assert!(
        r.text.contains("30 a minute") && r.text.contains("up to 5"),
        "{}",
        r.text
    );
}

/// Requests to one host wait for their turn, up to two seconds. One that would wait
/// longer is refused, and the sentence is whole for a host named `auth`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_sent_requests_as_fast_as_allowed_is_said_whole() {
    let target = listener(Reply::ok("x")).await;
    let t = scope(
        &["auth.example.test".into()],
        "allow_private = true\nrequests_per_second_per_host = 1",
    )
    .resolver(FakeResolver::default().with("auth.example.test", &["127.0.0.1"]))
    .build();
    let peer = FakePeer::new(Elicit::None);
    let get = || {
        t.call(
            &peer,
            "send_http_request",
            json!({"method": "GET", "url": format!("http://auth.example.test:{}/", target.port)}),
        )
    };
    let (a, b, c, d, e) = tokio::join!(get(), get(), get(), get(), get());
    let refused: Vec<_> = [a, b, c, d, e].into_iter().filter(|r| r.is_error).collect();
    assert!(!refused.is_empty());
    for r in &refused {
        assert_eq!(reason(r), "rate_limited", "{}", r.text);
        let last: serde_json::Value = serde_json::from_str(r.text.lines().last().unwrap()).unwrap();
        assert_said_whole(
            r,
            &format!(
                "The host auth.example.test:{} is being sent requests as fast as the scope \
                 file's requests_per_second_per_host allows. Try again in {} s.",
                target.port, last["retry_after_seconds"]
            ),
        );
    }
}

#[tokio::test]
async fn an_unknown_tool_is_unknown_whatever_the_bucket_holds() {
    let t = scope(&["a.test".into()], "").calls(1, 1).build();
    let peer = FakePeer::new(Elicit::None);
    ok(&t.call(&peer, "get_scope", json!({})).await);
    let r = t.call(&peer, "no_such_tool", json!({})).await;
    assert_eq!(reason(&r), "unknown_tool", "{}", r.text);
}
