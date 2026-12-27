//! The scope file's request budget: what this server sends or paces counts against it,
//! and once it is spent nothing more goes, from any tool, scans included. A file without
//! one counts nothing.

use super::support::*;
use crate::core::ToolResult;
use serde_json::{Value, json};

const FAST: &str = "requests_per_second_per_host = 20\n";

/// `b` with a toolmark and a plessor that answer and keep no scans, as the budget asks
/// every installed engine; a test that gives its own engine overrides one.
async fn quiet(b: Build) -> Build {
    let toolmark = stub_engine(StubOpts::default()).await;
    let plessor = stub_engine(StubOpts::default()).await;
    b.toolmark(toolmark.port).plessor(plessor.port)
}

async fn get(t: &TestMcp, peer: &FakePeer, port: u16) -> ToolResult {
    t.call(
        peer,
        "send_http_request",
        json!({"method": "GET", "url": format!("http://127.0.0.1:{port}/")}),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hand_requests_stop_at_the_total_and_a_restart_does_not_give_it_back() {
    let target = listener(Reply::ok("x")).await;
    let entries = [format!("127.0.0.1:{}", target.port)];
    let settings = format!("{FAST}max_requests_total = 3\n");
    let t = quiet(scope(&entries, &settings)).await.build();
    let peer = FakePeer::new(Elicit::None);
    for _ in 0..3 {
        ok(&get(&t, &peer, target.port).await);
    }
    let r = get(&t, &peer, target.port).await;
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert!(r.text.contains("max_requests_total = 3"), "{}", r.text);
    assert_eq!(target.conns(), 3, "a request went past the budget");
    let s = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(ok(&s)["max_requests_total"], 3);
    assert_eq!(ok(&s)["requests_counted"]["total"], 3, "{}", s.text);

    // Another server for the same program reads the count the first one kept.
    let again = quiet(scope(&entries, &settings)).await.build();
    std::fs::copy(
        t.dir.path().join("requests.jsonl"),
        again.dir.path().join("requests.jsonl"),
    )
    .unwrap();
    assert_eq!(
        reason(&get(&again, &peer, target.port).await),
        "budget_spent"
    );
    assert_eq!(target.conns(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_hop_counts_and_is_not_followed_once_the_budget_is_spent() {
    let second = listener(Reply::ok("second")).await;
    let first = listener(Reply::Redirect(format!(
        "http://127.0.0.1:{}/next",
        second.port
    )))
    .await;
    let entries = [
        format!("127.0.0.1:{}", first.port),
        format!("127.0.0.1:{}", second.port),
    ];
    let t = quiet(scope(&entries, &format!("{FAST}max_requests_total = 1\n")))
        .await
        .build();
    let r = t
        .call(
            &FakePeer::new(Elicit::None),
            "send_http_request",
            json!({"method": "GET", "url": format!("http://127.0.0.1:{}/", first.port),
                   "follow_redirects": true}),
        )
        .await;
    let v = ok(&r);
    assert_eq!(v["status"], 302);
    assert_eq!(
        v["redirect_refused"]["reason"], "budget_spent",
        "{}",
        r.text
    );
    assert_eq!(second.conns(), 0, "the hop went past the budget");

    // With room for both, the hop is followed and counted.
    let t = quiet(scope(&entries, &format!("{FAST}max_requests_total = 2\n")))
        .await
        .build();
    let peer = FakePeer::new(Elicit::None);
    let r = t
        .call(
            &peer,
            "send_http_request",
            json!({"method": "GET", "url": format!("http://127.0.0.1:{}/", first.port),
                   "follow_redirects": true}),
        )
        .await;
    assert_eq!(ok(&r)["status"], 200, "{}", r.text);
    assert_eq!(second.conns(), 1);
    let s = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(ok(&s)["requests_counted"]["total"], 2, "{}", s.text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_does_not_start_once_the_budget_is_spent() {
    let target = listener(Reply::ok("x")).await;
    let plessor = stub_engine(StubOpts::default()).await;
    let t = quiet(scope(
        &[format!("127.0.0.1:{}", target.port)],
        &format!("{FAST}max_requests_total = 1\n"),
    ))
    .await
    .plessor(plessor.port)
    .build();
    let peer = FakePeer::new(Elicit::None);
    let args = json!({"url": format!("http://127.0.0.1:{}/?q=1", target.port), "wait_seconds": 5});
    // Some left: the scan starts.
    ok(&t.call(&peer, "test_injection", args.clone()).await);
    assert_eq!(plessor.ops().len(), 1);
    ok(&get(&t, &peer, target.port).await);
    let r = t.call(&peer, "test_injection", args).await;
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert_eq!(plessor.ops().len(), 1, "a scan started on a spent budget");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hourly_budget_refuses_with_the_wait() {
    let target = listener(Reply::ok("x")).await;
    let t = quiet(scope(
        &[format!("127.0.0.1:{}", target.port)],
        &format!("{FAST}max_requests_per_hour = 2\n"),
    ))
    .await
    .build();
    let peer = FakePeer::new(Elicit::None);
    ok(&get(&t, &peer, target.port).await);
    ok(&get(&t, &peer, target.port).await);
    let r = get(&t, &peer, target.port).await;
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert!(r.text.contains("max_requests_per_hour = 2"), "{}", r.text);
    let wait = detail(&r)["retry_after_seconds"].as_u64().unwrap();
    assert!((3500..=3600).contains(&wait), "{wait}");
    assert_eq!(target.conns(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_nobody_confirmed_is_not_counted() {
    let target = listener(Reply::ok("x")).await;
    let t = quiet(scope(
        &[format!("127.0.0.1:{}", target.port)],
        &format!("{FAST}max_requests_total = 1\n"),
    ))
    .await
    .build();
    let declined = get(&t, &FakePeer::new(Elicit::Decline), target.port).await;
    assert_eq!(reason(&declined), "declined", "{}", declined.text);
    assert_eq!(target.conns(), 0);
    let peer = FakePeer::new(Elicit::None);
    let s = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(ok(&s)["requests_counted"]["total"], 0, "{}", s.text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_scan_in_scope_sent_counts_and_one_out_of_scope_does_not() {
    let target = listener(Reply::ok("x")).await;
    let toolmark = stub_engine(StubOpts::default()).await;
    {
        let mut kept = toolmark.kept.lock().unwrap();
        for (port, requests) in [(target.port, 5), (1, 100)] {
            kept.scan(
                &format!("http://127.0.0.1:{port}/"),
                "completed",
                json!({}),
                &now_utc(),
            );
            kept.scans.last_mut().unwrap()["progress"] = json!({"requests": requests});
        }
    }
    let t = quiet(scope(
        &[format!("127.0.0.1:{}", target.port)],
        &format!("{FAST}max_requests_total = 6\n"),
    ))
    .await
    .toolmark(toolmark.port)
    .build();
    let peer = FakePeer::new(Elicit::None);
    ok(&get(&t, &peer, target.port).await);
    let r = get(&t, &peer, target.port).await;
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert_eq!(target.conns(), 1, "a request went past what the scan spent");
    let s = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(ok(&s)["requests_counted"]["by_scans"], 5, "{}", s.text);
    assert_eq!(ok(&s)["requests_counted"]["total"], 6, "{}", s.text);
}

/// A scan of `port`'s target that sent `requests`, kept by `engine`.
fn sent(engine: &Stub, port: u16, requests: Value) {
    let mut kept = engine.kept.lock().unwrap();
    let url = format!("http://127.0.0.1:{port}/");
    kept.scan(&url, "completed", json!({}), &now_utc());
    kept.scans.last_mut().unwrap()["progress"] = json!({"requests": requests});
}

/// A port scan is in scope when the file admits each port of the ranges its engine says it
/// tried, so one that also tried a port the file does not list is not counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_scan_counts_by_the_ranges_of_ports_it_tried() {
    let target = listener(Reply::ok("x")).await;
    let doorward = stub_engine(StubOpts::default()).await;
    let (port, next) = (target.port, target.port + 1);
    for (ranges, requests) in [
        (json!([[port, next]]), 5),
        (json!([[port, next + 1]]), 100),
        (json!([[1, 1], [port, port]]), 100),
    ] {
        let mut kept = doorward.kept.lock().unwrap();
        kept.scan("127.0.0.1", "completed", json!({}), &now_utc());
        let row = kept.scans.last_mut().unwrap();
        row["progress"] = json!({"requests": requests});
        row["port_ranges"] = ranges;
    }
    let t = quiet(scope(
        &[format!("127.0.0.1:{port}"), format!("127.0.0.1:{next}")],
        &format!("{FAST}max_requests_total = 6\n"),
    ))
    .await
    .engine("doorward", doorward.port)
    .build();
    let peer = FakePeer::new(Elicit::None);
    ok(&get(&t, &peer, port).await);
    let r = get(&t, &peer, port).await;
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert_eq!(target.conns(), 1, "a request went past what the scan spent");
    let s = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(ok(&s)["requests_counted"]["by_scans"], 5, "{}", s.text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_deleted_from_its_engine_still_counts() {
    let target = listener(Reply::ok("x")).await;
    let toolmark = stub_engine(StubOpts::default()).await;
    sent(&toolmark, target.port, json!(5));
    let entries = [format!("127.0.0.1:{}", target.port)];
    let settings = format!("{FAST}max_requests_total = 6\n");
    let t = quiet(scope(&entries, &settings))
        .await
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    ok(&get(&t, &peer, target.port).await);
    toolmark.kept.lock().unwrap().scans.clear();
    let r = get(&t, &peer, target.port).await;
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert_eq!(target.conns(), 1, "the scan's requests were given back");
    let s = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(ok(&s)["requests_counted"]["by_scans"], 5, "{}", s.text);

    // A server started again reads what the first one kept of it.
    let again = quiet(scope(&entries, &settings))
        .await
        .toolmark(toolmark.port)
        .build();
    for file in ["requests.jsonl", "scans.jsonl"] {
        std::fs::copy(t.dir.path().join(file), again.dir.path().join(file)).unwrap();
    }
    let r = get(&again, &peer, target.port).await;
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert_eq!(target.conns(), 1);
}

/// Every scan an engine keeps a count for is read, over as many answers as it takes, and
/// not the latest it lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_past_the_first_answer_of_its_engine_counts() {
    let target = listener(Reply::ok("x")).await;
    let toolmark = stub_engine(StubOpts::default()).await;
    toolmark.kept.lock().unwrap().sent_page = 2;
    for _ in 0..5 {
        sent(&toolmark, target.port, json!(3));
    }
    let entries = [format!("127.0.0.1:{}", target.port)];
    let t = quiet(scope(&entries, &format!("{FAST}max_requests_total = 15\n")))
        .await
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let r = get(&t, &peer, target.port).await;
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert_eq!(target.conns(), 0);
    let s = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(ok(&s)["requests_counted"]["by_scans"], 15, "{}", s.text);
}

/// A count past what a number holds, or that is none, is as large as one gets, and adding
/// to it leaves it there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_with_a_count_too_large_to_add_leaves_nothing_to_send() {
    for huge in [json!(u64::MAX), json!(1e30), json!(-1), json!("many")] {
        let target = listener(Reply::ok("x")).await;
        let toolmark = stub_engine(StubOpts::default()).await;
        sent(&toolmark, target.port, huge.clone());
        sent(&toolmark, target.port, json!(2));
        let entries = [format!("127.0.0.1:{}", target.port)];
        for key in ["max_requests_total", "max_requests_per_hour"] {
            let t = quiet(scope(&entries, &format!("{FAST}{key} = 1000\n")))
                .await
                .toolmark(toolmark.port)
                .build();
            let peer = FakePeer::new(Elicit::None);
            let r = get(&t, &peer, target.port).await;
            assert_eq!(reason(&r), "budget_spent", "{huge} {key}: {}", r.text);
            let s = t.call(&peer, "get_scope", json!({})).await;
            assert_eq!(ok(&s)["requests_counted"]["total"], u64::MAX, "{}", s.text);
        }
        assert_eq!(target.conns(), 0, "{huge}");
    }
}

/// An installed engine that does not answer may have sent anything since it last did, so
/// nothing goes, whatever was kept of its scans.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_engine_that_does_not_say_what_it_sent_refuses_every_request() {
    let target = listener(Reply::ok("x")).await;
    let toolmark = stub_engine(StubOpts::default()).await;
    sent(&toolmark, target.port, json!(5));
    let entries = [format!("127.0.0.1:{}", target.port)];
    let settings = format!("{FAST}max_requests_total = 100\n");
    // plessor is installed and not running.
    let down = scope(&entries, &settings).toolmark(toolmark.port).build();
    let peer = FakePeer::new(Elicit::None);
    let r = get(&down, &peer, target.port).await;
    assert_eq!(reason(&r), "budget_unavailable", "{}", r.text);
    assert!(
        r.text.contains("crossfyre extension start plessor"),
        "{}",
        r.text
    );
    assert_eq!(target.conns(), 0);

    // Both answered once, and then toolmark went away.
    let t = quiet(scope(&entries, &settings))
        .await
        .toolmark(toolmark.port)
        .build();
    ok(&get(&t, &peer, target.port).await);
    let gone = closed_port();
    let again = quiet(scope(&entries, &settings))
        .await
        .toolmark(gone.port)
        .build();
    for file in ["requests.jsonl", "scans.jsonl"] {
        std::fs::copy(t.dir.path().join(file), again.dir.path().join(file)).unwrap();
    }
    let r = get(&again, &peer, target.port).await;
    assert_eq!(reason(&r), "budget_unavailable", "{}", r.text);
    assert_eq!(target.conns(), 1);
}

/// What a scan sent while the person was asked counts against the request they were asked
/// about.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_scan_sent_while_the_question_waited_counts() {
    let target = listener(Reply::ok("x")).await;
    let toolmark = stub_engine(StubOpts::default()).await;
    let entries = [format!("127.0.0.1:{}", target.port)];
    let t = quiet(scope(
        &entries,
        &format!("{FAST}allow_writes = true\nmax_requests_total = 5\n"),
    ))
    .await
    .toolmark(toolmark.port)
    .build();
    let mut peer = FakePeer::new(Elicit::Accept);
    peer.answer_after = std::time::Duration::from_secs(1);
    let (r, ()) = tokio::join!(
        t.call(
            &peer,
            "send_http_request",
            json!({"method": "DELETE", "url": format!("http://127.0.0.1:{}/", target.port)}),
        ),
        async {
            eventually("a question", 10, || peer.asked() > 0).await;
            sent(&toolmark, target.port, json!(5));
        }
    );
    assert_eq!(reason(&r), "budget_spent", "{}", r.text);
    assert_eq!(target.conns(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_budget_nothing_is_counted_or_kept() {
    let target = listener(Reply::ok("x")).await;
    let t = quiet(scope(&[format!("127.0.0.1:{}", target.port)], FAST))
        .await
        .build();
    let peer = FakePeer::new(Elicit::None);
    for _ in 0..5 {
        ok(&get(&t, &peer, target.port).await);
    }
    assert_eq!(target.conns(), 5);
    assert!(!t.dir.path().join("requests.jsonl").exists());
    let s = t.call(&peer, "get_scope", json!({})).await;
    assert!(ok(&s)["max_requests_total"].is_null());
    assert!(ok(&s).get("requests_counted").is_none(), "{}", s.text);
}

/// The JSON a refusal ends with.
fn detail(r: &ToolResult) -> Value {
    let last = r.text.lines().last().unwrap_or_default();
    serde_json::from_str(last).unwrap_or(Value::Null)
}
