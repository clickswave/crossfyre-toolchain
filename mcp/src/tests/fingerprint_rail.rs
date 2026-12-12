//! `fingerprint` of a list: one toolmark scan with a handle, sent only the targets that
//! are in scope and resolve, read back a row a target through `get_scan`.
//!
//! toolmark is a stub that records what it is sent and keeps the findings it is told to
//! send. Names resolve through the test's resolver, so nothing here leaves the machine.

use super::support::*;
use serde_json::{Value, json};

fn names() -> FakeResolver {
    FakeResolver::default()
        .with("one.app.test", &["93.184.216.34"])
        .with("two.app.test", &["93.184.216.35"])
        .with("three.app.test", &["93.184.216.36"])
        .with("inside.app.test", &["10.0.0.7"])
}

/// What toolmark sends for a list of `one`, `two` and `three`: the first two answered and
/// the third dropped the connection check.
fn list_events() -> Vec<Value> {
    let service = |url: &str, title: &str| {
        json!({"type": "finding", "data": {
            "type": "service", "source": "toolmark", "severity": "info", "target": url,
            "status_code": 200, "title": title, "server": "nginx/1.18.0", "waf": "Cloudflare",
            "cdn": null, "tech": [{"name": "nginx", "version": "1.18.0", "cpe": "", "confidence": 90}]}})
    };
    vec![
        json!({"type": "progress", "processed": 0, "total": 3}),
        service("http://one.app.test/", "One"),
        json!({"type": "progress", "processed": 1, "total": 3}),
        service("http://two.app.test/", "Two"),
        json!({"type": "progress", "processed": 2, "total": 3}),
        json!({"type": "finding", "data": {
            "type": "unreachable", "source": "toolmark", "severity": "info",
            "target": "http://three.app.test/", "reason": "timed_out",
            "detail": "no connection within 2000 ms"}}),
        json!({"type": "progress", "processed": 3, "total": 3}),
    ]
}

fn urls() -> Vec<&'static str> {
    vec![
        "http://one.app.test/",
        "http://two.app.test/",
        "http://three.app.test/",
    ]
}

/// A list is sent to toolmark as one operation with every target pinned, and the call
/// answers with the scan's handle and a row for each target done, in the order given.
/// get_scan gives the same rows, and with the cursor it returned, none it gave already.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_one_scan_with_a_row_for_every_target() {
    let toolmark = stub_engine(StubOpts {
        events: list_events(),
        ..Default::default()
    })
    .await;
    let t = scope(&["*.app.test".into()], "")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let r = t
        .call(
            &peer,
            "fingerprint",
            json!({"urls": urls(), "wait_seconds": 5}),
        )
        .await;
    let v = ok(&r).clone();

    let ops = toolmark.ops();
    assert_eq!(ops.len(), 1, "{ops:?}");
    let op = &ops[0];
    assert_eq!(op["operation"], "fingerprint");
    assert_eq!(op["targets"], json!(urls()), "{op}");
    assert!(op.get("target").is_none(), "{op}");
    assert_eq!(
        op["resolve"],
        json!([
            ["one.app.test", "93.184.216.34:80"],
            ["two.app.test", "93.184.216.35:80"],
            ["three.app.test", "93.184.216.36:80"]
        ]),
        "{op}"
    );
    assert_eq!(op["block_internal"], true, "{op}");
    assert_eq!(op["rate_cap"]["hosts"], json!(["*.app.test"]), "{op}");
    assert_eq!(op["timeout_ms"], 8000, "{op}");

    let scan = v["scan_id"].as_str().unwrap().to_string();
    assert!(scan.starts_with("s_toolmark_"), "{v}");
    assert_eq!(v["status"], "completed", "{v}");
    assert_eq!(v["progress"]["total"], 3, "{v}");
    let rows = v["hosts"].as_array().unwrap();
    let asked: Vec<&str> = rows.iter().map(|h| h["url"].as_str().unwrap()).collect();
    assert_eq!(asked, urls(), "{v}");
    assert_eq!(rows[0]["status_code"], 200);
    assert_eq!(rows[0]["technologies"], json!(["nginx"]));
    assert_eq!(rows[0]["skipped"], Value::Null);
    assert_eq!(rows[0]["target_data"]["title"], "One");
    assert_eq!(rows[0]["target_data"]["server"], "nginx/1.18.0");
    assert_eq!(rows[0]["target_data"]["waf"], "Cloudflare");
    assert_eq!(rows[0]["target_data"]["versions"]["nginx"], "1.18.0");
    assert_eq!(rows[0]["target_data"]["untrusted"], true);
    assert_eq!(rows[2]["skipped"], "timed_out");
    assert_eq!(rows[2]["status_code"], Value::Null);
    assert_eq!(v["more"], false, "{v}");
    assert_eq!(v["not_sent"], json!([]), "{v}");

    let r = t.call(&peer, "get_scan", json!({"scan_id": scan})).await;
    let again = ok(&r);
    assert_eq!(again["hosts"], v["hosts"], "{again}");
    let r = t
        .call(
            &peer,
            "get_scan",
            json!({"scan_id": scan, "cursor": again["next_cursor"]}),
        )
        .await;
    let after = ok(&r);
    assert_eq!(after["hosts"], json!([]), "{after}");
    assert_eq!(after["more"], false, "{after}");
}

/// One target out of scope refuses the whole list, names it, and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_with_a_target_out_of_scope_sends_nothing() {
    let toolmark = stub_engine(StubOpts::default()).await;
    let t = scope(&["one.app.test".into()], "")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    let r = t
        .call(
            &FakePeer::new(Elicit::None),
            "fingerprint",
            json!({"urls": ["http://one.app.test/", "http://two.app.test/"]}),
        )
        .await;
    assert_eq!(reason(&r), "out_of_scope");
    let refused = refused_list(&r);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["host"], "two.app.test");
    assert!(toolmark.ops().is_empty(), "{:?}", toolmark.ops());
}

/// A name that does not resolve, or resolves only to a private address the file does not
/// allow, is left out of the list and named, and the rest are sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_target_that_cannot_be_dialled_is_left_out_of_the_list() {
    let toolmark = stub_engine(StubOpts::default()).await;
    let t = scope(&["*.app.test".into()], "")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    let r = t
        .call(
            &FakePeer::new(Elicit::None),
            "fingerprint",
            json!({"urls": ["http://one.app.test/", "http://gone.app.test/",
                            "http://inside.app.test/", "http://one.app.test/again"]}),
        )
        .await;
    let v = ok(&r);
    let ops = toolmark.ops();
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert_eq!(
        ops[0]["targets"],
        json!(["http://one.app.test/"]),
        "{ops:?}"
    );
    let not_sent: Vec<(&str, &str)> = v["not_sent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["url"].as_str().unwrap(), n["reason"].as_str().unwrap()))
        .collect();
    assert_eq!(
        not_sent,
        [
            ("http://gone.app.test/", "unresolvable"),
            ("http://inside.app.test/", "private_address")
        ]
    );
    assert_eq!(v["not_sent_count"], 2);
    let line = t.audit_lines().into_iter().last().unwrap();
    assert_eq!(line["decision"], "ok", "{line}");
    let at: Vec<&str> = line["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["host"].as_str().unwrap())
        .collect();
    assert_eq!(at, ["gone.app.test", "inside.app.test"], "{line}");
}

/// A toolmark that cannot take a list is told nothing, and the call says to update it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_needs_a_toolmark_that_takes_one() {
    let toolmark = stub_engine(StubOpts {
        no_targets: true,
        ..Default::default()
    })
    .await;
    let t = scope(&["*.app.test".into()], "")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    let r = t
        .call(
            &FakePeer::new(Elicit::None),
            "fingerprint",
            json!({"urls": urls()}),
        )
        .await;
    assert_eq!(reason(&r), "engine_unavailable");
    assert!(toolmark.ops().is_empty());
}

/// A list's handle stops it through cancel_scan, as any scan's does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_stopped_by_its_handle() {
    let toolmark = stub_engine(StubOpts {
        cancellable: true,
        hold: true,
        ..Default::default()
    })
    .await;
    let t = scope(&["*.app.test".into()], "")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let r = t.call(&peer, "fingerprint", json!({"urls": urls()})).await;
    let v = ok(&r);
    assert_eq!(v["status"], "running", "{v}");
    let r = t
        .call(&peer, "cancel_scan", json!({"scan_id": v["scan_id"]}))
        .await;
    assert_eq!(ok(&r)["cancel"], "stopped", "{}", r.text);
    assert_eq!(toolmark.cancels(), 1);
}

/// url and urls are one or the other, and wait_seconds goes only with a list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn url_and_urls_are_one_or_the_other() {
    let toolmark = stub_engine(StubOpts::default()).await;
    let t = scope(&["*.app.test".into()], "")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    for args in [
        json!({}),
        json!({"url": "http://one.app.test/", "urls": ["http://two.app.test/"]}),
        json!({"url": "http://one.app.test/", "wait_seconds": 5}),
        json!({"urls": []}),
        json!({"urls": ["http://one.app.test/?a=1,2"]}),
    ] {
        let r = t.call(&peer, "fingerprint", args.clone()).await;
        assert_eq!(reason(&r), "invalid_arguments", "{args}: {}", r.text);
    }
    assert!(toolmark.ops().is_empty());
}

/// With a Cloud key get_scan is the Cloud form, and it still reads a list's rows on with
/// the cursor the list returned. A cursor for a Cloud scan is refused before the platform
/// is asked anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_read_on_with_a_cloud_key_too() {
    use super::fake_cloud::{self, FakeCloud, World, cid};
    use cfx_cloud_wire::IdKind;
    use std::sync::{Arc, Mutex};

    let toolmark = stub_engine(StubOpts {
        events: list_events(),
        ..Default::default()
    })
    .await;
    let world = Arc::new(Mutex::new(World::new("read")));
    let cloud = FakeCloud::start(fake_cloud::platform(Arc::clone(&world))).await;
    world.lock().unwrap().origin = cloud.url();
    let mut t = scope(&["*.app.test".into()], "")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    fake_cloud::connect(&mut t, &cloud.url(), None).await;
    let peer = FakePeer::new(Elicit::None);

    let r = t
        .call(
            &peer,
            "fingerprint",
            json!({"urls": urls(), "wait_seconds": 5}),
        )
        .await;
    let v = ok(&r).clone();
    let r = t
        .call(
            &peer,
            "get_scan",
            json!({"scan_id": v["scan_id"], "cursor": "h0"}),
        )
        .await;
    assert_eq!(ok(&r)["hosts"], v["hosts"], "{}", r.text);

    let before = cloud.requests().len();
    let r = t
        .call(
            &peer,
            "get_scan",
            json!({"scan_id": cid(IdKind::Scan, 1), "cursor": "h0"}),
        )
        .await;
    assert_eq!(reason(&r), "invalid_arguments", "{}", r.text);
    assert_eq!(cloud.requests().len(), before);
}

/// toolmark is sent the scope file and follows a landing page's redirects only inside
/// it. The answer, and a list's row, say where the redirects ended and why one was not
/// followed, and the audit line names the host it pointed at.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_are_followed_inside_the_scope_and_a_refused_one_is_named() {
    let service = json!({"type": "finding", "data": {
        "type": "service", "source": "toolmark", "severity": "info",
        "target": "https://two.app.test/home", "asked": "http://one.app.test/",
        "status_code": 302, "title": null, "server": "nginx", "tech": [],
        "redirects": [{"status": 301, "location": "https://two.app.test/home"}],
        "redirect_stopped": {"location": "https://login.elsewhere.test/sso",
                             "reason": "out_of_scope"}}});
    let toolmark = stub_engine(StubOpts {
        events: vec![service],
        ..Default::default()
    })
    .await;
    let t = scope(&["*.app.test".into()], "")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);

    let r = t
        .call(&peer, "fingerprint", json!({"url": "http://one.app.test/"}))
        .await;
    let v = ok(&r).clone();
    let op = &toolmark.ops()[0];
    assert_eq!(op["follow_redirects"], true, "{op}");
    assert_eq!(op["scope"], json!(["*.app.test"]), "{op}");
    assert_eq!(v["url"], "http://one.app.test/", "{v}");
    assert_eq!(v["redirect_count"], 1, "{v}");
    assert_eq!(
        v["redirect_refused"],
        json!({"reason": "redirect_out_of_scope"}),
        "{v}"
    );
    assert_eq!(v["target_data"]["final_url"], "https://two.app.test/home");
    assert_eq!(
        v["target_data"]["redirects"],
        json!([{"status": 301, "location": "https://two.app.test/home"}])
    );
    assert_eq!(
        v["target_data"]["refused_location"],
        "https://login.elsewhere.test/sso"
    );
    let line = t.audit_lines().into_iter().last().unwrap();
    assert_eq!(
        line["refused"],
        json!([{"host": "login.elsewhere.test", "port": 443, "at": "redirect_hop"}]),
        "{line}"
    );

    let r = t
        .call(
            &peer,
            "fingerprint",
            json!({"urls": ["http://one.app.test/"], "wait_seconds": 5}),
        )
        .await;
    let v = ok(&r);
    let op = &toolmark.ops()[1];
    assert_eq!(op["follow_redirects"], true, "{op}");
    assert_eq!(op["scope"], json!(["*.app.test"]), "{op}");
    let row = &v["hosts"][0];
    assert_eq!(row["url"], "http://one.app.test/", "{v}");
    assert_eq!(row["redirect_refused"], "redirect_out_of_scope", "{v}");
    assert_eq!(row["target_data"]["final_url"], "https://two.app.test/home");
}

/// A list is a scan and counts toward max_scan_starts_per_hour. A one-URL fingerprint,
/// which toolmark keeps as well, is a read and does not, so a run of them leaves the hour's
/// starts for scans.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_counts_toward_the_hourly_starts_and_one_url_does_not() {
    let toolmark = stub_engine(StubOpts {
        events: toolmark_events("t", "s"),
        ..Default::default()
    })
    .await;
    let t = scope(&["*.app.test".into()], "max_scan_starts_per_hour = 1")
        .resolver(names())
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    for _ in 0..3 {
        ok(&t
            .call(&peer, "fingerprint", json!({"url": "http://one.app.test/"}))
            .await);
    }
    let list = json!({"urls": urls(), "wait_seconds": 5});
    ok(&t.call(&peer, "fingerprint", list.clone()).await);
    let r = t.call(&peer, "fingerprint", list).await;
    assert_eq!(reason(&r), "scan_limit", "{}", r.text);
    assert_eq!(toolmark.ops().len(), 4);
}

/// toolmark holds a redirect hop's address to the file's allow_private, which it is sent
/// for a list and for one URL alike. A target at an internal address the file lists turns
/// block_internal off for the whole op, and must not stand in for allow_private.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn toolmark_is_sent_the_files_allow_private() {
    for (extra, allowed) in [("", false), ("allow_private = true", true)] {
        let toolmark = stub_engine(StubOpts {
            events: list_events(),
            ..Default::default()
        })
        .await;
        let t = scope(&["*.app.test".into(), "10.0.0.5".into()], extra)
            .resolver(names())
            .toolmark(toolmark.port)
            .build();
        let peer = FakePeer::new(Elicit::None);
        ok(&t
            .call(
                &peer,
                "fingerprint",
                json!({"urls": ["http://10.0.0.5/", "http://one.app.test/"], "wait_seconds": 5}),
            )
            .await);
        ok(&t
            .call(&peer, "fingerprint", json!({"url": "http://10.0.0.5/"}))
            .await);
        let ops = toolmark.ops();
        assert_eq!(ops.len(), 2, "{ops:?}");
        for op in &ops {
            assert_eq!(op["block_internal"], false, "{op}");
            assert_eq!(op["allow_private"], allowed, "{op}");
        }
    }
}
