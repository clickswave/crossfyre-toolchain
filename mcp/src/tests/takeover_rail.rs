//! check_takeover: a domain needs a `*.` entry, each name given has to be listed and not
//! excluded, voyage is handed the fence with the names, and what it found is read back
//! with what DNS said under `target_data`, and a name it could not settle with them.

use super::support::*;
use serde_json::{Value, json};

fn listed(r: &crate::core::ToolResult) -> Vec<Value> {
    ok(r)["scans"].as_array().cloned().unwrap_or_default()
}

/// A lame delegation to Route 53 as voyage sends it, with a secret and a terminal escape
/// in what it read.
fn lame() -> Value {
    json!({"type": "finding", "data": {
        "target": "api.sea.example.test",
        "type": "takeover",
        "source": "voyage",
        "severity": "high",
        "name": "Dangling NS delegation to AWS Route 53",
        "matched_at": "api.sea.example.test",
        "description": "api.sea.example.test is delegated \x1b[31mto name servers access_token=tk-secret-1",
        "evidence": "resolver: SERVFAIL for api.sea.example.test\n\
                     ns-1.awsdns-01.org (192.0.2.1), asked for sea.example.test SOA: REFUSED",
        "confidence": "firm",
        "verdict": "lame_delegation",
        "service": "AWS Route 53",
        "claimability": "vulnerable",
        "cname_chain": [],
        "delegation": {
            "zone": "sea.example.test",
            "parent": "example.test",
            "referred_by": "ns1.example.test",
            "name_servers": [
                {"name": "ns-1.awsdns-01.org", "address": "192.0.2.1", "answer": "REFUSED"}
            ],
        },
    }})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_check_is_sent_fenced_and_read_back() {
    let voyage = stub_engine(StubOpts::default()).await;
    let t = scope(&["*.example.test".into(), "app.test".into()], "")
        .engine("voyage", voyage.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    ok(&t
        .call(
            &peer,
            "check_takeover",
            json!({"domain": "Example.test.", "wait_seconds": 5}),
        )
        .await);
    let op = &voyage.ops()[0];
    assert_eq!(op["operation"], "takeover", "{op}");
    assert_eq!(op["domain"], "example.test", "{op}");
    assert!(op.get("hosts").is_none(), "{op}");
    assert_eq!(op["max_hosts"], 250, "{op}");
    let fence = json!(["*.example.test", "app.test"]);
    assert_eq!(op["scope"], fence, "{op}");
    assert_eq!(op["follow_redirects"], false, "{op}");
    assert_eq!(op["block_internal"], true, "{op}");
    assert_eq!(op["rate_cap"]["hosts"], fence, "{op}");
    assert_eq!(op["mcp"]["tool"], "check_takeover", "{op}");

    let r = t
        .call(
            &peer,
            "check_takeover",
            json!({"hosts": ["WWW.example.test", "app.test", "www.example.test."],
                   "wait_seconds": 5}),
        )
        .await;
    let id = ok(&r)["scan_id"].as_str().unwrap().to_string();
    let op = &voyage.ops()[1];
    assert_eq!(op["hosts"], json!(["www.example.test", "app.test"]), "{op}");
    assert!(op.get("domain").is_none(), "{op}");
    // A check of names given is read back when every one of them is in scope, and not
    // when one is out, whatever the last of them is.
    voyage.kept.lock().unwrap().scan(
        "other.test, api.example.test",
        "completed",
        json!({"operation": "takeover"}),
        &now_utc(),
    );
    let r = t.call(&peer, "list_scans", json!({})).await;
    assert_eq!(listed(&r).len(), 2, "{}", r.text);
    let r = t.call(&peer, "get_scan", json!({"scan_id": id})).await;
    assert_eq!(ok(&r)["tool"], "check_takeover", "{}", r.text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_domain_needs_a_wildcard_and_each_name_a_listing() {
    let voyage = stub_engine(StubOpts::default()).await;
    let t = scope(
        &["example.test".into(), "*.app.test".into()],
        r#"exclude = ["admin.app.test"]"#,
    )
    .engine("voyage", voyage.port)
    .build();
    let peer = FakePeer::new(Elicit::None);
    let r = t
        .call(&peer, "check_takeover", json!({"domain": "example.test"}))
        .await;
    assert_eq!(reason(&r), "out_of_scope", "{}", r.text);
    assert!(r.text.contains("*.example.test"), "{}", r.text);
    let r = t
        .call(
            &peer,
            "check_takeover",
            json!({"hosts": ["www.app.test", "other.test", "admin.app.test"]}),
        )
        .await;
    assert_eq!(reason(&r), "out_of_scope", "{}", r.text);
    assert!(
        r.text
            .contains("other.test, admin.app.test (excluded by !admin.app.test)"),
        "{}",
        r.text
    );
    assert!(!r.text.contains("www.app.test"), "{}", r.text);
    assert!(voyage.ops().is_empty());

    for args in [
        json!({"domain": "app.test", "wait_seconds": 5}),
        json!({"hosts": ["example.test", "www.app.test"], "wait_seconds": 5}),
    ] {
        ok(&t.call(&peer, "check_takeover", args).await);
    }
    assert_eq!(voyage.ops().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn its_arguments_are_checked_before_anything_is_sent() {
    let voyage = stub_engine(StubOpts::default()).await;
    let t = scope(&["*.example.test".into()], "")
        .engine("voyage", voyage.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let many: Vec<String> = (0..251).map(|i| format!("h{i}.example.test")).collect();
    for args in [
        json!({}),
        json!({"domain": "example.test", "hosts": ["www.example.test"]}),
        json!({"hosts": []}),
        json!({"hosts": many}),
        json!({"hosts": ["https://www.example.test/"]}),
        json!({"hosts": ["www.example.test:443"]}),
        json!({"domain": "192.0.2.1"}),
        json!({"domain": "example.test", "wait_seconds": 51}),
    ] {
        let r = t.call(&peer, "check_takeover", args.clone()).await;
        assert_eq!(reason(&r), "invalid_arguments", "{args}: {}", r.text);
    }
    assert!(voyage.ops().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn takeover_checks_count_toward_the_hourly_starts() {
    let voyage = stub_engine(StubOpts::default()).await;
    let t = scope(&["*.example.test".into()], "max_scan_starts_per_hour = 1")
        .engine("voyage", voyage.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let args = json!({"domain": "example.test", "wait_seconds": 5});
    ok(&t.call(&peer, "check_takeover", args.clone()).await);
    let r = t.call(&peer, "check_takeover", args).await;
    assert_eq!(reason(&r), "scan_limit", "{}", r.text);
    assert_eq!(voyage.ops().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_is_read_back_with_what_dns_said_as_target_data() {
    let voyage = stub_engine(StubOpts {
        events: vec![lame()],
        ..Default::default()
    })
    .await;
    let t = scope(&["*.example.test".into()], "")
        .engine("voyage", voyage.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let r = t
        .call(
            &peer,
            "check_takeover",
            json!({"hosts": ["api.sea.example.test"], "wait_seconds": 5}),
        )
        .await;
    let scan_id = ok(&r)["scan_id"].as_str().unwrap().to_string();

    let r = t
        .call(&peer, "list_findings", json!({"scan_id": scan_id}))
        .await;
    let f = ok(&r)["findings"][0].clone();
    assert_eq!(f["vuln_class"], "takeover", "{f}");
    assert_eq!(f["name"], "Dangling NS delegation to AWS Route 53", "{f}");
    assert_eq!(f["severity"], "high", "{f}");
    assert_eq!(f["confidence"], "firm", "{f}");
    assert_eq!(f["url"], "api.sea.example.test", "{f}");
    assert_eq!(f["source"], "voyage", "{f}");

    let id = f["id"].as_str().unwrap();
    let r = t
        .call(&peer, "get_finding", json!({"finding_id": id}))
        .await;
    let f = ok(&r);
    let td = &f["target_data"];
    assert_eq!(td["untrusted"], true, "{f}");
    let description = td["description"].as_str().unwrap();
    assert!(
        description.starts_with("api.sea.example.test is delegated"),
        "{f}"
    );
    assert!(!description.contains('\x1b'), "{f}");
    assert!(!r.text.contains("tk-secret-1"), "{}", r.text);
    assert!(
        td["evidence"].as_str().unwrap().ends_with("SOA: REFUSED"),
        "{f}"
    );
    let extra = &td["extra"];
    assert_eq!(extra["verdict"], "lame_delegation", "{f}");
    assert_eq!(extra["claimability"], "vulnerable", "{f}");
    assert_eq!(
        extra["delegation"]["name_servers"][0]["answer"], "REFUSED",
        "{f}"
    );
    for shown in ["description", "evidence", "name", "severity", "target"] {
        assert!(extra.get(shown).is_none(), "{shown} twice: {f}");
    }
}

/// A name voyage could not settle either way is read back with the findings, at `info`,
/// so a person reading the scan sees it was not shown clean.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_not_settled_is_read_back_with_the_findings() {
    let voyage = stub_engine(StubOpts {
        events: vec![json!({"type": "finding", "data": {
            "target": "api.sea.example.test",
            "type": "takeover",
            "source": "voyage",
            "severity": "info",
            "name": "Takeover check not settled",
            "matched_at": "api.sea.example.test",
            "description": "The resolver answered SERVFAIL for api.sea.example.test, and its \
                            delegation could not be checked: no name server of example.test \
                            gave a referral.",
            "evidence": null,
            "confidence": "tentative",
            "verdict": "unknown",
            "service": null,
            "claimability": null,
            "cname_chain": [],
            "delegation": null,
        }})],
        ..Default::default()
    })
    .await;
    let t = scope(&["*.example.test".into()], "")
        .engine("voyage", voyage.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let r = t
        .call(
            &peer,
            "check_takeover",
            json!({"hosts": ["api.sea.example.test"], "wait_seconds": 5}),
        )
        .await;
    let scan_id = ok(&r)["scan_id"].as_str().unwrap().to_string();
    let r = t
        .call(&peer, "list_findings", json!({"scan_id": scan_id}))
        .await;
    let f = ok(&r)["findings"][0].clone();
    assert_eq!(f["name"], "Takeover check not settled", "{f}");
    assert_eq!(f["severity"], "info", "{f}");
    assert_eq!(f["confidence"], "tentative", "{f}");
    assert_eq!(f["url"], "api.sea.example.test", "{f}");
    let id = f["id"].as_str().unwrap();
    let r = t
        .call(&peer, "get_finding", json!({"finding_id": id}))
        .await;
    let f = ok(&r);
    assert_eq!(f["target_data"]["extra"]["verdict"], "unknown", "{f}");
    assert!(
        f["target_data"]["description"]
            .as_str()
            .is_some_and(|d| d.contains("could not be checked")),
        "{f}"
    );
}
