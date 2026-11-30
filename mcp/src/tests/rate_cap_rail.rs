//! Every scan and check an engine runs for this server is held to the scope file's
//! rate and parallel limits per host: the cap goes with each operation, and an engine
//! that cannot say it honours one is not used.
//!
//! The engines are stubs that record what they are sent. Names resolve through the
//! test's resolver, so nothing here leaves the machine.

use super::support::*;
use serde_json::{Value, json};

fn names() -> FakeResolver {
    FakeResolver::default().with("app.test", &["93.184.216.34"])
}

/// One scan of each kind, each on its own stub engine. Returns what each was sent.
async fn every_scan(
    settings: &str,
    stub: StubOpts,
) -> Vec<(&'static str, Vec<Value>, String, String)> {
    let (doorward, ambulo, voyage, plessor, toolmark) = (
        stub_engine(stub.clone()).await,
        stub_engine(stub.clone()).await,
        stub_engine(stub.clone()).await,
        stub_engine(stub.clone()).await,
        stub_engine(stub).await,
    );
    let t = scope(&["app.test".into(), "example.test".into()], settings)
        .resolver(names())
        .engine("doorward", doorward.port)
        .engine("ambulo", ambulo.port)
        .engine("voyage", voyage.port)
        .plessor(plessor.port)
        .toolmark(toolmark.port)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let mut out = Vec::new();
    for (tool, args, engine) in [
        (
            "scan_ports",
            json!({"host": "app.test", "ports": [443], "wait_seconds": 5}),
            &doorward,
        ),
        (
            "discover_content",
            json!({"url": "http://app.test/::FUZZ::", "words": ["x"], "wait_seconds": 5}),
            &ambulo,
        ),
        (
            "find_subdomains",
            json!({"domain": "example.test", "wait_seconds": 5}),
            &voyage,
        ),
        (
            "test_injection",
            json!({"url": "http://app.test/a?q=1", "wait_seconds": 5}),
            &plessor,
        ),
        ("fingerprint", json!({"url": "http://app.test/"}), &toolmark),
    ] {
        let r = t.call(&peer, tool, args).await;
        let why = if r.is_error {
            reason(&r).to_string()
        } else {
            String::new()
        };
        out.push((tool, engine.ops(), r.text.clone(), why));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_scan_carries_the_scope_files_cap() {
    let settings = "requests_per_second_per_host = 5\nmax_parallel_per_host = 3\n";
    for (tool, ops, text, _) in every_scan(settings, StubOpts::default()).await {
        assert_eq!(ops.len(), 1, "{tool}: {text}");
        assert_eq!(
            ops[0]["rate_cap"],
            json!({"per_second": 5, "parallel": 3, "hosts": ["app.test", "example.test"]}),
            "{tool}: {}",
            ops[0]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_that_names_no_limits_holds_scans_to_two_and_two() {
    for (tool, ops, text, _) in every_scan("", StubOpts::default()).await {
        assert_eq!(ops.len(), 1, "{tool}: {text}");
        assert_eq!(ops[0]["rate_cap"]["per_second"], 2, "{tool}");
        assert_eq!(ops[0]["rate_cap"]["parallel"], 2, "{tool}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_engine_that_cannot_keep_to_a_cap_is_not_used() {
    let stub = StubOpts {
        no_rate_cap: true,
        ..Default::default()
    };
    for (tool, ops, text, why) in every_scan("", stub).await {
        assert!(
            ops.is_empty(),
            "{tool} was sent an operation it could not hold to the cap"
        );
        assert_eq!(why, "engine_unavailable", "{tool}: {text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_scope_says_what_scans_are_held_to() {
    let t = scope(&["app.test".into()], "max_parallel_per_host = 4\n").build();
    let r = t
        .call(&FakePeer::new(Elicit::None), "get_scope", json!({}))
        .await;
    assert_eq!(ok(&r)["max_parallel_per_host"], 4, "{}", r.text);
}
