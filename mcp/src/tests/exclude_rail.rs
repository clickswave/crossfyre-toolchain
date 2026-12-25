//! A destination the scope file excludes is out, under whatever entry would have let it
//! in: refused before anything is sent, named by the exclusion that keeps it out, and
//! carried to every engine with the entries, so a fence an engine keeps itself has the
//! same holes.

use super::support::*;
use serde_json::json;

fn names() -> FakeResolver {
    FakeResolver::default()
        .with("api.example.test", &["93.184.216.34"])
        .with("admin.example.test", &["93.184.216.35"])
        .with("git.corp.example.test", &["93.184.216.36"])
}

const EXCLUDE: &str = r#"exclude = ["admin.example.test", "*.corp.example.test", "10.20.0.5"]"#;

fn entries() -> Vec<String> {
    vec!["*.example.test".into(), "10.20.0.0/24".into()]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_excluded_host_is_refused_unsent_and_the_exclusion_is_named() {
    let t = scope(&entries(), EXCLUDE).resolver(names()).build();
    let peer = FakePeer::new(Elicit::None);
    for (url, by) in [
        ("http://admin.example.test/", "!admin.example.test"),
        ("https://git.corp.example.test/x", "!*.corp.example.test"),
    ] {
        let r = t
            .call(
                &peer,
                "send_http_request",
                json!({"method": "GET", "url": url}),
            )
            .await;
        assert_eq!(reason(&r), "out_of_scope", "{url}: {}", r.text);
        assert!(r.text.contains(&format!("excluded by {by}")), "{}", r.text);
    }

    let r = t
        .call(
            &peer,
            "check_scope",
            json!({"targets": [
                "api.example.test", "admin.example.test", "https://git.corp.example.test/",
                "10.20.0.6", "10.20.0.5", "10.20.0.0/29", "10.20.0.8/29"
            ]}),
        )
        .await;
    let v = ok(&r);
    let got: Vec<(bool, serde_json::Value)> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["admitted"].as_bool().unwrap(), x["excluded_by"].clone()))
        .collect();
    assert_eq!(
        got,
        [
            (true, json!(null)),
            (false, json!("!admin.example.test")),
            (false, json!("!*.corp.example.test")),
            (true, json!(null)),
            (false, json!("!10.20.0.5")),
            (false, json!("!10.20.0.5")),
            (true, json!(null)),
        ],
        "{}",
        r.text
    );

    let r = t.call(&peer, "get_scope", json!({})).await;
    assert_eq!(
        ok(&r)["exclude"],
        json!(["admin.example.test", "*.corp.example.test", "10.20.0.5"]),
        "{}",
        r.text
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_engines_are_handed_the_exclusions_with_the_entries() {
    let voyage = stub_engine(StubOpts::default()).await;
    let t = scope(&entries(), EXCLUDE)
        .resolver(names())
        .engine("voyage", voyage.port)
        .build();
    ok(&t
        .call(
            &FakePeer::new(Elicit::None),
            "find_subdomains",
            json!({"domain": "example.test", "words": ["www"], "wait_seconds": 5}),
        )
        .await);
    let op = &voyage.ops()[0];
    let fence = json!([
        "*.example.test",
        "10.20.0.0/24",
        "!admin.example.test",
        "!*.corp.example.test",
        "!10.20.0.5"
    ]);
    assert_eq!(op["scope"], fence, "{op}");
    assert_eq!(op["rate_cap"]["hosts"], fence, "{op}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_under_a_zone_that_is_wholly_excluded_is_refused() {
    let voyage = stub_engine(StubOpts::default()).await;
    let t = scope(&entries(), EXCLUDE)
        .engine("voyage", voyage.port)
        .build();
    let r = t
        .call(
            &FakePeer::new(Elicit::None),
            "find_subdomains",
            json!({"domain": "corp.example.test", "words": ["www"]}),
        )
        .await;
    assert_eq!(reason(&r), "out_of_scope", "{}", r.text);
    assert!(voyage.ops().is_empty());
}

/// A name with letters outside ASCII is sent to, and excluded, in its `xn--` form, so
/// check_scope answers for that form whether it is asked about a URL or a bare name.
#[tokio::test]
async fn check_scope_reads_a_bare_host_as_the_tools_do() {
    let t = scope(
        &["*.example.test".into(), "8.0.0.0/24".into()],
        r#"exclude = ["xn--bcher-kva.example.test"]"#,
    )
    .build();
    let r = t
        .call(
            &FakePeer::new(Elicit::None),
            "check_scope",
            json!({"targets": [
                "http://b\u{fc}cher.example.test/", "b\u{fc}cher.example.test",
                "b\u{fc}cher.example.test:80", "http://010.0.0.5/", "010.0.0.5"
            ]}),
        )
        .await;
    let v = ok(&r);
    let got: Vec<_> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["host"].clone(),
                x["admitted"].clone(),
                x["excluded_by"].clone(),
            )
        })
        .collect();
    let out = (
        json!("xn--bcher-kva.example.test"),
        json!(false),
        json!("!xn--bcher-kva.example.test"),
    );
    let octal = (json!("8.0.0.5"), json!(true), json!(null));
    assert_eq!(
        got,
        [out.clone(), out.clone(), out, octal.clone(), octal],
        "{}",
        r.text
    );
}
