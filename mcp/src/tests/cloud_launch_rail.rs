//! The Cloud launch tools: held to the scope file before anything is sent, confirmed
//! once, carrying only what their type allows, and followed while they run.

use super::fake_cloud::{self, KEY, Resp, World, cid, uuid};
use super::support::*;
use crate::cloud::Listing;
use cfx_cloud_wire::{self as wire, IdKind};
use serde_json::json;

fn starts(cloud: &fake_cloud::FakeCloud) -> Vec<fake_cloud::Req> {
    cloud
        .requests()
        .into_iter()
        .filter(|r| r.route == "scans/start")
        .collect()
}

/// What a Cloud scan sends is not counted here, so a scope file with a request budget
/// lets none start, and the same launch without one goes.
#[tokio::test]
async fn a_launch_is_refused_when_the_scope_file_sets_a_request_budget() {
    for (extra, goes) in [
        ("max_requests_total = 1000", false),
        ("max_requests_per_hour = 1000", false),
        ("", true),
    ] {
        let world = World::new("launch");
        let (t, cloud, world) = fake_cloud::server_with(&["app.example.com"], extra, world).await;
        let peer = FakePeer::new(Elicit::Accept);
        let args = json!({"urls": ["https://app.example.com/"]});
        let r = t.call(&peer, "start_vuln_scan", args).await;
        if goes {
            ok(&r);
            assert_eq!(starts(&cloud).len(), 1);
        } else {
            assert_eq!(reason(&r), "budget_unavailable", "{}", r.text);
            assert_eq!(peer.asked(), 0);
            assert!(starts(&cloud).is_empty());
            assert!(world.lock().unwrap().started.is_empty());
        }
    }
}

/// A Cloud scan cannot be given the headers a program asks for, so a scope file that sets
/// one for its hosts lets none start, and one with no hosts holds none back.
#[tokio::test]
async fn a_launch_is_refused_when_the_scope_file_sets_request_headers() {
    let headers = "[request_headers]\n\"X-HackerOne-Research\" = \"me-1234\"";
    for (entries, extra, goes) in [
        (&["app.example.com"][..], headers, false),
        (&["app.example.com"], "", true),
        (&[], headers, true),
    ] {
        let world = World::new("launch");
        let (t, cloud, _) = fake_cloud::server_with(entries, extra, world).await;
        let peer = FakePeer::new(Elicit::Accept);
        for (tool, args) in [
            ("start_crawl", json!({"url": "https://app.example.com/"})),
            (
                "start_vuln_scan",
                json!({"urls": ["https://app.example.com/"]}),
            ),
        ] {
            let r = t.call(&peer, tool, args).await;
            if goes {
                ok(&r);
            } else {
                assert_eq!(reason(&r), "headers_unavailable", "{}", r.text);
                assert!(r.text.contains("X-HackerOne-Research"), "{}", r.text);
                assert!(!r.text.contains("me-1234"), "{}", r.text);
            }
        }
        assert_eq!(starts(&cloud).len(), if goes { 2 } else { 0 });
        assert_eq!(peer.asked(), usize::from(goes));
    }
}

/// The rate a person wrote for the file's hosts does not reach the nodes, so the question,
/// the approval form and the result say so. A rate nobody wrote is not mentioned.
#[tokio::test]
async fn a_launch_says_when_the_scope_files_rate_does_not_hold_it() {
    let app = &["app.example.com"][..];
    for policy in ["risky", "always"] {
        for (entries, extra, said) in [
            (app, "requests_per_second_per_host = 2", true),
            (app, "max_parallel_per_host = 1", true),
            (app, "", false),
            (&[], "requests_per_second_per_host = 2", false),
        ] {
            let mut world = World::new("launch");
            world.policy = policy;
            let (t, _, _) = fake_cloud::server_with(entries, extra, world).await;
            let peer = FakePeer::new(Elicit::Accept);
            let args = json!({"url": "https://app.example.com/"});
            let v = ok(&t.call(&peer, "start_crawl", args).await).clone();
            assert!(v["scan_id"].as_str().unwrap().starts_with("cs_"), "{v}");
            let note = v["rate_note"].as_str().unwrap_or("");
            assert_eq!(note.contains("the platform's own pace"), said, "{v}");
            assert_eq!(peer.asked(), 1, "{policy}");
            let q = peer.questions.lock().unwrap()[0].clone();
            assert_eq!(q.contains("the platform's own pace"), said, "{policy}: {q}");
        }
    }
}

#[tokio::test]
async fn a_launch_outside_the_scope_file_sends_nothing() {
    // The workspace confirmed app.example.com and *.example.org for the key; the scope
    // file lists app.example.com alone.
    let (t, cloud, world) = fake_cloud::server(&["app.example.com"], World::new("launch")).await;
    let peer = FakePeer::new(Elicit::Accept);
    let before = cloud.requests().len();
    for (tool, args) in [
        (
            "start_vuln_scan",
            json!({"urls": ["https://www.example.org/"]}),
        ),
        (
            "start_vuln_scan",
            json!({"urls": ["https://app.example.com/", "https://evil.example/"]}),
        ),
        ("start_crawl", json!({"url": "https://api.example.com/"})),
        ("start_recon", json!({"domain": "example.org"})),
        ("start_port_scan", json!({"targets": ["10.9.0.0/24"]})),
    ] {
        let r = t.call(&peer, tool, args.clone()).await;
        assert_eq!(
            reason(&r),
            "out_of_local_scope",
            "{tool} {args}: {}",
            r.text
        );
        assert!(!refused_list(&r).is_empty(), "{}", r.text);
    }
    // Not a request of any kind, not even the scope list for the confirmation.
    assert_eq!(cloud.requests().len(), before, "{:?}", cloud.routes());
    assert_eq!(peer.asked(), 0);
    assert!(world.lock().unwrap().started.is_empty());
    let r = t
        .call(
            &peer,
            "start_vuln_scan",
            json!({"urls": ["https://app.example.com/", "https://evil.example/"]}),
        )
        .await;
    let refused = refused_list(&r);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["host"], "evil.example");
    assert_eq!(refused[0]["at"], "local_scope");
    let line = t.audit_lines().pop().unwrap();
    assert_eq!(line["reason"], "out_of_local_scope");
    assert_eq!(line["backend"], "local");

    // In both: sent, and started.
    let r = t
        .call(
            &peer,
            "start_vuln_scan",
            json!({"urls": ["https://app.example.com/"]}),
        )
        .await;
    let v = ok(&r);
    assert_eq!(v["backend"], "cloud");
    assert!(v["scan_id"].as_str().unwrap().starts_with("cs_"));
    assert_eq!(starts(&cloud).len(), 1);
}

/// A name is judged in the form the nodes look it up by, and sent in it, so a spelling of
/// an excluded name that maps to it is refused as the plain one is.
#[tokio::test]
async fn a_name_is_judged_and_sent_in_the_form_it_is_looked_up_by() {
    let mut world = World::new("launch");
    world.scope.push(("*.example.com".into(), true));
    let exclude = "exclude = [\"*.corp.example.com\", \"*.xn--bcher-kva.example.com\"]";
    let (t, cloud, _) = fake_cloud::server_with(&["*.example.com"], exclude, world).await;
    let peer = FakePeer::new(Elicit::Accept);
    let before = cloud.requests().len();
    for name in [
        "corp.example.com",
        "\u{ff43}orp.example.com",
        "b\u{fc}cher.example.com",
    ] {
        for (tool, args) in [
            ("start_recon", json!({"domain": name, "mode": "active"})),
            ("start_recon", json!({"domain": name})),
            (
                "start_port_scan",
                json!({"targets": [format!("vpn.{name}")], "ports": "443"}),
            ),
        ] {
            let r = t.call(&peer, tool, args.clone()).await;
            assert_eq!(reason(&r), "out_of_local_scope", "{args}: {}", r.text);
        }
    }
    assert_eq!(cloud.requests().len(), before, "{:?}", cloud.routes());

    let sent = "xn--mller-kva.example.com";
    let recon = json!({"domain": "m\u{fc}ller.example.com"});
    ok(&t.call(&peer, "start_recon", recon).await);
    let scan = json!({"targets": ["m\u{fc}ller.example.com"], "ports": "443"});
    ok(&t.call(&peer, "start_port_scan", scan).await);
    for req in starts(&cloud) {
        assert_eq!(req.body["targets"], json!([sent]));
    }
    assert_eq!(starts(&cloud).len(), 2);
}

/// A target its launch type cannot read is named with why, in a sentence that is whole
/// for a host named `auth`.
#[tokio::test]
async fn a_target_that_is_not_accepted_is_said_whole() {
    let (t, cloud, _world) = fake_cloud::server(&["auth.example.com"], World::new("launch")).await;
    let before = cloud.requests().len();
    let r = t
        .call(
            &FakePeer::new(Elicit::Accept),
            "start_port_scan",
            json!({"targets": ["auth.example.com:443"]}),
        )
        .await;
    assert_eq!(reason(&r), "invalid_arguments", "{}", r.text);
    assert_said_whole(
        &r,
        "The target auth.example.com:443 was not accepted: not a host or address (a port \
         scan's ports go in ports, not the target)",
    );
    assert_eq!(cloud.requests().len(), before, "{:?}", cloud.routes());
}

#[tokio::test]
async fn an_empty_scope_file_narrows_nothing_and_the_platform_decides() {
    let (t, cloud, world) = fake_cloud::server(&[], World::new("launch")).await;
    let peer = FakePeer::new(Elicit::None);
    // Confirmed for the key: started.
    let v = ok(&t
        .call(
            &peer,
            "start_recon",
            json!({"domain": "staging.example.org", "mode": "active"}),
        )
        .await)
    .clone();
    assert_eq!(v["status"], "running");
    assert_eq!(v["poll_after_seconds"], 10);
    // Not confirmed for the key: the platform refuses, naming the target.
    let r = t
        .call(
            &peer,
            "start_port_scan",
            json!({"targets": ["10.9.0.5", "app.example.com"]}),
        )
        .await;
    assert_eq!(reason(&r), "out_of_scope", "{}", r.text);
    let refused = refused_list(&r);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["host"], "10.9.0.5");
    assert_eq!(refused[0]["at"], "cloud_scope");
    assert_eq!(world.lock().unwrap().started.len(), 1);
    // An empty workspace scope, and one with nothing confirmed for the key.
    world
        .lock()
        .unwrap()
        .scope
        .iter_mut()
        .for_each(|e| e.1 = false);
    let r = t
        .call(
            &peer,
            "start_crawl",
            json!({"url": "https://app.example.com/"}),
        )
        .await;
    assert_eq!(reason(&r), "scope_not_attested", "{}", r.text);
    world.lock().unwrap().scope.clear();
    let r = t
        .call(
            &peer,
            "start_crawl",
            json!({"url": "https://app.example.com/"}),
        )
        .await;
    assert_eq!(reason(&r), "scope_empty", "{}", r.text);
    assert_eq!(starts(&cloud).len(), 4);
}

#[tokio::test]
async fn each_launch_carries_its_targets_and_only_its_own_options() {
    let mut w = World::new("launch");
    w.scope.push(("10.9.0.0/24".into(), true));
    let (t, cloud, world) = fake_cloud::server(&[], w).await;
    let peer = FakePeer::new(Elicit::None);
    let node = cid(IdKind::Node, 901);
    let cases = [
        (
            "start_recon",
            json!({"domain": "example.org", "node_ids": [node]}),
            json!({"type": "recon", "targets": ["example.org"], "node_ids": [uuid(901)],
                   "options": {}}),
        ),
        (
            "start_port_scan",
            json!({"targets": ["10.9.0.0/25", "10.9.0.7"], "ports": "22,80,8000-8100"}),
            json!({"type": "port_scan", "targets": ["10.9.0.0/25", "10.9.0.7"], "node_ids": [],
                   "options": {"ports": "22,80,8000-8100"}}),
        ),
        (
            "start_crawl",
            json!({"url": "https://app.example.com/", "max_depth": 2, "max_pages": 50}),
            json!({"type": "crawl", "targets": ["https://app.example.com/"], "node_ids": [],
                   "options": {"max_depth": 2, "max_pages": 50}}),
        ),
        (
            "start_content_discovery",
            json!({"url": "https://app.example.com/", "wordlist": "common",
                   "extensions": ["php"], "recurse": true}),
            json!({"type": "content_discovery", "targets": ["https://app.example.com/"],
                   "node_ids": [], "options": {"wordlist": "common", "extensions": ["php"],
                   "recurse": true}}),
        ),
        (
            "start_vuln_scan",
            json!({"urls": ["https://app.example.com/a", "https://app.example.com/b"],
                   "severity_min": "high", "tags": ["cve"]}),
            json!({"type": "vuln_scan",
                   "targets": ["https://app.example.com/a", "https://app.example.com/b"],
                   "node_ids": [], "options": {"severity_min": "high", "tags": ["cve"]}}),
        ),
        (
            "start_authz_scan",
            json!({"url": "https://app.example.com/", "identities": ["admin", "viewer"]}),
            json!({"type": "authz_scan", "targets": ["https://app.example.com/"],
                   "node_ids": [], "options": {"identities": ["admin", "viewer"]}}),
        ),
    ];
    let mut ids = std::collections::HashSet::new();
    for (tool, args, want) in cases {
        let r = t.call(&peer, tool, args).await;
        ok(&r);
        // Each ends before the next, as a key may have only five running.
        fake_cloud::end_scans(&world);
        let sent = starts(&cloud).pop().unwrap();
        let mut body = sent.body.clone();
        let rid = body.as_object_mut().unwrap().remove("request_id").unwrap();
        assert!(rid.as_str().unwrap().starts_with("r_"), "{rid}");
        assert!(ids.insert(rid), "a request_id was reused");
        assert_eq!(body, want, "{tool}");
        assert_eq!(sent.header(wire::header::TOOL), Some(tool));
        assert_eq!(sent.raw.matches(&KEY[4..]).count(), 1);
    }
    // No schema takes anything else, and the wrong type's option is refused before
    // anything is sent.
    let n = starts(&cloud).len();
    for (tool, args) in [
        (
            "start_crawl",
            json!({"url": "https://app.example.com/", "follow_external": true}),
        ),
        (
            "start_crawl",
            json!({"url": "https://app.example.com/", "max_depth": 11}),
        ),
        (
            "start_port_scan",
            json!({"targets": ["app.example.com"], "ports": "1-2001"}),
        ),
        (
            "start_port_scan",
            json!({"targets": ["app.example.com:443"]}),
        ),
        ("start_vuln_scan", json!({"urls": []})),
        (
            "start_vuln_scan",
            json!({"urls": vec!["https://app.example.com/"; 21]}),
        ),
        ("start_vuln_scan", json!({"urls": ["app.example.com"]})),
        (
            "start_authz_scan",
            json!({"url": "https://app.example.com/", "identities": []}),
        ),
        (
            "start_recon",
            json!({"domain": "example.org", "node_ids": ["n1"]}),
        ),
        ("start_recon", json!({"domain": "10.0.0.1"})),
        (
            "start_recon",
            json!({"domain": "example.org", "wait_seconds": 51}),
        ),
    ] {
        let r = t.call(&peer, tool, args.clone()).await;
        assert_eq!(reason(&r), "invalid_arguments", "{tool} {args}: {}", r.text);
    }
    assert_eq!(starts(&cloud).len(), n);
}

#[tokio::test]
async fn a_read_key_lists_no_launch_and_sends_none() {
    let (t, cloud, _) = fake_cloud::server(&[], World::new("read")).await;
    assert_eq!(t.mcp.backends().cloud, Some(Listing::Read));
    let peer = FakePeer::new(Elicit::Accept);
    let r = t
        .call(
            &peer,
            "start_crawl",
            json!({"url": "https://app.example.com/"}),
        )
        .await;
    assert_eq!(reason(&r), "permission_denied", "{}", r.text);
    assert!(starts(&cloud).is_empty());
    assert_eq!(peer.asked(), 0);

    let (t, _, _) = fake_cloud::server(&[], World::new("launch")).await;
    let listed: Vec<String> = crate::server::tool_list(&t.mcp.backends())
        .into_iter()
        .map(|t| t.name.to_string())
        .collect();
    let before = crate::tools::NAMES.len() + crate::cloud::READ_NAMES.len();
    assert_eq!(listed.len(), before + crate::cloud::LAUNCH_NAMES.len());
    assert_eq!(listed[before..], crate::cloud::LAUNCH_NAMES);
}

#[tokio::test]
async fn the_person_confirms_once_and_a_no_holds() {
    let (t, cloud, _) = fake_cloud::server(&[], World::new("launch")).await;
    let yes = FakePeer::new(Elicit::Accept);
    let crawl = json!({"url": "https://app.example.com/"});
    ok(&t.call(&yes, "start_crawl", crawl.clone()).await);
    ok(&t.call(&yes, "start_crawl", crawl.clone()).await);
    assert_eq!(yes.asked(), 1);
    let q = yes.questions.lock().unwrap()[0].clone();
    assert!(q.contains("Acme staging"), "{q}");
    assert!(q.contains("app.example.com, *.example.org"), "{q}");
    let line = t.audit_lines().pop().unwrap();
    assert_eq!(line["confirmation"], "form");
    assert!(line["scan_id"].as_str().unwrap().starts_with("cs_"));

    let (t, cloud2, _) = fake_cloud::server(&[], World::new("launch")).await;
    let no = FakePeer::new(Elicit::Decline);
    let r = t.call(&no, "start_crawl", crawl.clone()).await;
    assert_eq!(reason(&r), "declined");
    let r = t.call(&no, "start_crawl", crawl.clone()).await;
    assert_eq!(reason(&r), "declined");
    assert_eq!(no.asked(), 1);
    assert!(starts(&cloud2).is_empty());

    // A client with no form: the key's own attestation, and the audit says so.
    let (t, _, _) = fake_cloud::server(&[], World::new("launch")).await;
    let none = FakePeer::new(Elicit::None);
    ok(&t.call(&none, "start_crawl", crawl).await);
    assert_eq!(
        t.audit_lines().pop().unwrap()["confirmation"],
        "key_attestation"
    );
    assert_eq!(starts(&cloud).len(), 2);
}

/// A workspace scope too long for one question is counted, not cut: the question still
/// ends in what the person confirms.
#[tokio::test]
async fn a_long_workspace_scope_does_not_cut_the_launch_question_short() {
    let mut w = World::new("launch");
    let label = "h".repeat(60);
    let more: Vec<String> = (10..59)
        .map(|n| format!("{label}.{label}.w{n}.example.net"))
        .collect();
    w.scope.extend(more.iter().map(|e| (e.clone(), true)));
    let (t, _, _) = fake_cloud::server(&["app.example.com"], w).await;
    let yes = FakePeer::new(Elicit::Accept);
    let crawl = json!({"url": "https://app.example.com/"});
    ok(&t.call(&yes, "start_crawl", crawl).await);
    let q = yes.questions.lock().unwrap()[0].clone();
    assert!(q.contains("every destination on this list."), "{q}");
    assert!(q.ends_with("held to the scope file's entries."), "{q}");
    let shown = more.iter().filter(|e| q.contains(e.as_str())).count();
    // Beside those, the two entries the workspace starts with.
    assert!((20..49).contains(&shown), "{shown}: {q}");
    assert!(q.contains(&format!("and {} more.", 49 - shown)), "{q}");
}

#[tokio::test]
async fn a_launch_is_followed_while_it_runs() {
    let mut w = World::new("launch");
    w.advance = 3;
    let (t, _, _) = fake_cloud::server(&[], w).await;
    let peer = FakePeer::new(Elicit::None);
    let v = ok(&t
        .call(
            &peer,
            "start_vuln_scan",
            json!({"urls": ["https://app.example.com/"], "wait_seconds": 5}),
        )
        .await)
    .clone();
    assert_eq!(v["status"], "completed");
    assert_eq!(v["poll_after_seconds"], 0);
    let p = peer.progress.lock().unwrap().clone();
    assert_eq!(
        p,
        vec![
            (3.0, Some(10.0)),
            (6.0, Some(10.0)),
            (9.0, Some(10.0)),
            (10.0, Some(10.0))
        ]
    );
    let m = peer.progress_messages.lock().unwrap().clone();
    assert!(m[0].contains("probing"), "{m:?}");

    // Cancelled while it waits: the call ends, the scan goes on.
    let mut w = World::new("launch");
    w.advance = 0;
    let (t, _, world) = fake_cloud::server(&[], w).await;
    let ct = tokio_util::sync::CancellationToken::new();
    let c2 = ct.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        c2.cancel();
    });
    let r = t
        .call_ct(
            &peer,
            "start_crawl",
            json!({"url": "https://app.example.com/", "wait_seconds": 30}),
            ct,
        )
        .await;
    assert_eq!(reason(&r), "cancelled", "{}", r.text);
    assert_eq!(world.lock().unwrap().scans[0]["status"], "running");
}

#[tokio::test]
async fn a_retried_launch_starts_one_scan() {
    let mut w = World::new("launch");
    w.queue("scans/start", Resp::hangup());
    let (t, cloud, world) = fake_cloud::server(&[], w).await;
    let peer = FakePeer::new(Elicit::None);
    let v = ok(&t
        .call(
            &peer,
            "start_crawl",
            json!({"url": "https://app.example.com/"}),
        )
        .await)
    .clone();
    assert!(v["scan_id"].as_str().unwrap().starts_with("cs_"));
    let sent = starts(&cloud);
    assert_eq!(sent.len(), 2, "one dropped, one retried");
    assert_eq!(sent[0].body["request_id"], sent[1].body["request_id"]);
    assert_eq!(world.lock().unwrap().started.len(), 1);
    let line = t.audit_lines().pop().unwrap();
    assert_eq!(line["decision"], "ok");
}

#[tokio::test]
async fn the_platforms_refusals_of_a_launch_say_what_to_do() {
    let mut w = World::new("launch");
    w.queue(
        "scans/start",
        Resp::with(
            402,
            json!({"reason": "plan_feature", "feature": "authz_engine"}),
        ),
    );
    w.queue(
        "scans/start",
        Resp::with(
            400,
            json!({"reason": "node_unavailable", "nodes": [uuid(902)]}),
        ),
    );
    w.queue("scans/start", Resp::refusal(429, wire::Reason::ScanLimit));
    w.queue(
        "scans/start",
        Resp::refusal(403, wire::Reason::ApprovalRequired),
    );
    w.queue(
        "scans/start",
        Resp::refusal(403, wire::Reason::PolicyPrivate),
    );
    let (t, _, _) = fake_cloud::server(&[], w).await;
    let peer = FakePeer::new(Elicit::None);
    let authz = json!({"url": "https://app.example.com/", "identities": ["admin"]});
    let r = t.call(&peer, "start_authz_scan", authz.clone()).await;
    assert_eq!(reason(&r), "plan_feature");
    assert!(
        r.text.contains("\"feature\":\"authz_engine\""),
        "{}",
        r.text
    );
    let r = t.call(&peer, "start_authz_scan", authz.clone()).await;
    assert_eq!(reason(&r), "node_unavailable");
    assert!(r.text.contains(&cid(IdKind::Node, 902)), "{}", r.text);
    let r = t.call(&peer, "start_authz_scan", authz.clone()).await;
    assert_eq!(reason(&r), "scan_limit");
    let r = t.call(&peer, "start_authz_scan", authz.clone()).await;
    assert_eq!(reason(&r), "approval_required");
    assert!(r.text.contains("Register a phone"), "{}", r.text);
    let r = t.call(&peer, "start_authz_scan", authz).await;
    assert_eq!(reason(&r), "policy_private");
    assert!(
        r.text.contains("privacy policy is private") && r.text.contains("nothing was started"),
        "{}",
        r.text
    );
}

#[tokio::test]
async fn a_launch_the_platform_made_keeps_its_handle_when_a_later_request_fails() {
    // Started, then one read of it fails while the call follows it.
    let mut w = World::new("launch");
    w.queue("scans/get", Resp::refusal(500, wire::Reason::Internal));
    let (t, _, world) = fake_cloud::server(&[], w).await;
    let peer = FakePeer::new(Elicit::None);
    let follow = json!({"url": "https://app.example.com/", "wait_seconds": 5});
    let r = t.call(&peer, "start_crawl", follow.clone()).await;
    let v = ok(&r).clone();
    assert!(v["scan_id"].as_str().unwrap().starts_with("cs_"), "{v}");
    assert_eq!(v["status"], "running");
    assert!(v["poll_after_seconds"].as_u64().unwrap() > 0, "{v}");
    assert!(
        v["cloud_error"]
            .as_str()
            .unwrap()
            .contains("cloud_unavailable")
    );
    assert!(
        !r.text.contains("nothing was read or started"),
        "{}",
        r.text
    );
    assert!(r.text.contains("get_scan"), "{}", r.text);
    assert_eq!(world.lock().unwrap().started.len(), 1);
    let line = t.audit_lines().pop().unwrap();
    assert_eq!(line["decision"], "ok", "{line}");
    assert_eq!(line["scan_id"], v["scan_id"]);
    assert_eq!(line["result"]["cloud_error"], v["cloud_error"]);

    // Rate limited while following: the handle, and not asked again before the limit.
    let mut w = World::new("launch");
    w.rate_limit_after = Some(2);
    let (t, _, _) = fake_cloud::server(&[], w).await;
    let v = ok(&t.call(&peer, "start_crawl", follow).await).clone();
    assert!(v["scan_id"].as_str().unwrap().starts_with("cs_"), "{v}");
    assert!(v["cloud_error"].as_str().unwrap().contains("rate_limited"));
    assert_eq!(v["poll_after_seconds"], 60);

    // Held for a person, and the wait for the decision fails: the ap_ handle.
    let mut w = World::new("launch");
    w.policy = "always";
    w.phones = vec!["Pixel 8"];
    w.queue("approvals/wait", Resp::refusal(500, wire::Reason::Internal));
    let (t, _, world) = fake_cloud::server(&[], w).await;
    let urls = json!({"urls": ["https://app.example.com/"]});
    let r = t.call(&peer, "start_vuln_scan", urls.clone()).await;
    let v = ok(&r).clone();
    assert!(v["scan_id"].as_str().unwrap().starts_with("ap_"), "{v}");
    assert_eq!(v["status"], "awaiting_approval");
    assert!(v["cloud_error"].is_string(), "{v}");
    assert!(
        !r.text.contains("nothing was read or started"),
        "{}",
        r.text
    );
    let pending = |w: &World| w.approvals.values().all(|a| a["status"] == "pending");
    assert!(pending(&world.lock().unwrap()));

    // The person answers in the form and the decision cannot be sent.
    let mut w = World::new("launch");
    w.policy = "always";
    w.queue(
        "approvals/decide",
        Resp::refusal(500, wire::Reason::Internal),
    );
    let (t, _, _) = fake_cloud::server(&[], w).await;
    let yes = FakePeer::new(Elicit::Accept);
    let v = ok(&t.call(&yes, "start_vuln_scan", urls.clone()).await).clone();
    assert!(v["scan_id"].as_str().unwrap().starts_with("ap_"), "{v}");
    assert_eq!(v["status"], "awaiting_approval");
    assert!(v["cloud_error"].is_string(), "{v}");

    // Approved and launched, and the scan it became cannot be read just now.
    let mut w = World::new("launch");
    w.policy = "always";
    w.phones = vec!["Pixel 8"];
    w.decide_on_wait = Some((1, "approved", "phone"));
    w.queue("scans/get", Resp::refusal(500, wire::Reason::Internal));
    let (t, _, _) = fake_cloud::server(&[], w).await;
    let v = ok(&t.call(&peer, "start_vuln_scan", urls.clone()).await).clone();
    assert!(v["scan_id"].as_str().unwrap().starts_with("ap_"), "{v}");
    assert_eq!(v["status"], "launching");
    assert!(
        v["approval"]["scan_id"]
            .as_str()
            .unwrap()
            .starts_with("cs_"),
        "{v}"
    );
    assert!(v["cloud_error"].is_string(), "{v}");

    // No answer to either try of scans/start: it may have been made.
    let mut w = World::new("launch");
    w.queue("scans/start", Resp::hangup());
    w.queue("scans/start", Resp::hangup());
    let (t, _, _) = fake_cloud::server(&[], w).await;
    let r = t.call(&peer, "start_vuln_scan", urls).await;
    assert_eq!(reason(&r), "cloud_unavailable", "{}", r.text);
    assert!(r.text.contains("may have been made"), "{}", r.text);
    assert!(r.text.contains("list_scans"), "{}", r.text);
    assert!(
        !r.text.contains("nothing was read or started"),
        "{}",
        r.text
    );
}

#[tokio::test]
async fn a_launch_key_whose_owner_may_no_longer_launch_loses_its_launch_tools() {
    let (t, cloud, world) = fake_cloud::server(&[], World::new("launch")).await;
    assert_eq!(t.mcp.backends().cloud, Some(Listing::Launch));
    let peer = FakePeer::new(Elicit::None);
    // Demoted in the workspace since the server started.
    world.lock().unwrap().role_may_launch = false;
    let r = t
        .call(
            &peer,
            "start_crawl",
            json!({"url": "https://app.example.com/"}),
        )
        .await;
    assert_eq!(reason(&r), "permission_denied", "{}", r.text);
    assert!(r.text.contains("role"), "{}", r.text);
    assert!(r.text.contains("Viewer"), "{}", r.text);
    // What the platform says the key may do now decides the list, and the client is told.
    assert_eq!(t.mcp.backends().cloud, Some(Listing::Read));
    assert_eq!(
        peer.list_changed.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        cloud.routes().iter().filter(|r| *r == "whoami").count(),
        2,
        "{:?}",
        cloud.routes()
    );
    let line = t.audit_lines().pop().unwrap();
    assert_eq!(line["cloud_call_ids"].as_array().map(Vec::len), Some(2));
    assert!(world.lock().unwrap().scans.is_empty());
}

#[tokio::test]
async fn the_platform_checks_the_launch_before_it_makes_anything() {
    let (t, cloud, world) = fake_cloud::server(&[], World::new("launch")).await;
    let peer = FakePeer::new(Elicit::None);
    let crawl = |node: Option<u32>| {
        let mut a = json!({"url": "https://app.example.com/"});
        if let Some(n) = node {
            a["node_ids"] = json!([cid(IdKind::Node, n)]);
        }
        a
    };
    // A node that is offline, and one the workspace does not have.
    for n in [902, 999] {
        let r = t.call(&peer, "start_crawl", crawl(Some(n))).await;
        assert_eq!(reason(&r), "node_unavailable", "{}", r.text);
        assert!(r.text.contains(&cid(IdKind::Node, n)), "{}", r.text);
    }
    // Out of scope is refused before the nodes are looked at.
    world.lock().unwrap().nodes[0]["status"] = json!("offline");
    let r = t
        .call(
            &peer,
            "start_crawl",
            json!({"url": "https://elsewhere.example/"}),
        )
        .await;
    assert_eq!(reason(&r), "out_of_scope", "{}", r.text);
    assert_eq!(refused_list(&r)[0]["host"], "elsewhere.example");
    let r = t.call(&peer, "start_crawl", crawl(None)).await;
    assert_eq!(reason(&r), "no_online_node", "{}", r.text);
    world.lock().unwrap().nodes[0]["status"] = json!("online");
    // A wordlist or a role the workspace does not have.
    let r = t
        .call(
            &peer,
            "start_content_discovery",
            json!({"url": "https://app.example.com/", "wordlist": "nosuch"}),
        )
        .await;
    assert_eq!(reason(&r), "invalid_arguments", "{}", r.text);
    assert!(r.text.contains("nosuch"), "{}", r.text);
    let r = t
        .call(
            &peer,
            "start_authz_scan",
            json!({"url": "https://app.example.com/", "identities": ["auditor"]}),
        )
        .await;
    assert_eq!(reason(&r), "invalid_arguments", "{}", r.text);
    assert!(world.lock().unwrap().scans.is_empty());
    assert_eq!(starts(&cloud).len(), 6);

    // Five running is the most one key may have.
    let (t, cloud, world) = fake_cloud::server(&[], World::new("launch")).await;
    for _ in 0..5 {
        ok(&t.call(&peer, "start_crawl", crawl(None)).await);
    }
    for _ in 0..5 {
        let r = t.call(&peer, "start_crawl", crawl(None)).await;
        assert_eq!(reason(&r), "scan_limit", "{}", r.text);
    }
    // Ten launches an hour, refused ones included, and the wait is the hour's rest.
    let r = t.call(&peer, "start_crawl", crawl(None)).await;
    assert_eq!(reason(&r), "rate_limited", "{}", r.text);
    let wait = r
        .text
        .split("\"retry_after_seconds\":")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap();
    assert!(wait > 3500 && wait <= 3600, "{wait}");
    assert_eq!(world.lock().unwrap().scans.len(), 5);
    assert_eq!(starts(&cloud).len(), 11);
}

/// The scope file's lines answering its own authorisation question, for `entries`.
fn answered_for(entries: &[&str]) -> String {
    let list: Vec<String> = entries.iter().map(|e| e.to_string()).collect();
    format!(
        "authorised_by = \"Ann Example, 2026-12-12\"\nauthorised_list_sha256 = \"{}\"",
        crate::scope_file::list_sha256(&list, &[], false, false)
    )
}

/// A client that says it shows forms and declines on its own: the scope file's answer
/// stands in for the launch question when the file holds every launch to its list,
/// and only then.
#[tokio::test]
async fn the_scope_files_answer_stands_for_the_launch_question_only_with_entries() {
    let crawl = json!({"url": "https://app.example.com/"});
    let entries = ["app.example.com"];
    let (t, cloud, _) =
        fake_cloud::server_with(&entries, &answered_for(&entries), World::new("launch")).await;
    let peer = FakePeer::new(Elicit::Decline);
    ok(&t.call(&peer, "start_crawl", crawl.clone()).await);
    ok(&t.call(&peer, "start_crawl", crawl.clone()).await);
    assert_eq!(peer.asked(), 0);
    assert_eq!(starts(&cloud).len(), 2);
    assert_eq!(
        t.audit_lines().pop().unwrap()["confirmation"],
        "authorised_by"
    );

    // Written for another list: no answer, and the client's no stands.
    let (t, cloud, _) = fake_cloud::server_with(
        &entries,
        &answered_for(&["other.example.com"]),
        World::new("launch"),
    )
    .await;
    let peer = FakePeer::new(Elicit::Decline);
    assert_eq!(
        reason(&t.call(&peer, "start_crawl", crawl.clone()).await),
        "declined"
    );
    assert_eq!(peer.asked(), 1);
    assert!(starts(&cloud).is_empty());

    // An answer for an empty list holds no launch to anything, so it answers nothing.
    let (t, cloud, _) =
        fake_cloud::server_with(&[], &answered_for(&[]), World::new("launch")).await;
    let peer = FakePeer::new(Elicit::Decline);
    assert_eq!(
        reason(&t.call(&peer, "start_crawl", crawl).await),
        "declined"
    );
    assert_eq!(peer.asked(), 1);
    assert!(starts(&cloud).is_empty());
}

/// A launch question declined sooner than a person could read it says the client
/// declined it, and how a person answers instead; a slower no is the person's.
#[tokio::test]
async fn a_launch_declined_sooner_than_a_person_says_the_client_gave_it() {
    let crawl = json!({"url": "https://app.example.com/"});
    let (t, cloud, _) = fake_cloud::server(&[], World::new("launch")).await;
    let peer = FakePeer::new(Elicit::Decline);
    for _ in 0..2 {
        let r = t.call(&peer, "start_crawl", crawl.clone()).await;
        assert_eq!(reason(&r), "declined");
        assert!(r.text.contains("sooner than a person"), "{}", r.text);
        assert!(r.text.contains("crossfyre mcp scope status"), "{}", r.text);
        assert!(!r.text.contains("The person did not"), "{}", r.text);
    }
    assert_eq!(peer.asked(), 1, "a no from the client is still remembered");

    let (t, _, _) = fake_cloud::server(&[], World::new("launch")).await;
    let r = t
        .call(
            &FakePeer::new(Elicit::Dismiss),
            "start_crawl",
            crawl.clone(),
        )
        .await;
    assert_eq!(reason(&r), "not_confirmed");
    assert!(r.text.contains("sooner than a person"), "{}", r.text);

    let (t, _, _) = fake_cloud::server(&[], World::new("launch")).await;
    let mut peer = FakePeer::new(Elicit::Decline);
    peer.answer_after = std::time::Duration::from_millis(1100);
    let r = t.call(&peer, "start_crawl", crawl).await;
    assert_eq!(reason(&r), "declined");
    assert!(r.text.contains("The person did not"), "{}", r.text);
    assert!(!r.text.contains("sooner than a person"), "{}", r.text);
    assert!(starts(&cloud).is_empty());
}

/// The scope file's exclusions, with no answer for its list.
fn unanswered_with(exclude: &[&str]) -> String {
    format!("exclude = {exclude:?}")
}

/// The scope file's exclusions and its answer for its list with them.
fn answered_with(entries: &[&str], exclude: &[&str]) -> String {
    let s = |l: &[&str]| l.iter().map(|e| e.to_string()).collect::<Vec<_>>();
    format!(
        "exclude = {:?}\nauthorised_by = \"Ann Example, 2026-12-12\"\n\
         authorised_list_sha256 = \"{}\"",
        s(exclude),
        crate::scope_file::list_sha256(&s(entries), &s(exclude), false, false)
    )
}

/// The platform's start cannot be told the scope file's exclusions, so neither the file's
/// answer nor the key's stands for a launch that reaches past them or past its entries: a
/// question that names what it reaches is asked, and a client that cannot ask is refused.
#[tokio::test]
async fn only_a_yes_that_names_it_stands_for_a_launch_that_reaches_past_the_file() {
    let authz = json!({"url": "https://app.example.com/", "identities": ["admin"]});
    let active = json!({"domain": "example.org", "mode": "active"});
    let port_scan = |ports| json!({"targets": ["app.example.com"], "ports": ports});
    let ssh_out: &[&str] = &["app.example.com:22"];
    let cases: [(&[&str], &[&str], &str, serde_json::Value); 17] = [
        (
            &["app.example.com"],
            &["app.example.com:22"],
            "start_port_scan",
            json!({"targets": ["app.example.com"]}),
        ),
        (
            &["app.example.com"],
            ssh_out,
            "start_port_scan",
            port_scan("80, 20 - 25"),
        ),
        (
            &["app.example.com"],
            ssh_out,
            "start_port_scan",
            port_scan("22"),
        ),
        (
            &["app.example.com"],
            ssh_out,
            "start_port_scan",
            port_scan("common-web"),
        ),
        (
            &["app.example.com"],
            &["app.example.com:8443"],
            "start_crawl",
            json!({"url": "https://app.example.com/"}),
        ),
        (
            &["app.example.com:443"],
            &[],
            "start_crawl",
            json!({"url": "https://app.example.com/"}),
        ),
        (
            &["app.example.com:443"],
            ssh_out,
            "start_crawl",
            json!({"url": "https://app.example.com/"}),
        ),
        (
            &["app.example.com:443"],
            ssh_out,
            "start_authz_scan",
            authz.clone(),
        ),
        (
            &["*.example.org"],
            &["admin.example.org"],
            "start_recon",
            json!({"domain": "example.org", "mode": "active"}),
        ),
        (
            &["*.example.org"],
            &["admin.example.org"],
            "start_recon",
            json!({"domain": "admin.example.org", "mode": "active"}),
        ),
        (
            &["*.example.org"],
            &["10.0.0.5"],
            "start_recon",
            active.clone(),
        ),
        (
            &["*.example.org"],
            &["10.0.0.0/24"],
            "start_recon",
            active.clone(),
        ),
        (&["*.example.org"], &["10.0.0.5:443"], "start_recon", active),
        (
            &["app.example.com"],
            &["app.example.com:8443"],
            "start_authz_scan",
            authz.clone(),
        ),
        (&["app.example.com:443"], &[], "start_authz_scan", authz),
        (
            &["app.example.com"],
            &["app.example.com:443"],
            "start_vuln_scan",
            json!({"urls": ["http://app.example.com/"]}),
        ),
        (
            &["app.example.com:80"],
            &[],
            "start_vuln_scan",
            json!({"urls": ["http://app.example.com/"]}),
        ),
    ];
    for (entries, exclude, tool, args) in cases {
        for file in [unanswered_with(exclude), answered_with(entries, exclude)] {
            let (t, cloud, _) = fake_cloud::server_with(entries, &file, World::new("launch")).await;
            let r = t
                .call(&FakePeer::new(Elicit::None), tool, args.clone())
                .await;
            assert_eq!(reason(&r), "not_confirmed", "{tool} {args}: {}", r.text);
            assert!(
                r.text.contains("does not answer for this launch"),
                "{}",
                r.text
            );
            assert!(
                r.text
                    .contains("a list of ports with none the file excludes"),
                "{}",
                r.text
            );
            assert!(starts(&cloud).is_empty(), "{tool} {args}");

            let (t, cloud, _) = fake_cloud::server_with(entries, &file, World::new("launch")).await;
            let peer = FakePeer::new(Elicit::Accept);
            let v = ok(&t.call(&peer, tool, args.clone()).await).clone();
            assert_eq!(peer.asked(), 1, "{tool} {args}");
            assert_eq!(starts(&cloud).len(), 1);
            let line = t.audit_lines().pop().unwrap();
            assert_eq!(line["confirmation"], "form");
            // The question, the result and the audit line each name what is reached.
            let kept_out = match exclude {
                [x] => *x,
                _ => "the scope file",
            };
            let past = line["result"]["past_scope_file"].as_array().unwrap();
            let past: Vec<&str> = past.iter().map(|p| p.as_str().unwrap()).collect();
            let named = |p: &&str| p.contains(kept_out);
            assert!(past.iter().any(named), "{tool} {args}: {past:?}");
            if !entries.contains(&"app.example.com") && tool != "start_recon" {
                assert!(past[0].starts_with("the scope file does not"), "{past:?}");
            }
            let q = peer.questions.lock().unwrap()[0].clone();
            let note = v["scope_note"].as_str().unwrap();
            for past in past {
                assert!(q.contains(past), "{tool} {args}: {q}");
                assert!(note.contains(past), "{tool} {args}: {note}");
            }
        }
    }
}

/// A yes covers the ways past the scope file its question named, so a launch that reaches
/// past it in another way is asked about too. A no to that is kept for such launches, and
/// those the file holds whole still start on the yes.
#[tokio::test]
async fn a_yes_does_not_cover_a_way_past_the_file_it_did_not_name() {
    let entries = ["app.example.com", "*.example.org"];
    let file = unanswered_with(&["app.example.com:22", "admin.example.org"]);
    let (t, cloud, _) = fake_cloud::server_with(&entries, &file, World::new("launch")).await;
    let whole = json!({"targets": ["app.example.com"], "ports": "80,443"});
    let ports = json!({"targets": ["app.example.com"]});
    let active = json!({"domain": "example.org", "mode": "active"});
    let yes = FakePeer::new(Elicit::Accept);
    let v = ok(&t.call(&yes, "start_port_scan", whole.clone()).await).clone();
    assert!(v.get("scope_note").is_none(), "{v}");
    assert_eq!(yes.asked(), 1);
    ok(&t.call(&yes, "start_port_scan", ports.clone()).await);
    assert_eq!(yes.asked(), 2);
    let q = yes.questions.lock().unwrap()[1].clone();
    assert!(q.contains("!app.example.com:22"), "{q}");
    ok(&t.call(&yes, "start_port_scan", ports.clone()).await);
    assert_eq!(yes.asked(), 2, "a way named once is not asked about again");

    let no = FakePeer::new(Elicit::Decline);
    let r = t.call(&no, "start_recon", active.clone()).await;
    assert_eq!(reason(&r), "declined", "{}", r.text);
    assert!(r.text.contains("!admin.example.org"), "{}", r.text);
    client_must_show_it(&r.text);
    assert_eq!(starts(&cloud).len(), 3);
    for (tool, args) in [("start_recon", active), ("start_port_scan", ports)] {
        let r = t.call(&no, tool, args).await;
        assert_eq!(reason(&r), "declined", "{}", r.text);
    }
    assert_eq!(no.asked(), 1, "the no is kept");
    ok(&t.call(&no, "start_port_scan", whole).await);
    assert_eq!(t.audit_lines().pop().unwrap()["confirmation"], "form");
    assert_eq!(starts(&cloud).len(), 4);
}

/// Every exclusion a launch reaches is named in its question, and a yes covers those alone:
/// one for a port scan of port 22 starts no scan that can reach an excluded port 3306, and
/// one that named both starts a scan that can reach either.
#[tokio::test]
async fn a_yes_covers_the_exclusions_its_question_named_and_no_other() {
    let entries = ["app.example.com"];
    let file = unanswered_with(&["app.example.com:22", "app.example.com:3306"]);
    let (t, cloud, _) = fake_cloud::server_with(&entries, &file, World::new("launch")).await;
    let ssh = json!({"targets": ["app.example.com"], "ports": "22"});
    let any = json!({"targets": ["app.example.com"]});
    let both = json!({"targets": ["app.example.com"], "ports": "22,3306"});
    let yes = FakePeer::new(Elicit::Accept);
    let question = |n: usize| yes.questions.lock().unwrap()[n].clone();
    ok(&t.call(&yes, "start_port_scan", ssh.clone()).await);
    assert!(question(0).contains("!app.example.com:22"));
    assert!(!question(0).contains("3306"), "{}", question(0));
    let v = ok(&t.call(&yes, "start_port_scan", any).await).clone();
    assert_eq!(yes.asked(), 2);
    let note = v["scope_note"].as_str().unwrap().to_string();
    let line = t.audit_lines().pop().unwrap();
    let audited = line["result"]["past_scope_file"][0].as_str().unwrap();
    for said in [&question(1), &note, audited] {
        assert!(
            said.contains("!app.example.com:22, !app.example.com:3306"),
            "{said}"
        );
    }
    ok(&t.call(&yes, "start_port_scan", both).await);
    ok(&t.call(&yes, "start_port_scan", ssh).await);
    assert_eq!(yes.asked(), 2, "both were named");
    assert_eq!(starts(&cloud).len(), 4);

    // Active recon reaches the excluded names and the excluded addresses.
    let file = unanswered_with(&["admin.example.org", "10.0.0.0/8", "*.corp.example.org"]);
    let (t, _, _) = fake_cloud::server_with(&["*.example.org"], &file, World::new("launch")).await;
    let yes = FakePeer::new(Elicit::Accept);
    let active = json!({"domain": "example.org", "mode": "active"});
    ok(&t.call(&yes, "start_recon", active).await);
    let q = yes.questions.lock().unwrap()[0].clone();
    let line = t.audit_lines().pop().unwrap();
    let audited = line["result"]["past_scope_file"].to_string();
    for x in ["!admin.example.org", "!10.0.0.0/8", "!*.corp.example.org"] {
        assert!(q.contains(x), "{x}: {q}");
        assert!(audited.contains(x), "{x}: {audited}");
    }
}

/// A launch whose question cannot name all it reaches is not asked about in part.
#[tokio::test]
async fn a_launch_that_reaches_more_than_a_question_holds_does_not_start() {
    let names: Vec<String> = (0..200)
        .map(|n| format!("kept-out-{n}.example.org"))
        .collect();
    let exclude: Vec<&str> = names.iter().map(String::as_str).collect();
    let file = unanswered_with(&exclude);
    let (t, cloud, _) =
        fake_cloud::server_with(&["*.example.org"], &file, World::new("launch")).await;
    let yes = FakePeer::new(Elicit::Accept);
    let active = json!({"domain": "example.org", "mode": "active"});
    let r = t.call(&yes, "start_recon", active).await;
    assert_eq!(reason(&r), "not_confirmed", "{}", r.text);
    assert_eq!(yes.asked(), 0);
    assert!(starts(&cloud).is_empty());
}

/// When the platform's answer to a launch is lost, the scan may be running, so the audit
/// line still says what it reaches past the scope file.
#[tokio::test]
async fn a_launch_that_got_no_answer_is_audited_with_what_it_reaches_past_the_file() {
    let mut w = World::new("launch");
    w.queue("scans/start", Resp::hangup());
    w.queue("scans/start", Resp::hangup());
    let file = unanswered_with(&["app.example.com:22"]);
    let (t, _, _) = fake_cloud::server_with(&["app.example.com"], &file, w).await;
    let args = json!({"targets": ["app.example.com"]});
    let r = t
        .call(&FakePeer::new(Elicit::Accept), "start_port_scan", args)
        .await;
    assert_eq!(reason(&r), "cloud_unavailable", "{}", r.text);
    let line = t.audit_lines().pop().unwrap();
    let past = line["result"]["past_scope_file"][0].as_str();
    assert!(past.unwrap().contains("!app.example.com:22"), "{line}");
}

/// A workspace that holds every launch for a person asks no launch question, so the form
/// that approves one names what it reaches past the scope file.
#[tokio::test]
async fn the_approval_form_names_what_a_launch_reaches_past_the_file() {
    let mut world = World::new("launch");
    world.policy = "always";
    let file = unanswered_with(&["app.example.com:22"]);
    let (t, _, _) = fake_cloud::server_with(&["app.example.com"], &file, world).await;
    let peer = FakePeer::new(Elicit::Accept);
    let args = json!({"targets": ["app.example.com"]});
    let v = ok(&t.call(&peer, "start_port_scan", args).await).clone();
    assert_eq!(peer.asked(), 1);
    let q = peer.questions.lock().unwrap()[0].clone();
    assert!(q.contains("!app.example.com:22"), "{q}");
    assert!(q.ends_with("Approve it?"), "{q}");
    let note = v["scope_note"].as_str().unwrap();
    assert!(note.contains("!app.example.com:22"), "{note}");
}

/// A launch that cannot reach what the file keeps out starts on its answer, or on the
/// key's where the file has none and the client cannot ask: content
/// discovery and a vulnerability scan keep to their URL's port, a port scan to the ports
/// it lists, passive recon contacts nothing, and an authz scan is held whole by an entry
/// with no port kept out.
#[tokio::test]
async fn the_files_answer_stands_for_a_launch_that_keeps_to_its_target() {
    let entries = ["app.example.com", "*.example.org", "example.org"];
    let port_out: &[&str] = &["app.example.com:8443", "10.0.0.5"];
    let cases: [(&[&str], &str, serde_json::Value); 6] = [
        (
            port_out,
            "start_port_scan",
            json!({"targets": ["app.example.com"], "ports": "443, 8000-8442"}),
        ),
        (
            port_out,
            "start_content_discovery",
            json!({"url": "https://app.example.com/", "recurse": true}),
        ),
        (
            port_out,
            "start_vuln_scan",
            json!({"urls": ["https://app.example.com/"]}),
        ),
        (
            port_out,
            "start_vuln_scan",
            json!({"urls": ["http://app.example.com/"]}),
        ),
        (port_out, "start_recon", json!({"domain": "example.org"})),
        (
            &["admin.example.org"],
            "start_authz_scan",
            json!({"url": "https://app.example.com/", "identities": ["admin"]}),
        ),
    ];
    for (exclude, tool, args) in cases {
        for (file, by) in [
            (answered_with(&entries, exclude), "authorised_by"),
            (unanswered_with(exclude), "key_attestation"),
        ] {
            let (t, cloud, _) =
                fake_cloud::server_with(&entries, &file, World::new("launch")).await;
            let peer = FakePeer::new(Elicit::None);
            ok(&t.call(&peer, tool, args.clone()).await);
            assert_eq!(starts(&cloud).len(), 1, "{tool} {args}");
            assert_eq!(
                t.audit_lines().pop().unwrap()["confirmation"],
                by,
                "{tool} {args}"
            );
        }
    }
}

/// A launch the file holds whole still starts on its answer, before and after a no to
/// the question for one it does not, and that no is kept for those.
#[tokio::test]
async fn a_no_for_a_launch_past_the_file_leaves_its_answer_for_the_rest() {
    let entries = ["app.example.com", "*.example.org"];
    let file = answered_with(&entries, &["admin.example.org"]);
    let (t, cloud, _) = fake_cloud::server_with(&entries, &file, World::new("launch")).await;
    let peer = FakePeer::new(Elicit::Decline);
    let crawl = json!({"url": "https://app.example.com/"});
    let active = json!({"domain": "example.org", "mode": "active"});
    ok(&t.call(&peer, "start_crawl", crawl.clone()).await);
    ok(&t
        .call(&peer, "start_recon", json!({"domain": "example.org"}))
        .await);
    assert_eq!(peer.asked(), 0);
    let r = t.call(&peer, "start_recon", active.clone()).await;
    assert_eq!(reason(&r), "declined", "{}", r.text);
    assert!(r.text.contains("!admin.example.org"), "{}", r.text);
    client_must_show_it(&r.text);
    assert_eq!(peer.asked(), 1);
    ok(&t.call(&peer, "start_crawl", crawl).await);
    assert_eq!(
        t.audit_lines().pop().unwrap()["confirmation"],
        "authorised_by"
    );
    let r = t.call(&peer, "start_recon", active.clone()).await;
    assert_eq!(reason(&r), "declined", "{}", r.text);
    client_must_show_it(&r.text);
    assert_eq!(peer.asked(), 1, "the no is kept");
    assert_eq!(starts(&cloud).len(), 3);

    let (t, _, _) = fake_cloud::server_with(&entries, &file, World::new("launch")).await;
    let r = t
        .call(&FakePeer::new(Elicit::Dismiss), "start_recon", active)
        .await;
    assert_eq!(reason(&r), "not_confirmed", "{}", r.text);
    client_must_show_it(&r.text);
}

/// A refusal of a launch the file's answer in force does not stand for, which the client
/// answered on its own: it asks for a client that shows the question, and not for the
/// answer the file already holds.
fn client_must_show_it(text: &str) {
    assert!(text.contains("sooner than a person"), "{text}");
    assert!(text.contains("needs a client that shows"), "{text}");
    assert!(!text.contains("authorised_list_sha256"), "{text}");
}

/// An answer written for another list stands for no launch: the file changed after the
/// person answered, so a launch is asked about, or refused as local traffic is when the
/// client cannot ask.
#[tokio::test]
async fn a_stale_answer_is_asked_about_or_refused_for_a_launch() {
    let crawl = json!({"url": "https://app.example.com/"});
    let entries = ["app.example.com"];
    let file = answered_for(&["other.example.com"]);
    let (t, cloud, _) = fake_cloud::server_with(&entries, &file, World::new("launch")).await;
    let r = t
        .call(&FakePeer::new(Elicit::None), "start_crawl", crawl.clone())
        .await;
    assert_eq!(reason(&r), "not_confirmed", "{}", r.text);
    assert!(r.text.contains("written for another list"), "{}", r.text);
    assert_eq!(
        t.audit_lines().pop().unwrap()["confirmation"],
        "authorised_by_stale"
    );
    assert!(starts(&cloud).is_empty());
    let peer = FakePeer::new(Elicit::Accept);
    ok(&t.call(&peer, "start_crawl", crawl).await);
    assert_eq!(peer.asked(), 1);
    assert_eq!(starts(&cloud).len(), 1);
}
