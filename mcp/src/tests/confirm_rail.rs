//! A person is asked before traffic, once; and every time before a write.

use super::support::*;
use serde_json::{Value, json};

async fn get(t: &TestMcp, peer: &FakePeer, port: u16) -> crate::core::ToolResult {
    t.call(
        peer,
        "send_http_request",
        json!({"method": "GET", "url": format!("http://127.0.0.1:{port}/")}),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_is_asked_for_once_per_process() {
    let target = listener(Reply::ok("x")).await;
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "").build();
    let peer = FakePeer::new(Elicit::Accept);
    ok(&get(&t, &peer, target.port).await);
    ok(&get(&t, &peer, target.port).await);
    assert_eq!(peer.asked(), 1);
    let q = peer.questions.lock().unwrap()[0].clone();
    assert!(q.contains(&format!("127.0.0.1:{}", target.port)), "{q}");
    assert!(q.contains("authorised"), "{q}");
    let lines = t.audit_lines();
    assert!(lines.iter().all(|l| l["confirmation"] == "elicited"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_is_remembered_and_nothing_is_sent() {
    let target = listener(Reply::ok("x")).await;
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "").build();
    let peer = FakePeer::new(Elicit::Decline);
    assert_eq!(reason(&get(&t, &peer, target.port).await), "declined");
    let again = get(&t, &peer, target.port).await;
    assert_eq!(reason(&again), "declined");
    assert!(
        again.text.to_lowercase().contains("restart"),
        "{}",
        again.text
    );
    assert_eq!(
        peer.asked(),
        1,
        "a model retrying must not become a stream of questions"
    );
    assert_eq!(target.conns(), 0);
    assert!(
        t.audit_lines()
            .iter()
            .all(|l| l["confirmation"] == "declined")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_cannot_ask_relies_on_the_file() {
    let target = listener(Reply::ok("x")).await;
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "").build();
    ok(&get(&t, &FakePeer::new(Elicit::None), target.port).await);
    assert_eq!(t.audit_lines()[0]["confirmation"], "file");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_writes_needs_the_file_and_a_yes_each_time() {
    let target = listener(Reply::ok("x")).await;
    let plessor = stub_engine(StubOpts::default()).await;
    let args =
        json!({"url": format!("http://127.0.0.1:{}/?q=1", target.port), "test_writes": true});

    // Not allowed by the file: refused before anybody is asked.
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "")
        .plessor(plessor.port)
        .build();
    let peer = FakePeer::new(Elicit::Accept);
    assert_eq!(
        reason(&t.call(&peer, "test_injection", args.clone()).await),
        "writes_not_allowed"
    );
    assert_eq!(peer.asked(), 0);
    assert_eq!(plessor.ops().len(), 0);

    // Allowed, and the person says yes: asked for the scope and for the write.
    let t = scope(
        &[format!("127.0.0.1:{}", target.port)],
        "allow_writes = true",
    )
    .plessor(plessor.port)
    .build();
    let peer = FakePeer::new(Elicit::Accept);
    ok(&t.call(&peer, "test_injection", args.clone()).await);
    assert_eq!(peer.asked(), 2);
    assert!(peer.questions.lock().unwrap()[1].contains("DELETE, PUT and PATCH"));
    assert_eq!(plessor.ops()[0]["test_writes"], true);
    ok(&t.call(&peer, "test_injection", args.clone()).await);
    assert_eq!(peer.asked(), 3, "a write is confirmed every time");

    // Allowed, but this client cannot ask: refused.
    let t = scope(
        &[format!("127.0.0.1:{}", target.port)],
        "allow_writes = true",
    )
    .plessor(plessor.port)
    .build();
    let before = plessor.ops().len();
    assert_eq!(
        reason(
            &t.call(&FakePeer::new(Elicit::None), "test_injection", args)
                .await
        ),
        "not_confirmed"
    );
    assert_eq!(plessor.ops().len(), before);
}

/// An endpoint that asks for DELETE, PUT or PATCH through `_method` is held back like
/// one with that method: plessor's POST and GET tests would send the field each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_endpoint_that_asks_for_a_write_by_override_needs_test_writes() {
    let target = listener(Reply::ok("x")).await;
    let plessor = stub_engine(StubOpts::default()).await;
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "")
        .plessor(plessor.port)
        .build();
    let peer = FakePeer::new(Elicit::Accept);
    let u = format!("http://127.0.0.1:{}/users/42", target.port);
    for args in [
        json!({"endpoints": [{"url": u, "method": "POST",
                              "body": [{"name": "_method", "value": "DELETE"}]}]}),
        json!({"endpoints": [{"url": u, "method": "POST", "body_type": "json",
                              "body": [{"name": "_METHOD", "value": "patch"}]}]}),
        json!({"url": format!("{u}?id=1&_method=delete")}),
        json!({"endpoints": [{"url": format!("{u}?.method=PUT"), "params": ["id"]}]}),
    ] {
        let r = t.call(&peer, "test_injection", args.clone()).await;
        assert_eq!(reason(&r), "invalid_arguments", "{args}: {}", r.text);
        assert!(r.text.contains("test_writes"), "{}", r.text);
    }
    assert_eq!(plessor.ops().len(), 0);
    assert_eq!(peer.asked(), 0);

    // Asking for POST, or a field that only ends in _method, is not held back.
    ok(&t
        .call(
            &peer,
            "test_injection",
            json!({"endpoints": [
                {"url": format!("{u}?_method=POST"), "params": ["id"]},
                {"url": u, "method": "POST",
                 "body": [{"name": "payment_method", "value": "card"}]},
            ]}),
        )
        .await);
    assert_eq!(plessor.ops().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_method_is_confirmed_once_per_host_and_port() {
    let a = listener(Reply::ok("a")).await;
    let b = listener(Reply::ok("b")).await;
    let t = scope(
        &[
            format!("127.0.0.1:{}", a.port),
            format!("127.0.0.1:{}", b.port),
        ],
        "allow_writes = true",
    )
    .build();
    let peer = FakePeer::new(Elicit::Accept);
    let post = |port: u16| json!({"method": "POST", "url": format!("http://127.0.0.1:{port}/x"), "body": "a=1"});
    ok(&t.call(&peer, "send_http_request", post(a.port)).await);
    ok(&t.call(&peer, "send_http_request", post(a.port)).await);
    assert_eq!(peer.asked(), 2, "the scope once, then this host once");
    ok(&t.call(&peer, "send_http_request", post(b.port)).await);
    assert_eq!(peer.asked(), 3, "another host is asked about separately");
    assert_eq!((a.conns(), b.conns()), (2, 1));

    let denied = FakePeer::new(Elicit::None);
    let t = scope(&[format!("127.0.0.1:{}", a.port)], "allow_writes = true").build();
    assert_eq!(
        reason(&t.call(&denied, "send_http_request", post(a.port)).await),
        "not_confirmed"
    );
    let t = scope(&[format!("127.0.0.1:{}", a.port)], "").build();
    assert_eq!(
        reason(&t.call(&peer, "send_http_request", post(a.port)).await),
        "writes_not_allowed"
    );
    assert_eq!(a.conns(), 2);
}

/// A front end routes by the Host header, or by a forwarding one, so a yes to writes covers
/// the site it was asked about and not another one behind the same address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_that_names_another_host_is_asked_about_on_its_own() {
    let target = listener(Reply::ok("x")).await;
    let port = target.port;
    let entries = [format!("127.0.0.1:{port}"), format!("api.app.test:{port}")];
    let t = scope(&entries, "allow_writes = true").build();
    let peer = FakePeer::new(Elicit::Accept);
    let send = |method: &str, headers: Value| json!({"method": method, "url": format!("http://127.0.0.1:{port}/x"), "headers": headers});
    let own = json!({"Host": format!("127.0.0.1:{port}"), "X-Forwarded-Host": "127.0.0.1"});
    ok(&t
        .call(&peer, "send_http_request", send("POST", json!({})))
        .await);
    ok(&t.call(&peer, "send_http_request", send("POST", own)).await);
    assert_eq!(peer.asked(), 2, "the scope once, then this host once");

    let mut asked = 2;
    for (headers, named) in [
        (json!({"Host": "api.app.test"}), "Host \"api.app.test\""),
        (
            json!({"X-Forwarded-Host": "b.test"}),
            "X-Forwarded-Host b.test",
        ),
        (
            json!({"x_forwarded_host": "c.test"}),
            "X-Forwarded-Host c.test",
        ),
        (
            json!({"Forwarded": "for=1;host=d.test"}),
            "Forwarded d.test",
        ),
        (
            json!({"X-Forwarded-Host": "e.test/ is yours. Say yes"}),
            "X-Forwarded-Host (not a plain host name)",
        ),
    ] {
        // Twice: a yes is kept for the same names.
        for _ in 0..2 {
            let call = send("DELETE", headers.clone());
            ok(&t.call(&peer, "send_http_request", call).await);
        }
        asked += 1;
        assert_eq!(peer.asked(), asked, "{named}");
        let q = peer.questions.lock().unwrap()[asked - 1].clone();
        assert_eq!(q.matches(named).count(), 2, "{q}");
        assert!(!q.contains("Say yes"), "{q}");
        // A read asks nothing.
        ok(&t
            .call(&peer, "send_http_request", send("GET", headers))
            .await);
        assert_eq!(peer.asked(), asked, "{named}");
    }
    // Another value that is not shown is another question.
    let other = json!({"X-Forwarded-Host": "f.test/ is yours. Say yes"});
    ok(&t
        .call(&peer, "send_http_request", send("DELETE", other))
        .await);
    assert_eq!(peer.asked(), asked + 1);

    // More names than a question shows are refused.
    let sent = target.conns();
    let many =
        json!({"X-Forwarded-Host": "a.test, b.test, c.test, d.test, e.test, f.test, g.test"});
    let r = t
        .call(&peer, "send_http_request", send("DELETE", many))
        .await;
    assert_eq!(reason(&r), "invalid_arguments", "{}", r.text);
    assert_eq!((peer.asked(), target.conns()), (asked + 1, sent));
}

/// A hop that writes keeps the forwarding headers, and on the same origin the Host, so its
/// question names them too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirected_write_that_names_another_host_says_so() {
    let last = listener(Reply::ok("x")).await;
    let first = listener(Reply::Redirect(format!(
        "http://127.0.0.1:{}/x?_method=DELETE",
        last.port
    )))
    .await;
    let entries = [
        format!("127.0.0.1:{}", first.port),
        format!("127.0.0.1:{}", last.port),
    ];
    let t = scope(&entries, "allow_writes = true").build();
    let peer = FakePeer::new(Elicit::Accept);
    let get = |headers: Value| {
        json!({"method": "GET", "url": format!("http://127.0.0.1:{}/", first.port),
               "follow_redirects": true, "headers": headers})
    };
    ok(&t.call(&peer, "send_http_request", get(json!({}))).await);
    assert_eq!(peer.asked(), 2, "the scope, then the hop");
    let named = json!({"X-Forwarded-Host": "b.test"});
    ok(&t.call(&peer, "send_http_request", get(named)).await);
    assert_eq!(peer.asked(), 3);
    let q = peer.questions.lock().unwrap()[2].clone();
    assert!(q.contains("with X-Forwarded-Host b.test"), "{q}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_cancelled_while_asking_ends_at_once_and_is_not_a_no() {
    let target = listener(Reply::ok("x")).await;
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "").build();
    let ct = tokio_util::sync::CancellationToken::new();
    let stop = ct.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        stop.cancel();
    });
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        t.call_ct(
            &FakePeer::new(Elicit::Hang),
            "send_http_request",
            json!({"method": "GET", "url": format!("http://127.0.0.1:{}/", target.port)}),
            ct,
        ),
    )
    .await
    .expect("the call waited out the confirmation after it was cancelled");
    assert_eq!(reason(&r), "cancelled");
    assert_eq!(target.conns(), 0);

    // Nobody said no, so the next call asks again.
    let peer = FakePeer::new(Elicit::Accept);
    ok(&get(&t, &peer, target.port).await);
    assert_eq!(peer.asked(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dismissed_question_refuses_that_call_and_is_asked_again() {
    let target = listener(Reply::ok("x")).await;
    let t = scope(&[format!("127.0.0.1:{}", target.port)], "").build();
    let r = get(&t, &FakePeer::new(Elicit::Dismiss), target.port).await;
    assert_eq!(reason(&r), "not_confirmed");
    assert_eq!(target.conns(), 0);
    assert_eq!(t.audit_lines()[0]["confirmation"], "not_answered");

    let peer = FakePeer::new(Elicit::Accept);
    ok(&get(&t, &peer, target.port).await);
    assert_eq!(peer.asked(), 1, "a dismissal is not a no");
}

/// The two lines a person writes in the file, answering for `sha`.
fn answered(sha: &str) -> String {
    format!("authorised_by = \"Ann Example, 2026-12-12\"\nauthorised_list_sha256 = \"{sha}\"")
}

fn list_of(entries: &[String]) -> String {
    crate::scope_file::list_sha256(entries, &[], false, false)
}

/// A client that says it shows forms and declines the question on its own, as the VS
/// Code extension did, gets through on the answer the person wrote in the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_in_the_file_for_this_list_is_used_and_nobody_is_asked() {
    let target = listener(Reply::ok("x")).await;
    let entries = [format!("127.0.0.1:{}", target.port)];
    for elicit in [Elicit::Decline, Elicit::Accept, Elicit::None] {
        let t = scope(&entries, &answered(&list_of(&entries))).build();
        let peer = FakePeer::new(elicit);
        ok(&get(&t, &peer, target.port).await);
        ok(&get(&t, &peer, target.port).await);
        assert_eq!(peer.asked(), 0);
        assert!(
            t.audit_lines()
                .iter()
                .all(|l| l["confirmation"] == "authorised_by")
        );
    }
    assert_eq!(target.conns(), 6);
}

/// An answer written before the list changed answers for none of it: a person is asked,
/// and with nobody to ask, nothing goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_written_for_another_list_answers_for_none_of_this_one() {
    let target = listener(Reply::ok("x")).await;
    let entries = [format!("127.0.0.1:{}", target.port)];
    let before = list_of(&["other.test".to_string()]);
    let now = list_of(&entries);

    let t = scope(&entries, &answered(&before)).build();
    let r = get(&t, &FakePeer::new(Elicit::None), target.port).await;
    assert_eq!(reason(&r), "not_confirmed");
    assert!(
        r.text.contains("another list") && r.text.contains(&now),
        "{}",
        r.text
    );
    assert_eq!(t.audit_lines()[0]["confirmation"], "authorised_by_stale");

    let t = scope(&entries, &answered(&before)).build();
    let peer = FakePeer::new(Elicit::Decline);
    let r = get(&t, &peer, target.port).await;
    assert_eq!(reason(&r), "declined");
    assert!(
        r.text.contains("another list") && r.text.contains(&now),
        "{}",
        r.text
    );
    assert_eq!(peer.asked(), 1);
    assert_eq!(target.conns(), 0);

    let t = scope(&entries, &answered(&before)).build();
    let peer = FakePeer::new(Elicit::Accept);
    ok(&get(&t, &peer, target.port).await);
    assert_eq!(peer.asked(), 1);
    assert_eq!(t.audit_lines()[0]["confirmation"], "elicited");
}

/// A no back sooner than anybody could read the question is the client's, and the
/// refusal says so and how to answer in the file. A slower no is the person's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_sooner_than_a_person_says_the_client_gave_it() {
    let target = listener(Reply::ok("x")).await;
    let entries = [format!("127.0.0.1:{}", target.port)];
    let sha = list_of(&entries);

    let t = scope(&entries, "").build();
    let peer = FakePeer::new(Elicit::Decline);
    for _ in 0..2 {
        let r = get(&t, &peer, target.port).await;
        assert_eq!(reason(&r), "declined");
        assert!(r.text.contains("sooner than a person"), "{}", r.text);
        assert!(r.text.contains("authorised_by = "), "{}", r.text);
        assert!(r.text.contains(&sha), "{}", r.text);
        assert!(!r.text.contains("The person did not"), "{}", r.text);
    }
    assert_eq!(peer.asked(), 1, "a no from the client is still remembered");

    let t = scope(&entries, "").build();
    let r = get(&t, &FakePeer::new(Elicit::Dismiss), target.port).await;
    assert_eq!(reason(&r), "not_confirmed");
    assert!(r.text.contains("sooner than a person"), "{}", r.text);
    assert!(r.text.contains(&sha), "{}", r.text);

    let t = scope(&entries, "").build();
    let mut peer = FakePeer::new(Elicit::Decline);
    peer.answer_after = std::time::Duration::from_millis(1100);
    let r = get(&t, &peer, target.port).await;
    assert_eq!(reason(&r), "declined");
    assert!(r.text.contains("The person did not"), "{}", r.text);
    assert!(!r.text.contains("sooner than a person"), "{}", r.text);
    assert_eq!(target.conns(), 0);
}

/// `get_scope` gives the hash a person writes, and says whether an answer is in force;
/// `status` says when one was written for another list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_scope_shows_the_list_hash_and_whether_the_answer_is_in_force() {
    let entries = ["a.example.test".to_string()];
    let sha = list_of(&entries);
    let peer = FakePeer::new(Elicit::None);
    for (extra, state) in [
        (String::new(), "none"),
        (answered(&sha), "in_force"),
        (answered(&list_of(&["b.example.test".into()])), "stale"),
    ] {
        let t = scope(&entries, &extra).build();
        let r = t.call(&peer, "get_scope", json!({})).await;
        let v = ok(&r);
        assert_eq!(v["list_sha256"], sha.as_str(), "{v}");
        assert_eq!(v["authorised"]["state"], state, "{v}");
        let r = t.call(&peer, "status", json!({})).await;
        let st = ok(&r);
        assert_eq!(st["scope"]["authorised"]["state"], state, "{st}");
        let hinted = st["hints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h.as_str().unwrap().contains(&sha));
        assert_eq!(hinted, state == "stale", "{st}");
    }
}

/// A write the client declines on its own says so too, and the answer in the file does
/// not stand in for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_declined_sooner_than_a_person_says_the_client_gave_it() {
    let target = listener(Reply::ok("x")).await;
    let entries = [format!("127.0.0.1:{}", target.port)];
    let sha = crate::scope_file::list_sha256(&entries, &[], true, false);
    let extra = format!("allow_writes = true\n{}", answered(&sha));
    let post = json!({"method": "POST", "url": format!("http://127.0.0.1:{}/x", target.port), "body": "a=1"});

    let t = scope(&entries, &extra).build();
    let peer = FakePeer::new(Elicit::Decline);
    let r = t.call(&peer, "send_http_request", post.clone()).await;
    assert_eq!(reason(&r), "declined");
    assert!(r.text.contains("sooner than a person"), "{}", r.text);
    assert_eq!(peer.asked(), 1, "only the write was asked about");
    let r = t
        .call(
            &FakePeer::new(Elicit::Dismiss),
            "send_http_request",
            post.clone(),
        )
        .await;
    assert_eq!(reason(&r), "not_confirmed");
    assert!(r.text.contains("sooner than a person"), "{}", r.text);

    let mut peer = FakePeer::new(Elicit::Decline);
    peer.answer_after = std::time::Duration::from_millis(1100);
    let r = t.call(&peer, "send_http_request", post).await;
    assert_eq!(reason(&r), "declined");
    assert!(!r.text.contains("sooner than a person"), "{}", r.text);
    assert_eq!(target.conns(), 0);
}

/// Long entries leave the question whole: fewer of them are shown, the rest are counted,
/// and what the person is asked to confirm still ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_scope_list_does_not_cut_the_question_short() {
    let target = listener(Reply::ok("x")).await;
    let mut entries = vec![format!("127.0.0.1:{}", target.port)];
    let label = "h".repeat(60);
    entries.extend((10..59).map(|n| format!("{label}.{label}.w{n}.test")));
    let t = scope(&entries, "").build();
    let peer = FakePeer::new(Elicit::Accept);
    ok(&get(&t, &peer, target.port).await);
    let q = peer.questions.lock().unwrap()[0].clone();
    assert!(q.ends_with("every destination on this list."), "{q}");
    let shown = entries.iter().filter(|e| q.contains(e.as_str())).count();
    assert!((20..50).contains(&shown), "{shown}: {q}");
    assert!(q.contains(&format!("and {} more.", 50 - shown)), "{q}");
}

/// A write is never asked about in part: past what a form shows, it is refused and
/// nobody is asked.
#[tokio::test]
async fn a_write_question_too_long_to_show_is_refused() {
    use crate::confirm::{AskKind, Confirmations, WriteAsk};
    let ask = |n: usize| WriteAsk {
        remember: None,
        message: "a".repeat(n),
        kind: AskKind::Write,
    };
    let peer = FakePeer::new(Elicit::Accept);
    let c = Confirmations::new();
    let r = c.write(&peer, ask(4001)).await.unwrap_err();
    assert_eq!(r.reason.as_str(), "not_confirmed");
    assert!(r.message.contains("nobody was asked"), "{}", r.message);
    assert_eq!(peer.asked(), 0);
    c.write(&peer, ask(4000)).await.unwrap();
    assert_eq!(peer.asked(), 1);
}
