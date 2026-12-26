//! The two request guards in the injection pass have to run before anything is sent.
//!
//! `is_an_action` skips an endpoint that names an action, and
//! `changes_a_credential` strips the fields that would set a password. Both sat
//! after the inventory, rate-limit, CORS, XXE and exposure probes, and those
//! probes send the endpoint's URL as recorded, query string included. So a
//! `?action=delete` link was requested by the CORS probe before the guard that
//! says it must never be requested, and DVWA's password-change link went out with
//! its password fields still on it.
//!
//! Structure fuzzing and request-shape discovery take the same endpoints and had
//! neither guard: fuzzing sent a JSON password change whole, as its baseline and
//! again in every mutated body.
//!
//! As in writes_rail, this counts what arrives at a socket rather than testing
//! any probe's reasoning, and it asserts both directions: nothing guarded
//! arrives, and an ordinary endpoint beside it is still probed, so the test
//! cannot pass on a pass that has stopped sending anything.

use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// An answer that says nothing of the request's fields.
const OK: &str = r#"{"ok":true,"id":1}"#;

/// A listener that answers everything with `answer` and keeps every request it saw, body
/// and all.
async fn recording_target(answer: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let kept = Arc::clone(&kept);
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            let said = String::from_utf8_lossy(&buf[..n]).into_owned();
                            kept.lock().expect("lock").push(said);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                 Access-Control-Allow-Origin: *\r\n\
                                 Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                answer.len()
                            );
                            if sock.write_all(resp.as_bytes()).await.is_err()
                                || sock.write_all(answer.as_bytes()).await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (format!("http://{addr}"), seen)
}

/// The requests a target that answers everything with `answer` saw of one engine, run by
/// `engine` over `endpoints`, in whose URLs BASE stands for the target, and the messages of
/// the engine's log.
async fn run_engine<P, F, Fut>(
    answer: &'static str,
    endpoints: serde_json::Value,
    engine: F,
) -> (Vec<String>, Vec<String>)
where
    P: serde::de::DeserializeOwned,
    F: FnOnce(P, mpsc::UnboundedSender<serde_json::Value>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (base, seen) = recording_target(answer).await;
    let endpoints: serde_json::Value =
        serde_json::from_str(&endpoints.to_string().replace("BASE", &base)).expect("endpoints");
    // No classes named, so every default probe runs, which is the case that
    // matters: inventory, rate limit, CORS, XXE and exposure all run by default.
    let params = serde_json::from_value(json!({
        "target": base, "evasive": false, "timeout_ms": 2000, "tasks": 1,
        "endpoints": endpoints,
    }))
    .expect("params");
    let (tx, mut rx) = mpsc::unbounded_channel();
    engine(params, tx).await;
    let mut said = Vec::new();
    while let Ok(event) = rx.try_recv() {
        said.extend(event["message"].as_str().map(str::to_string));
    }
    let seen = seen.lock().expect("lock").clone();
    (seen, said)
}

async fn run_pass(endpoints: serde_json::Value) -> Vec<String> {
    run_engine(OK, endpoints, crate::inject::run).await.0
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_names_an_action_is_never_requested() {
    let seen = run_pass(json!([
        {"method": "GET", "url": "BASE/admin/users?action=delete&id=5", "params": ["action", "id"]},
        {"method": "GET", "url": "BASE/admin/users?view=list&id=5", "params": ["view", "id"]},
    ]))
    .await;
    let acted: Vec<&String> = seen
        .iter()
        .filter(|l| l.contains("action=delete"))
        .collect();
    assert!(
        acted.is_empty(),
        "the action link was requested {} time(s): {acted:?}",
        acted.len()
    );
    assert!(
        seen.iter().any(|l| l.contains("/admin/users")),
        "the ordinary endpoint beside it was not probed either, so this proves nothing: {seen:?}"
    );
}

/// The endpoints whose path or recorded body names an action, each with the text only its
/// own request carries, and an ordinary one beside them.
fn actions_without_a_query_verb() -> (serde_json::Value, Vec<&'static str>) {
    let endpoints = json!([
        {"method": "GET", "url": "BASE/account/logout"},
        {"method": "POST", "url": "BASE/users/sign_out", "body": [{"name": "k", "value": "v"}]},
        {"method": "POST", "url": "BASE/account/destroy", "body_type": "json",
         "body": [{"name": "reason", "value": "x"}]},
        {"method": "POST", "url": "BASE/items/form", "body_type": "form",
         "body": [{"name": "action", "value": "delete"}, {"name": "id", "value": "5"}]},
        {"method": "POST", "url": "BASE/items/json", "body_type": "json",
         "body": [{"name": "do", "value": "remove-item"}, {"name": "id", "value": "5"}]},
        {"method": "POST", "url": "BASE/items/camel", "body_type": "json",
         "body": [{"name": "action", "value": "deleteUser"}, {"name": "id", "value": "5"}]},
        {"method": "POST", "url": "BASE/items/5", "body_type": "json",
         "body": [{"name": "_method", "value": "DELETE"}, {"name": "id", "value": "5"}]},
        {"method": "POST", "url": "BASE/items/6?_method=delete", "body_type": "json",
         "body": [{"name": "id", "value": "6"}]},
        {"method": "GET", "url": "BASE/account/profile"},
        {"method": "POST", "url": "BASE/items/new", "body_type": "json",
         "body": [{"name": "action", "value": "save"}, {"name": "id", "value": "5"}]},
    ]);
    let paths = vec![
        "/account/logout",
        "/users/sign_out",
        "/account/destroy",
        "/items/form",
        "/items/json",
        "/items/camel",
        "/items/5",
        "/items/6",
    ];
    (endpoints, paths)
}

/// `/account/logout` has no query to read a verb from, and a form that posts
/// `action=delete` says it in its body: neither is requested by any of the three passes,
/// each is said, and the endpoint beside them is still tested.
#[tokio::test(flavor = "multi_thread")]
async fn an_action_named_by_a_path_or_a_body_is_never_requested() {
    let (endpoints, paths) = actions_without_a_query_verb();
    // An answer with a person in it, so the exposure probe reads the neighbours of
    // `/account/profile`, of which `/account/logout` is one in this list.
    let person = r#"{"id":1,"email":"ann@corp.test"}"#;
    // Discovery takes no body values, so what only a value says is not its to see.
    let in_url = [
        "/account/logout",
        "/users/sign_out",
        "/account/destroy",
        "/items/6",
    ];
    let mut requested = Vec::new();
    let mut unsaid = Vec::new();
    for (pass, (seen, said), kept_out) in [
        (
            "inject",
            run_engine(person, endpoints.clone(), crate::inject::run).await,
            paths.clone(),
        ),
        (
            "fuzz",
            run_engine(person, endpoints.clone(), crate::fuzz::run).await,
            paths.clone(),
        ),
        (
            "discover",
            run_engine(person, endpoints, crate::discover::run).await,
            in_url.to_vec(),
        ),
    ] {
        for path in kept_out {
            if seen.iter().any(|r| {
                let target = r.split(' ').nth(1).unwrap_or("");
                target.split('?').next() == Some(path)
            }) {
                requested.push((pass, path));
            }
            if !said
                .iter()
                .any(|m| m.contains("skipped") && m.contains(path))
            {
                unsaid.push((pass, path));
            }
        }
        assert!(
            seen.iter().any(|r| r.contains("/items/new")),
            "{pass} sent nothing to the ordinary endpoint, so this proves nothing: {seen:?}"
        );
    }
    assert!(requested.is_empty(), "requested: {requested:?}");
    assert!(unsaid.is_empty(), "skipped without a word: {unsaid:?}");
}

/// The button of a form is a field like the others in what the crawler reports, without a
/// value. None of the three passes hands one over, by name or beside the other fields, each
/// says so, and the fields beside it are still tested.
#[tokio::test(flavor = "multi_thread")]
async fn a_field_named_after_an_action_is_never_handed_over() {
    let form = json!([
        {"method": "GET", "url": "BASE/account", "params": ["logout"], "known_fields": ["logout"]},
        {"method": "GET", "url": "BASE/users", "params": ["who", "deleteUser"],
         "known_fields": ["who", "deleteUser"]},
        {"method": "POST", "url": "BASE/session", "body": [{"name": "logout"}],
         "known_fields": ["logout"]},
        {"method": "POST", "url": "BASE/post", "body_type": "json",
         "body": [{"name": "headline"}, {"name": "delete"}],
         "known_fields": ["headline", "delete"]},
    ]);
    for (pass, (seen, said)) in [
        (
            "inject",
            run_engine(OK, form.clone(), crate::inject::run).await,
        ),
        ("fuzz", run_engine(OK, form.clone(), crate::fuzz::run).await),
        ("discover", run_engine(OK, form, crate::discover::run).await),
    ] {
        let pressed: Vec<&String> = seen
            .iter()
            .filter(|r| r.contains("logout") || r.contains("delete"))
            .collect();
        assert!(pressed.is_empty(), "{pass}: {pressed:?}");
        for (path, field) in [
            ("/account", "logout"),
            ("/users", "deleteUser"),
            ("/session", "logout"),
            ("/post", "delete"),
        ] {
            assert!(
                said.iter()
                    .any(|m| m.contains(path) && m.contains(&format!("({field})"))),
                "{pass} left out {field} without a word: {said:?}"
            );
        }
        assert!(
            seen.iter().any(|r| r.contains("\"headline\"")),
            "{pass} did not test the field beside the button, so this proves nothing: {seen:?}"
        );
    }
}

/// A page whose only field is a button is tested by the id in its path, and a form is not
/// sent without its button. Fields only the URL names count like declared ones: what is left
/// of a password change is still tested.
#[tokio::test(flavor = "multi_thread")]
async fn a_path_is_tested_without_the_button_beside_it() {
    let (seen, said) = run_engine(
        OK,
        json!([
            {"method": "GET", "url": "BASE/orders/5", "params": ["lock"]},
            {"method": "GET", "url": "BASE/orders/6?password_new=a&password_conf=a&note=b"},
            {"method": "GET", "url": "BASE/teams/ann", "params": ["lock"], "path_params": [2]},
            {"method": "GET", "url": "BASE/help", "params": ["lock"]},
            {"method": "POST", "url": "BASE/posts/5", "body": [{"name": "publish"}]},
        ]),
        crate::inject::run,
    )
    .await;
    let asked = |what: &str| seen.iter().any(|r| r.contains(what));
    assert!(asked("/orders/5"), "{said:?} {seen:?}");
    assert!(asked("/orders/6?note="), "{said:?} {seen:?}");
    assert!(asked("/teams/ann"), "{said:?} {seen:?}");
    for left_out in ["lock", "publish", "password"] {
        assert!(!asked(left_out), "{left_out}: {seen:?}");
    }
    assert!(!asked("/help") && !asked("/posts/5"), "{seen:?}");
    for (path, told) in [
        ("/orders/5", "only its path is tested"),
        ("/help", "not tested, nor is its path"),
        ("/posts/5", "not tested, nor is its path"),
    ] {
        let told = |m: &&String| m.contains(path) && m.contains(told);
        assert!(said.iter().any(|m| told(&m)), "{path}: {said:?}");
    }
}

/// A `_method` that asks for DELETE is held as a DELETE is: `test_writes` lets it be tested.
#[tokio::test(flavor = "multi_thread")]
async fn writes_enabled_allow_a_delete_asked_for_by_override() {
    let (seen, _) = run_engine(
        OK,
        json!([{"method": "POST", "url": "BASE/items/5", "body_type": "json",
                "body": [{"name": "_method", "value": "DELETE"}, {"name": "id", "value": "5"}]}]),
        |mut p: crate::fuzz::FuzzParams, tx| {
            p.test_writes = true;
            crate::fuzz::run(p, tx)
        },
    )
    .await;
    assert!(seen.iter().any(|r| r.contains("/items/5")), "{seen:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_link_never_carries_its_password_fields() {
    // DVWA's CSRF page: the new password travels in the query of a GET.
    let seen = run_pass(json!([
        {"method": "GET",
         "url": "BASE/vulnerabilities/csrf/?password_new=x1&password_conf=x1&Change=Change",
         "params": ["password_new", "password_conf", "Change"]},
        // The brackets of Drupal's names as a browser writes them in a query.
        {"method": "GET", "url": "BASE/account?mail=a&pass%5Bpass1%5D=x1&pass%5Bpass2%5D=x1",
         "params": ["mail", "pass[pass1]", "pass[pass2]"]},
        {"method": "GET", "url": "BASE/profile?mail=a&pass%5Bpass1%5D=x1&pass%5Bpass2%5D=x1"},
        // The names as they stand in the URL, which is how a capture hands them in.
        {"method": "GET", "url": "BASE/captured?mail=a&pass%5Bpass1%5D=x1&pass%5Bpass2%5D=x1",
         "params": ["mail", "pass%5Bpass1%5D", "pass%5Bpass2%5D"]},
        // Only the parameter to test is named, and the URL has the others.
        {"method": "GET", "url": "BASE/named?mail=a&password_new=x1&password_conf=x1",
         "params": ["mail"]},
    ]))
    .await;
    let carried: Vec<&String> = seen
        .iter()
        .filter(|l| l.contains("password_new") || l.contains("pass%5B") || l.contains("pass[p"))
        .collect();
    for path in [
        "/account?mail=",
        "/profile?mail=",
        "/captured?mail=",
        "/named?mail=",
    ] {
        assert!(seen.iter().any(|l| l.contains(path)), "{path}: {seen:?}");
    }
    assert!(
        carried.is_empty(),
        "a request carried the password field {} time(s): {carried:?}",
        carried.len()
    );
    assert!(
        seen.iter().any(|l| l.contains("/vulnerabilities/csrf/")),
        "the endpoint was not tested at all, so this proves nothing: {seen:?}"
    );
}

/// A name handed in as it stands in the URL is the parameter there, and so is the same name
/// decoded: each request holds it once, with the recorded value or the payload. One the URL
/// does not have is added, encoded.
#[tokio::test(flavor = "multi_thread")]
async fn a_parameter_named_as_it_stands_in_the_url_is_tested_in_its_place() {
    let seen = run_pass(json!([
        {"method": "GET", "url": "BASE/items?filter%5Bstatus%5D=open&id=7",
         "params": ["filter%5Bstatus%5D", "id", "filter[status]", "sort%5Bby%5D"]},
    ]))
    .await;
    let queries: Vec<&str> = seen
        .iter()
        .filter_map(|r| r.split(' ').nth(1)?.strip_prefix("/items?"))
        .collect();
    let value = |query: &str, name: &str| -> Vec<String> {
        let pairs = query.split('&').filter_map(|pair| pair.split_once('='));
        let of_it = pairs.filter(|(k, _)| *k == name);
        of_it.map(|(_, v)| v.to_string()).collect()
    };
    let (mut tested, mut others) = (0, 0);
    for query in &queries {
        let [filter] = &value(query, "filter%5Bstatus%5D")[..] else {
            panic!("not once: {query}");
        };
        assert!(!query.contains("filter["), "{query}");
        assert!(value(query, "sort%5Bby%5D").len() <= 1, "{query}");
        let [id] = &value(query, "id")[..] else {
            panic!("not once: {query}");
        };
        tested += usize::from(filter != "open");
        others += usize::from(filter == "open" && id != "7");
        assert!(filter == "open" || id == "7", "{query}");
    }
    assert!(tested > 0 && others > 0, "{tested}, {others}: {queries:?}");
    let sorted = |q: &&str| value(q, "sort%5Bby%5D").iter().any(|v| v != "1");
    assert!(queries.iter().any(sorted), "{queries:?}");
}

/// A field of a form handed in under the name it was sent with is tested under the name the
/// application reads, and one that is a button is known for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_field_named_as_it_was_sent_is_tested_under_its_own_name() {
    let seen = run_pass(json!([
        {"method": "POST", "url": "BASE/users", "body": [
            {"name": "user%5Bemail%5D", "value": "a"}, {"name": "100%", "value": "b"},
            {"name": "deleteUser%5B%5D", "value": ""}]},
    ]))
    .await;
    let bodies: Vec<&String> = seen.iter().filter(|r| r.contains("100%25=")).collect();
    assert!(!bodies.is_empty(), "{seen:?}");
    for body in bodies {
        assert!(body.contains("user%5Bemail%5D="), "{body}");
        assert!(!body.contains("%255B"), "{body}");
        assert!(!body.contains("deleteUser"), "{body}");
    }
}

/// A field handed in both as it was sent and decoded is one field: each request has it once,
/// with the value either came with. One handed in twice in one spelling is sent twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_field_handed_in_under_two_names_is_sent_once() {
    let seen = run_pass(json!([
        {"method": "POST", "url": "BASE/users", "body": [
            {"name": "user[email]", "value": ""}, {"name": "user%5Bemail%5D", "value": "a"},
            {"name": "user%5Bname%5D", "value": "b"}, {"name": "user%5bname%5d", "value": ""},
            {"name": "user[name]", "value": ""},
            {"name": "tag[]", "value": "1"}, {"name": "tag[]", "value": "2"}]},
    ]))
    .await;
    let bodies: Vec<&String> = seen.iter().filter(|r| r.contains("tag%5B%5D=")).collect();
    for body in &bodies {
        assert_eq!(body.matches("user%5Bemail%5D=").count(), 1, "{body}");
        assert_eq!(body.matches("user%5Bname%5D=").count(), 1, "{body}");
        assert_eq!(body.matches("tag%5B%5D=").count(), 2, "{body}");
    }
    let recorded = "user%5Bemail%5D=a&user%5Bname%5D=b&tag%5B%5D=";
    assert!(bodies.iter().any(|b| b.contains(recorded)), "{seen:?}");
}

/// A JSON password change is fuzzed without the fields that would set the password, in the
/// baseline and in every mutated body, and an endpoint whose query names an action is not
/// requested at all.
#[tokio::test(flavor = "multi_thread")]
async fn structure_fuzzing_changes_no_password_and_requests_no_action() {
    let (seen, _) = run_engine(
        OK,
        json!([
            {"method": "POST", "url": "BASE/api/users/me", "body_type": "json", "body": [
                {"name": "name", "value": "a"},
                {"name": "password", "value": "x1"},
                {"name": "password_confirmation", "value": "x1"}]},
            // No values recorded: each field would go out with the same default.
            {"method": "POST", "url": "BASE/api/reset", "body_type": "json", "body": [
                {"name": "new_password"}, {"name": "confirm_password"}]},
            // WordPress' names, which hold the word password nowhere.
            {"method": "POST", "url": "BASE/wp/profile", "body_type": "json", "body": [
                {"name": "nickname"}, {"name": "pass1"}, {"name": "pass2"}]},
            {"method": "POST", "url": "BASE/api/account?action=delete", "body_type": "json",
             "body": [{"name": "reason", "value": "x"}]},
            {"method": "POST", "url": "BASE/api/account?view=list", "body_type": "json",
             "body": [{"name": "reason", "value": "x"}]},
        ]),
        crate::fuzz::run,
    )
    .await;
    let bad: Vec<&String> = seen
        .iter()
        .filter(|r| r.contains("password") || r.contains("\"pass") || r.contains("action=delete"))
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
    for (path, field) in [
        ("/api/users/me", "\"name\""),
        ("/wp/profile", "\"nickname\""),
        ("view=list", "\"reason\""),
    ] {
        assert!(
            seen.iter().any(|r| r.contains(path) && r.contains(field)),
            "{path} was not fuzzed, so this proves nothing: {seen:?}"
        );
    }
}

/// A field discovery knows of a form is sent under the name the application reads, and once. A
/// name in JSON is what it says.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_sends_a_known_form_field_under_its_own_name() {
    let (seen, _) = run_engine(
        OK,
        json!([
            {"method": "POST", "url": "BASE/form", "content_type": "form",
             "known_fields": ["user%5Bemail%5D", "user[email]", "100%"]},
            {"method": "POST", "url": "BASE/api", "content_type": "json",
             "known_fields": ["user%5Bemail%5D"]},
        ]),
        crate::discover::run,
    )
    .await;
    let to = |path: &str| -> Vec<&String> { seen.iter().filter(|r| r.contains(path)).collect() };
    let (forms, apis) = (to("POST /form "), to("POST /api "));
    assert!(!forms.is_empty() && !apis.is_empty(), "{seen:?}");
    for body in forms {
        assert_eq!(body.matches("user%5Bemail%5D=1").count(), 1, "{body}");
        assert!(body.contains("100%25=1"), "{body}");
        assert!(!body.contains("%255B"), "{body}");
    }
    for body in apis {
        assert!(body.contains(r#""user%5Bemail%5D":"1""#), "{body}");
    }
}

/// Discovery sends a body or a query of every field it knows, so a password and its
/// confirmation among them set the password. They are left out, whether the endpoint came
/// with them as known fields, in its URL or one in each, and the log names them. An endpoint
/// whose query names an action is not requested at all.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_changes_no_password_and_requests_no_action() {
    let (seen, said) = run_engine(
        OK,
        json!([
            {"method": "POST", "url": "BASE/api/users/me",
             "known_fields": ["name", "password", "password_confirmation"]},
            {"method": "GET", "url": "BASE/csrf/?password_new=x1&password_conf=x1&Change=Change",
             "known_fields": ["password_new", "password_conf", "Change"]},
            {"method": "GET", "url": "BASE/split/?password_conf=x1&lang=en",
             "known_fields": ["password"]},
            {"method": "GET", "url": "BASE/admin/users?action=delete&id=5"},
        ]),
        crate::discover::run,
    )
    .await;
    let bad: Vec<&String> = seen
        .iter()
        .filter(|r| r.contains("password") || r.contains("action=delete"))
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
    for (path, field, left_out) in [
        (
            "/api/users/me",
            "\"name\"",
            "(password, password_confirmation)",
        ),
        ("/csrf/", "Change=Change", "(password_conf, password_new)"),
        ("/split/", "lang=en", "(password, password_conf)"),
    ] {
        assert!(
            seen.iter().any(|r| r.contains(path) && r.contains(field)),
            "{path} was not probed, so this proves nothing: {seen:?}"
        );
        let named = said
            .iter()
            .filter(|m| m.contains(path) && m.contains(left_out))
            .count();
        assert_eq!(named, 1, "{path}: {said:?}");
    }
}

/// A target that answers that a password and its confirmation are required is not then sent
/// them, and the log names both.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_sends_no_password_pair_an_error_asked_for() {
    let (seen, said) = run_engine(
        r#"{"errors":["password is required","password_confirmation is required"]}"#,
        json!([{"method": "POST", "url": "BASE/api/users/me", "known_fields": ["name"]}]),
        crate::discover::run,
    )
    .await;
    let bad: Vec<&String> = seen.iter().filter(|r| r.contains("password")).collect();
    assert!(bad.is_empty(), "{bad:?}");
    // The second round of the error mining is the first request that could carry them.
    let probes = seen.iter().filter(|r| r.contains("\"name\"")).count();
    assert!(probes > 1, "nothing was sent after the answer: {seen:?}");
    assert!(
        said.iter()
            .any(|m| m.contains("(password, password_confirmation)")),
        "{said:?}"
    );
}

/// A password a request carried before the target named its confirmation, in the body or in
/// the URL, is in no request after that, and the log says how often it went out.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_says_which_password_went_out_before_the_form_was_known_for_a_change() {
    for (path, known) in [
        ("/api/users/me", json!(["name", "password"])),
        ("/account?password=x1", json!(["name"])),
    ] {
        let (seen, said) = run_engine(
            r#"{"errors":["password_confirmation is required"]}"#,
            json!([{"method": "POST", "url": format!("BASE{path}"), "known_fields": known}]),
            crate::discover::run,
        )
        .await;
        let carried = |r: &&String| r.contains("password=x1") || r.contains("\"password\"");
        assert_eq!(seen.iter().filter(carried).count(), 1, "{path}: {seen:?}");
        assert!(carried(&&seen[0]) && seen.len() > 2, "{path}: {seen:?}");
        let told = said.iter().find(|m| m.contains("credential-change form"));
        let told = told.expect("the form is named");
        assert!(told.contains("(password, password_confirmation)"), "{told}");
        assert!(told.contains("from here on"), "{told}");
        assert!(told.contains("password in 1 request(s) went out"), "{told}");
    }
}

/// The fields discovery guesses do not include those of an account: an endpoint that updates
/// the caller's own from partial input would store the probe's value as the password, the
/// address or the role. A field the endpoint declared is still sent, and so is every one with
/// writes enabled.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_guesses_no_account_field_an_endpoint_did_not_declare() {
    let account = [
        "name",
        "email",
        "username",
        "password",
        "status",
        "role",
        "phone",
        "address",
        "country",
        "city",
        "zip",
        "first_name",
        "last_name",
        "enabled",
        "active",
        "verified",
    ];
    let carries = |seen: &[String], f: &str| seen.iter().any(|r| r.contains(&format!("\"{f}\"")));
    let me = json!([{"method": "POST", "url": "BASE/api/me"}]);

    let (seen, said) = run_engine(OK, me.clone(), crate::discover::run).await;
    for f in account {
        assert!(!carries(&seen, f), "{f} was sent: {seen:?}");
    }
    assert!(carries(&seen, "title"), "nothing was guessed: {seen:?}");
    let told = said.iter().filter(|m| m.contains("were not tried")).count();
    assert_eq!(told, 1, "{said:?}");

    let (seen, _) = run_engine(OK, me, |mut p: crate::discover::DiscoverParams, tx| {
        p.test_writes = true;
        crate::discover::run(p, tx)
    })
    .await;
    for f in account {
        assert!(carries(&seen, f), "{f} was not tried with writes enabled");
    }

    let (seen, _) = run_engine(
        OK,
        json!([{"method": "POST", "url": "BASE/login", "known_fields": ["password"]}]),
        crate::discover::run,
    )
    .await;
    assert!(carries(&seen, "password"), "{seen:?}");
}

/// A password only an error asked for is not sent, and the log names it.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_sends_no_password_only_an_error_asked_for() {
    let (seen, said) = run_engine(
        r#"{"errors":["password is required"]}"#,
        json!([{"method": "POST", "url": "BASE/api/me", "known_fields": ["lang"]}]),
        crate::discover::run,
    )
    .await;
    let bad: Vec<&String> = seen.iter().filter(|r| r.contains("password")).collect();
    assert!(bad.is_empty(), "{bad:?}");
    // The second round of the error mining is the first request that could carry it.
    let probes = seen.iter().filter(|r| r.contains("\"lang\"")).count();
    assert!(probes > 1, "nothing was sent after the answer: {seen:?}");
    assert!(
        said.iter().any(|m| m.contains("an error named password,")),
        "{said:?}"
    );
}
