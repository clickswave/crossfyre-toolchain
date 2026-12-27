//! What an answer has to show before a check reports it, driven against a socket.
//!
//! Each check here once reported a target for the way it answers everything, or for
//! an answer that refused the request. Every case comes in two halves: a target whose
//! ordinary behaviour resembles the bug stays quiet, and one that has it is still
//! reported, so no case can pass on a check that has stopped reporting.

use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// One request as the target read it.
#[derive(Clone, Debug)]
struct Asked {
    /// The path and query, as sent.
    path: String,
    /// The header block, lowercased.
    head: String,
    body: String,
}

/// What the target answers: a status, extra header lines (each ending in CRLF), a body.
type Said = (u16, String, String);

/// The status that stands for closing the connection without an answer.
const HANGS_UP: u16 = 0;

/// A 16-byte token in base64: one with digits in it, and on the requests `letters_only` names
/// one without, as a random token is every so often.
fn token(n: usize, letters_only: impl Fn(usize) -> bool) -> String {
    match letters_only(n) {
        true => format!("qZkRxVbTnmLrWqsPdHy{}w==", (b'a' + (n % 26) as u8) as char),
        false => format!("q8Zk{n}xVbTnmLrWq2sPd=="),
    }
}

fn said(status: u16, body: &str) -> Said {
    (status, String::new(), body.to_string())
}

/// A target at `ip` that answers as `answer` says and keeps what it was asked. `answer`
/// is handed the request and how many came before it.
async fn target_at(
    ip: &str,
    answer: impl Fn(&Asked, usize) -> Said + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<Asked>>>) {
    let listener = TcpListener::bind((ip, 0)).await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let seen: Arc<Mutex<Vec<Asked>>> = Arc::default();
    let (kept, answer) = (Arc::clone(&seen), Arc::new(answer));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (kept, answer) = (Arc::clone(&kept), Arc::clone(&answer));
            tokio::spawn(async move {
                let mut read = Vec::new();
                let mut buf = [0u8; 16384];
                loop {
                    let Some((asked, len)) = whole_request(&read) else {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => read.extend_from_slice(&buf[..n]),
                        }
                        continue;
                    };
                    read.drain(..len);
                    let (status, headers, body) = {
                        let mut kept = kept.lock().expect("lock");
                        kept.push(asked.clone());
                        answer(&asked, kept.len() - 1)
                    };
                    if status == HANGS_UP {
                        return;
                    }
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (base, seen)
}

/// The first whole request in `read` and its length.
fn whole_request(read: &[u8]) -> Option<(Asked, usize)> {
    let text = String::from_utf8_lossy(read);
    let (head, rest) = text.split_once("\r\n\r\n")?;
    let head_l = head.to_lowercase();
    let len: usize = head_l
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().expect("length"));
    let body = rest.get(..len)?.to_string();
    let asked = Asked {
        path: head.split_whitespace().nth(1)?.to_string(),
        head: head_l.clone(),
        body,
    };
    Some((asked, head.len() + 4 + len))
}

async fn target(
    answer: impl Fn(&Asked, usize) -> Said + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<Asked>>>) {
    target_at("127.0.0.1", answer).await
}

/// Every event `engine` emits for `class` over `endpoints`, in whose URLs BASE stands for the
/// target.
async fn run<P, F, Fut>(engine: F, base: &str, class: &str, endpoints: Value) -> Vec<Value>
where
    P: serde::de::DeserializeOwned,
    F: FnOnce(P, mpsc::UnboundedSender<Value>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let endpoints: Value =
        serde_json::from_str(&endpoints.to_string().replace("BASE", base)).expect("endpoints");
    let params = serde_json::from_value(json!({
        "target": base, "evasive": false, "timeout_ms": 2000, "tasks": 1,
        "classes": [class], "endpoints": endpoints,
    }))
    .expect("params");
    let (tx, mut rx) = mpsc::unbounded_channel();
    engine(params, tx).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    assert_eq!(events.last().expect("events")["type"], "done", "{events:?}");
    events
}

/// The findings of class `vuln` among `events`.
fn found(events: &[Value], vuln: &str) -> Vec<Value> {
    events
        .iter()
        .filter(|e| e["type"] == "finding" && e["data"]["vuln_class"] == vuln)
        .map(|e| e["data"].clone())
        .collect()
}

/// The paths reported as live versions, and every path the target was asked for.
async fn versions(
    endpoints: Value,
    answer: impl Fn(&Asked, usize) -> Said + Send + Sync + 'static,
) -> (Vec<String>, Vec<String>) {
    let (base, seen) = target(answer).await;
    let live = found(
        &run(crate::inject::run, &base, "inventory", endpoints).await,
        "improper_inventory",
    );
    let seen = seen.lock().expect("lock");
    let seen = seen.iter().map(|a| a.path.clone()).collect();
    let at = |f: &Value| f["url"].as_str().expect("url").replace(&base, "");
    (live.iter().map(at).collect(), seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_answers_every_path_alike_has_no_shadow_versions() {
    let users = json!([
        {"method": "GET", "url": "BASE/api/v1/users"},
        {"method": "GET", "url": "BASE/api/v1/orders/recent/list?view=all"},
    ]);
    // Authentication before routing, naming the path and the time it was asked.
    let gate = |a: &Asked, n: usize| {
        let body = format!(
            r#"{{"timestamp":"2026-12-25T10:00:{:02}Z","error":"Unauthorized","path":"{}"}}"#,
            n % 60,
            a.path
        );
        said(401, &body)
    };
    assert_eq!(versions(users.clone(), gate).await.0, [""; 0]);
    // One page for every path, with a fresh token in it and a version in its assets.
    let page = |_: &Asked, n: usize| {
        let body = format!(
            r#"<script src="/static/v3/app.js"></script><i data-t="q8Zk{n}xVbTnmLrWq2sPd"></i>"#
        );
        said(200, &body)
    };
    assert_eq!(versions(users.clone(), page).await.0, [""; 0]);
    // A sign-in redirect that carries the path along.
    let sign_in = |a: &Asked, _: usize| {
        if a.path.starts_with("/login") {
            return said(200, "sign in");
        }
        (
            302,
            format!("Location: /login?next={}\r\n", a.path),
            String::new(),
        )
    };
    assert_eq!(versions(users, sign_in).await.0, [""; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_starts_refusing_midway_has_no_shadow_versions() {
    let (live, _) = versions(
        json!([{"method": "GET", "url": "BASE/api/v1/users"}]),
        |_, n| match n {
            0 => said(404, "no such page"),
            _ => said(403, "blocked"),
        },
    )
    .await;
    assert_eq!(live, [""; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sibling_that_differs_once_is_not_a_version() {
    let users = json!([{"method": "GET", "url": "BASE/api/v1/users"}]);
    // One page for every path, whose token holds no digit the first time v2 is asked for, or
    // for v2 and v3 every time, or for the control both times, or never holds one.
    for letters_only in [
        |n| n == 1,
        |n| n != 0 && n != 3,
        |n| n == 0 || n == 3,
        |_| true,
    ] {
        let page = move |_: &Asked, n: usize| {
            said(
                200,
                &format!(r#"<i nonce="{}"></i>"#, token(n, letters_only)),
            )
        };
        assert_eq!(versions(users.clone(), page).await.0, [""; 0]);
    }
    // An error that passes.
    let hiccup = |_: &Asked, n: usize| match n {
        1 => said(500, "try again"),
        _ => said(401, "sign in"),
    };
    assert_eq!(versions(users.clone(), hiccup).await.0, [""; 0]);
    // A version whose answer differs by one long word is still one, and so is a version whose
    // page is never the same twice under a status of its own.
    let word = |a: &Asked, _: usize| match a.path.as_str() {
        "/api/v2/users" => said(403, r#"{"error":"MISSING_AUTHENTICATION_TOKEN"}"#),
        _ => said(403, r#"{"error":"NO_SUCH_ROUTE_CONFIGURED"}"#),
    };
    assert_eq!(versions(users.clone(), word).await.0, ["/api/v2/users"]);
    let varies = |a: &Asked, n: usize| match a.path.as_str() {
        "/api/v2/users" => said(200, ["ann", "bob", "cyd", "dee"][n % 4]),
        _ => said(404, "nothing here"),
    };
    assert_eq!(versions(users, varies).await.0, ["/api/v2/users"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_is_read_from_the_path_whatever_its_spelling() {
    let odata = |a: &Asked, _: usize| match a.path.as_str() {
        "/odata/V4/Orders" | "/api/v01/users" => said(200, "[]"),
        _ => said(404, "no such page"),
    };
    // The probe goes first in a pass, so its requests are the first ones the target reads.
    let v4 = json!([{"method": "GET", "url": "BASE/odata/V4/Orders"}]);
    let (live, seen) = versions(v4, odata).await;
    assert_eq!(live, [""; 0]);
    let siblings = ["V98765", "V1", "V2", "V3", "V5", "V6"].map(|v| format!("/odata/{v}/Orders"));
    assert_eq!(seen[..6], siblings);
    let padded = json!([{"method": "GET", "url": "BASE/api/v01/users"}]);
    let (live, seen) = versions(padded, odata).await;
    assert_eq!(live, [""; 0]);
    let siblings = ["v98765", "v2", "v3"].map(|v| format!("/api/{v}/users"));
    assert_eq!(seen[..3], siblings);
    // A number too long to be a version is not one, nor is a version outside the path.
    for url in [
        "BASE/api/v99999999999/users",
        "BASE/go?next=/v2/",
        "BASE?next=/v2/",
    ] {
        let one = json!([{"method": "GET", "url": url}]);
        let (live, seen) = versions(one, |_, _| said(200, "[]")).await;
        assert_eq!(live, [""; 0]);
        let probed = |p: &String| p.contains("/v98765") || p.contains("/v1/");
        assert!(!seen.iter().any(probed), "{url}: {seen:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_live_older_version_is_reported_once_for_the_api() {
    let both = |unrouted: u16| {
        move |a: &Asked, _: usize| match a.path.as_str() {
            "/api/v1/users" | "/api/v2/users" | "/api/v1/orders" | "/api/v2/orders" => {
                said(200, "[1]")
            }
            _ => said(unrouted, "nothing here"),
        }
    };
    let endpoints = json!([
        {"method": "GET", "url": "BASE/api/v2/users"},
        {"method": "GET", "url": "BASE/api/v2/orders"},
    ]);
    // Told apart from a target's answer for no route, whatever that answer is.
    for unrouted in [404, 401, 200] {
        let (live, _) = versions(endpoints.clone(), both(unrouted)).await;
        assert_eq!(live, ["/api/v1/users"], "unrouted paths answer {unrouted}");
    }
    // A version that asks for a session the current one does not is still there.
    let (live, _) = versions(endpoints, |a, _| match a.path.as_str() {
        "/api/v1/orders" => said(401, "sign in"),
        _ => said(404, "nothing here"),
    })
    .await;
    assert_eq!(live, ["/api/v1/orders"]);
}

/// What the mass-assignment probe reports of an order endpoint that answers as `answer` says,
/// as (field, severity, confidence).
async fn assigned(
    answer: impl Fn(&Value, usize) -> Said + Send + Sync + 'static,
) -> Vec<(String, String, String)> {
    let (base, _) =
        target(move |a, n| answer(&serde_json::from_str(&a.body).expect("a JSON body"), n)).await;
    let orders = json!([{"method": "POST", "url": "BASE/api/orders", "body_type": "json", "body": [
        {"name": "item", "value": "x"}, {"name": "qty", "value": "1", "type": "integer"}]}]);
    let events = run(crate::fuzz::run, &base, "massassign", orders).await;
    let text = |v: &Value| v.as_str().expect("text").to_string();
    found(&events, "mass_assignment")
        .iter()
        .map(|f| {
            (
                text(&f["param"]),
                text(&f["severity"]),
                text(&f["confidence"]),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_that_quotes_the_value_binds_nothing() {
    // The shape FastAPI refuses with, and the same words under a 200.
    for status in [422, 200] {
        let quotes = move |b: &Value, _: usize| {
            let body = json!({"detail": [
                {"type": "float_parsing", "loc": ["body", "price"], "input": b["price"]},
                {"type": "enum", "loc": ["body", "status"],
                 "msg": format!("{} is not a valid choice", b["status"])},
            ]});
            said(status, &body.to_string())
        };
        assert_eq!(assigned(quotes).await, [], "HTTP {status}");
    }
    // Refused, though the answer names the fields themselves.
    let named =
        |b: &Value, _: usize| said(400, &json!({"rejected": {"price": b["price"]}}).to_string());
    assert_eq!(assigned(named).await, []);
    // The value does not follow the request: it is what an earlier one left.
    let stale = |b: &Value, n: usize| {
        static LEFT: Mutex<Value> = Mutex::new(Value::Null);
        let mut left = LEFT.lock().expect("lock");
        if n == 0 {
            *left = b["role"].clone();
        }
        said(200, &json!({"id": 1, "role": *left}).to_string())
    };
    assert_eq!(assigned(stale).await, []);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_privileged_field_that_is_bound_is_reported() {
    let high = |name: &str| {
        (
            name.to_string(),
            "high".to_string(),
            "confirmed".to_string(),
        )
    };
    let role = |b: &Value, n: usize| {
        let body = json!({"order": {"id": n, "item": b["item"], "role": b["role"]}});
        said(201, &body.to_string())
    };
    assert_eq!(assigned(role).await, [high("role")]);
    // Answered in the API's own spelling, and as the list the field is.
    let spelt = |b: &Value, _: usize| {
        let body = json!([{"IsVerified": b["is_verified"], "roles": [b["roles"]]}]);
        said(200, &body.to_string())
    };
    assert_eq!(assigned(spelt).await, [high("roles"), high("is_verified")]);
    // An endpoint that takes this body once leaves a lead, said to be one.
    let once = |b: &Value, n: usize| match n {
        0 => said(201, &json!({"id": 1, "role": b["role"]}).to_string()),
        _ => said(409, r#"{"error":"exists already"}"#),
    };
    let lead = (
        "role".to_string(),
        "low".to_string(),
        "tentative".to_string(),
    );
    assert_eq!(assigned(once).await, [lead]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wildcard_origin_is_not_a_reflected_one() {
    const CREDENTIALS: &str = "Access-Control-Allow-Credentials: true\r\n";
    let page = json!([{"method": "GET", "url": "BASE/api/me"}]);
    let cors = async |allows: fn(&str) -> String| {
        let (base, _) = target(move |a, _| {
            let origin = a.head.lines().find_map(|l| l.strip_prefix("origin: "));
            (200, allows(origin.unwrap_or("none")), "{}".to_string())
        })
        .await;
        let events = run(crate::inject::run, &base, "cors", page.clone()).await;
        found(&events, "cors")
    };
    let wildcard = cors(|_| format!("Access-Control-Allow-Origin: *\r\n{CREDENTIALS}")).await;
    assert_eq!(wildcard, [""; 0]);
    let bare = cors(|o| format!("Access-Control-Allow-Origin: {o}\r\n")).await;
    assert_eq!(bare, [""; 0]);
    let reflected = cors(|o| format!("Access-Control-Allow-Origin: {o}\r\n{CREDENTIALS}")).await;
    assert_eq!(reflected.len(), 1);
    assert_eq!(reflected[0]["severity"], "high");
}

/// What the authorization class reports of a GraphQL API whose queries give anyone the answers
/// of `roots`, as (operation, severity), and what the pass said of them and in its log. Each
/// root is a name, the type it is declared with and its answer, a text being the message it is
/// refused with. `Status` holds a yes or no and nothing else, and `UserConnection` no value of
/// its own.
async fn reachable(roots: &[(&str, &str, Value)]) -> (Vec<(String, String)>, String) {
    let scalar = |name: &str| json!({"kind": "SCALAR", "name": name});
    let field = |name: &str, of: Value| json!({"name": name, "args": [], "type": of});
    let types = json!([
        {"name": "Item", "kind": "OBJECT", "fields": [field("id", scalar("Int"))]},
        {"name": "Status", "kind": "OBJECT", "fields": [field("initialized", scalar("Boolean"))]},
        {"name": "System", "kind": "OBJECT", "fields": [
            field("info", json!({"kind": "OBJECT", "name": "Item"})),
            field("debug", json!({"kind": "OBJECT", "name": "Item"}))]},
        {"name": "UserPage", "kind": "OBJECT", "fields": [
            field("items", json!({"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "Item"}})),
            field("totalCount", scalar("Int")), field("page", scalar("Int")),
            field("pageSize", scalar("Int")), field("resultsPerPage", scalar("Int")),
            field("lastPage", scalar("Int")), field("take", scalar("Int"))]},
        {"name": "UserConnection", "kind": "OBJECT", "fields": [
            field("nodes", json!({"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "Item"}}))]},
        {"name": "Settings", "kind": "OBJECT", "fields": [
            field("smtpPassword", scalar("String")), field("siteName", scalar("String"))]},
    ]);
    let declared = |of: &str| match of {
        "Boolean" | "Int" | "String" => scalar(of),
        "[Item]" => json!({"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "Item"}}),
        _ => json!({"kind": "OBJECT", "name": of}),
    };
    let queries: Vec<Value> = roots
        .iter()
        .map(|(name, of, _)| {
            let mut root = field(name, declared(of));
            if *of == "UserConnection" {
                root["args"] = json!([{"name": "first", "type": scalar("Int")}]);
            }
            root
        })
        .collect();
    let schema = json!({"data": {"__schema": {
        "queryType": {"name": "Query", "fields": queries}, "mutationType": null, "types": types}}});
    let answers: Vec<(String, Value)> = roots
        .iter()
        .map(|(name, _, answer)| (name.to_string(), answer.clone()))
        .collect();
    let (base, _) = target(move |a, _| {
        if a.body.contains("__schema") {
            return said(200, &schema.to_string());
        }
        let mut words = a.body.split(|c: char| !c.is_ascii_alphanumeric());
        let asked = words.find_map(|w| answers.iter().find(|(name, _)| name == w));
        match asked {
            Some((name, Value::String(refusal))) => {
                let errors = json!([{"message": refusal, "path": [name]}]);
                said(200, &json!({"data": null, "errors": errors}).to_string())
            }
            // Of an object, the fields asked for.
            Some((name, answer)) => {
                let mut answer = answer.clone();
                if let Some(fields) = answer.as_object_mut() {
                    fields.retain(|k, v| !v.is_number() || a.body.contains(&format!(" {k} ")));
                }
                said(200, &json!({"data": {name: answer}}).to_string())
            }
            None => said(400, "no such field"),
        }
    })
    .await;
    let events = run(crate::graphql::run, &base, "authz", json!([])).await;
    let reported = found(&events, "graphql_bfla")
        .iter()
        .map(|f| {
            let text = |k: &str| f[k].as_str().unwrap_or_default().to_string();
            (text("param"), text("severity"))
        })
        .collect();
    let logs = events
        .iter()
        .filter_map(|e| e["message"].as_str().or(e["data"]["description"].as_str()))
        .collect::<Vec<_>>()
        .join("\n");
    (reported, logs)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_privileged_query_that_tells_a_stranger_nothing_is_not_reported() {
    let (reported, said) = reachable(&[
        ("isAdmin", "Boolean", json!(false)),
        ("adminStatus", "Status", json!({"initialized": false})),
        ("adminLog", "[Item]", json!([])),
        (
            "adminOrders",
            "UserPage",
            json!({"totalCount": 0, "page": 1, "pageSize": 20, "resultsPerPage": 20,
                "lastPage": 1, "take": 20}),
        ),
        // Nothing to ask either for but the name of its type, which only a refusal says
        // something with.
        (
            "adminMembers",
            "UserConnection",
            json!({"__typename": "UserConnection"}),
        ),
        ("adminTeams", "UserConnection", json!("Not authorized")),
        ("adminUsers", "[Item]", json!([{"id": 1}])),
        (
            "adminAccounts",
            "UserPage",
            json!({"totalCount": 3, "page": 1, "pageSize": 20}),
        ),
    ])
    .await;
    let high = |name: &str| (name.to_string(), "high".to_string());
    assert_eq!(
        reported,
        [high("adminUsers"), high("adminAccounts")],
        "{said}"
    );
    assert!(
        said.contains(
            "could not be settled either way: adminLog, adminMembers, adminOrders, adminStatus, \
             isAdmin."
        ),
        "{said}"
    );
    assert!(
        said.contains("a count of 0, an empty text or the name of its type"),
        "{said}"
    );
}

/// A public query is one the home page asks for, whatever letters its name holds. One about
/// the shop's set-up is listed with the field that answered, and says no more than that.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_query_is_not_a_privileged_one() {
    let items = || json!([{"id": 1}]);
    let (reported, said) = reachable(&[
        ("banners", "[Item]", items()),
        ("trunkShows", "[Item]", items()),
        ("importantDates", "[Item]", items()),
        ("storeConfig", "Item", json!({"id": 7})),
        (
            "system",
            "System",
            json!({"info": {"id": 1}, "debug": {"id": 2}}),
        ),
        ("adminUsers", "[Item]", items()),
    ])
    .await;
    let as_said = |name: &str, severity: &str| (name.to_string(), severity.to_string());
    let expected = [
        as_said("storeConfig", "info"),
        as_said("system.info", "info"),
        as_said("system.debug", "high"),
        as_said("adminUsers", "high"),
    ];
    assert_eq!(reported, expected, "{said}");
}

/// What a set-up query answers a stranger with can be a password. The field that answered is
/// named, and what it holds is in nothing the pass says.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_set_up_query_answers_is_not_repeated() {
    let (reported, said) = reachable(&[
        (
            "siteSettings",
            "Settings",
            json!({"smtpPassword": "hunter2-9041", "siteName": "Shop"}),
        ),
        ("appConfig", "Int", json!(90417263)),
    ])
    .await;
    let info = |name: &str| (name.to_string(), "info".to_string());
    assert_eq!(reported, [info("siteSettings"), info("appConfig")]);
    assert!(said.contains("in `smtpPassword`"), "{said}");
    assert!(!said.contains("9041"), "{said}");
}

/// How many missing rate limits one pass reports of a sign-in endpoint that answers as `answer`
/// says, and what the target was asked.
async fn unlimited(
    endpoint: Value,
    answer: impl Fn(&Asked, usize) -> Said + Send + Sync + 'static,
) -> (usize, Vec<Asked>) {
    let (base, seen) = target(answer).await;
    let events = run(crate::inject::run, &base, "ratelimit", json!([endpoint])).await;
    let seen = seen.lock().expect("lock").clone();
    (found(&events, "no_rate_limit").len(), seen)
}

/// More requests than a pass sends an endpoint for its own reasons, fewer than the burst.
const FAR_FEWER_THAN_THE_BURST: usize = 12;

#[tokio::test(flavor = "multi_thread")]
async fn only_a_path_that_names_a_sign_in_flow_gets_the_burst() {
    // Filled in, so that a request to any of them is a try and only the path decides.
    let with_a_password = |path: &str| {
        let join = if path.contains('?') { '&' } else { '?' };
        json!({"method": "GET", "url": format!("BASE{path}{join}password=x")})
    };
    for path in [
        "/api/authors",
        "/presets?csrf_token=x",
        "/footprint",
        "/designing",
        "/go?next=/login",
        "?next=/login",
        "/blogindex.php",
        "/api/bloginfo",
        "/preset",
        "/api/cataloginfo",
        "/cataloginventory",
        "/cataloging",
        "/weblogindex.php",
        "/dialoginput",
    ] {
        let page = with_a_password(path);
        let (reported, seen) = unlimited(page, |_, _| said(200, "ok")).await;
        assert_eq!(reported, 0, "{path}");
        assert!(
            seen.len() < FAR_FEWER_THAN_THE_BURST,
            "{path}: {}",
            seen.len()
        );
    }
    for path in [
        "/login",
        "/login.php?next=/home",
        "/users/sign_in",
        "/oauth/token",
        "/api/authenticate",
        "/account/resetPassword",
        "/forgot-password",
        "/verifyOTP",
        "/v1/2fa",
        "/send2Fa",
        "/sendotp",
        "/resendotp.php",
        "/accesstoken",
        "/userauth",
        "/signin2",
        "/weblogin",
        "/weblogins",
        "/bloglogin",
        "/loginform",
        "/loginpage",
    ] {
        let page = with_a_password(path);
        // A fresh token and a clock in the page are not a change of answer.
        let form = |_: &Asked, n: usize| {
            let token = token(n, |n| n == 7 || n == 12);
            said(200, &format!(r#"<i data-t="{token}"></i> 10:00:{n}"#))
        };
        assert_eq!(unlimited(page, form).await.0, 1, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limiter_is_recognised_whatever_it_answers_with() {
    let login = json!({"method": "POST", "url": "BASE/login", "body": [
        {"name": "username", "value": "ann"}, {"name": "password", "value": "x"}]});
    let locks: [fn() -> Said; 6] = [
        || said(429, "slow down"),
        || said(403, "blocked"),
        || said(423, "locked"),
        || said(200, r#"{"error":"TOO_MANY_ATTEMPTS_TRY_LATER"}"#),
        || (302, "Location: /locked\r\n".to_string(), String::new()),
        || (200, "Retry-After: 60\r\n".to_string(), WRONG.to_string()),
    ];
    const WRONG: &str = r#"{"error":"INVALID_LOGIN_CREDENTIALS"}"#;
    for lock in locks {
        let answer = move |a: &Asked, n: usize| match n {
            _ if a.path == "/locked" => said(200, "try again tomorrow"),
            0..5 => said(200, WRONG),
            _ => lock(),
        };
        assert_eq!(unlimited(login.clone(), answer).await.0, 0, "{:?}", lock());
    }
    // An endpoint that takes no attempt at all has let none through.
    for status in [404, 405, 415, 500] {
        let (reported, _) = unlimited(login.clone(), move |_, _| said(status, "no")).await;
        assert_eq!(reported, 0, "HTTP {status}");
    }
    // One that refuses each attempt and never stops taking them is the finding, and what it
    // was sent is its own form.
    let (reported, seen) = unlimited(login, |_, _| said(401, WRONG)).await;
    assert_eq!(reported, 1);
    let sent = &seen[0];
    assert!(
        sent.head
            .contains("content-type: application/x-www-form-urlencoded"),
        "{sent:?}"
    );
    assert!(sent.body.ends_with("&password=x"), "{sent:?}");
    assert!(!sent.body.contains("ann"), "a real account: {sent:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limiter_that_starts_late_or_early_or_hangs_up_is_one() {
    let login = json!({"method": "POST", "url": "BASE/login", "body": [
        {"name": "username", "value": "ann"}, {"name": "password", "value": "x"}]});
    let wrong = || said(200, r#"{"error":"INVALID_LOGIN_CREDENTIALS"}"#);
    let locked = || said(200, r#"{"error":"TOO_MANY_ATTEMPTS_TRY_LATER"}"#);
    let hangs_up = || (HANGS_UP, String::new(), String::new());
    // How many attempts are taken, and what follows them.
    let limits: [(usize, fn() -> Said); 5] = [
        (1, locked),
        (18, locked),
        (19, locked),
        (15, hangs_up),
        (19, hangs_up),
    ];
    for (taken, then) in limits {
        let answer = move |_: &Asked, n: usize| if n < taken { wrong() } else { then() };
        let (reported, _) = unlimited(login.clone(), answer).await;
        assert_eq!(reported, 0, "{taken}, then {:?}", then());
    }
    // One request lost on the way is not a limiter.
    let lost = move |_: &Asked, n: usize| if n == 9 { hangs_up() } else { wrong() };
    assert_eq!(unlimited(login, lost).await.0, 1);
}

/// A page that was only loaded, and a form handed in empty, are answered the same way however
/// often, also where the sign-in itself is locked after three tries.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_tries_nothing_is_not_sent_in_a_burst() {
    let get = |path: &str| json!({"method": "GET", "url": format!("BASE{path}")});
    let post = |path: &str, fields: &[(&str, &str)]| {
        let body: Vec<Value> = fields
            .iter()
            .map(|(name, value)| json!({"name": name, "value": value}))
            .collect();
        json!({"method": "POST", "url": format!("BASE{path}"), "body": body})
    };
    for endpoint in [
        get("/login"),
        get("/login.php?next=/home"),
        get("/login?username=ann&password="),
        get("/verify?csrf_token=a1&country_code=IN"),
        post("/login", &[]),
        post("/login?next=/home", &[]),
        post("/login", &[("password", ""), ("token", "a1")]),
        post("/confirm-password", &[("password", "")]),
        post("/verify", &[("otp", ""), ("token", "a1")]),
        // The button of the form, as a crawl lists it and as a capture does.
        post("/login", &[("password", ""), ("login", "")]),
        post("/login", &[("password", ""), ("Login", "Sign in")]),
        post("/verify", &[("otp", ""), ("login", "")]),
        post("/send-otp", &[("phone", ""), ("csrf", "a1")]),
        post("/auth/google", &[("authenticity_token", "a1")]),
        post("/auth/google", &[("__RequestVerificationToken", "a1")]),
        post("/auth/google", &[("_token", "a1")]),
        post("/auth/google", &[("form[_token]", "a1")]),
        get("/auth/google?_token=a1"),
        post(
            "/Account/ExternalLogin",
            &[("provider", "Google"), ("__RequestVerificationToken", "a1")],
        ),
        post(
            "/auth/github",
            &[("utf8", "\u{2713}"), ("authenticity_token", "a1")],
        ),
        post("/verify", &[("phone", "5550100"), ("csrf", "")]),
    ] {
        for status in [200, 302, 400, 401, 411, 422] {
            let page = move |_: &Asked, _: usize| said(status, "username, password");
            let (reported, seen) = unlimited(endpoint.clone(), page).await;
            assert_eq!(reported, 0, "HTTP {status} to {endpoint}");
            assert!(seen.len() < FAR_FEWER_THAN_THE_BURST, "{endpoint}");
        }
    }
    let bodiless = json!({"url": "BASE/login", "body": [{"name": "password", "value": "x"}]});
    for endpoint in [
        bodiless,
        get("/verify?otp=123456"),
        get("/verify?activation_token=a1"),
        post("/login", &[("password", "x"), ("remember", "")]),
        post("/verify", &[("smsCode", "123456"), ("next", "")]),
        post("/forgot-password", &[("email", ""), ("next", "")]),
        post("/verify", &[("phone", "5550100")]),
        post("/resend-otp", &[]),
        post("/resend-otp", &[("authenticity_token", "a1")]),
        post("/resend-otp", &[("channel", "sms")]),
    ] {
        let (reported, _) = unlimited(endpoint.clone(), |_, _| said(200, "ok")).await;
        assert_eq!(reported, 1, "{endpoint}");
    }
}

/// A form as a crawl or a capture knows it has no values. Its account is one that is nobody's,
/// and a password or a code is tried on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_known_by_its_fields_alone_is_tried_with_a_made_up_password() {
    for (path, fields) in [
        ("/login", ["username", "password", "csrf_token"]),
        ("/signup", ["email", "password", "nickname"]),
        ("/verify-otp", ["email", "otp", "_token"]),
        ("/oauth/token", ["username", "password", "scope"]),
    ] {
        let body = fields.map(|name| json!({"name": name, "value": ""}));
        let form = json!({"method": "POST", "url": format!("BASE{path}"), "body": body});
        let wrong = |_: &Asked, _: usize| said(401, "wrong password");
        let (reported, seen) = unlimited(form.clone(), wrong).await;
        assert_eq!(reported, 1, "{form}");
        let tried = |a: &&Asked| {
            a.body.contains("=cfx-ratelimit-probe-")
                && a.body.contains(&format!("&{}=test&", fields[1]))
                && a.body.ends_with(&format!("&{}=", fields[2]))
        };
        assert_eq!(seen.iter().filter(tried).count(), 20, "{seen:?}");
        // What it was recorded without may be what it is turned away for.
        for status in [400, 411, 422] {
            let refused = move |_: &Asked, _: usize| said(status, "invalid");
            let (reported, _) = unlimited(form.clone(), refused).await;
            assert_eq!(reported, 0, "HTTP {status} to {form}");
        }
    }
    // A button named `login` takes nothing from the account beside it.
    let button = json!({"method": "POST", "url": "BASE/login", "body": [
        {"name": "username", "value": ""}, {"name": "password", "value": ""},
        {"name": "login", "value": ""}]});
    let wrong = |_: &Asked, _: usize| said(401, "wrong password");
    assert_eq!(unlimited(button, wrong).await.0, 1);
    let bare = json!({"method": "POST", "url": "BASE/login", "body": [
        {"name": "username", "value": ""}, {"name": "password", "value": ""}]});
    let refused = |_: &Asked, _: usize| said(400, "invalid");
    assert_eq!(unlimited(bare, refused).await.0, 0);
}

/// An application checks a form's own token before the sign-in sees the form, and what it says
/// of a bad one is not an answer to the password.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_refused_for_its_token_is_not_an_attempt() {
    let form = |url: &str, token: &str, value: &str| {
        let mut body = vec![
            json!({"name": "email", "value": ""}),
            json!({"name": "password", "value": "x"}),
        ];
        if !token.is_empty() {
            body.push(json!({"name": token, "value": value}));
        }
        json!({"method": "POST", "url": url, "body": body})
    };
    let blank = [
        form("BASE/login", "_token", ""),
        form("BASE/login", "form[_token]", ""),
        form("BASE/login", "authenticity_token", ""),
        form("BASE/login?_csrf=", "", ""),
        // Names that say so only beside a password.
        form("BASE/login", "logintoken", ""),
        form("BASE/login", "user_token", ""),
        form("BASE/login", "token", ""),
        form("BASE/login", "_wpnonce", ""),
        form("BASE/login", "form_key", ""),
    ];
    // Recorded with a token that is no good by now, or known not to have one.
    let filled = form("BASE/login", "__RequestVerificationToken", "a1");
    let bare = form("BASE/login", "", "");
    let refused = blank
        .iter()
        .flat_map(|form| [200, 302, 400, 403, 419, 422].map(|status| (form, status)))
        .chain([(&filled, 400), (&filled, 419), (&bare, 419)]);
    for (form, status) in refused {
        let refuses = move |a: &Asked, _: usize| match a.path.as_str() {
            "/signin" => said(200, "sign in"),
            _ if status == 302 => (302, "Location: /signin\r\n".to_string(), String::new()),
            _ => said(status, "Page Expired"),
        };
        let (reported, seen) = unlimited(form.clone(), refuses).await;
        assert_eq!(reported, 0, "HTTP {status} to {form}");
        let tries = seen
            .iter()
            .filter(|a| a.body.contains("cfx-ratelimit-probe-"));
        assert_eq!(tries.count(), 1, "HTTP {status} to {form}");
    }
    // A refusal of the password, by one that checks no token or was sent a good one.
    for (form, status) in [(&blank[0], 401), (&filled, 200), (&filled, 422)] {
        let wrong = move |_: &Asked, _: usize| said(status, "wrong password");
        assert_eq!(unlimited(form.clone(), wrong).await.0, 1, "{status}");
    }
    // A code beside a password is made up as the password is, and an API has no form.
    let mut api = form("BASE/login", "device_token", "");
    api["body_type"] = json!("json");
    for taken in [form("BASE/login", "otp_token", ""), api] {
        let wrong = |_: &Asked, _: usize| said(200, "wrong password");
        assert_eq!(unlimited(taken.clone(), wrong).await.0, 1, "{taken}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_turned_away_for_what_it_lacks_is_not_an_attempt() {
    let refuses = |status: u16| move |_: &Asked, _: usize| said(status, "username is required");
    let lacking = [
        json!({"method": "POST", "url": "BASE/resend-otp"}),
        json!({"method": "POST", "url": "BASE/resend-otp", "body": [
            {"name": "authenticity_token", "value": "a1"}]}),
        json!({"method": "POST", "url": "BASE/login", "body": [
            {"name": "tenant", "value": ""}, {"name": "password", "value": "x"}]}),
        json!({"method": "GET", "url": "BASE/login?tenant=&password=x"}),
        json!({"method": "POST", "url": "BASE/forgot-password", "body": [
            {"name": "email", "value": "ann@corp.test"}, {"name": "csrf_token", "value": ""}]}),
    ];
    for endpoint in lacking {
        for status in [400, 411, 422] {
            let (reported, _) = unlimited(endpoint.clone(), refuses(status)).await;
            assert_eq!(reported, 0, "HTTP {status} to {endpoint}");
        }
    }
    // A token endpoint answers a wrong password with a 400, and one that needs no field takes
    // an empty request.
    let grants = [
        json!({"method": "POST", "url": "BASE/oauth/token", "body": [
            {"name": "username", "value": "ann"}, {"name": "password", "value": "x"}]}),
        json!({"method": "POST", "url": "BASE/oauth/token", "body": [
            {"name": "username", "value": "ann"}, {"name": "password", "value": "x"},
            {"name": "client_secret", "value": ""}, {"name": "scope", "value": ""}]}),
        json!({"method": "POST", "url": "BASE/oauth/token", "body": [
            {"name": "username", "value": "ann"}, {"name": "password", "value": "x"},
            {"name": "refresh_token", "value": ""}]}),
        json!({"method": "POST",
               "url": "BASE/oauth/token?grant_type=password&username=ann&password=x"}),
    ];
    for grant in grants {
        let invalid = |_: &Asked, _: usize| said(400, r#"{"error":"invalid_grant"}"#);
        let (reported, _) = unlimited(grant.clone(), invalid).await;
        assert_eq!(reported, 1, "{grant}");
    }
    // Wherever the fields are, all of them filled in is a try. What is blank in the address of a
    // form is not one of its fields.
    let filled_in = [
        json!({"method": "POST", "url": "BASE/login?username=ann&password=x"}),
        json!({"method": "POST", "url": "BASE/login?returnUrl=", "body": [
            {"name": "username", "value": "ann"}, {"name": "password", "value": "x"}]}),
    ];
    for login in filled_in {
        let wrong = |_: &Asked, _: usize| said(400, "wrong password");
        assert_eq!(unlimited(login.clone(), wrong).await.0, 1, "{login}");
    }
    let resend = json!({"method": "POST", "url": "BASE/resend-otp"});
    assert_eq!(unlimited(resend, |_, _| said(200, "sent")).await.0, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rate_capped_pass_says_it_did_not_look_for_a_limit() {
    // An address of its own, so the cap reaches no other test's target.
    let (base, seen) = target_at("127.0.0.10", |_, _| said(200, "ok")).await;
    let cap = transport::limit::Cap::new(20, 2, &["127.0.0.10".to_string()]).expect("cap");
    let held = transport::limit::hold(cap);
    let logins =
        json!([{"method": "GET", "url": "BASE/login"}, {"method": "GET", "url": "BASE/otp"}]);
    let events = run(crate::inject::run, &base, "ratelimit", logins).await;
    drop(held);
    assert_eq!(found(&events, "no_rate_limit"), [""; 0]);
    let noted = events
        .iter()
        .filter(|e| e["type"] == "log" && e["message"].as_str().unwrap().contains("rate cap"));
    assert_eq!(noted.count(), 1, "{events:?}");
    let asked = seen.lock().expect("lock").len();
    assert!(asked < 2 * FAR_FEWER_THAN_THE_BURST, "{asked}");
}

/// What one pass reports of `/search?q=shoes` for class sqli, as (class, severity, whether it
/// rules SQL injection out), where `status` is what the application answers a value of q with.
async fn searched(status: fn(&str) -> u16) -> Vec<(String, String, bool)> {
    let (base, _) = target(move |a, _| {
        let q = a.path.split_once("?q=").map_or("", |(_, q)| q);
        match status(&crate::probe::pct_decode(q)) {
            200 => said(200, "12 results"),
            refused => said(refused, "Something went wrong"),
        }
    })
    .await;
    let search = json!([{"method": "GET", "url": "BASE/search?q=shoes", "params": ["q"]}]);
    run(crate::inject::run, &base, "sqli", search)
        .await
        .iter()
        .filter(|e| e["type"] == "finding")
        .map(|e| {
            let text = |k: &str| e["data"][k].as_str().expect("text").to_string();
            let ruled_out = text("description").contains("does not point to SQL injection");
            (text("vuln_class"), text("severity"), ruled_out)
        })
        .collect()
}

/// An unhandled input, and whether it is said not to be SQL injection.
fn unhandled(ruled_out: bool) -> (String, String, bool) {
    ("unhandled_input".to_string(), "low".to_string(), ruled_out)
}

/// `WHERE name = '<q>'`: fails unless the value reads as one literal, `''` being a quote
/// inside it. A comment closes the statement and matches a row the application then fails
/// over, so that form errors too.
fn statement(q: &str) -> u16 {
    match q.replace("''", "").contains('\'') {
        true => 500,
        false => 200,
    }
}

fn needs_quotes_closed(q: &str) -> u16 {
    match q.matches('"').count() % 2 {
        1 => 500,
        _ => 200,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_parser_that_needs_its_quotes_closed_is_not_sql() {
    assert_eq!(searched(needs_quotes_closed).await, [unhandled(true)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_masked_sql_error_is_still_sql_injection() {
    let sqli = ("sqli".to_string(), "high".to_string(), false);
    assert_eq!(searched(statement).await, [sqli]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_filter_that_refuses_the_word_does_not_rule_sql_out() {
    let sqli = ("sqli".to_string(), "high".to_string(), false);
    // Only the form with spaces in it is refused, so the other one tells.
    let spaces = |q: &str| if q.contains(' ') { 400 } else { statement(q) };
    assert_eq!(searched(spaces).await, [sqli]);
    let spaces = |q: &str| match q.contains(' ') {
        true => 403,
        false => needs_quotes_closed(q),
    };
    assert_eq!(searched(spaces).await, [unhandled(true)]);
    // Both are, so nothing is known of the parser. The filter may turn a doubled quote away too.
    let word = |q: &str| if q.contains("cfx") { 403 } else { statement(q) };
    assert_eq!(searched(word).await, [unhandled(false)]);
    let word = |q: &str| match q {
        "shoes''" => 400,
        _ if q.contains("cfx") => 400,
        _ => statement(q),
    };
    assert_eq!(searched(word).await, [unhandled(false)]);
}
