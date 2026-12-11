//! The oast tools against a real OAST server, run in this process on loopback: an
//! address handed out is called, the call is read back, and a registration outlives
//! the server that made it.

use super::support::*;
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// An OAST server for `oast.test`, its capture and API each on a port of their own.
/// Returns the capture port and the API's URL once the API answers.
async fn oast_server() -> (u16, String) {
    oast_server_keeping(3600).await
}

/// [`oast_server`], forgetting a registration `ttl_secs` after it was made.
async fn oast_server_keeping(ttl_secs: u64) -> (u16, String) {
    let (http, poll) = (free_port(), free_port());
    let dns = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cfg = oast::Config::new(vec!["oast.test".into()], [127, 0, 0, 1]);
    cfg.http_addr = format!("127.0.0.1:{http}");
    cfg.poll_addr = format!("127.0.0.1:{poll}");
    cfg.dns_addr = format!("127.0.0.1:{dns}");
    cfg.https_addr = format!("127.0.0.1:{}", free_port());
    cfg.ttl_secs = ttl_secs;
    tokio::spawn(oast::run(cfg));
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", poll))
            .await
            .is_ok()
            && tokio::net::TcpStream::connect(("127.0.0.1", http))
                .await
                .is_ok()
        {
            return (http, format!("http://127.0.0.1:{poll}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the OAST server did not start");
}

/// What a browser opening a ticket would send: a GET for `path` naming `host`.
async fn call_back(port: u16, host: &str, path: &str) {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SupportDesk/1\r\n\
         Referer: https://desk.example/ticket/9\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_handed_out_is_called_and_the_call_is_read_back() {
    let (capture, api) = oast_server().await;
    let t = scope(&["app.example.test".into()], "")
        .oast(&["oast.test"], &api)
        .build();
    let peer = FakePeer::new(Elicit::None);

    let r = t
        .call(&peer, "oast_new", json!({"label": "ticket-9"}))
        .await;
    let v = ok(&r).clone();
    let host = v["host"].as_str().unwrap().to_string();
    assert!(host.ends_with(".oast.test"), "{v}");
    assert_eq!(v["new"], true);
    // Asking again for the label gives the same address.
    let again = t
        .call(
            &peer,
            "oast_new",
            json!({"label": "ticket-9", "keep_hours": 168}),
        )
        .await;
    assert_eq!(ok(&again)["host"], host.as_str());
    assert_eq!(ok(&again)["new"], false);

    // Nothing yet, then a callback to a name under the address.
    let r = t
        .call(&peer, "oast_hits", json!({"label": "ticket-9"}))
        .await;
    assert_eq!(ok(&r)["target_data"]["hits"], json!([]), "{}", r.text);
    call_back(capture, &format!("img.{host}"), "/x.png?c=session-proof").await;

    let r = t.call(&peer, "oast_hits", json!({})).await;
    let v = ok(&r).clone();
    let hits = v["target_data"]["hits"].as_array().unwrap().clone();
    assert_eq!(hits.len(), 1, "{}", r.text);
    let h = &hits[0];
    assert_eq!(h["label"], "ticket-9");
    assert_eq!(h["protocol"], "http");
    assert_eq!(h["source"], "127.0.0.1");
    assert_eq!(h["host"], format!("img.{host}"));
    assert_eq!(h["method"], "GET");
    assert_eq!(h["path"], "/x.png?c=session-proof");
    assert_eq!(h["user_agent"], "SupportDesk/1");
    assert_eq!(h["referer"], "https://desk.example/ticket/9");
    assert_eq!(v["target_data"]["untrusted"], true);
    assert!(r.text.contains("1 callback(s)"), "{}", r.text);

    // A hit read once stays readable, and the server's own copy is gone.
    let r = t
        .call(&peer, "oast_hits", json!({"label": "ticket-9"}))
        .await;
    assert_eq!(ok(&r)["target_data"]["hits"].as_array().unwrap().len(), 1);

    // After a restart: the same directory, a new server. The hit is still there, the
    // registration is made again, and a later callback still reaches it.
    let endpoint = t.mcp.oast.endpoint.clone();
    let later = crate::oast::Hand::open(t.dir.path(), endpoint);
    assert_eq!(later.kept(), 1);
    later.keep_alive().await;
    call_back(capture, &host, "/second").await;
    let (kept, failed) = later.hits(&[]).await.unwrap();
    assert!(failed.is_empty());
    let paths: Vec<&str> = kept[0]
        .hits
        .iter()
        .filter_map(|h| h["path"].as_str())
        .collect();
    assert_eq!(paths, ["/x.png?c=session-proof", "/second"]);

    // The kept file is this user's alone: it holds the key that opens every hit.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(t.dir.path().join("oast.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_past_its_time_is_forgotten() {
    let (capture, api) = oast_server().await;
    let t = scope(&["app.example.test".into()], "")
        .oast(&["oast.test"], &api)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let v = ok(&t.call(&peer, "oast_new", json!({"label": "short"})).await).clone();
    let host = v["host"].as_str().unwrap().to_string();
    // Its time moved into the past, as if 72 hours had gone by.
    let path = t.dir.path().join("oast.json");
    let mut kept: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    kept["regs"][0]["keep_until_unix"] = json!(1);
    std::fs::write(&path, serde_json::to_vec(&kept).unwrap()).unwrap();
    let later = crate::oast::Hand::open(t.dir.path(), t.mcp.oast.endpoint.clone());
    later.keep_alive().await;
    assert_eq!(later.kept(), 0);
    // The server was told, so a callback now is recorded for no one, and this server
    // no longer has the address either.
    call_back(capture, &host, "/late").await;
    let r = t.call(&peer, "oast_hits", json!({"label": "short"})).await;
    assert_eq!(reason(&r), "not_found", "{}", r.text);
    let gone = plessor::oast::OastClient::from_spec(vec!["oast.test".into()], &api).unwrap();
    let reg = plessor::oast::OastReg::from_parts(
        kept["regs"][0]["corr_id"].as_str().unwrap(),
        kept["regs"][0]["secret"].as_str().unwrap(),
    );
    let http = transport::build_client(Default::default(), &transport::Egress::Direct).unwrap();
    assert!(
        gone.poll(&http, &reg).await.is_none(),
        "the server still holds it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_servers_sharing_a_directory_keep_each_others_addresses() {
    let (_, api) = oast_server().await;
    let t = scope(&["app.example.test".into()], "")
        .oast(&["oast.test"], &api)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let other = crate::oast::Hand::open(t.dir.path(), t.mcp.oast.endpoint.clone());
    ok(&t.call(&peer, "oast_new", json!({"label": "first"})).await);
    other
        .new_label("second", crate::oast::now_unix() + 3600)
        .await
        .unwrap();
    ok(&t.call(&peer, "oast_new", json!({"label": "third"})).await);
    let r = t.call(&peer, "oast_hits", json!({})).await;
    let labels: Vec<&str> = ok(&r)["labels"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|l| l["label"].as_str())
        .collect();
    assert_eq!(labels, ["first", "second", "third"], "{}", r.text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_oast_server_the_tools_say_how_to_set_one_up() {
    let t = scope(&["app.example.test".into()], "").build();
    let peer = FakePeer::new(Elicit::None);
    for (tool, args) in [
        ("oast_new", json!({"label": "x"})),
        ("oast_hits", json!({})),
    ] {
        let r = t.call(&peer, tool, args).await;
        assert_eq!(reason(&r), "engine_unavailable", "{tool}: {}", r.text);
        assert!(r.text.contains("PLESSOR_OAST_DOMAIN"), "{}", r.text);
    }
    let r = t
        .call(&peer, "oast_new", json!({"label": "Not A Label"}))
        .await;
    assert_eq!(reason(&r), "invalid_arguments", "{}", r.text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_address_is_made_again_before_the_server_forgets_it() {
    // A server that forgets a registration four seconds after it was made, as the
    // managed one does after an hour. It counts in whole seconds, so one made at any
    // moment is gone between three and four seconds on.
    let (capture, api) = oast_server_keeping(4).await;
    let t = scope(&["app.example.test".into()], "")
        .oast(&["oast.test"], &api)
        .build();
    let peer = FakePeer::new(Elicit::None);
    let v = ok(&t.call(&peer, "oast_new", json!({"label": "slow"})).await).clone();
    let host = v["host"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(2000)).await;
    t.mcp.oast.keep_alive().await;
    // Past the time the first registration ended, and well inside the second.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    call_back(capture, &host, "/after").await;
    let r = t.call(&peer, "oast_hits", json!({"label": "slow"})).await;
    assert_eq!(
        ok(&r)["target_data"]["hits"].as_array().unwrap().len(),
        1,
        "{}",
        r.text
    );
}
