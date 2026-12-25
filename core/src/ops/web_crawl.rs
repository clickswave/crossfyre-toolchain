//! Web-crawl op: wordlist-free crawl via the ambulo daemon, streaming
//! discovered URLs into the shared asset graph.
//!
//! Extracted verbatim from the run_operation() dispatcher in lib.rs.
use super::{OpEnv, Relay};
use crate::*;

/// What the asset graph is given for one URL of the crawl, from ambulo's `url` event.
fn endpoint(event: &serde_json::Value, op_id: &str) -> serde_json::Value {
    let mut data = serde_json::json!({
        "target": event["url"],
        "url": event["url"],
        "type": "endpoint",
        "source": "crawl",
        "status_code": event["status_code"],
        "method": event["method"],
        "content_type": event["content_type"],
        "params": event["params"],
        // Body field names for a form/API endpoint (POST form inputs). The
        // asset graph turns these into location=body params so the injection
        // engine fuzzes the body, reaching SQLi/cmdi behind form submissions.
        "body_params": event["body_params"],
        "discovered_from": event["discovered_from"],
        "depth": event["depth"],
        "operation_id": op_id,
    });
    // How that body is encoded, and the hash a script or a document is watched for
    // changes by. Left out when the crawler gave none: a call with no body_type is form
    // encoded.
    for key in ["body_type", "content_hash"] {
        if let Some(v) = event.get(key).filter(|v| !v.is_null()) {
            data[key] = v.clone();
        }
    }
    data
}

pub async fn handle(env: OpEnv) {
    let OpEnv {
        op_id,
        workflow_id,
        data,
        node_id,
        pub_clone,
        status_subj,
        result_subj,
        http,
        api_url,
        api_key,
        egress,
    } = env;
    let lease = egress.as_deref();

    // Wordlist-free crawl via the ambulo daemon (port 4441),
    // streaming discovered URLs into the shared asset graph.
    let seed = data["seed"]
        .as_str()
        .or_else(|| data["target"].as_str())
        .unwrap_or("")
        .to_string();

    let mut crawl_req = serde_json::json!({
        "operation": "crawl",
        "response": "stream",
        "seed": seed,
    });
    if let (Some(obj), Some(cr)) = (data.as_object(), crawl_req.as_object_mut()) {
        for k in [
            "same_host",
            "include_subdomains",
            "follow_external",
            "scope_hosts",
            "max_depth",
            "max_pages",
            "tasks",
            "delay",
            "timeout_ms",
            "parse_js",
            // The headless tier: drive a real browser and record what the
            // running application asks for. Needs a browser on the node, so the
            // engine says plainly when it could not run rather than scoring a
            // silent pass.
            "browser",
            "browser_pages",
            "exclude",
            "posture",
        ] {
            if let Some(v) = obj.get(k) {
                cr.insert(k.to_string(), v.clone());
            }
        }
    }

    // Authenticated crawl: resolve an attached credential into
    // request auth (headers/cookies) and hand it to ambulo.
    let mut crawl_note: Option<String> = None;
    if let Some(cid) = data["credential_id"].as_str().filter(|s| !s.is_empty()) {
        let host = target_host(&seed);
        match creds::resolve_auth_scoped(&http, &api_url, &api_key, cid, &host, lease).await {
            Ok(a) => {
                if let Some(cr) = crawl_req.as_object_mut() {
                    cr.insert("auth".into(), a.auth);
                }
                // The crawler sends the credential with every page it fetches, so it
                // is held to the hosts the credential is for.
                crawl_note = super::cred_scope::crawl(&mut crawl_req, &a.hosts);
            }
            Err(e) => eprintln!("[op] web-crawl credential resolve failed ({cid}): {e}"),
        }
    }

    let relay = Relay {
        pubc: &pub_clone,
        status_subj: &status_subj,
        result_subj: &result_subj,
        op_id: &op_id,
        workflow_id: &workflow_id,
        node_id: &node_id,
        egress: lease,
    };
    if let Some(note) = &crawl_note {
        eprintln!("[op] {op_id}: {note}");
        relay.publish_note(note).await;
    }

    let mut found_count: i64 = 0;
    let mut processed: i64 = 0;
    let mut total: i64 = 0;
    let mut last_prog = std::time::Instant::now();

    match super::open_engine("ambulo", &crawl_req, lease).await {
        Ok((mut lines, writer)) => {
            while let Ok(Some(line)) = lines.next_line().await {
                if !workflow_id.is_empty() && is_workflow_cancelled(&workflow_id) {
                    println!(
                        "[op] web-crawl cancelled (workflow paused/deleted) - stopping ambulo stream"
                    );
                    drop(lines);
                    drop(writer);
                    return;
                }
                if line.trim().is_empty() {
                    continue;
                }
                let event = match serde_json::from_str::<serde_json::Value>(&line) {
                    Ok(e) => e,
                    Err(_) => continue,
                };
                match event["type"].as_str().unwrap_or("") {
                    "ack" => {
                        if let Some(t) = event["total"].as_i64()
                            && t > total
                        {
                            total = t;
                        }
                    }
                    "url" => {
                        let url = event["url"].as_str().unwrap_or("");
                        if url.is_empty() {
                            continue;
                        }
                        found_count += 1;
                        let result_msg = serde_json::json!({
                            "type": "result",
                            "job_id": format!("{}-{}", workflow_id, op_id),
                            "workflow_id": workflow_id,
                            "data": endpoint(&event, &op_id),
                        });
                        let _ = pub_clone
                            .publish(result_subj.clone(), result_msg.to_string().into())
                            .await;
                    }
                    "progress" => {
                        if let Some(p) = event["processed"].as_i64() {
                            processed = p;
                        }
                        if let Some(t) = event["total"].as_i64()
                            && t > total
                        {
                            total = t;
                        }
                    }
                    // Coverage notes: what the engine could not test, and why.
                    "log" => {
                        if let Some(m) = event["message"].as_str() {
                            relay.publish_note(m).await;
                        }
                    }
                    "done" => break,
                    "error" => {
                        eprintln!(
                            "[op] FAIL ambulo crawl error: {}",
                            event["message"].as_str().unwrap_or("unknown")
                        );
                        break;
                    }
                    _ => {}
                }

                if last_prog.elapsed() >= std::time::Duration::from_millis(800) {
                    let prog = serde_json::json!({
                        "type": "operation_progress",
                        "operation_id": op_id,
                        "workflow_id": workflow_id,
                        "processed": processed,
                        "total": total.max(processed),
                        "node_id": node_id,
                    });
                    let _ = pub_clone
                        .publish(status_subj.clone(), prog.to_string().into())
                        .await;
                    last_prog = std::time::Instant::now();
                }
            }
        }
        Err(super::EngineOpen::Refused(why)) => {
            relay.refuse(&why).await;
            return;
        }
        Err(super::EngineOpen::Unreachable(e)) => {
            relay.fail(&super::unreachable("ambulo", &e)).await;
            return;
        }
    }

    relay
        .finish(
            found_count,
            Some((
                processed.max(found_count),
                total.max(processed).max(found_count),
            )),
        )
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A JSON call the crawler mined from a script goes on as one: sent on as a form,
    /// its fields would be tested in an encoding its handler never reads.
    #[test]
    fn a_crawled_calls_encoding_and_a_files_hash_are_passed_on() {
        let event = serde_json::json!({
            "type": "url", "url": "http://app.test/api/login", "method": "POST",
            "body_type": "json", "body_params": ["user", "pass"],
            "discovered_from": "http://app.test/app.js", "depth": 1,
        });
        let data = endpoint(&event, "op-1");
        assert_eq!(data["target"], "http://app.test/api/login");
        assert_eq!(data["operation_id"], "op-1");
        assert_eq!(data["body_params"], serde_json::json!(["user", "pass"]));
        assert_eq!(data["body_type"], "json");

        let event = serde_json::json!({
            "type": "url", "url": "http://app.test/app.js", "method": "GET",
            "status_code": 200, "content_hash": "ab12",
        });
        assert_eq!(endpoint(&event, "op-1")["content_hash"], "ab12");
    }

    /// An HTML form names no encoding, and nothing is said of it: the field is left out,
    /// as a null is not the form encoding to whoever reads it.
    #[test]
    fn a_form_is_passed_on_without_an_encoding() {
        let event = serde_json::json!({
            "type": "url", "url": "http://app.test/save", "method": "POST",
            "body_params": ["name"],
        });
        let data = endpoint(&event, "op-1");
        assert!(data.get("body_type").is_none(), "{data}");
        assert!(data.get("content_hash").is_none(), "{data}");
    }
}
