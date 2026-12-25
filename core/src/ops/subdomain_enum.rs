//! Subdomain-enum op: passive/active subdomain discovery.
//!
//! Extracted verbatim from the run_operation() dispatcher in lib.rs.
use super::{OpEnv, Relay};
use crate::*;

/// What voyage is asked to do for one domain of the op.
fn enum_request(
    data: &serde_json::Value,
    domain: &str,
    wordlist: &str,
    threads: i64,
    delay: i64,
    disable_passive: bool,
    disable_active: bool,
) -> serde_json::Value {
    serde_json::json!({
        "operation": "enum",
        "response": "stream",
        "domain": domain,
        "wordlist": wordlist,
        "tasks": threads,
        "delay": delay,
        "fresh_start": true,
        "disable_passive": disable_passive,
        "disable_active": disable_active,
        "dns_server": data["dns_server"].as_str().unwrap_or(""),
        // Adaptive applies to the ACTIVE brute-force only.
        "adaptive_rate": data["adaptive_rate"].as_bool().unwrap_or(false),
        "adaptive_resilience": data["adaptive_resilience"].as_bool().unwrap_or(false),
        "posture": data["posture"].as_str().unwrap_or("balanced"),
        // A probe asks whether a name answers, and a redirect is an answer. Following it
        // would send requests to whatever host the name points at.
        "follow_redirects": false,
        // Refuse private / reserved destinations when probing discovered
        // hosts. Absent = false, the behaviour a customer-authorised enum
        // gets: reaching your own internal network from your own node is
        // the product.
        "block_internal": data["block_internal"].as_bool().unwrap_or(false),
    })
}

/// The most different notes one op passes on, as each domain of a recursion has its own.
const NOTES_AT_MOST: usize = 100;

/// What `event`, a `log` of voyage's, says the enumeration left out, such as the passive
/// sources that did not answer, or could not do. Those are warnings and errors: a word tried
/// can have a line too, at a lower level, which is not passed on.
fn coverage_note(event: &serde_json::Value) -> Option<&str> {
    matches!(event["log_level"].as_str(), Some("warn" | "error"))
        .then(|| event["message"].as_str())
        .flatten()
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
        egress,
        ..
    } = env;
    let lease = egress.as_deref();
    let relay = Relay {
        pubc: &pub_clone,
        status_subj: &status_subj,
        result_subj: &result_subj,
        op_id: &op_id,
        workflow_id: &workflow_id,
        node_id: &node_id,
        egress: lease,
    };

    // Subdomain enumeration via voyage daemon (port 4442)
    let domain = data["domain"].as_str().unwrap_or("").to_string();
    let threads = data["threads"].as_i64().unwrap_or(10);
    let delay = data["delay"].as_i64().unwrap_or(0).max(0);
    let disable_passive = data["disable_passive"].as_bool().unwrap_or(false);
    let disable_active = data["disable_active"].as_bool().unwrap_or(false);

    // Download wordlist for active enum if available. It is handed to voyage in a
    // directory of this op's own, removed when the op ends.
    let mut handoff = None;
    let mut wordlist_path = String::new();
    // Active candidates per domain (= wordlist size). Each subdomain we
    // queue for recursion adds this to the total the moment it's found,
    // so the bar climbs as discoveries come in (not only once the deeper
    // enumeration starts).
    let mut wl_lines: i64 = 0;
    if !disable_active {
        let sent = if let Some(url) = data["wordlist_url"].as_str() {
            Some((url, format!("cfx-wl-sub-{op_id}.txt")))
        } else {
            data["wordlists"].get(0).map(|first| {
                let id = first["id"].as_str().unwrap_or("wl");
                let url = first["url"].as_str().unwrap_or("");
                (url, format!("cfx-wl-sub-{id}.txt"))
            })
        };
        if let Some((url, name)) = sent.filter(|(url, _)| !url.is_empty()) {
            let list = super::handoff::Wordlist {
                what: "wordlist",
                url,
                words: 0,
            };
            match super::handoff::fetch(&mut handoff, list, &name, "voyage").await {
                Ok((path, words)) => {
                    wordlist_path = path;
                    wl_lines = words as i64;
                }
                Err(why) => {
                    eprintln!("[op] FAIL {why}");
                    super::publish_failed(
                        &pub_clone,
                        &result_subj,
                        &op_id,
                        &workflow_id,
                        &node_id,
                        &why,
                    )
                    .await;
                    return;
                }
            }
        }
    }

    println!(
        "[op] voyage enum: {} passive={} active={} threads={} delay={}ms",
        domain, !disable_passive, !disable_active, threads, delay
    );

    // Recursive enumeration (wizard toggle): when a subdomain is
    // found, enumerate ITS subdomains too, up to recurse_depth levels.
    // Gated behind recurse=true, so recurse=false is the exact same
    // single-pass enum as before (frontier holds one domain).
    let recurse = data["recurse"].as_bool().unwrap_or(false);
    let recurse_depth = data["recurse_depth"].as_i64().unwrap_or(0).max(0) as usize;

    let mut frontier: std::collections::VecDeque<(String, usize)> =
        std::collections::VecDeque::new();
    frontier.push_back((domain.clone(), 0usize));
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(domain.clone());

    // The notes passed on, each once: a source that is down is down for every domain.
    let mut noted: std::collections::HashSet<String> = std::collections::HashSet::new();

    let mut found_count = 0;
    // Live word accounting across ALL recursion levels. Each level's
    // "ack" adds its candidate count to words_total, so the bar grows as
    // found subdomains are queued for their own enumeration - instead of
    // sitting at the initial wordlist size.
    let phase = data["phase"]
        .as_str()
        .or_else(|| data["mode"].as_str())
        .unwrap_or("active")
        .to_string();
    let mut words_done: i64 = 0;
    let mut words_total: i64 = 0;
    let mut last_prog = std::time::Instant::now();
    let emit_progress = |processed: i64, total: i64, found: i64| {
        let p = pub_clone.clone();
        let subj = status_subj.clone();
        let oid = op_id.clone();
        let wid = workflow_id.to_string();
        let ph = phase.clone();
        let nid = node_id.clone();
        async move {
            let msg = serde_json::json!({
                "type": "operation_progress", "operation_id": oid, "workflow_id": wid,
                "phase": ph, "processed": processed, "total": total,
                "found_count": found, "node_id": nid,
            });
            let _ = p.publish(subj, msg.to_string().into()).await;
        }
    };

    while let Some((cur_domain, depth)) = frontier.pop_front() {
        let voyage_req = enum_request(
            &data,
            &cur_domain,
            &wordlist_path,
            threads,
            delay,
            disable_passive,
            disable_active,
        );

        match super::open_engine("voyage", &voyage_req, lease).await {
            Ok((mut lines, _writer)) => {
                loop {
                    let event = match lines.hear("voyage", &workflow_id).await {
                        super::Heard::Event(e) => e,
                        super::Heard::Cancelled => {
                            println!(
                                "[op] subdomain enum cancelled (workflow paused) - stopping stream"
                            );
                            return;
                        }
                        super::Heard::Failed(why) => {
                            eprintln!("[op] FAIL {why}");
                            super::publish_failed(
                                &pub_clone,
                                &result_subj,
                                &op_id,
                                &workflow_id,
                                &node_id,
                                &why,
                            )
                            .await;
                            return;
                        }
                    };
                    match event["type"].as_str().unwrap_or("") {
                        "ack" => {
                            // Level 0's real candidate count seeds the total.
                            // Deeper levels were already added to the total when
                            // their subdomain was discovered (see enqueue below),
                            // so we don't double-count them here.
                            if depth == 0 {
                                words_total += event["total"].as_i64().unwrap_or(0);
                            }
                            emit_progress(words_done, words_total, found_count).await;
                        }
                        "result" => {
                            words_done += 1;
                            if event["status"].as_str() == Some("found") {
                                found_count += 1;
                                let subdomain =
                                    event["subdomain"].as_str().unwrap_or("").to_string();
                                let source = event["source"].as_str().unwrap_or("unknown");
                                let result_msg = serde_json::json!({
                                    "type": "result",
                                    "job_id": format!("{}-{}", workflow_id, op_id),
                                    "workflow_id": workflow_id,
                                    "data": {
                                        "target": subdomain.clone(),
                                        "type": "subdomain",
                                        "source": source,
                                        "domain": domain.clone(),
                                        "operation_id": op_id,
                                    }
                                });
                                let _ = pub_clone
                                    .publish(result_subj.clone(), result_msg.to_string().into())
                                    .await;

                                // Enumerate found subdomains at the next level.
                                if recurse
                                    && depth < recurse_depth
                                    && !subdomain.is_empty()
                                    && subdomain != cur_domain
                                    && visited.insert(subdomain.clone())
                                {
                                    // Grow the total now, at discovery time, so the
                                    // bar climbs as subdomains are found.
                                    words_total += wl_lines;
                                    frontier.push_back((subdomain, depth + 1));
                                }
                            }
                            if last_prog.elapsed() >= std::time::Duration::from_millis(1500) {
                                emit_progress(words_done, words_total, found_count).await;
                                last_prog = std::time::Instant::now();
                            }
                        }
                        "log" => {
                            if let Some(note) = coverage_note(&event)
                                && noted.len() < NOTES_AT_MOST
                                && noted.insert(note.to_string())
                            {
                                relay.publish_note(note).await;
                            }
                        }
                        "done" => {
                            println!(
                                "[op] OK Enum level complete (depth {depth}): {found_count} found so far"
                            );
                            emit_progress(words_done, words_total, found_count).await;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            Err(super::EngineOpen::Refused(why)) => {
                eprintln!("[op] {op_id} not run: {why}");
                super::publish_refused(
                    &pub_clone,
                    &status_subj,
                    &op_id,
                    &workflow_id,
                    &node_id,
                    lease,
                    &why,
                )
                .await;
                return;
            }
            Err(super::EngineOpen::Unreachable(e)) => {
                let why = super::unreachable("voyage", &e);
                eprintln!("[op] FAIL {why}");
                super::publish_failed(
                    &pub_clone,
                    &result_subj,
                    &op_id,
                    &workflow_id,
                    &node_id,
                    &why,
                )
                .await;
                return;
            }
        }
    }

    // Reconcile to 100%: every queued candidate has been tried.
    emit_progress(words_total, words_total, found_count).await;

    let done_msg = serde_json::json!({
        "type": "completed",
        "job_id": format!("{}-{}", workflow_id, op_id),
        "workflow_id": workflow_id,
        "code": 0
    });
    let _ = pub_clone
        .publish(result_subj.clone(), done_msg.to_string().into())
        .await;

    super::publish_egress(
        &pub_clone,
        &status_subj,
        &op_id,
        &workflow_id,
        &node_id,
        lease,
    )
    .await;
    mark_op_done(&op_id);
    let status_msg = serde_json::json!({
        "type": "operation_completed",
        "operation_id": op_id,
        "workflow_id": workflow_id,
        "found_count": found_count,
        "node_id": node_id,
    });
    let _ = pub_clone
        .publish(status_subj.clone(), status_msg.to_string().into())
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What an enumeration left out is passed on as a note, and its line for each word is not.
    #[test]
    fn only_what_was_left_out_is_noted() {
        let log =
            |level: &str| serde_json::json!({"type": "log", "log_level": level, "message": "m"});
        assert_eq!(coverage_note(&log("warn")), Some("m"));
        assert_eq!(coverage_note(&log("error")), Some("m"));
        assert_eq!(coverage_note(&log("info")), None);
        assert_eq!(coverage_note(&log("debug")), None);
    }

    /// A probe of a name found stops at the name: the request says so, as voyage follows
    /// redirects when it is not told.
    #[test]
    fn an_enum_follows_no_redirect_of_the_names_it_probes() {
        let data = serde_json::json!({"dns_server": "192.0.2.1", "posture": "stealth"});
        let req = enum_request(&data, "example.com", "/w/words.txt", 2, 10, false, false);
        assert_eq!(req["follow_redirects"], false);
        assert_eq!(req["domain"], "example.com");
        assert_eq!(req["dns_server"], "192.0.2.1");
        assert_eq!(req["block_internal"], false);
    }
}
