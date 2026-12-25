//! Origin-discovery op: find a target's real origin IP behind a CDN/WAF.
//!
//! A single request/response against the voyage daemon (port 4442): voyage
//! gathers cert-transparency SANs, resolves them, drops CDN ranges, and validates
//! the survivors directly. Each confirmed/likely origin is published as a result.
use super::{OpEnv, Relay};

/// Why a proxied node does not run origin discovery.
pub const PROXIED: &str =
    "Origin discovery connects to candidate addresses directly and cannot run through a proxy";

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

    let domain = data["domain"].as_str().unwrap_or("").to_string();
    // Origin probes present as a real browser unless the operation opts out.
    let evasive = data["evasive"].as_bool().unwrap_or(true);
    let timeout_ms = data["timeout_ms"].as_i64().unwrap_or(12000).max(1000);

    println!("[op] voyage origin discovery: {domain} evasive={evasive}");

    let voyage_req = serde_json::json!({
        "operation": "origin",
        "response": "instant",
        "domain": domain,
        "evasive": evasive,
        "timeout_ms": timeout_ms,
    });

    let relay = Relay {
        pubc: &pub_clone,
        status_subj: &status_subj,
        result_subj: &result_subj,
        op_id: &op_id,
        workflow_id: &workflow_id,
        node_id: &node_id,
        egress: egress.as_deref(),
    };

    // Origin discovery has to reach each candidate address itself to see whether it
    // is the origin, and a proxy would answer for it instead. voyage refuses it
    // through a proxy too; the node does not send it.
    if egress.is_some() {
        relay.refuse(PROXIED).await;
        return;
    }

    let mut found_count = 0;
    let (mut lines, _writer) = match super::open_engine("voyage", &voyage_req, None).await {
        Ok(c) => c,
        Err(super::EngineOpen::Refused(why)) => {
            relay.refuse(&why).await;
            return;
        }
        Err(super::EngineOpen::Unreachable(e)) => {
            relay.fail(&super::unreachable("voyage", &e)).await;
            return;
        }
    };
    let resp = match lines.hear("voyage", &workflow_id).await {
        super::Heard::Event(resp) => resp,
        super::Heard::Cancelled => return,
        super::Heard::Failed(why) => {
            relay.fail(&why).await;
            return;
        }
    };
    if resp["status"] != "completed" {
        relay.fail(&super::reported("voyage", &resp)).await;
        return;
    }
    for f in resp["results"].as_array().into_iter().flatten() {
        found_count += 1;
        let result_msg = serde_json::json!({
            "type": "result",
            "job_id": format!("{}-{}", workflow_id, op_id),
            "workflow_id": workflow_id,
            "data": {
                "target": f["ip"].as_str().unwrap_or(""),
                "type": "origin",
                "confidence": f["confidence"].as_str().unwrap_or(""),
                "via_host": f["host"].as_str().unwrap_or(""),
                "note": f["note"].as_str().unwrap_or(""),
                "domain": domain.clone(),
                "operation_id": op_id,
            }
        });
        let _ = pub_clone
            .publish(result_subj.clone(), result_msg.to_string().into())
            .await;
    }
    println!("[op] OK origin discovery: {found_count} candidate(s)");

    relay.finish(found_count, None).await;
}
