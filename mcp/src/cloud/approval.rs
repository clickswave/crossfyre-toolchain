//! A launch the workspace holds for a person to approve.
//!
//! The platform stores the request and launches it as stored once someone decides, so
//! nothing the agent sends afterwards can change what was approved. The call waits for
//! that decision, up to the earlier of the approval's expiry and a fixed limit:
//!
//! - when the key's owner has a phone registered, only the phone can approve, so the
//!   call waits and says which phone it is waiting on;
//! - with no phone, and a workspace that allows the fallback, the person is asked in
//!   the agent's own client: sent to the approval page when the client can open a
//!   URL, or else shown what would launch, when a form holds all of it, in one whose
//!   answer is sent as the decision;
//! - otherwise the answer is the `ap_` handle and the page where it can be decided.
//!
//! The platform stores what it was sent, and it is not told what the scope file keeps out,
//! so the phone and the page cannot show what a launch reaches past the file. The text the
//! client is given on each of these ways says it instead.
//!
//! A form answered in the agent's client stops a model's mistake, not a stolen key; the
//! platform records which way each approval was decided.

use super::route::approval_result;
use super::{Cloud, CloudNote, narrow, shape};
use crate::core::{CallNote, Done, Mcp, Reason, Refusal};
use crate::peer::{Answer, ClientPeer, Question};
use crate::untrusted;
use cfx_cloud_wire::{self as wire, ApprovalStatus, IdKind, LaunchState};
use serde_json::json;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Still to be decided, or decided and still being launched.
fn open(a: &wire::Approval) -> bool {
    match a.status {
        ApprovalStatus::Pending => true,
        ApprovalStatus::Approved => matches!(a.launch_state, None | Some(LaunchState::Launching)),
        _ => false,
    }
}

/// When the approval stops being worth waiting for: its expiry, or the call's limit.
fn deadline(cloud: &Cloud, a: &wire::Approval) -> Instant {
    let limit = Instant::now() + cloud.approval_wait;
    let expires = chrono::DateTime::parse_from_rfc3339(a.expires_at.trim())
        .ok()
        .map(|t| t.timestamp_millis() - chrono::Utc::now().timestamp_millis())
        .map(|ms| Instant::now() + Duration::from_millis(ms.max(0) as u64));
    expires.map_or(limit, |e| e.min(limit))
}

fn confirmation(a: &wire::Approval) -> Option<&'static str> {
    match a.decided_via? {
        wire::DecidedVia::Phone => Some("approval:phone"),
        wire::DecidedVia::Dashboard => Some("approval:dashboard"),
        wire::DecidedVia::AgentClient => Some("approval:agent_client"),
        wire::DecidedVia::Other => Some("approval:other"),
    }
}

/// What the form shows: what the platform stored, options and every target included, so
/// the person approves what would actually launch. None when that does not fit in a form,
/// which leaves the launch to the approval page. `past` says what the launch reaches past
/// the scope file, or nothing.
fn summary(mcp: &Mcp, cloud: &Cloud, a: &wire::Approval, past: &str) -> Option<Question> {
    let act = a.action.as_ref()?;
    let targets: Vec<String> = act
        .targets
        .iter()
        .map(|t| {
            shape::target_in_brief(t).unwrap_or_else(|| "(a target that does not parse)".into())
        })
        .collect();
    let workspace = cloud
        .whoami()
        .map(|w| untrusted::clean(&w.workspace.name, 200))
        .unwrap_or_else(|| "the key's workspace".into());
    let options = shape::launch_options_text(act.kind, &act.options);
    let options = if options.is_empty() {
        "the platform's defaults for every option".to_string()
    } else {
        options
    };
    let rate = mcp
        .scope
        .cloud_rate_note()
        .map(|n| format!(" {n}"))
        .unwrap_or_default();
    Question::new(&format!(
        "An agent asks to start a {} scan on {} node(s) of {workspace}, with {options}, against \
         {} target(s): {}. The platform runs the request as it stored it, so nothing the agent \
         sends later changes it.{rate}{past} Approve it?",
        act.kind.as_str(),
        act.nodes,
        targets.len(),
        targets.join(", ")
    ))
}

#[allow(clippy::too_many_arguments)]
async fn decide(
    mcp: &Mcp,
    cloud: &Cloud,
    peer: &dyn ClientPeer,
    tool: &str,
    uuid: &str,
    yes: bool,
    note: &mut CallNote,
) -> Result<wire::Approval, Refusal> {
    let req = wire::DecideRequest {
        id: uuid.to_string(),
        decision: if yes {
            wire::Decision::Approve
        } else {
            wire::Decision::Deny
        },
        via: wire::Via::AgentClient,
    };
    let got: Result<(u16, wire::ApprovalAnswer), Refusal> = cloud
        .request(
            mcp,
            peer,
            tool,
            wire::route::APPROVALS_DECIDE,
            serde_json::to_value(&req).unwrap_or_default(),
            Duration::ZERO,
            note,
        )
        .await;
    match got {
        Ok((_, a)) => Ok(a.approval),
        // Decided elsewhere in the meantime: read what was decided.
        Err(r) if r.reason == Reason::CloudRefused(wire::Reason::AlreadyDecided.as_str()) => {
            let (_, a): (u16, wire::ApprovalAnswer) = cloud
                .request(
                    mcp,
                    peer,
                    tool,
                    wire::route::APPROVALS_GET,
                    json!({"id": uuid}),
                    Duration::ZERO,
                    note,
                )
                .await?;
            Ok(a.approval)
        }
        Err(r) => Err(r),
    }
}

/// After `scans/start` answered 202.
#[allow(clippy::too_many_arguments)]
pub(super) async fn wait(
    mcp: &Mcp,
    cloud: &Cloud,
    tool: &str,
    first: &wire::Approval,
    past: &[narrow::Past],
    peer: &dyn ClientPeer,
    ct: &CancellationToken,
    note: &mut CallNote,
) -> Result<Done, Refusal> {
    let Some(ap) = wire::encode(IdKind::Approval, &first.id) else {
        return Err(Refusal::new(
            Reason::CloudUnavailable,
            "The Cloud held the launch for a person to approve, and answered with an approval \
             id this crossfyre does not read. list_scans shows the launch; look there before \
             launching again.",
        ));
    };
    note.cloud
        .get_or_insert_with(CloudNote::default)
        .approval_id = Some(ap.clone());
    note.share_cloud();
    note.set_scan(ap.clone());
    // The same launch, denied a few minutes ago: the platform answers with that denial
    // rather than asking the person again.
    if first.status == ApprovalStatus::Denied {
        let shown = shape::approval(first, &cloud.config.api_url);
        let when = first
            .decided_at
            .as_deref()
            .map(shape::timestamp)
            .and_then(|t| t.as_str().map(|t| format!(" at {t}")))
            .unwrap_or_default();
        return Err(Refusal::new(
            Reason::ApprovalDenied,
            format!(
                "The same launch was denied{when} ({ap}), so the Cloud did not ask again and \
                 nothing was started. A launch denied in the last ten minutes is answered this \
                 way; ask the person before trying it again."
            ),
        )
        .with_detail(json!({"status": "denied", "denied_before": true, "approval": shown})));
    }
    let uuid = first.id.clone();
    let until = deadline(cloud, first);
    let page = shape::approve_url(first, &cloud.config.api_url);
    let mut a = first.clone();
    let past = if past.is_empty() {
        String::new()
    } else {
        format!(" {}", super::launch::past_note(past))
    };

    // Who can decide, and whether this client can ask them.
    let phones: Vec<String> = a
        .devices
        .iter()
        .take(3)
        .map(|d| untrusted::clean(&d.name, 64))
        .collect();
    let waiting_on = if !phones.is_empty() {
        let stop = if past.is_empty() { "" } else { "." };
        format!("Waiting for approval on {}{stop}{past}", phones.join(", "))
    } else if a.fallback && peer.can_elicit_url() && page.is_some() {
        let url = page.clone().unwrap_or_default();
        let Some(message) = Question::new(&format!(
            "Approve this scan in the browser: the page shows what would start, and on which \
             nodes.{past}"
        )) else {
            return approval_result(mcp, cloud, peer, tool, &a, note).await;
        };
        let asked = tokio::select! {
            r = peer.open_url(message, url, ap.clone()) => r,
            _ = ct.cancelled() => return Err(still_pending(&ap, &past)),
        };
        if asked != Answer::Yes {
            return approval_result(mcp, cloud, peer, tool, &a, note).await;
        }
        "Waiting for the decision in the browser".to_string()
    } else if a.fallback && peer.can_elicit_form() {
        let Some(question) = summary(mcp, cloud, &a, &past) else {
            return approval_result(mcp, cloud, peer, tool, &a, note).await;
        };
        let asked = tokio::select! {
            r = peer.confirm(question, "approve", "Approve this launch") => r,
            _ = ct.cancelled() => return Err(still_pending(&ap, &past)),
        };
        let yes = match asked {
            Answer::Yes => true,
            Answer::No => false,
            // Left for the person to decide on the approval page.
            Answer::Dismissed => return approval_result(mcp, cloud, peer, tool, &a, note).await,
        };
        match decide(mcp, cloud, peer, tool, &uuid, yes, note).await {
            Ok(decided) => a = decided,
            Err(r) => {
                return lost(mcp, cloud, peer, tool, &a, "sending the decision", &r, note).await;
            }
        }
        "Waiting for the approved scan to start".to_string()
    } else {
        return approval_result(mcp, cloud, peer, tool, &a, note).await;
    };

    // Wait for the decision, and after an approval for the launch, a long poll at a time.
    let mut polls = 0u32;
    while open(&a) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        polls += 1;
        peer.progress(f64::from(polls), None, &waiting_on).await;
        let hold = left.as_secs().clamp(1, u64::from(wire::MAX_WAIT_SECONDS)) as u32;
        let started = Instant::now();
        let asked = cloud.request::<wire::ApprovalAnswer>(
            mcp,
            peer,
            tool,
            wire::route::APPROVALS_WAIT,
            serde_json::to_value(wire::WaitRequest {
                id: uuid.clone(),
                wait_seconds: hold,
            })
            .unwrap_or_default(),
            Duration::from_secs(u64::from(hold)),
            note,
        );
        let got = tokio::select! {
            r = asked => r,
            _ = ct.cancelled() => return Err(still_pending(&ap, &past)),
        };
        let got = match got {
            Ok(got) => got,
            Err(r) => {
                return lost(
                    mcp,
                    cloud,
                    peer,
                    tool,
                    &a,
                    "waiting for the decision",
                    &r,
                    note,
                )
                .await;
            }
        };
        a = got.1.approval;
        // A platform that answers at once is not asked again straight away.
        if open(&a) && started.elapsed() < cloud.poll_every {
            let pause = cloud
                .poll_every
                .min(until.saturating_duration_since(Instant::now()));
            tokio::select! {
                _ = tokio::time::sleep(pause) => {}
                _ = ct.cancelled() => return Err(still_pending(&ap, &past)),
            }
        }
    }
    if let Some(c) = confirmation(&a) {
        note.confirmation = Some(c);
    }
    approval_result(mcp, cloud, peer, tool, &a, note).await
}

/// The launch is held on the platform and a request about it failed: the handle as it
/// was last seen, never a refusal that reads as if nothing was asked for.
#[allow(clippy::too_many_arguments)]
async fn lost(
    mcp: &Mcp,
    cloud: &Cloud,
    peer: &dyn ClientPeer,
    tool: &str,
    a: &wire::Approval,
    step: &str,
    r: &Refusal,
    note: &mut CallNote,
) -> Result<Done, Refusal> {
    let d = approval_result(mcp, cloud, peer, tool, a, note).await?;
    Ok(super::made_but(d, step, r))
}

fn still_pending(ap: &str, past: &str) -> Refusal {
    Refusal::new(
        Reason::Cancelled,
        format!(
            "The call was cancelled while it waited. Launch {ap} still waits for a person; \
             get_scan shows what became of it, and cancel_scan withdraws it.{past}"
        ),
    )
}
