//! `oast_new` and `oast_hits`: a callback address for a payload typed by hand, and what
//! reached it. See `crate::oast` for how the registrations are kept.

use super::{in_range, parse_args};
use crate::core::{Done, Mcp, Reason, Refusal};
use crate::oast::{API_ENV, DOMAIN_ENV, now_unix};
use crate::{redact, untrusted};
use serde::Deserialize;
use serde_json::{Value, json};

/// The labels a registration is asked for by: short, and nothing a host name or a
/// terminal would read as anything else.
fn label_ok(l: &str) -> bool {
    (1..=40).contains(&l.len())
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn not_set_up() -> Refusal {
    Refusal::new(
        Reason::EngineUnavailable,
        format!(
            "No OAST server is set up for crossfyre mcp. Set {DOMAIN_ENV} (the callback domain, \
             or several separated by commas) and {API_ENV} (its API) in this server's \
             environment, as for plessor, and start it again. Nothing was sent."
        ),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewArgs {
    label: String,
    keep_hours: Option<u64>,
}

pub(crate) async fn oast_new(mcp: &Mcp, args: &Value) -> Result<Done, Refusal> {
    let a: NewArgs = parse_args(args)?;
    if !label_ok(&a.label) {
        return Err(Refusal::invalid(
            "label is 1 to 40 characters of a-z, 0-9 and -",
        ));
    }
    let hours = in_range("keep_hours", a.keep_hours.unwrap_or(72), 1, 168)?;
    if mcp.oast.endpoint.is_none() {
        return Err(not_set_up());
    }
    let until = now_unix() + hours * 3600;
    let (kept, new) = mcp
        .oast
        .new_label(&a.label, until)
        .await
        .map_err(|e| Refusal::new(Reason::RequestFailed, e))?;
    let value = json!({
        "label": kept.label,
        "host": kept.host,
        "http_url": format!("http://{}/", kept.host),
        "https_url": format!("https://{}/", kept.host),
        "keep_until_unix": kept.keep_until_unix,
        "new": new,
    });
    let summary = format!(
        "{} {} for {}: anything that looks up or requests {} or any name under it is recorded, \
         kept until {}. Read what reached it with oast_hits.",
        if new {
            "A callback address"
        } else {
            "The callback address kept"
        },
        kept.host,
        kept.label,
        kept.host,
        chrono::DateTime::from_timestamp(kept.keep_until_unix as i64, 0)
            .map(|t| t.to_rfc3339())
            .unwrap_or_default(),
    );
    Ok(Done { value, summary })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HitsArgs {
    label: Option<String>,
    limit: Option<u64>,
}

pub(crate) async fn oast_hits(mcp: &Mcp, args: &Value) -> Result<Done, Refusal> {
    let a: HitsArgs = parse_args(args)?;
    if let Some(l) = &a.label
        && !label_ok(l)
    {
        return Err(Refusal::invalid(
            "label is 1 to 40 characters of a-z, 0-9 and -",
        ));
    }
    let limit = in_range("limit", a.limit.unwrap_or(20), 1, 100)? as usize;
    if mcp.oast.endpoint.is_none() {
        return Err(not_set_up());
    }
    let labels: Vec<String> = a.label.iter().cloned().collect();
    let (kept, failed) = mcp
        .oast
        .hits(&labels)
        .await
        .map_err(|e| Refusal::new(Reason::RequestFailed, e))?;
    if let Some(l) = &a.label
        && kept.is_empty()
    {
        return Err(Refusal::new(
            Reason::NotFound,
            format!("No callback address is kept for {l}. oast_new makes one."),
        ));
    }
    let redact = mcp.settings.redact;
    let shown = |s: &str, cap: usize| {
        let t = untrusted::clean(s, cap);
        if redact { redact::redact_text(&t) } else { t }
    };
    let mut hits: Vec<&Value> = kept.iter().flat_map(|k| k.hits.iter()).collect();
    hits.sort_by_key(|h| std::cmp::Reverse(h["at_unix"].as_u64().unwrap_or(0)));
    let total = hits.len();
    let hits: Vec<Value> = hits
        .into_iter()
        .take(limit)
        .map(|h| {
            let text = |k: &str, cap: usize| h[k].as_str().map(|s| shown(s, cap));
            json!({
                "label": h["label"],
                "at": h["at"],
                "protocol": text("protocol", 10),
                "source": text("source", 64),
                "host": text("host", 300),
                "method": text("method", 16),
                "path": text("path", 2048),
                "user_agent": text("user_agent", 512),
                "referer": text("referer", 2048),
                "request": text("request", 8 * 1024 + 8),
            })
        })
        .collect();
    let labels: Vec<Value> = kept
        .iter()
        .map(|k| {
            json!({
                "label": k.label,
                "host": k.host,
                "hits": k.hits.len(),
                "keep_until_unix": k.keep_until_unix,
            })
        })
        .collect();
    let summary = format!(
        "{total} callback(s) recorded across {} label(s){}.{}",
        kept.len(),
        if total > hits.len() {
            format!(", the newest {} shown", hits.len())
        } else {
            String::new()
        },
        if failed.is_empty() {
            String::new()
        } else {
            format!(
                " The OAST server could not be asked about {}; what it holds for them is \
                 still there, so ask again.",
                failed.join(", ")
            )
        }
    );
    Ok(Done {
        value: json!({
            "labels": labels,
            "unreachable": failed,
            "target_data": {"untrusted": true, "hits": hits},
        }),
        summary,
    })
}
