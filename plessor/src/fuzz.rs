//! Structure / type fuzzing: exercise an operation's KNOWN request shape with mutations a value-
//! injection pass never tries -- wrong-typed values (type confusion) and unsolicited privileged
//! fields (mass assignment) -- and read the result off a differential oracle.
//!
//! This is distinct from `inject` (which puts injection payloads into a field's VALUE to find
//! SQLi/XSS/etc): here the whole typed body is the unit, and the bug is in how the server binds or
//! coerces the request, not in a string payload. It needs the typed shape, so it runs on operations
//! that have one (from a spec, capture, or discovery).

use crate::engine::AuthSpec;
use crate::inject::InjEndpoint;
use crate::probe::{self, is_server_error, json_typed, typed_default};
use cfx_finding::Finding;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use transport::Client;

#[derive(Debug, Deserialize)]
pub struct FuzzParams {
    #[serde(default)]
    pub endpoints: Vec<InjEndpoint>,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub target: String,
    /// Destinations beyond the target that the operator authorised, as on the
    /// injection pass. An endpoint on any other host is dropped before the run.
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default = "d_true")]
    pub evasive: bool,
    #[serde(default)]
    pub identify: Option<String>,
    #[serde(default)]
    pub auth: Option<AuthSpec>,
    /// Which classes to run: "typefuzz" (type confusion) | "massassign"; empty/null = all.
    #[serde(default, deserialize_with = "crate::probe::de_null_seq")]
    pub classes: Vec<String>,
    /// Opt-in to endpoints whose method overwrites or destroys (DELETE, PUT,
    /// PATCH). Off by default, the same rail the other engines state. Fuzzing a
    /// DELETE cannot learn anything the body would tell it, and it destroys the
    /// resource: measured at four requests to one endpoint.
    #[serde(default)]
    pub test_writes: bool,
    /// Refuse private and reserved destinations at connect time. Absent = false,
    /// which is what an authorised customer scan gets: reaching your own
    /// internal network from your own node is the product. The free public
    /// tools set it, because there the caller is anonymous and the egress is
    /// ours.
    #[serde(default)]
    pub block_internal: bool,
    /// Where this op's connections go. Never read from the op's own fields: the
    /// daemon sets it from the egress wrapper the request came in, and a request
    /// without one gets `Inherit`.
    #[serde(skip)]
    pub egress: transport::Egress,
}
fn d_timeout() -> u64 {
    12_000
}
fn d_true() -> bool {
    true
}

/// As in `inject.rs`, including the reason it is announced rather than taken
/// quietly: a capped `total` reads as a completed pass.
const MAX_ENDPOINTS: usize = 300;
const MAX_FIELDS_PER_EP: usize = 24;

pub async fn run(mut params: FuzzParams, tx: mpsc::UnboundedSender<Value>) {
    let _ = tx.send(json!({"type":"ack","target": params.target}));
    params.endpoints = crate::inject::keep_in_scope(
        &params.target,
        &params.scope,
        std::mem::take(&mut params.endpoints),
        |e| &e.url,
        &tx,
    );
    if params.endpoints.is_empty() {
        let _ = tx.send(json!({"type":"error","message":"structure fuzzing needs at least one endpoint with a known body shape"}));
        let _ = tx.send(json!({"type":"done","found":0}));
        return;
    }
    let want = |c: &str| params.classes.is_empty() || params.classes.iter().any(|x| x == c);
    let client = match probe::try_build_client(
        probe::ClientOpts {
            evasive: params.evasive,
            identify: params.identify.clone(),
            auth: params.auth.as_ref(),
            target: &params.target,
            timeout_ms: params.timeout_ms,
            min_timeout_ms: 3000,
            block_internal: params.block_internal,
            egress: &params.egress,
            verify_certs: false,
        },
        transport::Redirect::Limited(3),
        Vec::new(),
    ) {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(json!({"type":"error","message": e}));
            return;
        }
    };

    let mut found = 0i64;
    let mut done = 0i64;
    let handed_in = params.endpoints.len();
    let total = handed_in.min(MAX_ENDPOINTS) as i64;
    if handed_in > MAX_ENDPOINTS {
        let _ = tx.send(json!({
            "type": "log",
            "message": format!(
                "endpoint list truncated: {handed_in} handed in, {MAX_ENDPOINTS} will be \
                 tested, {} dropped and not examined.",
                handed_in - MAX_ENDPOINTS
            ),
            "endpoints_handed_in": handed_in,
            "endpoints_tested": MAX_ENDPOINTS,
        }));
    }

    for ep in params.endpoints.iter().take(MAX_ENDPOINTS) {
        if crate::inject::destroys_a_resource(&ep.method) && !params.test_writes {
            let _ = tx.send(json!({"type":"log","message": format!(
                "skipped {} {} without sending anything at it: the method overwrites or destroys                  the resource, so every mutated body is the damage rather than a test of how the                  server binds it. Untested here, not clean. Re-run with writes enabled against a                  target you are willing to change.",
                ep.method, ep.url
            )}));
            done += 1;
            let _ = tx.send(json!({"type":"progress","processed": done, "total": total}));
            continue;
        }
        let mut ep = ep.clone();
        if !crate::inject::keep_to_a_test(&mut ep, params.test_writes, &tx) {
            done += 1;
            let _ = tx.send(json!({"type":"progress","processed": done, "total": total}));
            continue;
        }
        // A JSON body shape is required to build a valid baseline to mutate against.
        if ep.body_type.eq_ignore_ascii_case("json") && !ep.body.is_empty() {
            if want("typefuzz") {
                for f in probe_typefuzz(&client, &ep).await {
                    let _ = tx.send(json!({"type":"finding","data":f}));
                    found += 1;
                }
            }
            if want("massassign") {
                for f in probe_massassign(&client, &ep).await {
                    let _ = tx.send(json!({"type":"finding","data":f}));
                    found += 1;
                }
            }
        }
        done += 1;
        if done % 3 == 0 || done == total {
            let _ = tx.send(json!({"type":"progress","processed":done,"total":total}));
        }
    }
    let _ = tx.send(json!({"type":"done","found":found}));
}

/// The method to actually send a body with (a body-bearing GET is promoted to POST).
fn base_method(ep: &InjEndpoint) -> String {
    let m = ep.method.to_uppercase();
    if m == "GET" { "POST".to_string() } else { m }
}

/// A well-typed baseline JSON body from the operation's known fields, so mutations are the ONLY
/// difference from a valid request.
fn build_base_body(ep: &InjEndpoint) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    for f in &ep.body {
        let base = if f.value.is_empty() {
            typed_default(f.ty.as_deref()).to_string()
        } else {
            f.value.clone()
        };
        m.insert(f.name.clone(), json_typed(&base, f.ty.as_deref()));
    }
    m
}

/// Type confusion: send a wrong-typed value (an array/object where a scalar is expected, etc.) for
/// each field. A mutation that produces a server error (5xx / stack trace) the well-typed baseline
/// did not - reproduced - is an unhandled-input-type bug.
async fn probe_typefuzz(client: &Client, ep: &InjEndpoint) -> Vec<Value> {
    let mut out = Vec::new();
    let method = base_method(ep);
    let base = build_base_body(ep);
    let base_body = Value::Object(base.clone()).to_string();
    let baseline = match probe::send(
        client,
        &method,
        &ep.url,
        Some((&base_body, "application/json")),
    )
    .await
    {
        Some(r) => r,
        None => return out,
    };
    if is_server_error(baseline.status, &baseline.body) {
        return out; // already erroring: no usable oracle
    }
    for f in ep.body.iter().take(MAX_FIELDS_PER_EP) {
        let ty = f.ty.as_deref().unwrap_or("string");
        let wrongs: Vec<Value> = match ty {
            "integer" | "number" => vec![json!(["x"]), json!({ "x": 1 })],
            "boolean" => vec![json!("maybe"), json!([true])],
            "array" => vec![json!("notarray"), json!(1)],
            "object" => vec![json!("notobject"), json!([1])],
            _ => vec![json!([1, 2, 3]), json!({ "x": 1 })], // string / unknown
        };
        for w in wrongs {
            let mut m = base.clone();
            m.insert(f.name.clone(), w.clone());
            let body = Value::Object(m).to_string();
            let r = match probe::send(client, &method, &ep.url, Some((&body, "application/json")))
                .await
            {
                Some(r) => r,
                None => continue,
            };
            if is_server_error(r.status, &r.body) {
                let again =
                    probe::send(client, &method, &ep.url, Some((&body, "application/json"))).await;
                if again
                    .map(|a| is_server_error(a.status, &a.body))
                    .unwrap_or(false)
                {
                    out.push(
                        Finding::new(
                            "plessor-fuzz",
                            "type_confusion",
                            "Unhandled input type (type confusion)",
                            "medium",
                            &ep.url,
                        )
                        .method(&method)
                        .param(&f.name)
                        .location("body")
                        .describe(format!(
                            "Sending `{}` where body field `{}` expects a {} caused a server error (5xx / stack trace) that a well-typed request did not, and it reproduced - unvalidated input of the wrong type reaches the handler.",
                            w, f.name, ty
                        ))
                        .build(),
                    );
                    break;
                }
            }
        }
    }
    out
}

/// Privileged/binding fields a mass-assignment-vulnerable create/update endpoint might accept.
const PRIV_FIELDS: &[&str] = &[
    "is_admin",
    "isAdmin",
    "admin",
    "role",
    "roles",
    "user_role",
    "id",
    "user_id",
    "userId",
    "owner",
    "ownerId",
    "owner_id",
    "account_id",
    "is_verified",
    "verified",
    "email_verified",
    "is_active",
    "balance",
    "credit",
    "credits",
    "price",
    "amount",
    "permissions",
    "grant",
    "scope",
    "status",
];

/// Mass assignment (BOPLA): add unsolicited privileged fields to the body, and read back which of
/// them the endpoint took. A field counts when a 2xx answer holds the value that was sent as the
/// JSON value of that same field, and a second request with other values is answered with those. A
/// validation error quotes the value it refused, which is the opposite of binding it.
async fn probe_massassign(client: &Client, ep: &InjEndpoint) -> Vec<Value> {
    let mut out = Vec::new();
    let method = base_method(ep);
    let base = build_base_body(ep);
    let bound = match fields_bound(client, &method, &ep.url, &base, "a").await {
        Some((_, bound)) if !bound.is_empty() => bound,
        _ => return out,
    };
    let again = fields_bound(client, &method, &ep.url, &base, "b").await;
    for name in bound {
        let (severity, confidence, detail) = match &again {
            Some((200..=299, twice)) if twice.contains(&name) => (
                "high",
                "confirmed",
                format!(
                    "An unsolicited `{name}` field added to the request body came back in the response as the value of `{name}`, and followed a second request that sent another value, while a control junk field did not come back - the endpoint binds client-supplied fields it should not expose, enabling privilege/field tampering (BOPLA)."
                ),
            ),
            Some((200..=299, _)) => continue,
            // The first request may have used up what the body names, an e-mail address
            // that can register once for instance.
            _ => (
                "low",
                "tentative",
                format!(
                    "An unsolicited `{name}` field added to the request body came back in the response as the value of `{name}`, while a control junk field did not. The request that would have confirmed it, the same one with another value, was not accepted. Check by hand whether the endpoint binds `{name}` (BOPLA)."
                ),
            ),
        };
        out.push(
            Finding::new(
                "plessor-fuzz",
                "mass_assignment",
                "Mass assignment (unexpected field bound)",
                severity,
                &ep.url,
            )
            .confidence(confidence)
            .method(&method)
            .param(name)
            .location("body")
            .describe(detail)
            .build(),
        );
    }
    out
}

/// Send `base` with every privileged field it does not already carry, each holding a value of its
/// own that `round` makes new, and say how the endpoint answered and which of them it gave back. None
/// of them when the control field came back too: that endpoint echoes whatever it is sent.
async fn fields_bound(
    client: &Client,
    method: &str,
    url: &str,
    base: &serde_json::Map<String, Value>,
    round: &str,
) -> Option<(u16, Vec<&'static str>)> {
    let mut sent: Vec<(&'static str, String)> = Vec::new();
    for (i, name) in PRIV_FIELDS.iter().copied().enumerate() {
        if !base.contains_key(name) {
            sent.push((name, format!("cfxma{round}{i}z")));
        }
    }
    let control = "cfxctrljunk9z";
    let mut m = base.clone();
    m.insert("cfx_unlikely_control_field".into(), json!(control));
    for (name, value) in &sent {
        m.insert(name.to_string(), json!(value));
    }
    let body = Value::Object(m).to_string();
    let r = probe::send(client, method, url, Some((&body, "application/json"))).await?;
    if r.body.contains(control) || !(200..300).contains(&r.status) {
        return Some((r.status, Vec::new()));
    }
    let answer: Value = serde_json::from_str(&r.body).unwrap_or_default();
    sent.retain(|(name, value)| holds_field(&answer, name, value));
    Some((r.status, sent.into_iter().map(|(name, _)| name).collect()))
}

/// Does `answer` hold `value` anywhere as the value of the field `name`, alone or in a list? An
/// API that takes `is_admin` and answers `isAdmin` has one field, so spelling is not compared.
fn holds_field(answer: &Value, name: &str, value: &str) -> bool {
    let plain = |s: &str| s.replace(['_', '-'], "").to_lowercase();
    let is_value =
        |v: &Value| v == value || v.as_array().is_some_and(|a| a.iter().any(|x| x == value));
    match answer {
        Value::Object(m) => m
            .iter()
            .any(|(k, v)| (plain(k) == plain(name) && is_value(v)) || holds_field(v, name, value)),
        Value::Array(a) => a.iter().any(|v| holds_field(v, name, value)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inject::BodyField;

    #[test]
    fn build_base_body_is_well_typed() {
        let ep = InjEndpoint {
            method: "POST".into(),
            url: "https://api.x/pets".into(),
            params: vec![],
            path_params: vec![],
            body: vec![
                BodyField {
                    name: "name".into(),
                    value: String::new(),
                    ty: Some("string".into()),
                },
                BodyField {
                    name: "ownerId".into(),
                    value: String::new(),
                    ty: Some("integer".into()),
                },
                BodyField {
                    name: "enabled".into(),
                    value: String::new(),
                    ty: Some("boolean".into()),
                },
            ],
            body_type: "json".into(),
        };
        let m = build_base_body(&ep);
        assert_eq!(m["name"], Value::String("test".into()));
        assert_eq!(m["ownerId"], Value::from(1i64));
        assert_eq!(m["enabled"], Value::Bool(true));
        assert_eq!(base_method(&ep), "POST");
    }
}
