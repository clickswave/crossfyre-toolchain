//! Challenge-solver client (FlareSolverr-compatible).
//!
//! Last-resort WAF evasion: when a target sits behind an interactive
//! CF/anti-bot challenge that fingerprint parity + backoff cannot clear, plessor
//! hands the URL to a self-hosted solver the OPERATOR runs (e.g. FlareSolverr),
//! which drives a real browser and returns a clearance cookie.
//!
//! Two hard rules from the egress model, both enforced here:
//!   1. The solver runs on the NODE (or the node's egress), so the clearance is
//!      minted from the USER's IP - never shared control-plane infra.
//!   2. `cf_clearance` is bound to IP + UA. If the node egresses through a proxy,
//!      the solver must use the SAME proxy, and plessor must present the SAME UA,
//!      or the cookie is rejected. We pass the node's `CROSSFYRE_EGRESS_PROXY` to
//!      the solver and return its UA for plessor to adopt.
//!
//! An op a node sends through its gateway is not handed to the solver at all. The
//! gateway's address is loopback on this machine and its credential belongs to the
//! op, so the solver could not use it, and a clearance minted from the node's own
//! address would be refused at the proxy's exit anyway. [`not_used`] says so.
//!
//! Configured with `CROSSFYRE_CHALLENGE_SOLVER` = the solver's `/v1` endpoint;
//! unset means no solver (plessor just reports the block). This is a niche,
//! best-effort last resort: origin discovery, fingerprint parity, and
//! residential egress clear the large majority of blocks without it.

use serde_json::json;

pub struct Solved {
    /// Ready-to-send `Cookie:` header value (`name=value; name=value`).
    pub cookie_header: String,
    /// The UA the solver's browser used. plessor must present the SAME UA or the
    /// cf_clearance (bound to UA + IP) is rejected.
    pub user_agent: Option<String>,
}

/// How the cookies of a challenge begin: Cloudflare, Akamai, Imperva, DataDome, HUMAN, AWS
/// WAF, Sucuri and DDoS-Guard.
const CHALLENGE_COOKIES: &[&str] = &[
    "cf_",
    "__cf",
    "_cfuvid",
    "_abck",
    "ak_bmsc",
    "bm_",
    "incap_ses_",
    "visid_incap_",
    "nlbi_",
    "reese84",
    "datadome",
    "_px",
    "pxcts",
    "aws-waf-token",
    "sucuri_cloudproxy_",
    "__ddg",
];

impl Solved {
    /// The `Cookie:` value of a request that also carries `credential`, the scan's own.
    ///
    /// The solver's browser loaded the site signed out, so where both name a cookie the
    /// credential's is sent: the solver's would be the session of nobody. Not a cookie of
    /// the challenge itself, which is good only from the browser that cleared it.
    pub fn cookies_beside(&self, credential: &str) -> String {
        fn cookies(header: &str) -> impl Iterator<Item = &str> {
            header.split(';').map(str::trim).filter(|c| !c.is_empty())
        }
        let name = |cookie: &str| cookie.split('=').next().unwrap_or_default().to_string();
        let of_the_challenge =
            |cookie: &str| CHALLENGE_COOKIES.iter().any(|c| cookie.starts_with(c));
        let solved: Vec<String> = cookies(&self.cookie_header).map(name).collect();
        let kept: Vec<&str> = cookies(credential)
            .filter(|c| !(of_the_challenge(c) && solved.contains(&name(c))))
            .collect();
        let names: Vec<String> = kept.iter().map(|c| name(c)).collect();
        let added = cookies(&self.cookie_header).filter(|c| !names.contains(&name(c)));
        kept.iter()
            .copied()
            .chain(added)
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Why the solver is not used for an op with this egress, or `None` when it is.
pub fn not_used(egress: &transport::Egress) -> Option<&'static str> {
    matches!(egress, transport::Egress::Proxy(_))
        .then_some("challenge solver not used: this op sends through a proxy")
}

/// Whether a solver is configured.
pub fn configured() -> bool {
    std::env::var("CROSSFYRE_CHALLENGE_SOLVER")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

/// Ask the configured solver to clear `target_url`. Returns the clearance cookies
/// and UA, or None if no solver is configured, the op's egress rules it out (see
/// [`not_used`]), or it failed.
///
/// The solver is told to use `CROSSFYRE_EGRESS_PROXY` only under
/// [`transport::Egress::Inherit`], which is the egress that reads it. A direct op's
/// clearance is minted direct.
pub async fn solve(
    target_url: &str,
    timeout_ms: u64,
    egress: &transport::Egress,
) -> Option<Solved> {
    if not_used(egress).is_some() {
        return None;
    }
    let endpoint = std::env::var("CROSSFYRE_CHALLENGE_SOLVER")
        .ok()
        .filter(|s| !s.trim().is_empty())?;
    let egress_proxy = matches!(egress, transport::Egress::Inherit)
        .then(|| std::env::var(transport::EGRESS_PROXY_VAR).ok())
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let max_timeout = timeout_ms.max(20_000);

    let mut body = json!({
        "cmd": "request.get",
        "url": target_url,
        "maxTimeout": max_timeout,
    });
    // Same egress as the scan, so the IP-bound clearance is valid for plessor.
    if let Some(px) = &egress_proxy {
        body["proxy"] = json!({ "url": px });
    }

    // A PLAIN reqwest client (no impersonation, and crucially NOT the transport
    // client, which would route this localhost control call through the egress
    // proxy). The solver endpoint is the operator's own service.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(max_timeout + 10_000))
        .build()
        .ok()?;
    let resp = client
        .post(endpoint.trim_end_matches('/'))
        .json(&body)
        .send()
        .await
        .ok()?;
    let v: serde_json::Value = resp.json().await.ok()?;
    if v["status"].as_str() != Some("ok") {
        return None;
    }
    let sol = v.get("solution")?;
    let ua = sol
        .get("userAgent")
        .and_then(|u| u.as_str())
        .map(|s| s.to_string());
    let cookies = sol.get("cookies")?.as_array()?;
    let mut parts = Vec::new();
    for c in cookies {
        if let (Some(n), Some(val)) = (
            c.get("name").and_then(|x| x.as_str()),
            c.get("value").and_then(|x| x.as_str()),
        ) {
            parts.push(format!("{n}={val}"));
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(Solved {
        cookie_header: parts.join("; "),
        user_agent: ua,
    })
}
