//! The Plessor vulnerability engine (minimal, real detection).
//!
//! Every candidate flows through the correctness pipeline
//! (GENERATE -> DETECT -> CONFIRM -> REPORT): template matches are re-issued to
//! confirm (see template.rs), and passive checks are deterministic on the
//! observed response. Findings are relayed verbatim by the node into the shared
//! asset graph. OAST-backed blind detection, the full DSL, and the generative
//! API mode are the documented next milestones (docs/tier1-engines-plan.md).

use crate::inject::WITH_WRITES;
use crate::template;
use cfx_finding::Finding;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::sync::mpsc;
use transport::Client;

#[derive(Debug, Deserialize)]
pub struct ScanParams {
    pub target: String,
    /// Evasiveness posture (set by the node's Evasiveness switch): blend in as a
    /// browser (true, default) vs a neutral honest client (false).
    #[serde(default = "d_true")]
    pub evasive: bool,
    /// Attribution token: when set, advertise it so an authorized program can
    /// allow-list the traffic.
    #[serde(default)]
    pub identify: Option<String>,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "d_true")]
    pub follow_redirects: bool,
    /// Optional external nuclei-template directory (supported subset).
    #[serde(default)]
    pub templates_dir: Option<String>,
    /// Run the starter pack compiled from templates/ beside the built-in checks.
    ///
    /// Off unless a request asks: the node sends its own scans, and turning this
    /// on for it would change every platform scan at once. `plessor scan` asks,
    /// because without it an installed copy ran twelve checks and never the
    /// hundred templates it ships with.
    #[serde(default)]
    pub pack: bool,
    /// nuclei-style severity filter (lowercased); empty = all severities.
    #[serde(default)]
    pub severity: Vec<String>,
    /// Only run passive header checks (no template requests).
    #[serde(default)]
    pub passive_only: bool,
    /// Opt-in to templates whose method overwrites or destroys a resource
    /// (PUT, PATCH, DELETE). Off by default, the same rail the injection and
    /// authorization engines state.
    ///
    /// The built-in set is all GET, so a default `plessor scan` was already
    /// harmless: 12 templates, 23 requests, nothing state-changing. An external
    /// pack is a different matter, and pointing `templates_dir` at one is what
    /// the documentation tells people to do. Measured against a target that
    /// records what it is sent, with our own 112-template pack loaded: 194
    /// requests, 15 of them state-changing, and one of those is
    ///
    /// ```text
    /// PATCH /api/v1/account {"role":"admin","balance_cents":-99999}
    /// ```
    ///
    /// which does not test whether privilege escalation is possible, it performs
    /// it and then looks for the echo. That template's own description calls the
    /// oracle weak and says the engine's own mass-assignment probe is the sound
    /// one. The other fourteen are POST and are exploit confirmations of the
    /// ordinary kind: a login attempt with bad credentials, a command-injection
    /// marker, an SSRF callback, an XXE entity, a PHP eval. Those stay.
    #[serde(default)]
    pub test_writes: bool,
    /// Announce ourselves under this exact User-Agent instead of presenting as a
    /// browser.
    ///
    /// `evasive: false` is NOT enough for this. Both `Fast` and `Evasive` resolve
    /// to a real desktop-Chrome identity, because the flag chooses whether to
    /// BLEND (rotate profiles per target), not whether to be honest. Every mode
    /// therefore sends a Chrome User-Agent, which is the correct default for a
    /// scan a customer authorised on their own property and the wrong one for
    /// anything that reaches a host whose owner never asked.
    ///
    /// The public free tools set this. Presenting as a browser while probing a
    /// stranger is what turns a defensible service into an indefensible one, so
    /// there has to be a way to say plainly who is calling. Setting it also drops
    /// the browser hint headers, since a named scanner claiming Sec-Fetch-User
    /// and sec-ch-ua is not honest, just differently dressed.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Refuse to connect to private / reserved addresses.
    ///
    /// Off by default: scanning a customer's own internal network from a node
    /// inside it is the product working. The public free tools turn it on,
    /// because there an anonymous stranger picks the destination and the hop is
    /// ours. Enforced in `transport` at the resolver, so it also covers redirect
    /// hops and DNS rebinding.
    #[serde(default)]
    pub block_internal: bool,
    /// Names pinned to addresses, `[["app.example.com", "203.0.113.7:443"], ...]`, used on
    /// every connection to the target, raw sends included. A caller that has already
    /// decided which addresses of a name may be dialled sends them, so the name is not
    /// looked up again here and answered with somewhere else. No challenge solver is
    /// asked when there are any, since it would look the name up itself.
    #[serde(default)]
    pub resolve: Vec<(String, std::net::SocketAddr)>,
    /// Whether the challenge solver may be asked to clear the target. Its browser looks
    /// names up itself and goes wherever the page sends it, held to no address rule, so a
    /// caller with one, as crossfyre mcp is, turns it off.
    #[serde(default = "d_true")]
    pub challenge_solver: bool,
    /// Template-id allowlist. Empty = every template the severity filter admits.
    ///
    /// The severity filter alone cannot express "run the exposure pack and
    /// nothing else", because severity cuts across categories: a public tool
    /// that promises to look for exposed files must not also fire an SQLi
    /// probe at a stranger's host just because both are `high`. Naming the
    /// templates is the only selection that is precise enough to defend in an
    /// abuse ticket, so the free tools pass this and the caller decides the
    /// blast radius rather than the engine.
    #[serde(default)]
    pub only: Vec<String>,
    /// What toolmark saw on the target, by its names for them, part:vendor:product. With
    /// them, a template about one product runs only where toolmark saw it; with none,
    /// every template runs, as it always did. See [`template::Choice`].
    #[serde(default)]
    pub products: Option<Vec<String>>,
    /// Which inventory `products` came from and how old it was, said with the templates
    /// held back.
    #[serde(default)]
    pub products_from: Option<String>,
    /// Run every template, whatever `products` says.
    #[serde(default)]
    pub all_templates: bool,
    /// toolmark's CVE leads for what it saw on the target, from the same inventory as
    /// `products`, each answered once the templates that check it have run.
    #[serde(default)]
    pub leads: Vec<cfx_cve::inventory::HostLead>,
    /// Optional request auth (headers + cookie) resolved from a credential by the
    /// node, so scanning (and later authorization testing) runs authenticated.
    #[serde(default)]
    pub auth: Option<AuthSpec>,
    /// Optional OAST endpoint (domains + poll API) the node resolved from the
    /// workspace's selected endpoint. When present it overrides the env fallback,
    /// enabling per-scan choice of the managed pool or a BYO self-hosted OAST.
    #[serde(default)]
    pub oast: Option<OastSpec>,
    /// Where this op's connections go. Never read from the op's own fields: the
    /// daemon sets it from the egress wrapper the request came in, and a request
    /// without one gets `Inherit`.
    #[serde(skip)]
    pub egress: transport::Egress,
}
fn d_timeout() -> u64 {
    10_000
}
fn d_true() -> bool {
    true
}

/// An OAST endpoint resolved by the node for this scan.
#[derive(Debug, Deserialize)]
pub struct OastSpec {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub api_url: String,
}

/// Request auth resolved from a credential. Now shared across all engines via
/// `transport`; re-exported so `crate::engine::AuthSpec` keeps resolving.
pub use transport::AuthSpec;

pub(crate) struct BaseResp {
    pub(crate) is_https: bool,
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    /// First chunk of the body, for WAF/anti-bot challenge detection.
    pub(crate) body_prefix: String,
}

/// Replace a resolved identity with an honest, announced one.
///
/// No-op when `ua` is absent or blank, which is every existing workflow.
///
/// When set, this drops the browser-hint headers along with the User-Agent.
/// Keeping `sec-ch-ua` and the `Sec-Fetch-*` set alongside a scanner name would
/// be a client claiming to be two different things at once, which is worse than
/// either alone: it reads as evasion that forgot to change its User-Agent.
pub(crate) fn announce_as(ident: &mut adaptive::identity::Identity, ua: Option<&str>) {
    let Some(ua) = ua.map(str::trim).filter(|u| !u.is_empty()) else {
        return;
    };
    ident.user_agent = ua.to_string();
    ident.headers.retain(|(k, _)| {
        let k = k.to_ascii_lowercase();
        !(k.starts_with("sec-ch-ua")
            || k.starts_with("sec-fetch")
            || k == "upgrade-insecure-requests")
    });
}

/// Why the challenge solver is not asked to clear this scan's target, or None when it
/// may be: the scan's egress rules it out, its caller did, it refuses internal addresses,
/// or it dials only the addresses its names were pinned to. The solver's browser looks
/// names up again itself and follows the page wherever it leads, redirects and scripts
/// included, so none of those would hold for it.
fn solver_not_used(params: &ScanParams) -> Option<&'static str> {
    crate::solver::not_used(&params.egress)
        .or_else(|| {
            (!params.challenge_solver)
                .then_some("challenge solver not used: the op's caller ruled it out")
        })
        .or_else(|| {
            params.block_internal.then_some(
                "challenge solver not used: this op refuses internal addresses, and the \
                 solver's browser would not",
            )
        })
        .or_else(|| {
            (!params.resolve.is_empty()).then_some(
                "challenge solver not used: this op dials only the addresses it was given",
            )
        })
}

/// Whether this scan should present a browser TLS/HTTP2 fingerprint.
///
/// An announced User-Agent forces emulation off regardless of posture, because
/// under the impersonate backend the emulation profile owns the fingerprint AND
/// replaces the header map. A browser signature shipping under a scanner's name
/// is the contradiction this exists to prevent.
fn should_emulate(ua: Option<&str>, mode: &adaptive::identity::Mode) -> bool {
    let announced = ua.map(str::trim).is_some_and(|u| !u.is_empty());
    !announced && !matches!(mode, adaptive::identity::Mode::Fast)
}

/// Scan `params.target`, sending what is found on `tx`, keeping the plan in `ledger`, and
/// with `pack`'s templates when the request asks for the pack.
pub async fn run<L: crate::ledger::Ledger>(
    params: ScanParams,
    tx: mpsc::UnboundedSender<Value>,
    ledger: std::sync::Arc<L>,
    pack: std::sync::Arc<template::Pack>,
) {
    let base = match normalize_base(&params.target) {
        Some(b) => b,
        None => {
            let _ = tx.send(
                json!({"type":"error","message":format!("invalid target: {}", params.target)}),
            );
            return;
        }
    };

    // Outbound identity, presented via the transport layer. The reqwest backend
    // sends UA + hint headers; the impersonate (wreq) backend presents a real
    // browser TLS/HTTP2 fingerprint, with the emulation profile owning the
    // fingerprint headers. Fast posture skips emulation. Stable-per-target; the
    // profile choice is the pacing module's, when one is installed.
    let mode = adaptive::identity::Mode::from_flags(params.evasive, params.identify.clone());

    // Builds an outbound client for a resolved identity, again with a rotated one when a
    // challenge retry asks, and without the scan's credential when a template asks.
    let auth = params.auth.as_ref().filter(|a| a.is_meaningful());
    let build_client = |auth: Option<&AuthSpec>,
                        ident: &adaptive::identity::Identity,
                        clearance: Option<&crate::solver::Solved>| {
        scan_client(&params, auth, &mode, ident, clearance)
    };

    let _ = tx.send(json!({"type":"ack","target": base}));

    // Which inventory chose the templates and gave the leads, said with both.
    let from = params
        .products_from
        .as_deref()
        .unwrap_or("the products the scan was given");
    let mut leads = crate::leads::Leads::new(&params.leads, from);
    if let Some(given) = leads.given() {
        let _ = tx.send(given);
    }

    // Fetch the base once and handle any WAF / anti-bot interference before
    // committing to the full scan: a challenge on the base means every
    // {{BaseURL}} template would just re-hit the WAF. Back off + rotate identity
    // per the challenge policy; if it persists, report it and skip the active
    // phase. (Broker escalation lands with the challenge-broker track; until then
    // an unclearable challenge ends the scan early.)
    let mut attempt: u32 = 0;
    let mut rotations: u32 = 0;
    let mut blocked = false;
    let mut block_label: &'static str = "blocked";
    // Set once the challenge solver returns a clearance cookie; every subsequent
    // client build then rides that cookie + the solver's UA.
    let mut clearance: Option<crate::solver::Solved> = None;
    let (client, ident, base_resp) = loop {
        let seed = if rotations == 0 {
            params.target.clone()
        } else {
            format!("{}#{}", params.target, rotations)
        };
        let mut ident = adaptive::identity::resolve(&mode, Some(seed.as_str()));
        announce_as(&mut ident, params.user_agent.as_deref());
        let client = match build_client(auth, &ident, clearance.as_ref()) {
            Ok(c) => c,
            Err(e) => {
                let _ =
                    tx.send(json!({"type":"error","message":format!("client build failed: {e}")}));
                return;
            }
        };

        let base_resp = fetch_base(&client, &base).await;

        if let Some(ref br) = base_resp {
            let ch = adaptive::challenge::detect(
                br.status,
                |n| {
                    br.headers
                        .iter()
                        .find(|(k, _)| k == n)
                        .map(|(_, v)| v.clone())
                },
                &br.body_prefix,
            );
            if ch.is_challenge() {
                match adaptive::challenge::react(ch, attempt) {
                    adaptive::challenge::Reaction::Backoff {
                        delay_ms,
                        rotate_identity,
                    } => {
                        let _ = tx.send(json!({
                            "type":"log",
                            "message":format!(
                                "waf {} on base (HTTP {}), backing off {}ms{}",
                                ch.label(), br.status, delay_ms,
                                if rotate_identity { " + rotating identity" } else { "" }
                            )
                        }));
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        attempt += 1;
                        if rotate_identity {
                            rotations += 1;
                        }
                        continue;
                    }
                    adaptive::challenge::Reaction::Broker => {
                        // Hand off to a node-side challenge solver (FlareSolverr-
                        // compatible), which mints a clearance cookie from the
                        // node's own egress. On success, retry the base carrying
                        // that cookie; if there is no solver, or it can't clear, or
                        // the challenge persists even with clearance, report + stop.
                        if let Some(note) = solver_not_used(&params)
                            .filter(|_| clearance.is_none() && crate::solver::configured())
                        {
                            let _ = tx.send(json!({
                                "type":"log",
                                "message":format!("waf {} on base; {note}; ending scan", ch.label())
                            }));
                        } else if clearance.is_none() && crate::solver::configured() {
                            let _ = tx.send(json!({
                                "type":"log",
                                "message":format!("waf {} on base; handing off to challenge solver", ch.label())
                            }));
                            match crate::solver::solve(
                                &base,
                                params.timeout_ms.clamp(1000, 120_000),
                                &params.egress,
                            )
                            .await
                            {
                                Some(sol) => {
                                    let _ = tx.send(json!({
                                        "type":"log",
                                        "message":"challenge solver returned clearance; retrying with cf_clearance"
                                    }));
                                    clearance = Some(sol);
                                    attempt += 1;
                                    continue;
                                }
                                None => {
                                    let _ = tx.send(json!({
                                        "type":"log",
                                        "message":"challenge solver could not clear the target; ending scan"
                                    }));
                                }
                            }
                        } else if clearance.is_some() {
                            let _ = tx.send(json!({
                                "type":"log",
                                "message":format!("waf {} persists even after solver clearance; ending scan", ch.label())
                            }));
                        } else {
                            let _ = tx.send(json!({
                                "type":"log",
                                "message":format!("waf {} on base persists; no challenge solver configured (set CROSSFYRE_CHALLENGE_SOLVER), ending scan", ch.label())
                            }));
                        }
                        blocked = true;
                        block_label = ch.label();
                        break (client, ident, base_resp);
                    }
                    adaptive::challenge::Reaction::Abort => {
                        blocked = true;
                        block_label = ch.label();
                        break (client, ident, base_resp);
                    }
                    adaptive::challenge::Reaction::Proceed => {}
                }
            }
        }
        break (client, ident, base_resp);
    };

    // A persistent WAF challenge on the base is itself reportable and a reason to
    // skip the active phase.
    if blocked {
        let _ = tx.send(
            Finding::new(
                "plessor",
                "waf",
                format!("Target behind WAF/anti-bot ({block_label})"),
                "info",
                &base,
            )
            .kind("waf")
            .template("plessor:waf-challenge")
            .describe("The base URL returned a WAF/anti-bot challenge that could not be cleared, so active vulnerability templates were skipped. Consider origin discovery, an attribution/allowlist header, or a challenge-solving session.")
            .event(),
        );
    }

    let sev_filter: Vec<String> = params.severity.iter().map(|s| s.to_lowercase()).collect();
    let allow = |sev: &str| sev_filter.is_empty() || sev_filter.iter().any(|s| s == sev);

    // Template-id allowlist, applied on top of the severity filter. Both must
    // admit a template for it to run.
    let only: Vec<String> = params.only.iter().map(|s| s.to_lowercase()).collect();
    let allow_id = |id: &str| only.is_empty() || only.iter().any(|s| s == &id.to_lowercase());

    let mut found: i64 = 0;
    // Each finding is kept with its proof, which names the slots the scan's credential
    // fills and never what is in them.
    let proof_ctx = crate::proof::Ctx::new(auth);

    // --- Passive header checks on the base response (deterministic) ---
    // fetch_base returns None only on a transport-level failure (connection
    // refused, timed out, TLS error): the target did not answer a simple GET.
    // Every {{BaseURL}} template dials the same host:port, so if the base is
    // unreachable the whole active phase would just re-dial a dead or tarpitting
    // target 100+ times, each attempt burning a full per-request timeout. Skip it.
    let base_reachable = if blocked {
        false
    } else if let Some(resp) = base_resp {
        for (name, template, severity, description) in header_checks(&resp) {
            if allow(severity) && allow_id(template) {
                found += 1;
                let mut event = Finding::new("plessor", "misconfig", name, severity, &base)
                    .template(template)
                    // These are read off the base response's headers, so the
                    // location is not a guess.
                    .location("header")
                    .describe(description)
                    .event();
                event["data"]["proof"] =
                    json!(header_proof(&proof_ctx, &base, template, name, &resp));
                let _ = tx.send(event);
            }
        }
        true
    } else {
        let _ = tx.send(json!({"type": "log", "message": format!(
            "{base} did not answer, so nothing on it was checked"
        )}));
        false
    };

    // --- Template mode (confirm-then-report) ---
    if !params.passive_only && base_reachable {
        let ext_dir = params
            .templates_dir
            .clone()
            .or_else(|| std::env::var("PLESSOR_TEMPLATES_DIR").ok());
        let (external, left_out) = ext_dir
            .as_deref()
            .map(template::load_dir)
            .unwrap_or_default();
        if !left_out.is_empty() {
            // A folder of nuclei's own templates leaves out thousands, so a few are named.
            const NAMED: usize = 5;
            let more = left_out.len().saturating_sub(NAMED);
            let _ = tx.send(json!({"type": "log", "message": format!(
                "{} file(s) in the templates folder hold no template plessor runs, so what they \
                 check is untested: {}{}",
                left_out.len(),
                left_out[..left_out.len() - more].join("; "),
                if more > 0 { format!("; and {more} more") } else { String::new() },
            )}));
        }
        // Which pack it is, as the proofs of its templates name it.
        let pack_named = pack.named.as_str();
        // A directory template with a pack template's id replaces it, so a copy
        // of the pack pointed at with --templates runs each check once.
        let pack: Vec<&template::Template> = if params.pack {
            pack.templates
                .iter()
                .filter(|p| !external.iter().any(|e| e.id == p.id))
                .collect()
        } else {
            Vec::new()
        };
        // A template about one product runs where toolmark saw that product, and the
        // ones held back are said, never dropped in silence.
        let choice = template::Choice::new(params.products.as_deref(), params.all_templates);
        let (pack, held_pack): (Vec<&template::Template>, Vec<&template::Template>) =
            pack.into_iter().partition(|t| choice.runs(t));
        let (external, held_external): (Vec<template::Template>, Vec<template::Template>) =
            external.into_iter().partition(|t| choice.runs(t));
        let not_seen = format!("{from} names none of its products");
        for t in held_pack.iter().copied().chain(held_external.iter()) {
            leads.record(t, crate::leads::Outcome::NotRun(not_seen.clone()));
        }
        let held: Vec<&str> = held_pack
            .iter()
            .copied()
            .chain(held_external.iter())
            .map(|t| t.id.as_str())
            .filter(|id| allow_id(id))
            .collect();
        if !held.is_empty() {
            let _ = tx.send(json!({
                "type": "templates_held_back",
                "count": held.len(),
                "templates": held,
                "from": from,
                "reason": not_seen,
                "message": format!(
                    "{} product templates held back: {from} names none of their products. \
                     --all-templates runs them",
                    held.len()
                ),
            }));
        }
        // Count only what will actually run, or a filtered scan reports progress
        // against a denominator it can never reach and the UI sticks at 20%.
        let total = template::BUILTIN
            .iter()
            .chain(pack.iter().copied())
            .chain(external.iter())
            .filter(|t| allow_id(&t.id))
            .count();
        let mut done = 0usize;

        // The plan: every template, with where it starts. A scan taken up again leaves
        // out what it had run, unless the templates it started with are gone.
        use crate::ledger::{Planned, State};
        let planned: Vec<Planned> = template::BUILTIN
            .iter()
            .chain(pack.iter().copied())
            .chain(external.iter())
            .map(|t| {
                let sev = if t.info.severity.is_empty() {
                    "info".to_string()
                } else {
                    t.info.severity.to_lowercase()
                };
                let (state, reason) = if !allow_id(&t.id) {
                    (State::Skipped, Some("not one of the templates asked for"))
                } else if !params.test_writes && template_changes_target(t) {
                    (State::HeldBack, Some("what it sends changes the target"))
                } else if !allow(&sev) {
                    (State::Skipped, Some("below the severities asked for"))
                } else {
                    (State::Queued, None)
                };
                Planned {
                    id: t.id.clone(),
                    state,
                    reason,
                }
            })
            .collect();
        // The templates as they are written: one edited under the same id makes another
        // pack, and the order a folder happens to be read in does not.
        let pack_digest = {
            use sha2::Digest;
            let mut templates: Vec<(&str, &str)> = template::BUILTIN
                .iter()
                .chain(pack.iter().copied())
                .chain(external.iter())
                .map(|t| (t.id.as_str(), t.source.as_str()))
                .collect();
            templates.sort_unstable();
            let mut digest = sha2::Sha256::new();
            digest.update(env!("CARGO_PKG_VERSION"));
            for part in templates.into_iter().flat_map(|(id, source)| [id, source]) {
                digest.update((part.len() as u64).to_le_bytes());
                digest.update(part);
            }
            format!("{:x}", digest.finalize())
        };
        let planning = ledger.plan(&pack_digest, &planned).await;
        if planning.replanned {
            let _ = tx.send(json!({"type":"log","message":
                "the templates this scan started with are gone, so it was planned again and \
                 starts over"}));
        }
        if let Some(started) = &planning.started
            && !planning.done.is_empty()
        {
            let _ = tx.send(json!({"type":"log","message": format!(
                "this carries on a scan started {started} UTC that stopped part way: the {} \
                 template(s) it ran are not run again, and the {} finding(s) they made are \
                 reported again as they were then",
                planning.done.len(),
                planning.found.len()
            )}));
        }
        for data in &planning.found {
            found += 1;
            let _ = tx.send(json!({"type":"finding","data": data}));
        }

        // OAST client for out-of-band (interactsh) templates; None disables OOB.
        // Per-scan endpoint (node-resolved) wins over the node env fallback.
        let oast = params
            .oast
            .as_ref()
            .and_then(|s| crate::oast::OastClient::from_spec(s.domains.clone(), &s.api_url))
            .or_else(crate::oast::OastClient::from_env)
            .map(std::sync::Arc::new);
        // The out-of-band API gets a client of its own, so the session the scan carries
        // for the target does not go there.
        let oast_http = oast.as_ref().and_then(|_| {
            crate::probe::oast_client_or_say(
                crate::probe::oast_client(
                    params.evasive,
                    params.identify.clone(),
                    &params.target,
                    params.timeout_ms,
                    params.block_internal,
                    &params.egress,
                ),
                &tx,
            )
        });
        // One correlation for the scan's out-of-band templates, rather than one and six
        // seconds of waiting per template.
        let listening = match (&oast, &oast_http) {
            (Some(oc), Some(http)) => {
                let listening = crate::listen::Listening::start(oc, http).await;
                if listening.is_none() {
                    let _ = tx.send(json!({
                        "type": "log",
                        "message": "out-of-band callbacks are UNAVAILABLE (registration failed); \
                                    out-of-band templates cannot be confirmed in this run."
                    }));
                }
                listening
            }
            _ => None,
        };
        let oob_queue: crate::inject::OobQueue = Default::default();
        // `unsafe` templates go out over raw sockets, the same way as everything else.
        let raw = crate::rawhttp::Route {
            egress: params.egress.clone(),
            block_internal: params.block_internal,
            resolve: params.resolve.clone(),
        };
        // Templates held back because their method changes the target. Named
        // rather than dropped, so a shorter run is not mistaken for a clean one.
        let mut write_templates: Vec<String> = Vec::new();
        // Templates that found nothing in a run that says nothing of the target, with why,
        // named for the same reason.
        let mut unsettled: Vec<(String, Unsettled)> = Vec::new();
        // Templates that matched an answer, which no missing callback takes back.
        let mut matched: std::collections::HashSet<&str> = Default::default();
        // How many were sent without the scan's credential.
        let mut as_anyone = 0usize;

        for tmpl in template::BUILTIN
            .iter()
            .chain(pack.iter().copied())
            .chain(external.iter())
        {
            // Skipped before the progress counter, because `total` above counts
            // only id-allowed templates. The severity filter stays inside the
            // loop, where it has always been counted as work done.
            if !allow_id(&tmpl.id) {
                leads.record(
                    tmpl,
                    crate::leads::Outcome::NotRun("not among the templates asked for".into()),
                );
                continue;
            }
            // Run before this scan was stopped, and taken up again.
            if planning.done.contains(&tmpl.id) {
                let found_then = planning
                    .found
                    .iter()
                    .any(|f| f["template"].as_str() == Some(tmpl.id.as_str()));
                leads.record(
                    tmpl,
                    if found_then {
                        crate::leads::Outcome::Found
                    } else {
                        crate::leads::Outcome::Ran
                    },
                );
                done += 1;
                let _ = tx.send(json!({"type":"progress","processed": done, "total": total}));
                continue;
            }
            // A template that overwrites or destroys is not a test of whether it
            // could. POST stays, for the reason the injection engine states.
            if !params.test_writes && template_changes_target(tmpl) {
                write_templates.push(tmpl.id.clone());
                leads.record(
                    tmpl,
                    crate::leads::Outcome::NotRun("what it sends changes the target".into()),
                );
                continue;
            }
            let sev = if tmpl.info.severity.is_empty() {
                "info".to_string()
            } else {
                tmpl.info.severity.to_lowercase()
            };
            if allow(&sev) {
                let pending_before = oob_queue.lock().map(|q| q.len()).unwrap_or_default();
                let mut confirmed = false;
                // Where the template came from, as its proofs name it.
                let origin = if template::BUILTIN.iter().any(|b| std::ptr::eq(b, tmpl)) {
                    "built in"
                } else if pack.iter().any(|p| std::ptr::eq(*p, tmpl)) {
                    pack_named
                } else {
                    "a templates folder"
                };
                let fence = template::Fence::to(&base);
                // One that reports what anyone can reach is sent as anyone, by a client of
                // its own: with the scan's credential, or a session another template was
                // given, it would report what that is let see. Its proof needs none either.
                let anyone = match auth {
                    Some(_) if tmpl.reports_what_anyone_reaches() => {
                        match build_client(None, &ident, clearance.as_ref()) {
                            Ok(c) => Some((c, crate::proof::Ctx::new(None))),
                            Err(e) => {
                                let _ = tx.send(json!({"type":"error","message":format!(
                                    "client build failed: {e}"
                                )}));
                                return;
                            }
                        }
                    }
                    _ => None,
                };
                as_anyone += usize::from(anyone.is_some());
                let (client, proof_ctx) = anyone
                    .as_ref()
                    .map_or((&client, &proof_ctx), |(client, ctx)| (client, ctx));
                let ran = template::eval_template(
                    client,
                    &base,
                    &fence,
                    tmpl,
                    oast.as_deref(),
                    listening.as_ref().map(|l| &*l.reg),
                    Some(&oob_queue),
                    params.evasive,
                    &raw,
                    proof_ctx,
                    origin,
                )
                .await;
                for m in ran.matches {
                    found += 1;
                    confirmed = true;
                    let mut event =
                        Finding::new("plessor", &m.class, m.name, m.severity, m.matched_at)
                            .template(m.template_id)
                            .describe(m.description)
                            .event();
                    event["data"]["proof"] = json!(m.proof);
                    let _ = tx.send(event);
                }
                if let Some(url) = fence.refused() {
                    let _ = tx.send(json!({"type": "log", "message": format!(
                        "template {} would have sent a request to {url}, which is not the scan \
                         target ({base}), so that request was not sent",
                        tmpl.id
                    )}));
                }
                let pending = oob_queue.lock().map(|q| q.len()).unwrap_or_default();
                // What it checks by a callback was not sent.
                let no_callbacks = tmpl.needs_oob() && listening.is_none();
                let open = if ran.unanswered {
                    Some(Unsettled::Unanswered)
                } else {
                    ran.cut_short.then_some(Unsettled::CutShort)
                };
                let state = if confirmed {
                    State::Confirmed
                } else if pending > pending_before {
                    State::Matched
                } else if fence.refused().is_some() {
                    State::Skipped
                } else if no_callbacks || open.is_some() {
                    // Left for a scan taken up again to run.
                    State::Queued
                } else {
                    State::Sent
                };
                ledger.state(&tmpl.id, state).await;
                if let Some(why) = open.filter(|_| !confirmed && fence.refused().is_none()) {
                    unsettled.push((tmpl.id.clone(), why));
                }
                if confirmed {
                    matched.insert(&tmpl.id);
                }
                // One waiting on a callback ran; the callbacks say at the end if it found.
                leads.record(
                    tmpl,
                    if confirmed {
                        crate::leads::Outcome::Found
                    } else if fence.refused().is_some() {
                        crate::leads::Outcome::NotRun(
                            "a request of it would have left the target".into(),
                        )
                    } else if no_callbacks {
                        crate::leads::Outcome::NotRun(
                            "out-of-band callbacks were unavailable".into(),
                        )
                    } else if let Some(why) = open {
                        crate::leads::Outcome::NotRun(why.of_a_lead().into())
                    } else {
                        crate::leads::Outcome::Ran
                    },
                );
            } else {
                leads.record(
                    tmpl,
                    crate::leads::Outcome::NotRun("below the severities asked for".into()),
                );
            }
            done += 1;
            let _ = tx.send(json!({"type":"progress","processed": done, "total": total}));
        }
        if as_anyone > 0 {
            let _ = tx.send(json!({"type": "log", "message": format!(
                "{as_anyone} template(s) report what anyone can reach, so they were sent without \
                 the scan's credential"
            )}));
        }
        if !write_templates.is_empty() {
            write_templates.sort();
            write_templates.dedup();
            let _ = tx.send(json!({
                "type": "templates_held_back",
                "count": write_templates.len(),
                "reason": "what it sends changes the target",
                "message": format!(
                    "{} template(s) were NOT run: {}. Each one uses a method that overwrites or \
                     destroys the resource, so sending it IS the change rather than a test of \
                     whether it is possible. Whatever they check is untested here, not clean. \
                     {WITH_WRITES}",
                    write_templates.len(),
                    write_templates.join(", ")
                ),
                "templates": write_templates,
            }));
        }

        // Out-of-band template callbacks, for the whole scan.
        if let Some(listening) = listening {
            let pending: Vec<crate::inject::PendingOob> = oob_queue
                .lock()
                .map(|mut v| std::mem::take(&mut *v))
                .unwrap_or_default();
            let heard = listening.collect(&pending, &tx).await;
            // Each template waited on: confirmed when an answer to it matched or one of its
            // callbacks came, and only sent when neither did. When a callback can be missing
            // it is left as waiting, and when its run was not settled it is queued, for a
            // scan taken up again to run.
            let mut waited: std::collections::BTreeMap<String, bool> = Default::default();
            for p in &pending {
                let proven = p.proven(&heard.callbacks);
                if let Some(id) = p.finding["template"].as_str() {
                    *waited
                        .entry(id.to_string())
                        .or_insert_with(|| matched.contains(id)) |= proven.is_some();
                }
                if let Some(proven) = proven {
                    found += 1;
                    let _ = tx.send(json!({"type":"finding","data": proven}));
                }
            }
            for (id, confirmed) in waited {
                if confirmed {
                    ledger.state(&id, State::Confirmed).await;
                    leads.update(&id, crate::leads::Outcome::Found);
                    unsettled.retain(|(t, _)| *t != id);
                } else if heard.missed {
                    leads.update(
                        &id,
                        crate::leads::Outcome::NotRun(
                            "not every out-of-band callback could be read".into(),
                        ),
                    );
                } else if unsettled.iter().any(|(t, _)| *t == id) {
                    ledger.state(&id, State::Queued).await;
                } else {
                    ledger.state(&id, State::Sent).await;
                }
            }
        }
        for why in [Unsettled::Unanswered, Unsettled::CutShort] {
            let of_it = unsettled.iter().filter(|(_, w)| *w == why);
            let ids: Vec<&str> = of_it.map(|(id, _)| id.as_str()).collect();
            if ids.is_empty() {
                continue;
            }
            let _ = tx.send(json!({"type": "log", "message": format!(
                "{} template(s) found nothing and {}, so what they check is not settled: {}",
                ids.len(),
                why.of_templates(),
                ids.join(", ")
            )}));
        }
    }

    let unrun = if params.passive_only {
        Some("the scan ran passive checks only")
    } else if blocked {
        Some("a WAF challenge on the target stopped the templates")
    } else if !base_reachable {
        Some("the target did not answer")
    } else {
        None
    };
    if let Some(answers) = leads.answers(unrun) {
        let _ = tx.send(answers);
    }
    let _ = tx.send(json!({"type":"done","found": found}));
}

/// The outbound client of a scan asked for with `params`, for the identity `ident` of
/// posture `mode` and any challenge `clearance`: the credential `auth` on every request,
/// the scan's timeout, redirects and refusal of internal addresses, through its egress. A
/// replay of a finding's proof goes through the same client.
pub(crate) fn scan_client(
    params: &ScanParams,
    auth: Option<&AuthSpec>,
    mode: &adaptive::identity::Mode,
    ident: &adaptive::identity::Identity,
    clearance: Option<&crate::solver::Solved>,
) -> Result<transport::Client, transport::BuildError> {
    let mut browser_headers = transport::HeaderMap::new();
    for (k, v) in &ident.headers {
        if let (Ok(name), Ok(val)) = (
            transport::HeaderName::from_bytes(k.as_bytes()),
            transport::HeaderValue::from_str(v),
        ) {
            browser_headers.insert(name, val);
        }
    }
    let mut extra_headers = transport::HeaderMap::new();
    if let Some(auth) = auth.filter(|a| a.is_meaningful()) {
        for (k, v) in auth.to_header_map().iter() {
            extra_headers.insert(k.clone(), v.clone());
        }
    }
    // The attribution token (Identify posture) is an app header: it must
    // survive emulation, so it goes in extra_headers, not the fingerprint set.
    if let adaptive::identity::Mode::Identify(token) = mode {
        if let Ok(val) = transport::HeaderValue::from_str(token) {
            extra_headers.insert(transport::HeaderName::from_static("x-bug-bounty"), val);
        }
    }
    // Challenge clearance (from the solver): the cf_clearance cookie must ride
    // on every request, beside the credential's own cookies, and the UA must
    // match the solver's browser or the cookie is rejected - so adopt the
    // solver's UA for the fingerprint too.
    let mut ua = ident.user_agent.clone();
    if let Some(sol) = clearance {
        let own = extra_headers
            .get(transport::header::COOKIE)
            .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
            .unwrap_or_default();
        if let Ok(val) = transport::HeaderValue::from_str(&sol.cookies_beside(own)) {
            extra_headers.insert(transport::header::COOKIE, val);
        }
        if let Some(sua) = &sol.user_agent {
            ua = sua.clone();
        }
    }
    transport::build_client(
        transport::ClientConfig {
            timeout: Some(Duration::from_millis(
                params.timeout_ms.clamp(1000, 120_000),
            )),
            redirect: if params.follow_redirects {
                transport::Redirect::Limited(5)
            } else {
                transport::Redirect::None
            },
            accept_invalid_certs: true,
            cookie_store: true,
            user_agent: Some(ua),
            browser_headers,
            extra_headers,
            emulate: should_emulate(params.user_agent.as_deref(), mode),
            resolve: params.resolve.clone(),
            block_internal: params.block_internal,
            block_metadata: false,
            keep_out: None,
            // A template request goes to the target. Off its origin a 307 or
            // 308 would carry the payload to a host nobody listed, and the
            // matchers would read that host's answer as the target's.
            same_origin_redirects: true,
        },
        &params.egress,
    )
}

/// The proof of the header check `check`, `name`, on the base response `resp` of `base`:
/// a GET of the base, and the header it lacked.
fn header_proof(
    ctx: &crate::proof::Ctx,
    base: &str,
    check: &str,
    name: &str,
    resp: &BaseResp,
) -> crate::proof::Proof {
    crate::proof::Proof::new(
        ctx,
        "built in",
        crate::proof::Kind::Header,
        check,
        vec![crate::proof::Sent {
            method: "GET".into(),
            url: base.to_string(),
            fields: Vec::new(),
            body: None,
            raw: false,
        }],
        Vec::new(),
        "and",
        vec![crate::proof::Fired {
            matcher: "header".into(),
            part: "header".into(),
            evidence: name.to_string(),
        }],
        resp.status,
        &resp.body_prefix,
    )
}

/// Why finding nothing with a template that ran leaves what it checks open.
#[derive(Clone, Copy, PartialEq)]
enum Unsettled {
    /// See [`template::Ran::unanswered`].
    Unanswered,
    /// See [`template::Ran::cut_short`].
    CutShort,
}

impl Unsettled {
    /// As the reason a lead was not checked.
    fn of_a_lead(self) -> &'static str {
        match self {
            Self::Unanswered => "the target refused or did not answer a request of it",
            Self::CutShort => "not every request its payloads make was sent",
        }
    }

    /// As what is said of the templates that found nothing.
    fn of_templates(self) -> &'static str {
        match self {
            Self::Unanswered => "had a request the target refused or did not answer",
            Self::CutShort => "have payloads for more requests than are sent of one path",
        }
    }
}

/// Does running this template change the target rather than test it?
///
/// Any request in it whose method overwrites or destroys. POST is not counted,
/// for the reason the injection engine states: it is the main surface and what
/// it creates is usually recoverable. The one template this holds back in our
/// own pack is `mass-assignment-privilege-escalation`, which PATCHes
/// `{"role":"admin","balance_cents":-99999}` at an account endpoint and then
/// looks for the echo, and whose own description calls that oracle weak.
fn template_changes_target(tmpl: &template::Template) -> bool {
    tmpl.http
        .iter()
        .any(|r| crate::inject::destroys_a_resource(&r.method))
}

/// Passive security-header checks. Returns (name, template-id, severity, description).
pub(crate) fn header_checks(
    resp: &BaseResp,
) -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    let has = |n: &str| resp.headers.iter().any(|(k, _)| k == n);
    let mut out = Vec::new();
    if !has("x-frame-options") && !has("content-security-policy") {
        out.push((
            "Missing X-Frame-Options / frame-ancestors",
            "missing-x-frame-options",
            "info",
            "No X-Frame-Options or CSP frame-ancestors: the page may be framed for clickjacking.",
        ));
    }
    if !has("content-security-policy") {
        out.push((
            "Missing Content-Security-Policy header",
            "missing-csp",
            "low",
            "No Content-Security-Policy: reduced defense-in-depth against XSS and injection.",
        ));
    }
    if !has("x-content-type-options") {
        out.push((
            "Missing X-Content-Type-Options header",
            "missing-x-content-type-options",
            "info",
            "No X-Content-Type-Options: nosniff, so browsers may MIME-sniff responses.",
        ));
    }
    if resp.is_https && !has("strict-transport-security") {
        out.push((
            "Missing Strict-Transport-Security header",
            "missing-hsts",
            "low",
            "HTTPS site without HSTS: connections can be downgraded to plaintext.",
        ));
    }
    out
}

/// Cap on how much of a decoded response body we buffer. reqwest's gzip feature
/// auto-decompresses, so an unbounded read lets a scanned target serve a small
/// gzip "bomb" that inflates to gigabytes and OOMs the engine (a scanned target
/// is attacker-controlled). Reading in chunks with a ceiling keeps a hostile
/// response from exhausting memory; 8 MiB is far more than any real finding needs.
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Read a response body but stop after `MAX_BODY_BYTES` of decoded output.
pub async fn read_body_capped(resp: transport::Response) -> String {
    let (body, _) = transport::read_capped(resp, MAX_BODY_BYTES).await;
    String::from_utf8_lossy(&body).into_owned()
}

pub(crate) async fn fetch_base(client: &Client, base: &str) -> Option<BaseResp> {
    let cap = transport::limit::admit_url(base).await;
    match transport::limit::carry(client.get(base), &cap).send().await {
        Ok(r) => {
            let status = r.status().as_u16();
            let is_https = base.starts_with("https://");
            let mut headers = Vec::new();
            for (k, v) in r.headers().iter() {
                headers.push((
                    k.as_str().to_lowercase(),
                    v.to_str().unwrap_or("").to_string(),
                ));
            }
            // A few KB of body is plenty to spot a challenge/block page.
            let body = read_body_capped(r).await;
            let body_prefix: String = body.chars().take(16_384).collect();
            Some(BaseResp {
                is_https,
                status,
                headers,
                body_prefix,
            })
        }
        Err(_) => None,
    }
}

fn normalize_base(t: &str) -> Option<String> {
    transport::url::normalize_target(t).map(|tgt| tgt.base())
}

#[cfg(test)]
mod tests {

    /// A scan whose names are pinned is never handed to the challenge solver, whose
    /// browser would look the names up again; nor is one through a proxy. Any other is.
    #[test]
    fn the_solver_is_not_asked_for_a_pinned_or_proxied_scan() {
        let scan =
            |v: serde_json::Value| -> super::ScanParams { serde_json::from_value(v).unwrap() };
        let pinned = scan(serde_json::json!({"target": "http://h",
                                             "resolve": [["h", "203.0.113.7:80"]]}));
        assert!(super::solver_not_used(&pinned).is_some_and(|w| w.contains("addresses")));
        let proxied = super::ScanParams {
            egress: transport::Egress::Proxy("http://127.0.0.1:9".into()),
            ..scan(serde_json::json!({"target": "http://h"}))
        };
        assert!(super::solver_not_used(&proxied).is_some_and(|w| w.contains("proxy")));
        assert_eq!(
            super::solver_not_used(&scan(serde_json::json!({"target": "http://h"}))),
            None
        );
    }

    /// An address literal needs no pin, so a scan of one has none, and its page could
    /// send the solver's browser to loopback, a private address or cloud metadata. The
    /// solver is not asked for a scan that refuses internal addresses, nor for one whose
    /// caller turned it off.
    #[test]
    fn the_solver_is_not_asked_for_a_scan_held_to_an_address_rule() {
        let scan =
            |v: serde_json::Value| -> super::ScanParams { serde_json::from_value(v).unwrap() };
        let blocked = scan(serde_json::json!({"target": "http://203.0.113.7/",
                                              "block_internal": true}));
        assert!(super::solver_not_used(&blocked).is_some_and(|w| w.contains("internal")));
        let ruled_out = scan(serde_json::json!({"target": "http://203.0.113.7/",
                                                "challenge_solver": false}));
        assert!(super::solver_not_used(&ruled_out).is_some_and(|w| w.contains("ruled it out")));
    }

    /// The node's scans do not name `pack`, and must keep running exactly the
    /// templates they ran before the pack was compiled in.
    #[test]
    fn a_scan_that_does_not_ask_for_the_pack_does_not_get_it() {
        let quiet: super::ScanParams =
            serde_json::from_value(serde_json::json!({ "target": "http://h" })).unwrap();
        assert!(!quiet.pack);
        let asked: super::ScanParams =
            serde_json::from_value(serde_json::json!({ "target": "http://h", "pack": true }))
                .unwrap();
        assert!(asked.pack);
    }

    /// The one template in our own pack that changes the target instead of
    /// testing it, and the shapes that must keep running.
    #[test]
    fn a_template_that_rewrites_an_account_is_held_back() {
        let parse = |y: &str| serde_yaml::from_str::<crate::template::Template>(y).expect("yaml");

        let privesc = parse(
            r#"
id: mass-assignment-privilege-escalation
http:
  - method: PATCH
    path: ["{{BaseURL}}/api/v1/account"]
    body: "{\"role\":\"admin\",\"balance_cents\":-99999}"
"#,
        );
        assert!(
            template_changes_target(&privesc),
            "a PATCH of role:admin is the change, not a test of it"
        );

        // Exploit confirmations of the ordinary kind. A login attempt with bad
        // credentials, a command-injection marker, an XXE entity: all POST, all
        // still run, because refusing them would leave the scanner unable to
        // confirm anything.
        for yaml in [
            r#"
id: sqli-error-based-login
http:
  - method: POST
    path: ["{{BaseURL}}/api/v1/auth/login"]
    body: "{\"email\":\"'\",\"password\":\"x\"}"
"#,
            r#"
id: os-command-injection
http:
  - method: POST
    path: ["{{BaseURL}}/api/v1/tools/ping"]
    body: "{\"host\":\"127.0.0.1;id\"}"
"#,
            r#"
id: git-config-exposed
http:
  - method: GET
    path: ["{{BaseURL}}/.git/config"]
"#,
        ] {
            let t = parse(yaml);
            assert!(!template_changes_target(&t), "{} must still run", t.id);
        }

        // And a DELETE anywhere in a multi-request template counts, not just
        // the first one.
        let mixed = parse(
            r#"
id: probe-then-delete
http:
  - method: GET
    path: ["{{BaseURL}}/a"]
  - method: DELETE
    path: ["{{BaseURL}}/a/1"]
"#,
        );
        assert!(template_changes_target(&mixed));
    }
    use super::*;
    use adaptive::identity::Mode;

    #[test]
    fn announced_ua_replaces_the_browser_identity() {
        let mut id = adaptive::identity::resolve(&Mode::Fast, None);
        // Baseline: EVERY posture resolves to a real browser, which is exactly
        // why an explicit announce is needed and `evasive: false` is not enough.
        assert!(
            id.user_agent.contains("Mozilla"),
            "expected a browser UA by default, got {}",
            id.user_agent
        );

        announce_as(
            &mut id,
            Some("Crossfyre-FreeTools/1.0 (+https://crossfyre.io/scanning)"),
        );
        assert_eq!(
            id.user_agent,
            "Crossfyre-FreeTools/1.0 (+https://crossfyre.io/scanning)"
        );
        // The browser-hint headers must go with it. A scanner claiming
        // sec-ch-ua is not honest, just differently dressed.
        for (k, _) in &id.headers {
            let lk = k.to_ascii_lowercase();
            assert!(
                !lk.starts_with("sec-ch-ua"),
                "left a browser hint header: {k}"
            );
            assert!(
                !lk.starts_with("sec-fetch"),
                "left a browser hint header: {k}"
            );
            assert_ne!(lk, "upgrade-insecure-requests");
        }
    }

    #[test]
    fn announce_is_a_noop_when_unset() {
        let before = adaptive::identity::resolve(&Mode::Evasive, None);
        for ua in [None, Some(""), Some("   ")] {
            let mut id = adaptive::identity::resolve(&Mode::Evasive, None);
            announce_as(&mut id, ua);
            assert_eq!(id.user_agent, before.user_agent);
            assert_eq!(id.headers.len(), before.headers.len());
        }
    }

    #[test]
    fn announcing_forces_emulation_off() {
        // An announced UA wins over every posture. Without this, a config that
        // set `identify` would resolve to Mode::Identify and silently turn a
        // browser TLS fingerprint back on underneath our own name.
        for mode in [Mode::Evasive, Mode::Fast, Mode::Identify("t".into())] {
            assert!(
                !should_emulate(Some("Crossfyre-FreeTools/1.0"), &mode),
                "announced UA must never emulate ({mode:?})"
            );
        }
        // Unannounced behaviour is unchanged: Fast never emulates, others do.
        assert!(!should_emulate(None, &Mode::Fast));
        assert!(should_emulate(None, &Mode::Evasive));
        assert!(should_emulate(Some("  "), &Mode::Identify("t".into())));
    }

    #[test]
    fn template_allowlist_matches_exactly_not_by_substring() {
        // `only` names templates. A substring match would let "git" pull in
        // every git-adjacent template and quietly widen a tool's blast radius,
        // which is the failure this allowlist exists to prevent.
        let only: Vec<String> = vec!["git-config-exposure".into()];
        let allow_id = |id: &str| only.is_empty() || only.iter().any(|s| s == &id.to_lowercase());
        assert!(allow_id("git-config-exposure"));
        assert!(allow_id("GIT-CONFIG-EXPOSURE"));
        assert!(!allow_id("git-head-exposure"));
        assert!(!allow_id("path-traversal-lfi"));

        // Empty means unrestricted, which is what every existing workflow sends.
        let none: Vec<String> = vec![];
        let allow_all = |id: &str| none.is_empty() || none.iter().any(|s| s == &id.to_lowercase());
        assert!(allow_all("anything"));
    }
}

#[cfg(test)]
mod ledger_tests {
    //! A template scan's plan and the state of each template go to its ledger, and a scan
    //! taken up again leaves out the templates it had run and reports what they found.
    use super::*;
    use crate::ledger::{Ledger, Planned, Planning, State};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// Two of the built-in templates, which a target answering 404 gives nothing.
    const ASKED: [&str; 2] = ["git-config-exposure", "dotenv-exposure"];

    #[derive(Default)]
    struct Kept {
        /// The pack the scan was planned under.
        pack: Mutex<String>,
        planned: Mutex<Vec<(String, State, Option<&'static str>)>>,
        states: Mutex<Vec<(String, State)>>,
        /// What `plan` answers for a scan taken up again: the templates it had run, and
        /// what they found.
        done: Vec<String>,
        found: Vec<Value>,
        /// When that scan was started.
        started: Option<String>,
    }

    impl Ledger for Kept {
        async fn plan(&self, pack: &str, templates: &[Planned]) -> Planning {
            *self.pack.lock().unwrap() = pack.to_string();
            *self.planned.lock().unwrap() = templates
                .iter()
                .map(|t| (t.id.clone(), t.state, t.reason))
                .collect();
            Planning {
                done: self.done.iter().cloned().collect(),
                found: self.found.clone(),
                replanned: false,
                started: self.started.clone(),
            }
        }
        async fn state(&self, id: &str, state: State) {
            self.states.lock().unwrap().push((id.to_string(), state));
        }
    }

    /// A target that answers 404 to everything and counts what it is sent.
    async fn target() -> (u16, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let counted = counted.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        counted.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        (port, hits)
    }

    /// What a target of [`answering`] answers: the status, any headers after it, and the
    /// body. None hangs up.
    type Answer = Option<(&'static str, &'static str)>;

    /// A target that answers 404 to its root and, to anything else, what `answer` gives for
    /// the path and how many times that path was asked for before.
    async fn answering(answer: impl Fn(&str, usize) -> Answer + Send + Sync + 'static) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new((answer, Mutex::new(Vec::<String>::new())));
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let (answer, asked) = &*shared;
                    let mut buf = vec![0u8; 8192];
                    while let Ok(n) = s.read(&mut buf).await {
                        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let Some(path) = head.split(' ').nth(1) else {
                            return;
                        };
                        let before = {
                            let mut asked = asked.lock().unwrap();
                            asked.push(path.to_string());
                            asked.iter().filter(|p| *p == path).count() - 1
                        };
                        let answer = match path {
                            "/" => Some(("404 Not Found", "")),
                            _ => answer(path, before),
                        };
                        let Some((status, body)) = answer else {
                            return;
                        };
                        let answer = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(answer.as_bytes()).await;
                    }
                });
            }
        });
        port
    }

    /// The Cookie header a scan's client sends with the credential `auth` and a clearance
    /// of the cookies `solved`.
    async fn cookies_sent(auth: Value, solved: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let asked = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap();
            let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            s.write_all(ok).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let params = ScanParams {
            egress: transport::Egress::Direct,
            ..serde_json::from_value(json!({"target": url, "auth": auth})).unwrap()
        };
        let mode = adaptive::identity::Mode::from_flags(false, None);
        let ident = adaptive::identity::resolve(&mode, Some(url.as_str()));
        let clearance = crate::solver::Solved {
            cookie_header: solved.to_string(),
            user_agent: Some("UA".to_string()),
        };
        let client = scan_client(
            &params,
            params.auth.as_ref(),
            &mode,
            &ident,
            Some(&clearance),
        )
        .unwrap();
        client.get(&url).send().await.unwrap();
        let head = asked.await.unwrap();
        let cookies: Vec<&str> = head
            .lines()
            .filter_map(|l| l.split_once(": "))
            .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            .map(|(_, value)| value)
            .collect();
        cookies.join(" | ")
    }

    /// The scan stays signed in once a challenge is cleared: the session goes beside the
    /// clearance, and is not taken over by the one the solver's browser was given.
    #[tokio::test]
    async fn a_cleared_challenge_leaves_the_credential_in_place() {
        let solved = "cf_clearance=c; session=anon; lang=en";
        let session = json!({"cookies": "session=s1; cf_clearance=old; theme=dark"});
        let sent = cookies_sent(session, solved).await;
        assert_eq!(sent, "session=s1; theme=dark; cf_clearance=c; lang=en");
        let as_a_header = json!({"headers": {"Cookie": "session=s1"}});
        let sent = cookies_sent(as_a_header, solved).await;
        assert_eq!(sent, "session=s1; cf_clearance=c; lang=en");
        let beyond_ascii = json!({"cookies": "session=s1; name=José"});
        let sent = cookies_sent(beyond_ascii, solved).await;
        assert_eq!(sent, "session=s1; name=José; cf_clearance=c; lang=en");
        // Without a cookie in the credential the solver's go as they are.
        assert_eq!(cookies_sent(Value::Null, solved).await, solved);
        let bearer = json!({"headers": {"Authorization": "Bearer t"}});
        assert_eq!(cookies_sent(bearer, solved).await, solved);
    }

    /// The `log` lines of what a scan said.
    fn logged(said: &[Value]) -> Vec<&str> {
        said.iter()
            .filter(|e| e["type"] == "log")
            .filter_map(|e| e["message"].as_str())
            .collect()
    }

    /// A scan whose target never answers says so before it is done, so that finding
    /// nothing is not read as a clean target.
    #[tokio::test]
    async fn a_target_that_never_answers_is_said() {
        let (port, _held) = cfx_db::testing::closed_port();
        for asked in [json!({ "only": ASKED }), json!({ "passive_only": true })] {
            let said = scan_with(port, asked, Arc::default()).await;
            assert_eq!(
                logged(&said),
                [format!(
                    "http://127.0.0.1:{port} did not answer, so nothing on it was checked"
                )]
            );
            assert_eq!(said.last(), Some(&json!({"type": "done", "found": 0})));
        }
    }

    /// A template whose request got no answer is left for the scan to run when it is taken
    /// up again, and is named as not settled.
    #[tokio::test]
    async fn a_template_that_got_no_answer_is_not_kept_as_run() {
        let port = answering(|_, _| None).await;
        let kept = Arc::new(Kept::default());
        let said = scan(port, kept.clone()).await;
        assert_eq!(
            *kept.states.lock().unwrap(),
            ASKED.map(|id| (id.to_string(), State::Queued))
        );
        assert_eq!(
            logged(&said),
            [
                "2 template(s) found nothing and had a request the target refused or did not \
                 answer, so what they check is not settled: git-config-exposure, dotenv-exposure"
            ]
        );
    }

    /// A scan of the target on `port` for the templates [`ASKED`], and what it said.
    async fn scan(port: u16, ledger: Arc<Kept>) -> Vec<Value> {
        scan_with(port, json!({ "only": ASKED }), ledger).await
    }

    /// A scan of the target on `port` with `asked` among its settings, and what it said.
    async fn scan_with(port: u16, asked: Value, ledger: Arc<Kept>) -> Vec<Value> {
        let mut params = json!({
            "target": format!("http://127.0.0.1:{port}/"),
            "evasive": false,
            "timeout_ms": 2000,
        });
        if let (Some(params), Value::Object(asked)) = (params.as_object_mut(), asked) {
            params.extend(asked);
        }
        let params: ScanParams = serde_json::from_value(params).unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        run(
            params,
            tx,
            ledger,
            std::sync::Arc::new(template::Pack::compiled()),
        )
        .await;
        let mut said = Vec::new();
        while let Ok(event) = rx.try_recv() {
            said.push(event);
        }
        said
    }

    #[tokio::test]
    async fn the_plan_and_each_templates_state_are_kept_and_what_ran_is_left_out() {
        let (port, hits) = target().await;
        let first = Arc::new(Kept::default());
        scan(port, first.clone()).await;
        let planned = first.planned.lock().unwrap().clone();
        assert_eq!(planned.len(), template::BUILTIN.len());
        let queued: Vec<&str> = planned
            .iter()
            .filter(|(_, state, _)| *state == State::Queued)
            .map(|(id, _, _)| id.as_str())
            .collect();
        assert_eq!(queued, ASKED);
        for (id, state, reason) in &planned {
            if !ASKED.contains(&id.as_str()) {
                assert_eq!(
                    (*state, *reason),
                    (State::Skipped, Some("not one of the templates asked for")),
                    "{id}"
                );
            }
        }
        assert_eq!(
            *first.states.lock().unwrap(),
            ASKED.map(|id| (id.to_string(), State::Sent)),
            "each template's state is kept as it runs"
        );
        let all_of_it = hits.swap(0, Ordering::SeqCst);

        // Taken up again with the first template run, and what it had found.
        let earlier = json!({"name": "found before the scan stopped", "template": ASKED[0]});
        let again = Arc::new(Kept {
            done: vec![ASKED[0].to_string()],
            found: vec![earlier.clone()],
            started: Some("2026-12-24 09:30".into()),
            ..Kept::default()
        });
        let said = scan(port, again.clone()).await;
        assert_eq!(
            logged(&said),
            [
                "this carries on a scan started 2026-12-24 09:30 UTC that stopped part way: the \
                 1 template(s) it ran are not run again, and the 1 finding(s) they made are \
                 reported again as they were then"
            ]
        );
        assert_eq!(
            *again.states.lock().unwrap(),
            [(ASKED[1].to_string(), State::Sent)],
            "only the template not yet run runs"
        );
        let resumed = hits.load(Ordering::SeqCst);
        assert!(
            resumed < all_of_it,
            "the template already run was sent again: {resumed} of {all_of_it}"
        );
        assert!(
            said.contains(&json!({"type": "finding", "data": earlier})),
            "what it had found is reported again: {said:?}"
        );
        assert_eq!(said.last(), Some(&json!({"type": "done", "found": 1})));
    }

    /// A template that looks for `WORD` at /p/t1.
    const T1: &str = r#"id: t1
info:
  name: lab t1
  severity: low
http:
  - method: GET
    path:
      - "{{BaseURL}}/p/t1"
    matchers:
      - type: word
        words:
          - "WORD"
"#;

    /// An application that shows its settings and its admin account to the session `s1` and
    /// refuses anyone else, gives that session to whoever logs in, and shows its search to
    /// the session alone.
    async fn application() -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            return;
                        }
                        let asked = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                        let signed_in = asked.contains("session=s1");
                        let (status, body) = match asked.split(' ').nth(1).unwrap_or_default() {
                            "/login" => ("200 OK", r#"{"message":"Logged in"}"#),
                            _ if !signed_in => ("401 Unauthorized", ""),
                            "/actuator/env" => ("200 OK", r#"{"propertySources":[]}"#),
                            "/api/v1/account" => ("200 OK", r#"{"role":"admin"}"#),
                            "/p/t1" => ("200 OK", "WORD"),
                            _ => ("404 Not Found", ""),
                        };
                        let answer = format!(
                            "HTTP/1.1 {status}\r\nSet-Cookie: {}\r\n\
                             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            if asked.contains(" /login ") {
                                "session=s1; Path=/"
                            } else {
                                "seen=1"
                            },
                            body.len()
                        );
                        let _ = s.write_all(answer.as_bytes()).await;
                    }
                });
            }
        });
        port
    }

    /// A template that reports what anyone can reach is sent without the scan's session,
    /// nor one that another template's login was given, so what only a session is let see
    /// is not reported as open to anyone. Any other template keeps the session, and the
    /// proof of each names a credential only where one went.
    #[tokio::test]
    async fn what_only_the_scans_session_reaches_is_not_reported_as_open() {
        let port = application().await;
        let dir = std::env::temp_dir().join(format!("plessor-anyone-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("t1.yaml"), T1).unwrap();
        let asked = json!({
            "pack": true,
            "templates_dir": dir.to_string_lossy(),
            "only": ["grafana-default-admin", "spring-actuator-env-exposure", "jwt-alg-none-signature-bypass", "t1"],
            "auth": {"cookies": "session=s1"},
        });
        let said = scan_with(port, asked, Arc::default()).await;
        let _ = std::fs::remove_dir_all(&dir);
        let found: Vec<(&str, &Value)> = said
            .iter()
            .filter(|e| e["type"] == "finding")
            .map(|e| {
                (
                    e["data"]["template"].as_str().unwrap(),
                    &e["data"]["proof"]["slots"],
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                ("grafana-default-admin", &Value::Null),
                ("t1", &json!(["auth.cookie"]))
            ]
        );
        assert_eq!(
            logged(&said),
            [
                "3 template(s) report what anyone can reach, so they were sent without the scan's \
              credential"
            ]
        );
    }

    /// [`T1`] in a folder of its own named for `test`, with `edit` made to it and a CVE that
    /// a lead names, and the settings of a scan for it.
    fn asked_for_t1(test: &str, edit: impl Fn(String) -> String) -> (std::path::PathBuf, Value) {
        let dir = std::env::temp_dir().join(format!("plessor-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let checks = "  classification:\n    cve-id: CVE-2099-0003\nhttp:";
        let text = edit(T1.replace("http:", checks));
        std::fs::write(dir.join("t1.yaml"), text).unwrap();
        let asked = json!({
            "templates_dir": dir.to_string_lossy(),
            "only": ["t1"],
            "leads": [{"cve": "CVE-2099-0003", "product": "Widget", "severity": "high"}],
        });
        (dir, asked)
    }

    /// [`T1`] made to wait on a callback to a URL it sends.
    fn blind(text: String) -> String {
        text.replace("/p/t1", "/?u=http://{{interactsh-url}}/")
            .replace(
                "type: word",
                "type: word\n        part: interactsh_protocol",
            )
            .replace("WORD", "http")
    }

    /// [`T1`] with a second request, which waits on a callback to a URL it sends.
    fn matched_and_blind(text: String) -> String {
        let request = T1.split_once("http:\n").unwrap().1;
        text + &blind(request.to_string())
    }

    /// The answer a scan gave its one lead, and why.
    fn answer_of(said: &[Value]) -> (&str, &str) {
        let event = said.iter().find(|e| e["type"] == "lead_answers").unwrap();
        let answer = &event["answers"][0];
        let text = |v| Value::as_str(v).unwrap_or_default();
        (text(&answer["answer"]), text(&answer["reason"]))
    }

    /// A template whose requests were throttled, met an outage or were blocked before the
    /// application, or that got no answer to one of them, is not settled: it is left to run
    /// again and its lead is not checked. One the application answered is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_template_the_target_refused_is_not_kept_as_run() {
        const THROTTLED: Answer = Some(("429 Too Many Requests\r\nRetry-After: 0", "slow"));
        const OUT: Answer = Some(("503 Service Unavailable\r\nRetry-After: 0", "down"));
        const BLOCKED: Answer = Some(("403 Forbidden", "<h1>Access Denied</h1>"));
        const FOUND: Answer = Some(("200 OK", "WORD"));
        const NOT_FOUND: Answer = Some(("404 Not Found", "nothing"));
        type Case = (&'static str, bool, &'static str, fn(&str, usize) -> Answer);
        let plain = "/p/t1";
        let traversal = "/p/t1?f=../../x";
        let unsettled: [Case; 9] = [
            ("throttled", false, plain, |_, _| THROTTLED),
            ("throttled, raw", false, "raw", |_, _| THROTTLED),
            ("out", false, plain, |_, _| OUT),
            ("blocked", false, plain, |_, _| BLOCKED),
            ("no answer to the second request", false, plain, |_, n| {
                if n == 0 { FOUND } else { None }
            }),
            ("throttled at the second request", false, plain, |_, n| {
                if n == 0 { FOUND } else { THROTTLED }
            }),
            ("blocked however it is written", true, traversal, |_, _| {
                BLOCKED
            }),
            (
                "no answer when written otherwise",
                true,
                traversal,
                |p, _| {
                    if p.contains("../") { BLOCKED } else { None }
                },
            ),
            // One way of writing it has no answer, and the next gets past.
            ("no answer to one way", true, traversal, |p, _| {
                if p.contains("../") {
                    BLOCKED
                } else if p.contains("%252") {
                    NOT_FOUND
                } else {
                    None
                }
            }),
        ];
        let settled: [Case; 2] = [
            ("answered", false, plain, |_, _| NOT_FOUND),
            (
                "answered when written otherwise",
                true,
                traversal,
                |p, _| {
                    if p.contains("../") {
                        BLOCKED
                    } else {
                        NOT_FOUND
                    }
                },
            ),
        ];
        let not_checked = (
            "not checked",
            "the target refused or did not answer a request of it",
        );
        let unsettled = unsettled.map(|c| (c, State::Queued, not_checked));
        let settled = settled.map(|c| (c, State::Sent, ("checked, not found", "")));
        for ((name, evasive, path, answer), state, lead) in unsettled.into_iter().chain(settled) {
            let port = answering(answer).await;
            let (dir, mut asked) = asked_for_t1("refused", |t| match path {
                "raw" => t.replace("    path:", "    unsafe: true\n    path:"),
                _ => t.replace(plain, path),
            });
            asked["evasive"] = json!(evasive);
            let kept = Arc::new(Kept::default());
            let said = scan_with(port, asked, kept.clone()).await;
            let _ = std::fs::remove_dir_all(&dir);
            let last = kept.states.lock().unwrap().last().cloned();
            assert_eq!(last, Some(("t1".to_string(), state)), "{name}: {said:?}");
            assert_eq!(answer_of(&said), lead, "{name}");
            let named = logged(&said).iter().any(|m| m.contains("not settled: t1"));
            assert_eq!(named, state == State::Queued, "{name}: {said:?}");
        }
    }

    /// A template whose payloads make more requests than are sent of it is not settled by
    /// the ones that were, and is by one that matched.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_template_cut_short_is_not_kept_as_run() {
        let many = (0..300)
            .map(|n| format!("v{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        for (path, answer, state, lead) in [
            (
                "/p/{{p}}",
                Some(("404 Not Found", "nothing")),
                State::Queued,
                (
                    "not checked",
                    "not every request its payloads make was sent",
                ),
            ),
            (
                "/p/{{p}}",
                Some(("200 OK", "WORD")),
                State::Confirmed,
                ("confirmed", ""),
            ),
        ] {
            let port = answering(move |_, _| answer).await;
            let (dir, asked) = asked_for_t1("cut-short", |t| {
                t.replace("/p/t1", path).replace(
                    "    matchers:",
                    &format!("    payloads: {{p: [{many}]}}\n    matchers:"),
                )
            });
            let kept = Arc::new(Kept::default());
            let said = scan_with(port, asked, kept.clone()).await;
            let _ = std::fs::remove_dir_all(&dir);
            let last = kept.states.lock().unwrap().last().cloned();
            assert_eq!(last, Some(("t1".to_string(), state)));
            assert_eq!(answer_of(&said), lead);
            let named = logged(&said).iter().any(|m| {
                m.contains("more requests than are sent of one path") && m.contains("settled: t1")
            });
            assert_eq!(named, state == State::Queued, "{:?}", logged(&said));
        }
    }

    /// A template that waits on a callback sends nothing when there are none to be had, so
    /// it is left to run, and taken up again its lead is still not checked.
    #[tokio::test]
    async fn a_template_that_had_no_callbacks_to_wait_on_is_not_kept_as_run() {
        let (port, _) = target().await;
        let (dir, asked) = asked_for_t1("no-callbacks", blind);
        let first = Arc::new(Kept::default());
        scan_with(port, asked.clone(), first.clone()).await;
        let states = first.states.lock().unwrap().clone();
        let ran = |s: &State| matches!(s, State::Sent | State::Confirmed);
        let done = states.iter().filter(|(_, s)| ran(s));
        let again = Arc::new(Kept {
            done: done.map(|(id, _)| id.clone()).collect(),
            ..Kept::default()
        });
        let said = scan_with(port, asked, again).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(states, [("t1".to_string(), State::Queued)]);
        assert_eq!(
            answer_of(&said),
            ("not checked", "out-of-band callbacks were unavailable")
        );
    }

    /// A template that waits on a callback and had no answer to its request, or a block for
    /// one, is left to run when no callback came. When one came it is confirmed, and is not
    /// named as unsettled.
    #[tokio::test]
    async fn a_callback_settles_a_request_that_had_no_answer() {
        for (answer, calls_back, state, lead) in [
            (None, false, State::Queued, "not checked"),
            (
                Some(("403 Forbidden", "Access Denied")),
                false,
                State::Queued,
                "not checked",
            ),
            (None, true, State::Confirmed, "confirmed"),
        ] {
            let api = crate::oast::fake::Api::default();
            let calls = api.calls.clone();
            let port = answering(move |path, _| {
                if let Some(host) = path.strip_prefix("/?u=http://")
                    && calls_back
                {
                    let host = host.trim_end_matches('/').to_string();
                    calls.lock().unwrap().push((0, "http", host));
                }
                answer
            })
            .await;
            let (dir, mut asked) = asked_for_t1("called-back", blind);
            asked["oast"] = json!({"domains": ["oast.example"], "api_url": api.serve()});
            let kept = Arc::new(Kept::default());
            let said = scan_with(port, asked, kept.clone()).await;
            let _ = std::fs::remove_dir_all(&dir);
            let last = kept.states.lock().unwrap().last().cloned();
            assert_eq!(last, Some(("t1".to_string(), state)), "{said:?}");
            assert_eq!(answer_of(&said).0, lead);
            let named = logged(&said).iter().any(|m| m.contains("not settled"));
            assert_eq!(named, !calls_back, "{said:?}");
        }
    }

    /// A template waiting on a callback, when the callbacks could not all be read, is left
    /// waiting for a scan taken up again to run, its lead is not checked, and the scan says
    /// its out-of-band results are incomplete. With every read answered it ran.
    #[tokio::test]
    async fn a_template_whose_callback_can_be_missing_is_not_kept_as_run() {
        let (port, _) = target().await;
        let (dir, mut asked) = asked_for_t1("missed", blind);
        for (lost, state, answer) in [
            (true, State::Matched, "not checked"),
            (false, State::Sent, "checked, not found"),
        ] {
            let api = crate::oast::fake::Api::default();
            api.lost.store(lost, Ordering::SeqCst);
            asked["oast"] = json!({"domains": ["oast.example"], "api_url": api.serve()});
            let kept = Arc::new(Kept::default());
            let said = scan_with(port, asked.clone(), kept.clone()).await;
            let last = kept.states.lock().unwrap().last().cloned();
            assert_eq!(last, Some(("t1".to_string(), state)), "{said:?}");
            assert_eq!(answer_of(&said).0, answer);
            let incomplete = logged(&said).iter().any(|m| m.contains("INCOMPLETE"));
            assert_eq!(incomplete, lost, "{said:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A template that matched an answer to one request and waits on a callback for another
    /// stays confirmed when no callback came, whether or not every one could be read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_template_that_matched_stays_confirmed_without_its_callback() {
        let port = answering(|path, _| match path {
            "/p/t1" => Some(("200 OK", "WORD")),
            _ => Some(("404 Not Found", "nothing here")),
        })
        .await;
        let (dir, mut asked) = asked_for_t1("matched-and-blind", matched_and_blind);
        for lost in [true, false] {
            let api = crate::oast::fake::Api::default();
            api.lost.store(lost, Ordering::SeqCst);
            asked["oast"] = json!({"domains": ["oast.example"], "api_url": api.serve()});
            let kept = Arc::new(Kept::default());
            let said = scan_with(port, asked.clone(), kept.clone()).await;
            let incomplete = logged(&said).iter().any(|m| m.contains("INCOMPLETE"));
            assert_eq!(incomplete, lost, "a callback was waited on: {said:?}");
            let last = kept.states.lock().unwrap().last().cloned();
            assert_eq!(last, Some(("t1".to_string(), State::Confirmed)), "{lost}");
            assert_eq!(answer_of(&said), ("confirmed", ""), "{lost}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lead is checked and not found only by a template that was answered. One whose
    /// requests got no answer, and one in a form plessor does not send, leave it not
    /// checked, and the second is named with why.
    #[tokio::test]
    async fn a_lead_nothing_was_answered_about_is_not_checked() {
        let quiet = answering(|_, _| None).await;
        let (answering, _) = target().await;
        let dir = std::env::temp_dir().join(format!("plessor-unasked-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cve = |id: &str| format!("  classification:\n    cve-id: {id}\nhttp:");
        let asks = T1.replace("http:", &cve("CVE-2099-0001"));
        std::fs::write(dir.join("asks.yaml"), asks).unwrap();
        let raw = T1
            .replace("id: t1", "id: t2")
            .replace("http:", &cve("CVE-2099-0002"))
            .replace("path:", "raw:");
        std::fs::write(dir.join("raw.yaml"), raw).unwrap();
        let lead = |cve: &str| json!({"cve": cve, "product": "Widget", "severity": "high"});
        let asked = json!({
            "templates_dir": dir.to_string_lossy(),
            "only": ["t1", "t2"],
            "leads": [lead("CVE-2099-0001"), lead("CVE-2099-0002")],
        });
        let answers = |said: &[Value]| -> Vec<(String, String)> {
            let event = said.iter().find(|e| e["type"] == "lead_answers").unwrap();
            let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
            (event["answers"].as_array().unwrap().iter())
                .map(|a| (text(&a["answer"]), text(&a["reason"])))
                .collect()
        };
        let pair = |answer: &str, reason: &str| (answer.to_string(), reason.to_string());
        let unasked = pair("not checked", "no template checks it");
        let said = scan_with(quiet, asked.clone(), Arc::default()).await;
        assert_eq!(
            answers(&said),
            [
                pair(
                    "not checked",
                    "the target refused or did not answer a request of it"
                ),
                unasked.clone()
            ]
        );
        let said = scan_with(answering, asked, Arc::default()).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(answers(&said), [pair("checked, not found", ""), unasked]);
        let left_out = logged(&said);
        assert!(
            left_out.len() == 1 && left_out[0].contains("raw.yaml: a request of it has no `path`"),
            "{left_out:?}"
        );
    }

    #[tokio::test]
    async fn a_template_edited_under_the_same_id_makes_another_pack() {
        let (port, _) = target().await;
        let dir = std::env::temp_dir().join(format!("plessor-pack-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let asked = json!({ "templates_dir": dir.to_string_lossy(), "only": ["t1"] });
        std::fs::write(dir.join("t1.yaml"), T1.replace("WORD", "WRONG-t1")).unwrap();
        let first = Arc::new(Kept::default());
        scan_with(port, asked.clone(), first.clone()).await;
        let again = Arc::new(Kept::default());
        scan_with(port, asked.clone(), again.clone()).await;
        let pack = |kept: &Kept| kept.pack.lock().unwrap().clone();
        assert_eq!(pack(&again), pack(&first), "nothing changed");
        std::fs::write(dir.join("t1.yaml"), T1.replace("WORD", "FOUND-t1")).unwrap();
        let edited = Arc::new(Kept::default());
        scan_with(port, asked, edited.clone()).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_ne!(pack(&edited), pack(&first), "its matcher was edited");
    }
}
