//! `check_takeover`: voyage's takeover check of one domain's names or of a list of
//! names, run as a scan with a handle.
//!
//! Each name is looked up through the resolvers, which does not go to the target. A
//! CNAME to a service known to give names away is confirmed with a GET to the name over
//! HTTPS and then HTTP, which does, so voyage is given the scope file's entries and
//! fetches only the names and ports they admit, with redirects off and no internal
//! address dialled. A name the resolvers answer SERVFAIL for has its delegation checked:
//! the name servers its parent zone names for it are asked about it directly, as a
//! resolver asks them, which goes to those name servers and not to the name's own
//! hosts. With a domain, voyage asks its passive sources for the names under it first,
//! so the scope file has to cover them with a `*.` entry, and voyage, given the file's
//! exclusions with its entries, leaves out every name found that one excludes; a name
//! given on its own has to be listed by name or under such an entry, and not excluded.

use super::engine_scan::{Counting, EngineRun, Plan, Run, start_scan};
use super::subdomains::domain;
use super::{in_range, parse_args};
use crate::core::{CallNote, Done, Intent, Mcp, Reason, Refusal, RefusedDest, TrafficRequest};
use crate::peer::ClientPeer;
use crate::untrusted;
use cfx_scope::Point;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// The most names one call checks, given or found under a domain.
const NAMES_MAX: usize = 250;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    hosts: Option<Vec<String>>,
    #[serde(default)]
    wait_seconds: Option<u64>,
}

/// What is checked: the names under a domain, or the names given.
enum Names {
    Under(String),
    Given(Vec<String>),
}

fn names(a: &Args) -> Result<Names, Refusal> {
    match (&a.domain, &a.hosts) {
        (Some(d), None) => Ok(Names::Under(domain(d)?)),
        (None, Some(hosts)) if !hosts.is_empty() && hosts.len() <= NAMES_MAX => {
            let mut out: Vec<String> = Vec::with_capacity(hosts.len());
            for h in hosts {
                let h = domain(h).map_err(|_| {
                    Refusal::invalid(
                        "each of hosts is a host name such as www.example.com, with no \
                         scheme, port or path",
                    )
                })?;
                if !out.contains(&h) {
                    out.push(h);
                }
            }
            Ok(Names::Given(out))
        }
        (None, Some(_)) => Err(Refusal::invalid(format!(
            "hosts holds from 1 to {NAMES_MAX} host names"
        ))),
        _ => Err(Refusal::invalid(
            "give either domain, whose names are found and checked, or hosts, the names to \
             check",
        )),
    }
}

pub(crate) async fn run(
    mcp: &Mcp,
    args: &Value,
    peer: &dyn ClientPeer,
    ct: &CancellationToken,
    note: &mut CallNote,
) -> Result<Done, Refusal> {
    let a: Args = parse_args(args)?;
    let wait = in_range("wait_seconds", a.wait_seconds.unwrap_or(0), 0, 50)?;
    let names = names(&a)?;

    if !mcp.scope.has_entries() {
        return Err(mcp.no_scope());
    }
    // Each name kept out, as shown, with the exclusion that keeps it out if one does.
    let scope = &mcp.scope.scope;
    let (target, refused, why): (String, Vec<(String, Option<String>)>, String) = match &names {
        Names::Under(d) => {
            let shown = untrusted::clean(d, 253);
            let why = format!(
                "Checking the names under it looks each one up, may fetch it and may ask its \
                 name servers about it, which needs an entry *.{shown} (or one for a parent \
                 domain)."
            );
            let refused = if scope.admits_zone(d, true) {
                Vec::new()
            } else {
                vec![(shown, None)]
            };
            (d.clone(), refused, why)
        }
        Names::Given(hosts) => {
            let refused = hosts
                .iter()
                .filter_map(|h| {
                    let ex = scope.excluding(h, None);
                    (ex.is_some() || !scope.admits_zone(h, false))
                        .then(|| (untrusted::clean(h, 253), ex))
                })
                .collect();
            let why = "Checking a name looks it up, may fetch it and may ask its name servers \
                       about it, so each has to be listed, by name or under a *. entry, and \
                       not excluded."
                .to_string();
            (hosts.join(", "), refused, why)
        }
    };
    if !refused.is_empty() {
        let list: Vec<String> = refused
            .iter()
            .map(|(host, ex)| match ex {
                Some(ex) => format!("{host} (excluded by {ex})"),
                None => host.clone(),
            })
            .collect();
        let it = if list.len() == 1 { "it" } else { "them" };
        return Err(Refusal::new(
            Reason::OutOfScope,
            format!(
                "Out of scope: {}. Nothing was sent. {why} The scope file {} does not admit \
                 {it}, and only the person authorised to test {it} can add {it}.",
                list.join(", "),
                mcp.scope.path.display(),
            ),
        )
        .with_refused(
            refused
                .into_iter()
                .map(|(host, _)| RefusedDest {
                    host,
                    port: 0,
                    at: "tool_boundary",
                })
                .collect(),
        ));
    }

    // No destination of its own: what it fetches is fenced by voyage itself, with the
    // scope file's entries, and the caps and the audit are checked as for any scan.
    let pending = mcp
        .precheck(TrafficRequest {
            tool: "check_takeover",
            dests: Vec::new(),
            intent: Intent::Read,
            point: Point::Request,
            pace: false,
            requests: 0,
            scan_start: true,
        })
        .await?;
    let mut fields = Map::new();
    match names {
        Names::Under(d) => fields.insert("domain".into(), json!(d)),
        Names::Given(hosts) => fields.insert("hosts".into(), json!(hosts)),
    };
    fields.insert("max_hosts".into(), json!(NAMES_MAX));
    let plan = Plan {
        tool: "check_takeover",
        target,
        run: Run::Engine(EngineRun {
            engine: "voyage",
            operation: "takeover",
            options: &["scope", "follow_redirects", "block_internal", "rate_cap"],
            fields,
            words: Vec::new(),
            ack_wait: Duration::from_secs(15),
            phase: "checking names",
            unit: "names",
            counting: Counting::Progress,
        }),
        shown_endpoints: Vec::new(),
        test_writes: false,
        source: None,
        wait,
        write: None,
        on_start: None,
    };
    start_scan(mcp, pending, plan, peer, ct, note).await
}
