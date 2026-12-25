use crate::scanners::providers::{
    alienvault, anubisdb, certspotter, crt_sh, hackertarget, subdomain_center, urlscan,
};
use std::collections::{HashMap, HashSet};

/// The names `--exclude-passive-source` takes. They live next to the scan that
/// reads them, so a source added below and the list the CLI validates against
/// cannot drift apart: the same constant is the provider's exclusion check and
/// its entry in `SOURCES`.
pub const CRT_SH: &str = "crt.sh";
pub const CERTSPOTTER: &str = "certspotter";
pub const HACKERTARGET: &str = "hackertarget";
pub const ALIENVAULT: &str = "alienvault";
pub const URLSCAN: &str = "urlscan";
pub const SUBDOMAIN_CENTER: &str = "subdomain.center";
pub const ANUBISDB: &str = "anubisdb";

/// Every passive source, in the order `execute` runs them.
pub const SOURCES: [&str; 7] = [
    CRT_SH,
    CERTSPOTTER,
    HACKERTARGET,
    ALIENVAULT,
    URLSCAN,
    SUBDOMAIN_CENTER,
    ANUBISDB,
];

/// What the passive sources gave.
pub struct Found {
    /// Each name, with the source it is recorded under.
    pub names: HashMap<String, String>,
    /// How many names were left out, as they are not host names.
    pub dropped: usize,
    /// The sources that did not answer.
    pub failed: Vec<Unanswered>,
}

/// A source that did not answer, and why, such as `it answered 502`.
#[derive(Clone)]
pub struct Unanswered {
    pub source: &'static str,
    pub why: String,
}

/// What to say of the sources that did not answer, if any did not: that a scan went on
/// without them, as one that found no names would read the same. Every source is named
/// before any reason, as MCP shows the first 300 characters of a scan's note.
pub fn without(failed: &[Unanswered]) -> Option<String> {
    if failed.is_empty() {
        return None;
    }
    let mut by_reason: Vec<(&str, Vec<&str>)> = Vec::new();
    for Unanswered { source, why } in failed {
        match by_reason.iter_mut().find(|(reason, _)| reason == why) {
            Some((_, sources)) => sources.push(source),
            None => by_reason.push((why, vec![source])),
        }
    }
    let sources: Vec<&str> = failed.iter().map(|f| f.source).collect();
    let reasons: Vec<String> = by_reason
        .iter()
        .map(|(why, sources)| format!("{why} ({})", sources.join(", ")))
        .collect();
    Some(format!(
        "passive sources that did not answer, so names only they know are missing: {}. Why: {}",
        sources.join(", "),
        reasons.join("; ")
    ))
}

/// Query every passive source and union the results.
///
/// The sources run CONCURRENTLY. They used to run one after another, which made
/// a single slow provider the floor for the whole passive phase: crt.sh alone is
/// regularly the full 15s timeout, so a four-source enum could spend a minute
/// waiting on providers that answer in under a second each. Wall-clock is now
/// the slowest single source rather than their sum, which is what makes a
/// passive enum viable behind an interactive request.
///
/// Every source is best-effort. One failing or timing out costs its results and
/// nothing else, so the merge below runs over whatever came back, and says which
/// sources gave nothing because they did not answer.
///
/// The sources are third parties, not the target, but they are asked about the
/// target, so the questions go out the way the rest of the op's traffic does.
pub async fn execute(
    domain: &str,
    user_agent: &str,
    exclude_sources: &[String],
    egress: &transport::Egress,
) -> Found {
    let skipped = |name: &str| exclude_sources.iter().any(|s| s == name);

    // A plain client that says who it is: no browser emulation for a provider's API.
    let client = match transport::build_client(
        transport::ClientConfig {
            timeout: Some(std::time::Duration::from_secs(15)),
            redirect: transport::Redirect::Limited(10),
            user_agent: Some(user_agent.to_string()),
            emulate: false,
            ..Default::default()
        },
        egress,
    ) {
        Ok(client) => client,
        Err(e) => {
            let asked = SOURCES.into_iter().filter(|source| !skipped(source));
            return Found {
                names: HashMap::new(),
                dropped: 0,
                failed: asked
                    .map(|source| Unanswered {
                        source,
                        why: format!("no client to ask it with: {e}"),
                    })
                    .collect(),
            };
        }
    };

    // `join!` polls them on one task, so this needs no spawning and no 'static bounds
    // on the borrowed client.
    let answers = tokio::join!(
        unless(skipped(CRT_SH), crt_sh::fetch(&client, domain)),
        unless(skipped(CERTSPOTTER), certspotter::fetch(&client, domain)),
        unless(skipped(HACKERTARGET), hackertarget::fetch(&client, domain)),
        unless(skipped(ALIENVAULT), alienvault::fetch(&client, domain)),
        unless(skipped(URLSCAN), urlscan::fetch(&client, domain)),
        unless(
            skipped(SUBDOMAIN_CENTER),
            subdomain_center::fetch(&client, domain)
        ),
        unless(skipped(ANUBISDB), anubisdb::fetch(&client, domain)),
    );
    let mut failed = Vec::new();
    let mut names = |source: &'static str, answer: Result<Vec<String>, String>| {
        answer.unwrap_or_else(|why| {
            eprintln!("[WARN] {source}: {why}");
            failed.push(Unanswered { source, why });
            vec![]
        })
    };
    let crtsh = names(CRT_SH, answers.0);
    let certspotter = names(CERTSPOTTER, answers.1);
    let hackertarget = names(HACKERTARGET, answers.2);
    let alienvault = names(ALIENVAULT, answers.3);
    let urlscan = names(URLSCAN, answers.4);
    let subdomain_center = names(SUBDOMAIN_CENTER, answers.5);
    let anubisdb = names(ANUBISDB, answers.6);

    // Merged in a fixed order so the recorded `source` for a name found by more
    // than one provider is deterministic (last writer wins), regardless of which
    // request happened to finish first. subdomain.center and anubisdb aggregate
    // the others, so they go first and a name keeps the source that found it
    // originally.
    let prefixed = subdomain_center
        .into_iter()
        .map(|p| (p, SUBDOMAIN_CENTER))
        .chain(anubisdb.into_iter().map(|p| (p, ANUBISDB)))
        .chain(crtsh.into_iter().map(|p| (p, CRT_SH)))
        .chain(certspotter.into_iter().map(|p| (p, CERTSPOTTER)))
        .chain(hackertarget.into_iter().map(|p| (p, HACKERTARGET)))
        .chain(urlscan.into_iter().map(|p| (p, URLSCAN)))
        // These return the label prefix; reconstruct the full name.
        .map(|(prefix, source)| (format!("{prefix}.{domain}"), source));
    // alienvault returns fully-qualified names already.
    let named = alienvault.into_iter().map(|n| (n, ALIENVAULT));

    Found {
        failed,
        ..merge(prefixed.chain(named))
    }
}

/// What `asked` gives, or nothing, without asking, when its source is `skipped`.
async fn unless(
    skipped: bool,
    asked: impl Future<Output = Result<Vec<String>, String>>,
) -> Result<Vec<String>, String> {
    if skipped { Ok(vec![]) } else { asked.await }
}

/// Every passive name enters the scan here. A name is later put in a probe URL
/// and a DNS query, so only a plain host name is kept: a source that returns
/// `x@169.254.169.254:80/#.example.com` passes the suffix check, but as a URL
/// host it sends the probe to an address the scope never named.
fn merge<'a>(given: impl Iterator<Item = (String, &'a str)>) -> Found {
    let mut names = HashMap::new();
    let mut dropped = HashSet::new();
    for (name, source) in given {
        let name = name.to_ascii_lowercase();
        if is_host_name(&name) {
            names.insert(name, source.to_string());
        } else {
            dropped.insert(name);
        }
    }
    Found {
        names,
        dropped: dropped.len(),
        failed: Vec::new(),
    }
}

/// Letters, digits, '-' and '_' in labels of 1 to 63 characters, 253 in all. DNS names
/// such as `_dmarc.example.com` carry an underscore, which a URL's host may hold too.
pub fn is_host_name(name: &str) -> bool {
    name.len() <= 253 && name.split('.').all(crate::libs::dns::is_host_label)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(names: &[&str]) -> Vec<String> {
        let mut out: Vec<String> = merge(names.iter().map(|n| (n.to_string(), CRT_SH)))
            .names
            .into_keys()
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_name_carrying_url_syntax_is_dropped() {
        let long = format!("{}.example.com", "a".repeat(64));
        let bad = [
            "x@169.254.169.254:80/#.example.com",
            "a.example.com:8080",
            "a/b.example.com",
            "a.example.com#x",
            "%2e.example.com",
            "a b.example.com",
            "a..example.com",
            "a\\b.example.com",
            "a?b.example.com",
            "",
            long.as_str(),
        ];
        assert_eq!(kept(&bad), Vec::<String>::new());
    }

    /// A name left out is counted once, however many sources gave it.
    #[test]
    fn the_names_left_out_are_counted() {
        let given = [
            ("a/b.example.com", CRT_SH),
            ("A/B.example.com", URLSCAN),
            ("a b.example.com", URLSCAN),
            ("www.example.com", CRT_SH),
        ];
        let found = merge(given.iter().map(|(n, s)| (n.to_string(), *s)));
        assert_eq!(found.dropped, 2);
        assert_eq!(found.names.len(), 1);
    }

    /// However long the reasons, each source is named in what MCP shows of the line, and
    /// sources that failed alike share one reason.
    #[test]
    fn every_source_that_did_not_answer_is_named_before_the_reasons() {
        let failed: Vec<Unanswered> = SOURCES
            .iter()
            .enumerate()
            .map(|(n, source)| Unanswered {
                source,
                why: format!("it answered: {n}{}", "x".repeat(99)),
            })
            .collect();
        let shown: String = without(&failed).unwrap().chars().take(300).collect();
        for source in SOURCES {
            assert!(shown.contains(source), "{source}: {shown}");
        }

        let failed = [
            (CRT_SH, "it answered 502"),
            (URLSCAN, "it did not answer in time"),
            (ANUBISDB, "it answered 502"),
        ]
        .map(|(source, why)| Unanswered {
            source,
            why: why.to_string(),
        });
        assert_eq!(
            without(&failed).unwrap(),
            "passive sources that did not answer, so names only they know are missing: \
             crt.sh, urlscan, anubisdb. Why: it answered 502 (crt.sh, anubisdb); \
             it did not answer in time (urlscan)"
        );
        assert_eq!(without(&[]), None);
    }

    #[test]
    fn an_ordinary_name_is_kept_lower_cased() {
        let label = "a".repeat(63);
        let good = format!("{label}.example.com");
        assert_eq!(
            kept(&[
                "API-2.Example.com",
                "mail.example.com",
                "x1-y2.dev.example.com",
                "_dmarc.my_app.example.com",
                &good
            ]),
            vec![
                "_dmarc.my_app.example.com".to_string(),
                good.clone(),
                "api-2.example.com".to_string(),
                "mail.example.com".to_string(),
                "x1-y2.dev.example.com".to_string(),
            ]
        );
    }
}
