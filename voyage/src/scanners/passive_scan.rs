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
/// nothing else, so the merge below runs over whatever came back.
///
/// The sources are third parties, not the target, but they are asked about the
/// target, so the questions go out the way the rest of the op's traffic does.
pub async fn execute(
    domain: &str,
    user_agent: &str,
    exclude_sources: &[String],
    egress: &transport::Egress,
) -> Result<Found, Box<dyn std::error::Error + Send + Sync>> {
    // A plain client that says who it is: no browser emulation for a provider's API.
    let client = transport::build_client(
        transport::ClientConfig {
            timeout: Some(std::time::Duration::from_secs(15)),
            redirect: transport::Redirect::Limited(10),
            user_agent: Some(user_agent.to_string()),
            emulate: false,
            ..Default::default()
        },
        egress,
    )?;

    let skipped = |name: &str| exclude_sources.iter().any(|s| s == name);

    // Each arm resolves to the source's names, or an empty vec if it was
    // excluded or errored. `join!` polls them on one task, so this needs no
    // spawning and no 'static bounds on the borrowed client.
    let (crtsh, certspotter, hackertarget, alienvault, urlscan, subdomain_center, anubisdb) = tokio::join!(
        async {
            if skipped(CRT_SH) {
                return vec![];
            }
            match crate::scanners::providers::crt_sh::fetch(&client, domain).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[WARN] crt.sh error: {e}");
                    vec![]
                }
            }
        },
        async {
            if skipped(CERTSPOTTER) {
                return vec![];
            }
            match crate::scanners::providers::certspotter::fetch(&client, domain).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[WARN] certspotter error: {e}");
                    vec![]
                }
            }
        },
        async {
            if skipped(HACKERTARGET) {
                return vec![];
            }
            match crate::scanners::providers::hackertarget::fetch(&client, domain).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[WARN] hackertarget error: {e}");
                    vec![]
                }
            }
        },
        async {
            if skipped(ALIENVAULT) {
                return vec![];
            }
            match crate::scanners::providers::alienvault::fetch(&client, domain).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[WARN] alienvault error: {e}");
                    vec![]
                }
            }
        },
        async {
            if skipped(URLSCAN) {
                return vec![];
            }
            match crate::scanners::providers::urlscan::fetch(&client, domain).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[WARN] urlscan error: {e}");
                    vec![]
                }
            }
        },
        async {
            if skipped(SUBDOMAIN_CENTER) {
                return vec![];
            }
            match crate::scanners::providers::subdomain_center::fetch(&client, domain).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[WARN] subdomain.center error: {e}");
                    vec![]
                }
            }
        },
        async {
            if skipped(ANUBISDB) {
                return vec![];
            }
            match crate::scanners::providers::anubisdb::fetch(&client, domain).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[WARN] anubisdb error: {e}");
                    vec![]
                }
            }
        },
    );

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

    Ok(merge(prefixed.chain(named)))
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
    }
}

/// Letters, digits, '-' and '_' in labels of 1 to 63 characters, 253 in all. DNS names
/// such as `_dmarc.example.com` carry an underscore, which a URL's host may hold too.
pub fn is_host_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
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
