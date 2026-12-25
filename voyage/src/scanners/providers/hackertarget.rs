use super::ask;
use std::collections::HashSet;
use transport::Client;

pub async fn fetch(reqwest_client: &Client, domain: &str) -> Result<Vec<String>, String> {
    let url = format!("https://api.hackertarget.com/hostsearch/?q={domain}");
    parse(&ask(reqwest_client.get(&url)).await?, domain)
}

/// Extract the label prefixes of `domain`'s subdomains from a hostsearch body,
/// which is one `host,ip` pair per line. Its limit and its errors come as a success with a
/// line that is no pair, so they are told from an answer by what they say.
fn parse(body: &str, domain: &str) -> Result<Vec<String>, String> {
    let first = body.trim_start().lines().next().unwrap_or_default();
    if !first.contains(',')
        && ["api count exceeded", "error"]
            .iter()
            .any(|said| first.to_ascii_lowercase().starts_with(said))
    {
        let said: String = first.chars().take(100).collect();
        return Err(format!("it answered: {said}"));
    }
    let dot_suffix = format!(".{domain}");
    let mut unique_subdomains = HashSet::new();

    for line in body.lines() {
        let Some((raw, _ip)) = line.split_once(',') else {
            continue;
        };
        let host = raw.trim().trim_start_matches("*.").to_lowercase();
        // Keep only real subdomains of the target (skip the apex and
        // unrelated names like "notexample.com" that merely end in it).
        if let Some(stripped) = host.strip_suffix(&dot_suffix)
            && !stripped.is_empty()
            && stripped != "*"
        {
            unique_subdomains.insert(stripped.to_string());
        }
    }

    Ok(unique_subdomains.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn parsed(body: &str) -> Vec<String> {
        let mut prefixes = parse(body, "example.com").unwrap();
        prefixes.sort();
        prefixes
    }

    #[test]
    fn keeps_a_real_subdomain() {
        assert_eq!(parsed("www.example.com,93.184.216.34"), ["www"]);
    }

    #[test]
    fn skips_the_apex() {
        assert!(parsed("example.com,93.184.216.34\n.example.com,93.184.216.34").is_empty());
    }

    #[test]
    fn skips_a_name_that_only_ends_like_the_domain() {
        assert!(parsed("notexample.com,93.184.216.35").is_empty());
    }

    #[test]
    fn strips_a_wildcard_label() {
        assert_eq!(
            parsed("*.example.com,93.184.216.34\n*.api.example.com,93.184.216.36"),
            ["api"]
        );
    }

    #[test]
    fn lowercases_an_uppercase_name() {
        assert_eq!(parsed("WWW.Example.COM,93.184.216.34"), ["www"]);
    }

    #[test]
    fn ignores_lines_that_are_not_host_ip_pairs() {
        assert!(parsed("No DNS A records found").is_empty());
        assert_eq!(
            parsed("error.example.com,93.184.216.34\n--"),
            ["error"],
            "a name is no error"
        );
    }

    #[test]
    fn its_limit_and_its_errors_are_no_answer() {
        for body in [
            "API count exceeded - Increase Quota with Membership",
            "error check your search parameter",
        ] {
            let why = parse(body, "example.com").unwrap_err();
            assert_eq!(why, format!("it answered: {body}"));
        }
    }
}
