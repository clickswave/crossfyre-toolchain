//! Which names are left alone, and the URL a request for a name goes to, checked where
//! it goes.
//!
//! A name is checked against a scope as a string, and the request goes wherever the URL
//! built from it parses to. The two can differ: `evil.test\.x.example.com` reads to the
//! scope as a name under `example.com` and to the URL parser as `evil.test`, with the
//! rest as a path. So every URL built from a name is checked here, by the host and port
//! the parsed URL holds.

/// The URL `scheme://host[:port]/`, when the parsed URL goes to `host` itself, on `port`
/// when one is given, and `scope`, if there is one, admits the host and port it goes to.
pub fn url_to(
    scheme: &str,
    host: &str,
    port: Option<u16>,
    scope: Option<&cfx_scope::Scope>,
) -> Option<String> {
    let url = match port {
        Some(p) => format!("{scheme}://{host}:{p}/"),
        None => format!("{scheme}://{host}/"),
    };
    let parsed = transport::Url::parse(&url).ok()?;
    let to = parsed.host_str()?;
    let at = parsed.port_or_known_default()?;
    if !to.eq_ignore_ascii_case(host)
        || port.is_some_and(|p| p != at)
        || scope.is_some_and(|s| !s.admits(to, Some(at)))
    {
        return None;
    }
    Some(url)
}

/// Whether `scope` excludes `name` itself, on every port. Such a name is not looked up.
/// One the scope says nothing of is not excluded.
pub fn excluded(name: &str, scope: Option<&cfx_scope::Scope>) -> bool {
    let name = name.trim().trim_end_matches('.');
    scope.is_some_and(|s| s.excluding(name, None).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ODD: &str = "attacker.net\\.x.example.com";

    fn scope(entries: &[&str]) -> cfx_scope::Scope {
        cfx_scope::parse(&entries.iter().map(|e| e.to_string()).collect::<Vec<_>>()).0
    }

    /// A name the scope reads as under its zone and the URL parser reads as another
    /// host gets no URL, with a port or without, with a scope or without.
    #[test]
    fn a_url_goes_only_to_the_host_and_port_it_was_built_for() {
        let s = scope(&["*.example.com"]);
        assert!(s.admits(ODD, Some(443)), "the scope reads it as in");
        for scheme in ["https", "http"] {
            assert_eq!(url_to(scheme, ODD, None, Some(&s)), None, "{scheme}");
            assert_eq!(url_to(scheme, ODD, None, None), None, "{scheme}");
            assert_eq!(url_to(scheme, ODD, Some(8080), Some(&s)), None, "{scheme}");
        }
        // A port that comes in the name, ahead of the backslash.
        assert_eq!(
            url_to("http", "localhost:1234\\.example.com", Some(80), Some(&s)),
            None
        );
        assert_eq!(
            url_to("https", "www.example.com", None, Some(&s)).as_deref(),
            Some("https://www.example.com/")
        );
        assert_eq!(
            url_to("http", "WWW.example.com", Some(8080), Some(&s)).as_deref(),
            Some("http://WWW.example.com:8080/")
        );
        assert_eq!(url_to("https", "www.other.test", None, Some(&s)), None);
        let one_port = scope(&["www.example.com:8443"]);
        assert!(url_to("https", "www.example.com", Some(8443), Some(&one_port)).is_some());
        assert_eq!(
            url_to("https", "www.example.com", None, Some(&one_port)),
            None
        );
    }
}
