//! Which names are left alone, and the URL a request for a name goes to, checked where
//! it goes.
//!
//! A name is checked against a scope as a string, and the request goes wherever the URL
//! built from it parses to. The two can differ: `evil.test\.x.example.com` reads to the
//! scope as a name under `example.com` and to the URL parser as `evil.test`, with the
//! rest as a path. So every URL built from a name is checked here, by the host and port
//! the parsed URL holds.

use hickory_resolver::proto::rr::IntoName;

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
    // The parser writes a name with letters outside ASCII in its ASCII form, as a DNS
    // lookup of it does. That is `host` itself when nothing in `host` could end the name
    // early and what was read is a name: digits outside ASCII can spell an address.
    let itself = if host.is_ascii() {
        to.eq_ignore_ascii_case(host)
    } else {
        parsed.domain().is_some()
            && host
                .chars()
                .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    if !itself || port.is_some_and(|p| p != at) || scope.is_some_and(|s| !s.admits(to, Some(at))) {
        return None;
    }
    Some(url)
}

/// The addresses a client that fetches from names on `ports` refuses: those `scope`
/// excludes, on every port or on one of these. The scope admits a name before anyone
/// knows where it leads, and the client is the one that looks it up. A client is not told
/// the port it looks a name up for, so an address excluded on one of `ports` is refused
/// on them all.
pub fn kept_out(
    scope: Option<&cfx_scope::Scope>,
    ports: Vec<u16>,
) -> Option<transport::guard::Refused> {
    let scope = scope?.clone();
    Some(std::sync::Arc::new(move |ip| {
        ports
            .iter()
            .any(|p| transport::guard::excluding(&scope, ip, Some(*p)).is_some())
    }))
}

/// Whether `scope` excludes `name` itself, on every port. Such a name is not looked up.
/// One the scope says nothing of is not excluded.
///
/// It is compared as a lookup asks for it, with a label outside ASCII in its `xn--` form,
/// the only one an exclusion is written in. A name with no such form is asked of nobody.
pub fn excluded(name: &str, scope: Option<&cfx_scope::Scope>) -> bool {
    let name = name.trim().trim_end_matches('.');
    let asked = crate::libs::dns::Asked(name).into_name();
    let asked = asked.map_or_else(
        |_| name.to_string(),
        // Its labels as they are sent, as the text form of a name escapes some of them.
        |n| {
            let labels: Vec<_> = n.iter().map(String::from_utf8_lossy).collect();
            labels.join(".")
        },
    );
    scope.is_some_and(|s| s.excluding(&asked, None).is_some())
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

    /// An exclusion keeps out its name however the name is written, and no other name.
    #[test]
    fn a_name_is_excluded_as_a_lookup_asks_for_it() {
        let s = scope(&[
            "*.corp.test",
            "!xn--bcher-kva.corp.test",
            "!*.dev.corp.test",
            "!my_app.xn--bcher-kva.test",
            "!-app.corp.test",
        ]);
        for name in [
            "xn--bcher-kva.corp.test",
            "b\u{fc}cher.corp.test",
            " B\u{dc}CHER.corp.test. ",
            "b\u{fc}cher.dev.corp.test",
            "my_app.b\u{fc}cher.test",
            "-app.corp.test",
        ] {
            assert!(excluded(name, Some(&s)), "{name}");
        }
        for name in [
            "b\u{fc}ch.corp.test",
            "bucher.corp.test",
            "_x.corp.test",
            "",
        ] {
            assert!(!excluded(name, Some(&s)), "{name}");
        }
        assert!(!excluded("b\u{fc}cher.corp.test", None));
    }

    /// A name with letters outside ASCII goes to its own ASCII form, which the scope is
    /// asked about. One that holds a character that ends a host, or that reads as an
    /// address, gets no URL.
    #[test]
    fn a_name_outside_ascii_goes_to_its_ascii_form() {
        let s = scope(&["*.example.com"]);
        for name in ["b\u{fc}cher.example.com", "B\u{dc}CHER.example.com"] {
            let url = url_to("http", name, Some(8080), Some(&s)).expect(name);
            assert_eq!(
                transport::Url::parse(&url).unwrap().host_str(),
                Some("xn--bcher-kva.example.com"),
                "{name}"
            );
            assert!(url_to("https", name, None, None).is_some(), "{name}");
        }
        let out = scope(&["*.example.com", "!xn--bcher-kva.example.com"]);
        assert_eq!(
            url_to("https", "b\u{fc}cher.example.com", None, Some(&out)),
            None
        );
        assert_eq!(
            url_to("https", "b\u{fc}cher.other.test", None, Some(&s)),
            None
        );
        // One port of it kept out. A scope takes a name only in its ASCII form.
        let letters = "!b\u{fc}cher.example.com:8080".to_string();
        assert_eq!(cfx_scope::parse(&[letters.clone()]).1, [letters]);
        let out = scope(&["*.example.com", "!xn--bcher-kva.example.com:8080"]);
        let on = |port| url_to("http", "b\u{fc}cher.example.com", Some(port), Some(&out));
        assert_eq!(on(8080), None);
        assert!(on(8081).is_some());
        for name in [
            "b\u{fc}cher.test\\.x.example.com",
            "b\u{fc}cher.test/.x.example.com",
            "b\u{fc}cher.test#.x.example.com",
            "b\u{fc}cher.test?.x.example.com",
            "b\u{fc}cher.test:80\\.x.example.com",
            "b\u{fc}cher@www.example.com",
            // 169.254.169.254 in full-width digits.
            "\u{ff11}\u{ff16}\u{ff19}.254.169.254",
        ] {
            for sc in [None, Some(&s)] {
                assert_eq!(url_to("http", name, None, sc), None, "{name}");
            }
        }
    }
}
