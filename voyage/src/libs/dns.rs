use std::net::IpAddr;

use hickory_resolver::proto::ProtoError;
use hickory_resolver::proto::rr::{IntoName, Label, Name};
use hickory_resolver::{Resolver, TokioResolver};

/// A name as every lookup asks for it. The resolver's own reading of a string takes a
/// label outside ASCII in its `xn--` form, and refuses a label that no registry would
/// sell: one with an underscore past its first character, or a hyphen as its first. A
/// zone can hold those, so such a label is asked for as it is written.
pub struct Asked<'a>(pub &'a str);

impl IntoName for Asked<'_> {
    fn into_name(self) -> Result<Name, ProtoError> {
        Name::from_utf8(self.0).or_else(|_| {
            let (name, absolute) = match self.0.strip_suffix('.') {
                Some(n) => (n, true),
                None => (self.0, false),
            };
            let labels = name
                .split('.')
                .map(|l| match is_host_label(l) {
                    true => Label::from_raw_bytes(l.as_bytes()),
                    false => Label::from_utf8(l),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut name = Name::from_labels(labels)?;
            name.set_fqdn(absolute);
            Ok(name)
        })
    }

    fn to_ip(&self) -> Option<IpAddr> {
        self.0.parse().ok()
    }
}

/// A name from a DNS answer as text that [`Asked`] reads back as the same name, without the
/// root's dot. Each label is as it was sent, an `xn--` one too. In one that holds anything
/// but a host's characters, such as a dot or a control character, those are escaped, and
/// no lookup asks for an `xn--` one of those.
pub fn written(name: &Name) -> String {
    let labels: Vec<String> = name
        .iter()
        .map(|l| match std::str::from_utf8(l) {
            Ok(text) if is_host_label(text) => text.to_string(),
            _ => Label::from_raw_bytes(l).map_or_else(|_| String::new(), |l| l.to_ascii()),
        })
        .collect();
    labels.join(".")
}

/// Letters, digits, '-' and '_', 1 to 63 of them.
pub fn is_host_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Build a DNS resolver. With `dns_server = Some("1.1.1.1")` (a non-empty IP) it
/// queries that server explicitly; otherwise it falls back to the node host's
/// own resolver config (its default nameservers).
///
/// hickory-resolver 0.26 reshaped this API: `NameServerConfigGroup` is gone in
/// favour of building `NameServerConfig` values directly, and the Tokio
/// connection provider moved to `net::runtime::TokioRuntimeProvider`. The bump
/// was needed for two advisories that matter here, because this resolver parses
/// DNS responses from scan targets we do not control:
///   RUSTSEC-2026-0118  unbounded loop in NSEC3 closest-encloser validation
///   RUSTSEC-2026-0119  O(n^2) CPU exhaustion in message encoding
/// `ip` or `ip:port`. A resolver on a non-standard port is normal on a split
/// horizon, an internal lab, or anywhere the interesting zone is not served by
/// the box's default nameserver, and refusing the port made those zones
/// unreachable rather than merely awkward.
fn parse_server(spec: &str) -> Result<(std::net::IpAddr, u16), String> {
    let spec = spec.trim();
    if let Ok(sa) = spec.parse::<std::net::SocketAddr>() {
        return Ok((sa.ip(), sa.port()));
    }
    if let Ok(ip) = spec.parse::<std::net::IpAddr>() {
        return Ok((ip, 53));
    }
    // ipv4:port, which does not parse as a SocketAddr when the port is absent
    // above but does have a single colon here.
    if let Some((host, port)) = spec.rsplit_once(':')
        && let (Ok(ip), Ok(port)) = (host.parse::<std::net::IpAddr>(), port.parse::<u16>())
    {
        return Ok((ip, port));
    }
    Err(format!(
        "invalid DNS server '{spec}' (expected ip or ip:port)"
    ))
}

pub fn create_resolver(
    dns_server: Option<&str>,
) -> Result<TokioResolver, Box<dyn std::error::Error>> {
    match dns_server {
        Some(spec) if !spec.trim().is_empty() => {
            let (addr, port) = parse_server(spec)?;
            // udp_and_tcp keeps the previous behaviour: UDP first, TCP fallback
            // for responses that do not fit.
            let mut ns = hickory_resolver::config::NameServerConfig::udp_and_tcp(addr);
            for c in ns.connections.iter_mut() {
                c.port = port;
            }
            let cfg = hickory_resolver::config::ResolverConfig::from_parts(None, vec![], vec![ns]);
            // 0.26: `build()` is fallible (it can fail to set up transports).
            Ok(Resolver::builder_with_config(
                cfg,
                hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
            )
            .build()?)
        }
        _ => Ok(Resolver::builder_tokio()?.build()?),
    }
}

/// The address a zone transfer should be attempted against.
pub fn server_addr(spec: &str) -> Option<std::net::SocketAddr> {
    parse_server(spec).ok().map(|(ip, p)| (ip, p).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host name is asked for label by label as written, whatever a registry would say
    /// of it, and as an absolute name only when it is written as one.
    #[test]
    fn a_label_no_registry_would_sell_is_asked_for_as_written() {
        for (name, labels) in [
            ("my_app.corp.test", ["my_app", "corp", "test"]),
            ("app_.corp.test", ["app_", "corp", "test"]),
            ("-app.corp.test", ["-app", "corp", "test"]),
            ("_dmarc.my_app.test", ["_dmarc", "my_app", "test"]),
            // A label outside ASCII beside one with an underscore.
            (
                "my_app.b\u{fc}cher.test",
                ["my_app", "xn--bcher-kva", "test"],
            ),
        ] {
            for (name, absolute) in [(name.to_string(), false), (format!("{name}."), true)] {
                let asked = Asked(&name).into_name().expect(&name);
                let got: Vec<&[u8]> = asked.iter().collect();
                assert_eq!(got, labels.map(str::as_bytes), "{name}");
                assert_eq!(asked.is_fqdn(), absolute, "{name}");
            }
        }
        for name in ["a b.corp.test", "my_app..corp.test", "my_app/.corp.test"] {
            assert!(Asked(name).into_name().is_err(), "{name}");
        }
    }

    /// A name a DNS answer gave is written so that a lookup of it asks for the same one.
    #[test]
    fn a_name_from_an_answer_is_written_as_it_is_asked_for() {
        for (labels, text) in [
            (vec!["-gone", "cdn", "test"], "-gone.cdn.test"),
            (vec!["my_app", "cdn", "test"], "my_app.cdn.test"),
            (vec!["xn--bcher-kva", "test"], "xn--bcher-kva.test"),
            (vec!["a.b", "test"], "a\\.b.test"),
        ] {
            let name = Name::from_labels(labels.iter().map(|l| l.as_bytes())).unwrap();
            assert_eq!(written(&name), text);
            let asked = Asked(text).into_name().expect(text);
            assert!(asked.iter().eq(name.iter()), "{text}");
        }
    }

    /// Whoever runs the name server picks the bytes of a label, and what follows `xn--` can
    /// decode to an escape sequence or a line of its own. They are written escaped.
    #[test]
    fn a_label_holding_control_characters_is_written_escaped() {
        for (label, text) in [
            (&b"xn--\x1b[8m-epa"[..], "xn--\\033\\[8m-epa.test"),
            (b"xn--\nok.example-lbb", "xn--\\012ok\\.example-lbb.test"),
            (b"\x1b[8m", "\\033\\[8m.test"),
        ] {
            let name = Name::from_labels([label, b"test"]).unwrap();
            assert_eq!(written(&name), text);
        }
    }

    #[test]
    fn a_bare_ip_means_port_53() {
        assert_eq!(parse_server("1.1.1.1").unwrap().1, 53);
    }

    #[test]
    fn an_explicit_port_is_kept() {
        let (ip, port) = parse_server("127.0.0.1:5353").unwrap();
        assert_eq!(port, 5353);
        assert_eq!(ip.to_string(), "127.0.0.1");
        assert_eq!(parse_server("[::1]:5353").unwrap().1, 5353);
    }

    #[test]
    fn nonsense_is_an_error_not_a_silent_default() {
        assert!(parse_server("not-a-server").is_err());
    }
}
