//! Telling the edge of a content delivery network or web application firewall from a
//! server of the site's own: by its address, by the names a lookup went through, and by
//! the headers it adds to an answer.

use ipnet::IpNet;
use std::net::IpAddr;

/// Cloudflare's published ranges (fetched live) plus the ones known here.
pub async fn ranges(c: &transport::Client) -> Vec<IpNet> {
    let mut nets = known_ranges();
    for url in [
        "https://www.cloudflare.com/ips-v4",
        "https://www.cloudflare.com/ips-v6",
    ] {
        if let Ok(resp) = c.get(url).send().await
            && let Ok(txt) = resp.text().await
        {
            nets.extend(txt.lines().filter_map(|l| l.trim().parse::<IpNet>().ok()));
        }
    }
    nets
}

fn known_ranges() -> Vec<IpNet> {
    [CLOUDFLARE, CLOUDFRONT, FASTLY]
        .into_iter()
        .flatten()
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// Whether `ip` is in one of `ranges`.
pub fn holds(ranges: &[IpNet], ip: &IpAddr) -> bool {
    ranges.iter().any(|n| n.contains(ip))
}

/// Cloudflare ranges as a hard fallback when the live fetch is blocked, so a
/// broken fetch never causes us to treat edge IPs as origins.
const CLOUDFLARE: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// CloudFront's global edge ranges, from the list AWS publishes. Its smaller regional
/// blocks and those in China are left to the headers an edge adds.
const CLOUDFRONT: &[&str] = &[
    "3.160.0.0/13",
    "3.168.0.0/14",
    "3.172.0.0/17",
    "3.173.0.0/16",
    "3.174.0.0/15",
    "13.32.0.0/15",
    "13.35.0.0/16",
    "13.224.0.0/14",
    "13.249.0.0/16",
    "15.158.0.0/16",
    "18.64.0.0/14",
    "18.68.0.0/16",
    "18.154.0.0/15",
    "18.160.0.0/15",
    "18.164.0.0/15",
    "18.172.0.0/15",
    "18.238.0.0/15",
    "18.244.0.0/15",
    "52.46.0.0/18",
    "52.84.0.0/15",
    "52.124.128.0/17",
    "52.222.128.0/17",
    "54.182.0.0/16",
    "54.192.0.0/16",
    "54.230.0.0/17",
    "54.230.128.0/18",
    "54.230.200.0/21",
    "54.230.208.0/20",
    "54.230.224.0/19",
    "54.239.128.0/18",
    "54.239.192.0/19",
    "54.240.128.0/18",
    "64.252.64.0/18",
    "64.252.128.0/18",
    "65.8.0.0/16",
    "65.9.0.0/17",
    "65.9.128.0/18",
    "70.132.0.0/18",
    "71.152.0.0/17",
    "99.84.0.0/16",
    "99.86.0.0/16",
    "108.138.0.0/15",
    "108.156.0.0/14",
    "130.176.0.0/17",
    "130.176.128.0/18",
    "130.176.192.0/19",
    "130.176.224.0/20",
    "143.204.0.0/16",
    "144.220.0.0/16",
    "204.246.164.0/22",
    "204.246.168.0/21",
    "204.246.176.0/20",
    "205.251.202.0/23",
    "205.251.204.0/22",
    "205.251.208.0/20",
    "205.251.249.0/24",
    "205.251.250.0/23",
    "205.251.252.0/23",
    "205.251.254.0/24",
    "216.137.32.0/19",
    "2600:9000:1000::/36",
    "2600:9000:2000::/35",
    "2600:9000:4000::/36",
    "2600:9000:5200::/39",
    "2600:9000:6000::/36",
    "2600:9000:f000::/36",
];

/// Fastly's ranges, as it publishes them.
const FASTLY: &[&str] = &[
    "23.235.32.0/20",
    "43.249.72.0/22",
    "90.98.0.0/17",
    "90.98.128.0/18",
    "103.244.50.0/24",
    "103.245.222.0/23",
    "103.245.224.0/24",
    "104.156.80.0/20",
    "140.248.64.0/18",
    "140.248.128.0/17",
    "146.75.0.0/17",
    "151.101.0.0/16",
    "157.52.64.0/18",
    "167.82.0.0/17",
    "167.82.128.0/20",
    "167.82.160.0/20",
    "167.82.224.0/20",
    "172.111.64.0/18",
    "185.31.16.0/22",
    "199.27.72.0/21",
    "199.232.0.0/16",
    "2a04:4e40::/32",
    "2a04:4e42::/31",
    "2a04:4e44::/32",
];

/// The domains a CDN gives its customers names under, for a site's CNAME to lead to.
/// Akamai publishes no ranges, and its edges often say nothing of themselves.
const DOMAINS: &[&str] = &[
    "akamai.net",
    "akamaiedge.net",
    "akamaized.net",
    "azureedge.net",
    "azurefd.net",
    "b-cdn.net",
    "cdn.cloudflare.net",
    "cdn77.org",
    "cloudfront.net",
    "edgekey.net",
    "edgesuite.net",
    "fastly.net",
    "fastlylb.net",
    "impervadns.net",
    "incapdns.net",
    "kxcdn.com",
];

/// Whether a lookup that went through `name` leads to a CDN.
pub fn names(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    DOMAINS.iter().any(|d| {
        name.strip_suffix(d)
            .is_some_and(|before| before.ends_with('.'))
    })
}

/// Headers only an edge adds to an answer.
const HEADERS: &[&str] = &[
    "akamai-grn",
    "cdn-pullzone",
    "cf-ray",
    "x-akamai-request-id",
    "x-akamai-transformed",
    "x-amz-cf-id",
    "x-azure-ref",
    "x-fastly-request-id",
    "x-iinfo",
    "x-sucuri-id",
];

/// How the Server header of an edge starts, where it names its CDN.
const SERVERS: &[&str] = &[
    "akamai",
    "bunnycdn",
    "cdn77",
    "cloudflare",
    "cloudfront",
    "ddos-guard",
    "keycdn",
    "sucuri",
];

/// Whether an answer with `headers` came from a CDN's edge.
pub fn answered(headers: &transport::HeaderMap) -> bool {
    let starts = |header: &str, with: &[&str]| {
        headers
            .get_all(header)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| {
                let v = v.trim().to_ascii_lowercase();
                with.iter().any(|w| v.starts_with(w))
            })
    };
    HEADERS.iter().any(|h| headers.contains_key(*h))
        || starts("server", SERVERS)
        // Fastly's, named for the machines that served it.
        || starts("x-served-by", &["cache-"])
        || starts("x-cdn", &["imperva", "incapsula"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_range_known_here_is_read() {
        let all = CLOUDFLARE.len() + CLOUDFRONT.len() + FASTLY.len();
        let known = known_ranges();
        assert_eq!(known.len(), all);
        for (ip, edge) in [
            ("104.16.1.1", true),
            ("13.224.10.10", true),
            ("151.101.1.1", true),
            ("2600:9000:2000::1", true),
            ("2a04:4e42::1", true),
            ("203.0.113.5", false),
            // EC2, beside CloudFront's.
            ("3.8.0.1", false),
        ] {
            assert_eq!(holds(&known, &ip.parse().unwrap()), edge, "{ip}");
        }
    }

    #[test]
    fn a_name_under_a_cdn_s_domain_leads_to_one() {
        for name in ["d1.cloudfront.net.", "www.site.test.EDGEKEY.net"] {
            assert!(names(name), "{name}");
        }
        for name in ["notcloudfront.net", "cloudfront.net.site.test", "site.test"] {
            assert!(!names(name), "{name}");
        }
    }

    #[test]
    fn an_edge_is_known_by_the_headers_it_adds() {
        for (name, value, edge) in [
            ("cf-ray", "8c1-BOM", true),
            ("x-amz-cf-id", "abc", true),
            ("server", "AkamaiGHost", true),
            ("x-served-by", "cache-bom4737-BOM", true),
            ("x-cdn", "Imperva", true),
            ("server", "nginx/1.24.0", false),
            ("x-served-by", "web-3", false),
            // Varnish of the site's own.
            ("via", "1.1 varnish", false),
            ("x-cache", "HIT", false),
        ] {
            let headers = transport::headers_from_pairs(&[(name, value.to_string())]);
            assert_eq!(answered(&headers), edge, "{name}: {value}");
        }
    }
}
