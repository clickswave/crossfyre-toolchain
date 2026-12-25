//! Dangling-CNAME, dangling-delegation / subdomain-takeover detection.
//!
//! A takeover happens when a host still points at a third-party service that no
//! longer serves it: `blog.example.com` CNAMEs to a Heroku app that was deleted,
//! so anyone who registers that app name now serves content on `example.com`.
//!
//! Three independent signals:
//!
//!   1. **The CNAME target does not resolve at all** (NXDOMAIN). This is proof on
//!      its own, no HTTP needed and no service fingerprint needed: the record
//!      points into nothing. It is also the case most checkers miss, because they
//!      only match against a service list and give up when the provider is not on
//!      it. We report it whether or not we recognise the provider.
//!
//!   2. **The service answers with its "this host is unclaimed" page.** The target
//!      resolves, so signal 1 is silent, but the provider is serving a known
//!      not-configured response. This needs both a CNAME match and a body match:
//!      matching on the body alone produces false positives on any site that
//!      happens to quote the string.
//!
//!   3. **The name is delegated to name servers that will not answer for it.** The
//!      resolver answers SERVFAIL for a host with no CNAME, and asked directly, the
//!      name servers its parent zone delegates it to answer REFUSED or SERVFAIL and
//!      none answers for it: the zone was deleted at its DNS host and the NS records
//!      were left behind (see `delegation` for how they are asked). On AWS Route 53
//!      that is claimable when every one answers REFUSED, since any account can create a
//!      hosted zone for any name, and one given any of those name servers answers for
//!      the whole zone. Anywhere else, or when some of them refuse and the others say
//!      nothing, it is graded as possible and left to be checked by hand, never as a
//!      confirmed takeover.
//!
//! `Status` records what a match actually means today, which is the part that
//! rots. Many providers added domain verification precisely to kill this class,
//! so a matching fingerprint on one of those is a misconfiguration to clean up
//! rather than a live takeover. Reporting those as critical is how a checker
//! loses the reader's trust, so they are graded separately.
//!
//! Fingerprints go stale as providers change their 404 pages. `Status::EdgeCase`
//! and the body strings both need periodic review; a stale entry produces a
//! confident wrong answer, which is worse than no answer.

use std::collections::HashSet;

use crate::delegation::{Delegation, Probe, Said, Unfound};
use crate::libs::dns::Asked;
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{RData, RecordType};

/// What a fingerprint match means in practice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The name can be registered by anyone, so a match is a live takeover.
    Vulnerable,
    /// The provider requires ownership verification, or claiming needs a paid
    /// plan or a same-account condition. The dangling record is still wrong and
    /// worth fixing, but it is usually not directly claimable by a stranger.
    EdgeCase,
    /// Known-not-claimable. Kept so a match is reported as tidy-up rather than
    /// silently dropped, and so nobody re-adds it as vulnerable later.
    NotVulnerable,
    /// Nobody here has checked whether a stranger can claim it at this provider, so a
    /// match is a lead to check by hand, never a confirmed takeover.
    Unverified,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Vulnerable => "vulnerable",
            Status::EdgeCase => "edge_case",
            Status::NotVulnerable => "not_vulnerable",
            Status::Unverified => "unverified",
        }
    }
}

pub struct Fingerprint {
    /// Provider name, as shown to a human.
    pub service: &'static str,
    /// CNAME suffixes that indicate this provider.
    pub cnames: &'static [&'static str],
    /// Body substrings the provider serves for a host it does not recognise.
    /// Empty means the provider is detected by NXDOMAIN alone.
    pub bodies: &'static [&'static str],
    /// Whether an NXDOMAIN on the CNAME target is expected for this provider
    /// when the resource is gone. Informational: an NXDOMAIN is reported for
    /// any provider, known or not, so `check` never reads this.
    ///
    /// It is not decoration. The corpus test asserts every fingerprint has at
    /// least one usable signal (`nxdomain || !bodies.is_empty()`), which catches
    /// an entry that would otherwise sit in the table and never match anything.
    /// Only the test reads it, hence the allow: clippy is right that the shipped
    /// binary does not.
    #[allow(dead_code)]
    pub nxdomain: bool,
    pub status: Status,
}

/// Provider fingerprints, derived from the public can-i-take-over-xyz corpus and
/// the providers we see most often in real subdomain sets.
///
/// Ordered roughly by how often each shows up rather than alphabetically, since
/// matching stops at the first hit and the common cases should be cheap.
pub const FINGERPRINTS: &[Fingerprint] = &[
    Fingerprint {
        service: "AWS S3",
        cnames: &[
            "s3.amazonaws.com",
            "s3-website",
            "s3.dualstack",
            "amazonaws.com",
        ],
        bodies: &["NoSuchBucket", "The specified bucket does not exist"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "AWS Elastic Beanstalk",
        cnames: &["elasticbeanstalk.com"],
        bodies: &[],
        nxdomain: true,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "AWS CloudFront",
        cnames: &["cloudfront.net"],
        bodies: &["ERROR: The request could not be satisfied"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Heroku",
        cnames: &["herokuapp.com", "herokudns.com", "herokussl.com"],
        bodies: &["No such app", "herokucdn.com/error-pages/no-such-app.html"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "GitHub Pages",
        cnames: &["github.io", "github.map.fastly.net"],
        bodies: &[
            "There isn't a GitHub Pages site here.",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Microsoft Azure",
        cnames: &[
            "cloudapp.net",
            "cloudapp.azure.com",
            "azurewebsites.net",
            "blob.core.windows.net",
            "azure-api.net",
            "azurehdinsight.net",
            "azureedge.net",
            "azurecontainer.io",
            "redis.cache.windows.net",
            "servicebus.windows.net",
            "visualstudio.com",
            "trafficmanager.net",
        ],
        bodies: &[],
        nxdomain: true,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Shopify",
        cnames: &["myshopify.com"],
        bodies: &[
            "Sorry, this shop is currently unavailable.",
            "Only one step left!",
        ],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Fastly",
        cnames: &["fastly.net"],
        bodies: &["Fastly error: unknown domain"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Netlify",
        cnames: &["netlify.app", "netlify.com", "netlifyglobalcdn.com"],
        bodies: &["Not Found - Request ID"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Vercel",
        cnames: &["vercel-dns.com", "vercel.app", "vercel-dns-016.com"],
        bodies: &[
            "The deployment could not be found on Vercel",
            "DEPLOYMENT_NOT_FOUND",
        ],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Pantheon",
        cnames: &["pantheonsite.io", "pantheon.io"],
        bodies: &["The gods are wise, but do not know of the site which you seek."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Tumblr",
        cnames: &["domains.tumblr.com", "tumblr.com"],
        bodies: &[
            "Whatever you were looking for doesn't currently exist at this address.",
            "There's nothing here.",
        ],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "WordPress.com",
        cnames: &["wordpress.com"],
        bodies: &["Do you want to register"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Ghost",
        cnames: &["ghost.io"],
        bodies: &[
            "The thing you were looking for is no longer here, or never was",
            "Domain error",
        ],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Bitbucket",
        cnames: &["bitbucket.io"],
        bodies: &["Repository not found"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Surge.sh",
        cnames: &["surge.sh"],
        bodies: &["project not found"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Intercom",
        cnames: &["custom.intercom.help", "intercom.help"],
        bodies: &[
            "This page is reserved for artistic dogs.",
            "Uh oh. That page doesn't exist.",
        ],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Webflow",
        cnames: &["proxy-ssl.webflow.com", "proxy.webflow.com", "webflow.io"],
        bodies: &["The page you are looking for doesn't exist or has been moved."],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Help Scout",
        cnames: &["helpscoutdocs.com"],
        bodies: &["No settings were found for this company:"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Helpjuice",
        cnames: &["helpjuice.com"],
        bodies: &["We could not find what you're looking for."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Readme.io",
        cnames: &["readme.io", "readmessl.com"],
        bodies: &["Project doesnt exist... yet!"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "UserVoice",
        cnames: &["uservoice.com"],
        bodies: &["This UserVoice subdomain is currently available!"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Campaign Monitor",
        cnames: &["createsend.com", "createsend.net"],
        bodies: &["Trying to access your account?", "double-check the URL"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Acquia",
        cnames: &["acquia-sites.com", "acquia-test.co"],
        bodies: &[
            "The site you are looking for could not be found.",
            "If you are an Acquia Cloud customer",
        ],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Teamwork",
        cnames: &["teamwork.com"],
        bodies: &["Oops - We didn't find your site."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Canny",
        cnames: &["canny.io"],
        bodies: &["Company Not Found"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Frontify",
        cnames: &["frontify.com"],
        bodies: &["404 - Page not found"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Gemfury",
        cnames: &["furyns.com"],
        bodies: &["404: This page could not be found."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "GetResponse",
        cnames: &["gr8.com"],
        bodies: &["With GetResponse Landing Pages, lead generation has never been easier"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Hatena Blog",
        cnames: &["hatenablog.com"],
        bodies: &["404 Blog is not found"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Kinsta",
        cnames: &["kinsta.cloud"],
        bodies: &["No Site For Domain"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "LaunchRock",
        cnames: &["launchrock.com"],
        bodies: &["It looks like you may have taken a wrong turn somewhere"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "ngrok",
        cnames: &["ngrok.io", "ngrok.app"],
        bodies: &["ngrok.io not found", "Tunnel not found"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Read the Docs",
        cnames: &["readthedocs.io", "readthedocs.org"],
        bodies: &["unknown to Read the Docs"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Smartling",
        cnames: &["smartling.com"],
        bodies: &["Domain is not configured"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Strikingly",
        cnames: &["s.strikinglydns.com", "strikinglydns.com"],
        bodies: &["But if you're looking to build your own website"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Uberflip",
        cnames: &["read.uberflip.com"],
        bodies: &["The URL you've accessed does not provide a hub."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Wishpond",
        cnames: &["wishpond.com"],
        bodies: &["https://www.wishpond.com/404?utm_campaign=404_page"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Aftership",
        cnames: &["aftership.com"],
        bodies: &[
            "Oops.</h2><p class=\"text-muted text-tight\">The page you're looking for doesn't exist.",
        ],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Big Cartel",
        cnames: &["bigcartel.com"],
        bodies: &[
            "<h1>Oops! We could&#8217;t find that page.</h1>",
            "Oops! We couldn",
        ],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "FeedPress",
        cnames: &["redirect.feedpress.me"],
        bodies: &["The feed has not been found."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Flywheel",
        cnames: &["flywheelsites.com", "flywheelstaging.com"],
        bodies: &["We're sorry, you've landed on a page that is hosted by Flywheel"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "HubSpot",
        cnames: &["hubspot.net", "hs-sites.com", "hubspotusercontent.com"],
        bodies: &["does not exist in our system", "Domain not found"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "JetBrains YouTrack",
        cnames: &["myjetbrains.com"],
        bodies: &["is not a registered InCloud YouTrack"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Short.io",
        cnames: &["cname.short.io", "short.io"],
        bodies: &["Link does not exist"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "SmugMug",
        cnames: &["domains.smugmug.com"],
        bodies: &[],
        nxdomain: true,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Vend",
        cnames: &["vendecommerce.com"],
        bodies: &["Looks like you've traveled too far into cyberspace."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Thinkific",
        cnames: &["thinkific.com"],
        bodies: &["You may have mistyped the address or the page may have moved."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Simplebooklet",
        cnames: &["simplebooklet.com"],
        bodies: &["We can't find this <a href=\"https://simplebooklet.com"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Aha!",
        cnames: &["ideas.aha.io"],
        bodies: &["There is no portal here ... sending you back to Aha!"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "AnnounceKit",
        cnames: &["cname.announcekit.app"],
        bodies: &["Error 404 - AnnounceKit"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Instapage",
        cnames: &["pageserve.co", "secure.pageserve.co"],
        bodies: &["Look like you're lost"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "GitBook",
        cnames: &["gitbook.io", "gitbook.com"],
        bodies: &["If you need specifics, here's the error"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Statuspage",
        cnames: &["statuspage.io"],
        bodies: &["You are being <a href=\"https://www.statuspage.io\">redirected"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Unbounce",
        cnames: &["unbouncepages.com"],
        bodies: &["The requested URL was not found on this server."],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Tilda",
        cnames: &["tilda.ws", "tilda.cc"],
        bodies: &["Please renew your subscription"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Wix",
        cnames: &["wixdns.net", "wix.com"],
        bodies: &["Error ConnectYourDomain occurred"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Mashery",
        cnames: &["mashery.com"],
        bodies: &["Unrecognized domain"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Discourse",
        cnames: &["hosted-by-discourse.com"],
        bodies: &["This Discourse server is not configured for that hostname"],
        nxdomain: false,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Zendesk",
        cnames: &["zendesk.com"],
        bodies: &["Help Center Closed"],
        nxdomain: false,
        status: Status::NotVulnerable,
    },
    Fingerprint {
        service: "Squarespace",
        cnames: &["squarespace.com"],
        bodies: &["Website Expired"],
        nxdomain: false,
        status: Status::NotVulnerable,
    },
    Fingerprint {
        service: "Fly.io",
        cnames: &["fly.dev"],
        bodies: &[],
        nxdomain: true,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Render",
        cnames: &["onrender.com"],
        bodies: &[],
        nxdomain: true,
        status: Status::EdgeCase,
    },
    Fingerprint {
        service: "Cargo Collective",
        cnames: &["cargocollective.com"],
        bodies: &["<title>404 &mdash; File not found</title>"],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Worksites",
        cnames: &["worksites.net"],
        bodies: &["Hello! Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
    Fingerprint {
        service: "Agile CRM",
        cnames: &["agilecrm.com"],
        bodies: &["Sorry, this page is no longer available."],
        nxdomain: false,
        status: Status::Vulnerable,
    },
];

/// A DNS host, told apart by the names of the name servers a zone is delegated to.
pub struct DnsHost {
    /// Provider name, as shown to a human.
    pub service: &'static str,
    /// Domains its name servers are named under.
    pub suffixes: &'static [&'static str],
    /// How its name servers are named, for a host whose name servers are spread over
    /// numbered domains, as Route 53's are.
    pub named: Option<fn(&str) -> bool>,
    /// Whether a stranger can create a deleted zone again on its name servers.
    pub status: Status,
}

/// The DNS hosts a lame delegation is graded by. Route 53 is the one checked: any
/// account creates a hosted zone for any name and is given four name servers from a
/// shared pool, so creating zones until one gets a server the delegation names is a
/// takeover. The rest are named so a person knows where to look, and stay
/// `Unverified` until someone has checked that host by hand.
pub const DNS_HOSTS: &[DnsHost] = &[
    DnsHost {
        service: "AWS Route 53",
        suffixes: &[],
        named: Some(route53_name_server),
        status: Status::Vulnerable,
    },
    DnsHost {
        service: "Azure DNS",
        suffixes: &[
            "azure-dns.com",
            "azure-dns.net",
            "azure-dns.org",
            "azure-dns.info",
        ],
        named: None,
        status: Status::Unverified,
    },
    DnsHost {
        service: "Google Cloud DNS",
        suffixes: &["googledomains.com"],
        named: None,
        status: Status::Unverified,
    },
    DnsHost {
        service: "Cloudflare",
        suffixes: &["ns.cloudflare.com"],
        named: None,
        status: Status::Unverified,
    },
    DnsHost {
        service: "DigitalOcean",
        suffixes: &["digitalocean.com"],
        named: None,
        status: Status::Unverified,
    },
    DnsHost {
        service: "NS1",
        suffixes: &["nsone.net"],
        named: None,
        status: Status::Unverified,
    },
    DnsHost {
        service: "Linode",
        suffixes: &["linode.com"],
        named: None,
        status: Status::Unverified,
    },
    DnsHost {
        service: "GoDaddy",
        suffixes: &["domaincontrol.com"],
        named: None,
        status: Status::Unverified,
    },
];

/// Whether `n`, lowercase and without the root's dot, is named as Route 53 names its
/// name servers: `ns-<number>.awsdns-<two digits>.` and then `com`, `net`, `org` or
/// `co.uk`.
fn route53_name_server(n: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut labels = n.split('.');
    let (Some(server), Some(pool)) = (labels.next(), labels.next()) else {
        return false;
    };
    let rest: Vec<&str> = labels.collect();
    server.strip_prefix("ns-").is_some_and(digits)
        && pool
            .strip_prefix("awsdns-")
            .is_some_and(|d| d.len() == 2 && digits(d))
        && matches!(rest.as_slice(), ["com"] | ["net"] | ["org"] | ["co", "uk"])
}

/// The DNS host a name server named `ns` belongs to.
fn dns_host_for(ns: &str) -> Option<&'static DnsHost> {
    let n = ns.trim_end_matches('.').to_lowercase();
    DNS_HOSTS.iter().find(|h| {
        h.suffixes
            .iter()
            .any(|s| n == *s || n.ends_with(&format!(".{s}")))
            || h.named.is_some_and(|named| named(&n))
    })
}

/// The DNS host every one of `names` belongs to, when they all belong to one.
fn dns_host_of_all<'a>(mut names: impl Iterator<Item = &'a str>) -> Option<&'static DnsHost> {
    let first = dns_host_for(names.next()?)?;
    names
        .all(|n| dns_host_for(n).is_some_and(|h| std::ptr::eq(h, first)))
        .then_some(first)
}

/// What the check concluded for one host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The CNAME target does not resolve. Proof on its own.
    DanglingNxdomain,
    /// A known provider is serving its unclaimed-host page.
    UnclaimedService,
    /// The name is delegated to name servers that refuse it, and none answers for it.
    LameDelegation,
    /// Points at a known provider and the provider is serving it normally.
    Claimed,
    /// No CNAME, or a CNAME that resolves and matches nothing interesting.
    Clean,
    /// Whether the name is left behind is not known: the resolver answered SERVFAIL and
    /// no name server could be asked, or none that was asked answered, or where its
    /// CNAMEs end could not be learned.
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::DanglingNxdomain => "dangling_nxdomain",
            Verdict::UnclaimedService => "unclaimed_service",
            Verdict::LameDelegation => "lame_delegation",
            Verdict::Claimed => "claimed",
            Verdict::Clean => "clean",
            Verdict::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub host: String,
    /// The CNAME chain we walked, in order. Empty when the host has no CNAME.
    pub chain: Vec<String>,
    pub verdict: Verdict,
    /// Provider name when a fingerprint matched.
    pub service: Option<&'static str>,
    /// Claimability of the matched provider.
    pub status: Option<Status>,
    /// Human-readable reason, safe to show a stranger.
    pub detail: String,
    /// The delegation asked about, when the resolver answered SERVFAIL for the host.
    pub delegation: Option<Delegation>,
}

impl Report {
    /// Severity for the asset graph / findings feed.
    ///
    /// An NXDOMAIN dangling record is high whether or not we know the provider,
    /// because the record itself is the defect. A fingerprint match is graded by
    /// what the provider actually allows today, and so is a lame delegation, which
    /// is high only where anyone can create the zone again.
    pub fn severity(&self) -> &'static str {
        match (self.verdict, self.status) {
            (Verdict::DanglingNxdomain, _) => "high",
            (Verdict::UnclaimedService, Some(Status::Vulnerable)) => "high",
            (Verdict::UnclaimedService, Some(Status::EdgeCase)) => "medium",
            (Verdict::UnclaimedService, _) => "low",
            (Verdict::LameDelegation, Some(Status::Vulnerable)) => "high",
            (Verdict::LameDelegation, _) => "medium",
            _ => "info",
        }
    }

    /// How sure the finding is. A dangling CNAME is seen whole. A lame delegation is
    /// seen too, but claiming one at Route 53 still takes being given one of its name
    /// servers, so it is firm rather than confirmed, and anywhere else it is a lead. A
    /// name not settled either way is shown no more firmly than that.
    pub fn confidence(&self) -> &'static str {
        match (self.verdict, self.status) {
            (Verdict::LameDelegation, Some(Status::Vulnerable)) => "firm",
            (Verdict::LameDelegation, _) | (Verdict::Unknown, _) => "tentative",
            _ => "confirmed",
        }
    }

    /// The finding's name.
    pub fn title(&self) -> String {
        let what = match self.verdict {
            Verdict::Unknown => return "Takeover check not settled".to_string(),
            Verdict::LameDelegation => "Dangling NS delegation",
            _ => "Dangling CNAME",
        };
        match self.service {
            Some(s) => format!("{what} to {s}"),
            None => what.to_string(),
        }
    }

    /// What was asked and answered, a line each, for a lame delegation.
    pub fn evidence(&self) -> Option<String> {
        let d = self.delegation.as_ref()?;
        let mut lines = vec![
            format!("resolver: SERVFAIL for {}", self.host),
            format!(
                "{} delegates {} to the name servers below (referral from {})",
                d.parent, d.zone, d.referred_by
            ),
        ];
        for s in &d.servers {
            let at = s.addr.map(|a| format!(" ({a})")).unwrap_or_default();
            lines.push(format!(
                "{}{at}, asked for {} SOA: {}",
                s.name,
                d.zone,
                s.said.text()
            ));
        }
        Some(lines.join("\n"))
    }

    /// Whether it is shown with the findings: a finding, or a name the check could not
    /// settle, which is shown at `info` so that it is not read as clean.
    pub fn is_shown(&self) -> bool {
        self.is_finding() || self.verdict == Verdict::Unknown
    }

    pub fn is_finding(&self) -> bool {
        matches!(
            self.verdict,
            Verdict::DanglingNxdomain | Verdict::UnclaimedService | Verdict::LameDelegation
        )
    }
}

/// Match a CNAME target against the fingerprint list.
fn fingerprint_for(target: &str) -> Option<&'static Fingerprint> {
    let t = target.trim_end_matches('.').to_lowercase();
    FINGERPRINTS.iter().find(|fp| {
        fp.cnames
            .iter()
            .any(|c| t == *c || t.ends_with(&format!(".{c}")))
    })
}

/// The most CNAMEs followed from a name.
///
/// Bounded because a CNAME loop is a thing that exists in the wild and an
/// unbounded walk on a stranger's zone is a self-inflicted hang.
const MAX_HOPS: usize = 8;

/// How the walk of a name's CNAMEs ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Walked {
    /// At a name with no CNAME, or at one that leads back into the chain.
    End,
    /// The resolver answered SERVFAIL for the name itself, which is how a name under a
    /// lame delegation looks from outside it.
    Servfail,
    /// At a name whose CNAME query gave no answer, so the chain may go on from it.
    Cut,
    /// After `MAX_HOPS` names, the last of which is a CNAME too.
    Limit,
}

/// `name` as an absolute name. A relative one is asked again under each domain of the
/// machine's search list when it does not exist, and one of those can answer for it.
fn absolute(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

/// Put `host`'s CNAMEs in `chain`, in order, and say how the walk ended. Every hop is
/// asked as an absolute name, and is in `chain` as soon as it is known, so a caller that
/// stops waiting has the hops found by then.
pub(crate) async fn cname_chain(
    resolver: &TokioResolver,
    host: &str,
    chain: &mut Vec<String>,
) -> Walked {
    let mut seen: HashSet<String> = HashSet::new();
    let mut current = host.to_string();

    loop {
        let asked = absolute(&current);
        let lookup = match resolver.lookup(Asked(&asked), RecordType::CNAME).await {
            Ok(l) => l,
            // NXDOMAIN, or no record of the type.
            Err(e) if e.is_no_records_found() => return Walked::End,
            Err(e) if chain.is_empty() && crate::delegation::is_servfail(&e) => {
                return Walked::Servfail;
            }
            Err(_) => return Walked::Cut,
        };
        let Some(next) = lookup.answers().iter().find_map(|r| match &r.data {
            RData::CNAME(c) => Some(crate::libs::dns::written(&c.0).to_lowercase()),
            _ => None,
        }) else {
            return Walked::End;
        };
        if next.is_empty() || !seen.insert(next.clone()) {
            return Walked::End;
        }
        if chain.len() == MAX_HOPS {
            return Walked::Limit;
        }
        chain.push(next.clone());
        current = next;
    }
}

/// Whether a name is there, by the lookup of its addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum There {
    /// It has an address, or exists with none.
    Yes,
    /// It does not exist: the answer was NXDOMAIN.
    No,
    /// A timeout or an error, which says nothing of the name.
    Unanswered,
}

/// Is `name` there?
///
/// Distinguishing "no A/AAAA record" from "the name does not exist" matters:
/// only the second is a dangling record. hickory reports both as errors, and a
/// failed lookup as another, which is proof of neither: taken for a missing name it
/// would flag every host behind a timing-out resolver.
pub(crate) async fn there(resolver: &TokioResolver, name: &str) -> There {
    match resolver.lookup_ip(Asked(&absolute(name))).await {
        Ok(_) => There::Yes,
        Err(e) if e.is_nx_domain() => There::No,
        Err(e) if e.is_no_records_found() => There::Yes,
        Err(_) => There::Unanswered,
    }
}

/// `name` as a check reads it: trimmed, lowercase and without the root's dot.
pub fn plain_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_lowercase()
}

/// Check one host for a takeover-shaped misconfiguration.
///
/// `fetch` is the HTTP body fetcher, injected so the caller owns the client
/// (and therefore the egress identity and timeouts). It should return the body
/// of `https://host/` (falling back to http) or None on any failure. `probe`
/// asks the name servers of a host the resolver answers SERVFAIL for.
pub async fn check<F, Fut>(resolver: &TokioResolver, probe: &Probe, host: &str, fetch: F) -> Report
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    let host = plain_name(host);
    let mut chain = Vec::new();
    let walked = cname_chain(resolver, &host, &mut chain).await;

    let Some(final_target) = chain.last().cloned() else {
        // Signal 3: only a host the resolver cannot answer for is worth asking its
        // name servers about, so every other host costs no query beyond the walk.
        if walked == Walked::Servfail {
            return delegated(resolver, probe, host).await;
        }
        if walked == Walked::Cut {
            return Report {
                verdict: Verdict::Unknown,
                service: None,
                status: None,
                detail: format!(
                    "The resolver gave no answer when asked for the CNAME of {host}, so \
                     whether it is left behind is not known."
                ),
                delegation: None,
                host,
                chain,
            };
        }
        return Report {
            host,
            chain,
            verdict: Verdict::Clean,
            service: None,
            status: None,
            detail: "No CNAME record. Nothing to dangle.".to_string(),
            delegation: None,
        };
    };

    let fp = fingerprint_for(&final_target);

    // Signal 1: the chain ends in a name that does not exist. Proof regardless
    // of whether we recognise the provider, which is the point of checking it
    // before the fingerprint match rather than after.
    let there = there(resolver, &final_target).await;
    if there == There::No {
        // The address query followed the CNAMEs past the last one walked, so of a chain
        // not walked to its end the missing name, and its provider, are not known.
        let fp = fp.filter(|_| walked == Walked::End);
        let detail = match fp {
            Some(f) => format!(
                "{host} points at {final_target} ({}), and that name no longer exists. \
                 Whoever registers it next serves content on {host}.",
                f.service
            ),
            None if walked != Walked::End => format!(
                "{host} points at {final_target} through {} CNAMEs, and the chain ends in a \
                 name that no longer exists, at or past that one. If the provider lets \
                 anyone register the missing name, they serve content on {host}.",
                chain.len()
            ),
            None => format!(
                "{host} points at {final_target}, and that name no longer exists. \
                 If the provider lets anyone register it, they serve content on {host}."
            ),
        };
        return Report {
            host,
            chain,
            verdict: Verdict::DanglingNxdomain,
            service: fp.map(|f| f.service),
            status: fp.map(|f| f.status),
            detail,
            delegation: None,
        };
    }

    // Signal 2: a known provider serving its unclaimed-host page. Requires the
    // CNAME match too; body-only matching false-positives on any page that
    // happens to quote the string.
    let page = match fp {
        Some(f) if !f.bodies.is_empty() => fetch(host.clone()).await,
        _ => None,
    };

    // A page read from the host shows that it is served. Without one, a chain with no known
    // end, or a last name nobody said is there, is not known to be fine.
    if page.is_none() && (walked != Walked::End || there == There::Unanswered) {
        return Report {
            verdict: Verdict::Unknown,
            service: None,
            status: None,
            detail: match walked {
                Walked::Limit => format!(
                    "{host} points at {final_target} through {} CNAMEs, the most that are \
                     followed, and that name is a CNAME too, so where the chain ends is \
                     not known.",
                    chain.len()
                ),
                Walked::End => format!(
                    "{host} points at {final_target}, and the resolver gave no answer when \
                     asked for the addresses of that name, so whether it is there is not known."
                ),
                _ => format!(
                    "{host} points at {final_target}, and the resolver gave no answer when \
                     asked for the CNAME of that name, so where the chain ends is not known."
                ),
            },
            delegation: None,
            host,
            chain,
        };
    }

    let Some(f) = fp else {
        return Report {
            host,
            chain,
            verdict: Verdict::Clean,
            service: None,
            status: None,
            detail: format!("Points at {final_target}, which resolves. No known takeover pattern."),
            delegation: None,
        };
    };

    if let Some(body) = page
        && let Some(hit) = f.bodies.iter().find(|b| body.contains(**b))
    {
        return Report {
            host: host.clone(),
            chain,
            verdict: Verdict::UnclaimedService,
            service: Some(f.service),
            status: Some(f.status),
            detail: match f.status {
                Status::Vulnerable => format!(
                    "{} is serving its \"not configured\" page for {host} (matched: {hit}). \
                     The resource was deleted but the DNS record still points at it.",
                    f.service
                ),
                Status::EdgeCase => format!(
                    "{} is serving its \"not configured\" page for {host} (matched: {hit}). \
                     {} requires domain verification before a host can be claimed, so this is a \
                     stale record to clean up rather than an open takeover.",
                    f.service, f.service
                ),
                Status::NotVulnerable => format!(
                    "{} is serving its \"not configured\" page for {host}. \
                     {} does not allow a stranger to claim the host, so this is untidy rather \
                     than dangerous.",
                    f.service, f.service
                ),
                Status::Unverified => format!(
                    "{} is serving its \"not configured\" page for {host} (matched: {hit}). \
                     Whether {} lets a stranger claim the host has not been checked; check it by \
                     hand.",
                    f.service, f.service
                ),
            },
            delegation: None,
        };
    }

    Report {
        host,
        chain,
        verdict: Verdict::Claimed,
        service: Some(f.service),
        status: Some(f.status),
        detail: format!("Points at {} and is being served normally.", f.service),
        delegation: None,
    }
}

/// Signal 3 for `host`, which the resolver answered SERVFAIL for: whether the name
/// servers it is delegated to refuse it, graded by who runs them and by whether every
/// one was heard from.
async fn delegated(resolver: &TokioResolver, probe: &Probe, host: String) -> Report {
    let clean = |detail: String, delegation: Option<Delegation>| Report {
        host: host.clone(),
        chain: Vec::new(),
        verdict: Verdict::Clean,
        service: None,
        status: None,
        detail,
        delegation,
    };
    let unknown = |detail: String, delegation: Option<Delegation>| Report {
        verdict: Verdict::Unknown,
        ..clean(detail, delegation)
    };
    let d = match crate::delegation::find(resolver, probe, &host).await {
        Ok(d) => d,
        Err(Unfound::NotDelegated(why)) => {
            return clean(
                format!("The resolver answered SERVFAIL for {host}, but {why}."),
                None,
            );
        }
        Err(Unfound::Unknown(why)) => {
            return unknown(
                format!(
                    "The resolver answered SERVFAIL for {host}, and its delegation could not \
                     be checked: {why}."
                ),
                None,
            );
        }
    };
    let quiet = d.quiet().count();
    // When none of them gave an answer at all, nothing is shown either way.
    if quiet > 0 && quiet == d.servers.len() {
        let said: Vec<String> = d
            .servers
            .iter()
            .map(|s| format!("{}: {}", s.name, s.said.text()))
            .collect();
        return unknown(
            format!(
                "The resolver answered SERVFAIL for {host}, and no name server of {} said \
                 anything about it ({}), so whether the delegation is left behind is not known.",
                d.zone,
                said.join("; ")
            ),
            Some(d),
        );
    }
    if !d.lame() {
        let why = match d.answered() {
            Some(s) => format!("{} answered {} for {}", s.name, s.said.text(), d.zone),
            None => format!("{} names no name server to ask", d.zone),
        };
        return clean(
            format!(
                "The resolver answered SERVFAIL for {host}, but {why}, so the delegation is \
                 not shown to be left behind."
            ),
            Some(d),
        );
    }

    let dns_host = dns_host_of_all(d.servers.iter().map(|s| s.name.as_str()));
    // A host that answers REFUSED for a zone it does not hold says so only with
    // REFUSED: a SERVFAIL can be a zone it holds and cannot serve, and a server that said
    // nothing may serve it, so either makes it a lead.
    let refused = d.servers.iter().all(|s| {
        matches!(
            s.said,
            Said::Code {
                code: ResponseCode::Refused,
                ..
            }
        )
    });
    let status = match dns_host {
        Some(h) if h.status == Status::Vulnerable && !refused => Status::Unverified,
        Some(h) => h.status,
        None => Status::Unverified,
    };
    let n = d.servers.len();
    let said = {
        let mut codes: Vec<String> = d
            .servers
            .iter()
            .filter(|s| s.said.refuses())
            .map(|s| s.said.text())
            .collect();
        codes.sort();
        codes.dedup();
        codes.join(" or ")
    };
    let (zone, parent) = (&d.zone, &d.parent);
    let at = match dns_host {
        Some(h) => format!("{n} {} name servers", h.service),
        None => {
            let names: Vec<&str> = d.servers.iter().map(|s| s.name.as_str()).collect();
            format!("{n} name servers ({})", names.join(", "))
        }
    };
    let answers = match quiet {
        0 => format!("every one answered {said} for it"),
        q => format!("{} answered {said} for it and {q} gave no answer", n - q),
    };
    let seen = format!(
        "{parent} delegates {zone} to {at}, and asked directly, {answers}, while the resolver \
         answered SERVFAIL for {host}."
    );
    let detail = match (status, dns_host) {
        _ if quiet > 0 => format!(
            "{seen} A name server that gave no answer may still serve the zone, so it is not \
             shown to be left behind; check it by hand before calling it a takeover."
        ),
        (Status::Vulnerable, Some(h)) => format!(
            "{seen} The zone was deleted at {} and the delegation left behind. Anyone can \
             create a hosted zone for {zone} in their own account, and one given any of these \
             name servers answers for {zone} and every name under it, {host} included.",
            h.service
        ),
        (_, Some(h)) if h.status == Status::Vulnerable => format!(
            "{seen} {} answers REFUSED for a zone it does not hold, and not every one of \
             these did, so the zone is not shown to be deleted there; check it by hand \
             before calling it a takeover.",
            h.service
        ),
        (_, Some(h)) => format!(
            "{seen} The zone is not served there any more. Whether {} lets a stranger create \
             {zone} again on these name servers has not been checked; check it by hand before \
             calling it a takeover.",
            h.service
        ),
        (_, None) => format!(
            "{seen} The zone is not served there any more. Whether whoever runs these name \
             servers lets a stranger create {zone} on them has not been checked; check it by \
             hand before calling it a takeover."
        ),
    };
    Report {
        host,
        chain: Vec::new(),
        verdict: Verdict::LameDelegation,
        service: dns_host.map(|h| h.service),
        status: Some(status),
        detail,
        delegation: Some(d),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::lab::Rec;

    #[test]
    fn cname_suffix_match_is_boundary_aware() {
        // Exact host and a real subdomain both match.
        assert!(fingerprint_for("myapp.herokuapp.com").is_some());
        assert!(fingerprint_for("herokuapp.com").is_some());
        // A domain that merely ENDS with the string must not match, or
        // `evilherokuapp.com` would be fingerprinted as Heroku.
        assert!(fingerprint_for("evilherokuapp.com").is_none());
        assert!(fingerprint_for("notgithub.io").is_none());
    }

    #[test]
    fn trailing_dot_and_case_are_normalised() {
        assert!(fingerprint_for("MyApp.HerokuApp.Com.").is_some());
    }

    #[test]
    fn every_fingerprint_is_usable() {
        for f in FINGERPRINTS {
            assert!(!f.service.is_empty(), "fingerprint with no service name");
            assert!(!f.cnames.is_empty(), "{}: no cname patterns", f.service);
            // A fingerprint with neither an NXDOMAIN expectation nor body
            // strings can never fire, so it is dead weight that reads as
            // coverage. Catch it here rather than in a silent no-op scan.
            assert!(
                f.nxdomain || !f.bodies.is_empty(),
                "{}: no nxdomain flag and no body strings, so it can never match",
                f.service
            );
            for c in f.cnames {
                assert!(
                    !c.starts_with('.'),
                    "{}: cname '{c}' should not start with a dot",
                    f.service
                );
                assert!(
                    !c.ends_with('.'),
                    "{}: cname '{c}' should not end with a dot",
                    f.service
                );
            }
        }
    }

    #[test]
    fn severity_grades_by_claimability_not_just_match() {
        let base = Report {
            host: "x.example.com".into(),
            chain: vec!["y.herokuapp.com".into()],
            verdict: Verdict::UnclaimedService,
            service: Some("Heroku"),
            status: Some(Status::Vulnerable),
            detail: String::new(),
            delegation: None,
        };
        assert_eq!(base.severity(), "high");

        let edge = Report {
            status: Some(Status::EdgeCase),
            ..base.clone()
        };
        assert_eq!(edge.severity(), "medium");

        // An NXDOMAIN dangle is high even with no provider identified: the
        // record pointing into nothing is itself the defect.
        let nx = Report {
            verdict: Verdict::DanglingNxdomain,
            service: None,
            status: None,
            ..base.clone()
        };
        assert_eq!(nx.severity(), "high");

        let clean = Report {
            verdict: Verdict::Clean,
            ..base.clone()
        };
        assert_eq!(clean.severity(), "info");
        assert!(!clean.is_finding());

        // A lame delegation is high only where anyone can create the zone again, and
        // never confirmed: claiming it still takes being given one of its servers.
        let lame = Report {
            verdict: Verdict::LameDelegation,
            service: Some("AWS Route 53"),
            ..base.clone()
        };
        assert_eq!(
            (lame.severity(), lame.confidence(), lame.is_finding()),
            ("high", "firm", true)
        );
        let lead = Report {
            status: Some(Status::Unverified),
            ..lame.clone()
        };
        assert_eq!(
            (lead.severity(), lead.confidence()),
            ("medium", "tentative")
        );
        assert_eq!(base.confidence(), "confirmed");
    }

    #[test]
    fn name_server_match_is_boundary_aware() {
        assert_eq!(
            dns_host_for("ns-1536.awsdns-00.co.uk").map(|h| h.service),
            Some("AWS Route 53")
        );
        assert_eq!(
            dns_host_for("NS1-01.Azure-DNS.com.").map(|h| h.service),
            Some("Azure DNS")
        );
        assert!(dns_host_for("dns1.evilnsone.net").is_none());
        assert!(dns_host_for("ns1.notawsdns.com").is_none());
        // Route 53 by its whole pattern, not by a label that starts like its pools.
        for n in [
            "ns1.awsdns-cache.example.net",
            "ns-1.awsdns-01.org.example.net",
            "ns-1.awsdns-1.org",
            "ns-x.awsdns-01.org",
            "awsdns-01.org",
        ] {
            assert!(dns_host_for(n).is_none(), "{n}");
        }
        for n in [
            "ns-0.awsdns-00.com",
            "NS-2047.awsdns-63.net.",
            "ns-512.awsdns-64.co.uk",
        ] {
            assert_eq!(
                dns_host_for(n).map(|h| h.service),
                Some("AWS Route 53"),
                "{n}"
            );
        }
        // Every one of them, or none: a delegation split across hosts is graded by
        // nobody's rules.
        assert_eq!(
            dns_host_of_all(["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"].into_iter())
                .map(|h| h.service),
            Some("AWS Route 53")
        );
        assert!(dns_host_of_all(["ns-1.awsdns-01.org", "ns1.dns.test"].into_iter()).is_none());
    }

    #[test]
    fn every_dns_host_is_usable() {
        for h in DNS_HOSTS {
            assert!(
                !h.suffixes.is_empty() || h.named.is_some(),
                "{}: nothing to match a name server by",
                h.service
            );
            for s in h.suffixes {
                assert!(
                    !s.starts_with('.') && !s.ends_with('.'),
                    "{}: {s}",
                    h.service
                );
            }
        }
    }

    /// The report on `host` from a resolver that holds `zone`.
    async fn report(zone: &[(&str, Rec)], host: &str) -> Report {
        let lab = crate::delegation::lab::Lab::with_zone(zone).await;
        check(&lab.resolver(), &lab.probe(), host, |_| async { None }).await
    }

    /// `c0.corp.test` to `c<n>.corp.test`, each a CNAME to the next but the last, which
    /// does not exist.
    fn chain_of(n: usize) -> Vec<(&'static str, Rec)> {
        let name = |i: usize| -> &'static str { format!("c{i}.corp.test").leak() };
        (0..n).map(|i| (name(i), Rec::Cname(name(i + 1)))).collect()
    }

    /// The missing name is said to be the last one followed only when the chain was
    /// walked to its end.
    #[tokio::test]
    async fn a_dangling_chain_past_the_hop_limit_does_not_name_the_missing_name() {
        let r = report(&chain_of(MAX_HOPS), "c0.corp.test").await;
        assert_eq!(r.verdict, Verdict::DanglingNxdomain, "{}", r.detail);
        assert_eq!(r.chain.len(), MAX_HOPS);
        assert!(
            r.detail
                .contains("points at c8.corp.test, and that name no longer exists"),
            "{}",
            r.detail
        );

        let r = report(&chain_of(MAX_HOPS + 1), "c0.corp.test").await;
        assert_eq!(r.verdict, Verdict::DanglingNxdomain, "{}", r.detail);
        assert_eq!(r.chain.len(), MAX_HOPS);
        assert!(r.detail.contains("at or past that one"), "{}", r.detail);
        assert!(
            !r.detail.contains("and that name no longer exists"),
            "{}",
            r.detail
        );

        // Nor is the provider of the last name followed taken for the missing name's.
        let mut zone = chain_of(MAX_HOPS - 1);
        zone.push(("c7.corp.test", Rec::Cname("app.herokuapp.com")));
        zone.push(("app.herokuapp.com", Rec::Cname("gone.cdn.test")));
        let r = report(&zone, "c0.corp.test").await;
        assert_eq!(r.verdict, Verdict::DanglingNxdomain, "{}", r.detail);
        assert_eq!((r.service, r.status), (None, None), "{}", r.detail);
    }

    /// A name with an underscore inside a label is checked like any other, as is a CNAME
    /// into one, or into one with a hyphen before a label.
    #[tokio::test]
    async fn a_name_with_an_underscore_inside_a_label_is_checked() {
        let zone = [
            ("my_app.corp.test", Rec::Cname("gone.cdn.test")),
            ("www.corp.test", Rec::Cname("my_gone.cdn.test")),
            ("odd.corp.test", Rec::Cname("-gone.cdn.test")),
        ];
        for (host, target) in [
            ("odd.corp.test", "-gone.cdn.test"),
            ("my_app.corp.test", "gone.cdn.test"),
            ("www.corp.test", "my_gone.cdn.test"),
        ] {
            let r = report(&zone, host).await;
            assert_eq!(r.verdict, Verdict::DanglingNxdomain, "{host}: {}", r.detail);
            assert_eq!(r.chain, [target]);
        }
    }

    /// A name whose CNAMEs could not be followed to their end is not clean.
    #[tokio::test]
    async fn a_chain_with_no_known_end_is_unknown() {
        use hickory_resolver::proto::rr::RecordType::CNAME;
        let at = || Rec::A("203.0.113.7".parse().unwrap());
        let r = report(
            &[
                ("www.corp.test", at()),
                ("www.corp.test", Rec::Refused(CNAME)),
            ],
            "www.corp.test",
        )
        .await;
        assert_eq!(r.verdict, Verdict::Unknown, "{}", r.detail);
        assert!(!r.is_finding() && r.is_shown());

        let r = report(
            &[
                ("www.corp.test", Rec::Cname("edge.cdn.test")),
                ("edge.cdn.test", at()),
                ("edge.cdn.test", Rec::Refused(CNAME)),
            ],
            "www.corp.test",
        )
        .await;
        assert_eq!(r.verdict, Verdict::Unknown, "{}", r.detail);
        assert_eq!(r.chain, ["edge.cdn.test"]);

        // The last name is there as far as its CNAME goes, and nobody said more of it.
        let no_address = |name: &'static str| {
            use hickory_resolver::proto::rr::RecordType::{A, AAAA};
            [
                ("www.corp.test", Rec::Cname(name)),
                (name, Rec::Refused(A)),
                (name, Rec::Refused(AAAA)),
                (name, Rec::Other),
            ]
        };
        // At no known provider, at one with no page to match, and at one with one.
        for name in [
            "edge.cdn.test",
            "foo.azurewebsites.net",
            "foo.herokuapp.com",
        ] {
            let r = report(&no_address(name), "www.corp.test").await;
            assert_eq!(r.verdict, Verdict::Unknown, "{name}: {}", r.detail);
            assert!(r.detail.contains("asked for the addresses"), "{}", r.detail);
            let mut cut = no_address(name).to_vec();
            cut.push((name, Rec::Refused(CNAME)));
            let r = report(&cut, "www.corp.test").await;
            assert_eq!(r.verdict, Verdict::Unknown, "{name}: {}", r.detail);
            assert!(r.detail.contains("asked for the CNAME"), "{}", r.detail);
        }
        // A page read from the host settles it all the same.
        let lab = crate::delegation::lab::Lab::with_zone(&no_address("foo.herokuapp.com")).await;
        let page = |_| async { Some("hello".to_string()) };
        let r = check(&lab.resolver(), &lab.probe(), "www.corp.test", page).await;
        assert_eq!(r.verdict, Verdict::Claimed, "{}", r.detail);

        let mut long = chain_of(MAX_HOPS + 1);
        long.push(("c9.corp.test", at()));
        let r = report(&long, "c0.corp.test").await;
        assert_eq!(r.verdict, Verdict::Unknown, "{}", r.detail);
        let mut whole = chain_of(MAX_HOPS);
        whole.push(("c8.corp.test", at()));
        let r = report(&whole, "c0.corp.test").await;
        assert_eq!(r.verdict, Verdict::Clean, "{}", r.detail);
    }

    mod delegated {
        use super::*;
        use crate::delegation::lab::{DELEGATED, Delegated, Lab};
        use hickory_resolver::proto::op::ResponseCode;

        const HOST: &str = "api.sea.corp.test";

        async fn no_fetch(_host: String) -> Option<String> {
            None
        }

        async fn checked(lab: &Lab) -> Report {
            check(&lab.resolver(), &lab.probe(), HOST, no_fetch).await
        }

        #[tokio::test]
        async fn a_name_delegated_to_route53_servers_that_refuse_it_is_claimable() {
            let lab = Lab::start(
                &[
                    "ns-1.awsdns-01.org",
                    "ns-2.awsdns-02.net",
                    "ns-3.awsdns-03.com",
                    "ns-4.awsdns-04.co.uk",
                ],
                Delegated::Answer(ResponseCode::Refused),
                true,
            )
            .await;
            let r = checked(&lab).await;
            assert_eq!(r.verdict, Verdict::LameDelegation, "{}", r.detail);
            assert_eq!(r.service, Some("AWS Route 53"));
            assert_eq!(r.status, Some(Status::Vulnerable));
            assert_eq!((r.severity(), r.confidence()), ("high", "firm"));
            assert_eq!(r.title(), "Dangling NS delegation to AWS Route 53");
            assert!(
                r.detail.contains("hosted zone for sea.corp.test"),
                "{}",
                r.detail
            );
            let d = r.delegation.as_ref().unwrap();
            assert_eq!(d.zone, DELEGATED);
            assert_eq!(d.servers.len(), 4);
            let evidence = r.evidence().unwrap();
            assert!(
                evidence.contains("resolver: SERVFAIL for api.sea.corp.test"),
                "{evidence}"
            );
            assert!(
                evidence.contains(
                    "ns-4.awsdns-04.co.uk (127.0.0.1), asked for sea.corp.test SOA: REFUSED"
                ),
                "{evidence}"
            );
        }

        #[tokio::test]
        async fn a_lame_delegation_anywhere_else_is_a_lead_to_check_by_hand() {
            for (ns, service) in [
                (
                    ["ns1-01.azure-dns.com", "ns2-01.azure-dns.net"],
                    Some("Azure DNS"),
                ),
                (["ns1.dns.test", "ns2.dns.test"], None),
            ] {
                let lab = Lab::start(&ns, Delegated::Answer(ResponseCode::ServFail), true).await;
                let r = checked(&lab).await;
                assert_eq!(r.verdict, Verdict::LameDelegation, "{}", r.detail);
                assert_eq!(r.service, service);
                assert_eq!(r.status, Some(Status::Unverified));
                assert_eq!((r.severity(), r.confidence()), ("medium", "tentative"));
                assert!(r.detail.contains("check it by hand"), "{}", r.detail);
                assert!(r.detail.contains("SERVFAIL"), "{}", r.detail);
            }
        }

        /// Route 53 servers that answer SERVFAIL rather than REFUSED are a lead, not a
        /// zone shown to be deleted.
        #[tokio::test]
        async fn route53_servers_that_answer_servfail_are_a_lead() {
            let lab = Lab::start(
                &["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"],
                Delegated::Answer(ResponseCode::ServFail),
                true,
            )
            .await;
            let r = checked(&lab).await;
            assert_eq!(r.verdict, Verdict::LameDelegation, "{}", r.detail);
            assert_eq!(r.service, Some("AWS Route 53"));
            assert_eq!(r.status, Some(Status::Unverified));
            assert_eq!((r.severity(), r.confidence()), ("medium", "tentative"));
            assert!(r.detail.contains("check it by hand"), "{}", r.detail);
            assert!(!r.detail.contains("Anyone can create"), "{}", r.detail);
        }

        /// One silent server among servers that refuse does not hide the delegation, and
        /// does not let it be graded as if every one had refused.
        #[tokio::test]
        async fn a_silent_server_among_refusing_ones_makes_a_lead() {
            let lab = Lab::start(
                &[
                    "ns-1.awsdns-01.org",
                    "ns-2.awsdns-02.net",
                    "ns-3.awsdns-03.com",
                    "ns-4.awsdns-04.co.uk",
                ],
                Delegated::FirstSilent(ResponseCode::Refused),
                true,
            )
            .await;
            let r = checked(&lab).await;
            assert_eq!(r.verdict, Verdict::LameDelegation, "{}", r.detail);
            assert_eq!(r.status, Some(Status::Unverified));
            assert_eq!((r.severity(), r.confidence()), ("medium", "tentative"));
            assert!(
                r.detail
                    .contains("3 answered REFUSED for it and 1 gave no answer"),
                "{}",
                r.detail
            );
            assert!(r.detail.contains("check it by hand"), "{}", r.detail);
            let evidence = r.evidence().unwrap();
            for line in [
                "ns-1.awsdns-01.org (127.0.0.1), asked for sea.corp.test SOA: no answer",
                "ns-4.awsdns-04.co.uk (127.0.0.1), asked for sea.corp.test SOA: REFUSED",
            ] {
                assert!(evidence.contains(line), "{evidence}");
            }

            // One that answers after the silent one shows the delegation works.
            let lab = Lab::start(
                &["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"],
                Delegated::FirstSilent(ResponseCode::NoError),
                true,
            )
            .await;
            let r = checked(&lab).await;
            assert_eq!(r.verdict, Verdict::Clean, "{}", r.detail);
            assert!(r.detail.contains("ns-2.awsdns-02.net"), "{}", r.detail);
        }

        #[tokio::test]
        async fn a_servfail_whose_name_servers_answer_is_not_a_finding() {
            let lab = Lab::start(&["ns-1.awsdns-01.org"], Delegated::Serve, true).await;
            let r = checked(&lab).await;
            assert_eq!(r.verdict, Verdict::Clean, "{}", r.detail);
            assert!(!r.is_finding());
            assert!(r.detail.contains("NOERROR"), "{}", r.detail);
        }

        /// A delegation nobody answered about is unknown, never clean: whether the
        /// parent's name servers could not be asked or the delegated ones were silent.
        #[tokio::test]
        async fn a_delegation_nobody_answered_about_is_unknown() {
            let lab = Lab::start(&["ns-1.awsdns-01.org"], Delegated::Silent, true).await;
            let r = checked(&lab).await;
            assert_eq!(r.verdict, Verdict::Unknown, "{}", r.detail);
            assert!(!r.is_finding());
            assert!(r.detail.contains("no answer"), "{}", r.detail);

            let lab = Lab::start(
                &["ns-1.awsdns-01.org"],
                Delegated::Answer(ResponseCode::Refused),
                true,
            )
            .await;
            let refusing_internal = Probe::new(
                lab.port,
                std::time::Duration::from_millis(300),
                transport::Egress::Direct,
                true,
            );
            let r = check(&lab.resolver(), &refusing_internal, HOST, no_fetch).await;
            assert_eq!(r.verdict, Verdict::Unknown, "{}", r.detail);
            assert!(r.detail.contains("could not be checked"), "{}", r.detail);
        }

        /// A parent name server that refuses does not end the check: the next one is
        /// asked, and the delegation it gives is graded.
        #[tokio::test]
        async fn a_parent_that_refuses_does_not_make_a_name_clean() {
            let lab = Lab::with_refusing_parent(
                &["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"],
                Delegated::Answer(ResponseCode::Refused),
            )
            .await;
            let r = checked(&lab).await;
            assert_eq!(r.verdict, Verdict::LameDelegation, "{}", r.detail);
            assert_eq!(r.severity(), "high", "{}", r.detail);
        }

        /// The name servers are asked only about a name the resolver fails on.
        #[tokio::test]
        async fn a_name_the_resolver_answers_is_not_asked_of_its_name_servers() {
            let lab = Lab::start(
                &["ns-1.awsdns-01.org"],
                Delegated::Answer(ResponseCode::Refused),
                false,
            )
            .await;
            let r = checked(&lab).await;
            assert_eq!(r.verdict, Verdict::Clean, "{}", r.detail);
            assert!(r.delegation.is_none());
            assert!(lab.asked().is_empty(), "{:?}", lab.asked());
        }
    }
}
