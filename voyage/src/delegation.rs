//! Lame delegations: a name its parent zone delegates to name servers that will not
//! answer for it.
//!
//! A zone deleted at its DNS host leaves its NS records behind in the parent zone.
//! Resolvers then answer SERVFAIL for every name under it, which reads like an outage
//! and is easy to leave alone, but whoever creates the zone again on one of those name
//! servers answers for every one of those names. How much that is worth depends on the
//! DNS host, which `takeover` grades; this module only finds the delegation and says
//! what its name servers answered.
//!
//! A resolver cannot show the delegation, since it gives up at the servers that
//! refuse. So the check asks the zone above the name directly, with recursion off, for
//! its referral, and then asks each name server the referral names for the delegated
//! zone's SOA. Every query goes over TCP, which a name server has to answer on, so it
//! goes out through the op's egress as a zone transfer does: a proxied node's queries
//! come from the proxy, and with `block_internal` none goes to a private or reserved
//! address. Each query has a timeout and is sent once more when nothing came back.
//! What a delegation's servers said is kept for the run, so the names under one
//! delegation ask its servers once between them. The first server is asked alone, since
//! one that answers is enough to show the delegation works. When it refuses or says
//! nothing the rest are asked, all at once, so that a server that is down hides neither
//! an answer nor a refusal, and several that are down cost one wait between them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{IntoName, Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OnceCell;

use crate::libs::dns::{Asked, written};

/// The most labels the check climbs from a name looking for the zone above it.
const MAX_CLIMB: usize = 8;
/// The most of the parent zone's name servers asked for the referral.
const PARENT_SERVERS: usize = 2;
/// The most delegated name servers asked. A delegation names two to six as a rule.
const MAX_SERVERS: usize = 8;
/// How many times a query that got no answer is sent, in all.
const SENDS: usize = 2;

/// What one name server said when it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// An answer with this code. `authoritative` is its AA bit.
    Code {
        code: ResponseCode,
        authoritative: bool,
    },
    /// Nothing came back in time, after the query was sent again.
    Nothing,
    /// The connection could not be made, the address is not one the op may reach, or
    /// what came back was not an answer to the query.
    Unreachable(String),
    /// The name server's own name has no address.
    NoAddress,
}

impl Said {
    /// A server that will not answer for the zone: what a lame delegation is made of.
    pub fn refuses(&self) -> bool {
        matches!(
            self,
            Said::Code {
                code: ResponseCode::Refused | ResponseCode::ServFail,
                ..
            }
        )
    }

    /// An answer that is not a refusal.
    pub fn answers(&self) -> bool {
        matches!(self, Said::Code { .. }) && !self.refuses()
    }

    pub fn text(&self) -> String {
        match self {
            Said::Code {
                code: ResponseCode::NoError,
                authoritative: true,
            } => "NOERROR, authoritative".to_string(),
            Said::Code { code, .. } => code_text(*code),
            Said::Nothing => "no answer".to_string(),
            Said::Unreachable(why) => format!("not reached ({why})"),
            Said::NoAddress => "no address".to_string(),
        }
    }
}

/// A response code as `dig` prints it.
fn code_text(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR",
        ResponseCode::FormErr => "FORMERR",
        ResponseCode::ServFail => "SERVFAIL",
        ResponseCode::NXDomain => "NXDOMAIN",
        ResponseCode::NotImp => "NOTIMP",
        ResponseCode::Refused => "REFUSED",
        other => return format!("RCODE {}", u16::from(other)),
    }
    .to_string()
}

/// One delegated name server, the address it was asked at, and what it said.
#[derive(Debug, Clone)]
pub struct NsAnswer {
    pub name: String,
    pub addr: Option<IpAddr>,
    pub said: Said,
}

/// A delegation as the check found it.
#[derive(Debug, Clone)]
pub struct Delegation {
    /// The name the NS records are for: the host, or the closest name above it.
    pub zone: String,
    /// The zone they are in.
    pub parent: String,
    /// The parent's name server that gave the referral, with the address asked.
    pub referred_by: String,
    /// What each delegated name server said about `zone`, in the referral's order: the
    /// first alone when it answered, and all of them otherwise.
    pub servers: Vec<NsAnswer>,
}

impl Delegation {
    /// The first name server that answered for the zone rather than refusing it.
    pub fn answered(&self) -> Option<&NsAnswer> {
        self.servers.iter().find(|s| s.said.answers())
    }

    /// The name servers that gave no answer at all.
    pub fn quiet(&self) -> impl Iterator<Item = &NsAnswer> {
        self.servers
            .iter()
            .filter(|s| !matches!(s.said, Said::Code { .. }))
    }

    /// At least one name server refuses the zone, and none answers for it.
    pub fn lame(&self) -> bool {
        self.answered().is_none() && self.servers.iter().any(|s| s.said.refuses())
    }
}

/// How the name servers are reached, and what they said so far in this run.
pub struct Probe {
    port: u16,
    timeout: Duration,
    egress: transport::Egress,
    block_internal: bool,
    asked: Mutex<HashMap<String, Arc<OnceCell<Vec<NsAnswer>>>>>,
}

impl Probe {
    /// Name servers asked on `port` (53, except in a lab or on a split horizon), each
    /// query given `timeout`, out through `egress`, and with `block_internal` never at a
    /// private or reserved address.
    pub fn new(
        port: u16,
        timeout: Duration,
        egress: transport::Egress,
        block_internal: bool,
    ) -> Probe {
        Probe {
            port,
            timeout,
            egress,
            block_internal,
            asked: Mutex::new(HashMap::new()),
        }
    }

    /// Ask the name server at `addr` for `name`'s `rtype` records, recursion off. A
    /// query nothing came back for is sent once more; anything else is final.
    async fn ask(&self, addr: IpAddr, name: &Name, rtype: RecordType) -> Result<Message, Said> {
        let mut last = Said::Nothing;
        for _ in 0..SENDS {
            match tokio::time::timeout(self.timeout, self.once(addr, name, rtype)).await {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(said @ Said::Unreachable(_))) => return Err(said),
                Ok(Err(said)) => last = said,
                Err(_) => last = Said::Nothing,
            }
        }
        Err(last)
    }

    async fn once(&self, addr: IpAddr, name: &Name, rtype: RecordType) -> Result<Message, Said> {
        // Never a cloud metadata address, private addresses allowed or not: a glue
        // record or a name server's name can point anywhere.
        if transport::guard::is_metadata(&addr) {
            return Err(Said::Unreachable(
                "a cloud metadata address, which is never asked".to_string(),
            ));
        }
        let mut query = Message::query();
        query.add_query(Query::query(name.clone(), rtype));
        let id = query.metadata.id;
        let bytes = query
            .to_vec()
            .map_err(|e| Said::Unreachable(format!("the query did not encode: {e}")))?;
        let mut conn = transport::dial(
            &self.egress,
            &addr.to_string(),
            self.port,
            self.block_internal,
            self.timeout,
            None,
        )
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::TimedOut => Said::Nothing,
            _ => Said::Unreachable(e.to_string()),
        })?;
        // DNS over TCP frames each message with a two-byte length.
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        conn.write_all(&framed).await.map_err(|_| Said::Nothing)?;
        let mut len = [0u8; 2];
        conn.read_exact(&mut len).await.map_err(|_| Said::Nothing)?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        conn.read_exact(&mut buf).await.map_err(|_| Said::Nothing)?;
        let reply = Message::from_vec(&buf)
            .map_err(|_| Said::Unreachable("the answer did not parse".to_string()))?;
        if reply.metadata.id != id {
            return Err(Said::Unreachable(
                "the answer was to another query".to_string(),
            ));
        }
        Ok(reply)
    }

    /// What the delegated servers `named` say about `zone`, asked once in a run.
    async fn servers_of(
        &self,
        resolver: &TokioResolver,
        zone: &str,
        named: Vec<(String, Vec<IpAddr>)>,
    ) -> Vec<NsAnswer> {
        let cell = {
            let mut asked = self.asked.lock().unwrap_or_else(|p| p.into_inner());
            Arc::clone(asked.entry(zone.to_string()).or_default())
        };
        cell.get_or_init(|| self.ask_servers(resolver, zone, named))
            .await
            .clone()
    }

    async fn ask_servers(
        &self,
        resolver: &TokioResolver,
        zone: &str,
        named: Vec<(String, Vec<IpAddr>)>,
    ) -> Vec<NsAnswer> {
        let Ok(qname) = Asked(zone).into_name() else {
            return Vec::new();
        };
        let mut asking = named
            .into_iter()
            .map(|(name, glue)| self.ask_server(resolver, &qname, name, glue));
        let Some(first) = asking.next() else {
            return Vec::new();
        };
        let mut out = vec![first.await];
        if !out[0].said.answers() {
            out.extend(futures_util::future::join_all(asking).await);
        }
        out
    }

    /// What the name server `name` says about the zone `qname`, asked at an address of
    /// `glue`, or at the one the resolver gives when there is none.
    async fn ask_server(
        &self,
        resolver: &TokioResolver,
        qname: &Name,
        name: String,
        glue: Vec<IpAddr>,
    ) -> NsAnswer {
        let addr = match preferred(&glue) {
            Some(a) => Some(a),
            None => address(resolver, &name).await,
        };
        let said = match addr {
            None => Said::NoAddress,
            Some(a) => match self.ask(a, qname, RecordType::SOA).await {
                Ok(reply) => Said::Code {
                    code: reply.metadata.response_code,
                    authoritative: reply.metadata.authoritative,
                },
                Err(said) => said,
            },
        };
        NsAnswer { name, addr, said }
    }
}

/// Whether `e` is the resolver answering SERVFAIL, which is how a lame delegation
/// looks from outside it.
pub fn is_servfail(e: &NetError) -> bool {
    matches!(
        e,
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail))
    )
}

/// Why no delegation is shown for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfound {
    /// A name server of the zone above answers for the name itself, so nothing below
    /// that zone is delegated.
    NotDelegated(String),
    /// No name server could be asked, or none gave an answer to read, so whether the
    /// name is delegated is not known.
    Unknown(String),
}

/// The delegation `host` is under and what its name servers say, or why there is none
/// to show.
pub async fn find(
    resolver: &TokioResolver,
    probe: &Probe,
    host: &str,
) -> Result<Delegation, Unfound> {
    // As the name servers write it, to compare with the names they answer with.
    let host = &Asked(host)
        .into_name()
        .map(|n| plain(&n))
        .map_err(|_| Unfound::Unknown(format!("{host} is not a name to query")))?;
    let (parent, parent_ns) = zone_above(resolver, host).await.map_err(Unfound::Unknown)?;
    let r = referral(resolver, probe, &parent, &parent_ns, host).await?;
    let servers = probe.servers_of(resolver, &r.zone, r.named).await;
    Ok(Delegation {
        zone: r.zone,
        parent,
        referred_by: r.by,
        servers,
    })
}

/// A parent zone's answer for a name delegated below it.
struct Referral {
    /// The name server that gave it, with the address asked.
    by: String,
    /// The delegated zone.
    zone: String,
    /// The name servers it names, each with any addresses the answer carried for it.
    named: Vec<(String, Vec<IpAddr>)>,
}

/// A name as it is compared: as it is asked for, in lowercase.
fn plain(name: &Name) -> String {
    written(name).to_ascii_lowercase()
}

/// `name` is `zone` or a name under it.
fn under(name: &str, zone: &str) -> bool {
    name == zone || name.ends_with(&format!(".{zone}"))
}

/// An IPv4 address of `addrs` if it has one: more networks reach those.
fn preferred(addrs: &[IpAddr]) -> Option<IpAddr> {
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
}

async fn address(resolver: &TokioResolver, name: &str) -> Option<IpAddr> {
    let ips: Vec<IpAddr> = resolver.lookup_ip(Asked(name)).await.ok()?.iter().collect();
    preferred(&ips)
}

fn ns_names(records: &[Record]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in records {
        if let RData::NS(ns) = &r.data {
            let n = plain(&ns.0);
            if !n.is_empty() && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

/// The closest name above `host` that the resolver gives NS records for, with them. A
/// name that fails or has no records of its own is climbed past: the delegated zone
/// fails like every name under it, and the names between it and its parent are only
/// names.
async fn zone_above(resolver: &TokioResolver, host: &str) -> Result<(String, Vec<String>), String> {
    let mut name = host;
    for _ in 0..MAX_CLIMB {
        let Some((_, up)) = name.split_once('.') else {
            break;
        };
        name = up;
        if name.is_empty() {
            break;
        }
        match resolver.lookup(Asked(name), RecordType::NS).await {
            Ok(found) => {
                let ns = ns_names(found.answers());
                if !ns.is_empty() {
                    return Ok((name.to_string(), ns));
                }
            }
            Err(e) if is_servfail(&e) || e.is_no_records_found() => {}
            Err(e) => return Err(format!("the resolver did not answer for {name}: {e}")),
        }
    }
    Err(format!(
        "no zone above {host} has name servers the resolver could give"
    ))
}

/// Ask `parent`'s name servers where `host` is delegated. One that fails or answers
/// with an error is passed over for the next; only an answer that is authoritative for
/// `host` itself settles that nothing is delegated.
async fn referral(
    resolver: &TokioResolver,
    probe: &Probe,
    parent: &str,
    parent_ns: &[String],
    host: &str,
) -> Result<Referral, Unfound> {
    let qname = Asked(host)
        .into_name()
        .map_err(|_| Unfound::Unknown(format!("{host} is not a name to query")))?;
    let mut tried: Vec<String> = Vec::new();
    for ns in parent_ns.iter().take(PARENT_SERVERS) {
        let Some(addr) = address(resolver, ns).await else {
            tried.push(format!("{ns}: no address"));
            continue;
        };
        let by = format!("{ns} ({addr})");
        let reply = match probe.ask(addr, &qname, RecordType::NS).await {
            Ok(reply) => reply,
            Err(said) => {
                tried.push(format!("{by}: {}", said.text()));
                continue;
            }
        };
        let code = reply.metadata.response_code;
        if reply.metadata.authoritative {
            return Err(Unfound::NotDelegated(format!(
                "{by} answers {} for {host} itself, so nothing below {parent} is delegated",
                code_text(code)
            )));
        }
        if code != ResponseCode::NoError {
            tried.push(format!("{by}: {}", code_text(code)));
            continue;
        }
        // The deepest NS records between the parent and the host are the delegation.
        let mut cut: Option<String> = None;
        for r in reply.authorities.iter() {
            if !matches!(r.data, RData::NS(_)) {
                continue;
            }
            let owner = plain(&r.name);
            if owner != parent
                && under(&owner, parent)
                && under(host, &owner)
                && cut.as_ref().is_none_or(|c| owner.len() > c.len())
            {
                cut = Some(owner);
            }
        }
        let Some(zone) = cut else {
            tried.push(format!("{by}: no delegation for {host}"));
            continue;
        };
        let in_zone: Vec<Record> = reply
            .authorities
            .iter()
            .filter(|r| plain(&r.name) == zone)
            .cloned()
            .collect();
        let named = ns_names(&in_zone)
            .into_iter()
            .take(MAX_SERVERS)
            .map(|n| {
                let glue: Vec<IpAddr> = reply
                    .additionals
                    .iter()
                    .filter(|r| plain(&r.name) == n)
                    .filter_map(|r| match &r.data {
                        RData::A(a) => Some(IpAddr::V4(a.0)),
                        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                        _ => None,
                    })
                    .collect();
                (n, glue)
            })
            .collect();
        return Ok(Referral { by, zone, named });
    }
    Err(Unfound::Unknown(format!(
        "no name server of {parent} gave a referral: {}",
        tried.join("; ")
    )))
}

#[cfg(test)]
pub(crate) mod lab {
    //! A name server on loopback that plays every part a delegation check meets, on one
    //! port over UDP and TCP: the resolver, for a query that asks for recursion, and
    //! without it, the parent zone's server (asked for NS) and the delegated servers
    //! (asked for the delegated zone's SOA). Every name server name it is asked about
    //! is at 127.0.0.1, so they are all this one.

    use super::*;
    use hickory_resolver::proto::op::OpCode;
    use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME, NS, SOA};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) const PARENT: &str = "corp.test";
    pub(crate) const DELEGATED: &str = "sea.corp.test";
    const PARENT_NS: &str = "ns1.corp.test";
    /// A parent name server named before `PARENT_NS`, at 127.0.0.2, that answers
    /// every query REFUSED.
    const REFUSING_PARENT_NS: &str = "ns0.corp.test";
    const REFUSING_PARENT_AT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

    /// What the delegated name servers do when asked for the delegated zone.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Delegated {
        Answer(ResponseCode),
        Serve,
        Silent,
        /// The first server asked never answers, and the rest answer with this code.
        FirstSilent(ResponseCode),
    }

    #[derive(Clone)]
    struct Setup {
        ns: Vec<String>,
        delegated: Delegated,
        resolver_fails: bool,
        /// A CNAME the resolver gives, whose target is at 127.0.0.1.
        cname: Option<(String, String)>,
        /// Records the resolver holds, when it holds any (see [`Lab::with_zone`]).
        zone: Vec<(String, Rec)>,
        /// The address the referral gives as glue for every delegated name server.
        glue: Option<Ipv4Addr>,
        /// Whether the parent zone names `REFUSING_PARENT_NS` first.
        refusing_parent: bool,
    }

    /// A record the lab's resolver holds for a name.
    #[derive(Clone, Debug)]
    pub(crate) enum Rec {
        A(Ipv4Addr),
        Aaaa(Ipv6Addr),
        Cname(&'static str),
        Ns(&'static str),
        /// A record of another type: the name exists, with no address.
        Other,
        /// No answer ever comes to a query for the name's records of this type.
        Silent(RecordType),
        /// A query for the name's records of this type is answered REFUSED.
        Refused(RecordType),
        /// Each query for the name's records of this type gets the next of these, and
        /// the last of them from then on: an address, or REFUSED for none.
        Turns(RecordType, Arc<Turns>),
    }

    /// The answers of a [`Rec::Turns`], and how many queries took one.
    #[derive(Debug)]
    pub(crate) struct Turns {
        answers: Vec<Option<IpAddr>>,
        pub taken: AtomicUsize,
    }

    impl Turns {
        /// How many REFUSED in a row make one lookup fail, as the resolver asks again.
        pub(crate) const FAIL_A_LOOKUP: usize = 3;

        pub(crate) fn of(answers: Vec<Option<IpAddr>>) -> Arc<Self> {
            let taken = AtomicUsize::new(0);
            Arc::new(Self { answers, taken })
        }

        fn next(&self) -> Option<IpAddr> {
            let turn = self.taken.fetch_add(1, Ordering::Relaxed);
            self.answers[turn.min(self.answers.len() - 1)]
        }
    }

    pub(crate) struct Lab {
        pub port: u16,
        asked: Arc<Mutex<Vec<(String, RecordType)>>>,
    }

    impl Lab {
        /// `sea.corp.test` delegated to `ns`, whose servers do as `delegated` says; the
        /// resolver answers SERVFAIL for the names under it when `resolver_fails`, and
        /// that there are no records otherwise.
        pub(crate) async fn start(ns: &[&str], delegated: Delegated, resolver_fails: bool) -> Lab {
            Lab::serve(Setup {
                ns: ns.iter().map(|n| n.to_string()).collect(),
                delegated,
                resolver_fails,
                cname: None,
                zone: Vec::new(),
                glue: None,
                refusing_parent: false,
            })
            .await
        }

        /// The same, with the parent zone's first name server refusing every query.
        pub(crate) async fn with_refusing_parent(ns: &[&str], delegated: Delegated) -> Lab {
            Lab::serve(Setup {
                ns: ns.iter().map(|n| n.to_string()).collect(),
                delegated,
                resolver_fails: true,
                cname: None,
                zone: Vec::new(),
                glue: None,
                refusing_parent: true,
            })
            .await
        }

        /// The same, with the referral giving `glue` as every name server's address.
        pub(crate) async fn with_glue(ns: &[&str], glue: Ipv4Addr, delegated: Delegated) -> Lab {
            Lab::serve(Setup {
                ns: ns.iter().map(|n| n.to_string()).collect(),
                delegated,
                resolver_fails: true,
                cname: None,
                zone: Vec::new(),
                glue: Some(glue),
                refusing_parent: false,
            })
            .await
        }

        /// The same, with `from` a CNAME to `to` besides.
        pub(crate) async fn with_cname(from: &str, to: &str) -> Lab {
            Lab::serve(Setup {
                ns: vec!["ns1.dns.test".to_string()],
                delegated: Delegated::Serve,
                resolver_fails: false,
                cname: Some((from.to_string(), to.to_string())),
                zone: Vec::new(),
                glue: None,
                refusing_parent: false,
            })
            .await
        }

        /// A resolver that holds `zone`'s records and answers as a recursive one does,
        /// following a name's CNAMEs, with NXDOMAIN for a name it holds nothing for, unless a
        /// `*.` name it holds covers it, and
        /// SERVFAIL for the names under `sea.corp.test`.
        pub(crate) async fn with_zone(zone: &[(&str, Rec)]) -> Lab {
            Lab::serve(Setup {
                ns: vec!["ns1.dns.test".to_string()],
                delegated: Delegated::Serve,
                resolver_fails: true,
                cname: None,
                zone: zone
                    .iter()
                    .map(|(n, r)| (n.to_string(), r.clone()))
                    .collect(),
                glue: None,
                refusing_parent: false,
            })
            .await
        }

        async fn serve(setup: Setup) -> Lab {
            let asked = Arc::new(Mutex::new(Vec::new()));
            let (tcp, udp) = loop {
                let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = tcp.local_addr().unwrap().port();
                if let Ok(udp) = tokio::net::UdpSocket::bind(("127.0.0.1", port)).await {
                    break (tcp, udp);
                }
            };
            let port = tcp.local_addr().unwrap().port();
            if setup.refusing_parent {
                let refusing = tokio::net::TcpListener::bind((REFUSING_PARENT_AT, port))
                    .await
                    .unwrap();
                tokio::spawn(async move {
                    while let Ok((mut conn, _)) = refusing.accept().await {
                        tokio::spawn(async move {
                            let mut len = [0u8; 2];
                            if conn.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
                            if conn.read_exact(&mut msg).await.is_err() {
                                return;
                            }
                            let Ok(req) = Message::from_vec(&msg) else {
                                return;
                            };
                            let mut resp = Message::response(req.metadata.id, OpCode::Query);
                            for q in req.queries.iter() {
                                resp.add_query(q.clone());
                            }
                            resp.metadata.response_code = ResponseCode::Refused;
                            let out = resp.to_vec().unwrap();
                            let mut framed = (out.len() as u16).to_be_bytes().to_vec();
                            framed.extend_from_slice(&out);
                            let _ = conn.write_all(&framed).await;
                        });
                    }
                });
            }
            let (s, a) = (setup.clone(), Arc::clone(&asked));
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                    if let Some(out) = answer(&buf[..n], &s, &a) {
                        let _ = udp.send_to(&out, from).await;
                    }
                }
            });
            let a = Arc::clone(&asked);
            tokio::spawn(async move {
                while let Ok((mut conn, _)) = tcp.accept().await {
                    let (s, a) = (setup.clone(), Arc::clone(&a));
                    tokio::spawn(async move {
                        loop {
                            let mut len = [0u8; 2];
                            if conn.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
                            if conn.read_exact(&mut msg).await.is_err() {
                                return;
                            }
                            // A silent server keeps reading and never answers.
                            let Some(out) = answer(&msg, &s, &a) else {
                                continue;
                            };
                            let mut framed = (out.len() as u16).to_be_bytes().to_vec();
                            framed.extend_from_slice(&out);
                            if conn.write_all(&framed).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            });
            Lab { port, asked }
        }

        /// `127.0.0.1:<port>`, as a takeover op's `dns_server`.
        pub(crate) fn dns_server(&self) -> String {
            format!("127.0.0.1:{}", self.port)
        }

        /// Every query that came without recursion asked, as (name, type).
        pub(crate) fn asked(&self) -> Vec<(String, RecordType)> {
            self.asked.lock().unwrap().clone()
        }

        /// The resolver an op given `dns_server` builds.
        pub(crate) fn resolver(&self) -> TokioResolver {
            self.resolver_searching(&[])
        }

        /// The same with `search` as its search list, as a machine's own resolver
        /// configuration often has.
        pub(crate) fn resolver_searching(&self, search: &[&str]) -> TokioResolver {
            use hickory_resolver::config::{NameServerConfig, ResolverConfig};
            // Over TCP alone: a query over UDP is sent again when its answer is a third of a
            // second late, and takes one more of a `Turns` that the test counted on.
            let mut ns = NameServerConfig::tcp(IpAddr::V4(Ipv4Addr::LOCALHOST));
            for c in ns.connections.iter_mut() {
                c.port = self.port;
            }
            let search = search.iter().map(|d| name(d)).collect();
            let cfg = ResolverConfig::from_parts(None, search, vec![ns]);
            hickory_resolver::Resolver::builder_with_config(
                cfg,
                hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
            )
            .build()
            .unwrap()
        }

        /// A probe that asks this lab's name servers directly.
        pub(crate) fn probe(&self) -> Probe {
            Probe::new(
                self.port,
                Duration::from_millis(300),
                transport::Egress::Direct,
                false,
            )
        }
    }

    fn name(n: &str) -> Name {
        Asked(n).into_name().unwrap()
    }

    /// What a recursive resolver holding `zone` answers for `qname`'s `qtype` records.
    fn held(zone: &[(String, Rec)], qname: &str, qtype: RecordType, resp: &mut Message) {
        let mut current = qname.to_string();
        for _ in 0..8 {
            let at = |name: &str| -> Vec<&Rec> {
                let of = zone.iter().filter(|(n, _)| n == name);
                of.map(|(_, r)| r).collect()
            };
            let mut recs = at(&current);
            // A name that is not there gets the wildcard under the nearest one above it
            // that is, if that has one.
            let mut above = current.as_str();
            while recs.is_empty()
                && let Some((_, parent)) = above.split_once('.')
            {
                above = parent;
                if zone.iter().any(|(n, _)| under(n, parent)) {
                    recs = at(&format!("*.{parent}"));
                    break;
                }
            }
            if recs.is_empty() {
                resp.metadata.response_code = ResponseCode::NXDomain;
                return;
            }
            if let Some(Rec::Cname(to)) = recs.iter().find(|r| matches!(r, Rec::Cname(_))) {
                resp.add_answer(Record::from_rdata(
                    name(&current),
                    300,
                    RData::CNAME(CNAME(name(to))),
                ));
                if qtype == RecordType::CNAME {
                    return;
                }
                current = to.to_string();
                continue;
            }
            for r in recs {
                let data = match (r, qtype) {
                    (Rec::A(a), RecordType::A) => RData::A(A(*a)),
                    (Rec::Aaaa(a), RecordType::AAAA) => RData::AAAA(AAAA(*a)),
                    (Rec::Ns(n), RecordType::NS) => RData::NS(NS(name(n))),
                    (Rec::Turns(of, turns), _) if *of == qtype => match turns.next() {
                        Some(IpAddr::V4(a)) => RData::A(A(a)),
                        Some(IpAddr::V6(a)) => RData::AAAA(AAAA(a)),
                        None => {
                            resp.metadata.response_code = ResponseCode::Refused;
                            return;
                        }
                    },
                    _ => continue,
                };
                resp.add_answer(Record::from_rdata(name(&current), 300, data));
            }
            return;
        }
    }

    fn answer(
        bytes: &[u8],
        setup: &Setup,
        asked: &Mutex<Vec<(String, RecordType)>>,
    ) -> Option<Vec<u8>> {
        let req = Message::from_vec(bytes).ok()?;
        let q = req.queries.first()?.clone();
        let qname = plain(q.name());
        let qtype = q.query_type();
        let mut resp = Message::response(req.metadata.id, OpCode::Query);
        resp.add_query(q.clone());
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        let is_ns = qname == PARENT_NS || qname == REFUSING_PARENT_NS || setup.ns.contains(&qname);
        if req.metadata.recursion_desired {
            resp.metadata.recursion_available = true;
            if setup
                .zone
                .iter()
                .any(|(n, r)| *n == qname && matches!(r, Rec::Silent(t) if *t == qtype))
            {
                return None;
            }
            if setup
                .zone
                .iter()
                .any(|(n, r)| *n == qname && matches!(r, Rec::Refused(t) if *t == qtype))
            {
                resp.metadata.response_code = ResponseCode::Refused;
                return resp.to_vec().ok();
            }
            if !setup.zone.is_empty() && !under(&qname, DELEGATED) {
                held(&setup.zone, &qname, qtype, &mut resp);
                return resp.to_vec().ok();
            }
            if let Some((from, to)) = &setup.cname
                && (qname == *from || qname == *to)
            {
                if qname == *from && qtype == RecordType::CNAME {
                    resp.add_answer(Record::from_rdata(
                        name(from),
                        300,
                        RData::CNAME(CNAME(name(to))),
                    ));
                } else if qname == *to && qtype == RecordType::A {
                    resp.add_answer(Record::from_rdata(
                        name(to),
                        300,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
            } else if under(&qname, DELEGATED) {
                if setup.resolver_fails {
                    resp.metadata.response_code = ResponseCode::ServFail;
                }
            } else if qname == PARENT && qtype == RecordType::NS {
                if setup.refusing_parent {
                    resp.add_answer(Record::from_rdata(
                        name(PARENT),
                        300,
                        RData::NS(NS(name(REFUSING_PARENT_NS))),
                    ));
                }
                resp.add_answer(Record::from_rdata(
                    name(PARENT),
                    300,
                    RData::NS(NS(name(PARENT_NS))),
                ));
            } else if is_ns && qtype == RecordType::A {
                let at = if qname == REFUSING_PARENT_NS {
                    REFUSING_PARENT_AT
                } else {
                    Ipv4Addr::LOCALHOST
                };
                resp.add_answer(Record::from_rdata(q.name().clone(), 300, RData::A(A(at))));
            } else if !is_ns {
                resp.metadata.response_code = ResponseCode::NXDomain;
            }
            return resp.to_vec().ok();
        }
        asked.lock().unwrap().push((qname.clone(), qtype));
        if qtype == RecordType::NS && under(&qname, DELEGATED) {
            // The parent's referral: not authoritative, the delegation in authority.
            for n in &setup.ns {
                resp.add_authority(Record::from_rdata(
                    name(DELEGATED),
                    300,
                    RData::NS(NS(name(n))),
                ));
                if let Some(glue) = setup.glue {
                    resp.add_additional(Record::from_rdata(name(n), 300, RData::A(A(glue))));
                }
            }
        } else if qtype == RecordType::SOA && qname == DELEGATED {
            match setup.delegated {
                Delegated::Silent => return None,
                Delegated::FirstSilent(code) => {
                    // The first server is asked alone, `SENDS` times, before any other.
                    let soa = (qname, qtype);
                    if asked.lock().unwrap().iter().filter(|q| **q == soa).count() <= SENDS {
                        return None;
                    }
                    resp.metadata.response_code = code;
                }
                Delegated::Answer(code) => resp.metadata.response_code = code,
                Delegated::Serve => {
                    resp.metadata.authoritative = true;
                    resp.add_answer(Record::from_rdata(
                        name(DELEGATED),
                        300,
                        RData::SOA(SOA::new(
                            name(&setup.ns[0]),
                            name("hostmaster.sea.corp.test"),
                            1,
                            7200,
                            900,
                            1209600,
                            86400,
                        )),
                    ));
                }
            }
        } else {
            resp.metadata.response_code = ResponseCode::Refused;
        }
        resp.to_vec().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::lab::{DELEGATED, Delegated, Lab, PARENT, Rec};
    use super::*;

    const HOST: &str = "api.sea.corp.test";

    fn soa_asked(lab: &Lab) -> usize {
        lab.asked()
            .iter()
            .filter(|(n, t)| n == DELEGATED && *t == RecordType::SOA)
            .count()
    }

    #[tokio::test]
    async fn the_referral_names_the_delegated_zone_and_every_server_is_asked() {
        let lab = Lab::start(
            &["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"],
            Delegated::Answer(ResponseCode::Refused),
            true,
        )
        .await;
        let d = find(&lab.resolver(), &lab.probe(), HOST).await.unwrap();
        assert_eq!(d.zone, DELEGATED);
        assert_eq!(d.parent, PARENT);
        assert!(d.referred_by.starts_with("ns1.corp.test"), "{d:?}");
        let names: Vec<&str> = d.servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"]);
        assert!(d.lame(), "{d:?}");
        assert_eq!(d.servers[0].said.text(), "REFUSED");
    }

    #[tokio::test]
    async fn a_server_that_answers_settles_it_and_the_rest_are_not_asked() {
        let lab = Lab::start(
            &["ns1.dns.test", "ns2.dns.test", "ns3.dns.test"],
            Delegated::Serve,
            true,
        )
        .await;
        let d = find(&lab.resolver(), &lab.probe(), HOST).await.unwrap();
        assert!(!d.lame(), "{d:?}");
        assert_eq!(d.servers.len(), 1, "{d:?}");
        assert_eq!(soa_asked(&lab), 1);
    }

    /// A host, a zone and a name server with an underscore inside a label are each asked
    /// about like any other.
    #[tokio::test]
    async fn names_with_an_underscore_inside_a_label_are_asked_about() {
        let lab = Lab::start(&["ns1.dns.test"], Delegated::Serve, true).await;
        // However it is spelled, as it is compared with the names the servers answer with.
        for host in ["my_app.sea.corp.test", "My_App.Sea.Corp.Test."] {
            let d = find(&lab.resolver(), &lab.probe(), host).await;
            assert_eq!(d.expect(host).zone, DELEGATED);
        }

        let at = "127.0.0.1".parse().unwrap();
        let lab = Lab::with_zone(&[
            ("my_zone.test", Rec::Ns("my_ns.corp.test")),
            ("my_ns.corp.test", Rec::A(at)),
        ])
        .await;
        let resolver = lab.resolver();
        assert_eq!(
            zone_above(&resolver, "www.my_zone.test").await,
            Ok(("my_zone.test".into(), vec!["my_ns.corp.test".into()]))
        );
        let named = vec![("my_ns.corp.test".to_string(), vec![])];
        let said = lab
            .probe()
            .servers_of(&resolver, "my_zone.test", named)
            .await;
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].addr, Some(IpAddr::V4(at)));
        assert_eq!(lab.asked(), [("my_zone.test".into(), RecordType::SOA)]);
    }

    /// A server that never answers is asked twice and then left: no answer is not a
    /// refusal, so a delegation whose servers are all silent is not called lame.
    #[tokio::test]
    async fn a_silent_server_is_asked_once_more_and_is_not_a_refusal() {
        let lab = Lab::start(&["ns1.dns.test", "ns2.dns.test"], Delegated::Silent, true).await;
        let started = std::time::Instant::now();
        let d = find(&lab.resolver(), &lab.probe(), HOST).await.unwrap();
        assert!(!d.lame(), "{d:?}");
        let said: Vec<&Said> = d.servers.iter().map(|s| &s.said).collect();
        assert_eq!(said, [&Said::Nothing, &Said::Nothing]);
        assert_eq!(soa_asked(&lab), 2 * SENDS, "{:?}", lab.asked());
        // Two sends of 300 ms each a server, and nothing else waited on.
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// A first server that never answers does not end the asking: the others are asked,
    /// and what they say settles it either way. They are asked at once, so seven more
    /// that are silent cost one server's wait and not seven.
    #[tokio::test]
    async fn the_servers_after_a_silent_one_are_asked_at_once() {
        let ns: Vec<String> = (1..=MAX_SERVERS)
            .map(|n| format!("ns{n}.dns.test"))
            .collect();
        let ns: Vec<&str> = ns.iter().map(String::as_str).collect();

        let lab = Lab::start(&ns, Delegated::FirstSilent(ResponseCode::Refused), true).await;
        let d = find(&lab.resolver(), &lab.probe(), HOST).await.unwrap();
        let names: Vec<&str> = d.servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ns);
        assert_eq!(d.quiet().map(|s| &s.name).collect::<Vec<_>>(), [ns[0]]);
        assert!(d.lame(), "{d:?}");

        let lab = Lab::start(&ns, Delegated::FirstSilent(ResponseCode::NoError), true).await;
        let d = find(&lab.resolver(), &lab.probe(), HOST).await.unwrap();
        assert_eq!(d.answered().map(|s| s.name.as_str()), Some(ns[1]), "{d:?}");
        assert!(!d.lame(), "{d:?}");

        let lab = Lab::start(&ns, Delegated::Silent, true).await;
        let started = std::time::Instant::now();
        let d = find(&lab.resolver(), &lab.probe(), HOST).await.unwrap();
        assert_eq!(d.quiet().count(), MAX_SERVERS, "{d:?}");
        assert!(!d.lame(), "{d:?}");
        // One after another they take 300 ms a send, 4.8 s in all.
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn the_servers_of_one_delegation_are_asked_once_for_every_name_under_it() {
        let lab = Lab::start(
            &["ns1.dns.test", "ns2.dns.test"],
            Delegated::Answer(ResponseCode::ServFail),
            true,
        )
        .await;
        let (resolver, probe) = (lab.resolver(), lab.probe());
        for host in [HOST, "www.sea.corp.test", DELEGATED] {
            let d = find(&resolver, &probe, host).await.unwrap();
            assert_eq!(d.zone, DELEGATED, "{host}");
            assert!(d.lame(), "{host}: {d:?}");
        }
        assert_eq!(soa_asked(&lab), 2, "{:?}", lab.asked());
    }

    /// A parent name server that refuses is passed over for the next one, which gives
    /// the referral.
    #[tokio::test]
    async fn a_parent_that_refuses_is_passed_over_for_the_next() {
        let lab = Lab::with_refusing_parent(
            &["ns1.dns.test", "ns2.dns.test"],
            Delegated::Answer(ResponseCode::Refused),
        )
        .await;
        let d = find(&lab.resolver(), &lab.probe(), HOST).await.unwrap();
        assert_eq!(d.zone, DELEGATED);
        assert!(d.referred_by.starts_with("ns1.corp.test"), "{d:?}");
        assert!(d.lame(), "{d:?}");
    }

    /// With `block_internal`, a name server at a loopback address is not asked.
    #[tokio::test]
    async fn an_internal_name_server_is_not_asked_when_internal_addresses_are_refused() {
        let lab = Lab::start(
            &["ns1.dns.test"],
            Delegated::Answer(ResponseCode::Refused),
            true,
        )
        .await;
        let probe = Probe::new(
            lab.port,
            Duration::from_millis(300),
            transport::Egress::Direct,
            true,
        );
        let got = find(&lab.resolver(), &probe, HOST).await;
        assert!(matches!(got, Err(Unfound::Unknown(_))), "{got:?}");
        assert!(lab.asked().is_empty(), "{:?}", lab.asked());
    }

    /// A cloud metadata address is never asked, even with private addresses allowed,
    /// and even when the referral gives it as glue. The probe goes through a proxy that
    /// records where it was asked to go and joins it to loopback, so nothing leaves the
    /// machine either way.
    #[tokio::test]
    async fn a_metadata_address_is_never_asked() {
        use cfx_tunnel::recorder::{Recorder, to_loopback};
        let metadata = std::net::Ipv4Addr::new(169, 254, 169, 254);
        let lab = Lab::with_glue(
            &["ns1.dns.test", "ns2.dns.test"],
            metadata,
            Delegated::Answer(ResponseCode::Refused),
        )
        .await;
        let proxy = Recorder::start(to_loopback).await;
        let probe = Probe::new(
            lab.port,
            Duration::from_millis(300),
            transport::Egress::Proxy(proxy.url()),
            false,
        );
        let d = find(&lab.resolver(), &probe, HOST).await.unwrap();
        let seen = format!("{:?}", proxy.seen());
        assert!(!seen.contains("169.254.169.254"), "{seen}");
        assert!(!d.lame(), "{d:?}");
        assert!(
            d.servers[0].said.text().contains("metadata"),
            "{:?}",
            d.servers
        );
    }

    #[test]
    fn only_refused_and_servfail_are_refusals() {
        let code = |code| Said::Code {
            code,
            authoritative: false,
        };
        assert!(code(ResponseCode::Refused).refuses());
        assert!(code(ResponseCode::ServFail).refuses());
        for s in [
            code(ResponseCode::NoError),
            code(ResponseCode::NXDomain),
            Said::Nothing,
            Said::NoAddress,
            Said::Unreachable("x".into()),
        ] {
            assert!(!s.refuses(), "{s:?}");
        }
        let empty = Delegation {
            zone: DELEGATED.into(),
            parent: PARENT.into(),
            referred_by: String::new(),
            servers: Vec::new(),
        };
        assert!(!empty.lame());
    }
}
