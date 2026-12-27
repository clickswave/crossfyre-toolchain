//! Hard limits on what an engine sends to one host, for scans started with them.
//!
//! A bug bounty program writes its limits per host and across every tool at once, such
//! as five requests a second and five in flight. The engines' own pacing adapts to how
//! the target answers, which is the right default and the wrong thing to trust with a
//! program's rules: plessor's ramps up to eight in flight with no delay on a host that
//! answers well. A scan that names a `rate_cap` holds every request the
//! engine sends to a host the cap's entries admit, through every path, to at most
//! `parallel` in flight per host and at least `1 / per_second` apart.
//!
//! A cap holds for those hosts engine-wide while its scan runs, not for that scan's
//! requests alone: a send does not know which scan it serves, and a second scan of the
//! same host running beside a capped one would break the rule as surely as the first.
//! Where two caps admit a host, the stricter of the two holds. Hosts no cap admits are
//! not slowed at all.
//!
//! A cap can also carry the headers a program asks every request to carry, such as a
//! research header naming the researcher. They go on every request a send site admits
//! to a host the cap holds, and on no other.

use cfx_scope::Scope;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// What a scan may send to each host its entries admit.
#[derive(Debug, Clone)]
pub struct Cap {
    /// Requests started per second, at most.
    pub per_second: u32,
    /// Requests in flight at once, at most.
    pub parallel: u32,
    /// The hosts it holds, written as scope entries are.
    hosts: Scope,
    /// Headers every request to those hosts carries.
    headers: Vec<(String, String)>,
}

impl Cap {
    /// The limits as a request writes them, or why they cannot be kept.
    pub fn new(per_second: u64, parallel: u64, hosts: &[String]) -> Result<Cap, String> {
        let per_second = u32::try_from(per_second).unwrap_or(0);
        let parallel = u32::try_from(parallel).unwrap_or(0);
        if !(1..=1000).contains(&per_second) || !(1..=1000).contains(&parallel) {
            return Err(format!(
                "rate_cap needs per_second and parallel between 1 and 1000, got {per_second} \
                 and {parallel}"
            ));
        }
        let (scope, bad) = cfx_scope::parse(hosts);
        if let Some(bad) = bad.first() {
            return Err(format!("rate_cap hosts: {bad}"));
        }
        if scope.is_empty() {
            return Err("rate_cap names no hosts to hold".into());
        }
        Ok(Cap {
            per_second,
            parallel,
            hosts: scope,
            headers: Vec::new(),
        })
    }

    /// The cap with headers every request to its hosts carries. A name or value that
    /// cannot be sent, or a header that is the transport's own or a credential, is
    /// refused.
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Result<Cap, String> {
        check_headers(&headers).map_err(|e| format!("rate_cap headers: {e}"))?;
        self.headers = headers;
        Ok(self)
    }

    /// The `rate_cap` a request names, as every engine reads it:
    /// `{"per_second": n, "parallel": n, "hosts": [entry], "headers": {"name": "value"}}`,
    /// the hosts written as scope entries are and the headers optional. `None` when the
    /// request names none, and an error, for the engine to answer with before anything is
    /// sent, when it names one that cannot be kept.
    pub fn from_request(cap: Option<&serde_json::Value>) -> Result<Option<Cap>, String> {
        let Some(cap) = cap.filter(|c| !c.is_null()) else {
            return Ok(None);
        };
        let field = |name: &str| {
            cap.get(name)
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| format!("rate_cap needs {name} as a whole number"))
        };
        let hosts: Vec<String> = cap
            .get("hosts")
            .and_then(serde_json::Value::as_array)
            .ok_or("rate_cap needs hosts, a list of scope entries")?
            .iter()
            .map(|h| {
                h.as_str()
                    .map(str::to_string)
                    .ok_or("rate_cap hosts are strings")
            })
            .collect::<Result<_, _>>()?;
        let headers: Vec<(String, String)> = match cap.get("headers") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Object(m)) => m
                .iter()
                .map(|(k, v)| {
                    v.as_str()
                        .map(|v| (k.clone(), v.to_string()))
                        .ok_or_else(|| format!("rate_cap headers: the value of {k} is not text"))
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("rate_cap headers are an object of names to values".into()),
        };
        Cap::new(field("per_second")?, field("parallel")?, &hosts)?
            .with_headers(headers)
            .map(Some)
    }

    fn spacing(per_second: u32) -> Duration {
        Duration::from_nanos(1_000_000_000 / u64::from(per_second.max(1)))
    }
}

/// Whether `headers` can be given to a scan to carry on every request: at most 16, each
/// name an HTTP header name and each value one line that can be sent, and none of the
/// transport's own headers, a credential or the User-Agent, which belong elsewhere.
pub fn check_headers(headers: &[(String, String)]) -> Result<(), String> {
    const NOT_A_RESEARCH_HEADER: [&str; 10] = [
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
        "cookie",
        "authorization",
        "proxy-authorization",
        "user-agent",
    ];
    if headers.len() > 16 {
        return Err("at most 16".into());
    }
    for (k, v) in headers {
        let name = crate::HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| format!("{k:?} is not a header name"))?;
        if NOT_A_RESEARCH_HEADER.contains(&name.as_str()) {
            return Err(format!("{k} is not one a scan may be given"));
        }
        if crate::HeaderValue::from_str(v).is_err() || v.contains(['\r', '\n']) {
            return Err(format!("the value of {k} cannot be sent"));
        }
    }
    Ok(())
}

struct Gate {
    state: Mutex<GateState>,
    freed: Arc<Notify>,
}

struct GateState {
    inflight: u32,
    /// The earliest moment the next request may start.
    next: Instant,
}

#[derive(Default)]
struct Limits {
    /// The caps of the scans running now, by the id their [`Held`] carries, each with the
    /// count of the sends it let through.
    active: Vec<(u64, Cap, Arc<AtomicU64>)>,
    hosts: HashMap<String, Arc<Gate>>,
}

fn with_limits<R>(f: impl FnOnce(&mut Limits) -> R) -> R {
    static LIMITS: OnceLock<Mutex<Limits>> = OnceLock::new();
    let mut l = LIMITS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    f(&mut l)
}

/// A capped scan, running. Its cap stops holding when this is dropped.
#[must_use = "the cap holds only while this is kept"]
pub struct Held(u64, Arc<AtomicU64>);

impl Held {
    /// The sends to the hosts the cap holds that it has let through, from any scan of
    /// those hosts while it held, so a scan can keep the count of what it cost. It
    /// stays readable after the cap ends.
    pub fn sends(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.1)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        with_limits(|l| {
            l.active.retain(|(id, _, _)| *id != self.0);
            // A host no cap admits any more starts afresh under the next one. A cap can
            // hold a host on one port only, so a gate still in use, or not yet open for
            // its next send, stays.
            let Limits { active, hosts } = l;
            let now = Instant::now();
            hosts.retain(|h, gate| {
                active.iter().any(|(_, c, _)| c.hosts.admits(h, None))
                    || Arc::strong_count(gate) > 1
                    || gate.state.lock().unwrap_or_else(|e| e.into_inner()).next > now
            });
            // Every send that waits looks again at what holds its host. With no cap left
            // it goes without a place, and would wake no other when it is done.
            for gate in hosts.values() {
                gate.freed.notify_waiters();
            }
        });
    }
}

/// Hold every send to the hosts `cap` admits until the returned value is dropped.
pub fn hold(cap: Cap) -> Held {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let sends = Arc::new(AtomicU64::new(0));
    with_limits(|l| l.active.push((id, cap, Arc::clone(&sends))));
    Held(id, sends)
}

fn host_port(url: &str) -> Option<(String, Option<u16>)> {
    let u = crate::Url::parse(url).ok()?;
    let host = u.host_str()?.trim_start_matches('[').trim_end_matches(']');
    Some((host.to_string(), u.port_or_known_default()))
}

fn normal(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// What the caps that hold `host` ask of it: the stricter rate and parallel limit, and
/// every header any of them carries, the first cap's value where two name one header.
fn strictest(l: &Limits, host: &str, port: Option<u16>) -> Option<HostRules> {
    let mut held: Option<HostRules> = None;
    for (_, c, sends) in l
        .active
        .iter()
        .filter(|(_, c, _)| c.hosts.admits(host, port))
    {
        let h = held.get_or_insert_with(|| HostRules {
            per_second: c.per_second,
            parallel: c.parallel,
            headers: Vec::new(),
            counts: Vec::new(),
        });
        h.counts.push(Arc::clone(sends));
        h.per_second = h.per_second.min(c.per_second);
        h.parallel = h.parallel.min(c.parallel);
        for (k, v) in &c.headers {
            if !h.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) {
                h.headers.push((k.clone(), v.clone()));
            }
        }
    }
    held
}

/// What one host is held to while caps hold it.
struct HostRules {
    per_second: u32,
    parallel: u32,
    headers: Vec<(String, String)>,
    /// The counts of the caps holding the host, each of which a send adds one to.
    counts: Vec<Arc<AtomicU64>>,
}

/// Whether a cap holds `url`'s host, so a check that only means something with many
/// requests at once (a race) can say it was not run instead of running it slowed down.
pub fn capped_url(url: &str) -> bool {
    let Some((host, port)) = host_port(url) else {
        return false;
    };
    with_limits(|l| strictest(l, &normal(&host), port).is_some())
}

/// A request in flight to a capped host. Dropping it frees its place.
pub struct Permit(Arc<Gate>, Vec<(String, String)>);

impl Permit {
    /// The headers the request has to carry, as the caps holding its host name them.
    pub fn headers(&self) -> &[(String, String)] {
        &self.1
    }
}

/// `rb` with the headers `permit` says its request carries. Unchanged without one.
pub fn carry(mut rb: crate::RequestBuilder, permit: &Option<Permit>) -> crate::RequestBuilder {
    if let Some(p) = permit {
        for (k, v) in p.headers() {
            rb = rb.header(k.as_str(), v.as_str());
        }
    }
    rb
}

impl Drop for Permit {
    fn drop(&mut self) {
        {
            let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            s.inflight = s.inflight.saturating_sub(1);
        }
        self.0.freed.notify_one();
    }
}

/// Wait until a request to `url` may start, and hold its place while it runs. `None`
/// straight away when no cap holds its host.
pub async fn admit_url(url: &str) -> Option<Permit> {
    let (host, port) = host_port(url)?;
    admit(&host, port).await
}

/// As [`admit_url`], for a host and port already taken out of their URL.
pub async fn admit(host: &str, port: Option<u16>) -> Option<Permit> {
    let key = normal(host);
    loop {
        let (
            HostRules {
                per_second,
                parallel,
                headers,
                counts,
            },
            gate,
            freed,
        ) = with_limits(|l| {
            let cap = strictest(l, &key, port)?;
            let gate = Arc::clone(l.hosts.entry(key.clone()).or_insert_with(|| {
                Arc::new(Gate {
                    state: Mutex::new(GateState {
                        inflight: 0,
                        next: Instant::now(),
                    }),
                    freed: Arc::new(Notify::new()),
                })
            }));
            // Taken under the lock a cap ends under, so its end is not missed.
            let freed = Arc::clone(&gate.freed).notified_owned();
            Some((cap, gate, freed))
        })?;
        let start = {
            let mut s = gate.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.inflight < parallel {
                s.inflight += 1;
                let start = s.next.max(Instant::now());
                s.next = start + Cap::spacing(per_second);
                Some(start)
            } else {
                None
            }
        };
        match start {
            Some(start) => {
                drop(freed);
                // The place is taken before the wait, so a send cancelled while it
                // waits gives it back.
                let permit = Permit(gate, headers);
                tokio::time::sleep_until(start).await;
                for c in &counts {
                    c.fetch_add(1, Ordering::Relaxed);
                }
                return Some(permit);
            }
            None => freed.await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The limits are one per process and the tests run side by side, so each test caps
    // hosts of its own and no other test's requests are slowed.

    fn cap(per_second: u64, parallel: u64, hosts: &[&str]) -> Cap {
        let hosts: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
        Cap::new(per_second, parallel, &hosts).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_no_cap_names_does_not_wait() {
        let _held = hold(cap(1, 1, &["held.lim1.test"]));
        let t0 = Instant::now();
        for _ in 0..50 {
            assert!(admit_url("https://other.lim1.test/x").await.is_none());
        }
        assert_eq!(t0.elapsed(), Duration::ZERO);
        assert!(!capped_url("https://other.lim1.test/"));
        assert!(capped_url("https://held.lim1.test/"));
    }

    #[tokio::test(start_paused = true)]
    async fn requests_to_one_host_start_no_closer_than_the_rate_allows() {
        let _held = hold(cap(5, 5, &["app.lim2.test"]));
        let t0 = Instant::now();
        let mut starts = Vec::new();
        for _ in 0..11 {
            let p = admit_url("https://app.lim2.test/a?b=c").await;
            assert!(p.is_some());
            starts.push(t0.elapsed());
        }
        // Eleven requests at five a second: the first at once, the last two seconds on.
        assert_eq!(starts[0], Duration::ZERO);
        assert_eq!(starts[10], Duration::from_secs(2));
        for w in starts.windows(2) {
            assert!(w[1] - w[0] >= Duration::from_millis(200), "{starts:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_than_parallel_are_in_flight_at_once() {
        let _held = hold(cap(1000, 2, &["app.lim3.test"]));
        let inflight = Arc::new(AtomicU64::new(0));
        let most = Arc::new(AtomicU64::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (inflight, most) = (Arc::clone(&inflight), Arc::clone(&most));
            tasks.push(tokio::spawn(async move {
                let _p = admit("app.lim3.test", Some(443)).await.expect("capped");
                let now = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(300)).await;
                inflight.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(most.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_send_cancelled_while_it_waits_gives_its_place_back() {
        let _held = hold(cap(1, 1, &["app.lim4.test"]));
        let first = admit("app.lim4.test", None).await.expect("capped");
        // The second waits for the first's place, and is given up.
        let waiting =
            tokio::time::timeout(Duration::from_millis(100), admit("app.lim4.test", None));
        assert!(waiting.await.is_err());
        drop(first);
        // Had the cancelled wait kept a place, this would never be admitted.
        let again = tokio::time::timeout(Duration::from_secs(5), admit("app.lim4.test", None));
        assert!(again.await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn hosts_are_counted_apart_and_two_caps_meet_at_the_stricter() {
        let _a = hold(cap(10, 4, &["*.lim5.test"]));
        let _b = hold(cap(2, 8, &["a.lim5.test"]));
        let t0 = Instant::now();
        let _x = admit("a.lim5.test", None).await;
        let _y = admit("b.lim5.test", None).await;
        assert_eq!(t0.elapsed(), Duration::ZERO, "another host does not wait");
        let _z = admit("A.lim5.test.", None).await;
        assert_eq!(
            t0.elapsed(),
            Duration::from_millis(500),
            "two a second, the stricter"
        );
        let _w = admit("b.lim5.test", None).await;
        assert_eq!(
            t0.elapsed(),
            Duration::from_millis(500),
            "b is under the first only"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn each_cap_counts_the_sends_it_let_through() {
        let a = hold(cap(20, 4, &["*.lim9.test"]));
        let b = hold(cap(20, 4, &["a.lim9.test"]));
        for _ in 0..3 {
            assert!(admit("a.lim9.test", None).await.is_some());
        }
        assert!(admit("b.lim9.test", None).await.is_some());
        assert!(admit_url("https://other.lim9x.test/").await.is_none());
        assert_eq!(a.sends().load(Ordering::Relaxed), 4);
        assert_eq!(b.sends().load(Ordering::Relaxed), 3);
        // The count outlives the cap, for the scan's row to be written after it.
        let kept = a.sends();
        drop(a);
        drop(b);
        assert_eq!(kept.load(Ordering::Relaxed), 4);
    }

    /// Two scans hold one host on one port, and one of them ends while sends wait: each
    /// that waits still goes, and no sooner than the rate allows.
    #[tokio::test(start_paused = true)]
    async fn sends_that_wait_still_go_when_another_scan_of_the_host_ends() {
        let on_a_port = || cap(1, 1, &["app.lim30.test:8080"]);
        let _held = hold(on_a_port());
        let other = hold(on_a_port());
        let t0 = Instant::now();
        let first = admit("app.lim30.test", Some(8080)).await.unwrap();
        let waiting: Vec<_> = (0..3)
            .map(|_| tokio::spawn(async { drop(admit("app.lim30.test", Some(8080)).await) }))
            .collect();
        // Each is waiting for the first by now.
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(other);
        drop(first);
        for send in waiting {
            tokio::time::timeout(Duration::from_secs(60), send)
                .await
                .expect("a send that waited never went")
                .unwrap();
        }
        assert_eq!(t0.elapsed(), Duration::from_secs(3));

        // Nothing in hand, and the next is still a second after the last.
        drop(hold(on_a_port()));
        assert!(admit("app.lim30.test", Some(8080)).await.is_some());
        assert_eq!(t0.elapsed(), Duration::from_secs(4));
    }

    /// The only cap on a host ends while sends of a scan without one wait under it: they
    /// all go, not just as many as there were requests in flight.
    #[tokio::test(start_paused = true)]
    async fn sends_that_wait_all_go_when_the_last_cap_ends() {
        let held = hold(cap(1, 1, &["app.lim31.test:8080"]));
        let first = admit("app.lim31.test", Some(8080)).await.unwrap();
        let waiting: Vec<_> = (0..3)
            .map(|_| tokio::spawn(admit("app.lim31.test", Some(8080))))
            .collect();
        // Each is waiting for the first by now.
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(held);
        drop(first);
        for send in waiting {
            let permit = tokio::time::timeout(Duration::from_secs(60), send)
                .await
                .expect("a send that waited never went")
                .unwrap();
            assert!(permit.is_none(), "no cap holds the host any more");
        }
    }

    /// The stricter of two caps ends while sends wait: as many go at once as the other
    /// allows, with the request in flight still running.
    #[tokio::test(start_paused = true)]
    async fn sends_that_wait_take_the_places_a_stricter_cap_kept_from_them() {
        let _held = hold(cap(1000, 3, &["app.lim32.test"]));
        let stricter = hold(cap(1000, 1, &["app.lim32.test"]));
        let _first = admit("app.lim32.test", None).await.unwrap();
        let waiting: Vec<_> = (0..2)
            .map(|_| tokio::spawn(admit("app.lim32.test", None)))
            .collect();
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(stricter);
        for send in waiting {
            let permit = tokio::time::timeout(Duration::from_secs(60), send)
                .await
                .expect("a place was free and nothing took it")
                .unwrap();
            assert!(permit.is_some());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_cap_ends_with_the_scan() {
        let held = hold(cap(1, 1, &["app.lim6.test"]));
        let p = admit("app.lim6.test", None).await;
        assert!(p.is_some());
        drop(held);
        assert!(!capped_url("https://app.lim6.test/"));
        assert!(admit("app.lim6.test", None).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_header_goes_to_the_hosts_its_cap_holds_and_two_caps_add_up() {
        let h = |k: &str, v: &str| (k.to_string(), v.to_string());
        let _a = hold(
            cap(100, 4, &["*.lim7.test"])
                .with_headers(vec![h("X-Research", "r-1")])
                .unwrap(),
        );
        let _b = hold(
            cap(100, 4, &["a.lim7.test"])
                .with_headers(vec![h("x-research", "other"), h("X-Program", "p-1")])
                .unwrap(),
        );
        let a = admit("a.lim7.test", None).await.unwrap();
        assert_eq!(a.headers(), [h("X-Research", "r-1"), h("X-Program", "p-1")]);
        let b = admit("b.lim7.test", None).await.unwrap();
        assert_eq!(b.headers(), [h("X-Research", "r-1")]);
        assert!(
            admit("lim7.test", None).await.is_none(),
            "the base is not held"
        );
    }

    #[test]
    fn a_header_a_scan_cannot_be_given_is_refused() {
        let h = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        for bad in [
            h("Authorization", "Bearer x"),
            h("Cookie", "a=b"),
            h("Host", "x"),
            h("User-Agent", "x"),
            h("Bad Name", "x"),
            h("X-Research", "a\r\nX-Evil: 1"),
        ] {
            assert!(check_headers(&bad).is_err(), "{bad:?}");
        }
        assert!(check_headers(&h("X-HackerOne-Research", "me")).is_ok());
    }

    #[test]
    fn a_request_names_its_cap_as_every_engine_reads_it() {
        let read = |v: serde_json::Value| Cap::from_request(Some(&v));
        assert!(Cap::from_request(None).unwrap().is_none());
        assert!(read(serde_json::Value::Null).unwrap().is_none());
        let c = read(serde_json::json!({
            "per_second": 5, "parallel": 2, "hosts": ["a.test"], "headers": {"X-R": "1"}
        }))
        .unwrap()
        .unwrap();
        assert_eq!((c.per_second, c.parallel), (5, 2));
        assert_eq!(c.headers, [("X-R".to_string(), "1".to_string())]);
        for bad in [
            serde_json::json!({"per_second": 5, "parallel": 2}),
            serde_json::json!({"per_second": 5, "hosts": ["a.test"]}),
            serde_json::json!({"per_second": 5, "parallel": 2, "hosts": ["a.test"], "headers": ["x"]}),
            serde_json::json!({"per_second": 5, "parallel": 2, "hosts": ["a.test"], "headers": {"X": 1}}),
            serde_json::json!("fast"),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_cap_that_cannot_be_kept_is_refused() {
        let hosts = vec!["app.example".to_string()];
        assert!(Cap::new(0, 5, &hosts).is_err());
        assert!(Cap::new(5, 0, &hosts).is_err());
        assert!(Cap::new(5, 5000, &hosts).is_err());
        assert!(Cap::new(5, 5, &[]).is_err());
        assert!(Cap::new(5, 5, &["not a host!".to_string()]).is_err());
        assert!(Cap::new(5, 5, &hosts).is_ok());
    }
}
