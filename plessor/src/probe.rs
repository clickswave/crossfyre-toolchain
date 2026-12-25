//! Shared request/response machinery for plessor's active operations (`inject`, `fuzz`, `discover`).
//!
//! These operations all speak the same language: build an evasion-aware HTTP client, send a request
//! with an optional typed body, read a capped response, and read simple oracles off it (server
//! error, JSON typing). Keeping that in one place is what lets each operation be a thin, focused
//! module instead of re-implementing the transport every time.

use crate::engine::{AuthSpec, read_body_capped};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use transport::Client;

/// Deserialize a `Vec<String>` that tolerates an explicit JSON `null` (treated as empty),
/// not just an absent field. Callers upstream (the node forwarder) pass `"classes": null`
/// when no classes are configured; plain `#[serde(default)]` rejects that with
/// "invalid type: null, expected a sequence". Use with `#[serde(default, deserialize_with = ...)]`.
pub fn de_null_seq<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// A captured response reduced to what the oracles need.
pub struct Resp {
    pub status: u16,
    pub body: String,
    pub elapsed_ms: u128,
    /// The `Location` header value, if any (open-redirect / CRLF oracle).
    pub location: Option<String>,
    /// All response headers (lowercased name, value) - the CORS and CRLF/header-injection oracles read
    /// arbitrary headers off this. Bounded (responses have few headers), so cheap to keep.
    pub headers: Vec<(String, String)>,
}

impl Resp {
    /// First value of a response header, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
    }
}

/// Everything a scan client needs beyond the identity it will wear.
///
/// This was six positional arguments and is now a struct for one reason: a
/// seventh was needed, and it was `block_internal`. A safety flag that arrives
/// as the last of seven booleans and strings is a flag that gets dropped at a
/// call site, which is exactly what had already happened - the template scanner
/// honoured it and every other plessor operation silently did not.
pub struct ClientOpts<'a> {
    pub evasive: bool,
    pub identify: Option<String>,
    pub auth: Option<&'a AuthSpec>,
    pub target: &'a str,
    pub timeout_ms: u64,
    /// The floor this operation needs, e.g. an injection SLEEP probe needs the
    /// timeout above the sleep. Zero when there is no such floor.
    pub min_timeout_ms: u64,
    /// Refuse private and reserved destinations at connect time, at the
    /// resolver, so redirect hops and DNS rebinding are covered too. Off for an
    /// authorised customer scan, where reaching their own internal network from
    /// their own node is the product. On for anything an anonymous caller can
    /// aim, where our egress is shared.
    pub block_internal: bool,
    /// Where the client's connections go: the op's own egress, which the daemon
    /// read off the request. Required, for the reason this struct exists.
    pub egress: &'a transport::Egress,
    /// Check the server's certificate. Off for a scan, which has to reach expired,
    /// self-signed and internal-CA hosts. On where the caller hands in a session that
    /// must not be sent to whoever answers the handshake.
    pub verify_certs: bool,
}

/// Build an evasion-aware scan client.
pub fn build_client(o: ClientOpts) -> Option<Client> {
    build_client_with(o, transport::Redirect::Limited(3), Vec::new())
}

/// [`build_client`] with the redirect policy and the name pins chosen by the caller.
/// With [`transport::Redirect::None`] the caller sees the raw 3xx and `Location`
/// instead of the followed destination, which the open-redirect and header-injection
/// oracles need.
pub fn build_client_with(
    o: ClientOpts,
    redirect: transport::Redirect,
    resolve: Vec<(String, std::net::SocketAddr)>,
) -> Option<Client> {
    try_build_client(o, redirect, resolve).ok()
}

/// [`build_client_with`], saying why when there is no client. An op reports this
/// instead of a bare failure: through a proxy the reason is usually the egress
/// (a pinned name cannot be honoured there), and the operator has to see it.
pub fn try_build_client(
    o: ClientOpts,
    redirect: transport::Redirect,
    resolve: Vec<(String, std::net::SocketAddr)>,
) -> Result<Client, String> {
    // A probe goes to the target, so a redirect is followed only on the target's
    // own origin. Off it, a 307 or 308 would carry the payload to a host nobody
    // listed, and the answer would be read as the target's.
    build(o, redirect, resolve, true)
}

fn build(
    o: ClientOpts,
    redirect: transport::Redirect,
    resolve: Vec<(String, std::net::SocketAddr)>,
    same_origin_redirects: bool,
) -> Result<Client, String> {
    let ClientOpts {
        evasive,
        identify,
        auth,
        target,
        timeout_ms,
        min_timeout_ms,
        block_internal,
        egress,
        verify_certs,
    } = o;
    let mode = adaptive::identity::Mode::from_flags(evasive, identify);
    let seed = (!target.is_empty()).then_some(target);
    let browser = adaptive::identity::resolve(&mode, seed);
    transport::build_scan_client_with(
        transport::ScanClient {
            identity_headers: &browser.headers,
            user_agent: &browser.user_agent,
            auth,
            attribution_token: None,
            emulate: !matches!(mode, adaptive::identity::Mode::Fast),
            timeout: Some(Duration::from_millis(
                timeout_ms.clamp(1000, 120_000).max(min_timeout_ms),
            )),
            redirect,
            accept_invalid_certs: !verify_certs,
            cookie_store: true,
            resolve,
            block_internal,
        },
        egress,
        same_origin_redirects,
    )
    .map_err(|e| format!("client build failed: {e}"))
}

/// A client for the out-of-band API, which is not the target. It has no `auth`, so a
/// session handed in for the target is never sent there, and none of the target's name
/// pins. It always checks the certificate: what the scan accepts from the target says
/// nothing about our own server, and whoever answered in its place would read each
/// correlation's secret and decide which callbacks the scan is shown. For the same reason
/// it follows a redirect only on the API's own origin: one that leaves it is refused, so a
/// registration's body is never carried anywhere else.
pub fn oast_client(
    evasive: bool,
    identify: Option<String>,
    target: &str,
    timeout_ms: u64,
    block_internal: bool,
    egress: &transport::Egress,
) -> Result<Client, String> {
    build(
        ClientOpts {
            evasive,
            identify,
            auth: None,
            target,
            timeout_ms,
            min_timeout_ms: 0,
            block_internal,
            egress,
            verify_certs: true,
        },
        transport::Redirect::SameOrigin(3),
        Vec::new(),
        // The out-of-band API is the node's own service, not a scanned target, and
        // SameOrigin already holds every hop to it.
        false,
    )
}

/// The out-of-band API's client, or a line saying out-of-band checks are off when one
/// cannot be built.
pub fn oast_client_or_say(
    built: Result<Client, String>,
    tx: &tokio::sync::mpsc::UnboundedSender<serde_json::Value>,
) -> Option<Client> {
    built
        .map_err(|e| {
            let _ = tx.send(serde_json::json!({
                "type": "log",
                "message": format!(
                    "out-of-band callbacks are UNAVAILABLE (no client for the out-of-band \
                     API: {e}). Blind command injection, blind SSRF and blind XXE cannot be \
                     confirmed in this run; their absence from the results is not evidence."
                )
            }));
        })
        .ok()
}

/// Send one request with an optional `(body, content-type)` and read the capped response.
/// Per-host pacing, so the scanner does not knock over what it is measuring.
///
/// This exists because of a measured failure, not a theory. Batching the
/// out-of-band callbacks removed the only thing that had been spacing our
/// requests out: the blocking polls between injection points were accidental
/// rate limiting. With them gone, an injection point fires ten payloads back to
/// back, six points run at once, and a small PHP application ran out of worker
/// processes. The pass that followed skipped almost every site with "the
/// endpoint did not answer", and reported seven findings where it had reported
/// fifteen. Nothing was wrong with the target: it answers in 8ms when asked
/// alone.
///
/// Accidental throttling is not a design. This is the deliberate version:
/// additive-increase on success, multiplicative-decrease on transport failure,
/// per host, with a floor of one in-flight request and a delay that decays as
/// the target recovers.
/// How many requests this process has sent, and how long it spent waiting on
/// them. Reported at the end of a pass.
///
/// Added because "the scan took 69 minutes" is not actionable and "the scan
/// sent 41,000 requests and spent 55 minutes in transport" is. Guessing at
/// where a scan's time goes cost several hours today; this is the cheap way to
/// stop guessing.
pub mod meter {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{LazyLock, Mutex};

    pub static REQUESTS: AtomicU64 = AtomicU64::new(0);
    pub static WAIT_MS: AtomicU64 = AtomicU64::new(0);
    pub static PACE_MS: AtomicU64 = AtomicU64::new(0);
    pub static FAILURES: AtomicU64 = AtomicU64::new(0);

    pub fn snapshot() -> (u64, u64, u64, u64) {
        (
            REQUESTS.load(Ordering::Relaxed),
            WAIT_MS.load(Ordering::Relaxed),
            PACE_MS.load(Ordering::Relaxed),
            FAILURES.load(Ordering::Relaxed),
        )
    }

    pub fn reset() {
        REQUESTS.store(0, Ordering::Relaxed);
        WAIT_MS.store(0, Ordering::Relaxed);
        PACE_MS.store(0, Ordering::Relaxed);
        FAILURES.store(0, Ordering::Relaxed);
        CLASSES.lock().unwrap().clear();
    }

    /// Engine-time per detection class, and how many times each one ran.
    ///
    /// "The scan sent 41,000 requests" says the pass was expensive. It does not
    /// say which check was expensive, and the difference decides whether the
    /// answer is a faster oracle, a cheaper one, or not running it at all. The
    /// first attempt at this problem was three hours of guessing.
    ///
    /// These are engine-seconds, not wall-clock: classes run concurrently
    /// across workers, so the column sums to more than the pass took. The
    /// ratios are the point.
    static CLASSES: LazyLock<Mutex<BTreeMap<&'static str, (u64, u64)>>> =
        LazyLock::new(|| Mutex::new(BTreeMap::new()));

    pub fn charge(class: &'static str, d: std::time::Duration) {
        let mut g = CLASSES.lock().unwrap();
        let e = g.entry(class).or_insert((0, 0));
        e.0 += d.as_millis() as u64;
        e.1 += 1;
    }

    /// (class, milliseconds, calls), most expensive first.
    pub fn by_class() -> Vec<(&'static str, u64, u64)> {
        let mut v: Vec<_> = CLASSES
            .lock()
            .unwrap()
            .iter()
            .map(|(k, (ms, n))| (*k, *ms, *n))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v
    }
}

/// Run one class's probe and charge the meter for what it took.
pub async fn spent<T>(class: &'static str, fut: impl std::future::Future<Output = T>) -> T {
    let t0 = Instant::now();
    let out = fut.await;
    meter::charge(class, t0.elapsed());
    out
}

pub mod pace {
    use std::collections::HashMap;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use tokio::sync::Semaphore;

    /// Ceiling on concurrent requests to one host. FIXED, deliberately.
    ///
    /// The first version of this adapted the ceiling by permanently forgetting
    /// semaphore permits on failure. It stalled a scan dead: permits consumed,
    /// growth gated behind successes that could no longer happen, and the
    /// engine sat on idle connections issuing nothing at 0.2% CPU. Capacity
    /// that can only shrink is a deadlock waiting for the right sequence of
    /// failures.
    ///
    /// Rate is controlled by delay instead. Delay cannot strand anything: the
    /// worst case is slow, and slow recovers on its own.
    const MAX_INFLIGHT: usize = 8;
    /// Consecutive transport failures before we brake.
    const SHRINK_AFTER: u64 = 2;
    /// Consecutive successes before we ease off.
    const GROW_AFTER: u64 = 20;
    const MAX_DELAY_MS: u64 = 1500;

    /// Consecutive failures before we stop overlapping requests entirely.
    const SERIALISE_AFTER: u64 = 4;
    /// Successes before we allow overlap again.
    const UNSERIALISE_AFTER: u64 = 40;

    /// How many recent unpayloaded responses the latency window keeps.
    ///
    /// Enough that one slow answer does not move the picture, few enough that
    /// the picture is of NOW: a target that has been under a scan for twenty
    /// minutes is not the target that was idle when the pass started, and the
    /// number the time-based oracles need is what normal costs under the load
    /// we are ourselves applying.
    const LATENCY_WINDOW: usize = 64;

    /// How long a host's pacing survives without a request before it is thrown
    /// away. Pacing is a statement about conditions right now, and conditions go
    /// stale: a target that was overloaded ten minutes ago is not overloaded.
    const IDLE_RESET_MS: u64 = 60_000;

    pub struct HostPace {
        sem: Arc<Semaphore>,
        /// Held for the whole request when the host is judged to be serialising
        /// us anyway. Reversible, unlike consuming capacity.
        gate: tokio::sync::Mutex<()>,
        serial: std::sync::atomic::AtomicBool,
        fails: AtomicU64,
        oks: AtomicU64,
        delay_ms: AtomicU64,
        /// Round-trip times for requests that carried no payload, in ms.
        latency: Mutex<VecDeque<u128>>,
        /// Milliseconds since the epoch at the last request to this host, so an
        /// idle gap can retire the brake instead of carrying it forever.
        last_ms: AtomicU64,
    }

    impl HostPace {
        fn new() -> Self {
            Self {
                sem: Arc::new(Semaphore::new(MAX_INFLIGHT)),
                gate: tokio::sync::Mutex::new(()),
                serial: std::sync::atomic::AtomicBool::new(false),
                fails: AtomicU64::new(0),
                oks: AtomicU64::new(0),
                delay_ms: AtomicU64::new(0),
                latency: Mutex::new(VecDeque::new()),
                last_ms: AtomicU64::new(0),
            }
        }

        /// Retire pacing that describes a moment that has passed.
        ///
        /// This state lives in the daemon, keyed by host, for the life of the
        /// process. Without this, one pass that pushed a small target into
        /// serialising left every later scan of that host crawling: measured on
        /// Mutillidae, one class on one parameter took over 200 seconds on a
        /// daemon that had run a long pass earlier, and 2.7 seconds on a freshly
        /// started one. Same engine, same target, same request. The target
        /// answers a hand request in 9ms throughout.
        ///
        /// Recovery through successes alone cannot do this. A serialising host
        /// runs one request at a time, each waiting out the delay, so the forty
        /// consecutive successes that would clear it are themselves the thing
        /// the delay makes slow. Time is the honest signal: no requests for a
        /// minute means whatever was true then is not evidence about now.
        #[cfg(test)]
        pub fn new_for_test() -> Self {
            Self::new()
        }

        /// Put the pacer into the state a saturating pass leaves behind.
        #[cfg(test)]
        pub fn set_for_test(&self, delay: u64, serial: bool) {
            self.delay_ms.store(delay, Ordering::Relaxed);
            self.serial.store(serial, Ordering::Relaxed);
            self.last_ms.store(now_ms(), Ordering::Relaxed);
        }

        /// Pretend the last request to this host was `ago_ms` ago, then do what
        /// `for_url` does.
        #[cfg(test)]
        pub fn touch_for_test(&self, ago_ms: u64) {
            self.last_ms
                .store(now_ms().saturating_sub(ago_ms), Ordering::Relaxed);
            self.expire_if_idle();
        }

        fn expire_if_idle(&self) {
            let now = now_ms();
            let prev = self.last_ms.swap(now, Ordering::Relaxed);
            if prev != 0 && now.saturating_sub(prev) >= IDLE_RESET_MS {
                self.delay_ms.store(0, Ordering::Relaxed);
                self.serial.store(false, Ordering::Relaxed);
                self.fails.store(0, Ordering::Relaxed);
                self.oks.store(0, Ordering::Relaxed);
                self.latency
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
            }
        }

        /// Record what an ordinary request to this host cost.
        ///
        /// Only baseline sends feed this. A payload request is the thing being
        /// measured against the window, so letting it into the window would let
        /// a real five-second sleep raise the bar it has to clear.
        pub fn observe(&self, ms: u128) {
            let mut w = self.latency.lock().unwrap_or_else(|e| e.into_inner());
            if w.len() == LATENCY_WINDOW {
                w.pop_front();
            }
            w.push_back(ms);
        }

        /// What a slow-but-ordinary response costs here: the 90th percentile of
        /// the window, or `None` until there is enough of a window to mean
        /// anything.
        pub fn slow_normal_ms(&self) -> Option<u128> {
            let w = self.latency.lock().unwrap_or_else(|e| e.into_inner());
            if w.len() < 8 {
                return None;
            }
            let mut v: Vec<u128> = w.iter().copied().collect();
            v.sort_unstable();
            Some(v[(v.len() * 9) / 10])
        }

        pub fn delay(&self) -> u64 {
            self.delay_ms.load(Ordering::Relaxed)
        }

        pub fn sem(&self) -> Arc<Semaphore> {
            Arc::clone(&self.sem)
        }

        pub fn serialising(&self) -> bool {
            self.serial.load(Ordering::Relaxed)
        }

        pub fn gate(&self) -> &tokio::sync::Mutex<()> {
            &self.gate
        }

        /// A request came back. Ease off the brake, slowly.
        pub fn ok(&self) {
            self.fails.store(0, Ordering::Relaxed);
            let n = self.oks.fetch_add(1, Ordering::Relaxed) + 1;
            if n >= GROW_AFTER {
                let d = self.delay_ms.load(Ordering::Relaxed);
                // At least 1ms off, or the brake never comes off at all.
                //
                // This was `d - d / 4`, and integer division means `d / 4` is
                // 0 for any delay of 3ms or less. The decay therefore converges
                // on exactly 3 and stays there: from the 1500ms ceiling, forty
                // decays land on 3, and every decay after that subtracts
                // nothing. A host that was braked once pays 3ms on every
                // request for the rest of the daemon's life, or until the idle
                // reset above retires it.
                //
                // 3ms is invisible per request and enormous per pass. Measured
                // end to end against xssmaze: a 300-endpoint injection pass
                // sends about 22,000 requests, and the engine's own log
                // attributed 65 of its 95 seconds to pacing back-off while
                // reporting 0 seconds waiting on the target and 0 requests that
                // never answered. Every one of the nine progress lines in that
                // pass matches 3ms times the request count to within a second.
                // The same pass on a daemon that had never braked ran in under
                // a second, which is the 100x swing that made this look like
                // target behaviour rather than arithmetic.
                let step = (d / 4).max(1);
                self.delay_ms
                    .store(d.saturating_sub(step), Ordering::Relaxed);
            }
            if n >= UNSERIALISE_AFTER {
                self.oks.store(0, Ordering::Relaxed);
                self.serial.store(false, Ordering::Relaxed);
            } else if n >= GROW_AFTER {
                self.oks.store(0, Ordering::Relaxed);
            }
        }

        /// A request did not come back at all. Brake, hard.
        pub fn failed(&self) {
            self.oks.store(0, Ordering::Relaxed);
            let n = self.fails.fetch_add(1, Ordering::Relaxed) + 1;
            if n >= SHRINK_AFTER {
                let d = self.delay_ms.load(Ordering::Relaxed);
                self.delay_ms
                    .store(((d * 2) + 100).min(MAX_DELAY_MS), Ordering::Relaxed);
            }
            // Requests that never come back, repeatedly, mean overlapping is
            // not working here. The usual cause is not the target being small:
            // it is that WE hold a session the target locks per request, and a
            // time-based payload parks that lock for five or ten seconds while
            // everything else queues behind it and times out. Measured on
            // Mutillidae: eight concurrent requests on one session serialise
            // into a perfect staircase, while eight without a session run flat.
            //
            // So stop overlapping. The target was serialising us anyway; all
            // the parallelism bought was timeouts, and a timeout is read as
            // "the endpoint did not answer", which silently skips real work.
            if n >= SERIALISE_AFTER {
                self.fails.store(0, Ordering::Relaxed);
                self.serial.store(true, Ordering::Relaxed);
            }
        }
    }

    static HOSTS: OnceLock<Mutex<HashMap<String, Arc<HostPace>>>> = OnceLock::new();

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub fn idle_reset_ms_for_test() -> u64 {
        IDLE_RESET_MS
    }

    pub fn for_url(url: &str) -> Arc<HostPace> {
        let host = url
            .split("://")
            .nth(1)
            .unwrap_or(url)
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        let map = HOSTS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
        let pace = Arc::clone(m.entry(host).or_insert_with(|| Arc::new(HostPace::new())));
        pace.expire_if_idle();
        pace
    }
}

/// What a time-based oracle is allowed to treat as a delay on this host, and
/// whether it can conclude anything here at all.
pub enum Timing {
    /// A response slower than this many milliseconds is a candidate. Everything
    /// below is the application being itself.
    Above(u128),
    /// The target's own ordinary responses already run at or past the sleep we
    /// would inject, so no delay measured here could distinguish a sleeping
    /// database from a busy one. `slow_normal_ms` is what normal costs.
    Hopeless { slow_normal_ms: u128 },
}

/// Decide the bar from what this host is actually doing right now.
///
/// A fixed threshold is what turned a 45-endpoint application into a 69-minute
/// scan. It is correct in isolation - a five-second sleep does cross 3.8
/// seconds - but it says nothing about whether crossing 3.8 seconds MEANS
/// anything on a target whose own pages take four. Every response that drifted
/// over the line entered the confirmation sequence: control, retry, and a
/// doubled sleep, ten-odd seconds each, five separators deep, on parameters
/// with no shell behind them.
///
/// The bar is now the host's own slow-normal plus half the sleep we injected,
/// never below the fixed floor. A target answering in 8ms keeps the old
/// behaviour exactly; a target answering in four seconds stops volunteering
/// every page for a confirmation it was never going to pass.
///
/// This does NOT relax any confirmation. The control, the reproduction and the
/// scaling check all still have to pass; the change is which responses are
/// worth spending them on. Weakening the scaling check was the tempting fix and
/// it is the wrong one: that check exists because the oracle was reading load
/// the scanner itself created as proof of a shell.
pub fn timing(url: &str, sleep_secs: u64, floor_ms: u128) -> Timing {
    let sleep_ms = sleep_secs as u128 * 1000;
    let Some(slow) = pace::for_url(url).slow_normal_ms() else {
        // Nothing measured yet: the floor is the only honest answer.
        return Timing::Above(floor_ms);
    };
    if slow >= sleep_ms {
        return Timing::Hopeless {
            slow_normal_ms: slow,
        };
    }
    Timing::Above(floor_ms.max(slow + sleep_ms / 2))
}

/// Record what an ordinary, unpayloaded request to this URL's host cost.
pub fn observe_latency(url: &str, ms: u128) {
    pace::for_url(url).observe(ms);
}

pub async fn send(
    client: &Client,
    method: &str,
    url: &str,
    body: Option<(&str, &str)>,
) -> Option<Resp> {
    send_with(client, method, url, body, &[]).await
}

/// Like [`send`], but sets `extra_headers` on the request too. This is how injection sites that live
/// in a request header or cookie (User-Agent, Referer, X-Forwarded-For, Cookie) carry their payload.
pub async fn send_with(
    client: &Client,
    method: &str,
    url: &str,
    body: Option<(&str, &str)>,
    extra_headers: &[(String, String)],
) -> Option<Resp> {
    // Pace against this host: hold a permit for the request, and wait out any
    // backoff the host has earned. See `pace`.
    let pacer = pace::for_url(url);
    let sem = pacer.sem();
    let _permit = sem.acquire().await.ok()?;
    // When the host has shown it cannot overlap, take the gate so this request
    // has it to itself. Reversible: sustained success releases the mode.
    let _gate = if pacer.serialising() {
        Some(pacer.gate().lock().await)
    } else {
        None
    };
    let d = pacer.delay();
    if d > 0 {
        meter::PACE_MS.fetch_add(d, std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(d)).await;
    }

    // A connection-level failure is not an answer about the endpoint, so it is
    // retried once on a fresh connection before it counts as one.
    //
    // This is the keep-alive race, and it is not rare: Apache's default
    // MaxKeepAliveRequests is 100, so a pooled connection is closed by the
    // server exactly when a scanner is most likely to be reusing it. Measured
    // against Mutillidae, it arrived in bursts - 59 failures inside one second
    // - and every one of them was reported as "the endpoint did not answer a
    // baseline request", which skipped the site and read as a detection
    // failure. Hand-testing never reproduced it, because a hand test opens a
    // fresh connection every time.
    let mut attempt = 0;
    let (outcome, t0) = loop {
        // Any method, not a list of five. This was a match on POST/PUT/DELETE/
        // PATCH with `_ => client.get(url)`, so every other method was silently
        // sent as a GET: the caller's body went out attached to a GET, the
        // server ignored it, and the endpoint reported clean. An engine saying
        // "tested, nothing found" about a request it never made is the worst
        // shape a negative result can take.
        //
        // xssmaze's querymethod family is five endpoints that only answer HTTP
        // QUERY, and all five read as detection failures. The same silence
        // covered every API verb outside the five, which for a JSON API is
        // routine.
        //
        // A method that is not a valid HTTP token still falls back to GET,
        // because there is nothing else to send and refusing the request would
        // turn a caller's typo into a dropped endpoint.
        let m = transport::Method::from_bytes(method.as_bytes()).unwrap_or(transport::Method::GET);
        let mut rb = client.request(m, url);
        for (k, v) in extra_headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        if let Some((b, ctype)) = body {
            rb = rb.header("content-type", ctype).body(b.to_string());
        }
        let cap = transport::limit::admit_url(url).await;
        // The clock starts once the rate cap has let the request go. The wait for that is
        // the scan's own, and the time-based checks read `elapsed_ms` as the target's.
        let t0 = Instant::now();
        let r = transport::limit::carry(rb, &cap).send().await;
        meter::WAIT_MS.fetch_add(
            t0.elapsed().as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        let retryable = r
            .as_ref()
            .err()
            .map(|e| e.is_connect() && !e.is_timeout())
            .unwrap_or(false);
        if retryable && attempt == 0 {
            attempt += 1;
            continue;
        }
        break (r, t0);
    };
    meter::REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    match outcome {
        Ok(r) => {
            pacer.ok();
            let status = r.status().as_u16();
            let headers: Vec<(String, String)> = r
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|s| (k.as_str().to_ascii_lowercase(), s.to_string()))
                })
                .collect();
            let location = headers
                .iter()
                .find(|(k, _)| k == "location")
                .map(|(_, v)| v.clone());
            let body = read_body_capped(r).await;
            Some(Resp {
                status,
                body,
                elapsed_ms: t0.elapsed().as_millis(),
                location,
                headers,
            })
        }
        Err(e) => {
            // Say WHY. "The endpoint did not answer" has been reported hundreds
            // of times in a single pass while the same URL answered a hand
            // request in 8ms, and without the reason there is nothing to act
            // on: a connect refusal, a read timeout and a body error are three
            // different problems wearing one message.
            if std::env::var("PLESSOR_TRACE_FAIL").is_ok() {
                eprintln!(
                    "plessor: request failed {} {} :: timeout={} connect={} request={} :: {e}",
                    method,
                    url,
                    e.is_timeout(),
                    e.is_connect(),
                    e.is_request(),
                );
            }
            meter::FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            pacer.failed();
            None
        }
    }
}

/// A server error for the oracles: an HTTP 5xx, or a 2xx/4xx page that leaks a stack trace.
pub fn is_server_error(status: u16, body: &str) -> bool {
    status >= 500 || STACK_ERR_RE.is_match(body)
}

/// Body carries a database-engine error signature (error-based SQLi oracle). Shared by the REST
/// injection engine and the GraphQL engine.
pub fn is_sql_error(body: &str) -> bool {
    SQL_ERR_RE.is_match(body)
}

/// Body leaks the shape of `/etc/passwd` (LFI oracle).
pub fn is_passwd(body: &str) -> bool {
    PASSWD_RE.is_match(body)
}

pub static SQL_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(SQL syntax.*MySQL|Warning.*\bmysqli?_|MySqlException|check the manual that corresponds to your (MySQL|MariaDB)|Unknown column '[^']+' in|PostgreSQL.*ERROR|pg_query\(\)|PSQLException|unterminated quoted string|Microsoft SQL Server|ODBC SQL Server Driver|Unclosed quotation mark after the character string|Incorrect syntax near|SQLServerException|\bORA-\d{5}\b|Oracle error|quoted string not properly terminated|SQLite/JDBCDriver|SQLite3?::|sqlite3?\.?(OperationalError|Exception)|SQLITE_ERROR|SQLite error|near "[^"]*": syntax error|unrecognized token|SQL logic error|java\.sql\.SQLException|syntax error at or near|You have an error in your SQL syntax)"#).unwrap()
});
pub static PASSWD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"root:.*:0:0:").unwrap());

/// A type-appropriate baseline value for a body field we have no example for, so a JSON body with an
/// `integer`/`boolean` field is well-typed rather than a string the server rejects.
pub fn typed_default(ty: Option<&str>) -> &'static str {
    match ty {
        Some("integer") | Some("number") => "1",
        Some("boolean") => "true",
        Some("array") => "[]",
        Some("object") => "{}",
        _ => "test",
    }
}

/// Render a baseline body value as its declared JSON type. Falls back to a JSON string when the
/// value does not parse as the declared type (so a bad example can never produce invalid JSON).
pub fn json_typed(value: &str, ty: Option<&str>) -> Value {
    match ty {
        Some("integer") => value
            .parse::<i64>()
            .map(Value::from)
            .unwrap_or_else(|_| Value::String(value.to_string())),
        Some("number") => value
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(value.to_string())),
        Some("boolean") => value
            .parse::<bool>()
            .map(Value::Bool)
            .unwrap_or_else(|_| Value::String(value.to_string())),
        Some("array") | Some("object") => serde_json::from_str::<Value>(value)
            .unwrap_or_else(|_| Value::String(value.to_string())),
        _ => Value::String(value.to_string()),
    }
}

/// Percent-encode a string for a URL/form context (keeps unreserved chars).
pub fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Decode a percent/`+`-encoded value.
pub fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let digit = |at: usize| (bytes[at] as char).to_digit(16);
            if let (Some(high), Some(low)) = (digit(i + 1), digit(i + 2)) {
                out.push((high * 16 + low) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// Server-side error / stack-trace signatures across common stacks, so a 200-with-error-page counts
// as a server error for the oracles (not just HTTP 5xx).
static STACK_ERR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(Traceback \(most recent call last\)|Exception in thread|\bat [\w.$]+\([\w.]+\.java:\d+\)|\.java:\d+\)|java\.lang\.[A-Za-z]+Exception|NullPointerException|undefined method `[^']+' for|NoMethodError|ActionController::|TypeError:|ReferenceError:|at Object\.<anonymous>|node:internal|Fatal error: Uncaught|PHP (Warning|Fatal error|Notice)|Stack trace:|System\.[A-Za-z.]+Exception|goroutine \d+ \[|panic: |Whitelabel Error Page|Internal Server Error)"#).unwrap()
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_error_detects_status_and_stacktrace() {
        assert!(is_server_error(500, ""));
        assert!(is_server_error(
            200,
            "Traceback (most recent call last): ..."
        ));
        assert!(is_server_error(200, "java.lang.NullPointerException"));
        assert!(!is_server_error(200, "ok"));
        assert!(!is_server_error(400, "bad request"));
    }

    #[test]
    fn a_percent_sign_before_other_text_is_kept() {
        assert_eq!(pct_decode("a%2Fb+c%c3%a9"), "a/b c\u{e9}");
        for text in ["50%\u{4f18}", "100% \u{e9}", "5%+5", "9%", "9%4"] {
            assert_eq!(pct_decode(text), text.replace('+', " "));
        }
    }

    #[test]
    fn typed_helpers() {
        assert_eq!(typed_default(Some("integer")), "1");
        assert_eq!(typed_default(Some("boolean")), "true");
        assert_eq!(typed_default(None), "test");
        assert_eq!(
            json_typed("abc", Some("integer")),
            Value::String("abc".into())
        );
        assert_eq!(json_typed("42", Some("integer")), Value::from(42i64));
        assert_eq!(json_typed("true", Some("boolean")), Value::Bool(true));
    }
}

#[cfg(test)]
mod timing_tests {
    use super::*;

    fn feed(url: &str, samples: &[u128]) {
        for ms in samples {
            observe_latency(url, *ms);
        }
    }

    #[test]
    fn a_fast_target_keeps_the_old_bar() {
        let url = "http://timing-fast.test/x";
        feed(url, &[6, 7, 8, 8, 9, 10, 11, 12, 9, 8]);
        match timing(url, 5, 3800) {
            Timing::Above(ms) => assert_eq!(ms, 3800),
            Timing::Hopeless { .. } => panic!("a target answering in 8ms is not hopeless"),
        }
    }

    #[test]
    fn a_slow_target_raises_the_bar_instead_of_confirming_noise() {
        // Pages that take about three seconds. A four-second answer used to be
        // a command-injection candidate here, and cost ten seconds to disprove.
        let url = "http://timing-slow.test/x";
        feed(
            url,
            &[2900, 3000, 3100, 2800, 3200, 3050, 2950, 3300, 3000, 3100],
        );
        match timing(url, 5, 3800) {
            // slow-normal (~3300) plus half the injected sleep.
            Timing::Above(ms) => assert!(ms > 5000, "bar was {ms}, expected above 5000"),
            Timing::Hopeless { .. } => panic!("three seconds is slow, not unmeasurable"),
        }
    }

    #[test]
    fn a_target_slower_than_the_sleep_cannot_be_measured_this_way() {
        let url = "http://timing-hopeless.test/x";
        feed(
            url,
            &[5200, 5400, 6000, 5100, 7000, 5500, 5300, 5900, 6100, 5800],
        );
        match timing(url, 5, 3800) {
            Timing::Hopeless { slow_normal_ms } => assert!(slow_normal_ms >= 5000),
            Timing::Above(ms) => panic!("bar {ms} pretends a 5s sleep is detectable here"),
        }
    }

    #[test]
    fn with_nothing_measured_the_floor_is_the_answer() {
        match timing("http://timing-unknown.test/x", 5, 3800) {
            Timing::Above(ms) => assert_eq!(ms, 3800),
            Timing::Hopeless { .. } => panic!("no samples is not evidence of slowness"),
        }
    }

    #[test]
    fn the_brake_comes_all_the_way_off() {
        let p = pace::HostPace::new_for_test();
        p.set_for_test(1500, false);
        // Successes, in GROW_AFTER-sized groups, until the delay stops moving.
        let mut last = p.delay();
        let mut stalled = 0;
        for _ in 0..4_000 {
            p.ok();
            let d = p.delay();
            if d == last {
                stalled += 1;
            } else {
                stalled = 0;
                last = d;
            }
            if d == 0 {
                break;
            }
            // 2000 calls with no movement at all means it has converged on a
            // floor, which is the bug: `d - d / 4` subtracts nothing once d is
            // 3 or less, so the brake stays on for the life of the daemon.
            assert!(
                stalled < 2_000,
                "the delay stopped decaying at {d}ms and will never reach 0"
            );
        }
        assert_eq!(p.delay(), 0, "a host that keeps answering owes no delay");
    }

    #[test]
    fn three_milliseconds_is_a_minute_over_a_pass() {
        // Why the floor mattered, in the shape it was found in. A 300-endpoint
        // injection pass against xssmaze sends about 22,000 requests, and the
        // engine's own pass log reported 65 seconds of pacing back-off with 0
        // seconds spent waiting on the target.
        let requests = 21_935u64;
        assert_eq!(requests * 3 / 1000, 65, "3ms a request is 65s a pass");
        // And the ceiling decays to exactly that floor, which is why it was a
        // permanent 3ms rather than an occasional one.
        let mut d: u64 = 1500;
        for _ in 0..40 {
            d -= d / 4;
        }
        assert_eq!(d, 3, "the old decay converges on 3ms from the ceiling");
    }

    #[test]
    fn pacing_is_retired_when_a_host_goes_idle() {
        let p = pace::HostPace::new_for_test();
        // A pass that pushed this host into the brake.
        p.set_for_test(1500, true);
        assert_eq!(p.delay(), 1500);
        assert!(p.serialising());
        // Still inside the window: the brake stays on, because the host may
        // still be under the load that earned it.
        p.touch_for_test(pace::idle_reset_ms_for_test() - 1_000);
        assert_eq!(p.delay(), 1500, "a recent pass is still evidence");
        // Past the window: whatever was true then says nothing about now.
        p.touch_for_test(pace::idle_reset_ms_for_test() + 1_000);
        assert_eq!(p.delay(), 0, "an idle host should not inherit a brake");
        assert!(!p.serialising());
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use std::io::{Read, Write};

    /// What a request waits for the scan's own rate cap is not time the target took, or a
    /// time-based check would read the cap as a delay.
    #[tokio::test]
    async fn the_wait_for_the_rate_cap_is_not_the_targets_time() {
        let l = std::net::TcpListener::bind("127.0.0.21:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        // A loopback address of its own: a cap holds a host for the whole process.
        let cap = transport::limit::Cap::new(1, 4, &["127.0.0.21".to_string()]).unwrap();
        let _held = transport::limit::hold(cap);
        let client = transport::build_client(Default::default(), &transport::Egress::Direct)
            .expect("a client");
        let url = format!("http://127.0.0.21:{port}/");
        let started = Instant::now();
        let (a, b, c) = tokio::join!(
            send(&client, "GET", &url, None),
            send(&client, "GET", &url, None),
            send(&client, "GET", &url, None),
        );
        assert!(started.elapsed().as_millis() >= 1900, "the cap held");
        for r in [a, b, c] {
            let ms = r.expect("an answer").elapsed_ms;
            assert!(ms < 900, "{ms}ms counted for an answer given at once");
        }
    }
}

#[cfg(test)]
mod redirect_tests {
    //! A probe that the target answers with a 307 or 308 would send its payload
    //! on to wherever the `Location` points. Only the target's own origin gets it.
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    fn listener(reply: String) -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = s.write_all(reply.as_bytes());
            }
        });
        (port, seen)
    }

    #[tokio::test]
    async fn a_payload_is_not_carried_to_another_origin() {
        let (b, b_seen) =
            listener("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into());
        let (a, _) = listener(format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{b}/internal\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        ));
        let target = format!("http://127.0.0.1:{a}/search");
        let client = try_build_client(
            ClientOpts {
                evasive: false,
                identify: None,
                auth: None,
                target: &target,
                timeout_ms: 5000,
                min_timeout_ms: 0,
                block_internal: false,
                egress: &transport::Egress::Direct,
                verify_certs: false,
            },
            transport::Redirect::Limited(3),
            Vec::new(),
        )
        .unwrap();

        let r = client
            .post(&target)
            .body("q=probe-payload")
            .send()
            .await
            .unwrap();

        assert_eq!(r.status().as_u16(), 307);
        assert!(
            b_seen.lock().unwrap().is_empty(),
            "another origin was sent the probe: {:?}",
            b_seen.lock().unwrap()
        );
    }
}

#[cfg(test)]
mod oast_client_tests {
    //! The out-of-band API is our own service, not a scan target, so its client checks
    //! the certificate whatever the scan was told about the target's.
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// An HTTPS listener whose certificate nothing vouches for, as a machine in the
    /// middle of the out-of-band API would present. Counts the requests that reach it.
    async fn self_signed_api() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("mint");
        let der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der())
            .expect("key");
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("tls protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, count) = (acceptor.clone(), Arc::clone(&count));
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    if tls.read(&mut buf).await.unwrap_or(0) > 0 {
                        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\
                                  Connection: close\r\n\r\n{\"ok\":true}",
                            )
                            .await;
                    }
                });
            }
        });
        (port, seen)
    }

    #[tokio::test]
    async fn the_out_of_band_client_refuses_a_certificate_nothing_vouches_for() {
        let (port, seen) = self_signed_api().await;
        let http = super::oast_client(
            false,
            None,
            "https://target.example/",
            5000,
            false,
            &transport::Egress::Direct,
        )
        .expect("client builds");
        let r = http
            .get(format!("https://localhost:{port}/config"))
            .send()
            .await;
        assert!(
            r.is_err(),
            "the out-of-band client accepted a self-signed certificate: {:?}",
            r.map(|r| r.status())
        );
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a request reached a server whose certificate nothing vouches for"
        );
    }
    /// A plain HTTP listener answering each request with `answer(path)`, and what it was
    /// sent, each request whole.
    async fn api(
        answer: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = Arc::clone(&seen);
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (kept, answer) = (Arc::clone(&kept), Arc::clone(&answer));
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    // The head, then as much body as it says there is.
                    loop {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&request).to_string();
                        if let Some(head) = text.find("\r\n\r\n") {
                            let length = text[..head]
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            if request.len() >= head + 4 + length {
                                break;
                            }
                        }
                    }
                    let text = String::from_utf8_lossy(&request).to_string();
                    let path = text.split(' ').nth(1).unwrap_or("/").to_string();
                    kept.lock().unwrap().push(text);
                    let _ = stream.write_all(answer(&path).as_bytes()).await;
                });
            }
        });
        (port, seen)
    }

    /// The out-of-band client follows a redirect on the API's own origin and refuses one
    /// that leaves it. Here the API moves a registration once on its own origin, then
    /// with a 307, which would carry the body along, to another port: the call fails and
    /// nothing reaches the other origin.
    #[tokio::test]
    async fn the_out_of_band_client_follows_no_redirect_off_the_api_origin() {
        let ok = |_: &str| {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
        };
        let (other, other_seen) = api(ok).await;
        let (port, seen) = api(move |path| {
            let to = match path {
                "/register" => "/register-here".to_string(),
                _ => format!("http://127.0.0.1:{other}/collect"),
            };
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {to}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            )
        })
        .await;
        let http = super::oast_client(
            false,
            None,
            "https://target.example/",
            5000,
            false,
            &transport::Egress::Direct,
        )
        .expect("client builds");
        let r = http
            .post(format!("http://127.0.0.1:{port}/register"))
            .body("correlation-secret")
            .send()
            .await;
        assert!(
            r.is_err(),
            "a redirect off the API's origin was followed: {:?}",
            r.map(|r| r.status())
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(seen[1].starts_with("POST /register-here "), "{seen:?}");
        assert!(seen[1].ends_with("correlation-secret"), "{seen:?}");
        assert_eq!(*other_seen.lock().unwrap(), Vec::<String>::new());
    }
}
