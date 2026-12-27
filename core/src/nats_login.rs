//! How a running node stays signed in to NATS.
//!
//! The platform hands a node a NATS credential that lasts a few days, and the server ends
//! a connection when the credential it was opened with runs out. So the daemon asks for
//! the next one while the one it has still has half its time left, and signs in again with
//! that. While it cannot be reached over NATS it takes no jobs, and its heartbeat, which
//! goes over HTTP, says so ([`Reach`]).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use async_nats::connection::State;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::api::SendApi;

/// How often the node looks at the credential it has, and how long it waits after asking
/// for one before it asks again.
#[derive(Clone, Copy)]
pub struct Pace {
    pub look: Duration,
    pub ask_again: Duration,
}

/// The daemon's pace.
pub const PACE: Pace = Pace {
    look: Duration::from_secs(30),
    ask_again: Duration::from_secs(120),
};

/// How long one request for a credential may take.
const ASK_WITHIN: Duration = Duration::from_secs(30);

/// How long the node waits for what it has published to be sent before it signs in again.
const FLUSH_WITHIN: Duration = Duration::from_secs(10);

/// The credential this node signs in to NATS with. Every connection reads it as it signs
/// in, the ones the client makes by itself after a drop included.
pub struct Login(Mutex<Held>);

struct Held {
    jwt: String,
    key: nkeys::KeyPair,
    /// How long the JWT is good for from when it was issued, or `None` for one that names
    /// no end.
    lasts: Option<Duration>,
    /// When the node got it, by both clocks: the first may stand still while the machine
    /// sleeps, and the second may be set back.
    got: (Instant, SystemTime),
}

impl Held {
    fn new(jwt: &str, seed: &str) -> Result<Held, String> {
        Ok(Held {
            jwt: jwt.to_string(),
            key: nkeys::KeyPair::from_seed(seed)
                .map_err(|e| format!("the NATS seed cannot be read: {e}"))?,
            lasts: lifetime(jwt),
            got: (Instant::now(), SystemTime::now()),
        })
    }

    /// Whether half its time or more is gone. Counted from when the node got it, so a
    /// machine whose clock is wrong renews on time as well.
    fn half_spent(&self) -> bool {
        let age = self
            .got
            .0
            .elapsed()
            .max(self.got.1.elapsed().unwrap_or_default());
        self.lasts.is_some_and(|lasts| age >= lasts / 2)
    }
}

/// How long a JWT is good for, by its own `iat` and `exp`.
fn lifetime(jwt: &str) -> Option<Duration> {
    let claims = URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1)?).ok()?;
    let claims: Value = serde_json::from_slice(&claims).ok()?;
    let (from, to) = (claims["iat"].as_u64()?, claims["exp"].as_u64()?);
    Some(Duration::from_secs(to.saturating_sub(from)))
}

impl Login {
    pub fn new(jwt: &str, seed: &str) -> Result<Arc<Login>, String> {
        Ok(Arc::new(Login(Mutex::new(Held::new(jwt, seed)?))))
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Options for a connection that signs in with the credential held at that moment.
    pub fn options(self: &Arc<Self>) -> async_nats::ConnectOptions {
        let login = Arc::clone(self);
        async_nats::ConnectOptions::with_auth_callback(move |nonce| {
            let login = Arc::clone(&login);
            async move {
                let held = login.held();
                let mut auth = async_nats::Auth::new();
                auth.signature = Some(held.key.sign(&nonce).map_err(async_nats::AuthError::new)?);
                auth.jwt = Some(held.jwt.clone());
                Ok(auth)
            }
        })
    }

    /// Keep `nats` signed in, for as long as the daemon runs: ask the platform for the next
    /// credential once this one is half spent, again after `ask_again` when that fails, and
    /// sign in with it. A connection that stays down gets a new one too, since the server
    /// may be refusing the one the node has.
    pub async fn keep_fresh(
        self: Arc<Self>,
        nats: async_nats::Client,
        http: reqwest::Client,
        api_url: String,
        api_key: String,
        pace: Pace,
    ) {
        let connected = || nats.connection_state() == State::Connected;
        let mut asked: Option<Instant> = None;
        let mut was_up = true;
        loop {
            tokio::time::sleep(pace.look).await;
            let up = connected();
            let stays_down = !up && !was_up;
            was_up = up;
            if !(stays_down || self.held().half_spent())
                || asked.is_some_and(|at| at.elapsed() < pace.ask_again)
            {
                continue;
            }
            asked = Some(Instant::now());
            match ask(&http, &api_url, &api_key).await {
                Ok(next) => *self.held() = next,
                Err(e) => {
                    eprintln!(
                        "[nats] could not renew this node's NATS credential: {e}. Trying again \
                         in {}s.",
                        pace.ask_again.as_secs()
                    );
                    continue;
                }
            }
            println!("[nats] This node's NATS credential was renewed.");
            // While it is down the client is already trying, and its next try signs in with
            // the new credential.
            if connected() {
                let _ = tokio::time::timeout(FLUSH_WITHIN, nats.flush()).await;
                let _ = nats.force_reconnect().await;
            }
        }
    }
}

/// Ask the platform for this node's next credential. `renew` says that the node asking is
/// the one running, so it is not refused as running already, nor told to stop.
async fn ask(http: &reqwest::Client, api_url: &str, api_key: &str) -> Result<Held, String> {
    let res = http
        .post(format!("{api_url}/api/v1/authorize-node"))
        .timeout(ASK_WITHIN)
        .json(&json!({ "api_key": api_key, "force": false, "renew": true }))
        .send_api()
        .await
        .map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("authorize-node returned {}", res.status()));
    }
    let body: Value = res.json().await.map_err(|e| e.to_string())?;
    match (
        body["nats_user_jwt"].as_str(),
        body["nats_nkey_seed"].as_str(),
    ) {
        (Some(jwt), Some(seed)) => Held::new(jwt, seed),
        _ => Err(body["message"]
            .as_str()
            .unwrap_or("the answer carries no credential")
            .to_string()),
    }
}

/// How long NATS may be out of reach before the node stops saying it is online: as long as
/// the platform waits for a missed heartbeat. A renewal and a server that restarts are over
/// sooner.
const OFFLINE_AFTER: Duration = Duration::from_secs(20);

/// Whether this node can be sent work, as its heartbeats say it.
#[derive(Default)]
pub struct Reach {
    down_since: Option<Instant>,
    offline: bool,
}

impl Reach {
    /// The status a heartbeat sent at `now` carries: `online`, or `offline` once the NATS
    /// connection has been down for [`OFFLINE_AFTER`], since no job arrives until it is back.
    pub fn status(&mut self, connected: bool, now: Instant) -> &'static str {
        if connected {
            self.down_since = None;
        } else {
            self.down_since.get_or_insert(now);
        }
        let offline = self
            .down_since
            .is_some_and(|since| now.duration_since(since) >= OFFLINE_AFTER);
        if offline != self.offline {
            self.offline = offline;
            if offline {
                eprintln!(
                    "\n[nats] The connection jobs arrive on is down, so this node reports itself \
                     offline until it is back."
                );
            } else {
                println!("\n[nats] The connection jobs arrive on is back. This node is online.");
            }
        }
        if offline { "offline" } else { "online" }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::testkit::{FakePlatform, SignedNats, http, nats_credential};
    use futures_util::StreamExt;

    const QUICK: Pace = Pace {
        look: Duration::from_millis(50),
        ask_again: Duration::from_millis(200),
    };
    const JOBS: &str = "cfx.jobs.n1";

    /// A connected node, its subscription to its jobs, and the renewals running beside it.
    async fn node(
        nats: &SignedNats,
        platform: &FakePlatform,
        (jwt, seed): &(String, String),
    ) -> (async_nats::Client, async_nats::Subscriber) {
        let login = Login::new(jwt, seed).unwrap();
        let client = login.options().connect(&nats.url).await.unwrap();
        let jobs = client.subscribe(JOBS).await.unwrap();
        client.flush().await.unwrap();
        tokio::spawn(login.keep_fresh(
            client.clone(),
            http(),
            platform.url.clone(),
            "key".into(),
            QUICK,
        ));
        (client, jobs)
    }

    /// The platform as it answers a node whose row is online: `next` to a renewal, and a
    /// refusal to anything else.
    fn answer(body: &Value, next: &(String, String)) -> (u16, Value) {
        if body["renew"] != true {
            return (
                200,
                json!({"valid": false, "error": "already_running", "message": "already running"}),
            );
        }
        (
            200,
            json!({"valid": true, "nats_user_jwt": next.0, "nats_nkey_seed": next.1}),
        )
    }

    /// Whether `job` reaches the node within three seconds. It is sent over and over, since
    /// the server takes a sign-in a moment before the subscriptions that follow it.
    async fn arrives(nats: &SignedNats, jobs: &mut async_nats::Subscriber, job: &str) -> bool {
        for _ in 0..30 {
            nats.send(JOBS, job);
            let tick = tokio::time::sleep(Duration::from_millis(100));
            tokio::pin!(tick);
            loop {
                tokio::select! {
                    _ = &mut tick => break,
                    got = jobs.next() => match got {
                        Some(m) if m.payload.as_ref() == job.as_bytes() => return true,
                        Some(_) => {}
                        None => return false,
                    },
                }
            }
        }
        false
    }

    /// Waits up to ten seconds for the server to have taken `n` sign-ins.
    async fn signed_in(nats: &SignedNats, n: usize) -> Vec<String> {
        for _ in 0..200 {
            if nats.logins().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        nats.logins()
    }

    /// The server ends a connection when its credential runs out, and the client would offer
    /// that same one for good. The node has signed in with the next by then.
    #[tokio::test]
    async fn a_node_still_gets_its_jobs_after_its_first_credential_ran_out() {
        let nats = SignedNats::start().await;
        let (first, next) = (nats_credential(4), nats_credential(600));
        let given = next.clone();
        let platform = FakePlatform::start(move |_, body| answer(body, &given)).await;
        let started = Instant::now();
        let (_client, mut jobs) = node(&nats, &platform, &first).await;
        assert!(arrives(&nats, &mut jobs, "first").await);

        assert_eq!(
            signed_in(&nats, 2).await,
            [first.0.clone(), next.0.clone()],
            "the node did not sign in with a new credential"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "it signed in again only once the first had run out: {:?}",
            started.elapsed()
        );
        tokio::time::sleep(Duration::from_secs(5).saturating_sub(started.elapsed())).await;
        assert!(
            arrives(&nats, &mut jobs, "later").await,
            "a job sent after the first credential ran out did not arrive"
        );
        assert_eq!(nats.logins().len(), 2);
        assert_eq!(platform.count("/api/v1/authorize-node"), 1);
        let (_, asked) = platform.requests().remove(0);
        assert_eq!(asked["api_key"], "key");
        assert_eq!(asked["force"], false);
    }

    /// A platform that is away when the node first asks is asked again, here until after the
    /// credential has run out.
    #[tokio::test]
    async fn a_renewal_that_fails_is_tried_again() {
        let nats = SignedNats::start().await;
        let (first, next) = (nats_credential(2), nats_credential(600));
        let (given, started) = (next.clone(), Instant::now());
        let platform = FakePlatform::start(move |_, body| {
            if started.elapsed() < Duration::from_secs(3) {
                return (503, json!({}));
            }
            answer(body, &given)
        })
        .await;
        let (_client, mut jobs) = node(&nats, &platform, &first).await;

        assert_eq!(signed_in(&nats, 2).await, [first.0, next.0]);
        assert!(platform.count("/api/v1/authorize-node") > 1);
        assert!(arrives(&nats, &mut jobs, "later").await);
    }

    /// A credential the server no longer takes, though its time is not up.
    #[tokio::test]
    async fn a_node_whose_credential_is_refused_gets_another() {
        let nats = SignedNats::start().await;
        let (first, next) = (nats_credential(600), nats_credential(600));
        let given = next.clone();
        let platform = FakePlatform::start(move |_, body| answer(body, &given)).await;
        let (_client, mut jobs) = node(&nats, &platform, &first).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(platform.count("/api/v1/authorize-node"), 0);

        nats.revoke(&first.0);
        assert_eq!(signed_in(&nats, 2).await, [first.0, next.0]);
        assert!(arrives(&nats, &mut jobs, "later").await);
    }

    /// Renewal is due at half the credential's own time, by whichever clock says more has
    /// passed: a machine that slept through it must not wait for its uptime to catch up, and
    /// one whose clock was set back must not wait for that clock to come round again.
    #[test]
    fn a_credential_is_half_spent_by_either_clock() {
        const DAY: Duration = Duration::from_secs(24 * 3600);
        let (jwt, seed) = nats_credential(7 * 24 * 3600);
        let mut held = Held::new(&jwt, &seed).unwrap();
        assert_eq!(held.lasts, Some(7 * DAY));
        assert!(!held.half_spent());
        held.got.1 = SystemTime::now() - 3 * DAY;
        assert!(!held.half_spent());
        held.got.1 = SystemTime::now() - 4 * DAY;
        assert!(held.half_spent());
        held.got = (Instant::now(), SystemTime::now() + DAY);
        assert!(!held.half_spent());
        held.lasts = Some(Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(15));
        assert!(held.half_spent());
        held.lasts = Some(Duration::ZERO);
        assert!(held.half_spent());
        held.lasts = None;
        assert!(!held.half_spent());
    }

    /// Heartbeats go over HTTP and carry on while NATS is down. One that said online then had
    /// scans sent to a node that could not get them.
    #[test]
    fn a_node_nats_cannot_reach_does_not_say_it_is_online() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut reach = Reach::default();
        assert_eq!(reach.status(true, at(0)), "online");
        // Down for a moment, as while it signs in again.
        assert_eq!(reach.status(false, at(5)), "online");
        assert_eq!(reach.status(true, at(10)), "online");
        assert_eq!(reach.status(false, at(15)), "online");
        assert_eq!(reach.status(false, at(30)), "online");
        assert_eq!(reach.status(false, at(35)), "offline");
        assert_eq!(reach.status(false, at(600)), "offline");
        assert_eq!(reach.status(true, at(605)), "online");
    }
}
