//! Out-of-band callbacks for the length of a pass: one correlation, registered as the pass
//! starts and kept alive while it runs, and what calls it back read as it comes. Left to
//! the end, a pass longer than the server keeps a registration would lose every callback.

use crate::inject::PendingOob;
use crate::oast::{Callback, OastClient, OastReg};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use transport::Client;

/// How often the callbacks are read and the registration made again. The server keeps a
/// registration for an hour, unless it is set otherwise.
const READ_EVERY: Duration = Duration::from_secs(60);

/// The most callbacks the server keeps for one correlation between two reads, the latest,
/// as the OAST server's `store::Store` does.
const SERVER_KEEPS: usize = 500;

/// The most different callbacks a pass keeps, so that a target calling back without end
/// does not fill the daemon's memory. A pass whose every payload called back would come to
/// a few thousand.
const MOST_KEPT: usize = 50_000;

/// What has called back so far.
#[derive(Default)]
pub struct Heard {
    pub callbacks: HashSet<Callback>,
    /// Whether some that came can be missing: a read failed, or more came than are kept.
    pub missed: bool,
}

impl Heard {
    async fn read(&mut self, oc: &OastClient, http: &Client, reg: &OastReg) {
        match oc.callbacks(http, reg).await {
            Some(came) => self.keep(came),
            None => self.missed = true,
        }
    }

    /// Keep `came`, what one read gave.
    fn keep(&mut self, came: Vec<Callback>) {
        self.missed |= came.len() >= SERVER_KEEPS;
        // What is longer is no host name, only what a request said its host was.
        for callback in came.into_iter().filter(|c| c.host.len() <= 253) {
            if self.callbacks.len() >= MOST_KEPT && !self.callbacks.contains(&callback) {
                self.missed = true;
                return;
            }
            self.callbacks.insert(callback);
        }
    }
}

/// A pass's correlation, with the task that keeps it. Dropped, it stops, so a pass that is
/// cancelled leaves nothing running.
pub struct Listening {
    pub reg: Arc<OastReg>,
    oc: Arc<OastClient>,
    http: Client,
    heard: Arc<Mutex<Heard>>,
    keeping: JoinSet<()>,
}

impl Listening {
    /// Register a correlation with the server of `oc`, tried three times, and keep it. None
    /// when the server would not have it.
    pub async fn start(oc: &Arc<OastClient>, http: &Client) -> Option<Listening> {
        Self::reading_every(oc, http, READ_EVERY).await
    }

    async fn reading_every(
        oc: &Arc<OastClient>,
        http: &Client,
        every: Duration,
    ) -> Option<Listening> {
        let mut registered = None;
        for wait in [0, 500, 1000] {
            tokio::time::sleep(Duration::from_millis(wait)).await;
            registered = oc.register(http).await;
            if registered.is_some() {
                break;
            }
        }
        let reg = Arc::new(registered?);
        let heard = Arc::new(Mutex::new(Heard::default()));
        let mut keeping = JoinSet::new();
        keeping.spawn({
            let (oc, http, reg, heard) = (oc.clone(), http.clone(), reg.clone(), heard.clone());
            async move {
                loop {
                    tokio::time::sleep(every).await;
                    // Read first: a server that had let the registration go refuses the
                    // read, and takes the registration again as if it were new.
                    heard.lock().await.read(&oc, &http, &reg).await;
                    oc.register_as(&http, &reg).await;
                }
            }
        });
        Some(Listening {
            reg,
            oc: oc.clone(),
            http: http.clone(),
            heard,
            keeping,
        })
    }

    /// Everything that called back during the pass, read once more at its end for what the
    /// pass left `pending`, with the correlation then given up. When some can be missing and
    /// something pending was not proven, that is said on `tx`.
    ///
    /// The waits are the grace period for a target that queues its outbound requests. They
    /// end with the first callback, unless one came that is not yet the proof its finding
    /// needs: a lookup arrives before the request it is made for.
    pub async fn collect(
        mut self,
        pending: &[PendingOob],
        tx: &tokio::sync::mpsc::UnboundedSender<serde_json::Value>,
    ) -> Heard {
        // Held until the task is stopped, so it is not stopped between a read's answer and
        // keeping it, and starts no other read whose answer would be lost.
        let mut held = self.heard.lock().await;
        self.keeping.abort_all();
        let mut heard = std::mem::take(&mut *held);
        drop(held);
        if !pending.is_empty() {
            for wait in [0, 2000, 4000] {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                heard.read(&self.oc, &self.http, &self.reg).await;
                let more_to_come = pending
                    .iter()
                    .any(|p| p.called(&heard.callbacks) && !p.answered(&heard.callbacks));
                if !heard.callbacks.is_empty() && !more_to_come {
                    break;
                }
            }
        }
        self.oc.deregister(&self.http, &self.reg).await;
        heard.missed &= pending.iter().any(|p| !p.answered(&heard.callbacks));
        if heard.missed {
            let _ = tx.send(serde_json::json!({
                "type": "log",
                "message": "out-of-band results are INCOMPLETE: the out-of-band server could \
                            not be read every time, or more called back than is kept, so a \
                            callback can be missing. A blind finding's absence from the results \
                            of this run is not evidence."
            }));
        }
        heard
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oast::fake::Api;
    use serde_json::{Value, json};
    use std::sync::atomic::Ordering;
    use tokio::sync::mpsc;

    fn pending(marker: &str) -> PendingOob {
        PendingOob {
            marker: marker.into(),
            finding: json!({"name": marker}),
            needs: crate::inject::Needs::Callback,
        }
    }

    /// Wait for `there`, which something on another task brings about.
    async fn until(there: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !there() {
            assert!(std::time::Instant::now() < deadline, "it never came");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn collected(listening: Listening, pending: &[PendingOob]) -> (Heard, Vec<Value>) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let heard = listening.collect(pending, &tx).await;
        let mut said = Vec::new();
        while let Ok(event) = rx.try_recv() {
            said.push(event);
        }
        (heard, said)
    }

    /// While a pass runs its registration is made again and what called back is read, so a
    /// callback of its first hour proves its finding though the server has let the
    /// registration go by the end. Then the one that did not come is said to be unsettled.
    #[tokio::test]
    async fn a_callback_is_kept_though_the_registration_is_gone_at_the_end() {
        let api = Api::default();
        let (oc, http) = api.client();
        let every = Duration::from_millis(20);
        let listening = Listening::reading_every(&oc, &http, every).await.unwrap();
        let host = "early.oast.example".to_string();
        api.calls.lock().unwrap().push((0, "http", host));
        until(|| {
            api.calls.lock().unwrap().is_empty() && api.registered.load(Ordering::SeqCst) >= 3
        })
        .await;
        api.lost.store(true, Ordering::SeqCst);
        let waited = [pending("early"), pending("late")];
        let (heard, said) = collected(listening, &waited).await;
        assert!(waited[0].proven(&heard.callbacks).is_some());
        assert!(waited[1].proven(&heard.callbacks).is_none());
        assert!(heard.missed);
        assert_eq!(said.len(), 1, "{said:?}");
        let message = said[0]["message"].as_str().unwrap();
        assert!(message.contains("INCOMPLETE"), "{message}");
    }

    /// Nothing is missing when every read was answered, nor when everything waited for came.
    #[tokio::test]
    async fn a_pass_is_not_called_incomplete_for_nothing() {
        for (host, lost) in [("other", false), ("early", true)] {
            let api = Api::default();
            let (oc, http) = api.client();
            let mut listening = Listening::start(&oc, &http).await.unwrap();
            listening.keeping.abort_all();
            listening.heard = Arc::new(Mutex::new(Heard {
                callbacks: [Callback {
                    host: format!("{host}.oast.example"),
                    requested: true,
                }]
                .into(),
                missed: false,
            }));
            api.lost.store(lost, Ordering::SeqCst);
            let (heard, said) = collected(listening, &[pending("early")]).await;
            assert!(!heard.missed, "{host}");
            assert_eq!(said, [] as [Value; 0], "{host}");
        }
    }

    /// The server hands over its latest 500 callbacks, so a read of that many can be short
    /// of some, and one of fewer is not. A pass keeps each once, up to its own bound, and
    /// says when more came.
    #[test]
    fn more_callbacks_than_are_kept_can_leave_some_out() {
        let came = |from: usize, n: usize| -> Vec<Callback> {
            (from..from + n)
                .map(|n| Callback {
                    host: format!("n{n}.oast.example"),
                    requested: false,
                })
                .collect()
        };
        let mut heard = Heard::default();
        heard.keep(came(0, SERVER_KEEPS - 1));
        heard.keep(came(0, SERVER_KEEPS - 1));
        assert_eq!((heard.callbacks.len(), heard.missed), (499, false));
        heard.keep(came(0, SERVER_KEEPS));
        assert!(heard.missed);

        let mut heard = Heard::default();
        for from in (0..MOST_KEPT).step_by(100) {
            heard.keep(came(from, 100));
        }
        assert_eq!((heard.callbacks.len(), heard.missed), (MOST_KEPT, false));
        heard.keep(came(MOST_KEPT, 1));
        assert_eq!((heard.callbacks.len(), heard.missed), (MOST_KEPT, true));

        let mut heard = Heard::default();
        heard.keep(vec![Callback {
            host: "a".repeat(254),
            requested: true,
        }]);
        assert!(heard.callbacks.is_empty());
    }

    /// A pass that is cancelled drops its correlation, and nothing polls for it after.
    #[tokio::test]
    async fn a_dropped_pass_stops_reading() {
        let api = Api::default();
        let (oc, http) = api.client();
        let every = Duration::from_millis(10);
        let listening = Listening::reading_every(&oc, &http, every).await.unwrap();
        until(|| api.polled.load(Ordering::SeqCst) >= 2).await;
        drop(listening);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let polled = api.polled.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(api.polled.load(Ordering::SeqCst), polled);
    }
}
