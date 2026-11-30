//! Callback addresses for tests done by hand, on Crossfyre's OAST server.
//!
//! The blind classes, blind XSS in a support desk, SSRF from a webhook, an injection
//! whose only trace is a DNS lookup, are proven by a callback and by nothing else.
//! plessor uses the OAST server inside its own scans; a payload a model types into an
//! app needs an address of its own, and a way to ask later whether it fired. A blind
//! XSS fires when a person opens the ticket, often days after it was sent.
//!
//! So a registration here is kept: the key that opens what is sealed to it, the
//! correlation and its secret, and every hit read so far, in one file in this server's
//! directory that only this user can read. The server forgets a registration an hour
//! after it was made, so each one is made again every half hour until the time the
//! person asked for has passed, and again when this server starts.
//!
//! The protocol and the crypto are plessor's client's (`plessor::oast`): the server
//! seals every interaction to the public key registered with it, so it never holds a
//! hit in the clear, and only the key kept here opens one.

use plessor::oast::{OastClient, OastReg};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Where the OAST server is, as plessor is told: the callback domains and the API.
pub(crate) const DOMAIN_ENV: &str = "PLESSOR_OAST_DOMAIN";
pub(crate) const API_ENV: &str = "PLESSOR_OAST_API_URL";

/// How often a kept registration is made again. The server keeps one for an hour.
pub(crate) const KEEP_ALIVE: Duration = Duration::from_secs(30 * 60);

/// Hits kept per label, the newest; and the most of a callback's request kept.
const HITS_KEPT: usize = 200;
const REQUEST_KEPT: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub domains: Vec<String>,
    pub api: String,
}

impl Endpoint {
    /// From this process's environment, when both are set.
    pub(crate) fn from_env() -> Option<Endpoint> {
        let domains: Vec<String> = std::env::var(DOMAIN_ENV)
            .ok()?
            .split(',')
            .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let api = std::env::var(API_ENV)
            .ok()?
            .trim()
            .trim_end_matches('/')
            .to_string();
        (!domains.is_empty() && !api.is_empty()).then_some(Endpoint { domains, api })
    }
}

/// One label's registration, as it is kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Kept {
    pub label: String,
    pub corr_id: String,
    pub secret: String,
    pub host: String,
    pub created_unix: u64,
    pub keep_until_unix: u64,
    #[serde(default)]
    pub hits: Vec<Value>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    api: String,
    domains: Vec<String>,
    /// The private key, PKCS#1 DER in base64. It opens every hit sealed to these
    /// registrations, which is why the file is this user's alone.
    key: String,
    regs: Vec<Kept>,
}

pub(crate) struct Hand {
    path: PathBuf,
    state: Mutex<Option<File>>,
    pub endpoint: Option<Endpoint>,
    http: transport::Client,
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Hand {
    /// The registrations kept in `dir`, for `endpoint`. Kept ones made with another
    /// endpoint are dropped, as their API is not the one in use.
    pub(crate) fn open(dir: &Path, endpoint: Option<Endpoint>) -> Hand {
        let path = dir.join("oast.json");
        let http = transport::build_client(
            transport::ClientConfig {
                timeout: Some(Duration::from_secs(15)),
                redirect: transport::Redirect::None,
                ..Default::default()
            },
            &transport::Egress::Inherit,
        )
        .unwrap_or_default();
        let state = endpoint.as_ref().and_then(|e| {
            let kept: Option<File> = std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .filter(|f: &File| f.api == e.api && f.domains == e.domains);
            match kept {
                Some(f) if OastClient::with_key(e.domains.clone(), &e.api, &f.key).is_some() => {
                    Some(f)
                }
                _ => Some(File {
                    api: e.api.clone(),
                    domains: e.domains.clone(),
                    key: OastClient::from_spec(e.domains.clone(), &e.api)?.key_b64()?,
                    regs: Vec::new(),
                }),
            }
        });
        let hand = Hand {
            path,
            state: Mutex::new(state),
            endpoint,
            http,
        };
        // A new key is written at once, so another server started on this directory
        // reads it rather than making one of its own.
        if let Ok(guard) = hand.state.lock()
            && let Some(f) = guard.as_ref()
            && !hand.path.exists()
        {
            let _ = hand.save(f);
        }
        hand
    }

    fn save(&self, f: &File) -> std::io::Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(f).map_err(std::io::Error::other)?;
        write_private(&tmp, &bytes)?;
        std::fs::rename(&tmp, &self.path)
    }

    /// A registration for `label` kept until `keep_until_unix`: the one kept already
    /// when there is one, with its time moved to the later of the two. Returns it and
    /// whether it is new.
    pub(crate) async fn new_label(
        &self,
        label: &str,
        keep_until_unix: u64,
    ) -> Result<(Kept, bool), String> {
        let existing = self.with_file(|f| {
            f.regs.iter_mut().find(|r| r.label == label).map(|r| {
                r.keep_until_unix = r.keep_until_unix.max(keep_until_unix);
                r.clone()
            })
        })?;
        if let Some(r) = existing {
            return Ok((r, false));
        }
        let c = self.client()?;
        let client_reg = OastReg::fresh();
        let (host, _) = c.host_marked(&client_reg);
        let ok = c.register_as(&self.http, &client_reg).await;
        if !ok {
            return Err("the OAST server did not take the registration".into());
        }
        let kept = Kept {
            label: label.to_string(),
            corr_id: client_reg.corr_id().to_string(),
            secret: client_reg.secret().to_string(),
            host,
            created_unix: now_unix(),
            keep_until_unix,
            hits: Vec::new(),
        };
        let k = kept.clone();
        self.with_file(move |f| f.regs.push(k))?;
        Ok((kept, true))
    }

    /// Ask the server for what reached `labels` (every kept label when empty), keep it
    /// with what was read before, and give each label's hits, newest first. A label
    /// whose poll failed is named in the second list.
    pub(crate) async fn hits(&self, labels: &[String]) -> Result<(Vec<Kept>, Vec<String>), String> {
        let regs: Vec<Kept> = self.with_file(|f| {
            f.regs
                .iter()
                .filter(|r| labels.is_empty() || labels.contains(&r.label))
                .cloned()
                .collect()
        })?;
        let mut failed = Vec::new();
        for r in &regs {
            let reg = OastReg::from_parts(&r.corr_id, &r.secret);
            let polled = {
                let c = self.client()?;
                c.poll(&self.http, &reg).await
            };
            match polled {
                Some(items) if !items.is_empty() => {
                    let fresh: Vec<Value> = items.iter().map(|i| hit_of(&r.label, i)).collect();
                    let label = r.label.clone();
                    self.with_file(move |f| {
                        if let Some(k) = f.regs.iter_mut().find(|k| k.label == label) {
                            k.hits.extend(fresh);
                            let over = k.hits.len().saturating_sub(HITS_KEPT);
                            k.hits.drain(..over);
                        }
                    })?;
                }
                Some(_) => {}
                None => failed.push(r.label.clone()),
            }
        }
        let out = self.with_file(|f| {
            f.regs
                .iter()
                .filter(|r| labels.is_empty() || labels.contains(&r.label))
                .cloned()
                .collect()
        })?;
        Ok((out, failed))
    }

    /// Make every kept registration again, and forget those whose time has passed.
    pub(crate) async fn keep_alive(&self) {
        let now = now_unix();
        let Ok((live, gone)) = self.with_file(|f| {
            let gone: Vec<Kept> = f
                .regs
                .iter()
                .filter(|r| r.keep_until_unix <= now)
                .cloned()
                .collect();
            f.regs.retain(|r| r.keep_until_unix > now);
            (f.regs.clone(), gone)
        }) else {
            return;
        };
        let Ok(c) = self.client() else { return };
        for r in &gone {
            c.deregister(&self.http, &OastReg::from_parts(&r.corr_id, &r.secret))
                .await;
        }
        for r in &live {
            c.register_as(&self.http, &OastReg::from_parts(&r.corr_id, &r.secret))
                .await;
        }
    }

    /// How many registrations are kept.
    #[cfg(test)]
    pub(crate) fn kept(&self) -> usize {
        self.with_file(|f| f.regs.len()).unwrap_or(0)
    }

    fn client(&self) -> Result<OastClient, String> {
        let guard = self
            .state
            .lock()
            .map_err(|_| "the OAST state is unusable")?;
        let f = guard.as_ref().ok_or("OAST is not set up")?;
        let e = self.endpoint.as_ref().ok_or("OAST is not set up")?;
        OastClient::with_key(e.domains.clone(), &e.api, &f.key)
            .ok_or_else(|| "the kept OAST key is unusable".into())
    }

    /// Run `f` on the kept file and write it back. The file is read again first, as
    /// another crossfyre mcp started for another client keeps its registrations in the
    /// same one.
    fn with_file<R>(&self, f: impl FnOnce(&mut File) -> R) -> Result<R, String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "the OAST state is unusable")?;
        let file = guard.as_mut().ok_or("OAST is not set up")?;
        if let Some(on_disk) = std::fs::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_slice::<File>(&b).ok())
            .filter(|d| d.api == file.api && d.domains == file.domains && d.key == file.key)
        {
            *file = on_disk;
        }
        let out = f(file);
        self.save(file).map_err(|e| {
            format!(
                "could not keep the OAST registrations in {}: {e}",
                self.path.display()
            )
        })?;
        Ok(out)
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

/// One callback, as a hit is kept and shown: when, how, from where, to which name, and
/// what the request said of itself. Everything but `label` came from whoever called.
fn hit_of(label: &str, i: &Value) -> Value {
    let raw = i["raw"].as_str().unwrap_or_default();
    let header = |name: &str| {
        raw.lines()
            .skip(1)
            .take_while(|l| !l.is_empty())
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| v.trim().to_string())
            })
    };
    let detail = i["detail"].as_str().unwrap_or_default();
    let (method, path) = match detail.split_once(' ') {
        Some((m, p)) => (Some(m.to_string()), Some(p.to_string())),
        None => (None, None),
    };
    let at = i["at_unix"].as_u64().unwrap_or(0);
    let mut request: String = raw.chars().take(REQUEST_KEPT).collect();
    if raw.chars().count() > REQUEST_KEPT {
        request.push_str("\n[cut]");
    }
    json!({
        "label": label,
        "at_unix": at,
        "at": chrono::DateTime::from_timestamp(at as i64, 0).map(|t| t.to_rfc3339()),
        "protocol": i["protocol"],
        "source": i["remote_addr"],
        "host": i["full_host"],
        "method": method,
        "path": path,
        "user_agent": header("user-agent"),
        "referer": header("referer"),
        "request": request,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hit_is_read_out_of_the_callback_it_came_from() {
        let i = json!({
            "protocol": "https",
            "full_host": "abc.oast.example",
            "remote_addr": "203.0.113.9",
            "at_unix": 1_764_000_000u64,
            "detail": "GET /x?c=1",
            "raw": "GET /x?c=1\nuser-agent: Mozilla/5.0 Support\nReferer: https://desk.example/t/9\n\nbody",
        });
        let h = hit_of("ticket-9", &i);
        assert_eq!(h["label"], "ticket-9");
        assert_eq!(h["source"], "203.0.113.9");
        assert_eq!(h["method"], "GET");
        assert_eq!(h["path"], "/x?c=1");
        assert_eq!(h["user_agent"], "Mozilla/5.0 Support");
        assert_eq!(h["referer"], "https://desk.example/t/9");
        assert!(h["at"].as_str().unwrap().starts_with("2025-11-24"));
    }
}
