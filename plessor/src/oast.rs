//! OAST client (out-of-band). Confirms blind vulnerabilities by making the target
//! call back to the Crossfyre OAST server and reading the (encrypted) interaction.
//!
//! Zero-knowledge: plessor generates an RSA keypair per scan and registers the
//! PUBLIC key with the OAST server; the server seals every interaction to it, so
//! neither the server nor Crossfyre can read the contents, only plessor, holding the
//! private key, decrypts on poll. Each template gets a fresh correlation id (bound
//! to the same scan keypair) so callbacks stay attributable per check.
//!
//! Enabled only when PLESSOR_OAST_DOMAIN + PLESSOR_OAST_API_URL are set.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use base64::Engine as _;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use serde_json::{Value, json};
use sha2::Sha256;
use std::time::Duration;
use transport::Client;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}
fn b64d(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
}

fn rand_alnum(n: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

/// A per-scan OAST client: one RSA keypair, reused across the scan's correlations.
pub struct OastClient {
    /// Callback domain pool. Each payload picks one at random so a single scan's
    /// callbacks are spread across domains rather than concentrated on one that a
    /// WAF could blocklist. All are backed by the same OAST store + poll API.
    domains: Vec<String>,
    api_base: String,
    priv_key: RsaPrivateKey,
    pubkey_b64: String,
}

/// A registered correlation (per template): the id embedded in payloads and the
/// secret that authorizes polling it.
pub struct OastReg {
    corr_id: String,
    secret: String,
}

impl OastReg {
    /// A fresh correlation id and secret, not yet registered.
    pub fn fresh() -> OastReg {
        OastReg {
            corr_id: rand_alnum(CORR_LEN),
            secret: rand_alnum(32),
        }
    }

    /// A correlation kept from before, to register again or poll.
    pub fn from_parts(corr_id: &str, secret: &str) -> OastReg {
        OastReg {
            corr_id: corr_id.to_string(),
            secret: secret.to_string(),
        }
    }

    pub fn corr_id(&self) -> &str {
        &self.corr_id
    }

    pub fn secret(&self) -> &str {
        &self.secret
    }
}

impl OastClient {
    /// Build a client (generating a fresh keypair) if OAST is configured.
    pub fn from_env() -> Option<OastClient> {
        // PLESSOR_OAST_DOMAIN may be a comma-separated pool of callback domains.
        let domains: Vec<String> = std::env::var("PLESSOR_OAST_DOMAIN")
            .ok()?
            .split(',')
            .map(String::from)
            .collect();
        let api_base = std::env::var("PLESSOR_OAST_API_URL").ok()?;
        Self::from_spec(domains, &api_base)
    }

    /// Build a client from an explicit endpoint spec (the node resolves the
    /// workspace's selected OAST endpoint and hands it to plessor per scan). This
    /// takes precedence over the node's env fallback so a scan can target a BYO
    /// (self-hosted) OAST or the managed pool per the user's choice.
    pub fn from_spec(domains: Vec<String>, api_url: &str) -> Option<OastClient> {
        let domains: Vec<String> = domains
            .iter()
            .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let api_base = api_url.trim().trim_end_matches('/');
        if domains.is_empty() || api_base.is_empty() {
            return None;
        }
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).ok()?;
        Self::with_priv_key(domains, api_base, priv_key)
    }

    /// A client holding a key kept from before, as [`OastClient::key_b64`] gave it, so
    /// correlations registered before a restart can still be polled and kept alive.
    pub fn with_key(domains: Vec<String>, api_url: &str, key_b64: &str) -> Option<OastClient> {
        let der = b64d(key_b64)?;
        let priv_key = RsaPrivateKey::from_pkcs1_der(&der).ok()?;
        let domains: Vec<String> = domains
            .iter()
            .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let api_base = api_url.trim().trim_end_matches('/');
        if domains.is_empty() || api_base.is_empty() {
            return None;
        }
        Self::with_priv_key(domains, api_base, priv_key)
    }

    fn with_priv_key(
        domains: Vec<String>,
        api_base: &str,
        priv_key: RsaPrivateKey,
    ) -> Option<OastClient> {
        let der = RsaPublicKey::from(&priv_key).to_pkcs1_der().ok()?;
        Some(OastClient {
            domains,
            api_base: api_base.to_string(),
            priv_key,
            pubkey_b64: b64(der.as_bytes()),
        })
    }

    /// The private key, PKCS#1 DER in base64, for whoever keeps the client across
    /// restarts. It opens every interaction sealed to this client: keep it as a secret.
    pub fn key_b64(&self) -> Option<String> {
        let der = self.priv_key.to_pkcs1_der().ok()?;
        Some(b64(der.as_bytes()))
    }

    /// Register a fresh correlation for one template. None if registration fails.
    pub async fn register(&self, http: &Client) -> Option<OastReg> {
        let reg = OastReg::fresh();
        self.register_as(http, &reg).await.then_some(reg)
    }

    /// Register `reg` with this client's key, or register it again to keep it alive: the
    /// server keeps a registration for an hour, and refreshes one whose secret matches.
    pub async fn register_as(&self, http: &Client, reg: &OastReg) -> bool {
        let Ok(resp) = http
            .post(format!("{}/register", self.api_base))
            .json(
                &json!({ "corr_id": reg.corr_id, "pubkey": self.pubkey_b64, "secret": reg.secret }),
            )
            .timeout(Duration::from_secs(10))
            .send()
            .await
        else {
            return false;
        };
        resp.json::<Value>()
            .await
            .is_ok_and(|body| body["ok"].as_bool().unwrap_or(false))
    }

    /// The callback host for a correlation, plus the marker that identifies THIS
    /// payload within it.
    ///
    /// One correlation can carry any number of payloads: the hostname already
    /// ends in thirteen random characters, and the server seals the full
    /// hostname it was asked for. That marker is what lets a single poll at the
    /// end of a scan say WHICH injection point called back, instead of every
    /// payload needing its own registration and its own blocking wait.
    pub fn host_marked(&self, reg: &OastReg) -> (String, String) {
        use rand::Rng;
        let domain = if self.domains.len() == 1 {
            &self.domains[0]
        } else {
            &self.domains[rand::thread_rng().gen_range(0..self.domains.len())]
        };
        let marker = rand_alnum(13);
        (format!("{}{}.{}", reg.corr_id, marker, domain), marker)
    }

    /// Poll once and return the hostnames that were actually called back.
    ///
    /// The sealed plaintext carries `full_host`, so a batched scan can match a
    /// callback to the payload that caused it. Only interactions we can decrypt
    /// count, which is what makes a callback proof: nobody else can produce one
    /// sealed to this scan's key.
    pub async fn poll_hosts(&self, http: &Client, reg: &OastReg) -> Vec<String> {
        self.poll(http, reg)
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|v| v["full_host"].as_str())
            .map(str::to_ascii_lowercase)
            .collect()
    }

    /// Poll once and return every interaction that opened with this client's key, as the
    /// server sealed it: `protocol`, `full_host`, `remote_addr`, `at_unix`, `detail` and
    /// `raw`. The server hands each interaction over once. `None` when the poll itself
    /// failed, which is not the same as nothing having called back.
    pub async fn poll(&self, http: &Client, reg: &OastReg) -> Option<Vec<Value>> {
        let resp = http
            .post(format!("{}/poll", self.api_base))
            .json(&json!({ "corr_id": reg.corr_id, "secret": reg.secret }))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .ok()?;
        let body = resp.json::<Value>().await.ok()?;
        if !body["ok"].as_bool().unwrap_or(false) {
            return None;
        }
        Some(
            body["interactions"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|it| it["enc"].as_str())
                        .filter_map(|enc| self.decrypt(enc))
                        .filter_map(|plain| serde_json::from_slice::<Value>(&plain).ok())
                        .collect()
                })
                .unwrap_or_default(),
        )
    }

    /// Decrypt a sealed interaction blob {k,n,c} with our private key.
    fn decrypt(&self, enc: &str) -> Option<Vec<u8>> {
        let blob: Value = serde_json::from_str(enc).ok()?;
        let k = b64d(blob["k"].as_str()?)?;
        let n = b64d(blob["n"].as_str()?)?;
        let c = b64d(blob["c"].as_str()?)?;
        let aes_key = self.priv_key.decrypt(Oaep::new::<Sha256>(), &k).ok()?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
        cipher.decrypt(Nonce::from_slice(&n), c.as_ref()).ok()
    }

    pub async fn deregister(&self, http: &Client, reg: &OastReg) {
        let _ = http
            .post(format!("{}/deregister", self.api_base))
            .json(&json!({ "corr_id": reg.corr_id, "secret": reg.secret }))
            .timeout(Duration::from_secs(5))
            .send()
            .await;
    }
}

/// Correlation id length, must match the OAST server's `store::CORR_LEN`.
pub const CORR_LEN: usize = 20;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// A listener that keeps each request it is sent and answers with no interactions.
    fn api() -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = r#"{"ok":true,"count":0,"interactions":[]}"#;
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        (port, seen)
    }

    /// The secret that authorises a poll travels in the request body, never in the URL,
    /// which proxies and access logs keep.
    #[tokio::test]
    async fn a_poll_sends_its_secret_in_the_body() {
        let (port, seen) = api();
        let priv_key = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
        let oc = OastClient {
            domains: vec!["oast.example".into()],
            api_base: format!("http://127.0.0.1:{port}"),
            pubkey_b64: String::new(),
            priv_key,
        };
        let reg = OastReg {
            corr_id: "abcdefghij0123456789".into(),
            secret: "the-poll-secret".into(),
        };
        let http = transport::build_client(Default::default(), &transport::Egress::Direct).unwrap();
        assert!(oc.poll_hosts(&http, &reg).await.is_empty());

        let sent = seen.lock().unwrap();
        let request = sent.first().expect("the poll reached the API");
        let line = request.lines().next().unwrap_or("");
        assert!(line.starts_with("POST /poll "), "{line}");
        assert!(!line.contains("the-poll-secret"), "{line}");
        assert!(
            request.contains(r#""secret":"the-poll-secret""#),
            "{request}"
        );
        assert!(
            request.contains(r#""corr_id":"abcdefghij0123456789""#),
            "{request}"
        );
    }
}
