//! OAST client (out-of-band). Confirms blind vulnerabilities by making the target
//! call back to the Crossfyre OAST server and reading the (encrypted) interaction.
//!
//! Zero-knowledge: plessor generates an RSA keypair per scan and registers the
//! PUBLIC key with the OAST server; the server seals every interaction to it, so
//! neither the server nor Crossfyre can read the contents, only plessor, holding the
//! private key, decrypts on poll. A scan registers one correlation id, and each payload
//! puts a marker of its own before it in the host name, so callbacks stay attributable per
//! check.
//!
//! Enabled only when PLESSOR_OAST_DOMAIN + PLESSOR_OAST_API_URL are set.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use base64::Engine as _;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::rand_core::TryCryptoRng;
use rsa::sha2::Sha256;
use rsa::{PrivateKey, PublicKey};
use serde_json::{Value, json};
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
    priv_key: PrivateKey,
    pubkey_b64: String,
}

/// A registered correlation, one for a scan: the id embedded in payloads and the
/// secret that authorizes polling it.
pub struct OastReg {
    corr_id: String,
    secret: String,
}

/// One thing that reached the server under a correlation, as far as the checks read it.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Callback {
    /// The host that was called, lower case.
    pub host: String,
    /// Whether a request came. When none did, the host's name was looked up and no more.
    pub requested: bool,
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
        let priv_key = PrivateKey::new(&mut getrandom::SysRng, 2048).ok()?;
        Self::with_priv_key(domains, api_base, priv_key)
    }

    /// A client holding a key kept from before, as [`OastClient::key_b64`] gave it, so
    /// correlations registered before a restart can still be polled and kept alive.
    pub fn with_key(domains: Vec<String>, api_url: &str, key_b64: &str) -> Option<OastClient> {
        let der = b64d(key_b64)?;
        let priv_key = PrivateKey::from_pkcs1_der(&der).ok()?;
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
        priv_key: PrivateKey,
    ) -> Option<OastClient> {
        let der = PublicKey::from(&priv_key).to_pkcs1_der().ok()?;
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
    /// hostname it was asked for. That marker is what lets the callbacks read
    /// while a scan runs say WHICH injection point called back, instead of every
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

    /// Poll once and return the callbacks the OAST server reports, or None when the poll
    /// itself failed, which loses what it would have handed over.
    ///
    /// The sealed plaintext carries `full_host`, so a batched scan can match a
    /// callback to the payload that caused it. Only interactions that open with this
    /// scan's private key count. A seal keeps an interaction confidential on its way
    /// from the server to this client, and proves no more than that: the server holds
    /// the public key and can seal anything, so a seal is not proof that the callback
    /// really happened.
    pub async fn callbacks(&self, http: &Client, reg: &OastReg) -> Option<Vec<Callback>> {
        let came = self.poll(http, reg).await?;
        Some(
            came.iter()
                .filter_map(|v| {
                    Some(Callback {
                        host: v["full_host"].as_str()?.to_ascii_lowercase(),
                        requested: v["protocol"] != "dns",
                    })
                })
                .collect(),
        )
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
        // Blinded with the system RNG, so the time the private-key operation takes does
        // not follow the ciphertext.
        self.decrypt_blinded_by(&mut getrandom::SysRng, enc)
    }

    /// [`OastClient::decrypt`] with the RNG that blinds the private-key operation handed
    /// in. A test hands in one that counts its draws, to tell whether a seal cost that
    /// operation.
    fn decrypt_blinded_by<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        enc: &str,
    ) -> Option<Vec<u8>> {
        let blob: Value = serde_json::from_str(enc).ok()?;
        let k = b64d(blob["k"].as_str()?)?;
        let n = b64d(blob["n"].as_str()?)?;
        let c = b64d(blob["c"].as_str()?)?;
        // from_slice panics on a wrong length, and the server decides both lengths. The
        // nonce is checked first, so a malformed seal costs no private-key operation.
        if n.len() != 12 {
            return None;
        }
        let aes_key = self
            .priv_key
            .oaep_decrypt_with_rng::<Sha256, _>(rng, &k)
            .ok()?;
        if aes_key.len() != 32 {
            return None;
        }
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

/// The OAST server's API on loopback, for the tests of the checks that wait on callbacks.
#[cfg(test)]
#[cfg(feature = "daemon")]
pub(crate) mod fake {
    use super::*;
    use crate::listen::Listening;
    use rsa::pkcs1::DecodeRsaPublicKey;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// What called: the poll it is there for, counted from 0, the protocol and the host.
    pub(crate) type Calls = Arc<Mutex<Vec<(usize, &'static str, String)>>>;

    /// An API that hands out `calls`, each once and sealed to the key it was registered
    /// with.
    #[derive(Clone, Default)]
    pub(crate) struct Api {
        pub calls: Calls,
        /// Set, it refuses every poll, as a server that let the registration go does.
        pub lost: Arc<AtomicBool>,
        /// How many times it was registered with, and polled.
        pub registered: Arc<AtomicUsize>,
        pub polled: Arc<AtomicUsize>,
    }

    impl Api {
        /// Serve it, at the address this gives.
        pub(crate) fn serve(&self) -> String {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let api = self.clone();
            std::thread::spawn(move || {
                let mut key = None;
                for s in l.incoming() {
                    let Ok(mut s) = s else { return };
                    let mut got = Vec::new();
                    let mut buf = [0u8; 8192];
                    while !got.ends_with(b"}") {
                        match s.read(&mut buf) {
                            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                            _ => break,
                        }
                    }
                    let text = String::from_utf8_lossy(&got).into_owned();
                    let body = api.answer(&text, &mut key).to_string();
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
            format!("http://127.0.0.1:{port}")
        }

        fn answer(&self, request: &str, key: &mut Option<PublicKey>) -> Value {
            let (head, sent) = request.split_once("\r\n\r\n").unwrap_or_default();
            let sent: Value = serde_json::from_str(sent).unwrap_or_default();
            let mut interactions = Vec::new();
            if head.starts_with("POST /register ") {
                let der = b64d(sent["pubkey"].as_str().unwrap()).unwrap();
                *key = PublicKey::from_pkcs1_der(&der).ok();
                self.registered.fetch_add(1, Ordering::SeqCst);
            } else if head.starts_with("POST /poll ") {
                let poll = self.polled.fetch_add(1, Ordering::SeqCst);
                if self.lost.load(Ordering::SeqCst) {
                    return json!({"ok": false, "error": "unknown correlation id or bad secret"});
                }
                let key = key.as_ref().unwrap();
                self.calls.lock().unwrap().retain(|(from, protocol, host)| {
                    if *from <= poll {
                        interactions.push(json!({"enc": seal(key, protocol, host)}));
                    }
                    *from > poll
                });
            }
            json!({"ok": true, "interactions": interactions})
        }

        /// A client of this API, and an HTTP client to reach it with.
        pub(crate) fn client(&self) -> (Arc<OastClient>, Client) {
            let oc = OastClient::with_priv_key(
                vec!["oast.example".into()],
                &self.serve(),
                PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap(),
            )
            .unwrap();
            let http =
                transport::build_client(Default::default(), &transport::Egress::Direct).unwrap();
            (Arc::new(oc), http)
        }
    }

    /// A client of an API that hands out `calls`, and a pass's correlation there.
    pub(crate) async fn registered(calls: Calls) -> (Arc<OastClient>, Listening) {
        let api = Api {
            calls,
            ..Api::default()
        };
        let (oc, http) = api.client();
        let listening = Listening::start(&oc, &http).await.expect("registered");
        (oc, listening)
    }

    fn seal(key: &PublicKey, protocol: &str, host: &str) -> String {
        let (data_key, nonce) = ([7u8; 32], [9u8; 12]);
        let plain = json!({"protocol": protocol, "full_host": host}).to_string();
        let c = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&data_key))
            .encrypt(Nonce::from_slice(&nonce), plain.as_bytes())
            .unwrap();
        let k = key
            .oaep_encrypt_with_rng::<Sha256, _>(&mut getrandom::SysRng, &data_key)
            .unwrap();
        json!({"k": b64(&k), "n": b64(&nonce), "c": b64(&c)}).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::rand_core::TryRng;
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

    /// A key made for this test by a client built on rsa 0.9, in the form that client kept
    /// it in oast.json, and its public half as that client registered it. It guards
    /// nothing. The oast crate's tests hold the same public half.
    const KEY_09: &str = concat!(
        "MIIEpAIBAAKCAQEA0qvwFsyMXFlYAqnDtHSfICMSY37JagBwt9u0KFMcy9V1zrDKd3oG3VCXgVZw",
        "HEKlWNzOrGzokpkbwxLBrpFB0eJ0mEcLFY58YH2E5YiK8XKCC+HVfSVC8WWahl6ChSju5srGF3KF",
        "SHnBLmzBPQduqSDcbA7g2YGwdNIYTaKOE7XquVy8L2gQReV5BNY5JM8wx10mfz3sMr2xUMBl/YM8",
        "Wn9D3sXYNR+eEKzTUM2rGoGENgA5JU0hp0eLmdElPlkF9r8pWG8pgXJEn52MpSvqDczFfL4R2aHR",
        "zQy9rSEvh7LC9sjGUKrM+Wg2pww1mqrKB0gHaOq/HieYpDfcO6xBwQIDAQABAoIBAHYNCvh7npuR",
        "JRQ49QWF5DUp8f/25/6SSJd+cbG3AQfnkaBEyO+yXW5e3scHHMN5RRZKhTVxwdGEIl5pgEbF9tAZ",
        "yaQbC0cFFQUs0O+eV918gQsPfYYm/yAuAy0QgKsFiPmi3uX8slsufuX44z/DjmsPkvSqUa0QU0Tj",
        "BeNbF6pK3d9ieacmpwV+o4A8mJxR1PTzU2+ug4qT0+N2xnpNqiTDBy4zZWx8eXTEvVbQjOeCtKC0",
        "/8Xv536EFOYi8QQSAtWZcRLpbKSD+79OAmfhrMzLfH5xhut4IVlzikyJjN2rewYkzFbLmgxPbAuY",
        "ZXu/Zw6KNCXaI5M/U+WZZTnVd9ECgYEA4YQ0/bFRHvhgxwgbWb9E7sSxC9839rj7YeA9H867cs4t",
        "2yNtPht6Mu6ksqR/ot2oA4aOg4nSMLZ1QmhcESwXZ5hQR8eQfhtsf80JaqYPmqSvI+iGzLqON7Zp",
        "CJgRdlPPy1ee4J1sxca+B8/LduL/xfLLqInXAQDk33lCLlidvK8CgYEA7yYKNUQBfCJ0UhNCYaKI",
        "UzH9KL270lWncO7HhRSuKLnfK4vl5CHUqvMzIy+KQ0t9w7Giub3VzdifEVOk0jeLJ89qdPTfAdou",
        "eiex+/pXh8Ywf9qp8jA7TXP84Y5iY4WHDs9DpPwolGbE5J8QcWUgTZFeNaiwIdgzT0JYVwG85I8C",
        "gYBWPkAhsPkL9gLUutXy2YHcKh5nIuN9GDsSsDXP/ziSbCT/RCoX8VwnNDqKEvy45TnGt2OzDDb0",
        "6CIp1k03R/xfYtF40eoBQC2bJmdugLlA87AC9H7wtnuC9OBwJ++tp9m0svqQfcPGUv4DcMUn3yHf",
        "qr2V47j0qknc6LuVi9AvAwKBgQDD/qoZE34gDWDFr1EVEY6mmG6BiFY5QMe0z40nbVZ6vDLBzqr/",
        "eBaCcET1zk2Db4hH7PqPPZzPUnyzR5jqTGk4nE4EQnfOXdD/fi7pczdvaCdxcXUcrxi7FpcnCHls",
        "VQ/mPEmVGq/rR/qP4CkqthVuXPgYBAMuCbGrgJVD4YG80wKBgQDSktRPwOIxLiC4ce0tYzKBx9kq",
        "S8QKuFl3uJOzd3Ib4oZL8b0X5nB/1pR0yFR4ziZ0tgYWiu4AX5bVFUuGF28zX6pRmhC2T+cqcEZG",
        "N2v5xfeALvEJ+otfg4qXEfJUjqdTaTSKw+n/mpz54s5p2uHspGdX9xjsz3MNoiVb+GCHDg==",
    );
    const PUBKEY_09: &str = concat!(
        "MIIBCgKCAQEA0qvwFsyMXFlYAqnDtHSfICMSY37JagBwt9u0KFMcy9V1zrDKd3oG3VCXgVZwHEKl",
        "WNzOrGzokpkbwxLBrpFB0eJ0mEcLFY58YH2E5YiK8XKCC+HVfSVC8WWahl6ChSju5srGF3KFSHnB",
        "LmzBPQduqSDcbA7g2YGwdNIYTaKOE7XquVy8L2gQReV5BNY5JM8wx10mfz3sMr2xUMBl/YM8Wn9D",
        "3sXYNR+eEKzTUM2rGoGENgA5JU0hp0eLmdElPlkF9r8pWG8pgXJEn52MpSvqDczFfL4R2aHRzQy9",
        "rSEvh7LC9sjGUKrM+Wg2pww1mqrKB0gHaOq/HieYpDfcO6xBwQIDAQAB",
    );

    /// An interaction a server built on rsa 0.9 sealed to that key. The oast crate's tests
    /// seal it again from the same data key, nonce and OAEP seed and get the same bytes.
    const K_09: &str = concat!(
        "bjXSZs6DOKYGhKDY4PKPXOkFl4HTjCk3K1b9nYCTenwIEgG0RM8pkwdcaOqECkZygyiCpRoHMq7x",
        "A96WTgLuKBF4VZNLVFEJrm78pREQR8EmRhslzYVCK2x+Lx4tzIVwqUvd/RTRAulSMKCFNsBOVUTr",
        "TCpglNWIrn2Vxvtrpf416wC1mYXmo6zwnJBeabe70nw3PAQUF2bshxX0AaDqP630+wriWWgpmG5/",
        "8aJOXzcpbFAiOYwOVrP9+ajNuxuZz/iYJ+TymDhe2sGAvNXA4uD0DbuVHhwFvpDtkbeTvK82ci+6",
        "Vqlsm/RICYuBJyLqyTE+fL2S8ugOEBKmLZIjyw==",
    );
    const N_09: &str = "oKGio6Slpqeoqaqr";
    const C_09: &str = concat!(
        "nToMXyq/bdwNCaXpJR6urVKAe3bn2y4z9GFV8l2RV2CwFSOayUU7VDWsNfo6TrbPcCN/OVqnLht2",
        "LDoqkQm3xZrT5BxEi4GYlY+PdOrs4Ji/bsbLsaTGG4oRTLiLuHytvaobhTGAuLmy+Wck2v2DQVxy",
        "W5/pA64JH//ulIR50CmgZdEWv2C6NXZ70qlgK+b0svuPFl3Eg5O+97DHl4rBE0hAw2k=",
    );

    /// A key kept by a released client still loads, is registered and kept again as the
    /// same bytes, so a released server and a released client read what this one sends
    /// and writes, and it opens what a released server sealed.
    #[test]
    fn a_key_and_a_seal_from_rsa_0_9_open() {
        let oc = OastClient::with_key(vec!["oast.example".into()], "https://oast.example", KEY_09)
            .expect("the kept key loads");
        assert_eq!(oc.pubkey_b64, PUBKEY_09);
        assert_eq!(oc.key_b64().as_deref(), Some(KEY_09));

        let sealed = json!({ "k": K_09, "n": N_09, "c": C_09 }).to_string();
        let plain = oc.decrypt(&sealed).expect("the interaction opens");
        let interaction: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(
            interaction["full_host"],
            "abcdefghij0123456789q8w4e7r1t5y2u.oast.example"
        );
        assert_eq!(interaction["at_unix"], 1_765_500_000);
    }

    /// A server that seals a data key or a nonce of the wrong length gets its interaction
    /// dropped, not the scan or the MCP server that polled it.
    #[test]
    fn a_seal_of_the_wrong_shape_is_dropped() {
        let oc = OastClient::with_key(vec!["oast.example".into()], "https://oast.example", KEY_09)
            .expect("the kept key loads");
        let short_nonce = json!({ "k": K_09, "n": b64(&[0u8; 8]), "c": C_09 }).to_string();
        assert!(oc.decrypt(&short_nonce).is_none());

        let public = oc.priv_key.to_public_key();
        let short_key = public
            .oaep_encrypt_with_rng::<Sha256, _>(&mut getrandom::SysRng, &[7u8; 16])
            .unwrap();
        let sealed = json!({ "k": b64(&short_key), "n": N_09, "c": C_09 }).to_string();
        assert!(oc.decrypt(&sealed).is_none());
    }

    /// The system RNG, counting the times it is drawn from. rsa blinds a private-key
    /// operation with what it draws, so a count that has not moved means none ran.
    struct Counted(usize);

    impl TryRng for Counted {
        type Error = getrandom::Error;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            self.0 += 1;
            getrandom::SysRng.try_next_u32()
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 += 1;
            getrandom::SysRng.try_next_u64()
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.0 += 1;
            getrandom::SysRng.try_fill_bytes(dst)
        }
    }

    impl TryCryptoRng for Counted {}

    /// A seal with a nonce of the wrong length is dropped before the private-key
    /// operation, which a seal of the right shape pays for.
    #[test]
    fn a_nonce_of_the_wrong_length_costs_no_private_key_operation() {
        let oc = OastClient::with_key(vec!["oast.example".into()], "https://oast.example", KEY_09)
            .expect("the kept key loads");
        let mut rng = Counted(0);
        for len in [8, 16] {
            let sealed = json!({ "k": K_09, "n": b64(&vec![0u8; len]), "c": C_09 }).to_string();
            assert!(oc.decrypt_blinded_by(&mut rng, &sealed).is_none());
            assert_eq!(
                rng.0, 0,
                "the private-key operation ran for a nonce of {len} bytes"
            );
        }

        let sealed = json!({ "k": K_09, "n": N_09, "c": C_09 }).to_string();
        assert!(oc.decrypt_blinded_by(&mut rng, &sealed).is_some());
        assert!(rng.0 > 0, "nothing was drawn for a seal that opened");
    }

    /// The secret that authorises a poll travels in the request body, never in the URL,
    /// which proxies and access logs keep.
    #[tokio::test]
    async fn a_poll_sends_its_secret_in_the_body() {
        let (port, seen) = api();
        let priv_key = PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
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
        assert_eq!(oc.callbacks(&http, &reg).await, Some(Vec::new()));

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
