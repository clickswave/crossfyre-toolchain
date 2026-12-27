//! Multi-tenant, zero-knowledge interaction store.
//!
//! A client (a scan) `register`s a correlation id with an RSA public key and a
//! secret. Callbacks to `<corr><rand>.<domain>` are matched to the correlation id,
//! sealed to that public key, and stored. Only the holder of the secret can poll
//! (anti-drain) and only the holder of the private key can read (confidentiality).
//! Callbacks whose correlation id is not registered are dropped, which is what
//! stops the public callback surface being abused as a generic relay.

use crate::crypto;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Correlation id length: the leading chars of the callback's correlation label.
pub const CORR_LEN: usize = 20;

/// Cap on live registrations. `/register` is unauthenticated (it must be, so any
/// node can register), so without a ceiling a public listener can be spammed into
/// memory exhaustion. At the cap, registering a NEW correlation is refused;
/// re-registering an existing one (refresh) still works. Expired entries are
/// reaped every 60s, so this is a burst ceiling, not a hard lifetime quota.
pub const MAX_REGISTRATIONS: usize = 200_000;

/// The longest secret a registration may present. Clients send 32 characters;
/// this is a bound on what is read, not a policy on what is strong enough.
pub const MAX_SECRET: usize = 256;

/// The most interactions kept for one correlation, the newest, and the most bytes
/// they may take. Ordinary callbacks are about 1 KB each once sealed.
const HELD_PER_CORR: usize = 500;
const HELD_BYTES_PER_CORR: usize = 4 * 1024 * 1024;

/// The most bytes of sealed interactions kept in all. The server may have little
/// memory, and a kill loses every registration.
const HELD_BYTES: usize = 256 * 1024 * 1024;

/// The most of a request kept, and of its first line. A callback is proven by its
/// first bytes, and the anonymous sender chooses how long the rest is.
const RAW_MAX: usize = 16 * 1024;
const DETAIL_MAX: usize = 2 * 1024;

/// The longest name DNS can carry, with its trailing dot. Nothing longer was ever
/// looked up, so it is no callback.
const HOST_MAX: usize = 254;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().into()
}

/// The plaintext interaction. This is what gets sealed; the server never persists
/// it in the clear. The fields are private so that [`Interaction::new`], which cuts
/// them, is the only way to make one.
#[derive(Serialize)]
pub struct Interaction {
    /// "http" | "https" | "dns"
    protocol: String,
    full_host: String,
    remote_addr: String,
    at_unix: u64,
    detail: String,
    raw: String,
}

impl Interaction {
    /// A callback received now, with what its sender wrote cut to a bounded length.
    pub fn new(
        protocol: &str,
        full_host: String,
        remote: IpAddr,
        detail: String,
        raw: String,
    ) -> Self {
        Self {
            protocol: protocol.to_string(),
            full_host,
            remote_addr: remote.to_string(),
            at_unix: now_unix(),
            detail: cut(detail, DETAIL_MAX),
            raw: cut(raw, RAW_MAX),
        }
    }
}

/// At most `max` bytes of `s`, saying so when some were left out.
fn cut(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} [cut]", &s[..end])
}

struct Registration {
    pubkey: String, // base64 PKCS#1 DER
    secret_hash: [u8; 32],
    expires_at: u64,
    /// Sealed interactions waiting to be polled, oldest first, and their bytes.
    held: VecDeque<Sealed>,
    held_bytes: usize,
}

impl Registration {
    /// Drop the oldest interaction and return the bytes it took.
    fn drop_oldest(&mut self) -> usize {
        let freed = self.held.pop_front().map_or(0, |s| s.enc.len());
        self.held_bytes -= freed;
        freed
    }
}

/// A stored, sealed interaction. `enc` is the crypto blob {k,n,c}; `protocol` and
/// `at_unix` are kept in the clear only as non-sensitive envelope metadata.
#[derive(Clone, Serialize)]
pub struct Sealed {
    pub protocol: String,
    pub at_unix: u64,
    pub enc: String,
}

/// The non-sensitive envelope of an interaction, for a live operator view.
///
/// Deliberately not the interaction. `detail` and `raw` are the plaintext the
/// server seals and never keeps, and they never reach here: an observer sees
/// only what protocol fired, from where, and against which correlation, which
/// is enough to confirm out-of-band works without weakening the zero-knowledge
/// property.
#[derive(Clone)]
pub struct Envelope {
    pub protocol: String,
    pub remote_addr: String,
    /// A short prefix of the correlation id, enough to tell interactions apart
    /// without logging the full id.
    pub corr_prefix: String,
    pub at_unix: u64,
}

/// Every registration with what it holds, and the bytes held by all of them.
#[derive(Default)]
struct Tables {
    regs: HashMap<String, Registration>,
    held_bytes: usize,
}

impl Tables {
    fn remove(&mut self, corr_id: &str) {
        if let Some(r) = self.regs.remove(corr_id) {
            self.held_bytes -= r.held_bytes;
        }
    }

    /// Keep a sealed interaction for a correlation that is still registered. Past
    /// the correlation's own limits its oldest go, and past `max` in all the
    /// correlations holding the most lose theirs, so filling the server costs
    /// whoever fills it and not a scan waiting for one small callback.
    fn keep(&mut self, corr_id: &str, sealed: Sealed, max: usize) {
        let Some(r) = self.regs.get_mut(corr_id) else {
            return;
        };
        let size = sealed.enc.len();
        r.held.push_back(sealed);
        r.held_bytes += size;
        self.held_bytes += size;
        while r.held.len() > HELD_PER_CORR || r.held_bytes > HELD_BYTES_PER_CORR {
            self.held_bytes -= r.drop_oldest();
        }
        if self.held_bytes > max {
            self.free_down_to(max / 8 * 7);
        }
    }

    /// Halve what each correlation holds, starting with the largest, until no more
    /// than `target` bytes are held. It frees more than it has to, so that a full
    /// server does not sort its correlations for every callback.
    fn free_down_to(&mut self, target: usize) {
        let mut holders: Vec<&mut Registration> = self
            .regs
            .values_mut()
            .filter(|r| r.held_bytes > 0)
            .collect();
        holders.sort_unstable_by_key(|r| std::cmp::Reverse(r.held_bytes));
        for r in holders {
            let half = r.held_bytes / 2;
            while r.held_bytes > half {
                self.held_bytes -= r.drop_oldest();
            }
            if self.held_bytes <= target {
                break;
            }
        }
    }
}

pub struct Store {
    tables: Mutex<Tables>,
    ttl_secs: u64,
    held_max: usize,
    /// Optional live feed of interaction envelopes. `None` unless an operator
    /// attached a dashboard, so the hot path pays nothing when nobody watches.
    observer: Mutex<Option<std::sync::mpsc::Sender<Envelope>>>,
}

impl Store {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            tables: Mutex::new(Tables::default()),
            ttl_secs,
            held_max: HELD_BYTES,
            observer: Mutex::new(None),
        }
    }

    /// Attach a live feed of interaction envelopes. The receiver end drives a
    /// dashboard; only one observer is kept, so a second attach replaces the
    /// first.
    pub fn observe(&self, tx: std::sync::mpsc::Sender<Envelope>) {
        if let Ok(mut o) = self.observer.lock() {
            *o = Some(tx);
        }
    }

    /// Register a correlation id with a public key + secret. False if the pubkey is
    /// malformed, or any field is not the shape a client sends.
    ///
    /// The id must be exactly what a callback can carry, CORR_LEN lowercase letters
    /// and digits, since [`corr_from_host`] matches nothing else. Anything longer
    /// was kept for the life of the registration while never being reachable.
    pub fn register(&self, corr_id: &str, pubkey: &str, secret: &str) -> bool {
        let id_fits = corr_id.len() == CORR_LEN
            && corr_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !id_fits || secret.len() > MAX_SECRET || !crypto::valid_pubkey(pubkey) {
            return false;
        }
        let Ok(mut t) = self.tables.lock() else {
            return false;
        };
        let secret_hash = sha256(secret.as_bytes());
        let expires_at = now_unix() + self.ttl_secs;
        // Refuse a NEW correlation once the table is full; a refresh of one
        // already held is always allowed. Re-registering a held id also
        // requires the same secret, so a leaked correlation id (it travels in
        // the callback host) cannot be hijacked to a new key.
        if let Some(r) = t.regs.get_mut(corr_id) {
            if r.secret_hash != secret_hash {
                return false;
            }
            r.pubkey = pubkey.to_string();
            r.expires_at = expires_at;
            return true;
        }
        if t.regs.len() >= MAX_REGISTRATIONS {
            return false;
        }
        t.regs.insert(
            corr_id.to_string(),
            Registration {
                pubkey: pubkey.to_string(),
                secret_hash,
                expires_at,
                held: VecDeque::new(),
                held_bytes: 0,
            },
        );
        true
    }

    pub fn deregister(&self, corr_id: &str, secret: &str) -> bool {
        let Ok(mut t) = self.tables.lock() else {
            return false;
        };
        let known = t
            .regs
            .get(corr_id)
            .is_some_and(|r| r.secret_hash == sha256(secret.as_bytes()));
        if known {
            t.remove(corr_id);
        }
        known
    }

    /// Seal an interaction to its correlation's public key and store it. Drops the
    /// interaction if the correlation id is unregistered or expired.
    pub fn capture(&self, corr_id: &str, interaction: &Interaction) {
        let pubkey = {
            let t = match self.tables.lock() {
                Ok(t) => t,
                Err(_) => return,
            };
            match t.regs.get(corr_id) {
                Some(r) if r.expires_at > now_unix() => r.pubkey.clone(),
                _ => return, // unregistered / expired -> drop (abuse guard)
            }
        };
        let plaintext = match serde_json::to_vec(interaction) {
            Ok(p) => p,
            Err(_) => return,
        };
        let Some(enc) = crypto::seal_to_pubkey(&pubkey, &plaintext) else {
            return;
        };
        if let Ok(mut t) = self.tables.lock() {
            let sealed = Sealed {
                protocol: interaction.protocol.clone(),
                at_unix: interaction.at_unix,
                enc,
            };
            t.keep(corr_id, sealed, self.held_max);
        }
        tracing::info!(corr = %corr_id, protocol = %interaction.protocol, from = %interaction.remote_addr, "oast interaction sealed");

        // Notify a watching operator with envelope metadata only. A closed
        // receiver (dashboard exited) just clears the slot.
        if let Ok(mut o) = self.observer.lock() {
            if let Some(tx) = o.as_ref() {
                let env = Envelope {
                    protocol: interaction.protocol.clone(),
                    remote_addr: interaction.remote_addr.clone(),
                    corr_prefix: corr_id.chars().take(8).collect(),
                    at_unix: interaction.at_unix,
                };
                if tx.send(env).is_err() {
                    *o = None;
                }
            }
        }
    }

    /// Drain and return the sealed interactions for a correlation id, if the secret
    /// matches.
    pub fn poll(&self, corr_id: &str, secret: &str) -> Option<Vec<Sealed>> {
        let mut t = self.tables.lock().ok()?;
        let r = t.regs.get_mut(corr_id)?;
        if r.secret_hash != sha256(secret.as_bytes()) {
            return None;
        }
        let items = std::mem::take(&mut r.held);
        let freed = std::mem::take(&mut r.held_bytes);
        t.held_bytes -= freed;
        Some(items.into())
    }

    pub async fn gc_loop(&self) {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            self.drop_expired(now_unix());
        }
    }

    fn drop_expired(&self, now: u64) {
        let Ok(mut t) = self.tables.lock() else {
            return;
        };
        let expired: Vec<String> = t
            .regs
            .iter()
            .filter(|(_, r)| r.expires_at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            t.remove(id);
        }
    }
}

/// Extract the 20-char correlation id from a callback host of the form
/// `[extra-labels.]<corr><rand>.<domain>`. Robust to case (DNS 0x20), extra
/// prepended labels (the correlation label is the one adjacent to the domain), and
/// a trailing dot. Returns None if the host is not under the domain or the
/// correlation label is too short, or if the host is longer than a name can be.
pub fn corr_from_host(host: &str, domain: &str) -> Option<String> {
    if host.len() > HOST_MAX {
        return None;
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let d = domain.trim().trim_matches('.').to_ascii_lowercase();
    if d.is_empty() || h == d {
        return None;
    }
    let prefix = h.strip_suffix(&d)?.strip_suffix('.')?;
    // The correlation label sits directly under the domain: the rightmost label.
    let corr_label = prefix.rsplit('.').next()?;
    if corr_label.len() < CORR_LEN {
        return None;
    }
    Some(corr_label[..CORR_LEN].to_string())
}

/// Try to extract a correlation id under any domain in the pool. One box can back
/// several delegated OAST domains (so callbacks are not all concentrated on a
/// single domain a WAF could blocklist); they share this one store and poll API.
pub fn corr_from_any(host: &str, domains: &[String]) -> Option<String> {
    domains.iter().find_map(|d| corr_from_host(host, d))
}

#[cfg(test)]
mod corr_tests {
    use super::{CORR_LEN, corr_from_any, corr_from_host};

    // A 20-char correlation id followed by 13 random chars = the label under the domain.
    const CORR: &str = "abcdefghij0123456789";

    #[test]
    fn extracts_the_correlation_id() {
        assert_eq!(CORR.len(), CORR_LEN);
        let host = format!("{CORR}rand1234567890.oast.example");
        assert_eq!(
            corr_from_host(&host, "oast.example"),
            Some(CORR.to_string())
        );
    }

    #[test]
    fn robust_to_case_trailing_dot_and_extra_labels() {
        let host = format!("EXTRA.{CORR}RAND1234567890.OAST.EXAMPLE.");
        assert_eq!(
            corr_from_host(&host, "oast.example"),
            Some(CORR.to_string())
        );
    }

    #[test]
    fn rejects_off_domain_self_and_short_labels() {
        assert_eq!(corr_from_host("evil.attacker.com", "oast.example"), None);
        assert_eq!(corr_from_host("oast.example", "oast.example"), None);
        assert_eq!(corr_from_host("short.oast.example", "oast.example"), None);
    }

    #[test]
    fn corr_from_any_scans_the_pool() {
        let host = format!("{CORR}rand1234567890.two.example");
        let pool = vec!["one.example".to_string(), "two.example".to_string()];
        assert_eq!(corr_from_any(&host, &pool), Some(CORR.to_string()));
    }
}

#[cfg(test)]
mod register_tests {
    use super::{CORR_LEN, Store};
    use base64::Engine as _;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::{BoxedUint, PrivateKey};

    const CORR: &str = "abcdefghij0123456789";

    fn pubkey(exp: u32) -> String {
        let key =
            PrivateKey::new_with_exp(&mut getrandom::SysRng, 1024, BoxedUint::from(exp)).unwrap();
        let der = key.to_public_key().to_pkcs1_der().unwrap();
        base64::engine::general_purpose::STANDARD.encode(der.as_bytes())
    }

    /// `/register` is open to anyone and every registration is kept until it
    /// expires, so what one may hold is bounded, field by field.
    #[test]
    fn a_registration_holds_only_what_a_client_sends() {
        let store = Store::new(60);
        let key = pubkey(65537);
        assert_eq!(CORR.len(), CORR_LEN);
        assert!(store.register(CORR, &key, "secret"));

        // A correlation id a callback can never carry: callbacks are matched on
        // exactly CORR_LEN lowercase letters and digits.
        let long = format!("{CORR}{}", "x".repeat(2 * 1024 * 1024));
        assert!(!store.register(&long, &key, "secret"));
        assert!(!store.register("ABCDEFGHIJ0123456789", &key, "secret"));
        assert!(!store.register("abcdefghij012345678.", &key, "secret"));

        // A key padded out to megabytes with what the decoder trims away.
        let padded = format!("{}{key}", " ".repeat(2 * 1024 * 1024));
        assert!(!store.register("bbcdefghij0123456789", &padded, "secret"));

        // A secret is hashed, but it is still read whole first.
        let secret = "s".repeat(2 * 1024 * 1024);
        assert!(!store.register("cbcdefghij0123456789", &key, &secret));
    }

    /// Every callback is sealed to the registered key on the server's own time,
    /// so the key may not choose a public exponent that makes that slow.
    #[test]
    fn a_key_with_an_unusual_exponent_is_refused() {
        let store = Store::new(60);
        assert!(!store.register(CORR, &pubkey(3), "secret"));
        assert!(!store.register(CORR, &pubkey((1 << 31) - 1), "secret"));
    }
}

#[cfg(test)]
mod held_tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use rsa::pkcs1::EncodeRsaPublicKey;

    const CORR: &str = "abcdefghij0123456789";

    fn store_with_key() -> (Store, rsa::PrivateKey) {
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let der = key.to_public_key().to_pkcs1_der().unwrap();
        let store = Store::new(60);
        assert!(store.register(CORR, &STANDARD.encode(der.as_bytes()), "secret"));
        (store, key)
    }

    /// The largest callback a sender can make: every byte it chooses is a NUL, which
    /// JSON writes as six characters.
    fn largest() -> Interaction {
        Interaction::new(
            "http",
            format!("{CORR}x.oast.example"),
            IpAddr::from([192, 0, 2, 1]),
            "\0".repeat(400 * 1024),
            "\0".repeat(464 * 1024),
        )
    }

    fn open(key: &rsa::PrivateKey, enc: &str) -> serde_json::Value {
        let blob: serde_json::Value = serde_json::from_str(enc).unwrap();
        let part = |k: &str| STANDARD.decode(blob[k].as_str().unwrap()).unwrap();
        let data_key = key.oaep_decrypt::<rsa::sha2::Sha256>(&part("k")).unwrap();
        let plain = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&data_key))
            .decrypt(Nonce::from_slice(&part("n")), part("c").as_ref())
            .unwrap();
        serde_json::from_slice(&plain).unwrap()
    }

    #[test]
    fn a_huge_callback_is_cut_and_still_says_who_called() {
        let (store, key) = store_with_key();
        store.capture(CORR, &largest());
        let items = store.poll(CORR, "secret").unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].enc.len() < 150_000, "{} bytes", items[0].enc.len());
        let v = open(&key, &items[0].enc);
        assert_eq!(v["protocol"], "http");
        assert_eq!(v["full_host"], format!("{CORR}x.oast.example"));
        assert_eq!(v["remote_addr"], "192.0.2.1");
        assert!(v["raw"].as_str().unwrap().ends_with("\0 [cut]"));
        assert!(v["detail"].as_str().unwrap().ends_with("\0 [cut]"));
    }

    #[test]
    fn a_cut_never_splits_a_character() {
        assert_eq!(cut("aé".into(), 3), "aé");
        assert_eq!(cut("aéb".into(), 2), "a [cut]");
    }

    #[test]
    fn a_host_longer_than_a_name_can_be_is_no_callback() {
        let host = |dots: usize| format!("{}{CORR}.oast.example", "a.".repeat(dots));
        assert_eq!(
            corr_from_host(&host(100), "oast.example").as_deref(),
            Some(CORR)
        );
        assert_eq!(corr_from_host(&host(200), "oast.example"), None);
    }

    #[test]
    fn one_correlation_holds_a_bounded_number_of_bytes() {
        let (store, _) = store_with_key();
        for _ in 0..40 {
            store.capture(CORR, &largest());
        }
        let total = store.tables.lock().unwrap().held_bytes;
        let held: usize = store
            .poll(CORR, "secret")
            .unwrap()
            .iter()
            .map(|s| s.enc.len())
            .sum();
        assert_eq!(total, held);
        assert!(held <= 4 * 1024 * 1024, "{held} bytes");
        assert!(held > 3 * 1024 * 1024, "{held} bytes");
        assert_eq!(store.tables.lock().unwrap().held_bytes, 0);
    }

    fn registration() -> Registration {
        Registration {
            pubkey: String::new(),
            secret_hash: [0; 32],
            expires_at: 100,
            held: VecDeque::new(),
            held_bytes: 0,
        }
    }

    fn sealed(bytes: usize) -> Sealed {
        Sealed {
            protocol: "http".into(),
            at_unix: 0,
            enc: "x".repeat(bytes),
        }
    }

    /// Correlations that together pass the server's limit lose their own callbacks,
    /// and a scan waiting for one small callback keeps it.
    #[test]
    fn all_correlations_together_hold_a_bounded_number_of_bytes() {
        const MAX: usize = 1_000_000;
        let mut t = Tables::default();
        t.regs.insert("scan".into(), registration());
        t.keep("scan", sealed(900), MAX);
        for n in 0..50 {
            let id = format!("flood{n}");
            t.regs.insert(id.clone(), registration());
            // Small ones first, so that dropping by count would free little.
            for size in [600; 40].into_iter().chain([20_000; 5]) {
                t.keep(&id, sealed(size), MAX);
                assert!(t.held_bytes <= MAX, "{} bytes", t.held_bytes);
            }
        }
        assert!(t.held_bytes > MAX / 2, "{} bytes", t.held_bytes);
        assert_eq!(t.regs["scan"].held.len(), 1);
        let sum: usize = t.regs.values().map(|r| r.held_bytes).sum();
        assert_eq!(t.held_bytes, sum);
    }

    /// A callback still being sealed when its correlation is deregistered or expires
    /// has nobody left to poll it, and nothing would ever free it.
    #[test]
    fn nothing_is_held_for_a_correlation_that_is_gone() {
        let store = Store::new(60);
        {
            let mut t = store.tables.lock().unwrap();
            t.regs.insert(CORR.into(), registration());
            t.keep(CORR, sealed(900), HELD_BYTES);
            assert_eq!(t.held_bytes, 900);
        }
        store.drop_expired(100);
        let mut t = store.tables.lock().unwrap();
        assert_eq!((t.regs.len(), t.held_bytes), (0, 0));
        t.keep(CORR, sealed(900), HELD_BYTES);
        assert_eq!(t.held_bytes, 0);
    }
}
