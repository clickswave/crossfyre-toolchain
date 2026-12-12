//! A program's request budget: how many requests may go to the hosts its scope file
//! admits, over the program's life and in any hour, when the file sets either.
//!
//! What is counted is what this server sends or paces itself: each `send_http_request`
//! and each redirect hop it follows, and each check paced per request (a single
//! `fingerprint`, `verify_finding`, `workbench_replay`). To that are added the requests
//! an engine kept on the row of a scan inside the scope, as its cap counted them (see
//! `transport::limit`), given to each call here as `scans`: ever, and those of scans
//! that changed in the last hour. Once either budget is spent every traffic tool
//! refuses, scans included, so nothing new starts; a scan already running runs on.
//!
//! The count is kept in `requests.jsonl` beside the scope file, one line a request, so a
//! restart does not give the budget back. What scans sent is kept beside it in
//! `scans.jsonl`, the most each scan was seen to have sent, so a scan its engine no longer
//! lists, or one whose engine is down, still counts. A line counts while the loaded scope admits
//! its host and port, the way a kept scan counts toward the scan caps, so one file can
//! serve several programs in turn. The file is written only when a budget is set.

use cfx_scope::Scope;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const HOUR_MS: i64 = 3_600_000;

/// Why a request may not go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Spent {
    Total {
        max: u32,
        counted: u64,
    },
    Hour {
        max: u32,
        counted: u64,
        retry_after: u64,
    },
    /// The count could not be read or written, so nothing is sent.
    Unavailable(String),
}

pub(crate) struct Budget {
    total: Option<u32>,
    per_hour: Option<u32>,
    path: PathBuf,
    ledger: Mutex<Ledger>,
    scans_path: PathBuf,
    seen: Mutex<Seen>,
}

/// A scan as an engine listed it: what it is of, the requests its row says it sent, and
/// when its row last changed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ScanSent {
    pub engine: String,
    pub id: String,
    pub requests: u64,
    pub updated_ms: i64,
    /// The row's `target` and its settings' `ports`, all that tells whether it is in scope.
    pub target: Value,
    pub ports: Value,
}

#[derive(Default)]
struct Seen {
    offset: u64,
    /// By engine and the engine's own id, the most each scan was seen to have sent.
    scans: HashMap<(String, String), ScanSent>,
    /// The engines whose scans were read at least once.
    read: HashSet<String>,
}

#[derive(Default)]
struct Ledger {
    /// How far into the file has been read.
    offset: u64,
    /// Lines in scope, ever.
    total: u64,
    /// When each line in scope from the last hour was written, oldest first.
    recent: VecDeque<i64>,
}

impl Budget {
    pub(crate) fn new(dir: &Path, total: Option<u32>, per_hour: Option<u32>) -> Self {
        Budget {
            total,
            per_hour,
            path: dir.join("requests.jsonl"),
            ledger: Mutex::new(Ledger::default()),
            scans_path: dir.join("scans.jsonl"),
            seen: Mutex::new(Seen::default()),
        }
    }

    /// Keep what each scan in `listed` sent when it is more than was kept for it, and
    /// give back every scan kept, with the engines whose scans were ever read. `listed` is
    /// each engine's scans as its daemon listed them, None for one that did not answer.
    pub(crate) fn scans(
        &self,
        listed: &[(&str, Option<Vec<ScanSent>>)],
        now_ms: i64,
    ) -> Result<(Vec<ScanSent>, HashSet<String>), Spent> {
        let mut s = self
            .seen
            .lock()
            .map_err(|_| Spent::Unavailable("the count is not readable".into()))?;
        self.read_seen(&mut s)?;
        let mut lines = String::new();
        for (engine, rows) in listed {
            let Some(rows) = rows else {
                continue;
            };
            if !s.read.contains(*engine) {
                lines.push_str(&json!({"engine": engine, "read_ms": now_ms}).to_string());
                lines.push('\n');
            }
            for row in rows {
                let key = (row.engine.clone(), row.id.clone());
                if row.requests > s.scans.get(&key).map_or(0, |k| k.requests) {
                    lines.push_str(
                        &json!({"engine": row.engine, "id": row.id, "requests": row.requests,
                                "updated_ms": row.updated_ms, "target": row.target,
                                "ports": row.ports})
                        .to_string(),
                    );
                    lines.push('\n');
                }
            }
        }
        if !lines.is_empty() {
            append(&self.scans_path, lines.as_bytes())
                .map_err(|e| Spent::Unavailable(format!("{}: {e}", self.scans_path.display())))?;
            self.read_seen(&mut s)?;
        }
        Ok((s.scans.values().cloned().collect(), s.read.clone()))
    }

    /// Read the lines of `scans.jsonl` written since the last read.
    fn read_seen(&self, s: &mut Seen) -> Result<(), Spent> {
        let unreadable =
            |e: std::io::Error| Spent::Unavailable(format!("{}: {e}", self.scans_path.display()));
        let buf = match std::fs::File::open(&self.scans_path) {
            Ok(mut f) => {
                f.seek(SeekFrom::Start(s.offset)).map_err(unreadable)?;
                let mut buf = Vec::new();
                f.read_to_end(&mut buf).map_err(unreadable)?;
                buf
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(unreadable(e)),
        };
        let whole = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        for line in buf[..whole].split(|b| *b == b'\n') {
            let Ok(v) = serde_json::from_slice::<Value>(line) else {
                continue;
            };
            let Some(engine) = v["engine"].as_str() else {
                continue;
            };
            if v["read_ms"].is_i64() {
                s.read.insert(engine.to_string());
                continue;
            }
            let (Some(id), Some(requests), Some(updated_ms)) = (
                v["id"].as_str(),
                v["requests"].as_u64(),
                v["updated_ms"].as_i64(),
            ) else {
                continue;
            };
            let row = ScanSent {
                engine: engine.to_string(),
                id: id.to_string(),
                requests,
                updated_ms,
                target: v["target"].clone(),
                ports: v["ports"].clone(),
            };
            let key = (row.engine.clone(), row.id.clone());
            match s.scans.get(&key) {
                Some(k) if (k.requests, k.updated_ms) >= (requests, updated_ms) => {}
                _ => {
                    s.scans.insert(key, row);
                }
            }
        }
        s.offset += whole as u64;
        Ok(())
    }

    pub(crate) fn is_set(&self) -> bool {
        self.total.is_some() || self.per_hour.is_some()
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The requests this server counted itself, ever and in the last hour.
    pub(crate) fn counted(&self, scope: &Scope, now_ms: i64) -> Result<(u64, u64), Spent> {
        let mut l = self.lock()?;
        self.read_new(&mut l, scope, now_ms)?;
        Ok((l.total, l.recent.len() as u64))
    }

    /// Whether `n` more requests fit, without counting them. With `n` 0 it asks whether
    /// the budget has anything left at all, as a scan start does.
    pub(crate) fn check(
        &self,
        scope: &Scope,
        n: u64,
        scans: (u64, u64),
        now_ms: i64,
    ) -> Result<(), Spent> {
        if !self.is_set() {
            return Ok(());
        }
        let mut l = self.lock()?;
        self.read_new(&mut l, scope, now_ms)?;
        self.fits(&l, n, scans, now_ms)
    }

    /// Count a request to each of `dests`, or refuse them all when they do not fit.
    pub(crate) fn take(
        &self,
        scope: &Scope,
        dests: &[(&str, u16)],
        scans: (u64, u64),
        now_ms: i64,
    ) -> Result<(), Spent> {
        if !self.is_set() {
            return Ok(());
        }
        let mut l = self.lock()?;
        self.read_new(&mut l, scope, now_ms)?;
        self.fits(&l, dests.len() as u64, scans, now_ms)?;
        let mut lines = String::new();
        for (host, port) in dests {
            lines.push_str(&json!({"at_ms": now_ms, "host": host, "port": port}).to_string());
            lines.push('\n');
        }
        append(&self.path, lines.as_bytes())
            .map_err(|e| Spent::Unavailable(format!("{}: {e}", self.path.display())))?;
        // Read back through the file, so what another server wrote in between is
        // counted too and nothing is counted twice.
        self.read_new(&mut l, scope, now_ms)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Ledger>, Spent> {
        self.ledger
            .lock()
            .map_err(|_| Spent::Unavailable("the count is not readable".into()))
    }

    fn fits(&self, l: &Ledger, n: u64, scans: (u64, u64), now_ms: i64) -> Result<(), Spent> {
        let need = n.max(1);
        if let Some(max) = self.total
            && l.total + scans.0 + need > u64::from(max)
        {
            return Err(Spent::Total {
                max,
                counted: l.total + scans.0,
            });
        }
        if let Some(max) = self.per_hour {
            let counted = l.recent.len() as u64 + scans.1;
            if counted + need > u64::from(max) {
                // The line whose leaving the hour makes room for these.
                let over = (counted + need - u64::from(max)) as usize;
                let frees_at = l
                    .recent
                    .get(over.saturating_sub(1))
                    .map_or(now_ms + HOUR_MS, |at| at + HOUR_MS);
                let retry_after = ((frees_at - now_ms).max(0) as u64).div_ceil(1000).max(1);
                return Err(Spent::Hour {
                    max,
                    counted,
                    retry_after,
                });
            }
        }
        Ok(())
    }

    /// Read the lines written since the last read, counting those in scope, and let the
    /// ones older than an hour leave the hourly count.
    fn read_new(&self, l: &mut Ledger, scope: &Scope, now_ms: i64) -> Result<(), Spent> {
        let unreadable =
            |e: std::io::Error| Spent::Unavailable(format!("{}: {e}", self.path.display()));
        match std::fs::File::open(&self.path) {
            Ok(mut f) => {
                f.seek(SeekFrom::Start(l.offset)).map_err(unreadable)?;
                let mut buf = Vec::new();
                f.read_to_end(&mut buf).map_err(unreadable)?;
                // Only whole lines: a line still being written is read next time.
                let whole = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
                for line in buf[..whole].split(|b| *b == b'\n') {
                    let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
                        continue;
                    };
                    let (Some(at), Some(host), Some(port)) = (
                        v["at_ms"].as_i64(),
                        v["host"].as_str(),
                        v["port"].as_u64().and_then(|p| u16::try_from(p).ok()),
                    ) else {
                        continue;
                    };
                    if !scope.admits(host, Some(port)) {
                        continue;
                    }
                    l.total += 1;
                    if at > now_ms - HOUR_MS {
                        let i = l.recent.partition_point(|x| *x <= at);
                        l.recent.insert(i, at);
                    }
                }
                l.offset += whole as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(unreadable(e)),
        }
        while l.recent.front().is_some_and(|at| *at <= now_ms - HOUR_MS) {
            l.recent.pop_front();
        }
        Ok(())
    }
}

fn append(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.flush()
}

#[cfg(test)]
mod unit {
    use super::*;
    use crate::tests::support::TempDir;

    const NONE: (u64, u64) = (0, 0);

    fn scope(entries: &[&str]) -> Scope {
        let e: Vec<String> = entries.iter().map(|s| s.to_string()).collect();
        cfx_scope::parse(&e).0
    }

    #[test]
    fn a_total_is_spent_after_its_requests_and_stays_spent_after_a_restart() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), Some(3), None);
        for _ in 0..3 {
            b.take(&s, &[("a.test", 443)], NONE, 1_000).unwrap();
        }
        assert_eq!(
            b.take(&s, &[("a.test", 443)], NONE, 1_000),
            Err(Spent::Total { max: 3, counted: 3 })
        );
        assert!(b.check(&s, 0, NONE, 1_000).is_err());
        // A new server reads the same count from the file.
        let again = Budget::new(d.path(), Some(3), None);
        assert!(again.check(&s, 0, NONE, 9_000_000).is_err());
        assert_eq!(again.counted(&s, 9_000_000).unwrap(), (3, 0));
        // A larger budget lets the rest through.
        let more = Budget::new(d.path(), Some(4), None);
        more.take(&s, &[("a.test", 443)], NONE, 1_000).unwrap();
        assert!(more.check(&s, 0, NONE, 1_000).is_err());
    }

    #[test]
    fn several_destinations_fit_together_or_not_at_all() {
        let d = TempDir::new();
        let s = scope(&["a.test", "b.test"]);
        let b = Budget::new(d.path(), Some(3), None);
        b.take(&s, &[("a.test", 443), ("b.test", 443)], NONE, 1_000)
            .unwrap();
        assert!(
            b.take(&s, &[("a.test", 443), ("b.test", 443)], NONE, 1_000)
                .is_err()
        );
        assert_eq!(b.counted(&s, 1_000).unwrap().0, 2);
    }

    #[test]
    fn an_hour_frees_its_oldest_requests_as_they_age_out() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), None, Some(2));
        b.take(&s, &[("a.test", 80)], NONE, 10_000).unwrap();
        b.take(&s, &[("a.test", 80)], NONE, 70_000).unwrap();
        match b.take(&s, &[("a.test", 80)], NONE, 100_000) {
            Err(Spent::Hour {
                max: 2,
                counted: 2,
                retry_after,
            }) => assert_eq!(retry_after, 3_510),
            other => panic!("{other:?}"),
        }
        // Once the first is an hour old there is room for one more.
        b.take(&s, &[("a.test", 80)], NONE, 10_000 + HOUR_MS)
            .unwrap();
        assert!(b.check(&s, 0, NONE, 10_000 + HOUR_MS).is_err());
        assert_eq!(b.counted(&s, 10_000 + HOUR_MS).unwrap(), (3, 2));
    }

    #[test]
    fn only_requests_to_hosts_the_scope_admits_count() {
        let d = TempDir::new();
        let earlier = Budget::new(d.path(), Some(100), None);
        earlier
            .take(&scope(&["old.test"]), &[("old.test", 443)], NONE, 1_000)
            .unwrap();
        let b = Budget::new(d.path(), Some(1), None);
        let s = scope(&["*.new.test"]);
        b.take(&s, &[("api.new.test", 443)], NONE, 1_000).unwrap();
        assert!(b.check(&s, 0, NONE, 1_000).is_err());
        assert_eq!(b.counted(&s, 1_000).unwrap(), (1, 1));
    }

    #[test]
    fn what_scans_sent_counts_with_what_was_sent_by_hand() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), Some(10), Some(4));
        b.take(&s, &[("a.test", 443)], (8, 0), 1_000).unwrap();
        assert_eq!(
            b.check(&s, 0, (9, 0), 1_000),
            Err(Spent::Total {
                max: 10,
                counted: 10
            })
        );
        // A scan that changed in the last hour fills the hour too.
        assert!(matches!(
            b.check(&s, 0, (0, 3), 1_000),
            Err(Spent::Hour { counted: 4, .. })
        ));
        assert!(b.check(&s, 0, (0, 2), 1_000).is_ok());
    }

    #[test]
    fn without_a_budget_nothing_is_counted_or_written() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), None, None);
        for _ in 0..50 {
            b.take(&s, &[("a.test", 443)], NONE, 1_000).unwrap();
        }
        assert!(b.check(&s, 0, NONE, 1_000).is_ok());
        assert!(!b.path().exists());
    }

    #[test]
    fn a_line_that_is_not_a_request_is_skipped_and_a_half_line_waits() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), Some(5), None);
        append(
            b.path(),
            b"not json\n{\"at_ms\":1,\"host\":\"a.test\",\"port\":443}\n{\"at_ms\":1,\"ho",
        )
        .unwrap();
        assert_eq!(b.counted(&s, 1_000).unwrap().0, 1);
        append(b.path(), b"st\":\"a.test\",\"port\":443}\n").unwrap();
        assert_eq!(b.counted(&s, 1_000).unwrap().0, 2);
    }
}
