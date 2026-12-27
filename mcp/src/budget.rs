//! A program's request budget: how many requests may go to the hosts its scope file
//! admits, over the program's life and in any hour, when the file sets either.
//!
//! What is counted is what this server sends or paces itself: each `send_http_request`
//! and each redirect hop it follows, a `workbench_replay`, a `fingerprint` of one URL,
//! and every request of the proof a `verify_finding` sends. To that are added the
//! requests an engine kept on the row of a scan inside the scope, as its cap counted them
//! (see `transport::limit`), given to each call here as [`Scanned`]. Once either budget is
//! spent every traffic tool refuses, scans included, so nothing new starts; a scan already
//! running runs on.
//!
//! The count is kept in `requests.jsonl` beside the scope file, one line a request, so a
//! restart does not give the budget back. What scans sent is kept beside it in
//! `scans.jsonl`, the most each scan was seen to have sent, so a scan deleted from its
//! engine still counts. A line counts while the loaded scope admits its host and port, the
//! way a kept scan counts toward the scan caps, so one file can serve several programs in
//! turn. The files are written only when a budget is set. One that does not read as this
//! server writes it makes the count unavailable, and nothing is sent.

use cfx_scope::Scope;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Error, ErrorKind, Read as _, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const HOUR_MS: i64 = 3_600_000;
/// The longest line read from either file, more than the longest answer of an engine a
/// line is made from.
const LINE_MAX: usize = 2 * crate::engine::LINE_MAX;
/// How long to wait for another server to be done with a file.
const LOCK_WAIT: Duration = Duration::from_secs(2);

/// Why requests may not go, `asked` being how many were to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Spent {
    Total {
        max: u32,
        counted: u64,
        asked: u64,
    },
    Hour {
        max: u32,
        counted: u64,
        asked: u64,
        /// The seconds until they fit, or None when they never do, being more than the
        /// budget of an hour.
        retry_after: Option<u64>,
    },
    /// The count could not be read or written, so nothing is sent.
    Unavailable(String),
}

pub(crate) struct Budget {
    total: Option<u32>,
    per_hour: Option<u32>,
    path: PathBuf,
    ledger: Mutex<Read<Ledger>>,
    scans_path: PathBuf,
    seen: Mutex<Read<Seen>>,
}

/// What one scan sent, as its engine kept it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ScanSent {
    pub engine: String,
    pub id: String,
    pub requests: u64,
    pub updated_ms: i64,
    /// The row's target and the ranges of ports it tried, all that tells whether it is in
    /// scope.
    pub target: Value,
    pub ports: Value,
}

/// What the scans inside the scope sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Scanned {
    pub ever: u64,
    /// The scans that changed in the last hour: when each last did, and all it sent.
    pub hour: Vec<(i64, u64)>,
}

impl Scanned {
    pub(crate) fn last_hour(&self) -> u64 {
        self.hour
            .iter()
            .fold(0, |sum, (_, n)| sum.saturating_add(*n))
    }
}

/// What was read of one of the files, and how far into it that is.
#[derive(Default)]
struct Read<T> {
    upto: u64,
    kept: T,
}

#[derive(Default)]
struct Seen {
    /// By engine and the engine's own id, the most each scan was seen to have sent, and
    /// whether the scan is in scope.
    scans: HashMap<(String, String), (ScanSent, bool)>,
}

#[derive(Default)]
struct Ledger {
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
            ledger: Mutex::default(),
            scans_path: dir.join("scans.jsonl"),
            seen: Mutex::default(),
        }
    }

    pub(crate) fn is_set(&self) -> bool {
        self.total.is_some() || self.per_hour.is_some()
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Keep what each scan in `said` sent when it is more than was kept for it, and give
    /// what the scans kept here sent, those that `in_scope` admits.
    pub(crate) fn scans(
        &self,
        said: &[ScanSent],
        in_scope: impl Fn(&ScanSent) -> bool,
        now_ms: i64,
    ) -> Result<Scanned, Spent> {
        let mut s = locked(&self.seen)?;
        keep_scans(&self.scans_path, &mut s, said, &in_scope)
            .map_err(|e| unavailable(&self.scans_path, e))?;
        let mut sent = Scanned::default();
        for (scan, _) in s.kept.scans.values().filter(|(_, admitted)| *admitted) {
            sent.ever = sent.ever.saturating_add(scan.requests);
            if scan.updated_ms > now_ms - HOUR_MS {
                sent.hour.push((scan.updated_ms, scan.requests));
            }
        }
        Ok(sent)
    }

    /// The requests this server counted itself, ever and in the last hour.
    pub(crate) fn counted(&self, scope: &Scope, now_ms: i64) -> Result<(u64, u64), Spent> {
        let mut l = locked(&self.ledger)?;
        self.read(&mut l, scope, now_ms, false)?;
        Ok((l.kept.total, l.kept.recent.len() as u64))
    }

    /// Whether `n` more requests fit, without counting them. With `n` 0 it asks whether
    /// the budget has anything left at all, as a scan start does.
    pub(crate) fn check(
        &self,
        scope: &Scope,
        n: u64,
        scans: &Scanned,
        now_ms: i64,
    ) -> Result<(), Spent> {
        if !self.is_set() {
            return Ok(());
        }
        let mut l = locked(&self.ledger)?;
        self.read(&mut l, scope, now_ms, false)?;
        self.fits(&l.kept, n, scans, now_ms)
    }

    /// Count a request to each of `dests`, or refuse them all when they do not fit. With
    /// none it asks what [`Budget::check`] asks of 0. The file is held from the read to
    /// the write, so two servers never both send the last request.
    pub(crate) fn take(
        &self,
        scope: &Scope,
        dests: &[(&str, u16)],
        scans: &Scanned,
        now_ms: i64,
    ) -> Result<(), Spent> {
        if !self.is_set() {
            return Ok(());
        }
        let mut l = locked(&self.ledger)?;
        let book = self.read(&mut l, scope, now_ms, !dests.is_empty())?;
        self.fits(&l.kept, dests.len() as u64, scans, now_ms)?;
        let Some(mut book) = book.filter(|_| !dests.is_empty()) else {
            return Ok(());
        };
        let mut lines = String::new();
        for (host, port) in dests {
            lines.push_str(&json!({"at_ms": now_ms, "host": host, "port": port}).to_string());
            lines.push('\n');
        }
        book.append(&lines)
            .and_then(|()| book.read_on(&mut l, |l, v| l.keep(v, scope, now_ms)))
            .map_err(|e| unavailable(&self.path, e))
    }

    /// Read the lines written to `requests.jsonl` since the last read, and let the ones
    /// older than an hour leave the hourly count. Gives the file, still held.
    fn read(
        &self,
        l: &mut Read<Ledger>,
        scope: &Scope,
        now_ms: i64,
        create: bool,
    ) -> Result<Option<Book>, Spent> {
        let mut book =
            Book::open(&self.path, l.upto, create).map_err(|e| unavailable(&self.path, e))?;
        if let Some(book) = &mut book {
            book.read_on(l, |l, v| l.keep(v, scope, now_ms))
                .map_err(|e| unavailable(&self.path, e))?;
        }
        let recent = &mut l.kept.recent;
        while recent.front().is_some_and(|at| *at <= now_ms - HOUR_MS) {
            recent.pop_front();
        }
        Ok(book)
    }

    fn fits(&self, l: &Ledger, n: u64, scans: &Scanned, now_ms: i64) -> Result<(), Spent> {
        let asked = n.max(1);
        if let Some(max) = self.total {
            let counted = l.total.saturating_add(scans.ever);
            if counted.saturating_add(asked) > u64::from(max) {
                return Err(Spent::Total {
                    max,
                    counted,
                    asked,
                });
            }
        }
        if let Some(max) = self.per_hour {
            let counted = (l.recent.len() as u64).saturating_add(scans.last_hour());
            let over = counted.saturating_add(asked).saturating_sub(u64::from(max));
            if over > 0 {
                return Err(Spent::Hour {
                    max,
                    counted,
                    asked,
                    retry_after: (asked <= u64::from(max))
                        .then(|| frees_in(l, scans, over, now_ms)),
                });
            }
        }
        Ok(())
    }
}

impl Ledger {
    /// Count the request `v` says was sent. False when it says none.
    fn keep(&mut self, v: &Value, scope: &Scope, now_ms: i64) -> bool {
        let (Some(at), Some(host), Some(port)) = (
            v["at_ms"].as_i64(),
            v["host"].as_str(),
            v["port"].as_u64().and_then(|p| u16::try_from(p).ok()),
        ) else {
            return false;
        };
        if scope.admits(host, Some(port)) {
            self.total += 1;
            if at > now_ms - HOUR_MS {
                let i = self.recent.partition_point(|x| *x <= at);
                self.recent.insert(i, at);
            }
        }
        true
    }
}

impl Seen {
    /// Keep the scan `v` says sent something, when it is more than was kept of it. False
    /// when it says none.
    fn keep(&mut self, v: &Value, in_scope: &impl Fn(&ScanSent) -> bool) -> bool {
        let (Some(engine), Some(id), Some(requests), Some(updated_ms)) = (
            v["engine"].as_str(),
            v["id"].as_str(),
            v["requests"].as_u64(),
            v["updated_ms"].as_i64(),
        ) else {
            return false;
        };
        let scan = ScanSent {
            engine: engine.to_string(),
            id: id.to_string(),
            requests,
            updated_ms,
            target: v["target"].clone(),
            ports: v["ports"].clone(),
        };
        let key = (scan.engine.clone(), scan.id.clone());
        let admitted = match self.scans.get(&key) {
            Some((k, _)) if (k.requests, k.updated_ms) >= (requests, updated_ms) => return true,
            Some((k, admitted)) if k.target == scan.target && k.ports == scan.ports => *admitted,
            _ => in_scope(&scan),
        };
        self.scans.insert(key, (scan, admitted));
        true
    }
}

/// Read what was written to `scans.jsonl` since the last read, and write to it each scan
/// of `said` that sent more than was kept for it.
fn keep_scans(
    path: &Path,
    s: &mut Read<Seen>,
    said: &[ScanSent],
    in_scope: &impl Fn(&ScanSent) -> bool,
) -> std::io::Result<()> {
    let Some(mut book) = Book::open(path, s.upto, !said.is_empty())? else {
        return Ok(());
    };
    book.read_on(s, |s, v| s.keep(v, in_scope))?;
    let mut lines = String::new();
    for scan in said {
        let key = (scan.engine.clone(), scan.id.clone());
        if scan.requests > s.kept.scans.get(&key).map_or(0, |(k, _)| k.requests) {
            lines.push_str(
                &json!({"engine": scan.engine, "id": scan.id, "requests": scan.requests,
                        "updated_ms": scan.updated_ms, "target": scan.target,
                        "ports": scan.ports})
                .to_string(),
            );
            lines.push('\n');
        }
    }
    if lines.is_empty() {
        return Ok(());
    }
    book.append(&lines)?;
    book.read_on(s, |s, v| s.keep(v, in_scope))
}

/// The seconds until `over` of the requests counted in the last hour are an hour old: a
/// request leaves an hour after it was sent, and a scan's all together an hour after the
/// scan last changed.
fn frees_in(l: &Ledger, scans: &Scanned, over: u64, now_ms: i64) -> u64 {
    let mut leave: Vec<(i64, u64)> = l.recent.iter().map(|at| (*at, 1)).collect();
    leave.extend(&scans.hour);
    leave.sort_unstable();
    let mut left = 0u64;
    let last = leave.iter().find(|(_, n)| {
        left = left.saturating_add(*n);
        left >= over
    });
    let at = last.map_or(now_ms, |(at, _)| *at);
    let wait = at.saturating_add(HOUR_MS).saturating_sub(now_ms).max(0) as u64;
    wait.div_ceil(1000).max(1)
}

fn locked<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, Spent> {
    m.lock()
        .map_err(|_| Spent::Unavailable("the count is not readable".into()))
}

fn unavailable(path: &Path, e: Error) -> Spent {
    Spent::Unavailable(format!("{}: {e}", path.display()))
}

/// One of the two files, held against every other server until this is dropped.
struct Book(File);

impl Book {
    /// The file at `path`, made when there is none and `create` says so, and None when
    /// there is none otherwise. Only a regular file is opened, never what a link points
    /// at, and a pipe is refused without waiting on it. `read` is how much of the file was
    /// read before: a file that is gone or shorter since is refused, as what it held is
    /// not known to be all there was.
    fn open(path: &Path, read: u64, create: bool) -> std::io::Result<Option<Self>> {
        let deadline = Instant::now() + LOCK_WAIT;
        let file = loop {
            match open_held(path, create) {
                Ok(Some(file)) => break file,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(None) => return Err(Error::other("another process holds it")),
                Err(e) if e.kind() == ErrorKind::NotFound && !create && read == 0 => {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        };
        if file.metadata()?.len() < read {
            return Err(Error::other(
                "it was removed or cut short while this server ran",
            ));
        }
        Ok(Some(Book(file)))
    }

    /// Hand each line `to` has not read to `keep`, which says whether it is one of this
    /// file's. One that is not stops the read there, and every later read. The start of a
    /// line at the end of the file is a write that never finished, whose server sent
    /// nothing on it, so it is taken off and the next line starts on its own.
    fn read_on<T>(
        &mut self,
        to: &mut Read<T>,
        keep: impl Fn(&mut T, &Value) -> bool,
    ) -> std::io::Result<()> {
        self.0.seek(SeekFrom::Start(to.upto))?;
        let mut lines = BufReader::new(&self.0);
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = (&mut lines)
                .take(LINE_MAX as u64)
                .read_until(b'\n', &mut line)?;
            if n == 0 {
                return Ok(());
            }
            if n < LINE_MAX && line.last() != Some(&b'\n') {
                match serde_json::from_slice::<Value>(&line) {
                    // All of it but the newline.
                    Ok(_) => {
                        (&self.0).write_all(b"\n")?;
                        line.push(b'\n');
                    }
                    Err(e) if e.is_eof() && line[0] == b'{' => return self.0.set_len(to.upto),
                    Err(_) => {}
                }
            }
            let read = line.last() == Some(&b'\n')
                && serde_json::from_slice(&line).is_ok_and(|v| keep(&mut to.kept, &v));
            if !read {
                return Err(Error::other(format!(
                    "the line at byte {} is not one this server writes",
                    to.upto
                )));
            }
            to.upto += line.len() as u64;
        }
    }

    /// Write `lines` at the end, which [`Book::read_on`] left at the start of a line.
    fn append(&mut self, lines: &str) -> std::io::Result<()> {
        self.0.seek(SeekFrom::End(0))?;
        self.0.write_all(lines.as_bytes())
    }
}

/// The regular file at `path`, open and locked, or None while another process holds it.
fn open_held(path: &Path, create: bool) -> std::io::Result<Option<File>> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(true).create(create).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT opens a link and not what it points at. Opened
        // unshared, the file cannot be opened again until this handle closes.
        o.share_mode(0).custom_flags(0x0020_0000);
    }
    let file = match o.open(path) {
        Ok(file) => file,
        // ERROR_SHARING_VIOLATION
        #[cfg(windows)]
        Err(e) if e.raw_os_error() == Some(32) => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Err(Error::other("it is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor is `file`'s, which is open.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = Error::last_os_error();
            return if e.kind() == ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(e)
            };
        }
    }
    Ok(Some(file))
}

#[cfg(test)]
mod unit {
    use super::*;
    use crate::tests::support::TempDir;

    fn none() -> Scanned {
        Scanned::default()
    }

    fn scope(entries: &[&str]) -> Scope {
        let e: Vec<String> = entries.iter().map(|s| s.to_string()).collect();
        cfx_scope::parse(&e).0
    }

    /// A scan of toolmark's that sent `requests`.
    fn scan(id: &str, requests: u64, updated_ms: i64) -> ScanSent {
        ScanSent {
            engine: "toolmark".into(),
            id: id.into(),
            requests,
            updated_ms,
            target: json!("http://a.test/"),
            ports: Value::Null,
        }
    }

    fn write(path: &Path, text: &[u8]) {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(text).unwrap();
    }

    fn why<T: std::fmt::Debug>(r: Result<T, Spent>) -> String {
        match r {
            Err(Spent::Unavailable(why)) => why,
            other => panic!("{other:?}"),
        }
    }

    const LINE: &[u8] = b"{\"at_ms\":1,\"host\":\"a.test\",\"port\":443}\n";

    #[test]
    fn a_total_is_spent_after_its_requests_and_stays_spent_after_a_restart() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), Some(3), None);
        for _ in 0..3 {
            b.take(&s, &[("a.test", 443)], &none(), 1_000).unwrap();
        }
        assert_eq!(
            b.take(&s, &[("a.test", 443)], &none(), 1_000),
            Err(Spent::Total {
                max: 3,
                counted: 3,
                asked: 1
            })
        );
        assert!(b.check(&s, 0, &none(), 1_000).is_err());
        assert!(b.take(&s, &[], &none(), 1_000).is_err());
        // A new server reads the same count from the file.
        let again = Budget::new(d.path(), Some(3), None);
        assert!(again.check(&s, 0, &none(), 9_000_000).is_err());
        assert_eq!(again.counted(&s, 9_000_000).unwrap(), (3, 0));
        // A larger budget lets the rest through.
        let more = Budget::new(d.path(), Some(4), None);
        more.take(&s, &[("a.test", 443)], &none(), 1_000).unwrap();
        assert!(more.check(&s, 0, &none(), 1_000).is_err());
    }

    #[test]
    fn several_destinations_fit_together_or_not_at_all() {
        let d = TempDir::new();
        let s = scope(&["a.test", "b.test"]);
        let b = Budget::new(d.path(), Some(3), None);
        let both = [("a.test", 443), ("b.test", 443)];
        b.take(&s, &both, &none(), 1_000).unwrap();
        assert!(b.take(&s, &both, &none(), 1_000).is_err());
        assert_eq!(b.counted(&s, 1_000).unwrap().0, 2);
    }

    #[test]
    fn an_hour_frees_its_oldest_requests_as_they_age_out() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), None, Some(2));
        b.take(&s, &[("a.test", 80)], &none(), 10_000).unwrap();
        b.take(&s, &[("a.test", 80)], &none(), 70_000).unwrap();
        match b.take(&s, &[("a.test", 80)], &none(), 100_000) {
            Err(Spent::Hour {
                max: 2,
                counted: 2,
                asked: 1,
                retry_after,
            }) => assert_eq!(retry_after, Some(3_510)),
            other => panic!("{other:?}"),
        }
        // Once the first is an hour old there is room for one more.
        b.take(&s, &[("a.test", 80)], &none(), 10_000 + HOUR_MS)
            .unwrap();
        assert!(b.check(&s, 0, &none(), 10_000 + HOUR_MS).is_err());
        assert_eq!(b.counted(&s, 10_000 + HOUR_MS).unwrap(), (3, 2));
    }

    /// The wait counts what scans sent, which leaves the hour all together an hour after
    /// the scan last changed, and there is none to give for more than an hour ever has.
    #[test]
    fn the_wait_is_until_enough_of_what_scans_and_hands_sent_is_an_hour_old() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), None, Some(10));
        b.take(&s, &[("a.test", 80)], &none(), 50_000).unwrap();
        b.take(&s, &[("a.test", 80)], &none(), 60_000).unwrap();
        let wait = |n: u64, hour: &[(i64, u64)]| {
            let scans = Scanned {
                ever: 0,
                hour: hour.to_vec(),
            };
            match b.check(&s, n, &scans, 100_000) {
                Err(Spent::Hour { retry_after, .. }) => retry_after,
                other => panic!("{other:?}"),
            }
        };
        // Two by hand and eight of a scan's: the first hand request makes room for one.
        assert_eq!(wait(1, &[(90_000, 8)]), Some(3_550));
        // Three need the scan's to leave as well.
        assert_eq!(wait(3, &[(90_000, 8)]), Some(3_590));
        // A scan that changed first makes room first.
        assert_eq!(wait(1, &[(20_000, 8)]), Some(3_520));
        // Twenty over, all of it scans'.
        assert_eq!(wait(1, &[(70_000, 15), (80_000, 14)]), Some(3_580));
        assert_eq!(wait(11, &[]), None);
    }

    #[test]
    fn only_requests_to_hosts_the_scope_admits_count() {
        let d = TempDir::new();
        let earlier = Budget::new(d.path(), Some(100), None);
        earlier
            .take(&scope(&["old.test"]), &[("old.test", 443)], &none(), 1_000)
            .unwrap();
        let b = Budget::new(d.path(), Some(1), None);
        let s = scope(&["*.new.test"]);
        b.take(&s, &[("api.new.test", 443)], &none(), 1_000)
            .unwrap();
        assert!(b.check(&s, 0, &none(), 1_000).is_err());
        assert_eq!(b.counted(&s, 1_000).unwrap(), (1, 1));
    }

    #[test]
    fn what_scans_sent_counts_with_what_was_sent_by_hand() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), Some(10), Some(4));
        let sent = |ever, hour: &[(i64, u64)]| Scanned {
            ever,
            hour: hour.to_vec(),
        };
        b.take(&s, &[("a.test", 443)], &sent(8, &[]), 1_000)
            .unwrap();
        assert_eq!(
            b.check(&s, 0, &sent(9, &[]), 1_000),
            Err(Spent::Total {
                max: 10,
                counted: 10,
                asked: 1
            })
        );
        // A scan that changed in the last hour fills the hour too.
        assert!(matches!(
            b.check(&s, 0, &sent(0, &[(900, 3)]), 1_000),
            Err(Spent::Hour { counted: 4, .. })
        ));
        assert!(b.check(&s, 0, &sent(0, &[(900, 2)]), 1_000).is_ok());
    }

    /// Counts at the top of what a number holds stay there, where a sum that wrapped
    /// would read as nothing sent.
    #[test]
    fn counts_too_large_to_add_leave_nothing_to_send() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), Some(10), None);
        b.take(&s, &[("a.test", 443)], &none(), 1_000).unwrap();
        let said = [
            scan("x", u64::MAX, 900),
            scan("y", 2, 900),
            scan("z", 1, 900),
        ];
        let sent = b.scans(&said, |_| true, 1_000).unwrap();
        assert_eq!((sent.ever, sent.last_hour()), (u64::MAX, u64::MAX));
        assert!(matches!(
            b.check(&s, 1, &sent, 1_000),
            Err(Spent::Total {
                counted: u64::MAX,
                ..
            })
        ));
        assert!(b.take(&s, &[("a.test", 443)], &sent, 1_000).is_err());
        let hourly = Budget::new(d.path(), None, Some(10));
        assert!(matches!(
            hourly.check(&s, 1, &sent, 1_000),
            Err(Spent::Hour {
                counted: u64::MAX,
                ..
            })
        ));
    }

    #[test]
    fn without_a_budget_nothing_is_counted_or_written() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), None, None);
        for _ in 0..50 {
            b.take(&s, &[("a.test", 443)], &none(), 1_000).unwrap();
        }
        assert!(b.check(&s, 0, &none(), 1_000).is_ok());
        assert!(!b.path().exists());
    }

    /// The start of a line that was never finished, as a server that died or a full disk
    /// leaves one, takes no later line with it.
    #[test]
    fn a_half_written_line_does_not_swallow_the_next() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), Some(9), None);
        write(b.path(), LINE);
        write(b.path(), b"{\"at_ms\":1,\"ho");
        b.take(&s, &[("a.test", 443)], &none(), 1_000).unwrap();
        assert_eq!(b.counted(&s, 1_000).unwrap().0, 2);
        let again = Budget::new(d.path(), Some(9), None);
        assert_eq!(again.counted(&s, 1_000).unwrap().0, 2);
        // One that lacks only its newline is a line.
        write(b.path(), &LINE[..LINE.len() - 1]);
        b.take(&s, &[("a.test", 443)], &none(), 1_000).unwrap();
        assert_eq!(b.counted(&s, 1_000).unwrap().0, 4);

        write(&d.path().join("scans.jsonl"), b"{\"engine\":\"tool");
        let sent = b.scans(&[scan("x", 5, 900)], |_| true, 1_000).unwrap();
        assert_eq!(sent.ever, 5);
        let again = Budget::new(d.path(), Some(9), None);
        assert_eq!(again.scans(&[], |_| true, 1_000).unwrap().ever, 5);
    }

    /// A line this server does not write may stand for requests it cannot count.
    #[test]
    fn a_line_that_does_not_read_makes_the_count_unavailable() {
        for bad in [
            &b"not json\n"[..],
            b"{\"at_ms\":1,\"host\":\"a.test\",\"port\":99999999999999999999999}\n",
            b"{\"at_ms\":1e40,\"host\":\"a.test\",\"port\":443}\n",
            b"{\"at_ms\":1,\"ho{\"at_ms\":1,\"host\":\"a.test\",\"port\":443}\n",
            b"\0\0\0\0",
        ] {
            let d = TempDir::new();
            let s = scope(&["a.test"]);
            let b = Budget::new(d.path(), Some(5), None);
            write(b.path(), LINE);
            write(b.path(), bad);
            for _ in 0..2 {
                let said = why(b.take(&s, &[("a.test", 443)], &none(), 1_000));
                assert!(said.contains(&format!("byte {}", LINE.len())), "{said}");
            }
        }
        for bad in [
            &b"{\"engine\":\"toolmark\",\"id\":\"x\",\"requests\":1e40,\"updated_ms\":1}\n"[..],
            b"{\"engine\":\"toolmark\",\"id\":\"x\",\"requests\":-1,\"updated_ms\":1}\n",
            b"[]\n",
        ] {
            let d = TempDir::new();
            let b = Budget::new(d.path(), Some(5), None);
            write(&d.path().join("scans.jsonl"), bad);
            why(b.scans(&[], |_| true, 1_000));
        }
    }

    /// Times far off are only times: nothing overflows, and they count.
    #[test]
    fn a_line_from_any_time_is_counted() {
        let d = TempDir::new();
        let s = scope(&["a.test"]);
        let b = Budget::new(d.path(), None, Some(1));
        for at in [i64::MAX, i64::MIN] {
            write(
                b.path(),
                format!("{{\"at_ms\":{at},\"host\":\"a.test\",\"port\":443}}\n").as_bytes(),
            );
        }
        assert_eq!(b.counted(&s, 1_000).unwrap(), (2, 1));
        assert!(matches!(
            b.check(&s, 1, &none(), 1_000),
            Err(Spent::Hour {
                retry_after: Some(_),
                ..
            })
        ));
    }

    /// Requests counted here do not come back when the file they are in goes.
    #[test]
    fn a_file_removed_or_cut_short_makes_the_count_unavailable() {
        for remove in [true, false] {
            let d = TempDir::new();
            let s = scope(&["a.test"]);
            let b = Budget::new(d.path(), Some(5), None);
            b.take(&s, &[("a.test", 443)], &none(), 1_000).unwrap();
            if remove {
                std::fs::remove_file(b.path()).unwrap();
            } else {
                std::fs::write(b.path(), "").unwrap();
            }
            why(b.check(&s, 1, &none(), 1_000));
            why(b.take(&s, &[("a.test", 443)], &none(), 1_000));
            why(b.take(&s, &[("a.test", 443)], &none(), 1_000));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_a_pipe_in_place_of_a_file_is_refused() {
        let s = scope(&["a.test"]);
        for file in ["requests.jsonl", "scans.jsonl"] {
            for pipe in [true, false] {
                let d = TempDir::new();
                let b = Budget::new(d.path(), Some(5), None);
                let at = d.path().join(file);
                let elsewhere = d.path().join("elsewhere");
                std::fs::write(&elsewhere, "").unwrap();
                if pipe {
                    use std::os::unix::ffi::OsStrExt;
                    let at = std::ffi::CString::new(at.as_os_str().as_bytes()).unwrap();
                    // SAFETY: a path with a NUL at its end, for the call alone.
                    assert_eq!(unsafe { libc::mkfifo(at.as_ptr(), 0o600) }, 0);
                } else {
                    std::os::unix::fs::symlink(&elsewhere, &at).unwrap();
                }
                let (tx, rx) = std::sync::mpsc::channel();
                let scans = file == "scans.jsonl";
                let s = s.clone();
                std::thread::spawn(move || {
                    let r = if scans {
                        b.scans(&[scan("x", 5, 900)], |_| true, 1_000).map(|_| ())
                    } else {
                        b.take(&s, &[("a.test", 443)], &none(), 1_000)
                    };
                    let _ = tx.send(r);
                });
                let r = rx
                    .recv_timeout(Duration::from_secs(20))
                    .expect("it waits on the pipe");
                why(r);
                assert_eq!(std::fs::read(&elsewhere).unwrap(), b"");
            }
        }
    }

    /// Two servers of one program never both send the last request.
    #[test]
    fn servers_sharing_a_file_send_no_more_than_the_budget_together() {
        let d = TempDir::new();
        let took: usize = std::thread::scope(|t| {
            let servers: Vec<_> = (0..4)
                .map(|_| {
                    let b = Budget::new(d.path(), Some(50), None);
                    t.spawn(move || {
                        let s = scope(&["a.test"]);
                        (0..40)
                            .filter(|_| b.take(&s, &[("a.test", 443)], &none(), 1_000).is_ok())
                            .count()
                    })
                })
                .collect();
            servers.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(took, 50);
    }
}
