//! Files this server writes for its caller to read later, in place of a result: a
//! response body too large for one, or one field of every finding of a scan.
//!
//! They are kept in `saved/` in this server's directory, readable by this user alone, and
//! named by the server: a label the caller gave, of a-z, 0-9 and -, then eight random hex
//! digits. Nothing a target sent goes into a name, so a target cannot choose where a file
//! lands or which one it replaces, and a file is always created new. What is in a file is
//! another matter: a saved body is the target's, byte for byte.
//!
//! The directory keeps the newest 200 saves and 512 MiB, whichever is reached first, and
//! removes older ones as new ones are written.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub(crate) const DIR: &str = "saved";
/// The most one file holds.
pub(crate) const FILE_MAX: usize = 16 * 1024 * 1024;
const KEPT: usize = 200;
const KEPT_BYTES: u64 = 512 * 1024 * 1024;

/// The extension of a saved body, and of what is kept about where it came from.
pub(crate) const BODY: &str = "body";
const ABOUT: &str = "about.json";

pub(crate) struct Saved {
    pub id: String,
    pub path: PathBuf,
    pub bytes: usize,
    pub sha256: String,
}

impl Saved {
    pub(crate) fn json(&self) -> Value {
        json!({
            "id": self.id,
            "path": self.path.display().to_string(),
            "bytes": self.bytes,
            "sha256": self.sha256,
        })
    }
}

/// A label a caller names a save by: 1 to 40 characters of a-z, 0-9 and -.
pub(crate) fn label_ok(l: &str) -> bool {
    (1..=40).contains(&l.len())
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// An id this module gives a save: a label, `-` and eight lowercase hex digits.
pub(crate) fn id_ok(id: &str) -> bool {
    match id.rsplit_once('-') {
        Some((label, hex)) => {
            label_ok(label)
                && hex.len() == 8
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

/// Write `bytes` to a new file for `label` with extension `ext` under `dir`, and with it,
/// when given, what is kept about where they came from.
pub(crate) fn write(
    dir: &Path,
    label: &str,
    ext: &str,
    bytes: &[u8],
    about: Option<&Value>,
) -> std::io::Result<Saved> {
    let saved = dir.join(DIR);
    crate::create_private_dir(&saved)?;
    let id = format!(
        "{label}-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let path = saved.join(format!("{id}.{ext}"));
    if let Some(a) = about {
        write_new(
            &saved.join(format!("{id}.{ABOUT}")),
            a.to_string().as_bytes(),
        )?;
    }
    write_new(&path, bytes)?;
    prune(&saved, &id);
    Ok(Saved {
        id,
        path,
        bytes: bytes.len(),
        sha256: crate::scope_file::sha256_hex(bytes),
    })
}

/// The body saved as `id`, and what was kept about where it came from, or None when there
/// is no such save.
pub(crate) fn read_body(dir: &Path, id: &str) -> Option<(Vec<u8>, Value)> {
    if !id_ok(id) {
        return None;
    }
    let saved = dir.join(DIR);
    let read = |name: String| {
        let path = saved.join(name);
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > FILE_MAX as u64 {
            return None;
        }
        std::fs::read(path).ok()
    };
    let about = serde_json::from_slice(&read(format!("{id}.{ABOUT}"))?).ok()?;
    Some((read(format!("{id}.{BODY}"))?, about))
}

/// A file no other may already be at, or point from: `create_new` does not follow a link.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(bytes)
}

/// The files of one save, their size together, and when the newest was written.
struct Save {
    at: SystemTime,
    bytes: u64,
    paths: Vec<PathBuf>,
}

/// Remove the oldest saves until `KEPT` and `KEPT_BYTES` hold, never `keep`. A save is
/// every file of one id; anything else in the directory is left alone.
fn prune(saved: &Path, keep: &str) {
    let Ok(entries) = std::fs::read_dir(saved) else {
        return;
    };
    let mut saves: BTreeMap<String, Save> = BTreeMap::new();
    for e in entries.flatten() {
        let Ok(name) = e.file_name().into_string() else {
            continue;
        };
        let Some((id, _)) = name.split_once('.') else {
            continue;
        };
        let Ok(meta) = e.metadata() else {
            continue;
        };
        if !id_ok(id) || !meta.is_file() {
            continue;
        }
        let at = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let s = saves.entry(id.to_string()).or_insert(Save {
            at,
            bytes: 0,
            paths: Vec::new(),
        });
        s.at = s.at.max(at);
        s.bytes += meta.len();
        s.paths.push(e.path());
    }
    let mut newest: Vec<(String, Save)> = saves.into_iter().collect();
    newest.sort_by(|(a, x), (b, y)| (b == keep, y.at).cmp(&(a == keep, x.at)));
    let mut total = 0u64;
    for (i, (_, s)) in newest.iter().enumerate() {
        total += s.bytes;
        if i > 0 && (i >= KEPT || total > KEPT_BYTES) {
            for p in &s.paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

#[cfg(test)]
mod unit {
    use super::*;
    use crate::tests::support::TempDir;

    #[test]
    fn a_name_is_the_label_and_eight_hex_digits() {
        let d = TempDir::new();
        let s = write(d.path(), "main-js", BODY, b"x", Some(&json!({}))).unwrap();
        assert!(id_ok(&s.id), "{}", s.id);
        assert!(s.id.starts_with("main-js-"));
        assert_eq!(s.path, d.path().join(DIR).join(format!("{}.body", s.id)));
        for bad in [
            "",
            "main-js",
            "main-js-0123456",
            "main-js-0123456G",
            "main-js-ABCDEF01",
            "../x-01234567",
            "a/b-01234567",
            "-01234567",
            "main.js-01234567",
        ] {
            assert!(!id_ok(bad), "{bad}");
        }
        assert_eq!(read_body(d.path(), "../saved/x-01234567"), None);
    }

    #[test]
    fn a_save_never_replaces_or_follows_what_is_there() {
        let d = TempDir::new();
        let a = write(d.path(), "same", BODY, b"first", Some(&json!({}))).unwrap();
        let b = write(d.path(), "same", BODY, b"second", Some(&json!({}))).unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(std::fs::read(&a.path).unwrap(), b"first");
        assert!(write_new(&a.path, b"again").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&b.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let dir = std::fs::metadata(d.path().join(DIR)).unwrap();
            assert_eq!(dir.permissions().mode() & 0o777, 0o700);
            let elsewhere = d.path().join("elsewhere");
            let link = d.path().join(DIR).join("link-01234567.body");
            std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
            assert!(write_new(&link, b"x").is_err());
            assert!(!elsewhere.exists());
        }
    }

    #[test]
    fn the_oldest_saves_go_first_and_never_the_new_one() {
        let d = TempDir::new();
        // Written within one tick of the file system's clock, so each is dated by hand.
        let dated = |s: &Saved, n: u64| {
            let at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000 + n);
            for p in [s.path.clone(), s.path.with_extension(ABOUT)] {
                let f = std::fs::File::options().write(true).open(p).unwrap();
                f.set_modified(at).unwrap();
            }
        };
        let mut ids = Vec::new();
        for n in 0..KEPT as u64 + 5 {
            let s = write(d.path(), "b", BODY, b"x", Some(&json!({}))).unwrap();
            dated(&s, n);
            ids.push(s.id);
        }
        let other = d.path().join(DIR).join("notes.txt");
        std::fs::write(&other, "mine").unwrap();
        let last = write(d.path(), "b", BODY, b"x", Some(&json!({}))).unwrap();
        let left = std::fs::read_dir(d.path().join(DIR)).unwrap().count();
        assert_eq!(left, KEPT * 2 + 1, "a body and its about.json per save");
        assert!(read_body(d.path(), &last.id).is_some());
        assert!(other.exists());
        for (n, id) in ids.iter().enumerate() {
            assert_eq!(read_body(d.path(), id).is_some(), n >= 6, "{n}");
        }
    }
}
