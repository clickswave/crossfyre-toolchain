//! The token the engine daemons ask for.
//!
//! Every account on the machine can open a loopback port, and what a daemon does for
//! whoever reaches it is the operator's: it reads out what the scans found, empties the
//! database and sends scans. So a daemon takes only requests that carry a token. The
//! first daemon to start writes a random one to [`FILE`] in the toolchain directory,
//! readable by its account alone, and the clients read it there. [`crate::TOKEN_ENV`]
//! sets another in its place, for engines on another host or under another account.

use std::io;
use std::path::Path;
use std::time::Duration;

/// The file in the toolchain directory that holds the token.
pub const FILE: &str = "daemon.token";

/// The token [`crate::TOKEN_ENV`] sets. A blank one sets none: a blank token must never
/// be one that everything matches.
pub fn from_env() -> Option<String> {
    std::env::var(crate::TOKEN_ENV)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// The token in the text of a [`FILE`], or None when it is not one a daemon wrote: 64 hex
/// digits. Nothing else is ever sent as a token, whatever the file turns out to be.
pub fn parse(text: &str) -> Option<String> {
    let token = text.trim();
    (token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())).then(|| token.to_string())
}

/// The token kept in the toolchain directory `dir`, if a daemon wrote one.
pub(crate) fn kept_in(dir: &Path) -> Option<String> {
    parse(&crate::operator::read_to_string(&dir.join(FILE)).ok()?)
}

/// The token kept in the toolchain directory `dir`, written first when there is none.
pub(crate) fn keep_in(dir: &Path) -> io::Result<String> {
    let path = dir.join(FILE);
    match write_new(dir, &path) {
        Ok(token) => return Ok(token),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "the daemon's token cannot be written to {}: {e}. Make the directory \
                     writable, or set {} for the daemon and its clients",
                    path.display(),
                    crate::TOKEN_ENV
                ),
            ));
        }
    }
    // Another daemon that starts at the same moment may not have written it out yet.
    let mut text = std::fs::read_to_string(&path);
    for _ in 0..20 {
        if text.as_ref().map_or(true, |t| parse(t).is_some()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        text = std::fs::read_to_string(&path);
    }
    let text = text.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("the daemon's token cannot be read: {}: {e}", path.display()),
        )
    })?;
    parse(&text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} does not hold a daemon's token. Remove it, and the next daemon to start \
                 writes a new one",
                path.display()
            ),
        )
    })
}

/// Write a new token to `path` in `dir`, which must not be there.
fn write_new(dir: &Path, path: &Path) -> io::Result<String> {
    if path.exists() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    #[cfg(unix)]
    not_anothers(dir)?;
    // Windows says AlreadyExists when a file stands where a directory should, which here
    // would read as a token that is there.
    std::fs::create_dir_all(dir).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => io::Error::new(io::ErrorKind::NotADirectory, e),
        _ => e,
    })?;
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(format!("no randomness: {e}")))?;
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = io::Write::write_all(&mut options.open(path)?, token.as_bytes());
    if let Err(e) = written {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(token)
}

/// Refused when this process is root and `dir` is another account's: a token root wrote
/// there is one that account's own daemons and clients could not read.
#[cfg(unix)]
fn not_anothers(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let owner = dir
        .ancestors()
        .find_map(|d| std::fs::metadata(d).ok())
        .map(|m| m.uid());
    if crate::start::is_root() && owner.is_some_and(|uid| uid != 0) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the directory is another account's, and this daemon runs as root",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A path of the test's own with nothing at it, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("dguard-secret-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_first_daemon_writes_a_token_its_account_alone_can_read() {
        let scratch = Scratch::new("first");
        let dir = scratch.0.join("crossfyre");
        assert_eq!(kept_in(&dir), None);
        let token = keep_in(&dir).unwrap();
        assert_eq!(token.len(), 64);
        assert_eq!(kept_in(&dir).as_ref(), Some(&token));
        assert_eq!(keep_in(&dir).unwrap(), token, "made another");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(FILE)).unwrap().permissions();
            assert_eq!(mode.mode() & 0o777, 0o600);
        }
        let other = Scratch::new("other");
        assert_ne!(keep_in(&other.0).unwrap(), token);
    }

    #[test]
    fn daemons_that_start_at_once_keep_one_token() {
        let scratch = Scratch::new("at-once");
        let tokens: Vec<String> = std::thread::scope(|s| {
            let started: Vec<_> = (0..8)
                .map(|_| s.spawn(|| keep_in(&scratch.0).unwrap()))
                .collect();
            started.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(tokens.windows(2).all(|t| t[0] == t[1]), "{tokens:?}");
    }

    /// A daemon does not start without a token it can hold its clients to.
    #[test]
    fn a_file_that_is_not_a_token_is_neither_used_nor_replaced() {
        let scratch = Scratch::new("not-a-token");
        std::fs::create_dir_all(&scratch.0).unwrap();
        for text in ["", "\n", "secret", &"g".repeat(64), &"a".repeat(65)] {
            std::fs::write(scratch.0.join(FILE), text).unwrap();
            assert_eq!(kept_in(&scratch.0), None, "{text:?}");
            let e = keep_in(&scratch.0).unwrap_err();
            assert!(e.to_string().contains("Remove it"), "{e}");
            assert_eq!(std::fs::read_to_string(scratch.0.join(FILE)).unwrap(), text);
        }
    }

    #[test]
    fn a_directory_that_cannot_be_made_is_an_error_that_says_what_to_do() {
        let scratch = Scratch::new("a-file");
        std::fs::write(&scratch.0, "").unwrap();
        let e = keep_in(&scratch.0.join("crossfyre")).unwrap_err();
        assert!(e.to_string().contains(crate::TOKEN_ENV), "{e}");
        std::fs::remove_file(&scratch.0).unwrap();
    }
}
