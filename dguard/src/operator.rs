//! Whose engines and database a process that runs as root looks after.
//!
//! The engines and their database never run as root. For a command run through sudo they
//! are the sudo user's. Where root itself logs in and there is no such user, they are the
//! system account [`SERVICE`]'s on Linux, which `crossfyre node init` makes. Everything
//! that has to know the account asks here.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// An account: uid, gid, home and name.
pub type Account = (u32, u32, PathBuf, String);

/// The system account the engines and their database run as where crossfyre is run by root
/// itself.
pub const SERVICE: &str = "crossfyre";

/// Its home, in a directory only root may change.
pub const SERVICE_HOME: &str = "/var/lib/crossfyre/home";

/// The systemd unit of the node, in which `SUDO_USER` keeps the user who set it up.
pub const NODE_UNIT: &str = "/etc/systemd/system/crossfyre-node.service";

/// The account a process that runs as root acts for: the sudo user, or where there is
/// none the service account, once it is made. None when this process is not root, and it
/// then acts for its own account, or when there is nobody to act for.
pub fn operator() -> Option<Account> {
    if !crate::start::is_root() {
        return None;
    }
    match sudo_user() {
        Some(name) => Some(look_up(&name)?.account),
        None => service(),
    }
}

/// The user a process that runs as root acts for through sudo: the one `SUDO_USER` names,
/// or for root itself the one who set up the node on this machine. The process goes on
/// acting for that one when it removes the node, as an uninstall does.
pub fn sudo_user() -> Option<String> {
    static OF_THE_NODE: OnceLock<String> = OnceLock::new();
    if !crate::start::is_root() {
        return None;
    }
    let named = |name: &String| !name.is_empty() && name != "root";
    std::env::var("SUDO_USER").ok().filter(named).or_else(|| {
        kept(&OF_THE_NODE, || {
            let unit = std::fs::read_to_string(NODE_UNIT).ok()?;
            unit_user(&unit).filter(named)
        })
    })
}

/// What `find` found the first time it found anything.
fn kept(found: &OnceLock<String>, find: impl FnOnce() -> Option<String>) -> Option<String> {
    if found.get().is_none() {
        let _ = found.set(find()?);
    }
    found.get().cloned()
}

/// The user the node unit `unit` runs the node for.
fn unit_user(unit: &str) -> Option<String> {
    let name = unit
        .lines()
        .find_map(|l| l.strip_prefix("Environment=SUDO_USER="))?;
    Some(name.trim().to_string())
}

/// The service account, for root itself where it is made. An account of that name that is
/// not one crossfyre made is not used (see [`Found::not_service`]).
pub fn service() -> Option<Account> {
    if !cfg!(target_os = "linux") || !crate::start::is_root() || sudo_user().is_some() {
        return None;
    }
    let found = look_up(SERVICE)?;
    found.not_service().is_none().then_some(found.account)
}

/// The text of the file at `path`. In the service account's home root takes only a regular
/// file, and follows no link on the way to it: that account can put a link there, or a FIFO
/// that never answers.
pub(crate) fn read_to_string(path: &Path) -> std::io::Result<String> {
    #[cfg(unix)]
    if let Some((_, _, home, _)) = service()
        && let Ok(below) = path.strip_prefix(&home)
    {
        return read_below(&home, below);
    }
    std::fs::read_to_string(path)
}

/// The text of the regular file `below` the directory `dir`, with no link followed from
/// `dir` on.
#[cfg(unix)]
fn read_below(dir: &Path, below: &Path) -> std::io::Result<String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let mut file = std::fs::File::open(dir)?;
    for name in below.components() {
        let std::path::Component::Normal(name) = name else {
            return Err(std::io::ErrorKind::InvalidInput.into());
        };
        let name = std::ffi::CString::new(name.as_bytes())?;
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
        // SAFETY: an open directory and a NUL-terminated name.
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: openat just returned it, and nothing else has it.
        file = unsafe { OwnedFd::from_raw_fd(fd) }.into();
    }
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a regular file",
            dir.join(below).display()
        )));
    }
    std::io::read_to_string(file)
}

/// An account as the system lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub account: Account,
    pub shell: String,
}

impl Found {
    /// Why this account is not a service account crossfyre made: one with the home only
    /// root can give it, that nobody can log in as. None when it is.
    pub fn not_service(&self) -> Option<String> {
        let (uid, gid, home, _) = &self.account;
        if *uid == 0 || *gid == 0 {
            return Some("it is root, or in root's group".to_string());
        }
        if home != Path::new(SERVICE_HOME) {
            return Some(format!(
                "its home is {}, not {SERVICE_HOME}",
                home.display()
            ));
        }
        if !self.shell.ends_with("/nologin") && !self.shell.ends_with("/false") {
            return Some(format!("it can log in, with the shell {:?}", self.shell));
        }
        None
    }
}

/// The account named `name`, when there is one.
#[cfg(unix)]
pub fn look_up(name: &str) -> Option<Found> {
    let wanted = std::ffi::CString::new(name).ok()?;
    let mut buf: Vec<libc::c_char> = vec![0; 4096];
    loop {
        // SAFETY: an all-zero passwd is a valid out-parameter, and getpwnam_r writes only
        // into it and `buf`, whose length it is given.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(
                wanted.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut found,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || found.is_null() {
            return None;
        }
        let text = |p: *const libc::c_char| {
            // SAFETY: on success each field is null or a NUL-terminated string in `buf`.
            (!p.is_null()).then(|| {
                unsafe { std::ffi::CStr::from_ptr(p) }
                    .to_string_lossy()
                    .into_owned()
            })
        };
        let home = text(pwd.pw_dir).unwrap_or_else(|| format!("/home/{name}"));
        return Some(Found {
            account: (
                pwd.pw_uid,
                pwd.pw_gid,
                PathBuf::from(home),
                name.to_string(),
            ),
            shell: text(pwd.pw_shell).unwrap_or_default(),
        });
    }
}

/// Without root there is no other account to act for.
#[cfg(not(unix))]
pub fn look_up(_name: &str) -> Option<Found> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(uid: u32, gid: u32, home: &str, shell: &str) -> Found {
        Found {
            account: (uid, gid, PathBuf::from(home), SERVICE.to_string()),
            shell: shell.to_string(),
        }
    }

    #[test]
    fn only_the_account_crossfyre_makes_is_taken_for_the_service_account() {
        for shell in ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"] {
            assert_eq!(found(998, 998, SERVICE_HOME, shell).not_service(), None);
        }
        for (other, says) in [
            (found(0, 998, SERVICE_HOME, "/bin/false"), "root"),
            (found(998, 0, SERVICE_HOME, "/bin/false"), "root"),
            (
                found(1001, 1001, "/home/crossfyre", "/usr/sbin/nologin"),
                "/home/crossfyre",
            ),
            (found(998, 998, SERVICE_HOME, "/bin/bash"), "/bin/bash"),
            (found(998, 998, SERVICE_HOME, ""), "log in"),
        ] {
            let why = other.not_service().expect("another account");
            assert!(why.contains(says), "{why}");
        }
    }

    #[test]
    fn the_node_unit_names_who_set_the_node_up() {
        let unit = "[Service]\nEnvironment=\"CROSSFYRE_CLI=/opt/crossfyre/bin/crossfyre\"\n\
                    Environment=SUDO_USER=op\nRestart=on-failure\n";
        assert_eq!(unit_user(unit).as_deref(), Some("op"));
        assert_eq!(unit_user("[Service]\nRestart=on-failure\n"), None);
    }

    #[test]
    fn who_the_node_runs_for_stands_once_the_node_is_removed() {
        let found = OnceLock::new();
        assert_eq!(kept(&found, || None), None);
        assert_eq!(kept(&found, || Some("op".into())).as_deref(), Some("op"));
        assert_eq!(kept(&found, || None).as_deref(), Some("op"));
    }

    #[cfg(unix)]
    #[test]
    fn root_follows_no_link_to_a_file_in_the_service_account_s_home() {
        let dir = std::env::temp_dir().join(format!("dguard-plain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("home/own")).unwrap();
        std::fs::create_dir_all(dir.join("other")).unwrap();
        let home = dir.join("home");
        for file in [dir.join("other/token"), home.join("own/token")] {
            std::fs::write(&file, "a token").unwrap();
        }
        std::os::unix::fs::symlink(dir.join("other/token"), home.join("own/link")).unwrap();
        std::os::unix::fs::symlink(dir.join("other"), home.join("dir")).unwrap();
        let fifo = std::ffi::CString::new(home.join("own/fifo").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let read = [
            "own/token",
            "own/link",
            "own/fifo",
            "own",
            "dir/token",
            "../other/token",
        ]
        .map(|p| read_below(&home, Path::new(p)).ok());
        let _ = std::fs::remove_dir_all(&dir);
        let mut wanted = [const { None }; 6];
        wanted[0] = Some("a token".to_string());
        assert_eq!(read, wanted);
    }

    /// Without root nobody else is acted for, whatever the environment and the machine say.
    #[cfg(unix)]
    #[test]
    fn a_process_that_is_not_root_acts_for_nobody_else() {
        if crate::start::is_root() {
            return;
        }
        // Run again with a sudo user named, which must change nothing.
        if std::env::var("SUDO_USER").as_deref() != Ok("daemon") {
            let name = "operator::tests::a_process_that_is_not_root_acts_for_nobody_else";
            let again = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name])
                .env("SUDO_USER", "daemon")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&again.stdout);
            assert!(again.status.success(), "{said}");
            assert!(said.contains("1 passed"), "{said}");
            return;
        }
        assert_eq!(operator(), None);
        assert_eq!(service(), None);
        assert_eq!(sudo_user(), None);
        // The accounts themselves are looked up as anyone.
        let root = look_up("root").expect("root");
        assert_eq!(root.account.0, 0);
        assert_eq!(look_up("no-such-account-here"), None);
    }
}
