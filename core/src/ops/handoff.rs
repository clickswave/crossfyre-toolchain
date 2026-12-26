//! Files the node hands to an engine by path, such as a downloaded wordlist.
//!
//! Each op that hands files over gets a directory of its own, made new under a random
//! name and readable only by the account the engines run as. Files are created in it
//! and never opened by a name that already exists, so nothing another account put in
//! the shared temporary directory beforehand can be written through or read as the
//! op's file. The directory and everything in it are removed when the op ends.
//!
//! On Unix it is made under `/tmp`, which the engines accept wordlists from. On Windows
//! the node runs as LocalSystem, whose temporary directory the operator, whom the
//! engines run as, cannot read, so it is made under the toolchain directory's `tmp`, in
//! the operator's profile, which both can. There the operator's account could swap a
//! directory on the way for a link, so the node makes the op's directory and its files
//! relative to handles it holds, follows no link to them, and removes them the same way.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub(crate) struct Handoff {
    dir: Place,
    #[cfg(unix)]
    handle: std::fs::File,
    /// The account the engines run as when it is not this process's: the operator a
    /// node running as root acts for.
    #[cfg(unix)]
    owner: Option<(u32, u32)>,
}

impl Handoff {
    /// A new private directory for one op's files.
    pub(crate) fn new() -> io::Result<Handoff> {
        Self::new_in(&base_dir()?)
    }

    fn new_in(base: &Path) -> io::Result<Handoff> {
        #[cfg(windows)]
        if crate::toolchain::sudo_user::root_guards() {
            return Ok(Handoff {
                dir: Place::Held(Held::new_in(base)?),
            });
        }
        let mut builder = tempfile::Builder::new();
        builder.prefix(dguard::HANDOFF_PREFIX);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let dir = builder.tempdir_in(base)?;
        #[cfg(unix)]
        {
            let handle = open_dir(dir.path())?;
            let owner = operator();
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::fchown(&handle, Some(uid), Some(gid))?;
            }
            Ok(Handoff {
                dir: Place::Temp(dir),
                handle,
                owner,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Handoff {
                dir: Place::Temp(dir),
            })
        }
    }

    /// The directory the files are written to.
    pub(crate) fn dir(&self) -> &Path {
        match &self.dir {
            Place::Temp(t) => t.path(),
            #[cfg(windows)]
            Place::Held(h) => h.path(),
        }
    }

    /// Write `body` to a new file called `name` in this op's directory and return the
    /// path the engine is given. Characters other than letters, digits, `-`, `_` and `.`
    /// in `name` are replaced, so it cannot reach outside the directory. A name already
    /// written in this directory is refused rather than replaced.
    pub(crate) fn write(&self, name: &str, body: &[u8]) -> io::Result<String> {
        let name = file_name(name);
        let mut file = self.create(&name)?;
        file.write_all(body)?;
        file.flush()?;
        Ok(self.dir().join(&name).display().to_string())
    }

    #[cfg(unix)]
    fn create(&self, name: &str) -> io::Result<std::fs::File> {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let c = std::ffi::CString::new(name)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: `c` is NUL-terminated and outlives the call, and the mode argument is
        // passed because O_CREAT is set.
        let fd = unsafe {
            libc::openat(
                self.handle.as_raw_fd(),
                c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new descriptor that nothing else owns.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        if let Some((uid, gid)) = self.owner {
            std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
        }
        Ok(file)
    }

    #[cfg(not(unix))]
    fn create(&self, name: &str) -> io::Result<std::fs::File> {
        #[cfg(windows)]
        if let Place::Held(h) = &self.dir {
            return h.create(name);
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.dir().join(name))
    }
}

/// Where an op's files are.
enum Place {
    /// A directory removed by path when the op ends.
    Temp(tempfile::TempDir),
    /// Elevated on Windows: see [`Held`].
    #[cfg(windows)]
    Held(Held),
}

/// A directory made in the operator's tree by an elevated node, held open for the op,
/// with its files made and removed through its handle.
#[cfg(windows)]
struct Held(Option<crate::toolchain::win::admin_fs::Dir>);

#[cfg(windows)]
impl Held {
    fn new_in(base: &Path) -> io::Result<Held> {
        const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let parent = crate::toolchain::win::admin_fs::open_dir(base)?;
        let mut attempt = 0;
        loop {
            let mut random = [0u8; 8];
            getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
            let mut name = dguard::HANDOFF_PREFIX.to_string();
            name.extend(
                random
                    .iter()
                    .map(|b| LETTERS[*b as usize % LETTERS.len()] as char),
            );
            match parent.create_dir(std::ffi::OsStr::new(&name)) {
                Ok(dir) => return Ok(Held(Some(dir))),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 16 => attempt += 1,
                Err(e) => return Err(e),
            }
        }
    }

    fn path(&self) -> &Path {
        self.0.as_ref().expect("held until dropped").path()
    }

    fn create(&self, name: &str) -> io::Result<std::fs::File> {
        let dir = self.0.as_ref().expect("held until dropped");
        dir.create_new(std::ffi::OsStr::new(name))
    }
}

#[cfg(windows)]
impl Drop for Held {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let shown = dir.path().to_path_buf();
            if let Err(e) = dir.remove_all() {
                eprintln!("[op] could not remove {}: {e}", shown.display());
            }
        }
    }
}

/// Write a file called `name` into the op's directory held in `slot`, making the
/// directory on first use, and return the path the engine is given.
pub(crate) fn put(slot: &mut Option<Handoff>, name: &str, body: &[u8]) -> io::Result<String> {
    let handoff = match slot {
        Some(h) => h,
        None => slot.insert(Handoff::new()?),
    };
    handoff.write(name, body)
}

/// The largest wordlist a node downloads, which it holds in memory on the way.
const MAX_WORDLIST: usize = 2 << 30;

/// How long the storage may send nothing before a download is given up.
const SILENT_FOR: std::time::Duration = std::time::Duration::from_secs(60);

/// A wordlist an op is sent the link of.
pub(crate) struct Wordlist<'a> {
    /// What the op calls it, in the reason an op without it fails with.
    pub what: &'a str,
    pub url: &'a str,
    /// The words it was sent as having, where the op says, which are lines of its bytes
    /// as [`lines_sent`] counts them. One that comes with fewer is not the list, or not
    /// all of it.
    pub words: usize,
}

/// Download `list` into the op's directory held in `slot` as `name`, for engine `ext`: the
/// path the engine is given, and how many words the list has. An error is why there is no
/// list, and the op fails with it: a storage that no longer takes the link answers with
/// an error page, and an engine that read that as its list tried none of the words.
pub(crate) async fn fetch(
    slot: &mut Option<Handoff>,
    list: Wordlist<'_>,
    name: &str,
    ext: &str,
) -> Result<(String, usize), String> {
    let Wordlist { what, url, words } = list;
    let (body, sent) = download(url, MAX_WORDLIST)
        .await
        .map_err(|e| format!("the {what} could not be downloaded: {e}"))?;
    if sent < words {
        return Err(format!("the {what} came with {sent} of its {words} words"));
    }
    let got = body.lines().filter(|l| !l.trim().is_empty()).count();
    let path = put(slot, name, body.as_bytes())
        .map_err(|e| format!("the {what} could not be written for {ext}: {e}"))?;
    Ok((path, got))
}

/// How many lines of `body` hold more than space, whatever text the bytes are. In UTF-16
/// the other half of a line's end is on the line after it, so a list that ends with one has
/// a line more here than it has words, and an empty line counts.
fn lines_sent(body: &[u8]) -> usize {
    body.split(|b| *b == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
        .count()
}

/// The text at `url`, of at most `max` bytes, without the byte order mark a list saved on
/// Windows can start with, which says whether it is UTF-16, and the [`lines_sent`] of its
/// bytes. The link is signed, so no error names it.
async fn download(url: &str, max: usize) -> Result<(String, usize), String> {
    let said = |e: reqwest::Error| match e.is_timeout() {
        true => "the storage did not answer in time".to_string(),
        false => e.without_url().to_string(),
    };
    let mut resp = reqwest::Client::builder()
        .connect_timeout(SILENT_FOR)
        .read_timeout(SILENT_FOR)
        .build()
        .map_err(said)?
        .get(url)
        .send()
        .await
        .map_err(said)?;
    if !resp.status().is_success() {
        return Err(format!("the storage answered {}", resp.status()));
    }
    let headers = resp.headers().clone();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(said)? {
        if body.len() + chunk.len() > max {
            return Err(format!("it is larger than {} MB", max >> 20));
        }
        body.extend_from_slice(&chunk);
    }
    let sent = lines_sent(&body);
    let text = crate::body_text(headers, body).await.map_err(said)?;
    Ok((text, sent))
}

/// `name` with anything but letters, digits, `-`, `_` and `.` replaced by `_`, and a
/// name made only of dots replaced whole.
fn file_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean.chars().all(|c| c == '.') {
        "handoff".to_string()
    } else {
        clean
    }
}

fn base_dir() -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        let dir = crate::toolchain::config::get_toolchain_dir().join("tmp");
        crate::toolchain::sudo_user::create_dir_all_for_invoking_user(&dir)?;
        Ok(dir)
    }
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from("/tmp"))
    }
}

#[cfg(unix)]
fn open_dir(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

/// The operator a node running as root under sudo, or as a service that names its
/// operator the same way, acts for. The engines run as that account.
#[cfg(unix)]
fn operator() -> Option<(u32, u32)> {
    crate::toolchain::sudo_user::sudo_user_info().map(|(uid, gid, ..)| (uid, gid))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn unique(tag: &str) -> String {
        format!(
            "{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    }

    // A name another account could have planted in /tmp, as a symlink to a file it
    // wants overwritten, is never written through: the file lands in a new directory.
    #[test]
    fn a_link_planted_under_the_old_fixed_name_is_not_written_through() {
        let scratch = tempfile::tempdir().unwrap();
        let victim = scratch.path().join("victim");
        std::fs::write(&victim, "kept\n").unwrap();
        let id = unique("wl");
        let name = format!("cfx-wl-sub-{id}.txt");
        let planted = PathBuf::from("/tmp").join(&name);
        std::os::unix::fs::symlink(&victim, &planted).unwrap();

        let handoff = Handoff::new().unwrap();
        let written = handoff.write(&name, b"www\napi\n");
        let _ = std::fs::remove_file(&planted);

        let path = written.unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "kept\n");
        assert_ne!(PathBuf::from(&path), planted);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "www\napi\n");
    }

    // The op's directory is new, private to this account and removed with the op.
    #[test]
    fn each_op_gets_a_private_directory_that_is_removed_after() {
        let a = Handoff::new().unwrap();
        let b = Handoff::new().unwrap();
        assert_ne!(a.dir(), b.dir());
        let path = a.write("cfx-wl-common.txt", b"admin\n").unwrap();
        let dir = std::fs::symlink_metadata(a.dir()).unwrap();
        assert!(dir.is_dir());
        // SAFETY: geteuid has no preconditions and cannot fail.
        assert_eq!(dir.uid(), unsafe { libc::geteuid() });
        assert_eq!(dir.permissions().mode() & 0o777, 0o700);
        let file = std::fs::metadata(&path).unwrap();
        assert_eq!(file.permissions().mode() & 0o077, 0);
        let gone = a.dir().to_path_buf();
        drop(a);
        assert!(!gone.exists());
        assert!(!PathBuf::from(&path).exists());
    }

    // A file that is already there is an error the op sees, not a file it uses.
    #[test]
    fn a_name_that_already_exists_is_refused_rather_than_used() {
        let base = tempfile::tempdir().unwrap();
        let handoff = Handoff::new_in(base.path()).unwrap();
        let first = handoff.write("cfx-wl-x.txt", b"one\n").unwrap();
        let again = handoff.write("cfx-wl-x.txt", b"two\n");
        assert!(again.is_err(), "rewrote {first}");
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "one\n");
    }

    // A wordlist id from the request cannot steer the file out of the directory.
    #[test]
    fn a_name_cannot_leave_the_directory() {
        let base = tempfile::tempdir().unwrap();
        let handoff = Handoff::new_in(base.path()).unwrap();
        for name in ["../../escape.txt", "a/b.txt", "..", "/etc/x"] {
            let path = handoff.write(name, b"x\n").unwrap();
            assert_eq!(PathBuf::from(&path).parent(), Some(handoff.dir()), "{name}");
        }
        assert!(!base.path().join("escape.txt").exists());
    }

    // A download that fails says why without the link, which is signed, and a list past
    // the limit is refused rather than held.
    #[tokio::test]
    async fn a_download_that_fails_does_not_name_its_link() {
        let platform = crate::egress::testkit::FakePlatform::start(|_, _| {
            (200, serde_json::json!("0123456789"))
        })
        .await;
        let url = format!("{}/wl?X-Amz-Signature=abc", platform.url);
        assert_eq!(download(&url, 12).await.unwrap().0, "\"0123456789\"");
        let why = download(&url, 11).await.unwrap_err();
        assert!(why.starts_with("it is larger than"), "{why}");

        let (_held, port) = crate::egress::testkit::refusing_port();
        let url = format!("http://127.0.0.1:{port}/wl?X-Amz-Signature=abc");
        let why = download(&url, 12).await.unwrap_err();
        assert!(!why.contains("Signature"), "{why}");
    }

    // A list saved on Windows starts with a byte order mark and is often UTF-16. The engine
    // is given its words, and not the mark or the bytes between the letters. It is sent as
    // having the lines of its bytes, or its words, and with more than either it is cut short.
    #[tokio::test]
    async fn a_list_is_written_as_the_words_its_encoding_spells() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let words = "admin\r\ncaf\u{e9}\r\n\r\nlogin\r\n";
        let marked = format!("\u{feff}{words}");
        let utf16 = |bytes: fn(u16) -> [u8; 2]| marked.encode_utf16().flat_map(bytes).collect();
        let latin1 = words.chars().map(|c| c as u8).collect();
        let lists: [(&str, &str, Vec<u8>, usize); 5] = [
            ("UTF-16LE", "text/plain", utf16(u16::to_le_bytes), 5),
            ("UTF-16BE", "text/plain", utf16(u16::to_be_bytes), 4),
            ("UTF-8 with a mark", "text/plain", marked.clone().into(), 3),
            ("UTF-8", "text/plain", words.into(), 3),
            ("Latin-1", "text/plain; charset=iso-8859-1", latin1, 3),
        ];
        for (encoding, content_type, body, lines) in lists {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/wl", l.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let _ = s.read(&mut [0u8; 4096]).await;
                    let len = body.len();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\n\r\n"
                    );
                    let _ = s.write_all(&[head.as_bytes(), &body].concat()).await;
                }
            });
            let list = |words| Wordlist {
                what: "wordlist",
                url: &url,
                words,
            };
            for sent_as in [3, lines] {
                let mut slot = None;
                let (path, got) = fetch(&mut slot, list(sent_as), "wl.txt", "ambulo")
                    .await
                    .unwrap_or_else(|why| panic!("{encoding}: {why}"));
                let written = String::from_utf8(std::fs::read(&path).unwrap());
                assert_eq!(written.as_deref(), Ok(words), "{encoding}");
                assert_eq!(got, 3, "{encoding}");
            }
            let short = fetch(&mut None, list(lines + 1), "wl.txt", "ambulo").await;
            let more = lines + 1;
            let why = format!("the wordlist came with {lines} of its {more} words");
            assert_eq!(short, Err(why), "{encoding}");
        }
    }

    // The engines still accept the file: the path they are given opens under their own
    // wordlist rules, which read only the node's hand-overs from the temp dir.
    #[test]
    fn the_engines_accept_the_handed_off_file() {
        let handoff = Handoff::new().unwrap();
        let path = handoff.write("cfx-wl-sub-default.txt", b"www\n").unwrap();
        let (_, mut f) = dguard::open_wordlist(&path).unwrap();
        let mut s = String::new();
        std::io::Read::read_to_string(&mut f, &mut s).unwrap();
        assert_eq!(s, "www\n");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    // The node runs as LocalSystem and makes these in the operator's toolchain dir.
    #[test]
    fn an_elevated_node_makes_no_directory_through_a_junction() {
        let t = tempfile::tempdir().unwrap();
        let victim = t.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        let base = t.path().join("tmp");
        crate::toolchain::sudo_user::junction(&base, &victim);

        let _root = crate::toolchain::sudo_user::act_as_root();
        let made = Handoff::new_in(&base).and_then(|h| h.write("cfx-wl-x.txt", b"www\n"));
        assert!(made.is_err(), "made {made:?} through a junction");
        let left: Vec<_> = std::fs::read_dir(&victim).unwrap().collect();
        assert!(left.is_empty(), "left {left:?} behind");
    }

    #[test]
    fn an_elevated_node_hands_files_over_and_removes_them_after() {
        let base = tempfile::tempdir().unwrap();
        let _root = crate::toolchain::sudo_user::act_as_root();
        let h = Handoff::new_in(base.path()).unwrap();
        let path = h.write("cfx-wl-x.txt", b"www\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "www\n");
        assert!(h.write("cfx-wl-x.txt", b"two\n").is_err());
        let p = PathBuf::from(&path);
        assert_eq!(p.parent(), Some(h.dir()));
        assert!(
            h.dir()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(dguard::HANDOFF_PREFIX)
        );
        let dir = h.dir().to_path_buf();
        drop(h);
        assert!(!dir.exists(), "left {dir:?}");
    }
}
