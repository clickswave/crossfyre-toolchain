// Download, verify, and install extension binaries (and the crossfyre binary
// itself) from the release CDN. Every artifact is resolved through manifest.json,
// which maps component -> version -> per-platform artifact file + SHA256, and
// nothing is installed without a checksum match.
//
// The checksum proves the artifact matches what the manifest says. It proves
// nothing about the manifest, so in a build carrying CROSSFYRE_MANIFEST_PUBKEY
// the manifest itself must also carry a valid ed25519 signature. See
// `release_sig` for why the key's presence is the switch and why that makes the
// rollout safe. This comment used to describe the file as a "signed-by-checksum
// manifest", which conflated the two and read as a stronger guarantee than the
// code gave.

use super::config::{ext_bin_path, file_name, get_bin_dir};
use super::packaging::{self, Manager, remove_note, update_note};
use super::release_http::{Purpose, http_client};
use super::scratch::scratch_dir;
use super::service;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The helper that runs .cfx scripts (see `crate::executor`). It goes beside node, where
/// node and the CLI look for it. It is the one component that links libpython, so it is
/// optional: on a host without the Python it was built against it cannot start, and
/// then only .cfx scripts are unavailable.
const CFX_SCRIPT: &str = "cfx-script";

// The bins origin this binary fetches releases from. Baked at build time so a
// dev/staging build pulls from its own bucket: crossfyre_build sets
// CROSSFYRE_BINS_ORIGIN per --env. Defaults to prod when built without it.
pub const BASE_URL: &str = match option_env!("CROSSFYRE_BINS_ORIGIN") {
    Some(o) => o,
    None => "https://bins.crossfyre.io",
};

/// The bins origin a request goes to: this build's. A test build refuses it, so a test
/// can reach only an origin it serves itself, never the published releases.
pub(crate) fn bins_origin() -> &'static str {
    #[cfg(test)]
    return TEST_ORIGIN.get().unwrap_or_else(|| {
        panic!(
            "a test asked for the bins origin {BASE_URL}: a test reaches only an origin it \
             serves itself"
        )
    });
    #[cfg(not(test))]
    BASE_URL
}

#[cfg(test)]
thread_local! {
    /// The origin a test serves itself, for the thread it runs on.
    pub(super) static TEST_ORIGIN: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// What [`show_detail`] and [`warn`] printed on the thread of a test.
    static TEST_PRINTED: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

// Terminal styling now lives in the shared `super::ui` module so every command
// renders with the same look; `update` uses `use super::ui::*` below.

/// Host portion of the bins origin, for display (e.g. "bins-dev.crossfyre.io").
fn origin_host() -> &'static str {
    BASE_URL
        .trim_start_matches("https://")
        .trim_start_matches("http://")
}

/// Sidecar recording an installed extension's version (mirrors node.version),
/// so `update` can tell "already current" from "needs update" without a reinstall.
fn ext_version_file(ext: &str) -> std::path::PathBuf {
    get_bin_dir().join(format!("{ext}.version"))
}

fn installed_ext_version(ext: &str) -> Option<String> {
    fs::read_to_string(ext_version_file(ext))
        .ok()
        .map(|s| s.trim().to_string())
}

/// The version in `sidecar`, or when there is none, the version the binary at `bin`
/// reports. The installer places the CLI, the node and cfx-script without a sidecar, and
/// an update that read the missing record as an old binary downloaded the same version
/// again and counted it as updated. `command` gives what starts the binary, or `None`
/// when it may not be started, which does not matter to one with a record.
fn recorded_or_reported(
    sidecar: &Path,
    name: &str,
    command: impl FnOnce() -> Option<Command>,
) -> Option<String> {
    let recorded = fs::read_to_string(sidecar)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    recorded.or_else(|| reported_version(command()?, name))
}

/// What `command --version` says the version is, when it answers `<name> <version>` and
/// exits 0 within a few seconds. A cfx-script from before it took `--version` reads the
/// flag as no job, and refuses the empty stdin it is given with status 2, so it has no
/// version to report.
fn reported_version(mut command: Command, name: &str) -> Option<String> {
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut busy = 0;
    let mut child = loop {
        match command.spawn() {
            // As in `helper_starts`: a process forked while the file was open for writing
            // holds it until it execs.
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && busy < 100 => {
                busy += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return None,
            Ok(child) => break child,
        }
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_reported_version(&String::from_utf8_lossy(&out.stdout), name)
}

/// The version in a `--version` line that names `name`, as clap writes it.
fn parse_reported_version(stdout: &str, name: &str) -> Option<String> {
    let mut words = stdout.lines().next()?.split_whitespace();
    if words.next()? != name {
        return None;
    }
    let version = words.next()?;
    version
        .starts_with(|c: char| c.is_ascii_digit())
        .then(|| version.to_string())
}

/// The version of the node worker in the bin directory, if there is one.
fn installed_node_version() -> Option<String> {
    let bin = ext_bin_path("node");
    if !bin.exists() {
        return None;
    }
    recorded_or_reported(&get_bin_dir().join("node.version"), "node", || {
        Some(Command::new(&bin))
    })
}

/// The version of the cfx-script in the bin directory, if there is one.
fn installed_helper_version() -> Option<String> {
    let bin = ext_bin_path(CFX_SCRIPT);
    if !bin.exists() {
        return None;
    }
    recorded_or_reported(&ext_version_file(CFX_SCRIPT), CFX_SCRIPT, || {
        crate::executor::probe_command(&bin).ok()
    })
}

/// The record of a cfx-script release that was downloaded and could not start on this
/// host: its version on the first line, then what it wrote. While the release is still
/// that version, an update does not download it again only to find the same thing, each
/// time, unless what it lacked is here now or `--force` is given. A cfx-script that starts
/// removes the record.
fn cannot_start_file() -> PathBuf {
    get_bin_dir().join(format!("{CFX_SCRIPT}.cannot-start"))
}

fn record_cannot_start(version: &str, output: &str) {
    let _ = fs::write(cannot_start_file(), format!("{version}\n{output}\n"));
}

/// What the cfx-script of `version` wrote when it could not start here, if one did and
/// nothing has changed since that would let it start now.
fn still_cannot_start(version: &str) -> Option<String> {
    let text = fs::read_to_string(cannot_start_file()).ok()?;
    let (recorded, output) = text.split_once('\n')?;
    if recorded.trim() != version {
        return None;
    }
    let output = output.trim();
    // A libpython3 the loader could not find is the one a release's python folder brings.
    // A CLI from before the folder staged the helper without it and recorded that, and
    // this one stages the two together, so it tries that release again.
    let retry = |lib: &str| lib.starts_with("libpython3.") || library_loads(lib);
    if missing_library(output).is_some_and(retry) {
        return None;
    }
    Some(output.to_string())
}

/// The shared library that the dynamic loader could not find, from what it wrote:
/// `error while loading shared libraries: libpython3.11.so.1.0: cannot open ...`.
fn missing_library(output: &str) -> Option<&str> {
    let (_, rest) = output.split_once("error while loading shared libraries: ")?;
    let name = rest.split(':').next()?.trim();
    (!name.is_empty() && !name.contains('/')).then_some(name)
}

/// Can this process load the shared library `name`, from wherever the dynamic loader
/// would look for it? It is loaded and let go again; libpython does nothing when loaded.
#[cfg(unix)]
fn library_loads(name: &str) -> bool {
    let Ok(name) = std::ffi::CString::new(name) else {
        return false;
    };
    // SAFETY: a valid C string, and the handle is closed only when the load succeeded.
    unsafe {
        let handle = libc::dlopen(name.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
        if handle.is_null() {
            return false;
        }
        libc::dlclose(handle);
    }
    true
}

#[cfg(not(unix))]
fn library_loads(_name: &str) -> bool {
    false
}

/// Why a cfx-script could not start here, and what would let it, from what it wrote.
fn cannot_start_note(output: &str) -> String {
    let Some(lib) = missing_library(output) else {
        return format!("{output}. `crossfyre update --force` downloads it and tries it again.");
    };
    let mut note = format!("It needs {lib}, which this host does not have.");
    if lib.starts_with("libpython3.") {
        // A release's cfx-script brings its own libpython, in the python folder beside
        // it, and loads no other: one the host installed would be refused.
        note.push_str(&format!(
            " cfx-script brings its own in the {} folder beside it, which did not come \
             with this one. `crossfyre update --force` downloads the two again.",
            crate::executor::BUNDLED_PYTHON_DIR
        ));
    }
    note
}

/// The version string in `resolve_artifact` for a component, or "" if absent.
fn manifest_version(manifest: &Manifest, comp: &str) -> String {
    resolve_artifact(manifest, comp)
        .map(|(c, _)| c.version.clone())
        .unwrap_or_default()
}

#[derive(serde::Deserialize, Debug)]
pub struct Manifest {
    pub components: HashMap<String, Component>,
}

#[derive(serde::Deserialize, Debug)]
pub struct Component {
    pub version: String,
    /// Keyed by platform: "linux-x86_64", "darwin-aarch64", "windows-x86_64", ...
    pub artifacts: HashMap<String, Artifact>,
}

#[derive(serde::Deserialize, Debug)]
pub struct Artifact {
    pub file: String,
    pub sha256: String,
    /// The file holding its own signature, for an artifact that is checked again when
    /// it is loaded: the pacing module's.
    #[serde(default)]
    pub sig: Option<String>,
}

/// "linux-x86_64" style key for the running host.
pub fn platform_key() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    format!("{}-{}", os, std::env::consts::ARCH)
}

pub async fn fetch_manifest() -> Result<Manifest, Box<dyn std::error::Error>> {
    fetch_manifest_from(bins_origin()).await
}

/// `fetch_manifest` against `base`, which a test points at a loopback origin.
pub(crate) async fn fetch_manifest_from(
    base: &str,
) -> Result<Manifest, Box<dyn std::error::Error>> {
    let url = format!("{base}/manifest.json");
    let resp = http_client(Purpose::Check)?
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("could not fetch release manifest ({url}): {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "release manifest fetch failed: {} returned {}",
            url,
            resp.status()
        )
        .into());
    }
    // The BYTES, not a parsed value: the signature is over what was served, and
    // re-serialising a parsed manifest reorders keys and rewrites whitespace.
    let body = resp
        .bytes()
        .await
        .map_err(|e| format!("could not read release manifest body: {e}"))?;

    if super::release_sig::required() {
        let sig_url = format!("{url}{}", super::release_sig::SIG_SUFFIX);
        let sig = fetch_signature(&sig_url).await?;
        super::release_sig::verify(&body, &sig)?;
    }

    let manifest: Manifest =
        serde_json::from_slice(&body).map_err(|e| format!("release manifest is malformed: {e}"))?;
    Ok(manifest)
}

/// Fetch the detached signature. Only called by a build that requires one, so a 404 here
/// is a release-pipeline failure and the message says so rather than reading as a
/// network problem.
async fn fetch_signature(url: &str) -> Result<String, Box<dyn std::error::Error>> {
    let resp = http_client(Purpose::Check)?
        .get(url)
        .send()
        .await
        .map_err(|e| format!("could not fetch the release manifest signature ({url}): {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "this build requires a signed release manifest and {} returned {}. Nothing will \
             be installed. If you built this binary yourself, build without \
             CROSSFYRE_MANIFEST_PUBKEY to use an unsigned manifest.",
            url,
            resp.status()
        )
        .into());
    }
    Ok(resp
        .text()
        .await
        .map_err(|e| format!("could not read the release manifest signature: {e}"))?)
}

/// The manifest's entry for `component` and its artifact for this platform.
fn resolve_artifact<'m>(
    manifest: &'m Manifest,
    component: &str,
) -> Result<(&'m Component, &'m Artifact), Box<dyn std::error::Error>> {
    let comp = manifest
        .components
        .get(component)
        .ok_or_else(|| format!("component '{component}' not in release manifest"))?;
    let key = platform_key();
    let artifact = comp.artifacts.get(&key).ok_or_else(|| {
        format!("no '{component}' artifact for platform {key} in release manifest")
    })?;
    Ok((comp, artifact))
}

/// Download an artifact to `dest` and verify its SHA256 against the manifest. `purpose`
/// says whether it installs the component or replaces an installed copy.
async fn download_verified(
    artifact: &Artifact,
    dest: &Path,
    purpose: Purpose,
) -> Result<(), Box<dyn std::error::Error>> {
    let url = format!("{}/{}", bins_origin(), artifact.file);
    let resp = http_client(purpose)?
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("download failed ({url}): {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download failed: {} returned {}", url, resp.status()).into());
    }
    let bytes = resp.bytes().await?;
    verify_artifact_bytes(artifact, &bytes)?;
    // Written only after the checksum agrees, so a rejected artifact leaves nothing
    // behind that a later run could mistake for an install.
    fs::write(dest, &bytes)?;
    Ok(())
}

/// Does `bytes` match the SHA256 the manifest recorded for this artifact?
///
/// Split out of the download because this is the decision, and `BASE_URL` is a build-time
/// constant, so nothing that goes through `reqwest` can be reached from a test. Keeping
/// the check pure means the refusal is testable and the download stays thin glue.
pub(crate) fn verify_artifact_bytes(artifact: &Artifact, bytes: &[u8]) -> Result<(), String> {
    // An artifact with no recorded checksum is refused rather than waved through. A
    // manifest can be hand-edited and a missing field deserialises to an empty string;
    // comparing against it would otherwise mean "no checksum, no check".
    if artifact.sha256.trim().is_empty() {
        return Err(format!(
            "release manifest records no sha256 for {} - refusing to install an \
             unverifiable artifact",
            artifact.file
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let got = format!("{:x}", hasher.finalize());
    if !got.eq_ignore_ascii_case(artifact.sha256.trim()) {
        return Err(format!(
            "checksum mismatch for {} (expected {}, got {}), refusing to install",
            artifact.file, artifact.sha256, got
        ));
    }
    Ok(())
}

/// Unpack a release archive into `extract_dir` with the system `tar`: a tar.gz on Linux
/// and macOS, which the installer checks `tar` for, and a zip on Windows. Windows has had
/// bsdtar, which reads zip archives, in System32 since Windows 10 1803. It is named by its
/// full path, and GNU tar given the same directories to find gzip in, so that another one
/// on PATH is not what root runs.
fn extract_archive(archive: &Path, extract_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(extract_dir)?;
    #[cfg(windows)]
    let (tar, mut command) = {
        let tar = super::win::system_tar()?;
        let mut command = Command::new(&tar);
        command.arg("-xf");
        (tar, command)
    };
    #[cfg(not(windows))]
    let (tar, mut command) = {
        let tar = crate::os::system_program("tar").ok_or("tar is not installed")?;
        let mut command = Command::new(&tar);
        command
            .env("PATH", std::env::join_paths(crate::os::system_path())?)
            .arg("-xzf");
        (tar, command)
    };
    let status = command
        .arg(archive)
        .arg("-C")
        .arg(extract_dir)
        .status()
        .map_err(|e| format!("{} not found or failed to execute: {e}", tar.display()))?;
    if !status.success() {
        return Err(format!("Failed to extract {}", archive.display()).into());
    }
    Ok(())
}

/// Atomically place `src` at `dest` (write-next-to + rename), 0755 on unix.
///
/// The mode is set on the temporary file BEFORE the rename, which is what makes the claim
/// in that first line true. Doing it after left a window in which `dest` existed carrying
/// whatever mode `fs::copy` brought over from the archive, and an artifact unpacked as
/// 0644 is the normal case rather than a strange one. A process killed in that window, or
/// an update interrupted by a reboot, leaves a binary that is installed, current, and not
/// executable, and the next run reports it as missing rather than as broken.
pub(crate) fn place_binary(src: &Path, dest: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let staged = stage_binary(src, dest)?;
    commit_staged(&staged, dest)
}

/// Copy `src` beside `dest` as `<name>.new`, 0755 on unix, and return that path. Renaming
/// it over `dest` is `commit_staged`.
fn stage_binary(src: &Path, dest: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    // Appended, not `with_extension`, which REPLACES whatever follows the last dot:
    // a component placed as `plessor-0.1.2` would stage itself at `plessor-0.1.new` and
    // collide with any sibling that differs only after that dot.
    let tmp_path = match dest.file_name() {
        Some(name) => dest.with_file_name(format!("{}.new", name.to_string_lossy())),
        None => return Err(format!("{} is not a file path", dest.display()).into()),
    };
    fs::copy(src, &tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)) {
            // Leave nothing half-staged behind for a later run to trip over.
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
    }
    Ok(tmp_path)
}

/// Move a binary that `stage_binary` staged into place at `dest`.
fn commit_staged(staged: &Path, dest: &Path) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    move_aside_if_running(dest);
    if let Err(e) = fs::rename(staged, dest) {
        let _ = fs::remove_file(staged);
        return Err(e.into());
    }
    Ok(())
}

/// Windows will not let a running program's file be replaced or removed, which is what
/// updating the CLI from itself, or the node from the node service, does. It does let
/// the file be renamed, so a program that is running is moved to `<name>.old` and the
/// new one takes its name; the old one finishes from where it was moved to. A `.old`
/// that a previous update left is removed first, once nothing runs it any more.
#[cfg(windows)]
fn move_aside_if_running(dest: &Path) {
    let Some(name) = dest.file_name() else {
        return;
    };
    let mut old_name = name.to_os_string();
    old_name.push(".old");
    let old = dest.with_file_name(old_name);
    let _ = fs::remove_file(&old);
    if !dest.exists() {
        return;
    }
    // Opening for writing is refused while the file is being run.
    if fs::OpenOptions::new().write(true).open(dest).is_err() {
        let _ = fs::rename(dest, &old);
    }
}

/// The folder of the Python a release's cfx-script comes with, beside `src`, when there is
/// one: python.org's embeddable package on Windows, with python3.dll in it, and on Linux
/// a CPython with its libpython and standard library under lib/ (see
/// `executor::BUNDLED_PYTHON_DIR`).
fn bundled_python_beside(src: &Path) -> Option<PathBuf> {
    let dir = src.parent()?.join(crate::executor::BUNDLED_PYTHON_DIR);
    let there = if cfg!(windows) {
        dir.join("python3.dll").is_file()
    } else {
        dir.join("lib").is_dir()
    };
    there.then_some(dir)
}

/// Put the folder `staged` at `<dir>/python`, in place of whatever is there. A script
/// running now holds the old files open, which stops them being removed on Windows but
/// not their folder being renamed, so the old folder is moved aside first and removed
/// after.
fn swap_bundled_python(staged: &Path, dir: &Path) -> std::io::Result<()> {
    let to = dir.join(crate::executor::BUNDLED_PYTHON_DIR);
    let old = dir.join(format!(
        "{}.old-{}",
        crate::executor::BUNDLED_PYTHON_DIR,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&old);
    if to.exists() {
        fs::rename(&to, &old)?;
    }
    fs::rename(staged, &to)?;
    let _ = fs::remove_dir_all(&old);
    Ok(())
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Does the cfx-script at `path` start on this host? Given an empty stdin it refuses the
/// job with exit status 2, which proves that the binary and its libpython loaded. Any
/// other status, usually 127 from the dynamic loader, is a failure, returned with what
/// it wrote to stderr. The installer makes the same check.
fn helper_starts(path: &Path) -> Result<(), String> {
    let mut busy = 0;
    let out = loop {
        let run = crate::executor::probe_command(path)?
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        match run {
            // The copy was open for writing a moment ago, and a process that another
            // thread forked in that moment holds it open until it execs.
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && busy < 100 => {
                busy += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Err(e.to_string()),
            Ok(out) => break out,
        }
    };
    if out.status.code() == Some(2) {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if said.is_empty() {
        Err(format!("it exited with {}", out.status))
    } else {
        Err(said)
    }
}

/// Put the cfx-script at `src` at `dest`, but only if it starts here. It is staged
/// beside `dest` and run from there, as the installer does, because the temp directory
/// may be on a filesystem mounted noexec. `Some(output)` when it cannot start: what was
/// staged is removed and `dest` is left as it was.
///
/// A cfx-script with a python folder beside it (`bundled_python_beside`) is staged with
/// a copy of that folder, in a directory of their own beside `dest`, and run there. On
/// Linux it loads libpython from `$ORIGIN/python/lib`, so only a helper run beside the
/// new folder proves that the two start together. Once it has, the folder replaces the
/// one beside `dest`, then the helper replaces `dest`.
fn place_helper_if_it_starts(
    src: &Path,
    dest: &Path,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Some(python) = bundled_python_beside(src) else {
        let staged = stage_binary(src, dest)?;
        if let Err(output) = helper_starts(&staged) {
            let _ = fs::remove_file(&staged);
            return Ok(Some(output));
        }
        commit_staged(&staged, dest)?;
        return Ok(None);
    };
    let (Some(dir), Some(name)) = (dest.parent(), dest.file_name()) else {
        return Err(format!("{} is not a file path", dest.display()).into());
    };
    let mut staging_name = name.to_os_string();
    staging_name.push(".new.d");
    let staging = dir.join(staging_name);
    let _ = fs::remove_dir_all(&staging);
    let placed = (|| -> Result<Option<String>, Box<dyn std::error::Error>> {
        fs::create_dir_all(&staging)?;
        let staged = stage_binary(src, &staging.join(name))?;
        let staged_python = staging.join(crate::executor::BUNDLED_PYTHON_DIR);
        copy_dir(&python, &staged_python)?;
        if let Err(output) = helper_starts(&staged) {
            return Ok(Some(output));
        }
        swap_bundled_python(&staged_python, dir)?;
        commit_staged(&staged, dest)?;
        Ok(None)
    })();
    let _ = fs::remove_dir_all(&staging);
    placed
}

/// What `install_cfx_script` did.
#[derive(Debug)]
pub enum HelperOutcome {
    /// The release has no cfx-script for this platform, so nothing changed.
    NotInRelease,
    /// The installed cfx-script is the release's version.
    Current { version: String },
    /// The release's cfx-script was installed. `replaced` is the version recorded for the
    /// one it replaced, if there was one.
    Installed {
        version: String,
        replaced: Option<String>,
    },
    /// The release's cfx-script cannot start on this host, so it was not installed and
    /// whatever was there before is left as it was. `output` is what it wrote.
    CannotStart { version: String, output: String },
    /// cfx-script may not be started here, for the reason given, whatever its version (see
    /// `executor::probe_command`). Nothing was downloaded or recorded: it is about this
    /// host, and the next update asks again.
    Refused(String),
    /// A package manager installed cfx-script, so it is that manager's to update.
    Owned(Manager),
}

/// Install or refresh the cfx-script helper from the release manifest: download it,
/// check its sha256, unpack it beside node and run it once before it replaces anything.
/// Its version is recorded in `cfx-script.version`, as node's is in `node.version`, so a
/// later update can tell whether it is current; one with no record is asked for its
/// version. A release that could not start here is not downloaded again while nothing
/// has changed (`still_cannot_start`).
pub async fn install_cfx_script(
    manifest: &Manifest,
    force: bool,
) -> Result<HelperOutcome, Box<dyn std::error::Error>> {
    if let Some(m) = packaging::owner(CFX_SCRIPT) {
        return Ok(HelperOutcome::Owned(m));
    }
    let Ok((comp, artifact)) = resolve_artifact(manifest, CFX_SCRIPT) else {
        return Ok(HelperOutcome::NotInRelease);
    };
    let version = comp.version.clone();
    let dest = ext_bin_path(CFX_SCRIPT);
    let replaced = installed_helper_version();
    if replaced.as_deref() == Some(version.as_str()) && !force {
        return Ok(HelperOutcome::Current { version });
    }
    if !force && let Some(output) = still_cannot_start(&version) {
        return Ok(HelperOutcome::CannotStart { version, output });
    }
    if let Err(why) = crate::executor::probe_command(&dest) {
        return Ok(HelperOutcome::Refused(why));
    }

    let tmp_dir = scratch_dir("cfx-install-")?;
    let archive = tmp_dir.path().join(&artifact.file);
    let purpose = Purpose::replacing(replaced.is_some() || dest.exists());
    download_verified(artifact, &archive, purpose).await?;
    let extract_dir = tmp_dir.path().join("extracted");
    extract_archive(&archive, &extract_dir)?;
    let extracted = extract_dir.join(file_name(CFX_SCRIPT));
    if !extracted.exists() {
        return Err("cfx-script binary not found inside its archive".into());
    }
    if let Some(output) = place_helper_if_it_starts(&extracted, &dest)? {
        record_cannot_start(&version, &output);
        return Ok(HelperOutcome::CannotStart { version, output });
    }
    let _ = fs::write(ext_version_file(CFX_SCRIPT), &version);
    let _ = fs::remove_file(cannot_start_file());
    Ok(HelperOutcome::Installed { version, replaced })
}

/// What is left to run .cfx scripts when a new cfx-script was not installed.
fn without_new_helper() -> &'static str {
    if ext_bin_path(CFX_SCRIPT).exists() {
        "the cfx-script already installed stays in use"
    } else {
        ".cfx scripts will not run; scans and everything else work"
    }
}

/// What to say of a cfx-script this host refused to start as root: `why`, and what is left.
/// One already installed is refused for the same reason, so it is no use either.
fn refused_note(why: &str) -> String {
    format!("{why}. Until then, .cfx scripts will not run as root; scans and everything else work.")
}

/// A warning in plain lines, for what goes on without what it is about.
fn warn(text: &str) {
    #[cfg(test)]
    TEST_PRINTED.with_borrow_mut(|p| p.push(text.to_string()));
    eprintln!("[!] {text}");
}

/// Say what became of the cfx-script helper, in the plain lines `node init` and the node's
/// own update print.
fn report_cfx_script(result: Result<HelperOutcome, Box<dyn std::error::Error>>) {
    match result {
        Ok(HelperOutcome::Installed { version, .. }) => super::ui::ok(&format!(
            "Installed cfx-script {version} to {} (runs .cfx scripts)",
            ext_bin_path(CFX_SCRIPT).display()
        )),
        Ok(HelperOutcome::CannotStart { version, output }) => warn(&format!(
            "cfx-script {version} cannot start here, so it was not installed and {}. {}",
            without_new_helper(),
            cannot_start_note(&output)
        )),
        Ok(HelperOutcome::Refused(why)) => warn(&refused_note(&why)),
        Ok(
            HelperOutcome::Current { .. } | HelperOutcome::NotInRelease | HelperOutcome::Owned(_),
        ) => {}
        Err(e) => warn(&format!(
            "could not install cfx-script: {e}. Until it installs, {}.",
            without_new_helper()
        )),
    }
}

/// Install one or more extensions ("ambulo" | "all"). Download + verify +
/// register the daemon service. The service is created but only started by
/// `install_and_start` (or an explicit `crossfyre extension start`). Where no service
/// manager runs, no service is made, and `crossfyre node up` runs the engines.
///
/// `writer` is the CLI or node doing it, which refuses when it is not of the release (see
/// [`Writer`]).
pub async fn install(
    extension: &str,
    force: bool,
    writer: Writer<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Fetched only for an engine that is ours to download: one a package installed needs
    // nothing from the release.
    let mut manifest = None;
    for ext in super::resolve_extensions(extension)? {
        // A closed engine comes from Crossfyre, with the plan of the key saved here.
        if super::engine(ext).is_some_and(|e| e.closed) {
            use super::ui::*;
            let dir = this_hosts_data_dir()?;
            title("Crossfyre extension install", ext);
            let version = super::components::install_closed(ext, &dir).await?;
            ok(&format!("{ext} {version} installed"));
            end();
            continue;
        }
        if let Some(m) = packaging::owner(ext) {
            adopt_packaged(ext, m, false)?;
            continue;
        }
        if manifest.is_none() {
            let release = fetch_manifest().await?;
            if let Some(why) = writer.refusal(&release) {
                return Err(why.into());
            }
            manifest = Some(release);
        }
        if let Some(manifest) = &manifest {
            install_one(manifest, ext, force, false).await?;
        }
    }
    Ok(())
}

/// The data directory the key a closed component is installed with is in. A test never
/// reads this host's: it would find the operator's own key.
fn this_hosts_data_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    #[cfg(test)]
    panic!("a test asked for this host's data directory: a test reads only one it made");
    #[cfg(not(test))]
    crate::resolve_data_dir(None)
}

/// An engine a package manager put in place: its binary is the package's, and the unit
/// that runs it, which no package writes, is still ours to register.
fn adopt_packaged(ext: &str, m: Manager, quiet: bool) -> Result<(), Box<dyn std::error::Error>> {
    use super::ui::*;
    let bin_path = ext_bin_path(ext);
    if !bin_path.exists() {
        return Err(format!(
            "{ext} is installed by {m}, but {} is missing; reinstall it with {m}",
            bin_path.display()
        )
        .into());
    }
    if !quiet {
        title("Crossfyre extension install", ext);
    }
    if service::user_manager_started() {
        service::refresh_service_file(ext)?;
    } else {
        service::say_node_up_runs_engines();
    }
    if !quiet {
        ok(&format!("{ext} is {}", update_note(m)));
        end();
    }
    Ok(())
}

async fn install_one(
    manifest: &Manifest,
    ext: &str,
    force: bool,
    quiet: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use super::ui::*;
    let bin_path = ext_bin_path(ext);

    if let Some(m) = packaging::owner(ext) {
        return adopt_packaged(ext, m, quiet);
    }

    if !quiet {
        title("Crossfyre extension install", ext);
    }

    if super::config::is_extension_installed(ext) && !force {
        if !quiet {
            warn(&format!(
                "{ext} is already installed {}",
                dim("(use --force to reinstall)")
            ));
        }
        // Its unit may be one another release wrote.
        let refreshed = if service::user_manager_started() {
            service::refresh_service_file(ext).map(|_| ())
        } else {
            service::say_node_up_runs_engines();
            Ok(())
        };
        if !quiet {
            if let Err(e) = &refreshed {
                fail(&format!(
                    "Failed to make its service this release's: {}",
                    dim(&e.to_string())
                ));
            }
            end();
        }
        refreshed?;
        return Ok(());
    }

    let (comp, artifact) = resolve_artifact(manifest, ext)?;
    if !quiet {
        working(&format!("Downloading {ext} {}", dim(&comp.version)));
    }

    let tmp_dir =
        scratch_dir("cfx-install-").map_err(|e| format!("Failed to create temp dir: {e}"))?;
    let archive = tmp_dir.path().join(&artifact.file);
    let purpose = Purpose::replacing(super::config::is_extension_installed(ext));
    download_verified(artifact, &archive, purpose).await?;

    if !quiet {
        working("Installing");
    }
    let extract_dir = tmp_dir.path().join("extracted");
    extract_archive(&archive, &extract_dir)?;

    let extracted_binary = extract_dir.join(file_name(ext));
    if !extracted_binary.exists() {
        return Err(format!("Binary '{}' not found inside its archive", file_name(ext)).into());
    }

    // Stop the running daemon (if any) before replacing the binary - on
    // Windows the file is locked while the task runs. Best-effort, OS-aware.
    if super::config::is_extension_installed(ext) {
        service::try_stop(ext);
    }

    place_binary(&extracted_binary, &bin_path)?;
    // Record the installed version so `update` can skip it next time (mirrors
    // node.version). Best-effort: a missing sidecar just triggers one reinstall.
    let _ = fs::write(ext_version_file(ext), &comp.version);
    if !quiet {
        ok(&format!("{ext} {} installed", comp.version));
    }

    if !service::user_manager_started() {
        service::say_node_up_runs_engines();
    } else if let Err(e) = service::create_service_file(ext)
        && !quiet
    {
        fail(&format!(
            "Failed to create service: {}",
            dim(&e.to_string())
        ));
    }

    if !quiet {
        end();
    }

    Ok(())
}

/// One-step install used by `crossfyre extension install`, `node init`, and the
/// dashboard's install-extension path: download, verify, and enable and start its
/// service, as `writer` (see [`install`]). Whether it was started: where no service
/// manager runs, it is left for `crossfyre node up` to run.
pub async fn install_and_start(
    ext: &str,
    force: bool,
    writer: Writer<'_>,
) -> Result<bool, Box<dyn std::error::Error>> {
    install(ext, force, writer).await?;
    if !service::user_manager_started() {
        return Ok(false);
    }
    for e in super::resolve_extensions(ext)? {
        service::enable(e)?;
        service::start(e)?;
    }
    Ok(true)
}

/// Remove one or more extensions: stop + disable + deregister + delete binary.
pub fn remove(extension: &str) -> Result<(), Box<dyn std::error::Error>> {
    for ext in super::resolve_extensions(extension)? {
        remove_one(ext)?;
    }
    Ok(())
}

fn remove_one(ext: &str) -> Result<(), Box<dyn std::error::Error>> {
    use super::ui::*;
    let bin_path = ext_bin_path(ext);

    title("Crossfyre extension remove", ext);

    if !bin_path.exists() {
        warn(&format!("{ext} is not installed, nothing to remove"));
        end();
        return Ok(());
    }

    step(&format!("Stopping and disabling {ext} service"));
    service::try_stop_and_disable(ext);
    service::remove_service_file(ext)?;

    if let Some(m) = packaging::owner(ext) {
        warn(&format!(
            "{ext}'s service is removed and its binary stays: {}",
            remove_note(m)
        ));
        end();
        return Ok(());
    }

    remove_stopped_binary(&bin_path)?;
    let _ = fs::remove_file(ext_version_file(ext));
    ok(&format!("{ext} removed"));
    end();
    Ok(())
}

/// Remove the binary of a service that has just been stopped. On Windows stopping the
/// task ends the engine through its job object, and Windows lets go of a program's file
/// only once the process has fully exited, which can take a moment after the stop
/// returns, so the delete is tried again for up to 10 seconds before it gives up.
fn remove_stopped_binary(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut tries = 0;
        loop {
            match fs::remove_file(path) {
                Err(_) if tries < 40 && path.exists() => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                other => return other,
            }
        }
    }
    #[cfg(not(windows))]
    {
        fs::remove_file(path)
    }
}

/// What `update` did with each component it looked at. A component that is not installed
/// here, such as the node on a host that never ran `node init`, is in none of the counts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Updated {
    /// The CLI or the node worker was replaced, and the node service should restart.
    pub restart: bool,
    pub changed: usize,
    pub current: usize,
    /// Left as they were for a reason no update can change, such as a cfx-script that
    /// this host cannot start. Not a failure, but not up to date either.
    pub skipped: usize,
    /// Needed an update that this user may not write, because the bin directory belongs
    /// to root (or on Windows, to administrators).
    pub need_rights: usize,
    /// Needed an update, and it failed.
    pub failed: usize,
}

impl Updated {
    /// Did every component that needed an update get one? `crossfyre update` exits
    /// non-zero when not.
    pub fn succeeded(&self) -> bool {
        self.need_rights == 0 && self.failed == 0
    }

    /// The line that closes the update. It says "up to date" only when nothing was
    /// skipped, refused or failed: printing it under a row that said a component failed
    /// is what made a failed update read as a successful one.
    fn summary(&self) -> String {
        if self.changed == 0 && self.skipped == 0 && self.succeeded() {
            return "Everything is up to date.".to_string();
        }
        let mut parts = Vec::new();
        if self.changed > 0 {
            let s = if self.changed == 1 { "" } else { "s" };
            parts.push(format!("Updated {} component{s}", self.changed));
        }
        if self.current > 0 {
            parts.push(format!("{} already current", self.current));
        }
        if self.skipped > 0 {
            parts.push(format!("{} skipped", self.skipped));
        }
        if self.need_rights > 0 {
            let s = if self.need_rights == 1 { "s" } else { "" };
            parts.push(format!("{} need{s} {}", self.need_rights, RIGHTS));
        }
        if self.failed > 0 {
            parts.push(format!("{} failed", self.failed));
        }
        let line = parts.join(", ");
        if self.changed == 0 {
            format!("Nothing was updated: {line}.")
        } else {
            format!("{line}.")
        }
    }
}

/// What a user who may not write the bin directory lacks.
const RIGHTS: &str = if cfg!(windows) {
    "an elevated prompt"
} else {
    "root"
};

/// The directory `update` writes the CLI to first (see `cli_targets`).
fn cli_dir(bin_dir: &Path) -> PathBuf {
    cli_path(bin_dir)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| bin_dir.to_path_buf())
}

/// The CLI `update` writes first (see `cli_targets`), which is the one it hands the rest
/// of the update to. Asked before the running CLI is replaced: after that, the running
/// binary's path names a file that is gone.
fn cli_path(bin_dir: &Path) -> PathBuf {
    let stable = bin_dir.join(file_name("crossfyre"));
    std::env::current_exe()
        .ok()
        .and_then(|exe| cli_targets(&exe, &stable).into_iter().next())
        .unwrap_or(stable)
}

/// May this user replace what `update` and the engine commands replace: what is in the
/// bin directory, and the CLI unless a package keeps it? On Linux and macOS a command
/// that may not runs itself again through sudo.
pub fn may_replace_binaries() -> bool {
    let bin_dir = get_bin_dir();
    can_write_in(&bin_dir)
        && (packaging::owner("crossfyre").is_some() || can_write_in(&cli_dir(&bin_dir)))
}

/// Can this process create files in `dir`, or create `dir` itself? Asked before anything
/// is downloaded, so that an update run by a user who may not write the bin directory
/// says what it needs at once. Without it, each component was downloaded and then failed
/// with a bare "Permission denied (os error 13)" when it was moved into place.
pub(crate) fn can_write_in(dir: &Path) -> bool {
    let mut at = dir;
    while !at.is_dir() {
        match at.parent() {
            Some(parent) => at = parent,
            None => return false,
        }
    }
    tempfile::Builder::new()
        .prefix(".crossfyre-")
        .tempfile_in(at)
        .is_ok()
}

/// Show that `name` is being updated, on a terminal, where its result line replaces it.
/// Anywhere else the `\r` replaces nothing, and the two ran together on one line.
fn show_progress(name: &str) {
    use super::ui::*;
    use std::io::IsTerminal;
    if std::io::stdout().is_terminal() {
        print!("    {} {name:<10} {}", dot(), dim("updating\u{2026}"));
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
}

/// The result line for a component whose progress `show_progress` showed.
fn show_result(line: &str) {
    use std::io::IsTerminal;
    if std::io::stdout().is_terminal() {
        println!("\r{line}          ");
    } else {
        println!("{line}");
    }
}

/// A second line under a component's row, for what a short status cannot say.
fn show_detail(text: &str) {
    #[cfg(test)]
    TEST_PRINTED.with_borrow_mut(|p| p.push(text.to_string()));
    println!("      {}", super::ui::dim(text));
}

/// `old -> new`, or just `new`, in the column the other rows put their version in, when
/// the old version is not known or is the same.
fn version_change(old: Option<&str>, new: &str) -> String {
    use super::ui::*;
    match old {
        Some(old) if !old.is_empty() && old != new => format!("{DIM}{old} \u{2192}{RESET} {new}"),
        _ => ver(new),
    }
}

/// The row for a component this user may not update.
fn needs_rights_row(name: &str, mid: &str) -> String {
    use super::ui::*;
    row(
        &bang(),
        name,
        mid,
        &format!("{YELLOW}needs {RIGHTS}{RESET}"),
    )
}

/// The binary that writes what an engine runs from, its unit above all: the CLI or the
/// node worker, at the version it is. Only one of the release being installed may write
/// them, since one of another release writes what its own release runs.
#[derive(Debug, Clone, Copy)]
pub struct Writer<'a> {
    component: &'static str,
    version: &'a str,
}

impl<'a> Writer<'a> {
    /// The crossfyre CLI at `version`.
    pub fn cli(version: &'a str) -> Self {
        Self {
            component: "crossfyre",
            version,
        }
    }

    /// The node worker at `version`.
    pub fn node(version: &'a str) -> Self {
        Self {
            component: "node",
            version,
        }
    }

    /// Why it may not install or update an engine of `manifest`'s release: it is of
    /// another release, and what replaces it first. None when it is of this one, or the
    /// release does not name it.
    fn refusal(&self, manifest: &Manifest) -> Option<String> {
        let want = manifest_version(manifest, self.component);
        if want.is_empty() || want == self.version {
            return None;
        }
        let first = match packaging::owner(self.component) {
            Some(m) => format!("update it with {m}"),
            None => "run `crossfyre update`".to_string(),
        };
        let replaced = if self.component == "node" {
            "node"
        } else {
            "CLI"
        };
        Some(format!(
            "this {} is {}, and the release's is {want}: {first} first, so the {replaced} is \
             replaced before it writes an engine's unit",
            self.component, self.version
        ))
    }
}

/// `crossfyre update [self|<ext>|components|all]`. With no target: update self, every
/// installed extension, and the closed components installed here, which come from
/// Crossfyre with the plan of the key in `data_dir` rather than from the release.
/// `components`, or a closed component's name, installs what the plan includes too.
pub async fn update(
    target: Option<&str>,
    current_version: &str,
    force: bool,
    allow_downgrade: bool,
    data_dir: &Path,
) -> Result<Updated, Box<dyn std::error::Error>> {
    if target == Some(DATA) {
        print_heading();
        let mut out = Updated::default();
        update_data(&mut out).await;
        print_summary(&out, target, force);
        return Ok(out);
    }
    let creds = super::components::credentials(data_dir);
    if let Some(which) = target.and_then(super::components::asked_for) {
        print_heading();
        let mut out = Updated::default();
        super::components::update_step(data_dir, creds.as_ref(), &which, true, &mut out).await;
        print_summary(&out, target, force);
        return Ok(out);
    }
    let manifest = fetch_manifest().await?;
    let handed_over = std::env::var_os(UPDATED_FROM_ENV).is_some();
    // A CLI handed the rest of an update was let take an older release by the one before
    // it, which says so in the environment rather than in a flag an older CLI rejects.
    let allow_downgrade = allow_downgrade
        || (handed_over && std::env::var(ALLOW_DOWNGRADE_ENV).is_ok_and(|v| v == "1"));
    let rules = Rules {
        force,
        allow_downgrade,
        with_data: true,
    };
    let mut out = update_with(&manifest, target, current_version, rules, handed_over).await?;
    if matches!(target, Some("all") | None) {
        super::components::update_step(
            data_dir,
            creds.as_ref(),
            &super::components::COMPONENTS,
            false,
            &mut out,
        )
        .await;
    }
    print_summary(&out, target, force);
    Ok(out)
}

/// Set by a CLI that was let take an older release, on the CLI it hands the rest to.
pub const ALLOW_DOWNGRADE_ENV: &str = "CROSSFYRE_ALLOW_DOWNGRADE";

/// The flag that lets `update` take a release older than what is installed.
const ALLOW_DOWNGRADE_FLAG: &str = "--allow-downgrade";

/// What `update` may do: reinstall what is current (`--force`), and take a release
/// older than what is installed (`--allow-downgrade`); and whether it takes the data
/// too, from the bins origin into the toolchain directory, as only `update` itself asks:
/// a test of the rest must reach neither.
#[derive(Debug, Clone, Copy, Default)]
struct Rules {
    force: bool,
    allow_downgrade: bool,
    with_data: bool,
}

/// What `update` does with a component installed at `have` (none when it is not
/// installed or its version is unknown) when the release names `want`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Current,
    /// The release's is older, and nothing let update take it.
    Downgrade,
    Install,
}

impl Rules {
    fn verdict(self, have: Option<&str>, want: &str) -> Verdict {
        if want.is_empty() {
            return Verdict::Install;
        }
        if have == Some(want) && !self.force {
            return Verdict::Current;
        }
        if !self.allow_downgrade && have.is_some_and(|have| is_downgrade(want, have)) {
            return Verdict::Downgrade;
        }
        Verdict::Install
    }
}

/// Whether `want` is older than `have`. A version either side cannot be read as one is
/// not taken for older.
fn is_downgrade(want: &str, have: &str) -> bool {
    match (cfx_cve::Version::parse(want), cfx_cve::Version::parse(have)) {
        (Some(want), Some(have)) => want < have,
        _ => false,
    }
}

/// The row for a component `update` will not take back from `have` to `want`.
fn downgrade_row(name: &str, have: &str, want: &str) -> String {
    use super::ui::*;
    row(
        &bang(),
        name,
        &ver(have),
        &format!(
            "{YELLOW}refused{RESET} {}",
            dim(&format!(
                "the release's {want} is older than the {have} installed here; \
                 `crossfyre update --allow-downgrade` takes it"
            ))
        ),
    )
}

/// The target of `update` that takes the data the engines read and nothing else.
pub const DATA: &str = "data";

/// The line `update` opens with.
fn print_heading() {
    use super::ui::*;
    println!();
    println!("  {BOLD}Crossfyre update{RESET}   {}", dim(origin_host()));
    println!();
}

/// The data the engines read: the crossfyre-templates pack and the CVE dataset, from the
/// data manifest on the bins origin (`data_update`), and the engines told to read them
/// again. Its rows go under their own heading, and count in `out`.
async fn update_data(out: &mut Updated) {
    use super::ui::*;
    println!("  {}", dim("Data"));
    let dir = super::config::get_toolchain_dir();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let fetched = super::data_update::fetch(
        bins_origin(),
        &dir,
        super::release_sig::data_required(),
        &super::release_sig::verify_data,
        now,
    )
    .await;
    match fetched {
        Ok(report) if !report.published => {
            println!("{}", row(&check(), "data", "", &dim("none published yet")));
        }
        Ok(report) => print_report(&report, out),
        Err(why) => {
            println!(
                "{}",
                row(
                    &bang(),
                    "data",
                    "",
                    &format!("{YELLOW}failed{RESET} {}", dim(&why))
                )
            );
            out.failed += 1;
        }
    }
    // What is here may have been taken by an earlier run that an engine did not hear of.
    for (engine, said) in super::data_update::reload_engines(&dir).await {
        println!("{}", reload_row(&engine, &said, out));
    }
    println!();
}

/// The rows for what an update of the data did, counted in `out`.
fn print_report(report: &super::data_update::Report, out: &mut Updated) {
    use super::data_update::Outcome;
    use super::ui::*;
    for (name, outcome) in [("templates", &report.pack), ("dataset", &report.dataset)] {
        let line = match outcome {
            None => continue,
            Some(Outcome::Updated { from, to }) => {
                out.changed += 1;
                let mid = version_change(from.map(|f| f.to_string()).as_deref(), &to.to_string());
                row(&check(), name, &mid, &format!("{GREEN}updated{RESET}"))
            }
            Some(Outcome::Current(at)) => {
                out.current += 1;
                row(&check(), name, &ver(&at.to_string()), &dim("up to date"))
            }
            Some(Outcome::Refused { offered, accepted }) => {
                out.failed += 1;
                let why = format!(
                    "{offered} is published, older than the {accepted} accepted here, so it \
                     is not used"
                );
                row(
                    &bang(),
                    name,
                    &ver(&accepted.to_string()),
                    &format!("{YELLOW}refused{RESET} {}", dim(&why)),
                )
            }
            Some(Outcome::Failed(why)) => {
                out.failed += 1;
                row(
                    &bang(),
                    name,
                    "",
                    &format!("{YELLOW}failed{RESET} {}", dim(why)),
                )
            }
        };
        println!("{line}");
    }
    if let Some(days) = report.stale_days {
        println!(
            "    {YELLOW}!{RESET} {}",
            dim(&format!(
                "the data on {} was made {days} days ago, and nothing newer has been published",
                origin_host()
            ))
        );
    }
}

/// The row for an engine told to read the data again. One that did not scans on with the
/// data it had, so it counts in `out` as a failure.
fn reload_row(engine: &str, said: &super::data_update::Reloaded, out: &mut Updated) -> String {
    use super::ui::*;
    let (symbol, status) = match said {
        Some(Ok(())) => (check(), dim("read it again")),
        Some(Err(why)) => {
            out.failed += 1;
            (
                bang(),
                format!("{YELLOW}did not read it again{RESET} {}", dim(why)),
            )
        }
        None => (check(), dim("not running: reads it when it starts")),
    };
    row(&symbol, engine, "", &status)
}

/// The lines `update` closes with: the summary, and the command that finishes what this
/// one could not.
fn print_summary(out: &Updated, target: Option<&str>, force: bool) {
    use super::ui::*;
    let colour = if out.succeeded() && out.skipped == 0 {
        GREEN
    } else {
        YELLOW
    };
    println!("  {BOLD}{colour}{}{RESET}", out.summary());
    if out.need_rights > 0 {
        let mut again = String::from("crossfyre update");
        if let Some(t) = target {
            again.push(' ');
            again.push_str(t);
        }
        if force {
            again.push_str(" --force");
        }
        let them = if out.need_rights == 1 { "it" } else { "them" };
        println!(
            "  Run {} to update {them}.",
            bold(&crate::os::elevated(&again))
        );
    }
    println!();
}

/// Set by a CLI that replaced itself during `update` on the new CLI it hands the rest of
/// the update to, holding the version it was. The new CLI counts the CLI as updated and
/// does not replace itself again.
pub const UPDATED_FROM_ENV: &str = "CROSSFYRE_UPDATED_FROM";

/// Hand the rest of an update to the CLI at `cli`, which has just replaced this one,
/// version `from`: run it with this process's arguments and [`UPDATED_FROM_ENV`]. On
/// Unix it takes this process's place. On Windows this one waits for it, and exits as
/// it does. Returns only when the new CLI could not be started, with why.
fn hand_over(cli: &Path, from: &str) -> Box<dyn std::error::Error> {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let mut cmd = Command::new(cli);
    let (args, allow_downgrade) = forwarded(std::env::args_os().skip(1));
    cmd.args(args).env(UPDATED_FROM_ENV, from);
    if allow_downgrade {
        cmd.env(ALLOW_DOWNGRADE_ENV, "1");
    }
    let not_run = |e: std::io::Error| {
        format!(
            "the new crossfyre at {} did not start to finish the update: {e}. Run \
             `crossfyre update` again",
            cli.display()
        )
    };
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        not_run(cmd.exec()).into()
    }
    #[cfg(not(unix))]
    {
        match cmd.status() {
            Ok(status) => std::process::exit(status.code().unwrap_or(1)),
            Err(e) => not_run(e).into(),
        }
    }
}

/// This command's arguments as the CLI it hands over to is given them, and whether the
/// downgrade flag was among them: without it, as a CLI older than the flag rejects it.
fn forwarded(args: impl Iterator<Item = std::ffi::OsString>) -> (Vec<std::ffi::OsString>, bool) {
    let mut allow = false;
    let kept = args
        .filter(|a| {
            let flag = a == ALLOW_DOWNGRADE_FLAG;
            allow |= flag;
            !flag
        })
        .collect();
    (kept, allow)
}

/// `update` against a manifest already fetched. The CLI goes first, and when it is
/// replaced, the new CLI runs the rest, so what an update writes, an engine's unit above
/// all, is the release's own. `handed_over` says this CLI is that new one: the one
/// before it replaced itself with this one and printed the heading and its own row.
async fn update_with(
    manifest: &Manifest,
    target: Option<&str>,
    current_version: &str,
    rules: Rules,
    handed_over: bool,
) -> Result<Updated, Box<dyn std::error::Error>> {
    let force = rules.force;
    let (do_self, exts): (bool, Vec<&str>) = match target {
        Some("self") => (true, vec![]),
        Some("all") | None => (true, installed_extensions()),
        Some(ext) => (false, super::resolve_extensions(ext)?),
    };

    // Only a CLI of the release being installed updates the rest (see `Writer`). One of
    // another release replaces itself first, which an update of one engine does not do.
    let refusal = Writer::cli(current_version).refusal(manifest);
    if !do_self && let Some(why) = &refusal {
        return Err(why.clone().into());
    }

    use super::ui::*;
    if !handed_over {
        print_heading();
    }

    let mut out = Updated::default();
    let bin_dir = get_bin_dir();
    let writable = can_write_in(&bin_dir);

    // Suppress the per-service status lines from install/service ops - this
    // command renders its own summary. No `?` runs between the toggle pair, so
    // it is always restored before returning.
    service::set_quiet(true);

    // Set when the rest has to wait for the CLI (see below).
    let mut hold = false;

    // ── Core: the crossfyre CLI first, then the node worker ──────────
    if do_self {
        let want = manifest_version(manifest, "crossfyre");
        let cli = cli_path(&bin_dir);
        let cli_dir = cli_dir(&bin_dir);
        if handed_over {
            // The CLI this one replaced printed its row.
            out.restart = true;
            out.changed += 1;
        } else if let Some(m) = packaging::owner("crossfyre") {
            println!("  {}", dim("Core"));
            println!(
                "{}",
                row(
                    &check(),
                    "crossfyre",
                    &ver(current_version),
                    &dim(&update_note(m))
                )
            );
            out.current += 1;
        } else if rules.verdict(Some(current_version), &want) == Verdict::Current {
            println!("  {}", dim("Core"));
            println!(
                "{}",
                row(&check(), "crossfyre", &ver(&want), &dim("up to date"))
            );
            out.current += 1;
        } else if rules.verdict(Some(current_version), &want) == Verdict::Downgrade {
            println!("  {}", dim("Core"));
            println!("{}", downgrade_row("crossfyre", current_version, &want));
            out.failed += 1;
        } else if !can_write_in(&cli_dir) {
            println!("  {}", dim("Core"));
            println!(
                "{}",
                needs_rights_row("crossfyre", &version_change(Some(current_version), &want))
            );
            out.need_rights += 1;
        } else {
            println!("  {}", dim("Core"));
            show_progress("crossfyre");
            match self_update(manifest, current_version, true, force).await {
                Ok(true) => {
                    let mid = version_change(Some(current_version), &want);
                    show_result(&row(
                        &check(),
                        "crossfyre",
                        &mid,
                        &format!("{GREEN}updated{RESET}"),
                    ));
                    // The new CLI does the rest, writing what its release writes.
                    service::set_quiet(false);
                    return Err(hand_over(&cli, current_version));
                }
                Ok(false) => {
                    show_result(&row(&check(), "crossfyre", &ver(&want), &dim("up to date")));
                    out.current += 1;
                }
                Err(e) => {
                    show_result(&row(
                        &bang(),
                        "crossfyre",
                        "",
                        &format!("{YELLOW}failed{RESET} {}", dim(&e.to_string())),
                    ));
                    out.failed += 1;
                }
            }
        }

        // A CLI of another release that was not replaced here, because a package manager
        // keeps it or replacing it failed, leaves the rest for a run of one that is.
        hold = !handed_over
            && refusal.is_some()
            && (ext_bin_path("node").exists()
                || ext_bin_path(CFX_SCRIPT).exists()
                || !exts.is_empty());
        if hold {
            println!(
                "{}",
                row(
                    &dot(),
                    "the rest",
                    "",
                    &dim(&format!(
                        "waits for crossfyre {want}, whose release writes what it runs from"
                    ))
                )
            );
            out.skipped += 1;
        }

        if !hold {
            // The node worker. One that is not here is not installed by an update: `node
            // init` sets a node up, and a CLI that Homebrew or apt installed runs without one.
            let nwant = manifest_version(manifest, "node");
            let node_installed = ext_bin_path("node").exists();
            if let Some(m) = packaging::owner("node") {
                println!("{}", row(&check(), "node", "", &dim(&update_note(m))));
                out.current += 1;
            } else if !node_installed {
                println!("{}", row(&dot(), "node", "", &dim("not installed")));
            } else {
                let nhave = installed_node_version();
                let verdict = rules.verdict(nhave.as_deref(), &nwant);
                if verdict == Verdict::Current {
                    println!(
                        "{}",
                        row(&check(), "node", &ver(&nwant), &dim("up to date"))
                    );
                    out.current += 1;
                } else if verdict == Verdict::Downgrade {
                    println!(
                        "{}",
                        downgrade_row("node", nhave.as_deref().unwrap_or_default(), &nwant)
                    );
                    out.failed += 1;
                } else if !writable {
                    println!(
                        "{}",
                        needs_rights_row("node", &version_change(nhave.as_deref(), &nwant))
                    );
                    out.need_rights += 1;
                } else {
                    show_progress("node");
                    match download_node(manifest, true, force).await {
                        Ok(true) => {
                            let mid = version_change(nhave.as_deref(), &nwant);
                            show_result(&row(
                                &check(),
                                "node",
                                &mid,
                                &format!("{GREEN}updated{RESET}"),
                            ));
                            out.restart = true;
                            out.changed += 1;
                        }
                        Ok(false) => {
                            show_result(&row(&check(), "node", &ver(&nwant), &dim("up to date")));
                            out.current += 1;
                        }
                        Err(e) => {
                            show_result(&row(
                                &bang(),
                                "node",
                                "",
                                &format!("{YELLOW}failed{RESET} {}", dim(&e.to_string())),
                            ));
                            out.failed += 1;
                        }
                    }
                }
            }

            // The cfx-script helper beside node. Optional, as in the installer, and a release
            // without one is passed over in silence. A new one needs no restart: every job
            // starts it afresh.
            let hwant = manifest_version(manifest, CFX_SCRIPT);
            let helper_installed = ext_bin_path(CFX_SCRIPT).exists();
            // The row and the note for a cfx-script this host cannot start.
            let skipped_row = row(
                &bang(),
                CFX_SCRIPT,
                &ver(&hwant),
                &format!(
                    "{YELLOW}skipped{RESET} {}",
                    dim("cannot start on this host")
                ),
            );
            let skipped_note =
                |note: &str| format!("{note} Until it can, {}.", without_new_helper());
            if let Some(m) = packaging::owner(CFX_SCRIPT) {
                println!("{}", row(&check(), CFX_SCRIPT, "", &dim(&update_note(m))));
                out.current += 1;
            } else if !hwant.is_empty() && !helper_installed && !node_installed {
                println!("{}", row(&dot(), CFX_SCRIPT, "", &dim("not installed")));
            } else if !hwant.is_empty() {
                let hhave = installed_helper_version();
                let verdict = rules.verdict(hhave.as_deref(), &hwant);
                if verdict == Verdict::Current {
                    println!(
                        "{}",
                        row(&check(), CFX_SCRIPT, &ver(&hwant), &dim("up to date"))
                    );
                    out.current += 1;
                } else if verdict == Verdict::Downgrade {
                    println!(
                        "{}",
                        downgrade_row(CFX_SCRIPT, hhave.as_deref().unwrap_or_default(), &hwant)
                    );
                    out.failed += 1;
                } else if let Some(output) = still_cannot_start(&hwant).filter(|_| !force) {
                    println!("{skipped_row}");
                    show_detail(&skipped_note(&cannot_start_note(&output)));
                    out.skipped += 1;
                } else if !writable {
                    println!(
                        "{}",
                        needs_rights_row(CFX_SCRIPT, &version_change(hhave.as_deref(), &hwant))
                    );
                    out.need_rights += 1;
                } else {
                    show_progress(CFX_SCRIPT);
                    match install_cfx_script(manifest, force).await {
                        Ok(HelperOutcome::Installed { version, replaced }) => {
                            let mid = version_change(replaced.as_deref(), &version);
                            show_result(&row(
                                &check(),
                                CFX_SCRIPT,
                                &mid,
                                &format!("{GREEN}updated{RESET}"),
                            ));
                            out.changed += 1;
                        }
                        Ok(HelperOutcome::Current { .. } | HelperOutcome::NotInRelease) => {
                            show_result(&row(
                                &check(),
                                CFX_SCRIPT,
                                &ver(&hwant),
                                &dim("up to date"),
                            ));
                            out.current += 1;
                        }
                        Ok(HelperOutcome::Owned(m)) => {
                            show_result(&row(&check(), CFX_SCRIPT, "", &dim(&update_note(m))));
                            out.current += 1;
                        }
                        Ok(HelperOutcome::CannotStart { output, .. }) => {
                            show_result(&skipped_row);
                            show_detail(&skipped_note(&cannot_start_note(&output)));
                            out.skipped += 1;
                        }
                        Ok(HelperOutcome::Refused(why)) => {
                            show_result(&skipped_row);
                            show_detail(&refused_note(&why));
                            out.skipped += 1;
                        }
                        Err(e) => {
                            show_result(&row(
                                &bang(),
                                CFX_SCRIPT,
                                "",
                                &format!(
                                    "{YELLOW}failed{RESET} {}",
                                    dim(&format!(
                                        "{e}. Until it installs, {}",
                                        without_new_helper()
                                    ))
                                ),
                            ));
                            out.failed += 1;
                        }
                    }
                }
            }
        }
        println!();
    }

    // ── Extensions ────────────────────────────────────────────────────
    if !hold && !exts.is_empty() {
        println!("  {}", dim("Extensions"));
        for &ext in &exts {
            if let Some(m) = packaging::owner(ext) {
                println!("{}", row(&check(), ext, "", &dim(&update_note(m))));
                out.current += 1;
                continue;
            }
            let want = manifest_version(manifest, ext);
            let have = installed_ext_version(ext);
            let installed = have.as_deref().filter(|_| ext_bin_path(ext).exists());
            match rules.verdict(installed, &want) {
                Verdict::Current => {
                    println!("{}", row(&check(), ext, &ver(&want), &dim("up to date")));
                    out.current += 1;
                    continue;
                }
                Verdict::Downgrade => {
                    println!(
                        "{}",
                        downgrade_row(ext, installed.unwrap_or_default(), &want)
                    );
                    out.failed += 1;
                    continue;
                }
                Verdict::Install => {}
            }
            if !writable {
                println!(
                    "{}",
                    needs_rights_row(ext, &version_change(have.as_deref(), &want))
                );
                out.need_rights += 1;
                continue;
            }
            show_progress(ext);
            match install_one(manifest, ext, true, true).await {
                Ok(()) => {
                    let _ = service::start(ext);
                    let mid = version_change(have.as_deref(), &want);
                    show_result(&row(&check(), ext, &mid, &format!("{GREEN}updated{RESET}")));
                    out.changed += 1;
                }
                Err(e) => {
                    show_result(&row(
                        &bang(),
                        ext,
                        "",
                        &format!("{YELLOW}failed{RESET} {}", dim(&e.to_string())),
                    ));
                    out.failed += 1;
                }
            }
        }
        println!();
    }

    service::set_quiet(false);

    // ── Data: the pack and the CVE dataset, with everything else ──────
    if rules.with_data && !hold && matches!(target, Some("all") | None) {
        update_data(&mut out).await;
    }
    Ok(out)
}

/// The engines installed from the release. A closed engine is kept current with its
/// plan, not from the release.
fn installed_extensions() -> Vec<&'static str> {
    release_engines(super::config::is_extension_installed)
}

/// The engines `installed` says are here that come with the release.
fn release_engines(installed: impl Fn(&str) -> bool) -> Vec<&'static str> {
    super::ENGINES
        .iter()
        .filter(|e| !e.closed)
        .map(|e| e.name)
        .filter(|e| installed(e))
        .collect()
}

/// Replace the running crossfyre binary with the manifest version. Linux
/// keeps the old inode mapped, so the running process is unaffected until
/// restart. Returns true if a new version was written.
pub async fn self_update(
    manifest: &Manifest,
    current_version: &str,
    quiet: bool,
    force: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    if let Some(m) = packaging::owner("crossfyre") {
        return Err(format!("crossfyre is {}", update_note(m)).into());
    }
    let (comp, artifact) = resolve_artifact(manifest, "crossfyre")?;

    // `current_version` is supplied by the caller: the crossfyre CLI passes its
    // own env!("CARGO_PKG_VERSION"); the node worker passes the recorded sidecar
    // value (installed_cli_version). It must NOT be read from env! here - this
    // code lives in cfx_core, so env! resolves to cfx_core's version (0.1.0), not
    // the CLI's. That mismatch made every `crossfyre update` re-run forever.
    if comp.version == current_version && !force {
        if !quiet {
            println!("crossfyre is already at {current_version}. Nothing to update.");
        }
        return Ok(false);
    }

    if !quiet {
        println!(
            "[*] Updating crossfyre {} -> {} ...",
            current_version, comp.version
        );
    }
    let tmp_dir = scratch_dir("cfx-install-")?;
    let archive = tmp_dir.path().join(&artifact.file);
    // The CLI asking is the installed copy, so this always replaces one.
    download_verified(artifact, &archive, Purpose::Update).await?;

    let extract_dir = tmp_dir.path().join("extracted");
    extract_archive(&archive, &extract_dir)?;
    let extracted = extract_dir.join(file_name("crossfyre"));
    if !extracted.exists() {
        return Err("crossfyre binary not found inside the update archive".into());
    }

    let exe = std::env::current_exe()?;
    let stable = get_bin_dir().join(file_name("crossfyre"));
    let mut targets = cli_targets(&exe, &stable).into_iter();
    if let Some(first) = targets.next() {
        place_binary(&extracted, &first)?;
    }
    // Keep the stable /opt path in sync too, in case the process was started
    // from somewhere else (e.g. a dev checkout).
    for also in targets {
        let _ = place_binary(&extracted, &also);
    }

    // Record the installed CLI version (mirrors node.version). The next update -
    // and the node worker, which can't read the CLI's env! - compares against
    // what's actually on disk instead of a compile-time constant.
    let _ = std::fs::write(get_bin_dir().join("crossfyre.version"), &comp.version);

    if !quiet {
        super::ui::ok(&format!(
            "crossfyre updated to {}. Restart the node to run it.",
            comp.version
        ));
    }
    Ok(true)
}

/// Where an update of the CLI is written, in order: over the running binary when that
/// is the CLI, then at the stable path in the bin directory. The node daemon runs this
/// for the dashboard's update too, and there the running binary is the node worker.
/// Writing the CLI over it left a unit that ran `crossfyre supervise`, which exits with
/// a usage error, so the node restarted into the same failure every few seconds and
/// stayed offline, while node.version still said it was current.
fn cli_targets(exe: &Path, stable: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if exe.file_name() == stable.file_name() {
        out.push(exe.to_path_buf());
    }
    if !out.iter().any(|p| p == stable) {
        out.push(stable.to_path_buf());
    }
    out
}

/// The version of the crossfyre CLI in the bin directory: the one `self_update` recorded,
/// or, with no record, the one it reports. Empty when neither is known. Used by callers
/// that cannot read the running CLI's env! version (e.g. the node worker's
/// dashboard-triggered self-update).
pub fn installed_cli_version() -> String {
    let dir = get_bin_dir();
    let bin = dir.join(file_name("crossfyre"));
    recorded_or_reported(&dir.join("crossfyre.version"), "crossfyre", || {
        Some(Command::new(&bin))
    })
    .unwrap_or_default()
}

/// Copy the running binary to the stable install path
/// (`/opt/crossfyre/bin/crossfyre`) so OS services have a fixed ExecStart.
/// No-op when already running from there, and when a package manager installed this
/// CLI: a copy beside the engines would be one that no package upgrade replaces. The
/// path returned is the one to name the CLI by.
pub fn ensure_self_installed() -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    if super::packaging::owner("crossfyre").is_some() {
        return Ok(super::packaging::cli_path_for(&exe));
    }
    let stable = get_bin_dir().join(file_name("crossfyre"));
    if exe == stable {
        return Ok(stable);
    }
    place_binary(&exe, &stable)?;
    super::ui::ok(&format!(
        "Installed the crossfyre binary to {}",
        stable.display()
    ));
    Ok(stable)
}

/// Download + install the `node` worker binary to the stable bin dir. The
/// crossfyre CLI and the OS service exec it (ExecStart=/opt/crossfyre/bin/node),
/// so it must sit next to crossfyre.
/// Returns true when the node binary was (re)written, i.e. the caller should
/// restart the node service. Skips the download when the installed version
/// already matches the manifest: the one its sidecar records, or the one it reports.
pub async fn download_node(
    manifest: &Manifest,
    quiet: bool,
    force: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    if let Some(m) = packaging::owner("node") {
        return Err(format!("node is {}", update_note(m)).into());
    }
    let (comp, artifact) = resolve_artifact(manifest, "node")?;
    let stable = get_bin_dir().join(file_name("node"));
    let ver_file = get_bin_dir().join("node.version");
    if installed_node_version().as_deref() == Some(comp.version.as_str()) && !force {
        return Ok(false); // already current
    }

    let tmp_dir = scratch_dir("cfx-install-")?;
    let archive = tmp_dir.path().join(&artifact.file);
    download_verified(artifact, &archive, Purpose::replacing(stable.exists())).await?;
    let extract_dir = tmp_dir.path().join("extracted");
    extract_archive(&archive, &extract_dir)?;
    let extracted = extract_dir.join(file_name("node"));
    if !extracted.exists() {
        return Err("node binary not found inside the node archive".into());
    }
    place_binary(&extracted, &stable)?;
    let _ = std::fs::write(&ver_file, &comp.version);
    if !quiet {
        super::ui::ok(&format!(
            "node worker updated to {} at {}",
            comp.version,
            stable.display()
        ));
    }
    Ok(true)
}

/// Ensure the `node` worker binary is present next to crossfyre, and the cfx-script
/// helper next to it. A missing one is copied from beside the running binary when it is
/// there (fresh install, release tarball, dev checkout) and downloaded from the release
/// manifest when it is not. An installed helper is also refreshed from the manifest when
/// its recorded version is not the release's. Called during `node init` so the
/// service's ExecStart resolves. A helper that cannot be installed is a warning, not an
/// error, since only .cfx scripts need it.
pub async fn ensure_node_installed() -> Result<(), Box<dyn std::error::Error>> {
    let stable = get_bin_dir().join(file_name("node"));
    let mut manifest = None;
    if let Some(m) = packaging::owner("node") {
        if !stable.exists() {
            return Err(format!(
                "node is installed by {m}, but {} is missing; reinstall it with {m}",
                stable.display()
            )
            .into());
        }
    } else if !stable.exists() {
        if let Some(sib) = sibling_of_this_binary("node") {
            place_binary(&sib, &stable)?;
            super::ui::ok(&format!(
                "Installed the node binary to {}",
                stable.display()
            ));
        } else {
            let m = fetch_manifest().await?;
            download_node(&m, false, false).await?;
            manifest = Some(m);
        }
    }

    if packaging::owner(CFX_SCRIPT).is_some() {
        return Ok(());
    }
    let helper = ext_bin_path(CFX_SCRIPT);
    if !helper.exists()
        && let Some(sib) = sibling_of_this_binary(CFX_SCRIPT)
    {
        if let Err(why) = crate::executor::probe_command(&sib) {
            report_cfx_script(Ok(HelperOutcome::Refused(why)));
            return Ok(());
        }
        // From the same build as a node beside it. Its version is unknown, so none is
        // recorded, and the next update replaces it with the manifest's.
        let _ = fs::remove_file(ext_version_file(CFX_SCRIPT));
        match place_helper_if_it_starts(&sib, &helper) {
            Ok(None) => super::ui::ok(&format!(
                "Installed cfx-script to {} (runs .cfx scripts)",
                helper.display()
            )),
            Ok(Some(output)) => warn(&format!(
                "{} cannot start here, so it was not installed and {}. {}",
                sib.display(),
                without_new_helper(),
                cannot_start_note(&output)
            )),
            Err(e) => report_cfx_script(Err(e)),
        }
        return Ok(());
    }
    let manifest = match manifest {
        Some(m) => m,
        None => match fetch_manifest().await {
            Ok(m) => m,
            Err(e) => {
                report_cfx_script(Err(e));
                return Ok(());
            }
        },
    };
    report_cfx_script(install_cfx_script(&manifest, false).await);
    Ok(())
}

/// `name` in the directory of the running binary, when it is there and is not the
/// installed copy itself. Never for a packaged CLI: its directory belongs to the package,
/// and in /usr/bin a file called `node` is Node.js.
fn sibling_of_this_binary(name: &str) -> Option<PathBuf> {
    if super::packaging::current().is_some() {
        return None;
    }
    let installed = get_bin_dir().join(file_name(name));
    let exe = std::env::current_exe().ok()?;
    let sib = exe.parent()?.join(file_name(name));
    (sib.exists() && sib != installed).then_some(sib)
}

/// What the dashboard's update did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardUpdate {
    /// The node worker or the CLI was replaced, now or since the node started, and the
    /// node should restart to run it.
    pub restart: bool,
    /// The package manager the CLI belongs to, when one does. The update left the CLI
    /// alone, and the dashboard can say which manager updates it.
    pub cli_managed_by: Option<Manager>,
    /// What the update did with the data the engines read.
    pub data: super::data_update::Status,
}

/// The update the dashboard asks a node for: the node worker, the crossfyre CLI and the
/// cfx-script helper, from the release manifest, and then the data the engines read. The
/// node that asks was started from `node_exe` and is at `node_version`.
pub async fn update_for_dashboard(
    node_exe: &Path,
    node_version: &str,
) -> Result<DashboardUpdate, Box<dyn std::error::Error>> {
    let manifest = fetch_manifest().await?;
    let (restart, cli_managed_by) =
        update_binaries_for_dashboard(&manifest, node_exe, node_version).await?;
    // Then the data, as `crossfyre update` takes it after the components.
    let (data, lines) = super::data_update::refresh_here().await;
    for line in lines {
        println!("[update] data: {line}");
    }
    Ok(DashboardUpdate {
        restart,
        cli_managed_by,
        data,
    })
}

/// Whether the file at `node_exe`, which a running node at `node_version` was started
/// from, is the bin directory's node and is now of another version, as after a
/// `crossfyre update` by hand where no service was there to restart. The file is asked,
/// and not its record, so a record that is wrong does not restart the node each time.
fn node_replaced_since_it_started(node_exe: &Path, node_version: &str) -> bool {
    let bin = ext_bin_path("node");
    let same = match (fs::canonicalize(node_exe), fs::canonicalize(&bin)) {
        (Ok(running), Ok(installed)) => running == installed,
        _ => false,
    };
    same && reported_version(Command::new(&bin), "node").is_some_and(|v| v != node_version)
}

/// The binaries of [`update_for_dashboard`]: whether the node should restart to run what
/// was replaced, and the package manager the CLI belongs to, when one does. A component a
/// package manager installed is left to it. A new helper needs no restart, since every job
/// starts it afresh. An error leaves what was already replaced in place, and the next
/// update goes on from there.
async fn update_binaries_for_dashboard(
    manifest: &Manifest,
    node_exe: &Path,
    node_version: &str,
) -> Result<(bool, Option<Manager>), Box<dyn std::error::Error>> {
    // The dashboard has no --allow-downgrade: an older release is taken by hand.
    let rules = Rules::default();
    let older = |name: &str, have: Option<&str>| {
        let want = manifest_version(manifest, name);
        (rules.verdict(have, &want) == Verdict::Downgrade).then(|| {
            format!(
                "the release's {name} {want} is older than the {} installed here, so the \
                 dashboard's update does not take it",
                have.unwrap_or_default()
            )
        })
    };
    match older(CFX_SCRIPT, installed_helper_version().as_deref()) {
        Some(why) => println!("[update] {why}"),
        None => report_cfx_script(install_cfx_script(manifest, false).await),
    }

    let node_managed = packaging::owner("node");
    let cli_managed = packaging::owner("crossfyre");
    // As in `crossfyre update`, a node that is not in the bin directory is not put there.
    let update_node = node_managed.is_none() && ext_bin_path("node").exists();
    let cli_have = installed_cli_version();
    // Both are looked at before either is replaced, so a refusal leaves both as they were.
    if update_node && let Some(why) = older("node", installed_node_version().as_deref()) {
        return Err(why.into());
    }
    if cli_managed.is_none()
        && let Some(why) = older("crossfyre", Some(&cli_have))
    {
        return Err(why.into());
    }

    let mut restart = false;
    if let Some(m) = node_managed {
        println!("[update] node is {}", update_note(m));
    } else if update_node {
        restart |= download_node(manifest, false, false).await?;
    }
    if let Some(m) = cli_managed {
        println!("[update] crossfyre is {}", update_note(m));
    } else {
        restart |= self_update(manifest, &cli_have, false, false).await?;
    }
    if !restart && node_replaced_since_it_started(node_exe, node_version) {
        println!("[update] node was replaced since this one started");
        restart = true;
    }
    Ok((restart, cli_managed))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A closed engine comes with a plan, after login: asking for it from the release is
    /// refused with how to get it, before anything is fetched.
    #[tokio::test]
    async fn a_closed_engine_is_not_installed_or_updated_from_the_release() {
        // Signed in nowhere: how to get it.
        let dir = tempfile::tempdir().unwrap();
        let err = super::super::components::install_closed("plessor-authz", dir.path())
            .await
            .unwrap_err();
        assert!(
            err.starts_with("plessor-authz comes with a Crossfyre plan that includes it."),
            "{err}"
        );
        // Installed or not, `crossfyre update` does not take it from the release.
        assert_eq!(
            release_engines(|_| true),
            ["ambulo", "voyage", "doorward", "toolmark", "plessor"]
        );
    }

    /// A manifest as it arrives: parsed from JSON, because the types only derive
    /// `Deserialize` and because the parse is part of what is being checked.
    fn manifest(json: &str) -> Manifest {
        serde_json::from_str(json).expect("manifest parses")
    }

    fn artifact(file: &str, sha: &str) -> Artifact {
        serde_json::from_value(serde_json::json!({"file": file, "sha256": sha}))
            .expect("artifact parses")
    }

    /// sha256 of `b"hello"`, so the expectation in these tests is a value an operator
    /// could reproduce with `sha256sum` rather than one copied out of a failure.
    const HELLO_SHA: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    /// On Linux and macOS a release archive is a tar.gz with the binary at its top and,
    /// for cfx-script, its python folder beside it. Both come out where the install
    /// looks for them, and the binary can still be run.
    #[cfg(unix)]
    #[test]
    fn a_release_archive_unpacks_with_the_system_tar() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("python").join("lib")).unwrap();
        fs::write(src.join("cfx-script"), b"the binary").unwrap();
        fs::set_permissions(src.join("cfx-script"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(src.join("python").join("lib").join("os.py"), b"its library").unwrap();
        let archive = tmp
            .path()
            .join("cfx-script-linux-x86_64-0.1.45-0123456789ab.tar.gz");
        let made = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&src)
            .args(["cfx-script", "python"])
            .status()
            .unwrap();
        assert!(made.success());

        let out = tmp.path().join("extracted");
        extract_archive(&archive, &out).expect("the archive unpacks");
        assert_eq!(fs::read(out.join("cfx-script")).unwrap(), b"the binary");
        let mode = fs::metadata(out.join("cfx-script"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111, "mode {mode:o}");
        assert_eq!(
            fs::read(out.join("python").join("lib").join("os.py")).unwrap(),
            b"its library"
        );
    }

    /// A `tar`, or the `gzip` GNU tar starts, that comes first on the PATH root was handed
    /// is not run. Run again in a child process, which has that PATH.
    #[cfg(unix)]
    #[test]
    fn a_release_archive_is_not_unpacked_by_a_tar_or_gzip_planted_on_path() {
        use std::os::unix::fs::PermissionsExt;
        const NAME: &str = "toolchain::install::tests::a_release_archive_is_not_unpacked_by_a_tar_or_gzip_planted_on_path";
        const CHILD: &str = "CFX_TEST_UNPACK_IN";
        if let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) {
            extract_archive(&dir.join("a.tar.gz"), &dir.join("out")).expect("it unpacks");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let planted = dir.path().join("planted");
        fs::create_dir(&planted).unwrap();
        for name in ["tar", "gzip"] {
            let script = format!("#!/bin/sh\necho > '{}/ran-{name}'\n", dir.path().display());
            fs::write(planted.join(name), script).unwrap();
            fs::set_permissions(planted.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(dir.path().join("plessor"), b"the binary").unwrap();
        let made = Command::new("tar")
            .arg("-czf")
            .arg(dir.path().join("a.tar.gz"))
            .arg("-C")
            .arg(dir.path())
            .arg("plessor")
            .status()
            .unwrap();
        assert!(made.success());

        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let path = std::iter::once(planted).chain(std::env::split_paths(&inherited));
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1"])
            .env(CHILD, dir.path())
            .env("PATH", std::env::join_paths(path).unwrap())
            .output()
            .unwrap();
        for name in ["tar", "gzip"] {
            let ran = dir.path().join(format!("ran-{name}")).exists();
            assert!(!ran, "the {name} first on PATH ran");
        }
        assert!(child.status.success(), "{child:?}");
        assert_eq!(
            fs::read(dir.path().join("out").join("plessor")).unwrap(),
            b"the binary"
        );
    }

    #[test]
    fn matching_bytes_are_accepted_and_one_changed_byte_is_not() {
        let a = artifact("ambulo-linux-x86_64.tar.gz", HELLO_SHA);
        assert!(verify_artifact_bytes(&a, b"hello").is_ok());

        let err = verify_artifact_bytes(&a, b"hellp").expect_err("one byte changed");
        assert!(err.contains("checksum mismatch"), "got: {err}");
        assert!(
            err.contains("refusing to install"),
            "the message has to say what it did, not only what it saw: {err}"
        );
    }

    #[test]
    fn an_uppercase_checksum_in_the_manifest_still_matches() {
        // The publish pipeline writes lowercase hex, but a hand-edited manifest or a
        // different tool may not, and a case mismatch refusing a correct artifact would
        // look exactly like a compromised bucket.
        let a = artifact("ambulo.tar.gz", &HELLO_SHA.to_ascii_uppercase());
        assert!(verify_artifact_bytes(&a, b"hello").is_ok());
    }

    #[test]
    fn an_artifact_with_no_checksum_is_refused_rather_than_trusted() {
        // The failure mode this guards: `sha256` absent or blanked in the manifest
        // deserialises to an empty string, and a plain comparison against it means every
        // byte sequence is wrong, which is correct by accident. Being explicit also makes
        // the message say why instead of printing a mismatch against nothing.
        for blank in ["", "   "] {
            let a = artifact("ambulo.tar.gz", blank);
            let err = verify_artifact_bytes(&a, b"hello")
                .expect_err("an artifact with no checksum must be refused");
            assert!(
                err.contains("records no sha256"),
                "expected the message to name the missing checksum, got: {err}"
            );
        }
    }

    #[test]
    fn an_empty_artifact_is_still_checked() {
        // Zero bytes has a sha256 like anything else. A truncated download that arrives
        // as an empty 200 must not pass because there is nothing to hash.
        let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let a = artifact("ambulo.tar.gz", empty_sha);
        assert!(verify_artifact_bytes(&a, b"").is_ok());
        let b = artifact("ambulo.tar.gz", HELLO_SHA);
        assert!(verify_artifact_bytes(&b, b"").is_err());
    }

    #[test]
    fn a_manifest_missing_the_component_or_the_platform_says_which() {
        let key = platform_key();
        let m = manifest(&format!(
            r#"{{"components":{{"ambulo":{{"version":"0.0.14","artifacts":{{"{key}":{{"file":"f","sha256":"{HELLO_SHA}"}}}}}}}}}}"#
        ));
        assert!(resolve_artifact(&m, "ambulo").is_ok());

        let err = resolve_artifact(&m, "plessor")
            .expect_err("a component that is not there")
            .to_string();
        assert!(err.contains("plessor"), "got: {err}");

        // A component that exists with no artifact for this host is a different problem
        // from one that does not exist, and the two messages were worth separating.
        let other = manifest(
            r#"{"components":{"ambulo":{"version":"0.0.14","artifacts":{"solaris-sparc":{"file":"f","sha256":"x"}}}}}"#,
        );
        let err = resolve_artifact(&other, "ambulo")
            .expect_err("no artifact for this platform")
            .to_string();
        assert!(err.contains(&key), "the message names the platform: {err}");
    }

    #[test]
    fn a_manifest_with_fields_we_do_not_know_still_parses() {
        // Forward compatibility, and it is load bearing: the publish pipeline adding a
        // field must not stop older installed binaries from reading the manifest, or an
        // additive change becomes a fleet-wide update failure.
        let key = platform_key();
        let m = manifest(&format!(
            r#"{{"generated":"2026-10-03","components":{{"ambulo":{{"version":"0.0.14","channel":"stable","artifacts":{{"{key}":{{"file":"f","sha256":"{HELLO_SHA}","size":1234}}}}}}}}}}"#
        ));
        let (c, a) = resolve_artifact(&m, "ambulo").expect("unknown fields are ignored");
        assert_eq!(c.version, "0.0.14");
        assert_eq!(a.sha256, HELLO_SHA);
        assert_eq!(manifest_version(&m, "ambulo"), "0.0.14");
        assert_eq!(
            manifest_version(&m, "nope"),
            "",
            "an absent component reports no version rather than panicking"
        );
    }

    #[test]
    fn the_platform_key_is_one_of_the_shapes_the_manifest_uses() {
        let key = platform_key();
        let (os, arch) = key.split_once('-').expect("os-arch");
        assert!(
            ["linux", "darwin", "windows"].contains(&os),
            "unexpected os segment in {key}"
        );
        assert!(!arch.is_empty(), "no arch segment in {key}");
        assert!(
            !key.contains("macos"),
            "macos must be spelled darwin in a manifest key, got {key}"
        );
    }

    // ---------------------------------------------------------------------------
    // A packaged install
    // ---------------------------------------------------------------------------

    /// Have this test's thread run as if a package with this packaging.json installed it.
    fn packaged(json: &str) {
        let p = packaging::Packaging::parse(
            json,
            PathBuf::from("/usr/lib/crossfyre/packaging.json"),
            true,
        )
        .expect("parses");
        packaging::pretend(packaging::Found::Packaged(p));
    }

    /// A manifest with every component at `v` for this platform.
    fn full_manifest(v: &str) -> Manifest {
        let key = platform_key();
        let entry = format!(
            r#"{{"version":"{v}","artifacts":{{"{key}":{{"file":"f","sha256":"{HELLO_SHA}"}}}}}}"#
        );
        let body: Vec<String> = [
            "crossfyre",
            "node",
            "cfx-script",
            "ambulo",
            "voyage",
            "doorward",
            "toolmark",
            "plessor",
        ]
        .iter()
        .map(|n| format!(r#""{n}":{entry}"#))
        .collect();
        manifest(&format!(r#"{{"components":{{{}}}}}"#, body.join(",")))
    }

    #[tokio::test]
    async fn a_cli_that_apt_installed_is_left_to_apt_and_apt_is_named() {
        packaged(r#"{"manager":"apt","owns":["crossfyre"]}"#);
        let err = self_update(&full_manifest("0.1.33"), "0.1.33", true, false)
            .await
            .expect_err("refused even when current");
        assert_eq!(
            err.to_string(),
            "crossfyre is installed by apt; update it with apt"
        );
        // A newer release, or --force, does not make apt's file the CLI's to replace.
        assert!(
            self_update(&full_manifest("9.9.9"), "0.1.33", true, true)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_node_and_a_helper_a_package_owns_are_left_to_it() {
        packaged(r#"{"manager":"container","owns":["crossfyre","node","cfx-script"]}"#);
        let err = download_node(&full_manifest("9.9.9"), true, true)
            .await
            .expect_err("refused");
        assert!(err.to_string().contains("installed by container"), "{err}");
        let out = install_cfx_script(&full_manifest("9.9.9"), true)
            .await
            .expect("not an error");
        assert!(
            matches!(out, HelperOutcome::Owned(Manager::Container)),
            "{out:?}"
        );
    }

    // Unix only: packaged installs and their systemd units are a Linux and macOS layout.
    #[cfg(unix)]
    #[test]
    fn a_packaged_cli_is_not_copied_into_the_bin_dir_and_takes_nothing_from_beside_it() {
        packaged(
            r#"{"manager":"brew","owns":["crossfyre"],
                "cli_path":"/home/linuxbrew/.linuxbrew/bin/crossfyre"}"#,
        );
        assert_eq!(
            ensure_self_installed().expect("nothing to copy"),
            PathBuf::from("/home/linuxbrew/.linuxbrew/bin/crossfyre"),
            "named by the path brew keeps across upgrades"
        );
        assert_eq!(sibling_of_this_binary("node"), None);
        assert_eq!(sibling_of_this_binary(CFX_SCRIPT), None);
    }

    // Unix only: packaged installs and their systemd units are a Linux and macOS layout.
    #[cfg(unix)]
    #[test]
    fn the_bin_dir_a_package_names_is_where_everything_else_is() {
        packaged(
            r#"{"manager":"nix","owns":["crossfyre","node","cfx-script","ambulo","voyage",
                "doorward","toolmark","plessor"],"bin_dir":"/nix/store/x-crossfyre/libexec"}"#,
        );
        let dir = PathBuf::from("/nix/store/x-crossfyre/libexec");
        assert_eq!(get_bin_dir(), dir);
        assert_eq!(ext_bin_path("plessor"), dir.join("plessor"));
        assert_eq!(service::node_binary(), dir.join("node"));
    }

    // ---------------------------------------------------------------------------
    // Placing a binary
    // ---------------------------------------------------------------------------

    /// A scratch directory under the system temp dir, removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "cfx-install-test-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).expect("scratch dir");
            Self(p)
        }
        fn join(&self, n: &str) -> std::path::PathBuf {
            self.0.join(n)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn mode_of(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).expect("metadata").permissions().mode() & 0o777
    }

    /// Note what this does and does not check. It pins the end state, that an artifact
    /// unpacked 0644 is installed 0755, which is worth a regression test on its own. It
    /// does NOT check that the mode is set before the rename rather than after, because
    /// both orders reach the same end state and the difference is only visible to a
    /// process that dies inside the window. That reasoning lives on `place_binary`.
    #[test]
    fn a_placed_binary_is_executable_even_when_the_archive_was_not() {
        let s = Scratch::new("mode");
        let src = s.join("ambulo-unpacked");
        fs::write(&src, b"#!/bin/sh\necho hi\n").expect("write src");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // A binary that came out of its archive without its execute bit.
            fs::set_permissions(&src, fs::Permissions::from_mode(0o644)).expect("chmod src");
        }

        let dest = s.join("bin").join("ambulo");
        place_binary(&src, &dest).expect("place");
        assert!(dest.exists(), "the parent directory is created");
        #[cfg(unix)]
        assert_eq!(mode_of(&dest), 0o755, "an 0644 artifact is installed 0755");
        assert_eq!(
            fs::read(&dest).expect("read"),
            fs::read(&src).expect("read")
        );
        assert!(
            !s.join("bin").join("ambulo.new").exists(),
            "nothing is left staged next to the destination"
        );
    }

    #[test]
    fn the_dashboard_update_writes_the_cli_beside_the_node_and_never_over_it() {
        let stable = Path::new("/opt/crossfyre/bin/crossfyre");
        // The node daemon runs the dashboard's update, and its own binary is the worker.
        assert_eq!(
            cli_targets(Path::new("/opt/crossfyre/bin/node"), stable),
            [stable.to_path_buf()]
        );
        // The CLI run from a checkout updates itself and the installed copy.
        let dev = Path::new("/home/op/src/target/release/crossfyre");
        assert_eq!(
            cli_targets(dev, stable),
            [dev.to_path_buf(), stable.to_path_buf()]
        );
        assert_eq!(cli_targets(stable, stable), [stable.to_path_buf()]);
    }

    #[test]
    fn placing_over_an_existing_binary_replaces_it() {
        let s = Scratch::new("replace");
        let dest = s.join("ambulo");
        fs::write(&dest, b"the-old-one").expect("write old");
        let src = s.join("new-ambulo");
        fs::write(&src, b"the-new-one").expect("write new");

        place_binary(&src, &dest).expect("place");
        assert_eq!(fs::read(&dest).expect("read"), b"the-new-one");
        #[cfg(unix)]
        assert_eq!(mode_of(&dest), 0o755);
    }

    #[test]
    fn staging_appends_to_the_name_instead_of_replacing_its_extension() {
        // `with_extension("new")` does not append, it REPLACES whatever follows the last
        // dot, so placing `plessor-0.1.2` used to stage through `plessor-0.1.new`. That is
        // a path belonging to something else.
        //
        // The oracle is a bystander: a real file already sitting at the old staging name.
        // Staging through it copies over the bystander and then renames it away, so the
        // file is destroyed. Asserting the placement succeeded would not have caught
        // this, and did not: an earlier version of this test passed against the unfixed
        // code because both placements still worked.
        let s = Scratch::new("stage");
        let src = s.join("payload");
        fs::write(&src, b"x").expect("write src");

        let bystander = s.join("plessor-0.1.new");
        fs::write(&bystander, b"somebody-elses-file").expect("write bystander");

        let dest = s.join("plessor-0.1.2");
        place_binary(&src, &dest).expect("place");

        assert!(dest.exists(), "the binary was placed");
        assert_eq!(
            fs::read(&bystander).ok().as_deref(),
            Some(&b"somebody-elses-file"[..]),
            "staging must not go through a path that belongs to another name"
        );
    }

    // ---------------------------------------------------------------------------
    // Placing cfx-script
    // ---------------------------------------------------------------------------

    /// A stand-in cfx-script: a shell script that reads its stdin and exits as told.
    #[cfg(unix)]
    fn fake_helper(s: &Scratch, name: &str, body: &str) -> std::path::PathBuf {
        let p = s.join(name);
        fs::write(&p, format!("#!/bin/sh\ncat >/dev/null\n{body}\n")).expect("write helper");
        p
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_that_refuses_an_empty_job_is_placed() {
        // Exit status 2 on an empty stdin is how cfx-script refuses a job that is not
        // there, and getting that far means it loaded.
        let s = Scratch::new("helper-ok");
        let src = fake_helper(&s, "unpacked", "exit 2");
        let dest = s.join("bin").join("cfx-script");
        let failed = place_helper_if_it_starts(&src, &dest).expect("place");
        assert_eq!(failed, None);
        assert_eq!(
            fs::read(&dest).expect("read"),
            fs::read(&src).expect("read")
        );
        assert_eq!(mode_of(&dest), 0o755);
        assert!(!s.join("bin").join("cfx-script.new").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_that_cannot_start_is_not_placed_and_the_old_one_stays() {
        let s = Scratch::new("helper-broken");
        let src = fake_helper(
            &s,
            "unpacked",
            "echo 'cfx-script: error while loading shared libraries: libpython3.11.so.1.0' >&2\nexit 127",
        );
        let dest = s.join("cfx-script");
        fs::write(&dest, b"the-old-one").expect("write old");
        let failed = place_helper_if_it_starts(&src, &dest).expect("place");
        let output = failed.expect("a helper exiting 127 cannot start");
        assert!(output.contains("libpython3.11.so.1.0"), "{output}");
        assert_eq!(fs::read(&dest).expect("read"), b"the-old-one");
        assert!(!s.join("cfx-script.new").exists(), "nothing is left staged");
    }

    /// A shell test that holds when the script runs in the folder it is in.
    #[cfg(unix)]
    const IN_OWN_FOLDER: &str = r#"[ "$(pwd -P)" = "$(cd "$(dirname "$0")" && pwd -P)" ]"#;

    #[cfg(unix)]
    #[test]
    fn a_helper_is_checked_from_its_own_folder_and_not_the_callers() {
        // On Windows the helper's python3.dll is looked for in the working directory
        // before PATH, and `crossfyre update` runs elevated from wherever the operator
        // opened the terminal.
        let s = Scratch::new("helper-cwd");
        let src = fake_helper(
            &s,
            "unpacked",
            &format!("{IN_OWN_FOLDER} || {{ echo \"ran in $(pwd)\" >&2; exit 5; }}\nexit 2"),
        );
        let dest = s.join("bin").join("cfx-script");
        let failed = place_helper_if_it_starts(&src, &dest).expect("place");
        assert_eq!(failed, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_that_ran_a_job_it_was_never_given_is_not_placed() {
        // Exit 0 on an empty stdin is not cfx-script refusing a missing job, so it is
        // not proof that it loaded. Whatever it printed is all there is to say.
        let s = Scratch::new("helper-zero");
        let src = fake_helper(&s, "unpacked", "exit 0");
        let dest = s.join("cfx-script");
        let output = place_helper_if_it_starts(&src, &dest)
            .expect("place")
            .expect("exit 0 is not the refusal");
        assert!(output.contains("exit status: 0"), "{output}");
        assert!(!dest.exists());
    }

    /// A release's python folder beside `src`, as its archive unpacks: lib/ with a file that
    /// says which one it is.
    #[cfg(unix)]
    fn python_beside(src: &Path, which: &str) {
        let lib = src.parent().unwrap().join("python").join("lib");
        fs::create_dir_all(lib.join("python3.13")).expect("mkdir");
        fs::write(lib.join("which"), which).expect("write");
        fs::write(lib.join("python3.13").join("os.py"), "").expect("write");
    }

    /// A stand-in for a Linux cfx-script, which loads libpython from the python folder
    /// beside wherever it is run: it starts only when that folder is the new release's.
    #[cfg(unix)]
    const STARTS_BESIDE_NEW: &str = r#"[ "$(cat "$(dirname "$0")/python/lib/which" 2>/dev/null)" = new ] && exit 2
echo "cfx-script: error while loading shared libraries: libpython3.13.so.1.0: cannot open shared object file" >&2
exit 127"#;

    #[cfg(unix)]
    #[test]
    fn a_helper_with_a_python_folder_is_tried_beside_that_folder_and_placed_with_it() {
        let s = Scratch::new("helper-bundled");
        fs::create_dir_all(s.join("unpacked")).expect("mkdir");
        let src = fake_helper(&s, "unpacked/cfx-script", STARTS_BESIDE_NEW);
        python_beside(&src, "new");
        let bin = s.join("bin");
        let dest = bin.join("cfx-script");
        // What an earlier release left: its helper and its Python.
        fs::create_dir_all(bin.join("python").join("lib")).expect("mkdir");
        fs::write(bin.join("python").join("lib").join("which"), "old").expect("write");
        fs::write(bin.join("python").join("lib").join("stale"), "x").expect("write");
        fs::write(&dest, b"the-old-one").expect("write");

        let failed = place_helper_if_it_starts(&src, &dest).expect("place");
        assert_eq!(failed, None, "the staged helper ran beside the new folder");
        assert_eq!(
            fs::read(&dest).expect("read"),
            fs::read(&src).expect("read")
        );
        assert_eq!(mode_of(&dest), 0o755);
        let lib = bin.join("python").join("lib");
        assert_eq!(fs::read_to_string(lib.join("which")).expect("read"), "new");
        assert!(lib.join("python3.13").join("os.py").is_file());
        assert!(
            !lib.join("stale").exists(),
            "the old folder is replaced, not merged"
        );
        let mut left: Vec<_> = fs::read_dir(&bin)
            .expect("read")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            ["cfx-script", "python"],
            "nothing staged or old is left"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_that_cannot_start_beside_its_python_leaves_the_old_helper_and_python() {
        let s = Scratch::new("helper-bundled-broken");
        fs::create_dir_all(s.join("unpacked")).expect("mkdir");
        let src = fake_helper(&s, "unpacked/cfx-script", STARTS_BESIDE_NEW);
        // A folder that is not what this helper needs.
        python_beside(&src, "broken");
        let bin = s.join("bin");
        let dest = bin.join("cfx-script");
        fs::create_dir_all(bin.join("python").join("lib")).expect("mkdir");
        fs::write(bin.join("python").join("lib").join("which"), "old").expect("write");
        fs::write(&dest, b"the-old-one").expect("write");

        let output = place_helper_if_it_starts(&src, &dest)
            .expect("place")
            .expect("it cannot start");
        assert!(output.contains("libpython3.13.so.1.0"), "{output}");
        assert_eq!(fs::read(&dest).expect("read"), b"the-old-one");
        assert_eq!(
            fs::read_to_string(bin.join("python").join("lib").join("which")).expect("read"),
            "old"
        );
        assert!(
            !bin.join("cfx-script.new.d").exists(),
            "nothing is left staged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_with_a_python_folder_is_placed_where_none_was_before() {
        let s = Scratch::new("helper-bundled-fresh");
        fs::create_dir_all(s.join("unpacked")).expect("mkdir");
        let src = fake_helper(&s, "unpacked/cfx-script", STARTS_BESIDE_NEW);
        python_beside(&src, "new");
        let dest = s.join("bin").join("cfx-script");
        assert_eq!(place_helper_if_it_starts(&src, &dest).expect("place"), None);
        assert_eq!(
            fs::read_to_string(s.join("bin").join("python").join("lib").join("which"))
                .expect("read"),
            "new"
        );
    }

    // ---------------------------------------------------------------------------
    // Updating what the installer placed
    // ---------------------------------------------------------------------------

    /// Have this test's thread keep everything but the engine named in it in `dir`, as a
    /// package with that bin_dir would, and own nothing else.
    #[cfg(unix)]
    fn bin_dir_at(dir: &Path) {
        packaged(&format!(
            r#"{{"manager":"nix","owns":["ambulo"],"bin_dir":"{}"}}"#,
            dir.display()
        ));
    }

    /// A stand-in for a binary that prints `<name> <version>` for `--version`, as the CLI,
    /// the node and cfx-script do, and otherwise reads its stdin and exits 2.
    #[cfg(unix)]
    fn reports(dir: &Path, name: &str, version: &str) {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        fs::write(
            &p,
            format!(
                "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '{name} {version}'; exit 0; fi\n\
                 cat >/dev/null\nexit 2\n"
            ),
        )
        .expect("write");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// A cfx-script from before it took `--version`: it reads the flag as no job.
    #[cfg(unix)]
    fn old_helper(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(CFX_SCRIPT);
        fs::write(&p, "#!/bin/sh\ncat >/dev/null\nexit 2\n").expect("write");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// What a cfx-script built against Python 3.11 writes on a host without it.
    const NO_LIBPYTHON: &str = "/opt/crossfyre/bin/cfx-script.new: error while loading \
        shared libraries: libpython3.11.so.1.0: cannot open shared object file: No such \
        file or directory";

    #[cfg(unix)]
    #[tokio::test]
    async fn a_node_with_no_version_record_is_asked_for_its_version() {
        // The installer writes no node.version. The first update took that for an old
        // node, downloaded the same version again and reported it as updated.
        let s = Scratch::new("node-reports");
        bin_dir_at(&s.0);
        reports(&s.0, "node", "9.9.9");
        let replaced = download_node(&full_manifest("9.9.9"), true, false)
            .await
            .expect("nothing to download");
        assert!(
            !replaced,
            "a node that reports the release's version is current"
        );
        assert_eq!(installed_node_version().as_deref(), Some("9.9.9"));
    }

    /// A loopback origin for this test's thread, with a release at `v` that has `names`,
    /// which print that version, and the release's manifest.
    #[cfg(unix)]
    async fn release_origin(s: &Scratch, v: &str, names: &[&str]) -> Manifest {
        use tokio::io::AsyncWriteExt;
        let mut manifest = full_manifest(v);
        let mut files = std::collections::HashMap::new();
        for &name in names {
            let src = s.join(&format!("release-{name}"));
            fs::create_dir_all(&src).expect("mkdir");
            reports(&src, name, v);
            let archive = s.join(&format!("{name}.tar.gz"));
            let made = Command::new("tar")
                .arg("-czf")
                .arg(&archive)
                .arg("-C")
                .arg(&src)
                .arg(name)
                .status()
                .expect("tar");
            assert!(made.success());
            let bytes = fs::read(&archive).expect("archive");
            let sha = format!("{:x}", Sha256::digest(&bytes));
            let file = format!("{name}.tar.gz");
            let of = manifest.components.get_mut(name).expect("component");
            of.artifacts.insert(platform_key(), artifact(&file, &sha));
            files.insert(format!("/{file}"), bytes);
        }
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let base = format!("http://{}", l.local_addr().expect("addr"));
        TEST_ORIGIN.set(Some(base.leak()));
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let Some((path, _)) = crate::egress::testkit::read_http_request(&mut c).await
                else {
                    continue;
                };
                let (code, body) = match files.get(&path) {
                    Some(b) => (200, b.as_slice()),
                    None => (404, &b""[..]),
                };
                let head = format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = c.write_all(head.as_bytes()).await;
                let _ = c.write_all(body).await;
            }
        });
        manifest
    }

    /// What the binary called `name` in the bin directory says its version is.
    #[cfg(unix)]
    fn says(name: &str) -> Option<String> {
        reported_version(Command::new(ext_bin_path(name)), name)
    }

    /// The dashboard's update replaced the CLI alone, said it had updated the node and
    /// restarted it into the worker it already was.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_dashboards_update_replaces_the_node_and_the_cli() {
        let s = Scratch::new("dashboard-update");
        bin_dir_at(&s.0);
        reports(&s.0, "crossfyre", "0.1.0");
        reports(&s.0, "node", "0.1.0");
        reports(&s.0, CFX_SCRIPT, "9.9.9");
        let release = release_origin(&s, "9.9.9", &["crossfyre", "node"]).await;
        let node = s.join("node");
        let update = async |running: &str| {
            update_binaries_for_dashboard(&release, &node, running)
                .await
                .expect("runs")
        };
        assert_eq!(update("0.1.0").await, (true, None));
        assert_eq!(says("node").as_deref(), Some("9.9.9"));
        assert_eq!(says("crossfyre").as_deref(), Some("9.9.9"));
        assert_eq!(installed_node_version().as_deref(), Some("9.9.9"));
        // Asked again, there is nothing to replace or to restart for.
        assert_eq!(update("9.9.9").await, (false, None));

        // A node left behind by an update that replaced the CLI alone.
        reports(&s.0, "node", "0.1.0");
        fs::write(s.join("node.version"), "0.1.0").expect("its version");
        assert_eq!(update("0.1.0").await, (true, None));
        assert_eq!(says("node").as_deref(), Some("9.9.9"));
    }

    /// `crossfyre update` by hand replaces the files, and with no service it restarts
    /// nothing. The dashboard's update then found them current, answered that there was
    /// nothing to do, and the node stayed the version it was.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_dashboards_update_restarts_a_node_replaced_since_it_started() {
        let s = Scratch::new("dashboard-stale");
        bin_dir_at(&s.0);
        for name in ["crossfyre", "node", CFX_SCRIPT] {
            reports(&s.0, name, "9.9.9");
        }
        let release = release_origin(&s, "9.9.9", &["crossfyre", "node"]).await;
        let update = async |exe: &Path, running: &str| {
            update_binaries_for_dashboard(&release, exe, running)
                .await
                .expect("runs")
        };
        let node = s.join("node");
        assert_eq!(update(&node, "0.1.0").await, (true, None));
        assert_eq!(update(&node, "9.9.9").await, (false, None));
        // Started from another file, it would start from that one again.
        let other = s.join("elsewhere");
        fs::create_dir_all(&other).expect("mkdir");
        reports(&other, "node", "0.1.0");
        assert_eq!(update(&other.join("node"), "0.1.0").await, (false, None));
        // A record that is wrong is no reason to restart.
        reports(&s.0, "node", "0.1.0");
        fs::write(s.join("node.version"), "9.9.9").expect("its record");
        assert_eq!(update(&node, "0.1.0").await, (false, None));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_dashboards_update_leaves_what_a_package_installed_and_a_node_not_there() {
        let s = Scratch::new("dashboard-packaged");
        let owned = |name: &str| {
            packaged(&format!(
                r#"{{"manager":"brew","owns":["{name}"],"bin_dir":"{}"}}"#,
                s.0.display()
            ))
        };
        reports(&s.0, "crossfyre", "0.1.0");
        reports(&s.0, "node", "0.1.0");
        reports(&s.0, CFX_SCRIPT, "9.9.9");
        let release = release_origin(&s, "9.9.9", &["crossfyre", "node"]).await;
        let node = s.join("node");
        let update = async || {
            update_binaries_for_dashboard(&release, &node, "0.1.0")
                .await
                .expect("runs")
        };

        // The node is the release's to replace where only the CLI is the package's.
        owned("crossfyre");
        assert_eq!(update().await, (true, Some(Manager::Brew)));
        assert_eq!(says("node").as_deref(), Some("9.9.9"));
        assert_eq!(says("crossfyre").as_deref(), Some("0.1.0"));

        owned("node");
        reports(&s.0, "node", "0.1.0");
        fs::remove_file(s.join("node.version")).expect("its record");
        assert_eq!(update().await, (true, None));
        assert_eq!(says("node").as_deref(), Some("0.1.0"));
        assert_eq!(says("crossfyre").as_deref(), Some("9.9.9"));

        // A worker that runs from elsewhere is not put in the bin directory.
        bin_dir_at(&s.0);
        fs::remove_file(s.join("node")).expect("remove");
        assert_eq!(update().await, (false, None));
        assert!(!s.join("node").exists());
    }

    /// A node newer than the release is left, and so is the CLI beside it.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_dashboards_update_takes_no_older_node() {
        let s = Scratch::new("dashboard-older");
        bin_dir_at(&s.0);
        reports(&s.0, "crossfyre", "0.1.0");
        reports(&s.0, "node", "9.9.9");
        reports(&s.0, CFX_SCRIPT, "9.9.8");
        let release = release_origin(&s, "9.9.8", &["crossfyre", "node"]).await;
        let err = update_binaries_for_dashboard(&release, &s.join("node"), "9.9.9")
            .await
            .expect_err("refused");
        assert_eq!(
            err.to_string(),
            "the release's node 9.9.8 is older than the 9.9.9 installed here, so the \
             dashboard's update does not take it"
        );
        assert_eq!(says("node").as_deref(), Some("9.9.9"));
        assert_eq!(says("crossfyre").as_deref(), Some("0.1.0"));
    }

    /// What update does with a component: current when it is the release's, refused when
    /// the release's is older and nothing lets it take that, else installed; --force
    /// reinstalls what is current, and only --allow-downgrade takes an older one.
    #[test]
    fn an_older_release_is_taken_only_when_allowed() {
        use Verdict::*;
        let rules = |force, allow_downgrade| Rules {
            force,
            allow_downgrade,
            with_data: false,
        };
        for (have, want, force, allow, verdict) in [
            (Some("0.1.44"), "0.1.44", false, false, Current),
            (Some("0.1.44"), "0.1.44", true, false, Install),
            (Some("0.1.44"), "0.1.45", false, false, Install),
            (Some("0.1.45"), "0.1.44", false, false, Downgrade),
            (Some("0.1.45"), "0.1.44", true, false, Downgrade),
            (Some("0.1.45"), "0.1.44", false, true, Install),
            (Some("0.1.10"), "0.1.9", false, false, Downgrade),
            (Some("0.2.0"), "0.2.0-rc.1", false, false, Downgrade),
            (None, "0.1.44", false, false, Install),
            (Some("dev build"), "0.1.44", false, false, Install),
            (Some("0.1.44"), "", false, false, Install),
        ] {
            assert_eq!(
                rules(force, allow).verdict(have, want),
                verdict,
                "{have:?} to {want:?}, force {force}, allow {allow}"
            );
        }
    }

    /// The CLI handed the rest of an update is told it may take an older release in its
    /// environment, and the flag is left out of what it is given, as a CLI older than the
    /// flag would refuse it.
    #[test]
    fn the_downgrade_flag_is_passed_on_in_the_environment_not_as_a_flag() {
        let (args, allow) = forwarded(
            ["update", "--allow-downgrade", "--force"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
        assert_eq!(args, ["update", "--force"]);
        assert!(allow);
        let (args, allow) = forwarded(["update"].into_iter().map(std::ffi::OsString::from));
        assert_eq!(args, ["update"]);
        assert!(!allow);
    }

    /// Makes `dir` one this user may not write, until dropped. A refused downgrade is said
    /// before update asks whether it may write, so in such a folder an update that
    /// would have taken the older release asks for rights instead, and reaches no origin.
    #[cfg(unix)]
    struct ReadOnly<'a>(&'a Path);

    #[cfg(unix)]
    impl<'a> ReadOnly<'a> {
        fn new(dir: &'a Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).expect("read-only");
            Self(dir)
        }
    }

    #[cfg(unix)]
    impl Drop for ReadOnly<'_> {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o755));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_engine_newer_than_the_release_is_left_and_the_update_fails() {
        let s = Scratch::new("ext-newer");
        bin_dir_at(&s.0);
        fs::write(s.join("voyage"), "").expect("voyage");
        fs::write(s.join("voyage.version"), "9.9.9").expect("its version");
        let _ro = ReadOnly::new(&s.0);
        let out = update_with(
            &full_manifest("9.9.8"),
            Some("voyage"),
            "9.9.8",
            Rules::default(),
            false,
        )
        .await
        .expect("runs");
        assert_eq!(
            out,
            Updated {
                failed: 1,
                ..Updated::default()
            }
        );
        assert!(!out.succeeded());
        assert_eq!(installed_ext_version("voyage").as_deref(), Some("9.9.9"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cli_newer_than_the_release_is_left_and_the_update_fails() {
        let s = Scratch::new("cli-newer");
        bin_dir_at(&s.0);
        reports(&s.0, "crossfyre", "9.9.9");
        let _ro = ReadOnly::new(&s.0);
        let out = update_with(
            &full_manifest("9.9.8"),
            Some("self"),
            "9.9.9",
            Rules::default(),
            false,
        )
        .await
        .expect("runs");
        assert_eq!(
            out,
            Updated {
                failed: 1,
                ..Updated::default()
            }
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_update_right_after_the_installer_changes_nothing() {
        let s = Scratch::new("fresh-install");
        bin_dir_at(&s.0);
        reports(&s.0, "crossfyre", "9.9.9");
        reports(&s.0, "node", "9.9.9");
        reports(&s.0, CFX_SCRIPT, "9.9.9");
        let out = update_with(
            &full_manifest("9.9.9"),
            Some("self"),
            "9.9.9",
            Rules::default(),
            false,
        )
        .await
        .expect("runs");
        assert_eq!(
            out,
            Updated {
                current: 3,
                ..Updated::default()
            }
        );
        assert_eq!(out.summary(), "Everything is up to date.");
        assert_eq!(installed_cli_version(), "9.9.9");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_cli_an_update_was_handed_to_counts_itself_updated_and_has_the_node_restarted() {
        let s = Scratch::new("handed-over");
        bin_dir_at(&s.0);
        reports(&s.0, "crossfyre", "9.9.9");
        reports(&s.0, "node", "9.9.9");
        reports(&s.0, CFX_SCRIPT, "9.9.9");
        let out = update_with(
            &full_manifest("9.9.9"),
            Some("self"),
            "9.9.9",
            Rules::default(),
            true,
        )
        .await
        .expect("runs");
        assert_eq!(
            out,
            Updated {
                restart: true,
                changed: 1,
                current: 2,
                ..Updated::default()
            }
        );
        assert_eq!(out.summary(), "Updated 1 component, 2 already current.");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cli_that_stays_behind_leaves_the_rest_for_one_of_the_release() {
        // A package manager keeps this CLI, a release behind. What it updated would run
        // from what its own release writes, an engine's unit above all.
        let s = Scratch::new("cli-behind");
        packaged(&format!(
            r#"{{"manager":"brew","owns":["crossfyre"],"bin_dir":"{}"}}"#,
            s.join("bin").display()
        ));
        fs::create_dir_all(s.join("bin")).expect("bin");
        reports(&s.join("bin"), "node", "9.9.9");
        let out = update_with(
            &full_manifest("9.9.9"),
            Some("self"),
            "9.9.8",
            Rules::default(),
            false,
        )
        .await
        .expect("runs");
        assert_eq!(
            out,
            Updated {
                current: 1,
                skipped: 1,
                ..Updated::default()
            }
        );
        assert_eq!(
            out.summary(),
            "Nothing was updated: 1 already current, 1 skipped."
        );
    }

    /// The dashboard's one command installs the release's CLI with install.sh just before
    /// `node init`, so node init's engine installs go ahead. A CLI or a node of another
    /// release refuses them, since it would write the unit its own release writes.
    #[test]
    fn only_a_cli_or_node_of_the_release_installs_an_engine() {
        let m = full_manifest("9.9.9");
        assert_eq!(Writer::cli("9.9.9").refusal(&m), None);
        assert_eq!(Writer::node("9.9.9").refusal(&m), None);
        assert_eq!(
            Writer::cli("9.9.8").refusal(&m).as_deref(),
            Some(
                "this crossfyre is 9.9.8, and the release's is 9.9.9: run `crossfyre update` \
                 first, so the CLI is replaced before it writes an engine's unit"
            )
        );
        assert_eq!(
            Writer::node("9.9.8").refusal(&m).as_deref(),
            Some(
                "this node is 9.9.8, and the release's is 9.9.9: run `crossfyre update` \
                 first, so the node is replaced before it writes an engine's unit"
            )
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_engine_is_updated_only_by_a_cli_of_the_release() {
        // The engine is current here, so nothing but the CLI's release stops the update.
        let s = Scratch::new("ext-cli-behind");
        bin_dir_at(&s.0);
        fs::write(s.join("voyage"), "").expect("voyage");
        fs::write(s.join("voyage.version"), "9.9.9").expect("its version");
        let manifest = full_manifest("9.9.9");
        let refused = || update_with(&manifest, Some("voyage"), "9.9.8", Rules::default(), false);
        assert_eq!(
            refused().await.expect_err("refused").to_string(),
            "this crossfyre is 9.9.8, and the release's is 9.9.9: run `crossfyre update` \
             first, so the CLI is replaced before it writes an engine's unit"
        );
        packaged(&format!(
            r#"{{"manager":"brew","owns":["crossfyre"],"bin_dir":"{}"}}"#,
            s.0.display()
        ));
        assert_eq!(
            refused().await.expect_err("refused").to_string(),
            "this crossfyre is 9.9.8, and the release's is 9.9.9: update it with brew first, \
             so the CLI is replaced before it writes an engine's unit"
        );
        // A CLI of the release updates it.
        let out = update_with(&manifest, Some("voyage"), "9.9.9", Rules::default(), false)
            .await
            .expect("runs");
        assert_eq!(
            out,
            Updated {
                current: 1,
                ..Updated::default()
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_helper_that_reports_no_version_is_not_taken_for_the_release() {
        let s = Scratch::new("old-helper");
        bin_dir_at(&s.0);
        old_helper(&s.0);
        assert_eq!(installed_helper_version(), None);
        fs::write(s.join("cfx-script.version"), "9.9.9\n").expect("write");
        assert_eq!(installed_helper_version().as_deref(), Some("9.9.9"));
    }

    #[cfg(unix)]
    #[test]
    fn the_installed_helper_is_asked_its_version_from_its_own_folder() {
        use std::os::unix::fs::PermissionsExt;
        let s = Scratch::new("helper-version-cwd");
        bin_dir_at(&s.0);
        let p = s.join(CFX_SCRIPT);
        fs::write(
            &p,
            format!("#!/bin/sh\n{IN_OWN_FOLDER} || exit 5\necho 'cfx-script 9.9.8'\n"),
        )
        .expect("write");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
        assert_eq!(installed_helper_version().as_deref(), Some("9.9.8"));
    }

    /// Have this test's thread be root on a Mac whose first Python is one another user could
    /// change, which the file at `python` becomes. Until what is returned is dropped.
    #[cfg(unix)]
    fn refuse_the_python(python: &Path) -> impl Drop + use<> {
        use crate::executor::TEST_PYTHONS;
        use std::os::unix::fs::PermissionsExt;
        struct Undo {
            _root: crate::toolchain::sudo_user::ActAsRoot,
        }
        impl Drop for Undo {
            fn drop(&mut self) {
                TEST_PYTHONS.set(None);
            }
        }
        fs::write(python, "").expect("write");
        fs::set_permissions(python, fs::Permissions::from_mode(0o666)).expect("chmod");
        let path: &'static str = python.display().to_string().leak();
        TEST_PYTHONS.set(Some(vec![path].leak()));
        Undo {
            _root: crate::toolchain::sudo_user::act_as_root(),
        }
    }

    /// The version recorded for the installed cfx-script needs no start of it. An update
    /// took one that could not be started for one with no version.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_recorded_version_of_a_helper_that_may_not_start_is_known() {
        let s = Scratch::new("refused-version");
        bin_dir_at(&s.0);
        old_helper(&s.0);
        fs::write(s.join("cfx-script.version"), "9.9.9").expect("write");
        let _refused = refuse_the_python(&s.join("Python"));
        assert_eq!(installed_helper_version().as_deref(), Some("9.9.9"));
        let outcome = install_cfx_script(&full_manifest("9.9.9"), false).await;
        assert!(
            matches!(&outcome, Ok(HelperOutcome::Current { version }) if version == "9.9.9"),
            "{outcome:?}"
        );
    }

    /// A Python that root may not load is this host's, and not a fault of the release, so
    /// the release is not recorded as one that cannot start here. Recorded, it was passed
    /// over after the Python was put right.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_refusal_over_the_python_is_not_recorded_against_the_release() {
        let s = Scratch::new("refused-python");
        bin_dir_at(&s.0);
        reports(&s.0, "node", "9.9.9");
        old_helper(&s.0);
        let manifest = release_origin(&s, "9.9.9", &[CFX_SCRIPT]).await;
        let refused = refuse_the_python(&s.join("Python"));
        // The cfx-script installed is refused as well, so it is not said to be of use.
        let printed_the_refusal = || {
            let printed = TEST_PRINTED.take();
            let [note] = &printed[..] else {
                panic!("{printed:?}");
            };
            assert!(note.contains("python.org"), "{note}");
            assert!(note.contains(".cfx scripts will not run as root"), "{note}");
            assert!(!note.contains("stays in use"), "{note}");
        };
        for force in [false, true] {
            let outcome = install_cfx_script(&manifest, force).await;
            assert!(
                matches!(&outcome, Ok(HelperOutcome::Refused(_))),
                "{outcome:?}"
            );
            report_cfx_script(outcome);
            printed_the_refusal();
        }
        let out = update_with(&manifest, Some("self"), "9.9.9", Rules::default(), false)
            .await
            .expect("runs");
        assert_eq!(
            out,
            Updated {
                current: 2,
                skipped: 1,
                ..Updated::default()
            }
        );
        printed_the_refusal();
        assert!(
            !cannot_start_file().exists(),
            "recorded against the release"
        );

        // The Python is put right, and an update takes the release without being forced.
        drop(refused);
        let outcome = install_cfx_script(&manifest, false).await;
        assert!(
            matches!(&outcome, Ok(HelperOutcome::Installed { version, .. }) if version == "9.9.9"),
            "{outcome:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_user_who_may_not_write_the_bin_directory_is_told_it_needs_root() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return; // root writes it regardless
        }
        let s = Scratch::new("read-only");
        bin_dir_at(&s.0);
        reports(&s.0, "node", "0.0.1");
        reports(&s.0, CFX_SCRIPT, "9.9.9");
        fs::set_permissions(&s.0, fs::Permissions::from_mode(0o555)).expect("lock");
        let out = update_with(
            &full_manifest("9.9.9"),
            Some("self"),
            "9.9.9",
            Rules::default(),
            false,
        )
        .await;
        fs::set_permissions(&s.0, fs::Permissions::from_mode(0o755)).expect("unlock");
        let out = out.expect("runs");
        // Said before anything is downloaded, rather than a Permission denied after.
        assert_eq!(
            out,
            Updated {
                current: 2,
                need_rights: 1,
                ..Updated::default()
            }
        );
        assert!(!out.succeeded());
        assert_eq!(
            out.summary(),
            "Nothing was updated: 2 already current, 1 needs root."
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_update_installs_no_node_and_no_helper_that_are_not_there() {
        // A CLI from Homebrew or apt, on a host that never ran `node init`. The update
        // used to fetch a node into /opt/crossfyre/bin, which as the brew user failed with
        // Permission denied, and then said everything was up to date.
        let s = Scratch::new("cli-only");
        packaged(&format!(
            r#"{{"manager":"brew","owns":["crossfyre"],"bin_dir":"{}"}}"#,
            s.join("bin").display()
        ));
        let out = update_with(
            &full_manifest("9.9.9"),
            None,
            "9.9.8",
            Rules::default(),
            false,
        )
        .await
        .expect("runs");
        assert_eq!(
            out,
            Updated {
                current: 1,
                ..Updated::default()
            }
        );
        assert!(!s.join("bin").exists(), "nothing was put anywhere");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_helper_that_could_not_start_is_not_downloaded_again() {
        let s = Scratch::new("cannot-start");
        bin_dir_at(&s.0);
        reports(&s.0, "node", "9.9.9");
        let missing = NO_LIBPYTHON.replace("libpython3.11", "libpython0.0");
        fs::write(
            s.join("cfx-script.cannot-start"),
            format!("9.9.9\n{missing}\n"),
        )
        .expect("write");
        // There is no artifact to download in this test, so getting as far as a download
        // is an error rather than this.
        let outcome = install_cfx_script(&full_manifest("9.9.9"), false)
            .await
            .expect("decided without a download");
        let HelperOutcome::CannotStart { version, output } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(version, "9.9.9");
        assert_eq!(output, missing);

        let out = update_with(
            &full_manifest("9.9.9"),
            Some("self"),
            "9.9.9",
            Rules::default(),
            false,
        )
        .await
        .expect("runs");
        assert_eq!(
            out,
            Updated {
                current: 2,
                skipped: 1,
                ..Updated::default()
            }
        );
        assert!(
            out.succeeded(),
            "a host without the Python is not a failure"
        );
        assert_eq!(
            out.summary(),
            "Nothing was updated: 2 already current, 1 skipped."
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_record_holds_back_only_its_own_version_and_only_while_the_library_is_missing() {
        let s = Scratch::new("record");
        bin_dir_at(&s.0);
        let missing = NO_LIBPYTHON.replace("libpython3.11", "libpython0.0");
        fs::write(cannot_start_file(), format!("1.0.0\n{missing}\n")).expect("write");
        assert_eq!(
            still_cannot_start("1.0.0").as_deref(),
            Some(missing.as_str())
        );
        assert_eq!(still_cannot_start("1.0.1"), None, "a new release is tried");

        // The library it lacked is here now: libc stands in for a libpython installed
        // since, and is on every Unix this runs on.
        let libc = if cfg!(target_os = "macos") {
            "libSystem.B.dylib"
        } else {
            "libc.so.6"
        };
        let found = NO_LIBPYTHON.replace("libpython3.11.so.1.0", libc);
        fs::write(cannot_start_file(), format!("1.0.0\n{found}\n")).expect("write");
        assert_eq!(still_cannot_start("1.0.0"), None);

        // A libpython3 it lacked is the one its python folder brings, which a CLI from
        // before the folder did not stage with it, so the release is tried again.
        let unstaged = NO_LIBPYTHON.replace("libpython3.11", "libpython3.99");
        fs::write(cannot_start_file(), format!("1.0.0\n{unstaged}\n")).expect("write");
        assert_eq!(still_cannot_start("1.0.0"), None);

        // Anything else holds until the release changes, or --force.
        fs::write(cannot_start_file(), "1.0.0\nKilled\n").expect("write");
        assert_eq!(still_cannot_start("1.0.0").as_deref(), Some("Killed"));
    }

    #[test]
    fn the_note_names_the_missing_library_and_the_package_with_it() {
        assert_eq!(missing_library(NO_LIBPYTHON), Some("libpython3.11.so.1.0"));
        assert_eq!(missing_library("Killed"), None);
        let note = cannot_start_note(NO_LIBPYTHON);
        assert!(
            note.starts_with("It needs libpython3.11.so.1.0, which this host does not have."),
            "{note}"
        );
        // The release's own Python is what is missing, not a package of the host's.
        assert!(note.contains("python folder beside it"), "{note}");
        assert!(note.contains("update --force"), "{note}");
        assert!(!note.contains("apt install"), "{note}");
        let other = cannot_start_note("Killed");
        assert!(other.contains("--force"), "{other}");
    }

    #[test]
    fn a_version_is_read_only_from_a_line_that_names_the_binary() {
        assert_eq!(
            parse_reported_version("node 0.1.48\n", "node").as_deref(),
            Some("0.1.48")
        );
        assert_eq!(parse_reported_version("crossfyre 0.1.38\n", "node"), None);
        assert_eq!(parse_reported_version("node\n", "node"), None);
        assert_eq!(
            parse_reported_version(r#"{"type":"log","job_id":""}"#, CFX_SCRIPT),
            None
        );
    }

    /// An engine that did not read the new data scans on with the old, so the update that
    /// fetched it has not succeeded. One that is not running reads it as it starts.
    #[test]
    fn an_engine_that_did_not_read_the_data_again_is_a_failure() {
        let mut out = Updated::default();
        reload_row("toolmark", &Some(Ok(())), &mut out);
        reload_row("plessor", &None, &mut out);
        assert!(out.succeeded());
        let row = reload_row("plessor", &Some(Err("unauthorized".into())), &mut out);
        assert!(row.contains("did not read it again") && row.contains("unauthorized"));
        assert_eq!(out.failed, 1);
        assert!(!out.succeeded());
    }

    #[test]
    fn up_to_date_is_said_only_when_nothing_was_skipped_refused_or_failed() {
        let current = Updated {
            current: 3,
            ..Updated::default()
        };
        assert_eq!(current.summary(), "Everything is up to date.");
        for (out, said) in [
            (
                Updated {
                    current: 2,
                    skipped: 1,
                    ..Updated::default()
                },
                "Nothing was updated: 2 already current, 1 skipped.",
            ),
            (
                Updated {
                    current: 1,
                    failed: 2,
                    ..Updated::default()
                },
                "Nothing was updated: 1 already current, 2 failed.",
            ),
            (
                Updated {
                    changed: 1,
                    current: 1,
                    need_rights: 2,
                    ..Updated::default()
                },
                "Updated 1 component, 1 already current, 2 need root.",
            ),
        ] {
            assert_eq!(out.summary().replace("an elevated prompt", "root"), said);
        }
        assert!(current.succeeded());
        assert!(
            !Updated {
                failed: 1,
                ..Updated::default()
            }
            .succeeded()
        );
    }
}
