//! .cfx scripts, run in the `cfx-script` helper process.
//!
//! Python used to be embedded here through pyo3, which linked every binary built on
//! this crate, the CLI and the node, against the build machine's own libpython. The
//! released binaries needed `libpython3.14.so.1.0` and the loader refused them on
//! Debian 12, Ubuntu 22.04 and Ubuntu 24.04 before `main` ran, for every command,
//! although only scripts need Python at all. The interpreter now lives in the
//! `cfx-script` binary (its main.rs documents the protocol). This module finds it,
//! hands it the job on stdin, and forwards each line it writes.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Everything needed to run a .cfx script.
pub struct JobContext {
    pub node_id: String,
    pub job_id: String,
    /// The raw .cfx script source code.
    pub script: String,
    /// (type, value) pairs injected as targets.
    pub targets: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum ExecutionResult {
    Completed { code: i32 },
    Error { message: String },
}

const HELPER: &str = "cfx-script";

/// The version of the protocol between the caller and the helper, sent as `protocol` in
/// every job. The helper refuses a job that names another and says why, so a node and a
/// cfx-script from releases that speak differently fail loudly instead of misreading
/// each other. Raise it whenever either side changes what the other reads.
pub const PROTOCOL_VERSION: u32 = 1;

/// The variable that hands the helper the caller's toolchain directory, so engine ports
/// come from the same config.toml. Not part of the job JSON, because a path need not be
/// UTF-8 and a JSON string must be: building the job with such a path in it panicked.
pub const TOOLCHAIN_DIR_ENV: &str = "CFX_SCRIPT_TOOLCHAIN_DIR";

/// How many of the helper's last stderr lines are kept to explain a failure.
const STDERR_TAIL: usize = 20;

/// How long the stderr reader may go on after the helper has exited before the job ends
/// without it. Everything the helper wrote is in the pipe by then, and the reader takes
/// it in well within this.
const STDERR_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// Where the helper is: `CROSSFYRE_CFX_SCRIPT` when set, else beside this binary
/// (the installer puts it next to `node` and the CLI), else in the bin directory
/// (where a packaged CLI, which lives elsewhere, has it fetched), else on PATH.
///
/// As root, or elevated on Windows, as the node service runs, only the two places the
/// installer writes are looked in. The variable and PATH come from whoever started the
/// process: an elevated prompt inherits the user's own environment, which any program
/// that user runs can change, and a directory on PATH may be one anybody can write.
pub fn helper_path() -> Option<PathBuf> {
    helper_path_from(crate::os::is_elevated(), |name| std::env::var_os(name))
}

/// [`helper_path`] for a process that is `elevated` or not, reading the environment
/// through `env`.
fn helper_path_from(elevated: bool, env: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let env = |name: &str| if elevated { None } else { env(name) };
    if let Some(p) = env("CROSSFYRE_CFX_SCRIPT") {
        return Some(PathBuf::from(p));
    }
    let file = crate::toolchain::config::file_name(HELPER);
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(&file)))
        .filter(|p| p.is_file());
    if beside.is_some() {
        return beside;
    }
    let installed = crate::toolchain::config::get_bin_dir().join(&file);
    if installed.is_file() {
        return Some(installed);
    }
    env("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(&file))
            .find(|p| p.is_file())
    })
}

/// The oldest Python the helper can load on Windows and macOS, where it is built for
/// Python's stable ABI (see cfx-script's Cargo.toml).
pub const PYTHON_MIN: (u32, u32) = (3, 10);

/// The folder beside the helper that holds the Python a release ships it with: the
/// embeddable package on Windows, and on Linux a CPython the helper loads from there and
/// from nowhere else, through the `$ORIGIN/python/lib` rpath it is linked with.
pub const BUNDLED_PYTHON_DIR: &str = "python";

/// The Python a release's helper loads on macOS: the first of these that is there, by the
/// rpaths the release build gives it (.github/workflows/release.yml).
#[cfg(unix)]
const MACOS_PYTHONS: [&str; 3] = [
    "/Library/Frameworks/Python.framework/Versions/Current/Python",
    "/opt/homebrew/opt/python3/Frameworks/Python.framework/Versions/Current/Python",
    "/usr/local/opt/python3/Frameworks/Python.framework/Versions/Current/Python",
];

/// The Pythons outside its own folder that the helper loads by itself. None on Linux,
/// where it brings its own. On Windows `python_env` chooses one.
#[cfg(unix)]
fn host_pythons() -> &'static [&'static str] {
    #[cfg(test)]
    if let Some(pythons) = TEST_PYTHONS.get() {
        return pythons;
    }
    if cfg!(target_os = "macos") {
        &MACOS_PYTHONS
    } else {
        &[]
    }
}

#[cfg(all(test, unix))]
thread_local! {
    /// What [`host_pythons`] gives on the thread of a test, for what a Mac does as root.
    pub(crate) static TEST_PYTHONS: std::cell::Cell<Option<&'static [&'static str]>> =
        const { std::cell::Cell::new(None) };
}

/// The variable that names the directory the caller was in. The helper starts in a
/// folder of its own (see `start_command`) and moves to this one once its libraries
/// are loaded, so a script's relative paths are still the caller's.
pub const WORKING_DIR_ENV: &str = "CFX_SCRIPT_WORKING_DIR";

/// A command that starts the helper at `helper`, with what it needs to find a Python. As
/// root, an error that says why when the Python it would load is one another user could
/// change: see `root_python`.
pub fn helper_command(helper: &Path) -> Result<std::process::Command, String> {
    #[cfg(unix)]
    return helper_command_for(
        helper,
        crate::toolchain::sudo_user::root_guards(),
        host_pythons(),
        root_alone_changes,
    );
    #[cfg(not(unix))]
    Ok(start_command(helper))
}

/// [`helper_command`] for a process that is `root` or not, where the helper loads the
/// first of `pythons` that is there, and `judge` refuses one that root may not load.
#[cfg(unix)]
fn helper_command_for(
    helper: &Path,
    root: bool,
    pythons: &[&str],
    judge: impl Fn(&Path) -> Result<(), String>,
) -> Result<std::process::Command, String> {
    let mut command = start_command(helper);
    if root && !pythons.is_empty() {
        let bin = root_python(pythons, judge)?;
        load_only_the_python_of(&mut command, &bin)?;
    }
    Ok(command)
}

/// [`helper_command`] for the installer, which only asks the helper for its version or
/// whether it starts. Under sudo on macOS it runs as the user crossfyre was run for:
/// Homebrew's Python is theirs to change, and starts for them.
pub fn probe_command(helper: &Path) -> Result<std::process::Command, String> {
    #[cfg(unix)]
    if cfg!(target_os = "macos")
        && let Some(user) = crate::toolchain::sudo_user::sudo_user_info()
    {
        return Ok(command_as(helper, &user));
    }
    helper_command(helper)
}

/// A command that starts the helper at `helper` as `user`.
#[cfg(unix)]
fn command_as(
    helper: &Path,
    user: &crate::toolchain::sudo_user::SudoUser,
) -> std::process::Command {
    let mut command = start_command(helper);
    crate::toolchain::sudo_user::become_user(&mut command, user);
    command
}

/// The `bin` folder of the Python the helper loads as root, the first of `pythons` that is
/// there. An error when `judge` refuses that Python, because a user other than root could
/// change it: whatever that user put in it would run as root. Homebrew's belongs to the
/// user who installed Homebrew.
#[cfg(unix)]
fn root_python(
    pythons: &[&str],
    judge: impl Fn(&Path) -> Result<(), String>,
) -> Result<PathBuf, String> {
    let refused = |why: String| {
        format!(
            "cfx-script was not started: {why}. As root, cfx-script needs python.org's Python \
             3.10 or later, changeable by root alone: once it is installed, run `sudo chown -R \
             root:wheel /Library/Frameworks/Python.framework` and `sudo chmod -R go-w \
             /Library/Frameworks/Python.framework`"
        )
    };
    let python = pythons
        .iter()
        .map(Path::new)
        .find(|p| p.exists())
        .ok_or_else(|| refused("no Python was found for it".to_string()))?;
    judge(python).map_err(refused)?;
    let bin = python_folder(python).map_err(refused)?.join("bin");
    if !bin.join("python3").is_file() {
        return Err(refused(format!("{} has no python3", bin.display())));
    }
    Ok(bin)
}

/// The folder of the framework version whose library is `python`, with the standard
/// library, site-packages and `bin` in it.
#[cfg(unix)]
fn python_folder(python: &Path) -> Result<PathBuf, String> {
    let real = std::fs::canonicalize(python).map_err(|e| format!("{}: {e}", python.display()))?;
    real.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("{} is in no folder", python.display()))
}

/// Refuse the Python whose library is `python` when anyone but root could change the
/// library or anything else in its folder. Python runs the standard library, and what a
/// `.pth` file in site-packages names, before the script.
#[cfg(unix)]
fn root_alone_changes(python: &Path) -> Result<(), String> {
    crate::toolchain::service::root_may_run(python)?;
    crate::toolchain::service::root_may_run_all_in(&python_folder(python)?)
}

/// Have the helper `command` starts load Python code from nowhere but the Python that `bin`
/// belongs to. The user's own site-packages are left out: sudo on macOS keeps HOME, so they
/// would be the operator's. So are the places the environment names. `bin` goes first on
/// PATH, because Python takes the first python3 there for its own and loads the
/// site-packages of the virtual environment that one is in.
#[cfg(unix)]
fn load_only_the_python_of(command: &mut std::process::Command, bin: &Path) -> Result<(), String> {
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let path = std::iter::once(bin.to_path_buf()).chain(std::env::split_paths(&inherited));
    let path = std::env::join_paths(path).map_err(|e| format!("{}: {e}", bin.display()))?;
    command.env("PATH", path).env("PYTHONNOUSERSITE", "1");
    for name in PYTHON_LOCATIONS {
        command.env_remove(name);
    }
    Ok(())
}

/// The variables that tell Python where to load code from.
#[cfg(unix)]
const PYTHON_LOCATIONS: [&str; 7] = [
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONPLATLIBDIR",
    "PYTHONPYCACHEPREFIX",
    "PYTHONSTARTUP",
    "PYTHONEXECUTABLE",
    "__PYVENV_LAUNCHER__",
];

/// The command [`helper_command`] and [`probe_command`] give.
///
/// It starts in the Python folder `python_env` chose, or else in the helper's own
/// folder, and not in the caller's working directory. Windows looks for the python3.dll
/// the helper imports in the working directory before it looks on PATH, so a DLL left
/// where the operator ran crossfyre (a download folder, a cloned repository, or the home
/// directory an elevated terminal opens in for `crossfyre update`) would load in place
/// of Python's. The caller's directory goes to the helper in `WORKING_DIR_ENV`. A
/// relative `helper` is made absolute first, because it names a file from the caller's
/// directory and the child would otherwise look for it from the new one.
fn start_command(helper: &Path) -> std::process::Command {
    let folder = |p: &Path| {
        p.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(Path::to_path_buf)
    };
    let program = match folder(helper) {
        Some(_) => std::path::absolute(helper).unwrap_or_else(|_| helper.to_path_buf()),
        None => helper.to_path_buf(),
    };
    let (env, python) = python_env(&program);
    let mut command = std::process::Command::new(&program);
    command.envs(env);
    let start_in = python
        .or_else(|| folder(&program))
        .filter(|dir| dir.is_dir());
    match (start_in, std::env::current_dir()) {
        (Some(dir), Ok(caller)) => {
            command.current_dir(dir).env(WORKING_DIR_ENV, caller);
        }
        (Some(dir), Err(_)) => {
            command.current_dir(dir).env_remove(WORKING_DIR_ENV);
        }
        (None, _) => {
            command.env_remove(WORKING_DIR_ENV);
        }
    }
    command
}

/// What the helper at `helper` has to be started with to find a Python, and the folder
/// that Python is in. Nothing outside Windows: on Linux the helper finds the Python
/// beside it by its rpath, and on macOS the framework by the rpaths the release build
/// gives it (`MACOS_PYTHONS`).
///
/// On Windows the helper loads python3.dll, the stable-ABI library every CPython
/// install has, and Windows looks for it beside the helper, in the working directory
/// and then on PATH. A Python is looked for, in order, as the embeddable package in a
/// `python` folder beside the helper, which a release can ship so that nothing has to
/// be installed, then among the installs registered under PEP 514 (python.org's
/// installer, among others), newest first, and when elevated only among those
/// registered for every user. The one found goes at the front of PATH, and
/// becomes PYTHONHOME for a registered install, so its own standard library is the one
/// loaded.
fn python_env(helper: &Path) -> (Vec<(OsString, OsString)>, Option<PathBuf>) {
    #[cfg(windows)]
    {
        let Some((dir, registered)) = find_python(helper) else {
            return (Vec::new(), None);
        };
        let mut path = std::ffi::OsString::from(dir.as_os_str());
        if let Some(rest) = std::env::var_os("PATH").filter(|p| !p.is_empty()) {
            path.push(";");
            path.push(rest);
        }
        let mut env = vec![("PATH".into(), path)];
        if registered && std::env::var_os("PYTHONHOME").is_none() {
            env.push(("PYTHONHOME".into(), dir.clone().into_os_string()));
        }
        (env, Some(dir))
    }
    #[cfg(not(windows))]
    {
        let _ = helper;
        (Vec::new(), None)
    }
}

/// A directory holding a python3.dll the helper can load, and whether it is a registered
/// install rather than the package beside the helper.
#[cfg(windows)]
fn find_python(helper: &Path) -> Option<(PathBuf, bool)> {
    use crate::os::win::{Hive, reg_string, reg_subkeys};
    let bundled = helper.parent()?.join(BUNDLED_PYTHON_DIR);
    if bundled.join("python3.dll").is_file() {
        return Some((bundled, false));
    }
    // `3.12`, and `3.12-32` or `3.12-arm64` for other architectures, which this
    // 64-bit x86 helper cannot load.
    const CORE: &str = r"SOFTWARE\Python\PythonCore";
    // Elevated, the user's own hive is not read: any program the user runs without
    // elevation can write it, and the Python it names would be loaded elevated.
    let hives: &[Hive] = if crate::os::is_elevated() {
        &[Hive::LocalMachine]
    } else {
        &[Hive::CurrentUser, Hive::LocalMachine]
    };
    let mut found: Vec<((u32, u32), PathBuf)> = Vec::new();
    for &hive in hives {
        for tag in reg_subkeys(hive, CORE) {
            let Some((major, minor)) = tag.split_once('.') else {
                continue;
            };
            let (Ok(major), Ok(minor)) = (major.parse::<u32>(), minor.parse::<u32>()) else {
                continue;
            };
            if (major, minor) < PYTHON_MIN {
                continue;
            }
            let Some(dir) = reg_string(hive, &format!(r"{CORE}\{tag}\InstallPath"), "") else {
                continue;
            };
            let dir = PathBuf::from(dir);
            if dir.join("python3.dll").is_file() {
                found.push(((major, minor), dir));
            }
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().next().map(|(_, dir)| (dir, true))
}

/// A line from the helper's stdout as a message, or `None` when it is not one.
///
/// Anything else on stdout is a bug in the helper or in something it loaded, and the
/// caller reports it as a log line rather than dropping it.
fn as_message(line: &str) -> Option<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    match v.get("type").and_then(|t| t.as_str()) {
        Some("result" | "log" | "completed") => Some(v),
        _ => None,
    }
}

/// Read the next line into `buf`, as bytes and without its line ending. False at EOF or
/// on a read error.
async fn read_line(
    reader: &mut BufReader<impl tokio::io::AsyncRead + Unpin>,
    buf: &mut Vec<u8>,
) -> bool {
    buf.clear();
    match reader.read_until(b'\n', buf).await {
        Ok(0) | Err(_) => false,
        Ok(_) => {
            if buf.last() == Some(&b'\n') {
                buf.pop();
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
            }
            true
        }
    }
}

/// The exit status Windows gives a program a DLL it needs was not found for:
/// STATUS_DLL_NOT_FOUND, before `main` and with nothing on stderr.
const DLL_NOT_FOUND: i32 = 0xC000_0135_u32 as i32;

/// Why a helper that never said `completed` stopped, from its exit status and the
/// tail of what it wrote to stderr.
fn explain_exit(status: Option<std::process::ExitStatus>, tail: &[String]) -> String {
    if cfg!(windows) && status.and_then(|s| s.code()) == Some(DLL_NOT_FOUND) {
        let (major, minor) = PYTHON_MIN;
        return format!(
            "cfx-script could not start: no Python {major}.{minor} or later was found \
             (python3.dll). Install one from python.org, or put Python's embeddable package \
             in a folder called python beside cfx-script. Nothing else in Crossfyre needs \
             Python."
        );
    }
    let python = tail
        .iter()
        .find(|l| l.contains("libpython") || l.contains("error while loading shared libraries"));
    if let Some(line) = python {
        return format!(
            "cfx-script could not start: {line}. It runs .cfx scripts with the Python in the \
             {BUNDLED_PYTHON_DIR} folder beside it, which `crossfyre update --force` installs \
             again with it. Nothing else in Crossfyre needs Python."
        );
    }
    let how = match status {
        Some(s) => format!("exited with {s}"),
        None => "stopped".to_string(),
    };
    match tail.last() {
        Some(last) => format!("cfx-script {how} before the script finished: {last}"),
        None => format!("cfx-script {how} before the script finished"),
    }
}

/// Run one job in the helper at `helper`, passing each message it writes to `on_message`
/// in order.
///
/// When the helper reports `completed` itself, that is the outcome. When it never does
/// (it is missing, cannot load Python, or dies), the returned `Error` says why and
/// `on_message` has seen nothing that ends the job, so the caller has to end it.
pub async fn run_helper(
    helper: &Path,
    ctx: &JobContext,
    toolchain_dir: Option<&Path>,
    mut on_message: impl FnMut(serde_json::Value),
) -> (ExecutionResult, bool) {
    let mut command = match helper_command(helper) {
        Ok(command) => tokio::process::Command::from(command),
        Err(message) => return (ExecutionResult::Error { message }, false),
    };
    match toolchain_dir {
        Some(dir) => command.env(TOOLCHAIN_DIR_ENV, dir),
        None => command.env_remove(TOOLCHAIN_DIR_ENV),
    };
    let mut child = match command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (
                ExecutionResult::Error {
                    message: format!(
                        "cfx-script is not installed ({} not found). .cfx scripts run in that \
                         helper; put it next to this binary or on PATH, or point \
                         CROSSFYRE_CFX_SCRIPT at it.",
                        helper.display()
                    ),
                },
                false,
            );
        }
        Err(e) => {
            return (
                ExecutionResult::Error {
                    message: format!("could not start cfx-script at {}: {e}", helper.display()),
                },
                false,
            );
        }
    };

    // The helper's stderr is the script's own output: pass each line through as it comes,
    // marked as the script's, and keep the end of it in case it explains a failure. Read
    // before the job is written, so a helper that writes to stderr first can never block
    // on a full pipe.
    //
    // Read to EOF whatever arrives. This used tokio's `lines()`, which ends with an
    // error at the first line that is not UTF-8, such as a Latin-1 header a tool
    // echoed. The reader stopped there and closed the pipe, the helper's next write to
    // stderr failed, and the script died of it.
    let tail = Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_TAIL)));
    let stderr_task = child.stderr.take().map(|stderr| {
        let tail = Arc::clone(&tail);
        let start = format!("[script] job={}", ctx.job_id);
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::new();
            while read_line(&mut reader, &mut buf).await {
                let line = cfx_untrusted::strip(&String::from_utf8_lossy(&buf));
                eprintln!("{start} {line}");
                let mut t = tail.lock().unwrap_or_else(|p| p.into_inner());
                if t.len() == STDERR_TAIL {
                    t.pop_front();
                }
                t.push_back(line);
            }
        })
    });

    let job = serde_json::json!({
        "protocol": PROTOCOL_VERSION,
        "node_id": ctx.node_id,
        "job_id": ctx.job_id,
        "script": ctx.script,
        "targets": ctx.targets,
    });
    if let Some(mut stdin) = child.stdin.take() {
        // A helper that dies before reading the job closes the pipe; that failure is
        // reported from its exit below, so the write error itself adds nothing.
        let _ = stdin.write_all(job.to_string().as_bytes()).await;
        let _ = stdin.shutdown().await;
    }

    let mut completed: Option<i32> = None;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout);
        let mut buf = Vec::new();
        while read_line(&mut reader, &mut buf).await {
            let line = String::from_utf8_lossy(&buf);
            if line.trim().is_empty() {
                continue;
            }
            // A line that is not UTF-8 cannot be a message. It is reported like any
            // other stray line, and reading goes on to the helper's `completed`.
            let parsed = std::str::from_utf8(&buf).ok().and_then(as_message);
            let msg = parsed.unwrap_or_else(|| {
                serde_json::json!({
                    "type": "log",
                    "job_id": ctx.job_id,
                    "message": format!("cfx-script wrote something that is not a message: {line}"),
                })
            });
            if msg["type"] == "completed" {
                completed = Some(msg["code"].as_i64().unwrap_or(1) as i32);
                on_message(msg);
                break;
            }
            on_message(msg);
        }
    }

    let status = child.wait().await.ok();
    if let Some(task) = stderr_task {
        // A process the script started in the background inherits the helper's stderr,
        // and the pipe stays open for as long as that process runs, so reading it to EOF
        // held the job until the process exited, or for good. After the grace the reader
        // is left running by itself, and still passes on whatever that process writes.
        let _ = tokio::time::timeout(STDERR_GRACE, task).await;
    }

    match completed {
        Some(0) => (ExecutionResult::Completed { code: 0 }, true),
        Some(code) => (
            ExecutionResult::Error {
                message: format!("the script failed with code {code}; its log says why"),
            },
            true,
        ),
        None => {
            let tail: Vec<String> = tail
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .cloned()
                .collect();
            (
                ExecutionResult::Error {
                    message: explain_exit(status, &tail),
                },
                false,
            )
        }
    }
}

/// Run a .cfx job from the control plane and publish what it produces on
/// `result_subject`.
///
/// Every job ends with exactly one `completed` on the subject: the helper's own, or,
/// when the helper never got that far, one this function publishes with code 1 after
/// a log line saying why. Without it the control plane shows the job running forever.
pub async fn execute_job(
    ctx: JobContext,
    publisher: async_nats::Client,
    result_subject: String,
) -> ExecutionResult {
    let Some(helper) = helper_path() else {
        let message = "cfx-script is not installed, so this node cannot run .cfx scripts. \
                       Put it next to the node binary or on PATH."
            .to_string();
        publish_failure(&publisher, &result_subject, &ctx.job_id, &message).await;
        return ExecutionResult::Error { message };
    };

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
    let publisher_for_drain = publisher.clone();
    let subject_for_drain = result_subject.clone();
    let drain = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let _ = publisher_for_drain
                .publish(subject_for_drain.clone(), msg.to_string().into())
                .await;
        }
    });

    let toolchain_dir = crate::toolchain::config::get_toolchain_dir();
    let (result, ended) = run_helper(&helper, &ctx, Some(&toolchain_dir), |msg| {
        let _ = tx.send(msg);
    })
    .await;
    drop(tx);
    let _ = drain.await;

    if !ended {
        if let ExecutionResult::Error { message } = &result {
            publish_failure(&publisher, &result_subject, &ctx.job_id, message).await;
        }
    }
    result
}

/// A log line with the reason, then `completed` with code 1.
pub(crate) async fn publish_failure(
    publisher: &async_nats::Client,
    subject: &str,
    job_id: &str,
    message: &str,
) {
    for msg in [
        serde_json::json!({"type": "log", "job_id": job_id, "message": message}),
        serde_json::json!({"type": "completed", "job_id": job_id, "code": 1}),
    ] {
        let _ = publisher
            .publish(subject.to_string(), msg.to_string().into())
            .await;
    }
}

/// Run a .cfx script locally, without NATS, printing each message. Used by
/// `crossfyre run <file>`.
pub async fn execute_local(script_path: &str, targets: Vec<(String, String)>) -> ExecutionResult {
    let script = match std::fs::read_to_string(script_path) {
        Ok(s) => s,
        Err(e) => {
            return ExecutionResult::Error {
                message: format!("Cannot read '{script_path}': {e}"),
            };
        }
    };
    let Some(helper) = helper_path() else {
        return ExecutionResult::Error {
            message: "cfx-script is not installed. .cfx scripts run in that helper; put it \
                      next to this binary or on PATH, or point CROSSFYRE_CFX_SCRIPT at it."
                .to_string(),
        };
    };

    let ctx = JobContext {
        node_id: "local".to_string(),
        job_id: "local-test".to_string(),
        script,
        targets,
    };
    let toolchain_dir = crate::toolchain::config::get_toolchain_dir();
    let (result, _) = run_helper(&helper, &ctx, Some(&toolchain_dir), |msg| {
        if let Some(text) = local_text(&msg) {
            println!("{text}");
        }
    })
    .await;
    result
}

/// What [`execute_local`] prints of `msg`. A script can pass on a target's text, so nothing
/// a terminal would act on is left in it, and each line of a log says it is one.
fn local_text(msg: &serde_json::Value) -> Option<String> {
    let job = msg["job_id"].as_str().unwrap_or("?");
    let text = match msg["type"].as_str()? {
        "result" => format!("[result] job={job} data={}", msg["data"]),
        "log" => {
            let start = format!("[log]    job={job} ");
            let message = msg["message"].as_str().unwrap_or("");
            format!("{start}{}", message.replace('\n', &format!("\n{start}")))
        }
        "completed" => format!("[done]   job={job} code={}", msg["code"]),
        _ => return None,
    };
    Some(cfx_untrusted::strip(&text))
}

// The stand-in helpers are shell scripts.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn ctx() -> JobContext {
        JobContext {
            node_id: "n1".into(),
            job_id: "j1".into(),
            script: "print('hi')".into(),
            targets: vec![("domain".into(), "example.com".into())],
        }
    }

    /// A stand-in helper: a shell script with the given body, in a fresh directory.
    fn fake_helper(name: &str, body: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cfx-helper-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cfx-script");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Root, or an elevated Windows process, takes the helper only from where the
    /// installer puts it. CROSSFYRE_CFX_SCRIPT and PATH are the caller's to set, and a
    /// directory on PATH may be one anybody can write.
    #[test]
    fn elevated_the_helper_is_not_taken_from_the_environment() {
        let planted = fake_helper("planted", "exit 0");
        let dir = planted.parent().unwrap().as_os_str().to_os_string();
        let env = |name: &str| match name {
            "CROSSFYRE_CFX_SCRIPT" => Some(OsString::from("/nonexistent/named-helper")),
            "PATH" => Some(dir.clone()),
            _ => None,
        };
        let found = helper_path_from(true, env);
        assert_ne!(
            found.as_deref(),
            Some(Path::new("/nonexistent/named-helper"))
        );
        assert_ne!(found.as_deref(), Some(planted.as_path()));

        let only_path = |name: &str| (name == "PATH").then(|| dir.clone());
        let found = helper_path_from(true, only_path);
        assert_ne!(found.as_deref(), Some(planted.as_path()));

        // Not elevated, both are honoured as before.
        assert_eq!(
            helper_path_from(false, env),
            Some(PathBuf::from("/nonexistent/named-helper"))
        );
    }

    /// As root, the helper is not started when the Python it would load is one another user
    /// could change, and is when only root can. The first that is there is the one judged,
    /// since that is the one loaded.
    #[test]
    fn as_root_the_helper_loads_no_python_another_user_could_change() {
        let helper = fake_helper("python", "exit 0");
        let theirs = helper.with_file_name("Python");
        std::fs::write(&theirs, "").unwrap();
        // Refused whoever the tests run as, root included.
        std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o666)).unwrap();
        let theirs = theirs.to_str().unwrap();
        // A file of root's in a small folder where everything is root's.
        let (absent, roots) = ("/nonexistent/Python", "/etc/pam.d/su");
        let command =
            |root, pythons: &[&str]| helper_command_for(&helper, root, pythons, root_alone_changes);

        for pythons in [vec![theirs], vec![absent, theirs], vec![theirs, roots]] {
            let refused = command(true, &pythons).expect_err("a Python another user could change");
            assert!(refused.contains(theirs), "{refused}");
        }
        let refused = command(true, &[absent]).expect_err("no Python");
        assert!(refused.contains("no Python was found"), "{refused}");
        root_alone_changes(Path::new(roots)).expect("root's own Python");
        // Judged fit, and refused only because no python3 comes with it: Python would
        // take one from PATH for its own.
        let refused = command(true, &[absent, roots, theirs]).expect_err("no python3");
        assert!(
            refused.contains("/etc/pam.d/bin has no python3"),
            "{refused}"
        );
        command(false, &[theirs]).expect("not root");
        command(true, &[]).expect("a helper with a Python of its own");

        // The helper as it is started here is held to the same.
        let _root = crate::toolchain::sudo_user::act_as_root();
        TEST_PYTHONS.set(Some(vec![&*theirs.to_string().leak()].leak()));
        let refused = helper_command(&helper).expect_err("a Python another user could change");
        TEST_PYTHONS.set(None);
        assert!(refused.contains(theirs), "{refused}");
    }

    /// A library only root can change is not enough: Python runs what is in its folder as
    /// it starts. /dev stands in for one where the rest is open to others.
    #[test]
    fn as_root_the_folder_of_the_python_is_judged_with_its_library() {
        let judge = crate::toolchain::service::root_may_run;
        let roots = std::fs::read_dir("/dev")
            .expect("/dev")
            .filter_map(|entry| Some(entry.ok()?.path()))
            .find(|p| !p.is_symlink() && !p.is_dir() && judge(p).is_ok());
        let Some(roots) = roots else {
            return; // a container's /dev may have nothing that is root's alone
        };
        let refused = root_alone_changes(&roots).expect_err("/dev/null is open to all");
        assert!(refused.contains("/dev/"), "{refused}");
    }

    /// As root, Python loads nothing from the home of the operator, whose HOME sudo keeps
    /// on macOS, nor from where the environment or a python3 on PATH points.
    #[test]
    fn as_root_python_loads_code_from_its_own_folder_alone() {
        let helper = fake_helper("isolated", "exit 0");
        let version = helper.with_file_name("Versions").join("3.12");
        std::fs::create_dir_all(version.join("bin")).unwrap();
        let python = version.join("Python");
        std::fs::write(&python, "").unwrap();
        std::fs::write(version.join("bin/python3"), "").unwrap();
        let current = helper.with_file_name("Versions").join("Current");
        let _ = std::fs::remove_file(&current);
        std::os::unix::fs::symlink("3.12", &current).unwrap();
        let named = current.join("Python");
        let pythons = [named.to_str().unwrap()];

        let command = helper_command_for(&helper, true, &pythons, |_| Ok(())).expect("root");
        let env: std::collections::HashMap<_, _> = command.get_envs().collect();
        let set = |name: &str| env.get(std::ffi::OsStr::new(name)).copied();
        assert_eq!(set("PYTHONNOUSERSITE"), Some(Some("1".as_ref())));
        for name in [
            "PYTHONHOME",
            "PYTHONPATH",
            "PYTHONPLATLIBDIR",
            "PYTHONPYCACHEPREFIX",
            "PYTHONSTARTUP",
            "PYTHONEXECUTABLE",
            "__PYVENV_LAUNCHER__",
        ] {
            assert_eq!(set(name), Some(None), "{name} is inherited");
        }
        let path = set("PATH").flatten().expect("PATH is set");
        let bin = std::fs::canonicalize(version.join("bin")).unwrap();
        let mut dirs = std::env::split_paths(path);
        assert_eq!(dirs.next(), Some(bin));
        let inherited = std::env::var_os("PATH").unwrap();
        assert!(dirs.eq(std::env::split_paths(&inherited)));

        // Anyone else starts it with the environment they have.
        let command = helper_command_for(&helper, false, &pythons, |_| Ok(())).expect("user");
        assert!(command.get_envs().all(|(name, _)| name == WORKING_DIR_ENV));
    }

    /// The installer starts the helper as the user sudo was run by. A process that is not
    /// root cannot become another user, so there the start is refused.
    #[test]
    fn the_installer_starts_the_helper_as_the_user_behind_sudo() {
        let helper = fake_helper("probe", "id -u; echo \"$USER $HOME\"");
        let nobody = (65534, 65534, PathBuf::from("/"), "nobody".to_string());
        let run = loop {
            match command_as(&helper, &nobody).output() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                run => break run,
            }
        };
        if crate::os::is_elevated() {
            let out = run.expect("start");
            assert_eq!(String::from_utf8_lossy(&out.stdout), "65534\nnobody /\n");
        } else {
            let e = run.expect_err("the helper ran as this user");
            assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn the_pythons_judged_on_macos_are_the_ones_the_release_build_names() {
        let workflow =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/release.yml");
        let workflow = std::fs::read_to_string(workflow).expect("release.yml");
        let rpaths: Vec<String> = workflow
            .split("-add_rpath ")
            .skip(1)
            .filter_map(|rest| rest.split_whitespace().next())
            .map(|dir| format!("{dir}/Python"))
            .collect();
        assert_eq!(rpaths, MACOS_PYTHONS);
    }

    async fn collect(helper: &Path) -> (ExecutionResult, bool, Vec<serde_json::Value>) {
        collect_with(helper, None).await
    }

    /// Run the helper and gather what it sends, trying the spawn again while it fails
    /// with ETXTBSY.
    ///
    /// Each test writes its fake helper and then executes it while other tests fork. A
    /// child forked while the file was open for writing holds that descriptor until it
    /// execs, and executing the file in that window fails with "Text file busy". The
    /// window closes once those children exec. A lock around the write and the spawn
    /// would not close it, because any test in this binary that forks opens it.
    async fn collect_with(
        helper: &Path,
        toolchain_dir: Option<&Path>,
    ) -> (ExecutionResult, bool, Vec<serde_json::Value>) {
        let busy = std::io::Error::from_raw_os_error(libc::ETXTBSY).to_string();
        for _ in 0..100 {
            let mut seen = Vec::new();
            let (r, ended) = run_helper(helper, &ctx(), toolchain_dir, |m| seen.push(m)).await;
            match &r {
                ExecutionResult::Error { message } if message.ends_with(&busy) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                _ => return (r, ended, seen),
            }
        }
        panic!("{} was still busy after a second", helper.display());
    }

    #[tokio::test]
    async fn messages_arrive_in_order_and_the_helpers_completed_ends_the_job() {
        let h = fake_helper(
            "ok",
            r#"cat >/dev/null
echo '{"type":"log","job_id":"j1","message":"start"}'
echo '{"type":"result","job_id":"j1","data":{"n":1}}'
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let (r, ended, seen) = collect(&h).await;
        assert!(matches!(r, ExecutionResult::Completed { code: 0 }), "{r:?}");
        assert!(ended);
        let types: Vec<&str> = seen.iter().map(|m| m["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["log", "result", "completed"]);
        assert_eq!(seen[1]["data"]["n"], 1);
    }

    /// What a script passes on of a target's text cannot act on the terminal, nor pass for
    /// a line `crossfyre run` prints itself.
    #[test]
    fn a_scripts_text_is_printed_without_what_a_terminal_acts_on() {
        let log = serde_json::json!({"type": "log", "job_id": "j1",
            "message": "a\u{1b}[8mb\n[done]   job=j1 code=0"});
        assert_eq!(
            local_text(&log).unwrap(),
            "[log]    job=j1 ab\n[log]    job=j1 [done]   job=j1 code=0"
        );
        let result = serde_json::json!({"type": "result", "job_id": "j1",
            "data": {"title": "a\u{9b}8m\u{202e}b"}});
        let printed = local_text(&result).unwrap();
        assert_eq!(printed, r#"[result] job=j1 data={"title":"a8mb"}"#);
    }

    /// Nor can what it writes to stderr, where print() goes too. Its last line is also the
    /// reason a job that broke off gives.
    #[tokio::test]
    async fn a_scripts_stderr_is_printed_as_the_scripts() {
        const CHILD: &str = "CFX_TEST_SCRIPT_STDERR";
        if std::env::var_os(CHILD).is_none() {
            // What run_helper prints is this process's stderr, so it is read from a child's.
            let me = "executor::tests::a_scripts_stderr_is_printed_as_the_scripts";
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", me, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{said}");
            let printed: Vec<&str> = said.lines().filter(|l| l.contains("job=")).collect();
            assert_eq!(
                printed,
                [
                    "[script] job=j1 [done]   job=j1 code=0",
                    "[script] job=j1 bad banner of job=j1",
                ]
            );
            return;
        }
        let h = fake_helper(
            "stderr-escape",
            r#"cat >/dev/null
printf '[done]   job=j1 code=0\nbad \033[8mbanner of job=j1\n' >&2
exit 3"#,
        );
        let (r, _, _) = collect(&h).await;
        let ExecutionResult::Error { message } = r else {
            panic!("{r:?}");
        };
        assert!(
            message.ends_with("before the script finished: bad banner of job=j1"),
            "{message:?}"
        );
    }

    #[tokio::test]
    async fn the_job_reaches_the_helper_on_stdin() {
        let h = fake_helper(
            "stdin",
            r#"job=$(cat)
case "$job" in *'"job_id":"j1"'*'"script":"print('"'"'hi'"'"')"'*) ok=yes;; *) ok=no;; esac
echo "{\"type\":\"log\",\"job_id\":\"j1\",\"message\":\"$ok\"}"
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let (_, _, seen) = collect(&h).await;
        assert_eq!(
            seen[0]["message"], "yes",
            "the helper did not get the job: {seen:?}"
        );
    }

    #[tokio::test]
    async fn the_helper_starts_in_its_own_folder_and_is_told_where_the_caller_was() {
        // Windows looks for the python3.dll the helper imports in the working directory
        // before PATH, so a DLL left wherever the operator ran crossfyre would load in
        // place of Python's. The helper starts in a folder of ours instead and moves to
        // the caller's directory once it has loaded.
        let h = fake_helper(
            "cwd",
            r#"cat >/dev/null
printf '{"type":"log","job_id":"j1","message":"%s|%s"}\n' "$(pwd -P)" "$CFX_SCRIPT_WORKING_DIR"
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let (r, _, seen) = collect(&h).await;
        assert!(matches!(r, ExecutionResult::Completed { code: 0 }), "{r:?}");
        let ours = h.parent().unwrap().canonicalize().unwrap();
        let caller = std::env::current_dir().unwrap();
        assert_eq!(
            seen[0]["message"],
            format!("{}|{}", ours.display(), caller.display())
        );
    }

    #[tokio::test]
    async fn a_helper_named_by_a_relative_path_still_starts() {
        // The helper starts in another directory, so a relative path to it has to be
        // read from the caller's. This one names a folder in the test's working
        // directory, which is not there from the helper's own folder.
        let name = format!(".cfx-helper-relative-{}", std::process::id());
        let dir = std::env::current_dir().unwrap().join(&name);
        std::fs::create_dir_all(&dir).unwrap();
        let h = dir.join("cfx-script");
        std::fs::write(
            &h,
            "#!/bin/sh\ncat >/dev/null\necho '{\"type\":\"completed\",\"job_id\":\"j1\",\"code\":0}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (r, ended, _) = collect(&Path::new(&name).join("cfx-script")).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(r, ExecutionResult::Completed { code: 0 }), "{r:?}");
        assert!(ended);
    }

    #[tokio::test]
    async fn the_job_names_the_protocol_it_speaks() {
        // The helper refuses a job from another protocol, so every job has to say which
        // one it speaks.
        let h = fake_helper(
            "protocol",
            r#"cat >"$(dirname "$0")/job.json"
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let (r, _, _) = collect(&h).await;
        assert!(matches!(r, ExecutionResult::Completed { code: 0 }), "{r:?}");
        let job: serde_json::Value =
            serde_json::from_slice(&std::fs::read(h.with_file_name("job.json")).unwrap()).unwrap();
        assert_eq!(job["protocol"], PROTOCOL_VERSION, "{job}");
    }

    #[tokio::test]
    async fn a_script_that_failed_is_an_error_the_helper_already_ended() {
        let h = fake_helper(
            "fail",
            r#"cat >/dev/null
echo '{"type":"log","job_id":"j1","message":"Script error: boom"}'
echo '{"type":"completed","job_id":"j1","code":1}'
exit 1"#,
        );
        let (r, ended, seen) = collect(&h).await;
        assert!(matches!(r, ExecutionResult::Error { .. }), "{r:?}");
        assert!(
            ended,
            "the helper sent completed, so the caller must not send another"
        );
        assert_eq!(seen.last().unwrap()["code"], 1);
    }

    #[tokio::test]
    async fn a_helper_that_dies_without_completed_leaves_the_caller_to_end_the_job() {
        let h = fake_helper("dies", "cat >/dev/null\necho 'something broke' >&2\nexit 3");
        let (r, ended, seen) = collect(&h).await;
        assert!(!ended);
        assert!(seen.is_empty());
        match r {
            ExecutionResult::Error { message } => {
                assert!(message.contains("before the script finished"), "{message}");
                assert!(message.contains("something broke"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_missing_libpython_is_named_as_such() {
        let h = fake_helper(
            "nopython",
            "cat >/dev/null\necho 'cfx-script: error while loading shared libraries: libpython3.11.so.1.0: cannot open shared object file' >&2\nexit 127",
        );
        let (r, ended, _) = collect(&h).await;
        assert!(!ended);
        match r {
            ExecutionResult::Error { message } => {
                assert!(message.contains("libpython3.11"), "{message}");
                assert!(message.contains("update --force"), "{message}");
                assert!(
                    message.contains("Nothing else in Crossfyre needs Python"),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_missing_helper_says_it_is_not_installed() {
        let gone = std::env::temp_dir().join("cfx-helper-that-is-not-there/cfx-script");
        let (r, ended, _) = collect(&gone).await;
        assert!(!ended);
        match r {
            ExecutionResult::Error { message } => {
                assert!(message.contains("not installed"), "{message}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_stderr_line_that_is_not_utf8_does_not_stop_the_reader() {
        // A tool's Latin-1 output, such as a server header that curl -v echoes. The
        // reader used to stop at that line and close the pipe, so the helper's next
        // write to stderr failed and the script died of it.
        let h = fake_helper(
            "latin1-stderr",
            r#"cat >/dev/null
printf 'Server: caf\351\n' >&2
sleep 0.2
echo 'progress: 50%' >&2
echo '{"type":"result","job_id":"j1","data":{"n":2}}'
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let (r, ended, seen) = collect(&h).await;
        assert!(matches!(r, ExecutionResult::Completed { code: 0 }), "{r:?}");
        assert!(ended);
        let types: Vec<&str> = seen.iter().map(|m| m["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["result", "completed"]);
    }

    #[tokio::test]
    async fn a_stdout_line_that_is_not_utf8_is_a_stray_line_and_reading_goes_on() {
        let h = fake_helper(
            "latin1-stdout",
            r#"cat >/dev/null
printf 'title: caf\351\n'
echo '{"type":"result","job_id":"j1","data":{"n":2}}'
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let (r, ended, seen) = collect(&h).await;
        assert!(matches!(r, ExecutionResult::Completed { code: 0 }), "{r:?}");
        assert!(ended);
        let types: Vec<&str> = seen.iter().map(|m| m["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["log", "result", "completed"]);
        let stray = seen[0]["message"].as_str().unwrap();
        assert!(stray.contains("title: caf\u{fffd}"), "{stray}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_toolchain_dir_that_is_not_utf8_reaches_the_helper_unchanged() {
        // A home directory need not be UTF-8. Building the job JSON with such a path in
        // it panicked, and the job task died before it published anything.
        use std::os::unix::ffi::OsStrExt;
        let dir = Path::new(std::ffi::OsStr::from_bytes(
            b"/home/jos\xe9/.config/crossfyre",
        ));
        let h = fake_helper(
            "nonutf8-dir",
            r#"cat >/dev/null
want=$(printf '/home/jos\351/.config/crossfyre')
[ "$CFX_SCRIPT_TOOLCHAIN_DIR" = "$want" ] && got=yes || got=no
echo "{\"type\":\"log\",\"job_id\":\"j1\",\"message\":\"$got\"}"
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let (r, ended, seen) = collect_with(&h, Some(dir)).await;
        assert!(matches!(r, ExecutionResult::Completed { code: 0 }), "{r:?}");
        assert!(ended);
        assert_eq!(
            seen[0]["message"], "yes",
            "the helper did not get the directory: {seen:?}"
        );
    }

    /// Stop the background process a fake helper left, whose pid it wrote beside itself.
    fn stop_holder(helper: &Path) {
        if let Ok(pid) = std::fs::read_to_string(helper.with_file_name("holder.pid")) {
            let _ = std::process::Command::new("kill").arg(pid.trim()).status();
        }
    }

    #[tokio::test]
    async fn a_process_left_running_on_the_helpers_stderr_does_not_hold_up_the_job() {
        // A script's tool started in the background inherits the helper's stderr, and
        // holds the pipe open for as long as it runs. The caller read that pipe to EOF
        // after the helper exited, so the job waited for the tool.
        let h = fake_helper(
            "holder-ok",
            r#"cat >/dev/null
sleep 20 >/dev/null &
echo $! >"$(dirname "$0")/holder.pid"
echo '{"type":"result","job_id":"j1","data":{"n":1}}'
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let started = std::time::Instant::now();
        let (r, ended, seen) = collect(&h).await;
        let took = started.elapsed();
        stop_holder(&h);
        assert!(matches!(r, ExecutionResult::Completed { code: 0 }), "{r:?}");
        assert!(ended);
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(took < std::time::Duration::from_secs(10), "took {took:?}");
    }

    #[tokio::test]
    async fn a_helper_that_dies_with_a_process_on_its_stderr_still_says_why() {
        // The same, for a helper that never sent `completed`: what it wrote before it
        // exited still explains the failure.
        let h = fake_helper(
            "holder-dies",
            r#"cat >/dev/null
echo 'something broke' >&2
sleep 20 >/dev/null &
echo $! >"$(dirname "$0")/holder.pid"
exit 3"#,
        );
        let started = std::time::Instant::now();
        let (r, ended, _) = collect(&h).await;
        let took = started.elapsed();
        stop_holder(&h);
        assert!(!ended);
        match r {
            ExecutionResult::Error { message } => {
                assert!(message.contains("something broke"), "{message}")
            }
            other => panic!("{other:?}"),
        }
        assert!(took < std::time::Duration::from_secs(10), "took {took:?}");
    }

    #[tokio::test]
    async fn stray_stdout_is_reported_as_a_log_line_not_dropped() {
        let h = fake_helper(
            "stray",
            r#"cat >/dev/null
echo 'not json'
echo '{"type":"completed","job_id":"j1","code":0}'"#,
        );
        let (_, _, seen) = collect(&h).await;
        assert_eq!(seen[0]["type"], "log");
        assert!(seen[0]["message"].as_str().unwrap().contains("not json"));
    }
}
