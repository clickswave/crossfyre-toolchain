//! The headless tier of ambulo's crawler: run the application, and record what it
//! actually asks for.
//!
//! Everything else in that crawler reads files the server hands over. That
//! reaches a great deal - `spa` recovers source maps, lazily-loaded chunks and
//! route tables without a browser - but it cannot reach two things, and they are
//! the two that matter most on a modern application:
//!
//!   * **A URL assembled from a value fetched at runtime.** `${base}/${tenant}/users`
//!     where `base` and `tenant` arrive in a config response. No amount of
//!     reading the bundle produces that string, because it does not exist until
//!     the application is running.
//!   * **The DOM the application builds.** A client-rendered page's links are not
//!     in the HTML the server sent; they are created by script after it loads.
//!
//! So this tier drives a real browser and records every request the page makes.
//!
//! # What it deliberately does not do
//!
//! It does not click anything.
//!
//! That is a safety decision, not a gap in the implementation. A crawler that
//! clicks whatever it finds will eventually click "Delete account", "Cancel
//! subscription" or "Send invitation", on somebody's live application, with a
//! session that is authorised to do it. Discovering one more endpoint is not
//! worth destroying a customer's data, and there is no reliable way to tell a
//! destructive control from a safe one by looking at it.
//!
//! Instead it NAVIGATES: to the seed, and to each client-side route that `spa`
//! recovered from the router config. That reaches the lazily-loaded sections of
//! an application - the admin area, the reports section - and records the API
//! calls each one makes on load, without ever pressing a button.
//!
//! # Where it may go
//!
//! Only where the crawl may go. A browser follows a redirect wherever it points
//! and lets a page's script send it anywhere, so a target could otherwise steer
//! it onto a host the operator never listed, including the node's own network.
//! Every document request is held until the caller's gate answers for it, and
//! one the gate refuses is never sent. What the browser read is filed under the
//! page it ended on, not the address it was sent to.
//!
//! # Why the browser is optional and stays optional
//!
//! A node without Chrome must keep working exactly as before. The tier is off
//! unless asked for, and when asked for on a machine with no browser it says so
//! and the crawl continues, because "the deep tier could not run" and "the deep
//! tier found nothing" are different results and a scan that confuses them is
//! lying about its coverage.

use serde_json::{Value, json};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

/// How long to wait for the browser to say it is listening.
///
/// 20s is right on a workstation: long enough for a cold start, short enough
/// that a browser which is never going to answer fails fast. It is marginal on
/// a loaded CI runner, where the same commit launched inside the budget on one
/// run and took longer than 20s on another running concurrently, which reads as
/// a detection regression rather than as a slow machine.
///
/// `CFX_BROWSER_LAUNCH_TIMEOUT_SECS` raises it where that is the known cost,
/// rather than making every user wait longer for a browser that is broken.
const LAUNCH_TIMEOUT_DEFAULT_SECS: u64 = 20;

fn launch_timeout() -> Duration {
    std::env::var("CFX_BROWSER_LAUNCH_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(LAUNCH_TIMEOUT_DEFAULT_SECS))
}
/// How long one navigation may take before it is abandoned.
pub const NAV_TIMEOUT: Duration = Duration::from_secs(20);
/// After load fires, how long to keep recording. An SPA's first data fetches
/// almost always land after the load event, so stopping there would miss the
/// very requests this tier exists to capture.
pub const SETTLE: Duration = Duration::from_secs(3);

/// Executables to try, in order, when the caller did not name one.
///
/// Chromium before Chrome deliberately: a machine with both is usually a
/// developer machine, and the packaged Chromium is the one that is safe to run
/// with a throwaway profile.
const CANDIDATES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "chrome",
    "msedge",
];

/// Find a browser to drive: `CFX_BROWSER` if set, else the first candidate on PATH.
pub fn find_browser() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("CFX_BROWSER") {
        let p = PathBuf::from(p);
        return p.is_file().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    for name in CANDIDATES {
        for dir in std::env::split_paths(&path) {
            let c = dir.join(name);
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}

/// How the browser is driven.
///
/// On Unix, a pipe on the browser's fds 3 and 4 that only this process holds. A
/// DevTools port, even one on loopback, can be attached to by any account on the
/// machine, and whoever attaches drives a browser that runs as the operator, local
/// files included.
#[cfg(unix)]
const DEBUGGING: &str = "--remote-debugging-pipe";
/// Elsewhere, a port. Port 0: the OS picks, and the browser prints what it picked.
/// A fixed port races every other crawl on the machine.
#[cfg(not(unix))]
const DEBUGGING: &str = "--remote-debugging-port=0";

/// The flags the browser is launched with.
///
/// Split out and tested because each one is here for a reason and a future edit
/// that drops the wrong one turns a crawl into a data leak or a sandbox escape.
///
/// `pins` are names the caller has already decided the addresses of. The browser
/// dials each at its pin, keeping the URL's port as the scan's own client does,
/// instead of looking the name up again and being answered with somewhere else.
pub fn launch_args(profile: &str, no_sandbox: bool, pins: &[(String, SocketAddr)]) -> Vec<String> {
    let mut a: Vec<String> = vec![
        DEBUGGING.into(),
        "--headless=new".into(),
        // A throwaway profile per run. Without this the browser reuses the
        // operator's real profile, with their cookies and their logged-in
        // sessions, and points them at the target.
        format!("--user-data-dir={profile}"),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        // Everything below is the browser phoning home. A scanner that leaks the
        // target's hostnames to a telemetry endpoint is its own finding.
        "--disable-background-networking".into(),
        "--disable-sync".into(),
        "--disable-component-update".into(),
        "--disable-domain-reliability".into(),
        "--disable-client-side-phishing-detection".into(),
        "--safebrowsing-disable-auto-update".into(),
        "--metrics-recording-only".into(),
        "--disable-breakpad".into(),
        // Deterministic viewport, so a responsive app renders one way.
        "--window-size=1280,900".into(),
        "--disable-gpu".into(),
        "--hide-scrollbars".into(),
        "--mute-audio".into(),
    ];
    if no_sandbox {
        // Only when the caller asks. Containers frequently cannot give the
        // browser the namespaces it needs, and this is the documented way out,
        // but it removes the isolation between the page's renderer and the host.
        // It is a downgrade and is named as one.
        a.push("--no-sandbox".into());
    }
    let rules: Vec<String> = pins
        .iter()
        .filter(|(name, _)| is_plain_name(name))
        .map(|(name, at)| match at.ip() {
            IpAddr::V4(ip) => format!("MAP {} {ip}", name.to_ascii_lowercase()),
            IpAddr::V6(ip) => format!("MAP {} [{ip}]", name.to_ascii_lowercase()),
        })
        .collect();
    if !rules.is_empty() {
        a.push(format!("--host-resolver-rules={}", rules.join(",")));
    }
    a
}

/// A host name the browser's resolver rules can carry as it is: letters, digits,
/// dots, hyphens and underscores. Anything else, a comma or a `*` above all, would
/// change what the rule says, so such a pin is not passed on.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// The preferences the throwaway profile starts with.
///
/// Network prediction off. With it on, the browser opens connections to a host
/// before it has decided to load anything there: to where a page's script is
/// about to navigate, or to a link it expects to be followed. The gate in
/// [`visit`] answers for every document request, but a preconnect is not a
/// request and never reaches it.
pub const PROFILE_PREFERENCES: &str = r#"{"net":{"network_prediction_options":2}}"#;

/// Create the throwaway profile with [`PROFILE_PREFERENCES`] in place.
///
/// The profile comes to hold the session the browser is handed and every cookie a
/// target sets, so on Unix it is readable by its owner alone. It is created new, and a
/// directory that is already at the path, which another account could have made, is
/// an error rather than a profile.
fn write_profile(profile: &std::path::Path) -> std::io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut dir = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    dir.create(profile)?;
    let default = profile.join("Default");
    dir.create(&default)?;
    std::fs::write(default.join("Preferences"), PROFILE_PREFERENCES)
}

/// The websocket endpoint out of the line Chrome prints on stderr.
#[cfg(not(unix))]
pub fn parse_ws_url(line: &str) -> Option<String> {
    let i = line.find("ws://")?;
    Some(line[i..].trim().to_string())
}

/// A launched browser and its throwaway profile.
pub struct Browser {
    child: Child,
    profile: PathBuf,
}

/// The note for a browser that died before it could be driven.
const EXITED_EARLY: &str = "the browser exited before it was ready. On a container this \
     usually means it needs --no-sandbox; set CFX_BROWSER_NO_SANDBOX=1 to allow that, \
     knowing it removes renderer isolation.";

/// Whether the browser may be started without its sandbox: `CFX_BROWSER_NO_SANDBOX=1`,
/// as a container whose sandbox does not start needs.
pub fn no_sandbox() -> bool {
    sandbox_turned_off(std::env::var("CFX_BROWSER_NO_SANDBOX").ok().as_deref())
}

/// Only `1` turns the sandbox off. A variable that is merely set, to `0`, `false` or
/// nothing, reads as someone meaning to keep it.
fn sandbox_turned_off(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim() == "1")
}

impl Browser {
    /// Start a browser and connect to it. `pins` are the names it dials at an address
    /// the caller chose; see [`launch_args`].
    pub async fn launch(
        exe: &PathBuf,
        no_sandbox: bool,
        pins: &[(String, SocketAddr)],
    ) -> Result<(Self, Cdp), String> {
        let profile = std::env::temp_dir().join(format!("cfx-browser-{}", uuid::Uuid::new_v4()));
        write_profile(&profile).map_err(|e| format!("profile dir: {e}"))?;
        let args = launch_args(&profile.to_string_lossy(), no_sandbox, pins);
        let mut cmd = Command::new(exe);
        cmd.args(&args)
            .arg("about:blank")
            .stdout(Stdio::null())
            .kill_on_drop(true);
        match start(cmd, exe).await {
            Ok((child, mut cdp)) => {
                cdp.pinned = pins
                    .iter()
                    .filter(|(name, _)| is_plain_name(name))
                    .map(|(name, _)| name.to_ascii_lowercase())
                    .collect();
                Ok((Browser { child, profile }, cdp))
            }
            Err(e) => {
                // kill_on_drop has ended the process; the profile is ours to remove.
                let _ = std::fs::remove_dir_all(&profile);
                Err(e)
            }
        }
    }

    pub async fn shutdown(mut self) {
        let _ = self.child.kill().await;
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

/// Spawn the browser with a DevTools pipe and wait until it answers on it.
#[cfg(unix)]
async fn start(mut cmd: Command, exe: &std::path::Path) -> Result<(Child, Cdp), String> {
    use std::os::fd::{AsRawFd, OwnedFd};
    let pipe_err = |e: std::io::Error| format!("devtools pipe: {e}");
    // Both ends are close-on-exec, so nothing but the two the browser is given
    // below reaches it, or any other process this one starts.
    let (commands_r, commands_w) = std::io::pipe().map_err(pipe_err)?;
    let (replies_r, replies_w) = std::io::pipe().map_err(pipe_err)?;
    let (child_in, child_out) = (commands_r.as_raw_fd(), replies_w.as_raw_fd());
    cmd.stderr(Stdio::null());
    // SAFETY: only fcntl and dup2 run between fork and exec, and both are
    // async-signal-safe. The copies to 10 and up come first so that neither dup2
    // can overwrite the other's source; dup2 clears close-on-exec on 3 and 4.
    unsafe {
        cmd.pre_exec(move || {
            let a = libc::fcntl(child_in, libc::F_DUPFD_CLOEXEC, 10);
            let b = libc::fcntl(child_out, libc::F_DUPFD_CLOEXEC, 10);
            if a < 0 || b < 0 || libc::dup2(a, 3) < 0 || libc::dup2(b, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", exe.display()))?;
    // The browser holds its own ends now. Closing ours is what makes its exit read
    // as the end of the pipe.
    drop(commands_r);
    drop(replies_w);
    let tx = tokio::net::unix::pipe::Sender::from_owned_fd(OwnedFd::from(commands_w))
        .map_err(pipe_err)?;
    let rx = tokio::net::unix::pipe::Receiver::from_owned_fd(OwnedFd::from(replies_r))
        .map_err(pipe_err)?;
    let mut cdp = Cdp::new(Wire::Pipe {
        tx,
        rx: BufReader::new(rx),
        partial: Vec::new(),
    });
    match cdp
        .call("Browser.getVersion", json!({}), None, launch_timeout())
        .await
    {
        Ok(_) => Ok((child, cdp)),
        Err(e) => {
            // A browser that died has closed the pipe, possibly a moment before
            // its exit can be collected.
            let exited = tokio::time::timeout(Duration::from_secs(2), child.wait())
                .await
                .is_ok();
            let _ = child.kill().await;
            if exited {
                Err(EXITED_EARLY.into())
            } else {
                Err(format!(
                    "the browser never answered on its DevTools pipe ({e})"
                ))
            }
        }
    }
}

/// Spawn the browser on a port the OS picks, read the endpoint off its stderr and
/// connect to it.
#[cfg(not(unix))]
async fn start(mut cmd: Command, exe: &std::path::Path) -> Result<(Child, Cdp), String> {
    let mut child = cmd
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", exe.display()))?;

    let stderr = child.stderr.take().ok_or("no stderr from the browser")?;
    let mut lines = BufReader::new(stderr).lines();
    let deadline = tokio::time::Instant::now() + launch_timeout();
    let ws_url = loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = child.kill().await;
            return Err("the browser never reported a debugging endpoint".into());
        }
        match tokio::time::timeout(remaining, lines.next_line()).await {
            Ok(Ok(Some(l))) => {
                if let Some(u) = parse_ws_url(&l) {
                    break u;
                }
            }
            // Stream ended, or an error: the browser died on startup.
            Ok(Ok(None)) | Ok(Err(_)) => {
                let _ = child.kill().await;
                return Err(EXITED_EARLY.into());
            }
            Err(_) => continue,
        }
    };
    match Cdp::connect(&ws_url).await {
        Ok(cdp) => Ok((child, cdp)),
        Err(e) => {
            let _ = child.kill().await;
            Err(e)
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        // kill_on_drop handles the process; the profile is ours to remove.
        let _ = std::fs::remove_dir_all(&self.profile);
    }
}

/// What one navigation produced.
#[derive(Debug, Default)]
pub struct Visit {
    /// Every request the page made, as (method, url). This is the point of the
    /// whole module.
    pub requests: Vec<(String, String)>,
    /// The DOM after script has built it.
    pub dom: String,
    /// Where the page ended up, which is not the address it was sent to when the
    /// server redirected it. The DOM's relative links mean this page, so they are
    /// resolved against this and not against the address asked for. `None` when
    /// the navigation failed or the address could not be read.
    pub final_url: Option<String>,
    /// Documents the gate refused to load: a redirect, a script navigation or a
    /// frame that would have taken the browser somewhere it may not go.
    pub refused: Vec<String>,
}

/// Decides whether the browser may load a document from a URL. Asked about the
/// page the visit starts on, every redirect hop after it, any navigation the
/// page's own script starts, and every frame.
pub type Gate = std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Whether a request a page makes itself is failed whatever the scope says: one that
/// is not http or https, or names an internal address or `localhost` outright. A page's
/// own data and blob URLs never leave the browser, so they are let be.
fn refused_outright(url: &str) -> bool {
    let Ok(u) = transport::Url::parse(url) else {
        return true;
    };
    match u.scheme() {
        "data" | "blob" => false,
        "http" | "https" => u.host_str().is_none_or(transport::guard::is_internal_host),
        _ => true,
    }
}

/// Is this a request worth recording?
///
/// Data and blob URLs are the page talking to itself, and the browser's own
/// extension scheme is not the application.
pub fn worth_recording(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

// ---------------------------------------------------------------------------
// The Chrome DevTools Protocol, as much of it as this needs
// ---------------------------------------------------------------------------

#[cfg(not(unix))]
use futures_util::{SinkExt, StreamExt};
#[cfg(not(unix))]
use tokio_tungstenite::tungstenite::Message;

/// What a DevTools connection runs over.
enum Wire {
    /// A websocket to the port the browser picked.
    #[cfg(not(unix))]
    Socket(tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>),
    /// The browser's fds 3 and 4: one JSON message per NUL-terminated chunk.
    #[cfg(unix)]
    Pipe {
        tx: tokio::net::unix::pipe::Sender,
        rx: BufReader<tokio::net::unix::pipe::Receiver>,
        /// A message read in part when a wait timed out, kept for the next read.
        partial: Vec<u8>,
    },
}

impl Wire {
    async fn send(&mut self, text: String) -> Result<(), String> {
        match self {
            #[cfg(not(unix))]
            Wire::Socket(ws) => ws
                .send(Message::Text(text))
                .await
                .map_err(|e| e.to_string()),
            #[cfg(unix)]
            Wire::Pipe { tx, .. } => {
                use tokio::io::AsyncWriteExt;
                let mut bytes = text.into_bytes();
                bytes.push(0);
                tx.write_all(&bytes).await.map_err(|e| e.to_string())
            }
        }
    }

    /// The next text message, or `None` once the browser has gone. Safe to drop
    /// part way, as a timeout does: nothing read so far is lost.
    async fn recv(&mut self) -> Option<String> {
        match self {
            #[cfg(not(unix))]
            Wire::Socket(ws) => loop {
                match ws.next().await? {
                    Ok(Message::Text(t)) => return Some(t),
                    Ok(_) => continue,
                    Err(_) => return None,
                }
            },
            #[cfg(unix)]
            Wire::Pipe { rx, partial, .. } => loop {
                rx.read_until(0, partial).await.ok()?;
                if partial.pop() != Some(0) {
                    // End of the pipe, with or without half a message before it.
                    return None;
                }
                if let Ok(m) = String::from_utf8(std::mem::take(partial)) {
                    return Some(m);
                }
            },
        }
    }
}

/// A DevTools connection: send commands, receive replies and events on one
/// channel, matched by id.
pub struct Cdp {
    wire: Wire,
    next_id: u64,
    /// Events that arrived while waiting for a command reply. Kept rather than
    /// dropped: the requests this tier exists to record arrive exactly while a
    /// navigation command is in flight, so discarding them would throw away the
    /// answer.
    pending: Vec<Value>,
    /// While a visit runs, what decides each paused document request. A paused
    /// request waits for an answer, so it is answered the moment it is read,
    /// whichever wait reads it.
    gate: Option<Gate>,
    /// Documents the gate refused during the current visit, and requests the page made
    /// itself that were failed.
    refused: Vec<String>,
    /// Whether a request is failed when its host's name resolves to an internal
    /// address, during the current visit.
    block_internal: bool,
    /// Names the browser was launched to dial at a pin, which are not looked up.
    pinned: HashSet<String>,
    /// What each name a page asked for resolved to, internal or not, in this visit.
    resolved: std::collections::HashMap<String, bool>,
    /// See [`Cdp::sign_in`].
    login: Option<transport::Url>,
    /// The requests of the current visit whose challenge the login was given to.
    signed: HashSet<String>,
}

impl Cdp {
    fn new(wire: Wire) -> Self {
        Cdp {
            wire,
            next_id: 1,
            pending: Vec::new(),
            gate: None,
            refused: Vec::new(),
            block_internal: false,
            pinned: std::collections::HashSet::new(),
            resolved: std::collections::HashMap::new(),
            login: None,
            signed: HashSet::new(),
        }
    }

    /// Give the user and password of `login` to every page of its origin that asks for
    /// them, in the visits after this, and of the https one when it is on http. A page opened at an address that has them reads
    /// them back in its own links, and its scripts' requests fail.
    pub fn sign_in(&mut self, login: transport::Url) {
        self.login = Some(login);
    }

    /// Answer a server's challenge for a user and password if `v` is one: with the login,
    /// when a page [`Cdp::sign_in`] names asks, and once for a request, as a login refused is asked
    /// for again without end. Any other gets none, and the page is what came with the
    /// challenge. Returns whether `v` was a challenge.
    async fn answer_challenge(&mut self, v: &Value) -> bool {
        if v.get("method").and_then(|m| m.as_str()) != Some("Fetch.authRequired") {
            return false;
        }
        let Some(request_id) = v.pointer("/params/requestId").and_then(|x| x.as_str()) else {
            return true;
        };
        let asking = v
            .pointer("/params/authChallenge/origin")
            .and_then(|x| x.as_str())
            .and_then(|o| transport::Url::parse(o).ok());
        let plain = |s: &str| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .into_owned()
        };
        let answer = match (&self.login, asking) {
            (Some(login), Some(asking))
                if transport::keeps_origin(login, &asking)
                    && self.signed.insert(request_id.to_string()) =>
            {
                json!({
                    "response": "ProvideCredentials",
                    "username": plain(login.username()),
                    "password": plain(login.password().unwrap_or_default()),
                })
            }
            _ => json!({"response": "CancelAuth"}),
        };
        let params = json!({"requestId": request_id, "authChallengeResponse": answer});
        self.answer(v, "Fetch.continueWithAuth", params).await;
        true
    }

    /// Send the answer to the event `v`, without waiting for its reply. Nothing is waiting
    /// on that id, so the reply is read and dropped like any other stray.
    async fn answer(&mut self, v: &Value, method: &str, params: Value) {
        let id = self.next_id;
        self.next_id += 1;
        let mut msg = json!({"id": id, "method": method, "params": params});
        if let Some(s) = v.get("sessionId") {
            msg["sessionId"] = s.clone();
        }
        let _ = self.wire.send(msg.to_string()).await;
    }

    /// Whether a request the page makes itself may go out of the scope: it is http or
    /// https to no internal address, and with `block_internal` its host's name does not
    /// resolve to one.
    async fn may_leave_scope(&mut self, url: &str) -> bool {
        !refused_outright(url) && self.may_dial(url).await
    }

    /// Whether `url`'s host may be dialled under the visit's `block_internal`: always
    /// without it, and with it, when the host is pinned, which is the caller's to have
    /// checked, or its name resolves to no internal address. A name that does not
    /// resolve is refused then too.
    ///
    /// The browser looks an unpinned name up again when it connects, so a name whose
    /// records change between the two lookups can still be answered with an internal
    /// address. Pinning the name is what closes that.
    async fn may_dial(&mut self, url: &str) -> bool {
        if !self.block_internal {
            return true;
        }
        let Some(host) = transport::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        else {
            return false;
        };
        if self.pinned.contains(&host) {
            return true;
        }
        if let Some(internal) = self.resolved.get(&host) {
            return !internal;
        }
        let internal = match tokio::net::lookup_host((host.as_str(), 0)).await {
            Ok(addrs) => {
                let addrs: Vec<_> = addrs.collect();
                addrs.is_empty() || addrs.iter().any(|a| transport::guard::is_internal(&a.ip()))
            }
            Err(_) => true,
        };
        self.resolved.insert(host, internal);
        !internal
    }

    /// Answer a paused request if `v` is one: let it through or fail it. A document goes
    /// only where the gate says. Anything else the page asks for goes where the gate says
    /// too, or out of the scope when [`Cdp::may_leave_scope`] lets it: a site's own CDN
    /// loads, an internal address does not. With `block_internal`, what the gate allows
    /// is held to [`Cdp::may_dial`] as well. Returns whether `v` was a paused request.
    async fn answer_paused(&mut self, v: &Value) -> bool {
        if v.get("method").and_then(|m| m.as_str()) != Some("Fetch.requestPaused") {
            return false;
        }
        let Some(request_id) = v.pointer("/params/requestId").and_then(|x| x.as_str()) else {
            return true;
        };
        let url = v
            .pointer("/params/request/url")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        // No gate means nothing was asked to be stopped.
        let in_scope = self.gate.as_ref().is_none_or(|g| g(url));
        let document =
            v.pointer("/params/resourceType").and_then(|x| x.as_str()) == Some("Document");
        let url = url.to_string();
        let allowed = if in_scope {
            self.may_dial(&url).await
        } else {
            !document && self.may_leave_scope(&url).await
        };
        let url = url.as_str();
        let (method, params) = if allowed {
            ("Fetch.continueRequest", json!({"requestId": request_id}))
        } else {
            self.refused
                .push(url.split('#').next().unwrap_or(url).to_string());
            (
                "Fetch.failRequest",
                json!({"requestId": request_id, "errorReason": "BlockedByClient"}),
            )
        };
        self.answer(v, method, params).await;
        true
    }

    /// Connect to a DevTools endpoint on the loopback interface.
    ///
    /// A plain TCP stream rather than the crate's `connect_async`, for two
    /// reasons. It keeps TLS out of the dependency tree, which a localhost
    /// protocol has no use for. And it means the address is resolved HERE,
    /// where it can be refused: a DevTools endpoint is total control over a
    /// browser, and nothing should ever drive one across a network.
    #[cfg(not(unix))]
    pub async fn connect(ws_url: &str) -> Result<Self, String> {
        let addr = ws_authority(ws_url).ok_or("devtools: unparseable endpoint")?;
        let sock: std::net::SocketAddr = addr
            .parse()
            .map_err(|_| format!("devtools: {addr} is not a literal address"))?;
        if !sock.ip().is_loopback() {
            return Err(format!(
                "refusing to drive a browser at {sock}: a DevTools endpoint is total control over \
                 a browser and is only ever driven on loopback"
            ));
        }
        let stream = tokio::net::TcpStream::connect(sock)
            .await
            .map_err(|e| format!("devtools connect: {e}"))?;
        let (ws, _) = tokio_tungstenite::client_async(ws_url, stream)
            .await
            .map_err(|e| format!("devtools handshake: {e}"))?;
        Ok(Cdp::new(Wire::Socket(ws)))
    }

    /// Send one command and wait for its reply, buffering any events that
    /// arrive first.
    pub async fn call(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let mut msg = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        self.wire
            .send(msg.to_string())
            .await
            .map_err(|e| format!("devtools send {method}: {e}"))?;

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(format!("devtools {method}: no reply"));
            }
            let t = match tokio::time::timeout(left, self.wire.recv()).await {
                Ok(Some(t)) => t,
                Ok(None) => return Err(format!("devtools {method}: connection ended")),
                Err(_) => return Err(format!("devtools {method}: no reply")),
            };
            let Ok(v) = serde_json::from_str::<Value>(&t) else {
                continue;
            };
            if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                if let Some(e) = v.get("error") {
                    return Err(format!("devtools {method}: {e}"));
                }
                return Ok(v.get("result").cloned().unwrap_or(json!({})));
            }
            if self.answer_paused(&v).await || self.answer_challenge(&v).await {
                continue;
            }
            if v.get("method").is_some() {
                self.pending.push(v);
            }
        }
    }

    /// Read events until `until` elapses, or until one of them is
    /// `Page.loadEventFired` and `settle` has passed since.
    ///
    /// Load is not the finish line: an SPA's first data fetches land after it,
    /// which is why there is a settle period rather than a stop.
    pub async fn pump(&mut self, until: Duration, settle: Duration) -> Vec<Value> {
        let mut out = std::mem::take(&mut self.pending);
        let hard = tokio::time::Instant::now() + until;
        let mut soft: Option<tokio::time::Instant> = out
            .iter()
            .any(|e| e.get("method").and_then(|m| m.as_str()) == Some("Page.loadEventFired"))
            .then(|| tokio::time::Instant::now() + settle);
        loop {
            let now = tokio::time::Instant::now();
            if now >= hard {
                break;
            }
            let left = match soft {
                Some(s) if s <= now => break,
                Some(s) => (s - now).min(hard - now),
                None => hard - now,
            };
            let t = match tokio::time::timeout(left, self.wire.recv()).await {
                Ok(Some(t)) => t,
                // The browser has gone; nothing more is coming.
                Ok(None) => break,
                // A timeout here is the normal quiet end of a page.
                Err(_) if soft.is_some() => break,
                Err(_) => continue,
            };
            let Ok(v) = serde_json::from_str::<Value>(&t) else {
                continue;
            };
            if self.answer_paused(&v).await || self.answer_challenge(&v).await {
                continue;
            }
            if v.get("method").and_then(|x| x.as_str()) == Some("Page.loadEventFired") {
                soft = Some(tokio::time::Instant::now() + settle);
            }
            if v.get("method").is_some() {
                out.push(v);
            }
        }
        out
    }
}

/// `host:port` out of a `ws://host:port/path` endpoint.
#[cfg(not(unix))]
pub fn ws_authority(ws_url: &str) -> Option<String> {
    let rest = ws_url.strip_prefix("ws://")?;
    let authority = rest.split('/').next()?;
    (!authority.is_empty()).then(|| authority.to_string())
}

/// Every (method, url) a batch of CDP events says the page requested.
pub fn requests_from(events: &[Value]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen = HashSet::new();
    for e in events {
        if e.get("method").and_then(|m| m.as_str()) != Some("Network.requestWillBeSent") {
            continue;
        }
        let r = match e.pointer("/params/request") {
            Some(r) => r,
            None => continue,
        };
        let url = r.get("url").and_then(|u| u.as_str()).unwrap_or("");
        if !worth_recording(url) {
            continue;
        }
        let method = r
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("GET")
            .to_uppercase();
        // A URL fragment is a client-side concern and never reaches the server.
        let url = url.split('#').next().unwrap_or(url).to_string();
        if seen.insert((method.clone(), url.clone())) {
            out.push((method, url));
        }
    }
    out
}

/// Open a page, drive it to `url`, and record what it asks for.
///
/// A fresh target per navigation, deliberately: a single-page application that
/// keeps state between routes would otherwise skip the data fetches on the
/// second visit, and those fetches are the entire point.
///
/// Every document the page would load, `url` itself, each redirect hop and any
/// frame or script navigation, is held until `gate` answers for it, and one it
/// refuses is never requested. Everything else the page asks for itself, its
/// scripts, images and data, goes where `gate` allows, or out of it over http or
/// https to an address that is not internal, as a browser loading the site would
/// load its CDNs; with `block_internal`, a name that resolves to an internal address
/// is refused as well, in the scope or out of it, unless the browser was launched
/// with a pin for it. All of it is recorded, and what was refused is listed.
pub async fn visit(
    cdp: &mut Cdp,
    url: &str,
    gate: Gate,
    block_internal: bool,
) -> Result<Visit, String> {
    cdp.gate = Some(gate);
    cdp.block_internal = block_internal;
    cdp.resolved.clear();
    cdp.refused.clear();
    cdp.signed.clear();
    let out = visit_gated(cdp, url).await;
    cdp.gate = None;
    let refused = std::mem::take(&mut cdp.refused);
    out.map(|mut v| {
        v.refused = refused;
        v
    })
}

async fn visit_gated(cdp: &mut Cdp, url: &str) -> Result<Visit, String> {
    let t = cdp
        .call(
            "Target.createTarget",
            json!({"url": "about:blank"}),
            None,
            NAV_TIMEOUT,
        )
        .await?;
    let target_id = t
        .get("targetId")
        .and_then(|x| x.as_str())
        .ok_or("no targetId")?
        .to_string();

    let attach = cdp
        .call(
            "Target.attachToTarget",
            json!({"targetId": target_id, "flatten": true}),
            None,
            NAV_TIMEOUT,
        )
        .await?;
    let session = attach
        .get("sessionId")
        .and_then(|x| x.as_str())
        .ok_or("no sessionId")?
        .to_string();
    let s = Some(session.as_str());

    let _ = cdp.call("Network.enable", json!({}), s, NAV_TIMEOUT).await;
    let _ = cdp.call("Page.enable", json!({}), s, NAV_TIMEOUT).await;
    // Hold every request until it has been answered for. Without this the browser
    // follows a redirect wherever it points, and a page's own script, images and
    // frames reach whatever address it names, the node's own network included.
    let gated = cdp
        .call(
            "Fetch.enable",
            json!({
                "patterns": [{"urlPattern": "*", "requestStage": "Request"}],
                "handleAuthRequests": cdp.login.is_some(),
            }),
            s,
            NAV_TIMEOUT,
        )
        .await;
    let nav = match gated {
        Ok(_) => {
            cdp.call("Page.navigate", json!({"url": url}), s, NAV_TIMEOUT)
                .await
        }
        Err(e) => Err(e),
    };

    let mut visit = Visit::default();
    // A navigation the gate refused fails with an error page, which is not the
    // application and has nothing to record.
    let failed = nav.as_ref().map_or(true, |r| {
        r.get("errorText").is_some_and(|e| e.as_str() != Some(""))
    });
    if !failed {
        let events = cdp.pump(NAV_TIMEOUT, SETTLE).await;
        visit.requests = requests_from(&events);
        if let Ok(r) = cdp
            .call(
                "Runtime.evaluate",
                json!({"expression": "location.href", "returnByValue": true}),
                s,
                NAV_TIMEOUT,
            )
            .await
        {
            visit.final_url = r
                .pointer("/result/value")
                .and_then(|x| x.as_str())
                .map(str::to_string);
        }
        if let Ok(r) = cdp
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": "document.documentElement.outerHTML",
                    "returnByValue": true
                }),
                s,
                NAV_TIMEOUT,
            )
            .await
        {
            if let Some(v) = r.pointer("/result/value").and_then(|x| x.as_str()) {
                visit.dom = v.to_string();
            }
        }
    }

    let _ = cdp
        .call(
            "Target.closeTarget",
            json!({"targetId": target_id}),
            None,
            NAV_TIMEOUT,
        )
        .await;
    Ok(visit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(unix))]
    #[test]
    fn the_debugging_endpoint_is_read_off_the_startup_line() {
        let line = "DevTools listening on ws://127.0.0.1:41233/devtools/browser/9f2a-11ee";
        assert_eq!(
            parse_ws_url(line).as_deref(),
            Some("ws://127.0.0.1:41233/devtools/browser/9f2a-11ee")
        );
        assert_eq!(parse_ws_url("[0911/094500.1:INFO] starting"), None);
    }

    #[test]
    fn the_profile_is_never_the_operators_own() {
        let a = launch_args("/tmp/cfx-browser-abc", false, &[]);
        assert!(
            a.iter()
                .any(|f| f == "--user-data-dir=/tmp/cfx-browser-abc")
        );
        // Without this the browser opens the real profile, with the operator's
        // cookies, and points it at somebody else's application.
        assert!(a.iter().any(|f| f.starts_with("--user-data-dir=")));
    }

    #[test]
    fn the_profile_starts_with_network_prediction_off() {
        // 2 is "never". Without it the browser connects to where a page is
        // about to send it before the gate has been asked.
        let dir = std::env::temp_dir().join(format!("cfx-browser-prefs-{}", uuid::Uuid::new_v4()));
        write_profile(&dir).unwrap();
        let prefs: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("Default/Preferences")).unwrap(),
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            prefs.pointer("/net/network_prediction_options"),
            Some(&json!(2))
        );
    }

    #[test]
    fn the_browser_does_not_phone_home() {
        let a = launch_args("/tmp/p", false, &[]);
        for must in [
            "--disable-background-networking",
            "--disable-sync",
            "--disable-component-update",
            "--disable-domain-reliability",
            "--metrics-recording-only",
        ] {
            assert!(a.iter().any(|f| f == must), "missing {must}");
        }
    }

    #[test]
    fn the_sandbox_is_on_unless_it_is_asked_off() {
        assert!(
            !launch_args("/tmp/p", false, &[])
                .iter()
                .any(|f| f == "--no-sandbox")
        );
        assert!(
            launch_args("/tmp/p", true, &[])
                .iter()
                .any(|f| f == "--no-sandbox")
        );
    }

    #[test]
    fn a_pinned_name_is_mapped_to_its_address_and_nothing_else_is() {
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let a = launch_args(
            "/tmp/p",
            false,
            &[
                ("App.Example.test".into(), at("203.0.113.7:443")),
                ("v6.example.test".into(), at("[2001:db8::1]:8443")),
                ("x.test, MAP *".into(), at("127.0.0.1:80")),
                ("*".into(), at("127.0.0.1:80")),
            ],
        );
        let rules: Vec<&String> = a
            .iter()
            .filter(|f| f.starts_with("--host-resolver-rules="))
            .collect();
        assert_eq!(
            rules,
            [&"--host-resolver-rules=MAP app.example.test 203.0.113.7,\
                MAP v6.example.test [2001:db8::1]"
                .to_string()]
        );
        assert!(
            !launch_args("/tmp/p", false, &[])
                .iter()
                .any(|f| f.starts_with("--host-resolver-rules"))
        );
    }

    /// Only `1` turns the sandbox off. A value meant to say no, or left empty, keeps it.
    #[test]
    fn only_one_turns_the_sandbox_off() {
        assert!(sandbox_turned_off(Some("1")));
        assert!(sandbox_turned_off(Some(" 1 ")));
        for keeps in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("no"),
            Some("off"),
        ] {
            assert!(!sandbox_turned_off(keeps), "{keeps:?}");
        }
    }

    /// The profile holds the session the browser is given and every cookie a target
    /// sets, so no other account on the machine may read it, and a directory someone
    /// else made at that path first is not used.
    #[cfg(unix)]
    #[test]
    fn the_profile_is_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cfx-browser-mode-{}", uuid::Uuid::new_v4()));
        write_profile(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let again = write_profile(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode, 0o700, "{mode:o}");
        assert!(again.is_err(), "a directory already there was used");
    }

    #[cfg(not(unix))]
    #[test]
    fn the_port_is_chosen_by_the_os() {
        // A fixed port races every other crawl on the machine.
        assert!(
            launch_args("/tmp/p", false, &[])
                .iter()
                .any(|f| f == "--remote-debugging-port=0")
        );
    }

    // A DevTools port on loopback is open to every local account, and whoever
    // attaches drives a browser running as the operator. On Unix the browser
    // talks over a pipe only this process holds.
    #[cfg(unix)]
    #[test]
    fn on_unix_the_browser_opens_no_debugging_port() {
        let a = launch_args("/tmp/p", false, &[]);
        assert!(
            !a.iter().any(|f| f.starts_with("--remote-debugging-port")),
            "{a:?}"
        );
        assert!(a.iter().any(|f| f == "--remote-debugging-pipe"), "{a:?}");
    }

    // Against a real browser when one is installed. Chrome writes the port it
    // listens on to DevToolsActivePort in the profile, so the file existing means a
    // port was opened.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_real_browser_is_driven_without_a_port() {
        let Some(exe) = find_browser() else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        let (browser, mut cdp) = Browser::launch(&exe, no_sandbox(), &[])
            .await
            .expect("launch");
        let v = visit(
            &mut cdp,
            "data:text/html,<a href=/x>x</a>",
            std::sync::Arc::new(|_: &str| true),
            false,
        )
        .await;
        let port_file = browser.profile.join("DevToolsActivePort");
        let opened_a_port = port_file.exists();
        browser.shutdown().await;
        let v = v.expect("visit");
        assert!(v.dom.contains("href=\"/x\""), "{}", v.dom);
        assert!(!opened_a_port, "the browser listened on a DevTools port");
    }

    /// A listener on loopback that answers every request, and counts the connections
    /// that reach it.
    #[cfg(unix)]
    fn counting_listener() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { return };
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\
                      Access-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
                );
            }
        });
        (port, count)
    }

    /// A listener on loopback that answers every request with `page`.
    #[cfg(unix)]
    fn page_server(page: String) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { return };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{page}",
                        page.len()
                    )
                    .as_bytes(),
                );
            }
        });
        port
    }

    /// What a rendered page fetches itself, a script's fetch or an image, reaches no
    /// internal address outside the scope: it is failed before it is sent, and listed
    /// as refused. With the scope allowing them, the same page does reach them, so the
    /// listeners are seen to count a request.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_page_reaches_no_internal_address_outside_the_scope() {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(exe) = find_browser() else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        let (fetched_port, fetched) = counting_listener();
        let (image_port, imaged) = counting_listener();
        let page = format!(
            "<html><body><img src=\"http://127.0.0.1:{image_port}/pixel.png\">\
             <script>fetch('http://127.0.0.1:{fetched_port}/data').catch(() => {{}});</script>\
             </body></html>"
        );
        let page_url = format!("http://127.0.0.1:{}/", page_server(page));
        let origin = page_url.clone();
        let (browser, mut cdp) = Browser::launch(&exe, no_sandbox(), &[])
            .await
            .expect("launch");
        let scoped: Gate = std::sync::Arc::new(move |u: &str| u.starts_with(&origin));
        let guarded = visit(&mut cdp, &page_url, scoped, false).await;
        let after_guarded = (fetched.load(SeqCst), imaged.load(SeqCst));
        let open: Gate = std::sync::Arc::new(|_: &str| true);
        let opened = visit(&mut cdp, &page_url, open, false).await;
        let after_open = (fetched.load(SeqCst), imaged.load(SeqCst));
        browser.shutdown().await;
        let guarded = guarded.expect("the guarded visit");
        opened.expect("the open visit");
        assert_eq!(after_guarded, (0, 0), "refused: {:?}", guarded.refused);
        for port in [fetched_port, image_port] {
            let at = format!("127.0.0.1:{port}/");
            assert!(
                guarded.refused.iter().any(|u| u.contains(&at)),
                "{at} not refused: {:?}",
                guarded.refused
            );
        }
        assert!(
            after_open.0 > 0 && after_open.1 > 0,
            "the open page reached the listeners {after_open:?} times, so the test cannot \
             see a request"
        );
    }

    /// With `block_internal`, what the scope allows is held to it too: a name in scope
    /// that resolves to an internal address is not loaded, nor is what its page asks for.
    /// Without it, the same visit loads, so the listeners are seen to count a request.
    #[cfg(unix)]
    #[tokio::test]
    async fn block_internal_holds_the_scope_to_public_addresses_too() {
        use std::sync::atomic::Ordering::SeqCst;
        let Some(exe) = find_browser() else {
            eprintln!("no browser on PATH; skipped");
            return;
        };
        let (fetched_port, fetched) = counting_listener();
        let (page_port, paged) = counting_listener();
        let page_url = format!("http://localhost:{page_port}/");
        let data_url = format!("http://localhost:{fetched_port}/data");
        let (browser, mut cdp) = Browser::launch(&exe, no_sandbox(), &[])
            .await
            .expect("launch");
        let all: Gate = std::sync::Arc::new(|_: &str| true);
        let guarded = visit(&mut cdp, &page_url, all.clone(), true).await;
        let fetched_guarded = visit(&mut cdp, &data_url, all.clone(), true).await;
        let literal = format!("http://127.0.0.1:{page_port}/");
        let literal_guarded = visit(&mut cdp, &literal, all.clone(), true).await;
        let after_guarded = (paged.load(SeqCst), fetched.load(SeqCst));
        let opened = visit(&mut cdp, &page_url, all, false).await;
        let after_open = paged.load(SeqCst);
        browser.shutdown().await;
        let guarded = guarded.expect("the guarded visit");
        fetched_guarded.expect("the second guarded visit");
        literal_guarded.expect("the guarded visit to an address");
        opened.expect("the open visit");
        assert_eq!(after_guarded, (0, 0), "refused: {:?}", guarded.refused);
        assert!(
            guarded.refused.iter().any(|u| u.starts_with(&page_url)),
            "{:?}",
            guarded.refused
        );
        assert!(after_open > 0, "the open visit never reached the listener");
    }

    /// A request a page makes itself is failed outright when it is not http or https,
    /// or names an internal address or `localhost`; a page's own data and blob URLs
    /// never leave the browser.
    #[test]
    fn a_subresource_is_refused_by_its_scheme_or_an_internal_address() {
        for refused in [
            "http://127.0.0.1:8080/data",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "https://10.0.0.5/app.js",
            // Names that resolve to loopback without asking any DNS server.
            "http://localhost:8080/admin",
            "http://LOCALHOST./",
            "http://app.localhost/api",
            "ftp://cdn.example.test/file",
            "file:///etc/passwd",
        ] {
            assert!(refused_outright(refused), "{refused}");
        }
        for allowed in [
            "https://cdn.example.test/app.js",
            "http://fonts.example.test/font.woff2",
            "data:image/png;base64,AAAA",
            "blob:https://app.example.test/0000",
        ] {
            assert!(!refused_outright(allowed), "{allowed}");
        }
    }

    // A browser that dies at once closes its end of the pipe, which has to read as
    // a failed start straight away rather than as a wait for the launch timeout.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_browser_that_exits_at_once_is_reported_without_waiting() {
        let exe = PathBuf::from("/usr/bin/false");
        if !exe.is_file() {
            return;
        }
        let started = tokio::time::Instant::now();
        let err = match Browser::launch(&exe, false, &[]).await {
            Ok(_) => panic!("a process that exits cannot be driven"),
            Err(e) => e,
        };
        assert!(err.contains("exited before it was ready"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
    }

    #[cfg(not(unix))]
    #[test]
    fn a_devtools_endpoint_is_only_ever_driven_on_loopback() {
        assert_eq!(
            ws_authority("ws://127.0.0.1:41233/devtools/browser/9f2a").as_deref(),
            Some("127.0.0.1:41233")
        );
        let remote: std::net::SocketAddr = "203.0.113.9:9222".parse().unwrap();
        assert!(!remote.ip().is_loopback(), "connect refuses this");
        let local: std::net::SocketAddr = "127.0.0.1:41233".parse().unwrap();
        assert!(local.ip().is_loopback());
    }

    /// A login on http is given to the same host's https page, where a site that moves there
    /// asks for it, and to no other port or host.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_login_is_given_on_https_too_and_nowhere_else() {
        use tokio::net::unix::pipe::{Receiver, Sender};
        let (commands_r, commands_w) = std::io::pipe().unwrap();
        let (replies_r, _replies_w) = std::io::pipe().unwrap();
        let mut cdp = Cdp::new(Wire::Pipe {
            tx: Sender::from_owned_fd(commands_w.into()).unwrap(),
            rx: BufReader::new(Receiver::from_owned_fd(replies_r.into()).unwrap()),
            partial: Vec::new(),
        });
        cdp.sign_in(transport::Url::parse("http://u:p%40ss@app.test/").unwrap());
        let mut commands = std::io::BufReader::new(commands_r);
        for (n, (origin, given)) in [
            ("http://app.test", true),
            ("https://app.test", true),
            ("https://app.test:8443", false),
            ("http://app.test:8080", false),
            ("https://other.test", false),
        ]
        .into_iter()
        .enumerate()
        {
            let asks = json!({"method": "Fetch.authRequired", "params": {
                "requestId": n.to_string(), "authChallenge": {"origin": origin}}});
            assert!(cdp.answer_challenge(&asks).await);
            let mut said = Vec::new();
            std::io::BufRead::read_until(&mut commands, 0, &mut said).unwrap();
            said.pop();
            let said: Value = serde_json::from_slice(&said).unwrap();
            let answer = &said["params"]["authChallengeResponse"];
            assert_eq!(
                answer["response"] == "ProvideCredentials",
                given,
                "{origin}"
            );
            assert_eq!(answer["password"] == "p@ss", given, "{origin}");
        }
    }

    #[test]
    fn requests_are_deduplicated_and_fragments_dropped() {
        let ev = vec![
            json!({"method":"Network.requestWillBeSent",
                   "params":{"request":{"url":"https://app.test/api/users","method":"GET"}}}),
            json!({"method":"Network.requestWillBeSent",
                   "params":{"request":{"url":"https://app.test/api/users#top","method":"get"}}}),
            json!({"method":"Network.requestWillBeSent",
                   "params":{"request":{"url":"data:image/png;base64,AA","method":"GET"}}}),
            json!({"method":"Network.requestWillBeSent",
                   "params":{"request":{"url":"https://app.test/api/orders","method":"POST"}}}),
            json!({"method":"Page.loadEventFired","params":{}}),
        ];
        let r = requests_from(&ev);
        assert_eq!(
            r,
            vec![
                ("GET".to_string(), "https://app.test/api/users".to_string()),
                (
                    "POST".to_string(),
                    "https://app.test/api/orders".to_string()
                ),
            ]
        );
    }

    #[test]
    fn a_page_that_never_repeats_a_request_is_recorded_in_time() {
        let events: Vec<Value> = (0..100_000)
            .map(|n| {
                json!({"method":"Network.requestWillBeSent",
                       "params":{"request":{"url":format!("https://app.test/{n}"),"method":"GET"}}})
            })
            .collect();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(requests_from(&events)));
        let got = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("recording takes longer the more a page asks for");
        assert_eq!(got.len(), 100_000);
    }

    #[test]
    fn only_real_http_requests_are_recorded() {
        assert!(worth_recording("https://app.test/api/users"));
        assert!(worth_recording("http://app.test/x"));
        assert!(!worth_recording("data:image/png;base64,AAAA"));
        assert!(!worth_recording("blob:https://app.test/9f2a"));
        assert!(!worth_recording("chrome-extension://abc/x.js"));
    }
}
