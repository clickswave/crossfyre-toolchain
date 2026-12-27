//! Whether an engine works. A daemon that runs may still be of no use: one that waits for
//! its database does so for as long as it takes. So an engine works when it answers, and
//! one that does not is said to be so with what it says it waits for.

use super::{config, service, sudo_user, ui};
use std::time::{Duration, Instant};

/// How an engine that is installed is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// It answers what it is asked.
    Works,
    /// Its daemon runs and does not work, for the reason given.
    Waits(String),
    /// Its daemon does not run: `stopped`, `failed` or another word of its service manager.
    Down(String),
}

/// How long engines that were just started are given to answer. The first one also makes
/// the database, and one that waited for it already looks again within 30 seconds (see
/// `dguard::wait_for`).
pub const START_WAIT: Duration = Duration::from_secs(35);

/// How engine `ext` is now.
pub async fn check(ext: &str) -> Health {
    let answer = crate::egress::state::engine_capabilities(&config::engine_addr(ext)).await;
    read(
        answer.as_ref(),
        || service::daemon_status(ext),
        || last_line(ext),
    )
}

/// How each of `engines` is, once it works or `limit` has passed for all of them.
pub async fn settled(engines: &[&str], limit: Duration) -> Vec<Health> {
    let deadline = Instant::now() + limit;
    let mut out = Vec::new();
    for ext in engines {
        let mut health = check(ext).await;
        while health != Health::Works && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(500)).await;
            health = check(ext).await;
        }
        out.push(health);
    }
    out
}

/// Say for `ext`, one engine or `all`, which were just started, that they work, or why not.
pub async fn say(ext: &str) -> Result<(), Box<dyn std::error::Error>> {
    let engines = super::resolve_extensions(ext)?;
    for (name, health) in engines.iter().zip(settled(&engines, START_WAIT).await) {
        match health {
            Health::Works => ui::ok(&format!("{name} works")),
            Health::Waits(why) => ui::fail(&format!("{name} does not work: {why}")),
            Health::Down(state) => ui::fail(&format!("{name} does not run: {state}")),
        }
    }
    Ok(())
}

/// What an engine's `answer`, its daemon's `status` and the last line it wrote say.
fn read(
    answer: Option<&serde_json::Value>,
    status: impl FnOnce() -> String,
    last_line: impl FnOnce() -> Option<String>,
) -> Health {
    if let Some(answer) = answer {
        if answer["type"] == "capabilities" {
            return Health::Works;
        }
        if let Some(why) = answer["message"].as_str() {
            return Health::Waits(one_line(why));
        }
    }
    let status = status();
    if status != "running" {
        return Health::Down(status);
    }
    Health::Waits(
        last_line()
            .and_then(|line| waiting(&line))
            .unwrap_or_else(|| "it runs and does not answer".to_string()),
    )
}

/// `text` as it may go in one row on the terminal.
fn one_line(text: &str) -> String {
    cfx_untrusted::strip(text).replace(['\n', '\t'], " ")
}

/// What a daemon that wrote `line` last waits for (see `dguard::wait_for`).
fn waiting(line: &str) -> Option<String> {
    let what = line.strip_prefix(dguard::WAITING)?;
    let what = what
        .rsplit_once(" (attempt ")
        .map_or(what, |(what, _)| what);
    Some(format!("waiting for {}", one_line(what)))
}

/// The last line engine `ext`'s daemon wrote: to the journal where its service manager runs
/// it on Linux, and otherwise to its log.
fn last_line(ext: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    if service::user_manager_runs() {
        let uid = sudo_user::operator().map_or_else(|| unsafe { libc::geteuid() }, |o| o.0);
        let out = std::process::Command::new("journalctl")
            .args(["--quiet", "--output=cat", "--lines=1"])
            .arg(format!("_SYSTEMD_USER_UNIT={}", dguard::unit_name(ext)))
            .arg(format!("_UID={uid}"))
            .output()
            .ok()?;
        return String::from_utf8_lossy(&out.stdout)
            .lines()
            .last()
            .map(str::to_string);
    }
    let log = config::logs_dir().join(format!("{ext}.log"));
    let text = sudo_user::read_to_string(&log).ok()?;
    text.lines().last().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn health(answer: Option<serde_json::Value>, status: &str, line: Option<&str>) -> Health {
        read(
            answer.as_ref(),
            || status.to_string(),
            || line.map(str::to_string),
        )
    }

    #[test]
    fn an_engine_works_only_when_it_answers() {
        let capabilities = json!({"type": "capabilities", "egress": 1});
        assert_eq!(health(Some(capabilities), "running", None), Health::Works);
        let waits = "[dguard] waiting for its database: PostgreSQL is not installed (attempt 7, \
                     retrying in 30s)";
        assert_eq!(
            health(None, "running", Some(waits)),
            Health::Waits("waiting for its database: PostgreSQL is not installed".to_string())
        );
        for line in [None, Some("Voyage daemon listening on 127.0.0.1:4442")] {
            assert_eq!(
                health(None, "running", line),
                Health::Waits("it runs and does not answer".to_string())
            );
        }
        assert_eq!(
            health(None, "failed", Some(waits)),
            Health::Down("failed".to_string())
        );
    }

    #[test]
    fn what_an_engine_refuses_with_is_shown_in_one_plain_line() {
        let refusal = json!({"type": "error", "message": "no token\u{1b}[31m\nsecond"});
        let Health::Waits(why) = health(Some(refusal), "running", None) else {
            panic!("a refusal is not an engine that works");
        };
        assert!(why.starts_with("no token"), "{why:?}");
        assert!(!why.contains(char::is_control), "{why:?}");
    }
}
