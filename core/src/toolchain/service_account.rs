//! The system account the engines and their database run as where root itself runs
//! crossfyre, on Linux.
//!
//! Neither runs as root. Run through sudo, crossfyre acts for the sudo user; where root
//! logs in there is no such user, so crossfyre makes an account that nobody can log in as
//! ([`operator::SERVICE`]) and acts for that one in the same way
//! (`dguard::operator::operator` is where the two are told apart). The node goes on running
//! as root. The account's home is inside the directory root keeps its own state in, which
//! the account cannot change.
//!
//! An install root made before there was such an account kept its configuration in root's
//! home and gave the engines units of root's. [`ensure`] moves both over.

#[cfg(unix)]
use dguard::operator;
use std::path::{Path, PathBuf};

/// Where the MCP server keeps its scope file, keys and records.
const MCP_DIR: &str = "mcp";

/// Where the Web Tracer keeps its CA and that CA's key.
const WEB_TRACER_DIR: &str = "web-tracer";

/// Root's own toolchain directory, for a process that runs as root with the service account
/// to act for.
#[cfg(unix)]
fn own_dir() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(dir) = TEST_OWN_DIR.with(|d| d.borrow().clone()) {
        return Some(dir);
    }
    operator::service()?;
    let (_, _, home, _) = operator::look_up("root")?.account;
    Some(super::sudo_user::config_root_in(&home).join("crossfyre"))
}

#[cfg(not(unix))]
fn own_dir() -> Option<PathBuf> {
    None
}

#[cfg(all(test, unix))]
thread_local! {
    static TEST_OWN_DIR: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// What `f` returns on this thread where `own` is root's own toolchain directory, as it is
/// for a process that runs as root with the service account to act for.
#[cfg(all(test, unix))]
pub(super) fn with_own_dir<T>(own: &Path, f: impl FnOnce() -> T) -> T {
    TEST_OWN_DIR.with(|d| *d.borrow_mut() = Some(own.to_path_buf()));
    let got = f();
    TEST_OWN_DIR.with(|d| *d.borrow_mut() = None);
    got
}

/// The data directory `named` on a command line, or the one its contents were moved to by
/// [`ensure`]: a node unit made before the move goes on naming the old one.
pub fn moved(named: &Path) -> PathBuf {
    let from_root = own_dir().is_some_and(|own| own == named);
    from_root
        .then(super::config::default_toolchain_dir)
        .flatten()
        .unwrap_or_else(|| named.to_path_buf())
}

/// Where `crossfyre mcp` keeps its files for the data directory `base`. Where that is the
/// service account's, they stay in root's own: the scope file says what root may contact,
/// and one in the account's home could be changed by that account. In any other directory
/// they are root's as well (see [`not_handed_over`]).
pub fn mcp_dir(base: &Path) -> PathBuf {
    own_dir()
        .filter(|_| super::config::default_toolchain_dir().as_deref() == Some(base))
        .unwrap_or_else(|| base.to_path_buf())
        .join(MCP_DIR)
}

/// Where the Web Tracer keeps its CA for the data directory `base`. For root it is in root's
/// own home whatever `base` is, since what root writes in any other directory is given to
/// the service account: a browser that trusts the CA takes any site from whoever has its
/// key, and that account's engines read what scanned systems send.
pub fn web_tracer_dir(base: &Path) -> PathBuf {
    own_dir()
        .unwrap_or_else(|| base.to_path_buf())
        .join(WEB_TRACER_DIR)
}

/// Whether `path` is in root's own toolchain directory, where what root writes stays its
/// own though it acts for the service account.
#[cfg(unix)]
pub(super) fn stays_root_s(path: &Path) -> bool {
    own_dir().is_some_and(|own| path.starts_with(own))
}

/// What in a data directory is not given to the service account when the directory is: the
/// scope file and the keys of the MCP server, and the Web Tracer's CA, which root can have
/// written there before there was an account.
#[cfg(unix)]
pub(super) fn not_handed_over() -> &'static [&'static str] {
    if own_dir().is_some() {
        &[MCP_DIR, WEB_TRACER_DIR]
    } else {
        &[]
    }
}

/// For root itself, with no sudo user: make the account the engines and their database run
/// as unless it is made, and move over what an install made as root alone left with root.
/// Anyone else has an account already, and nothing is done.
///
/// The error says in one sentence why there can be no such account here, and what to do.
pub fn ensure() -> Result<(), String> {
    #[cfg(unix)]
    if crate::os::is_elevated() {
        return match operator::sudo_user() {
            None => imp::ensure(),
            Some(name) => has_account(&name),
        };
    }
    Ok(())
}

/// An error unless this system has an account for `name`, the user root acts for.
#[cfg(unix)]
fn has_account(name: &str) -> Result<(), String> {
    if operator::look_up(name).is_some() {
        return Ok(());
    }
    Err(format!(
        "The engines and their database run as {name}, the user named by SUDO_USER or in {}, \
         and this system lists no account {name}: if it was removed, run `crossfyre uninstall` \
         and install again, and otherwise try again once the system lists it.",
        operator::NODE_UNIT
    ))
}

/// [`ensure`], for the CLI: a node service that names the directory the configuration was
/// moved from is made to name the new one, and restarted if it runs, for a node that does
/// not know of the move.
pub fn ensure_for_cli() -> Result<(), Box<dyn std::error::Error>> {
    ensure()?;
    if let Some(own) = own_dir()
        && super::service::node_service_names(&own)
    {
        let cli = super::install::ensure_self_installed()?;
        super::service::renew_node_service(&cli, &moved(&own))?;
    }
    Ok(())
}

/// For `crossfyre uninstall`, after everything else: remove the account, and with `purge`
/// everything in its home. What is kept becomes root's, and the account a later install
/// makes takes it over. What was done, in one line, or None when there is no such account.
pub fn remove(purge: bool) -> Option<Result<String, String>> {
    #[cfg(target_os = "linux")]
    return imp::remove(purge);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = purge;
        None
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
mod imp {
    pub fn ensure() -> Result<(), String> {
        Err(
            "The engines and their database do not run as root: run crossfyre from your own \
             account, which uses sudo where it needs root."
                .to_string(),
        )
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::super::{ENGINES, config, linger, node_config, root_fs, service, sudo_user, ui};
    use super::{MCP_DIR, WEB_TRACER_DIR, own_dir};
    use dguard::operator::{self, Account, SERVICE, SERVICE_HOME};
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const OWN_ACCOUNT: &str =
        "run crossfyre from your own account, which uses sudo where it needs root";

    pub fn ensure() -> Result<(), String> {
        let account = match operator::look_up(SERVICE) {
            Some(found) => {
                if let Some(why) = found.not_service() {
                    return Err(format!(
                        "The engines and their database do not run as root, and the account \
                         {SERVICE} they would run as is not one crossfyre made ({why}): rename \
                         or remove that account, or {OWN_ACCOUNT}."
                    ));
                }
                found.account
            }
            None => {
                let account = make_account(crate::os::system_program).map_err(cannot)?;
                ui::ok(&format!(
                    "Made the system account {SERVICE}, which the engines and their database \
                     run as"
                ));
                account
            }
        };
        own_home(&account).map_err(|e| cannot(format!("{SERVICE_HOME}: {e}")))?;
        let Some(old) = own_dir() else {
            return Ok(());
        };
        let new = config::default_toolchain_dir().unwrap_or_else(|| old.clone());
        let moved = move_config(&old, &new).map_err(|e| {
            format!(
                "The configuration in {} could not be moved to {}, where the engines read it: {e}",
                old.display(),
                new.display()
            )
        })?;
        if moved {
            ui::ok(&format!(
                "Moved the configuration in {} to {}, the home of the account {SERVICE}",
                old.display(),
                new.display()
            ));
        }
        move_engines(&old, &new);
        Ok(())
    }

    /// Why there can be no account for the engines here, as the sentence a command ends with.
    fn cannot(why: String) -> String {
        format!(
            "The engines and their database do not run as root, and the account {SERVICE} they \
             would run as could not be made ({why}): {OWN_ACCOUNT}."
        )
    }

    /// Make the account, with no password, nothing to log in with and [`SERVICE_HOME`] for
    /// its home, with whichever program of this system `find` finds.
    fn make_account(find: impl Fn(&str) -> Option<PathBuf>) -> Result<Account, String> {
        let shell = ["/usr/sbin/nologin", "/sbin/nologin"]
            .into_iter()
            .find(|p| Path::new(p).exists())
            .unwrap_or("/bin/false");
        let made = if let Some(useradd) = find("useradd") {
            run(Command::new(useradd)
                .args(["--system", "--user-group", "--no-create-home"])
                .args(["--home-dir", SERVICE_HOME, "--shell", shell, SERVICE]))
        } else if let (Some(addgroup), Some(adduser)) = (find("addgroup"), find("adduser")) {
            // BusyBox's.
            run(Command::new(addgroup).args(["-S", SERVICE])).and_then(|()| {
                run(Command::new(adduser)
                    .args(["-S", "-D", "-H", "-h", SERVICE_HOME, "-s", shell])
                    .args(["-G", SERVICE, SERVICE]))
            })
        } else {
            Err("this system has neither useradd nor adduser".to_string())
        };
        // Another crossfyre may have made it at the same moment.
        match operator::look_up(SERVICE) {
            Some(found) if found.not_service().is_none() => Ok(found.account),
            _ => Err(made
                .err()
                .unwrap_or_else(|| "the system does not list it".to_string())),
        }
    }

    /// Run `cmd`; what it said when it fails.
    fn run(cmd: &mut Command) -> Result<(), String> {
        let program = cmd.get_program().to_string_lossy().into_owned();
        let out = cmd
            .output()
            .map_err(|e| format!("{program} could not be run: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let said = String::from_utf8_lossy(&out.stderr);
        Err(match said.lines().next().map(str::trim) {
            Some(line) if !line.is_empty() => line.trim_end_matches('.').to_string(),
            _ => format!("{program} exited with {}", out.status),
        })
    }

    /// Give `account` its home. One that is there for another uid holds what an uninstall
    /// kept, and becomes this account's.
    fn own_home((uid, gid, home, _): &Account) -> io::Result<()> {
        node_config::secure_state_dir(&node_config::root_state_dir())?;
        // Only root changes the directory it is in, so what is there is not swapped.
        let owner = match std::fs::symlink_metadata(home) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().mode(0o700).create(home)?;
                0
            }
            Err(e) => return Err(e),
            Ok(m) if !m.is_dir() => return Err(io::Error::other("it is not a directory")),
            Ok(m) => m.uid(),
        };
        if owner != *uid {
            root_fs::chown_tree(home, owner, *uid, *gid, &[])?;
        }
        Ok(())
    }

    /// What of root's own toolchain directory is not moved: the files of the MCP server and
    /// the Web Tracer stay root's (see [`super::mcp_dir`] and [`super::web_tracer_dir`]), and
    /// the other two are about engines that ran as root.
    const NOT_MOVED: [&str; 4] = [
        MCP_DIR,
        WEB_TRACER_DIR,
        dguard::secret::FILE,
        linger::RECORD,
    ];

    /// Move root's own toolchain directory `from` to `to`, which is the service account's.
    /// Whether there was anything to move.
    fn move_config(from: &Path, to: &Path) -> io::Result<bool> {
        let entries = match std::fs::read_dir(from) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            entries => entries?,
        };
        let mut moved = false;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if !NOT_MOVED.iter().any(|n| name == *n) {
                move_entry(&entry.path(), &to.join(name))?;
                moved = true;
            }
        }
        Ok(moved)
    }

    /// Move the file or the directory `from`, which is root's, to `to` in the service
    /// account's home, file by file: each is written there before it is removed here, so a
    /// move that was cut short goes on where it stopped.
    fn move_entry(from: &Path, to: &Path) -> io::Result<()> {
        let meta = match std::fs::metadata(from) {
            // A link that leads nowhere, or a file another crossfyre moved meanwhile.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = std::fs::remove_file(from);
                return Ok(());
            }
            meta => meta?,
        };
        if meta.is_dir() {
            sudo_user::create_dir_all_for_invoking_user(to)?;
            for entry in std::fs::read_dir(from)? {
                let entry = entry?;
                move_entry(&entry.path(), &to.join(entry.file_name()))?;
            }
        } else if meta.is_file() {
            let is_node = to
                .parent()
                .is_some_and(|d| d.ends_with(node_config::NODES_DIR))
                && to.extension().is_some_and(|e| e == "toml");
            // A node's config the node takes stays root's, or it would take it no more.
            match node_config::read(from) {
                Ok(config) if is_node => node_config::write(to, &config)?,
                _ => {
                    let mode = meta.permissions().mode() & 0o777;
                    sudo_user::replace_for_invoking_user(to, &std::fs::read(from)?, mode)?;
                }
            }
        }
        if meta.is_dir() && !from.is_symlink() {
            std::fs::remove_dir(from)
        } else {
            std::fs::remove_file(from)
        }
    }

    /// The directory of the units of the user whose home is `home`.
    fn user_units(home: &Path) -> PathBuf {
        home.join(".config/systemd/user")
    }

    /// The link in the directory of units `units` that starts engine `ext` with its user's
    /// service manager.
    fn wants_link(units: &Path, ext: &str) -> PathBuf {
        units
            .join("default.target.wants")
            .join(dguard::unit_name(ext))
    }

    /// The directory beside root's units, in `units`, that says which engines are still to
    /// start for the account: it has an empty file named after each (see [`record`]).
    fn to_start(units: &Path) -> PathBuf {
        units.join("crossfyre-to-start")
    }

    /// The engines to take from root, whose units are in `units`, and of them those to start
    /// for the account, whose units are in `given`.
    ///
    /// An engine that has no link beside root's units and is not in [`to_start`] was disabled
    /// by someone, and stays so. Where that goes for all and none is enabled for the account
    /// either, nobody chose: crossfyre writes a unit that is missing without enabling it, so
    /// all are to start.
    fn engines_of_root(units: &Path, given: &Path) -> (Vec<&'static str>, Vec<&'static str>) {
        let enabled = |units: &Path, e: &str| wants_link(units, e).is_symlink();
        let chosen = |e: &str| enabled(units, e) || to_start(units).join(e).exists();
        let names = || ENGINES.iter().map(|e| e.name);
        let of_root: Vec<_> = names()
            .filter(|e| units.join(dguard::unit_name(e)).exists() || chosen(e))
            .collect();
        let start = if names().any(|e| chosen(e) || enabled(given, e)) {
            let chosen = of_root.iter().copied().filter(|e| chosen(e));
            chosen.collect()
        } else {
            of_root.clone()
        };
        (of_root, start)
    }

    /// Write down in [`to_start`] that the engines `start` are to start for the account. All
    /// of them are there at once: where nobody had enabled any, the next run would take the
    /// ones missing from a part of them for disabled.
    fn record<'a>(units: &Path, start: impl Iterator<Item = &'a str> + Clone) -> io::Result<()> {
        if start.clone().next().is_none() {
            return Ok(());
        }
        let dir = to_start(units);
        let made = dir.with_extension("new");
        let write = |dir: &Path| {
            let mut start = start.clone();
            start.try_for_each(|e| std::fs::write(dir.join(e), ""))
        };
        let put = std::fs::create_dir_all(&made)
            .and_then(|()| write(&made))
            .and_then(|()| std::fs::rename(&made, &dir));
        match put {
            // One that still has engines in it is not replaced. Those that are not in it were
            // enabled for root, or another crossfyre has just written the same.
            Err(_) if dir.is_dir() => {
                let _ = std::fs::remove_dir_all(&made);
                write(&dir)
            }
            put => put,
        }
    }

    /// Engine `ext` is started for the account, or is not to be.
    fn no_longer_to_start(units: &Path, ext: &str) {
        let dir = to_start(units);
        let _ = std::fs::remove_file(dir.join(ext));
        // Stays while another is in it.
        let _ = std::fs::remove_dir(dir);
    }

    /// Remove root's unit of engine `ext` from `units`, and the link that starts it.
    fn take_from_root(units: &Path, ext: &str) {
        let _ = std::fs::remove_file(wants_link(units, ext));
        let _ = std::fs::remove_file(units.join(dguard::unit_name(ext)));
    }

    /// Take the engines `of_root` from root, whose units are in `units`, and give each of
    /// `all` to the account with `give`, which is told whether it is one of those to `start`.
    ///
    /// Which engines are to start is written down before root loses the first, and each stays
    /// in there until it is started. So a run that ends anywhere in here, or an engine that
    /// could not be started, leaves what is still to start for the next run to find.
    fn hand_over(
        units: &Path,
        of_root: &[&str],
        all: &[&str],
        start: &[&str],
        mut give: impl FnMut(&str, bool) -> Result<(), Box<dyn std::error::Error>>,
    ) {
        match record(units, start.iter().copied()) {
            // So nothing runs as root meanwhile.
            Ok(()) => start.iter().for_each(|e| take_from_root(units, e)),
            Err(why) => ui::warn(&format!(
                "Which engines are to start could not be written to {}: {why}",
                to_start(units).display()
            )),
        }
        for e in all {
            match give(e, start.contains(e)) {
                Ok(()) => {
                    take_from_root(units, e);
                    no_longer_to_start(units, e);
                }
                Err(why) => ui::warn(&format!(
                    "{e} could not be handed to {SERVICE}, which the next start of the \
                     node tries again: {why}"
                )),
            }
        }
        for e in of_root.iter().filter(|e| !start.contains(e)) {
            take_from_root(units, e);
            no_longer_to_start(units, e);
        }
    }

    /// Give the account's service manager the engines root's ran, or every one installed for
    /// the nodes here where root had no such manager, and take them from root. `old` is
    /// root's own toolchain directory and `new` the account's.
    fn move_engines(old: &Path, new: &Path) {
        let (Some(root), Some(given)) = (operator::look_up("root"), service::user_unit_dir())
        else {
            return;
        };
        let root = root.account;
        let units = user_units(&root.2);
        let (of_root, start) = engines_of_root(&units, &given);
        let (all, mut start) = if !of_root.is_empty() {
            (of_root.clone(), start)
        } else if has_nodes(new)
            && !ENGINES.iter().any(|e| service::has_service_file(e.name))
            && service::user_manager_started()
        {
            let all: Vec<&str> = ENGINES.iter().map(|e| e.name).collect();
            (all.clone(), all)
        } else {
            (Vec::new(), Vec::new())
        };
        start.retain(|e| config::is_extension_installed(e));
        let mut all: Vec<&str> = all
            .into_iter()
            .filter(|e| config::is_extension_installed(e))
            .collect();
        let as_root = |args: &[&str]| {
            let mut cmd = Command::new("systemctl");
            sudo_user::become_user(&mut cmd, &root);
            let _ = cmd.arg("--user").args(args).output();
        };
        for e in &of_root {
            as_root(&["stop", &dguard::unit_name(e)]);
        }
        if !all.is_empty() && service::user_manager_started() {
            // Before the engines, the first of which would make it: one that `update` stops
            // halfway through that leaves a database that does not start.
            if let Err(why) = super::super::db::up() {
                ui::warn(&format!("The database could not be started: {why}"));
            }
        } else {
            all.clear();
        }
        hand_over(&units, &of_root, &all, &start, |e, start| {
            give_unit(e, &units, &given, start)
        });
        if !of_root.is_empty() {
            as_root(&["daemon-reload"]);
        }
        if let Some(Err(why)) = linger::undo_for("root", &old.join(linger::RECORD)) {
            ui::warn(&format!("could not turn lingering off for root: {why}"));
        }
        let _ = std::fs::remove_file(old.join(dguard::secret::FILE));
        // Stays while something is in it.
        let _ = std::fs::remove_dir(old);
    }

    /// Engine `ext`'s unit for the account in `given`, with the drop-ins beside root's in
    /// `units`.
    fn give_unit(
        ext: &str,
        units: &Path,
        given: &Path,
        start: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let drop_ins = format!("{}.d", dguard::unit_name(ext));
        if units.join(&drop_ins).is_dir() {
            move_entry(&units.join(&drop_ins), &given.join(&drop_ins))?;
        }
        if !service::has_service_file(ext) {
            service::create_service_file(ext)?;
        }
        if start {
            service::enable(ext)?;
            service::start(ext)?;
        }
        Ok(())
    }

    fn has_nodes(dir: &Path) -> bool {
        crate::discover_nodes(dir).is_ok_and(|nodes| !nodes.is_empty())
    }

    pub fn remove(purge: bool) -> Option<Result<String, String>> {
        let Some((uid, _, home, name)) = operator::service() else {
            // An uninstall before this one removed the account and kept its home.
            let kept = Path::new(SERVICE_HOME);
            let gone = purge
                && crate::os::is_elevated()
                && operator::sudo_user().is_none()
                && kept.exists();
            return gone.then(|| purge_home(kept));
        };
        if let Some(own) = own_dir().filter(|_| purge) {
            let _ = std::fs::remove_dir_all(own);
        }
        if let Some(root) = operator::look_up("root") {
            let units = user_units(&root.account.2);
            for e in ENGINES {
                take_from_root(&units, e.name);
            }
            let dir = to_start(&units);
            let _ = std::fs::remove_dir_all(dir.with_extension("new"));
            let _ = std::fs::remove_dir_all(dir);
        }
        // Its service manager has to be gone, or the account counts as logged in.
        if service::systemd_runs() {
            let _ = run(Command::new("loginctl").args(["disable-linger", &name]));
            let _ = run(Command::new("systemctl").args(["stop", &format!("user@{uid}.service")]));
        }
        let gone = match crate::os::system_program("userdel") {
            Some(userdel) => run(Command::new(userdel).arg(&name)),
            None => run(Command::new("deluser").arg(&name)),
        };
        // Its own group goes with it on most systems, and is left on some.
        if gone.is_ok()
            && let Some(groupdel) = crate::os::system_program("groupdel")
        {
            let _ = run(Command::new(groupdel).arg(&name));
        }
        if let Err(why) = gone {
            return Some(Err(format!("Kept the system account {name}: {why}")));
        }
        let kept = if purge {
            purge_home(&home).map(|_| ())
        } else {
            root_fs::chown_tree(&home, uid, 0, 0, &[])
                .map_err(|e| format!("{} could not all be made root's: {e}", home.display()))
        };
        Some(match kept {
            Ok(()) => Ok(format!("Removed the system account {name}.")),
            Err(why) => Err(format!("Removed the system account {name}. {why}")),
        })
    }

    /// Remove the account's home `home`, and the directory it is in once nothing else is.
    fn purge_home(home: &Path) -> Result<String, String> {
        root_fs::remove_dir_all(home)
            .map_err(|e| format!("Not all of {} could be removed: {e}", home.display()))?;
        let _ = std::fs::remove_dir(node_config::root_state_dir());
        Ok(format!("Removed {}.", home.display()))
    }

    #[cfg(test)]
    mod tests {
        use super::super::super::sudo_user::act_as_root;
        use super::*;
        use std::fs;

        /// Which engines are started for the account, by what root's units and links and the
        /// account's links say.
        #[test]
        fn an_engine_stays_stopped_only_where_somebody_chose_it() {
            let t = tempfile::tempdir().expect("tempdir");
            let (units, given) = (t.path().join("root"), t.path().join("account"));
            let make = |dir: &Path, e: &str, enabled: bool| {
                fs::create_dir_all(dir.join("default.target.wants")).expect("units");
                fs::write(dir.join(dguard::unit_name(e)), e).expect("unit");
                if enabled {
                    std::os::unix::fs::symlink(dir.join(dguard::unit_name(e)), wants_link(dir, e))
                        .expect("link");
                }
            };
            let pair = |of_root: &[&'static str], start: &[&'static str]| {
                assert_eq!(
                    engines_of_root(&units, &given),
                    (of_root.to_vec(), start.to_vec())
                );
            };
            let of_root: Vec<_> = ENGINES.iter().map(|e| e.name).collect();
            pair(&[], &[]);

            // Units crossfyre wrote and nobody enabled.
            for e in &of_root {
                make(&units, e, false);
            }
            pair(&of_root, &of_root);

            // The account runs them, one of which was disabled, and root's are written again.
            make(&given, of_root[1], true);
            pair(&of_root, &[]);
            fs::remove_dir_all(&given).expect("given");

            // Root ran two, and somebody disabled the rest.
            make(&units, of_root[3], false);
            for e in [of_root[0], of_root[3]] {
                fs::remove_file(units.join(dguard::unit_name(e))).expect("unit");
                make(&units, e, true);
            }
            pair(&of_root, &[of_root[0], of_root[3]]);
        }

        /// An engine that could not be started for the account runs as root no more, and is
        /// started for it the next time, whatever else crossfyre wrote in the meantime.
        #[test]
        fn an_engine_that_could_not_be_started_is_found_again() {
            let t = tempfile::tempdir().expect("tempdir");
            let (units, given) = (t.path().join("root"), t.path().join("account"));
            let [first, second, third] = [ENGINES[0].name, ENGINES[1].name, ENGINES[2].name];
            for dir in [&units, &given] {
                fs::create_dir_all(dir.join("default.target.wants")).expect("units");
            }
            for e in [first, second] {
                fs::write(units.join(dguard::unit_name(e)), e).expect("unit");
            }

            for _ in 0..2 {
                let (of_root, start) = engines_of_root(&units, &given);
                hand_over(&units, &of_root, &of_root, &start, |e, _| {
                    // The account has a unit of each, and runs the first.
                    fs::write(given.join(dguard::unit_name(e)), e)?;
                    if e == second {
                        return Err("it does not start".into());
                    }
                    std::os::unix::fs::symlink("unit", wants_link(&given, e))?;
                    Ok(())
                });
                for e in [first, second] {
                    assert!(!units.join(dguard::unit_name(e)).exists(), "{e} was left");
                }
                let found = engines_of_root(&units, &given);
                assert_eq!(found, (vec![second], vec![second]));
            }
            hand_over(&units, &[second], &[second], &[second], |_, _| Ok(()));
            assert_eq!(engines_of_root(&units, &given), (vec![], vec![]));

            // One that somebody disabled is taken from root too, and is not to start.
            fs::write(units.join(dguard::unit_name(third)), third).expect("unit");
            assert_eq!(engines_of_root(&units, &given), (vec![third], vec![]));
            hand_over(&units, &[third], &[], &[], |_, _| Ok(()));
            assert_eq!(engines_of_root(&units, &given), (vec![], vec![]));
        }

        /// A run that ends while it writes down which engines are to start leaves them all for
        /// the next, though nobody had enabled any, and one that finds some written down adds
        /// what root had enabled since.
        #[test]
        fn what_is_to_start_is_written_down_all_at_once() {
            let engines: Vec<_> = ENGINES.iter().map(|e| e.name).collect();
            let t = tempfile::tempdir().expect("tempdir");
            let given = t.path().join("account");
            for ends_at in 0..=engines.len() {
                let units = t.path().join(format!("root{ends_at}"));
                fs::create_dir_all(&units).expect("units");
                for e in &engines {
                    fs::write(units.join(dguard::unit_name(e)), e).expect("unit");
                }
                let cut = engines.iter().copied().enumerate().map(|(i, e)| {
                    if i == ends_at {
                        std::panic::resume_unwind(Box::new("the run ends here"));
                    }
                    e
                });
                let run = std::panic::AssertUnwindSafe(|| record(&units, cut));
                let whole = std::panic::catch_unwind(run).is_ok_and(|put| put.is_ok());
                assert_eq!(whole, ends_at == engines.len(), "ended at {ends_at}");
                let all = (engines.clone(), engines.clone());
                assert_eq!(engines_of_root(&units, &given), all, "ended at {ends_at}");
                // The next run is not held up by what that one left.
                record(&units, engines.iter().copied()).expect("record");
                assert_eq!(fs::read_dir(to_start(&units)).unwrap().count(), all.0.len());
                assert!(!to_start(&units).with_extension("new").exists());
            }

            let units = t.path().join("root0");
            for e in &engines {
                take_from_root(&units, e);
                no_longer_to_start(&units, e);
            }
            assert_eq!(engines_of_root(&units, &given), (vec![], vec![]));
            assert!(!to_start(&units).exists(), "it was left empty");
            hand_over(&units, &[], &[], &[], |_, _| Ok(()));
            assert!(!to_start(&units).exists(), "nothing was to start");
            for e in [engines[0], engines[1]] {
                record(&units, [e].into_iter()).expect("record");
            }
            let both = engines[..2].to_vec();
            assert_eq!(engines_of_root(&units, &given), (both.clone(), both));
        }

        /// A run that ends between two engines leaves the ones it did not come to for the next
        /// to start, though nobody had enabled any and the account runs the first by then.
        #[test]
        fn a_handover_that_is_cut_short_goes_on_at_the_next_run() {
            let t = tempfile::tempdir().expect("tempdir");
            let (units, given) = (t.path().join("root"), t.path().join("account"));
            let engines: Vec<_> = ENGINES.iter().map(|e| e.name).collect();
            fs::create_dir_all(&units).expect("units");
            fs::create_dir_all(given.join("default.target.wants")).expect("given");
            for e in &engines {
                fs::write(units.join(dguard::unit_name(e)), e).expect("unit");
            }

            // One engine is given in each run, which ends as the next one is to be.
            for i in 0..engines.len() {
                let (of_root, start) = engines_of_root(&units, &given);
                let mut gave = false;
                let run = std::panic::AssertUnwindSafe(|| {
                    hand_over(&units, &of_root, &of_root, &start, |e, start| {
                        if gave {
                            std::panic::resume_unwind(Box::new("the run ends here"));
                        }
                        gave = true;
                        assert!(start, "{e} is not started");
                        fs::write(given.join(dguard::unit_name(e)), e)?;
                        std::os::unix::fs::symlink("unit", wants_link(&given, e))?;
                        Ok(())
                    });
                });
                let left = engines[i + 1..].to_vec();
                let ended = std::panic::catch_unwind(run).is_err();
                assert_eq!(ended, !left.is_empty(), "run {i}");
                let found = engines_of_root(&units, &given);
                assert_eq!(found, (left.clone(), left), "run {i}");
                // Nothing runs as root meanwhile.
                for e in &engines {
                    assert!(!units.join(dguard::unit_name(e)).exists(), "{e} was left");
                }
            }
        }

        #[test]
        fn root_s_directory_is_moved_whole_but_for_what_stays_root_s() {
            let t = tempfile::tempdir().expect("tempdir");
            let (from, to) = (t.path().join("root"), t.path().join("home/crossfyre"));
            fs::create_dir_all(from.join("nodes.d/n.network")).expect("nodes.d");
            fs::create_dir_all(from.join("mcp")).expect("mcp");
            fs::create_dir_all(from.join("web-tracer")).expect("web-tracer");
            for file in [
                "config.toml",
                "auth.toml",
                "nodes.d/n.toml",
                "nodes.d/n.network/wg0.conf",
                "mcp/scope.toml",
                "web-tracer/ca-key.pem",
                "daemon.token",
                "lingering",
            ] {
                fs::write(from.join(file), file).expect("file");
            }
            fs::set_permissions(from.join("auth.toml"), fs::Permissions::from_mode(0o600))
                .expect("mode");
            fs::set_permissions(
                from.join("nodes.d/n.toml"),
                fs::Permissions::from_mode(0o644),
            )
            .expect("mode");
            // One that leads nowhere does not hold the rest up.
            std::os::unix::fs::symlink(t.path().join("gone"), from.join("dangling")).expect("link");
            // What a move that was cut short left is written again.
            fs::create_dir_all(&to).expect("to");
            fs::write(to.join("config.toml"), "conf").expect("half a file");

            let _root = act_as_root();
            let _trusted = node_config::trust_self();
            assert!(move_config(&from, &to).expect("move"));

            for file in [
                "config.toml",
                "auth.toml",
                "nodes.d/n.toml",
                "nodes.d/n.network/wg0.conf",
            ] {
                assert_eq!(fs::read_to_string(to.join(file)).expect(file), file);
                assert!(!from.join(file).exists(), "{file} was left");
            }
            // Written as a node's config is, which root alone may change, whatever mode it had.
            for file in ["auth.toml", "nodes.d/n.toml"] {
                let mode = fs::metadata(to.join(file)).unwrap().mode();
                assert_eq!(mode & 0o777, 0o600, "{file}");
            }
            for file in [
                "mcp/scope.toml",
                "web-tracer/ca-key.pem",
                "daemon.token",
                "lingering",
            ] {
                assert_eq!(fs::read_to_string(from.join(file)).expect(file), file);
                assert!(!to.join(file).exists(), "{file} was handed over");
            }
            assert!(!move_config(&from, &to).expect("again"), "moved it twice");
        }

        #[test]
        fn a_move_goes_through_no_link_in_the_account_s_home() {
            let t = tempfile::tempdir().expect("tempdir");
            let (from, to) = (t.path().join("root"), t.path().join("home"));
            let etc = t.path().join("etc");
            for dir in [&from, &to, &etc] {
                fs::create_dir_all(dir).expect("dir");
            }
            let _root = act_as_root();

            // A linked file is replaced, and what it leads to is left as it is.
            fs::write(etc.join("victim"), "root's").expect("victim");
            fs::write(from.join("config.toml"), "a config").expect("config");
            std::os::unix::fs::symlink(etc.join("victim"), to.join("config.toml")).expect("link");
            assert!(move_config(&from, &to).expect("move"));
            assert_eq!(fs::read_to_string(etc.join("victim")).unwrap(), "root's");
            assert_eq!(
                fs::read_to_string(to.join("config.toml")).unwrap(),
                "a config"
            );

            // A linked directory is refused, and what was to go there stays.
            fs::create_dir_all(from.join("nodes.d/n.network")).expect("nodes.d");
            std::os::unix::fs::symlink(&etc, to.join("nodes.d")).expect("link");
            assert!(move_config(&from, &to).is_err(), "moved through a link");
            assert!(!etc.join("n.network").exists());
            assert!(from.join("nodes.d/n.network").exists(), "lost it");
        }

        #[test]
        fn a_system_with_nothing_to_make_an_account_with_is_told_what_to_do() {
            let why = make_account(|_| None).expect_err("made an account");
            let said = cannot(why);
            assert!(said.contains("neither useradd nor adduser"), "{said}");
            assert!(said.ends_with(&format!("{OWN_ACCOUNT}.")), "{said}");
            assert_eq!(said.lines().count(), 1, "{said}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The Web Tracer's CA is in root's own directory whichever one `--data-dir` names, where
    /// what root writes stays root's, and the MCP server's files only where the directory
    /// would be the account's.
    #[test]
    fn what_the_account_may_not_have_is_in_root_s_own_directory() {
        let own = Path::new("/root/.config/crossfyre");
        let account_s = super::super::config::default_toolchain_dir().expect("a directory");
        let named = Path::new("/srv/nodes");
        with_own_dir(own, || {
            for base in [&account_s, named] {
                let dir = web_tracer_dir(base);
                assert_eq!(dir, own.join("web-tracer"), "{}", base.display());
                assert!(stays_root_s(&dir.join("ca-key.pem")));
            }
            assert_eq!(mcp_dir(&account_s), own.join("mcp"));
            assert_eq!(mcp_dir(named), named.join("mcp"));
            assert!(!stays_root_s(named));
        });
        // With no such account everything is where the rest is.
        for base in [&account_s, named] {
            assert_eq!(web_tracer_dir(base), base.join("web-tracer"));
            assert_eq!(mcp_dir(base), base.join("mcp"));
        }
    }

    #[test]
    fn a_user_who_is_gone_is_named_with_what_to_do() {
        assert_eq!(has_account("root"), Ok(()));
        let said = has_account("no-such-account-here").expect_err("took it");
        for part in ["no-such-account-here", operator::NODE_UNIT, "uninstall"] {
            assert!(said.contains(part), "{said}");
        }
        assert_eq!(said.lines().count(), 1, "{said}");
    }
}
