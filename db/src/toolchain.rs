//! The database of one toolchain directory: config.toml's settings, and with the local
//! backend the cluster beside it.

use crate::NotReady;
use crate::account::{Account, Lock};
use crate::local::{Cluster, Postgres, answers, find_postgres, port_taken};
use crate::settings::{Backend, CONFIG_FILE, Settings};
use std::path::{Path, PathBuf};

/// The file in the local database's own directory that keeps the settings it was used
/// with, written when config.toml comes to name another database, so that going back to
/// it finds its password.
const KEPT: &str = "crossfyre.toml";

/// A toolchain directory, acted on as the account it belongs to.
pub struct Toolchain<'a> {
    dir: PathBuf,
    account: &'a dyn Account,
}

/// What [`Toolchain::up`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Up {
    /// Made the local database, which was missing, and started it.
    Made,
    /// Started the local database, which was stopped.
    Started,
    /// Nothing: the local database was running.
    Running,
    /// Nothing: config.toml names a database the user runs.
    External,
}

/// What [`Toolchain::stop`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Stopped,
    /// Nothing: the local database was not running.
    NotRunning,
    /// Nothing: there is no local database yet.
    NotMade,
    /// Nothing: config.toml names a database the user runs.
    External,
}

/// What [`Toolchain::status`] finds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub settings: Settings,
    /// For the local backend, the cluster's directory and the version that made it, when
    /// it has been made.
    pub cluster: Option<(PathBuf, Option<u32>)>,
    /// The local database's server runs, or the external one answers on its port.
    pub running: bool,
    /// Something that is not the local database listens on its port.
    pub port_taken: bool,
}

impl<'a> Toolchain<'a> {
    pub fn new(dir: PathBuf, account: &'a dyn Account) -> Self {
        Self { dir, account }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// config.toml.
    pub fn config_path(&self) -> PathBuf {
        self.dir.join(CONFIG_FILE)
    }

    /// The local database's directory.
    pub fn cluster_dir(&self) -> PathBuf {
        Cluster::in_toolchain(&self.dir).dir().to_path_buf()
    }

    /// config.toml's settings, or None when there is no config.toml.
    pub fn read_settings(&self) -> Result<Option<Settings>, NotReady> {
        let path = self.config_path();
        match self.account.read_to_string(&path) {
            Ok(text) => Settings::parse(&text, &path).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(NotReady::new(
                format!("cannot read {}: {e}", path.display()),
                None,
            )),
        }
    }

    /// config.toml's settings, making the file first when there is none: the local
    /// database, with a new password, readable by the account alone.
    pub fn settings(&self) -> Result<Settings, NotReady> {
        if let Some(settings) = self.read_settings()? {
            return Ok(settings);
        }
        let _lock = Lock::hold(self.account, &self.dir)?;
        // Made by another process while this one waited.
        if let Some(settings) = self.read_settings()? {
            return Ok(settings);
        }
        let mut settings = Settings::default();
        settings
            .ensure_password()
            .map_err(|e| NotReady::new(e.to_string(), None))?;
        let path = self.config_path();
        self.account
            .write_private(&path, settings.to_file().as_bytes())
            .map_err(|e| NotReady::new(format!("cannot write {}: {e}", path.display()), None))?;
        Ok(settings)
    }

    /// Make the database usable: config.toml first when there is none, and then with the
    /// local backend the cluster when it is missing, started when it is not running, and
    /// again when it runs without the socket it is reached on. What is there is never
    /// replaced or emptied.
    pub fn up(&self) -> Result<(Settings, Up), NotReady> {
        let settings = self.settings()?;
        if let Backend::External { .. } = settings.backend {
            return Ok((settings, Up::External));
        }
        if settings.password.as_deref().is_none_or(str::is_empty) {
            return Err(NotReady::new(
                format!(
                    "{} gives the local database no password. Add one, or remove the file and \
                     the next `crossfyre db up` writes a new one",
                    self.config_path().display()
                ),
                None,
            ));
        }
        let cluster = Cluster::in_toolchain(&self.dir);
        #[cfg(unix)]
        cluster.socket_fits(settings.port)?;
        let _lock = Lock::hold(self.account, &self.dir)?;
        // A cluster made on a port something else holds could not start, so a held port
        // makes nothing.
        if !cluster.exists() && answers(settings.port) {
            return Err(port_taken(settings.port));
        }
        let pg = self.programs(&cluster)?;
        let made = !cluster.exists();
        if made {
            cluster.make(&pg, &settings, self.account)?;
        } else if cluster.running(&pg, self.account)? {
            if cluster.has_socket(settings.port) {
                return Ok((settings, Up::Running));
            }
            cluster.stop(&pg, self.account)?;
        }
        cluster.start(&pg, settings.port, self.account)?;
        Ok((settings, if made { Up::Made } else { Up::Started }))
    }

    /// Keep `settings`, the local database's, in its own directory, readable by the account
    /// alone, for when config.toml names another database. Nothing is kept when there is
    /// no local database.
    pub fn keep_local(&self, settings: &Settings) -> Result<(), NotReady> {
        let cluster = Cluster::in_toolchain(&self.dir);
        if !cluster.exists() {
            return Ok(());
        }
        let path = cluster.dir().join(KEPT);
        self.account
            .write_private(&path, settings.to_file().as_bytes())
            .map_err(|e| NotReady::new(format!("cannot write {}: {e}", path.display()), None))
    }

    /// The settings [`Toolchain::keep_local`] kept for the local database, or None when no
    /// local database has been made.
    pub fn kept_local(&self) -> Result<Option<Settings>, NotReady> {
        let cluster = Cluster::in_toolchain(&self.dir);
        if !cluster.exists() {
            return Ok(None);
        }
        let path = cluster.dir().join(KEPT);
        match self.account.read_to_string(&path) {
            Ok(text) => Settings::parse(&text, &path).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(NotReady::new(
                format!(
                    "the local database in {} was made with settings that were not kept, so its \
                     password is not known here. Move it aside, and `crossfyre db up` makes a \
                     new one",
                    cluster.dir().display()
                ),
                None,
            )),
            Err(e) => Err(NotReady::new(
                format!("cannot read {}: {e}", path.display()),
                None,
            )),
        }
    }

    /// Stop the local database.
    pub fn stop(&self) -> Result<Stop, NotReady> {
        if let Some(Settings {
            backend: Backend::External { .. },
            ..
        }) = self.read_settings()?
        {
            return Ok(Stop::External);
        }
        let cluster = Cluster::in_toolchain(&self.dir);
        if !cluster.exists() {
            return Ok(Stop::NotMade);
        }
        // With no pid file no server runs, and PostgreSQL's programs are not needed to say
        // so. They may be gone, or be a newer major that cannot run this database.
        if !cluster.has_pid_file() {
            return Ok(Stop::NotRunning);
        }
        let _lock = Lock::hold(self.account, &self.dir)?;
        let pg = self.programs(&cluster)?;
        Ok(if cluster.stop(&pg, self.account)? {
            Stop::Stopped
        } else {
            Stop::NotRunning
        })
    }

    /// Which database config.toml names and whether it runs, found without changing
    /// anything; None when there is no config.toml.
    pub fn status(&self) -> Result<Option<Status>, NotReady> {
        let Some(settings) = self.read_settings()? else {
            return Ok(None);
        };
        let status = match settings.backend {
            Backend::Local => {
                let cluster = Cluster::in_toolchain(&self.dir);
                let made = cluster.exists();
                let running = made && cluster.seems_running(settings.port);
                Status {
                    cluster: made
                        .then(|| (cluster.dir().to_path_buf(), cluster.major(self.account))),
                    running,
                    port_taken: !running && answers(settings.port),
                    settings,
                }
            }
            Backend::External { .. } => Status {
                running: settings.answers(),
                cluster: None,
                port_taken: false,
                settings,
            },
        };
        Ok(Some(status))
    }

    /// The programs for `cluster`: of the version that made it, or the newest.
    fn programs(&self, cluster: &Cluster) -> Result<Postgres, NotReady> {
        let major = if cluster.exists() {
            cluster.major(self.account)
        } else {
            None
        };
        find_postgres(self.account, major)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::ThisAccount;

    #[test]
    fn a_missing_config_is_made_for_the_local_database_with_a_password() {
        let dir = tempfile::tempdir().unwrap();
        let account = ThisAccount::new().unwrap();
        let toolchain = Toolchain::new(dir.path().join("crossfyre"), &account);
        let settings = toolchain.settings().unwrap();
        assert_eq!(settings.backend, Backend::Local);
        assert_eq!(settings.port, 4440);
        assert_eq!(settings.password.as_ref().map(String::len), Some(64));
        assert_eq!(toolchain.read_settings().unwrap(), Some(settings.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(toolchain.config_path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Made once: read back after that, not made again.
        assert_eq!(toolchain.settings().unwrap(), settings);
    }

    #[test]
    fn a_config_that_is_there_is_never_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_FILE);
        let text = "[postgres]\nbackend = \"external\"\nhost = \"db\"\nport = 5432\n\
                    user = \"u\"\ndb_name = \"crossfyre\"\n\n[extensions]\nvoyage = 5000\n";
        std::fs::write(&path, text).unwrap();
        let account = ThisAccount::new().unwrap();
        let toolchain = Toolchain::new(dir.path().to_path_buf(), &account);
        assert_eq!(toolchain.up().unwrap().1, Up::External);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    fn stopping_or_asking_after_a_database_never_made_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let account = ThisAccount::new().unwrap();
        let toolchain = Toolchain::new(dir.path().join("crossfyre"), &account);
        assert_eq!(toolchain.status().unwrap(), None);
        assert_eq!(toolchain.stop().unwrap(), Stop::NotMade);
        assert!(!toolchain.dir().exists(), "made something");
    }

    #[test]
    fn a_database_no_server_runs_stops_without_postgresql() {
        let dir = tempfile::tempdir().unwrap();
        let account = ThisAccount::new().unwrap();
        let toolchain = Toolchain::new(dir.path().to_path_buf(), &account);
        std::fs::create_dir_all(toolchain.cluster_dir()).unwrap();
        // Made by a PostgreSQL that no machine here has.
        std::fs::write(toolchain.cluster_dir().join("PG_VERSION"), "9\n").unwrap();
        assert_eq!(toolchain.stop().unwrap(), Stop::NotRunning);
    }

    #[test]
    fn the_local_settings_are_kept_with_the_database_alone() {
        let dir = tempfile::tempdir().unwrap();
        let account = ThisAccount::new().unwrap();
        let toolchain = Toolchain::new(dir.path().to_path_buf(), &account);
        let local = Settings {
            password: Some("local-pw".to_string()),
            ..Settings::default()
        };
        toolchain.keep_local(&local).unwrap();
        assert_eq!(
            toolchain.kept_local().unwrap(),
            None,
            "kept with no database"
        );
        assert!(!toolchain.cluster_dir().exists(), "made a directory for it");

        std::fs::create_dir_all(toolchain.cluster_dir()).unwrap();
        std::fs::write(toolchain.cluster_dir().join("PG_VERSION"), "17\n").unwrap();
        let e = toolchain.kept_local().unwrap_err();
        assert!(e.problem().contains("settings that were not kept"), "{e}");
        toolchain.keep_local(&local).unwrap();
        assert_eq!(toolchain.kept_local().unwrap(), Some(local));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(toolchain.cluster_dir().join(KEPT))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_held_port_makes_no_cluster() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings {
            port,
            password: Some("pw".to_string()),
            ..Settings::default()
        };
        std::fs::write(dir.path().join(CONFIG_FILE), settings.to_file()).unwrap();
        let account = ThisAccount::new().unwrap();
        let toolchain = Toolchain::new(dir.path().to_path_buf(), &account);
        let e = toolchain.up().unwrap_err();
        assert!(e.problem().contains("something else is listening"), "{e}");
        assert!(!toolchain.cluster_dir().exists(), "made a cluster");
    }

    /// A socket can be made at the longest path let through, and at one byte more none can
    /// and no cluster is made. A server the user runs is not on that path.
    #[cfg(unix)]
    #[test]
    fn a_toolchain_directory_too_long_for_a_socket_makes_no_cluster() {
        // A held port, so that no cluster is made here either way.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let root = tempfile::tempdir().unwrap();
        let account = ThisAccount::new().unwrap();
        let socket = |dir: &Path| dir.join(format!("postgres/.s.PGSQL.{port}"));
        let room = |dir: &Path| std::os::unix::net::SocketAddr::from_pathname(socket(dir)).is_ok();
        // The longest directory whose socket this system takes, and one byte more.
        let longest = (1..200)
            .map(|n| root.path().join("d".repeat(n)))
            .take_while(|dir| room(dir))
            .last()
            .unwrap();
        let over = PathBuf::from(format!("{}d", longest.display()));
        let fits = |dir: &Path| Cluster::in_toolchain(dir).socket_fits(port);
        assert_eq!(fits(&longest), Ok(()));

        std::fs::create_dir(&over).unwrap();
        let local = Settings {
            port,
            password: Some("pw".to_string()),
            ..Settings::default()
        };
        std::fs::write(over.join(CONFIG_FILE), local.to_file()).unwrap();
        let toolchain = Toolchain::new(over.clone(), &account);
        let e = toolchain.up().unwrap_err();
        assert!(e.problem().contains("too long by 1 bytes"), "{e}");
        assert!(e.problem().contains("CROSSFYRE_TOOLCHAIN_DIR"), "{e}");
        assert!(!toolchain.cluster_dir().exists(), "made a cluster");

        let external = Settings {
            backend: Backend::External {
                host: "db.internal".to_string(),
            },
            ..Settings::default()
        };
        std::fs::write(over.join(CONFIG_FILE), external.to_file()).unwrap();
        assert_eq!(toolchain.up().unwrap().1, Up::External);
    }

    #[test]
    fn two_processes_that_find_no_config_write_one() {
        let dir = tempfile::tempdir().unwrap();
        let toolchain_dir = dir.path().join("crossfyre");
        let made: Vec<Settings> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let d = toolchain_dir.clone();
                    s.spawn(move || {
                        let account = ThisAccount::new().unwrap();
                        Toolchain::new(d, &account).settings().unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(made.windows(2).all(|w| w[0] == w[1]), "{made:?}");
    }
}
