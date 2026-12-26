//! Reaching the database, or saying why it cannot be reached.

use crate::account::ThisAccount;
use crate::migrate::{Engine, Migrated, cleared, migrate};
use crate::settings::{Backend, CONFIG_FILE, Settings};
use crate::toolchain::Toolchain;
use sqlx::Connection;
use sqlx::postgres::{PgConnection, PgPool, PgPoolOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long the server has to answer a connection.
const ANSWER_WITHIN: Duration = Duration::from_secs(10);

/// The database every Postgres server has, which the engines' is made from.
const MAINTENANCE_DB: &str = "postgres";

/// Held while the engines' database is looked for and made, so that engines starting at
/// once make it once.
const MAKING: i64 = 0x6366_785f_6d6b_6462;

/// The command that makes the local database, or starts it.
pub(crate) const DB_UP: &str = "crossfyre db up";

/// Why the database cannot be used, and the one command that fixes it when one does.
///
/// It names where it looked, which "pool timed out while waiting for an open connection",
/// what sqlx says when nothing listens on the port, does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotReady {
    problem: String,
    fix: Option<String>,
    or: Option<String>,
}

impl NotReady {
    pub(crate) fn new(problem: String, fix: Option<&str>) -> Self {
        Self {
            problem,
            fix: fix.map(str::to_string),
            or: None,
        }
    }

    /// With `instead`, what else would do where the command is not wanted.
    pub(crate) fn or(mut self, instead: &str) -> Self {
        self.or = Some(instead.to_string());
        self
    }

    /// What is wrong, and where.
    pub fn problem(&self) -> &str {
        &self.problem
    }

    /// The command that fixes it, when one does.
    pub fn fix(&self) -> Option<&str> {
        self.fix.as_deref()
    }
}

impl std::fmt::Display for NotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.problem)?;
        if let Some(fix) = &self.fix {
            write!(f, ". Run `{fix}`")?;
            if let Some(instead) = &self.or {
                write!(f, ", or {instead}")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for NotReady {}

/// A pool on `engine`'s schema of the engines' database, which config.toml names
/// (`db_name`), with the database made first if it is missing and the schema brought up
/// to date (see [`crate::Engine`]).
///
/// The server is the one config.toml names, in the toolchain directory
/// (`dguard::toolchain_dir`). With the local backend this makes the cluster and
/// config.toml when they are missing, and starts the cluster when it is stopped, as the
/// user this process runs as. The file is read on every call, so a daemon that waits on
/// this picks up what `crossfyre` writes while it waits.
pub async fn ensure_ready(engine: &Engine) -> Result<PgPool, NotReady> {
    let dir = dguard::toolchain_dir().ok_or_else(|| {
        NotReady::new(
            format!(
                "there is no home directory to find the toolchain config in. Set {} to the \
                 directory that holds {CONFIG_FILE}",
                dguard::TOOLCHAIN_DIR_ENV
            ),
            None,
        )
    })?;
    ready_in(dir, engine).await
}

/// [`ensure_ready`] for the toolchain directory `dir`.
pub(crate) async fn ready_in(dir: PathBuf, engine: &Engine) -> Result<PgPool, NotReady> {
    let path = dir.join(CONFIG_FILE);
    // Making and starting the cluster runs programs and waits on a lock, which the
    // daemon's other tasks should not wait behind.
    let settings = tokio::task::spawn_blocking(move || {
        let account = ThisAccount::new()?;
        Toolchain::new(dir, &account)
            .up()
            .map(|(settings, _)| settings)
    })
    .await
    .map_err(|e| NotReady::new(format!("getting the database ready failed: {e}"), None))??;
    let database = settings.db_name.as_str();
    let mut server = connect(&settings, Some(&path), MAINTENANCE_DB).await?;
    let made = make_database(&mut server, database).await;
    let _ = server.close().await;
    made.map_err(|e| {
        NotReady::new(
            format!(
                "could not make the {database} database on {}: {e}",
                settings.address()
            ),
            None,
        )
    })?;
    let mut conn = connect(&settings, Some(&path), database).await?;
    let migrated = migrate(&mut conn, engine).await;
    let _ = conn.close().await;
    if migrated? == Migrated::Remade {
        eprintln!("[{}] {}", engine.name, cleared(engine.name));
    }
    PgPoolOptions::new()
        .connect_with(
            settings
                .options(Some(&path), database)
                .options([("search_path", engine.schema)]),
        )
        .await
        .map_err(|e| not_reached(&settings, Some(&path), e))
}

/// Whether the server `settings` names lets them in. `config` is the config.toml they
/// were read from, or None for settings given that are in no file yet.
pub async fn check(settings: &Settings, config: Option<&Path>) -> Result<(), NotReady> {
    let server = connect(settings, config, MAINTENANCE_DB).await?;
    let _ = server.close().await;
    Ok(())
}

/// One connection to `database`, because its error says why. A pool retries a refused
/// connection until its time is up and then says only that it timed out.
async fn connect(
    settings: &Settings,
    config: Option<&Path>,
    database: &str,
) -> Result<PgConnection, NotReady> {
    tokio::time::timeout(
        ANSWER_WITHIN,
        PgConnection::connect_with(&settings.options(config, database)),
    )
    .await
    .map_err(|_| {
        NotReady::new(
            format!(
                "the database on {} did not answer within {} seconds",
                settings.address(),
                ANSWER_WITHIN.as_secs()
            ),
            None,
        )
    })?
    .map_err(|e| not_reached(settings, config, e))
}

/// Make the database called `name` on the server unless it is there.
async fn make_database(server: &mut PgConnection, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MAKING)
        .execute(&mut *server)
        .await?;
    let made = make_if_missing(&mut *server, name).await;
    // The lock goes with the connection too, which is closed straight after this.
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MAKING)
        .execute(&mut *server)
        .await;
    made
}

async fn make_if_missing(server: &mut PgConnection, name: &str) -> Result<(), sqlx::Error> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(name)
            .fetch_one(&mut *server)
            .await?;
    if !exists {
        // CREATE DATABASE takes no parameters, so the name goes in as a quoted identifier.
        let create = format!("CREATE DATABASE \"{}\"", name.replace('"', "\"\""));
        sqlx::query(&create).execute(&mut *server).await?;
    }
    Ok(())
}

/// Whether `e` says that no server listens: on its port, or on a socket, which a server
/// takes away as it stops.
fn nobody_there(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    matches!(e.kind(), ConnectionRefused | NotFound)
}

/// What a server on another machine that could not be reached over TLS is said to need.
fn no_tls(at: &str, e: &dyn std::fmt::Display) -> String {
    format!(
        "cannot reach the database on {at} over TLS: {e}. The password is sent to another \
         machine over TLS alone. Turn TLS on in that server, or set PGSSLMODE=disable for \
         crossfyre and the engines to send it in the clear"
    )
}

/// Why the server `settings` names could not be used, from what connecting to it said.
/// `config` is the config.toml the settings were read from, or None for settings given
/// that are in no file yet.
pub(crate) fn not_reached(settings: &Settings, config: Option<&Path>, e: sqlx::Error) -> NotReady {
    let at = settings.address();
    let Some(config) = config.map(Path::display) else {
        return not_reached_given(settings, e);
    };
    // A database the user runs is fixed by recording it again; the local one by
    // `crossfyre db up` where anything fixes it.
    let record = match &settings.backend {
        Backend::Local => None,
        Backend::External { host } => Some(format!(
            "crossfyre db external {host} {} {}",
            settings.port, settings.user
        )),
    };
    match &e {
        sqlx::Error::Io(io) if nobody_there(io) => match record {
            None => NotReady::new(
                format!("nothing is listening on {at}, where the local database should be"),
                Some(DB_UP),
            ),
            Some(_) => NotReady::new(
                format!("nothing is listening on {at}, where {config} puts the database you run"),
                None,
            ),
        },
        sqlx::Error::Database(db) => match db.code().as_deref() {
            // invalid_password
            Some("28P01") => match &record {
                None => NotReady::new(
                    format!(
                        "the local database refused the password in {config}, which is not the \
                         one it was made with"
                    ),
                    None,
                ),
                Some(record) => NotReady::new(
                    format!("the database on {at} refused the password in {config}"),
                    Some(record),
                ),
            },
            // invalid_authorization_specification: no such user, or a rule of the
            // server's that turns this one away
            Some("28000") => NotReady::new(
                format!(
                    "the database on {at} refused user {}: {}",
                    settings.user,
                    db.message()
                ),
                record.as_deref(),
            ),
            _ => NotReady::new(
                format!(
                    "the database on {at} refused the connection: {}",
                    db.message()
                ),
                None,
            ),
        },
        sqlx::Error::Tls(e) => NotReady::new(no_tls(&at, e), None),
        _ => NotReady::new(format!("cannot reach the database on {at}: {e}"), None),
    }
}

/// [`not_reached`] for settings given on the command line, which only other settings fix.
fn not_reached_given(settings: &Settings, e: sqlx::Error) -> NotReady {
    let at = settings.address();
    let problem = match &e {
        sqlx::Error::Io(io) if nobody_there(io) => {
            format!("nothing is listening on {at}")
        }
        sqlx::Error::Database(db) => match db.code().as_deref() {
            Some("28P01") => format!(
                "the database on {at} refused the password given for {}",
                settings.user
            ),
            Some("28000") => format!(
                "the database on {at} refused user {}: {}",
                settings.user,
                db.message()
            ),
            _ => format!(
                "the database on {at} refused the connection: {}",
                db.message()
            ),
        },
        sqlx::Error::Tls(e) => no_tls(&at, e),
        _ => format!("cannot reach the database on {at}: {e}"),
    };
    NotReady::new(problem, None)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testing::{closed_port, free_port, local_on, toolchain_with};
    use crate::toolchain::{Stop, Up};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    fn external_on(port: u16) -> Settings {
        Settings {
            backend: Backend::External {
                host: "127.0.0.1".to_string(),
            },
            port,
            password: Some("pw".to_string()),
            ..Settings::default()
        }
    }

    /// An engine called `name` at version 0.0.1, with no tables but the shared ones.
    fn engine(name: &'static str) -> Engine {
        Engine {
            name,
            schema: name,
            version: "0.0.1",
            migrations: &[],
        }
    }

    /// What a server was sent after it answered the startup message, over every connection.
    type Sent = Arc<Mutex<Vec<u8>>>;

    /// Decline TLS where it is asked for, answer the startup message with `answer`, and
    /// keep what comes after it.
    async fn talk<S: AsyncRead + AsyncWrite + Unpin>(mut sock: S, answer: &[u8], sent: &Sent) {
        const SSL_REQUEST: u32 = 80877103;
        loop {
            let mut len = [0u8; 4];
            if sock.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut body = vec![0u8; (u32::from_be_bytes(len) as usize).saturating_sub(4)];
            if sock.read_exact(&mut body).await.is_err() {
                return;
            }
            if !body.starts_with(&SSL_REQUEST.to_be_bytes()) {
                break;
            }
            let _ = sock.write_all(b"N").await;
        }
        let _ = sock.write_all(answer).await;
        let mut buf = [0u8; 1024];
        while let Ok(n @ 1..) = sock.read(&mut buf).await {
            sent.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    }

    /// A server on `listener` that answers every startup message with `answer`.
    fn serve(listener: tokio::net::TcpListener, answer: Vec<u8>) -> Sent {
        let sent = Sent::default();
        let kept = sent.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let (answer, kept) = (answer.clone(), kept.clone());
                tokio::spawn(async move { talk(sock, &answer, &kept).await });
            }
        });
        sent
    }

    /// What Postgres answers a wrong password with: an ErrorResponse carrying SQLSTATE
    /// 28P01.
    fn refusal() -> Vec<u8> {
        let mut fields = Vec::new();
        for (kind, value) in [
            (b'S', "FATAL"),
            (b'V', "FATAL"),
            (b'C', "28P01"),
            (b'M', "password authentication failed for user \"postgres\""),
        ] {
            fields.push(kind);
            fields.extend_from_slice(value.as_bytes());
            fields.push(0);
        }
        fields.push(0);
        let mut reply = vec![b'E'];
        reply.extend_from_slice(&(fields.len() as u32 + 4).to_be_bytes());
        reply.extend_from_slice(&fields);
        reply
    }

    /// AuthenticationCleartextPassword: the password is asked for as it is.
    #[cfg(unix)]
    fn asks_for_the_password() -> Vec<u8> {
        vec![b'R', 0, 0, 0, 8, 0, 0, 0, 3]
    }

    /// A server that turns every connection away as Postgres does a wrong password.
    async fn refusing_server() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        serve(listener, refusal());
        port
    }

    /// Whether `sent` has the password every test's settings have.
    #[cfg(unix)]
    fn has_password(sent: &Sent) -> bool {
        sent.lock().unwrap().windows(2).any(|w| w == b"pw")
    }

    #[test]
    fn the_command_follows_what_is_wrong() {
        let with = NotReady::new("nothing is listening on h:1".to_string(), Some(DB_UP));
        assert_eq!(
            with.to_string(),
            "nothing is listening on h:1. Run `crossfyre db up`"
        );
        let without = NotReady::new("cannot read c".to_string(), None);
        assert_eq!(without.to_string(), "cannot read c");
        let either = NotReady::new("x is missing".to_string(), Some("get x")).or("use y");
        assert_eq!(either.to_string(), "x is missing. Run `get x`, or use y");
    }

    #[tokio::test]
    async fn a_closed_port_of_a_database_one_runs_says_where_config_puts_it() {
        let (port, _held) = closed_port();
        let (_dir, toolchain) = toolchain_with(&external_on(port));
        let e = ready_in(toolchain.clone(), &engine("voyage"))
            .await
            .unwrap_err();
        assert_eq!(
            e.problem(),
            format!(
                "nothing is listening on 127.0.0.1:{port}, where {} puts the database you run",
                toolchain.join(CONFIG_FILE).display()
            )
        );
        assert_eq!(e.fix(), None);
    }

    #[tokio::test]
    async fn a_password_a_database_one_runs_refuses_is_recorded_again() {
        let port = refusing_server().await;
        let (_dir, toolchain) = toolchain_with(&external_on(port));
        let e = ready_in(toolchain.clone(), &engine("voyage"))
            .await
            .unwrap_err();
        assert_eq!(
            e.problem(),
            format!(
                "the database on 127.0.0.1:{port} refused the password in {}",
                toolchain.join(CONFIG_FILE).display()
            )
        );
        assert_eq!(
            e.fix().map(str::to_string),
            Some(format!("crossfyre db external 127.0.0.1 {port} postgres"))
        );
    }

    #[tokio::test]
    async fn a_password_given_that_is_refused_is_said_to_be_the_one_given() {
        let port = refusing_server().await;
        let e = check(&external_on(port), None).await.unwrap_err();
        assert_eq!(
            e.problem(),
            format!("the database on 127.0.0.1:{port} refused the password given for postgres")
        );
        assert_eq!(e.fix(), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_local_database_refusing_its_password_says_config_changed() {
        let settings = local_on(closed_port().0);
        let (_dir, toolchain) = toolchain_with(&settings);
        let data = toolchain.join("postgres");
        std::fs::create_dir_all(&data).unwrap();
        let listener =
            tokio::net::UnixListener::bind(data.join(format!(".s.PGSQL.{}", settings.port)))
                .unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                talk(sock, &refusal(), &Sent::default()).await;
            }
        });
        let path = toolchain.join(CONFIG_FILE);
        let e = connect(&settings, Some(&path), MAINTENANCE_DB)
            .await
            .unwrap_err();
        assert_eq!(
            e.problem(),
            format!(
                "the local database refused the password in {}, which is not the one it was \
                 made with",
                path.display()
            )
        );
        assert_eq!(e.fix(), None);
    }

    #[tokio::test]
    async fn the_local_database_not_listening_says_what_starts_it() {
        let (port, _held) = closed_port();
        let e = connect(&local_on(port), Some(Path::new("/t/c")), MAINTENANCE_DB)
            .await
            .unwrap_err();
        assert_eq!(
            e.problem(),
            format!("nothing is listening on 127.0.0.1:{port}, where the local database should be")
        );
        assert_eq!(e.fix(), Some("crossfyre db up"));
    }

    /// While the local database is stopped any user of the machine can listen on its port.
    /// Neither an engine that goes on running nor `crossfyre db status` gives them the
    /// password, which is the database superuser's.
    #[cfg(unix)]
    #[tokio::test]
    async fn whoever_takes_the_local_databases_port_is_not_given_its_password() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let settings = local_on(listener.local_addr().unwrap().port());
        let sent = serve(listener, asks_for_the_password());
        let (_dir, toolchain) = toolchain_with(&settings);
        let path = toolchain.join(CONFIG_FILE);
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_secs(2))
            .connect_lazy_with(settings.options(Some(&path), &settings.db_name));
        assert!(pool.acquire().await.is_err());
        assert!(!has_password(&sent), "the pool sent the password");
        let e = crate::held(&settings, &path).await.unwrap_err();
        assert_eq!(e.fix(), Some(DB_UP), "{e}");
        assert!(!has_password(&sent), "db status sent the password");
    }

    /// A server on another machine that has no TLS is not logged in to: what it is sent is
    /// the question alone. 0.0.0.0 stands for one, as it leads here and is not loopback.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_database_on_another_machine_without_tls_is_not_given_the_password() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let sent = serve(listener, asks_for_the_password());
        let settings = Settings {
            backend: Backend::External {
                host: "0.0.0.0".to_string(),
            },
            ..external_on(port)
        };
        for config in [None, Some(Path::new("/t/config.toml"))] {
            let e = check(&settings, config).await.unwrap_err();
            assert!(!has_password(&sent), "sent the password");
            assert!(
                e.problem().contains("over TLS") && e.problem().contains("PGSSLMODE=disable"),
                "{e}"
            );
        }
    }

    /// A Postgres server in Docker, removed with its data when dropped.
    struct Server {
        name: String,
        port: u16,
    }

    impl Server {
        fn start(password: &str) -> Self {
            let mut server = Self {
                name: format!("cfx-db-test-{}", std::process::id()),
                port: 0,
            };
            let run = std::process::Command::new("docker")
                .args(["run", "-d", "--rm", "--name", &server.name])
                .args(["-p", "127.0.0.1::5432", "-e"])
                .arg(format!("POSTGRES_PASSWORD={password}"))
                .arg("postgres:16-alpine")
                .output()
                .expect("docker runs");
            assert!(
                run.status.success(),
                "{}",
                String::from_utf8_lossy(&run.stderr)
            );
            let out = std::process::Command::new("docker")
                .args(["port", &server.name, "5432/tcp"])
                .output()
                .expect("docker port");
            server.port = String::from_utf8_lossy(&out.stdout)
                .lines()
                .find_map(|l| l.rsplit(':').next()?.trim().parse().ok())
                .expect("a published port");
            server
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", "-v", &self.name])
                .output();
        }
    }

    /// `ready_in`, tried again while the server starts, which takes it a few seconds.
    async fn ready_soon(toolchain: &Path, engine: &Engine) -> PgPool {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            match ready_in(toolchain.to_path_buf(), engine).await {
                Ok(pool) => return pool,
                Err(e) if std::time::Instant::now() < deadline => {
                    eprintln!("not yet: {e}");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    #[tokio::test]
    #[ignore = "needs Docker and the postgres:16-alpine image"]
    async fn a_missing_database_is_made_on_a_server_one_runs_and_one_there_is_used() {
        let server = Server::start("pw");
        let (_dir, toolchain) = toolchain_with(&external_on(server.port));
        let pool = ready_soon(&toolchain, &engine("cfx_db_test")).await;
        let name: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(name, Settings::default().db_name);
        sqlx::query("CREATE TABLE kept (n int)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let again = ready_in(toolchain, &engine("cfx_db_test")).await.unwrap();
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables WHERE table_name = 'kept'",
        )
        .fetch_one(&again)
        .await
        .unwrap();
        assert_eq!(tables, 1, "the database was made again, empty");
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn the_local_database_is_made_started_stopped_and_kept() {
        let (_dir, toolchain) = toolchain_with(&local_on(free_port()));
        let account = ThisAccount::new().unwrap();
        let tc = Toolchain::new(toolchain.clone(), &account);

        let pool = ready_in(toolchain.clone(), &engine("cfx_db_test"))
            .await
            .unwrap();
        sqlx::query("CREATE TABLE kept (n int)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO kept VALUES (7)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let listens: String = {
            let mut c = connect(
                &tc.settings().unwrap(),
                Some(&toolchain.join(CONFIG_FILE)),
                MAINTENANCE_DB,
            )
            .await
            .unwrap();
            sqlx::query_scalar("SHOW listen_addresses")
                .fetch_one(&mut c)
                .await
                .unwrap()
        };
        assert_eq!(listens, "127.0.0.1");
        assert_eq!(tc.up().unwrap().1, Up::Running);
        // Running without the socket, as an older crossfyre started it: started again.
        #[cfg(unix)]
        {
            let port = tc.settings().unwrap().port;
            std::fs::remove_file(tc.cluster_dir().join(format!(".s.PGSQL.{port}"))).unwrap();
            assert_eq!(tc.up().unwrap().1, Up::Started);
            assert_eq!(tc.up().unwrap().1, Up::Running);
        }

        assert_eq!(tc.stop().unwrap(), Stop::Stopped);
        assert_eq!(tc.stop().unwrap(), Stop::NotRunning);
        assert!(!tc.status().unwrap().unwrap().running);

        let again = ready_in(toolchain.clone(), &engine("cfx_db_test"))
            .await
            .unwrap();
        let n: i32 = sqlx::query_scalar("SELECT n FROM kept")
            .fetch_one(&again)
            .await
            .unwrap();
        assert_eq!(n, 7, "the data did not survive a stop and a start");
        again.close().await;
        assert!(tc.status().unwrap().unwrap().running);
        assert_eq!(tc.stop().unwrap(), Stop::Stopped);
    }

    /// An engine that runs on through a `crossfyre db stop` has its pool reach for the
    /// database again with its next query, and finds it again once it is back.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_pool_outlives_its_database_without_giving_the_password_to_its_port() {
        let port = free_port();
        let (_dir, toolchain) = toolchain_with(&local_on(port));
        let pool = ready_in(toolchain.clone(), &engine("cfx_db_test"))
            .await
            .unwrap();
        let account = ThisAccount::new().unwrap();
        let tc = Toolchain::new(toolchain, &account);
        assert_eq!(tc.stop().unwrap(), Stop::Stopped);

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let sent = Sent::default();
        let impostor = async {
            while let Ok((sock, _)) = listener.accept().await {
                talk(sock, &asks_for_the_password(), &sent).await;
            }
        };
        tokio::select! {
            r = sqlx::query("SELECT 1").execute(&pool) => assert!(r.is_err()),
            () = impostor => {}
            () = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
        assert!(!has_password(&sent), "the pool sent the password");
        drop(listener);

        assert_eq!(tc.up().unwrap().1, Up::Started);
        sqlx::query("SELECT 1").execute(&pool).await.unwrap();
        pool.close().await;
        assert_eq!(tc.stop().unwrap(), Stop::Stopped);
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn engines_starting_at_once_make_one_database_with_a_schema_each() {
        let (_dir, toolchain) = toolchain_with(&local_on(free_port()));
        let names = ["voyage", "doorward", "ambulo"];
        let pools = futures_join(names.map(|name| {
            let toolchain = toolchain.clone();
            tokio::spawn(async move { ready_in(toolchain, &engine(name)).await })
        }))
        .await;
        for (name, pool) in names.iter().zip(pools) {
            let pool = pool.unwrap().unwrap_or_else(|e| panic!("{name}: {e}"));
            let (database, schema): (String, String) =
                sqlx::query_as("SELECT current_database(), current_schema()")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(database, Settings::default().db_name);
            assert_eq!(&schema, name);
            pool.close().await;
        }
        let account = ThisAccount::new().unwrap();
        let tc = Toolchain::new(toolchain, &account);
        assert!(tc.cluster_dir().join("PG_VERSION").is_file());
        assert_eq!(tc.stop().unwrap(), Stop::Stopped);
    }

    /// A test engine's first file, the same file rewritten, and a second file.
    const KEPT: &str = "CREATE TABLE kept (n int);";
    const KEPT_REWRITTEN: &str = "CREATE TABLE kept (n bigint);";
    const MORE: &str = "CREATE TABLE more (m int);";

    pub(crate) fn engine_at(version: &'static str, migrations: &'static [&'static str]) -> Engine {
        Engine {
            name: "cfx_db_test",
            schema: "cfx_db_test",
            version,
            migrations,
        }
    }

    /// The tables in `pool`'s schema, by name.
    async fn tables(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() \
             ORDER BY tablename",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn kept(pool: &PgPool) -> Vec<i64> {
        sqlx::query_scalar("SELECT n::bigint FROM kept")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn an_engines_schema_is_made_kept_added_to_and_refused_to_an_older_engine() {
        let (_dir, toolchain) = toolchain_with(&local_on(free_port()));
        let made = ready_in(toolchain.clone(), &engine_at("0.0.2", &[KEPT]))
            .await
            .unwrap();
        let schema: String = sqlx::query_scalar("SELECT current_schema()")
            .fetch_one(&made)
            .await
            .unwrap();
        assert_eq!(schema, "cfx_db_test");
        assert_eq!(
            tables(&made).await,
            ["findings", "kept", "logs", "operations", "scans"]
        );
        sqlx::query("INSERT INTO kept VALUES (7)")
            .execute(&made)
            .await
            .unwrap();
        made.close().await;

        // At its version already: nothing is applied, and the data stays.
        let same = ready_in(toolchain.clone(), &engine_at("0.0.2", &[KEPT]))
            .await
            .unwrap();
        assert_eq!(kept(&same).await, [7]);
        same.close().await;

        // A newer engine with a file more: the file is applied, and the data stays.
        let newer = ready_in(toolchain.clone(), &engine_at("0.0.3", &[KEPT, MORE]))
            .await
            .unwrap();
        assert_eq!(
            tables(&newer).await,
            ["findings", "kept", "logs", "more", "operations", "scans"]
        );
        assert_eq!(kept(&newer).await, [7]);

        // The older engine again: refused, and nothing is changed.
        let e = ready_in(toolchain.clone(), &engine_at("0.0.2", &[KEPT]))
            .await
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "this database was upgraded by a newer cfx_db_test. Run `crossfyre update`"
        );
        assert_eq!(
            tables(&newer).await,
            ["findings", "kept", "logs", "more", "operations", "scans"]
        );
        assert_eq!(kept(&newer).await, [7]);
        newer.close().await;
        let account = ThisAccount::new().unwrap();
        assert_eq!(
            Toolchain::new(toolchain, &account).stop().unwrap(),
            Stop::Stopped
        );
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_file_rewritten_after_it_was_applied_makes_the_schema_again_empty() {
        let (_dir, toolchain) = toolchain_with(&local_on(free_port()));
        let first = ready_in(toolchain.clone(), &engine_at("0.0.2", &[KEPT]))
            .await
            .unwrap();
        sqlx::query("INSERT INTO kept VALUES (7)")
            .execute(&first)
            .await
            .unwrap();
        first.close().await;

        let again = ready_in(toolchain.clone(), &engine_at("0.0.2", &[KEPT_REWRITTEN]))
            .await
            .unwrap();
        let column: String = sqlx::query_scalar(
            "SELECT data_type::text FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'kept'",
        )
        .fetch_one(&again)
        .await
        .unwrap();
        assert_eq!(column, "bigint", "the rewritten file made the table");
        assert!(kept(&again).await.is_empty(), "made again, empty");
        let said: Vec<String> = sqlx::query_scalar("SELECT message FROM logs")
            .fetch_all(&again)
            .await
            .unwrap();
        assert_eq!(
            said,
            ["cfx_db_test's stored scans were cleared because this version keeps them differently"]
        );
        again.close().await;
        let account = ThisAccount::new().unwrap();
        assert_eq!(
            Toolchain::new(toolchain, &account).stop().unwrap(),
            Stop::Stopped
        );
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn files_a_newer_engine_rewrote_are_refused_by_an_older_one_not_remade() {
        let (_dir, toolchain) = toolchain_with(&local_on(free_port()));
        let newer = ready_in(toolchain.clone(), &engine_at("0.0.3", &[KEPT_REWRITTEN]))
            .await
            .unwrap();
        sqlx::query("INSERT INTO kept VALUES (7)")
            .execute(&newer)
            .await
            .unwrap();

        let e = ready_in(toolchain.clone(), &engine_at("0.0.2", &[KEPT]))
            .await
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "this database was upgraded by a newer cfx_db_test. Run `crossfyre update`"
        );
        assert_eq!(kept(&newer).await, [7], "left as it was");
        let recorded: String =
            sqlx::query_scalar("SELECT version FROM meta.migrations WHERE source = 'cfx_db_test'")
                .fetch_one(&newer)
                .await
                .unwrap();
        assert_eq!(recorded, "0.0.3");
        newer.close().await;
        let account = ThisAccount::new().unwrap();
        assert_eq!(
            Toolchain::new(toolchain, &account).stop().unwrap(),
            Stop::Stopped
        );
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn daemons_of_one_engine_starting_at_once_make_its_tables_once() {
        let (_dir, toolchain) = toolchain_with(&local_on(free_port()));
        let pools = futures_join([(); 3].map(|()| {
            let toolchain = toolchain.clone();
            tokio::spawn(async move { ready_in(toolchain, &engine_at("0.0.1", &[KEPT])).await })
        }))
        .await;
        let mut pools = pools
            .into_iter()
            .map(|p| p.unwrap().unwrap_or_else(|e| panic!("{e}")));
        let pool = pools.next().unwrap();
        let files: i64 =
            sqlx::query_scalar("SELECT count(*) FROM meta.migrations WHERE schema_name = $1")
                .bind("cfx_db_test")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(files, 2, "the shared file and the engine's, once each");
        pool.close().await;
        for p in pools {
            p.close().await;
        }
        let account = ThisAccount::new().unwrap();
        assert_eq!(
            Toolchain::new(toolchain, &account).stop().unwrap(),
            Stop::Stopped
        );
    }

    /// Every handle's result, in order.
    async fn futures_join<T>(
        handles: [tokio::task::JoinHandle<T>; 3],
    ) -> Vec<Result<T, tokio::task::JoinError>> {
        let mut out = Vec::new();
        for h in handles {
            out.push(h.await);
        }
        out
    }
}
