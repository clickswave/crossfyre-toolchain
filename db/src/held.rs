//! What every engine keeps in the database, seen from outside the engines: for
//! `crossfyre db status` and `crossfyre db purge`, which need no daemon running.

use crate::ready::{NotReady, not_reached};
use crate::scans::{Purge, purge};
use crate::settings::Settings;
use sqlx::{Connection, PgConnection};
use std::path::Path;
use std::time::Duration;

/// What one engine keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub engine: String,
    pub scans: i64,
    /// The space its tables take, indexes included.
    pub bytes: i64,
}

/// A connection to the engines' database, or None while it has not been made. `config` is
/// the config.toml `settings` were read from.
async fn connect(settings: &Settings, config: &Path) -> Result<Option<PgConnection>, NotReady> {
    let tried = tokio::time::timeout(
        Duration::from_secs(10),
        PgConnection::connect_with(&settings.options(Some(config), &settings.db_name)),
    )
    .await
    .map_err(|_| {
        NotReady::new(
            format!("the database on {} did not answer", settings.address()),
            None,
        )
    })?;
    match tried {
        Ok(conn) => Ok(Some(conn)),
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("3D000") => Ok(None),
        Err(e) => Err(not_reached(settings, Some(config), e)),
    }
}

/// The engines that have a schema in the database: each one's schema and name.
async fn engines(conn: &mut PgConnection) -> Result<Vec<(String, String)>, sqlx::Error> {
    let made: bool = sqlx::query_scalar("SELECT to_regclass('meta.migrations') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await?;
    if !made {
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT DISTINCT schema_name, engine FROM meta.migrations ORDER BY schema_name, engine",
    )
    .fetch_all(&mut *conn)
    .await
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// What each engine keeps in the database `settings` names, read from the config.toml at
/// `config`, by engine. None of it while the database has not been made.
pub async fn held(settings: &Settings, config: &Path) -> Result<Vec<Held>, NotReady> {
    let Some(mut conn) = connect(settings, config).await? else {
        return Ok(Vec::new());
    };
    let failed = |e: sqlx::Error| NotReady::new(format!("could not read the database: {e}"), None);
    let mut out = Vec::new();
    for (schema, engine) in engines(&mut conn).await.map_err(failed)? {
        let scans: i64 =
            sqlx::query_scalar(&format!("SELECT count(*) FROM {}.scans", quoted(&schema)))
                .fetch_one(&mut conn)
                .await
                .map_err(failed)?;
        let bytes: i64 = sqlx::query_scalar(
            "SELECT coalesce(sum(pg_total_relation_size(c.oid)), 0)::bigint FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND c.relkind = 'r'",
        )
        .bind(&schema)
        .fetch_one(&mut conn)
        .await
        .map_err(failed)?;
        out.push(Held {
            engine,
            scans,
            bytes,
        });
    }
    let _ = conn.close().await;
    Ok(out)
}

/// Delete the scans `which` names in every engine's schema of the database `settings`
/// names, read from the config.toml at `config`, and say how many went from each engine. A
/// running scan is left alone.
pub async fn purge_all(
    settings: &Settings,
    config: &Path,
    which: Purge<'_>,
) -> Result<Vec<(String, u64)>, NotReady> {
    let Some(mut conn) = connect(settings, config).await? else {
        return Ok(Vec::new());
    };
    let failed = |e: sqlx::Error| NotReady::new(format!("could not purge: {e}"), None);
    let mut out = Vec::new();
    for (schema, engine) in engines(&mut conn).await.map_err(failed)? {
        sqlx::query(&format!("SET search_path TO {}", quoted(&schema)))
            .execute(&mut conn)
            .await
            .map_err(failed)?;
        let deleted = purge(&mut conn, which).await.map_err(failed)?;
        out.push((engine, deleted));
    }
    let _ = conn.close().await;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ready::ready_in;
    use crate::scans::{Asked, Key, Status, finish, start};
    use crate::testing::{free_port, local_on, toolchain_with};
    use crate::{Engine, Stop, ThisAccount, Toolchain};

    /// Each engine keeps its scans in its own schema, a plain identifier even where its
    /// name is not one, and is counted and purged under its name.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn every_engine_is_counted_and_purged_in_its_own_schema() {
        let settings = local_on(free_port());
        let (_dir, toolchain) = toolchain_with(&settings);
        let config = toolchain.join(crate::settings::CONFIG_FILE);
        assert_eq!(
            held(&settings, &config).await.unwrap_err().fix(),
            Some("crossfyre db up"),
            "not started yet"
        );
        let refused = ready_in(
            toolchain.clone(),
            &Engine {
                name: "two-x",
                schema: "two-x",
                version: "0.0.1",
                migrations: &[],
            },
        )
        .await
        .unwrap_err();
        assert!(
            refused.to_string().contains("is not a plain identifier"),
            "{refused}"
        );
        for (name, schema) in [("one", "one"), ("two-x", "two_x")] {
            let pool = ready_in(
                toolchain.clone(),
                &Engine {
                    name,
                    schema,
                    version: "0.0.1",
                    migrations: &[],
                },
            )
            .await
            .unwrap();
            let current: String = sqlx::query_scalar("SELECT current_schema()")
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(current, schema);
            for target in ["a", "b"] {
                let scan = start(
                    &pool,
                    Asked::new(target, "{}"),
                    Key::Settings(target),
                    false,
                )
                .await
                .unwrap();
                finish(scan, Status::Completed).await.unwrap();
            }
            pool.close().await;
        }
        let counted = held(&settings, &config).await.unwrap();
        assert_eq!(
            counted
                .iter()
                .map(|h| (h.engine.as_str(), h.scans))
                .collect::<Vec<_>>(),
            [("one", 2), ("two-x", 2)]
        );
        assert!(counted.iter().all(|h| h.bytes > 0));

        assert_eq!(
            purge_all(&settings, &config, Purge::OlderThanDays(0))
                .await
                .unwrap(),
            [("one".to_string(), 2), ("two-x".to_string(), 2)]
        );
        assert!(
            held(&settings, &config)
                .await
                .unwrap()
                .iter()
                .all(|h| h.scans == 0)
        );
        let account = ThisAccount::new().unwrap();
        assert_eq!(
            Toolchain::new(toolchain, &account).stop().unwrap(),
            Stop::Stopped
        );
    }
}
