//! What plessor keeps: its scans, the plan of each template scan with the state of every
//! template in it, and each replay of a finding's proof. What each scan found is in the
//! findings table every engine has (see [`cfx_db::found`]).

use crate::ledger::{Ledger, Planned, Planning, State};
use cfx_db::scans::{Key, Running, Status};
use serde_json::Value;

/// Why a scan other than a template scan is not taken up again.
const NOT_A_TEMPLATE_SCAN: &str =
    "keeps nothing to carry on from, as only a template scan does: run it again";

/// How long after a template scan last changed the same request still takes it up again.
/// Later, what it had found is old news, and the request is a new scan.
const TAKEN_UP_WITHIN: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// plessor's part of the database: its schema, and the files that make its tables.
pub const ENGINE: cfx_db::Engine = cfx_db::Engine {
    name: "plessor",
    schema: "plessor",
    version: env!("CARGO_PKG_VERSION"),
    migrations: &[include_str!("../migrations/0001_plans_verifications.sql")],
};

/// plessor-authz's: the same tables, in a schema of its own, so each daemon has one.
pub const AUTHZ_ENGINE: cfx_db::Engine = cfx_db::Engine {
    name: "plessor-authz",
    schema: "plessor_authz",
    ..ENGINE
};

#[derive(Clone)]
pub struct PlessorDb {
    pool: sqlx::PgPool,
}

impl PlessorDb {
    /// plessor's tables on `pool`, a pool [`cfx_db::ensure_ready`] gave for [`ENGINE`].
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    /// A handle that has never connected and gives up at once when used, for tests of
    /// daemon paths that run without a database: their scans are not kept.
    #[cfg(test)]
    pub fn unconnected() -> Self {
        let opts = sqlx::postgres::PgConnectOptions::new()
            .host("127.0.0.1")
            .port(1)
            .username("none")
            .database("none");
        Self {
            pool: sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(std::time::Duration::from_millis(100))
                .connect_lazy_with(opts),
        }
    }

    /// The pool, for the tables every engine has.
    pub fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }

    /// Start keeping an `operation` asked for with `params`, kept as its settings with the
    /// operation in them. One with credentials is known by its id alone; one without, by
    /// its settings. A template scan with the same settings as one stopped in the last
    /// [`TAKEN_UP_WITHIN`] takes it up again and carries on with what it had not run,
    /// unless it asks for a `fresh_start`, and so does one that names a stopped scan of any
    /// age to take up in `resume`, giving its settings again, credentials included. Any other operation keeps nothing it could carry on from, so it is a new
    /// scan every time. An operation runs whether or not it could be kept, so a failure is
    /// only said, and so is a scan to take up that cannot be.
    pub async fn start(&self, operation: &str, params: &Value) -> Option<Running> {
        let mut settings = params.clone();
        let (resume, fresh) = settings.as_object_mut().map_or((None, None), |s| {
            s.insert("operation".to_string(), operation.into());
            (s.remove("resume"), s.remove("fresh_start"))
        });
        let asked = settings.to_string();
        let hash = cfx_db::scans::without_secrets(&asked);
        let key = if cfx_db::scans::carries_credentials(&asked) {
            Key::Authenticated
        } else {
            Key::Settings(&hash)
        };
        let target = ["target", "url", "endpoint"]
            .iter()
            .find_map(|k| params[*k].as_str().map(str::to_string))
            .or_else(|| {
                params["urls"].as_array().map(|urls| {
                    urls.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
            })
            .unwrap_or_else(|| operation.to_string());
        let asked = cfx_db::scans::Asked::new(&target, &asked);
        if let Some(id) = resume.as_ref().and_then(Value::as_str) {
            return match cfx_db::scans::take_up(&self.pool, id, Some(asked)).await {
                Ok((scan, _)) => Some(scan),
                Err(e) => {
                    eprintln!("[plessor] could not take up the scan asked for: {e}");
                    None
                }
            };
        }
        let fresh = operation != "scan" || fresh == Some(Value::Bool(true));
        match cfx_db::scans::start_within(&self.pool, asked, key, fresh, Some(TAKEN_UP_WITHIN))
            .await
        {
            Ok(scan) => Some(scan),
            Err(e) => {
                eprintln!("[plessor] could not keep a record of the {operation}: {e}");
                None
            }
        }
    }

    /// Stopped template scan `id` taken up again, and the request it was kept with: or
    /// why it cannot be. Only a template scan is taken up again.
    pub async fn taken_up(&self, id: &str) -> Result<(Value, Running), String> {
        let (scan, settings) = cfx_db::scans::take_up(&self.pool, id, None)
            .await
            .map_err(|e| e.to_string())?;
        if settings["operation"] != "scan" {
            self.finish(Some(scan), Status::Stopped).await;
            return Err(format!("scan {id} {NOT_A_TEMPLATE_SCAN}"));
        }
        Ok((settings, scan))
    }

    /// What this daemon answers a `scans` request with.
    pub async fn scans(&self) -> Value {
        cfx_db::scans::answer_scans(&self.pool, |scan| {
            if scan.settings["operation"] != "scan" {
                Some(NOT_A_TEMPLATE_SCAN.to_string())
            } else {
                scan.why_not()
            }
        })
        .await
    }

    /// Say where scan `scan`, if it was kept, ended.
    pub async fn finish(&self, scan: Option<Running>, status: Status) {
        if let Some(scan) = scan {
            let _ = cfx_db::scans::finish(scan, status).await;
        }
    }

    /// A replay of a proof, of finding `finding` when it was one kept here: what it came
    /// to. Kept beside the finding, which it never changes. A failure is only said.
    pub async fn verified(&self, finding: Option<i64>, proof_sha256: &str, verified: &Value) {
        let kept = sqlx::query(
            "INSERT INTO verifications (finding_id, proof_sha256, answer, evidence, status, \
             response_sha256) VALUES ($1, $2, $3, $4::jsonb, $5, $6)",
        )
        .bind(finding)
        .bind(proof_sha256)
        .bind(verified["answer"].as_str().unwrap_or_default())
        .bind(cfx_db::scans::safe_json(&verified["fired"]).to_string())
        .bind(verified["http_status"].as_i64().map(|s| s as i32))
        .bind(verified["response_sha256"].as_str().unwrap_or_default())
        .execute(&self.pool)
        .await;
        if let Err(e) = kept {
            eprintln!("[plessor] could not keep a verification: {e}");
        }
    }

    /// The [`Ledger`] of template scan `scan`.
    pub fn ledger(&self, scan: Option<String>) -> ScanLedger {
        ScanLedger {
            db: self.clone(),
            scan,
        }
    }
}

/// One template scan's [`Ledger`], kept in plessor's tables.
pub struct ScanLedger {
    db: PlessorDb,
    scan: Option<String>,
}

impl ScanLedger {
    async fn make_plan(
        &self,
        scan: &str,
        pack: &str,
        templates: &[Planned],
    ) -> Result<Planning, sqlx::Error> {
        let mut tx = self.db.pool.begin().await?;
        let had: Option<String> = sqlx::query_scalar("SELECT pack FROM plans WHERE scan_id = $1")
            .bind(scan)
            .fetch_optional(&mut *tx)
            .await?;
        if had.as_deref() == Some(pack) {
            let done: Vec<String> = sqlx::query_scalar(
                "SELECT template_id FROM template_states \
                 WHERE scan_id = $1 AND state IN ('sent', 'confirmed')",
            )
            .bind(scan)
            .fetch_all(&mut *tx)
            .await?;
            let found: Vec<Value> = sqlx::query_scalar(
                "SELECT f.data FROM findings f JOIN template_states s \
                 ON s.scan_id = f.scan_id AND s.template_id = f.check_id \
                 WHERE f.scan_id = $1 AND s.state = 'confirmed' ORDER BY f.id",
            )
            .bind(scan)
            .fetch_all(&mut *tx)
            .await?;
            let started: String = sqlx::query_scalar(
                "SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') \
                 FROM scans WHERE id = $1",
            )
            .bind(scan)
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(Planning {
                done: done.into_iter().collect(),
                found,
                replanned: false,
                started: Some(started),
            });
        }
        // Starting over: what the templates of the old plan found goes with it.
        sqlx::query(
            "DELETE FROM findings WHERE scan_id = $1 AND check_id IN \
             (SELECT template_id FROM template_states WHERE scan_id = $1)",
        )
        .bind(scan)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM template_states WHERE scan_id = $1")
            .bind(scan)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO plans (scan_id, pack) VALUES ($1, $2) \
             ON CONFLICT (scan_id) DO UPDATE SET pack = $2",
        )
        .bind(scan)
        .bind(pack)
        .execute(&mut *tx)
        .await?;
        let mut rows: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
            "INSERT INTO template_states (scan_id, position, template_id, state, reason) ",
        );
        rows.push_values(templates.iter().enumerate(), |mut row, (i, t)| {
            row.push_bind(scan)
                .push_bind(i as i32)
                .push_bind(&t.id)
                .push_bind(t.state.as_str())
                .push_bind(t.reason);
        });
        rows.push(" ON CONFLICT (scan_id, template_id) DO NOTHING");
        if !templates.is_empty() {
            rows.build().execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(Planning {
            replanned: had.is_some(),
            ..Planning::default()
        })
    }
}

impl Ledger for ScanLedger {
    async fn plan(&self, pack: &str, templates: &[Planned]) -> Planning {
        let Some(scan) = &self.scan else {
            return Planning::default();
        };
        match self.make_plan(scan, pack, templates).await {
            Ok(planning) => planning,
            Err(e) => {
                eprintln!("[plessor] could not keep the scan's plan: {e}");
                Planning::default()
            }
        }
    }

    async fn state(&self, id: &str, state: State) {
        let Some(scan) = &self.scan else {
            return;
        };
        let _ = sqlx::query(
            "UPDATE template_states SET state = $3, updated_at = now() \
             WHERE scan_id = $1 AND template_id = $2",
        )
        .bind(scan)
        .bind(id)
        .bind(state.as_str())
        .execute(&self.db.pool)
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stopped template scan is carried on by the same request for a day, and says when it
    /// was started. After that, or when a fresh start is asked for, the request is a new
    /// scan with nothing found, also when the daemon of the old one had died and only the
    /// next to start said it stopped. By its id it is taken up whatever its age.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn an_old_stopped_scan_is_not_carried_on_by_the_same_request() {
        let scratch = cfx_db::testing::Scratch::new(&ENGINE).await;
        let db = PlessorDb::new(scratch.pool.clone());
        let asked = serde_json::json!({"target": "http://app.test/", "fresh_start": false});
        let templates = [Planned {
            id: "a".into(),
            state: State::Queued,
            reason: None,
        }];
        let plan = async |scan: &Running| {
            let ledger = db.ledger(Some(scan.id.clone()));
            ledger.plan("pack", &templates).await
        };
        let first = db.start("scan", &asked).await.expect("kept");
        let id = first.id.clone();
        assert_eq!(plan(&first).await, Planning::default());
        let mut keeper = cfx_db::found::Keeper::new(db.pool(), Some(&id));
        keeper
            .event(&serde_json::json!({"type": "finding", "data": {
                "name": "n", "template": "a", "matched_at": "http://app.test/a",
            }}))
            .await;
        db.ledger(Some(id.clone()))
            .state("a", State::Confirmed)
            .await;
        db.finish(Some(first), Status::Stopped).await;

        let again = db.start("scan", &asked).await.expect("kept");
        assert_eq!(again.id, id, "stopped just now");
        let planning = plan(&again).await;
        assert_eq!((planning.done.len(), planning.found.len()), (1, 1));
        assert!(planning.started.is_some());
        db.finish(Some(again), Status::Stopped).await;

        let fresh = serde_json::json!({"target": "http://app.test/", "fresh_start": true});
        let new = db.start("scan", &fresh).await.expect("kept");
        assert_ne!(new.id, id, "a fresh start was asked for");
        db.finish(Some(new), Status::Completed).await;

        // As a daemon killed a week ago left it, found by the one that starts now.
        sqlx::query(
            "UPDATE scans SET status = 'running', updated_at = now() - interval '7 days' \
             WHERE id = $1",
        )
        .bind(&id)
        .execute(db.pool())
        .await
        .unwrap();
        assert_eq!(cfx_db::scans::stop_abandoned(db.pool()).await.unwrap(), 1);
        let new = db.start("scan", &asked).await.expect("kept");
        assert_ne!(new.id, id, "last week's scan was carried on");
        assert_eq!(plan(&new).await, Planning::default());
        db.finish(Some(new), Status::Completed).await;

        let mut by_id = asked.clone();
        by_id["resume"] = id.clone().into();
        let taken = db.start("scan", &by_id).await.expect("taken up by its id");
        assert_eq!(taken.id, id);
        db.finish(Some(taken), Status::Stopped).await;
        scratch.done().await;
    }

    /// plessor-authz starts, makes its tables and keeps a scan in a schema of its own,
    /// a plain identifier where its name is not one, and none of it lands in plessor's.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn plessor_authz_keeps_its_scans_in_its_own_schema() {
        let scratch = cfx_db::testing::Scratch::new(&AUTHZ_ENGINE).await;
        let pool = scratch.pool.clone();
        let schema: String = sqlx::query_scalar("SELECT current_schema()")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(schema, "plessor_authz");
        let scan = cfx_db::scans::start(
            &pool,
            cfx_db::scans::Asked::new("http://app.test/", "{}"),
            Key::Settings("authz"),
            false,
        )
        .await
        .unwrap();
        cfx_db::scans::finish(scan, Status::Completed)
            .await
            .unwrap();
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM plessor_authz.scans")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(kept, 1);
        let plessors: Option<String> =
            sqlx::query_scalar("SELECT nspname::text FROM pg_namespace WHERE nspname = 'plessor'")
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert_eq!(plessors, None, "plessor's schema was made too");
        let recorded: (String, String) = sqlx::query_as(
            "SELECT DISTINCT schema_name, engine FROM meta.migrations WHERE schema_name = $1",
        )
        .bind("plessor_authz")
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(recorded, ("plessor_authz".into(), "plessor-authz".into()));
        scratch.done().await;
    }
}
