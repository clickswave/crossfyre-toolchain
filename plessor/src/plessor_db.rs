//! What plessor keeps: its scans, the plan of each template scan with the state of every
//! template in it, and each replay of a finding's proof. What each scan found is in the
//! findings table every engine has (see [`cfx_db::found`]).

use crate::ledger::{Ledger, Planned, Planning, State};
use cfx_db::found::{END_WITHIN, WRITE_WITHIN, unanswered};
use cfx_db::scans::{Key, Running, Status};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Why a scan other than a template scan is not taken up again.
const NOT_A_TEMPLATE_SCAN: &str =
    "keeps nothing to carry on from, as only a template scan does: run it again";

/// How long after a template scan last changed the same request still takes it up again.
/// Later, what it had found is old news, and the request is a new scan.
const TAKEN_UP_WITHIN: Duration = Duration::from_secs(24 * 3600);

/// How long a scan waits for its plan to be kept, or read when it is taken up again.
const PLAN_WITHIN: Duration = Duration::from_secs(10);

/// How long a database that did not answer is not asked again.
const ASKED_AGAIN_AFTER: Duration = Duration::from_secs(1);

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
                .acquire_timeout(Duration::from_millis(100))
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
            owed: Default::default(),
        }
    }
}

/// One template scan's [`Ledger`], kept in plessor's tables. A plan or a state the database
/// does not answer for is held for a later write, as a [`cfx_db::found::Keeper`] holds what
/// the scan found, so that the scan goes on meanwhile.
pub struct ScanLedger {
    db: PlessorDb,
    scan: Option<String>,
    owed: tokio::sync::Mutex<Owed>,
}

/// What a [`ScanLedger`] has not written yet.
#[derive(Default)]
struct Owed {
    /// The digest of the templates and the plan made of them, when it is not written.
    plan: Option<(String, Vec<Planned>)>,
    /// The last state of each template it is not written of.
    states: BTreeMap<String, State>,
    /// When the database did not answer the last write.
    away: Option<Instant>,
}

impl ScanLedger {
    /// Write the plan and the states not written yet. Whether none is left: a database that
    /// does not answer in [`WRITE_WITHIN`] is not waited for. What it refuses is said and not
    /// tried again.
    pub async fn flush(&self) -> bool {
        self.write(&mut *self.owed.lock().await).await
    }

    /// Write the plan and the states not written yet, at the end of the scan. A database that
    /// does not answer is asked again each second, for [`END_WITHIN`].
    pub async fn end(&self) {
        let from = Instant::now();
        while !self.flush().await {
            if from.elapsed() >= END_WITHIN {
                let owed = self.owed.lock().await;
                let left = owed.states.len();
                let plan = if owed.plan.is_some() {
                    "the scan's plan and "
                } else {
                    ""
                };
                eprintln!("[plessor] {plan}the states of {left} templates were not kept");
                return;
            }
            tokio::time::sleep(ASKED_AGAIN_AFTER).await;
        }
    }

    async fn write(&self, owed: &mut Owed) -> bool {
        let Some(scan) = &self.scan else {
            return true;
        };
        if owed.plan.is_none() && owed.states.is_empty() {
            return true;
        }
        let (ids, states): (Vec<&str>, Vec<&str>) = (owed.states.iter())
            .map(|(id, state)| (id.as_str(), state.as_str()))
            .unzip();
        let write = async {
            let mut tx = self.db.pool.begin().await?;
            // What the templates of an old plan found stays when a plan is written late: this
            // run may have found it again by now.
            if let Some((pack, templates)) = &owed.plan
                && planned_from(&mut tx, scan).await?.as_ref() != Some(pack)
            {
                write_plan(&mut tx, scan, pack, templates).await?;
            }
            sqlx::query(
                "UPDATE template_states t SET state = s.state, updated_at = now() \
                 FROM unnest($2::text[], $3::text[]) AS s (id, state) \
                 WHERE t.scan_id = $1 AND t.template_id = s.id",
            )
            .bind(scan)
            .bind(ids)
            .bind(states)
            .execute(&mut *tx)
            .await?;
            tx.commit().await
        };
        match tokio::time::timeout(WRITE_WITHIN, write).await {
            Err(_) => {
                owed.away = Some(Instant::now());
                return false;
            }
            Ok(Err(e)) if unanswered(&e) => {
                owed.away = Some(Instant::now());
                return false;
            }
            Ok(Err(e)) => eprintln!("[plessor] could not keep where its templates are: {e}"),
            Ok(Ok(())) => {}
        }
        *owed = Owed::default();
        true
    }

    async fn make_plan(
        &self,
        scan: &str,
        pack: &str,
        templates: &[Planned],
    ) -> Result<Planning, sqlx::Error> {
        let mut tx = self.db.pool.begin().await?;
        let had = planned_from(&mut tx, scan).await?;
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
        write_plan(&mut tx, scan, pack, templates).await?;
        tx.commit().await?;
        Ok(Planning {
            replanned: had.is_some(),
            ..Planning::default()
        })
    }
}

/// The digest of the templates scan `scan` was planned from, if it was.
async fn planned_from(
    db: &mut sqlx::PgConnection,
    scan: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT pack FROM plans WHERE scan_id = $1")
        .bind(scan)
        .fetch_optional(db)
        .await
}

/// Write the plan of scan `scan`, in place of the one it had.
async fn write_plan(
    db: &mut sqlx::PgConnection,
    scan: &str,
    pack: &str,
    templates: &[Planned],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM template_states WHERE scan_id = $1")
        .bind(scan)
        .execute(&mut *db)
        .await?;
    sqlx::query(
        "INSERT INTO plans (scan_id, pack) VALUES ($1, $2) \
         ON CONFLICT (scan_id) DO UPDATE SET pack = $2",
    )
    .bind(scan)
    .bind(pack)
    .execute(&mut *db)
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
        rows.build().execute(&mut *db).await?;
    }
    Ok(())
}

impl Ledger for ScanLedger {
    async fn plan(&self, pack: &str, templates: &[Planned]) -> Planning {
        let Some(scan) = &self.scan else {
            return Planning::default();
        };
        let made = tokio::time::timeout(PLAN_WITHIN, self.make_plan(scan, pack, templates)).await;
        let why = match made {
            Ok(Ok(planning)) => return planning,
            Ok(Err(e)) if !unanswered(&e) => {
                eprintln!("[plessor] could not keep the scan's plan: {e}");
                return Planning::default();
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "no answer in time".to_string(),
        };
        eprintln!("[plessor] the scan's plan waits for the database: {why}");
        let mut owed = self.owed.lock().await;
        owed.plan = Some((pack.to_string(), templates.to_vec()));
        owed.away = Some(Instant::now());
        Planning::default()
    }

    async fn state(&self, id: &str, state: State) {
        if self.scan.is_none() {
            return;
        }
        let mut owed = self.owed.lock().await;
        owed.states.insert(id.to_string(), state);
        if owed.away.is_none_or(|at| at.elapsed() >= ASKED_AGAIN_AFTER) {
            self.write(&mut owed).await;
        }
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

    /// A template scan is not held up at each of its templates by a database that is away.
    #[tokio::test]
    async fn a_scan_goes_on_while_the_database_is_away() {
        let (port, _held) = cfx_db::testing::closed_port();
        let away = sqlx::postgres::PgConnectOptions::new()
            .host("127.0.0.1")
            .port(port)
            .username("none")
            .database("none");
        let db = PlessorDb::new(sqlx::PgPool::connect_lazy_with(away));
        let ledger = db.ledger(Some("s".into()));
        let ran = async {
            for i in 0..40 {
                ledger.state(&format!("t{i}"), State::Sent).await;
            }
            ledger.flush().await
        };
        let ran = tokio::time::timeout(Duration::from_secs(12), ran).await;
        assert!(
            !ran.expect("forty templates in time"),
            "nothing was written"
        );
        let planned = tokio::time::timeout(PLAN_WITHIN * 2, ledger.plan("pack", &[])).await;
        assert_eq!(planned.expect("a plan in time"), Planning::default());
    }

    /// The last state of each template that ran while the database was away is kept once it
    /// is back, so that the scan taken up again does not run those again.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn the_states_said_while_the_database_was_away_are_kept_once_it_is_back() {
        let scratch = cfx_db::testing::Scratch::new(&ENGINE).await;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with((*scratch.pool.connect_options()).clone());
        let db = PlessorDb::new(pool.clone());
        let asked = serde_json::json!({"target": "http://app.test/"});
        let scan = db.start("scan", &asked).await.expect("kept");
        let templates = ["a", "b", "c", "d"].map(|id| Planned {
            id: id.into(),
            state: State::Queued,
            reason: None,
        });
        let ledger = db.ledger(Some(scan.id.clone()));
        ledger.plan("pack", &templates).await;
        ledger.state("a", State::Sent).await;

        let taken = pool.acquire().await.unwrap();
        ledger.state("b", State::Matched).await;
        ledger.state("b", State::Confirmed).await;
        ledger.state("c", State::Sent).await;
        assert!(!ledger.flush().await);
        let back = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(taken);
        };
        tokio::join!(ledger.end(), back);
        assert!(ledger.owed.lock().await.states.is_empty());

        let done = ledger.plan("pack", &templates).await.done;
        assert_eq!(done, ["a", "b", "c"].map(String::from).into());
        db.finish(Some(scan), Status::Stopped).await;
        pool.close().await;
        scratch.done().await;
    }

    /// A plan the database did not answer for is kept once it is back, with the states said
    /// since: of a new scan, of one taken up again under other templates, which keeps what
    /// this run found, and of one taken up under the same, which keeps the earlier states too.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_plan_made_while_the_database_was_away_is_kept_once_it_is_back() {
        let scratch = cfx_db::testing::Scratch::new(&ENGINE).await;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with((*scratch.pool.connect_options()).clone());
        let db = PlessorDb::new(pool.clone());
        let asked = serde_json::json!({"target": "http://app.test/"});
        let scan = db.start("scan", &asked).await.expect("kept");
        let planned = |ids: &[&str]| -> Vec<Planned> {
            let queued = |id: &&str| Planned {
                id: id.to_string(),
                state: State::Queued,
                reason: None,
            };
            ids.iter().map(queued).collect()
        };
        for (pack, templates, said, done) in [
            ("pack", planned(&["a", "b"]), "b", vec!["b"]),
            ("new", planned(&["b", "c", "d"]), "b", vec!["b"]),
            ("new", planned(&["b", "c", "d"]), "c", vec!["b", "c"]),
        ] {
            let ledger = db.ledger(Some(scan.id.clone()));
            let taken = pool.acquire().await.unwrap();
            assert_eq!(ledger.plan(pack, &templates).await, Planning::default());
            ledger.state(said, State::Confirmed).await;
            assert!(!ledger.flush().await);
            drop(taken);
            cfx_db::found::Keeper::new(db.pool(), Some(&scan.id))
                .event(&serde_json::json!({"type": "finding", "data": {
                    "name": pack, "template": said,
                    "matched_at": format!("http://app.test/{said}"),
                }}))
                .await;
            ledger.end().await;

            let again = db.ledger(Some(scan.id.clone()));
            let planning = again.plan(pack, &templates).await;
            let done = done.into_iter().map(String::from).collect();
            assert_eq!(planning.done, done, "{pack}, {said}");
            let found = |f: &Value| f["name"] == pack && f["template"] == said;
            assert!(planning.found.iter().any(found), "{pack}, {said}");
            let kept: Vec<String> =
                sqlx::query_scalar("SELECT template_id FROM template_states ORDER BY position")
                    .fetch_all(&pool)
                    .await
                    .unwrap();
            assert!(kept.iter().eq(templates.iter().map(|t| &t.id)), "{kept:?}");
        }
        db.finish(Some(scan), Status::Stopped).await;
        pool.close().await;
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
