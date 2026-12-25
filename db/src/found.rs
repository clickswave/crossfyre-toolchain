//! What each engine's scans found, said and how far they got, kept in the tables every
//! engine has, and read back the same way from each: by the `scan_info` and `findings`
//! operations of its daemon, which the MCP server and the dashboards ask. Nothing reads
//! another engine's tables, and nothing outside an engine opens them.
//!
//! A daemon keeps a scan's events through a [`Keeper`] as it relays them: a finding (an
//! engine's `finding`, or its `result` or `takeover`) as a row of `findings`, a log line
//! as one of `logs`, the error that ended it as one too, and progress on the scan's row, at
//! most about once a second. A daemon that takes its events through [`Keeper::next`] has
//! the count of a capped scan's requests written that often too, whatever the scan says,
//! and the row of a scan with neither marked as changed about once a minute, so the row
//! says when a scan that broke off last ran.

use crate::scans::{safe_stream, safe_text};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;

/// How often a scan's progress is written at most.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// How often the row of a running scan with nothing to write is marked as changed.
const MARKED_EVERY: Duration = Duration::from_secs(60);

/// The most findings one `findings` request is answered with.
pub const FINDINGS_AT_MOST: i64 = 500;

/// The fields of a finding that say what was learned of it, which another run of its scan
/// can learn otherwise, such as a name's records. They are no part of what makes it the
/// finding it is, so it is kept once however they change, with the last of them.
#[derive(Clone, Copy)]
pub struct Learned {
    pub fields: &'static [&'static str],
    /// Whether the finding kept, the first, gives way to the same one come again, when both
    /// say something in them. One kept without them always does.
    pub gives_way: fn(&Value, &Value) -> bool,
}

/// Keeps what one scan's events say, as its daemon relays them.
pub struct Keeper {
    pool: PgPool,
    scan: Option<String>,
    /// When progress was last written, and the progress said since and not written.
    written: Option<Instant>,
    pending: Option<Value>,
    /// When the row was last marked as changed with nothing to write on it.
    marked: Option<Instant>,
    /// The sends the scan's cap let through, kept as `requests` in its progress.
    sends: Option<Arc<AtomicU64>>,
    /// The requests the scan's row already held when this run first wrote, from an
    /// earlier run of a scan taken up again, which this run's count adds to.
    before: Option<u64>,
    learned: Learned,
}

impl Keeper {
    /// For scan `scan` on `pool`, or for nothing when the scan could not be kept.
    pub fn new(pool: &PgPool, scan: Option<&str>) -> Self {
        Self {
            pool: pool.clone(),
            scan: scan.map(str::to_string),
            written: None,
            pending: None,
            marked: None,
            sends: None,
            before: None,
            learned: Learned {
                fields: &[],
                gives_way: |_, _| false,
            },
        }
    }

    /// Keep a finding once whatever it says in the fields of `learned`, with what was
    /// last learned in them.
    pub fn learning(mut self, learned: Learned) -> Self {
        self.learned = learned;
        self
    }

    /// Keep `sends`, the count of a capped scan's requests (see `transport::limit`), as
    /// `requests` in the scan's progress, so whoever reads the row back knows what the
    /// scan cost its target. A scan taken up again adds its count to the one its row
    /// kept. A scan with no cap has no count.
    pub fn counting(mut self, sends: Option<Arc<AtomicU64>>) -> Self {
        self.sends = sends;
        self
    }

    /// Keep what `event` says. A failure is only said: a scan goes on whether or not what
    /// it found could be kept.
    pub async fn event(&mut self, event: &Value) {
        let Some(scan) = self.scan.clone() else {
            return;
        };
        let kept = match event["type"].as_str().unwrap_or_default() {
            "finding" => self.found(&scan, &event["data"]).await,
            "result" | "takeover" => {
                let mut data = event.clone();
                if let Some(o) = data.as_object_mut() {
                    o.remove("operation_id");
                }
                self.found(&scan, &data).await
            }
            "log" => match event["message"].as_str() {
                Some(message) => {
                    let level = event["level"]
                        .as_str()
                        .or(event["log_level"].as_str())
                        .unwrap_or("info");
                    crate::scans::log(&self.pool, Some(&scan), level, message).await
                }
                None => Ok(()),
            },
            "progress" => {
                let mut progress = event.clone();
                if let Some(o) = progress.as_object_mut() {
                    o.remove("type");
                    o.remove("operation_id");
                }
                without_nul(&mut progress);
                self.pending = Some(progress);
                if self.written.is_none_or(|at| at.elapsed() >= PROGRESS_EVERY) {
                    self.flush().await
                } else {
                    Ok(())
                }
            }
            "done" => self.flush().await,
            // What ended it is said with its notes.
            "error" => {
                let said = match event["message"].as_str() {
                    Some(message) => {
                        crate::scans::log(&self.pool, Some(&scan), "error", message).await
                    }
                    None => Ok(()),
                };
                said.and(self.flush().await)
            }
            _ => Ok(()),
        };
        if let Err(e) = kept {
            eprintln!("[db] could not keep what scan {scan} said: {e}");
        }
    }

    /// The next of the scan's `events`, or None when there are no more. While it waits,
    /// and between events that come faster, the count of a capped scan's requests is
    /// written about once a second, so a scan that says no progress has one on its row
    /// while it runs. The row of a scan with no cap that says none is marked as changed
    /// about once a minute.
    pub async fn next<T>(&mut self, events: &mut UnboundedReceiver<T>) -> Option<T> {
        loop {
            let left = self.written.map_or(Duration::ZERO, |at| {
                PROGRESS_EVERY.saturating_sub(at.elapsed())
            });
            if left.is_zero() {
                if let Err(e) = self.flush().await {
                    eprintln!("[db] could not keep how far a scan got: {e}");
                }
                continue;
            }
            if let Ok(next) = tokio::time::timeout(left, events.recv()).await {
                return next;
            }
        }
    }

    /// Write the progress said and not yet written, as a scan's end does. With none, and
    /// no count to keep, the row is marked as changed when it was not for a minute.
    pub async fn flush(&mut self) -> Result<(), sqlx::Error> {
        self.written = Some(Instant::now());
        let Some(scan) = self.scan.as_deref() else {
            return Ok(());
        };
        let requests = match &self.sends {
            None => None,
            Some(sends) => {
                let before = match self.before {
                    Some(before) => before,
                    None => {
                        let kept: Option<Option<i64>> = sqlx::query_scalar(
                            "SELECT CASE WHEN jsonb_typeof(progress->'requests') = 'number' \
                             THEN least((progress->>'requests')::numeric, 9223372036854775807)\
                             ::bigint END FROM scans WHERE id = $1",
                        )
                        .bind(scan)
                        .fetch_optional(&self.pool)
                        .await?;
                        let before = kept.flatten().unwrap_or(0).max(0) as u64;
                        self.before = Some(before);
                        before
                    }
                };
                Some(before.saturating_add(sends.load(Ordering::Relaxed)))
            }
        };
        let Some(mut progress) = self.pending.take() else {
            // Nothing new said, and still the count to keep, as at a scan's end.
            let Some(n) = requests else {
                if self.marked.is_some_and(|at| at.elapsed() < MARKED_EVERY) {
                    return Ok(());
                }
                self.marked = Some(Instant::now());
                return sqlx::query("UPDATE scans SET updated_at = now() WHERE id = $1")
                    .bind(scan)
                    .execute(&self.pool)
                    .await
                    .map(|_| ());
            };
            return sqlx::query(
                "UPDATE scans SET progress = (CASE WHEN jsonb_typeof(progress) = 'object' \
                 THEN progress ELSE '{}'::jsonb END) || jsonb_build_object('requests', $2::bigint), \
                 updated_at = now() WHERE id = $1",
            )
            .bind(scan)
            .bind(i64::try_from(n).unwrap_or(i64::MAX))
            .execute(&self.pool)
            .await
            .map(|_| ());
        };
        if let (Some(n), Some(o)) = (requests, progress.as_object_mut()) {
            o.insert("requests".into(), json!(n));
        }
        sqlx::query("UPDATE scans SET progress = $2::jsonb, updated_at = now() WHERE id = $1")
            .bind(scan)
            .bind(progress.to_string())
            .execute(&self.pool)
            .await
            .map(|_| ())
    }

    /// Keep `data`, a finding of scan `scan`, with no credential in it, once: made safe as
    /// a line an engine sends is (see [`safe_stream`]), so a header said in its text keeps
    /// its name and not its value. One kept already takes what this one learned (see
    /// [`Learned`]).
    async fn found(&self, scan: &str, data: &Value) -> Result<(), sqlx::Error> {
        let mut kept = safe_stream(data);
        without_nul(&mut kept);
        let kind = kept["type"].as_str().unwrap_or_default().to_string();
        let check = kept["template"]
            .as_str()
            .or(kept["template_id"].as_str())
            .map(str::to_string);
        let made = sqlx::query(
            "INSERT INTO findings (scan_id, kind, check_id, data, digest) \
             VALUES ($1, $2, $3, $4::jsonb, md5(($4::jsonb - 'proof' - $5::text[])::text)) \
             ON CONFLICT (scan_id, digest) DO NOTHING",
        )
        .bind(scan)
        .bind(kind)
        .bind(check)
        .bind(kept.to_string())
        .bind(self.learned.fields)
        .execute(&self.pool)
        .await?;
        let learned = |f: &Value| self.learned.fields.iter().any(|name| f.get(name).is_some());
        if made.rows_affected() > 0 || !learned(&kept) {
            return Ok(());
        }
        // Read and then written, as nothing else keeps findings of a running scan.
        let before: Option<(i64, Value)> = sqlx::query_as(
            "SELECT id, data FROM findings \
             WHERE scan_id = $1 AND digest = md5(($2::jsonb - 'proof' - $3::text[])::text)",
        )
        .bind(scan)
        .bind(kept.to_string())
        .bind(self.learned.fields)
        .fetch_optional(&self.pool)
        .await?;
        let Some((id, before)) = before else {
            return Ok(());
        };
        if learned(&before) && !(self.learned.gives_way)(&before, &kept) {
            return Ok(());
        }
        sqlx::query("UPDATE findings SET data = $2::jsonb WHERE id = $1")
            .bind(id)
            .bind(kept.to_string())
            .execute(&self.pool)
            .await
            .map(|_| ())
    }
}

/// `value` with U+FFFD in place of each U+0000 in its text, as PostgreSQL keeps no text that
/// holds one: a finding that says what its target sent would not be kept for one byte of it.
fn without_nul(value: &mut Value) {
    match value {
        Value::String(text) if text.contains('\0') => *text = text.replace('\0', "\u{FFFD}"),
        Value::Array(items) => items.iter_mut().for_each(without_nul),
        Value::Object(map) => {
            if map.keys().any(|key| key.contains('\0')) {
                *map = std::mem::take(map)
                    .into_iter()
                    .map(|(key, v)| (key.replace('\0', "\u{FFFD}"), v))
                    .collect();
            }
            map.values_mut().for_each(without_nul);
        }
        _ => {}
    }
}

/// A kept finding: its id, scan, kind, check and what was kept of it.
pub async fn finding(pool: &PgPool, id: i64) -> Result<Option<Value>, sqlx::Error> {
    let row: Option<FindingRow> = sqlx::query_as(&format!("{FINDING_COLUMNS} WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(finding_json))
}

/// The target of scan `id` as it is kept, its secrets left out.
pub async fn scan_target(pool: &PgPool, id: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT target FROM scans WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

const FINDING_COLUMNS: &str = "SELECT id, scan_id, kind, coalesce(check_id, ''), data, \
     to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM findings";

type FindingRow = (i64, String, String, String, Value, String);

fn finding_json((id, scan, kind, check, data, found): FindingRow) -> Value {
    json!({"id": id, "scan": scan, "kind": kind, "check": check, "data": data, "found": found})
}

/// What a daemon answers a `finding` request with: finding `id` as it was kept, or that
/// there is none.
pub async fn answer_finding(pool: &PgPool, id: i64) -> Value {
    match finding(pool, id).await {
        Ok(Some(found)) => json!({"status": "completed", "finding": found}),
        Ok(None) => json!({"status": "error", "message": format!("no finding {id} is kept here")}),
        Err(e) => {
            json!({"status": "error", "message": format!("could not read finding {id}: {e}")})
        }
    }
}

/// What a daemon answers a `findings` request with: what its scans found, oldest first,
/// of scan `scan` when one is named, after finding `after` when one is, at most `limit`
/// of them and never more than [`FINDINGS_AT_MOST`].
pub async fn answer_findings(
    pool: &PgPool,
    scan: Option<&str>,
    after: Option<i64>,
    limit: i64,
) -> Value {
    let rows: Result<Vec<FindingRow>, _> = sqlx::query_as(&format!(
        "{FINDING_COLUMNS} WHERE ($1::text IS NULL OR scan_id = $1) AND id > $2 \
         ORDER BY id LIMIT $3"
    ))
    .bind(scan)
    .bind(after.unwrap_or(0))
    .bind(limit.clamp(1, FINDINGS_AT_MOST))
    .fetch_all(pool)
    .await;
    match rows {
        Ok(rows) => json!({
            "status": "completed",
            "findings": rows.into_iter().map(finding_json).collect::<Vec<_>>(),
        }),
        Err(e) => json!({
            "status": "error",
            "message": format!("could not read the findings: {e}"),
        }),
    }
}

/// What a daemon answers a `scan_info` request with: scan `id` as it was kept, with how far it
/// got, what it said, and how many findings it kept, by severity. An id nothing was kept
/// under is said to be none.
pub async fn answer_scan(pool: &PgPool, id: &str) -> Value {
    match scan(pool, id).await {
        Ok(Some(scan)) => json!({"status": "completed", "scan": scan}),
        Ok(None) => json!({"status": "error", "message": format!("no scan {id} is kept here")}),
        Err(e) => json!({"status": "error", "message": format!("could not read scan {id}: {e}")}),
    }
}

/// The most of a scan's log lines a `scan_info` answer holds, the latest.
const NOTES_AT_MOST: i64 = 50;

async fn scan(pool: &PgPool, id: &str) -> Result<Option<Value>, sqlx::Error> {
    let row: Option<(String, String, String, String, String, Value, Value)> = sqlx::query_as(
        "SELECT id, target, status, \
         to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
         to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
         params, progress FROM scans WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let Some((id, target, status, created_at, updated_at, settings, progress)) = row else {
        return Ok(None);
    };
    let mut notes: Vec<(String, String)> = sqlx::query_as(
        "SELECT level, message FROM logs WHERE scan_id = $1 ORDER BY id DESC LIMIT $2",
    )
    .bind(&id)
    .bind(NOTES_AT_MOST)
    .fetch_all(pool)
    .await?;
    notes.reverse();
    let counts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT coalesce(data->>'severity', ''), count(*) FROM findings WHERE scan_id = $1 \
         GROUP BY 1 ORDER BY 1",
    )
    .bind(&id)
    .fetch_all(pool)
    .await?;
    let total: i64 = counts.iter().map(|(_, n)| n).sum();
    let by_severity: serde_json::Map<String, Value> = counts
        .into_iter()
        .filter(|(sev, _)| !sev.is_empty())
        .map(|(sev, n)| (sev, json!(n)))
        .collect();
    Ok(Some(json!({
        "id": id,
        "target": target,
        "status": status,
        "created_at": created_at,
        "updated_at": updated_at,
        "settings": settings,
        "progress": progress,
        "notes": notes
            .into_iter()
            .map(|(level, message)| json!({"level": level, "message": safe_text(&message)}))
            .collect::<Vec<_>>(),
        "findings": total,
        "by_severity": by_severity,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scans::{Asked, Key, Status};

    /// An engine of the tests' own, with only the tables every engine has.
    const ENGINE: crate::Engine = crate::Engine {
        name: "found_test",
        schema: "found_test",
        version: "0.0.1",
        migrations: &[],
    };

    async fn started(pool: &PgPool) -> crate::scans::Running {
        crate::scans::start(
            pool,
            Asked::new("https://app.test", r#"{"target":"https://app.test"}"#),
            Key::Settings("k"),
            true,
        )
        .await
        .expect("started")
    }

    /// What a target sent is kept whatever it holds: a NUL, which PostgreSQL keeps in no
    /// text, is kept as U+FFFD, in a finding, its keys, a log line and the progress.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn what_holds_a_nul_is_kept() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let pool = scratch.pool.clone();
        let running = started(&pool).await;
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        for event in [
            json!({"type": "result", "port": 3306, "banner": "J\0\0", "seen": [{"a\0": "\0b"}]}),
            json!({"type": "log", "level": "warn", "message": "it said \0"}),
            json!({"type": "progress", "at": "x\0"}),
        ] {
            keeper.event(&event).await;
        }
        let rows = answer_findings(&pool, Some(&running.id), None, 10).await;
        assert_eq!(
            rows["findings"][0]["data"],
            json!({"type": "result", "port": 3306, "banner": "J\u{FFFD}\u{FFFD}",
                "seen": [{"a\u{FFFD}": "\u{FFFD}b"}]}),
            "{rows}"
        );
        let scan = answer_scan(&pool, &running.id).await;
        assert_eq!(
            scan["scan"]["notes"],
            json!([{"level": "warn", "message": "it said \u{FFFD}"}]),
            "{scan}"
        );
        assert_eq!(
            scan["scan"]["progress"],
            json!({"at": "x\u{FFFD}"}),
            "{scan}"
        );
        crate::scans::finish(running, Status::Completed)
            .await
            .expect("finished");
        scratch.done().await;
    }

    /// A scan's findings are kept once each, with no credential, under their kind and
    /// check; its log lines are its notes; its progress is on its row, its last said
    /// written at its end; and each is read back by the `scan_info` and `findings` answers.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_scan_is_kept_as_it_goes_and_read_back() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let pool = scratch.pool.clone();
        let running = started(&pool).await;
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        let found = |token: &str, hash: &str| {
            json!({"type": "finding", "data": {
                "type": "vulnerability", "template": "t1", "severity": "high", "name": "n",
                "matched_at": format!("https://app.test/x?token={token}"),
                "proof": {"response_sha256": hash},
            }})
        };
        keeper.event(&found("first", "aa")).await;
        keeper.event(&found("rotated", "bb")).await;
        keeper
            .event(
                &json!({"type": "result", "operation_id": "op", "host": "app.test",
                           "port": 443, "status": "open", "banner": "Set-Cookie: s=c-secret"}),
            )
            .await;
        keeper
            .event(&json!({"type": "log", "message": "fetch of https://app.test/?token=l-secret"}))
            .await;
        keeper
            .event(&json!({"type": "progress", "processed": 1, "total": 9}))
            .await;
        keeper
            .event(&json!({"type": "progress", "processed": 5, "total": 9}))
            .await;
        keeper
            .event(&json!({"type": "error", "message": "the target went away"}))
            .await;
        crate::scans::finish(running, Status::Failed).await.unwrap();

        let all = answer_findings(&pool, None, None, 100).await;
        let rows = all["findings"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{all}");
        assert_eq!(rows[0]["kind"], "vulnerability");
        assert_eq!(rows[0]["check"], "t1");
        assert_eq!(rows[0]["data"]["matched_at"], "https://app.test/x?token=");
        assert_eq!(rows[1]["kind"], "result");
        assert!(rows[1]["data"].get("operation_id").is_none());
        let text = all.to_string();
        assert!(
            !text.contains("c-secret") && !text.contains("first"),
            "{text}"
        );
        let after = answer_findings(&pool, None, rows[0]["id"].as_i64(), 100).await;
        assert_eq!(after["findings"].as_array().unwrap().len(), 1);
        let id = rows[0]["scan"].as_str().unwrap();
        assert_eq!(
            answer_findings(&pool, Some("another"), None, 100).await["findings"],
            json!([])
        );

        let scan = answer_scan(&pool, id).await;
        assert_eq!(scan["status"], "completed", "{scan}");
        let scan = &scan["scan"];
        assert_eq!(scan["status"], "failed");
        assert_eq!(scan["progress"], json!({"processed": 5, "total": 9}));
        assert_eq!(scan["findings"], 2);
        assert_eq!(scan["by_severity"], json!({"high": 1}));
        assert_eq!(
            scan["notes"],
            json!([
                {"level": "info", "message": "fetch of https://app.test/?token="},
                {"level": "error", "message": "the target went away"},
            ])
        );
        let listed = crate::scans::list(&pool, 10).await.unwrap();
        assert_eq!(listed[0].findings, 2);
        assert_eq!(listed[0].by_severity, json!({"high": 1}));
        let first = answer_finding(&pool, rows[0]["id"].as_i64().unwrap()).await;
        assert_eq!(first["finding"]["data"]["proof"]["response_sha256"], "aa");
        assert_eq!(
            answer_finding(&pool, 999).await["message"],
            "no finding 999 is kept here"
        );
        assert_eq!(
            answer_scan(&pool, "nothing").await["message"],
            "no scan nothing is kept here"
        );
        scratch.done().await;
    }

    /// A finding is kept once whatever was learned of it, with the last the one before it gives
    /// way to: one that comes without it takes nothing away.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_finding_is_kept_once_with_what_was_last_learned_of_it() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let pool = scratch.pool.clone();
        let running = started(&pool).await;
        let mut keeper = Keeper::new(&pool, Some(&running.id)).learning(Learned {
            fields: &["dns", "severity"],
            gives_way: |kept, found| {
                kept["dns"]["answer"] != "resolves" && found["dns"]["answer"] != "unanswered"
            },
        });
        let plain = json!({"type": "result", "subdomain": "a.app.test", "source": "crtsh"});
        let with = |dns: Value, severity: Option<&str>| {
            let mut found = plain.clone();
            found["dns"] = dns;
            if let Some(severity) = severity {
                found["severity"] = json!(severity);
            }
            found
        };
        let unanswered = with(json!({"answer": "unanswered"}), None);
        let dangling = with(
            json!({"answer": "dangling", "cname": ["gone.test"]}),
            Some("low"),
        );
        let one = with(json!({"answer": "resolves", "a": ["::1", "::2"]}), None);
        let other = with(json!({"answer": "resolves", "a": ["::2", "::1"]}), None);
        for (said, kept) in [
            (&plain, &plain),
            (&unanswered, &unanswered),
            (&dangling, &dangling),
            (&unanswered, &dangling),
            (&plain, &dangling),
            (&one, &one),
            (&other, &one),
        ] {
            keeper.event(said).await;
            let all = answer_findings(&pool, None, None, 100).await;
            let rows = all["findings"].as_array().expect("rows");
            assert_eq!(rows.len(), 1, "{all}");
            assert_eq!(&rows[0]["data"], kept, "after {said}");
        }
        // Another name is another finding.
        let mut b = other.clone();
        b["subdomain"] = json!("b.app.test");
        keeper.event(&b).await;
        assert_eq!(answer_scan(&pool, &running.id).await["scan"]["findings"], 2);
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// Progress said more often than once a second is written at most once a second, and
    /// what is said last is never lost.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn progress_is_written_about_once_a_second() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let pool = scratch.pool.clone();
        let running = started(&pool).await;
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        let progress = |n: u64| json!({"type": "progress", "processed": n});
        keeper.event(&progress(1)).await;
        for n in 2..50 {
            keeper.event(&progress(n)).await;
        }
        let read = || async {
            sqlx::query_scalar::<_, Value>("SELECT progress FROM scans")
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        assert_eq!(
            read().await,
            json!({"processed": 1}),
            "written at once, then held"
        );
        keeper.flush().await.unwrap();
        assert_eq!(read().await, json!({"processed": 49}));
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// A capped scan's requests are on its row with its progress, and a scan taken up
    /// again adds what it sends to what its earlier run kept.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_scan_taken_up_again_adds_to_the_requests_it_kept() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let pool = scratch.pool.clone();
        let running = started(&pool).await;
        let read = || async {
            sqlx::query_scalar::<_, Value>("SELECT progress FROM scans")
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        let first = Arc::new(AtomicU64::new(0));
        let mut keeper = Keeper::new(&pool, Some(&running.id)).counting(Some(Arc::clone(&first)));
        first.store(3, Ordering::Relaxed);
        keeper
            .event(&json!({"type": "progress", "processed": 1}))
            .await;
        keeper.flush().await.unwrap();
        assert_eq!(read().await, json!({"processed": 1, "requests": 3}));
        let again = Arc::new(AtomicU64::new(0));
        let mut keeper = Keeper::new(&pool, Some(&running.id)).counting(Some(Arc::clone(&again)));
        again.store(2, Ordering::Relaxed);
        keeper
            .event(&json!({"type": "progress", "processed": 2}))
            .await;
        again.store(4, Ordering::Relaxed);
        keeper.flush().await.unwrap();
        assert_eq!(read().await, json!({"processed": 2, "requests": 7}));
        // A count at the top of what the row holds stays there.
        sqlx::query("UPDATE scans SET progress = '{\"requests\": 1e30}'")
            .execute(&pool)
            .await
            .unwrap();
        let mut keeper = Keeper::new(&pool, Some(&running.id)).counting(Some(again));
        keeper.flush().await.unwrap();
        assert_eq!(read().await, json!({"requests": i64::MAX}));
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// A capped scan's requests are on its row while it runs, whether it says nothing or
    /// says a lot and no progress.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_running_scan_has_its_requests_on_its_row() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let pool = scratch.pool.clone();
        let running = started(&pool).await;
        let read = || async {
            sqlx::query_scalar::<_, Value>("SELECT progress FROM scans")
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        let sends = Arc::new(AtomicU64::new(0));
        let mut keeper = Keeper::new(&pool, Some(&running.id)).counting(Some(Arc::clone(&sends)));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let over = PROGRESS_EVERY * 5 / 2;

        // Nothing said for as long as this waits.
        sends.store(3, Ordering::Relaxed);
        let quiet = tokio::time::timeout(over, keeper.next(&mut rx)).await;
        assert!(quiet.is_err());
        assert_eq!(read().await, json!({"requests": 3}));

        // An event always there to be taken.
        sends.store(8, Ordering::Relaxed);
        let from = Instant::now();
        while from.elapsed() < over {
            tx.send(()).unwrap();
            assert_eq!(keeper.next(&mut rx).await, Some(()));
        }
        assert_eq!(read().await, json!({"requests": 8}));
        drop(tx);
        assert_eq!(keeper.next(&mut rx).await, None);
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// A scan with no cap that says no progress has its row marked as changed while it runs,
    /// about once a minute, and what the row holds is left as it is.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_running_scan_that_says_no_progress_marks_its_row_as_changed() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let pool = scratch.pool.clone();
        let running = started(&pool).await;
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        let (_tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        // Whether the row, last changed 8 days ago, is marked while the keeper waits.
        let mut marks = async |keeper: &mut Keeper| -> bool {
            sqlx::query("UPDATE scans SET updated_at = now() - interval '8 days'")
                .execute(&pool)
                .await
                .unwrap();
            let quiet = tokio::time::timeout(PROGRESS_EVERY * 5 / 2, keeper.next(&mut rx)).await;
            assert!(quiet.is_err());
            sqlx::query_scalar("SELECT updated_at > now() - interval '1 minute' FROM scans")
                .fetch_one(&pool)
                .await
                .unwrap()
        };
        assert!(marks(&mut keeper).await);
        assert!(!marks(&mut keeper).await, "marked seconds ago");
        keeper.marked = Instant::now().checked_sub(MARKED_EVERY);
        assert!(marks(&mut keeper).await, "marked a minute ago");
        let progress: Value = sqlx::query_scalar("SELECT progress FROM scans")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(progress, json!({}));
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }
}
