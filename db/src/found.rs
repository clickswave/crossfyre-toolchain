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
//! says when a scan that broke off last ran. While the database cannot be reached the
//! events are still relayed, and what they said is written once it answers again, which the
//! end of a scan waits for ([`Keeper::end`]).

use crate::scans::{safe_stream, safe_text};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;

/// How often a scan's progress is written at most.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// How often the row of a running scan with nothing to write is marked as changed.
const MARKED_EVERY: Duration = Duration::from_secs(60);

/// How long a write may hold up what the scan says next, as one does while the database
/// cannot be reached.
pub const WRITE_WITHIN: Duration = Duration::from_secs(2);

/// How long the end of a scan waits for a database that does not answer.
pub const END_WITHIN: Duration = Duration::from_secs(30);

/// The most findings and log lines held for a database that cannot be reached.
const OWED_AT_MOST: usize = 10_000;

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

/// An engine's own write of an event, in tables only it has. It can come again for an event
/// the database did not answer for.
pub type Own = Box<
    dyn Fn(&Value) -> Pin<Box<dyn Future<Output = Result<(), sqlx::Error>> + Send>> + Send + Sync,
>;

/// Keeps what one scan's events say, as its daemon relays them.
pub struct Keeper {
    pool: PgPool,
    scan: Option<String>,
    /// When the last write of progress ended, or the last write the database did not
    /// answer, and the progress said and not written.
    written: Option<Instant>,
    pending: Option<Value>,
    /// When the row was last marked as changed with nothing to write on it.
    marked: Option<Instant>,
    /// The findings and log lines not written yet, the oldest first, and how many more
    /// than [`OWED_AT_MOST`] there were.
    owed: VecDeque<Value>,
    lost: usize,
    /// Whether the database did not answer the last write.
    away: bool,
    /// Whether the last write of what is owed was left part way, having taken its time.
    behind: bool,
    /// The sends the scan's cap let through, kept as `requests` in its progress.
    sends: Option<Arc<AtomicU64>>,
    /// The requests the scan's row already held when this run first wrote, from an
    /// earlier run of a scan taken up again, which this run's count adds to.
    before: Option<u64>,
    learned: Learned,
    own: Option<Own>,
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
            owed: VecDeque::new(),
            lost: 0,
            away: false,
            behind: false,
            sends: None,
            before: None,
            learned: Learned {
                fields: &[],
                gives_way: |_, _| false,
            },
            own: None,
        }
    }

    /// Keep a finding once whatever it says in the fields of `learned`, with what was
    /// last learned in them.
    pub fn learning(mut self, learned: Learned) -> Self {
        self.learned = learned;
        self
    }

    /// Have the engine keep each event in tables of its own as well, a `service` included.
    pub fn with_own(mut self, own: Own) -> Self {
        self.own = Some(own);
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
    /// it found could be kept. What the database does not answer for in [`WRITE_WITHIN`],
    /// or does not take in about that, is held for a later write, and none is tried for the
    /// next [`PROGRESS_EVERY`], so that a scan that finds a lot is not held up once for each.
    /// Once as much is held as may be, a database that answers takes some of it before more
    /// is, and what the scan says meanwhile waits where it is said.
    pub async fn event(&mut self, event: &Value) {
        let recent =
            |written: Option<Instant>| written.is_some_and(|w| w.elapsed() < PROGRESS_EVERY);
        if self.owed.len() >= OWED_AT_MOST && !(self.away && recent(self.written)) {
            self.write_owed().await;
        }
        if !self.hold(event) {
            return;
        }
        let kind = event["type"].as_str().unwrap_or_default();
        if recent(self.written) && (self.away || self.behind || kind == "progress") {
            return;
        }
        if matches!(kind, "progress" | "done" | "error") {
            self.flush().await;
        } else {
            self.write_owed().await;
        }
    }

    /// Take up what `event` says for the next write, and write nothing: for what a scan had
    /// said when it was stopped and nobody had read. Whether it says something to keep. With
    /// [`OWED_AT_MOST`] held already a log line is lost, the latest first, and a finding only
    /// where no log line is held.
    pub fn hold(&mut self, event: &Value) -> bool {
        if self.scan.is_none() {
            return false;
        }
        let kind = event["type"].as_str().unwrap_or_default();
        match kind {
            "service" if self.own.is_none() => return false,
            "finding" | "result" | "takeover" | "log" | "error" | "service" => {
                if self.owed.len() >= OWED_AT_MOST {
                    self.lost += 1;
                    let line = match kind {
                        "log" => None,
                        _ => self.owed.iter().rposition(|held| held["type"] == "log"),
                    };
                    let Some(line) = line else {
                        return true;
                    };
                    self.owed.remove(line);
                }
                self.owed.push_back(event.clone());
            }
            "progress" => {
                let mut progress = event.clone();
                if let Some(o) = progress.as_object_mut() {
                    o.remove("type");
                    o.remove("operation_id");
                }
                without_nul(&mut progress);
                self.pending = Some(progress);
            }
            "done" => {}
            _ => return false,
        }
        true
    }

    /// Write `event`, a finding or a log line of scan `scan`.
    async fn keep(&self, scan: &str, event: &Value) -> Result<(), sqlx::Error> {
        if let Some(own) = &self.own
            && let Err(e) = own(event).await
        {
            if unanswered(&e) {
                return Err(e);
            }
            eprintln!("[db] could not keep what scan {scan} said in the engine's own tables: {e}");
        }
        let level = match event["type"].as_str().unwrap_or_default() {
            "service" => return Ok(()),
            "finding" => return self.found(scan, &event["data"]).await,
            "result" | "takeover" => {
                let mut data = event.clone();
                if let Some(o) = data.as_object_mut() {
                    o.remove("operation_id");
                }
                return self.found(scan, &data).await;
            }
            // What ended it is said with its notes.
            "error" => "error",
            _ => event["level"]
                .as_str()
                .or(event["log_level"].as_str())
                .unwrap_or("info"),
        };
        match event["message"].as_str() {
            Some(message) => crate::scans::log(&self.pool, Some(scan), level, message).await,
            None => Ok(()),
        }
    }

    /// Write the findings and log lines not written yet, in the order they were said, up
    /// to the first the database does not answer for, and for about [`WRITE_WITHIN`], as
    /// the scan's next event waits. Whether it answered. A log line whose answer came too
    /// late is written again.
    async fn write_owed(&mut self) -> bool {
        self.behind = false;
        let Some(scan) = self.scan.clone() else {
            return true;
        };
        let from = Instant::now();
        while let Some(event) = self.owed.front() {
            if from.elapsed() >= WRITE_WITHIN {
                self.behind = true;
                self.written = Some(Instant::now());
                break;
            }
            let kept = tokio::time::timeout(WRITE_WITHIN, self.keep(&scan, event)).await;
            if !self.answered(&scan, kept) {
                return false;
            }
            self.owed.pop_front();
        }
        true
    }

    /// Whether the database answered a write that came to `kept`. What it refused is said
    /// and not tried again.
    fn answered(
        &mut self,
        scan: &str,
        kept: Result<Result<(), sqlx::Error>, tokio::time::error::Elapsed>,
    ) -> bool {
        let why = match kept {
            Err(_) => "no answer in time".to_string(),
            Ok(Err(e)) if unanswered(&e) => e.to_string(),
            Ok(kept) => {
                if let Err(e) = kept {
                    eprintln!("[db] could not keep what scan {scan} said: {e}");
                }
                self.away = false;
                return true;
            }
        };
        if !self.away {
            eprintln!("[db] what scan {scan} says waits for the database: {why}");
        }
        self.away = true;
        self.written = Some(Instant::now());
        false
    }

    /// The next of the scan's `events`, or None when there are no more. While it waits,
    /// and between events that come faster, the count of a capped scan's requests is
    /// written about once a second, so a scan that says no progress has one on its row
    /// while it runs. The row of a scan with no cap that says none is marked as changed
    /// about once a minute. While the database cannot be reached the events still come,
    /// between writes that are given up after [`WRITE_WITHIN`].
    pub async fn next<T>(&mut self, events: &mut UnboundedReceiver<T>) -> Option<T> {
        loop {
            let left = self.written.map_or(Duration::ZERO, |at| {
                PROGRESS_EVERY.saturating_sub(at.elapsed())
            });
            if left.is_zero() {
                self.flush().await;
                continue;
            }
            if let Ok(next) = tokio::time::timeout(left, events.recv()).await {
                return next;
            }
        }
    }

    /// Write what was said and is not written yet, and the count of the scan's requests.
    /// With no progress and no count to keep, the row is marked as changed when it was not
    /// for a minute. Whether all of it is written: a database that does not answer, or takes
    /// long over it, is not waited for, as an answer to a cancel should not.
    pub async fn flush(&mut self) -> bool {
        if self.write_owed().await {
            let scan = self.scan.clone().unwrap_or_default();
            let kept = tokio::time::timeout(WRITE_WITHIN, self.write_progress()).await;
            if self.answered(&scan, kept) {
                self.pending = None;
            }
        }
        // From its end, so that one that took long is not followed at once by another.
        self.written = Some(Instant::now());
        !self.away && !self.behind
    }

    /// Write all that is not written yet, at the end of a scan. A database that does not
    /// answer is asked again each second, for [`END_WITHIN`] after it last did, and what it
    /// has not taken by then is lost, and counted. A daemon calls this once its client has
    /// all the scan says.
    pub async fn end(self) {
        self.end_within(END_WITHIN).await;
    }

    async fn end_within(mut self, limit: Duration) {
        let mut answered = Instant::now();
        while !self.flush().await {
            if !self.away {
                answered = Instant::now();
            } else if answered.elapsed() >= limit {
                return;
            } else {
                tokio::time::sleep(PROGRESS_EVERY).await;
            }
        }
    }

    async fn write_progress(&mut self) -> Result<(), sqlx::Error> {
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
        let Some(mut progress) = self.pending.clone() else {
            // Nothing new said, and still the count to keep, as at a scan's end.
            let Some(n) = requests else {
                if self.marked.is_some_and(|at| at.elapsed() < MARKED_EVERY) {
                    return Ok(());
                }
                let made = sqlx::query("UPDATE scans SET updated_at = now() WHERE id = $1")
                    .bind(scan)
                    .execute(&self.pool)
                    .await;
                // One the database did not answer is made again once it does, and one it
                // refused a minute later.
                if !made.as_ref().is_err_and(unanswered) {
                    self.marked = Some(Instant::now());
                }
                return made.map(|_| ());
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

/// Whether `e` says that the database did not answer, and not that it refused. A server that
/// is stopping, or that another of its processes brought down, ends what it was running with
/// an error of its own.
pub fn unanswered(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::PoolTimedOut | sqlx::Error::Io(_) => true,
        // admin_shutdown, crash_shutdown and cannot_connect_now.
        sqlx::Error::Database(e) => {
            matches!(e.code().as_deref(), Some("57P01" | "57P02" | "57P03"))
        }
        _ => false,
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

impl Drop for Keeper {
    fn drop(&mut self) {
        let unkept = self.lost + self.owed.len();
        if unkept > 0 {
            let scan = self.scan.as_deref().unwrap_or_default();
            eprintln!("[db] {unkept} findings and log lines of scan {scan} were not kept");
        }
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

/// How many of a scan's log lines a `scan_info` answer holds: its first, where an engine
/// says what the whole scan leaves out, and its latest.
const FIRST_NOTES: i64 = 10;
const LATEST_NOTES: i64 = 40;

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
    let notes: Vec<(String, String)> = sqlx::query_as(
        "SELECT level, message FROM logs WHERE id IN ( \
         (SELECT id FROM logs WHERE scan_id = $1 ORDER BY id LIMIT $2) UNION \
         (SELECT id FROM logs WHERE scan_id = $1 ORDER BY id DESC LIMIT $3)) ORDER BY id",
    )
    .bind(&id)
    .bind(FIRST_NOTES)
    .bind(LATEST_NOTES)
    .fetch_all(pool)
    .await?;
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

    /// While the database refuses connections, which a pool tries again for half a minute,
    /// all that a scan says still comes, and so does its end, whether or not it is capped.
    #[tokio::test]
    async fn a_scan_goes_on_being_heard_while_the_database_is_away() {
        let (port, _held) = crate::testing::closed_port();
        let away = sqlx::postgres::PgConnectOptions::new()
            .host("127.0.0.1")
            .port(port)
            .username("none")
            .database("none");
        let pool = sqlx::postgres::PgPoolOptions::new().connect_lazy_with(away);
        for capped in [true, false] {
            let count = capped.then(|| Arc::new(AtomicU64::new(1)));
            let mut keeper = Keeper::new(&pool, Some("s")).counting(count);
            let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
            for port in 0..40 {
                tx.send(json!({"type": "result", "status": "open", "port": port}))
                    .unwrap();
            }
            for said in [
                json!({"type": "log", "message": "m"}),
                json!({"type": "progress", "processed": 40}),
                json!({"type": "error", "message": "e"}),
                json!({"type": "done"}),
            ] {
                tx.send(said).unwrap();
            }
            drop(tx);
            let heard = async {
                let mut heard = 0;
                while let Some(event) = keeper.next(&mut events).await {
                    keeper.event(&event).await;
                    heard += 1;
                }
                keeper.flush().await;
                heard
            };
            let heard = tokio::time::timeout(Duration::from_secs(12), heard)
                .await
                .expect("the events and the end of the scan in time");
            assert_eq!(heard, 44);
        }
    }

    /// What a scan said while the database could not be reached is on its record once it
    /// can be, each once and in the order it was said.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn what_was_said_while_the_database_was_away_is_kept_once_it_is_back() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let running = started(&scratch.pool).await;
        // A pool with its one connection taken gets none, as while the server is away.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with((*scratch.pool.connect_options()).clone());
        let taken = pool.acquire().await.unwrap();
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        let from = Instant::now();
        for port in [80, 443] {
            keeper
                .event(&json!({"type": "result", "status": "open", "port": port}))
                .await;
            keeper
                .event(&json!({"type": "log", "message": format!("{port} is open")}))
                .await;
        }
        keeper
            .event(&json!({"type": "progress", "processed": 2}))
            .await;
        assert!(from.elapsed() < WRITE_WITHIN * 2, "{:?}", from.elapsed());
        drop(taken);
        keeper.flush().await;
        let all = answer_findings(&scratch.pool, Some(&running.id), None, 100).await;
        let ports: Vec<_> = all["findings"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|f| f["data"]["port"].as_i64())
            .collect();
        assert_eq!(ports, [Some(80), Some(443)], "{all}");
        let scan = answer_scan(&scratch.pool, &running.id).await;
        assert_eq!(
            scan["scan"]["notes"],
            json!([
                {"level": "info", "message": "80 is open"},
                {"level": "info", "message": "443 is open"},
            ])
        );
        assert_eq!(scan["scan"]["progress"], json!({"processed": 2}));
        pool.close().await;
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// A result of a port scan that found `port` open.
    fn open(port: i64) -> Value {
        json!({"type": "result", "status": "open", "port": port})
    }

    /// The ports kept with scan `id`, in the order they were written.
    async fn ports(pool: &PgPool, id: &str) -> Vec<i64> {
        sqlx::query_scalar(
            "SELECT (data->>'port')::bigint FROM findings WHERE scan_id = $1 ORDER BY id",
        )
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    /// A scan that ends while the database is away waits for it, and what it holds is on
    /// its record; and it does not wait for ever.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_scan_that_ends_while_the_database_is_away_is_kept_once_it_is_back() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let running = started(&scratch.pool).await;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with((*scratch.pool.connect_options()).clone());
        let taken = pool.acquire().await.unwrap();
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        for port in [80, 443] {
            keeper.event(&open(port)).await;
        }
        let back = async {
            tokio::time::sleep(Duration::from_secs(4)).await;
            drop(taken);
        };
        tokio::join!(keeper.end(), back);
        assert_eq!(ports(&scratch.pool, &running.id).await, [80, 443]);

        let taken = pool.acquire().await.unwrap();
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        keeper.event(&open(22)).await;
        let ended = keeper.end_within(Duration::from_secs(1));
        tokio::time::timeout(Duration::from_secs(12), ended)
            .await
            .expect("an end without the database");
        drop(taken);
        pool.close().await;
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// A stopped local database leaves no socket to connect to, which is said at once and is
    /// no refusal.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn what_was_said_while_there_was_no_socket_is_kept() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let running = started(&scratch.pool).await;
        let nowhere = tempfile::tempdir().unwrap();
        let there = (*scratch.pool.connect_options()).clone();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy_with(there.clone().socket(nowhere.path()));
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        let from = Instant::now();
        keeper.event(&open(80)).await;
        assert!(from.elapsed() < WRITE_WITHIN, "said at once");
        assert_eq!((keeper.owed.len(), keeper.away), (1, true));
        pool.set_connect_options(there);
        assert!(keeper.flush().await);
        assert_eq!(ports(&scratch.pool, &running.id).await, [80]);
        pool.close().await;
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// A write that the server ends because it is stopping is made again, and one it does not
    /// get to within its limit holds up neither the next event nor the scan's own end.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_write_the_server_broke_off_is_made_again() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let running = started(&scratch.pool).await;
        let pool = sqlx::PgPool::connect_lazy_with((*scratch.pool.connect_options()).clone());
        let mut held = scratch.pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE findings, scans IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *held)
            .await
            .unwrap();
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        let from = Instant::now();
        let stopping = async {
            let mut ended = 0;
            while ended == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                ended = sqlx::query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                     WHERE wait_event_type = 'Lock'",
                )
                .execute(&scratch.pool)
                .await
                .unwrap()
                .rows_affected();
            }
        };
        let write = open(80);
        tokio::join!(keeper.event(&write), stopping);
        assert!(from.elapsed() < WRITE_WITHIN, "ended by the server");
        assert_eq!((keeper.owed.len(), keeper.away), (1, true));

        // The scan's own connection waits for the table too.
        let from = Instant::now();
        let ended = crate::scans::finish(running, Status::Completed).await;
        assert!(ended.is_err());
        assert!(from.elapsed() < Duration::from_secs(8), "{ended:?}");

        held.rollback().await.unwrap();
        assert!(keeper.flush().await);
        let kept: Vec<Value> = sqlx::query_scalar("SELECT data->'port' FROM findings")
            .fetch_all(&scratch.pool)
            .await
            .unwrap();
        assert_eq!(kept, [json!(80)]);
        pool.close().await;
        scratch.done().await;
    }

    /// What is held for a database that is back and slow is written a part at a time, with
    /// the scan's events passed on between, and all of it at the scan's end.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_long_backlog_does_not_hold_up_a_scan() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let running = started(&scratch.pool).await;
        for sql in [
            "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS \
             'BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END'",
            "CREATE TRIGGER slow BEFORE INSERT ON findings FOR EACH ROW EXECUTE FUNCTION slow()",
        ] {
            sqlx::query(sql).execute(&scratch.pool).await.unwrap();
        }
        let mut keeper = Keeper::new(&scratch.pool, Some(&running.id));
        keeper.owed = (0..20).map(open).collect();
        let from = Instant::now();
        assert!(!keeper.flush().await, "all of it was written");
        assert!(from.elapsed() < WRITE_WITHIN * 2, "{:?}", from.elapsed());
        assert!(!keeper.away);
        let from = Instant::now();
        keeper.event(&open(20)).await;
        assert!(from.elapsed() < Duration::from_millis(200), "held up again");
        keeper.end().await;
        let all: Vec<i64> = (0..=20).collect();
        assert_eq!(ports(&scratch.pool, &running.id).await, all);
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// With as much held as may be and a database that is back and slow, nothing more is
    /// taken than it makes room for, so none of what the scan says is lost.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn a_scan_that_says_more_than_a_slow_database_takes_loses_nothing() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let running = started(&scratch.pool).await;
        for sql in [
            "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS \
             'BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END'",
            "CREATE TRIGGER slow BEFORE INSERT ON findings FOR EACH ROW EXECUTE FUNCTION slow()",
        ] {
            sqlx::query(sql).execute(&scratch.pool).await.unwrap();
        }
        let mut keeper = Keeper::new(&scratch.pool, Some(&running.id));
        let held = OWED_AT_MOST as i64;
        keeper.owed = (0..held).map(open).collect();
        assert!(!keeper.flush().await, "all of it was written");
        for port in held..held + 20 {
            keeper.event(&open(port)).await;
        }
        assert!(keeper.owed.len() <= OWED_AT_MOST);
        assert_eq!(keeper.lost, 0);
        sqlx::query("DROP TRIGGER slow ON findings")
            .execute(&scratch.pool)
            .await
            .unwrap();
        keeper.end().await;
        let all: Vec<i64> = (0..held + 20).collect();
        assert_eq!(ports(&scratch.pool, &running.id).await, all);
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
        scratch.done().await;
    }

    /// Where more is said than is held for a database that is away, the log lines go before
    /// the findings do.
    #[tokio::test]
    async fn a_finding_takes_the_place_of_a_log_line() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
        let mut keeper = Keeper::new(&pool, Some("s"));
        let line = |n: usize| json!({"type": "log", "message": n});
        assert!(keeper.hold(&open(0)));
        for n in 1..OWED_AT_MOST {
            assert!(keeper.hold(&line(n)));
        }
        for event in [open(1), line(0), open(2)] {
            assert!(keeper.hold(&event));
        }
        assert_eq!((keeper.owed.len(), keeper.lost), (OWED_AT_MOST, 3));
        assert_eq!(keeper.owed[0], open(0));
        assert_eq!(keeper.owed[OWED_AT_MOST - 3], line(OWED_AT_MOST - 3));
        assert_eq!(keeper.owed[OWED_AT_MOST - 2], open(1));
        assert_eq!(keeper.owed[OWED_AT_MOST - 1], open(2));
        // With no log line left to give way, the finding said last is the one lost.
        keeper.owed = (0..OWED_AT_MOST as i64).map(open).collect();
        assert!(keeper.hold(&open(-1)));
        assert_eq!((keeper.owed.len(), keeper.lost), (OWED_AT_MOST, 4));
        assert_eq!(keeper.owed.back(), Some(&open(OWED_AT_MOST as i64 - 1)));
    }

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

    /// Of a scan that said more than an answer holds, the first lines and the latest are
    /// given, in the order they were said.
    #[tokio::test]
    #[ignore = "needs PostgreSQL's programs"]
    async fn the_first_notes_of_a_scan_are_given_with_its_latest() {
        let scratch = crate::testing::Scratch::new(&ENGINE).await;
        let pool = scratch.pool.clone();
        let running = started(&pool).await;
        let mut keeper = Keeper::new(&pool, Some(&running.id));
        let mut said = 0;
        for (upto, expected) in [
            (45, (1..=45).collect::<Vec<i64>>()),
            (60, (1..=10).chain(21..=60).collect()),
        ] {
            while said < upto {
                said += 1;
                keeper
                    .event(&json!({"type": "log", "message": said.to_string()}))
                    .await;
            }
            let scan = answer_scan(&pool, &running.id).await;
            let given: Vec<i64> = scan["scan"]["notes"]
                .as_array()
                .expect("notes")
                .iter()
                .map(|n| n["message"].as_str().unwrap().parse().unwrap())
                .collect();
            assert_eq!(given, expected, "{scan}");
        }
        crate::scans::finish(running, Status::Completed)
            .await
            .unwrap();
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
        keeper.flush().await;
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
        keeper.flush().await;
        assert_eq!(read().await, json!({"processed": 1, "requests": 3}));
        let again = Arc::new(AtomicU64::new(0));
        let mut keeper = Keeper::new(&pool, Some(&running.id)).counting(Some(Arc::clone(&again)));
        again.store(2, Ordering::Relaxed);
        keeper
            .event(&json!({"type": "progress", "processed": 2}))
            .await;
        again.store(4, Ordering::Relaxed);
        keeper.flush().await;
        assert_eq!(read().await, json!({"processed": 2, "requests": 7}));
        // A count at the top of what the row holds stays there.
        sqlx::query("UPDATE scans SET progress = '{\"requests\": 1e30}'")
            .execute(&pool)
            .await
            .unwrap();
        let mut keeper = Keeper::new(&pool, Some(&running.id)).counting(Some(again));
        keeper.flush().await;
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
        // One made while the database was away is not taken for made: a pool with its one
        // connection taken gets none.
        let one = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy_with((*pool.connect_options()).clone());
        let mut keeper = Keeper::new(&one, Some(&running.id));
        let taken = one.acquire().await.unwrap();
        keeper.flush().await;
        assert!(keeper.away);
        drop(taken);
        assert!(marks(&mut keeper).await, "marked once the database is back");
        // One the database refuses is not made again each second.
        sqlx::query("ALTER TABLE scans RENAME TO moved")
            .execute(&pool)
            .await
            .unwrap();
        keeper.marked = None;
        keeper.flush().await;
        assert!(!keeper.away && keeper.marked.is_some(), "refused");
        sqlx::query("ALTER TABLE moved RENAME TO scans")
            .execute(&pool)
            .await
            .unwrap();
        one.close().await;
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
