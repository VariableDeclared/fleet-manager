//! SQLite persistence for hosts, jobs and rollouts (rollout queries live in `rollout.rs`).
//!
//! Timestamps are stored as RFC 3339 UTC strings with millisecond precision, which sort
//! lexicographically. Structured data (facts, metrics, job specs) is stored as JSON.

use chrono::{DateTime, SecondsFormat, Utc};
use fleet_common::api::Heartbeat;
use fleet_common::host::{HostFacts, Metrics};
use fleet_common::job::{Job, JobReport, JobSpec, JobState};
use fleet_common::rollout::{Rollout, RolloutPolicy};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow};
use sqlx::{Row, SqlitePool};
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("corrupt record: {0}")]
    Corrupt(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// Schema migrations, applied in order. `PRAGMA user_version` records how many have run.
/// Never edit a released migration; append a new one.
const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE hosts (
    id          TEXT PRIMARY KEY,
    hostname    TEXT NOT NULL,
    facts       TEXT NOT NULL,
    metrics     TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);
CREATE INDEX hosts_hostname ON hosts (hostname);

CREATE TABLE jobs (
    id            TEXT PRIMARY KEY,
    host_id       TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
    spec          TEXT NOT NULL,
    state         TEXT NOT NULL,
    timeout_secs  INTEGER NOT NULL,
    output        TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    dispatched_at TEXT,
    finished_at   TEXT
);
CREATE INDEX jobs_host_state ON jobs (host_id, state);
CREATE INDEX jobs_created ON jobs (created_at);
"#,
    // 2: structured job results (e.g. patch summaries), as JSON.
    "ALTER TABLE jobs ADD COLUMN result TEXT;",
    // 3: rollouts, pending-job expiry, and reboot tracking.
    r#"
CREATE TABLE rollouts (
    id               TEXT PRIMARY KEY,
    spec             TEXT NOT NULL,
    selector         TEXT NOT NULL,
    policy           TEXT NOT NULL,
    timeout_secs     INTEGER NOT NULL,
    pending_ttl_secs INTEGER NOT NULL,
    state            TEXT NOT NULL,
    current_batch    INTEGER NOT NULL,
    total_batches    INTEGER NOT NULL,
    host_count       INTEGER NOT NULL,
    message          TEXT,
    next_batch_at    TEXT,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    finished_at      TEXT
);
CREATE INDEX rollouts_state ON rollouts (state);
CREATE INDEX rollouts_created ON rollouts (created_at);

ALTER TABLE jobs ADD COLUMN rollout_id TEXT REFERENCES rollouts (id) ON DELETE CASCADE;
ALTER TABLE jobs ADD COLUMN batch INTEGER;
ALTER TABLE jobs ADD COLUMN expires_at TEXT;
ALTER TABLE jobs ADD COLUMN boot_id_before TEXT;
CREATE INDEX jobs_rollout ON jobs (rollout_id, batch);

-- Jobs queued before this upgrade get the default one-day window rather than none.
UPDATE jobs SET expires_at = strftime('%Y-%m-%dT%H:%M:%fZ', created_at, '+1 day')
WHERE state = 'pending';
"#,
    // 4: alerting: rules, alerts, and the webhook notification outbox.
    r#"
CREATE TABLE alert_rules (
    name       TEXT PRIMARY KEY,
    rule       TEXT NOT NULL,
    source     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE alerts (
    id               TEXT PRIMARY KEY,
    rule             TEXT NOT NULL,
    host_id          TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
    hostname         TEXT NOT NULL,
    severity         TEXT NOT NULL,
    state            TEXT NOT NULL,
    summary          TEXT NOT NULL,
    value            REAL,
    started_at       TEXT NOT NULL,
    firing_at        TEXT,
    resolved_at      TEXT,
    last_notified_at TEXT,
    updated_at       TEXT NOT NULL
);
-- At most one open alert per rule and host.
CREATE UNIQUE INDEX alerts_open ON alerts (rule, host_id) WHERE state != 'resolved';
CREATE INDEX alerts_state ON alerts (state, updated_at);

CREATE TABLE notifications (
    id              TEXT PRIMARY KEY,
    webhook         TEXT NOT NULL,
    alert_id        TEXT,
    kind            TEXT NOT NULL,
    payload         TEXT NOT NULL,
    state           TEXT NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    created_at      TEXT NOT NULL,
    next_attempt_at TEXT,
    delivered_at    TEXT
);
CREATE INDEX notifications_due ON notifications (state, next_attempt_at);
CREATE INDEX notifications_alert ON notifications (webhook, alert_id, created_at);
"#,
];

// Column lists as macros so queries stay `&'static str` literals via `concat!` (sqlx 0.9
// rejects runtime-built SQL unless it is explicitly marked as audited).
macro_rules! job_cols {
    () => {
        "id, host_id, spec, state, timeout_secs, output, result, rollout_id, batch, expires_at, \
         boot_id_before, created_at, updated_at, dispatched_at, finished_at"
    };
}
pub(crate) use job_cols;
macro_rules! rollout_cols {
    () => {
        "id, spec, selector, policy, timeout_secs, pending_ttl_secs, state, current_batch, \
         total_batches, host_count, message, next_batch_at, created_at, updated_at, finished_at"
    };
}
pub(crate) use rollout_cols;
macro_rules! host_cols {
    () => {
        "id, hostname, facts, metrics, first_seen, last_seen"
    };
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostRecord {
    pub id: String,
    pub hostname: String,
    pub facts: HostFacts,
    pub metrics: Metrics,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct JobFilter {
    pub host_id: Option<String>,
    pub state: Option<JobState>,
    pub rollout_id: Option<Uuid>,
    pub limit: Option<u32>,
}

/// Time limits for new jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobLimits {
    /// From dispatch to a terminal report.
    pub timeout_secs: u64,
    /// From becoming pending to being collected by the host.
    pub pending_ttl_secs: u64,
}

impl JobLimits {
    pub fn defaults_for(spec: &JobSpec) -> Self {
        Self {
            timeout_secs: spec.default_timeout_secs(),
            pending_ttl_secs: spec.default_pending_ttl_secs(),
        }
    }
}

/// Jobs the reaper moved to a terminal state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reaped {
    /// Dispatched, running or rebooting past their timeout.
    pub timed_out: Vec<Uuid>,
    /// Pending past their deadline, never collected.
    pub expired: Vec<Uuid>,
}

#[derive(Clone)]
pub struct Store {
    pub(crate) pool: SqlitePool,
}

impl Store {
    /// Open (creating if needed) and migrate the database. Use `:memory:` for tests.
    pub async fn open(database: &str) -> Result<Self> {
        let memory = database == ":memory:";
        let opts = if memory {
            SqliteConnectOptions::from_str("sqlite::memory:")?
        } else {
            if let Some(dir) = std::path::Path::new(database).parent()
                && !dir.as_os_str().is_empty()
            {
                std::fs::create_dir_all(dir)
                    .map_err(|e| StoreError::Invalid(format!("creating {}: {e}", dir.display())))?;
            }
            SqliteConnectOptions::new()
                .filename(database)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
        }
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

        // Every connection to `:memory:` is a separate database, so pin exactly one, forever.
        let pool_opts = if memory {
            SqlitePoolOptions::new()
                .max_connections(1)
                .min_connections(1)
                .idle_timeout(None)
                .max_lifetime(None)
        } else {
            SqlitePoolOptions::new().max_connections(8)
        };
        let store = Self {
            pool: pool_opts.connect_with(opts).await?,
        };
        store.migrate().await?;
        Ok(store)
    }

    async fn migrate(&self) -> Result<()> {
        let current: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&self.pool)
            .await?;
        let current = usize::try_from(current).unwrap_or(0);
        if current > MIGRATIONS.len() {
            return Err(StoreError::Invalid(format!(
                "database schema version {current} is newer than this server supports ({}); \
                 upgrade fleet-server",
                MIGRATIONS.len()
            )));
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(current) {
            let mut tx = self.pool.begin().await?;
            sqlx::raw_sql(*sql).execute(&mut *tx).await?;
            // The version is an integer we computed, not user input.
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "PRAGMA user_version = {}",
                i + 1
            )))
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            tracing::info!(version = i + 1, "applied database migration");
        }
        Ok(())
    }

    // ----- hosts -------------------------------------------------------------------------

    pub async fn upsert_host(&self, hb: &Heartbeat, now: DateTime<Utc>) -> Result<()> {
        let now = ts(now);
        sqlx::query(
            "INSERT INTO hosts (id, hostname, facts, metrics, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT (id) DO UPDATE SET
                hostname = excluded.hostname,
                facts = excluded.facts,
                metrics = excluded.metrics,
                last_seen = excluded.last_seen",
        )
        .bind(&hb.host_id)
        .bind(&hb.facts.hostname)
        .bind(to_json(&hb.facts)?)
        .bind(to_json(&hb.metrics)?)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_hosts(&self) -> Result<Vec<HostRecord>> {
        sqlx::query(concat!(
            "SELECT ",
            host_cols!(),
            " FROM hosts ORDER BY hostname, id"
        ))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(host_from_row)
        .collect()
    }

    /// Find a host by id or hostname. Errors if a hostname is shared by several hosts.
    pub async fn find_host(&self, key: &str) -> Result<HostRecord> {
        let rows = sqlx::query(concat!(
            "SELECT ",
            host_cols!(),
            " FROM hosts WHERE id = ?1 OR hostname = ?1"
        ))
        .bind(key)
        .fetch_all(&self.pool)
        .await?;
        let mut hosts = rows.iter().map(host_from_row).collect::<Result<Vec<_>>>()?;
        // An exact id match wins over hostname matches.
        if let Some(pos) = hosts.iter().position(|h| h.id == key) {
            return Ok(hosts.swap_remove(pos));
        }
        match hosts.len() {
            0 => Err(StoreError::NotFound(format!("host '{key}' not found"))),
            1 => Ok(hosts.remove(0)),
            n => Err(StoreError::Conflict(format!(
                "hostname '{key}' matches {n} hosts; use the host id"
            ))),
        }
    }

    pub async fn delete_host(&self, id: &str) -> Result<()> {
        let res = sqlx::query("DELETE FROM hosts WHERE id = ?1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound(format!("host '{id}' not found")));
        }
        Ok(())
    }

    // ----- jobs --------------------------------------------------------------------------

    /// Create one pending job per host, atomically.
    pub async fn create_jobs(
        &self,
        host_ids: &[String],
        spec: &JobSpec,
        limits: JobLimits,
        now: DateTime<Utc>,
    ) -> Result<Vec<Job>> {
        let mut tx = self.pool.begin().await?;
        let mut jobs = Vec::with_capacity(host_ids.len());
        for host_id in host_ids {
            let job = new_job(host_id, spec, limits, JobState::Pending, None, now)?;
            insert_job(&mut tx, &job).await?;
            jobs.push(job);
        }
        tx.commit().await?;
        Ok(jobs)
    }

    /// Atomically move a host's pending, unexpired jobs to `dispatched` and return them,
    /// oldest first.
    pub async fn take_pending_jobs(&self, host_id: &str, now: DateTime<Utc>) -> Result<Vec<Job>> {
        let rows = sqlx::query(concat!(
            "UPDATE jobs SET state = ?1, dispatched_at = ?2, updated_at = ?2
             WHERE host_id = ?3 AND state = ?4 AND (expires_at IS NULL OR expires_at > ?2)
             RETURNING ",
            job_cols!()
        ))
        .bind(JobState::Dispatched.as_str())
        .bind(ts(now))
        .bind(host_id)
        .bind(JobState::Pending.as_str())
        .fetch_all(&self.pool)
        .await?;
        let mut jobs = rows.iter().map(job_from_row).collect::<Result<Vec<_>>>()?;
        jobs.sort_by_key(|j| j.created_at);
        Ok(jobs)
    }

    /// Complete this host's `rebooting` jobs if it now reports a different boot id.
    /// Returns the completed jobs' ids.
    pub async fn complete_reboots(
        &self,
        host_id: &str,
        boot_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<Uuid>> {
        if boot_id.is_empty() {
            // Without a boot id there is no way to tell that the reboot happened.
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "UPDATE jobs SET state = ?1, updated_at = ?2, finished_at = ?2,
                    output = COALESCE(output || char(10), '') || ?3
             WHERE host_id = ?4 AND state = ?5 AND boot_id_before IS NOT ?6
             RETURNING id",
        )
        .bind(JobState::Succeeded.as_str())
        .bind(ts(now))
        .bind(format!("[fleet-server] host is back (boot id {boot_id})"))
        .bind(host_id)
        .bind(JobState::Rebooting.as_str())
        .bind(boot_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                let id: &str = r.try_get("id")?;
                parse_uuid(id)
            })
            .collect()
    }

    pub async fn get_job(&self, id: Uuid) -> Result<Job> {
        sqlx::query(concat!("SELECT ", job_cols!(), " FROM jobs WHERE id = ?1"))
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(job_from_row)
            .unwrap_or_else(|| Err(StoreError::NotFound(format!("job {id} not found"))))
    }

    /// Jobs matching `filter`, newest first.
    pub async fn list_jobs(&self, filter: &JobFilter) -> Result<Vec<Job>> {
        let limit = i64::from(filter.limit.unwrap_or(100).clamp(1, 1000));
        sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs
             WHERE (?1 IS NULL OR host_id = ?1) AND (?2 IS NULL OR state = ?2)
               AND (?3 IS NULL OR rollout_id = ?3)
             ORDER BY created_at DESC, rowid DESC LIMIT ?4"
        ))
        .bind(filter.host_id.as_deref())
        .bind(filter.state.map(JobState::as_str))
        .bind(filter.rollout_id.map(|id| id.to_string()))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(job_from_row)
        .collect()
    }

    /// Apply an agent's status report, enforcing ownership and valid state transitions.
    pub async fn report_job(
        &self,
        id: Uuid,
        report: &JobReport,
        now: DateTime<Utc>,
    ) -> Result<Job> {
        if !report.state.is_agent_reportable() {
            return Err(StoreError::Invalid(format!(
                "agents may not report state '{}'",
                report.state
            )));
        }
        let boot_id = report.boot_id.as_deref().filter(|b| !b.trim().is_empty());
        if report.state == JobState::Rebooting && boot_id.is_none() {
            return Err(StoreError::Invalid(
                "a 'rebooting' report must include the current boot_id".into(),
            ));
        }
        let mut tx = self.pool.begin().await?;
        let job = sqlx::query(concat!("SELECT ", job_cols!(), " FROM jobs WHERE id = ?1"))
            .bind(id.to_string())
            .fetch_optional(&mut *tx)
            .await?
            .as_ref()
            .map(job_from_row)
            .transpose()?
            .ok_or_else(|| StoreError::NotFound(format!("job {id} not found")))?;

        if job.host_id != report.host_id {
            return Err(StoreError::Forbidden(format!(
                "job {id} does not belong to host '{}'",
                report.host_id
            )));
        }
        let allowed = match job.state {
            JobState::Dispatched | JobState::Running => true,
            // Only the server completes a reboot (on a new boot id). The agent may still report
            // that the reboot command itself failed.
            JobState::Rebooting => report.state == JobState::Failed,
            _ => false,
        };
        if !allowed {
            return Err(StoreError::Conflict(format!(
                "job {id} is {}; cannot move it to {}",
                job.state, report.state
            )));
        }
        if report.state == JobState::Rebooting && !job.spec.may_reboot() {
            return Err(StoreError::Invalid(format!(
                "job {id} is a {} job, which does not reboot",
                job.spec.kind()
            )));
        }

        let finished = report.state.is_terminal().then(|| ts(now));
        let output = (!report.output.is_empty()).then_some(report.output.as_str());
        let result = report.result.as_ref().map(to_json).transpose()?;
        let boot_id_before = (report.state == JobState::Rebooting)
            .then_some(boot_id)
            .flatten();
        sqlx::query(
            "UPDATE jobs SET state = ?1, output = COALESCE(?2, output), updated_at = ?3,
                    finished_at = COALESCE(?4, finished_at), result = COALESCE(?5, result),
                    boot_id_before = COALESCE(?6, boot_id_before)
             WHERE id = ?7",
        )
        .bind(report.state.as_str())
        .bind(output)
        .bind(ts(now))
        .bind(finished)
        .bind(result)
        .bind(boot_id_before)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.get_job(id).await
    }

    /// Cancel a job that has not been dispatched yet (pending, or queued in a rollout).
    pub async fn cancel_job(&self, id: Uuid, now: DateTime<Utc>) -> Result<Job> {
        let res = sqlx::query(
            "UPDATE jobs SET state = ?1, updated_at = ?2, finished_at = ?2
             WHERE id = ?3 AND state IN (?4, ?5)",
        )
        .bind(JobState::Cancelled.as_str())
        .bind(ts(now))
        .bind(id.to_string())
        .bind(JobState::Pending.as_str())
        .bind(JobState::Queued.as_str())
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            let job = self.get_job(id).await?;
            return Err(StoreError::Conflict(format!(
                "job {id} is {}; only pending or queued jobs can be cancelled",
                job.state
            )));
        }
        self.get_job(id).await
    }

    /// Move overdue jobs to a terminal state: pending jobs past their deadline become
    /// `expired`; dispatched, running and rebooting jobs past their timeout become `timed_out`.
    pub async fn expire_jobs(&self, now: DateTime<Utc>) -> Result<Reaped> {
        let expired = sqlx::query(
            "UPDATE jobs SET state = ?1, updated_at = ?2, finished_at = ?2,
                    output = '[fleet-server] the host did not collect the job before ' || expires_at
             WHERE state = ?3 AND expires_at IS NOT NULL AND expires_at <= ?2
             RETURNING id",
        )
        .bind(JobState::Expired.as_str())
        .bind(ts(now))
        .bind(JobState::Pending.as_str())
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| parse_uuid(r.try_get("id")?))
        .collect::<Result<Vec<_>>>()?;

        let active = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs WHERE state IN (?1, ?2, ?3)"
        ))
        .bind(JobState::Dispatched.as_str())
        .bind(JobState::Running.as_str())
        .bind(JobState::Rebooting.as_str())
        .fetch_all(&self.pool)
        .await?;

        let mut timed_out = Vec::new();
        for row in &active {
            let job = job_from_row(row)?;
            let Some(dispatched) = job.dispatched_at else {
                continue;
            };
            let deadline = dispatched
                + chrono::Duration::seconds(
                    i64::try_from(job.timeout_secs).unwrap_or(i64::MAX / 2),
                );
            if now < deadline {
                continue;
            }
            let why = if job.state == JobState::Rebooting {
                format!(
                    "[fleet-server] the host did not come back from its reboot within {}s of dispatch",
                    job.timeout_secs
                )
            } else {
                format!(
                    "[fleet-server] no result within {}s of dispatch",
                    job.timeout_secs
                )
            };
            // Guard on the state so a report that raced us is not overwritten.
            let res = sqlx::query(
                "UPDATE jobs SET state = ?1, updated_at = ?2, finished_at = ?2,
                        output = COALESCE(output || char(10), '') || ?3
                 WHERE id = ?4 AND state = ?5",
            )
            .bind(JobState::TimedOut.as_str())
            .bind(ts(now))
            .bind(why)
            .bind(job.id.to_string())
            .bind(job.state.as_str())
            .execute(&self.pool)
            .await?;
            if res.rows_affected() > 0 {
                timed_out.push(job.id);
            }
        }
        Ok(Reaped { timed_out, expired })
    }
}

/// A new job record (not yet stored).
pub(crate) fn new_job(
    host_id: &str,
    spec: &JobSpec,
    limits: JobLimits,
    state: JobState,
    rollout: Option<(Uuid, u32)>,
    now: DateTime<Utc>,
) -> Result<Job> {
    Ok(Job {
        id: Uuid::new_v4(),
        host_id: host_id.to_owned(),
        spec: spec.clone(),
        state,
        timeout_secs: limits.timeout_secs,
        output: None,
        result: None,
        rollout_id: rollout.map(|(id, _)| id),
        batch: rollout.map(|(_, b)| b),
        // Queued jobs get their deadline when their batch starts.
        expires_at: (state == JobState::Pending)
            .then(|| secs(limits.pending_ttl_secs).map(|ttl| now + ttl))
            .transpose()?,
        boot_id_before: None,
        created_at: now,
        updated_at: now,
        dispatched_at: None,
        finished_at: None,
    })
}

pub(crate) async fn insert_job(conn: &mut sqlx::SqliteConnection, job: &Job) -> Result<()> {
    sqlx::query(concat!(
        "INSERT INTO jobs (",
        job_cols!(),
        ") VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6, ?7, ?8, NULL, ?9, ?9, NULL, NULL)"
    ))
    .bind(job.id.to_string())
    .bind(&job.host_id)
    .bind(to_json(&job.spec)?)
    .bind(job.state.as_str())
    .bind(to_i64("timeout_secs", job.timeout_secs)?)
    .bind(job.rollout_id.map(|id| id.to_string()))
    .bind(job.batch.map(i64::from))
    .bind(job.expires_at.map(ts))
    .bind(ts(job.created_at))
    .execute(conn)
    .await?;
    Ok(())
}

// ----- row mapping -------------------------------------------------------------------------

pub(crate) fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A duration in seconds as a chrono duration, rejecting values that cannot be represented.
pub(crate) fn secs(n: u64) -> Result<chrono::Duration> {
    i64::try_from(n)
        .ok()
        .and_then(chrono::Duration::try_seconds)
        .ok_or_else(|| StoreError::Invalid(format!("duration {n}s is too large")))
}

pub(crate) fn to_i64(what: &str, n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| StoreError::Invalid(format!("{what} is too large")))
}

pub(crate) fn parse_uuid(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s).map_err(|e| StoreError::Corrupt(format!("id '{s}': {e}")))
}

pub(crate) fn parse_ts(s: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| StoreError::Corrupt(format!("bad timestamp '{s}': {e}")))
}

pub(crate) fn to_json<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| StoreError::Invalid(e.to_string()))
}

pub(crate) fn from_json<T: DeserializeOwned>(what: &str, s: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|e| StoreError::Corrupt(format!("{what}: {e}")))
}

fn host_from_row(row: &SqliteRow) -> Result<HostRecord> {
    Ok(HostRecord {
        id: row.try_get("id")?,
        hostname: row.try_get("hostname")?,
        facts: from_json("host facts", row.try_get("facts")?)?,
        metrics: from_json("host metrics", row.try_get("metrics")?)?,
        first_seen: parse_ts(row.try_get("first_seen")?)?,
        last_seen: parse_ts(row.try_get("last_seen")?)?,
    })
}

pub(crate) fn job_from_row(row: &SqliteRow) -> Result<Job> {
    let id: &str = row.try_get("id")?;
    let state: &str = row.try_get("state")?;
    let timeout: i64 = row.try_get("timeout_secs")?;
    let opt_ts = |col: &str| -> Result<Option<DateTime<Utc>>> {
        row.try_get::<Option<&str>, _>(col)?
            .map(parse_ts)
            .transpose()
    };
    Ok(Job {
        id: parse_uuid(id)?,
        host_id: row.try_get("host_id")?,
        spec: from_json("job spec", row.try_get("spec")?)?,
        state: state
            .parse()
            .map_err(|e| StoreError::Corrupt(format!("{e}")))?,
        timeout_secs: u64::try_from(timeout).unwrap_or(0),
        output: row.try_get("output")?,
        result: row
            .try_get::<Option<&str>, _>("result")?
            .map(|r| from_json("job result", r))
            .transpose()?,
        rollout_id: row
            .try_get::<Option<&str>, _>("rollout_id")?
            .map(parse_uuid)
            .transpose()?,
        batch: row
            .try_get::<Option<i64>, _>("batch")?
            .map(|b| u32::try_from(b).unwrap_or(0)),
        expires_at: opt_ts("expires_at")?,
        boot_id_before: row.try_get("boot_id_before")?,
        created_at: parse_ts(row.try_get("created_at")?)?,
        updated_at: parse_ts(row.try_get("updated_at")?)?,
        dispatched_at: opt_ts("dispatched_at")?,
        finished_at: opt_ts("finished_at")?,
    })
}

pub(crate) fn rollout_from_row(row: &SqliteRow) -> Result<Rollout> {
    let state: &str = row.try_get("state")?;
    let u32_col = |col: &str| -> Result<u32> {
        let v: i64 = row.try_get(col)?;
        u32::try_from(v).map_err(|_| StoreError::Corrupt(format!("rollout {col} = {v}")))
    };
    let u64_col = |col: &str| -> Result<u64> {
        let v: i64 = row.try_get(col)?;
        u64::try_from(v).map_err(|_| StoreError::Corrupt(format!("rollout {col} = {v}")))
    };
    let opt_ts = |col: &str| -> Result<Option<DateTime<Utc>>> {
        row.try_get::<Option<&str>, _>(col)?
            .map(parse_ts)
            .transpose()
    };
    Ok(Rollout {
        id: parse_uuid(row.try_get("id")?)?,
        spec: from_json("rollout spec", row.try_get("spec")?)?,
        selector: from_json("rollout selector", row.try_get("selector")?)?,
        policy: from_json::<RolloutPolicy>("rollout policy", row.try_get("policy")?)?,
        timeout_secs: u64_col("timeout_secs")?,
        pending_ttl_secs: u64_col("pending_ttl_secs")?,
        state: state
            .parse()
            .map_err(|e| StoreError::Corrupt(format!("{e}")))?,
        current_batch: u32_col("current_batch")?,
        total_batches: u32_col("total_batches")?,
        host_count: u32_col("host_count")?,
        message: row.try_get("message")?,
        next_batch_at: opt_ts("next_batch_at")?,
        created_at: parse_ts(row.try_get("created_at")?)?,
        updated_at: parse_ts(row.try_get("updated_at")?)?,
        finished_at: opt_ts("finished_at")?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use fleet_common::os::OsInfo;

    pub(crate) fn heartbeat(id: &str, hostname: &str) -> Heartbeat {
        Heartbeat {
            host_id: id.into(),
            facts: HostFacts {
                hostname: hostname.into(),
                os: OsInfo::parse("ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
                kernel: "6.8.0-49-generic".into(),
                arch: "x86_64".into(),
                boot_id: "boot-1".into(),
                boot_time: None,
                agent_version: "0.1.0".into(),
                labels: [("env".to_owned(), "test".to_owned())].into(),
            },
            metrics: Metrics {
                collected_at: Utc::now(),
                load1: 0.1,
                load5: 0.1,
                load15: 0.1,
                cpu_count: 2,
                mem_total_bytes: 1 << 30,
                mem_available_bytes: 1 << 29,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
                uptime_secs: 100,
                disks: vec![],
                pending_updates: None,
                security_updates: None,
                reboot_required: false,
                checks: vec![],
            },
        }
    }

    pub(crate) fn report(host: &str, state: JobState, output: &str) -> JobReport {
        JobReport {
            host_id: host.into(),
            state,
            output: output.into(),
            result: None,
            boot_id: None,
        }
    }

    pub(crate) fn limits(timeout_secs: u64) -> JobLimits {
        JobLimits {
            timeout_secs,
            pending_ttl_secs: 3600,
        }
    }

    #[tokio::test]
    async fn upgrade_from_v1_schema_keeps_jobs() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(MIGRATIONS[0]).execute(&pool).await.unwrap();
        sqlx::raw_sql("PRAGMA user_version = 1")
            .execute(&pool)
            .await
            .unwrap();
        let hb = heartbeat("h1", "web-1");
        sqlx::query(
            "INSERT INTO hosts VALUES ('h1', 'web-1', ?1, ?2, '2026-12-10T00:00:00.000Z', '2026-12-10T00:00:00.000Z')",
        )
        .bind(serde_json::to_string(&hb.facts).unwrap())
        .bind(serde_json::to_string(&hb.metrics).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO jobs (id, host_id, spec, state, timeout_secs, created_at, updated_at)
             VALUES (?1, 'h1', '{\"type\":\"refresh_facts\"}', 'succeeded', 60,
                     '2026-12-10T00:00:00.000Z', '2026-12-10T00:00:00.000Z')",
        )
        .bind(id.to_string())
        .execute(&pool)
        .await
        .unwrap();

        let pending = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO jobs (id, host_id, spec, state, timeout_secs, created_at, updated_at)
             VALUES (?1, 'h1', '{\"type\":\"refresh_facts\"}', 'pending', 60,
                     '2026-12-10T00:00:00.000Z', '2026-12-10T00:00:00.000Z')",
        )
        .bind(pending.to_string())
        .execute(&pool)
        .await
        .unwrap();

        let store = Store { pool };
        store.migrate().await.unwrap();
        let job = store.get_job(id).await.unwrap();
        assert_eq!(job.state, JobState::Succeeded);
        assert_eq!(job.result, None);
        assert_eq!(job.expires_at, None);
        // A job left pending by the old version gets a one-day deadline, not none.
        let job = store.get_job(pending).await.unwrap();
        assert_eq!(
            job.expires_at.map(ts).as_deref(),
            Some("2026-12-11T00:00:00.000Z")
        );
    }

    #[tokio::test]
    async fn report_persists_structured_result() {
        use fleet_common::job::JobResultData;
        use fleet_common::patch::{PatchMode, PatchSpec, PatchSummary};

        let store = Store::open(":memory:").await.unwrap();
        let now = Utc::now();
        store
            .upsert_host(&heartbeat("h1", "web-1"), now)
            .await
            .unwrap();
        let spec = JobSpec::Patch(PatchSpec {
            mode: PatchMode::Security,
            packages: vec![],
            dry_run: true,
            reboot_if_required: false,
        });
        let job = store
            .create_jobs(&["h1".into()], &spec, limits(60), now)
            .await
            .unwrap()
            .remove(0);
        store.take_pending_jobs("h1", now).await.unwrap();

        let summary = PatchSummary {
            mode: PatchMode::Security,
            dry_run: true,
            package_manager: "apt".into(),
            changes: vec![],
            held_back: vec!["libc-bin".into()],
            not_upgraded: vec![],
            reboot_required: true,
            reboot_required_packages: vec!["linux-base".into()],
        };
        let mut r = report("h1", JobState::Succeeded, "log");
        r.result = Some(JobResultData::Patch(summary.clone()));
        store.report_job(job.id, &r, now).await.unwrap();

        let stored = store.get_job(job.id).await.unwrap();
        assert_eq!(stored.spec, spec);
        assert_eq!(stored.result, Some(JobResultData::Patch(summary)));
    }

    #[tokio::test]
    async fn migrations_are_idempotent() {
        let store = Store::open(":memory:").await.unwrap();
        store.migrate().await.unwrap();
        let v: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(v, MIGRATIONS.len() as i64);
    }

    #[tokio::test]
    async fn host_upsert_and_lookup() {
        let store = Store::open(":memory:").await.unwrap();
        let t0 = Utc::now();
        store
            .upsert_host(&heartbeat("id-1", "web-1"), t0)
            .await
            .unwrap();
        let t1 = t0 + chrono::Duration::seconds(30);
        let mut hb = heartbeat("id-1", "web-1-renamed");
        hb.metrics.load1 = 9.0;
        store.upsert_host(&hb, t1).await.unwrap();

        let h = store.find_host("id-1").await.unwrap();
        assert_eq!(h.hostname, "web-1-renamed");
        assert_eq!(h.metrics.load1, 9.0);
        assert_eq!(ts(h.first_seen), ts(t0));
        assert_eq!(ts(h.last_seen), ts(t1));

        assert_eq!(store.find_host("web-1-renamed").await.unwrap().id, "id-1");
        assert!(matches!(
            store.find_host("nope").await,
            Err(StoreError::NotFound(_))
        ));

        store
            .upsert_host(&heartbeat("id-2", "web-1-renamed"), t1)
            .await
            .unwrap();
        assert!(matches!(
            store.find_host("web-1-renamed").await,
            Err(StoreError::Conflict(_))
        ));
        assert_eq!(store.list_hosts().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn job_lifecycle() {
        let store = Store::open(":memory:").await.unwrap();
        let now = Utc::now();
        store
            .upsert_host(&heartbeat("h1", "web-1"), now)
            .await
            .unwrap();
        store
            .upsert_host(&heartbeat("h2", "web-2"), now)
            .await
            .unwrap();

        let jobs = store
            .create_jobs(
                &["h1".into(), "h2".into()],
                &JobSpec::RefreshFacts,
                limits(60),
                now,
            )
            .await
            .unwrap();
        assert_eq!(jobs.len(), 2);
        let j1 = jobs[0].id;

        let taken = store.take_pending_jobs("h1", now).await.unwrap();
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].state, JobState::Dispatched);
        assert!(store.take_pending_jobs("h1", now).await.unwrap().is_empty());

        // Another host cannot report on h1's job.
        let err = store
            .report_job(j1, &report("h2", JobState::Succeeded, ""), now)
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Forbidden(_)));

        let j = store
            .report_job(j1, &report("h1", JobState::Running, ""), now)
            .await
            .unwrap();
        assert_eq!(j.state, JobState::Running);
        let j = store
            .report_job(j1, &report("h1", JobState::Succeeded, "done"), now)
            .await
            .unwrap();
        assert_eq!(j.state, JobState::Succeeded);
        assert_eq!(j.output.as_deref(), Some("done"));
        assert!(j.finished_at.is_some());

        // Terminal jobs cannot change again.
        let err = store
            .report_job(j1, &report("h1", JobState::Failed, ""), now)
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Conflict(_)));

        let filtered = store
            .list_jobs(&JobFilter {
                host_id: Some("h2".into()),
                state: Some(JobState::Pending),
                rollout_id: None,
                limit: None,
            })
            .await
            .unwrap();
        assert_eq!(filtered.len(), 1);
    }

    #[tokio::test]
    async fn cancel_only_pending() {
        let store = Store::open(":memory:").await.unwrap();
        let now = Utc::now();
        store
            .upsert_host(&heartbeat("h1", "web-1"), now)
            .await
            .unwrap();
        let jobs = store
            .create_jobs(
                &["h1".into(), "h1".into()],
                &JobSpec::RefreshFacts,
                limits(60),
                now,
            )
            .await
            .unwrap();
        let cancelled = store.cancel_job(jobs[0].id, now).await.unwrap();
        assert_eq!(cancelled.state, JobState::Cancelled);
        // The cancelled job is not dispatched.
        let taken = store.take_pending_jobs("h1", now).await.unwrap();
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].id, jobs[1].id);
        assert!(matches!(
            store.cancel_job(jobs[1].id, now).await,
            Err(StoreError::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn expiry_marks_overdue_jobs() {
        let store = Store::open(":memory:").await.unwrap();
        let now = Utc::now();
        store
            .upsert_host(&heartbeat("h1", "web-1"), now)
            .await
            .unwrap();
        let jobs = store
            .create_jobs(&["h1".into()], &JobSpec::RefreshFacts, limits(60), now)
            .await
            .unwrap();
        store.take_pending_jobs("h1", now).await.unwrap();

        let soon = now + chrono::Duration::seconds(30);
        assert_eq!(store.expire_jobs(soon).await.unwrap(), Reaped::default());

        let later = now + chrono::Duration::seconds(61);
        assert_eq!(
            store.expire_jobs(later).await.unwrap().timed_out,
            vec![jobs[0].id]
        );
        let j = store.get_job(jobs[0].id).await.unwrap();
        assert_eq!(j.state, JobState::TimedOut);
        assert!(j.output.unwrap().contains("no result within 60s"));
    }

    #[tokio::test]
    async fn deleting_host_removes_its_jobs() {
        let store = Store::open(":memory:").await.unwrap();
        let now = Utc::now();
        store
            .upsert_host(&heartbeat("h1", "web-1"), now)
            .await
            .unwrap();
        let jobs = store
            .create_jobs(&["h1".into()], &JobSpec::RefreshFacts, limits(60), now)
            .await
            .unwrap();
        store.delete_host("h1").await.unwrap();
        assert!(matches!(
            store.get_job(jobs[0].id).await,
            Err(StoreError::NotFound(_))
        ));
    }
}
