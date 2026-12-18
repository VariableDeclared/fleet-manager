//! Rollouts: one job spec run across many hosts in batches.
//!
//! A rollout is planned once, at creation: the hosts are resolved and ordered, and one job per
//! host is stored with its batch number. Batch 0 starts `pending`. Later batches wait as
//! `queued` until [`Store::advance_rollouts`] releases them, which happens when every job in the
//! previous batch has finished and the batch delay has passed. A rollout halts as soon as more
//! than `max_failures` jobs have failed, timed out or expired; jobs it has not started yet are
//! then cancelled. Jobs already running are never interrupted.
//!
//! Every write is a single guarded `UPDATE ... WHERE state = ...` (or a transaction that starts
//! with one), so concurrent API calls (pause, cancel) and the background tick cannot both act on
//! the same rollout state.

use crate::store::{
    JobLimits, Result, Store, StoreError, insert_job, job_cols, job_from_row, new_job,
    rollout_cols, rollout_from_row, secs, to_i64, to_json, ts,
};
use chrono::{DateTime, Utc};
use fleet_common::job::{JobSpec, JobState};
use fleet_common::rollout::{Rollout, RolloutDetail, RolloutPolicy, RolloutState};
use fleet_common::selector::HostSelector;
use sqlx::Row;
use uuid::Uuid;

/// Something the background tick did, for logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RolloutEvent {
    BatchStarted { id: Uuid, batch: u32, of: u32 },
    Succeeded { id: Uuid, failures: u32 },
    Halted { id: Uuid, failures: u32 },
}

/// What to do with one rollout on this tick.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Wait,
    Halt { failures: u32 },
    Finish { failures: u32 },
    ScheduleNext { at: DateTime<Utc> },
    StartNext,
}

/// Decide the next step from the rollout and the `(batch, state)` of each of its jobs.
fn plan(r: &Rollout, jobs: &[(u32, JobState)], now: DateTime<Utc>) -> Result<Step> {
    let failures = jobs.iter().filter(|(_, s)| s.is_failure()).count();
    let failures = u32::try_from(failures).unwrap_or(u32::MAX);
    if failures > r.policy.max_failures {
        return Ok(Step::Halt { failures });
    }
    if r.state != RolloutState::Running {
        return Ok(Step::Wait);
    }
    let batch_done = jobs
        .iter()
        .filter(|(b, _)| *b <= r.current_batch)
        .all(|(_, s)| s.is_terminal());
    if !batch_done {
        return Ok(Step::Wait);
    }
    if r.current_batch + 1 >= r.total_batches {
        return Ok(Step::Finish { failures });
    }
    match r.next_batch_at {
        Some(at) if at <= now => Ok(Step::StartNext),
        Some(_) => Ok(Step::Wait),
        None if r.policy.batch_delay_secs == 0 => Ok(Step::StartNext),
        None => Ok(Step::ScheduleNext {
            at: now + secs(r.policy.batch_delay_secs)?,
        }),
    }
}

impl Store {
    /// Create a rollout over `host_ids` (already ordered) and start its first batch.
    pub async fn create_rollout(
        &self,
        host_ids: &[String],
        selector: &HostSelector,
        spec: &JobSpec,
        policy: RolloutPolicy,
        limits: JobLimits,
        now: DateTime<Utc>,
    ) -> Result<RolloutDetail> {
        policy.validate().map_err(StoreError::Invalid)?;
        if host_ids.is_empty() {
            return Err(StoreError::Invalid(
                "a rollout needs at least one host".into(),
            ));
        }
        let rollout = Rollout {
            id: Uuid::new_v4(),
            spec: spec.clone(),
            selector: selector.clone(),
            policy,
            timeout_secs: limits.timeout_secs,
            pending_ttl_secs: limits.pending_ttl_secs,
            state: RolloutState::Running,
            current_batch: 0,
            total_batches: policy.batches_for(host_ids.len()),
            host_count: u32::try_from(host_ids.len())
                .map_err(|_| StoreError::Invalid("too many hosts".into()))?,
            message: None,
            next_batch_at: None,
            created_at: now,
            updated_at: now,
            finished_at: None,
        };

        let mut tx = self.pool.begin().await?;
        sqlx::query(concat!(
            "INSERT INTO rollouts (",
            rollout_cols!(),
            ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, NULL, NULL, ?10, ?10, NULL)"
        ))
        .bind(rollout.id.to_string())
        .bind(to_json(spec)?)
        .bind(to_json(selector)?)
        .bind(to_json(&policy)?)
        .bind(to_i64("timeout_secs", limits.timeout_secs)?)
        .bind(to_i64("pending_ttl_secs", limits.pending_ttl_secs)?)
        .bind(rollout.state.as_str())
        .bind(i64::from(rollout.total_batches))
        .bind(i64::from(rollout.host_count))
        .bind(ts(now))
        .execute(&mut *tx)
        .await?;

        let size = usize::try_from(policy.batch_size).unwrap_or(usize::MAX);
        let mut jobs = Vec::with_capacity(host_ids.len());
        for (i, host_id) in host_ids.iter().enumerate() {
            let batch = u32::try_from(i / size).unwrap_or(u32::MAX);
            let state = if batch == 0 {
                JobState::Pending
            } else {
                JobState::Queued
            };
            let job = new_job(host_id, spec, limits, state, Some((rollout.id, batch)), now)?;
            insert_job(&mut tx, &job).await?;
            jobs.push(job);
        }
        tx.commit().await?;
        Ok(RolloutDetail { rollout, jobs })
    }

    pub async fn get_rollout(&self, id: Uuid) -> Result<Rollout> {
        sqlx::query(concat!(
            "SELECT ",
            rollout_cols!(),
            " FROM rollouts WHERE id = ?1"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(rollout_from_row)
        .unwrap_or_else(|| Err(StoreError::NotFound(format!("rollout {id} not found"))))
    }

    /// The rollout and its jobs, in batch order.
    pub async fn rollout_detail(&self, id: Uuid) -> Result<RolloutDetail> {
        let rollout = self.get_rollout(id).await?;
        let jobs = sqlx::query(concat!(
            "SELECT ",
            job_cols!(),
            " FROM jobs WHERE rollout_id = ?1 ORDER BY batch, rowid"
        ))
        .bind(id.to_string())
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(job_from_row)
        .collect::<Result<Vec<_>>>()?;
        Ok(RolloutDetail { rollout, jobs })
    }

    /// Rollouts, newest first.
    pub async fn list_rollouts(
        &self,
        state: Option<RolloutState>,
        limit: Option<u32>,
    ) -> Result<Vec<Rollout>> {
        let limit = i64::from(limit.unwrap_or(50).clamp(1, 1000));
        sqlx::query(concat!(
            "SELECT ",
            rollout_cols!(),
            " FROM rollouts WHERE (?1 IS NULL OR state = ?1)
             ORDER BY created_at DESC, rowid DESC LIMIT ?2"
        ))
        .bind(state.map(RolloutState::as_str))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(rollout_from_row)
        .collect()
    }

    /// Stop starting new batches. Jobs already released keep running.
    pub async fn pause_rollout(&self, id: Uuid, now: DateTime<Utc>) -> Result<Rollout> {
        self.transition(id, RolloutState::Running, RolloutState::Paused, now)
            .await
    }

    pub async fn resume_rollout(&self, id: Uuid, now: DateTime<Utc>) -> Result<Rollout> {
        self.transition(id, RolloutState::Paused, RolloutState::Running, now)
            .await
    }

    async fn transition(
        &self,
        id: Uuid,
        from: RolloutState,
        to: RolloutState,
        now: DateTime<Utc>,
    ) -> Result<Rollout> {
        let res = sqlx::query(
            "UPDATE rollouts SET state = ?1, updated_at = ?2 WHERE id = ?3 AND state = ?4",
        )
        .bind(to.as_str())
        .bind(ts(now))
        .bind(id.to_string())
        .bind(from.as_str())
        .execute(&self.pool)
        .await?;
        let rollout = self.get_rollout(id).await?;
        if res.rows_affected() == 0 {
            return Err(StoreError::Conflict(format!(
                "rollout {id} is {}; only a {from} rollout can become {to}",
                rollout.state
            )));
        }
        Ok(rollout)
    }

    /// Cancel a rollout and every job it has not started. Running jobs are not interrupted.
    pub async fn cancel_rollout(&self, id: Uuid, now: DateTime<Utc>) -> Result<Rollout> {
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query(
            "UPDATE rollouts SET state = ?1, updated_at = ?2, finished_at = ?2,
                    message = 'cancelled by an operator'
             WHERE id = ?3 AND state IN (?4, ?5)",
        )
        .bind(RolloutState::Cancelled.as_str())
        .bind(ts(now))
        .bind(id.to_string())
        .bind(RolloutState::Running.as_str())
        .bind(RolloutState::Paused.as_str())
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            drop(tx);
            let r = self.get_rollout(id).await?;
            return Err(StoreError::Conflict(format!(
                "rollout {id} is already {}",
                r.state
            )));
        }
        cancel_unstarted(&mut tx, id, "rollout cancelled", now).await?;
        tx.commit().await?;
        self.get_rollout(id).await
    }

    /// Move every active rollout forward: halt on too many failures, finish, or start the next
    /// batch once the current one is done and its delay has passed.
    pub async fn advance_rollouts(&self, now: DateTime<Utc>) -> Result<Vec<RolloutEvent>> {
        let active = sqlx::query(concat!(
            "SELECT ",
            rollout_cols!(),
            " FROM rollouts WHERE state IN (?1, ?2)"
        ))
        .bind(RolloutState::Running.as_str())
        .bind(RolloutState::Paused.as_str())
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(rollout_from_row)
        .collect::<Result<Vec<_>>>()?;

        let mut events = Vec::new();
        for r in active {
            match self.advance_one(&r, now).await {
                Ok(Some(e)) => events.push(e),
                Ok(None) => {}
                // One broken rollout must not stop the others.
                Err(e) => tracing::error!(rollout = %r.id, "advancing rollout failed: {e}"),
            }
        }
        Ok(events)
    }

    async fn advance_one(&self, r: &Rollout, now: DateTime<Utc>) -> Result<Option<RolloutEvent>> {
        let jobs = sqlx::query("SELECT batch, state FROM jobs WHERE rollout_id = ?1")
            .bind(r.id.to_string())
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|row| {
                let batch: i64 = row.try_get("batch")?;
                let state: &str = row.try_get("state")?;
                Ok((
                    u32::try_from(batch).unwrap_or(0),
                    state
                        .parse::<JobState>()
                        .map_err(|e| StoreError::Corrupt(e.to_string()))?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        // Each write below is guarded on the state we planned from; if it changed meanwhile
        // (pause, cancel, another tick), the write matches nothing and we try again next tick.
        let id = r.id.to_string();
        match plan(r, &jobs, now)? {
            Step::Wait => Ok(None),
            Step::Halt { failures } => {
                let mut tx = self.pool.begin().await?;
                let res = sqlx::query(
                    "UPDATE rollouts SET state = ?1, updated_at = ?2, finished_at = ?2, message = ?3
                     WHERE id = ?4 AND state = ?5",
                )
                .bind(RolloutState::Halted.as_str())
                .bind(ts(now))
                .bind(format!(
                    "{failures} job(s) failed, more than max_failures ({})",
                    r.policy.max_failures
                ))
                .bind(&id)
                .bind(r.state.as_str())
                .execute(&mut *tx)
                .await?;
                if res.rows_affected() == 0 {
                    return Ok(None);
                }
                cancel_unstarted(&mut tx, r.id, "rollout halted", now).await?;
                tx.commit().await?;
                Ok(Some(RolloutEvent::Halted { id: r.id, failures }))
            }
            Step::Finish { failures } => {
                let res = sqlx::query(
                    "UPDATE rollouts SET state = ?1, updated_at = ?2, finished_at = ?2, message = ?3
                     WHERE id = ?4 AND state = ?5 AND current_batch = ?6",
                )
                .bind(RolloutState::Succeeded.as_str())
                .bind(ts(now))
                .bind((failures > 0).then(|| {
                    format!(
                        "{failures} job(s) failed, within max_failures ({})",
                        r.policy.max_failures
                    )
                }))
                .bind(&id)
                .bind(RolloutState::Running.as_str())
                .bind(i64::from(r.current_batch))
                .execute(&self.pool)
                .await?;
                Ok((res.rows_affected() > 0)
                    .then_some(RolloutEvent::Succeeded { id: r.id, failures }))
            }
            Step::ScheduleNext { at } => {
                sqlx::query(
                    "UPDATE rollouts SET next_batch_at = ?1, updated_at = ?2
                     WHERE id = ?3 AND state = ?4 AND current_batch = ?5 AND next_batch_at IS NULL",
                )
                .bind(ts(at))
                .bind(ts(now))
                .bind(&id)
                .bind(RolloutState::Running.as_str())
                .bind(i64::from(r.current_batch))
                .execute(&self.pool)
                .await?;
                Ok(None)
            }
            Step::StartNext => {
                let next = r.current_batch + 1;
                let mut tx = self.pool.begin().await?;
                let res = sqlx::query(
                    "UPDATE rollouts SET current_batch = ?1, next_batch_at = NULL, updated_at = ?2
                     WHERE id = ?3 AND state = ?4 AND current_batch = ?5",
                )
                .bind(i64::from(next))
                .bind(ts(now))
                .bind(&id)
                .bind(RolloutState::Running.as_str())
                .bind(i64::from(r.current_batch))
                .execute(&mut *tx)
                .await?;
                if res.rows_affected() == 0 {
                    return Ok(None);
                }
                sqlx::query(
                    "UPDATE jobs SET state = ?1, expires_at = ?2, updated_at = ?3
                     WHERE rollout_id = ?4 AND batch = ?5 AND state = ?6",
                )
                .bind(JobState::Pending.as_str())
                .bind(ts(now + secs(r.pending_ttl_secs)?))
                .bind(ts(now))
                .bind(&id)
                .bind(i64::from(next))
                .bind(JobState::Queued.as_str())
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(Some(RolloutEvent::BatchStarted {
                    id: r.id,
                    batch: next,
                    of: r.total_batches,
                }))
            }
        }
    }
}

/// Cancel a rollout's queued and pending jobs (those no host has collected yet).
async fn cancel_unstarted(
    conn: &mut sqlx::SqliteConnection,
    rollout_id: Uuid,
    why: &str,
    now: DateTime<Utc>,
) -> Result<()> {
    sqlx::query(
        "UPDATE jobs SET state = ?1, updated_at = ?2, finished_at = ?2, output = ?3
         WHERE rollout_id = ?4 AND state IN (?5, ?6)",
    )
    .bind(JobState::Cancelled.as_str())
    .bind(ts(now))
    .bind(format!("[fleet-server] not started: {why}"))
    .bind(rollout_id.to_string())
    .bind(JobState::Queued.as_str())
    .bind(JobState::Pending.as_str())
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::{heartbeat, limits, report};
    use fleet_common::job::{JobReport, RebootSpec};

    const REBOOT: JobSpec = JobSpec::Reboot(RebootSpec {
        only_if_required: false,
    });

    async fn store_with_hosts(n: usize, now: DateTime<Utc>) -> (Store, Vec<String>) {
        let store = Store::open(":memory:").await.unwrap();
        let mut ids = Vec::new();
        for i in 0..n {
            let id = format!("h{i}");
            store
                .upsert_host(&heartbeat(&id, &format!("web-{i}")), now)
                .await
                .unwrap();
            ids.push(id);
        }
        (store, ids)
    }

    fn policy(batch_size: u32, delay: u64, max_failures: u32) -> RolloutPolicy {
        RolloutPolicy {
            batch_size,
            batch_delay_secs: delay,
            max_failures,
        }
    }

    fn states(d: &RolloutDetail) -> Vec<JobState> {
        d.jobs.iter().map(|j| j.state).collect()
    }

    /// Dispatch the host's job and report it finished.
    async fn finish(store: &Store, host: &str, state: JobState, now: DateTime<Utc>) {
        let jobs = store.take_pending_jobs(host, now).await.unwrap();
        assert_eq!(jobs.len(), 1, "{host} should have one pending job");
        store
            .report_job(jobs[0].id, &report(host, state, ""), now)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn batches_run_in_order_with_delay() {
        // The store keeps millisecond precision.
        let t0 = chrono::SubsecRound::trunc_subsecs(Utc::now(), 3);
        let (store, hosts) = store_with_hosts(3, t0).await;
        let d = store
            .create_rollout(
                &hosts,
                &HostSelector::default(),
                &JobSpec::RefreshFacts,
                policy(2, 60, 0),
                limits(60),
                t0,
            )
            .await
            .unwrap();
        let id = d.rollout.id;
        assert_eq!(d.rollout.total_batches, 2);
        assert_eq!(
            states(&d),
            [JobState::Pending, JobState::Pending, JobState::Queued]
        );
        assert!(d.jobs[0].expires_at.is_some());
        assert!(d.jobs[2].expires_at.is_none());
        // A queued job is not dispatched.
        assert!(store.take_pending_jobs("h2", t0).await.unwrap().is_empty());

        finish(&store, "h0", JobState::Succeeded, t0).await;
        assert!(store.advance_rollouts(t0).await.unwrap().is_empty());
        finish(&store, "h1", JobState::Succeeded, t0).await;

        // Batch 0 is done: the next batch is scheduled after the delay, not started.
        assert!(store.advance_rollouts(t0).await.unwrap().is_empty());
        let r = store.get_rollout(id).await.unwrap();
        assert_eq!(r.next_batch_at, Some(t0 + chrono::Duration::seconds(60)));
        let t1 = t0 + chrono::Duration::seconds(30);
        assert!(store.advance_rollouts(t1).await.unwrap().is_empty());

        let t2 = t0 + chrono::Duration::seconds(61);
        assert_eq!(
            store.advance_rollouts(t2).await.unwrap(),
            vec![RolloutEvent::BatchStarted {
                id,
                batch: 1,
                of: 2
            }]
        );
        let d = store.rollout_detail(id).await.unwrap();
        assert_eq!(d.jobs[2].state, JobState::Pending);
        assert!(d.jobs[2].expires_at.unwrap() > t2);

        finish(&store, "h2", JobState::Succeeded, t2).await;
        assert_eq!(
            store.advance_rollouts(t2).await.unwrap(),
            vec![RolloutEvent::Succeeded { id, failures: 0 }]
        );
        let r = store.get_rollout(id).await.unwrap();
        assert_eq!(r.state, RolloutState::Succeeded);
        assert!(r.finished_at.is_some());
    }

    #[tokio::test]
    async fn halts_and_cancels_unstarted_jobs_on_failure() {
        let now = Utc::now();
        let (store, hosts) = store_with_hosts(3, now).await;
        let d = store
            .create_rollout(
                &hosts,
                &HostSelector::default(),
                &REBOOT,
                policy(1, 0, 0),
                limits(60),
                now,
            )
            .await
            .unwrap();
        finish(&store, "h0", JobState::Failed, now).await;
        assert_eq!(
            store.advance_rollouts(now).await.unwrap(),
            vec![RolloutEvent::Halted {
                id: d.rollout.id,
                failures: 1
            }]
        );
        let d = store.rollout_detail(d.rollout.id).await.unwrap();
        assert_eq!(d.rollout.state, RolloutState::Halted);
        assert!(
            d.rollout
                .message
                .as_deref()
                .unwrap()
                .contains("max_failures (0)")
        );
        assert_eq!(
            states(&d),
            [JobState::Failed, JobState::Cancelled, JobState::Cancelled]
        );
    }

    #[tokio::test]
    async fn tolerates_failures_up_to_the_limit() {
        let now = Utc::now();
        let (store, hosts) = store_with_hosts(2, now).await;
        let d = store
            .create_rollout(
                &hosts,
                &HostSelector::default(),
                &JobSpec::RefreshFacts,
                policy(1, 0, 1),
                limits(60),
                now,
            )
            .await
            .unwrap();
        let id = d.rollout.id;
        finish(&store, "h0", JobState::Failed, now).await;
        assert!(matches!(
            store.advance_rollouts(now).await.unwrap()[..],
            [RolloutEvent::BatchStarted { batch: 1, .. }]
        ));
        finish(&store, "h1", JobState::Succeeded, now).await;
        assert_eq!(
            store.advance_rollouts(now).await.unwrap(),
            vec![RolloutEvent::Succeeded { id, failures: 1 }]
        );
        let r = store.get_rollout(id).await.unwrap();
        assert!(r.message.unwrap().contains("within max_failures"));
    }

    #[tokio::test]
    async fn expired_jobs_count_as_failures() {
        let now = Utc::now();
        let (store, hosts) = store_with_hosts(2, now).await;
        let d = store
            .create_rollout(
                &hosts,
                &HostSelector::default(),
                &REBOOT,
                policy(1, 0, 0),
                limits(60),
                now,
            )
            .await
            .unwrap();
        // h0 is offline and never collects its job.
        let later = now + chrono::Duration::seconds(3601);
        let reaped = store.expire_jobs(later).await.unwrap();
        assert_eq!(reaped.expired, vec![d.jobs[0].id]);
        assert!(reaped.timed_out.is_empty());
        // An expired job is never dispatched, even if the host comes back.
        assert!(
            store
                .take_pending_jobs("h0", later)
                .await
                .unwrap()
                .is_empty()
        );

        assert!(matches!(
            store.advance_rollouts(later).await.unwrap()[..],
            [RolloutEvent::Halted { failures: 1, .. }]
        ));
        let d = store.rollout_detail(d.rollout.id).await.unwrap();
        assert_eq!(states(&d), [JobState::Expired, JobState::Cancelled]);
        assert!(
            d.jobs[0]
                .output
                .as_deref()
                .unwrap()
                .contains("did not collect")
        );
    }

    #[tokio::test]
    async fn pause_resume_cancel() {
        let now = Utc::now();
        let (store, hosts) = store_with_hosts(3, now).await;
        let id = store
            .create_rollout(
                &hosts,
                &HostSelector::default(),
                &JobSpec::RefreshFacts,
                policy(1, 0, 0),
                limits(60),
                now,
            )
            .await
            .unwrap()
            .rollout
            .id;

        store.pause_rollout(id, now).await.unwrap();
        assert!(matches!(
            store.pause_rollout(id, now).await,
            Err(StoreError::Conflict(_))
        ));
        // A paused rollout lets the released job finish but starts nothing new.
        finish(&store, "h0", JobState::Succeeded, now).await;
        assert!(store.advance_rollouts(now).await.unwrap().is_empty());
        assert_eq!(store.get_rollout(id).await.unwrap().current_batch, 0);

        store.resume_rollout(id, now).await.unwrap();
        assert_eq!(store.advance_rollouts(now).await.unwrap().len(), 1);

        let r = store.cancel_rollout(id, now).await.unwrap();
        assert_eq!(r.state, RolloutState::Cancelled);
        let d = store.rollout_detail(id).await.unwrap();
        assert_eq!(
            states(&d),
            [
                JobState::Succeeded,
                JobState::Cancelled,
                JobState::Cancelled
            ]
        );
        assert!(matches!(
            store.cancel_rollout(id, now).await,
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.resume_rollout(id, now).await,
            Err(StoreError::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn reboot_completes_on_new_boot_id() {
        let now = Utc::now();
        let (store, hosts) = store_with_hosts(1, now).await;
        let d = store
            .create_rollout(
                &hosts,
                &HostSelector::default(),
                &REBOOT,
                policy(1, 0, 0),
                limits(600),
                now,
            )
            .await
            .unwrap();
        let job = store.take_pending_jobs("h0", now).await.unwrap().remove(0);

        let mut r = report("h0", JobState::Rebooting, "rebooting");
        // A rebooting report without a boot id is rejected.
        assert!(matches!(
            store.report_job(job.id, &r, now).await,
            Err(StoreError::Invalid(_))
        ));
        r.boot_id = Some("boot-1".into());
        let j = store.report_job(job.id, &r, now).await.unwrap();
        assert_eq!(j.state, JobState::Rebooting);
        assert_eq!(j.boot_id_before.as_deref(), Some("boot-1"));

        // The agent cannot declare the reboot done itself.
        let ok = report("h0", JobState::Succeeded, "");
        assert!(matches!(
            store.report_job(job.id, &ok, now).await,
            Err(StoreError::Conflict(_))
        ));
        // A heartbeat with the same boot id changes nothing.
        assert!(
            store
                .complete_reboots("h0", "boot-1", now)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(store.advance_rollouts(now).await.unwrap().is_empty());

        assert_eq!(
            store.complete_reboots("h0", "boot-2", now).await.unwrap(),
            vec![job.id]
        );
        let j = store.get_job(job.id).await.unwrap();
        assert_eq!(j.state, JobState::Succeeded);
        assert!(j.output.unwrap().contains("host is back"));
        assert_eq!(
            store.advance_rollouts(now).await.unwrap(),
            vec![RolloutEvent::Succeeded {
                id: d.rollout.id,
                failures: 0
            }]
        );
    }

    #[tokio::test]
    async fn reboot_that_never_returns_times_out() {
        let now = Utc::now();
        let (store, hosts) = store_with_hosts(1, now).await;
        let job = store
            .create_jobs(&hosts, &REBOOT, limits(600), now)
            .await
            .unwrap()
            .remove(0);
        store.take_pending_jobs("h0", now).await.unwrap();
        let r = JobReport {
            boot_id: Some("boot-1".into()),
            ..report("h0", JobState::Rebooting, "")
        };
        store.report_job(job.id, &r, now).await.unwrap();

        let later = now + chrono::Duration::seconds(601);
        let reaped = store.expire_jobs(later).await.unwrap();
        assert_eq!(reaped.timed_out, vec![job.id]);
        let j = store.get_job(job.id).await.unwrap();
        assert_eq!(j.state, JobState::TimedOut);
        assert!(j.output.unwrap().contains("did not come back"));
    }

    #[tokio::test]
    async fn only_rebooting_jobs_may_report_rebooting() {
        let now = Utc::now();
        let (store, hosts) = store_with_hosts(1, now).await;
        let job = store
            .create_jobs(&hosts, &JobSpec::RefreshFacts, limits(60), now)
            .await
            .unwrap()
            .remove(0);
        store.take_pending_jobs("h0", now).await.unwrap();
        let r = JobReport {
            boot_id: Some("boot-1".into()),
            ..report("h0", JobState::Rebooting, "")
        };
        assert!(matches!(
            store.report_job(job.id, &r, now).await,
            Err(StoreError::Invalid(_))
        ));
    }
}
