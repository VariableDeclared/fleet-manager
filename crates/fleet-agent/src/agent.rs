//! The agent's main loop: heartbeat, receive jobs, execute them, report.

use crate::checks::CheckRunner;
use crate::client::ServerClient;
use crate::config::AgentConfig;
use crate::facts::SystemProbe;
use crate::jobs::{JobExecutor, Outcome};
use anyhow::{Context, Result};
use fleet_common::api::Heartbeat;
use fleet_common::job::{AgentJob, JobReport, JobResultData, JobSpec, JobState};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Maximum delay between heartbeat attempts while the server is unreachable.
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Attempts to deliver a job's final report before giving up (the server will time the job out).
const REPORT_ATTEMPTS: u32 = 5;
/// After asking systemd to reboot, stop polling for this long. Normally systemd stops the
/// agent well before; if the reboot never happens, the agent resumes and the server times out
/// the job.
const REBOOT_GRACE: Duration = Duration::from_secs(600);

pub struct Agent {
    cfg: AgentConfig,
    host_id: String,
    probe: SystemProbe,
    client: ServerClient,
    executor: JobExecutor,
    updates: Mutex<UpdateCache>,
    checks: Arc<CheckRunner>,
}

/// Pending/security update counts. Listing upgradable packages takes about a second, so it
/// runs on its own interval rather than on every heartbeat.
#[derive(Default)]
struct UpdateCache {
    checked_at: Option<Instant>,
    counts: Option<(u32, u32)>,
}

impl Agent {
    pub fn new(
        cfg: AgentConfig,
        probe: SystemProbe,
        client: ServerClient,
        executor: JobExecutor,
    ) -> Result<Self> {
        let host_id = match &cfg.host_id {
            Some(id) => id.clone(),
            None => probe.machine_id()?,
        };
        // Checks are read-only commands, so they run even in dry-run mode.
        let checks = Arc::new(CheckRunner::new(
            cfg.checks.clone(),
            executor.runner().clone(),
        ));
        Ok(Self {
            cfg,
            host_id,
            probe,
            client,
            executor,
            updates: Mutex::new(UpdateCache::default()),
            checks,
        })
    }

    pub fn host_id(&self) -> &str {
        &self.host_id
    }

    /// Collect facts and metrics off the async runtime (statvfs can block).
    pub async fn build_heartbeat(&self) -> Result<Heartbeat> {
        let probe = self.probe.clone();
        let labels = self.cfg.labels.clone();
        let host_id = self.host_id.clone();
        let mut hb: Heartbeat = tokio::task::spawn_blocking(move || {
            let facts = probe.facts(&labels)?;
            let metrics = probe.metrics(facts.os.family);
            anyhow::Ok(Heartbeat {
                host_id,
                facts,
                metrics,
            })
        })
        .await
        .context("fact collection task panicked")??;
        if let Some((pending, security)) = self.update_counts().await {
            hb.metrics.pending_updates = Some(pending);
            hb.metrics.security_updates = Some(security);
        }
        hb.metrics.checks = self.checks.results();
        Ok(hb)
    }

    /// Cached (pending, security) update counts, refreshed every `update_check_interval_secs`.
    async fn update_counts(&self) -> Option<(u32, u32)> {
        let pm = self.executor.package_manager()?;
        let mut cache = self.updates.lock().await;
        let interval = Duration::from_secs(self.cfg.update_check_interval_secs);
        if cache.checked_at.is_none_or(|t| t.elapsed() >= interval) {
            // Record the attempt even on failure, so a broken apt is not retried every heartbeat.
            cache.checked_at = Some(Instant::now());
            match pm.list_upgradable().await {
                Ok(ups) => cache.counts = Some(crate::pkg::count_updates(&ups)),
                Err(e) => tracing::warn!("could not list upgradable packages: {e}"),
            }
        }
        cache.counts
    }

    /// Run until `shutdown` resolves. A job that is running when shutdown arrives is allowed
    /// to finish and report first.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        let mut interval = Duration::from_secs(self.cfg.heartbeat_interval_secs);
        let mut failures: u32 = 0;

        tracing::info!(
            host_id = %self.host_id,
            server = %self.cfg.server_url,
            dry_run = self.executor.is_dry_run(),
            checks = self.cfg.checks.len(),
            "agent started"
        );
        // Stopped when dropped, i.e. when this function returns.
        let _checks = self.checks.spawn();

        loop {
            let delay = match self.tick().await {
                Ok(next) => {
                    if failures > 0 {
                        tracing::info!("reconnected to server");
                    }
                    failures = 0;
                    interval = next.interval;
                    if next.rebooting {
                        tracing::info!("reboot requested; waiting for systemd to stop the agent");
                        REBOOT_GRACE
                    } else if next.ran_jobs {
                        // Report the effects of the jobs (new facts, metrics) straight away.
                        continue;
                    } else {
                        interval
                    }
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let delay = backoff(interval, failures);
                    tracing::warn!(
                        attempt = failures,
                        retry_in_secs = delay.as_secs(),
                        "heartbeat failed: {e:#}"
                    );
                    delay
                }
            };

            tokio::select! {
                () = tokio::time::sleep(jitter(delay)) => {}
                () = &mut shutdown => {
                    tracing::info!("shutting down");
                    return Ok(());
                }
            }
        }
    }

    async fn tick(&self) -> Result<TickResult> {
        let hb = self.build_heartbeat().await?;
        let resp = self.client.heartbeat(&hb).await?;
        let ran_jobs = !resp.jobs.is_empty();
        let mut rebooting_for = None;
        for job in resp.jobs {
            if let Some(reboot_job) = rebooting_for {
                // The host is going down; starting anything now would be cut off halfway.
                let report = self.report(
                    JobState::Failed,
                    format!("not started: the host is rebooting for job {reboot_job}"),
                );
                self.deliver(job.id, &report).await;
                continue;
            }
            if self.run_job(&job).await {
                rebooting_for = Some(job.id);
            }
        }
        Ok(TickResult {
            interval: Duration::from_secs(resp.poll_interval_secs.clamp(5, 3600)),
            ran_jobs,
            rebooting: rebooting_for.is_some(),
        })
    }

    /// Run one job and report its result. Returns true if the host is now rebooting.
    async fn run_job(&self, job: &AgentJob) -> bool {
        // Best effort: failing to report "running" must not stop the job.
        if let Err(e) = self
            .client
            .report_job(job.id, &self.report(JobState::Running, String::new()))
            .await
        {
            tracing::warn!(job = %job.id, "could not report job start: {e:#}");
        }

        let outcome = self.executor.execute(job).await;
        if matches!(job.spec, JobSpec::Patch(_)) {
            // Package state changed (or may have): recount on the next heartbeat.
            self.updates.lock().await.checked_at = None;
        }
        if outcome.success && outcome.reboot {
            return self.reboot(job, outcome).await;
        }
        let state = if outcome.success {
            JobState::Succeeded
        } else {
            JobState::Failed
        };
        tracing::info!(job = %job.id, %state, "job finished");

        let mut report = self.report(state, outcome.output);
        report.result = outcome.result;
        self.deliver(job.id, &report).await;
        false
    }

    /// Report the job as `rebooting`, then reboot. Never reboots unless the server has
    /// acknowledged the report, so a reboot always has a job that tracks it.
    async fn reboot(&self, job: &AgentJob, outcome: Outcome) -> bool {
        let Some(boot_id) = self.probe.boot_id() else {
            let mut report = self.report(
                JobState::Failed,
                format!(
                    "{}cannot read the boot id, so the reboot could not be confirmed; not rebooting",
                    outcome.output
                ),
            );
            report.result = outcome.result;
            self.deliver(job.id, &report).await;
            return false;
        };
        let mut report = self.report(JobState::Rebooting, outcome.output.clone());
        report.result = outcome.result.clone();
        report.boot_id = Some(boot_id);
        if !self.deliver(job.id, &report).await {
            tracing::error!(job = %job.id, "server did not acknowledge the reboot; not rebooting");
            return false;
        }

        tracing::warn!(job = %job.id, "rebooting the host");
        match self.executor.reboot_now().await {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(job = %job.id, "reboot failed: {e}");
                let mut report = self.report(
                    JobState::Failed,
                    format!("{}reboot failed: {e}", outcome.output),
                );
                report.result = outcome.result;
                self.deliver(job.id, &report).await;
                false
            }
        }
    }

    /// Send a job report, retrying with backoff. Returns whether the server accepted it.
    async fn deliver(&self, job_id: uuid::Uuid, report: &JobReport) -> bool {
        for attempt in 1..=REPORT_ATTEMPTS {
            match self.client.report_job(job_id, report).await {
                Ok(()) => return true,
                Err(e) => {
                    tracing::warn!(job = %job_id, attempt, "could not report job {}: {e:#}", report.state);
                    if attempt < REPORT_ATTEMPTS {
                        tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))).await;
                    }
                }
            }
        }
        tracing::error!(job = %job_id, "giving up reporting job {}", report.state);
        false
    }

    fn report(&self, state: JobState, output: String) -> JobReport {
        JobReport {
            host_id: self.host_id.clone(),
            state,
            output,
            result: None::<JobResultData>,
            boot_id: None,
        }
    }
}

struct TickResult {
    interval: Duration,
    ran_jobs: bool,
    rebooting: bool,
}

/// Exponential backoff from the normal interval, capped at [`MAX_BACKOFF`].
fn backoff(interval: Duration, failures: u32) -> Duration {
    let factor = 2u32.saturating_pow(failures.min(16));
    interval.saturating_mul(factor).min(MAX_BACKOFF)
}

/// Spread heartbeats by ±10% so a fleet restarted together does not poll in lockstep.
fn jitter(d: Duration) -> Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|t| t.subsec_nanos())
        .unwrap_or(0);
    // Map nanos to a factor in [0.9, 1.1).
    let factor = 0.9 + 0.2 * (f64::from(nanos % 1_000_000) / 1_000_000.0);
    d.mul_f64(factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let i = Duration::from_secs(30);
        assert_eq!(backoff(i, 1), Duration::from_secs(60));
        assert_eq!(backoff(i, 2), Duration::from_secs(120));
        assert_eq!(backoff(i, 3), Duration::from_secs(240));
        assert_eq!(backoff(i, 4), MAX_BACKOFF);
        assert_eq!(backoff(i, 1000), MAX_BACKOFF);
    }

    #[test]
    fn jitter_stays_within_ten_percent() {
        for _ in 0..100 {
            let j = jitter(Duration::from_secs(100));
            assert!(
                j >= Duration::from_secs(90) && j <= Duration::from_secs(110),
                "{j:?}"
            );
        }
    }
}
