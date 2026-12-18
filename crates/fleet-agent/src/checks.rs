//! Runs the custom checks from the agent config, each on its own interval, and keeps the latest
//! result of each for the heartbeat.

use crate::config::CheckConfig;
use crate::exec::{Cmd, CommandRunner, ExecError};
use chrono::Utc;
use fleet_common::check::{CheckResult, CheckStatus, summarize_output};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

pub struct CheckRunner {
    checks: Vec<CheckConfig>,
    runner: Arc<dyn CommandRunner>,
    results: Mutex<BTreeMap<String, CheckResult>>,
}

impl CheckRunner {
    pub fn new(checks: Vec<CheckConfig>, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            checks,
            runner,
            results: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.checks.is_empty()
    }

    /// Latest result of each check that has run at least once, by name.
    pub fn results(&self) -> Vec<CheckResult> {
        self.results
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// Run every check once, in order, and return the results (for `fleet-agent checks`).
    pub async fn run_all_once(&self) -> Vec<CheckResult> {
        let mut out = Vec::with_capacity(self.checks.len());
        for c in &self.checks {
            out.push(self.run_one(c).await);
        }
        out
    }

    /// Start one task per check. Dropping the returned set stops them.
    pub fn spawn(self: &Arc<Self>) -> JoinSet<()> {
        let mut set = JoinSet::new();
        let n = self.checks.len().max(1) as u32;
        for (i, check) in self.checks.iter().enumerate() {
            let this = Arc::clone(self);
            let check = check.clone();
            // Spread the first runs over a few seconds so checks do not all start together.
            let offset = Duration::from_millis(500) * u32::try_from(i).unwrap_or(0) / n;
            set.spawn(async move {
                tokio::time::sleep(offset).await;
                let mut tick = tokio::time::interval(Duration::from_secs(check.interval_secs));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    let result = this.run_one(&check).await;
                    if result.status != CheckStatus::Ok {
                        tracing::debug!(check = %check.name, status = %result.status, "{}", result.output);
                    }
                    this.results
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(check.name.clone(), result);
                }
            });
        }
        set
    }

    async fn run_one(&self, check: &CheckConfig) -> CheckResult {
        let (program, args) = check
            .command
            .split_first()
            .expect("validated: command is not empty");
        let cmd = Cmd::new(program)
            .args(args.iter().cloned())
            .env("LC_ALL", "C")
            .timeout(Duration::from_secs(check.timeout_secs));
        let started = Instant::now();
        let (status, output) = match self.runner.run(&cmd).await {
            Ok(out) => {
                let mut text = summarize_output(&out.stdout);
                if text.is_empty() {
                    text = summarize_output(&out.stderr);
                }
                (CheckStatus::from_exit_code(out.status), text)
            }
            Err(e @ ExecError::Timeout { .. }) => (
                CheckStatus::Unknown,
                format!("timed out after {}s: {e}", check.timeout_secs),
            ),
            Err(e) => (CheckStatus::Unknown, summarize_output(&e.to_string())),
        };
        CheckResult {
            name: check.name.clone(),
            status,
            output,
            checked_at: Utc::now(),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::SystemRunner;

    fn check(name: &str, script: &str, timeout_secs: u64) -> CheckConfig {
        CheckConfig {
            name: name.into(),
            command: vec!["/bin/sh".into(), "-c".into(), script.into()],
            interval_secs: 60,
            timeout_secs,
        }
    }

    #[tokio::test]
    async fn nagios_semantics() {
        let runner = CheckRunner::new(
            vec![
                check("ok", "echo 'DISK OK - free 40% | /=60%'; exit 0", 5),
                check("warn", "echo 'load high'; exit 1", 5),
                check("crit", "echo 'service down'; exit 2", 5),
                check("weird", "exit 7", 5),
                check("stderr", "echo oops >&2; exit 2", 5),
                check("slow", "sleep 5", 1),
            ],
            Arc::new(SystemRunner),
        );
        let r = runner.run_all_once().await;
        let by = |n: &str| r.iter().find(|c| c.name == n).unwrap();
        assert_eq!(by("ok").status, CheckStatus::Ok);
        assert_eq!(by("ok").output, "DISK OK - free 40%");
        assert_eq!(by("warn").status, CheckStatus::Warning);
        assert_eq!(by("crit").status, CheckStatus::Critical);
        assert_eq!(by("weird").status, CheckStatus::Unknown);
        assert_eq!(by("stderr").output, "oops");
        assert_eq!(by("slow").status, CheckStatus::Unknown);
        assert!(by("slow").output.contains("timed out"));
    }

    #[tokio::test]
    async fn missing_program_is_unknown() {
        let runner = CheckRunner::new(
            vec![CheckConfig {
                name: "gone".into(),
                command: vec!["/nonexistent/check".into()],
                interval_secs: 60,
                timeout_secs: 5,
            }],
            Arc::new(SystemRunner),
        );
        let r = runner.run_all_once().await;
        assert_eq!(r[0].status, CheckStatus::Unknown);
        assert!(r[0].output.contains("failed to start"), "{}", r[0].output);
    }

    #[tokio::test]
    async fn spawned_checks_publish_results() {
        let runner = Arc::new(CheckRunner::new(
            vec![check("a", "echo fine", 5)],
            Arc::new(SystemRunner),
        ));
        let set = runner.spawn();
        for _ in 0..50 {
            if !runner.results().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(runner.results()[0].output, "fine");
        drop(set);
    }
}
