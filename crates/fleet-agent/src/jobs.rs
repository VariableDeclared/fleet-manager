//! Executes jobs received from the control plane.

use crate::exec::{Cmd, CommandRunner};
use crate::patch;
use crate::pkg::{self, PackageManager};
use fleet_common::job::{AgentJob, JobResultData, JobSpec, RebootSpec};
use fleet_common::os::OsInfo;
use std::sync::Arc;
use std::time::Duration;

/// Largest job output sent to the server. Longer output keeps the tail, where errors usually are.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub success: bool,
    pub output: String,
    pub result: Option<JobResultData>,
    /// The job's work is done and the host should now reboot. The agent reports the job as
    /// `rebooting` first and only reboots once the server has acknowledged that.
    pub reboot: bool,
}

impl Outcome {
    pub fn ok(output: impl Into<String>) -> Self {
        Self {
            success: true,
            output: output.into(),
            result: None,
            reboot: false,
        }
    }

    pub fn failed(output: impl Into<String>) -> Self {
        Self {
            success: false,
            ..Self::ok(output)
        }
    }
}

pub struct JobExecutor {
    runner: Arc<dyn CommandRunner>,
    os: OsInfo,
    pm: Option<Arc<dyn PackageManager>>,
}

impl JobExecutor {
    /// Executor for this host's OS, choosing the package manager from the OS family.
    pub fn new(runner: Arc<dyn CommandRunner>, os: OsInfo) -> Self {
        let pm = pkg::for_os(&os, runner.clone(), "/");
        Self { runner, os, pm }
    }

    pub fn with_package_manager(
        runner: Arc<dyn CommandRunner>,
        os: OsInfo,
        pm: Option<Arc<dyn PackageManager>>,
    ) -> Self {
        Self { runner, os, pm }
    }

    pub fn runner(&self) -> &Arc<dyn CommandRunner> {
        &self.runner
    }

    pub fn is_dry_run(&self) -> bool {
        self.runner.is_dry_run()
    }

    pub fn package_manager(&self) -> Option<&Arc<dyn PackageManager>> {
        self.pm.as_ref()
    }

    pub async fn execute(&self, job: &AgentJob) -> Outcome {
        tracing::info!(job = %job.id, kind = job.spec.kind(), "executing job");
        if let Err(e) = job.spec.validate() {
            return Outcome::failed(format!("invalid job: {e}"));
        }
        let outcome = match &job.spec {
            // The agent loop sends a heartbeat right after any job, which carries fresh facts.
            JobSpec::RefreshFacts => Outcome::ok("facts will be sent with the next heartbeat"),
            JobSpec::Patch(spec) => match &self.pm {
                None => Outcome::failed(format!(
                    "patching is not supported on {} (family: {}) yet",
                    self.os.pretty_name, self.os.family
                )),
                Some(pm) => {
                    let out = patch::run(pm.as_ref(), spec).await;
                    let needs_reboot = out.success
                        && spec.reboot_if_required
                        && out
                            .summary
                            .as_ref()
                            .is_some_and(|s| s.reboot_required && !s.dry_run);
                    let mut outcome = Outcome {
                        success: out.success,
                        output: out.log,
                        result: out.summary.map(JobResultData::Patch),
                        reboot: false,
                    };
                    if needs_reboot {
                        self.request_reboot(&mut outcome, "the update requires a reboot");
                    }
                    outcome
                }
            },
            JobSpec::Reboot(spec) => self.plan_reboot(spec),
        };
        Outcome {
            output: truncate_tail(&outcome.output, MAX_OUTPUT_BYTES),
            ..outcome
        }
    }
}

impl JobExecutor {
    fn plan_reboot(&self, spec: &RebootSpec) -> Outcome {
        let mut outcome = Outcome::ok("");
        let reason = if spec.only_if_required {
            let Some(pm) = &self.pm else {
                return Outcome::failed(format!(
                    "cannot tell whether {} (family: {}) needs a reboot yet; \
                     reboot without only_if_required instead",
                    self.os.pretty_name, self.os.family
                ));
            };
            let status = pm.reboot_status();
            if !status.required {
                return Outcome::ok("no reboot required; not rebooting");
            }
            if status.packages.is_empty() {
                "a reboot is required".to_owned()
            } else {
                format!("a reboot is required by {}", status.packages.join(", "))
            }
        } else {
            "reboot requested".to_owned()
        };
        self.request_reboot(&mut outcome, &reason);
        outcome
    }

    /// Mark a successful outcome as needing a reboot (or, in dry-run mode, say it would).
    fn request_reboot(&self, outcome: &mut Outcome, reason: &str) {
        if !outcome.output.is_empty() && !outcome.output.ends_with('\n') {
            outcome.output.push('\n');
        }
        if self.is_dry_run() {
            outcome
                .output
                .push_str(&format!("{reason}; [dry-run] would reboot now\n"));
        } else {
            outcome.output.push_str(&format!("{reason}; rebooting\n"));
            outcome.reboot = true;
        }
    }

    /// Ask systemd to reboot. Returns once the request is accepted; the host goes down shortly
    /// after (and this process receives SIGTERM).
    pub async fn reboot_now(&self) -> Result<(), String> {
        let cmd = Cmd::new("systemctl")
            .arg("reboot")
            .mutating()
            .timeout(Duration::from_secs(60));
        match self.runner.run(&cmd).await {
            Ok(out) if out.success() => Ok(()),
            Ok(out) => Err(format!(
                "`{cmd}` failed ({}): {}{}",
                out.status
                    .map_or_else(|| "killed by signal".to_owned(), |c| format!("exit {c}")),
                out.stdout.trim(),
                out.stderr.trim()
            )),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Keep at most `max` bytes from the end of `s`, on a char boundary, with a marker if cut.
pub fn truncate_tail(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("[... {start} bytes truncated ...]\n{}", &s[start..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::CmdOutput;
    use crate::exec::mock::MockRunner;
    use fleet_common::patch::{PatchMode, PatchSpec};
    use uuid::Uuid;

    fn patch_job() -> AgentJob {
        AgentJob {
            id: Uuid::new_v4(),
            spec: JobSpec::Patch(PatchSpec {
                mode: PatchMode::Security,
                packages: vec![],
                dry_run: true,
                reboot_if_required: false,
            }),
            timeout_secs: 60,
        }
    }

    #[tokio::test]
    async fn patch_on_unsupported_os_fails_cleanly() {
        let runner = Arc::new(MockRunner::new());
        let exec = JobExecutor::new(
            runner.clone(),
            OsInfo::parse("ID=rocky\nPRETTY_NAME=\"Rocky Linux 9\"\n"),
        );
        let out = exec.execute(&patch_job()).await;
        assert!(!out.success);
        assert!(
            out.output.contains("not supported on Rocky Linux 9"),
            "{}",
            out.output
        );
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn patch_on_ubuntu_returns_summary() {
        let runner = Arc::new(MockRunner::new());
        let exec = JobExecutor::new(runner.clone(), OsInfo::parse("ID=ubuntu\n"));
        let out = exec.execute(&patch_job()).await;
        assert!(out.success, "{}", out.output);
        assert!(matches!(out.result, Some(JobResultData::Patch(ref s)) if s.dry_run));
    }

    #[tokio::test]
    async fn invalid_spec_is_rejected_before_running() {
        let runner = Arc::new(MockRunner::new());
        let exec = JobExecutor::new(runner.clone(), OsInfo::parse("ID=ubuntu\n"));
        let mut job = patch_job();
        job.spec = JobSpec::Patch(PatchSpec {
            mode: PatchMode::Packages,
            packages: vec!["--evil".into()],
            dry_run: false,
            reboot_if_required: false,
        });
        let out = exec.execute(&job).await;
        assert!(!out.success);
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn refresh_facts_succeeds_without_commands() {
        let runner = Arc::new(MockRunner::new());
        let exec = JobExecutor::new(runner.clone(), OsInfo::parse("ID=ubuntu\n"));
        let out = exec
            .execute(&AgentJob {
                id: Uuid::new_v4(),
                spec: JobSpec::RefreshFacts,
                timeout_secs: 60,
            })
            .await;
        assert!(out.success);
        assert!(runner.calls().is_empty());
    }

    fn reboot_job(only_if_required: bool) -> AgentJob {
        AgentJob {
            id: Uuid::new_v4(),
            spec: JobSpec::Reboot(RebootSpec { only_if_required }),
            timeout_secs: 60,
        }
    }

    #[tokio::test]
    async fn reboot_is_requested_not_performed() {
        let runner = Arc::new(MockRunner::new());
        let exec = JobExecutor::new(runner.clone(), OsInfo::parse("ID=ubuntu\n"));
        let out = exec.execute(&reboot_job(false)).await;
        assert!(out.success && out.reboot, "{out:?}");
        // Executing only plans the reboot; the agent reboots after reporting.
        assert!(runner.calls().is_empty());

        exec.reboot_now().await.unwrap();
        assert_eq!(runner.calls(), vec!["systemctl reboot"]);
    }

    #[tokio::test]
    async fn reboot_failure_is_reported() {
        let runner = Arc::new(MockRunner::new().on(
            "systemctl reboot",
            CmdOutput::exit(1, "System has not been booted with systemd"),
        ));
        let exec = JobExecutor::new(runner, OsInfo::parse("ID=ubuntu\n"));
        let err = exec.reboot_now().await.unwrap_err();
        assert!(err.contains("not been booted with systemd"), "{err}");
    }

    #[tokio::test]
    async fn reboot_only_if_required() {
        let dir = std::env::temp_dir().join(format!("fleet-reboot-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("var/run")).unwrap();
        let runner: Arc<dyn CommandRunner> = Arc::new(MockRunner::new());
        let ubuntu = OsInfo::parse("ID=ubuntu\n");
        let pm = pkg::for_os(&ubuntu, runner.clone(), &dir);
        let exec = JobExecutor::with_package_manager(runner, ubuntu, pm);

        let out = exec.execute(&reboot_job(true)).await;
        assert!(out.success && !out.reboot, "{out:?}");
        assert!(out.output.contains("no reboot required"));

        std::fs::write(dir.join("var/run/reboot-required"), "").unwrap();
        std::fs::write(dir.join("var/run/reboot-required.pkgs"), "linux-base\n").unwrap();
        let out = exec.execute(&reboot_job(true)).await;
        assert!(out.success && out.reboot, "{out:?}");
        assert!(
            out.output.contains("required by linux-base"),
            "{}",
            out.output
        );
        std::fs::remove_dir_all(dir).ok();

        // Unknown OS: cannot tell, so refuse rather than guess.
        let exec = JobExecutor::new(
            Arc::new(MockRunner::new()),
            OsInfo::parse("ID=rocky\nPRETTY_NAME=\"Rocky Linux 9\"\n"),
        );
        let out = exec.execute(&reboot_job(true)).await;
        assert!(!out.success && !out.reboot);
    }

    #[tokio::test]
    async fn dry_run_agent_never_reboots() {
        let exec = JobExecutor::new(
            Arc::new(crate::exec::DryRunRunner),
            OsInfo::parse("ID=ubuntu\n"),
        );
        let out = exec.execute(&reboot_job(false)).await;
        assert!(out.success && !out.reboot);
        assert!(out.output.contains("[dry-run] would reboot"));
    }

    #[test]
    fn truncation_keeps_tail_on_char_boundary() {
        assert_eq!(truncate_tail("short", 10), "short");
        let t = truncate_tail("abcdefghij", 4);
        assert!(t.ends_with("ghij"), "{t}");
        assert!(t.starts_with("[... 6 bytes truncated"));
        // 'é' is two bytes; cutting inside it must move forward to a boundary.
        let t = truncate_tail("aé", 1);
        assert!(t.ends_with('\n'), "{t:?}");
    }
}
