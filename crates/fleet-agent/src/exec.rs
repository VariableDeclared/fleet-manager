//! Running external commands, with timeouts, dry-run support and a mock for tests.

use async_trait::async_trait;
use std::fmt;
use std::process::Stdio;
use std::time::Duration;

/// A command to execute. Built with a fluent API:
/// `Cmd::new("apt-get").args(["-y", "upgrade"]).mutating().timeout(Duration::from_secs(3600))`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
    /// Whether the command changes system state. Dry-run mode skips mutating commands
    /// but still runs read-only ones (e.g. `apt list --upgradable`) so plans are accurate.
    pub mutating: bool,
}

impl Cmd {
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            timeout: Self::DEFAULT_TIMEOUT,
            mutating: false,
        }
    }

    pub fn arg(mut self, a: impl Into<String>) -> Self {
        self.args.push(a.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.push((k.into(), v.into()));
        self
    }

    pub fn timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    pub fn mutating(mut self) -> Self {
        self.mutating = true;
        self
    }
}

impl fmt::Display for Cmd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.program)?;
        for a in &self.args {
            if a.is_empty() || a.contains(char::is_whitespace) {
                write!(f, " '{a}'")?;
            } else {
                write!(f, " {a}")?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmdOutput {
    /// Exit code; `None` if the process was killed by a signal.
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn exit(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            status: Some(code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("failed to start `{cmd}`: {source}")]
    Spawn {
        cmd: String,
        #[source]
        source: std::io::Error,
    },
    #[error("`{cmd}` timed out after {}s", .after.as_secs())]
    Timeout { cmd: String, after: Duration },
    #[error("`{cmd}` failed: {source}")]
    Io {
        cmd: String,
        #[source]
        source: std::io::Error,
    },
}

#[async_trait]
pub trait CommandRunner: Send + Sync {
    async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, ExecError>;

    fn is_dry_run(&self) -> bool {
        false
    }
}

/// Runs commands for real. Child processes are killed if they exceed their timeout.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

#[async_trait]
impl CommandRunner for SystemRunner {
    async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, ExecError> {
        tracing::debug!(cmd = %cmd, "running command");
        let child = tokio::process::Command::new(&cmd.program)
            .args(&cmd.args)
            .envs(cmd.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|source| ExecError::Spawn {
                cmd: cmd.to_string(),
                source,
            })?;

        // On timeout the future (and with it the child) is dropped, and kill_on_drop kills it.
        let out = tokio::time::timeout(cmd.timeout, child.wait_with_output())
            .await
            .map_err(|_| ExecError::Timeout {
                cmd: cmd.to_string(),
                after: cmd.timeout,
            })?
            .map_err(|source| ExecError::Io {
                cmd: cmd.to_string(),
                source,
            })?;

        Ok(CmdOutput {
            status: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Logs mutating commands instead of running them; read-only commands still run.
#[derive(Debug, Default, Clone, Copy)]
pub struct DryRunRunner;

#[async_trait]
impl CommandRunner for DryRunRunner {
    async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, ExecError> {
        if cmd.mutating {
            tracing::info!(cmd = %cmd, "dry-run: skipping mutating command");
            return Ok(CmdOutput::ok(format!("[dry-run] would run: {cmd}\n")));
        }
        SystemRunner.run(cmd).await
    }

    fn is_dry_run(&self) -> bool {
        true
    }
}

/// Test double: returns scripted outputs and records every command it receives.
#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::Mutex;

    type Matcher = Box<dyn Fn(&Cmd) -> bool + Send + Sync>;

    #[derive(Default)]
    pub struct MockRunner {
        /// (matcher, response). The first matching rule wins; unmatched commands succeed silently.
        rules: Vec<(Matcher, CmdOutput)>,
        calls: Mutex<Vec<String>>,
    }

    impl MockRunner {
        pub fn new() -> Self {
            Self::default()
        }

        /// Respond with `out` to any command whose display form starts with `prefix`.
        pub fn on(mut self, prefix: &str, out: CmdOutput) -> Self {
            let prefix = prefix.to_owned();
            self.rules.push((
                Box::new(move |c: &Cmd| c.to_string().starts_with(&prefix)),
                out,
            ));
            self
        }

        /// Respond with `out` to `program` invoked with all of `args` (in any position).
        pub fn on_args(mut self, program: &str, args: &[&str], out: CmdOutput) -> Self {
            let program = program.to_owned();
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            self.rules.push((
                Box::new(move |c: &Cmd| {
                    c.program == program && args.iter().all(|a| c.args.contains(a))
                }),
                out,
            ));
            self
        }

        pub fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl CommandRunner for MockRunner {
        async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, ExecError> {
            let line = cmd.to_string();
            self.calls.lock().unwrap().push(line.clone());
            Ok(self
                .rules
                .iter()
                .find(|(m, _)| m(cmd))
                .map(|(_, o)| o.clone())
                .unwrap_or_else(|| CmdOutput::ok("")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::MockRunner;
    use super::*;

    fn sh(script: &str) -> Cmd {
        Cmd::new("sh").arg("-c").arg(script)
    }

    #[test]
    fn display_quotes_whitespace() {
        let c = Cmd::new("apt-get").args(["install", "-y", "a b", ""]);
        assert_eq!(c.to_string(), "apt-get install -y 'a b' ''");
    }

    #[tokio::test]
    async fn system_runner_captures_output_and_status() {
        let out = SystemRunner
            .run(&sh("echo out; echo err >&2; exit 3"))
            .await
            .unwrap();
        assert_eq!(out.status, Some(3));
        assert_eq!(out.stdout, "out\n");
        assert_eq!(out.stderr, "err\n");
        assert!(!out.success());
    }

    #[tokio::test]
    async fn system_runner_passes_env() {
        let out = SystemRunner
            .run(&sh("printf %s \"$FLEET_X\"").env("FLEET_X", "42"))
            .await
            .unwrap();
        assert_eq!(out.stdout, "42");
    }

    #[tokio::test]
    async fn system_runner_times_out() {
        let err = SystemRunner
            .run(&sh("sleep 5").timeout(Duration::from_millis(100)))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::Timeout { .. }), "{err}");
    }

    #[tokio::test]
    async fn system_runner_reports_missing_binary() {
        let err = SystemRunner
            .run(&Cmd::new("/nonexistent/fleet-binary"))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::Spawn { .. }), "{err}");
    }

    #[tokio::test]
    async fn dry_run_skips_only_mutating_commands() {
        let mutating = DryRunRunner.run(&sh("exit 1").mutating()).await.unwrap();
        assert!(mutating.success());
        assert!(mutating.stdout.starts_with("[dry-run]"));

        let read_only = DryRunRunner.run(&sh("exit 1")).await.unwrap();
        assert_eq!(read_only.status, Some(1));
    }

    #[tokio::test]
    async fn mock_runner_scripts_and_records() {
        let m = MockRunner::new().on("apt-get update", CmdOutput::exit(100, "boom"));
        let a = m.run(&Cmd::new("apt-get").arg("update")).await.unwrap();
        let b = m.run(&Cmd::new("true")).await.unwrap();
        assert_eq!(a.status, Some(100));
        assert!(b.success());
        assert_eq!(m.calls(), vec!["apt-get update", "true"]);
    }
}
