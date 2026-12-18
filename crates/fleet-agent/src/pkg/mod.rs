//! OS package management behind one trait, so patch orchestration is OS-independent.
//!
//! Ubuntu/Debian use [`apt::Apt`]. DNF (RHEL/Rocky) and NixOS arrive in roadmap phase 8.

pub mod apt;

use crate::exec::{Cmd, CmdOutput, CommandRunner, ExecError};
use crate::jobs::truncate_tail;
use async_trait::async_trait;
use fleet_common::os::{OsFamily, OsInfo};
use fleet_common::patch::PackageChange;
use std::path::PathBuf;
use std::sync::Arc;

/// An installed package with a newer candidate version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUpdate {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub from_version: Option<String>,
    /// Sources offering the new version (e.g. `noble-updates`, `noble-security`).
    pub suites: Vec<String>,
    pub security: bool,
}

/// A concrete package operation, after the patch mode has been resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Upgrade everything, installing new dependencies but never removing packages.
    Upgrade,
    /// Upgrade everything, allowing removals.
    FullUpgrade,
    /// Upgrade only these installed packages.
    Packages(Vec<String>),
}

/// The outcome of a simulated [`Action`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub changes: Vec<PackageChange>,
    /// Upgradable packages the package manager will not upgrade in this action: held,
    /// phased updates, or upgrades that would need removals (use full mode).
    pub not_upgraded: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RebootStatus {
    pub required: bool,
    pub packages: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum PkgError {
    #[error(transparent)]
    Exec(#[from] ExecError),
    #[error("`{cmd}` failed ({status}):\n{output}")]
    Failed {
        cmd: String,
        status: String,
        output: String,
    },
    #[error("{0}")]
    Refused(String),
}

#[async_trait]
pub trait PackageManager: Send + Sync {
    fn name(&self) -> &'static str;

    /// Refresh package metadata from the configured sources. Returns command output.
    async fn refresh(&self) -> Result<String, PkgError>;

    /// Installed packages with an available upgrade, using current metadata (no refresh).
    async fn list_upgradable(&self) -> Result<Vec<PendingUpdate>, PkgError>;

    /// Packages pinned against upgrades (`apt-mark hold`).
    async fn held(&self) -> Result<Vec<String>, PkgError>;

    /// What `apply` would change. Must not modify the system.
    async fn simulate(&self, action: &Action) -> Result<Plan, PkgError>;

    /// Perform the action. Returns command output.
    async fn apply(&self, action: &Action) -> Result<String, PkgError>;

    /// Whether installed updates need a reboot to take effect.
    fn reboot_status(&self) -> RebootStatus;
}

/// The package manager for this OS, or `None` where patching is not supported yet.
pub fn for_os(
    os: &OsInfo,
    runner: Arc<dyn CommandRunner>,
    root: impl Into<PathBuf>,
) -> Option<Arc<dyn PackageManager>> {
    match os.family {
        OsFamily::Debian => Some(Arc::new(apt::Apt::new(runner, root))),
        OsFamily::RedHat | OsFamily::Nixos | OsFamily::Unknown => None,
    }
}

/// Run a command and turn a non-zero exit into [`PkgError::Failed`] with the tail of its output.
pub(crate) async fn run_checked(
    runner: &dyn CommandRunner,
    cmd: &Cmd,
) -> Result<CmdOutput, PkgError> {
    let out = runner.run(cmd).await?;
    if out.success() {
        return Ok(out);
    }
    let combined = format!("{}{}", out.stdout, out.stderr);
    Err(PkgError::Failed {
        cmd: cmd.to_string(),
        status: out
            .status
            .map_or_else(|| "killed by signal".to_owned(), |c| format!("exit {c}")),
        output: truncate_tail(combined.trim_end(), 8 * 1024),
    })
}

/// (pending, security) counts for heartbeat metrics.
pub fn count_updates(updates: &[PendingUpdate]) -> (u32, u32) {
    let n = |it: usize| u32::try_from(it).unwrap_or(u32::MAX);
    (
        n(updates.len()),
        n(updates.iter().filter(|u| u.security).count()),
    )
}
