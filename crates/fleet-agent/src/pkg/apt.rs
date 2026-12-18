//! APT (Debian/Ubuntu).
//!
//! Output formats were captured from Ubuntu 22.04 and 24.04 with `LC_ALL=C`; the fixtures in the
//! tests below are real output.

use super::{Action, PackageManager, PendingUpdate, PkgError, Plan, RebootStatus, run_checked};
use crate::exec::{Cmd, CommandRunner};
use async_trait::async_trait;
use fleet_common::patch::{ChangeAction, PackageChange};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// How long apt waits for another apt/dpkg process (e.g. unattended-upgrades) to release the lock.
const LOCK_TIMEOUT_SECS: u32 = 600;

/// apt's message when a transaction would modify a held package.
pub const HELD_CHANGED: &str = "Held packages were changed";
const KEPT_BACK: &str = "The following packages have been kept back:";
/// apt >= 2.1.16 (Ubuntu 21.04+) phases some -updates over days; those are not installed yet.
const DEFERRED_PHASING: &str = "The following upgrades have been deferred due to phasing:";

pub struct Apt {
    runner: Arc<dyn CommandRunner>,
    root: PathBuf,
}

impl Apt {
    pub fn new(runner: Arc<dyn CommandRunner>, root: impl Into<PathBuf>) -> Self {
        Self {
            runner,
            root: root.into(),
        }
    }

    fn base(program: &str) -> Cmd {
        // A fixed locale keeps the output parseable.
        Cmd::new(program)
            .env("LC_ALL", "C")
            .env("DEBIAN_FRONTEND", "noninteractive")
    }

    fn apt_get() -> Cmd {
        Self::base("apt-get")
            // Restart services using upgraded libraries without prompting (Ubuntu 22.04+ needrestart).
            .env("NEEDRESTART_MODE", "a")
            .args(["-q", "-y"])
            // Keep locally modified config files; take the maintainer's version only when untouched.
            .args(["-o", "Dpkg::Options::=--force-confdef"])
            .args(["-o", "Dpkg::Options::=--force-confold"])
            .args([
                "-o".to_owned(),
                format!("DPkg::Lock::Timeout={LOCK_TIMEOUT_SECS}"),
            ])
    }

    fn action_args(action: &Action) -> Vec<String> {
        match action {
            Action::Upgrade => vec!["upgrade".into(), "--with-new-pkgs".into()],
            Action::FullUpgrade => vec!["dist-upgrade".into()],
            Action::Packages(pkgs) => ["install", "--only-upgrade"]
                .into_iter()
                .map(str::to_owned)
                .chain(pkgs.iter().cloned())
                .collect(),
        }
    }

    fn read(&self, p: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join(p.trim_start_matches('/'))).ok()
    }
}

#[async_trait]
impl PackageManager for Apt {
    fn name(&self) -> &'static str {
        "apt"
    }

    async fn refresh(&self) -> Result<String, PkgError> {
        // Only package metadata changes, never installed packages. It is not marked mutating,
        // so dry-run plans are computed against current metadata.
        let cmd = Self::apt_get()
            .arg("update")
            .timeout(Duration::from_secs(15 * 60));
        Ok(run_checked(self.runner.as_ref(), &cmd).await?.stdout)
    }

    async fn list_upgradable(&self) -> Result<Vec<PendingUpdate>, PkgError> {
        let cmd = Self::base("apt")
            .args(["list", "--upgradable"])
            .timeout(Duration::from_secs(120));
        let out = run_checked(self.runner.as_ref(), &cmd).await?;
        Ok(parse_upgradable(&out.stdout))
    }

    async fn held(&self) -> Result<Vec<String>, PkgError> {
        let cmd = Self::base("apt-mark")
            .arg("showhold")
            .timeout(Duration::from_secs(60));
        let out = run_checked(self.runner.as_ref(), &cmd).await?;
        Ok(out
            .stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect())
    }

    async fn simulate(&self, action: &Action) -> Result<Plan, PkgError> {
        let cmd = Self::apt_get()
            .arg("-s")
            .args(Self::action_args(action))
            .timeout(Duration::from_secs(10 * 60));
        let out = run_checked(self.runner.as_ref(), &cmd).await?;
        let mut not_upgraded = parse_section(&out.stdout, KEPT_BACK);
        not_upgraded.extend(parse_section(&out.stdout, DEFERRED_PHASING));
        Ok(Plan {
            changes: parse_simulation(&out.stdout),
            not_upgraded,
        })
    }

    async fn apply(&self, action: &Action) -> Result<String, PkgError> {
        let cmd = Self::apt_get()
            .args(Self::action_args(action))
            .mutating()
            .timeout(Duration::from_secs(2 * 3600));
        let out = run_checked(self.runner.as_ref(), &cmd).await?;
        Ok(format!("{}{}", out.stdout, out.stderr))
    }

    fn reboot_status(&self) -> RebootStatus {
        // update-notifier-common writes these; /var/run is a symlink to /run on modern systems.
        for dir in ["/run", "/var/run"] {
            if self.read(&format!("{dir}/reboot-required")).is_some() {
                let mut packages: Vec<String> = Vec::new();
                for p in self
                    .read(&format!("{dir}/reboot-required.pkgs"))
                    .unwrap_or_default()
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                {
                    if !packages.iter().any(|x| x == p) {
                        packages.push(p.to_owned());
                    }
                }
                return RebootStatus {
                    required: true,
                    packages,
                };
            }
        }
        RebootStatus::default()
    }
}

fn is_security_suite(suite: &str) -> bool {
    suite.ends_with("-security")
}

/// Parse `apt list --upgradable`:
/// `libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.18 arm64 [upgradable from: 3.0.13-0ubuntu3.16]`
pub fn parse_upgradable(s: &str) -> Vec<PendingUpdate> {
    s.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (name, suites) = parts.next()?.split_once('/')?;
            let version = parts.next()?;
            let arch = parts.next()?;
            let rest: Vec<&str> = parts.collect();
            if rest.first() != Some(&"[upgradable") {
                return None;
            }
            let from_version = rest
                .last()
                .map(|v| v.trim_end_matches(']').to_owned())
                .filter(|v| !v.is_empty() && v != "from:");
            let suites: Vec<String> = suites.split(',').map(str::to_owned).collect();
            Some(PendingUpdate {
                name: name.to_owned(),
                version: version.to_owned(),
                arch: arch.to_owned(),
                from_version,
                security: suites.iter().any(|s| is_security_suite(s)),
                suites,
            })
        })
        .collect()
}

/// Parse the `Inst`/`Remv` lines of `apt-get -s` output:
/// - `Inst tar [1.35+dfsg-3ubuntu0.4] (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-security [arm64])`
/// - `Inst linux-image-x (6.8.0-50.51 Ubuntu:24.04/noble-updates [amd64])` (new package)
/// - `Remv foo [1.2-3]`
pub fn parse_simulation(s: &str) -> Vec<PackageChange> {
    s.lines().filter_map(parse_sim_line).collect()
}

fn parse_sim_line(line: &str) -> Option<PackageChange> {
    if let Some(rest) = line.strip_prefix("Remv ") {
        let (name, rest) = rest.split_once(' ').unwrap_or((rest, ""));
        let from = rest
            .trim()
            .strip_prefix('[')
            .and_then(|r| r.split_once(']'))
            .map(|(v, _)| v.to_owned());
        return Some(PackageChange {
            name: name.to_owned(),
            action: ChangeAction::Remove,
            from_version: from,
            to_version: None,
            security: false,
        });
    }

    let rest = line.strip_prefix("Inst ")?;
    let (name, rest) = rest.split_once(' ')?;
    let mut rest = rest.trim_start();
    let mut from_version = None;
    if let Some(r) = rest.strip_prefix('[') {
        let (old, after) = r.split_once(']')?;
        from_version = Some(old.to_owned());
        rest = after.trim_start();
    }
    let inner = rest.strip_prefix('(')?;
    let inner = &inner[..inner.find(')')?];
    let (to_version, origins) = inner.split_once(' ').unwrap_or((inner, ""));
    // Drop the trailing ` [arch]`.
    let origins = origins.rfind(" [").map_or(origins, |i| &origins[..i]);
    let security = origins
        .split(", ")
        .filter_map(|o| o.rsplit_once('/').map(|(_, suite)| suite))
        .any(is_security_suite);

    Some(PackageChange {
        name: name.to_owned(),
        action: if from_version.is_some() {
            ChangeAction::Upgrade
        } else {
            ChangeAction::Install
        },
        from_version,
        to_version: Some(to_version.to_owned()),
        security,
    })
}

/// Packages listed in an indented section of apt's human output, e.g.
/// `The following packages have been kept back:` or
/// `The following upgrades have been deferred due to phasing:`.
pub fn parse_section(s: &str, header: &str) -> Vec<String> {
    let mut lines = s.lines().skip_while(|l| !l.starts_with(header));
    if lines.next().is_none() {
        return Vec::new();
    }
    lines
        .take_while(|l| l.starts_with(' '))
        .flat_map(str::split_whitespace)
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
pub(crate) mod fixtures {
    /// `apt list --upgradable` on Ubuntu 24.04 (arm64), including the stderr warning.
    pub const LIST_2404: &str = "
WARNING: apt does not have a stable CLI interface. Use with caution in scripts.

Listing...
bsdutils/noble-updates,noble-security 1:2.39.3-9ubuntu6.7 arm64 [upgradable from: 1:2.39.3-9ubuntu6.6]
gpgv/noble-updates 2.4.4-2ubuntu17.7 arm64 [upgradable from: 2.4.4-2ubuntu17.6]
libc-bin/noble-updates,noble-security 2.39-0ubuntu8.13 arm64 [upgradable from: 2.39-0ubuntu8.12]
libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.18 arm64 [upgradable from: 3.0.13-0ubuntu3.16]
tar/noble-security 1.35+dfsg-3ubuntu0.5 arm64 [upgradable from: 1.35+dfsg-3ubuntu0.4]
";

    /// `apt-get -s upgrade --with-new-pkgs` on Ubuntu 24.04 with `libc-bin` held.
    pub const SIM_UPGRADE_2404: &str = "Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages have been kept back:
  libc-bin
The following packages will be upgraded:
  bsdutils gpgv libssl3t64 tar
4 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.
Inst bsdutils [1:2.39.3-9ubuntu6.6] (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf bsdutils (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst tar [1.35+dfsg-3ubuntu0.4] (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-security [arm64])
Conf tar (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-security [arm64])
Inst libssl3t64 [3.0.13-0ubuntu3.16] (3.0.13-0ubuntu3.18 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Conf libssl3t64 (3.0.13-0ubuntu3.18 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64])
Inst gpgv [2.4.4-2ubuntu17.6] (2.4.4-2ubuntu17.7 Ubuntu:24.04/noble-updates [arm64])
Conf gpgv (2.4.4-2ubuntu17.7 Ubuntu:24.04/noble-updates [arm64])
";

    /// `apt-get -s install --only-upgrade libc-bin` with `libc-bin` held (exit 100).
    pub const SIM_HELD_2404: &str = "Reading package lists...
Building dependency tree...
Reading state information...
The following additional packages will be installed:
  libc6
The following held packages will be changed:
  libc-bin
The following packages will be upgraded:
  libc-bin libc6
2 upgraded, 0 newly installed, 0 to remove and 11 not upgraded.
E: Held packages were changed and -y was used without --allow-change-held-packages.
";
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::exec::CmdOutput;
    use crate::exec::mock::MockRunner;

    #[test]
    fn parses_upgradable_list() {
        let ups = parse_upgradable(LIST_2404);
        assert_eq!(ups.len(), 5);
        let bsd = &ups[0];
        assert_eq!(bsd.name, "bsdutils");
        assert_eq!(bsd.version, "1:2.39.3-9ubuntu6.7");
        assert_eq!(bsd.from_version.as_deref(), Some("1:2.39.3-9ubuntu6.6"));
        assert_eq!(bsd.arch, "arm64");
        assert_eq!(bsd.suites, vec!["noble-updates", "noble-security"]);
        assert!(bsd.security);
        assert!(!ups[1].security, "gpgv is only in -updates");
        assert!(ups[4].security, "tar is only in -security");
        assert_eq!(super::super::count_updates(&ups), (5, 4));
    }

    #[test]
    fn parses_simulation() {
        let changes = parse_simulation(SIM_UPGRADE_2404);
        let names: Vec<_> = changes.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["bsdutils", "tar", "libssl3t64", "gpgv"]);
        let tar = &changes[1];
        assert_eq!(tar.action, ChangeAction::Upgrade);
        assert_eq!(tar.from_version.as_deref(), Some("1.35+dfsg-3ubuntu0.4"));
        assert_eq!(tar.to_version.as_deref(), Some("1.35+dfsg-3ubuntu0.5"));
        assert!(tar.security);
        assert!(!changes[3].security, "gpgv");
    }

    #[test]
    fn parses_install_and_remove_lines() {
        let changes = parse_simulation(
            "Inst linux-image-6.8.0-50-generic (6.8.0-50.51 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n\
             Inst docker-ce [5:27.0.1-1~ubuntu.24.04~noble] (5:27.0.3-1~ubuntu.24.04~noble Docker CE:noble/noble [amd64]) []\n\
             Remv linux-image-6.8.0-45-generic [6.8.0-45.45]\n\
             Conf linux-image-6.8.0-50-generic (6.8.0-50.51 Ubuntu:24.04/noble-updates [amd64])\n",
        );
        assert_eq!(changes.len(), 3);
        assert_eq!(changes[0].action, ChangeAction::Install);
        assert_eq!(changes[0].from_version, None);
        assert!(changes[0].security);
        assert_eq!(changes[1].action, ChangeAction::Upgrade);
        assert_eq!(
            changes[1].to_version.as_deref(),
            Some("5:27.0.3-1~ubuntu.24.04~noble")
        );
        assert!(!changes[1].security);
        assert_eq!(changes[2].action, ChangeAction::Remove);
        assert_eq!(changes[2].from_version.as_deref(), Some("6.8.0-45.45"));
    }

    #[test]
    fn parses_sections() {
        assert_eq!(
            parse_section(
                SIM_UPGRADE_2404,
                "The following packages have been kept back:"
            ),
            vec!["libc-bin"]
        );
        assert_eq!(
            parse_section(
                SIM_HELD_2404,
                "The following held packages will be changed:"
            ),
            vec!["libc-bin"]
        );
        assert!(
            parse_section(
                SIM_UPGRADE_2404,
                "The following upgrades have been deferred"
            )
            .is_empty()
        );
    }

    #[test]
    fn reboot_status_reads_files() {
        let dir = std::env::temp_dir().join(format!("fleet-apt-reboot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("run")).unwrap();
        let apt = Apt::new(Arc::new(MockRunner::new()), &dir);
        assert!(!apt.reboot_status().required);
        std::fs::write(
            dir.join("run/reboot-required"),
            "*** System restart required ***\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("run/reboot-required.pkgs"),
            "linux-base\nlibc6\nlinux-base\n",
        )
        .unwrap();
        let st = apt.reboot_status();
        assert!(st.required);
        assert_eq!(st.packages, vec!["linux-base", "libc6"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn commands_are_noninteractive_and_simulation_is_not_mutating() {
        let runner = Arc::new(MockRunner::new().on_args(
            "apt-get",
            &["-s", "upgrade"],
            CmdOutput::ok(SIM_UPGRADE_2404),
        ));
        let apt = Apt::new(runner.clone(), "/");
        let plan = apt.simulate(&Action::Upgrade).await.unwrap();
        assert_eq!(plan.changes.len(), 4);
        assert_eq!(plan.not_upgraded, vec!["libc-bin"]);
        apt.apply(&Action::Packages(vec!["tar".into()]))
            .await
            .unwrap();

        let calls = runner.calls();
        assert!(
            calls[0].contains(" -s upgrade --with-new-pkgs"),
            "{}",
            calls[0]
        );
        assert!(
            calls[1].ends_with("install --only-upgrade tar"),
            "{}",
            calls[1]
        );
        for c in &calls {
            assert!(
                c.starts_with("apt-get -q -y -o Dpkg::Options::=--force-confdef"),
                "{c}"
            );
            assert!(c.contains("DPkg::Lock::Timeout=600"), "{c}");
        }
    }

    #[tokio::test]
    async fn failures_carry_apt_output() {
        let runner = Arc::new(MockRunner::new().on_args(
            "apt-get",
            &["install"],
            CmdOutput::exit(100, "E: Unable to locate package nope\n"),
        ));
        let apt = Apt::new(runner, "/");
        let err = apt
            .apply(&Action::Packages(vec!["nope".into()]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("exit 100"), "{err}");
        assert!(err.contains("Unable to locate package nope"), "{err}");
    }
}
