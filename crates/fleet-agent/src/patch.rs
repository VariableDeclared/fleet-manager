//! Patch orchestration on top of [`PackageManager`]: refresh, resolve the mode, plan, apply.

use crate::pkg::apt::HELD_CHANGED;
use crate::pkg::{Action, PackageManager, PkgError, Plan};
use fleet_common::patch::{PatchMode, PatchSpec, PatchSummary};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Output of [`run`]: always a log; a summary whenever planning got far enough to produce one.
#[derive(Debug)]
pub struct PatchOutcome {
    pub success: bool,
    pub log: String,
    pub summary: Option<PatchSummary>,
}

pub async fn run(pm: &dyn PackageManager, spec: &PatchSpec) -> PatchOutcome {
    let mut log = String::new();
    let result = run_inner(pm, spec, &mut log).await;
    match result {
        Ok(summary) => PatchOutcome {
            success: true,
            log,
            summary: Some(summary),
        },
        Err(e) => {
            let _ = writeln!(log, "ERROR: {e}");
            PatchOutcome {
                success: false,
                log,
                summary: None,
            }
        }
    }
}

fn is_held_conflict(e: &PkgError) -> bool {
    matches!(e, PkgError::Failed { output, .. } if output.contains(HELD_CHANGED))
}

async fn run_inner(
    pm: &dyn PackageManager,
    spec: &PatchSpec,
    log: &mut String,
) -> Result<PatchSummary, PkgError> {
    let _ = writeln!(
        log,
        "patch mode={} dry_run={} package_manager={}",
        spec.mode.as_str(),
        spec.dry_run,
        pm.name()
    );

    let _ = writeln!(log, "refreshing package metadata");
    pm.refresh().await?;

    let held: BTreeSet<String> = pm.held().await?.into_iter().collect();
    let upgradable = pm.list_upgradable().await?;
    let mut held_back: BTreeSet<String> = upgradable
        .iter()
        .filter(|u| held.contains(&u.name))
        .map(|u| u.name.clone())
        .collect();
    let _ = writeln!(
        log,
        "{} upgradable ({} security), {} held",
        upgradable.len(),
        upgradable.iter().filter(|u| u.security).count(),
        held.len()
    );

    let mut summary = PatchSummary {
        mode: spec.mode,
        dry_run: spec.dry_run,
        package_manager: pm.name().to_owned(),
        changes: Vec::new(),
        held_back: Vec::new(),
        not_upgraded: Vec::new(),
        reboot_required: false,
        reboot_required_packages: Vec::new(),
    };

    let action = match spec.mode {
        PatchMode::All => Some(Action::Upgrade),
        PatchMode::Full => Some(Action::FullUpgrade),
        PatchMode::Packages => {
            let requested_held: Vec<&str> = spec
                .packages
                .iter()
                .filter(|p| held.contains(*p))
                .map(String::as_str)
                .collect();
            if !requested_held.is_empty() {
                return Err(PkgError::Refused(format!(
                    "refusing to upgrade held packages: {} (unhold them first)",
                    requested_held.join(", ")
                )));
            }
            Some(Action::Packages(spec.packages.clone()))
        }
        PatchMode::Security => {
            let names: Vec<String> = upgradable
                .iter()
                .filter(|u| u.security && !held.contains(&u.name))
                .map(|u| u.name.clone())
                .collect();
            (!names.is_empty()).then_some(Action::Packages(names))
        }
    };

    let plan = match action {
        None => {
            let _ = writeln!(log, "no applicable updates");
            None
        }
        Some(action) => match pm.simulate(&action).await {
            Ok(plan) => Some((action, plan)),
            // A security update can depend on a newer version of a held package. apt then
            // refuses the whole transaction, so find and skip only the blocked packages.
            Err(e) if spec.mode == PatchMode::Security && is_held_conflict(&e) => {
                let _ = writeln!(
                    log,
                    "some security updates would change held packages; checking packages individually"
                );
                let Action::Packages(names) = action else {
                    unreachable!("security mode always resolves to a package list")
                };
                let (ok, blocked) = isolate_held_conflicts(pm, names).await?;
                for b in &blocked {
                    let _ = writeln!(log, "skipping {b}: would change a held package");
                }
                held_back.extend(blocked);
                if ok.is_empty() {
                    None
                } else {
                    let action = Action::Packages(ok);
                    let plan = pm.simulate(&action).await?;
                    Some((action, plan))
                }
            }
            Err(e) => return Err(e),
        },
    };

    summary.held_back = held_back.iter().cloned().collect();

    if let Some((
        action,
        Plan {
            changes,
            not_upgraded,
        },
    )) = plan
    {
        summary.not_upgraded = not_upgraded
            .into_iter()
            .filter(|p| !held_back.contains(p))
            .collect();
        let _ = writeln!(
            log,
            "plan: {} change(s), {} security",
            changes.len(),
            changes.iter().filter(|c| c.security).count()
        );
        for c in &changes {
            let _ = writeln!(
                log,
                "  {:?} {} {} -> {}{}",
                c.action,
                c.name,
                c.from_version.as_deref().unwrap_or("-"),
                c.to_version.as_deref().unwrap_or("-"),
                if c.security { " [security]" } else { "" }
            );
        }
        let has_changes = !changes.is_empty();
        summary.changes = changes;

        if spec.dry_run {
            let _ = writeln!(log, "dry run: nothing applied");
        } else if has_changes {
            let _ = writeln!(log, "applying");
            let out = pm.apply(&action).await?;
            let _ = writeln!(log, "{}", out.trim_end());
        }
    }

    let reboot = pm.reboot_status();
    summary.reboot_required = reboot.required;
    summary.reboot_required_packages = reboot.packages;
    if reboot.required {
        let _ = writeln!(log, "reboot required");
    }
    Ok(summary)
}

/// Simulate each package alone; split into those that can be upgraded and those that would
/// change a held package.
async fn isolate_held_conflicts(
    pm: &dyn PackageManager,
    names: Vec<String>,
) -> Result<(Vec<String>, Vec<String>), PkgError> {
    let (mut ok, mut blocked) = (Vec::new(), Vec::new());
    for name in names {
        match pm.simulate(&Action::Packages(vec![name.clone()])).await {
            Ok(_) => ok.push(name),
            Err(e) if is_held_conflict(&e) => blocked.push(name),
            Err(e) => return Err(e),
        }
    }
    Ok((ok, blocked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::CmdOutput;
    use crate::exec::mock::MockRunner;
    use crate::pkg::apt::{Apt, fixtures::*};
    use fleet_common::patch::ChangeAction;
    use std::sync::Arc;

    fn spec(mode: PatchMode, dry_run: bool) -> PatchSpec {
        PatchSpec {
            mode,
            packages: Vec::new(),
            dry_run,
            reboot_if_required: false,
        }
    }

    /// The commands after the read-only discovery steps (refresh, held, list).
    fn mutations(calls: &[String]) -> Vec<String> {
        calls
            .iter()
            .filter(|c| c.starts_with("apt-get") && !c.contains(" -s ") && !c.ends_with(" update"))
            .map(|c| {
                c.rsplit(" -o DPkg::Lock::Timeout=600 ")
                    .next()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    fn runner_2404() -> MockRunner {
        MockRunner::new()
            .on_args("apt", &["list", "--upgradable"], CmdOutput::ok(LIST_2404))
            .on_args("apt-mark", &["showhold"], CmdOutput::ok("libc-bin\n"))
    }

    #[tokio::test]
    async fn security_mode_upgrades_only_security_packages_and_skips_held() {
        let runner = Arc::new(runner_2404().on_args(
            "apt-get",
            &["-s", "install"],
            CmdOutput::ok(SIM_UPGRADE_2404),
        ));
        let apt = Apt::new(runner.clone(), "/nonexistent");
        let out = run(&apt, &spec(PatchMode::Security, false)).await;
        assert!(out.success, "{}", out.log);

        // gpgv (updates only) and libc-bin (held) are excluded.
        assert_eq!(
            mutations(&runner.calls()),
            vec!["install --only-upgrade bsdutils libssl3t64 tar"]
        );
        let s = out.summary.unwrap();
        assert_eq!(s.held_back, vec!["libc-bin"]);
        assert!(
            s.not_upgraded.is_empty(),
            "held packages are not double-reported"
        );
        assert_eq!(s.changes.len(), 4);
        assert!(!s.reboot_required);
    }

    #[tokio::test]
    async fn dry_run_never_applies() {
        let runner = Arc::new(runner_2404().on_args(
            "apt-get",
            &["-s", "upgrade"],
            CmdOutput::ok(SIM_UPGRADE_2404),
        ));
        let apt = Apt::new(runner.clone(), "/nonexistent");
        let out = run(&apt, &spec(PatchMode::All, true)).await;
        assert!(out.success, "{}", out.log);
        assert!(
            mutations(&runner.calls()).is_empty(),
            "{:?}",
            runner.calls()
        );
        let s = out.summary.unwrap();
        assert!(s.dry_run);
        assert_eq!(s.changes.len(), 4);
        assert!(s.changes.iter().all(|c| c.action == ChangeAction::Upgrade));
    }

    #[tokio::test]
    async fn full_mode_uses_dist_upgrade() {
        let runner = Arc::new(runner_2404().on_args(
            "apt-get",
            &["-s", "dist-upgrade"],
            CmdOutput::ok(SIM_UPGRADE_2404),
        ));
        let apt = Apt::new(runner.clone(), "/nonexistent");
        assert!(run(&apt, &spec(PatchMode::Full, false)).await.success);
        assert_eq!(mutations(&runner.calls()), vec!["dist-upgrade"]);
    }

    #[tokio::test]
    async fn packages_mode_refuses_held_packages() {
        let runner = Arc::new(runner_2404());
        let apt = Apt::new(runner.clone(), "/nonexistent");
        let out = run(
            &apt,
            &PatchSpec {
                mode: PatchMode::Packages,
                packages: vec!["tar".into(), "libc-bin".into()],
                dry_run: false,
                reboot_if_required: false,
            },
        )
        .await;
        assert!(!out.success);
        assert!(
            out.log
                .contains("refusing to upgrade held packages: libc-bin"),
            "{}",
            out.log
        );
        assert!(mutations(&runner.calls()).is_empty());
    }

    #[tokio::test]
    async fn security_mode_isolates_packages_blocked_by_holds() {
        let held_err = CmdOutput {
            status: Some(100),
            stdout: SIM_HELD_2404.into(),
            stderr: String::new(),
        };
        // The batch fails; individually only libssl3t64 conflicts with a hold.
        let runner = Arc::new(
            runner_2404()
                .on_args(
                    "apt-get",
                    &["-s", "install", "bsdutils", "libssl3t64"],
                    held_err.clone(),
                )
                .on_args("apt-get", &["-s", "install", "libssl3t64"], held_err)
                .on_args(
                    "apt-get",
                    &["-s", "install"],
                    CmdOutput::ok(SIM_UPGRADE_2404),
                ),
        );
        let apt = Apt::new(runner.clone(), "/nonexistent");
        let out = run(&apt, &spec(PatchMode::Security, false)).await;
        assert!(out.success, "{}", out.log);
        assert_eq!(
            mutations(&runner.calls()),
            vec!["install --only-upgrade bsdutils tar"]
        );
        let s = out.summary.unwrap();
        assert_eq!(s.held_back, vec!["libc-bin", "libssl3t64"]);
    }

    #[tokio::test]
    async fn nothing_to_do_skips_simulation() {
        let runner = Arc::new(
            MockRunner::new()
                .on_args("apt", &["list"], CmdOutput::ok("Listing...\n"))
                .on_args("apt-mark", &["showhold"], CmdOutput::ok("")),
        );
        let apt = Apt::new(runner.clone(), "/nonexistent");
        let out = run(&apt, &spec(PatchMode::Security, false)).await;
        assert!(out.success);
        assert!(out.summary.unwrap().changes.is_empty());
        assert!(!runner.calls().iter().any(|c| c.contains(" -s ")));
    }

    #[tokio::test]
    async fn apply_failure_fails_the_job_with_output() {
        let runner = Arc::new(
            runner_2404()
                .on_args("apt-get", &["-s"], CmdOutput::ok(SIM_UPGRADE_2404))
                .on_args(
                    "apt-get",
                    &["upgrade"],
                    CmdOutput::exit(100, "E: Could not get lock /var/lib/dpkg/lock-frontend\n"),
                ),
        );
        let apt = Apt::new(runner, "/nonexistent");
        let out = run(&apt, &spec(PatchMode::All, false)).await;
        assert!(!out.success);
        assert!(out.summary.is_none());
        assert!(out.log.contains("Could not get lock"), "{}", out.log);
    }
}
