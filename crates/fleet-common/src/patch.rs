//! OS patching: job parameters and the structured result an agent reports.

use serde::{Deserialize, Serialize};

/// Which updates a patch job applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchMode {
    /// Only packages with an update from a security source (e.g. `noble-security`).
    Security,
    /// All upgrades, installing new dependencies but never removing packages
    /// (`apt-get upgrade --with-new-pkgs`).
    All,
    /// All upgrades, allowing removals to resolve dependency changes (`apt-get dist-upgrade`).
    Full,
    /// Upgrade only the packages listed in [`PatchSpec::packages`]. Packages that are not
    /// installed are skipped, never newly installed.
    Packages,
}

impl PatchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::All => "all",
            Self::Full => "full",
            Self::Packages => "packages",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchSpec {
    pub mode: PatchMode,
    /// Package names for [`PatchMode::Packages`]. Must be empty for other modes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    /// Plan only: report what would change without changing anything.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    /// Reboot afterwards if the update needs it (e.g. a new kernel). The job then completes
    /// only when the host is back. Not allowed with `dry_run`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reboot_if_required: bool,
}

impl PatchSpec {
    pub fn validate(&self) -> Result<(), String> {
        match (self.mode, self.packages.is_empty()) {
            (PatchMode::Packages, true) => {
                return Err("mode 'packages' needs at least one package name".into());
            }
            (PatchMode::Packages, false) => {}
            (mode, false) => {
                return Err(format!(
                    "package names are only allowed with mode 'packages', not '{}'",
                    mode.as_str()
                ));
            }
            (_, true) => {}
        }
        if self.dry_run && self.reboot_if_required {
            return Err("a dry run cannot reboot: drop reboot_if_required or dry_run".into());
        }
        for p in &self.packages {
            validate_package_name(p)?;
        }
        Ok(())
    }
}

/// Accept Debian package names (policy §5.6.7), optionally with an `:arch` qualifier.
///
/// This also guarantees a name can never be mistaken for a command-line option.
pub fn validate_package_name(name: &str) -> Result<(), String> {
    let (pkg, arch) = match name.split_once(':') {
        Some((p, a)) => (p, Some(a)),
        None => (name, None),
    };
    let pkg_ok = pkg.len() >= 2
        && pkg.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && pkg
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'));
    let arch_ok = arch.is_none_or(|a| {
        !a.is_empty()
            && a.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    });
    if pkg_ok && arch_ok {
        Ok(())
    } else {
        Err(format!("invalid package name '{name}'"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    Upgrade,
    Install,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageChange {
    pub name: String,
    pub action: ChangeAction,
    #[serde(default)]
    pub from_version: Option<String>,
    #[serde(default)]
    pub to_version: Option<String>,
    /// The new version comes from a security source.
    #[serde(default)]
    pub security: bool,
}

/// What a patch job did (or, for a dry run, would do).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchSummary {
    pub mode: PatchMode,
    pub dry_run: bool,
    /// e.g. `apt`.
    pub package_manager: String,
    /// Changes planned immediately before applying (taken from a simulation).
    pub changes: Vec<PackageChange>,
    /// Updates skipped because they are held (`apt-mark hold`), or because applying them would
    /// change a held package.
    #[serde(default)]
    pub held_back: Vec<String>,
    /// Updates the package manager chose not to apply for other reasons: a phased rollout, or
    /// (in `all` mode) an upgrade that needs removals and therefore `full` mode.
    #[serde(default)]
    pub not_upgraded: Vec<String>,
    /// State after the job: a reboot is needed to finish applying updates.
    pub reboot_required: bool,
    /// Packages that asked for the reboot (from `/var/run/reboot-required.pkgs`).
    #[serde(default)]
    pub reboot_required_packages: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(mode: PatchMode, packages: &[&str]) -> PatchSpec {
        PatchSpec {
            mode,
            packages: packages.iter().map(|s| (*s).to_owned()).collect(),
            dry_run: false,
            reboot_if_required: false,
        }
    }

    #[test]
    fn validation() {
        assert!(spec(PatchMode::Security, &[]).validate().is_ok());
        assert!(spec(PatchMode::Full, &[]).validate().is_ok());
        assert!(
            spec(PatchMode::Packages, &["openssl", "libc6:i386"])
                .validate()
                .is_ok()
        );
        assert!(spec(PatchMode::Packages, &[]).validate().is_err());
        assert!(spec(PatchMode::All, &["openssl"]).validate().is_err());
        assert!(spec(PatchMode::Packages, &["-o", "x"]).validate().is_err());
        let mut dry_reboot = spec(PatchMode::Security, &[]);
        dry_reboot.dry_run = true;
        dry_reboot.reboot_if_required = true;
        assert!(dry_reboot.validate().is_err());
    }

    #[test]
    fn package_names() {
        for ok in [
            "openssl",
            "g++",
            "libstdc++6",
            "linux-image-6.8.0-50-generic",
            "x2",
            "libc6:amd64",
        ] {
            assert!(validate_package_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "a",
            "-oops",
            "--force",
            "Upper",
            "has space",
            "pkg;rm",
            "pkg:",
            "a/b",
        ] {
            assert!(validate_package_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn wire_format() {
        let json = serde_json::to_value(spec(PatchMode::Security, &[])).unwrap();
        assert_eq!(json, serde_json::json!({"mode": "security"}));
    }
}
