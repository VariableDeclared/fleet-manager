//! Collect host facts and metrics.

use crate::sys;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use fleet_common::host::{DiskUsage, HostFacts, Labels, Metrics};
use fleet_common::os::{OsFamily, OsInfo};
use std::path::PathBuf;

/// Reads system state relative to a root directory (`/` in production; a fixture dir in tests).
#[derive(Debug, Clone)]
pub struct SystemProbe {
    root: PathBuf,
}

impl Default for SystemProbe {
    fn default() -> Self {
        Self::new("/")
    }
}

impl SystemProbe {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, p: &str) -> PathBuf {
        self.root.join(p.trim_start_matches('/'))
    }

    fn read(&self, p: &str) -> Option<String> {
        std::fs::read_to_string(self.path(p)).ok()
    }

    fn exists(&self, p: &str) -> bool {
        self.path(p).exists()
    }

    /// The host's stable identity, from `/etc/machine-id` (systemd) or the D-Bus fallback.
    pub fn machine_id(&self) -> Result<String> {
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Some(id) = self.read(p).map(|s| s.trim().to_owned())
                && !id.is_empty()
            {
                return Ok(id);
            }
        }
        bail!(
            "no machine id found in {}/etc/machine-id or /var/lib/dbus/machine-id; \
             set `host_id` in the agent config",
            self.root.display()
        )
    }

    /// The kernel's random id for the current boot. A new value proves the host rebooted.
    pub fn boot_id(&self) -> Option<String> {
        self.read("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    pub fn os_info(&self) -> OsInfo {
        let contents = self
            .read("/etc/os-release")
            .or_else(|| self.read("/usr/lib/os-release"))
            .unwrap_or_default();
        OsInfo::parse(&contents)
    }

    pub fn facts(&self, labels: &Labels) -> Result<HostFacts> {
        let uname = sys::uname().context("uname failed")?;
        let boot_time = self
            .read("/proc/stat")
            .and_then(|s| sys::parse_btime(&s))
            .and_then(|t| DateTime::<Utc>::from_timestamp(t, 0));
        Ok(HostFacts {
            hostname: uname.nodename,
            os: self.os_info(),
            kernel: uname.release,
            arch: uname.machine,
            boot_id: self.boot_id().unwrap_or_default(),
            boot_time,
            agent_version: fleet_common::VERSION.to_owned(),
            labels: labels.clone(),
        })
    }

    pub fn metrics(&self, family: OsFamily) -> Metrics {
        let load = self
            .read("/proc/loadavg")
            .and_then(|s| sys::parse_loadavg(&s))
            .unwrap_or_default();
        let mem = self
            .read("/proc/meminfo")
            .map(|s| sys::parse_meminfo(&s))
            .unwrap_or_default();
        let cpu_count = std::thread::available_parallelism()
            .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
            .unwrap_or(1);

        Metrics {
            collected_at: Utc::now(),
            load1: load.one,
            load5: load.five,
            load15: load.fifteen,
            cpu_count,
            mem_total_bytes: mem.total,
            mem_available_bytes: mem.available,
            swap_total_bytes: mem.swap_total,
            swap_free_bytes: mem.swap_free,
            uptime_secs: self
                .read("/proc/uptime")
                .and_then(|s| sys::parse_uptime(&s))
                .unwrap_or(0),
            disks: self.disks(),
            // Filled in by the package manager integration (roadmap phase 3).
            pending_updates: None,
            security_updates: None,
            reboot_required: self.reboot_required(family),
            // Filled in by the agent from its check runner.
            checks: Vec::new(),
        }
    }

    fn disks(&self) -> Vec<DiskUsage> {
        let Some(mounts) = self.read("/proc/mounts") else {
            return Vec::new();
        };
        sys::parse_mounts(&mounts)
            .into_iter()
            .filter_map(|m| {
                let target = self.path(&m.mount_point);
                // Bind-mounted files (e.g. /etc/resolv.conf in containers) are not filesystems.
                if !target.is_dir() {
                    return None;
                }
                let (total, avail) = sys::statvfs(&target.to_string_lossy())
                    .inspect_err(|e| tracing::debug!(mount = %m.mount_point, "statvfs failed: {e}"))
                    .ok()?;
                Some(DiskUsage {
                    mount: m.mount_point,
                    device: m.device,
                    fs_type: m.fs_type,
                    total_bytes: total,
                    available_bytes: avail,
                })
            })
            .collect()
    }

    fn reboot_required(&self, family: OsFamily) -> bool {
        match family {
            // Created by update-notifier-common / needrestart when a package needs a reboot.
            OsFamily::Debian => {
                self.exists("/run/reboot-required") || self.exists("/var/run/reboot-required")
            }
            // RHEL (`needs-restarting -r`) and NixOS (booted vs current system) come in phase 8.
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Fixture {
        dir: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("fleet-agent-test-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }

        fn write(&self, path: &str, contents: &str) -> &Self {
            let p = self.dir.join(path.trim_start_matches('/'));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, contents).unwrap();
            self
        }

        fn probe(&self) -> SystemProbe {
            SystemProbe::new(&self.dir)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn machine_id_prefers_etc_and_falls_back_to_dbus() {
        let fx = Fixture::new("mid");
        assert!(fx.probe().machine_id().is_err());
        fx.write("/var/lib/dbus/machine-id", "dbus-id\n");
        assert_eq!(fx.probe().machine_id().unwrap(), "dbus-id");
        fx.write("/etc/machine-id", "etc-id\n");
        assert_eq!(fx.probe().machine_id().unwrap(), "etc-id");
    }

    #[test]
    fn os_info_and_reboot_required_on_ubuntu() {
        let fx = Fixture::new("ubuntu");
        fx.write("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
        let probe = fx.probe();
        let os = probe.os_info();
        assert_eq!(os.family, OsFamily::Debian);
        assert!(!probe.reboot_required(os.family));
        fx.write(
            "/var/run/reboot-required",
            "*** System restart required ***\n",
        );
        assert!(probe.reboot_required(os.family));
    }

    #[test]
    fn metrics_from_fixture() {
        let fx = Fixture::new("metrics");
        fx.write("/proc/loadavg", "1.50 1.00 0.50 1/100 42\n")
            .write("/proc/meminfo", "MemTotal: 2000 kB\nMemAvailable: 500 kB\n")
            .write("/proc/uptime", "90061.5 10.0\n")
            .write(
                "/proc/mounts",
                "proc /proc proc rw 0 0\n/dev/root / ext4 rw 0 0\n",
            );
        let m = fx.probe().metrics(OsFamily::Debian);
        assert_eq!(m.load1, 1.5);
        assert_eq!(m.mem_used_pct(), 75.0);
        assert_eq!(m.uptime_secs, 90_061);
        assert_eq!(m.disks.len(), 1);
        assert_eq!(m.disks[0].mount, "/");
        assert!(m.disks[0].total_bytes > 0);
        assert!(!m.reboot_required);
    }
}
