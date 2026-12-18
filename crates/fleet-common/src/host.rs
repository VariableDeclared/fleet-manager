//! Host inventory (facts) and point-in-time metrics reported by the agent.

use crate::check::CheckResult;
use crate::os::OsInfo;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Labels = BTreeMap<String, String>;

/// Label keys the system sets automatically. User labels may not override these.
pub mod auto_labels {
    pub const PREFIX: &str = "fleet.io/";
    pub const OS_ID: &str = "fleet.io/os";
    pub const OS_VERSION: &str = "fleet.io/os-version";
    pub const OS_FAMILY: &str = "fleet.io/os-family";
    pub const ARCH: &str = "fleet.io/arch";
    pub const HOSTNAME: &str = "fleet.io/hostname";
}

/// Slowly-changing inventory data about a host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostFacts {
    pub hostname: String,
    pub os: OsInfo,
    /// Kernel release (`uname -r`).
    pub kernel: String,
    /// Machine architecture (`uname -m`).
    pub arch: String,
    /// `/proc/sys/kernel/random/boot_id`. Changes on every boot; used to confirm reboots completed.
    pub boot_id: String,
    pub boot_time: Option<DateTime<Utc>>,
    pub agent_version: String,
    /// User-defined labels from the agent configuration.
    #[serde(default)]
    pub labels: Labels,
}

impl HostFacts {
    /// User labels merged with automatic `fleet.io/*` labels. Automatic labels win on conflict.
    pub fn effective_labels(&self) -> Labels {
        use auto_labels::*;
        let mut labels: Labels = self
            .labels
            .iter()
            .filter(|(k, _)| !k.starts_with(PREFIX))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        labels.insert(OS_ID.into(), self.os.id.clone());
        labels.insert(OS_VERSION.into(), self.os.version_id.clone());
        labels.insert(OS_FAMILY.into(), self.os.family.to_string());
        labels.insert(ARCH.into(), self.arch.clone());
        labels.insert(HOSTNAME.into(), self.hostname.clone());
        labels
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub mount: String,
    pub device: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl DiskUsage {
    pub fn used_pct(&self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        let used = self.total_bytes.saturating_sub(self.available_bytes);
        used as f64 * 100.0 / self.total_bytes as f64
    }
}

/// Point-in-time resource and health metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    pub collected_at: DateTime<Utc>,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub cpu_count: u32,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
    pub uptime_secs: u64,
    #[serde(default)]
    pub disks: Vec<DiskUsage>,
    /// Number of packages with an available update. `None` if unknown or not yet checked.
    #[serde(default)]
    pub pending_updates: Option<u32>,
    /// Number of pending updates that are security updates. `None` if unknown.
    #[serde(default)]
    pub security_updates: Option<u32>,
    /// The OS reports that a reboot is needed (e.g. after a kernel update).
    #[serde(default)]
    pub reboot_required: bool,
    /// Latest results of the custom checks configured on the agent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<CheckResult>,
}

/// Metric names accepted by [`Metrics::get`], besides `disk_used_pct:<mount>`.
pub const METRIC_NAMES: &[&str] = &[
    "load1",
    "load5",
    "load15",
    "load1_per_cpu",
    "cpu_count",
    "mem_used_pct",
    "swap_used_pct",
    "uptime_secs",
    "uptime_days",
    "pending_updates",
    "security_updates",
    "reboot_required",
    "disk_used_pct_max",
];

/// Whether `name` is a metric [`Metrics::get`] understands.
pub fn is_known_metric(name: &str) -> bool {
    METRIC_NAMES.contains(&name)
        || name
            .strip_prefix("disk_used_pct:")
            .is_some_and(|m| m.starts_with('/'))
}

impl Metrics {
    pub fn mem_used_pct(&self) -> f64 {
        pct_used(self.mem_total_bytes, self.mem_available_bytes)
    }

    pub fn swap_used_pct(&self) -> f64 {
        pct_used(self.swap_total_bytes, self.swap_free_bytes)
    }

    /// Look up a metric by name. Alert rules refer to metrics this way.
    ///
    /// Supported names: `load1`, `load5`, `load15`, `load1_per_cpu`, `cpu_count`, `mem_used_pct`,
    /// `swap_used_pct`, `uptime_secs`, `uptime_days`, `pending_updates`, `security_updates`,
    /// `reboot_required` (0/1), `disk_used_pct:<mount>`, `disk_used_pct_max`.
    pub fn get(&self, name: &str) -> Option<f64> {
        if let Some(mount) = name.strip_prefix("disk_used_pct:") {
            return self
                .disks
                .iter()
                .find(|d| d.mount == mount)
                .map(DiskUsage::used_pct);
        }
        Some(match name {
            "load1" => self.load1,
            "load5" => self.load5,
            "load15" => self.load15,
            "load1_per_cpu" => self.load1 / f64::from(self.cpu_count.max(1)),
            "cpu_count" => f64::from(self.cpu_count),
            "mem_used_pct" => self.mem_used_pct(),
            "swap_used_pct" => self.swap_used_pct(),
            "uptime_secs" => self.uptime_secs as f64,
            "uptime_days" => self.uptime_secs as f64 / 86_400.0,
            "pending_updates" => f64::from(self.pending_updates?),
            "security_updates" => f64::from(self.security_updates?),
            "reboot_required" => f64::from(u8::from(self.reboot_required)),
            "disk_used_pct_max" => self
                .disks
                .iter()
                .map(DiskUsage::used_pct)
                .fold(None, |acc: Option<f64>, v| {
                    Some(acc.map_or(v, |a| a.max(v)))
                })?,
            _ => return None,
        })
    }
}

fn pct_used(total: u64, free: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    total.saturating_sub(free) as f64 * 100.0 / total as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::OsInfo;

    fn metrics() -> Metrics {
        Metrics {
            collected_at: Utc::now(),
            load1: 4.0,
            load5: 2.0,
            load15: 1.0,
            cpu_count: 2,
            mem_total_bytes: 1000,
            mem_available_bytes: 250,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
            uptime_secs: 172_800,
            disks: vec![
                DiskUsage {
                    mount: "/".into(),
                    device: "/dev/sda1".into(),
                    fs_type: "ext4".into(),
                    total_bytes: 100,
                    available_bytes: 10,
                },
                DiskUsage {
                    mount: "/var".into(),
                    device: "/dev/sda2".into(),
                    fs_type: "xfs".into(),
                    total_bytes: 100,
                    available_bytes: 50,
                },
            ],
            pending_updates: Some(7),
            security_updates: None,
            reboot_required: true,
            checks: vec![],
        }
    }

    #[test]
    fn metric_lookup() {
        let m = metrics();
        assert_eq!(m.get("load1"), Some(4.0));
        assert_eq!(m.get("load1_per_cpu"), Some(2.0));
        assert_eq!(m.get("mem_used_pct"), Some(75.0));
        assert_eq!(m.get("swap_used_pct"), Some(0.0));
        assert_eq!(m.get("uptime_days"), Some(2.0));
        assert_eq!(m.get("pending_updates"), Some(7.0));
        assert_eq!(m.get("security_updates"), None);
        assert_eq!(m.get("reboot_required"), Some(1.0));
        assert_eq!(m.get("disk_used_pct:/"), Some(90.0));
        assert_eq!(m.get("disk_used_pct:/var"), Some(50.0));
        assert_eq!(m.get("disk_used_pct:/nope"), None);
        assert_eq!(m.get("disk_used_pct_max"), Some(90.0));
        assert_eq!(m.get("bogus"), None);
        // Every advertised name resolves (on these metrics, security_updates is unknown).
        for name in METRIC_NAMES {
            assert!(
                m.get(name).is_some() || *name == "security_updates",
                "{name}"
            );
        }
        assert!(is_known_metric("disk_used_pct:/var"));
        assert!(!is_known_metric("disk_used_pct:var"));
        assert!(!is_known_metric("bogus"));
    }

    #[test]
    fn effective_labels_protect_auto_prefix() {
        let facts = HostFacts {
            hostname: "web-1".into(),
            os: OsInfo::parse("ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
            kernel: "6.8.0".into(),
            arch: "x86_64".into(),
            boot_id: "b".into(),
            boot_time: None,
            agent_version: "0.1.0".into(),
            labels: [
                ("env".to_owned(), "prod".to_owned()),
                ("fleet.io/os".to_owned(), "spoofed".to_owned()),
            ]
            .into(),
        };
        let labels = facts.effective_labels();
        assert_eq!(labels["env"], "prod");
        assert_eq!(labels["fleet.io/os"], "ubuntu");
        assert_eq!(labels["fleet.io/os-version"], "24.04");
        assert_eq!(labels["fleet.io/os-family"], "debian");
        assert_eq!(labels["fleet.io/hostname"], "web-1");
    }
}
