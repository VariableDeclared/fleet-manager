//! Jobs: units of work dispatched to a single host.

use crate::patch::{PatchSpec, PatchSummary};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// What a job should do. Tagged as `{"type": "...", ...}` on the wire.
///
/// New job kinds are added per roadmap phase (kubernetes upgrade next).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JobSpec {
    /// Ask the agent to collect facts and send a heartbeat right away.
    RefreshFacts,
    /// Apply OS package updates.
    Patch(PatchSpec),
    /// Reboot the host. The job succeeds once the host is back with a new boot id.
    Reboot(RebootSpec),
}

/// Time allowed for a host to shut down, boot and send its first heartbeat.
pub const REBOOT_TIMEOUT_SECS: u64 = 20 * 60;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebootSpec {
    /// Only reboot if the OS says a reboot is needed (e.g. after a kernel update).
    /// Otherwise the job succeeds without rebooting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub only_if_required: bool,
}

impl JobSpec {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::RefreshFacts => "refresh_facts",
            Self::Patch(_) => "patch",
            Self::Reboot(_) => "reboot",
        }
    }

    /// Reject specs that can never run (bad parameters), before they are queued.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::RefreshFacts | Self::Reboot(_) => Ok(()),
            Self::Patch(p) => p.validate(),
        }
    }

    /// Whether running this job can reboot the host.
    pub fn may_reboot(&self) -> bool {
        match self {
            Self::RefreshFacts => false,
            Self::Patch(p) => p.reboot_if_required,
            Self::Reboot(_) => true,
        }
    }

    /// The default time a job may run after dispatch before the server marks it timed out.
    /// For jobs that reboot, this includes the time for the host to come back.
    pub fn default_timeout_secs(&self) -> u64 {
        match self {
            Self::RefreshFacts => 300,
            Self::Patch(p) if p.dry_run => 1800,
            // Large upgrades on slow mirrors can take a while; apt also waits up to 10 min for the dpkg lock.
            Self::Patch(p) if p.reboot_if_required => 3 * 3600 + REBOOT_TIMEOUT_SECS,
            Self::Patch(_) => 3 * 3600,
            Self::Reboot(_) => REBOOT_TIMEOUT_SECS,
        }
    }

    /// How long a job may wait for its host to collect it before it expires unrun.
    ///
    /// Jobs that reboot get a short window: a reboot queued for an offline host must not fire
    /// whenever the host happens to return.
    pub fn default_pending_ttl_secs(&self) -> u64 {
        if self.may_reboot() {
            return 15 * 60;
        }
        match self {
            Self::RefreshFacts => 3600,
            _ => 24 * 3600,
        }
    }
}

/// Longest time a job may wait to be collected (7 days).
pub const MAX_PENDING_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Part of a rollout batch that has not started yet. Never dispatched in this state.
    Queued,
    /// Waiting for the host's next heartbeat.
    Pending,
    /// Handed to the agent in a heartbeat response.
    Dispatched,
    /// The agent has reported that it started the job.
    Running,
    /// The agent is rebooting the host. The server marks the job succeeded when the host
    /// sends a heartbeat with a new boot id.
    Rebooting,
    Succeeded,
    Failed,
    Cancelled,
    /// No terminal report arrived within the job's timeout.
    TimedOut,
    /// The host did not collect the job before its pending deadline; it never ran.
    Expired,
}

impl JobState {
    pub const ALL: [JobState; 10] = [
        Self::Queued,
        Self::Pending,
        Self::Dispatched,
        Self::Running,
        Self::Rebooting,
        Self::Succeeded,
        Self::Failed,
        Self::Cancelled,
        Self::TimedOut,
        Self::Expired,
    ];

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::TimedOut | Self::Expired
        )
    }

    /// Terminal states that count as a failure (for example against a rollout's `max_failures`).
    /// A cancelled job is a deliberate skip, not a failure.
    pub fn is_failure(self) -> bool {
        matches!(self, Self::Failed | Self::TimedOut | Self::Expired)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Pending => "pending",
            Self::Dispatched => "dispatched",
            Self::Running => "running",
            Self::Rebooting => "rebooting",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Expired => "expired",
        }
    }

    /// States an agent may report for a job it was given.
    pub fn is_agent_reportable(self) -> bool {
        matches!(
            self,
            Self::Running | Self::Rebooting | Self::Succeeded | Self::Failed
        )
    }
}

impl fmt::Display for JobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown job state '{0}'")]
pub struct UnknownJobState(pub String);

impl FromStr for JobState {
    type Err = UnknownJobState;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|st| st.as_str() == s)
            .ok_or_else(|| UnknownJobState(s.to_owned()))
    }
}

/// A job as stored and reported by the server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub id: Uuid,
    pub host_id: String,
    pub spec: JobSpec,
    pub state: JobState,
    pub timeout_secs: u64,
    pub output: Option<String>,
    /// Structured result reported by the agent, for job kinds that have one.
    #[serde(default)]
    pub result: Option<JobResultData>,
    /// The rollout this job belongs to, and its batch (0-based) within it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<u32>,
    /// A pending job that has not been collected by this time expires. `None` while queued.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// The boot id the agent reported when it started rebooting. The job completes when the
    /// host reports a different one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id_before: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub dispatched_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
}

/// The subset of a job sent to the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentJob {
    pub id: Uuid,
    pub spec: JobSpec,
    pub timeout_secs: u64,
}

impl From<&Job> for AgentJob {
    fn from(j: &Job) -> Self {
        Self {
            id: j.id,
            spec: j.spec.clone(),
            timeout_secs: j.timeout_secs,
        }
    }
}

/// A status update sent by the agent about a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobReport {
    pub host_id: String,
    /// One of `running`, `rebooting`, `succeeded`, `failed`.
    pub state: JobState,
    #[serde(default)]
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<JobResultData>,
    /// The current boot id. Required with `rebooting`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
}

/// Structured, kind-specific job results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JobResultData {
    Patch(PatchSummary),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_via_str_and_serde() {
        for st in JobState::ALL {
            assert_eq!(st.as_str().parse::<JobState>().unwrap(), st);
            let json = serde_json::to_string(&st).unwrap();
            assert_eq!(json, format!("\"{}\"", st.as_str()));
        }
        assert!("nope".parse::<JobState>().is_err());
    }

    #[test]
    fn spec_wire_format_is_tagged() {
        let json = serde_json::to_string(&JobSpec::RefreshFacts).unwrap();
        assert_eq!(json, r#"{"type":"refresh_facts"}"#);
        let back: JobSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back, JobSpec::RefreshFacts);

        let patch: JobSpec =
            serde_json::from_str(r#"{"type":"patch","mode":"packages","packages":["openssl"]}"#)
                .unwrap();
        assert_eq!(patch.kind(), "patch");
        assert!(patch.validate().is_ok());
        let bad: JobSpec = serde_json::from_str(r#"{"type":"patch","mode":"packages"}"#).unwrap();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn terminal_states() {
        assert!(!JobState::Pending.is_terminal());
        assert!(!JobState::Running.is_terminal());
        assert!(!JobState::Rebooting.is_terminal());
        assert!(JobState::TimedOut.is_terminal());
        assert!(JobState::Expired.is_terminal());
        assert!(JobState::Running.is_agent_reportable());
        assert!(JobState::Rebooting.is_agent_reportable());
        assert!(!JobState::Cancelled.is_agent_reportable());
        assert!(!JobState::Expired.is_agent_reportable());
        assert!(JobState::Expired.is_failure());
        assert!(!JobState::Cancelled.is_failure());
    }

    #[test]
    fn reboot_spec_and_defaults() {
        let r: JobSpec = serde_json::from_str(r#"{"type":"reboot"}"#).unwrap();
        assert_eq!(r, JobSpec::Reboot(RebootSpec::default()));
        assert!(r.may_reboot());
        assert_eq!(r.default_timeout_secs(), REBOOT_TIMEOUT_SECS);
        assert_eq!(r.default_pending_ttl_secs(), 900);

        let patch: JobSpec =
            serde_json::from_str(r#"{"type":"patch","mode":"all","reboot_if_required":true}"#)
                .unwrap();
        assert!(patch.may_reboot());
        assert_eq!(patch.default_pending_ttl_secs(), 900);
        assert!(!JobSpec::RefreshFacts.may_reboot());
    }
}
