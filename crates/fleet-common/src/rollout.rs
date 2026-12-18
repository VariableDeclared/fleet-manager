//! Rollouts: one job spec applied to many hosts in batches, stopping when too many fail.

use crate::job::{Job, JobSpec};
use crate::selector::HostSelector;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// Longest pause allowed between batches (1 day).
pub const MAX_BATCH_DELAY_SECS: u64 = 24 * 3600;
/// Largest batch size accepted.
pub const MAX_BATCH_SIZE: u32 = 10_000;

/// How a rollout paces itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutPolicy {
    /// Hosts per batch. A batch starts only when every job in the previous one has finished.
    pub batch_size: u32,
    /// Wait this long after a batch finishes before starting the next.
    #[serde(default)]
    pub batch_delay_secs: u64,
    /// Halt once more than this many jobs have failed, timed out or expired.
    #[serde(default)]
    pub max_failures: u32,
}

impl Default for RolloutPolicy {
    /// One host at a time, stop at the first failure: the safe default for reboots.
    fn default() -> Self {
        Self {
            batch_size: 1,
            batch_delay_secs: 0,
            max_failures: 0,
        }
    }
}

impl RolloutPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_BATCH_SIZE).contains(&self.batch_size) {
            return Err(format!("batch_size must be between 1 and {MAX_BATCH_SIZE}"));
        }
        if self.batch_delay_secs > MAX_BATCH_DELAY_SECS {
            return Err(format!(
                "batch_delay_secs must be at most {MAX_BATCH_DELAY_SECS}"
            ));
        }
        Ok(())
    }

    /// Number of batches needed for `hosts` hosts.
    pub fn batches_for(&self, hosts: usize) -> u32 {
        let size = usize::try_from(self.batch_size.max(1)).unwrap_or(usize::MAX);
        u32::try_from(hosts.div_ceil(size)).unwrap_or(u32::MAX)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutState {
    Running,
    /// No new batches start; jobs already started continue.
    Paused,
    Succeeded,
    /// Stopped because failures exceeded `max_failures`.
    Halted,
    Cancelled,
}

impl RolloutState {
    pub const ALL: [RolloutState; 5] = [
        Self::Running,
        Self::Paused,
        Self::Succeeded,
        Self::Halted,
        Self::Cancelled,
    ];

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Halted | Self::Cancelled)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Succeeded => "succeeded",
            Self::Halted => "halted",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for RolloutState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown rollout state '{0}'")]
pub struct UnknownRolloutState(pub String);

impl FromStr for RolloutState {
    type Err = UnknownRolloutState;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|st| st.as_str() == s)
            .ok_or_else(|| UnknownRolloutState(s.to_owned()))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rollout {
    pub id: Uuid,
    pub spec: JobSpec,
    /// The selector as submitted. Hosts were resolved once, at creation.
    pub selector: HostSelector,
    pub policy: RolloutPolicy,
    /// Per-job timeout, from dispatch.
    pub timeout_secs: u64,
    /// How long each job may wait for its host once its batch has started.
    pub pending_ttl_secs: u64,
    pub state: RolloutState,
    /// The batch that is running or last ran (0-based).
    pub current_batch: u32,
    pub total_batches: u32,
    pub host_count: u32,
    /// Why the rollout halted or was cancelled.
    #[serde(default)]
    pub message: Option<String>,
    /// When the next batch starts, once the current one has finished.
    #[serde(default)]
    pub next_batch_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateRolloutRequest {
    pub selector: HostSelector,
    pub spec: JobSpec,
    #[serde(default)]
    pub policy: RolloutPolicy,
    /// Override the job kind's default timeout.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Override the job kind's default pending TTL.
    #[serde(default)]
    pub pending_ttl_secs: Option<u64>,
}

/// A rollout with its jobs, ordered by batch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RolloutDetail {
    pub rollout: Rollout,
    pub jobs: Vec<Job>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches() {
        let p = |n| RolloutPolicy {
            batch_size: n,
            ..Default::default()
        };
        assert_eq!(p(1).batches_for(3), 3);
        assert_eq!(p(2).batches_for(3), 2);
        assert_eq!(p(5).batches_for(3), 1);
        assert_eq!(p(5).batches_for(0), 0);
    }

    #[test]
    fn validation() {
        assert!(RolloutPolicy::default().validate().is_ok());
        let zero = RolloutPolicy {
            batch_size: 0,
            ..Default::default()
        };
        assert!(zero.validate().is_err());
        let slow = RolloutPolicy {
            batch_delay_secs: MAX_BATCH_DELAY_SECS + 1,
            ..Default::default()
        };
        assert!(slow.validate().is_err());
    }

    #[test]
    fn state_round_trips() {
        for st in RolloutState::ALL {
            assert_eq!(st.as_str().parse::<RolloutState>().unwrap(), st);
        }
        let req: CreateRolloutRequest =
            serde_json::from_str(r#"{"selector":{"all":true},"spec":{"type":"reboot"}}"#).unwrap();
        assert_eq!(req.policy, RolloutPolicy::default());
    }
}
