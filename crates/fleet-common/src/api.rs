//! Request and response bodies for the HTTP API shared by agent, server and CLI.

use crate::host::{HostFacts, Labels, Metrics};
use crate::job::{AgentJob, Job, JobSpec};
use crate::selector::HostSelector;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const API_PREFIX: &str = "/api/v1";

/// Sent by the agent on every poll interval. The response carries any work for the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    /// Stable host identity (`/etc/machine-id`).
    pub host_id: String,
    pub facts: HostFacts,
    pub metrics: Metrics,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Jobs for the agent to run, in order.
    #[serde(default)]
    pub jobs: Vec<AgentJob>,
    /// How long the agent should wait before its next heartbeat.
    pub poll_interval_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    Online,
    Offline,
}

/// A host as the server presents it to administrators.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostView {
    pub id: String,
    pub hostname: String,
    pub status: HostStatus,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// User labels merged with automatic `fleet.io/*` labels.
    pub labels: Labels,
    pub facts: HostFacts,
    pub metrics: Metrics,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateJobsRequest {
    pub selector: HostSelector,
    pub spec: JobSpec,
    /// Override the default timeout for this job kind.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Override how long a job may wait for an offline host before it expires unrun.
    #[serde(default)]
    pub pending_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateJobsResponse {
    pub jobs: Vec<Job>,
}

/// Error body returned by the API for any non-2xx response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub error: String,
}
