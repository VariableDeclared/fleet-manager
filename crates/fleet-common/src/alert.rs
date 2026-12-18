//! Alerting: rules, the alerts they raise, and the webhook payload sent to receivers.

use crate::check::{CheckStatus, validate_name};
use crate::host::{Labels, is_known_metric};
use crate::selector::HostSelector;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// Longest `for_secs` a rule may use (7 days).
pub const MAX_FOR_SECS: u64 = 7 * 24 * 3600;
/// Shortest `host_down.after_secs`, so normal heartbeat jitter never fires it.
pub const MIN_HOST_DOWN_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 3] = [Self::Info, Self::Warning, Self::Critical];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .ok_or_else(|| format!("unknown severity '{s}'"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompareOp {
    #[serde(rename = ">")]
    Gt,
    #[serde(rename = ">=")]
    Ge,
    #[serde(rename = "<")]
    Lt,
    #[serde(rename = "<=")]
    Le,
    #[serde(rename = "==")]
    Eq,
    #[serde(rename = "!=")]
    Ne,
}

impl CompareOp {
    pub fn apply(self, value: f64, threshold: f64) -> bool {
        match self {
            Self::Gt => value > threshold,
            Self::Ge => value >= threshold,
            Self::Lt => value < threshold,
            Self::Le => value <= threshold,
            Self::Eq => (value - threshold).abs() < f64::EPSILON,
            Self::Ne => (value - threshold).abs() >= f64::EPSILON,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Eq => "==",
            Self::Ne => "!=",
        }
    }
}

fn default_min_status() -> CheckStatus {
    CheckStatus::Critical
}

/// What a rule tests on each host. Tagged as `{"type": "...", ...}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Condition {
    /// A named metric (see [`crate::host::Metrics::get`]) compared with a threshold.
    Metric {
        metric: String,
        op: CompareOp,
        threshold: f64,
    },
    /// No heartbeat for `after_secs`. Not raised while the host is rebooting for a job or is
    /// in an active rollout batch.
    HostDown { after_secs: u64 },
    /// The OS says a reboot is needed.
    RebootRequired,
    /// A custom check on the agent reports `min_status` or worse.
    Check {
        name: String,
        #[serde(default = "default_min_status")]
        min_status: CheckStatus,
    },
}

impl Condition {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Metric { .. } => "metric",
            Self::HostDown { .. } => "host_down",
            Self::RebootRequired => "reboot_required",
            Self::Check { .. } => "check",
        }
    }

    /// A short human description, e.g. `disk_used_pct_max > 90`.
    pub fn describe(&self) -> String {
        match self {
            Self::Metric {
                metric,
                op,
                threshold,
            } => format!("{metric} {} {threshold}", op.as_str()),
            Self::HostDown { after_secs } => format!("no heartbeat for {after_secs}s"),
            Self::RebootRequired => "reboot required".into(),
            Self::Check { name, min_status } => format!("check {name} is {min_status} or worse"),
        }
    }
}

fn all_hosts() -> HostSelector {
    HostSelector {
        all: true,
        ..Default::default()
    }
}

fn yes() -> bool {
    true
}

fn default_severity() -> Severity {
    Severity::Warning
}

/// An alert rule. Rules come from the server config (read-only) or the API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRule {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Hosts the rule applies to (default: all).
    #[serde(default = "all_hosts")]
    pub selector: HostSelector,
    pub condition: Condition,
    /// How long the condition must hold before the alert fires (default 0: immediately).
    #[serde(default)]
    pub for_secs: u64,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl AlertRule {
    pub fn validate(&self) -> Result<(), String> {
        validate_name("rule", &self.name)?;
        if self.selector.is_empty() {
            return Err(format!(
                "rule '{}': empty selector; omit it to match all hosts",
                self.name
            ));
        }
        if self.for_secs > MAX_FOR_SECS {
            return Err(format!(
                "rule '{}': for_secs must be at most {MAX_FOR_SECS}",
                self.name
            ));
        }
        match &self.condition {
            Condition::Metric {
                metric, threshold, ..
            } => {
                if !is_known_metric(metric) {
                    return Err(format!(
                        "rule '{}': unknown metric '{metric}' (see `fleetctl rules metrics`)",
                        self.name
                    ));
                }
                if !threshold.is_finite() {
                    return Err(format!("rule '{}': threshold must be finite", self.name));
                }
            }
            Condition::HostDown { after_secs } => {
                if *after_secs < MIN_HOST_DOWN_SECS {
                    return Err(format!(
                        "rule '{}': after_secs must be at least {MIN_HOST_DOWN_SECS}",
                        self.name
                    ));
                }
            }
            Condition::RebootRequired => {}
            Condition::Check { name, min_status } => {
                validate_name("check", name)?;
                if *min_status == CheckStatus::Ok {
                    return Err(format!(
                        "rule '{}': min_status 'ok' would always fire",
                        self.name
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    /// Defined in the server config file; change it there.
    Config,
    /// Created through the API.
    Api,
}

/// A rule as listed by the API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleView {
    pub rule: AlertRule,
    pub source: RuleSource,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    /// The condition holds, but not yet for the rule's `for_secs`.
    Pending,
    Firing,
    Resolved,
}

impl AlertState {
    pub const ALL: [AlertState; 3] = [Self::Pending, Self::Firing, Self::Resolved];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Firing => "firing",
            Self::Resolved => "resolved",
        }
    }
}

impl fmt::Display for AlertState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AlertState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .ok_or_else(|| format!("unknown alert state '{s}'"))
    }
}

/// One rule's alert on one host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: Uuid,
    pub rule: String,
    pub host_id: String,
    pub hostname: String,
    pub severity: Severity,
    pub state: AlertState,
    /// What was observed, e.g. `disk_used_pct_max is 93.1 (> 90)`.
    pub summary: String,
    #[serde(default)]
    pub value: Option<f64>,
    /// When the condition was first seen to hold.
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub firing_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_notified_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

// ----- webhook payload -------------------------------------------------------------------------

/// Version of [`WebhookEvent`]. Bumped only for incompatible changes.
pub const WEBHOOK_PAYLOAD_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEventKind {
    Firing,
    Resolved,
    /// Sent by `fleetctl webhooks test`.
    Test,
}

impl WebhookEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firing => "firing",
            Self::Resolved => "resolved",
            Self::Test => "test",
        }
    }
}

/// The JSON body POSTed to webhooks.
///
/// Headers: `X-Fleet-Event` (the kind), `X-Fleet-Delivery` (a unique id, the same across retries,
/// for de-duplication), and, when the webhook has a secret, `X-Fleet-Timestamp` and
/// `X-Fleet-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebhookEvent {
    pub version: u32,
    pub kind: WebhookEventKind,
    /// A repeat notification for an alert that is still firing.
    #[serde(default)]
    pub repeat: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<AlertEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: Uuid,
    pub rule: String,
    #[serde(default)]
    pub description: Option<String>,
    pub severity: Severity,
    pub state: AlertState,
    pub summary: String,
    #[serde(default)]
    pub value: Option<f64>,
    pub host: HostRef,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub firing_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub resolved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRef {
    pub id: String,
    pub hostname: String,
    /// Effective labels (user labels plus `fleet.io/*`), for routing in the receiver.
    pub labels: Labels,
}

// ----- notifications ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Pending,
    Delivered,
    /// Gave up after the last retry, or the webhook no longer exists.
    Failed,
}

impl DeliveryState {
    pub const ALL: [DeliveryState; 3] = [Self::Pending, Self::Delivered, Self::Failed];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for DeliveryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeliveryState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .ok_or_else(|| format!("unknown delivery state '{s}'"))
    }
}

/// One webhook delivery from the outbox.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notification {
    pub id: Uuid,
    pub webhook: String,
    #[serde(default)]
    pub alert_id: Option<Uuid>,
    pub kind: WebhookEventKind,
    pub state: DeliveryState,
    pub attempts: u32,
    #[serde(default)]
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub next_attempt_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub delivered_at: Option<DateTime<Utc>>,
}

/// A configured webhook as shown by the API (never includes secrets or full URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookView {
    pub name: String,
    /// Scheme, host and port only.
    pub target: String,
    pub min_severity: Severity,
    pub signed: bool,
}

/// Result of `POST /alerting/webhooks/{name}/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookTestResult {
    pub ok: bool,
    #[serde(default)]
    pub status: Option<u16>,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(condition: Condition) -> AlertRule {
        AlertRule {
            name: "r".into(),
            description: None,
            selector: all_hosts(),
            condition,
            for_secs: 0,
            severity: Severity::Warning,
            enabled: true,
        }
    }

    #[test]
    fn rule_from_toml_with_defaults() {
        let r: AlertRule = toml::from_str(
            r#"
            name = "disk-full"
            [condition]
            type = "metric"
            metric = "disk_used_pct_max"
            op = ">"
            threshold = 90
            "#,
        )
        .unwrap();
        assert!(r.selector.all);
        assert!(r.enabled);
        assert_eq!(r.severity, Severity::Warning);
        assert_eq!(r.condition.describe(), "disk_used_pct_max > 90");
        assert!(r.validate().is_ok());

        let c: Condition = serde_json::from_str(r#"{"type":"check","name":"nginx"}"#).unwrap();
        assert_eq!(
            c,
            Condition::Check {
                name: "nginx".into(),
                min_status: CheckStatus::Critical
            }
        );
        assert!(
            toml::from_str::<AlertRule>(
                "name = \"x\"\nbogus = 1\n[condition]\ntype = \"reboot_required\"\n"
            )
            .is_err()
        );
    }

    #[test]
    fn rule_validation() {
        let metric = |m: &str, t: f64| Condition::Metric {
            metric: m.into(),
            op: CompareOp::Gt,
            threshold: t,
        };
        assert!(rule(metric("load1", 4.0)).validate().is_ok());
        assert!(rule(metric("disk_used_pct:/var", 90.0)).validate().is_ok());
        assert!(rule(metric("bogus", 1.0)).validate().is_err());
        assert!(rule(metric("load1", f64::NAN)).validate().is_err());
        assert!(
            rule(Condition::HostDown { after_secs: 10 })
                .validate()
                .is_err()
        );
        assert!(
            rule(Condition::Check {
                name: "x".into(),
                min_status: CheckStatus::Ok
            })
            .validate()
            .is_err()
        );
        let mut r = rule(Condition::RebootRequired);
        r.selector = HostSelector::default();
        assert!(r.validate().is_err());
        r.selector = all_hosts();
        r.name = "Bad Name".into();
        assert!(r.validate().is_err());
    }

    #[test]
    fn ops() {
        assert!(CompareOp::Gt.apply(2.0, 1.0));
        assert!(!CompareOp::Gt.apply(1.0, 1.0));
        assert!(CompareOp::Ge.apply(1.0, 1.0));
        assert!(CompareOp::Lt.apply(0.0, 1.0));
        assert!(CompareOp::Eq.apply(1.0, 1.0));
        assert!(CompareOp::Ne.apply(1.0, 2.0));
        let op: CompareOp = serde_json::from_str("\">=\"").unwrap();
        assert_eq!(op, CompareOp::Ge);
    }
}
