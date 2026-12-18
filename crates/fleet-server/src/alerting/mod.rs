//! The alert engine: evaluates every enabled rule against every matching host on a fixed
//! interval, moves alerts through `pending → firing → resolved`, and queues webhook
//! notifications in the same transaction as each change (an outbox), so a notification is
//! never lost or sent for a change that was not stored.
//!
//! Evaluation rules:
//! - `host_down` compares the time since the last heartbeat with `after_secs`. Hosts that are
//!   rebooting for a job, or that have an unfinished job in an active rollout, are not down.
//! - Every other condition needs fresh data: while a host is offline its other alerts keep their
//!   state (a full disk does not "resolve" because the host stopped reporting).
//! - A metric the host does not report, or a check it does not run, does not hold.
//! - A condition must hold on consecutive evaluations for `for_secs` before the alert fires; a
//!   single evaluation where it does not hold clears a pending alert.

pub mod store;
pub mod webhook;

use crate::config::AlertSettings;
use crate::store::{HostRecord, Result, Store};
use chrono::{DateTime, Utc};
use fleet_common::alert::{
    Alert, AlertEvent, AlertRule, AlertState, Condition, HostRef, WEBHOOK_PAYLOAD_VERSION,
    WebhookEvent, WebhookEventKind,
};
use std::collections::HashMap;
use std::time::Duration;
use store::{AlertWrite, Outgoing};
use uuid::Uuid;

/// Whether a rule's condition holds on a host right now.
#[derive(Debug, Clone, PartialEq)]
pub enum Observation {
    Holds {
        summary: String,
        value: Option<f64>,
    },
    Clear,
    /// No fresh data (the host is offline): leave the alert as it is.
    Unknown,
}

/// A notification-worthy transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Fired,
    Repeat,
    Resolved,
}

pub fn observe(
    condition: &Condition,
    host: &HostRecord,
    online: bool,
    in_maintenance: bool,
    now: DateTime<Utc>,
) -> Observation {
    if let Condition::HostDown { after_secs } = condition {
        if in_maintenance {
            return Observation::Clear;
        }
        let silent = now.signed_duration_since(host.last_seen).num_seconds();
        let silent = u64::try_from(silent).unwrap_or(0);
        return if silent > *after_secs {
            Observation::Holds {
                summary: format!(
                    "no heartbeat for {} (last seen {})",
                    humantime::format_duration(Duration::from_secs(silent)),
                    host.last_seen.format("%Y-%m-%d %H:%M:%S UTC")
                ),
                value: Some(silent as f64),
            }
        } else {
            Observation::Clear
        };
    }
    if !online {
        return Observation::Unknown;
    }
    let m = &host.metrics;
    match condition {
        Condition::HostDown { .. } => unreachable!("handled above"),
        Condition::Metric {
            metric,
            op,
            threshold,
        } => match m.get(metric) {
            Some(v) if op.apply(v, *threshold) => Observation::Holds {
                summary: format!(
                    "{metric} is {} ({} {})",
                    num(v),
                    op.as_str(),
                    num(*threshold)
                ),
                value: Some(v),
            },
            _ => Observation::Clear,
        },
        Condition::RebootRequired => {
            if m.reboot_required {
                Observation::Holds {
                    summary: format!(
                        "reboot required (up {})",
                        humantime::format_duration(Duration::from_secs(
                            m.uptime_secs / 3600 * 3600
                        ))
                    ),
                    value: None,
                }
            } else {
                Observation::Clear
            }
        }
        Condition::Check { name, min_status } => match m.checks.iter().find(|c| &c.name == name) {
            Some(c) if c.status >= *min_status => Observation::Holds {
                summary: if c.output.is_empty() {
                    format!("check {name} is {}", c.status)
                } else {
                    format!("check {name} is {}: {}", c.status, c.output)
                },
                value: None,
            },
            _ => Observation::Clear,
        },
    }
}

/// Format a number without needless decimals: `90`, `93.12`.
fn num(v: f64) -> String {
    let s = format!("{v:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    s.to_owned()
}

/// The next state of one rule's alert on one host. Returns the write to make and the event to
/// notify about, or `None` when nothing changes.
pub fn step(
    existing: Option<&Alert>,
    observation: Observation,
    rule: &AlertRule,
    host: &HostRecord,
    now: DateTime<Utc>,
    renotify: Option<Duration>,
) -> Option<(AlertWrite, Option<Event>)> {
    match (existing, observation) {
        (_, Observation::Unknown) | (None, Observation::Clear) => None,
        (None, Observation::Holds { summary, value }) => {
            let fire = rule.for_secs == 0;
            let alert = Alert {
                id: Uuid::new_v4(),
                rule: rule.name.clone(),
                host_id: host.id.clone(),
                hostname: host.hostname.clone(),
                severity: rule.severity,
                state: if fire {
                    AlertState::Firing
                } else {
                    AlertState::Pending
                },
                summary,
                value,
                started_at: now,
                firing_at: fire.then_some(now),
                resolved_at: None,
                last_notified_at: fire.then_some(now),
                updated_at: now,
            };
            Some((AlertWrite::Save(alert), fire.then_some(Event::Fired)))
        }
        (Some(a), Observation::Clear) => match a.state {
            AlertState::Pending => Some((AlertWrite::Delete(a.id), None)),
            AlertState::Firing => Some((AlertWrite::Save(resolved(a, now)), Some(Event::Resolved))),
            AlertState::Resolved => None,
        },
        (Some(a), Observation::Holds { summary, value }) => {
            let changed = a.summary != summary || a.value != value || a.severity != rule.severity;
            let mut next = Alert {
                summary,
                value,
                severity: rule.severity,
                hostname: host.hostname.clone(),
                updated_at: now,
                ..a.clone()
            };
            match a.state {
                AlertState::Pending => {
                    let held = now.signed_duration_since(a.started_at).num_seconds();
                    if u64::try_from(held).unwrap_or(0) >= rule.for_secs {
                        next.state = AlertState::Firing;
                        next.firing_at = Some(now);
                        next.last_notified_at = Some(now);
                        Some((AlertWrite::Save(next), Some(Event::Fired)))
                    } else {
                        changed.then_some((AlertWrite::Save(next), None))
                    }
                }
                AlertState::Firing => {
                    let due = renotify.is_some_and(|every| {
                        a.last_notified_at.is_none_or(|t| {
                            now.signed_duration_since(t)
                                .to_std()
                                .is_ok_and(|since| since >= every)
                        })
                    });
                    if due {
                        next.last_notified_at = Some(now);
                        Some((AlertWrite::Save(next), Some(Event::Repeat)))
                    } else {
                        changed.then_some((AlertWrite::Save(next), None))
                    }
                }
                AlertState::Resolved => None,
            }
        }
    }
}

fn resolved(a: &Alert, now: DateTime<Utc>) -> Alert {
    Alert {
        state: AlertState::Resolved,
        resolved_at: Some(now),
        updated_at: now,
        ..a.clone()
    }
}

/// Close an open alert whose rule or host no longer applies.
fn close(a: &Alert, now: DateTime<Utc>) -> (AlertWrite, Option<Event>) {
    match a.state {
        AlertState::Pending => (AlertWrite::Delete(a.id), None),
        _ => (AlertWrite::Save(resolved(a, now)), Some(Event::Resolved)),
    }
}

/// The webhook body for an alert event.
pub fn payload(
    alert: &Alert,
    event: Event,
    description: Option<&str>,
    host: Option<&HostRecord>,
) -> WebhookEvent {
    WebhookEvent {
        version: WEBHOOK_PAYLOAD_VERSION,
        kind: match event {
            Event::Fired | Event::Repeat => WebhookEventKind::Firing,
            Event::Resolved => WebhookEventKind::Resolved,
        },
        repeat: event == Event::Repeat,
        alert: Some(AlertEvent {
            id: alert.id,
            rule: alert.rule.clone(),
            description: description.map(str::to_owned),
            severity: alert.severity,
            state: alert.state,
            summary: alert.summary.clone(),
            value: alert.value,
            host: HostRef {
                id: alert.host_id.clone(),
                hostname: alert.hostname.clone(),
                labels: host.map(|h| h.facts.effective_labels()).unwrap_or_default(),
            },
            started_at: alert.started_at,
            firing_at: alert.firing_at,
            resolved_at: alert.resolved_at,
        }),
        message: None,
    }
}

/// Notifications for an event, one per webhook that wants it.
fn outgoing(
    settings: &AlertSettings,
    alert: &Alert,
    event: Event,
    description: Option<&str>,
    host: Option<&HostRecord>,
) -> Result<Vec<Outgoing>> {
    let wanted: Vec<_> = settings
        .webhooks
        .iter()
        .filter(|w| alert.severity >= w.min_severity)
        .filter(|w| event != Event::Resolved || w.send_resolved)
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let body = crate::store::to_json(&payload(alert, event, description, host))?;
    let kind = match event {
        Event::Resolved => WebhookEventKind::Resolved,
        _ => WebhookEventKind::Firing,
    };
    Ok(wanted
        .into_iter()
        .map(|w| Outgoing {
            webhook: w.name.clone(),
            alert_id: Some(alert.id),
            kind,
            payload: body.clone(),
        })
        .collect())
}

/// What one evaluation did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalReport {
    pub fired: usize,
    pub repeated: usize,
    pub resolved: usize,
    pub notifications: usize,
}

/// Evaluate every enabled rule against every matching host once.
pub async fn evaluate(
    store: &Store,
    settings: &AlertSettings,
    offline_after: Duration,
    now: DateTime<Utc>,
) -> Result<EvalReport> {
    let rules: Vec<AlertRule> = store
        .list_rules()
        .await?
        .into_iter()
        .map(|v| v.rule)
        .filter(|r| r.enabled)
        .collect();
    let hosts = store.list_hosts().await?;
    let maintenance = store.hosts_in_maintenance().await?;
    let mut open: HashMap<(String, String), Alert> = store
        .open_alerts()
        .await?
        .into_iter()
        .map(|a| ((a.rule.clone(), a.host_id.clone()), a))
        .collect();

    let mut report = EvalReport::default();

    for host in &hosts {
        let labels = host.facts.effective_labels();
        let online = now
            .signed_duration_since(host.last_seen)
            .to_std()
            .map_or(true, |age| age <= offline_after);
        let in_maintenance = maintenance.contains(&host.id);
        for rule in rules
            .iter()
            .filter(|r| r.selector.matches(&host.id, &host.hostname, &labels))
        {
            let key = (rule.name.clone(), host.id.clone());
            let existing = open.remove(&key);
            let obs = observe(&rule.condition, host, online, in_maintenance, now);
            if let Some((write, event)) =
                step(existing.as_ref(), obs, rule, host, now, settings.renotify)
            {
                let ctx = Ctx {
                    store,
                    settings,
                    now,
                };
                ctx.apply(
                    &mut report,
                    write,
                    event,
                    rule.description.as_deref(),
                    Some(host),
                )
                .await?;
            }
        }
    }

    // Open alerts no rule claimed: the rule was deleted or disabled, or no longer selects the host.
    let by_id: HashMap<&str, &HostRecord> = hosts.iter().map(|h| (h.id.as_str(), h)).collect();
    let ctx = Ctx {
        store,
        settings,
        now,
    };
    for alert in open.into_values() {
        let (write, event) = close(&alert, now);
        let host = by_id.get(alert.host_id.as_str()).copied();
        ctx.apply(&mut report, write, event, None, host).await?;
    }
    Ok(report)
}

struct Ctx<'a> {
    store: &'a Store,
    settings: &'a AlertSettings,
    now: DateTime<Utc>,
}

impl Ctx<'_> {
    /// Store one alert change together with its notifications.
    async fn apply(
        &self,
        report: &mut EvalReport,
        write: AlertWrite,
        event: Option<Event>,
        description: Option<&str>,
        host: Option<&HostRecord>,
    ) -> Result<()> {
        let out = match (&write, event) {
            (AlertWrite::Save(a), Some(e)) => {
                match e {
                    Event::Fired => report.fired += 1,
                    Event::Repeat => report.repeated += 1,
                    Event::Resolved => report.resolved += 1,
                }
                log_event(a, e);
                outgoing(self.settings, a, e, description, host)?
            }
            _ => Vec::new(),
        };
        report.notifications += out.len();
        self.store.write_alert(&write, &out, self.now).await
    }
}

/// Close a host's open alerts before it is deleted, notifying for those that were firing.
pub async fn close_host_alerts(
    store: &Store,
    settings: &AlertSettings,
    host: &HostRecord,
    now: DateTime<Utc>,
) -> Result<()> {
    let mine: Vec<Alert> = store
        .open_alerts()
        .await?
        .into_iter()
        .filter(|a| a.host_id == host.id)
        .collect();
    let ctx = Ctx {
        store,
        settings,
        now,
    };
    let mut report = EvalReport::default();
    for alert in mine {
        let (write, event) = close(&alert, now);
        ctx.apply(&mut report, write, event, None, Some(host))
            .await?;
    }
    Ok(())
}

fn log_event(a: &Alert, e: Event) {
    match e {
        Event::Fired => tracing::warn!(
            rule = %a.rule, host = %a.hostname, severity = %a.severity, "alert firing: {}", a.summary
        ),
        Event::Repeat => tracing::info!(
            rule = %a.rule, host = %a.hostname, "alert still firing: {}", a.summary
        ),
        Event::Resolved => tracing::info!(rule = %a.rule, host = %a.hostname, "alert resolved"),
    }
}

#[cfg(test)]
mod tests;
