//! Persistence for alert rules, alerts and the notification outbox.

use crate::store::{Result, Store, StoreError, from_json, parse_ts, parse_uuid, to_json, ts};
use chrono::{DateTime, Utc};
use fleet_common::alert::{
    Alert, AlertRule, AlertState, DeliveryState, Notification, RuleSource, RuleView,
    WebhookEventKind,
};
use fleet_common::job::JobState;
use fleet_common::rollout::RolloutState;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;
use std::collections::HashSet;
use uuid::Uuid;

macro_rules! alert_cols {
    () => {
        "id, rule, host_id, hostname, severity, state, summary, value, started_at, firing_at, \
         resolved_at, last_notified_at, updated_at"
    };
}
macro_rules! notification_cols {
    () => {
        "id, webhook, alert_id, kind, state, attempts, last_error, created_at, next_attempt_at, \
         delivered_at"
    };
}

/// Which alerts to list.
#[derive(Debug, Clone, Default)]
pub struct AlertFilter {
    /// `None`: open alerts (pending and firing).
    pub state: Option<AlertState>,
    pub host_id: Option<String>,
    pub rule: Option<String>,
    pub limit: Option<u32>,
}

/// A change to one alert, decided by the engine.
#[derive(Debug, Clone, PartialEq)]
pub enum AlertWrite {
    /// Insert or update.
    Save(Alert),
    /// Forget a pending alert whose condition cleared before it fired.
    Delete(Uuid),
}

/// A notification to queue in the same transaction as an alert change.
#[derive(Debug, Clone, PartialEq)]
pub struct Outgoing {
    pub webhook: String,
    pub alert_id: Option<Uuid>,
    pub kind: WebhookEventKind,
    pub payload: String,
}

/// A queued notification that is due for delivery.
#[derive(Debug, Clone, PartialEq)]
pub struct DueNotification {
    pub notification: Notification,
    pub payload: String,
}

impl Store {
    // ----- rules -----------------------------------------------------------------------------

    pub async fn list_rules(&self) -> Result<Vec<RuleView>> {
        sqlx::query(
            "SELECT name, rule, source, created_at, updated_at FROM alert_rules ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(rule_from_row)
        .collect()
    }

    pub async fn get_rule(&self, name: &str) -> Result<RuleView> {
        sqlx::query(
            "SELECT name, rule, source, created_at, updated_at FROM alert_rules WHERE name = ?1",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(rule_from_row)
        .unwrap_or_else(|| Err(StoreError::NotFound(format!("rule '{name}' not found"))))
    }

    /// Create or replace a rule managed through the API.
    pub async fn put_api_rule(&self, rule: &AlertRule, now: DateTime<Utc>) -> Result<RuleView> {
        rule.validate().map_err(StoreError::Invalid)?;
        let res = sqlx::query(
            "INSERT INTO alert_rules (name, rule, source, created_at, updated_at)
             VALUES (?1, ?2, 'api', ?3, ?3)
             ON CONFLICT (name) DO UPDATE SET rule = excluded.rule, updated_at = excluded.updated_at
             WHERE alert_rules.source = 'api'",
        )
        .bind(&rule.name)
        .bind(to_json(rule)?)
        .bind(ts(now))
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(config_owned(&rule.name));
        }
        self.get_rule(&rule.name).await
    }

    pub async fn delete_api_rule(&self, name: &str) -> Result<()> {
        let existing = self.get_rule(name).await?;
        if existing.source == RuleSource::Config {
            return Err(config_owned(name));
        }
        sqlx::query("DELETE FROM alert_rules WHERE name = ?1 AND source = 'api'")
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Make the stored config rules match the config file: upsert each one and delete config
    /// rules that are no longer there. A config rule replaces an API rule of the same name.
    /// Returns the names of API rules that were replaced.
    pub async fn sync_config_rules(
        &self,
        rules: &[AlertRule],
        now: DateTime<Utc>,
    ) -> Result<Vec<String>> {
        let mut tx = self.pool.begin().await?;
        let mut replaced = Vec::new();
        for rule in rules {
            let prior: Option<String> =
                sqlx::query_scalar("SELECT source FROM alert_rules WHERE name = ?1")
                    .bind(&rule.name)
                    .fetch_optional(&mut *tx)
                    .await?;
            if prior.as_deref() == Some("api") {
                replaced.push(rule.name.clone());
            }
            sqlx::query(
                "INSERT INTO alert_rules (name, rule, source, created_at, updated_at)
                 VALUES (?1, ?2, 'config', ?3, ?3)
                 ON CONFLICT (name) DO UPDATE SET rule = excluded.rule, source = 'config',
                     updated_at = CASE WHEN alert_rules.rule = excluded.rule
                                       THEN alert_rules.updated_at ELSE excluded.updated_at END",
            )
            .bind(&rule.name)
            .bind(to_json(rule)?)
            .bind(ts(now))
            .execute(&mut *tx)
            .await?;
        }
        let keep = to_json(&rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>())?;
        sqlx::query(
            "DELETE FROM alert_rules WHERE source = 'config'
             AND name NOT IN (SELECT value FROM json_each(?1))",
        )
        .bind(keep)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(replaced)
    }

    // ----- alerts ----------------------------------------------------------------------------

    /// Pending and firing alerts.
    pub async fn open_alerts(&self) -> Result<Vec<Alert>> {
        sqlx::query(concat!(
            "SELECT ",
            alert_cols!(),
            " FROM alerts WHERE state != 'resolved'"
        ))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(alert_from_row)
        .collect()
    }

    /// Alerts matching `filter`, most recently changed first.
    pub async fn list_alerts(&self, filter: &AlertFilter) -> Result<Vec<Alert>> {
        let limit = i64::from(filter.limit.unwrap_or(100).clamp(1, 1000));
        sqlx::query(concat!(
            "SELECT ",
            alert_cols!(),
            " FROM alerts
             WHERE (CASE WHEN ?1 IS NULL THEN state != 'resolved' ELSE state = ?1 END)
               AND (?2 IS NULL OR host_id = ?2) AND (?3 IS NULL OR rule = ?3)
             ORDER BY updated_at DESC, rowid DESC LIMIT ?4"
        ))
        .bind(filter.state.map(AlertState::as_str))
        .bind(filter.host_id.as_deref())
        .bind(filter.rule.as_deref())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(alert_from_row)
        .collect()
    }

    pub async fn get_alert(&self, id: Uuid) -> Result<Alert> {
        sqlx::query(concat!(
            "SELECT ",
            alert_cols!(),
            " FROM alerts WHERE id = ?1"
        ))
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(alert_from_row)
        .unwrap_or_else(|| Err(StoreError::NotFound(format!("alert {id} not found"))))
    }

    /// Apply an alert change and queue its notifications atomically.
    pub async fn write_alert(
        &self,
        write: &AlertWrite,
        outgoing: &[Outgoing],
        now: DateTime<Utc>,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        match write {
            AlertWrite::Save(a) => {
                sqlx::query(concat!(
                    "INSERT INTO alerts (",
                    alert_cols!(),
                    ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                     ON CONFLICT (id) DO UPDATE SET
                        hostname = excluded.hostname, severity = excluded.severity,
                        state = excluded.state, summary = excluded.summary, value = excluded.value,
                        firing_at = excluded.firing_at, resolved_at = excluded.resolved_at,
                        last_notified_at = excluded.last_notified_at, updated_at = excluded.updated_at"
                ))
                .bind(a.id.to_string())
                .bind(&a.rule)
                .bind(&a.host_id)
                .bind(&a.hostname)
                .bind(a.severity.as_str())
                .bind(a.state.as_str())
                .bind(&a.summary)
                .bind(a.value)
                .bind(ts(a.started_at))
                .bind(a.firing_at.map(ts))
                .bind(a.resolved_at.map(ts))
                .bind(a.last_notified_at.map(ts))
                .bind(ts(a.updated_at))
                .execute(&mut *tx)
                .await?;
            }
            AlertWrite::Delete(id) => {
                sqlx::query("DELETE FROM alerts WHERE id = ?1 AND state = 'pending'")
                    .bind(id.to_string())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        for n in outgoing {
            sqlx::query(
                "INSERT INTO notifications
                    (id, webhook, alert_id, kind, payload, state, attempts, created_at, next_attempt_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 0, ?6, ?6)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&n.webhook)
            .bind(n.alert_id.map(|id| id.to_string()))
            .bind(n.kind.as_str())
            .bind(&n.payload)
            .bind(ts(now))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Hosts in planned disruption: rebooting for a job, or with an unfinished job in an active
    /// rollout. `host_down` rules ignore these hosts.
    pub async fn hosts_in_maintenance(&self) -> Result<HashSet<String>> {
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT j.host_id FROM jobs j
             LEFT JOIN rollouts r ON r.id = j.rollout_id
             WHERE j.state = ?1
                OR (j.state IN (?2, ?3, ?4) AND r.state IN (?5, ?6))",
        )
        .bind(JobState::Rebooting.as_str())
        .bind(JobState::Pending.as_str())
        .bind(JobState::Dispatched.as_str())
        .bind(JobState::Running.as_str())
        .bind(RolloutState::Running.as_str())
        .bind(RolloutState::Paused.as_str())
        .fetch_all(&self.pool)
        .await?;
        Ok(ids.into_iter().collect())
    }

    /// Delete resolved alerts and finished deliveries older than `before`.
    pub async fn prune_alert_history(&self, before: DateTime<Utc>) -> Result<u64> {
        let a = sqlx::query("DELETE FROM alerts WHERE state = 'resolved' AND resolved_at < ?1")
            .bind(ts(before))
            .execute(&self.pool)
            .await?;
        let n =
            sqlx::query("DELETE FROM notifications WHERE state != 'pending' AND created_at < ?1")
                .bind(ts(before))
                .execute(&self.pool)
                .await?;
        Ok(a.rows_affected() + n.rows_affected())
    }

    // ----- notification outbox ---------------------------------------------------------------

    /// Notifications due for (re)delivery, oldest first. A notification waits while an older
    /// one for the same alert and webhook is still pending, so receivers see events in order.
    pub async fn due_notifications(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<DueNotification>> {
        sqlx::query(concat!(
            "SELECT ",
            notification_cols!(),
            ", payload FROM notifications n
             WHERE state = 'pending' AND next_attempt_at <= ?1
               AND NOT EXISTS (
                 SELECT 1 FROM notifications o
                 WHERE o.state = 'pending' AND o.webhook = n.webhook AND o.alert_id = n.alert_id
                   AND (o.created_at < n.created_at
                        OR (o.created_at = n.created_at AND o.rowid < n.rowid)))
             ORDER BY created_at, rowid LIMIT ?2"
        ))
        .bind(ts(now))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|row| {
            Ok(DueNotification {
                notification: notification_from_row(row)?,
                payload: row.try_get("payload")?,
            })
        })
        .collect()
    }

    pub async fn mark_delivered(&self, id: Uuid, attempts: u32, now: DateTime<Utc>) -> Result<()> {
        sqlx::query(
            "UPDATE notifications SET state = 'delivered', attempts = ?1, delivered_at = ?2,
                    next_attempt_at = NULL, last_error = NULL
             WHERE id = ?3",
        )
        .bind(i64::from(attempts))
        .bind(ts(now))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Record a failed attempt: retry at `retry_at`, or give up when it is `None`.
    pub async fn mark_attempt_failed(
        &self,
        id: Uuid,
        attempts: u32,
        error: &str,
        retry_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let state = if retry_at.is_some() {
            DeliveryState::Pending
        } else {
            DeliveryState::Failed
        };
        sqlx::query(
            "UPDATE notifications SET state = ?1, attempts = ?2, last_error = ?3,
                    next_attempt_at = ?4
             WHERE id = ?5",
        )
        .bind(state.as_str())
        .bind(i64::from(attempts))
        .bind(error)
        .bind(retry_at.map(ts))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_notifications(
        &self,
        state: Option<DeliveryState>,
        limit: Option<u32>,
    ) -> Result<Vec<Notification>> {
        let limit = i64::from(limit.unwrap_or(50).clamp(1, 1000));
        sqlx::query(concat!(
            "SELECT ",
            notification_cols!(),
            " FROM notifications WHERE (?1 IS NULL OR state = ?1)
             ORDER BY created_at DESC, rowid DESC LIMIT ?2"
        ))
        .bind(state.map(DeliveryState::as_str))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(notification_from_row)
        .collect()
    }
}

fn config_owned(name: &str) -> StoreError {
    StoreError::Conflict(format!(
        "rule '{name}' is defined in the server config file; change it there"
    ))
}

fn rule_from_row(row: &SqliteRow) -> Result<RuleView> {
    let source: &str = row.try_get("source")?;
    Ok(RuleView {
        rule: from_json("alert rule", row.try_get("rule")?)?,
        source: match source {
            "config" => RuleSource::Config,
            "api" => RuleSource::Api,
            other => return Err(StoreError::Corrupt(format!("rule source '{other}'"))),
        },
        created_at: parse_ts(row.try_get("created_at")?)?,
        updated_at: parse_ts(row.try_get("updated_at")?)?,
    })
}

fn opt_ts(row: &SqliteRow, col: &str) -> Result<Option<DateTime<Utc>>> {
    row.try_get::<Option<&str>, _>(col)?
        .map(parse_ts)
        .transpose()
}

fn alert_from_row(row: &SqliteRow) -> Result<Alert> {
    let corrupt = |e: String| StoreError::Corrupt(e);
    Ok(Alert {
        id: parse_uuid(row.try_get("id")?)?,
        rule: row.try_get("rule")?,
        host_id: row.try_get("host_id")?,
        hostname: row.try_get("hostname")?,
        severity: row
            .try_get::<&str, _>("severity")?
            .parse()
            .map_err(corrupt)?,
        state: row.try_get::<&str, _>("state")?.parse().map_err(corrupt)?,
        summary: row.try_get("summary")?,
        value: row.try_get("value")?,
        started_at: parse_ts(row.try_get("started_at")?)?,
        firing_at: opt_ts(row, "firing_at")?,
        resolved_at: opt_ts(row, "resolved_at")?,
        last_notified_at: opt_ts(row, "last_notified_at")?,
        updated_at: parse_ts(row.try_get("updated_at")?)?,
    })
}

fn notification_from_row(row: &SqliteRow) -> Result<Notification> {
    let kind: &str = row.try_get("kind")?;
    let attempts: i64 = row.try_get("attempts")?;
    Ok(Notification {
        id: parse_uuid(row.try_get("id")?)?,
        webhook: row.try_get("webhook")?,
        alert_id: row
            .try_get::<Option<&str>, _>("alert_id")?
            .map(parse_uuid)
            .transpose()?,
        kind: match kind {
            "firing" => WebhookEventKind::Firing,
            "resolved" => WebhookEventKind::Resolved,
            "test" => WebhookEventKind::Test,
            other => return Err(StoreError::Corrupt(format!("notification kind '{other}'"))),
        },
        state: row
            .try_get::<&str, _>("state")?
            .parse()
            .map_err(StoreError::Corrupt)?,
        attempts: u32::try_from(attempts).unwrap_or(0),
        last_error: row.try_get("last_error")?,
        created_at: parse_ts(row.try_get("created_at")?)?,
        next_attempt_at: opt_ts(row, "next_attempt_at")?,
        delivered_at: opt_ts(row, "delivered_at")?,
    })
}
