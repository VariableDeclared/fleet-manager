//! Fleet manager control plane.

pub mod alerting;
pub mod api;
pub mod config;
pub mod rollout;
pub mod store;

use crate::alerting::webhook::Notifier;
use crate::config::Settings;
use crate::store::Store;
use std::sync::Arc;
use std::time::Duration;

/// How often the server expires overdue jobs and moves rollouts forward.
const TICK_INTERVAL: Duration = Duration::from_secs(5);
/// How often the notification outbox is checked for due deliveries.
const DELIVERY_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub settings: Arc<Settings>,
    pub notifier: Arc<Notifier>,
}

impl AppState {
    /// Build the state and bring the stored alert rules in line with the config file.
    pub async fn init(store: Store, settings: Settings) -> anyhow::Result<Self> {
        let notifier = Arc::new(Notifier::new(settings.alerting.webhooks.clone())?);
        let replaced = store
            .sync_config_rules(&settings.alerting.rules, chrono::Utc::now())
            .await?;
        for name in replaced {
            tracing::warn!(rule = %name, "config file rule replaced an API rule of the same name");
        }
        Ok(Self {
            store,
            settings: Arc::new(settings),
            notifier,
        })
    }
}

/// The HTTP application.
pub fn app(state: AppState) -> axum::Router {
    api::router(state)
}

/// Start background work: job expiry and rollouts, alert evaluation, and webhook delivery.
/// The tasks stop when the runtime shuts down.
pub fn spawn_background(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let jobs = async {
            let mut tick = interval(TICK_INTERVAL);
            loop {
                tick.tick().await;
                background_tick(&state.store, chrono::Utc::now()).await;
            }
        };
        let alerts = async {
            let mut tick = interval(state.settings.alerting.evaluation_interval);
            loop {
                tick.tick().await;
                alert_tick(&state, chrono::Utc::now()).await;
            }
        };
        let deliveries = async {
            let mut tick = interval(DELIVERY_INTERVAL);
            loop {
                tick.tick().await;
                delivery_tick(&state, chrono::Utc::now()).await;
            }
        };
        tokio::join!(jobs, alerts, deliveries);
    })
}

fn interval(every: Duration) -> tokio::time::Interval {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

/// One alert evaluation, plus pruning of old alert history.
pub async fn alert_tick(state: &AppState, now: chrono::DateTime<chrono::Utc>) {
    let s = &state.settings;
    match alerting::evaluate(&state.store, &s.alerting, s.offline_after, now).await {
        Ok(r) if r != alerting::EvalReport::default() => tracing::debug!(?r, "alerts evaluated"),
        Ok(_) => {}
        Err(e) => tracing::error!("alert evaluation failed: {e}"),
    }
    let cutoff = now - chrono::Duration::from_std(s.alerting.history).unwrap_or_default();
    if let Err(e) = state.store.prune_alert_history(cutoff).await {
        tracing::error!("pruning alert history failed: {e}");
    }
}

/// One round of webhook deliveries from the outbox.
pub async fn delivery_tick(state: &AppState, now: chrono::DateTime<chrono::Utc>) {
    if let Err(e) = state.notifier.deliver_due(&state.store, now).await {
        tracing::error!("webhook delivery failed: {e}");
    }
}

/// One round of maintenance. Expiry runs first so rollouts see up-to-date failures.
pub async fn background_tick(store: &Store, now: chrono::DateTime<chrono::Utc>) {
    match store.expire_jobs(now).await {
        Ok(r) => {
            if !r.timed_out.is_empty() {
                tracing::warn!(count = r.timed_out.len(), ids = ?r.timed_out, "jobs timed out");
            }
            if !r.expired.is_empty() {
                tracing::warn!(count = r.expired.len(), ids = ?r.expired, "pending jobs expired unrun");
            }
        }
        Err(e) => tracing::error!("job expiry failed: {e}"),
    }
    match store.advance_rollouts(now).await {
        Ok(events) => {
            for e in events {
                match e {
                    rollout::RolloutEvent::BatchStarted { id, batch, of } => {
                        tracing::info!(rollout = %id, batch = batch + 1, of, "rollout batch started");
                    }
                    rollout::RolloutEvent::Succeeded { id, failures } => {
                        tracing::info!(rollout = %id, failures, "rollout finished");
                    }
                    rollout::RolloutEvent::Halted { id, failures } => {
                        tracing::warn!(rollout = %id, failures, "rollout halted");
                    }
                }
            }
        }
        Err(e) => tracing::error!("advancing rollouts failed: {e}"),
    }
}
