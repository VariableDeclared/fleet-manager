//! Generic JSON webhook delivery.
//!
//! Each request is a `POST` of a [`fleet_common::alert::WebhookEvent`] with these headers:
//! - `X-Fleet-Event`: `firing`, `resolved` or `test`
//! - `X-Fleet-Delivery`: a unique id, the same on every retry, for de-duplication
//! - with a secret: `X-Fleet-Timestamp` (Unix seconds) and
//!   `X-Fleet-Signature: sha256=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`
//!
//! Any 2xx response counts as delivered. Anything else is retried with backoff (30 s, 2 min,
//! 10 min, 30 min, 1 h), then the notification is marked failed. Redirects are not followed.

use crate::config::Webhook;
use crate::store::Store;
use anyhow::Context;
use chrono::{DateTime, Utc};
use fleet_common::alert::{
    WEBHOOK_PAYLOAD_VERSION, WebhookEvent, WebhookEventKind, WebhookTestResult, WebhookView,
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::time::Duration;
use tokio::task::JoinSet;
use uuid::Uuid;

/// Delay before each retry; the notification fails after the last one.
const RETRY_DELAYS: [Duration; 5] = [
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(600),
    Duration::from_secs(1800),
    Duration::from_secs(3600),
];
/// Deliveries attempted per round.
const BATCH: u32 = 32;

pub struct Notifier {
    client: reqwest::Client,
    webhooks: Vec<Webhook>,
}

impl Notifier {
    pub fn new(webhooks: Vec<Webhook>) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder()
            .user_agent(format!("fleet-server/{}", fleet_common::VERSION))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none());
        if !webhooks.iter().any(|w| w.url.scheme() == "https") {
            // No TLS needed: do not depend on system CA certificates being installed.
            builder = builder.tls_certs_only([]);
        }
        Ok(Self {
            client: builder.build().context(
                "building the webhook HTTP client (https webhooks need the system CA \
                 certificates, e.g. the ca-certificates package)",
            )?,
            webhooks,
        })
    }

    pub fn webhook(&self, name: &str) -> Option<&Webhook> {
        self.webhooks.iter().find(|w| w.name == name)
    }

    pub fn views(&self) -> Vec<WebhookView> {
        self.webhooks
            .iter()
            .map(|w| WebhookView {
                name: w.name.clone(),
                target: w.target(),
                min_severity: w.min_severity,
                signed: w.secret.is_some(),
            })
            .collect()
    }

    /// POST one payload. Returns the HTTP status on success, or a short error.
    pub async fn send(
        &self,
        w: &Webhook,
        delivery: Uuid,
        kind: WebhookEventKind,
        body: &str,
    ) -> Result<u16, String> {
        let mut req = self
            .client
            .post(w.url.clone())
            .timeout(w.timeout)
            .headers(w.headers.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("X-Fleet-Event", kind.as_str())
            .header("X-Fleet-Delivery", delivery.to_string());
        if let Some(secret) = &w.secret {
            let timestamp = Utc::now().timestamp().to_string();
            req = req
                .header("X-Fleet-Signature", sign(secret, &timestamp, body))
                .header("X-Fleet-Timestamp", timestamp);
        }
        let resp = req
            .body(body.to_owned())
            .send()
            .await
            .map_err(|e| format!("{}: {}", w.target(), error_chain(&e)))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(status.as_u16());
        }
        let text = resp.text().await.unwrap_or_default();
        let snippet: String = text.trim().chars().take(200).collect();
        Err(if snippet.is_empty() {
            format!("HTTP {status}")
        } else {
            format!("HTTP {status}: {snippet}")
        })
    }

    /// Send a test event to one webhook right away (not through the outbox).
    pub async fn test(&self, name: &str) -> Option<WebhookTestResult> {
        let w = self.webhook(name)?;
        let event = WebhookEvent {
            version: WEBHOOK_PAYLOAD_VERSION,
            kind: WebhookEventKind::Test,
            repeat: false,
            alert: None,
            message: Some("test notification from fleet-server".into()),
        };
        let body = serde_json::to_string(&event).expect("serializable");
        Some(
            match self
                .send(w, Uuid::new_v4(), WebhookEventKind::Test, &body)
                .await
            {
                Ok(status) => WebhookTestResult {
                    ok: true,
                    status: Some(status),
                    message: format!("{} accepted the test event", w.target()),
                },
                Err(e) => WebhookTestResult {
                    ok: false,
                    status: None,
                    message: e,
                },
            },
        )
    }

    /// Deliver due notifications from the outbox. Returns (delivered, failed attempts).
    pub async fn deliver_due(
        self: &std::sync::Arc<Self>,
        store: &Store,
        now: DateTime<Utc>,
    ) -> crate::store::Result<(usize, usize)> {
        let due = store.due_notifications(now, BATCH).await?;
        let mut set = JoinSet::new();
        for d in due {
            let this = std::sync::Arc::clone(self);
            let store = store.clone();
            set.spawn(async move {
                let n = &d.notification;
                let attempts = n.attempts + 1;
                let Some(w) = this.webhook(&n.webhook) else {
                    let err = format!("webhook '{}' is no longer configured", n.webhook);
                    return store
                        .mark_attempt_failed(n.id, n.attempts, &err, None)
                        .await
                        .map(|()| false);
                };
                match this.send(w, n.id, n.kind, &d.payload).await {
                    Ok(_) => store
                        .mark_delivered(n.id, attempts, Utc::now())
                        .await
                        .map(|()| true),
                    Err(e) => {
                        let retry_at = retry_delay(attempts).map(|d| {
                            Utc::now() + chrono::Duration::from_std(d).unwrap_or_default()
                        });
                        if retry_at.is_none() {
                            tracing::error!(
                                webhook = %n.webhook, delivery = %n.id, attempts,
                                "giving up on notification: {e}"
                            );
                        } else {
                            tracing::warn!(
                                webhook = %n.webhook, delivery = %n.id, attempts,
                                "notification failed, will retry: {e}"
                            );
                        }
                        store
                            .mark_attempt_failed(n.id, attempts, &e, retry_at)
                            .await
                            .map(|()| false)
                    }
                }
            });
        }
        let (mut ok, mut failed) = (0, 0);
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(true)) => ok += 1,
                Ok(Ok(false)) => failed += 1,
                Ok(Err(e)) => return Err(e),
                Err(e) => tracing::error!("delivery task panicked: {e}"),
            }
        }
        Ok((ok, failed))
    }
}

/// Delay before the retry that follows attempt number `attempts` (1-based), if any.
fn retry_delay(attempts: u32) -> Option<Duration> {
    let i = usize::try_from(attempts).ok()?.checked_sub(1)?;
    RETRY_DELAYS.get(i).copied()
}

/// `sha256=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`.
pub fn sign(secret: &str, timestamp: &str, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256=");
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// reqwest errors hide the useful part (connection refused, DNS) in their sources.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        let part = s.to_string();
        if !msg.contains(&part) {
            msg.push_str(": ");
            msg.push_str(&part);
        }
        src = s.source();
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_known_vector() {
        // Computed independently: printf '1700000000.{"a":1}' | openssl dgst -sha256 -hmac 0123456789abcdef
        assert_eq!(
            sign("0123456789abcdef", "1700000000", r#"{"a":1}"#),
            "sha256=9eb18f493f8ec135d9eb2dad817c369bb4e9cbfa818657897a7437c1cd8c3a23"
        );
    }

    #[test]
    fn retry_schedule() {
        assert_eq!(retry_delay(1), Some(Duration::from_secs(30)));
        assert_eq!(retry_delay(5), Some(Duration::from_secs(3600)));
        assert_eq!(retry_delay(6), None);
        assert_eq!(retry_delay(0), None);
    }
}
