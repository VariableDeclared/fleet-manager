//! HTTP client for the control-plane agent API.

use crate::config::AgentConfig;
use anyhow::{Context, Result, anyhow};
use fleet_common::api::{API_PREFIX, ApiErrorBody, Heartbeat, HeartbeatResponse};
use fleet_common::job::JobReport;
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone)]
pub struct ServerClient {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl ServerClient {
    pub fn new(cfg: &AgentConfig) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .user_agent(format!("fleet-agent/{}", fleet_common::VERSION))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30));
        let url = cfg.server_url.trim();
        if let Some(ca) = &cfg.ca_cert {
            // A private CA is the only trust anchor: a public CA cannot vouch for the fleet server.
            let pem =
                std::fs::read(ca).with_context(|| format!("reading ca_cert {}", ca.display()))?;
            let cert = reqwest::Certificate::from_pem(&pem).context("parsing ca_cert")?;
            builder = builder.tls_certs_only([cert]);
        } else if url.starts_with("http://") {
            // No TLS, so do not depend on system CA certificates (minimal images often lack them).
            builder = builder.tls_certs_only([]);
        }
        Ok(Self {
            http: builder.build().context(
                "building HTTP client (for https without `ca_cert`, the system CA certificates \
                 must be installed, e.g. the ca-certificates package)",
            )?,
            base: format!("{}{API_PREFIX}", cfg.server_url.trim_end_matches('/')),
            token: cfg.resolve_token()?,
        })
    }

    pub async fn heartbeat(&self, hb: &Heartbeat) -> Result<HeartbeatResponse> {
        let resp = self
            .http
            .post(format!("{}/agent/heartbeat", self.base))
            .bearer_auth(&self.token)
            .json(hb)
            .send()
            .await
            .context("sending heartbeat")?;
        Ok(check(resp).await?.json().await?)
    }

    pub async fn report_job(&self, job_id: Uuid, report: &JobReport) -> Result<()> {
        let resp = self
            .http
            .post(format!("{}/agent/jobs/{job_id}", self.base))
            .bearer_auth(&self.token)
            .json(report)
            .send()
            .await
            .context("sending job report")?;
        check(resp).await?;
        Ok(())
    }
}

/// Turn a non-2xx response into an error that carries the server's message.
async fn check(resp: reqwest::Response) -> Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    let msg = serde_json::from_str::<ApiErrorBody>(&body)
        .map(|e| e.error)
        .unwrap_or(body);
    Err(anyhow!("server returned {status}: {msg}"))
}
