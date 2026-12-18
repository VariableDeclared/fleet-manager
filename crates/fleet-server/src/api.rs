//! HTTP API: agent endpoints and admin endpoints, each behind its own bearer token.

use crate::AppState;
use crate::alerting::store::AlertFilter;
use crate::store::{HostRecord, JobFilter, JobLimits, StoreError};
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use fleet_common::alert::{
    Alert, AlertRule, AlertState, DeliveryState, Notification, RuleView, WebhookTestResult,
    WebhookView,
};
use fleet_common::api::{
    API_PREFIX, ApiErrorBody, CreateJobsRequest, CreateJobsResponse, Heartbeat, HeartbeatResponse,
    HostStatus, HostView,
};
use fleet_common::job::{AgentJob, Job, JobReport, JobSpec, JobState, MAX_PENDING_TTL_SECS};
use fleet_common::rollout::{CreateRolloutRequest, Rollout, RolloutDetail, RolloutState};
use fleet_common::selector::{HostSelector, parse_labels};
use serde::Deserialize;
use uuid::Uuid;

/// Longest job timeout an operator may request (7 days).
const MAX_JOB_TIMEOUT_SECS: u64 = 7 * 24 * 3600;

pub fn router(state: AppState) -> Router {
    let agent = Router::new()
        .route("/agent/heartbeat", post(heartbeat))
        .route("/agent/jobs/{id}", post(report_job))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_agent));

    let admin = Router::new()
        .route("/hosts", get(list_hosts))
        .route("/hosts/{key}", get(get_host).delete(delete_host))
        .route("/jobs", get(list_jobs).post(create_jobs))
        .route("/jobs/{id}", get(get_job))
        .route("/jobs/{id}/cancel", post(cancel_job))
        .route("/rollouts", get(list_rollouts).post(create_rollout))
        .route("/rollouts/{id}", get(get_rollout))
        .route("/rollouts/{id}/pause", post(pause_rollout))
        .route("/rollouts/{id}/resume", post(resume_rollout))
        .route("/rollouts/{id}/cancel", post(cancel_rollout))
        .route("/alerts", get(list_alerts))
        .route("/alerts/{id}", get(get_alert))
        .route("/alert-rules", get(list_rules))
        .route(
            "/alert-rules/{name}",
            get(get_rule).put(put_rule).delete(delete_rule),
        )
        .route("/alerting/webhooks", get(list_webhooks))
        .route("/alerting/webhooks/{name}/test", post(test_webhook))
        .route("/alerting/notifications", get(list_notifications))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));

    Router::new()
        .nest(API_PREFIX, agent.merge(admin))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
}

// ----- errors --------------------------------------------------------------------------------

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized,
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "missing or invalid token".into()),
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            Self::NotFound(m) => (StatusCode::NOT_FOUND, m),
            Self::Conflict(m) => (StatusCode::CONFLICT, m),
            Self::Internal(m) => {
                tracing::error!("internal error: {m}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".into(),
                )
            }
        };
        (status, Json(ApiErrorBody { error: msg })).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound(m) => Self::NotFound(m),
            StoreError::Conflict(m) => Self::Conflict(m),
            StoreError::Forbidden(m) => Self::Forbidden(m),
            StoreError::Invalid(m) => Self::BadRequest(m),
            e @ (StoreError::Db(_) | StoreError::Corrupt(_)) => Self::Internal(e.to_string()),
        }
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ----- auth ----------------------------------------------------------------------------------

async fn require_agent(State(s): State<AppState>, req: Request, next: Next) -> Response {
    authorize(&s.settings.agent_token, req, next).await
}

async fn require_admin(State(s): State<AppState>, req: Request, next: Next) -> Response {
    authorize(&s.settings.admin_token, req, next).await
}

async fn authorize(expected: &str, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    match presented {
        Some(token) if constant_time_eq(token.as_bytes(), expected.as_bytes()) => {
            next.run(req).await
        }
        _ => ApiError::Unauthorized.into_response(),
    }
}

/// Compare secrets without leaking how many leading bytes matched.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ----- agent endpoints -----------------------------------------------------------------------

fn validate_host_id(id: &str) -> ApiResult<()> {
    let valid = !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if valid {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "host_id must be 1-128 characters of [A-Za-z0-9._-]".into(),
        ))
    }
}

async fn heartbeat(
    State(s): State<AppState>,
    Json(hb): Json<Heartbeat>,
) -> ApiResult<Json<HeartbeatResponse>> {
    validate_host_id(&hb.host_id)?;
    if hb.facts.hostname.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "facts.hostname must not be empty".into(),
        ));
    }
    let now = Utc::now();
    s.store.upsert_host(&hb, now).await?;
    let rebooted = s
        .store
        .complete_reboots(&hb.host_id, &hb.facts.boot_id, now)
        .await?;
    if !rebooted.is_empty() {
        tracing::info!(host = %hb.host_id, jobs = ?rebooted, "host is back after reboot");
    }
    let jobs = s.store.take_pending_jobs(&hb.host_id, now).await?;
    if !jobs.is_empty() {
        tracing::info!(host = %hb.host_id, count = jobs.len(), "dispatching jobs");
    }
    Ok(Json(HeartbeatResponse {
        jobs: jobs.iter().map(AgentJob::from).collect(),
        poll_interval_secs: s.settings.poll_interval_secs,
    }))
}

async fn report_job(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
    Json(report): Json<JobReport>,
) -> ApiResult<Json<Job>> {
    let job = s.store.report_job(id, &report, Utc::now()).await?;
    if job.state.is_terminal() {
        tracing::info!(job = %id, host = %job.host_id, state = %job.state, "job finished");
    }
    Ok(Json(job))
}

// ----- admin endpoints -----------------------------------------------------------------------

fn host_view(s: &AppState, h: HostRecord) -> HostView {
    let age = Utc::now().signed_duration_since(h.last_seen);
    let online = age.to_std().map_or(true, |a| a <= s.settings.offline_after);
    HostView {
        labels: h.facts.effective_labels(),
        status: if online {
            HostStatus::Online
        } else {
            HostStatus::Offline
        },
        id: h.id,
        hostname: h.hostname,
        first_seen: h.first_seen,
        last_seen: h.last_seen,
        facts: h.facts,
        metrics: h.metrics,
    }
}

#[derive(Debug, Deserialize)]
struct HostQuery {
    /// Comma-separated `key=value` labels; all must match.
    labels: Option<String>,
}

async fn list_hosts(
    State(s): State<AppState>,
    Query(q): Query<HostQuery>,
) -> ApiResult<Json<Vec<HostView>>> {
    let selector = match q.labels.as_deref().filter(|l| !l.trim().is_empty()) {
        Some(l) => HostSelector {
            labels: parse_labels(l).map_err(ApiError::BadRequest)?,
            ..Default::default()
        },
        None => HostSelector {
            all: true,
            ..Default::default()
        },
    };
    let hosts = s
        .store
        .list_hosts()
        .await?
        .into_iter()
        .map(|h| host_view(&s, h))
        .filter(|h| selector.matches(&h.id, &h.hostname, &h.labels))
        .collect();
    Ok(Json(hosts))
}

async fn get_host(State(s): State<AppState>, Path(key): Path<String>) -> ApiResult<Json<HostView>> {
    let h = s.store.find_host(&key).await?;
    Ok(Json(host_view(&s, h)))
}

async fn delete_host(State(s): State<AppState>, Path(key): Path<String>) -> ApiResult<StatusCode> {
    let h = s.store.find_host(&key).await?;
    // Resolve its firing alerts (and notify) before the alerts are deleted with the host.
    crate::alerting::close_host_alerts(&s.store, &s.settings.alerting, &h, Utc::now()).await?;
    s.store.delete_host(&h.id).await?;
    tracing::info!(host = %h.id, hostname = %h.hostname, "host deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct JobQuery {
    /// Host id or hostname.
    host: Option<String>,
    state: Option<String>,
    rollout: Option<Uuid>,
    limit: Option<u32>,
}

async fn list_jobs(
    State(s): State<AppState>,
    Query(q): Query<JobQuery>,
) -> ApiResult<Json<Vec<Job>>> {
    let host_id = match q.host.as_deref() {
        Some(key) => Some(s.store.find_host(key).await?.id),
        None => None,
    };
    let state = q
        .state
        .as_deref()
        .map(str::parse::<JobState>)
        .transpose()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let jobs = s
        .store
        .list_jobs(&JobFilter {
            host_id,
            state,
            rollout_id: q.rollout,
            limit: q.limit,
        })
        .await?;
    Ok(Json(jobs))
}

/// Validate a job spec and its limits, applying the job kind's defaults.
fn job_limits(
    spec: &JobSpec,
    timeout_secs: Option<u64>,
    pending_ttl_secs: Option<u64>,
) -> ApiResult<JobLimits> {
    spec.validate().map_err(ApiError::BadRequest)?;
    let defaults = JobLimits::defaults_for(spec);
    let limits = JobLimits {
        timeout_secs: timeout_secs.unwrap_or(defaults.timeout_secs),
        pending_ttl_secs: pending_ttl_secs.unwrap_or(defaults.pending_ttl_secs),
    };
    if !(1..=MAX_JOB_TIMEOUT_SECS).contains(&limits.timeout_secs) {
        return Err(ApiError::BadRequest(format!(
            "timeout_secs must be between 1 and {MAX_JOB_TIMEOUT_SECS}"
        )));
    }
    if !(1..=MAX_PENDING_TTL_SECS).contains(&limits.pending_ttl_secs) {
        return Err(ApiError::BadRequest(format!(
            "pending_ttl_secs must be between 1 and {MAX_PENDING_TTL_SECS}"
        )));
    }
    Ok(limits)
}

/// Resolve a selector to host ids, ordered by hostname then id.
async fn resolve_targets(s: &AppState, selector: &HostSelector) -> ApiResult<Vec<String>> {
    if selector.is_empty() {
        return Err(ApiError::BadRequest(
            "empty selector: specify hosts, labels, or all=true".into(),
        ));
    }
    let hosts = s.store.list_hosts().await?;
    // Named hosts that do not exist are almost always typos; refuse rather than skip them.
    let unknown: Vec<&str> = selector
        .hosts
        .iter()
        .filter(|name| !hosts.iter().any(|h| &h.id == *name || &h.hostname == *name))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        return Err(ApiError::NotFound(format!(
            "unknown hosts: {}",
            unknown.join(", ")
        )));
    }
    let targets: Vec<String> = hosts
        .iter()
        .filter(|h| selector.matches(&h.id, &h.hostname, &h.facts.effective_labels()))
        .map(|h| h.id.clone())
        .collect();
    if targets.is_empty() {
        return Err(ApiError::NotFound("selector matched no hosts".into()));
    }
    Ok(targets)
}

async fn create_jobs(
    State(s): State<AppState>,
    Json(req): Json<CreateJobsRequest>,
) -> ApiResult<(StatusCode, Json<CreateJobsResponse>)> {
    let limits = job_limits(&req.spec, req.timeout_secs, req.pending_ttl_secs)?;
    let targets = resolve_targets(&s, &req.selector).await?;
    // Rebooting several hosts at once must be a deliberate choice of batch size.
    if req.spec.may_reboot() && targets.len() > 1 {
        return Err(ApiError::BadRequest(format!(
            "a {} job that can reboot would run on {} hosts at once; create a rollout \
             (POST {API_PREFIX}/rollouts) and choose a batch size",
            req.spec.kind(),
            targets.len()
        )));
    }
    let jobs = s
        .store
        .create_jobs(&targets, &req.spec, limits, Utc::now())
        .await?;
    tracing::info!(kind = req.spec.kind(), count = jobs.len(), "jobs created");
    Ok((StatusCode::CREATED, Json(CreateJobsResponse { jobs })))
}

async fn get_job(State(s): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Job>> {
    Ok(Json(s.store.get_job(id).await?))
}

async fn cancel_job(State(s): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Job>> {
    let job = s.store.cancel_job(id, Utc::now()).await?;
    tracing::info!(job = %id, "job cancelled");
    Ok(Json(job))
}

// ----- rollouts ------------------------------------------------------------------------------

async fn create_rollout(
    State(s): State<AppState>,
    Json(req): Json<CreateRolloutRequest>,
) -> ApiResult<(StatusCode, Json<RolloutDetail>)> {
    let limits = job_limits(&req.spec, req.timeout_secs, req.pending_ttl_secs)?;
    req.policy.validate().map_err(ApiError::BadRequest)?;
    let targets = resolve_targets(&s, &req.selector).await?;
    let detail = s
        .store
        .create_rollout(
            &targets,
            &req.selector,
            &req.spec,
            req.policy,
            limits,
            Utc::now(),
        )
        .await?;
    let r = &detail.rollout;
    tracing::info!(
        rollout = %r.id,
        kind = r.spec.kind(),
        hosts = r.host_count,
        batches = r.total_batches,
        "rollout created"
    );
    Ok((StatusCode::CREATED, Json(detail)))
}

#[derive(Debug, Deserialize)]
struct RolloutQuery {
    state: Option<String>,
    limit: Option<u32>,
}

async fn list_rollouts(
    State(s): State<AppState>,
    Query(q): Query<RolloutQuery>,
) -> ApiResult<Json<Vec<Rollout>>> {
    let state = q
        .state
        .as_deref()
        .map(str::parse::<RolloutState>)
        .transpose()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(Json(s.store.list_rollouts(state, q.limit).await?))
}

async fn get_rollout(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<RolloutDetail>> {
    Ok(Json(s.store.rollout_detail(id).await?))
}

async fn pause_rollout(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Rollout>> {
    let r = s.store.pause_rollout(id, Utc::now()).await?;
    tracing::info!(rollout = %id, "rollout paused");
    Ok(Json(r))
}

async fn resume_rollout(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Rollout>> {
    let r = s.store.resume_rollout(id, Utc::now()).await?;
    tracing::info!(rollout = %id, "rollout resumed");
    Ok(Json(r))
}

async fn cancel_rollout(
    State(s): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Rollout>> {
    let r = s.store.cancel_rollout(id, Utc::now()).await?;
    tracing::info!(rollout = %id, "rollout cancelled");
    Ok(Json(r))
}

// ----- alerting ------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AlertQuery {
    /// `open` (default: pending and firing), `pending`, `firing` or `resolved`.
    state: Option<String>,
    /// Host id or hostname.
    host: Option<String>,
    rule: Option<String>,
    limit: Option<u32>,
}

async fn list_alerts(
    State(s): State<AppState>,
    Query(q): Query<AlertQuery>,
) -> ApiResult<Json<Vec<Alert>>> {
    let state = match q.state.as_deref() {
        None | Some("open") => None,
        Some(st) => Some(st.parse::<AlertState>().map_err(ApiError::BadRequest)?),
    };
    let host_id = match q.host.as_deref() {
        Some(key) => Some(s.store.find_host(key).await?.id),
        None => None,
    };
    let alerts = s
        .store
        .list_alerts(&AlertFilter {
            state,
            host_id,
            rule: q.rule,
            limit: q.limit,
        })
        .await?;
    Ok(Json(alerts))
}

async fn get_alert(State(s): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<Json<Alert>> {
    Ok(Json(s.store.get_alert(id).await?))
}

async fn list_rules(State(s): State<AppState>) -> ApiResult<Json<Vec<RuleView>>> {
    Ok(Json(s.store.list_rules().await?))
}

async fn get_rule(
    State(s): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<Json<RuleView>> {
    Ok(Json(s.store.get_rule(&name).await?))
}

async fn put_rule(
    State(s): State<AppState>,
    Path(name): Path<String>,
    Json(rule): Json<AlertRule>,
) -> ApiResult<Json<RuleView>> {
    if rule.name != name {
        return Err(ApiError::BadRequest(format!(
            "rule name '{}' does not match the path '{name}'",
            rule.name
        )));
    }
    rule.validate().map_err(ApiError::BadRequest)?;
    let view = s.store.put_api_rule(&rule, Utc::now()).await?;
    tracing::info!(rule = %name, "alert rule saved");
    Ok(Json(view))
}

async fn delete_rule(State(s): State<AppState>, Path(name): Path<String>) -> ApiResult<StatusCode> {
    s.store.delete_api_rule(&name).await?;
    tracing::info!(rule = %name, "alert rule deleted");
    Ok(StatusCode::NO_CONTENT)
}

async fn list_webhooks(State(s): State<AppState>) -> Json<Vec<WebhookView>> {
    Json(s.notifier.views())
}

async fn test_webhook(
    State(s): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<Json<WebhookTestResult>> {
    s.notifier
        .test(&name)
        .await
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("webhook '{name}' is not configured")))
}

#[derive(Debug, Deserialize)]
struct NotificationQuery {
    state: Option<String>,
    limit: Option<u32>,
}

async fn list_notifications(
    State(s): State<AppState>,
    Query(q): Query<NotificationQuery>,
) -> ApiResult<Json<Vec<Notification>>> {
    let state = q
        .state
        .as_deref()
        .map(str::parse::<DeliveryState>)
        .transpose()
        .map_err(ApiError::BadRequest)?;
    Ok(Json(s.store.list_notifications(state, q.limit).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    #[test]
    fn host_id_validation() {
        assert!(validate_host_id("4c4c4544004d3510804bc4c04f4d3332").is_ok());
        assert!(validate_host_id("web-1.example_com").is_ok());
        assert!(validate_host_id("").is_err());
        assert!(validate_host_id("../etc").is_err());
        assert!(validate_host_id(&"a".repeat(129)).is_err());
    }
}
