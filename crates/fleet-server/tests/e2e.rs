//! End-to-end tests: a real server on an ephemeral port, driven by the real agent components
//! and by raw HTTP calls acting as `fleetctl`.

use fleet_agent::agent::Agent;
use fleet_agent::client::ServerClient;
use fleet_agent::config::AgentConfig;
use fleet_agent::exec::{Cmd, CmdOutput, CommandRunner, DryRunRunner, ExecError};
use fleet_agent::facts::SystemProbe;
use fleet_agent::jobs::JobExecutor;
use fleet_common::api::{CreateJobsRequest, CreateJobsResponse, HostStatus, HostView};
use fleet_common::job::{Job, JobSpec, JobState};
use fleet_common::os::OsInfo;
use fleet_common::rollout::{RolloutDetail, RolloutState};
use fleet_common::selector::HostSelector;
use fleet_server::config::{AlertSettings, Settings};
use fleet_server::store::Store;
use fleet_server::{AppState, app};
use reqwest::StatusCode;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ADMIN: &str = "admin-token-for-tests-0001";
const AGENT: &str = "agent-token-for-tests-0001";

struct TestServer {
    base: String,
    http: reqwest::Client,
    store: Store,
    state: AppState,
}

impl TestServer {
    async fn start() -> Self {
        Self::start_with(AlertSettings::default()).await
    }

    async fn start_with(alerting: AlertSettings) -> Self {
        let store = Store::open(":memory:").await.unwrap();
        let settings = Settings {
            admin_token: ADMIN.into(),
            agent_token: AGENT.into(),
            poll_interval_secs: 5,
            offline_after: Duration::from_secs(60),
            alerting,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = AppState::init(store.clone(), settings).await.unwrap();
        let served = state.clone();
        tokio::spawn(async move {
            axum::serve(listener, app(served)).await.unwrap();
        });
        Self {
            base: format!("http://{addr}"),
            http: reqwest::Client::new(),
            store,
            state,
        }
    }

    /// Run the server's background maintenance once (instead of waiting for its timer).
    async fn tick(&self) {
        fleet_server::background_tick(&self.store, chrono::Utc::now()).await;
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1{path}", self.base)
    }

    async fn admin_get<T: serde::de::DeserializeOwned>(&self, path: &str) -> T {
        let resp = self
            .http
            .get(self.url(path))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {path}");
        resp.json().await.unwrap()
    }

    async fn admin_post(&self, path: &str, body: &serde_json::Value) -> reqwest::Response {
        self.http
            .post(self.url(path))
            .bearer_auth(ADMIN)
            .json(body)
            .send()
            .await
            .unwrap()
    }

    fn agent_config(&self, host_id: &str) -> AgentConfig {
        let mut cfg = AgentConfig::parse(&format!(
            "server_url = \"{}\"\ntoken = \"{AGENT}\"\nheartbeat_interval_secs = 5\n\
             host_id = \"{host_id}\"\n[labels]\nenv = \"e2e\"\n",
            self.base
        ))
        .unwrap();
        cfg.dry_run = true;
        cfg
    }

    fn agent(&self, host_id: &str) -> Agent {
        let cfg = self.agent_config(host_id);
        let client = ServerClient::new(&cfg).unwrap();
        // A fixed OS keeps the test deterministic: it never runs the host's real package manager.
        let os = OsInfo::parse("ID=rocky\nPRETTY_NAME=\"Rocky Linux 9\"\n");
        let exec = JobExecutor::new(Arc::new(DryRunRunner), os);
        Agent::new(cfg, SystemProbe::default(), client, exec).unwrap()
    }

    /// An agent that really runs its commands through `runner`, on a fake root filesystem
    /// (so the boot id can be changed to simulate a reboot).
    fn agent_with(&self, host_id: &str, runner: Arc<dyn CommandRunner>, root: &Path) -> Agent {
        let mut cfg = self.agent_config(host_id);
        cfg.dry_run = false;
        let client = ServerClient::new(&cfg).unwrap();
        let exec = JobExecutor::new(runner, OsInfo::parse("ID=ubuntu\n"));
        Agent::new(cfg, SystemProbe::new(root), client, exec).unwrap()
    }

    async fn register(&self, agent: &Agent, host_id: &str) {
        let client = ServerClient::new(&self.agent_config(host_id)).unwrap();
        client
            .heartbeat(&agent.build_heartbeat().await.unwrap())
            .await
            .unwrap();
    }
}

/// Records commands and pretends they all succeed.
#[derive(Default)]
struct Recorder(Mutex<Vec<String>>);

impl Recorder {
    fn reboots(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.starts_with("systemctl reboot"))
            .count()
    }
}

#[async_trait::async_trait]
impl CommandRunner for Recorder {
    async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, ExecError> {
        self.0.lock().unwrap().push(cmd.to_string());
        Ok(CmdOutput::ok(""))
    }
}

/// A throwaway root directory containing `/proc/sys/kernel/random/boot_id`.
fn fake_root(boot_id: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fleet-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
    set_boot_id(&root, boot_id);
    root
}

fn set_boot_id(root: &Path, boot_id: &str) {
    std::fs::write(
        root.join("proc/sys/kernel/random/boot_id"),
        format!("{boot_id}\n"),
    )
    .unwrap();
}

/// Run an agent in the background until the returned sender is dropped or fires.
fn spawn_agent(
    agent: Agent,
) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        agent
            .run(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (tx, handle)
}

async fn stop_agent(
    stop: (
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ),
) {
    let (tx, handle) = stop;
    let _ = tx.send(());
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("agent did not shut down")
        .unwrap();
}

#[tokio::test]
async fn health_and_auth() {
    let srv = TestServer::start().await;

    let health = srv
        .http
        .get(format!("{}/healthz", srv.base))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // No token, wrong token, and the agent token on an admin route are all rejected.
    let none = srv.http.get(srv.url("/hosts")).send().await.unwrap();
    assert_eq!(none.status(), StatusCode::UNAUTHORIZED);
    let wrong = srv
        .http
        .get(srv.url("/hosts"))
        .bearer_auth("nope")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let agent_on_admin = srv
        .http
        .get(srv.url("/hosts"))
        .bearer_auth(AGENT)
        .send()
        .await
        .unwrap();
    assert_eq!(agent_on_admin.status(), StatusCode::UNAUTHORIZED);

    // And the admin token on an agent route.
    let admin_on_agent = srv
        .http
        .post(srv.url("/agent/heartbeat"))
        .bearer_auth(ADMIN)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_on_agent.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn heartbeat_registers_host_with_labels() {
    let srv = TestServer::start().await;
    let agent = srv.agent("e2e-host-1");
    let client = ServerClient::new(&srv.agent_config("e2e-host-1")).unwrap();

    let hb = agent.build_heartbeat().await.unwrap();
    let resp = client.heartbeat(&hb).await.unwrap();
    assert!(resp.jobs.is_empty());
    assert_eq!(resp.poll_interval_secs, 5);

    let hosts: Vec<HostView> = srv.admin_get("/hosts").await;
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].id, "e2e-host-1");
    assert_eq!(hosts[0].status, HostStatus::Online);
    assert_eq!(hosts[0].labels["env"], "e2e");
    assert!(hosts[0].labels.contains_key("fleet.io/os"));

    let filtered: Vec<HostView> = srv.admin_get("/hosts?labels=env=e2e").await;
    assert_eq!(filtered.len(), 1);
    let none: Vec<HostView> = srv.admin_get("/hosts?labels=env=prod").await;
    assert!(none.is_empty());

    let by_name: HostView = srv
        .admin_get(&format!("/hosts/{}", hb.facts.hostname))
        .await;
    assert_eq!(by_name.id, "e2e-host-1");
}

#[tokio::test]
async fn job_creation_validates_selector() {
    let srv = TestServer::start().await;
    let agent = srv.agent("e2e-host-1");
    let client = ServerClient::new(&srv.agent_config("e2e-host-1")).unwrap();
    client
        .heartbeat(&agent.build_heartbeat().await.unwrap())
        .await
        .unwrap();

    let empty = srv
        .admin_post(
            "/jobs",
            &json!({"selector": {}, "spec": {"type": "refresh_facts"}}),
        )
        .await;
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

    let typo = srv
        .admin_post(
            "/jobs",
            &json!({"selector": {"hosts": ["e2e-host-1", "nope"]}, "spec": {"type": "refresh_facts"}}),
        )
        .await;
    assert_eq!(typo.status(), StatusCode::NOT_FOUND);
    let body: serde_json::Value = typo.json().await.unwrap();
    assert!(body["error"].as_str().unwrap().contains("nope"));

    let no_match = srv
        .admin_post(
            "/jobs",
            &json!({"selector": {"labels": {"env": "prod"}}, "spec": {"type": "refresh_facts"}}),
        )
        .await;
    assert_eq!(no_match.status(), StatusCode::NOT_FOUND);

    let bad_timeout = srv
        .admin_post(
            "/jobs",
            &json!({"selector": {"all": true}, "spec": {"type": "refresh_facts"}, "timeout_secs": 0}),
        )
        .await;
    assert_eq!(bad_timeout.status(), StatusCode::BAD_REQUEST);
}

/// The full loop: register, queue a job, run the real agent loop, see the job succeed.
#[tokio::test]
async fn agent_runs_dispatched_job() {
    let srv = TestServer::start().await;
    let agent = srv.agent("e2e-host-1");
    let client = ServerClient::new(&srv.agent_config("e2e-host-1")).unwrap();
    client
        .heartbeat(&agent.build_heartbeat().await.unwrap())
        .await
        .unwrap();

    let req = CreateJobsRequest {
        selector: HostSelector {
            labels: [("env".to_owned(), "e2e".to_owned())].into(),
            ..Default::default()
        },
        spec: JobSpec::RefreshFacts,
        timeout_secs: None,
        pending_ttl_secs: None,
    };
    let resp = srv
        .admin_post("/jobs", &serde_json::to_value(&req).unwrap())
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: CreateJobsResponse = resp.json().await.unwrap();
    assert_eq!(created.jobs.len(), 1);
    let job_id = created.jobs[0].id;
    assert_eq!(created.jobs[0].state, JobState::Pending);

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(agent.run(async {
        let _ = stop_rx.await;
    }));

    let mut job: Job = srv.admin_get(&format!("/jobs/{job_id}")).await;
    for _ in 0..50 {
        if job.state.is_terminal() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        job = srv.admin_get(&format!("/jobs/{job_id}")).await;
    }
    assert_eq!(job.state, JobState::Succeeded, "{job:?}");
    assert!(job.dispatched_at.is_some());
    assert!(job.finished_at.is_some());

    // Cancelling a finished job is a conflict.
    let cancel = srv
        .admin_post(&format!("/jobs/{job_id}/cancel"), &json!({}))
        .await;
    assert_eq!(cancel.status(), StatusCode::CONFLICT);

    let jobs: Vec<Job> = srv.admin_get("/jobs?host=e2e-host-1&state=succeeded").await;
    assert_eq!(jobs.len(), 1);

    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("agent did not shut down")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn patch_jobs_validate_and_report_failures() {
    let srv = TestServer::start().await;
    let agent = srv.agent("e2e-host-1");
    let client = ServerClient::new(&srv.agent_config("e2e-host-1")).unwrap();
    client
        .heartbeat(&agent.build_heartbeat().await.unwrap())
        .await
        .unwrap();

    // Invalid specs are rejected before they are queued.
    let bad = srv
        .admin_post(
            "/jobs",
            &json!({"selector": {"all": true}, "spec": {"type": "patch", "mode": "packages", "packages": ["-o", "x"]}}),
        )
        .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let resp = srv
        .admin_post(
            "/jobs",
            &json!({"selector": {"all": true}, "spec": {"type": "patch", "mode": "security", "dry_run": true}}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: CreateJobsResponse = resp.json().await.unwrap();
    let job_id = created.jobs[0].id;
    assert_eq!(
        created.jobs[0].timeout_secs, 1800,
        "dry-run patch default timeout"
    );

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(agent.run(async {
        let _ = stop_rx.await;
    }));
    let mut job: Job = srv.admin_get(&format!("/jobs/{job_id}")).await;
    for _ in 0..50 {
        if job.state.is_terminal() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        job = srv.admin_get(&format!("/jobs/{job_id}")).await;
    }
    // The test executor claims to be Rocky Linux, where patching is not supported yet.
    assert_eq!(job.state, JobState::Failed, "{job:?}");
    assert!(
        job.output
            .unwrap()
            .contains("not supported on Rocky Linux 9")
    );
    assert!(job.result.is_none());

    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// The reboot handshake: the agent reports `rebooting` with its boot id *before* rebooting, and
/// the job only succeeds once the host checks in with a different boot id.
#[tokio::test]
async fn reboot_completes_when_host_returns_with_new_boot_id() {
    let srv = TestServer::start().await;
    let root = fake_root("boot-A");
    let recorder = Arc::new(Recorder::default());
    let agent = srv.agent_with("e2e-reboot", recorder.clone(), &root);
    srv.register(&agent, "e2e-reboot").await;

    let resp = srv
        .admin_post(
            "/rollouts",
            &json!({"selector": {"hosts": ["e2e-reboot"]}, "spec": {"type": "reboot"}}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: RolloutDetail = resp.json().await.unwrap();
    let rollout_id = created.rollout.id;
    let job_id = created.jobs[0].id;

    let running = spawn_agent(agent);
    let mut job: Job = srv.admin_get(&format!("/jobs/{job_id}")).await;
    for _ in 0..50 {
        if job.state == JobState::Rebooting {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        job = srv.admin_get(&format!("/jobs/{job_id}")).await;
    }
    assert_eq!(job.state, JobState::Rebooting, "{job:?}");
    assert_eq!(job.boot_id_before.as_deref(), Some("boot-A"));
    // Give the agent a moment to act on the acknowledged report.
    for _ in 0..50 {
        if recorder.reboots() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(recorder.reboots(), 1);
    stop_agent(running).await;

    // Still the same boot: nothing completes.
    srv.tick().await;
    let job: Job = srv.admin_get(&format!("/jobs/{job_id}")).await;
    assert_eq!(job.state, JobState::Rebooting);

    // "Reboot": the host comes back with a new boot id.
    set_boot_id(&root, "boot-B");
    let agent = srv.agent_with("e2e-reboot", recorder.clone(), &root);
    srv.register(&agent, "e2e-reboot").await;
    let job: Job = srv.admin_get(&format!("/jobs/{job_id}")).await;
    assert_eq!(job.state, JobState::Succeeded, "{job:?}");

    srv.tick().await;
    let d: RolloutDetail = srv.admin_get(&format!("/rollouts/{rollout_id}")).await;
    assert_eq!(d.rollout.state, RolloutState::Succeeded);
    // The agent rebooted exactly once.
    assert_eq!(recorder.reboots(), 1);
    std::fs::remove_dir_all(root).ok();
}

/// Two hosts, one per batch: the second host's job is only dispatched after the first finishes.
#[tokio::test]
async fn rollout_runs_batches_in_order() {
    let srv = TestServer::start().await;
    let a = srv.agent("e2e-a");
    let b = srv.agent("e2e-b");
    srv.register(&a, "e2e-a").await;
    srv.register(&b, "e2e-b").await;

    // Rebooting several hosts as plain jobs is refused: it must be a rollout.
    let fanout = srv
        .admin_post(
            "/jobs",
            &json!({"selector": {"all": true}, "spec": {"type": "reboot"}}),
        )
        .await;
    assert_eq!(fanout.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = fanout.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap().contains("rollout"),
        "{body}"
    );

    let bad_policy = srv
        .admin_post(
            "/rollouts",
            &json!({"selector": {"all": true}, "spec": {"type": "reboot"}, "policy": {"batch_size": 0}}),
        )
        .await;
    assert_eq!(bad_policy.status(), StatusCode::BAD_REQUEST);

    let resp = srv
        .admin_post(
            "/rollouts",
            &json!({"selector": {"labels": {"env": "e2e"}}, "spec": {"type": "reboot"},
                    "policy": {"batch_size": 1}}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let created: RolloutDetail = resp.json().await.unwrap();
    let id = created.rollout.id;
    assert_eq!(created.rollout.total_batches, 2);
    let states: Vec<JobState> = created.jobs.iter().map(|j| j.state).collect();
    assert_eq!(states, [JobState::Pending, JobState::Queued]);

    // The dry-run agents succeed without rebooting.
    let ra = spawn_agent(a);
    let rb = spawn_agent(b);
    let mut d: RolloutDetail = srv.admin_get(&format!("/rollouts/{id}")).await;
    for _ in 0..100 {
        if d.rollout.state.is_terminal() {
            break;
        }
        srv.tick().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        d = srv.admin_get(&format!("/rollouts/{id}")).await;
    }
    assert_eq!(d.rollout.state, RolloutState::Succeeded, "{d:#?}");
    let (first, second) = (&d.jobs[0], &d.jobs[1]);
    assert_eq!(first.batch, Some(0));
    assert_eq!(second.batch, Some(1));
    assert!(
        first
            .output
            .as_deref()
            .unwrap()
            .contains("[dry-run] would reboot")
    );
    assert!(
        second.dispatched_at.unwrap() >= first.finished_at.unwrap(),
        "batch 2 was dispatched before batch 1 finished"
    );

    let jobs: Vec<Job> = srv.admin_get(&format!("/jobs?rollout={id}")).await;
    assert_eq!(jobs.len(), 2);
    let listed: Vec<fleet_common::rollout::Rollout> =
        srv.admin_get("/rollouts?state=succeeded").await;
    assert_eq!(listed.len(), 1);

    stop_agent(ra).await;
    stop_agent(rb).await;
}

// ----- alerting ------------------------------------------------------------------------------

/// A webhook receiver that records each request's headers and body.
#[derive(Clone, Default)]
struct Receiver(Arc<Mutex<Vec<(axum::http::HeaderMap, String)>>>);

impl Receiver {
    async fn start(&self) -> String {
        let me = self.clone();
        let router = axum::Router::new().route(
            "/hook",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: String| async move {
                    me.0.lock().unwrap().push((headers, body));
                    StatusCode::NO_CONTENT
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}/hook")
    }

    fn events(&self) -> Vec<(axum::http::HeaderMap, fleet_common::alert::WebhookEvent)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(h, b)| (h.clone(), serde_json::from_str(b).unwrap()))
            .collect()
    }
}

const WEBHOOK_SECRET: &str = "e2e-webhook-secret-0001";

/// The whole loop: an agent runs a real check script, the check fails, the alert fires, a
/// signed webhook is delivered; the check recovers and a resolved event follows.
#[tokio::test]
async fn failing_check_fires_signed_webhook_then_resolves() {
    use fleet_common::alert::{
        Alert, AlertState, RuleSource, RuleView, WebhookEventKind, WebhookTestResult, WebhookView,
    };

    let receiver = Receiver::default();
    let hook_url = receiver.start().await;
    let alerting = AlertSettings::from_config(
        &toml::from_str::<fleet_server::config::AlertingConfig>(&format!(
            r#"
            [[webhooks]]
            name = "ops"
            url = "{hook_url}"
            secret = "{WEBHOOK_SECRET}"
            headers = {{ "X-Team" = "infra" }}

            [[rules]]
            name = "app-check"
            description = "The app health check is failing"
            severity = "critical"
            condition = {{ type = "check", name = "app", min_status = "warning" }}
            "#
        ))
        .unwrap(),
    )
    .unwrap();
    let srv = TestServer::start_with(alerting).await;

    // The check's exit code comes from a file, so the test can flip it.
    let dir = std::env::temp_dir().join(format!("fleet-e2e-check-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let status_file = dir.join("status");
    std::fs::write(&status_file, "2").unwrap();
    let mut cfg = srv.agent_config("e2e-checks");
    cfg.checks = vec![fleet_agent::config::CheckConfig {
        name: "app".into(),
        command: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "echo 'APP status file says' $(cat {0}); exit $(cat {0})",
                status_file.display()
            ),
        ],
        interval_secs: 10,
        timeout_secs: 5,
    }];
    let make_agent = |cfg: AgentConfig| {
        let client = ServerClient::new(&cfg).unwrap();
        let exec = JobExecutor::new(
            Arc::new(DryRunRunner),
            OsInfo::parse("ID=rocky\nPRETTY_NAME=\"Rocky Linux 9\"\n"),
        );
        Agent::new(cfg, SystemProbe::default(), client, exec).unwrap()
    };
    let running = spawn_agent(make_agent(cfg.clone()));

    // Wait for a heartbeat that carries the failing check.
    let mut seen = false;
    for _ in 0..100 {
        let hosts: Vec<HostView> = srv.admin_get("/hosts").await;
        if hosts
            .first()
            .is_some_and(|h| h.metrics.checks.iter().any(|c| c.name == "app"))
        {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen, "the agent never reported its check");

    fleet_server::alert_tick(&srv.state, chrono::Utc::now()).await;
    let alerts: Vec<Alert> = srv.admin_get("/alerts").await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].state, AlertState::Firing);
    assert!(
        alerts[0]
            .summary
            .contains("check app is critical: APP status file says 2"),
        "{}",
        alerts[0].summary
    );

    fleet_server::delivery_tick(&srv.state, chrono::Utc::now()).await;
    let events = receiver.events();
    assert_eq!(events.len(), 1);
    let (headers, event) = &events[0];
    assert_eq!(event.kind, WebhookEventKind::Firing);
    assert_eq!(event.alert.as_ref().unwrap().rule, "app-check");
    assert_eq!(headers["x-fleet-event"], "firing");
    assert_eq!(headers["x-team"], "infra");
    // The signature verifies against the raw body.
    let raw = receiver.0.lock().unwrap()[0].1.clone();
    let timestamp = headers["x-fleet-timestamp"].to_str().unwrap();
    assert_eq!(
        headers["x-fleet-signature"].to_str().unwrap(),
        fleet_server::alerting::webhook::sign(WEBHOOK_SECRET, timestamp, &raw)
    );

    // Delivered once; another round sends nothing.
    fleet_server::delivery_tick(&srv.state, chrono::Utc::now()).await;
    assert_eq!(receiver.events().len(), 1);

    // The check recovers. Restart the agent so the next result is reported straight away.
    stop_agent(running).await;
    std::fs::write(&status_file, "0").unwrap();
    let running = spawn_agent(make_agent(cfg));
    for _ in 0..100 {
        let hosts: Vec<HostView> = srv.admin_get("/hosts").await;
        if hosts[0]
            .metrics
            .checks
            .iter()
            .any(|c| c.status == fleet_common::check::CheckStatus::Ok)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    fleet_server::alert_tick(&srv.state, chrono::Utc::now()).await;
    let open: Vec<Alert> = srv.admin_get("/alerts").await;
    assert!(open.is_empty(), "{open:?}");
    let resolved: Vec<Alert> = srv.admin_get("/alerts?state=resolved").await;
    assert_eq!(resolved.len(), 1);
    fleet_server::delivery_tick(&srv.state, chrono::Utc::now()).await;
    let events = receiver.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].1.kind, WebhookEventKind::Resolved);
    assert_ne!(
        events[0].0["x-fleet-delivery"],
        events[1].0["x-fleet-delivery"]
    );
    stop_agent(running).await;

    // Delivery history.
    let delivered: Vec<fleet_common::alert::Notification> = srv
        .admin_get("/alerting/notifications?state=delivered")
        .await;
    assert_eq!(delivered.len(), 2);

    // Webhooks are listed without their path or secret, and can be tested.
    let hooks: Vec<WebhookView> = srv.admin_get("/alerting/webhooks").await;
    assert_eq!(hooks.len(), 1);
    assert!(!hooks[0].target.contains("/hook"));
    assert!(hooks[0].signed);
    let test = srv
        .admin_post("/alerting/webhooks/ops/test", &json!({}))
        .await;
    assert_eq!(test.status(), StatusCode::OK);
    let test: WebhookTestResult = test.json().await.unwrap();
    assert!(test.ok, "{test:?}");
    assert_eq!(receiver.events()[2].1.kind, WebhookEventKind::Test);
    let missing = srv
        .admin_post("/alerting/webhooks/nope/test", &json!({}))
        .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Rules: the config rule is read-only; API rules can be created and deleted.
    let rules: Vec<RuleView> = srv.admin_get("/alert-rules").await;
    assert_eq!(rules[0].source, RuleSource::Config);
    let put = |name: &str, body: serde_json::Value| {
        srv.http
            .put(srv.url(&format!("/alert-rules/{name}")))
            .bearer_auth(ADMIN)
            .json(&body)
            .send()
    };
    let resp = put(
        "app-check",
        json!({"name": "app-check", "condition": {"type": "reboot_required"}}),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let resp = put(
        "load",
        json!({"name": "load", "condition": {"type": "metric", "metric": "load1", "op": ">", "threshold": 8}}),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = put(
        "bad",
        json!({"name": "bad", "condition": {"type": "metric", "metric": "nope", "op": ">", "threshold": 8}}),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = put(
        "mismatch",
        json!({"name": "other", "condition": {"type": "reboot_required"}}),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let del = srv
        .http
        .delete(srv.url("/alert-rules/load"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    std::fs::remove_dir_all(dir).ok();
}
