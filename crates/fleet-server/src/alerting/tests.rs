use super::*;
use crate::config::Webhook;
use crate::store::JobLimits;
use crate::store::tests::{heartbeat, report};
use fleet_common::alert::{CompareOp, Severity};
use fleet_common::check::{CheckResult, CheckStatus};
use fleet_common::job::{JobReport, JobSpec, JobState, RebootSpec};
use fleet_common::selector::HostSelector;

fn host(id: &str) -> HostRecord {
    let hb = heartbeat(id, &format!("web-{id}"));
    let now = Utc::now();
    HostRecord {
        id: hb.host_id,
        hostname: hb.facts.hostname.clone(),
        facts: hb.facts,
        metrics: hb.metrics,
        first_seen: now,
        last_seen: now,
    }
}

fn rule(name: &str, condition: Condition, for_secs: u64) -> AlertRule {
    AlertRule {
        name: name.into(),
        description: Some(format!("{name} description")),
        selector: HostSelector {
            all: true,
            ..Default::default()
        },
        condition,
        for_secs,
        severity: Severity::Critical,
        enabled: true,
    }
}

fn load_over(threshold: f64) -> Condition {
    Condition::Metric {
        metric: "load1".into(),
        op: CompareOp::Gt,
        threshold,
    }
}

fn secs(n: i64) -> chrono::Duration {
    chrono::Duration::seconds(n)
}

// ----- observe -------------------------------------------------------------------------------

#[test]
fn observe_metrics_checks_and_reboot() {
    let mut h = host("h1");
    h.metrics.load1 = 5.0;
    let now = Utc::now();
    match observe(&load_over(4.0), &h, true, false, now) {
        Observation::Holds { summary, value } => {
            assert_eq!(summary, "load1 is 5 (> 4)");
            assert_eq!(value, Some(5.0));
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(
        observe(&load_over(9.0), &h, true, false, now),
        Observation::Clear
    );
    // Offline: no fresh data, so no change either way.
    assert_eq!(
        observe(&load_over(4.0), &h, false, false, now),
        Observation::Unknown
    );
    // A metric the host does not report does not hold.
    let missing = Condition::Metric {
        metric: "disk_used_pct:/data".into(),
        op: CompareOp::Gt,
        threshold: 1.0,
    };
    assert_eq!(observe(&missing, &h, true, false, now), Observation::Clear);

    assert_eq!(
        observe(&Condition::RebootRequired, &h, true, false, now),
        Observation::Clear
    );
    h.metrics.reboot_required = true;
    assert!(matches!(
        observe(&Condition::RebootRequired, &h, true, false, now),
        Observation::Holds { .. }
    ));

    let check = |min_status| Condition::Check {
        name: "nginx".into(),
        min_status,
    };
    assert_eq!(
        observe(&check(CheckStatus::Warning), &h, true, false, now),
        Observation::Clear,
        "a check the host does not run does not hold"
    );
    h.metrics.checks = vec![CheckResult {
        name: "nginx".into(),
        status: CheckStatus::Warning,
        output: "slow".into(),
        checked_at: now,
        duration_ms: 3,
    }];
    assert!(matches!(
        observe(&check(CheckStatus::Warning), &h, true, false, now),
        Observation::Holds { ref summary, .. } if summary == "check nginx is warning: slow"
    ));
    assert_eq!(
        observe(&check(CheckStatus::Critical), &h, true, false, now),
        Observation::Clear
    );
}

#[test]
fn observe_host_down_and_maintenance() {
    let mut h = host("h1");
    let now = Utc::now();
    h.last_seen = now - secs(600);
    let down = Condition::HostDown { after_secs: 300 };
    match observe(&down, &h, false, false, now) {
        Observation::Holds { summary, .. } => {
            assert!(summary.starts_with("no heartbeat for 10m"), "{summary}")
        }
        o => panic!("{o:?}"),
    }
    // Rebooting for a job or in a rollout batch: planned, not down.
    assert_eq!(observe(&down, &h, false, true, now), Observation::Clear);
    h.last_seen = now - secs(60);
    assert_eq!(observe(&down, &h, true, false, now), Observation::Clear);
}

// ----- step ----------------------------------------------------------------------------------

fn holds(v: f64) -> Observation {
    Observation::Holds {
        summary: format!("v={v}"),
        value: Some(v),
    }
}

fn saved(r: Option<(AlertWrite, Option<Event>)>) -> (Alert, Option<Event>) {
    match r {
        Some((AlertWrite::Save(a), e)) => (a, e),
        other => panic!("expected a save, got {other:?}"),
    }
}

#[test]
fn pending_then_firing_then_resolved() {
    let h = host("h1");
    let r = rule("load", load_over(4.0), 60);
    let t0 = Utc::now();

    let (a, e) = saved(step(None, holds(5.0), &r, &h, t0, None));
    assert_eq!(a.state, AlertState::Pending);
    assert_eq!(e, None);

    // Not yet held for 60s; the same observation writes nothing.
    assert!(step(Some(&a), holds(5.0), &r, &h, t0 + secs(30), None).is_none());
    // A new value is recorded, still pending.
    let (a, e) = saved(step(Some(&a), holds(6.0), &r, &h, t0 + secs(40), None));
    assert_eq!((a.state, e), (AlertState::Pending, None));

    let (a, e) = saved(step(Some(&a), holds(6.0), &r, &h, t0 + secs(60), None));
    assert_eq!(a.state, AlertState::Firing);
    assert_eq!(e, Some(Event::Fired));
    assert_eq!(a.firing_at, Some(t0 + secs(60)));
    assert_eq!(a.started_at, t0);

    let (a, e) = saved(step(
        Some(&a),
        Observation::Clear,
        &r,
        &h,
        t0 + secs(90),
        None,
    ));
    assert_eq!(a.state, AlertState::Resolved);
    assert_eq!(e, Some(Event::Resolved));
    assert_eq!(a.resolved_at, Some(t0 + secs(90)));
}

#[test]
fn pending_that_clears_is_forgotten_and_unknown_changes_nothing() {
    let h = host("h1");
    let r = rule("load", load_over(4.0), 60);
    let t0 = Utc::now();
    let (a, _) = saved(step(None, holds(5.0), &r, &h, t0, None));
    assert_eq!(
        step(Some(&a), Observation::Clear, &r, &h, t0 + secs(10), None),
        Some((AlertWrite::Delete(a.id), None))
    );
    assert!(step(Some(&a), Observation::Unknown, &r, &h, t0 + secs(999), None).is_none());
    assert!(step(None, Observation::Clear, &r, &h, t0, None).is_none());
}

#[test]
fn zero_for_secs_fires_at_once_and_repeats() {
    let h = host("h1");
    let r = rule("load", load_over(4.0), 0);
    let t0 = Utc::now();
    let every = Some(Duration::from_secs(3600));
    let (a, e) = saved(step(None, holds(5.0), &r, &h, t0, every));
    assert_eq!((a.state, e), (AlertState::Firing, Some(Event::Fired)));
    assert_eq!(a.last_notified_at, Some(t0));

    assert!(step(Some(&a), holds(5.0), &r, &h, t0 + secs(1800), every).is_none());
    let (a, e) = saved(step(Some(&a), holds(5.0), &r, &h, t0 + secs(3600), every));
    assert_eq!(e, Some(Event::Repeat));
    assert_eq!(a.last_notified_at, Some(t0 + secs(3600)));
    // Repeats disabled.
    assert!(step(Some(&a), holds(5.0), &r, &h, t0 + secs(99_999), None).is_none());
}

// ----- evaluate (with the store and outbox) --------------------------------------------------

fn settings_with_webhook(min_severity: Severity) -> AlertSettings {
    AlertSettings {
        webhooks: vec![Webhook {
            name: "ops".into(),
            url: "http://127.0.0.1:9/hook".parse().unwrap(),
            secret: None,
            headers: Default::default(),
            min_severity,
            send_resolved: true,
            timeout: Duration::from_secs(1),
        }],
        ..AlertSettings::default()
    }
}

async fn store_with_host(load: f64, now: DateTime<Utc>) -> Store {
    let store = Store::open(":memory:").await.unwrap();
    let mut hb = heartbeat("h1", "web-1");
    hb.metrics.load1 = load;
    store.upsert_host(&hb, now).await.unwrap();
    store
}

const OFFLINE: Duration = Duration::from_secs(120);

#[tokio::test]
async fn evaluate_fires_queues_and_resolves() {
    let now = Utc::now();
    let store = store_with_host(5.0, now).await;
    let settings = settings_with_webhook(Severity::Warning);
    store
        .sync_config_rules(&[rule("load", load_over(4.0), 0)], now)
        .await
        .unwrap();

    let r = evaluate(&store, &settings, OFFLINE, now).await.unwrap();
    assert_eq!((r.fired, r.notifications), (1, 1));
    let open = store.open_alerts().await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].state, AlertState::Firing);

    let due = store.due_notifications(now, 10).await.unwrap();
    assert_eq!(due.len(), 1);
    let event: WebhookEvent = serde_json::from_str(&due[0].payload).unwrap();
    assert_eq!(event.kind, WebhookEventKind::Firing);
    let alert = event.alert.unwrap();
    assert_eq!(alert.rule, "load");
    assert_eq!(alert.description.as_deref(), Some("load description"));
    assert_eq!(alert.host.hostname, "web-1");
    assert_eq!(alert.host.labels["env"], "test");

    // Evaluating again with the same data changes nothing.
    let r = evaluate(&store, &settings, OFFLINE, now + secs(30))
        .await
        .unwrap();
    assert_eq!(r, EvalReport::default());

    // Load drops: resolved, and a resolved notification is queued behind the firing one.
    let mut hb = heartbeat("h1", "web-1");
    hb.metrics.load1 = 0.5;
    store.upsert_host(&hb, now + secs(60)).await.unwrap();
    let r = evaluate(&store, &settings, OFFLINE, now + secs(60))
        .await
        .unwrap();
    assert_eq!((r.resolved, r.notifications), (1, 1));
    assert!(store.open_alerts().await.unwrap().is_empty());
    // Only the oldest pending notification for the alert is due: events stay in order.
    let due = store.due_notifications(now + secs(60), 10).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].notification.kind, WebhookEventKind::Firing);
    store
        .mark_delivered(due[0].notification.id, 1, now + secs(61))
        .await
        .unwrap();
    let due = store.due_notifications(now + secs(61), 10).await.unwrap();
    assert_eq!(due[0].notification.kind, WebhookEventKind::Resolved);
}

#[tokio::test]
async fn severity_filter_and_rule_removal() {
    let now = Utc::now();
    let store = store_with_host(5.0, now).await;
    let settings = settings_with_webhook(Severity::Critical);
    let mut warn = rule("load", load_over(4.0), 0);
    warn.severity = Severity::Warning;
    store.put_api_rule(&warn, now).await.unwrap();

    // Below the webhook's min_severity: fires, but nothing is queued.
    let r = evaluate(&store, &settings, OFFLINE, now).await.unwrap();
    assert_eq!((r.fired, r.notifications), (1, 0));

    // Deleting the rule resolves its alert.
    store.delete_api_rule("load").await.unwrap();
    let r = evaluate(&store, &settings, OFFLINE, now + secs(30))
        .await
        .unwrap();
    assert_eq!(r.resolved, 1);
    assert!(store.open_alerts().await.unwrap().is_empty());
}

#[tokio::test]
async fn host_down_is_suppressed_while_rebooting() {
    let now = Utc::now();
    let store = store_with_host(0.1, now).await;
    let settings = settings_with_webhook(Severity::Info);
    store
        .sync_config_rules(
            &[rule("down", Condition::HostDown { after_secs: 60 }, 0)],
            now,
        )
        .await
        .unwrap();

    // The host is rebooting for a job when it goes quiet.
    let reboot = JobSpec::Reboot(RebootSpec::default());
    let job = store
        .create_jobs(
            &["h1".into()],
            &reboot,
            JobLimits::defaults_for(&reboot),
            now,
        )
        .await
        .unwrap()
        .remove(0);
    store.take_pending_jobs("h1", now).await.unwrap();
    let r = JobReport {
        boot_id: Some("boot-1".into()),
        ..report("h1", JobState::Rebooting, "")
    };
    store.report_job(job.id, &r, now).await.unwrap();

    let later = now + secs(300);
    let r = evaluate(&store, &settings, OFFLINE, later).await.unwrap();
    assert_eq!(
        r,
        EvalReport::default(),
        "no alert while the reboot is in progress"
    );

    // The reboot job times out: now the host really is down.
    store.expire_jobs(now + secs(3600)).await.unwrap();
    let r = evaluate(&store, &settings, OFFLINE, now + secs(3600))
        .await
        .unwrap();
    assert_eq!(r.fired, 1);
}

#[tokio::test]
async fn offline_host_keeps_metric_alert_and_deleted_host_resolves() {
    let now = Utc::now();
    let store = store_with_host(5.0, now).await;
    let settings = settings_with_webhook(Severity::Info);
    store
        .sync_config_rules(&[rule("load", load_over(4.0), 0)], now)
        .await
        .unwrap();
    evaluate(&store, &settings, OFFLINE, now).await.unwrap();

    // An hour later the host has stopped reporting: the alert neither resolves nor repeats.
    let r = evaluate(&store, &settings, OFFLINE, now + secs(3600))
        .await
        .unwrap();
    assert_eq!(r, EvalReport::default());
    assert_eq!(store.open_alerts().await.unwrap().len(), 1);

    let h = store.find_host("h1").await.unwrap();
    close_host_alerts(&store, &settings, &h, now + secs(3700))
        .await
        .unwrap();
    assert!(store.open_alerts().await.unwrap().is_empty());
    let due = store.due_notifications(now + secs(3700), 10).await.unwrap();
    assert_eq!(due.len(), 1, "firing is due; resolved waits behind it");
}

#[tokio::test]
async fn config_rules_sync_and_protect() {
    let now = Utc::now();
    let store = Store::open(":memory:").await.unwrap();
    let api = rule("mine", load_over(1.0), 0);
    store.put_api_rule(&api, now).await.unwrap();

    // A config rule with the same name takes over; another config rule is added.
    let replaced = store
        .sync_config_rules(
            &[
                rule("mine", load_over(2.0), 0),
                rule("cfg", Condition::RebootRequired, 0),
            ],
            now,
        )
        .await
        .unwrap();
    assert_eq!(replaced, vec!["mine".to_owned()]);
    let rules = store.list_rules().await.unwrap();
    assert_eq!(rules.len(), 2);
    assert!(
        rules
            .iter()
            .all(|r| r.source == fleet_common::alert::RuleSource::Config)
    );

    // The API cannot change or delete config rules.
    assert!(matches!(
        store.put_api_rule(&api, now).await,
        Err(crate::store::StoreError::Conflict(_))
    ));
    assert!(matches!(
        store.delete_api_rule("cfg").await,
        Err(crate::store::StoreError::Conflict(_))
    ));

    // Removing a rule from the config file removes it from the store.
    store
        .sync_config_rules(&[rule("cfg", Condition::RebootRequired, 0)], now)
        .await
        .unwrap();
    let names: Vec<String> = store
        .list_rules()
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.rule.name)
        .collect();
    assert_eq!(names, vec!["cfg"]);
}
