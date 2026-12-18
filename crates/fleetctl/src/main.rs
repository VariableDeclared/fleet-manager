mod client;
mod output;

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use client::Client;
use fleet_common::alert::{
    Alert, AlertRule, Notification, RuleSource, RuleView, WebhookTestResult, WebhookView,
};
use fleet_common::api::{CreateJobsRequest, CreateJobsResponse, HostStatus, HostView};
use fleet_common::check::CheckStatus;
use fleet_common::job::{Job, JobResultData, JobSpec, JobState, RebootSpec};
use fleet_common::patch::{PatchMode, PatchSpec, PatchSummary};
use fleet_common::rollout::{
    CreateRolloutRequest, Rollout, RolloutDetail, RolloutPolicy, RolloutState,
};
use fleet_common::selector::{HostSelector, parse_label};
use output::{ago, bytes, duration, opt, pct, table};
use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "fleetctl", version, about = "Manage a fleet of Linux hosts")]
struct Cli {
    /// Control-plane URL.
    #[arg(
        long,
        env = "FLEET_SERVER",
        default_value = "http://127.0.0.1:8080",
        global = true
    )]
    server: String,

    /// Admin API token.
    #[arg(long, env = "FLEET_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Table, global = true)]
    output: Format,

    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Table,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect and manage hosts.
    #[command(subcommand)]
    Hosts(HostsCmd),
    /// Inspect and manage jobs.
    #[command(subcommand)]
    Jobs(JobsCmd),
    /// Ask selected hosts to report fresh facts right away.
    Refresh {
        #[command(flatten)]
        selector: SelectorArgs,
        #[command(flatten)]
        wait: WaitArgs,
    },
    /// Apply OS package updates on selected hosts.
    ///
    /// Examples:
    ///   fleetctl patch security --all --dry-run --wait
    ///   fleetctl patch full -l env=staging
    ///   fleetctl patch packages -p openssl -p libssl3t64 --host web-1
    ///   fleetctl patch security -l env=prod --reboot-if-required --batch-size 2 --wait
    Patch(PatchArgs),
    /// Reboot selected hosts, one batch at a time.
    ///
    /// Runs as a rollout: by default one host at a time, stopping at the first failure. A host
    /// counts as rebooted when it sends a heartbeat with a new boot id.
    ///
    /// Examples:
    ///   fleetctl reboot --host web-1 --wait
    ///   fleetctl reboot -l role=worker --only-if-required --batch-size 3 --batch-delay 2m
    Reboot(RebootArgs),
    /// Inspect and control rollouts (batched jobs).
    #[command(subcommand)]
    Rollouts(RolloutsCmd),
    /// Show alerts raised by the alert rules.
    #[command(subcommand)]
    Alerts(AlertsCmd),
    /// Manage alert rules.
    #[command(subcommand)]
    Rules(RulesCmd),
    /// Inspect and test webhook notifications.
    #[command(subcommand)]
    Webhooks(WebhooksCmd),
}

#[derive(Subcommand)]
enum AlertsCmd {
    /// List alerts, most recently changed first (default: open alerts).
    #[command(alias = "ls")]
    List {
        /// open (pending and firing), pending, firing or resolved.
        #[arg(long, default_value = "open")]
        state: String,
        /// Host id or hostname.
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        rule: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Show one alert.
    Show { id: Uuid },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// List alert rules.
    #[command(alias = "ls")]
    List,
    /// Show one rule.
    Show { name: String },
    /// Create or replace rules from a TOML or JSON file.
    ///
    /// TOML uses the same format as the server config, as `[[rules]]` tables:
    ///
    ///   [[rules]]
    ///   name = "disk-full"
    ///   severity = "critical"
    ///   for_secs = 300
    ///   selector = { labels = { env = "prod" } }
    ///   condition = { type = "metric", metric = "disk_used_pct_max", op = ">", threshold = 90 }
    ///
    /// JSON may be one rule object or an array of them.
    Apply {
        #[arg(short, long)]
        file: std::path::PathBuf,
    },
    /// Delete a rule created through the API (config-file rules are changed in the file).
    #[command(alias = "rm")]
    Delete { name: String },
    /// List the metric names rules can use.
    Metrics,
}

#[derive(Subcommand)]
enum WebhooksCmd {
    /// List configured webhooks (they are configured in the server config file).
    #[command(alias = "ls")]
    List,
    /// Send a test event to a webhook now and report the result.
    Test { name: String },
    /// Show recent notification deliveries.
    Deliveries {
        /// pending, delivered or failed.
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    /// Only updates from security sources.
    Security,
    /// All updates; installs new dependencies but never removes packages.
    All,
    /// All updates, allowing removals (dist-upgrade).
    Full,
    /// Only the packages given with -p/--package.
    Packages,
}

impl From<ModeArg> for PatchMode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Security => Self::Security,
            ModeArg::All => Self::All,
            ModeArg::Full => Self::Full,
            ModeArg::Packages => Self::Packages,
        }
    }
}

#[derive(Args)]
struct PatchArgs {
    #[arg(value_enum)]
    mode: ModeArg,
    /// Package to upgrade (mode `packages`). Repeatable, or comma-separated.
    #[arg(short, long = "package", value_delimiter = ',')]
    packages: Vec<String>,
    /// Plan only: report what would change.
    #[arg(long)]
    dry_run: bool,
    /// Reboot hosts whose update needs it (for example a new kernel). Runs as a rollout,
    /// one host at a time unless --batch-size says otherwise.
    #[arg(long, conflicts_with = "dry_run")]
    reboot_if_required: bool,
    /// Job timeout, e.g. `90m` (default 3h; 30m for dry runs; +20m with a reboot).
    #[arg(long, value_parser = humantime::parse_duration)]
    timeout: Option<Duration>,
    #[command(flatten)]
    pending_ttl: PendingTtlArgs,
    #[command(flatten)]
    rollout: RolloutArgs,
    /// Do not ask for confirmation before rebooting.
    #[arg(short, long)]
    yes: bool,
    #[command(flatten)]
    selector: SelectorArgs,
    #[command(flatten)]
    wait: WaitArgs,
}

#[derive(Args)]
struct RebootArgs {
    /// Only reboot hosts that report a reboot is required; others succeed without rebooting.
    #[arg(long)]
    only_if_required: bool,
    /// Time allowed per host to go down, boot and check in again (default 20m).
    #[arg(long, value_parser = humantime::parse_duration)]
    timeout: Option<Duration>,
    #[command(flatten)]
    pending_ttl: PendingTtlArgs,
    #[command(flatten)]
    rollout: RolloutArgs,
    /// Do not ask for confirmation.
    #[arg(short, long)]
    yes: bool,
    #[command(flatten)]
    selector: SelectorArgs,
    #[command(flatten)]
    wait: WaitArgs,
}

#[derive(Args)]
struct PendingTtlArgs {
    /// Give up on a host that has not collected its job within this time, e.g. `1h`
    /// (default 15m for jobs that reboot, 24h otherwise). The job then counts as failed.
    #[arg(long, value_parser = humantime::parse_duration)]
    pending_ttl: Option<Duration>,
}

/// Batching. Setting any of these runs the operation as a rollout.
#[derive(Args)]
struct RolloutArgs {
    /// Hosts per batch (default 1). The next batch starts when every job in this one has finished.
    #[arg(long)]
    batch_size: Option<u32>,
    /// Pause between batches, e.g. `2m` (default none).
    #[arg(long, value_parser = humantime::parse_duration)]
    batch_delay: Option<Duration>,
    /// Stop the rollout once more than this many jobs fail, time out or expire (default 0).
    #[arg(long)]
    max_failures: Option<u32>,
}

impl RolloutArgs {
    fn is_set(&self) -> bool {
        self.batch_size.is_some() || self.batch_delay.is_some() || self.max_failures.is_some()
    }

    fn policy(&self) -> RolloutPolicy {
        let d = RolloutPolicy::default();
        RolloutPolicy {
            batch_size: self.batch_size.unwrap_or(d.batch_size),
            batch_delay_secs: self.batch_delay.map_or(d.batch_delay_secs, |t| t.as_secs()),
            max_failures: self.max_failures.unwrap_or(d.max_failures),
        }
    }
}

#[derive(Subcommand)]
enum RolloutsCmd {
    /// List rollouts, newest first.
    #[command(alias = "ls")]
    List {
        /// running, paused, succeeded, halted, cancelled.
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Show a rollout and its jobs.
    Show { id: Uuid },
    /// Follow a rollout until it finishes.
    Watch { id: Uuid },
    /// Start no new batches. Jobs already started continue.
    Pause { id: Uuid },
    /// Continue a paused rollout.
    Resume { id: Uuid },
    /// Stop a rollout and cancel the jobs it has not started. Running jobs are not interrupted.
    Cancel { id: Uuid },
}

#[derive(Args)]
struct WaitArgs {
    /// Wait for the jobs to finish and print their results. Ctrl-C stops waiting, not the jobs.
    #[arg(short, long)]
    wait: bool,
}

#[derive(Subcommand)]
enum HostsCmd {
    /// List hosts.
    #[command(alias = "ls")]
    List {
        /// Only hosts with this label (key=value). Repeatable; all must match.
        #[arg(short, long = "label", value_parser = parse_label)]
        labels: Vec<(String, String)>,
    },
    /// Show one host in detail.
    Show { host: String },
    /// Remove a host and its job history. A host that is still running an agent re-registers.
    #[command(alias = "rm")]
    Delete {
        host: String,
        /// Do not ask for confirmation.
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum JobsCmd {
    /// List jobs, newest first.
    #[command(alias = "ls")]
    List {
        /// Host id or hostname.
        #[arg(long)]
        host: Option<String>,
        /// queued, pending, dispatched, running, rebooting, succeeded, failed, cancelled,
        /// timed_out, expired.
        #[arg(long)]
        state: Option<String>,
        /// Only jobs of this rollout.
        #[arg(long)]
        rollout: Option<Uuid>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Show one job, including its output.
    Show { id: Uuid },
    /// Cancel a job that has not been dispatched yet (pending or queued).
    Cancel { id: Uuid },
}

/// Which hosts an operation targets. At least one of these is required.
#[derive(Args)]
struct SelectorArgs {
    /// Host id or hostname. Repeatable.
    #[arg(long = "host")]
    hosts: Vec<String>,
    /// Label selector (key=value). Repeatable; all must match.
    #[arg(short, long = "label", value_parser = parse_label)]
    labels: Vec<(String, String)>,
    /// Target every host.
    #[arg(long, conflicts_with_all = ["hosts", "labels"])]
    all: bool,
}

impl SelectorArgs {
    fn into_selector(self) -> Result<HostSelector> {
        let sel = HostSelector {
            hosts: self.hosts,
            labels: self.labels.into_iter().collect(),
            all: self.all,
        };
        if sel.is_empty() {
            bail!("specify target hosts with --host, --label, or --all");
        }
        Ok(sel)
    }
}

#[tokio::main]
async fn main() {
    if let Err(e) = run(Cli::parse()).await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    let Some(token) = cli.token.as_deref().filter(|t| !t.is_empty()) else {
        bail!("no API token: pass --token or set FLEET_TOKEN");
    };
    let api = Client::new(&cli.server, token)?;
    let fmt = cli.output;

    match cli.command {
        Command::Hosts(HostsCmd::List { labels }) => {
            let labels = labels
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",");
            let query = if labels.is_empty() {
                vec![]
            } else {
                vec![("labels", labels)]
            };
            let hosts: Vec<HostView> = api.get("/hosts", &query).await?;
            emit(fmt, &hosts, |h| print_hosts(h))
        }
        Command::Hosts(HostsCmd::Show { host }) => {
            let h: HostView = api.get(&format!("/hosts/{host}"), &[]).await?;
            emit(fmt, &h, print_host)
        }
        Command::Hosts(HostsCmd::Delete { host, yes }) => {
            if !yes && !confirm(&format!("Delete host '{host}' and its job history?"))? {
                bail!("aborted");
            }
            api.delete(&format!("/hosts/{host}")).await?;
            println!("deleted {host}");
            Ok(())
        }
        Command::Jobs(JobsCmd::List {
            host,
            state,
            rollout,
            limit,
        }) => {
            let mut query = vec![("limit", limit.to_string())];
            query.extend(host.map(|h| ("host", h)));
            query.extend(state.map(|s| ("state", s)));
            query.extend(rollout.map(|r| ("rollout", r.to_string())));
            let jobs: Vec<Job> = api.get("/jobs", &query).await?;
            let names = hostnames(&api).await?;
            emit(fmt, &jobs, |j| print_jobs(j, &names))
        }
        Command::Jobs(JobsCmd::Show { id }) => {
            let job: Job = api.get(&format!("/jobs/{id}"), &[]).await?;
            emit(fmt, &job, print_job)
        }
        Command::Jobs(JobsCmd::Cancel { id }) => {
            let job: Job = api.post(&format!("/jobs/{id}/cancel"), &()).await?;
            emit(fmt, &job, |j| println!("job {} is now {}", j.id, j.state))
        }
        Command::Refresh { selector, wait } => {
            let req = CreateJobsRequest {
                selector: selector.into_selector()?,
                spec: JobSpec::RefreshFacts,
                timeout_secs: None,
                pending_ttl_secs: None,
            };
            submit(&api, fmt, &req, wait.wait).await
        }
        Command::Patch(args) => {
            let selector = args.selector.into_selector()?;
            let spec = JobSpec::Patch(PatchSpec {
                mode: args.mode.into(),
                packages: args.packages,
                dry_run: args.dry_run,
                reboot_if_required: args.reboot_if_required,
            });
            // Catch mistakes locally with the same rules the server applies.
            spec.validate().map_err(anyhow::Error::msg)?;
            let timeout_secs = args.timeout.map(|d| d.as_secs());
            let pending_ttl_secs = args.pending_ttl.pending_ttl.map(|d| d.as_secs());
            if args.rollout.is_set() || args.reboot_if_required {
                let policy = args.rollout.policy();
                if args.reboot_if_required {
                    let what = "Patch, and reboot where required,";
                    confirm_targets(&api, &selector, what, &policy, args.yes).await?;
                }
                let req = CreateRolloutRequest {
                    selector,
                    spec,
                    policy,
                    timeout_secs,
                    pending_ttl_secs,
                };
                submit_rollout(&api, fmt, &req, args.wait.wait).await
            } else {
                let req = CreateJobsRequest {
                    selector,
                    spec,
                    timeout_secs,
                    pending_ttl_secs,
                };
                submit(&api, fmt, &req, args.wait.wait).await
            }
        }
        Command::Reboot(args) => {
            let selector = args.selector.into_selector()?;
            let policy = args.rollout.policy();
            let what = if args.only_if_required {
                "Reboot (where required)"
            } else {
                "Reboot"
            };
            confirm_targets(&api, &selector, what, &policy, args.yes).await?;
            let req = CreateRolloutRequest {
                selector,
                spec: JobSpec::Reboot(RebootSpec {
                    only_if_required: args.only_if_required,
                }),
                policy,
                timeout_secs: args.timeout.map(|d| d.as_secs()),
                pending_ttl_secs: args.pending_ttl.pending_ttl.map(|d| d.as_secs()),
            };
            submit_rollout(&api, fmt, &req, args.wait.wait).await
        }
        Command::Rollouts(RolloutsCmd::List { state, limit }) => {
            let mut query = vec![("limit", limit.to_string())];
            query.extend(state.map(|s| ("state", s)));
            let rollouts: Vec<Rollout> = api.get("/rollouts", &query).await?;
            emit(fmt, &rollouts, |r| print_rollouts(r))
        }
        Command::Rollouts(RolloutsCmd::Show { id }) => {
            let d: RolloutDetail = api.get(&format!("/rollouts/{id}"), &[]).await?;
            let names = hostnames(&api).await?;
            emit(fmt, &d, |d| print_rollout(d, &names))
        }
        Command::Rollouts(RolloutsCmd::Watch { id }) => watch_rollout(&api, fmt, id).await,
        cmd @ (Command::Alerts(_) | Command::Rules(_) | Command::Webhooks(_)) => {
            run_alerting(&api, fmt, cmd).await
        }
        Command::Rollouts(
            cmd @ (RolloutsCmd::Pause { .. }
            | RolloutsCmd::Resume { .. }
            | RolloutsCmd::Cancel { .. }),
        ) => {
            let (id, action) = match cmd {
                RolloutsCmd::Pause { id } => (id, "pause"),
                RolloutsCmd::Resume { id } => (id, "resume"),
                RolloutsCmd::Cancel { id } => (id, "cancel"),
                _ => unreachable!("matched above"),
            };
            let r: Rollout = api.post(&format!("/rollouts/{id}/{action}"), &()).await?;
            emit(fmt, &r, |r| println!("rollout {} is now {}", r.id, r.state))
        }
    }
}

async fn run_alerting(api: &Client, fmt: Format, cmd: Command) -> Result<()> {
    match cmd {
        Command::Alerts(AlertsCmd::List {
            state,
            host,
            rule,
            limit,
        }) => {
            let mut query = vec![("state", state), ("limit", limit.to_string())];
            query.extend(host.map(|h| ("host", h)));
            query.extend(rule.map(|r| ("rule", r)));
            let alerts: Vec<Alert> = api.get("/alerts", &query).await?;
            emit(fmt, &alerts, |a| print_alerts(a))
        }
        Command::Alerts(AlertsCmd::Show { id }) => {
            let a: Alert = api.get(&format!("/alerts/{id}"), &[]).await?;
            emit(fmt, &a, print_alert)
        }
        Command::Rules(RulesCmd::List) => {
            let rules: Vec<RuleView> = api.get("/alert-rules", &[]).await?;
            emit(fmt, &rules, |r| print_rules(r))
        }
        Command::Rules(RulesCmd::Show { name }) => {
            let r: RuleView = api.get(&format!("/alert-rules/{name}"), &[]).await?;
            emit(fmt, &r, |r| {
                println!("Source:  {}", source(r.source));
                println!("Updated: {}", r.updated_at.format("%Y-%m-%d %H:%M:%S UTC"));
                if let Ok(t) = toml::to_string(&RulesFile {
                    rules: vec![r.rule.clone()],
                }) {
                    println!("\n{t}");
                }
            })
        }
        Command::Rules(RulesCmd::Apply { file }) => {
            let rules = read_rules(&file)?;
            for r in &rules {
                r.validate().map_err(anyhow::Error::msg)?;
            }
            let mut saved = Vec::new();
            for r in &rules {
                let v: RuleView = api.put(&format!("/alert-rules/{}", r.name), r).await?;
                saved.push(v);
            }
            emit(fmt, &saved, |s| {
                for v in s {
                    println!("saved rule {}", v.rule.name);
                }
            })
        }
        Command::Rules(RulesCmd::Delete { name }) => {
            api.delete(&format!("/alert-rules/{name}")).await?;
            println!("deleted rule {name}");
            Ok(())
        }
        Command::Rules(RulesCmd::Metrics) => {
            for m in fleet_common::host::METRIC_NAMES {
                println!("{m}");
            }
            println!("disk_used_pct:<mount>   (e.g. disk_used_pct:/var)");
            Ok(())
        }
        Command::Webhooks(WebhooksCmd::List) => {
            let hooks: Vec<WebhookView> = api.get("/alerting/webhooks", &[]).await?;
            emit(fmt, &hooks, |h| {
                if h.is_empty() {
                    println!(
                        "no webhooks configured (see [[alerting.webhooks]] in the server config)"
                    );
                    return;
                }
                let rows: Vec<Vec<String>> = h
                    .iter()
                    .map(|w| {
                        vec![
                            w.name.clone(),
                            w.target.clone(),
                            w.min_severity.to_string(),
                            if w.signed { "yes" } else { "no" }.into(),
                        ]
                    })
                    .collect();
                print!(
                    "{}",
                    table(&["NAME", "TARGET", "MIN SEVERITY", "SIGNED"], &rows)
                );
            })
        }
        Command::Webhooks(WebhooksCmd::Test { name }) => {
            let r: WebhookTestResult = api
                .post(&format!("/alerting/webhooks/{name}/test"), &())
                .await?;
            emit(fmt, &r, |r| println!("{}", r.message))?;
            if !r.ok {
                bail!("webhook test failed");
            }
            Ok(())
        }
        Command::Webhooks(WebhooksCmd::Deliveries { state, limit }) => {
            let mut query = vec![("limit", limit.to_string())];
            query.extend(state.map(|s| ("state", s)));
            let ns: Vec<Notification> = api.get("/alerting/notifications", &query).await?;
            emit(fmt, &ns, |ns| print_deliveries(ns))
        }
        _ => unreachable!("only alerting commands are passed here"),
    }
}

#[derive(Serialize, serde::Deserialize)]
struct RulesFile {
    rules: Vec<AlertRule>,
}

fn read_rules(path: &std::path::Path) -> Result<Vec<AlertRule>> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
    let from_json = |raw: &str| -> Result<Vec<AlertRule>, serde_json::Error> {
        serde_json::from_str::<Vec<AlertRule>>(raw)
            .or_else(|_| serde_json::from_str::<AlertRule>(raw).map(|r| vec![r]))
    };
    let from_toml = |raw: &str| toml::from_str::<RulesFile>(raw).map(|f| f.rules);
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let rules = match ext {
        "json" => from_json(&raw).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?,
        "toml" => from_toml(&raw).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?,
        // Unknown extension: TOML first (the documented format), then JSON.
        _ => match from_toml(&raw) {
            Ok(r) => r,
            Err(toml_err) => from_json(&raw).map_err(|_| {
                anyhow::anyhow!(
                    "{}: not valid TOML or JSON rules: {toml_err}",
                    path.display()
                )
            })?,
        },
    };
    if rules.is_empty() {
        bail!("{} contains no rules", path.display());
    }
    Ok(rules)
}

fn source(s: RuleSource) -> &'static str {
    match s {
        RuleSource::Config => "config file",
        RuleSource::Api => "api",
    }
}

fn print_rules(rules: &[RuleView]) {
    if rules.is_empty() {
        println!("no rules");
        return;
    }
    let rows: Vec<Vec<String>> = rules
        .iter()
        .map(|v| {
            let r = &v.rule;
            vec![
                r.name.clone(),
                r.severity.to_string(),
                r.condition.describe(),
                if r.for_secs == 0 {
                    "-".into()
                } else {
                    duration(r.for_secs)
                },
                if r.selector.all {
                    "all".into()
                } else {
                    serde_json::to_string(&r.selector).unwrap_or_default()
                },
                if r.enabled { "yes" } else { "no" }.into(),
                source(v.source).into(),
            ]
        })
        .collect();
    print!(
        "{}",
        table(
            &[
                "NAME",
                "SEVERITY",
                "CONDITION",
                "FOR",
                "HOSTS",
                "ENABLED",
                "SOURCE"
            ],
            &rows
        )
    );
}

fn print_alerts(alerts: &[Alert]) {
    if alerts.is_empty() {
        println!("no alerts");
        return;
    }
    let rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|a| {
            vec![
                a.state.to_string(),
                a.severity.to_string(),
                a.rule.clone(),
                a.hostname.clone(),
                ago(a.firing_at.unwrap_or(a.started_at)),
                a.summary.chars().take(80).collect(),
                a.id.to_string(),
            ]
        })
        .collect();
    print!(
        "{}",
        table(
            &[
                "STATE", "SEVERITY", "RULE", "HOST", "SINCE", "SUMMARY", "ID"
            ],
            &rows
        )
    );
}

fn print_alert(a: &Alert) {
    let t = |t: Option<chrono::DateTime<chrono::Utc>>| {
        opt(t.map(|t| t.format("%Y-%m-%d %H:%M:%S UTC")))
    };
    println!("ID:          {}", a.id);
    println!("Rule:        {}", a.rule);
    println!("Host:        {} ({})", a.hostname, a.host_id);
    println!("State:       {}", a.state);
    println!("Severity:    {}", a.severity);
    println!("Summary:     {}", a.summary);
    println!("Started:     {}", t(Some(a.started_at)));
    println!("Firing:      {}", t(a.firing_at));
    println!("Resolved:    {}", t(a.resolved_at));
    println!("Notified:    {}", t(a.last_notified_at));
}

fn print_deliveries(ns: &[Notification]) {
    if ns.is_empty() {
        println!("no deliveries");
        return;
    }
    let rows: Vec<Vec<String>> = ns
        .iter()
        .map(|n| {
            vec![
                ago(n.created_at),
                n.webhook.clone(),
                n.kind.as_str().into(),
                n.state.to_string(),
                n.attempts.to_string(),
                opt(n
                    .last_error
                    .as_deref()
                    .map(|e| e.chars().take(60).collect::<String>())),
            ]
        })
        .collect();
    print!(
        "{}",
        table(
            &[
                "CREATED",
                "WEBHOOK",
                "KIND",
                "STATE",
                "ATTEMPTS",
                "LAST ERROR"
            ],
            &rows
        )
    );
}

/// Show which hosts an operation would hit and ask before going ahead.
async fn confirm_targets(
    api: &Client,
    selector: &HostSelector,
    what: &str,
    policy: &RolloutPolicy,
    yes: bool,
) -> Result<()> {
    let hosts: Vec<HostView> = api.get("/hosts", &[]).await?;
    let matched: Vec<&HostView> = hosts
        .iter()
        .filter(|h| selector.matches(&h.id, &h.hostname, &h.labels))
        .collect();
    if matched.is_empty() {
        bail!("selector matched no hosts");
    }
    const SHOWN: usize = 10;
    let mut names: Vec<&str> = matched
        .iter()
        .take(SHOWN)
        .map(|h| h.hostname.as_str())
        .collect();
    let more = matched.len().saturating_sub(SHOWN);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    names.sort_unstable();
    eprintln!(
        "{what} {} host(s): {}{more}",
        matched.len(),
        names.join(", ")
    );
    eprintln!(
        "  in {} batch(es) of up to {}, {} between batches, halting {}",
        policy.batches_for(matched.len()),
        policy.batch_size,
        if policy.batch_delay_secs == 0 {
            "no pause".to_owned()
        } else {
            humantime::format_duration(Duration::from_secs(policy.batch_delay_secs)).to_string()
        },
        match policy.max_failures {
            0 => "at the first failure".to_owned(),
            n => format!("once more than {n} fail"),
        }
    );
    let offline = matched
        .iter()
        .filter(|h| h.status == HostStatus::Offline)
        .count();
    if offline > 0 {
        eprintln!(
            "  warning: {offline} of these host(s) are offline; their jobs will expire and count as failures"
        );
    }
    if yes {
        return Ok(());
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        bail!("refusing to continue without confirmation; pass --yes");
    }
    if !confirm("Continue?")? {
        bail!("aborted");
    }
    Ok(())
}

async fn submit_rollout(
    api: &Client,
    fmt: Format,
    req: &CreateRolloutRequest,
    wait: bool,
) -> Result<()> {
    let detail: RolloutDetail = api.post("/rollouts", req).await?;
    if wait {
        return watch_rollout(api, fmt, detail.rollout.id).await;
    }
    emit(fmt, &detail, |d| {
        let r = &d.rollout;
        println!(
            "created rollout {} ({} {} job(s) in {} batch(es))",
            r.id,
            r.host_count,
            r.spec.kind(),
            r.total_batches
        );
        println!("follow it with: fleetctl rollouts watch {}", r.id);
    })
}

/// Follow a rollout until it and all its jobs have finished, printing progress as it goes.
async fn watch_rollout(api: &Client, fmt: Format, id: Uuid) -> Result<()> {
    let names = hostnames(api).await?;
    let host = |j: &Job| {
        names
            .get(&j.host_id)
            .cloned()
            .unwrap_or_else(|| j.host_id.clone())
    };
    let progress = fmt == Format::Table;
    let mut last: Option<RolloutDetail> = None;
    let d = loop {
        let d: RolloutDetail = api.get(&format!("/rollouts/{id}"), &[]).await?;
        if progress {
            let r = &d.rollout;
            let prev = last.as_ref();
            if prev.is_none() {
                println!(
                    "rollout {} ({}, {} host(s), {} batch(es)); Ctrl-C stops watching, not the rollout",
                    r.id,
                    r.spec.kind(),
                    r.host_count,
                    r.total_batches
                );
            }
            if prev.is_none_or(|p| p.rollout.current_batch != r.current_batch) {
                println!("batch {}/{}", r.current_batch + 1, r.total_batches);
            }
            for j in &d.jobs {
                let before = prev.and_then(|p| p.jobs.iter().find(|o| o.id == j.id));
                let changed = before.is_none_or(|b| b.state != j.state);
                // Do not list every queued job up front; they appear when their batch starts.
                if changed && !(before.is_none() && j.state == JobState::Queued) {
                    println!("  {:<24} {}", host(j), j.state);
                }
            }
            if let Some(at) = r.next_batch_at
                && prev.is_none_or(|p| p.rollout.next_batch_at != r.next_batch_at)
            {
                println!("next batch at {}", at.format("%H:%M:%S UTC"));
            }
            if prev.is_none_or(|p| p.rollout.state != r.state) && r.state != RolloutState::Running {
                println!(
                    "rollout {}{}",
                    r.state,
                    r.message
                        .as_deref()
                        .map(|m| format!(": {m}"))
                        .unwrap_or_default()
                );
            }
        }
        let done = d.rollout.state.is_terminal() && d.jobs.iter().all(|j| j.state.is_terminal());
        if done {
            break d;
        }
        last = Some(d);
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    emit(fmt, &d, |d| print_results(&d.jobs, &names))?;
    let r = &d.rollout;
    if r.state != RolloutState::Succeeded {
        bail!(
            "rollout {}{}",
            r.state,
            r.message
                .as_deref()
                .map(|m| format!(": {m}"))
                .unwrap_or_default()
        );
    }
    let failed = d.jobs.iter().filter(|j| j.state.is_failure()).count();
    if failed > 0 {
        bail!("{failed} of {} job(s) failed", d.jobs.len());
    }
    Ok(())
}

fn rollout_progress(r: &Rollout) -> String {
    match r.state {
        RolloutState::Succeeded => format!("{}/{} batches", r.total_batches, r.total_batches),
        _ => format!("batch {}/{}", r.current_batch + 1, r.total_batches),
    }
}

fn print_rollouts(rollouts: &[Rollout]) {
    if rollouts.is_empty() {
        println!("no rollouts");
        return;
    }
    let rows: Vec<Vec<String>> = rollouts
        .iter()
        .map(|r| {
            vec![
                r.id.to_string(),
                r.spec.kind().into(),
                r.state.to_string(),
                rollout_progress(r),
                r.host_count.to_string(),
                ago(r.created_at),
                opt(r.message.as_deref()),
            ]
        })
        .collect();
    print!(
        "{}",
        table(
            &[
                "ID", "KIND", "STATE", "PROGRESS", "HOSTS", "CREATED", "MESSAGE"
            ],
            &rows
        )
    );
}

fn print_rollout(d: &RolloutDetail, names: &HashMap<String, String>) {
    let r = &d.rollout;
    println!("ID:          {}", r.id);
    println!("Kind:        {}", r.spec.kind());
    if let Ok(spec) = serde_json::to_string(&r.spec) {
        println!("Spec:        {spec}");
    }
    println!("State:       {} ({})", r.state, rollout_progress(r));
    if let Some(m) = &r.message {
        println!("Message:     {m}");
    }
    println!(
        "Policy:      batches of {}, {} between batches, max {} failure(s)",
        r.policy.batch_size,
        humantime::format_duration(Duration::from_secs(r.policy.batch_delay_secs)),
        r.policy.max_failures
    );
    println!(
        "Limits:      job timeout {}, pending TTL {}",
        duration(r.timeout_secs),
        duration(r.pending_ttl_secs)
    );
    println!(
        "Created:     {}",
        r.created_at.format("%Y-%m-%d %H:%M:%S UTC")
    );
    if let Some(at) = r.next_batch_at {
        println!("Next batch:  {}", at.format("%Y-%m-%d %H:%M:%S UTC"));
    }
    println!(
        "Finished:    {}",
        opt(r.finished_at.map(|t| t.format("%Y-%m-%d %H:%M:%S UTC")))
    );
    let rows: Vec<Vec<String>> = d
        .jobs
        .iter()
        .map(|j| {
            vec![
                j.batch.map_or_else(|| "-".into(), |b| (b + 1).to_string()),
                names
                    .get(&j.host_id)
                    .cloned()
                    .unwrap_or_else(|| j.host_id.clone()),
                j.state.to_string(),
                j.id.to_string(),
                opt(j.finished_at.map(ago)),
            ]
        })
        .collect();
    print!(
        "{}",
        table(&["BATCH", "HOST", "STATE", "JOB", "FINISHED"], &rows)
    );
}

/// Create jobs, then either print them or wait for them to finish.
async fn submit(api: &Client, fmt: Format, req: &CreateJobsRequest, wait: bool) -> Result<()> {
    let resp: CreateJobsResponse = api.post("/jobs", req).await?;
    let names = hostnames(api).await?;
    if !wait {
        return emit(fmt, &resp, |r| {
            println!("created {} job(s)", r.jobs.len());
            print_jobs(&r.jobs, &names);
        });
    }
    if fmt == Format::Table {
        println!(
            "created {} {} job(s); waiting (Ctrl-C stops waiting, not the jobs)",
            resp.jobs.len(),
            req.spec.kind()
        );
    }
    let jobs = wait_for(api, resp.jobs, &names, fmt == Format::Table).await?;
    emit(fmt, &jobs, |jobs| print_results(jobs, &names))?;
    let failed = jobs
        .iter()
        .filter(|j| j.state != JobState::Succeeded)
        .count();
    if failed > 0 {
        bail!("{failed} of {} job(s) did not succeed", jobs.len());
    }
    Ok(())
}

/// Poll until every job is terminal, printing state changes as they happen.
async fn wait_for(
    api: &Client,
    mut jobs: Vec<Job>,
    names: &HashMap<String, String>,
    progress: bool,
) -> Result<Vec<Job>> {
    let host = |j: &Job| {
        names
            .get(&j.host_id)
            .cloned()
            .unwrap_or_else(|| j.host_id.clone())
    };
    while jobs.iter().any(|j| !j.state.is_terminal()) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        for job in jobs.iter_mut().filter(|j| !j.state.is_terminal()) {
            let fresh: Job = api.get(&format!("/jobs/{}", job.id), &[]).await?;
            if progress && fresh.state != job.state {
                println!("  {:<24} {}", host(&fresh), fresh.state);
            }
            *job = fresh;
        }
    }
    Ok(jobs)
}

fn print_results(jobs: &[Job], names: &HashMap<String, String>) {
    let rows: Vec<Vec<String>> = jobs
        .iter()
        .map(|j| {
            let host = names
                .get(&j.host_id)
                .cloned()
                .unwrap_or_else(|| j.host_id.clone());
            match &j.result {
                Some(JobResultData::Patch(s)) => vec![
                    host,
                    j.state.to_string(),
                    s.changes.len().to_string(),
                    s.changes.iter().filter(|c| c.security).count().to_string(),
                    s.held_back.len().to_string(),
                    if s.reboot_required { "yes" } else { "no" }.into(),
                ],
                None => {
                    let last = j
                        .output
                        .as_deref()
                        .and_then(|o| o.lines().rev().find(|l| !l.trim().is_empty()))
                        .unwrap_or("")
                        .chars()
                        .take(80)
                        .collect::<String>();
                    vec![
                        host,
                        j.state.to_string(),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        last,
                    ]
                }
            }
        })
        .collect();
    print!(
        "{}",
        table(
            &[
                "HOST",
                "STATE",
                "CHANGES",
                "SECURITY",
                "HELD",
                "REBOOT/NOTE"
            ],
            &rows
        )
    );
    if jobs.iter().any(|j| j.state != JobState::Succeeded) {
        println!("details: fleetctl jobs show <id>");
    }
}

fn print_patch_summary(s: &PatchSummary) {
    println!(
        "Patch:       mode={} dry_run={} via {}",
        s.mode.as_str(),
        s.dry_run,
        s.package_manager
    );
    if s.changes.is_empty() {
        println!("Changes:     none");
    } else {
        let label = if s.dry_run {
            "Planned changes:"
        } else {
            "Changes:"
        };
        println!("{label}");
        let rows: Vec<Vec<String>> = s
            .changes
            .iter()
            .map(|c| {
                vec![
                    format!("  {}", c.name),
                    format!("{:?}", c.action).to_lowercase(),
                    opt(c.from_version.as_deref()),
                    opt(c.to_version.as_deref()),
                    if c.security { "security" } else { "" }.into(),
                ]
            })
            .collect();
        print!(
            "{}",
            table(&["  PACKAGE", "ACTION", "FROM", "TO", ""], &rows)
        );
    }
    if !s.held_back.is_empty() {
        println!("Held back:   {}", s.held_back.join(", "));
    }
    if !s.not_upgraded.is_empty() {
        println!(
            "Not upgraded (phased, or needs `full`): {}",
            s.not_upgraded.join(", ")
        );
    }
    if s.reboot_required {
        println!(
            "Reboot:      REQUIRED{}",
            if s.reboot_required_packages.is_empty() {
                String::new()
            } else {
                format!(" (by {})", s.reboot_required_packages.join(", "))
            }
        );
    } else {
        println!("Reboot:      not required");
    }
}

fn emit<T: Serialize>(fmt: Format, v: &T, human: impl FnOnce(&T)) -> Result<()> {
    match fmt {
        Format::Json => println!("{}", serde_json::to_string_pretty(v)?),
        Format::Table => human(v),
    }
    Ok(())
}

fn confirm(prompt: &str) -> Result<bool> {
    use std::io::Write;
    print!("{prompt} [y/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

async fn hostnames(api: &Client) -> Result<HashMap<String, String>> {
    let hosts: Vec<HostView> = api.get("/hosts", &[]).await?;
    Ok(hosts.into_iter().map(|h| (h.id, h.hostname)).collect())
}

fn status(s: HostStatus) -> &'static str {
    match s {
        HostStatus::Online => "online",
        HostStatus::Offline => "OFFLINE",
    }
}

fn print_hosts(hosts: &[HostView]) {
    if hosts.is_empty() {
        println!("no hosts");
        return;
    }
    let rows: Vec<Vec<String>> = hosts
        .iter()
        .map(|h| {
            let m = &h.metrics;
            vec![
                h.hostname.clone(),
                h.id.chars().take(12).collect(),
                status(h.status).into(),
                h.facts.os.pretty_name.clone(),
                h.facts.kernel.clone(),
                format!("{:.2}", m.load1),
                pct(m.mem_used_pct()),
                m.get("disk_used_pct_max").map_or_else(|| "-".into(), pct),
                match (m.pending_updates, m.security_updates) {
                    (Some(p), Some(s)) => format!("{p} ({s} sec)"),
                    (p, _) => opt(p),
                },
                if m.reboot_required { "yes" } else { "no" }.into(),
                ago(h.last_seen),
            ]
        })
        .collect();
    print!(
        "{}",
        table(
            &[
                "HOSTNAME",
                "ID",
                "STATUS",
                "OS",
                "KERNEL",
                "LOAD1",
                "MEM",
                "DISK",
                "UPDATES",
                "REBOOT",
                "LAST SEEN",
            ],
            &rows
        )
    );
}

fn print_host(h: &HostView) {
    let f = &h.facts;
    let m = &h.metrics;
    println!("Hostname:      {}", h.hostname);
    println!("ID:            {}", h.id);
    println!(
        "Status:        {} (last seen {})",
        status(h.status),
        ago(h.last_seen)
    );
    println!(
        "First seen:    {}",
        h.first_seen.format("%Y-%m-%d %H:%M:%S UTC")
    );
    println!(
        "OS:            {} [{}; support: {:?}]",
        f.os.pretty_name,
        f.os.family,
        f.os.support_level()
    );
    println!("Kernel:        {} ({})", f.kernel, f.arch);
    println!("Agent:         {}", f.agent_version);
    println!(
        "Boot:          {} (up {})",
        opt(f.boot_time.map(|t| t.format("%Y-%m-%d %H:%M:%S UTC"))),
        duration(m.uptime_secs)
    );
    println!("Labels:");
    for (k, v) in &h.labels {
        println!("  {k}={v}");
    }
    println!(
        "Load:          {:.2} {:.2} {:.2} ({} CPUs)",
        m.load1, m.load5, m.load15, m.cpu_count
    );
    println!(
        "Memory:        {} of {} used ({})",
        bytes(m.mem_total_bytes.saturating_sub(m.mem_available_bytes)),
        bytes(m.mem_total_bytes),
        pct(m.mem_used_pct())
    );
    if m.swap_total_bytes > 0 {
        println!(
            "Swap:          {} of {} used ({})",
            bytes(m.swap_total_bytes.saturating_sub(m.swap_free_bytes)),
            bytes(m.swap_total_bytes),
            pct(m.swap_used_pct())
        );
    }
    println!(
        "Updates:       {} pending, {} security",
        opt(m.pending_updates),
        opt(m.security_updates)
    );
    println!(
        "Reboot needed: {}",
        if m.reboot_required { "yes" } else { "no" }
    );
    if !m.checks.is_empty() {
        println!("Checks:");
        let rows: Vec<Vec<String>> = m
            .checks
            .iter()
            .map(|c| {
                vec![
                    format!("  {}", c.name),
                    if c.status == CheckStatus::Ok {
                        c.status.to_string()
                    } else {
                        c.status.to_string().to_uppercase()
                    },
                    ago(c.checked_at),
                    c.output.chars().take(80).collect(),
                ]
            })
            .collect();
        print!(
            "{}",
            table(&["  NAME", "STATUS", "CHECKED", "OUTPUT"], &rows)
        );
    }
    if !m.disks.is_empty() {
        println!("Disks:");
        let rows: Vec<Vec<String>> = m
            .disks
            .iter()
            .map(|d| {
                vec![
                    format!("  {}", d.mount),
                    d.device.clone(),
                    d.fs_type.clone(),
                    bytes(d.total_bytes),
                    pct(d.used_pct()),
                ]
            })
            .collect();
        print!(
            "{}",
            table(&["  MOUNT", "DEVICE", "FS", "SIZE", "USED"], &rows)
        );
    }
}

fn print_jobs(jobs: &[Job], names: &HashMap<String, String>) {
    if jobs.is_empty() {
        println!("no jobs");
        return;
    }
    let rows: Vec<Vec<String>> = jobs
        .iter()
        .map(|j| {
            vec![
                j.id.to_string(),
                names
                    .get(&j.host_id)
                    .cloned()
                    .unwrap_or_else(|| j.host_id.clone()),
                j.spec.kind().into(),
                j.state.to_string(),
                ago(j.created_at),
                opt(j.finished_at.map(ago)),
            ]
        })
        .collect();
    print!(
        "{}",
        table(
            &["ID", "HOST", "KIND", "STATE", "CREATED", "FINISHED"],
            &rows
        )
    );
}

fn print_job(j: &Job) {
    println!("ID:          {}", j.id);
    println!("Host:        {}", j.host_id);
    println!("Kind:        {}", j.spec.kind());
    println!("State:       {}", j.state);
    println!("Timeout:     {}", duration(j.timeout_secs));
    if let Some(r) = j.rollout_id {
        println!(
            "Rollout:     {r} (batch {})",
            j.batch.map_or_else(|| "-".into(), |b| (b + 1).to_string())
        );
    }
    if let Some(t) = j.expires_at
        && matches!(j.state, JobState::Pending | JobState::Expired)
    {
        println!("Expires:     {}", t.format("%Y-%m-%d %H:%M:%S UTC"));
    }
    if let Some(b) = &j.boot_id_before {
        println!("Boot id:     {b} (before reboot)");
    }
    println!(
        "Created:     {}",
        j.created_at.format("%Y-%m-%d %H:%M:%S UTC")
    );
    println!(
        "Dispatched:  {}",
        opt(j.dispatched_at.map(|t| t.format("%Y-%m-%d %H:%M:%S UTC")))
    );
    println!(
        "Finished:    {}",
        opt(j.finished_at.map(|t| t.format("%Y-%m-%d %H:%M:%S UTC")))
    );
    if let Ok(spec) = serde_json::to_string(&j.spec) {
        println!("Spec:        {spec}");
    }
    if let Some(JobResultData::Patch(s)) = &j.result {
        print_patch_summary(s);
    }
    if let Some(out) = j.output.as_deref().filter(|o| !o.is_empty()) {
        println!("Output:\n{out}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(name: &str, body: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("fleetctl-{}-{name}", std::process::id()));
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn rules_files() {
        let toml_file = write(
            "rules.toml",
            r#"
            [[rules]]
            name = "disk-full"
            severity = "critical"
            for_secs = 300
            selector = { labels = { env = "prod" } }
            condition = { type = "metric", metric = "disk_used_pct_max", op = ">", threshold = 90 }

            [[rules]]
            name = "reboot-pending"
            condition = { type = "reboot_required" }
            "#,
        );
        let rules = read_rules(&toml_file).unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().all(|r| r.validate().is_ok()));

        // `rules show` prints TOML that `rules apply` reads back unchanged.
        let shown = toml::to_string(&RulesFile {
            rules: rules.clone(),
        })
        .unwrap();
        let again = read_rules(&write("again.toml", &shown)).unwrap();
        assert_eq!(again, rules);

        let one = write(
            "one.json",
            r#"{"name": "x", "condition": {"type": "host_down", "after_secs": 300}}"#,
        );
        assert_eq!(read_rules(&one).unwrap().len(), 1);
        let many = write(
            "many.json",
            r#"[{"name": "x", "condition": {"type": "reboot_required"}},
                {"name": "y", "condition": {"type": "reboot_required"}}]"#,
        );
        assert_eq!(read_rules(&many).unwrap().len(), 2);
        assert!(read_rules(&write("empty.toml", "rules = []")).is_err());
        assert!(
            read_rules(&write(
                "typo.toml",
                "[[rules]]\nname = \"x\"\nconditon = 1\n"
            ))
            .is_err()
        );
        for p in [toml_file, one, many] {
            std::fs::remove_file(p).ok();
        }
    }
}
