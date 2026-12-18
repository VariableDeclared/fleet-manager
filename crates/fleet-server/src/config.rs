//! Server configuration (`/etc/fleet-server/config.toml`).

use anyhow::{Context, Result, bail};
use fleet_common::alert::{AlertRule, Severity};
use fleet_common::check::validate_name;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/fleet-server/config.toml";
pub const ADMIN_TOKEN_ENV: &str = "FLEET_ADMIN_TOKEN";
pub const AGENT_TOKEN_ENV: &str = "FLEET_AGENT_TOKEN";
const MIN_TOKEN_LEN: usize = 16;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// SQLite database path, or `:memory:` for an ephemeral database.
    #[serde(default = "default_database")]
    pub database: String,
    /// Token for `fleetctl` / admin API. Overridden by `FLEET_ADMIN_TOKEN`.
    #[serde(default)]
    pub admin_token: Option<String>,
    /// Token agents present. Overridden by `FLEET_AGENT_TOKEN`.
    #[serde(default)]
    pub agent_token: Option<String>,
    /// Heartbeat interval the server asks agents to use.
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    /// A host is shown as offline once it has not sent a heartbeat for this long.
    #[serde(default = "default_offline_after")]
    pub offline_after_secs: u64,
    #[serde(default)]
    pub alerting: AlertingConfig,
}

/// `[alerting]`: rule evaluation, notification and the rules defined in this file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertingConfig {
    #[serde(default = "default_eval_interval")]
    pub evaluation_interval_secs: u64,
    /// Repeat notifications for alerts that are still firing this often. 0 disables repeats.
    #[serde(default = "default_renotify")]
    pub renotify_secs: u64,
    /// Keep resolved alerts and finished deliveries this long.
    #[serde(default = "default_history_days")]
    pub history_days: u32,
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
    /// Rules managed in this file. They cannot be changed through the API.
    #[serde(default)]
    pub rules: Vec<AlertRule>,
}

impl Default for AlertingConfig {
    fn default() -> Self {
        Self {
            evaluation_interval_secs: default_eval_interval(),
            renotify_secs: default_renotify(),
            history_days: default_history_days(),
            webhooks: Vec::new(),
            rules: Vec::new(),
        }
    }
}

fn default_eval_interval() -> u64 {
    30
}
fn default_renotify() -> u64 {
    4 * 3600
}
fn default_history_days() -> u32 {
    30
}
fn default_webhook_timeout() -> u64 {
    10
}
fn default_min_severity() -> Severity {
    Severity::Info
}
fn yes() -> bool {
    true
}

/// `[[alerting.webhooks]]`: a generic JSON webhook receiver.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub name: String,
    pub url: String,
    /// HMAC-SHA256 signing secret. Prefer `secret_env`.
    #[serde(default)]
    pub secret: Option<String>,
    /// Read the signing secret from this environment variable.
    #[serde(default)]
    pub secret_env: Option<String>,
    /// Extra request headers, e.g. for a receiver that wants a static token.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Only alerts of this severity or higher are sent.
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    /// Also send a notification when an alert resolves.
    #[serde(default = "yes")]
    pub send_resolved: bool,
    #[serde(default = "default_webhook_timeout")]
    pub timeout_secs: u64,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}
fn default_database() -> String {
    "/var/lib/fleet-server/fleet.db".into()
}
fn default_poll_interval() -> u64 {
    30
}
fn default_offline_after() -> u64 {
    120
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            database: default_database(),
            admin_token: None,
            agent_token: None,
            poll_interval_secs: default_poll_interval(),
            offline_after_secs: default_offline_after(),
            alerting: AlertingConfig::default(),
        }
    }
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading server config {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("invalid server config {}", path.display()))
    }
}

/// Validated runtime settings derived from [`ServerConfig`] and the environment.
#[derive(Debug, Clone)]
pub struct Settings {
    pub admin_token: String,
    pub agent_token: String,
    pub poll_interval_secs: u64,
    pub offline_after: Duration,
    pub alerting: AlertSettings,
}

/// Validated alerting settings.
#[derive(Debug, Clone)]
pub struct AlertSettings {
    pub evaluation_interval: Duration,
    /// `None`: never repeat.
    pub renotify: Option<Duration>,
    pub history: Duration,
    pub webhooks: Vec<Webhook>,
    pub rules: Vec<AlertRule>,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self::from_config(&AlertingConfig::default()).expect("defaults are valid")
    }
}

#[derive(Debug, Clone)]
pub struct Webhook {
    pub name: String,
    pub url: reqwest::Url,
    pub secret: Option<String>,
    pub headers: reqwest::header::HeaderMap,
    pub min_severity: Severity,
    pub send_resolved: bool,
    pub timeout: Duration,
}

impl Webhook {
    /// Scheme, host and port: enough to recognise the target without revealing paths or tokens.
    pub fn target(&self) -> String {
        let host = self.url.host_str().unwrap_or("?");
        match self.url.port() {
            Some(p) => format!("{}://{host}:{p}", self.url.scheme()),
            None => format!("{}://{host}", self.url.scheme()),
        }
    }
}

impl AlertSettings {
    pub fn from_config(cfg: &AlertingConfig) -> Result<Self> {
        if !(5..=3600).contains(&cfg.evaluation_interval_secs) {
            bail!("alerting.evaluation_interval_secs must be between 5 and 3600");
        }
        if cfg.history_days == 0 {
            bail!("alerting.history_days must be at least 1");
        }
        let mut names = BTreeSet::new();
        let mut webhooks = Vec::new();
        for w in &cfg.webhooks {
            validate_name("webhook", &w.name).map_err(anyhow::Error::msg)?;
            if !names.insert(w.name.as_str()) {
                bail!("webhook '{}' is defined twice", w.name);
            }
            webhooks.push(Webhook::from_config(w)?);
        }
        let mut rule_names = BTreeSet::new();
        for r in &cfg.rules {
            r.validate().map_err(anyhow::Error::msg)?;
            if !rule_names.insert(r.name.as_str()) {
                bail!("rule '{}' is defined twice", r.name);
            }
        }
        Ok(Self {
            evaluation_interval: Duration::from_secs(cfg.evaluation_interval_secs),
            renotify: (cfg.renotify_secs > 0).then(|| Duration::from_secs(cfg.renotify_secs)),
            history: Duration::from_secs(u64::from(cfg.history_days) * 86_400),
            webhooks,
            rules: cfg.rules.clone(),
        })
    }
}

impl Webhook {
    fn from_config(w: &WebhookConfig) -> Result<Self> {
        let ctx = || format!("webhook '{}'", w.name);
        let url = reqwest::Url::parse(&w.url).with_context(ctx)?;
        if !matches!(url.scheme(), "http" | "https") {
            bail!("webhook '{}': url must be http or https", w.name);
        }
        let secret = match (&w.secret, &w.secret_env) {
            (Some(_), Some(_)) => bail!("webhook '{}': set secret or secret_env, not both", w.name),
            (Some(s), None) => Some(s.clone()),
            (None, Some(var)) => Some(
                std::env::var(var)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .with_context(|| format!("webhook '{}': ${var} is not set", w.name))?,
            ),
            (None, None) => None,
        };
        if secret.as_deref().is_some_and(|s| s.len() < 16) {
            bail!(
                "webhook '{}': secret must be at least 16 characters",
                w.name
            );
        }
        let mut headers = reqwest::header::HeaderMap::new();
        for (k, v) in &w.headers {
            let name = reqwest::header::HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("{}: header name '{k}'", ctx()))?;
            let mut value = reqwest::header::HeaderValue::from_str(v)
                .with_context(|| format!("{}: header '{k}'", ctx()))?;
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        if !(1..=60).contains(&w.timeout_secs) {
            bail!(
                "webhook '{}': timeout_secs must be between 1 and 60",
                w.name
            );
        }
        Ok(Self {
            name: w.name.clone(),
            url,
            secret,
            headers,
            min_severity: w.min_severity,
            send_resolved: w.send_resolved,
            timeout: Duration::from_secs(w.timeout_secs),
        })
    }
}

impl Settings {
    pub fn from_config(cfg: &ServerConfig) -> Result<Self> {
        let admin_token =
            resolve_token("admin_token", cfg.admin_token.as_deref(), ADMIN_TOKEN_ENV)?;
        let agent_token =
            resolve_token("agent_token", cfg.agent_token.as_deref(), AGENT_TOKEN_ENV)?;
        if admin_token == agent_token {
            bail!("admin_token and agent_token must be different");
        }
        if !(5..=3600).contains(&cfg.poll_interval_secs) {
            bail!("poll_interval_secs must be between 5 and 3600");
        }
        if cfg.offline_after_secs <= cfg.poll_interval_secs {
            bail!("offline_after_secs must be greater than poll_interval_secs");
        }
        Ok(Self {
            admin_token,
            agent_token,
            poll_interval_secs: cfg.poll_interval_secs,
            offline_after: Duration::from_secs(cfg.offline_after_secs),
            alerting: AlertSettings::from_config(&cfg.alerting)?,
        })
    }
}

fn resolve_token(name: &str, configured: Option<&str>, env: &str) -> Result<String> {
    let token = std::env::var(env)
        .ok()
        .or_else(|| configured.map(str::to_owned))
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .with_context(|| format!("{name} is not set (config file or {env})"))?;
    if token.len() < MIN_TOKEN_LEN {
        bail!("{name} must be at least {MIN_TOKEN_LEN} characters");
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_defaults() {
        let cfg: ServerConfig = toml::from_str(
            r#"
            listen = "127.0.0.1:9000"
            database = ":memory:"
            admin_token = "admin-token-0123456789"
            agent_token = "agent-token-0123456789"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.listen.port(), 9000);
        assert_eq!(cfg.poll_interval_secs, 30);
        assert_eq!(cfg.offline_after_secs, 120);
    }

    #[test]
    fn example_config_is_valid() {
        let cfg: ServerConfig =
            toml::from_str(include_str!("../../../deploy/server.example.toml")).unwrap();
        let a = AlertSettings::from_config(&cfg.alerting).unwrap();
        assert!(a.rules.len() >= 3);
        let lab: AlertingConfig = toml::from_str(
            include_str!("../../../lab/vm-lab-alerting.toml")
                .replace("[alerting]", "")
                .replace("[[alerting.", "[[")
                .as_str(),
        )
        .unwrap();
        AlertSettings::from_config(&lab).unwrap();
    }

    #[test]
    fn alerting_config() {
        let cfg: ServerConfig = toml::from_str(
            r#"
            [alerting]
            renotify_secs = 0

            [[alerting.webhooks]]
            name = "ops"
            url = "https://hooks.example.com/fleet?token=abc"
            secret = "0123456789abcdef"
            headers = { "X-Team" = "infra" }
            min_severity = "warning"

            [[alerting.rules]]
            name = "host-down"
            severity = "critical"
            condition = { type = "host_down", after_secs = 300 }

            [[alerting.rules]]
            name = "disk-full"
            for_secs = 300
            selector = { labels = { env = "prod" } }
            condition = { type = "metric", metric = "disk_used_pct_max", op = ">", threshold = 90 }
            "#,
        )
        .unwrap();
        let a = AlertSettings::from_config(&cfg.alerting).unwrap();
        assert_eq!(a.renotify, None);
        assert_eq!(a.rules.len(), 2);
        assert_eq!(a.webhooks[0].target(), "https://hooks.example.com");
        assert_eq!(a.webhooks[0].min_severity, Severity::Warning);
        assert!(a.webhooks[0].send_resolved);

        let bad = |toml_src: &str| {
            let cfg: ServerConfig = toml::from_str(toml_src).unwrap();
            AlertSettings::from_config(&cfg.alerting).is_err()
        };
        assert!(bad(
            "[[alerting.webhooks]]\nname = \"x\"\nurl = \"ftp://x\"\n"
        ));
        assert!(bad(
            "[[alerting.webhooks]]\nname = \"x\"\nurl = \"https://x\"\nsecret = \"short\"\n"
        ));
        assert!(bad(
            "[[alerting.webhooks]]\nname = \"x\"\nurl = \"https://x\"\nsecret_env = \"FLEET_TEST_UNSET_VAR_XYZ\"\n"
        ));
        assert!(bad(
            "[[alerting.rules]]\nname = \"x\"\ncondition = { type = \"metric\", metric = \"nope\", op = \">\", threshold = 1 }\n"
        ));
        assert!(bad(
            "[[alerting.rules]]\nname = \"x\"\ncondition = { type = \"reboot_required\" }\n\
             [[alerting.rules]]\nname = \"x\"\ncondition = { type = \"reboot_required\" }\n"
        ));
    }

    #[test]
    fn settings_validation() {
        // Skip if the environment overrides the tokens, which would make the test meaningless.
        if std::env::var(ADMIN_TOKEN_ENV).is_ok() || std::env::var(AGENT_TOKEN_ENV).is_ok() {
            return;
        }
        let ok = ServerConfig {
            admin_token: Some("admin-token-0123456789".into()),
            agent_token: Some("agent-token-0123456789".into()),
            ..Default::default()
        };
        assert!(Settings::from_config(&ok).is_ok());

        let same = ServerConfig {
            agent_token: ok.admin_token.clone(),
            ..ok.clone()
        };
        assert!(Settings::from_config(&same).is_err());

        let short = ServerConfig {
            admin_token: Some("short".into()),
            ..ok.clone()
        };
        assert!(Settings::from_config(&short).is_err());

        let missing = ServerConfig {
            agent_token: None,
            ..ok.clone()
        };
        assert!(Settings::from_config(&missing).is_err());

        let bad_offline = ServerConfig {
            offline_after_secs: 10,
            ..ok
        };
        assert!(Settings::from_config(&bad_offline).is_err());
    }
}
