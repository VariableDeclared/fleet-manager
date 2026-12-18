//! Agent configuration (`/etc/fleet-agent/config.toml`).

use anyhow::{Context, Result, bail};
use fleet_common::check::validate_name;
use fleet_common::host::Labels;
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/fleet-agent/config.toml";
pub const TOKEN_ENV: &str = "FLEET_AGENT_TOKEN";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Base URL of the control plane, e.g. `https://fleet.example.com`.
    pub server_url: String,
    /// Agent enrollment token. Prefer `token_file` or the `FLEET_AGENT_TOKEN` env var.
    #[serde(default)]
    pub token: Option<String>,
    /// File containing the agent token (e.g. a systemd credential).
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// User-defined labels used to select this host (e.g. `env = "prod"`).
    #[serde(default)]
    pub labels: Labels,
    /// Heartbeat interval before the server tells the agent otherwise.
    #[serde(default = "default_interval")]
    pub heartbeat_interval_secs: u64,
    /// How often to recount pending package updates for heartbeat metrics.
    #[serde(default = "default_update_check_interval")]
    pub update_check_interval_secs: u64,
    /// Extra PEM CA certificate to trust for the server (private PKI).
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,
    /// Log mutating commands instead of running them.
    #[serde(default)]
    pub dry_run: bool,
    /// Override the host id (defaults to `/etc/machine-id`).
    #[serde(default)]
    pub host_id: Option<String>,
    /// Custom checks, run on this host and reported in every heartbeat.
    #[serde(default)]
    pub checks: Vec<CheckConfig>,
}

/// A custom check: a command with Nagios plugin semantics (exit 0 OK, 1 WARNING, 2 CRITICAL,
/// anything else UNKNOWN). Checks run as the agent's user (root), so they are defined only here,
/// in the host's own config, and never sent by the server.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckConfig {
    pub name: String,
    /// Program and arguments, run without a shell. The program must be an absolute path.
    /// For shell features, use `["/bin/sh", "-c", "..."]`.
    pub command: Vec<String>,
    #[serde(default = "default_check_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_check_timeout")]
    pub timeout_secs: u64,
}

fn default_check_interval() -> u64 {
    60
}

fn default_check_timeout() -> u64 {
    10
}

fn default_interval() -> u64 {
    30
}

fn default_update_check_interval() -> u64 {
    3600
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading agent config {}", path.display()))?;
        let cfg = Self::parse(&raw).with_context(|| format!("in {}", path.display()))?;
        Ok(cfg)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(raw).context("invalid agent config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let url = self.server_url.trim();
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            bail!("server_url must start with https:// or http://");
        }
        if url.starts_with("http://") && !is_loopback_url(url) {
            tracing::warn!(
                "server_url uses plain http; the agent token is sent unencrypted. Use https in production"
            );
        }
        if !(5..=3600).contains(&self.heartbeat_interval_secs) {
            bail!("heartbeat_interval_secs must be between 5 and 3600");
        }
        if !(60..=86_400).contains(&self.update_check_interval_secs) {
            bail!("update_check_interval_secs must be between 60 and 86400");
        }
        let mut names = std::collections::BTreeSet::new();
        for c in &self.checks {
            validate_name("check", &c.name).map_err(anyhow::Error::msg)?;
            if !names.insert(c.name.as_str()) {
                bail!("check '{}' is defined twice", c.name);
            }
            match c.command.first() {
                Some(p) if p.starts_with('/') => {}
                _ => bail!(
                    "check '{}': command must start with an absolute program path",
                    c.name
                ),
            }
            if !(10..=86_400).contains(&c.interval_secs) {
                bail!(
                    "check '{}': interval_secs must be between 10 and 86400",
                    c.name
                );
            }
            if !(1..=c.interval_secs).contains(&c.timeout_secs) {
                bail!(
                    "check '{}': timeout_secs must be between 1 and interval_secs",
                    c.name
                );
            }
        }
        Ok(())
    }

    /// Resolve the token: `FLEET_AGENT_TOKEN` env var, then `token`, then `token_file`.
    pub fn resolve_token(&self) -> Result<String> {
        if let Ok(t) = std::env::var(TOKEN_ENV)
            && !t.trim().is_empty()
        {
            return Ok(t.trim().to_owned());
        }
        if let Some(t) = self
            .token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            return Ok(t.to_owned());
        }
        if let Some(path) = &self.token_file {
            let t = std::fs::read_to_string(path)
                .with_context(|| format!("reading token_file {}", path.display()))?;
            let t = t.trim();
            if !t.is_empty() {
                return Ok(t.to_owned());
            }
        }
        bail!("no agent token configured: set `token`, `token_file` or {TOKEN_ENV}")
    }
}

fn is_loopback_url(url: &str) -> bool {
    let rest = url.trim_start_matches("http://");
    if rest.starts_with("[::1]") {
        return true;
    }
    let host = rest.split(['/', ':']).next().unwrap_or("");
    matches!(host, "localhost" | "127.0.0.1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let cfg = AgentConfig::parse(
            r#"
            server_url = "https://fleet.example.com"
            token = "secret"
            heartbeat_interval_secs = 15
            dry_run = true
            [labels]
            env = "prod"
            role = "web"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.server_url, "https://fleet.example.com");
        assert_eq!(cfg.heartbeat_interval_secs, 15);
        assert!(cfg.dry_run);
        assert_eq!(cfg.labels["role"], "web");
        assert_eq!(cfg.token.as_deref(), Some("secret"));
    }

    #[test]
    fn defaults_and_validation() {
        let cfg = AgentConfig::parse(r#"server_url = "http://127.0.0.1:8080""#).unwrap();
        assert_eq!(cfg.heartbeat_interval_secs, 30);
        assert!(!cfg.dry_run);

        assert!(AgentConfig::parse(r#"server_url = "fleet.example.com""#).is_err());
        assert!(
            AgentConfig::parse("server_url = \"https://x\"\nheartbeat_interval_secs = 1").is_err()
        );
        assert!(AgentConfig::parse("server_url = \"https://x\"\nbogus = 1").is_err());
    }

    #[test]
    fn example_config_is_valid() {
        let raw = include_str!("../../../deploy/agent.example.toml");
        AgentConfig::parse(raw).unwrap();
        // The commented-out checks are valid too.
        let uncommented: String = raw
            .lines()
            .map(|l| {
                l.strip_prefix("# ")
                    .filter(|r| r.starts_with("[[checks]]") || r.contains(" = "))
                    .unwrap_or(l)
            })
            .map(|l| format!("{l}\n"))
            .collect();
        let cfg =
            AgentConfig::parse(&uncommented.replace("token_file = \"/etc/fleet-agent/token\"", ""))
                .unwrap();
        assert_eq!(cfg.checks.len(), 2);
    }

    #[test]
    fn checks() {
        let cfg = AgentConfig::parse(
            r#"
            server_url = "https://x"
            [[checks]]
            name = "nginx"
            command = ["/usr/lib/nagios/plugins/check_http", "-H", "localhost"]
            [[checks]]
            name = "backup-age"
            command = ["/bin/sh", "-c", "test -n \"$(find /backup -mmin -1500)\""]
            interval_secs = 300
            timeout_secs = 30
            "#,
        )
        .unwrap();
        assert_eq!(cfg.checks.len(), 2);
        assert_eq!(cfg.checks[0].interval_secs, 60);
        assert_eq!(cfg.checks[0].timeout_secs, 10);

        let bad = |body: &str| {
            AgentConfig::parse(&format!("server_url = \"https://x\"\n[[checks]]\n{body}")).is_err()
        };
        assert!(
            bad("name = \"x\"\ncommand = [\"check_http\"]"),
            "relative path"
        );
        assert!(bad("name = \"x\"\ncommand = []"), "empty command");
        assert!(bad("name = \"Bad\"\ncommand = [\"/bin/true\"]"), "bad name");
        assert!(
            bad("name = \"x\"\ncommand = [\"/bin/true\"]\ninterval_secs = 20\ntimeout_secs = 30"),
            "timeout > interval"
        );
        assert!(
            AgentConfig::parse(
                "server_url = \"https://x\"\n[[checks]]\nname = \"x\"\ncommand = [\"/bin/true\"]\n\
                 [[checks]]\nname = \"x\"\ncommand = [\"/bin/true\"]\n"
            )
            .is_err(),
            "duplicate"
        );
    }

    #[test]
    fn token_from_file() {
        let path = std::env::temp_dir().join(format!("fleet-token-{}", std::process::id()));
        std::fs::write(&path, "  file-token\n").unwrap();
        let cfg = AgentConfig {
            token: None,
            token_file: Some(path.clone()),
            ..AgentConfig::parse(r#"server_url = "https://x""#).unwrap()
        };
        // Only meaningful when the env override is not set in the test environment.
        if std::env::var(TOKEN_ENV).is_err() {
            assert_eq!(cfg.resolve_token().unwrap(), "file-token");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_url("http://localhost:8080"));
        assert!(is_loopback_url("http://127.0.0.1/x"));
        assert!(is_loopback_url("http://[::1]:8080"));
        assert!(!is_loopback_url("http://fleet.example.com"));
    }
}
