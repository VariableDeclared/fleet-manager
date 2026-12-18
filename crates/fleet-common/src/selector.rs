//! Selecting a set of hosts by id, hostname or labels.

use crate::host::Labels;
use serde::{Deserialize, Serialize};

/// Selects hosts for an operation.
///
/// - `all: true` matches every host.
/// - Otherwise a host must match **every** non-empty criterion: it must appear in `hosts`
///   (by id or hostname) when `hosts` is given, and carry every label in `labels`.
/// - An empty selector matches nothing, so a missing argument can never target the whole fleet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSelector {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Labels::is_empty")]
    pub labels: Labels,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
}

impl HostSelector {
    pub fn is_empty(&self) -> bool {
        !self.all && self.hosts.is_empty() && self.labels.is_empty()
    }

    pub fn matches(&self, id: &str, hostname: &str, labels: &Labels) -> bool {
        if self.all {
            return true;
        }
        if self.is_empty() {
            return false;
        }
        let host_ok = self.hosts.is_empty() || self.hosts.iter().any(|h| h == id || h == hostname);
        let labels_ok = self
            .labels
            .iter()
            .all(|(k, v)| labels.get(k).is_some_and(|hv| hv == v));
        host_ok && labels_ok
    }
}

/// Parse a `key=value` label argument.
pub fn parse_label(s: &str) -> Result<(String, String), String> {
    let (k, v) = s
        .split_once('=')
        .ok_or_else(|| format!("invalid label '{s}': expected key=value"))?;
    let k = k.trim();
    if k.is_empty() {
        return Err(format!("invalid label '{s}': empty key"));
    }
    Ok((k.to_owned(), v.trim().to_owned()))
}

/// Parse a comma-separated list of `key=value` labels (e.g. `env=prod,role=web`).
pub fn parse_labels(s: &str) -> Result<Labels, String> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(parse_label)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> Labels {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn empty_selector_matches_nothing() {
        let sel = HostSelector::default();
        assert!(sel.is_empty());
        assert!(!sel.matches("id", "host", &Labels::new()));
    }

    #[test]
    fn all_matches_everything() {
        let sel = HostSelector {
            all: true,
            ..Default::default()
        };
        assert!(sel.matches("id", "host", &Labels::new()));
    }

    #[test]
    fn hosts_match_by_id_or_hostname() {
        let sel = HostSelector {
            hosts: vec!["web-1".into(), "abc123".into()],
            ..Default::default()
        };
        assert!(sel.matches("zzz", "web-1", &Labels::new()));
        assert!(sel.matches("abc123", "db-1", &Labels::new()));
        assert!(!sel.matches("zzz", "db-1", &Labels::new()));
    }

    #[test]
    fn labels_must_all_match_and_combine_with_hosts() {
        let sel = HostSelector {
            hosts: vec!["web-1".into()],
            labels: labels(&[("env", "prod")]),
            ..Default::default()
        };
        assert!(sel.matches("x", "web-1", &labels(&[("env", "prod"), ("role", "web")])));
        assert!(!sel.matches("x", "web-1", &labels(&[("env", "dev")])));
        assert!(!sel.matches("x", "web-2", &labels(&[("env", "prod")])));
    }

    #[test]
    fn label_parsing() {
        assert_eq!(
            parse_label("env=prod").unwrap(),
            ("env".into(), "prod".into())
        );
        assert_eq!(parse_label("k=").unwrap(), ("k".into(), String::new()));
        assert_eq!(parse_label("a=b=c").unwrap(), ("a".into(), "b=c".into()));
        assert!(parse_label("noequals").is_err());
        assert!(parse_label("=v").is_err());
        assert_eq!(
            parse_labels("env=prod, role=web,").unwrap(),
            labels(&[("env", "prod"), ("role", "web")])
        );
    }
}
