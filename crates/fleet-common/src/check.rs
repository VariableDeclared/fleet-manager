//! Custom checks: commands defined in the agent's config, run on an interval, and reported
//! with Nagios plugin semantics (exit 0 OK, 1 WARNING, 2 CRITICAL, anything else UNKNOWN).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// A check's result status, ordered from best to worst: `ok < warning < unknown < critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warning,
    Unknown,
    Critical,
}

impl CheckStatus {
    pub const ALL: [CheckStatus; 4] = [Self::Ok, Self::Warning, Self::Unknown, Self::Critical];

    /// Map a plugin's exit code. `None` (killed by a signal) is unknown.
    pub fn from_exit_code(code: Option<i32>) -> Self {
        match code {
            Some(0) => Self::Ok,
            Some(1) => Self::Warning,
            Some(2) => Self::Critical,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Unknown => "unknown",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CheckStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|st| st.as_str() == s)
            .ok_or_else(|| format!("unknown check status '{s}'"))
    }
}

/// The latest result of one check, sent in every heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub status: CheckStatus,
    /// The plugin's first output line, without performance data (the part after `|`).
    #[serde(default)]
    pub output: String,
    pub checked_at: DateTime<Utc>,
    #[serde(default)]
    pub duration_ms: u64,
}

/// Longest check output kept, in bytes.
pub const MAX_CHECK_OUTPUT: usize = 512;

/// Turn raw plugin stdout into the summary line we keep.
pub fn summarize_output(stdout: &str) -> String {
    let first = stdout.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let text = first.split('|').next().unwrap_or("").trim();
    let mut end = text.len().min(MAX_CHECK_OUTPUT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Check and alert rule names: 1-64 characters of `[a-z0-9_.-]`, starting with a letter or digit.
pub fn validate_name(kind: &str, name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid {kind} name '{name}': use 1-64 characters of a-z, 0-9, '_', '.', '-'"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_and_ordering() {
        assert_eq!(CheckStatus::from_exit_code(Some(0)), CheckStatus::Ok);
        assert_eq!(CheckStatus::from_exit_code(Some(1)), CheckStatus::Warning);
        assert_eq!(CheckStatus::from_exit_code(Some(2)), CheckStatus::Critical);
        assert_eq!(CheckStatus::from_exit_code(Some(3)), CheckStatus::Unknown);
        assert_eq!(CheckStatus::from_exit_code(None), CheckStatus::Unknown);
        assert!(CheckStatus::Ok < CheckStatus::Warning);
        assert!(CheckStatus::Warning < CheckStatus::Unknown);
        assert!(CheckStatus::Unknown < CheckStatus::Critical);
        for s in CheckStatus::ALL {
            assert_eq!(s.as_str().parse::<CheckStatus>().unwrap(), s);
        }
    }

    #[test]
    fn output_summary() {
        assert_eq!(
            summarize_output("\nHTTP OK: 200 in 0.1s | time=0.1s;;\nmore\n"),
            "HTTP OK: 200 in 0.1s"
        );
        assert_eq!(summarize_output(""), "");
        let long = "é".repeat(400);
        assert!(summarize_output(&long).len() <= MAX_CHECK_OUTPUT);
    }

    #[test]
    fn names() {
        assert!(validate_name("check", "nginx").is_ok());
        assert!(validate_name("check", "disk.root-full_2").is_ok());
        assert!(validate_name("check", "").is_err());
        assert!(validate_name("check", "-x").is_err());
        assert!(validate_name("check", "Upper").is_err());
        assert!(validate_name("check", "a b").is_err());
        assert!(validate_name("check", &"a".repeat(65)).is_err());
    }
}
