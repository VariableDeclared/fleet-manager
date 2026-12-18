//! Operating-system identification from `os-release(5)`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Broad OS family. Decides which package manager and patching strategy the agent uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    /// Debian and derivatives (Ubuntu): APT.
    Debian,
    /// RHEL and derivatives (Rocky, Alma, CentOS Stream, Fedora): DNF.
    RedHat,
    /// NixOS: declarative / immutable.
    Nixos,
    Unknown,
}

impl OsFamily {
    fn from_id(id: &str) -> Option<Self> {
        match id {
            "debian" | "ubuntu" => Some(Self::Debian),
            "rhel" | "fedora" | "centos" | "rocky" | "almalinux" => Some(Self::RedHat),
            "nixos" => Some(Self::Nixos),
            _ => None,
        }
    }

    /// Resolve the family from `ID` first, then fall back through `ID_LIKE` in order.
    pub fn detect(id: &str, id_like: &[String]) -> Self {
        std::iter::once(id)
            .chain(id_like.iter().map(String::as_str))
            .find_map(Self::from_id)
            .unwrap_or(Self::Unknown)
    }
}

impl fmt::Display for OsFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Debian => "debian",
            Self::RedHat => "redhat",
            Self::Nixos => "nixos",
            Self::Unknown => "unknown",
        })
    }
}

/// How well the fleet manager currently supports a given OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLevel {
    /// Tested and supported.
    Supported,
    /// Same family as a supported OS; likely to work but untested.
    BestEffort,
    /// Inventory and metrics only; patching and Kubernetes operations are refused.
    InventoryOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    /// `ID`, lower-cased (e.g. `ubuntu`, `rocky`, `nixos`).
    pub id: String,
    /// `ID_LIKE`, lower-cased and split on whitespace.
    #[serde(default)]
    pub id_like: Vec<String>,
    /// `VERSION_ID` (e.g. `24.04`, `9.4`).
    #[serde(default)]
    pub version_id: String,
    /// `VERSION_CODENAME` (e.g. `noble`), if present.
    #[serde(default)]
    pub version_codename: Option<String>,
    /// `PRETTY_NAME` (e.g. `Ubuntu 24.04.1 LTS`).
    #[serde(default)]
    pub pretty_name: String,
    pub family: OsFamily,
}

impl OsInfo {
    /// Parse the contents of an `os-release` file.
    ///
    /// Unknown keys are ignored; missing `ID` defaults to `linux` as specified by `os-release(5)`.
    pub fn parse(contents: &str) -> Self {
        let fields = parse_env_file(contents);
        let get = |k: &str| fields.get(k).cloned();

        let id = get("ID")
            .unwrap_or_else(|| "linux".to_owned())
            .to_lowercase();
        let id_like: Vec<String> = get("ID_LIKE")
            .map(|s| s.split_whitespace().map(str::to_lowercase).collect())
            .unwrap_or_default();
        let family = OsFamily::detect(&id, &id_like);
        let pretty_name = get("PRETTY_NAME")
            .or_else(|| get("NAME"))
            .unwrap_or_else(|| "Linux".to_owned());

        Self {
            id,
            id_like,
            version_id: get("VERSION_ID").unwrap_or_default(),
            version_codename: get("VERSION_CODENAME").filter(|s| !s.is_empty()),
            pretty_name,
            family,
        }
    }

    pub fn support_level(&self) -> SupportLevel {
        match (self.family, self.id.as_str()) {
            (OsFamily::Debian, "ubuntu") => SupportLevel::Supported,
            (OsFamily::Debian, _) => SupportLevel::BestEffort,
            _ => SupportLevel::InventoryOnly,
        }
    }
}

/// Parse a shell-style `KEY=value` file as used by `os-release(5)`.
fn parse_env_file(contents: &str) -> BTreeMap<String, String> {
    contents
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), unquote(v.trim())))
        .collect()
}

fn unquote(v: &str) -> String {
    let bytes = v.as_bytes();
    let quoted = bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[bytes.len() - 1] == bytes[0];
    if !quoted {
        return v.to_owned();
    }
    let inner = &v[1..v.len() - 1];
    if bytes[0] == b'\'' {
        return inner.to_owned();
    }
    // Double-quoted: honour the escapes os-release(5) permits.
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(e @ ('"' | '\\' | '$' | '`')) => out.push(e),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBUNTU_2404: &str = r#"PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.1 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
UBUNTU_CODENAME=noble
"#;

    const ROCKY_9: &str = r#"NAME="Rocky Linux"
VERSION="9.4 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.4"
PLATFORM_ID="platform:el9"
PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"
"#;

    const RHEL_9: &str = r#"NAME="Red Hat Enterprise Linux"
ID="rhel"
ID_LIKE="fedora"
VERSION_ID="9.4"
PRETTY_NAME="Red Hat Enterprise Linux 9.4 (Plow)"
"#;

    const NIXOS: &str = r#"ANSI_COLOR="1;34"
BUILD_ID="24.11.20241201.abcdef"
ID=nixos
NAME=NixOS
PRETTY_NAME="NixOS 24.11 (Vicuna)"
VERSION_CODENAME=vicuna
VERSION_ID="24.11"
"#;

    #[test]
    fn parses_ubuntu() {
        let os = OsInfo::parse(UBUNTU_2404);
        assert_eq!(os.id, "ubuntu");
        assert_eq!(os.id_like, vec!["debian"]);
        assert_eq!(os.version_id, "24.04");
        assert_eq!(os.version_codename.as_deref(), Some("noble"));
        assert_eq!(os.pretty_name, "Ubuntu 24.04.1 LTS");
        assert_eq!(os.family, OsFamily::Debian);
        assert_eq!(os.support_level(), SupportLevel::Supported);
    }

    #[test]
    fn parses_rocky_and_rhel() {
        let rocky = OsInfo::parse(ROCKY_9);
        assert_eq!(rocky.id, "rocky");
        assert_eq!(rocky.family, OsFamily::RedHat);
        assert_eq!(rocky.support_level(), SupportLevel::InventoryOnly);

        let rhel = OsInfo::parse(RHEL_9);
        assert_eq!(rhel.family, OsFamily::RedHat);
        assert_eq!(rhel.version_id, "9.4");
    }

    #[test]
    fn parses_nixos() {
        let os = OsInfo::parse(NIXOS);
        assert_eq!(os.family, OsFamily::Nixos);
        assert_eq!(os.version_id, "24.11");
    }

    #[test]
    fn family_falls_back_to_id_like() {
        let os = OsInfo::parse("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n");
        assert_eq!(os.family, OsFamily::Debian);
        assert_eq!(os.support_level(), SupportLevel::BestEffort);
    }

    #[test]
    fn missing_id_defaults_to_linux() {
        let os = OsInfo::parse("# empty\n\n");
        assert_eq!(os.id, "linux");
        assert_eq!(os.family, OsFamily::Unknown);
    }

    #[test]
    fn unquote_handles_escapes() {
        assert_eq!(unquote(r#""a \"b\" \$c""#), r#"a "b" $c"#);
        assert_eq!(unquote("'single $x'"), "single $x");
        assert_eq!(unquote("bare"), "bare");
        assert_eq!(unquote("\""), "\"");
    }
}
