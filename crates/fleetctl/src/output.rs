//! Human-friendly formatting helpers.

use chrono::{DateTime, Utc};
use std::fmt::Write as _;
use std::time::Duration;

/// Render rows as a left-aligned table with two-space column gaps.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    let mut line = |cells: &mut dyn Iterator<Item = &str>| {
        let mut l = String::new();
        for (i, (cell, w)) in cells.zip(&widths).enumerate() {
            if i + 1 == widths.len() {
                l.push_str(cell);
            } else {
                let _ = write!(l, "{cell:<w$}  ");
            }
        }
        out.push_str(l.trim_end());
        out.push('\n');
    };
    line(&mut headers.iter().copied());
    for row in rows {
        line(&mut row.iter().map(String::as_str));
    }
    out
}

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

/// `3m ago`, `2h ago`, `5d ago`: coarse, for tables.
pub fn ago(t: DateTime<Utc>) -> String {
    let secs = Utc::now().signed_duration_since(t).num_seconds().max(0);
    let s = match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86_400 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    };
    format!("{s} ago")
}

pub fn duration(secs: u64) -> String {
    humantime::format_duration(Duration::from_secs(secs)).to_string()
}

pub fn pct(v: f64) -> String {
    format!("{v:.0}%")
}

pub fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_aligns_columns() {
        let t = table(
            &["NAME", "STATE"],
            &[
                vec!["web-1".into(), "online".into()],
                vec!["database-01".into(), "offline".into()],
            ],
        );
        assert_eq!(
            t,
            "NAME         STATE\nweb-1        online\ndatabase-01  offline\n"
        );
    }

    #[test]
    fn byte_units() {
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(16 * 1024 * 1024 * 1024), "16.0 GiB");
    }

    #[test]
    fn ago_buckets() {
        let now = Utc::now();
        assert_eq!(ago(now - chrono::Duration::seconds(5)), "5s ago");
        assert_eq!(ago(now - chrono::Duration::seconds(125)), "2m ago");
        assert_eq!(ago(now - chrono::Duration::hours(3)), "3h ago");
        assert_eq!(ago(now - chrono::Duration::days(2)), "2d ago");
    }
}
