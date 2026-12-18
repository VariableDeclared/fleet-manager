//! Low-level system probes: parsers for `/proc` files plus thin libc wrappers.
//!
//! Parsers take file contents as `&str` so they can be unit-tested on any platform.

// `uname(2)` and `statvfs(3)` have no safe std equivalent; the unsafe is confined to this module.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString};

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

/// Parse `/proc/loadavg`: `0.52 0.58 0.59 1/389 12345`.
pub fn parse_loadavg(s: &str) -> Option<LoadAvg> {
    let mut it = s.split_whitespace().map(str::parse::<f64>);
    Some(LoadAvg {
        one: it.next()?.ok()?,
        five: it.next()?.ok()?,
        fifteen: it.next()?.ok()?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemInfo {
    pub total: u64,
    pub available: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

/// Parse `/proc/meminfo`. Values are converted from kB to bytes.
///
/// Kernels older than 3.14 lack `MemAvailable`; fall back to `MemFree + Buffers + Cached`.
pub fn parse_meminfo(s: &str) -> MemInfo {
    let field = |name: &str| -> Option<u64> {
        s.lines().find_map(|l| {
            let rest = l.strip_prefix(name)?.strip_prefix(':')?;
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            Some(kb * 1024)
        })
    };
    let available = field("MemAvailable").unwrap_or_else(|| {
        field("MemFree").unwrap_or(0) + field("Buffers").unwrap_or(0) + field("Cached").unwrap_or(0)
    });
    MemInfo {
        total: field("MemTotal").unwrap_or(0),
        available,
        swap_total: field("SwapTotal").unwrap_or(0),
        swap_free: field("SwapFree").unwrap_or(0),
    }
}

/// Parse `/proc/uptime` (`12345.67 54321.00`) into whole seconds.
pub fn parse_uptime(s: &str) -> Option<u64> {
    let secs: f64 = s.split_whitespace().next()?.parse().ok()?;
    (secs.is_finite() && secs >= 0.0).then_some(secs as u64)
}

/// Extract the boot time (`btime`, seconds since the epoch) from `/proc/stat`.
pub fn parse_btime(stat: &str) -> Option<i64> {
    stat.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
}

/// Filesystems worth reporting disk usage for. Pseudo filesystems, squashfs (snaps), overlays
/// and network filesystems are excluded. Network filesystems are left out because `statvfs`
/// can hang on an unresponsive server.
const REAL_FILESYSTEMS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "bcachefs", "f2fs", "jfs", "reiserfs", "vfat",
    "exfat", "ntfs", "ntfs3",
];

/// Parse `/proc/mounts`, keeping only real local filesystems and the first mount of each device
/// (btrfs subvolumes and bind mounts would otherwise be reported several times).
pub fn parse_mounts(s: &str) -> Vec<Mount> {
    let mut seen = std::collections::HashSet::new();
    s.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let device = unescape_mount_field(f.next()?);
            let mount_point = unescape_mount_field(f.next()?);
            let fs_type = f.next()?.to_owned();
            Some(Mount {
                device,
                mount_point,
                fs_type,
            })
        })
        .filter(|m| REAL_FILESYSTEMS.contains(&m.fs_type.as_str()))
        .filter(|m| seen.insert(m.device.clone()))
        .collect()
}

/// `/proc/mounts` escapes space, tab, newline and backslash as 3-digit octal (`\040`).
fn unescape_mount_field(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..=i + 3]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uname {
    pub nodename: String,
    pub release: String,
    pub machine: String,
}

pub fn uname() -> std::io::Result<Uname> {
    // SAFETY: `utsname` is plain old data; zeroed is a valid initial value and `uname` fills it.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `u` is a valid, writable `utsname`.
    if unsafe { libc::uname(&mut u) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let field = |f: &[libc::c_char]| {
        // SAFETY: the kernel NUL-terminates every utsname field within its fixed-size buffer.
        unsafe { CStr::from_ptr(f.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    Ok(Uname {
        nodename: field(&u.nodename),
        release: field(&u.release),
        machine: field(&u.machine),
    })
}

/// Total and available (to unprivileged users) bytes for the filesystem containing `path`.
pub fn statvfs(path: &str) -> std::io::Result<(u64, u64)> {
    let c = CString::new(path).map_err(std::io::Error::other)?;
    // SAFETY: `statvfs` is plain old data; zeroed is a valid initial value.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated string and `s` is a valid, writable `statvfs`.
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Field widths differ between platforms (u32 on macOS, u64 on 64-bit Linux).
    #[allow(clippy::useless_conversion)]
    let frsize = u64::from(s.f_frsize);
    #[allow(clippy::useless_conversion)]
    let (blocks, bavail) = (u64::from(s.f_blocks), u64::from(s.f_bavail));
    Ok((blocks * frsize, bavail * frsize))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loadavg() {
        let l = parse_loadavg("0.52 0.58 1.59 1/389 12345\n").unwrap();
        assert_eq!(
            l,
            LoadAvg {
                one: 0.52,
                five: 0.58,
                fifteen: 1.59
            }
        );
        assert!(parse_loadavg("garbage").is_none());
    }

    #[test]
    fn meminfo() {
        let m = parse_meminfo(
            "MemTotal:       16303340 kB\nMemFree:          600000 kB\nMemAvailable:   8000000 kB\n\
             Buffers:          100000 kB\nCached:          2000000 kB\nSwapTotal:       2097148 kB\n\
             SwapFree:        2097000 kB\n",
        );
        assert_eq!(m.total, 16_303_340 * 1024);
        assert_eq!(m.available, 8_000_000 * 1024);
        assert_eq!(m.swap_total, 2_097_148 * 1024);
        assert_eq!(m.swap_free, 2_097_000 * 1024);
    }

    #[test]
    fn meminfo_without_memavailable() {
        let m =
            parse_meminfo("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 10 kB\nCached: 200 kB\n");
        assert_eq!(m.available, 310 * 1024);
    }

    #[test]
    fn uptime_and_btime() {
        assert_eq!(parse_uptime("350735.47 234388.90\n"), Some(350_735));
        assert_eq!(parse_uptime("x"), None);
        assert_eq!(
            parse_btime("cpu  1 2 3\nintr 5\nbtime 1733839380\nprocesses 9\n"),
            Some(1_733_839_380)
        );
    }

    #[test]
    fn mounts_filter_and_dedupe() {
        let mounts = parse_mounts(
            "sysfs /sys sysfs rw 0 0\n\
             proc /proc proc rw 0 0\n\
             /dev/sda2 / ext4 rw,relatime 0 0\n\
             /dev/loop3 /snap/core22/1380 squashfs ro 0 0\n\
             /dev/sda1 /boot/efi vfat rw 0 0\n\
             /dev/sda3 /data\\040disk xfs rw 0 0\n\
             /dev/sda2 /var/lib/docker ext4 rw 0 0\n\
             server:/export /mnt/nfs nfs4 rw 0 0\n\
             tmpfs /run tmpfs rw 0 0\n",
        );
        let points: Vec<_> = mounts.iter().map(|m| m.mount_point.as_str()).collect();
        assert_eq!(points, vec!["/", "/boot/efi", "/data disk"]);
    }

    #[test]
    fn uname_works() {
        let u = uname().unwrap();
        assert!(!u.release.is_empty());
        assert!(!u.machine.is_empty());
    }

    #[test]
    fn statvfs_root() {
        let (total, avail) = statvfs("/").unwrap();
        assert!(total > 0);
        assert!(avail <= total);
    }
}
