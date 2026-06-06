//! Stable per-machine hardware fingerprint (HWID).
//!
//! The HWID is the SHA-256 hash (lowercase hex) of an OS-appropriate stable
//! machine identifier. Callers who need a different policy can override it via
//! [`crate::ToolkitClient::set_hwid`].
//!
//! Sources by platform:
//!
//! | OS      | Stable identifier                                              |
//! |---------|----------------------------------------------------------------|
//! | Windows | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (registry)   |
//! | Linux   | `/etc/machine-id` (falls back to `/var/lib/dbus/machine-id`)    |
//! | macOS   | `IOPlatformUUID` from `ioreg`                                   |
//!
//! The raw identifier is domain-separated with a `"toolkit-hwid-v1:"` prefix
//! before hashing, so the same machine fingerprints differently for an unrelated
//! product reusing the same source value.

use crate::crypto::sha256_hex;

const HWID_DOMAIN: &str = "toolkit-hwid-v1:";

/// Derive the stable machine fingerprint for the current OS.
///
/// Never panics: if the platform source is unavailable it falls back to the
/// hostname, then to a fixed sentinel. For a stronger guarantee, override with
/// [`crate::ToolkitClient::set_hwid`].
pub fn machine_hwid() -> String {
    let raw = platform_machine_id()
        .or_else(hostname)
        .unwrap_or_else(|| "toolkit-unknown-machine".to_string());
    sha256_hex(format!("{HWID_DOMAIN}{raw}").as_bytes())
}

#[cfg(target_os = "windows")]
fn platform_machine_id() -> Option<String> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let crypto = hklm
        .open_subkey(r"SOFTWARE\Microsoft\Cryptography")
        .ok()?;
    let guid: String = crypto.get_value("MachineGuid").ok()?;
    let guid = guid.trim().to_string();
    if guid.is_empty() {
        None
    } else {
        Some(guid)
    }
}

#[cfg(target_os = "linux")]
fn platform_machine_id() -> Option<String> {
    use std::fs;
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = fs::read_to_string(path) {
            let s = s.trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn platform_machine_id() -> Option<String> {
    use std::process::Command;
    let out = Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains("IOPlatformUUID") {
            // line looks like: "IOPlatformUUID" = "XXXXXXXX-...."
            if let Some(start) = line.rfind('=') {
                let val = line[start + 1..].trim().trim_matches('"').trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn platform_machine_id() -> Option<String> {
    None
}

/// Best-effort hostname fallback (portable, no extra deps).
fn hostname() -> Option<String> {
    // `HOSTNAME` (most shells) or `COMPUTERNAME` (Windows) when set.
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hwid_is_stable_and_hex_64() {
        let a = machine_hwid();
        let b = machine_hwid();
        assert_eq!(a, b, "HWID must be stable across calls");
        assert_eq!(a.len(), 64, "SHA-256 hex is 64 chars");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
