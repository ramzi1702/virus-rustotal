//! Suspicious strings extraction module.
//!
//! Scans raw file bytes for printable ASCII strings and flags the ones that look
//! interesting for malware triage: URLs, IP addresses, e-mail addresses, Windows
//! registry keys, file paths, and well-known suspicious API names.

use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::error::Error;
use crate::models::{StringCategory, SuspiciousString};

/// Minimum length for a run of printable bytes to count as a string.
pub const MIN_STRING_LENGTH: usize = 6;

/// Maximum number of suspicious strings kept per file, to keep reports small.
pub const MAX_RESULTS: usize = 500;

/// API names and tools commonly seen in malware (injection, persistence, networking, evasion).
const SUSPICIOUS_APIS: &[&str] = &[
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "SetWindowsHookEx",
    "GetProcAddress",
    "LoadLibraryA",
    "LoadLibraryW",
    "ShellExecuteA",
    "ShellExecuteW",
    "WinExec",
    "CreateProcessA",
    "CreateProcessW",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "InternetOpenA",
    "InternetOpenUrlA",
    "WSAStartup",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "RegSetValueExA",
    "RegSetValueExW",
    "CryptEncrypt",
    "CryptDecrypt",
    "AdjustTokenPrivileges",
    "OpenProcessToken",
    "powershell",
    "cmd.exe",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "schtasks",
    "mshta",
    "certutil",
    "bitsadmin",
];

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:https?|ftp)://[^\s"'<>]+"#).unwrap());

static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b").unwrap()
});

static EMAIL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap());

static REGISTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\[^\s"'<>]+"#).unwrap()
});

static PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b[a-z]:\\(?:[^\\\s"'<>]+\\)*[^\\\s"'<>]+|(?:/usr|/bin|/etc|/tmp|/var|/home)/[^\s"'<>]+"#,
    )
    .unwrap()
});

/// Extracts every run of printable ASCII bytes of at least `min_len` characters.
pub fn extract_printable_strings(data: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Vec<u8> = Vec::new();

    for &b in data {
        if (0x20..=0x7e).contains(&b) {
            current.push(b);
        } else {
            if current.len() >= min_len {
                out.push(String::from_utf8_lossy(&current).into_owned());
            }
            current.clear();
        }
    }
    if current.len() >= min_len {
        out.push(String::from_utf8_lossy(&current).into_owned());
    }
    out
}

/// Classifies a single string. Returns `None` when the string is not interesting.
pub fn classify(s: &str) -> Option<(StringCategory, String)> {
    if let Some(m) = URL_RE.find(s) {
        return Some((StringCategory::Url, m.as_str().to_string()));
    }
    if let Some(m) = EMAIL_RE.find(s) {
        return Some((StringCategory::Email, m.as_str().to_string()));
    }
    // Four-part version numbers (e.g. `version="5.1.0.0"` in PE manifests) look like IPs.
    if let Some(m) = IPV4_RE.find(s)
        && !s.to_ascii_lowercase().contains("version")
    {
        return Some((StringCategory::IpAddress, m.as_str().to_string()));
    }
    if let Some(m) = REGISTRY_RE.find(s) {
        return Some((StringCategory::RegistryKey, m.as_str().to_string()));
    }
    if let Some(m) = PATH_RE.find(s) {
        return Some((StringCategory::FilePath, m.as_str().to_string()));
    }
    let lower = s.to_ascii_lowercase();
    for api in SUSPICIOUS_APIS {
        if lower.contains(&api.to_ascii_lowercase()) {
            return Some((StringCategory::SuspiciousApi, (*api).to_string()));
        }
    }
    None
}

/// Finds suspicious strings in an in-memory buffer. Results are deduplicated and capped.
pub fn find_suspicious_strings(data: &[u8]) -> Vec<SuspiciousString> {
    let mut seen = HashSet::new();
    let mut results = Vec::new();

    for s in extract_printable_strings(data, MIN_STRING_LENGTH) {
        if let Some((category, value)) = classify(&s)
            && seen.insert((category, value.clone()))
        {
            results.push(SuspiciousString { category, value });
            if results.len() >= MAX_RESULTS {
                break;
            }
        }
    }
    results
}

/// Reads a file from disk and finds its suspicious strings.
pub fn extract_suspicious_strings<P: AsRef<Path>>(path: P) -> Result<Vec<SuspiciousString>, Error> {
    let data = std::fs::read(path)?;
    Ok(find_suspicious_strings(&data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_printable_strings_splits_on_non_printable() {
        let data = b"\x00\x01hello world\x00\x02short\x00this is long enough\xff";
        let strings = extract_printable_strings(data, 6);
        assert_eq!(strings, vec!["hello world", "this is long enough"]);
    }

    #[test]
    fn test_extract_printable_strings_respects_min_length() {
        let data = b"abc\x00abcdef\x00";
        assert_eq!(extract_printable_strings(data, 6), vec!["abcdef"]);
        assert_eq!(extract_printable_strings(data, 3), vec!["abc", "abcdef"]);
    }

    #[test]
    fn test_classify_url() {
        let (cat, val) = classify("connect to http://evil.example.com/payload.bin now").unwrap();
        assert_eq!(cat, StringCategory::Url);
        assert_eq!(val, "http://evil.example.com/payload.bin");
    }

    #[test]
    fn test_classify_ip_address() {
        let (cat, val) = classify("C2 server 192.168.1.10 port 4444").unwrap();
        assert_eq!(cat, StringCategory::IpAddress);
        assert_eq!(val, "192.168.1.10");
    }

    #[test]
    fn test_classify_rejects_invalid_ip() {
        assert!(classify("build 999.1.1.1 rc").is_none());
    }

    #[test]
    fn test_classify_ignores_version_numbers() {
        assert!(classify(r#"    version="5.1.0.0""#).is_none());
        assert!(classify("Product Version 10.0.19041.1").is_none());
    }

    #[test]
    fn test_classify_email() {
        let (cat, val) = classify("contact attacker@example.org for key").unwrap();
        assert_eq!(cat, StringCategory::Email);
        assert_eq!(val, "attacker@example.org");
    }

    #[test]
    fn test_classify_registry_key() {
        let s = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run";
        let (cat, val) = classify(s).unwrap();
        assert_eq!(cat, StringCategory::RegistryKey);
        assert_eq!(val, s);
    }

    #[test]
    fn test_classify_file_path() {
        let (cat, val) = classify(r"drop to C:\Users\Public\update.exe").unwrap();
        assert_eq!(cat, StringCategory::FilePath);
        assert_eq!(val, r"C:\Users\Public\update.exe");
    }

    #[test]
    fn test_classify_suspicious_api_case_insensitive() {
        let (cat, val) = classify("calls writeprocessmemory then exits").unwrap();
        assert_eq!(cat, StringCategory::SuspiciousApi);
        assert_eq!(val, "WriteProcessMemory");
    }

    #[test]
    fn test_classify_boring_string() {
        assert!(classify("Hello, this is a normal sentence.").is_none());
    }

    #[test]
    fn test_find_suspicious_strings_dedup_and_order() {
        let data = b"\x00http://a.example/x\x00\x00VirtualAlloc\x00http://a.example/x\x00";
        let found = find_suspicious_strings(data);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].category, StringCategory::Url);
        assert_eq!(found[0].value, "http://a.example/x");
        assert_eq!(found[1].category, StringCategory::SuspiciousApi);
        assert_eq!(found[1].value, "VirtualAlloc");
    }

    #[test]
    fn test_find_suspicious_strings_clean_buffer() {
        let data = b"just some plain text with nothing interesting in it";
        assert!(find_suspicious_strings(data).is_empty());
    }

    #[test]
    fn test_extract_suspicious_strings_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.bin");
        std::fs::write(&path, b"\x00\x00https://c2.example.net/beacon\x00\x00").unwrap();

        let found = extract_suspicious_strings(&path).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].category, StringCategory::Url);
    }

    #[test]
    fn test_extract_suspicious_strings_missing_file() {
        assert!(extract_suspicious_strings("definitely/not/here.bin").is_err());
    }
}
