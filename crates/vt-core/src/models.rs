//! Scanner database schemas and result models.
//!
//! Declares common structs, enums, and serializer settings representing database entities
//! and JSON results exchanged between the core libraries, API backend, CLI client, and UI frontends.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Status of a file scan request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    /// The scan has been requested/queued but not started.
    Pending,
    /// The scanner is currently analyzing the file.
    Processing,
    /// The scan completed successfully.
    Completed,
    /// The scan encountered an error and failed.
    Failed,
}

/// Cryptographic and locality-sensitive hashes of a scanned file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FileHashes {
    /// MD5 hash (32 hex characters).
    pub md5: String,
    /// SHA-1 hash (40 hex characters).
    pub sha1: String,
    /// SHA-256 hash (64 hex characters).
    pub sha256: String,
    /// BLAKE3 hash (64 hex characters).
    pub blake3: String,
    /// Trend Micro Locality Sensitive Hash (TLSH). Reserved: not computed yet, always `None`.
    pub tlsh: Option<String>,
}

/// Detailed information about a matched YARA rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct YaraMatch {
    /// Name of the matched rule.
    pub rule_name: String,
    /// Namespace or ruleset to which the rule belongs.
    pub namespace: Option<String>,
    /// Tags associated with the rule.
    pub tags: Vec<String>,
    /// Metadata fields associated with the rule (as a JSON Object).
    pub metadata: serde_json::Value,
}

/// Section metadata from a parsed PE or ELF binary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BinarySection {
    /// Name of the section (e.g. `.text`, `.data`).
    pub name: String,
    /// Virtual size of the section in memory.
    pub virtual_size: u64,
    /// Size of the section raw data on disk.
    pub raw_size: u64,
    /// Entropy value indicating randomness/compression/encryption (usually 0.0 to 8.0).
    pub entropy: f64,
}

/// Metadata extracted from executable formats (PE/ELF/Mach-O).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BinaryMetadata {
    /// Executable format description (e.g., "PE", "ELF", "Mach-O").
    pub format: String,
    /// Address of the entry point instruction.
    pub entry_point: Option<u64>,
    /// Target CPU architecture (e.g., "x86_64", "AArch64").
    pub machine: Option<String>,
    /// Compile time of the executable (if available).
    pub compile_time: Option<DateTime<Utc>>,
    /// List of imported functions/libraries.
    pub imports: Vec<String>,
    /// List of exported functions/symbols.
    pub exports: Vec<String>,
    /// Binary sections.
    pub sections: Vec<BinarySection>,
}

/// Metadata extracted from PDF documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PdfMetadata {
    /// PDF specification version.
    pub version: String,
    /// Number of pages in the document.
    pub page_count: Option<usize>,
    /// Title metadata of the document.
    pub title: Option<String>,
    /// Author metadata of the document.
    pub author: Option<String>,
    /// Whether the document requires password decryption.
    pub is_encrypted: bool,
}

/// Individual file information inside a ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ZipMemberInfo {
    /// Path of the file inside the ZIP archive.
    pub path: String,
    /// Size of the uncompressed file data.
    pub size: u64,
    /// Whether this entry is a directory.
    pub is_directory: bool,
}

/// Metadata extracted from ZIP archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ZipMetadata {
    /// Total number of files inside the archive.
    pub file_count: usize,
    /// Total size of all uncompressed files.
    pub total_uncompressed_size: u64,
    /// Files details.
    pub files: Vec<ZipMemberInfo>,
}

/// Metadata extracted from image files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ImageMetadata {
    /// Width of the image in pixels.
    pub width: u32,
    /// Height of the image in pixels.
    pub height: u32,
    /// Color type representation (e.g., "RGB", "RGBA", "Luma").
    pub color_type: String,
}

/// Format-specific metadata union wrapper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FormatMetadata {
    /// Executable structure (PE, ELF, Mach-O).
    Executable(BinaryMetadata),
    /// PDF document metadata.
    Pdf(PdfMetadata),
    /// ZIP archive layout.
    Zip(ZipMetadata),
    /// Image details.
    Image(ImageMetadata),
    /// Generic binary or text file without specialized parsing.
    Generic,
}

/// Static analysis metadata extracted from a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FileMetadata {
    /// Detected MIME type (e.g., "application/x-dosexec", "application/pdf").
    pub mime_type: String,
    /// Format-specific analysis parameters.
    pub format: FormatMetadata,
}

/// Category of a suspicious string found in a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum StringCategory {
    /// HTTP, HTTPS or FTP URL.
    Url,
    /// IPv4 address.
    IpAddress,
    /// E-mail address.
    Email,
    /// Windows registry key path.
    RegistryKey,
    /// Windows or Unix file system path.
    FilePath,
    /// Well-known API call or tool name used by malware.
    SuspiciousApi,
}

/// A printable string extracted from a file and flagged as interesting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SuspiciousString {
    /// Why the string was flagged.
    pub category: StringCategory,
    /// The matched text.
    pub value: String,
}

/// Overall threat level assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum SeverityLevel {
    Clean,
    Low,
    Medium,
    High,
    Critical,
}

/// Dynamic scan severity assessment score and details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ScanSeverity {
    /// Severity score between 0 (clean) and 100 (critical malware).
    pub score: u32,
    /// Categorized threat level.
    pub level: SeverityLevel,
    /// Contributing factors/reasons for the calculated score.
    pub details: Vec<String>,
}

/// Complete scan report returned by the analysis engine and persisted to database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ScanReport {
    /// Unique identifier for this scan.
    pub id: Uuid,
    /// Original file name of the scanned target.
    pub file_name: String,
    /// Size of the target file in bytes.
    pub file_size: u64,
    /// Overall scan status.
    pub status: ScanStatus,
    /// Cryptographic and fuzzy hashes.
    pub hashes: FileHashes,
    /// Extracted static metadata.
    pub metadata: FileMetadata,
    /// Matched signature rules.
    pub yara_matches: Vec<YaraMatch>,
    /// Suspicious printable strings found in the file (URLs, IPs, APIs, ...).
    #[serde(default)]
    pub suspicious_strings: Vec<SuspiciousString>,
    /// Dynamic severity scoring assessment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<ScanSeverity>,
    /// Timestamp when analysis started.
    pub scanned_at: DateTime<Utc>,
    /// Description of failure if the scan failed.
    pub error_message: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_scan_report_serialization_roundtrip() {
        let report = ScanReport {
            id: Uuid::new_v4(),
            file_name: "test_malware.exe".to_string(),
            file_size: 1024,
            status: ScanStatus::Completed,
            hashes: FileHashes {
                md5: "098f6bcd4621d373cade4e832627b4f6".to_string(),
                sha1: "a9993e364706816aba3e25717850c26c9cd0d89d".to_string(),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
                blake3: "04e0cc3d5c2c54433d3c8c7f212260207a16f2f2541f5ca3e9e30a5c404cf91d"
                    .to_string(),
                tlsh: Some(
                    "T12345678901234567890123456789012345678901234567890123456789012345678901"
                        .to_string(),
                ),
            },
            metadata: FileMetadata {
                mime_type: "application/x-dosexec".to_string(),
                format: FormatMetadata::Executable(BinaryMetadata {
                    format: "PE".to_string(),
                    entry_point: Some(0x401000),
                    machine: Some("x86_64".to_string()),
                    compile_time: Some(Utc::now()),
                    imports: vec!["Kernel32.dll".to_string(), "User32.dll".to_string()],
                    exports: vec![],
                    sections: vec![BinarySection {
                        name: ".text".to_string(),
                        virtual_size: 4096,
                        raw_size: 4096,
                        entropy: 5.92,
                    }],
                }),
            },
            yara_matches: vec![YaraMatch {
                rule_name: "GenericMalwareRule".to_string(),
                namespace: Some("malware".to_string()),
                tags: vec!["trojan".to_string()],
                metadata: json!({
                    "description": "Matches generic malicious markers",
                    "severity": "high"
                }),
            }],
            suspicious_strings: vec![SuspiciousString {
                category: StringCategory::Url,
                value: "http://evil.example.com/payload".to_string(),
            }],
            severity: None,
            scanned_at: Utc::now(),
            error_message: None,
        };

        // Serialize to JSON String
        let json_str = serde_json::to_string(&report).expect("Failed to serialize ScanReport");

        // Deserialize back to ScanReport
        let deserialized_report: ScanReport =
            serde_json::from_str(&json_str).expect("Failed to deserialize ScanReport");

        // Verify equality
        assert_eq!(report.id, deserialized_report.id);
        assert_eq!(report.file_name, deserialized_report.file_name);
        assert_eq!(report.status, deserialized_report.status);
        assert_eq!(report.hashes, deserialized_report.hashes);
        assert_eq!(
            report.metadata.mime_type,
            deserialized_report.metadata.mime_type
        );
        assert_eq!(
            report.yara_matches.len(),
            deserialized_report.yara_matches.len()
        );
        assert_eq!(
            report.yara_matches[0].rule_name,
            deserialized_report.yara_matches[0].rule_name
        );
        assert_eq!(
            report.suspicious_strings,
            deserialized_report.suspicious_strings
        );
    }

    #[test]
    fn test_scan_report_missing_suspicious_strings_defaults_to_empty() {
        // Reports persisted before VR-25 do not carry the field; they must still parse.
        let json_str = serde_json::json!({
            "id": Uuid::new_v4(),
            "file_name": "old.bin",
            "file_size": 1,
            "status": "completed",
            "hashes": {"md5": "", "sha1": "", "sha256": "", "blake3": "", "tlsh": null},
            "metadata": {"mime_type": "application/octet-stream", "format": {"type": "generic"}},
            "yara_matches": [],
            "scanned_at": Utc::now(),
            "error_message": null
        })
        .to_string();

        let report: ScanReport = serde_json::from_str(&json_str).unwrap();
        assert!(report.suspicious_strings.is_empty());
    }
}
