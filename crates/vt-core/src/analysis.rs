//! File analysis orchestration module.
//!
//! This module provides the central orchestrator to run all available static analysis checks
//! on a target file, generating a structured scan report containing hashes, metadata,
//! signature matches, and threat severity scores.

use chrono::Utc;
use std::path::PathBuf;
use uuid::Uuid;

use crate::hashing::calculate_file_hashes;
use crate::metadata::extract_file_metadata;
use crate::models::{
    FileHashes, FileMetadata, FormatMetadata, ScanReport, ScanSeverity, ScanStatus,
    SeverityLevel, YaraMatch,
};
use crate::yara_scan::YaraScanner;

/// Calculates threat severity score (0 to 100) and severity level based on file metadata and YARA matches.
pub fn calculate_severity(metadata: &FileMetadata, yara_matches: &[YaraMatch]) -> ScanSeverity {
    let mut score = 0u32;
    let mut details = Vec::new();

    // 1. YARA Rule Matches
    for m in yara_matches {
        let rule_sev = m.metadata
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("medium")
            .to_lowercase();

        let weight = match rule_sev.as_str() {
            "critical" => 80,
            "high" => 60,
            "medium" => 40,
            "low" => 20,
            _ => 50,
        };
        score += weight;
        details.push(format!("Matched YARA rule '{}' (severity: {})", m.rule_name, rule_sev));
    }

    // 2. Binary Section High Entropy Analysis (PE / ELF / Mach-O)
    if let FormatMetadata::Executable(binary) = &metadata.format {
        for sec in &binary.sections {
            if sec.entropy > 7.2 {
                score += 25;
                details.push(format!(
                    "High section entropy ({:.2}) in section '{}' (packed/encrypted)",
                    sec.entropy, sec.name
                ));
            }
        }
    }

    // 3. PDF Document Encryption Analysis
    if let FormatMetadata::Pdf(pdf) = &metadata.format {
        if pdf.is_encrypted {
            score += 10;
            details.push("PDF document is password-encrypted".to_string());
        }
    }

    // 4. Archive Member Suspicious Extension Analysis
    if let FormatMetadata::Zip(zip) = &metadata.format {
        for file in &zip.files {
            let lower_path = file.path.to_lowercase();
            if lower_path.ends_with(".exe")
                || lower_path.ends_with(".bat")
                || lower_path.ends_with(".vbs")
                || lower_path.ends_with(".ps1")
                || lower_path.ends_with(".scr")
            {
                score += 20;
                details.push(format!("ZIP archive contains executable/script: '{}'", file.path));
            }
        }
    }

    // Clamp score to 100 max
    if score > 100 {
        score = 100;
    }

    let level = match score {
        0 => SeverityLevel::Clean,
        1..=30 => SeverityLevel::Low,
        31..=60 => SeverityLevel::Medium,
        61..=85 => SeverityLevel::High,
        _ => SeverityLevel::Critical,
    };

    ScanSeverity { score, level, details }
}

/// Orchestrates complete static analysis on a target file path.
pub fn analyse_file(path: &PathBuf, yara_scanner: &YaraScanner) -> ScanReport {
    let file_name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let file_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);

    let hashes = match calculate_file_hashes(path) {
        Ok(h) => h,
        Err(e) => {
            return ScanReport {
                id: Uuid::new_v4(),
                file_name,
                file_size,
                status: ScanStatus::Failed,
                hashes: FileHashes {
                    md5: "".to_string(),
                    sha1: "".to_string(),
                    sha256: "".to_string(),
                    blake3: "".to_string(),
                    tlsh: None,
                },
                metadata: FileMetadata {
                    mime_type: "unknown".into(),
                    format: FormatMetadata::Generic,
                },
                yara_matches: vec![],
                severity: None,
                scanned_at: Utc::now(),
                error_message: Some(format!("hashing failed: {e}")),
            };
        }
    };

    let metadata = extract_file_metadata(path).unwrap_or_else(|e| {
        eprintln!("Error extracting metadata for '{}': {}", path.display(), e);
        FileMetadata {
            mime_type: "unknown".to_string(),
            format: FormatMetadata::Generic,
        }
    });

    let yara_matches = yara_scanner.scan_file(path).unwrap_or_else(|e| {
        eprintln!("Error running YARA scan on '{}': {}", path.display(), e);
        vec![]
    });

    let severity = Some(calculate_severity(&metadata, &yara_matches));

    ScanReport {
        id: Uuid::new_v4(),
        file_name,
        file_size,
        status: ScanStatus::Completed,
        hashes,
        metadata,
        yara_matches,
        severity,
        scanned_at: Utc::now(),
        error_message: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use crate::models::{BinaryMetadata, BinarySection, ZipMemberInfo, ZipMetadata};

    #[test]
    fn test_calculate_severity_clean() {
        let metadata = FileMetadata {
            mime_type: "text/plain".to_string(),
            format: FormatMetadata::Generic,
        };
        let severity = calculate_severity(&metadata, &[]);
        assert_eq!(severity.score, 0);
        assert_eq!(severity.level, SeverityLevel::Clean);
        assert!(severity.details.is_empty());
    }

    #[test]
    fn test_calculate_severity_yara_matches() {
        let metadata = FileMetadata {
            mime_type: "application/octet-stream".to_string(),
            format: FormatMetadata::Generic,
        };
        let yara_matches = vec![YaraMatch {
            rule_name: "CriticalTrojan".to_string(),
            namespace: Some("malware".to_string()),
            tags: vec![],
            metadata: json!({"severity": "critical"}),
        }];

        let severity = calculate_severity(&metadata, &yara_matches);
        assert_eq!(severity.score, 80);
        assert_eq!(severity.level, SeverityLevel::High);
        assert_eq!(severity.details.len(), 1);
    }

    #[test]
    fn test_calculate_severity_high_entropy_section() {
        let metadata = FileMetadata {
            mime_type: "application/x-dosexec".to_string(),
            format: FormatMetadata::Executable(BinaryMetadata {
                format: "PE".to_string(),
                entry_point: Some(0x401000),
                machine: Some("x86_64".to_string()),
                compile_time: None,
                imports: vec![],
                exports: vec![],
                sections: vec![BinarySection {
                    name: ".upx".to_string(),
                    virtual_size: 1024,
                    raw_size: 1024,
                    entropy: 7.95,
                }],
            }),
        };

        let severity = calculate_severity(&metadata, &[]);
        assert_eq!(severity.score, 25);
        assert_eq!(severity.level, SeverityLevel::Low);
        assert!(severity.details[0].contains(".upx"));
    }

    #[test]
    fn test_calculate_severity_zip_executable() {
        let metadata = FileMetadata {
            mime_type: "application/zip".to_string(),
            format: FormatMetadata::Zip(ZipMetadata {
                file_count: 1,
                total_uncompressed_size: 500,
                files: vec![ZipMemberInfo {
                    path: "payload.exe".to_string(),
                    size: 500,
                    is_directory: false,
                }],
            }),
        };

        let severity = calculate_severity(&metadata, &[]);
        assert_eq!(severity.score, 20);
        assert_eq!(severity.level, SeverityLevel::Low);
        assert!(severity.details[0].contains("payload.exe"));
    }
}
