//! File analysis orchestration module.
//!
//! This module provides the central orchestrator to run all available static analysis checks
//! on a target file, generating a structured scan report containing hashes, metadata,
//! and signature matches.

use chrono::Utc;
use std::path::PathBuf;
use uuid::Uuid;

use crate::hashing::calculate_file_hashes;
// use vt_core::hashing::calculate_file_hashes;
use crate::metadata::extract_file_metadata;
use crate::models::{FileHashes, FileMetadata, FormatMetadata, ScanReport, ScanStatus};
use crate::yara_scan::YaraScanner;
pub fn analyse_file(path: &PathBuf, yara_scanner: &YaraScanner) -> ScanReport {
    let file_name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let file_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);

    let hashes = calculate_file_hashes(path).unwrap_or_else(|e| {
        eprintln!("Error hashing '{}': {}", path.display(), e);
        std::process::exit(1);
    });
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
                }, // or an Option<FileHashes> if you'd rather not fake it
                metadata: FileMetadata {
                    mime_type: "unknown".into(),
                    format: FormatMetadata::Generic,
                },
                yara_matches: vec![],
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

    ScanReport {
        id: Uuid::new_v4(),
        file_name,
        file_size,
        status: ScanStatus::Completed,
        hashes,
        metadata,
        yara_matches,
        scanned_at: Utc::now(),
        error_message: None,
    }
}
