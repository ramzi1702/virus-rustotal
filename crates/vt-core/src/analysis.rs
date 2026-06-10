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
use crate::models::{FileHashes, FileMetadata, FormatMetadata, ScanReport, ScanStatus};

pub fn analyse_file(path: &PathBuf) -> ScanReport {
    let file_name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let file_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);

    // The only real step for now
    let hashes = calculate_file_hashes(path).unwrap_or_else(|e| {
        eprintln!("Error hashing '{}': {}", path.display(), e);
        std::process::exit(1);
    });

    // Stubs — to be replaced as your colleague implements the other modules
    let metadata = FileMetadata {
        mime_type: "unknown".to_string(),
        format: FormatMetadata::Generic,
    };

    ScanReport {
        id: Uuid::new_v4(),
        file_name,
        file_size,
        status: ScanStatus::Completed,
        hashes,
        metadata,             // stub
        yara_matches: vec![], // stub
        scanned_at: Utc::now(),
        error_message: None,
    }
}
