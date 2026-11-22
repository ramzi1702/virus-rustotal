//! Integration tests running the core analysis modules against the real sample files
//! stored in `tests/sample-files` at the repository root.

use std::path::PathBuf;

use vt_core::analysis::analyse_file;
use vt_core::hashing::calculate_file_hashes;
use vt_core::metadata::extract_file_metadata;
use vt_core::models::{FormatMetadata, ScanStatus, SeverityLevel, StringCategory};
use vt_core::strings::extract_suspicious_strings;
use vt_core::yara_scan::YaraScanner;

/// Path of a file inside the repository-level `tests/sample-files` directory.
fn sample(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/sample-files")
        .join(name)
}

/// Path of the repository-level `yara-rules` directory.
fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../yara-rules")
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

#[test]
fn hashes_of_eicar_sample_match_published_values() {
    let hashes = calculate_file_hashes(sample("eicar.com")).unwrap();

    assert_eq!(hashes.md5, "44d88612fea8a8f36de82e1278abb02f");
    assert_eq!(hashes.sha1, "3395856ce81f2b7382dee72602f798b642f14140");
    assert_eq!(
        hashes.sha256,
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    );
    assert_eq!(hashes.blake3.len(), 64);
    assert!(hashes.blake3.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn hashes_of_missing_file_is_an_error() {
    assert!(calculate_file_hashes(sample("does-not-exist.bin")).is_err());
}

// ---------------------------------------------------------------------------
// Metadata extraction, one test per supported format
// ---------------------------------------------------------------------------

#[test]
fn metadata_pe_executable() {
    let meta = extract_file_metadata(sample("sample.exe")).unwrap();

    assert_eq!(
        meta.mime_type,
        "application/vnd.microsoft.portable-executable"
    );
    let FormatMetadata::Executable(bin) = meta.format else {
        panic!("expected executable metadata");
    };
    assert_eq!(bin.format, "PE");
    assert_eq!(bin.machine.as_deref(), Some("AMD64 (x64)"));
    assert!(bin.entry_point.is_some());
    assert!(bin.compile_time.is_some());
    assert_eq!(bin.sections.len(), 7);
    assert!(bin.sections.iter().any(|s| s.name == ".text"));
    for sec in &bin.sections {
        assert!((0.0..=8.0).contains(&sec.entropy), "entropy out of range");
    }
}

#[test]
fn metadata_elf_executable() {
    let meta = extract_file_metadata(sample("sample.elf")).unwrap();

    assert_eq!(meta.mime_type, "application/x-executable");
    let FormatMetadata::Executable(bin) = meta.format else {
        panic!("expected executable metadata");
    };
    assert_eq!(bin.format, "ELF");
    assert_eq!(
        bin.machine.as_deref(),
        Some("Advanced Micro Devices X86-64")
    );
    assert!(bin.entry_point.is_some());
    assert!(bin.compile_time.is_none());
    // The sample is a minimal static binary with no section header table.
    assert!(bin.sections.is_empty());
}

#[test]
fn metadata_pdf_document() {
    let meta = extract_file_metadata(sample("sample.pdf")).unwrap();

    assert_eq!(meta.mime_type, "application/pdf");
    let FormatMetadata::Pdf(pdf) = meta.format else {
        panic!("expected pdf metadata");
    };
    assert_eq!(pdf.version, "1.7");
    assert_eq!(pdf.page_count, Some(1));
    assert!(!pdf.is_encrypted);
    assert!(pdf.title.is_some());
    assert!(pdf.author.is_some());
}

#[test]
fn metadata_zip_archive() {
    let meta = extract_file_metadata(sample("sample.zip")).unwrap();

    assert_eq!(meta.mime_type, "application/zip");
    let FormatMetadata::Zip(zip) = meta.format else {
        panic!("expected zip metadata");
    };
    assert_eq!(zip.file_count, 1);
    assert_eq!(zip.total_uncompressed_size, 73);
    assert_eq!(zip.files[0].path, "hello_world.txt");
    assert_eq!(zip.files[0].size, 73);
    assert!(!zip.files[0].is_directory);
}

#[test]
fn metadata_png_image() {
    let meta = extract_file_metadata(sample("sample.png")).unwrap();

    assert_eq!(meta.mime_type, "image/png");
    let FormatMetadata::Image(img) = meta.format else {
        panic!("expected image metadata");
    };
    assert_eq!(img.width, 1);
    assert_eq!(img.height, 1);
    assert_eq!(img.color_type, "Rgba8");
}

#[test]
fn metadata_empty_file_is_generic() {
    let meta = extract_file_metadata(sample("test1.bin")).unwrap();

    assert_eq!(meta.mime_type, "application/octet-stream");
    assert!(matches!(meta.format, FormatMetadata::Generic));
}

#[test]
fn metadata_missing_file_is_an_error() {
    assert!(extract_file_metadata(sample("does-not-exist.bin")).is_err());
}

// ---------------------------------------------------------------------------
// YARA
// ---------------------------------------------------------------------------

#[test]
fn yara_rules_directory_compiles_and_matches_eicar() {
    let scanner = YaraScanner::from_directory(rules_dir()).unwrap();

    let matches = scanner.scan_file(sample("eicar.com")).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].rule_name, "TestEicarRule");
    assert_eq!(matches[0].metadata["severity"], "critical");
}

#[test]
fn yara_rules_directory_does_not_match_clean_samples() {
    let scanner = YaraScanner::from_directory(rules_dir()).unwrap();

    for name in [
        "sample.exe",
        "sample.elf",
        "sample.png",
        "sample.zip",
        "test1.bin",
    ] {
        let matches = scanner.scan_file(sample(name)).unwrap();
        assert!(matches.is_empty(), "unexpected YARA match on {name}");
    }
}

#[test]
fn yara_eicar_rule_matches_only_real_test_files() {
    let scanner = YaraScanner::from_directory(rules_dir()).unwrap();
    let rule_names = |buf: &[u8]| -> Vec<String> {
        scanner
            .scan_buffer(buf)
            .unwrap()
            .into_iter()
            .map(|m| m.rule_name)
            .collect()
    };

    // Real EICAR files (Legit-Program.com is EICAR under a harmless-looking name).
    for name in ["eicar.com", "Legit-Program.com"] {
        let bytes = std::fs::read(sample(name)).unwrap();
        assert!(
            rule_names(&bytes).contains(&"TestEicarRule".to_string()),
            "EICAR rule should match {name}"
        );
    }

    // Text that only mentions or quotes EICAR must not match.
    let eicar = std::fs::read(sample("eicar.com")).unwrap();
    let mut quoted = b"# Docs\nUpload the EICAR test file to try the scanner:\n".to_vec();
    quoted.extend_from_slice(&eicar);
    for text in [
        b"See the EICAR test file in the README.".as_slice(),
        &quoted,
    ] {
        assert!(
            !rule_names(text).contains(&"TestEicarRule".to_string()),
            "EICAR rule should not match a document mentioning EICAR"
        );
    }
}

#[test]
fn yara_missing_directory_is_an_error() {
    assert!(YaraScanner::from_directory(sample("no-such-dir")).is_err());
}

#[test]
fn yara_invalid_source_is_an_error() {
    assert!(YaraScanner::from_source("rule broken { condition: }").is_err());
}

// ---------------------------------------------------------------------------
// Suspicious strings
// ---------------------------------------------------------------------------

#[test]
fn strings_of_benign_pe_have_no_network_indicators() {
    // sample.exe is a plain MSVC console program. Its manifest carries a four-part
    // version number, which must not be reported as an IP address.
    let found = extract_suspicious_strings(sample("sample.exe")).unwrap();

    let network: Vec<_> = found
        .iter()
        .filter(|s| matches!(s.category, StringCategory::Url | StringCategory::IpAddress))
        .collect();
    assert!(network.is_empty(), "false positives: {network:?}");
    assert!(found.len() <= vt_core::strings::MAX_RESULTS);
}

#[test]
fn strings_of_empty_file_is_empty() {
    assert!(
        extract_suspicious_strings(sample("test1.bin"))
            .unwrap()
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Full pipeline
// ---------------------------------------------------------------------------

#[test]
fn pipeline_eicar_is_flagged_high() {
    let scanner = YaraScanner::from_directory(rules_dir()).unwrap();
    let report = analyse_file(&sample("eicar.com"), &scanner);

    assert_eq!(report.status, ScanStatus::Completed);
    assert_eq!(report.file_name, "eicar.com");
    assert_eq!(report.file_size, 68);
    assert!(report.error_message.is_none());
    assert_eq!(report.hashes.md5, "44d88612fea8a8f36de82e1278abb02f");
    assert_eq!(report.yara_matches.len(), 1);

    let severity = report.severity.expect("completed scans carry a severity");
    assert_eq!(severity.score, 80);
    assert_eq!(severity.level, SeverityLevel::High);
}

#[test]
fn pipeline_clean_png_is_clean() {
    let scanner = YaraScanner::from_directory(rules_dir()).unwrap();
    let report = analyse_file(&sample("sample.png"), &scanner);

    assert_eq!(report.status, ScanStatus::Completed);
    assert!(report.yara_matches.is_empty());
    assert!(report.suspicious_strings.is_empty());
    assert!(matches!(report.metadata.format, FormatMetadata::Image(_)));

    let severity = report.severity.unwrap();
    assert_eq!(severity.score, 0);
    assert_eq!(severity.level, SeverityLevel::Clean);
}

#[test]
fn pipeline_missing_file_fails_gracefully() {
    let scanner = YaraScanner::from_directory(rules_dir()).unwrap();
    let report = analyse_file(&sample("does-not-exist.bin"), &scanner);

    assert_eq!(report.status, ScanStatus::Failed);
    assert_eq!(report.file_size, 0);
    assert!(report.severity.is_none());
    assert!(report.yara_matches.is_empty());
    assert!(report.suspicious_strings.is_empty());
    assert!(
        report
            .error_message
            .as_deref()
            .is_some_and(|m| m.starts_with("hashing failed"))
    );
}

#[test]
fn pipeline_report_serializes_to_json() {
    let scanner = YaraScanner::from_directory(rules_dir()).unwrap();
    let report = analyse_file(&sample("sample.zip"), &scanner);

    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["status"], "completed");
    assert_eq!(json["metadata"]["format"]["type"], "zip");
    assert_eq!(json["metadata"]["format"]["file_count"], 1);
    assert_eq!(json["severity"]["level"], "clean");
}
