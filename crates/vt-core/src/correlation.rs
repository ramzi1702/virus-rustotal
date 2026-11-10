//! Correlation between scanned files.
//!
//! Compares two scan reports and produces a similarity score from 0 to 100, together
//! with the reasons behind it. This is used to spot variants of the same malware:
//! files that are not byte-for-byte identical but share signatures, strings or structure.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{FormatMetadata, ScanReport};

/// Minimum score for two files to be considered related by `find_similar`.
pub const DEFAULT_MIN_SCORE: u32 = 30;

/// Result of comparing two scan reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Correlation {
    /// Id of the report the target was compared against.
    pub other_id: Uuid,
    /// Similarity score between 0 (unrelated) and 100 (identical file).
    pub score: u32,
    /// Human-readable explanation of each contribution to the score.
    pub reasons: Vec<String>,
}

/// Jaccard similarity of two sets: size of the intersection divided by size of the union.
/// Returns a value between 0.0 and 1.0. Two empty sets are considered not similar (0.0).
fn jaccard(a: &HashSet<&str>, b: &HashSet<&str>) -> f64 {
    let union = a.union(b).count();
    if union == 0 {
        return 0.0;
    }
    let intersection = a.intersection(b).count();
    intersection as f64 / union as f64
}

/// Short name of the format family, used to check that two files are the same kind.
fn format_family(report: &ScanReport) -> &str {
    match &report.metadata.format {
        FormatMetadata::Executable(bin) => bin.format.as_str(),
        FormatMetadata::Pdf(_) => "PDF",
        FormatMetadata::Zip(_) => "ZIP",
        FormatMetadata::Image(_) => "Image",
        FormatMetadata::Generic => "Generic",
    }
}

/// Compares two scan reports and returns how similar they are.
///
/// Scoring rules:
/// - same SHA-256: the files are identical, score is 100 and no other rule applies
/// - shared YARA rules: up to 40 points, based on the Jaccard similarity of rule names
/// - shared suspicious strings: up to 40 points, based on their Jaccard similarity
/// - same format family (PE, ELF, PDF, ...): 10 points
/// - file sizes within 10% of each other: 10 points
pub fn correlate(target: &ScanReport, other: &ScanReport) -> Correlation {
    let mut score = 0u32;
    let mut reasons = Vec::new();

    // 1. Identical file
    if !target.hashes.sha256.is_empty() && target.hashes.sha256 == other.hashes.sha256 {
        return Correlation {
            other_id: other.id,
            score: 100,
            reasons: vec!["Identical SHA-256 hash".to_string()],
        };
    }

    // 2. Shared YARA rules
    let target_rules: HashSet<&str> = target
        .yara_matches
        .iter()
        .map(|m| m.rule_name.as_str())
        .collect();
    let other_rules: HashSet<&str> = other
        .yara_matches
        .iter()
        .map(|m| m.rule_name.as_str())
        .collect();
    let shared_rules = target_rules.intersection(&other_rules).count();
    if shared_rules > 0 {
        let points = (jaccard(&target_rules, &other_rules) * 40.0).round() as u32;
        score += points;
        reasons.push(format!("{shared_rules} shared YARA rule(s) (+{points})"));
    }

    // 3. Shared suspicious strings
    let target_strings: HashSet<&str> = target
        .suspicious_strings
        .iter()
        .map(|s| s.value.as_str())
        .collect();
    let other_strings: HashSet<&str> = other
        .suspicious_strings
        .iter()
        .map(|s| s.value.as_str())
        .collect();
    let shared_strings = target_strings.intersection(&other_strings).count();
    if shared_strings > 0 {
        let points = (jaccard(&target_strings, &other_strings) * 40.0).round() as u32;
        score += points;
        reasons.push(format!(
            "{shared_strings} shared suspicious string(s) (+{points})"
        ));
    }

    // 4. Same format family
    let family = format_family(target);
    if family == format_family(other) {
        score += 10;
        reasons.push(format!("Same format family: {family} (+10)"));
    }

    // 5. Similar file size (within 10%)
    let bigger = target.file_size.max(other.file_size);
    let smaller = target.file_size.min(other.file_size);
    if bigger > 0 && (bigger - smaller) * 10 <= bigger {
        score += 10;
        reasons.push("File sizes within 10% (+10)".to_string());
    }

    Correlation {
        other_id: other.id,
        score: score.min(100),
        reasons,
    }
}

/// Compares `target` against every candidate and returns the ones scoring at least
/// `min_score`, best match first. The target itself (same report id) is skipped.
pub fn find_similar(
    target: &ScanReport,
    candidates: &[ScanReport],
    min_score: u32,
) -> Vec<Correlation> {
    let mut results: Vec<Correlation> = candidates
        .iter()
        .filter(|c| c.id != target.id)
        .map(|c| correlate(target, c))
        .filter(|c| c.score >= min_score)
        .collect();

    // Highest score first.
    results.sort_by_key(|c| std::cmp::Reverse(c.score));
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        FileHashes, FileMetadata, ScanStatus, StringCategory, SuspiciousString, YaraMatch,
    };
    use chrono::Utc;
    use serde_json::json;

    /// Builds a minimal completed report for tests.
    fn report(sha256: &str, size: u64, rules: &[&str], strings: &[&str]) -> ScanReport {
        ScanReport {
            id: Uuid::new_v4(),
            file_name: "sample.bin".to_string(),
            file_size: size,
            status: ScanStatus::Completed,
            hashes: FileHashes {
                md5: String::new(),
                sha1: String::new(),
                sha256: sha256.to_string(),
                blake3: String::new(),
                tlsh: None,
            },
            metadata: FileMetadata {
                mime_type: "application/octet-stream".to_string(),
                format: FormatMetadata::Generic,
            },
            yara_matches: rules
                .iter()
                .map(|r| YaraMatch {
                    rule_name: r.to_string(),
                    namespace: None,
                    tags: vec![],
                    metadata: json!({}),
                })
                .collect(),
            suspicious_strings: strings
                .iter()
                .map(|s| SuspiciousString {
                    category: StringCategory::Url,
                    value: s.to_string(),
                })
                .collect(),
            severity: None,
            scanned_at: Utc::now(),
            error_message: None,
        }
    }

    #[test]
    fn test_jaccard() {
        let a: HashSet<&str> = ["x", "y", "z"].into_iter().collect();
        let b: HashSet<&str> = ["y", "z", "w"].into_iter().collect();
        // intersection {y, z} = 2, union {x, y, z, w} = 4
        assert!((jaccard(&a, &b) - 0.5).abs() < 1e-9);
        assert_eq!(jaccard(&HashSet::new(), &HashSet::new()), 0.0);
        assert_eq!(jaccard(&a, &a), 1.0);
    }

    #[test]
    fn test_identical_files_score_100() {
        let a = report("aaa", 100, &["R1"], &["http://x"]);
        let b = report("aaa", 999, &[], &[]);

        let c = correlate(&a, &b);
        assert_eq!(c.score, 100);
        assert_eq!(c.other_id, b.id);
        assert_eq!(c.reasons, vec!["Identical SHA-256 hash"]);
    }

    #[test]
    fn test_empty_sha256_never_counts_as_identical() {
        // Failed scans have an empty hash; two of them must not look identical.
        let a = report("", 10, &[], &[]);
        let b = report("", 10, &[], &[]);

        let c = correlate(&a, &b);
        assert!(c.score < 100);
    }

    #[test]
    fn test_unrelated_files_only_share_format() {
        let a = report("aaa", 100, &["R1"], &["http://a"]);
        let b = report("bbb", 5000, &["R2"], &["http://b"]);

        let c = correlate(&a, &b);
        // Both are Generic, sizes differ by far more than 10%.
        assert_eq!(c.score, 10);
        assert_eq!(c.reasons.len(), 1);
        assert!(c.reasons[0].contains("Generic"));
    }

    #[test]
    fn test_variant_files_share_rules_and_strings() {
        let a = report(
            "aaa",
            1000,
            &["Trojan", "Packer"],
            &["http://c2", "10.0.0.1"],
        );
        let b = report(
            "bbb",
            1050,
            &["Trojan"],
            &["http://c2", "10.0.0.1", "cmd.exe"],
        );

        let c = correlate(&a, &b);
        // rules: 1 shared / 2 union = 0.5 -> 20 ; strings: 2 / 3 = 0.667 -> 27
        // + same format 10 + size within 10% 10 = 67
        assert_eq!(c.score, 67);
        assert_eq!(c.reasons.len(), 4);
        assert!(c.reasons[0].contains("1 shared YARA rule"));
        assert!(c.reasons[1].contains("2 shared suspicious string"));
    }

    #[test]
    fn test_size_rule_boundaries() {
        // The difference must be at most 10% of the larger file.
        let a = report("aaa", 100, &[], &[]);
        assert_eq!(correlate(&a, &report("bbb", 90, &[], &[])).score, 20);
        assert_eq!(correlate(&a, &report("bbb", 89, &[], &[])).score, 10);
        assert_eq!(correlate(&a, &report("bbb", 111, &[], &[])).score, 20);
        assert_eq!(correlate(&a, &report("bbb", 112, &[], &[])).score, 10);
    }

    #[test]
    fn test_find_similar_sorts_and_filters() {
        let target = report("aaa", 1000, &["Trojan"], &["http://c2"]);
        let twin = report("aaa", 1000, &[], &[]);
        // Same rules and strings but a very different size: 40 + 40 + 10 = 90.
        let variant = report("bbb", 5000, &["Trojan"], &["http://c2"]);
        let stranger = report("ccc", 1, &[], &[]);

        let candidates = vec![stranger.clone(), variant.clone(), twin.clone()];
        let results = find_similar(&target, &candidates, DEFAULT_MIN_SCORE);

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].other_id, twin.id);
        assert_eq!(results[0].score, 100);
        assert_eq!(results[1].other_id, variant.id);
        assert_eq!(results[1].score, 90);
        assert!(!results.iter().any(|r| r.other_id == stranger.id));
    }

    #[test]
    fn test_find_similar_skips_target_itself() {
        let target = report("aaa", 1000, &[], &[]);
        let results = find_similar(&target, std::slice::from_ref(&target), 0);
        assert!(results.is_empty());
    }
}
