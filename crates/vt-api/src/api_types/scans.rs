//! DB row type for the `scans` table, and conversions to/from `vt_core::models::ScanReport`.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::types::Json;
use uuid::Uuid;

use vt_core::models::{
    FileHashes, FileMetadata, FormatMetadata, ScanReport, ScanSeverity, ScanStatus, SeverityLevel,
    SuspiciousString, YaraMatch,
};

/// Row shape matching the `scans` table, used directly with sqlx's query mapping.
#[derive(Debug, sqlx::FromRow)]
pub struct ScanRow {
    pub id: Uuid,
    pub file_name: String,
    pub file_size: i64, // Postgres BIGINT -> i64; ScanReport uses u64, see TryFrom below
    pub status: String,
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    pub blake3: Option<String>,
    pub tlsh: Option<String>,
    pub metadata: Option<Json<FileMetadata>>,
    pub yara_matches: Json<Vec<YaraMatch>>,
    pub suspicious_strings: Json<Vec<SuspiciousString>>,
    pub severity_score: Option<i32>, // Postgres INTEGER -> i32; ScanSeverity.score is u32
    pub severity_level: Option<String>,
    pub severity_details: Option<Vec<String>>,
    pub scanned_at: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    /// Account that uploaded the scan. `None` for an anonymous upload, or once the
    /// account was deleted (`ON DELETE SET NULL`).
    pub user_id: Option<Uuid>,
}

/// A scan report as the API sends it to one viewer: the report itself, plus whether
/// it belongs to whoever is asking. The flag depends on the request, so it lives here and
/// not in `vt_core::models::ScanReport`, which the desktop app and the CLI share.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ScanView {
    #[serde(flatten)]
    pub report: ScanReport,
    /// True when the signed-in user uploaded this scan, so they may delete it.
    /// Always false for an anonymous request or an anonymous upload.
    pub is_mine: bool,
}

impl ScanView {
    pub fn from_row(row: ScanRow, viewer: Option<Uuid>) -> Result<Self, ScanConversionError> {
        let is_mine = matches!((row.user_id, viewer), (Some(owner), Some(me)) if owner == me);
        Ok(Self {
            report: ScanReport::try_from(row)?,
            is_mine,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ScanConversionError {
    #[error("unknown status value in database: '{0}'")]
    UnknownStatus(String),
    #[error("unknown severity level in database: '{0}'")]
    UnknownSeverityLevel(String),
    #[error("file_size {0} does not fit in u64")]
    InvalidFileSize(i64),
    #[error("severity_score {0} does not fit expected range")]
    InvalidSeverityScore(i32),
}

pub(crate) fn status_to_db(status: ScanStatus) -> &'static str {
    match status {
        ScanStatus::Pending => "pending",
        ScanStatus::Processing => "processing",
        ScanStatus::Completed => "completed",
        ScanStatus::Failed => "failed",
    }
}

fn status_from_db(value: &str) -> Result<ScanStatus, ScanConversionError> {
    match value {
        "pending" => Ok(ScanStatus::Pending),
        "processing" => Ok(ScanStatus::Processing),
        "completed" => Ok(ScanStatus::Completed),
        "failed" => Ok(ScanStatus::Failed),
        other => Err(ScanConversionError::UnknownStatus(other.to_string())),
    }
}

pub(crate) fn severity_level_to_db(level: SeverityLevel) -> &'static str {
    match level {
        SeverityLevel::Clean => "clean",
        SeverityLevel::Low => "low",
        SeverityLevel::Medium => "medium",
        SeverityLevel::High => "high",
        SeverityLevel::Critical => "critical",
    }
}

fn severity_level_from_db(value: &str) -> Result<SeverityLevel, ScanConversionError> {
    match value {
        "clean" => Ok(SeverityLevel::Clean),
        "low" => Ok(SeverityLevel::Low),
        "medium" => Ok(SeverityLevel::Medium),
        "high" => Ok(SeverityLevel::High),
        "critical" => Ok(SeverityLevel::Critical),
        other => Err(ScanConversionError::UnknownSeverityLevel(other.to_string())),
    }
}

/// Removes every NUL character (`\u{0}`) from the text of a report.
///
/// Files are attacker-controlled: a PDF title or a string pulled out of a binary can
/// contain NUL, and PostgreSQL refuses it in both `TEXT` and `JSONB` columns, which
/// turned such an upload into a 500. The report goes through JSON so that every
/// string is cleaned, including those nested in the metadata and YARA matches.
pub fn strip_nul_chars(report: ScanReport) -> Result<ScanReport, serde_json::Error> {
    fn clean(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(s) if s.contains('\0') => s.retain(|c| c != '\0'),
            serde_json::Value::Array(items) => items.iter_mut().for_each(clean),
            serde_json::Value::Object(map) => {
                let dirty_keys: Vec<String> =
                    map.keys().filter(|k| k.contains('\0')).cloned().collect();
                for key in dirty_keys {
                    if let Some(v) = map.remove(&key) {
                        map.insert(key.replace('\0', ""), v);
                    }
                }
                map.values_mut().for_each(clean);
            }
            _ => {}
        }
    }

    let mut value = serde_json::to_value(report)?;
    clean(&mut value);
    serde_json::from_value(value)
}

impl TryFrom<&ScanReport> for ScanRow {
    type Error = ScanConversionError;

    fn try_from(report: &ScanReport) -> Result<Self, Self::Error> {
        let file_size = i64::try_from(report.file_size)
            .map_err(|_| ScanConversionError::InvalidFileSize(report.file_size as i64))?;

        let (severity_score, severity_level, severity_details) = match &report.severity {
            Some(s) => {
                let score = i32::try_from(s.score)
                    .map_err(|_| ScanConversionError::InvalidSeverityScore(s.score as i32))?;
                (
                    Some(score),
                    Some(severity_level_to_db(s.level).to_string()),
                    Some(s.details.clone()),
                )
            }
            None => (None, None, None),
        };

        Ok(ScanRow {
            id: report.id,
            file_name: report.file_name.clone(),
            file_size,
            status: status_to_db(report.status).to_string(),
            md5: Some(report.hashes.md5.clone()),
            sha1: Some(report.hashes.sha1.clone()),
            sha256: Some(report.hashes.sha256.clone()),
            blake3: Some(report.hashes.blake3.clone()),
            tlsh: report.hashes.tlsh.clone(),
            metadata: Some(Json(report.metadata.clone())),
            suspicious_strings: Json(report.suspicious_strings.clone()),
            yara_matches: Json(report.yara_matches.clone()),
            severity_score,
            severity_level,
            severity_details,
            scanned_at: Some(report.scanned_at),
            error_message: report.error_message.clone(),
            created_at: Utc::now(),
            // Set by the INSERT itself, from the signed-in user (if any).
            user_id: None,
        })
    }
}

impl TryFrom<ScanRow> for ScanReport {
    type Error = ScanConversionError;

    fn try_from(row: ScanRow) -> Result<Self, Self::Error> {
        let file_size = u64::try_from(row.file_size)
            .map_err(|_| ScanConversionError::InvalidFileSize(row.file_size))?;

        let hashes = FileHashes {
            md5: row.md5.unwrap_or_default(),
            sha1: row.sha1.unwrap_or_default(),
            sha256: row.sha256.unwrap_or_default(),
            blake3: row.blake3.unwrap_or_default(),
            tlsh: row.tlsh,
        };

        let metadata = row.metadata.map(|Json(m)| m).unwrap_or(FileMetadata {
            mime_type: "unknown".to_string(),
            format: FormatMetadata::Generic,
        });

        let severity = match (row.severity_score, row.severity_level) {
            (Some(score), Some(level_str)) => {
                let score = u32::try_from(score)
                    .map_err(|_| ScanConversionError::InvalidSeverityScore(score))?;
                Some(ScanSeverity {
                    score,
                    level: severity_level_from_db(&level_str)?,
                    details: row.severity_details.unwrap_or_default(),
                })
            }
            _ => None,
        };

        Ok(ScanReport {
            id: row.id,
            file_name: row.file_name,
            file_size,
            status: status_from_db(&row.status)?,
            hashes,
            metadata,
            yara_matches: row.yara_matches.0,
            suspicious_strings: row.suspicious_strings.0,
            severity,
            scanned_at: row.scanned_at.unwrap_or(row.created_at),
            error_message: row.error_message,
        })
    }
}
