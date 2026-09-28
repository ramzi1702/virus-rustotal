use axum::{
    Json,
    extract::Path,
    extract::{Multipart, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use std::io::Write;
use uuid::Uuid;

use vt_core::models::ScanReport;

use crate::api_types::scans::ScanRow;
use crate::{error::ApiError, state::AppState};

pub async fn list_scans(State(state): State<AppState>) -> Result<Response, ApiError> {
    let rows = sqlx::query_as::<_, ScanRow>("SELECT * FROM scans ORDER BY created_at DESC")
        .fetch_all(&state.db)
        .await?;

    if rows.is_empty() {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    let reports = rows
        .into_iter()
        .map(ScanReport::try_from)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Json(reports).into_response())
}

pub async fn get_scan(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanReport>, ApiError> {
    let row = sqlx::query_as::<_, ScanRow>("SELECT * FROM scans WHERE id = $1")
        .bind(id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => ApiError::NotFound,
            other => ApiError::Database(other),
        })?;

    let report = ScanReport::try_from(row)?;

    Ok(Json(report))
}

pub async fn upload_file(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<ScanReport>), ApiError> {
    let mut found: Option<(String, axum::body::Bytes)> = None;
    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            let original_name = field.file_name().unwrap_or("unnamed").to_string();
            let data = field.bytes().await?;
            found = Some((original_name, data));
            break;
        }
    }
    let (original_name, data) = found.ok_or(ApiError::MissingFile)?;

    if data.is_empty() {
        return Err(ApiError::EmptyFile);
    }
    if data.len() > state.config.max_upload_bytes {
        return Err(ApiError::FileTooLarge);
    }

    let temp_dir = tempfile::tempdir().map_err(|e| ApiError::Internal(e.into()))?;
    let temp_path = temp_dir.path().join(&original_name);
    std::fs::File::create(&temp_path)
        .and_then(|mut f| f.write_all(&data))
        .map_err(|e| ApiError::Internal(e.into()))?;

    let scanner = state.yara_scanner.clone();
    let report = tokio::task::spawn_blocking(move || {
        let report = vt_core::analysis::analyse_file(&temp_path, &scanner);
        drop(temp_dir);
        report
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    let row = ScanRow::try_from(&report)?;

    sqlx::query_as::<_, ScanRow>(
        "INSERT INTO scans (
            id, file_name, file_size, status,
            md5, sha1, sha256, blake3, tlsh,
            metadata, yara_matches,
            severity_score, severity_level, severity_details,
            scanned_at, error_message,
            suspicious_strings
        ) VALUES (
            $1, $2, $3, $4,
            $5, $6, $7, $8, $9,
            $10, $11,
            $12, $13, $14,
            $15, $16,
            $17
        ) RETURNING *",
    )
    .bind(row.id)
    .bind(row.file_name)
    .bind(row.file_size)
    .bind(row.status)
    .bind(row.md5)
    .bind(row.sha1)
    .bind(row.sha256)
    .bind(row.blake3)
    .bind(row.tlsh)
    .bind(row.metadata)
    .bind(row.yara_matches)
    .bind(row.severity_score)
    .bind(row.severity_level)
    .bind(row.severity_details)
    .bind(row.scanned_at)
    .bind(row.error_message)
    .bind(row.suspicious_strings)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db_err) = &e {
            if db_err.is_unique_violation() {
                return ApiError::Conflict;
            }
        }
        ApiError::Database(e)
    })?;

    Ok((StatusCode::CREATED, Json(report)))
}

pub async fn delete_scan(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let result = sqlx::query("DELETE FROM scans WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;

    if result.rows_affected() == 0 {
        Err(ApiError::NotFound)
    } else {
        Ok(StatusCode::NO_CONTENT)
    }
}
