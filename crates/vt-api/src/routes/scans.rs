use std::io::Write;

use axum::{
    Json,
    extract::{Multipart, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};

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
pub async fn upload_file(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<ScanReport>, ApiError> {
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

    // analyse_file() reads the filename off the path, so write with the
    // original name preserved inside a scoped temp dir.
    let temp_dir = tempfile::tempdir().map_err(|e| ApiError::Internal(e.into()))?;
    let temp_path = temp_dir.path().join(&original_name);
    std::fs::File::create(&temp_path)
        .and_then(|mut f| f.write_all(&data))
        .map_err(|e| ApiError::Internal(e.into()))?;

    let scanner = state.yara_scanner.clone();
    let report = tokio::task::spawn_blocking(move || {
        let report = vt_core::analysis::analyse_file(&temp_path, &scanner);
        drop(temp_dir); // explicit: keep temp file alive until analysis finishes
        report
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    Ok(Json(report))
}
