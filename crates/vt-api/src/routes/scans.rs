use axum::{
    Json,
    extract::Path,
    extract::Query,
    extract::{Multipart, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::PgPool;
use std::io::Write;
use uuid::Uuid;

use vt_core::correlation::{Correlation, DEFAULT_MIN_SCORE, find_similar};
use vt_core::models::ScanReport;

use crate::api_types::scans::ScanRow;
use crate::{
    error::{ApiError, ErrorResponse},
    state::AppState,
};

/// Formulaire multipart attendu par `POST /scans/upload` (documentation uniquement).
#[derive(utoipa::ToSchema)]
#[allow(dead_code)]
pub struct UploadForm {
    /// Fichier à analyser.
    #[schema(value_type = String, format = Binary)]
    pub file: Vec<u8>,
}

/// Liste l'historique des scans, du plus récent au plus ancien.
#[utoipa::path(
    get,
    path = "/scans",
    tag = "scans",
    responses(
        (status = 200, description = "Historique des scans", body = Vec<ScanReport>),
        (status = 204, description = "Aucun scan enregistré"),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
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
async fn fetch_scan(pool: &PgPool, id: Uuid) -> Result<ScanReport, ApiError> {
    let row = sqlx::query_as::<_, ScanRow>("SELECT * FROM scans WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => ApiError::NotFound,
            other => ApiError::Database(other),
        })?;

    Ok(ScanReport::try_from(row)?)
}

/// Récupère le rapport d'un scan.
#[utoipa::path(
    get,
    path = "/scans/{id}",
    tag = "scans",
    params(("id" = Uuid, Path, description = "Identifiant du scan")),
    responses(
        (status = 200, description = "Rapport du scan", body = ScanReport),
        (status = 400, description = "Identifiant invalide (pas un UUID)"),
        (status = 404, description = "Scan inconnu", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn get_scan(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanReport>, ApiError> {
    Ok(Json(fetch_scan(&state.db, id).await?))
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CorrelationParams {
    /// Minimum similarity score (0-100). Defaults to vt-core's DEFAULT_MIN_SCORE.
    pub min_score: Option<u32>,
}

/// Liste les fichiers déjà scannés qui ressemblent à ce scan.
#[utoipa::path(
    get,
    path = "/scans/{id}/correlations",
    tag = "scans",
    params(("id" = Uuid, Path, description = "Identifiant du scan"), CorrelationParams),
    responses(
        (status = 200, description = "Fichiers similaires, triés par score", body = Vec<Correlation>),
        (status = 400, description = "Identifiant invalide (pas un UUID)"),
        (status = 404, description = "Scan inconnu", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn get_scan_correlations(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(params): Query<CorrelationParams>,
) -> Result<Json<Vec<Correlation>>, ApiError> {
    let target = fetch_scan(&state.db, id).await?;

    let candidate_rows =
        sqlx::query_as::<_, ScanRow>("SELECT * FROM scans WHERE id <> $1 AND status = 'completed'")
            .bind(id)
            .fetch_all(&state.db)
            .await?;

    let candidates = candidate_rows
        .into_iter()
        .map(ScanReport::try_from)
        .collect::<Result<Vec<_>, _>>()?;

    let min_score = params.min_score.unwrap_or(DEFAULT_MIN_SCORE);

    Ok(Json(find_similar(&target, &candidates, min_score)))
}

/// Envoie un fichier, l'analyse immédiatement et enregistre le rapport.
#[utoipa::path(
    post,
    path = "/scans/upload",
    tag = "scans",
    request_body(content = UploadForm, content_type = "multipart/form-data"),
    responses(
        (status = 201, description = "Fichier analysé, rapport créé", body = ScanReport),
        (status = 400, description = "Champ `file` absent, fichier vide ou multipart invalide", body = ErrorResponse),
        (status = 409, description = "Un scan avec cet identifiant existe déjà", body = ErrorResponse),
        (status = 413, description = "Fichier trop volumineux", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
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

/// Supprime un scan.
#[utoipa::path(
    delete,
    path = "/scans/{id}",
    tag = "scans",
    params(("id" = Uuid, Path, description = "Identifiant du scan")),
    responses(
        (status = 204, description = "Scan supprimé"),
        (status = 400, description = "Identifiant invalide (pas un UUID)"),
        (status = 404, description = "Scan inconnu", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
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
