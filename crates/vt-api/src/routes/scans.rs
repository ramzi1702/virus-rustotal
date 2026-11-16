use axum::{
    Json,
    extract::Path,
    extract::Query,
    extract::{Multipart, State, multipart::MultipartRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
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

/// Default number of scans returned by `GET /scans` when `limit` is not given.
pub const DEFAULT_LIST_LIMIT: i64 = 100;
/// Upper bound for `limit`, so one request cannot load the whole table.
pub const MAX_LIST_LIMIT: i64 = 500;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListParams {
    /// Number of scans to return (1..=500). Defaults to 100.
    pub limit: Option<i64>,
    /// Number of scans to skip, for pagination. Defaults to 0.
    pub offset: Option<i64>,
}

/// Liste l'historique des scans, du plus récent au plus ancien (paginé).
#[utoipa::path(
    get,
    path = "/scans",
    tag = "scans",
    params(ListParams),
    responses(
        (status = 200, description = "Historique des scans", body = Vec<ScanReport>),
        (status = 204, description = "Aucun scan enregistré"),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn list_scans(
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Response, ApiError> {
    let limit = params
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let offset = params.offset.unwrap_or(0).max(0);

    let rows = sqlx::query_as::<_, ScanRow>(
        "SELECT * FROM scans ORDER BY created_at DESC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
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

/// Max length kept from a client file name (`scans.file_name` is `VARCHAR(255)`).
const MAX_FILE_NAME_CHARS: usize = 200;

/// Reduces a client-supplied file name to a safe base name.
///
/// The name is joined to a temp directory, so it must never contain a path:
/// `Path::join` with `/etc/x` replaces the base, and `../` escapes it.
/// Both `/` and `\` are treated as separators (Windows clients), and only the last
/// component is kept. `.`, `..`, empty names and control characters are rejected.
fn safe_file_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FILE_NAME_CHARS)
        .collect();
    match cleaned.trim() {
        "" | "." | ".." => "unnamed".to_string(),
        _ => cleaned,
    }
}

/// Envoie un fichier, l'analyse immédiatement et enregistre le rapport.
#[utoipa::path(
    post,
    path = "/scans/upload",
    tag = "scans",
    request_body(content = UploadForm, content_type = "multipart/form-data"),
    responses(
        (status = 201, description = "Fichier analysé, rapport créé", body = ScanReport),
        (status = 400, description = "Champ `file` absent, fichier vide, multipart invalide ou `Content-Type` incorrect", body = ErrorResponse),
        (status = 409, description = "Un scan avec cet identifiant existe déjà", body = ErrorResponse),
        (status = 413, description = "Fichier au-delà de `MAX_UPLOAD_BYTES`", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn upload_file(
    State(state): State<AppState>,
    multipart: Result<Multipart, MultipartRejection>,
) -> Result<(StatusCode, Json<ScanReport>), ApiError> {
    let mut multipart = multipart?;
    let max_bytes = state.config.max_upload_bytes;

    let mut field = loop {
        match multipart.next_field().await? {
            Some(field) if field.name() == Some("file") => break field,
            Some(_) => continue,
            None => return Err(ApiError::MissingFile),
        }
    };
    let original_name = safe_file_name(field.file_name().unwrap_or_default());

    // Stream the file to disk instead of buffering it in memory, and stop as soon as
    // it goes over the limit. On any error `temp_dir` is dropped with the partial file.
    let temp_dir = tempfile::tempdir().map_err(|e| ApiError::Internal(e.into()))?;
    let temp_path = temp_dir.path().join(&original_name);
    let mut file = tokio::fs::File::create(&temp_path)
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    let mut written: usize = 0;
    while let Some(chunk) = field.chunk().await? {
        written = written.saturating_add(chunk.len());
        if written > max_bytes {
            return Err(ApiError::FileTooLarge);
        }
        file.write_all(&chunk)
            .await
            .map_err(|e| ApiError::Internal(e.into()))?;
    }
    file.flush()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    drop(file);

    if written == 0 {
        return Err(ApiError::EmptyFile);
    }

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
        if let sqlx::Error::Database(db_err) = &e
            && db_err.is_unique_violation()
        {
            return ApiError::Conflict;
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

#[cfg(test)]
mod tests {
    use super::safe_file_name;

    #[test]
    fn keeps_plain_names() {
        assert_eq!(safe_file_name("report.pdf"), "report.pdf");
        assert_eq!(safe_file_name("my file (1).exe"), "my file (1).exe");
    }

    #[test]
    fn strips_paths_and_traversal() {
        assert_eq!(safe_file_name("/etc/passwd"), "passwd");
        assert_eq!(safe_file_name("../../home/vt/.bashrc"), ".bashrc");
        assert_eq!(safe_file_name(r"C:\Users\x\evil.dll"), "evil.dll");
        assert_eq!(safe_file_name(".."), "unnamed");
        assert_eq!(safe_file_name("a/.."), "unnamed");
        assert_eq!(safe_file_name("dir/"), "unnamed");
        assert_eq!(safe_file_name(""), "unnamed");
    }

    #[test]
    fn removes_control_chars_and_truncates() {
        assert_eq!(safe_file_name("a\nb\0c.txt"), "abc.txt");
        assert_eq!(safe_file_name(&"x".repeat(1000)).chars().count(), 200);
    }
}
