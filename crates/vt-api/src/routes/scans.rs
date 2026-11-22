use axum::{
    Json,
    extract::Path,
    extract::Query,
    extract::rejection::QueryRejection,
    extract::{Multipart, State, multipart::MultipartRejection},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::{PgPool, Postgres, QueryBuilder};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use vt_core::correlation::{Correlation, DEFAULT_MIN_SCORE, find_similar};
use vt_core::models::{ScanReport, ScanStatus, SeverityLevel};

use crate::api_types::scans::{
    ScanRow, ScanView, severity_level_to_db, status_to_db, strip_nul_chars,
};
use crate::auth::{AuthUser, OptionalAuth, authenticate, viewer_id};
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
/// Longest search text taken into account for `q`.
const MAX_SEARCH_LEN: usize = 100;
/// Response header holding the number of scans that match the filters, all pages included.
pub const TOTAL_COUNT_HEADER: &str = "x-total-count";

/// Column used to sort `GET /scans`.
#[derive(Debug, Clone, Copy, Default, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SortField {
    /// Date of the scan. This is the default.
    #[default]
    ScannedAt,
    /// File name, ignoring upper/lower case.
    FileName,
    /// File size in bytes.
    FileSize,
    /// Severity score from 0 to 100. Scans without a score come last.
    SeverityScore,
}

impl SortField {
    /// SQL to sort on. It comes from this fixed list and never from the request text,
    /// so it can be written in the query without any risk of SQL injection.
    fn sql(self) -> &'static str {
        match self {
            SortField::ScannedAt => "COALESCE(scanned_at, created_at)",
            SortField::FileName => "LOWER(file_name)",
            SortField::FileSize => "file_size",
            SortField::SeverityScore => "severity_score",
        }
    }
}

/// Sort direction.
#[derive(Debug, Clone, Copy, Default, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    /// Smallest or oldest first.
    Asc,
    /// Largest or newest first. This is the default.
    #[default]
    Desc,
}

impl SortOrder {
    fn sql(self) -> &'static str {
        match self {
            SortOrder::Asc => "ASC",
            SortOrder::Desc => "DESC",
        }
    }
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListParams {
    /// Number of scans to return (1..=500). Defaults to 100.
    pub limit: Option<i64>,
    /// Number of scans to skip, for pagination. Defaults to 0.
    pub offset: Option<i64>,
    /// Column to sort by. Defaults to `scanned_at`.
    pub sort: Option<SortField>,
    /// Sort direction. Defaults to `desc`.
    pub order: Option<SortOrder>,
    /// Keep only the scans with this status.
    pub status: Option<ScanStatus>,
    /// Keep only the scans with this severity level.
    pub severity: Option<SeverityLevel>,
    /// Keep only the scans whose file name contains this text, ignoring upper/lower case.
    pub q: Option<String>,
    /// `true` keeps only the scans of the signed-in user (a token is required).
    pub mine: Option<bool>,
}

/// Escapes backslash, `%` and `_` so that `ILIKE` matches the search text literally.
fn escape_like(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// Adds the `WHERE` part of the list query. The same filters are used to count and to list.
fn push_filters(query: &mut QueryBuilder<Postgres>, params: &ListParams, owner: Option<Uuid>) {
    // The first condition starts with WHERE, the next ones with AND.
    let mut keyword = " WHERE ";

    if let Some(owner) = owner {
        query.push(keyword).push("user_id = ").push_bind(owner);
        keyword = " AND ";
    }

    if let Some(status) = params.status {
        query
            .push(keyword)
            .push("status = ")
            .push_bind(status_to_db(status));
        keyword = " AND ";
    }
    if let Some(level) = params.severity {
        query
            .push(keyword)
            .push("severity_level = ")
            .push_bind(severity_level_to_db(level));
        keyword = " AND ";
    }
    if let Some(text) = params
        .q
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        let text: String = text.chars().take(MAX_SEARCH_LEN).collect();
        query
            .push(keyword)
            .push("file_name ILIKE ")
            .push_bind(format!("%{}%", escape_like(&text)));
    }
}

/// Liste l'historique des scans (paginé, trié et filtrable).
///
/// Le nombre total de scans correspondant aux filtres est renvoyé dans l'en-tête `X-Total-Count`.
/// Avec `mine=true`, seuls les scans de l'utilisateur connecté sont listés (jeton requis).
#[utoipa::path(
    get,
    path = "/scans",
    tag = "scans",
    security((), ("bearer" = [])),
    params(ListParams),
    responses(
        (
            status = 200,
            description = "Historique des scans",
            body = Vec<ScanView>,
            headers(("X-Total-Count" = i64, description = "Nombre total de scans correspondant aux filtres"))
        ),
        (
            status = 204,
            description = "Aucun scan ne correspond",
            headers(("X-Total-Count" = i64, description = "Nombre total de scans correspondant aux filtres"))
        ),
        (status = 400, description = "Paramètre de requête invalide", body = ErrorResponse),
        (status = 401, description = "`mine=true` sans jeton valide", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn list_scans(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ListParams>, QueryRejection>,
) -> Result<Response, ApiError> {
    // A wrong value (unknown sort column, limit=abc, ...) becomes a JSON 400 like other errors.
    let Query(params) = query?;

    // The token is only looked at for `mine=true`. The public list ignores it, so a stale
    // token left in a browser never breaks the page that shows every scan.
    let owner = if params.mine == Some(true) {
        Some(authenticate(&state.db, &headers).await?.id)
    } else {
        None
    };
    // Who is looking, only to mark their own scans (`is_mine`). Never an error.
    let viewer = match owner {
        Some(id) => Some(id),
        None => viewer_id(&state.db, &headers).await?,
    };

    let limit = params
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let offset = params.offset.unwrap_or(0).max(0);
    let sort = params.sort.unwrap_or_default();
    let order = params.order.unwrap_or_default();

    // Number of scans matching the filters, whatever the page: the web app needs it
    // to know how many pages there are.
    let mut count_query = QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM scans");
    push_filters(&mut count_query, &params, owner);
    let total: i64 = count_query
        .build_query_scalar::<i64>()
        .fetch_one(&state.db)
        .await?;

    let mut list_query = QueryBuilder::<Postgres>::new("SELECT * FROM scans");
    push_filters(&mut list_query, &params, owner);
    // The id is a last sort key: when many scans share the same value, pages never
    // overlap and never skip a row.
    list_query
        .push(" ORDER BY ")
        .push(sort.sql())
        .push(" ")
        .push(order.sql())
        .push(" NULLS LAST, id LIMIT ")
        .push_bind(limit)
        .push(" OFFSET ")
        .push_bind(offset);
    let rows = list_query
        .build_query_as::<ScanRow>()
        .fetch_all(&state.db)
        .await?;

    let mut response = if rows.is_empty() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        let reports = rows
            .into_iter()
            .map(|row| ScanView::from_row(row, viewer))
            .collect::<Result<Vec<_>, _>>()?;
        Json(reports).into_response()
    };
    response.headers_mut().insert(
        HeaderName::from_static(TOTAL_COUNT_HEADER),
        HeaderValue::from(total),
    );

    Ok(response)
}
async fn fetch_row(pool: &PgPool, id: Uuid) -> Result<ScanRow, ApiError> {
    sqlx::query_as::<_, ScanRow>("SELECT * FROM scans WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => ApiError::NotFound,
            other => ApiError::Database(other),
        })
}

async fn fetch_scan(pool: &PgPool, id: Uuid) -> Result<ScanReport, ApiError> {
    Ok(ScanReport::try_from(fetch_row(pool, id).await?)?)
}

/// Récupère le rapport d'un scan.
#[utoipa::path(
    get,
    path = "/scans/{id}",
    tag = "scans",
    params(("id" = Uuid, Path, description = "Identifiant du scan")),
    responses(
        (status = 200, description = "Rapport du scan, avec `is_mine` pour l'utilisateur connecté", body = ScanView),
        (status = 400, description = "Identifiant invalide (pas un UUID)"),
        (status = 404, description = "Scan inconnu", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn get_scan(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<ScanView>, ApiError> {
    let row = fetch_row(&state.db, id).await?;
    let viewer = viewer_id(&state.db, &headers).await?;
    Ok(Json(ScanView::from_row(row, viewer)?))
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

/// Name of the temporary file the upload is written to: `upload`, plus the client's
/// extension when it is short and plain ASCII letters/digits (`upload.pdf`).
fn temp_file_name(client_name: &str) -> String {
    let ext = client_name
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .filter(|ext| {
            !ext.is_empty() && ext.len() <= 10 && ext.chars().all(|c| c.is_ascii_alphanumeric())
        });
    match ext {
        Some(ext) => format!("upload.{}", ext.to_ascii_lowercase()),
        None => "upload".to_string(),
    }
}

/// Envoie un fichier, l'analyse immédiatement et enregistre le rapport.
///
/// Avec un jeton, le scan appartient à l'utilisateur connecté et apparaît dans « Mes scans ».
/// Sans jeton, le scan est anonyme. Un jeton présent mais invalide est refusé.
#[utoipa::path(
    post,
    path = "/scans/upload",
    tag = "scans",
    security((), ("bearer" = [])),
    request_body(content = UploadForm, content_type = "multipart/form-data"),
    responses(
        (status = 201, description = "Fichier analysé, rapport créé", body = ScanReport),
        (status = 400, description = "Champ `file` absent, fichier vide, multipart invalide ou `Content-Type` incorrect", body = ErrorResponse),
        (status = 401, description = "Jeton présent mais invalide ou expiré", body = ErrorResponse),
        (status = 409, description = "Un scan avec cet identifiant existe déjà", body = ErrorResponse),
        (status = 413, description = "Fichier au-delà de `MAX_UPLOAD_BYTES`", body = ErrorResponse),
        (status = 503, description = "Trop d'analyses en cours, réessayer dans quelques secondes (en-tête Retry-After)", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn upload_file(
    State(state): State<AppState>,
    OptionalAuth(user): OptionalAuth,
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
    // The file on disk never takes the client's name: some names are valid for the
    // client but not for this OS (`<`, `>`, `:` or `?` on Windows), which turned into
    // a 500. Only a plain extension is kept, as vt-core uses it to recognise PDF/ZIP.
    let temp_path = temp_dir.path().join(temp_file_name(&original_name));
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

    // The report names the file as the client sent it (cleaned), not as stored on disk.
    let mut report = report;
    report.file_name = original_name;

    // PostgreSQL refuses NUL characters, and they have nothing to do in the report.
    let report = strip_nul_chars(report).map_err(|e| ApiError::Internal(e.into()))?;
    let row = ScanRow::try_from(&report)?;

    sqlx::query_as::<_, ScanRow>(
        "INSERT INTO scans (
            id, file_name, file_size, status,
            md5, sha1, sha256, blake3, tlsh,
            metadata, yara_matches,
            severity_score, severity_level, severity_details,
            scanned_at, error_message,
            suspicious_strings, user_id
        ) VALUES (
            $1, $2, $3, $4,
            $5, $6, $7, $8, $9,
            $10, $11,
            $12, $13, $14,
            $15, $16,
            $17, $18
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
    // The scan belongs to the signed-in user; an anonymous upload has no owner.
    .bind(user.map(|u| u.id))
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

/// Supprime un scan. Seul le compte qui l'a envoyé peut le supprimer (VR-104).
///
/// Un scan anonyme (ou dont le compte a été supprimé) n'a pas de propriétaire :
/// personne ne peut le supprimer depuis l'API.
#[utoipa::path(
    delete,
    path = "/scans/{id}",
    tag = "scans",
    params(("id" = Uuid, Path, description = "Identifiant du scan")),
    security(("bearer" = [])),
    responses(
        (status = 204, description = "Scan supprimé"),
        (status = 400, description = "Identifiant invalide (pas un UUID)"),
        (status = 401, description = "Jeton absent, invalide ou expiré", body = ErrorResponse),
        (status = 403, description = "Le scan appartient à un autre compte, ou à personne", body = ErrorResponse),
        (status = 404, description = "Scan inconnu", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn delete_scan(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    // The owner check is part of the DELETE itself, so nothing can change in between.
    let result = sqlx::query("DELETE FROM scans WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(user.id)
        .execute(&state.db)
        .await?;
    if result.rows_affected() == 1 {
        return Ok(StatusCode::NO_CONTENT);
    }

    // Nothing deleted: tell "does not exist" apart from "not yours".
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM scans WHERE id = $1)")
        .bind(id)
        .fetch_one(&state.db)
        .await?;
    Err(if exists {
        ApiError::Forbidden
    } else {
        ApiError::NotFound
    })
}

#[cfg(test)]
mod tests {
    use super::{SortField, SortOrder, escape_like, safe_file_name, temp_file_name};

    #[test]
    fn temp_file_name_never_uses_the_client_name() {
        assert_eq!(temp_file_name("report.PDF"), "upload.pdf");
        assert_eq!(temp_file_name("archive.zip"), "upload.zip");
        assert_eq!(
            temp_file_name("<img src=x onerror=alert(1)>.txt"),
            "upload.txt"
        );
        assert_eq!(temp_file_name("a.<script>"), "upload");
        assert_eq!(temp_file_name("con"), "upload");
        assert_eq!(temp_file_name("noext."), "upload");
        assert_eq!(temp_file_name("x.verylongextension"), "upload");
    }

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

    #[test]
    fn escape_like_protects_wildcards() {
        assert_eq!(escape_like("report"), "report");
        assert_eq!(escape_like("100%"), "100\\%");
        assert_eq!(escape_like("a_b"), "a\\_b");
        assert_eq!(escape_like(r"c:\dir"), r"c:\\dir");
    }

    #[test]
    fn sort_defaults_to_newest_first() {
        assert_eq!(
            SortField::default().sql(),
            "COALESCE(scanned_at, created_at)"
        );
        assert_eq!(SortOrder::default().sql(), "DESC");
    }

    #[test]
    fn every_sort_field_has_a_fixed_sql_expression() {
        assert_eq!(SortField::FileName.sql(), "LOWER(file_name)");
        assert_eq!(SortField::FileSize.sql(), "file_size");
        assert_eq!(SortField::SeverityScore.sql(), "severity_score");
        assert_eq!(SortOrder::Asc.sql(), "ASC");
    }
}
