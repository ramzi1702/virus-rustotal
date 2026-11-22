//! Leaderboards (VR-116): the users with the most scans, the users who found the most
//! malware, and the most dangerous files. Public, so anyone can look at them.

use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::auth::authenticate;
use crate::error::{ApiError, ErrorResponse};
use crate::state::AppState;

/// How many rows a leaderboard shows. The SQL below uses the same number.
const TOP: i32 = 20;

/// The time range of a leaderboard. `week` and `month` are the last 7 and 30 days.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Period {
    Week,
    Month,
    All,
}

impl Period {
    /// How many days back the range goes. `None` means no limit.
    fn days(self) -> Option<i32> {
        match self {
            Period::Week => Some(7),
            Period::Month => Some(30),
            Period::All => None,
        }
    }
}

/// What the users are ranked on.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Metric {
    /// Number of completed scans.
    Scans,
    /// Number of completed scans with a severity of medium or above, or a YARA match.
    Malware,
}

impl Metric {
    fn malware_only(self) -> bool {
        matches!(self, Metric::Malware)
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct UsersParams {
    /// What to rank on: `scans` or `malware`.
    pub metric: Metric,
    /// Time range: `week`, `month` or `all`. Defaults to `all`.
    pub period: Option<Period>,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FilesParams {
    /// Time range: `week`, `month` or `all`. Defaults to `all`.
    pub period: Option<Period>,
}

/// One user in a ranking.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserEntry {
    /// Position, starting at 1. Users with the same count share a position.
    pub rank: i64,
    /// Display name. The email is never shown.
    pub name: String,
    pub count: i64,
    /// `true` for the signed-in user, so the page can highlight the row.
    pub is_me: bool,
}

/// The top users, and the position of the signed-in user.
#[derive(Debug, Serialize, ToSchema)]
pub struct UserLeaderboard {
    pub entries: Vec<UserEntry>,
    /// The signed-in user's own row, even outside the top. `null` if not signed in or not
    /// ranked yet (no matching scan in this range).
    pub me: Option<UserEntry>,
}

/// One scan in the dangerous files ranking.
#[derive(Debug, Serialize, ToSchema)]
pub struct FileEntry {
    pub rank: i64,
    pub scan_id: Uuid,
    pub file_name: String,
    /// Severity score, 0 to 100.
    pub score: i32,
    pub level: Option<String>,
    /// Display name of the uploader, `null` for an anonymous scan.
    pub owner: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FileLeaderboard {
    pub entries: Vec<FileEntry>,
}

/// The ranking of users. The values are bound, not pasted into the text:
/// - `$1` days back (NULL = no limit), `$2` count only malware, `$3` the signed-in user (or NULL).
///
/// `RANK` gives equal counts the same position; `ROW_NUMBER` cuts the list at the top 20.
/// The signed-in user's row is kept even when it is outside the top.
const RANKED_USERS_SQL: &str = "
WITH counts AS (
    SELECT u.id, u.name, COUNT(*) AS total
    FROM scans s JOIN users u ON u.id = s.user_id
    WHERE s.status = 'completed'
      AND ($1::int IS NULL OR s.created_at >= now() - make_interval(days => $1))
      AND (NOT $2 OR s.severity_level IN ('medium', 'high', 'critical')
                  OR jsonb_array_length(s.yara_matches) > 0)
    GROUP BY u.id, u.name
),
ranked AS (
    SELECT id, name, total,
           RANK() OVER (ORDER BY total DESC) AS rank,
           ROW_NUMBER() OVER (ORDER BY total DESC, name) AS pos
    FROM counts
)
SELECT id, name, total, rank, pos FROM ranked
WHERE pos <= 20 OR id = $3
ORDER BY pos";

/// One row of `DANGEROUS_FILES_SQL`.
#[derive(sqlx::FromRow)]
struct FileRow {
    rank: i64,
    id: Uuid,
    file_name: String,
    score: i32,
    level: Option<String>,
    owner: Option<String>,
}

/// The dangerous files: completed scans with a score above 0 (a clean file is not dangerous).
const DANGEROUS_FILES_SQL: &str = "
SELECT RANK() OVER (ORDER BY s.severity_score DESC) AS rank,
       s.id, s.file_name, s.severity_score AS score, s.severity_level AS level, u.name AS owner
FROM scans s LEFT JOIN users u ON u.id = s.user_id
WHERE s.status = 'completed' AND s.severity_score > 0
  AND ($1::int IS NULL OR s.created_at >= now() - make_interval(days => $1))
ORDER BY rank, s.created_at DESC
LIMIT 20";

/// Classement des utilisateurs (nombre de scans ou malwares trouvés).
#[utoipa::path(
    get,
    path = "/leaderboard/users",
    tag = "leaderboard",
    params(UsersParams),
    security((), ("bearer" = [])),
    responses(
        (status = 200, description = "Le top 20 et la place de l'utilisateur connecté", body = UserLeaderboard),
        (status = 400, description = "Paramètre invalide", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn users_leaderboard(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<UsersParams>, QueryRejection>,
) -> Result<Json<UserLeaderboard>, ApiError> {
    let Query(params) = query?;

    // Who is asking? A missing or stale token just means "nobody": the page stays public.
    let me_id = if headers.contains_key(axum::http::header::AUTHORIZATION) {
        authenticate(&state.db, &headers).await.ok().map(|u| u.id)
    } else {
        None
    };

    // (id, name, count, rank, position in the list)
    let rows: Vec<(Uuid, String, i64, i64, i64)> = sqlx::query_as(RANKED_USERS_SQL)
        .bind(params.period.unwrap_or(Period::All).days())
        .bind(params.metric.malware_only())
        .bind(me_id)
        .fetch_all(&state.db)
        .await?;

    let to_entry = |(id, name, count, rank, _): &(Uuid, String, i64, i64, i64)| UserEntry {
        rank: *rank,
        name: name.clone(),
        count: *count,
        is_me: Some(*id) == me_id,
    };

    let entries = rows
        .iter()
        .filter(|row| row.4 <= i64::from(TOP))
        .map(to_entry)
        .collect();
    let me = rows.iter().find(|row| Some(row.0) == me_id).map(to_entry);

    Ok(Json(UserLeaderboard { entries, me }))
}

/// Classement des fichiers les plus dangereux (score de sévérité).
#[utoipa::path(
    get,
    path = "/leaderboard/files",
    tag = "leaderboard",
    params(FilesParams),
    responses(
        (status = 200, description = "Les 20 scans au score le plus élevé", body = FileLeaderboard),
        (status = 400, description = "Paramètre invalide", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn files_leaderboard(
    State(state): State<AppState>,
    query: Result<Query<FilesParams>, QueryRejection>,
) -> Result<Json<FileLeaderboard>, ApiError> {
    let Query(params) = query?;

    let rows: Vec<FileRow> = sqlx::query_as(DANGEROUS_FILES_SQL)
        .bind(params.period.unwrap_or(Period::All).days())
        .fetch_all(&state.db)
        .await?;

    let entries = rows
        .into_iter()
        .map(|row| FileEntry {
            rank: row.rank,
            scan_id: row.id,
            file_name: row.file_name,
            score: row.score,
            level: row.level,
            owner: row.owner,
        })
        .collect();

    Ok(Json(FileLeaderboard { entries }))
}
