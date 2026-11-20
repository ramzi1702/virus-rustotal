//! Routes only an admin can use (VR-115).

use axum::{Json, extract::State};
use serde::Serialize;
use utoipa::ToSchema;

use crate::auth::AuthUser;
use crate::error::{ApiError, ErrorResponse};
use crate::state::AppState;

/// Answer of `DELETE /scans/anonymous`.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeletedScans {
    /// How many scans were removed.
    pub deleted: u64,
}

/// Supprime tous les scans anonymes (sans propriétaire). Réservé à l'admin.
#[utoipa::path(
    delete,
    path = "/scans/anonymous",
    tag = "admin",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Scans anonymes supprimés", body = DeletedScans),
        (status = 401, description = "Jeton absent, inconnu ou expiré", body = ErrorResponse),
        (status = 403, description = "Le compte n'est pas admin", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn delete_anonymous_scans(
    State(state): State<AppState>,
    user: AuthUser,
) -> Result<Json<DeletedScans>, ApiError> {
    if !user.is_admin {
        return Err(ApiError::Forbidden);
    }

    // Anonymous scans are the ones with no owner. Scans of accounts are never touched.
    let result = sqlx::query("DELETE FROM scans WHERE user_id IS NULL")
        .execute(&state.db)
        .await?;

    Ok(Json(DeletedScans {
        deleted: result.rows_affected(),
    }))
}
