//! The admin account (VR-115).
//!
//! The admin is created at startup from two environment variables, `ADMIN_EMAIL` and
//! `ADMIN_PASSWORD`. There is no way to become admin through the API, so a visitor cannot
//! give themselves the role by registering.

use sqlx::PgPool;

use super::{hash_password, normalize_email, validate_password};
use crate::error::ApiError;

/// Makes sure an admin account exists for this email.
///
/// - No account with this email yet: it is created with this password.
/// - An account already exists: it becomes admin, and its password is left as it is.
pub async fn ensure_admin(db: &PgPool, email: &str, password: &str) -> Result<(), ApiError> {
    let email = normalize_email(email)?;
    validate_password(password)?;

    let password = password.to_string();
    let hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| ApiError::Internal(e.into()))??;

    sqlx::query(
        "INSERT INTO users (name, email, password, is_admin) VALUES ('Administrator', $1, $2, TRUE)
         ON CONFLICT (email) DO UPDATE SET is_admin = TRUE",
    )
    .bind(&email)
    .bind(&hash)
    .execute(db)
    .await?;

    Ok(())
}
