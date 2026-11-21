//! Account routes: register, log in, log out, and "who am I".

use axum::{
    Json, extract::State, extract::rejection::JsonRejection, http::HeaderMap, http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::{
    AuthUser, PASSWORD_MAX, SESSION_TTL_HOURS, bearer_token, hash_password, hash_token, new_token,
    normalize_email, validate_name, validate_password, verify_dummy, verify_password,
};
use crate::error::{ApiError, ErrorResponse};
use crate::state::AppState;

/// Body of `POST /auth/register`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct RegisterRequest {
    /// Display name, 1 to 50 characters.
    #[schema(example = "Alex Martin")]
    pub name: String,
    /// Email address. It is the login, and it is stored in lower case.
    #[schema(example = "alex@school.example")]
    pub email: String,
    /// Password, 8 to 128 characters.
    #[schema(example = "a long passphrase")]
    pub password: String,
}

/// Body of `POST /auth/login`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    #[schema(example = "alex@school.example")]
    pub email: String,
    pub password: String,
}

/// An account, as shown to its owner. The password hash is never sent.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserResponse {
    pub id: Uuid,
    pub name: String,
    pub email: String,
    /// Admins can delete all anonymous scans.
    pub is_admin: bool,
}

/// Answer of a successful login.
#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
    /// Send it back as `Authorization: Bearer <token>`.
    pub token: String,
    /// After this moment the token stops working and the user must log in again.
    pub expires_at: DateTime<Utc>,
    pub user: UserResponse,
}

/// Crée un compte.
#[utoipa::path(
    post,
    path = "/auth/register",
    tag = "auth",
    request_body = RegisterRequest,
    responses(
        (status = 201, description = "Compte créé", body = UserResponse),
        (status = 400, description = "Données invalides", body = ErrorResponse),
        (status = 409, description = "Un compte existe déjà avec cet email", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
        (status = 503, description = "Trop de requêtes en cours, réessayer dans quelques secondes (en-tête Retry-After)", body = ErrorResponse),
    )
)]
pub async fn register(
    State(state): State<AppState>,
    body: Result<Json<RegisterRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<UserResponse>), ApiError> {
    let Json(req) = body?;

    let name = validate_name(&req.name)?;
    let email = normalize_email(&req.email)?;
    validate_password(&req.password)?;

    // Hashing is slow on purpose, so it runs on a blocking thread and does not hold up
    // the other requests.
    let password = req.password;
    let hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| ApiError::Internal(e.into()))??;

    let (id,): (Uuid,) = sqlx::query_as(
        "INSERT INTO users (name, email, password) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(&name)
    .bind(&email)
    .bind(&hash)
    .fetch_one(&state.db)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(db) if db.is_unique_violation() => ApiError::EmailTaken,
        _ => ApiError::Database(e),
    })?;

    Ok((
        StatusCode::CREATED,
        Json(UserResponse {
            id,
            name,
            email,
            is_admin: false,
        }),
    ))
}

/// Ouvre une session et renvoie un jeton.
#[utoipa::path(
    post,
    path = "/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Connecté", body = LoginResponse),
        (status = 401, description = "Email ou mot de passe incorrect", body = ErrorResponse),
        (status = 429, description = "Trop d'échecs, réessayer plus tard", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
        (status = 503, description = "Trop de requêtes en cours, réessayer dans quelques secondes (en-tête Retry-After)", body = ErrorResponse),
    )
)]
pub async fn login(
    State(state): State<AppState>,
    body: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Json<LoginResponse>, ApiError> {
    let Json(req) = body?;

    // Anything that cannot be a real login gets the same answer as a wrong password.
    let email = normalize_email(&req.email).map_err(|_| ApiError::InvalidCredentials)?;
    if req.password.is_empty() || req.password.chars().count() > PASSWORD_MAX {
        return Err(ApiError::InvalidCredentials);
    }

    // Refused before any hashing, so a locked email costs the server almost nothing.
    state
        .login_limiter
        .check(&email)
        .map_err(|retry_after_secs| ApiError::TooManyAttempts { retry_after_secs })?;

    let account: Option<(Uuid, String, String, String, bool)> =
        sqlx::query_as("SELECT id, name, email, password, is_admin FROM users WHERE email = $1")
            .bind(&email)
            .fetch_optional(&state.db)
            .await?;

    let password = req.password;
    let user = match account {
        Some((id, name, email, stored_hash, is_admin)) => {
            let matches =
                tokio::task::spawn_blocking(move || verify_password(&password, &stored_hash))
                    .await
                    .map_err(|e| ApiError::Internal(e.into()))?;
            matches.then_some(UserResponse {
                id,
                name,
                email,
                is_admin,
            })
        }
        None => {
            // No such account: do the same work anyway, so the response time does not
            // reveal which emails have accounts.
            tokio::task::spawn_blocking(move || verify_dummy(&password))
                .await
                .map_err(|e| ApiError::Internal(e.into()))?;
            None
        }
    };

    // The same error whether the email is unknown or the password is wrong.
    let Some(user) = user else {
        state.login_limiter.record_failure(&email);
        return Err(ApiError::InvalidCredentials);
    };
    state.login_limiter.reset(&email);

    // Only the hash of the token is stored; the token itself goes to the client once.
    let token = new_token();
    let expires_at = Utc::now() + chrono::Duration::hours(SESSION_TTL_HOURS);
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(hash_token(&token))
        .bind(user.id)
        .bind(expires_at)
        .execute(&state.db)
        .await?;

    // Housekeeping: expired sessions are useless, so they are removed as we go.
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&state.db)
        .await?;

    Ok(Json(LoginResponse {
        token,
        expires_at,
        user,
    }))
}

/// Ferme la session courante.
#[utoipa::path(
    post,
    path = "/auth/logout",
    tag = "auth",
    security(("bearer" = [])),
    responses(
        (status = 204, description = "Session fermée"),
        (status = 401, description = "Jeton manquant", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let token = bearer_token(&headers).ok_or(ApiError::Unauthorized)?;
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(hash_token(token))
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Renvoie le compte connecté.
#[utoipa::path(
    get,
    path = "/auth/me",
    tag = "auth",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Le compte connecté", body = UserResponse),
        (status = 401, description = "Jeton absent, inconnu ou expiré", body = ErrorResponse),
    )
)]
pub async fn me(user: AuthUser) -> Json<UserResponse> {
    Json(UserResponse {
        id: user.id,
        name: user.name,
        email: user.email,
        is_admin: user.is_admin,
    })
}
