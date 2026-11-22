//! Who is making the request?
//!
//! The client sends `Authorization: Bearer <token>`. We hash the token and look the hash up
//! in the sessions table. Handlers just add an `AuthUser` argument to require a signed-in user.

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, header, request::Parts},
};
use sqlx::PgPool;
use uuid::Uuid;

use super::token::hash_token;
use crate::{error::ApiError, state::AppState};

/// Longest token accepted. Real ones are 64 characters; this keeps absurd values away from
/// the database.
const MAX_TOKEN_LEN: usize = 200;

/// The signed-in user behind a request.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub name: String,
    pub email: String,
    pub is_admin: bool,
}

/// Reads the token from an `Authorization: Bearer <token>` header.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();

    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && token.len() <= MAX_TOKEN_LEN)
        .then_some(token)
}

/// Finds the user a token belongs to. The token must be known and not expired.
pub async fn authenticate(db: &PgPool, headers: &HeaderMap) -> Result<AuthUser, ApiError> {
    let token = bearer_token(headers).ok_or(ApiError::Unauthorized)?;

    let row: Option<(Uuid, String, String, bool)> = sqlx::query_as(
        "SELECT u.id, u.name, u.email, u.is_admin
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.expires_at > now()",
    )
    .bind(hash_token(token))
    .fetch_optional(db)
    .await?;

    row.map(|(id, name, email, is_admin)| AuthUser {
        id,
        name,
        email,
        is_admin,
    })
    .ok_or(ApiError::Unauthorized)
}

/// Who is looking, for display only (e.g. "is this scan mine?").
///
/// Unlike `OptionalAuth`, a missing, wrong or expired token just means "anonymous":
/// a stale token left in a browser must never break a public page. Database errors are
/// still reported.
pub async fn viewer_id(db: &PgPool, headers: &HeaderMap) -> Result<Option<Uuid>, ApiError> {
    match authenticate(db, headers).await {
        Ok(user) => Ok(Some(user.id)),
        Err(ApiError::Unauthorized) => Ok(None),
        Err(other) => Err(other),
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        authenticate(&state.db, &parts.headers).await
    }
}

/// The signed-in user, or `None` for an anonymous request.
///
/// A token that is present but wrong or expired is an error, not an anonymous request:
/// treating it as anonymous would quietly detach the action from the user's account.
pub struct OptionalAuth(pub Option<AuthUser>);

impl FromRequestParts<AppState> for OptionalAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if !parts.headers.contains_key(header::AUTHORIZATION) {
            return Ok(Self(None));
        }
        authenticate(&state.db, &parts.headers)
            .await
            .map(|user| Self(Some(user)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(value: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        map
    }

    #[test]
    fn a_bearer_token_is_read() {
        assert_eq!(bearer_token(&headers("Bearer abc123")), Some("abc123"));
        assert_eq!(bearer_token(&headers("bearer abc123")), Some("abc123"));
        assert_eq!(bearer_token(&headers("BEARER   abc123  ")), Some("abc123"));
    }

    #[test]
    fn other_schemes_and_empty_tokens_are_ignored() {
        assert_eq!(bearer_token(&headers("Basic dXNlcjpwYXNz")), None);
        assert_eq!(bearer_token(&headers("Bearer")), None);
        assert_eq!(bearer_token(&headers("Bearer    ")), None);
        assert_eq!(bearer_token(&headers("abc123")), None);
        assert_eq!(bearer_token(&HeaderMap::new()), None);
    }

    #[test]
    fn an_oversized_token_is_ignored() {
        let long = format!("Bearer {}", "a".repeat(MAX_TOKEN_LEN + 1));
        assert_eq!(bearer_token(&headers(&long)), None);
        let ok = format!("Bearer {}", "a".repeat(MAX_TOKEN_LEN));
        assert!(bearer_token(&headers(&ok)).is_some());
    }
}
