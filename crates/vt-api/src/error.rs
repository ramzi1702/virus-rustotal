use crate::api_types::scans::ScanConversionError;
use axum::{
    Json,
    extract::multipart::{MultipartError, MultipartRejection},
    extract::rejection::{JsonRejection, QueryRejection},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::json;
use utoipa::ToSchema;

/// Corps JSON renvoyé pour toute erreur (documentation OpenAPI).
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorResponse {
    #[schema(example = "scan not found")]
    pub error: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("no file was provided in the upload")]
    MissingFile,
    #[error("uploaded file exceeds the maximum allowed size")]
    FileTooLarge,
    #[error("uploaded file is empty")]
    EmptyFile,
    #[error("failed to read multipart body: {0}")]
    Multipart(#[from] MultipartError),
    /// The request is not a usable multipart body (missing/invalid `Content-Type`, no boundary).
    #[error("invalid multipart request: {0}")]
    InvalidMultipart(#[from] MultipartRejection),
    /// A query parameter has a wrong value (unknown `sort` column, `limit=abc`, ...).
    #[error("invalid query parameters: {0}")]
    InvalidQuery(#[from] QueryRejection),
    /// The JSON body is missing, malformed, or lacks a field.
    #[error("invalid request body: {0}")]
    InvalidBody(#[from] JsonRejection),
    /// Well-formed JSON, but a value is not acceptable (bad email, short password, ...).
    #[error("{0}")]
    InvalidInput(String),
    /// No valid session token was sent.
    #[error("authentication required")]
    Unauthorized,
    /// Signed in, but the account is not an administrator.
    #[error("this action is reserved to administrators")]
    AdminOnly,
    /// Wrong email or password. One message for both, so it does not reveal which emails
    /// have an account.
    #[error("invalid email or password")]
    InvalidCredentials,
    #[error("an account with this email already exists")]
    EmailTaken,
    /// Too many failed logins for this email: wait before trying again.
    #[error("too many failed attempts, try again later")]
    TooManyAttempts { retry_after_secs: u64 },
    /// The URL to check is not a usable http/https address.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// The URL resolves to a private or internal address (SSRF guard).
    #[error("this address is not allowed")]
    BlockedAddress,
    /// The target website could not be reached.
    #[error("could not reach the website: {0}")]
    Fetch(String),
    #[error("a scan with this identifier already exists")]
    Conflict,
    #[error("scan not found")]
    NotFound,
    /// Signed in, but the resource belongs to someone else (or to no one).
    #[error("you can only delete your own scans")]
    Forbidden,
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("data conversion error: {0}")]
    Conversion(#[from] ScanConversionError),
    #[error("internal server error")]
    Internal(#[from] anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::MissingFile => (StatusCode::BAD_REQUEST, self.to_string()),
            ApiError::FileTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, self.to_string()),
            ApiError::EmptyFile => (StatusCode::BAD_REQUEST, self.to_string()),
            // axum reports the body limit (`DefaultBodyLimit`) as a multipart error with
            // status 413: answer it like our own size check, not as a malformed body.
            ApiError::Multipart(err) if err.status() == StatusCode::PAYLOAD_TOO_LARGE => (
                StatusCode::PAYLOAD_TOO_LARGE,
                ApiError::FileTooLarge.to_string(),
            ),
            ApiError::Multipart(_) | ApiError::InvalidMultipart(_) | ApiError::InvalidQuery(_) => {
                (StatusCode::BAD_REQUEST, self.to_string())
            }
            ApiError::Database(err) => {
                tracing::error!(error = ?err, "database error");
                (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
            }
            ApiError::Conversion(err) => {
                tracing::error!(error = ?err, "data conversion error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal data error".into(),
                )
            }
            ApiError::Internal(err) => {
                tracing::error!(error = ?err, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".into(),
                )
            }
            ApiError::Conflict => (StatusCode::CONFLICT, self.to_string()),
            ApiError::NotFound => (StatusCode::NOT_FOUND, self.to_string()),
            ApiError::Forbidden => (StatusCode::FORBIDDEN, self.to_string()),
            ApiError::InvalidBody(err) => (err.status(), self.to_string()),
            ApiError::InvalidInput(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            ApiError::Unauthorized | ApiError::InvalidCredentials => {
                (StatusCode::UNAUTHORIZED, self.to_string())
            }
            ApiError::AdminOnly => (StatusCode::FORBIDDEN, self.to_string()),
            ApiError::EmailTaken => (StatusCode::CONFLICT, self.to_string()),
            ApiError::TooManyAttempts { .. } => (StatusCode::TOO_MANY_REQUESTS, self.to_string()),
            ApiError::InvalidUrl(_) | ApiError::BlockedAddress => {
                (StatusCode::BAD_REQUEST, self.to_string())
            }
            // The request was valid but the outside site did not answer: upstream failure.
            ApiError::Fetch(_) => (StatusCode::BAD_GATEWAY, self.to_string()),
        };

        let mut response = (status, Json(json!({ "error": message }))).into_response();
        match &self {
            // Tells the client which kind of credential is expected.
            ApiError::Unauthorized | ApiError::InvalidCredentials => {
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            }
            ApiError::TooManyAttempts { retry_after_secs } => {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(*retry_after_secs));
            }
            _ => {}
        }
        response
    }
}
