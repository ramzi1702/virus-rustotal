//! Centralized API error type, converted into HTTP responses.

use axum::{
    Json,
    extract::multipart::MultipartError,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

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

    #[error("internal server error")]
    Internal(#[from] anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::MissingFile => (StatusCode::BAD_REQUEST, self.to_string()),
            ApiError::FileTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, self.to_string()),
            ApiError::EmptyFile => (StatusCode::BAD_REQUEST, self.to_string()),
            ApiError::Multipart(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            ApiError::Internal(err) => {
                tracing::error!(error = ?err, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".into(),
                )
            }
        };

        (status, Json(json!({ "error": message }))).into_response()
    }
}
