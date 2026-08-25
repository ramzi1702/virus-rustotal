use axum::{response::IntoResponse, http::StatusCode};

pub async fn health_check() -> impl IntoResponse {
    (StatusCode::ACCEPTED, "Server UP")
}
