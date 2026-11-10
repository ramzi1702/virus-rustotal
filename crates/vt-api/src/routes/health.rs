use axum::{http::StatusCode, response::IntoResponse};

/// Vérifie que le serveur répond.
#[utoipa::path(
    get,
    path = "/health",
    tag = "health",
    responses((status = 200, description = "Serveur opérationnel", body = String, content_type = "text/plain", example = "Server UP"))
)]
pub async fn health_check() -> impl IntoResponse {
    (StatusCode::OK, "Server UP")
}
