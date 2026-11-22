//! Route for the URL checker: `POST /urls/check`.

use axum::Json;
use serde::Deserialize;
use utoipa::ToSchema;

use crate::error::{ApiError, ErrorResponse};
use crate::url_check::{UrlReport, check_url};

/// Body of `POST /urls/check`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CheckUrlRequest {
    /// The website address to inspect, for example `https://example.com`.
    pub url: String,
}

/// Inspecte une URL (sans exécuter la page) et renvoie un rapport de sécurité.
#[utoipa::path(
    post,
    path = "/urls/check",
    tag = "urls",
    request_body = CheckUrlRequest,
    responses(
        (status = 200, description = "Rapport d'analyse de l'URL", body = UrlReport),
        (status = 400, description = "URL invalide ou adresse interne refusée", body = ErrorResponse),
        (status = 502, description = "Le site n'a pas pu être contacté", body = ErrorResponse),
        (status = 500, description = "Erreur interne", body = ErrorResponse),
        (status = 503, description = "Trop de requêtes en cours, réessayer dans quelques secondes (en-tête Retry-After)", body = ErrorResponse),
    )
)]
pub async fn check_url_route(
    Json(req): Json<CheckUrlRequest>,
) -> Result<Json<UrlReport>, ApiError> {
    Ok(Json(check_url(&req.url).await?))
}
