use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{get, post},
};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::openapi::ApiDoc;
use crate::routes::{
    health::health_check,
    scans::{delete_scan, get_scan, get_scan_correlations, list_scans, upload_file},
};
use crate::state::AppState;

use crate::cors::cors_layer_from_env;

/// Room left on top of `MAX_UPLOAD_BYTES` for the multipart framing (boundaries,
/// part headers, extra form fields), so a file of exactly the limit still fits in the
/// request body. The file itself is checked against the exact limit in `upload_file`.
pub const MULTIPART_OVERHEAD: usize = 64 * 1024;

pub fn app(state: AppState) -> Router {
    let body_limit = state
        .config
        .max_upload_bytes
        .saturating_add(MULTIPART_OVERHEAD);

    let home_routes = Router::new().route("/health", get(health_check));

    let scans_routes = Router::new()
        .route(
            "/scans/upload",
            post(upload_file).layer(DefaultBodyLimit::max(body_limit)),
        )
        .route("/scans", get(list_scans))
        .route("/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/scans/{id}/correlations", get(get_scan_correlations));

    home_routes
        .merge(scans_routes)
        .with_state(state)
        // VR-53 : Swagger UI sur /swagger-ui/, spec sur /api-docs/openapi.json
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .layer(cors_layer_from_env())
}
