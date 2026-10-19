use axum::{
    Router,
    routing::{get, post},
};

use crate::routes::{
    health::health_check,
    scans::{delete_scan, get_scan, get_scan_correlations, list_scans, upload_file},
};
use crate::state::AppState;

use crate::cors::cors_layer_from_env;

pub fn app(state: AppState) -> Router {
    let home_routes = Router::new().route("/health", get(health_check));

    let scans_routes = Router::new()
        .route("/scans/upload", post(upload_file))
        .route("/scans", get(list_scans))
        .route("/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/scans/{id}/correlations", get(get_scan_correlations));

    home_routes
        .merge(scans_routes)
        .with_state(state)
        .layer(cors_layer_from_env())
}
