use axum::{
    Router,
    routing::{get, post},
};

use crate::routes::{
    health::health_check,
    scans::{list_scans, upload_file},
};
use crate::state::AppState;

pub fn app(state: AppState) -> Router {
    let home_routes = Router::new().route("/health", get(health_check));

    let scans_routes = Router::new()
        .route("/scans/upload", post(upload_file))
        .route("/scans", get(list_scans));

    home_routes.merge(scans_routes).with_state(state)
}
