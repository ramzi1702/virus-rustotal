use axum::{Router, routing::{get, post}};

use crate::routes::{health::health_check, scans::upload_file};
use crate::state::AppState;

pub fn app() -> Router<AppState> {
    let home_routes = Router::new()
        .route("/health", get(health_check));

    let scans_routes = Router::new()
        .route("/scans/upload", post(upload_file));

    home_routes
        .merge(scans_routes)
}
