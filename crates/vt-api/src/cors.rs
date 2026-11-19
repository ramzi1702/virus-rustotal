// crates/vt-api/src/cors.rs
use std::{env, time::Duration};

use axum::http::{HeaderName, HeaderValue, Method, header};
use tower_http::cors::CorsLayer;

use crate::routes::scans::TOTAL_COUNT_HEADER;

/// Web dev server + Tauri webview origins (Linux/macOS vs Windows).
const DEFAULT_ORIGINS: &str = "http://localhost:5173,tauri://localhost,http://tauri.localhost";

/// Builds the CORS layer from `CORS_ALLOWED_ORIGINS` (comma-separated list).
/// Panics at startup on an invalid origin, so a typo is caught immediately
/// instead of silently blocking the front end.
pub fn cors_layer_from_env() -> CorsLayer {
    let raw = env::var("CORS_ALLOWED_ORIGINS").unwrap_or_else(|_| DEFAULT_ORIGINS.to_string());

    let origins: Vec<HeaderValue> = raw
        .split(',')
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .map(|o| {
            o.parse()
                .unwrap_or_else(|_| panic!("invalid origin in CORS_ALLOWED_ORIGINS: '{o}'"))
        })
        .collect();

    CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        // Content-Type is needed for JSON and for multipart uploads (the browser sets the boundary).
        .allow_headers([header::CONTENT_TYPE, header::ACCEPT, header::AUTHORIZATION])
        // Without this, the browser hides X-Total-Count from the web app's fetch().
        .expose_headers([HeaderName::from_static(TOTAL_COUNT_HEADER)])
        .max_age(Duration::from_secs(3600))
}
