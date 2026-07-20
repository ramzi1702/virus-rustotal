//! Backend API Server for VirusTotal clone.
//!
//! Provides the entry point for running the Axum REST API web server, connecting
//! to the database pool, setting up route handlers, and initializing tracing.

mod config;
mod db;
mod error;
mod routes;
mod state;

use axum::extract::DefaultBodyLimit;
use std::net::SocketAddr;
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::{config::Config, state::AppState};

use vt_core::yara_scan::YaraScanner;
use vt_core::yara_scan::load_yara_rules;

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            "vt_api=debug,tower_http=debug",
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::from_env();
    let rule_source = load_yara_rules(&config.yara_rules_path);
    let yara_scanner =
        YaraScanner::from_source(&rule_source).expect("failed to compile YARA rules");

    let max_upload_bytes = config.max_upload_bytes;
    let state = AppState::new(config, yara_scanner);

    let app = routes::router()
        .layer(DefaultBodyLimit::max(max_upload_bytes))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr = SocketAddr::from(([127, 0, 0, 1], 3000));

    tracing::info!("vt-api listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind API server");

    axum::serve(listener, app).await.expect("API server failed");
}
