//! Backend API Server for VirusTotal clone.
//!
//! Provides the entry point for running the Axum REST API web server, connecting
//! to the database pool, setting up route handlers, and initializing tracing.

mod config;
mod db;
mod error;
mod routes;
mod state;

use axum::{Router, routing::get};
use routes::health::health_check;
use std::net::SocketAddr;
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            "vt_api=debug,tower_http=debug",
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let app = Router::new()
        .route("/health", get(health_check))
        .layer(TraceLayer::new_for_http());

    let addr = SocketAddr::from(([127, 0, 0, 1], 3000));

    tracing::info!("vt-api listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind API server");

    axum::serve(listener, app).await.expect("API server failed");
}
