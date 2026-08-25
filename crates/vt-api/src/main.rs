//! Backend API Server for VirusTotal clone.
//!
//! Provides the entry point for running the Axum REST API web server, connecting
//! to the database pool, setting up route handlers, and initializing tracing.

mod config;
mod db;
mod app;
mod error;
mod routes;
mod state;

use axum::extract::DefaultBodyLimit;
use dotenvy::dotenv;
use std::{env, net::SocketAddr};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::app::app;
use crate::db::db;
use crate::{config::Config, state::AppState};

use vt_core::yara_scan::YaraScanner;
use vt_core::yara_scan::load_yara_rules;

#[tokio::main]
async fn main() {
    load_env();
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

    let _db = db().await;
    let app = app()
        .layer(DefaultBodyLimit::max(max_upload_bytes))
        .with_state(state);

    let port: u16 = env::var("RUST_APP_PORT")                                   
        .ok()                                                                   
        .and_then(|p| p.parse().ok())                                           
        .unwrap();   
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await
        .expect("failed to bind API server");

    tracing::info!("vt-api listening on http://{}", addr);
    axum::serve(listener, app).await.unwrap();
}

fn load_env() {
    let env_name = env::var("APP_ENV").unwrap_or_else(|_| "development".into());
    let filename = format!(".env.{}", env_name);

    if dotenvy::from_filename(&filename).is_err() {
        eprintln!("Warning: could not load {}, falling back to .env", filename);
        dotenv().ok();
    }
}
