//! Backend API Server for VirusTotal clone.
//!
//! Provides the entry point for running the Axum REST API web server, connecting
//! to the database pool, setting up route handlers, and initializing tracing.

use dotenvy::dotenv;
use std::io::IsTerminal;
use std::{
    env,
    net::{IpAddr, SocketAddr},
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use vt_api::app::app;
use vt_api::auth::ensure_admin;
use vt_api::db::db;
use vt_api::{config::Config, state::AppState};

use vt_core::yara_scan::YaraScanner;

#[tokio::main]
async fn main() {
    load_env();
    tracing_subscriber::registry()
        // RUST_LOG overrides the default, e.g. `RUST_LOG=vt_api=info`.
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("vt_api=debug")),
        )
        // Colours only in a terminal: keeps `docker logs` free of ANSI escape codes.
        .with(tracing_subscriber::fmt::layer().with_ansi(std::io::stdout().is_terminal()))
        .init();

    let config = Config::from_env();
    // Every `.yar` / `.yara` file under the rules directory, subfolders included.
    // A broken file stops the API at startup with its path in the message.
    let yara_scanner = YaraScanner::from_directory(&config.yara_rules_path)
        .unwrap_or_else(|e| panic!("failed to load YARA rules: {e}"));

    let db = db().await;

    // Optional: create the admin account (or promote the account with this email).
    if let (Ok(email), Ok(password)) = (env::var("ADMIN_EMAIL"), env::var("ADMIN_PASSWORD")) {
        ensure_admin(&db, &email, &password)
            .await
            .unwrap_or_else(|e| panic!("invalid ADMIN_EMAIL or ADMIN_PASSWORD: {e}"));
        tracing::info!("admin account ready");
    }

    let state = AppState::new(config, yara_scanner, db);

    let app = app(state);

    let host: IpAddr = env::var("RUST_APP_HOST")
        .unwrap_or_else(|_| "127.0.0.1".into())
        .parse()
        .expect("RUST_APP_HOST must be a valid IP address");
    let port: u16 = env::var("RUST_APP_PORT")
        .expect("RUST_APP_PORT must be set")
        .parse()
        .expect("RUST_APP_PORT must be a valid port number");
    let addr = SocketAddr::new(host, port);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind API server");

    tracing::info!("vt-api listening on http://{}", addr);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("API server error");
    tracing::info!("vt-api stopped");
}

/// Resolves on Ctrl+C or SIGTERM (`docker stop`), letting in-flight scans finish.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received, draining connections");
}

fn load_env() {
    let env_name = env::var("APP_ENV").unwrap_or_else(|_| "development".into());
    let filename = format!(".env.{env_name}");

    if dotenvy::from_filename(&filename).is_err() && dotenv().is_err() && env_name != "production" {
        // In production (Docker) variables come from compose, so missing files are expected.
        eprintln!("Warning: neither {filename} nor .env could be loaded");
    }
}
