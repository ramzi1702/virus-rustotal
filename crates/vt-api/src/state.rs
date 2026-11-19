//! Shared application state, injected into every handler via `State<AppState>`.
use sqlx::PgPool;
use std::sync::Arc;

use crate::auth::LoginLimiter;
use crate::config::Config;
use vt_core::yara_scan::YaraScanner;

#[derive(Clone)]
pub struct AppState(Arc<InnerState>);

pub struct InnerState {
    pub config: Config,
    pub yara_scanner: Arc<YaraScanner>,
    pub db: PgPool,
    /// Remembers failed logins, to slow down password guessing.
    pub login_limiter: LoginLimiter,
}

impl AppState {
    pub fn new(config: Config, yara_scanner: YaraScanner, db: PgPool) -> Self {
        Self(Arc::new(InnerState {
            config,
            yara_scanner: Arc::new(yara_scanner),
            db,
            login_limiter: LoginLimiter::default(),
        }))
    }
}

impl std::ops::Deref for AppState {
    type Target = InnerState;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
