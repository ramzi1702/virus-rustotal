//! Shared application state, injected into every handler via `State<AppState>`.
use std::sync::Arc;
use vt_core::yara_scan::YaraScanner;

use crate::config::Config;

#[derive(Clone)]
pub struct AppState(Arc<InnerState>);

pub struct InnerState {
    pub config: Config,
    pub yara_scanner: Arc<YaraScanner>,
}

impl AppState {
    pub fn new(config: Config, yara_scanner: YaraScanner) -> Self {
        Self(Arc::new(InnerState {
            config,
            yara_scanner: Arc::new(yara_scanner),
        }))
    }
}

impl std::ops::Deref for AppState {
    type Target = InnerState;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
