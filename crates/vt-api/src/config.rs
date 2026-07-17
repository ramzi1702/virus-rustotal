//! Application configuration loaded from environment.

#[derive(Debug, Clone)]
pub struct Config {
    pub max_upload_bytes: usize,
    pub yara_rules_path: String,
}

impl Config {
    pub fn from_env() -> Self {
        let max_upload_bytes = std::env::var("MAX_UPLOAD_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(32 * 1024 * 1024);
        let yara_rules_path =
            std::env::var("YARA_RULES_PATH").unwrap_or_else(|_| "./yara-rules".to_string());
        Self {
            max_upload_bytes,
            yara_rules_path,
        }
    }
}
