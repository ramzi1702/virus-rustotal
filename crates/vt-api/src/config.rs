//! Application configuration loaded from environment.

/// Upload limit used when `MAX_UPLOAD_BYTES` is not set (32 MiB).
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Config {
    pub max_upload_bytes: usize,
    pub yara_rules_path: String,
}

impl Config {
    /// Reads the configuration from the environment.
    ///
    /// Panics at startup on an invalid `MAX_UPLOAD_BYTES`, rather than silently
    /// running with a limit the operator did not ask for.
    pub fn from_env() -> Self {
        let max_upload_bytes = parse_max_upload(std::env::var("MAX_UPLOAD_BYTES").ok().as_deref())
            .unwrap_or_else(|e| panic!("{e}"));
        let yara_rules_path =
            std::env::var("YARA_RULES_PATH").unwrap_or_else(|_| "./yara-rules".to_string());
        Self {
            max_upload_bytes,
            yara_rules_path,
        }
    }
}

/// Parses `MAX_UPLOAD_BYTES`: unset or blank gives the default, otherwise it must be
/// a positive integer number of bytes.
pub fn parse_max_upload(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(DEFAULT_MAX_UPLOAD_BYTES);
    };
    match raw.parse::<usize>() {
        Ok(0) => Err("MAX_UPLOAD_BYTES must be greater than 0".to_string()),
        Ok(n) => Ok(n),
        Err(_) => Err(format!(
            "MAX_UPLOAD_BYTES must be a positive number of bytes, got {raw:?}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_or_blank_uses_default() {
        assert_eq!(parse_max_upload(None), Ok(DEFAULT_MAX_UPLOAD_BYTES));
        assert_eq!(parse_max_upload(Some("  ")), Ok(DEFAULT_MAX_UPLOAD_BYTES));
    }

    #[test]
    fn valid_value_is_used() {
        assert_eq!(parse_max_upload(Some("1048576")), Ok(1_048_576));
        assert_eq!(parse_max_upload(Some(" 42 ")), Ok(42));
    }

    #[test]
    fn zero_is_rejected() {
        assert!(parse_max_upload(Some("0")).is_err());
    }

    #[test]
    fn garbage_is_rejected() {
        for raw in ["abc", "-1", "32MB", "1.5"] {
            assert!(
                parse_max_upload(Some(raw)).is_err(),
                "{raw} should be rejected"
            );
        }
    }
}
