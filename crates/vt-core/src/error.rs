//! Error types for the core scanning library.
//!
//! This module defines custom error types using the `thiserror` crate to classify
//! parsing errors, filesystem failures, hashing errors, and YARA match engine failures.

use thiserror::Error;

/// Custom error types representing faults during scanning or parsing.
#[derive(Error, Debug)]
pub enum Error {
    /// An I/O error occurred while reading target files.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// An error occurred during file format metadata extraction.
    #[error("Metadata extraction error: {0}")]
    Metadata(String),

    /// An error occurred during fuzzy hashing calculations.
    #[error("Fuzzy hashing error: {0}")]
    Fuzzy(String),

    /// An error occurred in the YARA scanner or rule parsing.
    #[error("YARA error: {0}")]
    Yara(String),

    /// An error occurred while sanitizing a document (CDR).
    #[error("Sanitization error: {0}")]
    Cdr(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_messages() {
        assert_eq!(
            Error::Metadata("bad header".into()).to_string(),
            "Metadata extraction error: bad header"
        );
        assert_eq!(
            Error::Fuzzy("too short".into()).to_string(),
            "Fuzzy hashing error: too short"
        );
        assert_eq!(
            Error::Yara("syntax".into()).to_string(),
            "YARA error: syntax"
        );
    }

    #[test]
    fn test_io_error_converts_with_from() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let err: Error = io.into();
        assert!(matches!(err, Error::Io(_)));
        assert_eq!(err.to_string(), "I/O error: gone");
    }
}
