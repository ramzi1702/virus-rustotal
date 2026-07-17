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
}
