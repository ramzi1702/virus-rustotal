//! `vt-core` is the core library of the VirusTotal-like Rust scanner.
//!
//! It provides interfaces and implementations for analyzing files, computing cryptographic
//! hashes, performing locality-sensitive fuzzy hashing (TLSH), executing signature-based
//! rules using YARA-X, extracting file-format-specific metadata (PE, ELF, PDF, ZIP, Images),
//! pulling out suspicious printable strings (URLs, IPs, registry keys, API names),
//! correlating scan reports to find similar files, and removing active content from
//! documents (CDR).

pub mod analysis;
pub mod cdr;
pub mod correlation;
pub mod error;
pub mod fuzzy;
pub mod hashing;
pub mod metadata;
pub mod models;
pub mod strings;
pub mod yara_scan;

/// Returns the static name of the core scanning engine.
///
/// # Examples
///
/// ```
/// let name = vt_core::core_name();
/// assert_eq!(name, "vt-core");
/// ```
pub fn core_name() -> &'static str {
    "vt-core"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = core_name();
        assert_eq!(result, "vt-core");
    }
}
