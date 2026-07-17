//! Cryptographic checksum computations.
//!
//! This module handles the generation of standard cryptographic checksums (MD5, SHA-1,
//! SHA-256, and BLAKE3) of target files using optimized cryptographic library crates.

use crate::models::FileHashes;
use blake3;
use hex;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Computes cryptographic hashes (MD5, SHA-1, SHA-256, and BLAKE3) of a byte stream in a single pass.
///
/// Reads from the provided reader in chunks, updating all hashers concurrently.
/// Returns a tuple of hex-encoded hashes: `(md5, sha1, sha256, blake3)`.
pub fn calculate_hashes_from_reader<R: Read>(
    mut reader: R,
) -> io::Result<(String, String, String, String)> {
    let mut md5_hasher = Md5::new();
    let mut sha1_hasher = Sha1::new();
    let mut sha256_hasher = Sha256::new();
    let mut blake3_hasher = blake3::Hasher::new();

    let mut buffer = [0u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let chunk = &buffer[..count];
        md5_hasher.update(chunk);
        sha1_hasher.update(chunk);
        sha256_hasher.update(chunk);
        blake3_hasher.update(chunk);
    }

    let md5_hex = hex::encode(md5_hasher.finalize());
    let sha1_hex = hex::encode(sha1_hasher.finalize());
    let sha256_hex = hex::encode(sha256_hasher.finalize());
    let blake3_hex = blake3_hasher.finalize().to_hex().to_string();

    Ok((md5_hex, sha1_hex, sha256_hex, blake3_hex))
}

/// Computes the cryptographic `FileHashes` for a local file.
///
/// Opens the file and computes all hashes in a single pass. Sets `tlsh` to `None`.
pub fn calculate_file_hashes<P: AsRef<Path>>(path: P) -> io::Result<FileHashes> {
    let file = File::open(&path)?;
    let (md5, sha1, sha256, blake3) = calculate_hashes_from_reader(file)?;

    Ok(FileHashes {
        md5,
        sha1,
        sha256,
        blake3,
        tlsh: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_hashes_empty() {
        let input: &[u8] = &[];
        let (md5, sha1, sha256, blake3) = calculate_hashes_from_reader(input).unwrap();

        assert_eq!(md5, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            blake3,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn test_calculate_hashes_hello_world() {
        let input = b"hello world";
        let (md5, sha1, sha256, blake3) = calculate_hashes_from_reader(&input[..]).unwrap();

        assert_eq!(md5, "5eb63bbbe01eeed093cb22bb8f5acdc3");
        assert_eq!(sha1, "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed");
        assert_eq!(
            sha256,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(
            blake3,
            "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24"
        );
    }

    #[test]
    fn test_calculate_file_hashes_on_empty_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("empty.bin");
        File::create(&file_path).unwrap();

        let hashes = calculate_file_hashes(&file_path).unwrap();
        assert_eq!(hashes.md5, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hashes.sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hashes.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hashes.blake3,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(hashes.tlsh, None);
    }
}
