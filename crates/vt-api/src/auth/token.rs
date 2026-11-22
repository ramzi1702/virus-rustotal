//! Session tokens.
//!
//! At login the client receives a random token and sends it back on later requests. The
//! server keeps only the SHA-256 hash of each token, so a leaked copy of the database cannot
//! be used to sign in as someone.

use argon2::password_hash::rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

/// How long a login lasts, in hours.
pub const SESSION_TTL_HOURS: i64 = 24;

/// A new session token: 32 random bytes from the operating system, as 64 hex characters.
/// That is 256 bits, far too many to guess.
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// SHA-256 of a token, as hex. This is what the database stores and compares.
///
/// A fast hash is fine here, unlike for passwords: a token is long and random, so it cannot
/// be guessed, and there is nothing to slow down.
pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_64_hex_characters() {
        let token = new_token();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn tokens_are_all_different() {
        let tokens: std::collections::HashSet<String> = (0..200).map(|_| new_token()).collect();
        assert_eq!(tokens.len(), 200);
    }

    #[test]
    fn the_hash_is_the_known_sha256_of_the_token() {
        // SHA-256("abc"), a published test vector.
        assert_eq!(
            hash_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn the_hash_is_not_the_token() {
        let token = new_token();
        assert_ne!(hash_token(&token), token);
        assert_eq!(hash_token(&token), hash_token(&token));
    }
}
