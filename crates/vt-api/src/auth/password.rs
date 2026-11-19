//! Password hashing with Argon2id.
//!
//! A password is never stored. We store a hash: a one-way fingerprint that cannot be turned
//! back into the password, but can be recomputed from it to check a login attempt.

use std::sync::LazyLock;

use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};

use crate::error::ApiError;

/// Hashes a password with Argon2id and a fresh random salt.
///
/// The result is one string (the PHC format) holding the algorithm, its settings, the salt
/// and the hash, so it is all that has to be stored. The salt makes two identical passwords
/// produce different hashes. Hashing takes tens of milliseconds on purpose, to make guessing
/// slow, so callers run it with `spawn_blocking`.
pub fn hash_password(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("password hashing failed: {e}")))
}

/// True when `password` matches the stored hash. A stored value that is not a valid hash
/// counts as a mismatch.
pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    match PasswordHash::new(stored_hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// A valid hash of a throw-away password, computed once on first use.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    hash_password("password-used-only-for-timing").expect("hashing a constant cannot fail")
});

/// Does the same work as a real check, against a hash nobody owns.
///
/// When a login names an email that has no account, we still spend the same time hashing, so
/// the answer arrives as slowly as for a wrong password. Otherwise the response time would
/// tell an attacker which emails have accounts.
pub fn verify_dummy(password: &str) {
    let _ = verify_password(password, &DUMMY_HASH);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_is_not_the_password_and_is_argon2id() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"), "unexpected format: {hash}");
        assert!(!hash.contains("correct horse battery"));
    }

    #[test]
    fn the_right_password_verifies_and_a_wrong_one_does_not() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(verify_password("correct horse battery", &hash));
        assert!(!verify_password("correct horse batterY", &hash));
        assert!(!verify_password("", &hash));
    }

    #[test]
    fn the_same_password_gets_a_different_hash_each_time() {
        // A random salt per password: two users with the same password look different.
        let a = hash_password("same password").unwrap();
        let b = hash_password("same password").unwrap();
        assert_ne!(a, b);
        assert!(verify_password("same password", &a));
        assert!(verify_password("same password", &b));
    }

    #[test]
    fn a_stored_value_that_is_not_a_hash_never_matches() {
        assert!(!verify_password("anything", "not a hash"));
        assert!(!verify_password("anything", ""));
    }

    #[test]
    fn the_dummy_check_runs_without_panicking() {
        verify_dummy("whatever the client sent");
    }
}
