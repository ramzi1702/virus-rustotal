//! Checks on what a user types when creating an account.
//!
//! Every value from the client is checked on the server, whatever the website already
//! checked: the API can be called by anything, not only by our pages.

use crate::error::ApiError;

/// Longest display name, matching the `VARCHAR(50)` column.
pub const NAME_MAX: usize = 50;
/// Shortest password accepted.
pub const PASSWORD_MIN: usize = 8;
/// Longest password accepted. Hashing a huge password costs the server time, so it is capped.
pub const PASSWORD_MAX: usize = 128;
/// Longest email, matching the `VARCHAR(255)` column.
const EMAIL_MAX: usize = 255;

fn invalid(message: &str) -> ApiError {
    ApiError::InvalidInput(message.to_string())
}

/// Trims the name and checks it is usable.
pub fn validate_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(invalid("name is required"));
    }
    if name.chars().count() > NAME_MAX {
        return Err(invalid("name is too long (50 characters at most)"));
    }
    if name.chars().any(char::is_control) {
        return Err(invalid("name contains invalid characters"));
    }
    Ok(name.to_string())
}

/// Trims the email, lower-cases it and checks its shape.
///
/// The check is simple on purpose: something before one `@`, and a domain with a dot in the
/// middle. Only sending a message can prove an address is real, and a full email grammar
/// would reject valid addresses.
pub fn normalize_email(raw: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_lowercase();

    let well_formed = email.len() <= EMAIL_MAX
        && !email.contains(char::is_whitespace)
        && match email.split_once('@') {
            Some((local, domain)) => {
                !local.is_empty()
                    && !domain.contains('@')
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
            }
            None => false,
        };

    if well_formed {
        Ok(email)
    } else {
        Err(invalid("email address is not valid"))
    }
}

/// Checks the length of a new password. It is never trimmed: spaces count.
pub fn validate_password(raw: &str) -> Result<(), ApiError> {
    let length = raw.chars().count();
    if length < PASSWORD_MIN {
        return Err(invalid("password must be at least 8 characters"));
    }
    if length > PASSWORD_MAX {
        return Err(invalid("password must be at most 128 characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_trimmed_and_kept() {
        assert_eq!(
            validate_name("  Youssef El Boukaili ").unwrap(),
            "Youssef El Boukaili"
        );
    }

    #[test]
    fn bad_names_are_refused() {
        assert!(validate_name("").is_err());
        assert!(validate_name("   ").is_err());
        assert!(validate_name(&"x".repeat(51)).is_err());
        assert!(validate_name("line\nbreak").is_err());
        assert!(validate_name(&"x".repeat(50)).is_ok());
    }

    #[test]
    fn an_email_is_trimmed_and_lower_cased() {
        assert_eq!(
            normalize_email("  Student@School.EXAMPLE ").unwrap(),
            "student@school.example"
        );
    }

    #[test]
    fn well_formed_emails_are_accepted() {
        for email in ["a@b.co", "first.last+tag@sub.example.org", "x@y.z.fr"] {
            assert!(normalize_email(email).is_ok(), "{email} should be accepted");
        }
    }

    #[test]
    fn malformed_emails_are_refused() {
        for email in [
            "",
            "plainaddress",
            "@no-local.com",
            "no-domain@",
            "no-dot@domain",
            "two@@signs.com",
            "a@b@c.com",
            "spa ce@x.com",
            "a@.leading-dot.com",
            "a@trailing-dot.com.",
        ] {
            assert!(
                normalize_email(email).is_err(),
                "{email:?} should be refused"
            );
        }
        assert!(normalize_email(&format!("{}@x.com", "a".repeat(250))).is_err());
    }

    #[test]
    fn password_length_is_bounded() {
        assert!(validate_password("short").is_err());
        assert!(validate_password("1234567").is_err());
        assert!(validate_password("12345678").is_ok());
        assert!(validate_password(&"x".repeat(128)).is_ok());
        assert!(validate_password(&"x".repeat(129)).is_err());
    }

    #[test]
    fn spaces_count_in_a_password() {
        // Eight spaces are eight characters: the password is not trimmed.
        assert!(validate_password("        ").is_ok());
    }
}
