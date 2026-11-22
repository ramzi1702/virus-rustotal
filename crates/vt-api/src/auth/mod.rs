//! User accounts (VR-51): password hashing, session tokens, input checks, the limit on failed
//! logins, and the extractors that tell a handler who is signed in.

mod admin;
mod extract;
mod limiter;
mod password;
mod token;
mod validate;

pub use admin::ensure_admin;
pub use extract::{AuthUser, OptionalAuth, authenticate, bearer_token, viewer_id};
pub use limiter::LoginLimiter;
pub use password::{hash_password, verify_dummy, verify_password};
pub use token::{SESSION_TTL_HOURS, hash_token, new_token};
pub use validate::{PASSWORD_MAX, normalize_email, validate_name, validate_password};
