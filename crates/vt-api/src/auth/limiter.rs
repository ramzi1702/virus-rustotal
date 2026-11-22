//! Limit on failed logins, against password guessing.
//!
//! Without a limit, an attacker can try thousands of passwords per second against one
//! account. Here, after a few failures for an email the logins for it are refused for a
//! while, so guessing becomes far too slow to be useful.
//!
//! Trade-off, on purpose: the limit is per email, not per address of the caller. Someone can
//! therefore lock a known email out for a few minutes by failing on it. We accept that, since
//! a per-address limit is easy to dodge and unreliable behind a proxy.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Failed logins in a row allowed before the email is locked.
pub const MAX_FAILURES: u32 = 5;
/// How long the lock lasts.
pub const LOCK_DURATION: Duration = Duration::from_secs(15 * 60);
/// When the table holds more emails than this, expired entries are removed. It stops a
/// stream of made-up emails from growing the memory without end.
const CLEANUP_THRESHOLD: usize = 10_000;

struct Attempts {
    failures: u32,
    /// When the first failure of the current series happened.
    since: Instant,
}

pub struct LoginLimiter {
    max_failures: u32,
    window: Duration,
    attempts: Mutex<HashMap<String, Attempts>>,
}

impl LoginLimiter {
    pub fn new(max_failures: u32, window: Duration) -> Self {
        Self {
            max_failures,
            window,
            attempts: Mutex::new(HashMap::new()),
        }
    }

    /// Fine to try? `Err` carries the number of seconds to wait.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        let attempts = self.attempts.lock().unwrap();
        match attempts.get(key) {
            Some(a) if a.failures >= self.max_failures => {
                let elapsed = a.since.elapsed();
                if elapsed < self.window {
                    Err((self.window - elapsed).as_secs().max(1))
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    /// Records a failed login. A new series starts when the previous one is out of date.
    pub fn record_failure(&self, key: &str) {
        let mut attempts = self.attempts.lock().unwrap();

        if attempts.len() >= CLEANUP_THRESHOLD {
            let window = self.window;
            attempts.retain(|_, a| a.since.elapsed() < window);
        }

        let entry = attempts.entry(key.to_string()).or_insert(Attempts {
            failures: 0,
            since: Instant::now(),
        });
        if entry.since.elapsed() >= self.window {
            entry.failures = 0;
            entry.since = Instant::now();
        }
        entry.failures += 1;
    }

    /// Forgets the failures of an email after a successful login.
    pub fn reset(&self, key: &str) {
        self.attempts.lock().unwrap().remove(key);
    }
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new(MAX_FAILURES, LOCK_DURATION)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logins_are_allowed_until_the_limit() {
        let limiter = LoginLimiter::new(3, Duration::from_secs(60));
        for _ in 0..2 {
            assert!(limiter.check("a@x.com").is_ok());
            limiter.record_failure("a@x.com");
        }
        assert!(
            limiter.check("a@x.com").is_ok(),
            "two failures: not locked yet"
        );
        limiter.record_failure("a@x.com");
        assert!(limiter.check("a@x.com").is_err(), "three failures: locked");
    }

    #[test]
    fn the_wait_is_reported_in_seconds() {
        let limiter = LoginLimiter::new(1, Duration::from_secs(60));
        limiter.record_failure("a@x.com");
        let wait = limiter.check("a@x.com").unwrap_err();
        assert!((1..=60).contains(&wait), "unexpected wait: {wait}");
    }

    #[test]
    fn one_email_locked_does_not_lock_another() {
        let limiter = LoginLimiter::new(1, Duration::from_secs(60));
        limiter.record_failure("a@x.com");
        assert!(limiter.check("a@x.com").is_err());
        assert!(limiter.check("b@x.com").is_ok());
    }

    #[test]
    fn a_successful_login_clears_the_failures() {
        let limiter = LoginLimiter::new(2, Duration::from_secs(60));
        limiter.record_failure("a@x.com");
        limiter.reset("a@x.com");
        limiter.record_failure("a@x.com");
        assert!(
            limiter.check("a@x.com").is_ok(),
            "the counter started again at zero"
        );
    }

    #[test]
    fn the_lock_ends_after_the_window() {
        let limiter = LoginLimiter::new(1, Duration::from_millis(50));
        limiter.record_failure("a@x.com");
        assert!(limiter.check("a@x.com").is_err());
        std::thread::sleep(Duration::from_millis(80));
        assert!(limiter.check("a@x.com").is_ok());
        // And a new failure starts a fresh series instead of adding to the old one.
        limiter.record_failure("a@x.com");
        assert!(limiter.check("a@x.com").is_err());
    }

    #[test]
    fn the_default_is_five_failures() {
        let limiter = LoginLimiter::default();
        for _ in 0..4 {
            limiter.record_failure("a@x.com");
        }
        assert!(limiter.check("a@x.com").is_ok());
        limiter.record_failure("a@x.com");
        assert!(limiter.check("a@x.com").is_err());
    }
}
