//! Security layers wrapped around every API response (VR-113).
//!
//! - HTTP security headers: they tell the browser not to guess content types,
//!   not to frame the API, not to run scripts from a JSON answer, and not to cache
//!   scan reports.
//! - A cap on simultaneous uploads: each upload is analysed on a CPU-bound thread,
//!   so a burst of large files could saturate the server (denial of service).

use std::sync::Arc;

use axum::{
    Json,
    extract::Request,
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use tokio::sync::Semaphore;

/// Swagger UI is the only HTML the API serves; it needs its own scripts and styles.
const SWAGGER_PREFIX: &str = "/swagger-ui";

/// JSON answers never need to load or run anything.
const API_CSP: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Swagger UI loads its own bundled scripts and styles, and calls the API itself.
const SWAGGER_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Uploads analysed at the same time. Further uploads get a 503 instead of queueing.
pub const MAX_CONCURRENT_UPLOADS: usize = 4;
/// URL checks running at the same time. Each one makes the server fetch an outside site
/// (up to several redirects), so without a cap the API could be used to flood other sites.
pub const MAX_CONCURRENT_URL_CHECKS: usize = 8;
/// Sign-ups and logins running at the same time. Each one hashes a password with Argon2,
/// which is slow on purpose: a burst of them could take all the CPU.
pub const MAX_CONCURRENT_PASSWORD_CHECKS: usize = 8;

/// Adds the security headers to every response.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let is_swagger = req.uri().path().starts_with(SWAGGER_PREFIX);
    let mut res = next.run(req).await;
    let headers = res.headers_mut();

    let csp = if is_swagger { SWAGGER_CSP } else { API_CSP };
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-site"),
    );
    if !is_swagger {
        // Scan reports describe files people uploaded: keep them out of shared caches.
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// Builds the middleware that refuses an upload when [`MAX_CONCURRENT_UPLOADS`] are
/// already running. The permit is held until the response is ready.
pub fn upload_limiter(
    max: usize,
) -> impl Fn(Request, Next) -> std::pin::Pin<Box<dyn Future<Output = Response> + Send>> + Clone {
    busy_limiter(max, "too many uploads in progress, retry in a few seconds")
}

/// Builds a middleware that lets at most `max` requests of a route run at the same time
/// and answers the others at once with a 503 and `Retry-After`, instead of queueing them.
pub fn busy_limiter(
    max: usize,
    message: &'static str,
) -> impl Fn(Request, Next) -> std::pin::Pin<Box<dyn Future<Output = Response> + Send>> + Clone {
    let slots = Arc::new(Semaphore::new(max));
    move |req: Request, next: Next| {
        let slots = Arc::clone(&slots);
        Box::pin(async move {
            match slots.try_acquire_owned() {
                Ok(_permit) => next.run(req).await,
                Err(_) => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "5")],
                    Json(json!({ "error": message })),
                )
                    .into_response(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, middleware, routing::get};
    use tower::ServiceExt;

    fn router(max_uploads: usize) -> Router {
        Router::new()
            .route("/upload", get(|| async { "ok" }))
            .layer(middleware::from_fn(upload_limiter(max_uploads)))
            .layer(middleware::from_fn(security_headers))
    }

    #[tokio::test]
    async fn upload_is_refused_with_503_when_no_slot_is_free() {
        let res = router(0)
            .oneshot(Request::get("/upload").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res.headers()[header::RETRY_AFTER], "5");
        // Even a refusal carries the security headers.
        assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    #[tokio::test]
    async fn upload_goes_through_when_a_slot_is_free() {
        let res = router(1)
            .oneshot(Request::get("/upload").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_busy_route_answers_503_with_its_own_message() {
        let router = Router::new()
            .route("/urls/check", get(|| async { "ok" }))
            .layer(middleware::from_fn(busy_limiter(0, "too many URL checks")));
        let res = router
            .oneshot(Request::get("/urls/check").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body, r#"{"error":"too many URL checks"}"#);
    }
}
