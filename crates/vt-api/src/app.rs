use axum::{
    Router,
    extract::DefaultBodyLimit,
    middleware,
    routing::{delete, get, post},
};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::openapi::ApiDoc;
use crate::routes::{
    admin::delete_anonymous_scans,
    auth::{login, logout, me, register},
    health::health_check,
    leaderboard::{files_leaderboard, users_leaderboard},
    scans::{delete_scan, get_scan, get_scan_correlations, list_scans, upload_file},
    urls::check_url_route,
};
use crate::state::AppState;

use crate::cors::cors_layer_from_env;
use crate::security::{
    MAX_CONCURRENT_PASSWORD_CHECKS, MAX_CONCURRENT_UPLOADS, MAX_CONCURRENT_URL_CHECKS,
    busy_limiter, security_headers, upload_limiter,
};

/// Room left on top of `MAX_UPLOAD_BYTES` for the multipart framing (boundaries,
/// part headers, extra form fields), so a file of exactly the limit still fits in the
/// request body. The file itself is checked against the exact limit in `upload_file`.
pub const MULTIPART_OVERHEAD: usize = 64 * 1024;

pub fn app(state: AppState) -> Router {
    let body_limit = state
        .config
        .max_upload_bytes
        .saturating_add(MULTIPART_OVERHEAD);

    let home_routes = Router::new().route("/health", get(health_check));

    let scans_routes = Router::new()
        .route(
            "/scans/upload",
            post(upload_file)
                .layer(DefaultBodyLimit::max(body_limit))
                .layer(middleware::from_fn(upload_limiter(MAX_CONCURRENT_UPLOADS))),
        )
        .route("/scans", get(list_scans))
        .route("/scans/anonymous", delete(delete_anonymous_scans))
        .route("/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/scans/{id}/correlations", get(get_scan_correlations));

    // VR-113: sign-up and login hash a password with Argon2 (slow on purpose), so only a
    // few may run at once, whatever the account.
    let password_limit = middleware::from_fn(busy_limiter(
        MAX_CONCURRENT_PASSWORD_CHECKS,
        "too many sign-ins in progress, retry in a few seconds",
    ));
    let auth_routes = Router::new()
        .route(
            "/auth/register",
            post(register).layer(password_limit.clone()),
        )
        .route("/auth/login", post(login).layer(password_limit))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me));

    let leaderboard_routes = Router::new()
        .route("/leaderboard/users", get(users_leaderboard))
        .route("/leaderboard/files", get(files_leaderboard));

    // VR-113: each check makes the server fetch an outside site, so the number running at
    // once is capped (the API must not become a tool to flood other sites).
    let urls_routes = Router::new().route(
        "/urls/check",
        post(check_url_route).layer(middleware::from_fn(busy_limiter(
            MAX_CONCURRENT_URL_CHECKS,
            "too many URL checks in progress, retry in a few seconds",
        ))),
    );

    home_routes
        .merge(scans_routes)
        .merge(auth_routes)
        .merge(urls_routes)
        .merge(leaderboard_routes)
        .with_state(state)
        // VR-53 : Swagger UI sur /swagger-ui/, spec sur /api-docs/openapi.json
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
        // VR-113 : en-têtes de sécurité sur toutes les réponses
        .layer(middleware::from_fn(security_headers))
        .layer(cors_layer_from_env())
}
