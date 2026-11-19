//! Tests des comptes utilisateurs de vt-api (VR-51).
//!
//! Chaque test reçoit sa propre base PostgreSQL temporaire (`#[sqlx::test]`). Ils ont besoin
//! de PostgreSQL : lancez-les avec `make test-db`.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vt_api::{app::app, auth::hash_token, config::Config, state::AppState};
use vt_core::yara_scan::{YaraScanner, load_yara_rules};

const YARA_RULES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../yara-rules");
const PASSWORD: &str = "a long passphrase";

fn test_app(pool: PgPool) -> Router {
    let config = Config {
        max_upload_bytes: 1024 * 1024,
        yara_rules_path: YARA_RULES_DIR.to_string(),
    };
    let rules = load_yara_rules(YARA_RULES_DIR);
    let scanner = YaraScanner::from_source(&rules).expect("YARA rules should compile");
    app(AppState::new(config, scanner, pool))
}

fn json_request(
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn register(app: &Router, name: &str, email: &str, password: &str) -> (StatusCode, Value) {
    let body = json!({ "name": name, "email": email, "password": password });
    let (status, _, body) = send(
        app,
        json_request("POST", "/auth/register", Some(body), None),
    )
    .await;
    (status, body)
}

async fn login(app: &Router, email: &str, password: &str) -> (StatusCode, HeaderMap, Value) {
    let body = json!({ "email": email, "password": password });
    send(app, json_request("POST", "/auth/login", Some(body), None)).await
}

/// Registers an account and logs in. Returns the session token.
async fn signed_in(app: &Router, email: &str) -> String {
    let (status, _) = register(app, "Test User", email, PASSWORD).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, body) = login(app, email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    body["token"].as_str().unwrap().to_string()
}

// ---------- Inscription ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn register_creates_an_account_and_never_returns_the_password(pool: PgPool) {
    let app = test_app(pool);
    let (status, body) = register(&app, "  Alex Martin ", "Alex@School.EXAMPLE", PASSWORD).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["name"], "Alex Martin", "the name is trimmed");
    assert_eq!(
        body["email"], "alex@school.example",
        "the email is lower-cased"
    );
    assert!(body["id"].is_string());
    assert!(
        body.get("password").is_none(),
        "no password field in the answer"
    );
    assert!(!body.to_string().contains(PASSWORD));
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_database_holds_an_argon2_hash_and_not_the_password(pool: PgPool) {
    let app = test_app(pool.clone());
    register(&app, "Alex", "alex@school.example", PASSWORD).await;

    let stored: String = sqlx::query_scalar("SELECT password FROM users WHERE email = $1")
        .bind("alex@school.example")
        .fetch_one(&pool)
        .await
        .unwrap();

    assert!(
        stored.starts_with("$argon2id$"),
        "unexpected format: {stored}"
    );
    assert!(!stored.contains(PASSWORD));
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn two_accounts_with_the_same_password_get_different_hashes(pool: PgPool) {
    let app = test_app(pool.clone());
    register(&app, "A", "a@school.example", PASSWORD).await;
    register(&app, "B", "b@school.example", PASSWORD).await;

    let hashes: Vec<String> = sqlx::query_scalar("SELECT password FROM users ORDER BY email")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(hashes.len(), 2);
    assert_ne!(
        hashes[0], hashes[1],
        "each password gets its own random salt"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn registering_the_same_email_twice_returns_409_whatever_the_case(pool: PgPool) {
    let app = test_app(pool);
    let (first, _) = register(&app, "Alex", "alex@school.example", PASSWORD).await;
    assert_eq!(first, StatusCode::CREATED);

    let (again, body) = register(&app, "Other", "ALEX@School.Example", PASSWORD).await;
    assert_eq!(again, StatusCode::CONFLICT);
    assert!(body["error"].as_str().unwrap().contains("already exists"));
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn register_refuses_bad_input_with_a_clear_message(pool: PgPool) {
    let app = test_app(pool);

    let cases = [
        ("", "a@school.example", PASSWORD, "name is required"),
        (
            "Alex",
            "not-an-email",
            PASSWORD,
            "email address is not valid",
        ),
        ("Alex", "a@school.example", "short", "at least 8 characters"),
        (
            "Alex",
            "a@school.example",
            &"x".repeat(129),
            "at most 128 characters",
        ),
    ];
    for (name, email, password, expected) in cases {
        let (status, body) = register(&app, name, email, password).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "for {name:?} {email:?}");
        assert!(
            body["error"].as_str().unwrap().contains(expected),
            "expected {expected:?} in {body}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn register_with_a_missing_field_or_broken_json_is_a_json_client_error(pool: PgPool) {
    let app = test_app(pool);

    let (status, _, body) = send(
        &app,
        json_request(
            "POST",
            "/auth/register",
            Some(json!({ "email": "a@b.co" })),
            None,
        ),
    )
    .await;
    assert!(status.is_client_error(), "got {status}");
    assert!(body["error"].is_string());

    let broken = Request::post("/auth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let (status, _, body) = send(&app, broken).await;
    assert!(status.is_client_error(), "got {status}");
    assert!(body["error"].is_string());
}

// ---------- Connexion ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn login_returns_a_token_and_the_user(pool: PgPool) {
    let app = test_app(pool);
    register(&app, "Alex", "alex@school.example", PASSWORD).await;

    let (status, headers, body) = login(&app, "alex@school.example", PASSWORD).await;

    assert_eq!(status, StatusCode::OK);
    let token = body["token"].as_str().unwrap();
    assert_eq!(token.len(), 64);
    assert!(body["expires_at"].is_string());
    assert_eq!(body["user"]["email"], "alex@school.example");
    assert!(body["user"].get("password").is_none());
    assert_eq!(
        headers[header::CACHE_CONTROL],
        "no-store",
        "a token must never be cached"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn login_ignores_the_case_of_the_email(pool: PgPool) {
    let app = test_app(pool);
    register(&app, "Alex", "alex@school.example", PASSWORD).await;

    let (status, _, _) = login(&app, "  ALEX@School.Example ", PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn only_the_hash_of_the_token_is_stored(pool: PgPool) {
    let app = test_app(pool.clone());
    let token = signed_in(&app, "alex@school.example").await;

    let stored: Vec<String> = sqlx::query_scalar("SELECT token_hash FROM sessions")
        .fetch_all(&pool)
        .await
        .unwrap();

    assert_eq!(stored.len(), 1);
    assert_ne!(
        stored[0], token,
        "the token itself must not be in the database"
    );
    assert_eq!(stored[0], hash_token(&token));
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_wrong_password_and_an_unknown_email_get_the_same_answer(pool: PgPool) {
    let app = test_app(pool);
    register(&app, "Alex", "alex@school.example", PASSWORD).await;

    let (wrong_status, wrong_headers, wrong_body) =
        login(&app, "alex@school.example", "the wrong password").await;
    let (unknown_status, unknown_headers, unknown_body) =
        login(&app, "nobody@school.example", "the wrong password").await;

    assert_eq!(wrong_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        wrong_body, unknown_body,
        "the message must not reveal which emails exist"
    );
    assert_eq!(wrong_headers[header::WWW_AUTHENTICATE], "Bearer");
    assert_eq!(unknown_headers[header::WWW_AUTHENTICATE], "Bearer");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn input_that_cannot_be_a_login_is_also_just_a_401(pool: PgPool) {
    let app = test_app(pool);

    for (email, password) in [("", "x"), ("not-an-email", "x"), ("a@school.example", "")] {
        let (status, _, body) = login(&app, email, password).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "for {email:?}");
        assert_eq!(body["error"], "invalid email or password");
    }
}

// ---------- Session ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn me_returns_the_signed_in_account(pool: PgPool) {
    let app = test_app(pool);
    let token = signed_in(&app, "alex@school.example").await;

    let (status, _, body) = send(&app, json_request("GET", "/auth/me", None, Some(&token))).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["email"], "alex@school.example");
    assert!(body.get("password").is_none());
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn me_refuses_a_missing_or_invalid_token(pool: PgPool) {
    let app = test_app(pool);
    signed_in(&app, "alex@school.example").await;

    let (status, headers, _) = send(&app, json_request("GET", "/auth/me", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers[header::WWW_AUTHENTICATE], "Bearer");

    let guessed = "0".repeat(64);
    for token in ["garbage", guessed.as_str()] {
        let (status, _, _) = send(&app, json_request("GET", "/auth/me", None, Some(token))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "token {token:?}");
    }

    let basic = Request::get("/auth/me")
        .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send(&app, basic).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "only the Bearer scheme is accepted"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn logout_ends_the_session(pool: PgPool) {
    let app = test_app(pool.clone());
    let token = signed_in(&app, "alex@school.example").await;

    let (status, _, _) = send(
        &app,
        json_request("POST", "/auth/logout", None, Some(&token)),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _, _) = send(&app, json_request("GET", "/auth/me", None, Some(&token))).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the token no longer works"
    );

    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0, "the session row is gone");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn logout_without_a_token_is_a_401(pool: PgPool) {
    let app = test_app(pool);
    let (status, _, _) = send(&app, json_request("POST", "/auth/logout", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn logging_out_one_session_leaves_the_others_alone(pool: PgPool) {
    let app = test_app(pool);
    register(&app, "Alex", "alex@school.example", PASSWORD).await;
    let (_, _, first) = login(&app, "alex@school.example", PASSWORD).await;
    let (_, _, second) = login(&app, "alex@school.example", PASSWORD).await;
    let first = first["token"].as_str().unwrap();
    let second = second["token"].as_str().unwrap();
    assert_ne!(first, second, "each login gets its own token");

    send(
        &app,
        json_request("POST", "/auth/logout", None, Some(first)),
    )
    .await;

    let (status, _, _) = send(&app, json_request("GET", "/auth/me", None, Some(second))).await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn an_expired_session_is_refused_and_cleaned_up(pool: PgPool) {
    let app = test_app(pool.clone());
    let token = signed_in(&app, "alex@school.example").await;

    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();

    let (status, _, _) = send(&app, json_request("GET", "/auth/me", None, Some(&token))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The next login removes the expired rows.
    login(&app, "alex@school.example", PASSWORD).await;
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE expires_at < now()")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn deleting_an_account_deletes_its_sessions(pool: PgPool) {
    let app = test_app(pool.clone());
    signed_in(&app, "alex@school.example").await;

    sqlx::query("DELETE FROM users")
        .execute(&pool)
        .await
        .unwrap();

    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

// ---------- Protection contre les essais de mots de passe ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn repeated_failures_lock_the_login_even_for_the_right_password(pool: PgPool) {
    let app = test_app(pool);
    register(&app, "Alex", "alex@school.example", PASSWORD).await;

    for attempt in 1..=5 {
        let (status, _, _) = login(&app, "alex@school.example", "wrong password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}");
    }

    let (status, headers, body) = login(&app, "alex@school.example", PASSWORD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "locked: {body}");
    let wait: u64 = headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (1..=900).contains(&wait),
        "Retry-After is in seconds: {wait}"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn locking_one_email_does_not_lock_another(pool: PgPool) {
    let app = test_app(pool);
    register(&app, "A", "a@school.example", PASSWORD).await;
    register(&app, "B", "b@school.example", PASSWORD).await;

    for _ in 0..5 {
        login(&app, "a@school.example", "wrong password").await;
    }
    let (locked, _, _) = login(&app, "a@school.example", PASSWORD).await;
    let (other, _, _) = login(&app, "b@school.example", PASSWORD).await;

    assert_eq!(locked, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(other, StatusCode::OK);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_good_login_resets_the_failure_count(pool: PgPool) {
    let app = test_app(pool);
    register(&app, "Alex", "alex@school.example", PASSWORD).await;

    for _ in 0..4 {
        login(&app, "alex@school.example", "wrong password").await;
    }
    let (status, _, _) = login(&app, "alex@school.example", PASSWORD).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "four failures are still below the limit"
    );

    // The series started again: four more failures do not lock the account.
    for _ in 0..4 {
        login(&app, "alex@school.example", "wrong password").await;
    }
    let (status, _, _) = login(&app, "alex@school.example", PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn unknown_emails_are_limited_too(pool: PgPool) {
    // Otherwise the limit itself would reveal which emails have an account.
    let app = test_app(pool);
    for _ in 0..5 {
        login(&app, "nobody@school.example", "whatever").await;
    }
    let (status, _, _) = login(&app, "nobody@school.example", "whatever").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

// ---------- Navigateur ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_browser_may_send_the_authorization_header(pool: PgPool) {
    // Without this the web app's requests with a token are blocked before they leave.
    let app = test_app(pool);
    let preflight = Request::builder()
        .method("OPTIONS")
        .uri("/auth/me")
        .header(header::ORIGIN, "http://localhost:5173")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
        .body(Body::empty())
        .unwrap();

    let (status, headers, _) = send(&app, preflight).await;

    assert!(status.is_success(), "got {status}");
    let allowed = headers[header::ACCESS_CONTROL_ALLOW_HEADERS]
        .to_str()
        .unwrap()
        .to_lowercase();
    assert!(allowed.contains("authorization"), "allowed: {allowed}");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_api_documents_the_account_routes(pool: PgPool) {
    let app = test_app(pool);
    let (status, _, spec) = send(
        &app,
        json_request("GET", "/api-docs/openapi.json", None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for (path, method) in [
        ("/auth/register", "post"),
        ("/auth/login", "post"),
        ("/auth/logout", "post"),
        ("/auth/me", "get"),
    ] {
        assert!(
            spec["paths"][path][method].is_object(),
            "{method} {path} is not documented"
        );
    }
    assert!(
        spec["components"]["securitySchemes"]["bearer"].is_object(),
        "the bearer scheme is declared, so Swagger UI shows an Authorize button"
    );
}
