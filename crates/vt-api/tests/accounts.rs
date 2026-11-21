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

// ---------- Mes scans (VR-114) ----------

const BOUNDARY: &str = "vt-api-accounts-boundary";

fn upload_request(filename: &str, content: &[u8], token: Option<&str>) -> Request<Body> {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(content);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());

    let mut builder = Request::post("/scans/upload").header(
        header::CONTENT_TYPE,
        format!("multipart/form-data; boundary={BOUNDARY}"),
    );
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    builder.body(Body::from(body)).unwrap()
}

/// Uploads a file (anonymously when `token` is `None`). Returns the scan id.
async fn upload(app: &Router, filename: &str, content: &[u8], token: Option<&str>) -> String {
    let (status, _, body) = send(app, upload_request(filename, content, token)).await;
    assert_eq!(status, StatusCode::CREATED, "upload failed: {body}");
    body["id"].as_str().unwrap().to_string()
}

fn names(body: &Value) -> Vec<&str> {
    body.as_array()
        .unwrap()
        .iter()
        .map(|report| report["file_name"].as_str().unwrap())
        .collect()
}

fn total(headers: &HeaderMap) -> &str {
    headers["x-total-count"].to_str().unwrap()
}

async fn owner_of(pool: &PgPool, scan_id: &str) -> Option<String> {
    sqlx::query_scalar::<_, Option<uuid::Uuid>>("SELECT user_id FROM scans WHERE id = $1::uuid")
        .bind(scan_id)
        .fetch_one(pool)
        .await
        .unwrap()
        .map(|id| id.to_string())
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_scan_uploaded_while_signed_in_belongs_to_the_user(pool: PgPool) {
    let app = test_app(pool.clone());
    let token = signed_in(&app, "alex@school.example").await;
    let (_, _, me) = send(&app, json_request("GET", "/auth/me", None, Some(&token))).await;

    let scan = upload(&app, "mine.txt", b"my file", Some(&token)).await;

    assert_eq!(
        owner_of(&pool, &scan).await,
        Some(me["id"].as_str().unwrap().to_string())
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn an_anonymous_upload_has_no_owner_and_still_works(pool: PgPool) {
    let app = test_app(pool.clone());

    let scan = upload(&app, "anonymous.txt", b"nobody's file", None).await;

    assert_eq!(owner_of(&pool, &scan).await, None);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_wrong_token_on_upload_is_refused_and_nothing_is_stored(pool: PgPool) {
    // Treating it as anonymous would quietly keep the scan out of the user's history.
    let app = test_app(pool.clone());

    let (status, _, body) = send(
        &app,
        upload_request("x.txt", b"data", Some(&"0".repeat(64))),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "authentication required");
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scans")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn mine_lists_only_the_scans_of_the_signed_in_user(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    let sam = signed_in(&app, "sam@school.example").await;

    upload(&app, "alex-1.txt", b"alex one", Some(&alex)).await;
    upload(&app, "alex-2.txt", b"alex two", Some(&alex)).await;
    upload(&app, "sam-1.txt", b"sam one", Some(&sam)).await;
    upload(&app, "anonymous.txt", b"nobody", None).await;

    let (status, headers, body) = send(
        &app,
        json_request(
            "GET",
            "/scans?mine=true&sort=file_name&order=asc",
            None,
            Some(&alex),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        names(&body),
        ["alex-1.txt", "alex-2.txt"],
        "only Alex's scans"
    );
    assert_eq!(total(&headers), "2");

    let (_, headers, body) = send(
        &app,
        json_request("GET", "/scans?mine=true", None, Some(&sam)),
    )
    .await;
    assert_eq!(names(&body), ["sam-1.txt"], "only Sam's scans");
    assert_eq!(total(&headers), "1");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_public_list_still_shows_every_scan(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    upload(&app, "alex.txt", b"alex", Some(&alex)).await;
    upload(&app, "anonymous.txt", b"nobody", None).await;

    for uri in ["/scans", "/scans?mine=false"] {
        let (_, headers, _) = send(&app, json_request("GET", uri, None, None)).await;
        assert_eq!(total(&headers), "2", "for {uri}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn mine_needs_a_valid_token(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    upload(&app, "alex.txt", b"alex", Some(&alex)).await;

    let (status, _, _) = send(&app, json_request("GET", "/scans?mine=true", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no token");

    let (status, _, _) = send(
        &app,
        json_request("GET", "/scans?mine=true", None, Some("garbage")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong token");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_stale_token_does_not_break_the_public_list(pool: PgPool) {
    // The page that shows every scan must keep working for someone whose session expired.
    let app = test_app(pool);
    upload(&app, "anonymous.txt", b"nobody", None).await;

    let (status, headers, _) = send(
        &app,
        json_request("GET", "/scans", None, Some(&"f".repeat(64))),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(total(&headers), "1");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn mine_works_with_search_sort_and_paging(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    let sam = signed_in(&app, "sam@school.example").await;
    for n in 1..=5 {
        upload(
            &app,
            &format!("alex-{n}.txt"),
            format!("alex {n}").as_bytes(),
            Some(&alex),
        )
        .await;
    }
    upload(&app, "alex-report.txt", b"report", Some(&alex)).await;
    upload(&app, "sam-report.txt", b"sam report", Some(&sam)).await;

    // Paging: the total counts Alex's scans only, whatever the page.
    let uri = "/scans?mine=true&sort=file_name&order=asc&limit=2&offset=2";
    let (_, headers, body) = send(&app, json_request("GET", uri, None, Some(&alex))).await;
    // Sorted: alex-1 .. alex-5, alex-report. Skipping two starts at the third.
    assert_eq!(names(&body), ["alex-3.txt", "alex-4.txt"]);
    assert_eq!(total(&headers), "6");

    // Search stays inside Alex's scans: Sam's "report" file never shows up.
    let (_, headers, body) = send(
        &app,
        json_request("GET", "/scans?mine=true&q=report", None, Some(&alex)),
    )
    .await;
    assert_eq!(names(&body), ["alex-report.txt"]);
    assert_eq!(total(&headers), "1");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_user_with_no_scans_gets_an_empty_list(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    upload(&app, "anonymous.txt", b"nobody", None).await;

    let (status, headers, _) = send(
        &app,
        json_request("GET", "/scans?mine=true", None, Some(&alex)),
    )
    .await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(total(&headers), "0");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn deleting_an_account_keeps_its_scans_without_an_owner(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = signed_in(&app, "alex@school.example").await;
    let scan = upload(&app, "alex.txt", b"alex", Some(&alex)).await;

    sqlx::query("DELETE FROM users")
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        owner_of(&pool, &scan).await,
        None,
        "the scan stays, but is nobody's"
    );
    let (status, _, _) = send(
        &app,
        json_request("GET", &format!("/scans/{scan}"), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

// ---------- Deleting a scan: owner only (VR-104) ----------

async fn delete_scan(
    app: &Router,
    scan: &str,
    token: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    send(
        app,
        json_request("DELETE", &format!("/scans/{scan}"), None, token),
    )
    .await
}

async fn get_scan(app: &Router, scan: &str, token: Option<&str>) -> (StatusCode, Value) {
    let (status, _, body) = send(
        app,
        json_request("GET", &format!("/scans/{scan}"), None, token),
    )
    .await;
    (status, body)
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_owner_can_delete_their_scan(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    let scan = upload(&app, "alex.txt", b"alex", Some(&alex)).await;

    let (status, _, _) = delete_scan(&app, &scan, Some(&alex)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    assert_eq!(get_scan(&app, &scan, None).await.0, StatusCode::NOT_FOUND);
    let (status, _, body) = delete_scan(&app, &scan, Some(&alex)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "deleting twice: {body}");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn someone_else_cannot_delete_a_scan(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    let sam = signed_in(&app, "sam@school.example").await;
    let scan = upload(&app, "alex.txt", b"alex", Some(&alex)).await;

    let (status, _, body) = delete_scan(&app, &scan, Some(&sam)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "you can only delete your own scans");
    assert_eq!(
        get_scan(&app, &scan, None).await.0,
        StatusCode::OK,
        "still there"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn nobody_can_delete_an_anonymous_scan(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    let scan = upload(&app, "anonymous.txt", b"nobody's", None).await;

    assert_eq!(
        delete_scan(&app, &scan, Some(&alex)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(get_scan(&app, &scan, None).await.0, StatusCode::OK);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn delete_needs_a_valid_token(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    let scan = upload(&app, "alex.txt", b"alex", Some(&alex)).await;

    let (status, headers, _) = delete_scan(&app, &scan, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers[header::WWW_AUTHENTICATE], "Bearer");

    let (status, _, _) = delete_scan(&app, &scan, Some("not-a-real-token")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(get_scan(&app, &scan, None).await.0, StatusCode::OK);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn deleting_an_unknown_scan_is_a_404(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;

    let unknown = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        delete_scan(&app, &unknown, Some(&alex)).await.0,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn is_mine_tells_each_viewer_which_scans_they_can_delete(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    let sam = signed_in(&app, "sam@school.example").await;
    let scan = upload(&app, "alex.txt", b"alex", Some(&alex)).await;
    upload(&app, "anonymous.txt", b"nobody's", None).await;

    assert_eq!(get_scan(&app, &scan, Some(&alex)).await.1["is_mine"], true);
    assert_eq!(get_scan(&app, &scan, Some(&sam)).await.1["is_mine"], false);
    assert_eq!(get_scan(&app, &scan, None).await.1["is_mine"], false);

    // The public list marks the viewer's own scans only.
    let (status, _, body) = send(&app, json_request("GET", "/scans", None, Some(&alex))).await;
    assert_eq!(status, StatusCode::OK);
    let marks: Vec<(&str, bool)> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["file_name"].as_str().unwrap(),
                r["is_mine"].as_bool().unwrap(),
            )
        })
        .collect();
    assert!(marks.contains(&("alex.txt", true)), "{marks:?}");
    assert!(marks.contains(&("anonymous.txt", false)), "{marks:?}");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_stale_token_only_hides_is_mine_and_never_breaks_reading(pool: PgPool) {
    let app = test_app(pool);
    let alex = signed_in(&app, "alex@school.example").await;
    let scan = upload(&app, "alex.txt", b"alex", Some(&alex)).await;

    let (status, body) = get_scan(&app, &scan, Some("expired-or-wrong")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["is_mine"], false);

    let (status, _, body) = send(
        &app,
        json_request("GET", "/scans", None, Some("expired-or-wrong")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["is_mine"], false);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_documentation_shows_the_optional_token_and_the_mine_option(pool: PgPool) {
    let app = test_app(pool);
    let (_, _, spec) = send(
        &app,
        json_request("GET", "/api-docs/openapi.json", None, None),
    )
    .await;

    let params: Vec<&str> = spec["paths"]["/scans"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert!(params.contains(&"mine"), "parameters: {params:?}");

    // `security: [{}, {bearer: []}]` means "optional token".
    for (path, method) in [("/scans", "get"), ("/scans/upload", "post")] {
        let security = spec["paths"][path][method]["security"].as_array().unwrap();
        assert_eq!(security.len(), 2, "{method} {path}: anonymous or bearer");
    }
}
