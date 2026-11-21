//! Tests du compte admin de vt-api (VR-115).
//!
//! Chaque test reçoit sa propre base PostgreSQL temporaire (`#[sqlx::test]`). Ils ont besoin
//! de PostgreSQL : lancez-les avec `make test-db`.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vt_api::{app::app, auth::ensure_admin, config::Config, state::AppState};
use vt_core::yara_scan::{YaraScanner, load_yara_rules};

const YARA_RULES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../yara-rules");
const PASSWORD: &str = "a long passphrase";
const ADMIN_EMAIL: &str = "admin@school.example";
const BOUNDARY: &str = "vt-api-admin-boundary";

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

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Logs in and returns the whole answer.
async fn login(app: &Router, email: &str, password: &str) -> (StatusCode, Value) {
    let body = json!({ "email": email, "password": password });
    send(app, json_request("POST", "/auth/login", Some(body), None)).await
}

/// Registers a normal account and logs in. Returns the token.
async fn signed_in(app: &Router, email: &str) -> String {
    let body = json!({ "name": "Test User", "email": email, "password": PASSWORD });
    let (status, _) = send(
        app,
        json_request("POST", "/auth/register", Some(body), None),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = login(app, email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    body["token"].as_str().unwrap().to_string()
}

/// Creates the admin account like the server does at startup, then logs in.
async fn admin_token(app: &Router, pool: &PgPool) -> String {
    ensure_admin(pool, ADMIN_EMAIL, PASSWORD).await.unwrap();
    let (status, body) = login(app, ADMIN_EMAIL, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "admin login failed: {body}");
    body["token"].as_str().unwrap().to_string()
}

async fn upload(app: &Router, filename: &str, content: &[u8], token: Option<&str>) {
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
    let (status, body) = send(app, builder.body(Body::from(body)).unwrap()).await;
    assert_eq!(status, StatusCode::CREATED, "upload failed: {body}");
}

async fn count_scans(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM scans")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_admin_deletes_only_the_anonymous_scans(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = signed_in(&app, "alex@school.example").await;
    let admin = admin_token(&app, &pool).await;

    upload(&app, "anonymous-1.txt", b"nobody one", None).await;
    upload(&app, "anonymous-2.txt", b"nobody two", None).await;
    upload(&app, "alex.txt", b"alex file", Some(&alex)).await;
    upload(&app, "admin.txt", b"admin file", Some(&admin)).await;

    let (status, body) = send(
        &app,
        json_request("DELETE", "/scans/anonymous", None, Some(&admin)),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["deleted"], 2);
    assert_eq!(count_scans(&pool).await, 2, "the scans of accounts stay");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn deleting_with_nothing_anonymous_reports_zero(pool: PgPool) {
    let app = test_app(pool.clone());
    let admin = admin_token(&app, &pool).await;

    let (status, body) = send(
        &app,
        json_request("DELETE", "/scans/anonymous", None, Some(&admin)),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["deleted"], 0);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_normal_user_cannot_delete_the_anonymous_scans(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = signed_in(&app, "alex@school.example").await;
    upload(&app, "anonymous.txt", b"nobody", None).await;

    let (status, body) = send(
        &app,
        json_request("DELETE", "/scans/anonymous", None, Some(&alex)),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "this action is reserved to administrators");
    assert_eq!(count_scans(&pool).await, 1, "nothing was deleted");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn without_a_valid_token_nothing_is_deleted(pool: PgPool) {
    let app = test_app(pool.clone());
    upload(&app, "anonymous.txt", b"nobody", None).await;

    let (status, _) = send(&app, json_request("DELETE", "/scans/anonymous", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no token");

    let (status, _) = send(
        &app,
        json_request("DELETE", "/scans/anonymous", None, Some("garbage")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong token");

    assert_eq!(count_scans(&pool).await, 1);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_account_says_whether_it_is_admin(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = signed_in(&app, "alex@school.example").await;
    let admin = admin_token(&app, &pool).await;

    let (_, body) = send(&app, json_request("GET", "/auth/me", None, Some(&alex))).await;
    assert_eq!(body["is_admin"], false);

    let (_, body) = send(&app, json_request("GET", "/auth/me", None, Some(&admin))).await;
    assert_eq!(body["is_admin"], true);

    let (_, body) = login(&app, ADMIN_EMAIL, PASSWORD).await;
    assert_eq!(
        body["user"]["is_admin"], true,
        "the login answer says it too"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn registering_never_gives_the_admin_role(pool: PgPool) {
    let app = test_app(pool);

    // Even a request that asks for it: the extra field is simply ignored.
    let body = json!({
        "name": "Mallory",
        "email": ADMIN_EMAIL,
        "password": PASSWORD,
        "is_admin": true,
    });
    let (status, body) = send(
        &app,
        json_request("POST", "/auth/register", Some(body), None),
    )
    .await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["is_admin"], false);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn an_existing_account_becomes_admin_and_keeps_its_password(pool: PgPool) {
    let app = test_app(pool.clone());
    signed_in(&app, ADMIN_EMAIL).await;

    // The startup value is another password: it must not replace the account's own.
    ensure_admin(&pool, ADMIN_EMAIL, "another long passphrase")
        .await
        .unwrap();

    let (status, body) = login(&app, ADMIN_EMAIL, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "the old password still works");
    assert_eq!(body["user"]["is_admin"], true);

    let (status, _) = login(&app, ADMIN_EMAIL, "another long passphrase").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_weak_admin_password_is_refused(pool: PgPool) {
    assert!(ensure_admin(&pool, ADMIN_EMAIL, "short").await.is_err());
    assert!(ensure_admin(&pool, "not-an-email", PASSWORD).await.is_err());

    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_documentation_lists_the_admin_route(pool: PgPool) {
    let app = test_app(pool);
    let (_, spec) = send(
        &app,
        json_request("GET", "/api-docs/openapi.json", None, None),
    )
    .await;

    assert!(spec["paths"]["/scans/anonymous"]["delete"].is_object());
}
