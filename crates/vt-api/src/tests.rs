//! HTTP-level tests: requests go through the real router (`app()`), without a network.
//!
//! - Tests without a database run with the normal test suite (`make test`).
//! - Tests marked `#[ignore]` need Postgres: each one gets a fresh throwaway database
//!   created by `#[sqlx::test]` from `DATABASE_URL`, with migrations applied.
//!   Run them with `make test-db` (starts the compose `db` service first).

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::Value;
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

use crate::{app::app, config::Config, state::AppState};
use vt_core::yara_scan::{YaraScanner, load_yara_rules};

const EICAR: &[u8] = include_bytes!("../../../tests/sample-files/eicar.com");
const BOUNDARY: &str = "vt-test-boundary";

fn router(pool: PgPool) -> Router {
    let rules = load_yara_rules(concat!(env!("CARGO_MANIFEST_DIR"), "/../../yara-rules"));
    let scanner = YaraScanner::from_source(rules).expect("test YARA rules compile");
    let config = Config {
        max_upload_bytes: 1024 * 1024,
        yara_rules_path: String::new(),
    };
    app(AppState::new(config, scanner, pool))
}

/// Router whose pool never connects: for routes that fail before touching the DB.
fn router_without_db() -> Router {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    router(pool)
}

fn multipart(field: &str, file_name: &str, data: &[u8]) -> Request<Body> {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());

    Request::post("/scans/upload")
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(Body::from(body))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (status, body.to_vec())
}

fn json(body: &[u8]) -> Value {
    serde_json::from_slice(body).expect("response is JSON")
}

// ---------- Without database ----------

#[tokio::test]
async fn health_returns_ok() {
    let (status, body) = send(&router_without_db(), get("/health")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"Server UP");
}

#[tokio::test]
async fn upload_without_file_field_is_rejected() {
    let req = multipart("not-file", "a.txt", b"hello");
    let (status, _) = send(&router_without_db(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_empty_file_is_rejected() {
    let req = multipart("file", "empty.bin", b"");
    let (status, _) = send(&router_without_db(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_too_large_is_rejected() {
    let req = multipart("file", "big.bin", &vec![0u8; 1024 * 1024 + 1]);
    let (status, _) = send(&router_without_db(), req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// A body well over the route's `DefaultBodyLimit` fails while axum reads the multipart
/// stream: it must still be a JSON 413, not a 400 "invalid multipart".
#[tokio::test]
async fn upload_over_body_limit_is_413() {
    let req = multipart("file", "huge.bin", &vec![0u8; 2 * 1024 * 1024]);
    let (status, body) = send(&router_without_db(), req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        json(&body)["error"],
        "uploaded file exceeds the maximum allowed size"
    );
}

#[tokio::test]
async fn upload_too_large_returns_json_error() {
    let req = multipart("file", "big.bin", &vec![0u8; 1024 * 1024 + 1]);
    let (_, body) = send(&router_without_db(), req).await;
    assert_eq!(
        json(&body)["error"],
        "uploaded file exceeds the maximum allowed size"
    );
}

#[tokio::test]
async fn upload_without_multipart_content_type_is_json_400() {
    let req = Request::post("/scans/upload")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, body) = send(&router_without_db(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        json(&body)["error"]
            .as_str()
            .unwrap()
            .starts_with("invalid multipart request"),
    );
}

#[tokio::test]
async fn upload_truncated_multipart_is_400() {
    let body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\npartial data, no closing boundary"
    );
    let req = Request::post("/scans/upload")
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(Body::from(body))
        .unwrap();
    let (status, body) = send(&router_without_db(), req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(json(&body)["error"].is_string());
}

#[tokio::test]
async fn invalid_scan_id_is_rejected() {
    let (status, _) = send(&router_without_db(), get("/scans/not-a-uuid")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn list_with_unknown_sort_column_is_json_400() {
    let (status, body) = send(&router_without_db(), get("/scans?sort=password")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        json(&body)["error"]
            .as_str()
            .unwrap()
            .starts_with("invalid query parameters"),
    );
}

#[tokio::test]
async fn list_with_unknown_status_is_400() {
    let (status, _) = send(&router_without_db(), get("/scans?status=done")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn list_with_unknown_severity_is_400() {
    let (status, _) = send(&router_without_db(), get("/scans?severity=scary")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn list_with_unknown_order_is_400() {
    let (status, _) = send(&router_without_db(), get("/scans?order=sideways")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn list_with_non_numeric_limit_is_json_400() {
    let (status, body) = send(&router_without_db(), get("/scans?limit=abc")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(json(&body)["error"].is_string());
}

#[tokio::test]
async fn cors_lets_the_browser_read_the_total_count_header() {
    let req = Request::get("/health")
        .header(header::ORIGIN, "http://localhost:5173")
        .body(Body::empty())
        .unwrap();
    let res = router_without_db().oneshot(req).await.unwrap();

    let exposed = res
        .headers()
        .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .expect("the response should list the exposed headers")
        .to_str()
        .unwrap()
        .to_lowercase();
    assert!(exposed.contains("x-total-count"));
}

// ---------- With database (make test-db) ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn empty_list_returns_no_content(pool: PgPool) {
    let (status, _) = send(&router(pool), get("/scans")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn eicar_upload_get_list_delete(pool: PgPool) {
    let app = router(pool);

    // Upload: the EICAR test file must be flagged by the bundled YARA rule.
    let (status, body) = send(&app, multipart("file", "../eicar.com", EICAR)).await;
    assert_eq!(status, StatusCode::CREATED);
    let report = json(&body);
    let id = report["id"].as_str().unwrap().to_string();
    assert_eq!(report["file_name"], "eicar.com", "path must be stripped");
    assert_eq!(report["status"], "completed");
    assert!(report["severity"]["score"].as_u64().unwrap() >= 61);
    assert!(!report["yara_matches"].as_array().unwrap().is_empty());

    // Get by id
    let (status, body) = send(&app, get(&format!("/scans/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body)["hashes"], report["hashes"]);

    // List
    let (status, body) = send(&app, get("/scans")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json(&body).as_array().unwrap().len(), 1);

    // An anonymous scan has no owner: deleting it needs an account (VR-104), and even
    // then only the owner may do it (see tests/accounts.rs). Without a token: 401.
    let del = Request::delete(format!("/scans/{id}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, del).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&app, get(&format!("/scans/{id}"))).await.0,
        StatusCode::OK
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn list_is_paginated(pool: PgPool) {
    let app = router(pool);
    for i in 0..3 {
        let req = multipart("file", &format!("f{i}.txt"), format!("file {i}").as_bytes());
        assert_eq!(send(&app, req).await.0, StatusCode::CREATED);
    }

    let page = |uri: &str| {
        let app = app.clone();
        let uri = uri.to_string();
        async move {
            let (status, body) = send(&app, get(&uri)).await;
            assert_eq!(status, StatusCode::OK);
            json(&body).as_array().unwrap().len()
        }
    };
    assert_eq!(page("/scans").await, 3);
    assert_eq!(page("/scans?limit=2").await, 2);
    assert_eq!(page("/scans?limit=2&offset=2").await, 1);
    // Out-of-range values are clamped, not rejected.
    assert_eq!(page("/scans?limit=0").await, 1);
    assert_eq!(page("/scans?offset=-5").await, 3);
}

/// The limit applies to the file, not the request: multipart framing must not push a
/// file of exactly `max_upload_bytes` over the body limit.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn upload_exactly_at_limit_is_accepted(pool: PgPool) {
    let req = multipart("file", "limit.bin", &vec![b'A'; 1024 * 1024]);
    let (status, body) = send(&router(pool), req).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(json(&body)["file_size"], 1024 * 1024);
}

/// Other form fields before `file` are skipped, not treated as a missing file.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn upload_skips_fields_before_file(pool: PgPool) {
    let body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\ncontent\r\n\
         --{BOUNDARY}--\r\n"
    );
    let req = Request::post("/scans/upload")
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(Body::from(body))
        .unwrap();
    let (status, body) = send(&router(pool), req).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(json(&body)["file_name"], "a.txt");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn unknown_scan_returns_not_found(pool: PgPool) {
    let uri = format!("/scans/{}", uuid::Uuid::new_v4());
    assert_eq!(
        send(&router(pool), get(&uri)).await.0,
        StatusCode::NOT_FOUND
    );
}
