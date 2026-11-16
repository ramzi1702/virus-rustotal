//! Tests d'intégration de vt-api (VR-54).
//!
//! Chaque test reçoit sa propre base PostgreSQL temporaire, créée par
//! `#[sqlx::test]` avec les migrations du dossier `migrations/`, puis supprimée.
//! Il faut donc que `DATABASE_URL` pointe vers un serveur PostgreSQL 18
//! (par exemple celui de `docker compose up db`).
//! Ils sont marqués `#[ignore]` : lancez-les avec `make test-db`.
//!
//! L'application est appelée directement via `tower::ServiceExt::oneshot`,
//! sans ouvrir de port réseau.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use vt_api::{app::app, config::Config, state::AppState};
use vt_core::yara_scan::{YaraScanner, load_yara_rules};

const BOUNDARY: &str = "vt-api-test-boundary";
const TEST_MAX_UPLOAD: usize = 64 * 1024;
const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const YARA_RULES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../yara-rules");

// ---------- helpers ----------

fn test_app(pool: PgPool) -> Router {
    let config = Config {
        max_upload_bytes: TEST_MAX_UPLOAD,
        yara_rules_path: YARA_RULES_DIR.to_string(),
    };
    let rules = load_yara_rules(YARA_RULES_DIR);
    let scanner = YaraScanner::from_source(&rules).expect("YARA rules should compile");
    app(AppState::new(config, scanner, pool))
}

fn upload_request(field: &str, filename: &str, content: &[u8]) -> Request<Body> {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(content);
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

fn delete(uri: &str) -> Request<Body> {
    Request::delete(uri).body(Body::empty()).unwrap()
}

/// Envoie la requête et renvoie (statut, corps brut).
async fn send_raw(app: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

/// Envoie la requête et renvoie (statut, corps JSON ou `Null`).
async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(app, req).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Upload qui doit réussir ; renvoie le rapport JSON.
async fn upload(app: &Router, filename: &str, content: &[u8]) -> Value {
    let (status, body) = send(app, upload_request("file", filename, content)).await;
    assert_eq!(status, StatusCode::CREATED, "upload failed: {body}");
    body
}

// ---------- /health ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn health_returns_server_up(pool: PgPool) {
    let app = test_app(pool);
    let (status, body) = send_raw(&app, get("/health")).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"Server UP");
}

// ---------- POST /scans/upload ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn upload_returns_completed_report(pool: PgPool) {
    let app = test_app(pool);
    let report = upload(&app, "hello.txt", b"hello world").await;

    assert!(Uuid::parse_str(report["id"].as_str().unwrap()).is_ok());
    assert_eq!(report["file_name"], "hello.txt");
    assert_eq!(report["file_size"], 11);
    assert_eq!(report["status"], "completed");
    // SHA-256 de "hello world"
    assert_eq!(
        report["hashes"]["sha256"],
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn upload_eicar_is_detected_by_yara(pool: PgPool) {
    let app = test_app(pool);
    let report = upload(&app, "eicar.com", EICAR).await;

    let rules: Vec<&str> = report["yara_matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["rule_name"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"TestEicarRule"), "YARA matches: {rules:?}");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn upload_without_file_field_returns_400(pool: PgPool) {
    let app = test_app(pool);
    let (status, body) = send(&app, upload_request("other", "a.txt", b"data")).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "no file was provided in the upload");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn upload_empty_file_returns_400(pool: PgPool) {
    let app = test_app(pool);
    let (status, body) = send(&app, upload_request("file", "empty.bin", b"")).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "uploaded file is empty");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn upload_too_large_file_returns_413(pool: PgPool) {
    let app = test_app(pool);
    let big = vec![b'A'; TEST_MAX_UPLOAD + 1];
    let (status, body) = send(&app, upload_request("file", "big.bin", &big)).await;

    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        body["error"],
        "uploaded file exceeds the maximum allowed size"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn upload_without_multipart_returns_client_error(pool: PgPool) {
    let app = test_app(pool);
    let req = Request::post("/scans/upload")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, body) = send(&app, req).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].is_string(), "error body must be JSON: {body}");
}

// ---------- GET /scans ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn list_scans_empty_returns_204(pool: PgPool) {
    let app = test_app(pool);
    let (status, _) = send_raw(&app, get("/scans")).await;

    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn list_scans_returns_all_uploads(pool: PgPool) {
    let app = test_app(pool);
    upload(&app, "a.txt", b"first file").await;
    upload(&app, "b.txt", b"second file").await;

    let (status, body) = send(&app, get("/scans")).await;
    assert_eq!(status, StatusCode::OK);

    let mut names: Vec<&str> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["file_name"].as_str().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["a.txt", "b.txt"]);
}

// ---------- GET /scans/{id} ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn get_scan_returns_stored_report(pool: PgPool) {
    let app = test_app(pool);
    let uploaded = upload(&app, "eicar.com", EICAR).await;
    let id = uploaded["id"].as_str().unwrap();

    let (status, report) = send(&app, get(&format!("/scans/{id}"))).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["id"], uploaded["id"]);
    assert_eq!(report["file_name"], "eicar.com");
    assert_eq!(report["hashes"], uploaded["hashes"]);
    assert_eq!(report["yara_matches"], uploaded["yara_matches"]);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn get_unknown_scan_returns_404(pool: PgPool) {
    let app = test_app(pool);
    let (status, body) = send(&app, get(&format!("/scans/{}", Uuid::new_v4()))).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "scan not found");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn get_scan_with_invalid_id_returns_400(pool: PgPool) {
    let app = test_app(pool);
    let (status, _) = send_raw(&app, get("/scans/not-a-uuid")).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------- DELETE /scans/{id} ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn delete_scan_removes_it(pool: PgPool) {
    let app = test_app(pool);
    let uploaded = upload(&app, "a.txt", b"to be deleted").await;
    let uri = format!("/scans/{}", uploaded["id"].as_str().unwrap());

    let (status, _) = send_raw(&app, delete(&uri)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _) = send_raw(&app, get(&uri)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = send_raw(&app, delete(&uri)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------- GET /scans/{id}/correlations ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn identical_files_are_correlated(pool: PgPool) {
    let app = test_app(pool);
    let first = upload(&app, "eicar-1.com", EICAR).await;
    let second = upload(&app, "eicar-2.com", EICAR).await;
    upload(&app, "other.txt", b"completely unrelated content").await;

    let uri = format!("/scans/{}/correlations", first["id"].as_str().unwrap());
    let (status, body) = send(&app, get(&uri)).await;
    assert_eq!(status, StatusCode::OK);

    let correlations = body.as_array().unwrap();
    let twin = correlations
        .iter()
        .find(|c| c["other_id"] == second["id"])
        .expect("the identical file should be correlated");
    assert_eq!(twin["score"], 100);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn correlations_of_unknown_scan_returns_404(pool: PgPool) {
    let app = test_app(pool);
    let uri = format!("/scans/{}/correlations", Uuid::new_v4());
    let (status, _) = send_raw(&app, get(&uri)).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------- OpenAPI / Swagger (VR-53) ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn openapi_spec_documents_every_route(pool: PgPool) {
    let app = test_app(pool);
    let (status, spec) = send(&app, get("/api-docs/openapi.json")).await;

    assert_eq!(status, StatusCode::OK);
    assert!(spec["openapi"].as_str().unwrap().starts_with("3."));

    let expected = [
        ("/health", "get"),
        ("/scans/upload", "post"),
        ("/scans", "get"),
        ("/scans/{id}", "get"),
        ("/scans/{id}", "delete"),
        ("/scans/{id}/correlations", "get"),
    ];
    for (path, method) in expected {
        assert!(
            spec["paths"][path][method].is_object(),
            "{} {path} is missing from the OpenAPI spec",
            method.to_uppercase()
        );
    }
    for schema in ["ScanReport", "Correlation", "ErrorResponse"] {
        assert!(
            spec["components"]["schemas"][schema].is_object(),
            "schema {schema} is missing"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn swagger_ui_is_served(pool: PgPool) {
    let app = test_app(pool);
    let (status, _) = send_raw(&app, get("/swagger-ui/")).await;

    assert_eq!(status, StatusCode::OK);
}
