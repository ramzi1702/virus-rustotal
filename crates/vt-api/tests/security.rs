//! Tests de sécurité de vt-api (VR-113).
//!
//! Chaque test prouve une protection vue dans le cours de détection des
//! vulnérabilités (OWASP). Ils ont besoin de PostgreSQL : lancez-les avec `make test-db`.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use vt_api::{app::app, config::Config, state::AppState};
use vt_core::yara_scan::{YaraScanner, load_yara_rules};

const BOUNDARY: &str = "vt-api-security-boundary";
const TEST_MAX_UPLOAD: usize = 1024 * 1024;
const YARA_RULES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../yara-rules");
const SAMPLES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/sample-files");

fn test_app(pool: PgPool) -> Router {
    let config = Config {
        max_upload_bytes: TEST_MAX_UPLOAD,
        yara_rules_path: YARA_RULES_DIR.to_string(),
    };
    let rules = load_yara_rules(YARA_RULES_DIR);
    let scanner = YaraScanner::from_source(&rules).expect("YARA rules should compile");
    app(AppState::new(config, scanner, pool))
}

fn upload_request(filename: &str, content: &[u8]) -> Request<Body> {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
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

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

// ---------- Dépôt de fichiers ----------

/// Un PDF dont les métadonnées contiennent des caractères nuls (`\u0000`) faisait
/// planter l'enregistrement (500) : PostgreSQL refuse ce caractère.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn pdf_with_null_bytes_in_metadata_is_stored(pool: PgPool) {
    let app = test_app(pool);
    let pdf = std::fs::read(format!(
        "{SAMPLES_DIR}/sample.pdf"
    ))
    .unwrap();

    let (status, report) = send(&app, upload_request("sample.pdf", &pdf)).await;

    assert_eq!(status, StatusCode::CREATED, "upload failed: {report}");
    assert!(
        !report.to_string().contains("\\u0000"),
        "null bytes leaked in the report"
    );
}

/// Le nom de fichier vient de l'attaquant : un chemin (`../../`) ne doit jamais
/// servir de destination d'écriture. Seul le nom de base est gardé.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn path_traversal_in_file_name_is_neutralised(pool: PgPool) {
    let app = test_app(pool);
    for (sent, kept) in [
        ("../../../etc/cron.d/evil", "evil"),
        ("/etc/passwd", "passwd"),
        (r"..\..\Windows\System32\evil.dll", "evil.dll"),
    ] {
        let (status, report) = send(&app, upload_request(sent, b"payload")).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "upload of {sent} failed: {report}"
        );
        assert_eq!(report["file_name"], kept);
    }
}

// ---------- XSS ----------

/// Un nom de fichier contenant du HTML est stocké et renvoyé comme du texte, dans
/// une réponse JSON que le navigateur ne doit ni interpréter ni exécuter.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn html_in_file_name_is_returned_as_inert_json(pool: PgPool) {
    let app = test_app(pool);
    let payload = "<img src=x onerror=alert(1)>.txt";

    let res = app
        .clone()
        .oneshot(upload_request(payload, b"hello"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert!(
        res.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let csp = res.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'none'"), "CSP: {csp}");

    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let report: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(report["file_name"], payload);
}

// ---------- Injection SQL ----------

/// Une injection classique dans la recherche est traitée comme du texte à chercher.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn sql_injection_in_search_matches_nothing(pool: PgPool) {
    let app = test_app(pool);
    send(&app, upload_request("a.txt", b"first")).await;
    send(&app, upload_request("b.txt", b"second")).await;

    for q in ["' OR '1'='1", "%' OR 1=1 --", "x'; DROP TABLE scans; --"] {
        let uri = format!("/scans?q={}", urlencode(q));
        let res = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT, "q={q} returned rows");
    }

    // The table is still there and still holds both scans.
    let (status, list) = send(&app, Request::get("/scans").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 2);
}

/// Le tri ne peut porter que sur une colonne de la liste autorisée.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn sql_injection_in_sort_is_rejected(pool: PgPool) {
    let app = test_app(pool);
    let uri = format!("/scans?sort={}", urlencode("file_name; DROP TABLE scans"));
    let (status, _) = send(&app, Request::get(uri).body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------- En-têtes de sécurité ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn every_api_response_carries_security_headers(pool: PgPool) {
    let app = test_app(pool);
    for uri in [
        "/health",
        "/scans",
        "/scans/00000000-0000-0000-0000-000000000000",
    ] {
        let res = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let h = res.headers();
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{uri}");
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY", "{uri}");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer", "{uri}");
        assert_eq!(h[header::CACHE_CONTROL], "no-store", "{uri}");
        assert!(
            h[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'"),
            "{uri}"
        );
    }
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn swagger_ui_gets_a_csp_that_lets_it_run(pool: PgPool) {
    let app = test_app(pool);
    let res = app
        .oneshot(Request::get("/swagger-ui/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csp = res.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"), "CSP: {csp}");
    assert!(!csp.contains("unsafe-eval"), "CSP: {csp}");
}

/// Encode une valeur pour la placer dans une URL de test.
fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// ---------- SSRF ----------

/// La vérification d'URL refuse les adresses internes, y compris écrites autrement.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn url_check_refuses_internal_addresses(pool: PgPool) {
    let app = test_app(pool);
    for url in [
        "http://127.0.0.1/",
        "http://localhost:5432/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://10.0.0.1/",
        "file:///etc/passwd",
    ] {
        let body = serde_json::json!({ "url": url }).to_string();
        let req = Request::post("/urls/check")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, json) = send(&app, req).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{url} was not refused: {json}"
        );
    }
}

// ---------- Déni de service ----------

/// Les routes coûteuses documentent leur refus quand trop de requêtes tournent à la fois.
#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn costly_routes_document_their_busy_answer(pool: PgPool) {
    let app = test_app(pool);
    let (status, spec) = send(
        &app,
        Request::get("/api-docs/openapi.json")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for path in [
        "/auth/register",
        "/auth/login",
        "/urls/check",
        "/scans/upload",
    ] {
        assert!(
            spec["paths"][path]["post"]["responses"]["503"].is_object(),
            "{path} does not document 503"
        );
    }
}
