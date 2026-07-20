use std::io::Write;

use axum::{
    Json,
    extract::{Multipart, State},
};
use vt_core::models::ScanReport;

use crate::{error::ApiError, state::AppState};

pub async fn upload_file(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<ScanReport>, ApiError> {
    let mut found: Option<(String, axum::body::Bytes)> = None;

    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            let original_name = field.file_name().unwrap_or("unnamed").to_string();
            let data = field.bytes().await?;
            found = Some((original_name, data));
            break;
        }
    }

    let (original_name, data) = found.ok_or(ApiError::MissingFile)?;

    if data.is_empty() {
        return Err(ApiError::EmptyFile);
    }
    if data.len() > state.config.max_upload_bytes {
        return Err(ApiError::FileTooLarge);
    }

    // analyse_file() reads the filename off the path, so write with the
    // original name preserved inside a scoped temp dir.
    let temp_dir = tempfile::tempdir().map_err(|e| ApiError::Internal(e.into()))?;
    let temp_path = temp_dir.path().join(&original_name);
    std::fs::File::create(&temp_path)
        .and_then(|mut f| f.write_all(&data))
        .map_err(|e| ApiError::Internal(e.into()))?;

    let scanner = state.yara_scanner.clone();
    let report = tokio::task::spawn_blocking(move || {
        let report = vt_core::analysis::analyse_file(&temp_path, &scanner);
        drop(temp_dir); // explicit: keep temp file alive until analysis finishes
        report
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))?;

    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    use crate::config::Config;

    #[tokio::test]
    async fn test_upload_file_route_returns_json_report() {
        let config = Config::from_env();
        let yara_scanner = vt_core::yara_scan::YaraScanner::from_source(
            "rule TestUploadRule { strings: $a = \"TEST_SIGNATURE\" condition: $a }"
        ).unwrap();
        let state = AppState::new(config, yara_scanner);
        let app = crate::routes::router().with_state(state);

        let boundary = "------------------------1234567890";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test_file.txt\"\r\nContent-Type: text/plain\r\n\r\nTEST_SIGNATURE in file payload\r\n--{boundary}--\r\n"
        );

        let request = Request::builder()
            .method("POST")
            .uri("/scans/upload")
            .header("content-type", format!("multipart/form-data; boundary={boundary}"))
            .body(Body::from(body))
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let report: ScanReport = serde_json::from_slice(&body_bytes).unwrap();

        assert_eq!(report.file_name, "test_file.txt");
        assert_eq!(report.yara_matches.len(), 1);
        assert_eq!(report.yara_matches[0].rule_name, "TestUploadRule");
        assert!(report.severity.is_some());
    }

    #[tokio::test]
    async fn test_upload_empty_file_returns_error() {
        let config = Config::from_env();
        let yara_scanner = vt_core::yara_scan::YaraScanner::from_source(
            "rule EmptyTest { condition: true }"
        ).unwrap();
        let state = AppState::new(config, yara_scanner);
        let app = crate::routes::router().with_state(state);

        let boundary = "------------------------1234567890";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"empty.txt\"\r\nContent-Type: text/plain\r\n\r\n\r\n--{boundary}--\r\n"
        );

        let request = Request::builder()
            .method("POST")
            .uri("/scans/upload")
            .header("content-type", format!("multipart/form-data; boundary={boundary}"))
            .body(Body::from(body))
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
