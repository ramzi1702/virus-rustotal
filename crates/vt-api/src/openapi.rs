//! Spécification OpenAPI de vt-api (VR-53).
//!
//! Servie sur `/api-docs/openapi.json` et affichée par Swagger UI sur `/swagger-ui/`.
//! Pour documenter une nouvelle route : ajouter `#[utoipa::path(...)]` sur le
//! handler, puis l'ajouter dans `paths(...)` ci-dessous.

use utoipa::OpenApi;
use vt_core::correlation::Correlation;
use vt_core::models::{
    BinaryMetadata, BinarySection, FileHashes, FileMetadata, FormatMetadata, ImageMetadata,
    PdfMetadata, ScanReport, ScanSeverity, ScanStatus, SeverityLevel, StringCategory,
    SuspiciousString, YaraMatch, ZipMemberInfo, ZipMetadata,
};

use crate::error::ErrorResponse;
use crate::routes::{health, scans, urls};
use crate::url_check::{Indicators, SecurityHeaders, UrlReport};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Virus RusTotal API",
        description = "Analyse de fichiers : upload et scan (hashes, métadonnées, YARA, chaînes suspectes), historique, suppression et corrélation entre fichiers similaires.",
        version = env!("CARGO_PKG_VERSION"),
    ),
    paths(
        health::health_check,
        scans::upload_file,
        scans::list_scans,
        scans::get_scan,
        scans::delete_scan,
        scans::get_scan_correlations,
        urls::check_url_route,
    ),
    components(schemas(
        scans::UploadForm,
        scans::SortField,
        scans::SortOrder,
        urls::CheckUrlRequest,
        UrlReport,
        SecurityHeaders,
        Indicators,
        ErrorResponse,
        ScanReport,
        ScanStatus,
        FileHashes,
        FileMetadata,
        FormatMetadata,
        BinaryMetadata,
        BinarySection,
        PdfMetadata,
        ZipMetadata,
        ZipMemberInfo,
        ImageMetadata,
        YaraMatch,
        SuspiciousString,
        StringCategory,
        ScanSeverity,
        SeverityLevel,
        Correlation,
    )),
    tags(
        (name = "health", description = "État du serveur"),
        (name = "scans", description = "Upload, historique et rapports de scan"),
        (name = "urls", description = "Analyse d'URL"),
    )
)]
pub struct ApiDoc;
