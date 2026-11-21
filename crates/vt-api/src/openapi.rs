//! Spécification OpenAPI de vt-api (VR-53).
//!
//! Servie sur `/api-docs/openapi.json` et affichée par Swagger UI sur `/swagger-ui/`.
//! Pour documenter une nouvelle route : ajouter `#[utoipa::path(...)]` sur le
//! handler, puis l'ajouter dans `paths(...)` ci-dessous.

use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};
use vt_core::correlation::Correlation;
use vt_core::models::{
    BinaryMetadata, BinarySection, FileHashes, FileMetadata, FormatMetadata, ImageMetadata,
    PdfMetadata, ScanReport, ScanSeverity, ScanStatus, SeverityLevel, StringCategory,
    SuspiciousString, YaraMatch, ZipMemberInfo, ZipMetadata,
};

use crate::api_types::scans::ScanView;
use crate::error::ErrorResponse;
use crate::routes::{admin, auth, health, leaderboard, scans, urls};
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
        auth::register,
        auth::login,
        auth::logout,
        auth::me,
        scans::upload_file,
        scans::list_scans,
        scans::get_scan,
        scans::delete_scan,
        scans::get_scan_correlations,
        admin::delete_anonymous_scans,
        urls::check_url_route,
        leaderboard::users_leaderboard,
        leaderboard::files_leaderboard,
    ),
    components(schemas(
        auth::RegisterRequest,
        auth::LoginRequest,
        auth::UserResponse,
        auth::LoginResponse,
        leaderboard::Period,
        leaderboard::Metric,
        leaderboard::UserEntry,
        leaderboard::UserLeaderboard,
        leaderboard::FileEntry,
        leaderboard::FileLeaderboard,
        admin::DeletedScans,
        scans::UploadForm,
        scans::SortField,
        scans::SortOrder,
        urls::CheckUrlRequest,
        UrlReport,
        SecurityHeaders,
        Indicators,
        ErrorResponse,
        ScanView,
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
        (name = "auth", description = "Comptes : inscription, connexion, session"),
        (name = "leaderboard", description = "Classements publics"),
        (name = "urls", description = "Analyse d'URL"),
        (name = "admin", description = "Actions réservées à l'admin"),
    ),
    modifiers(&SecurityAddon)
)]
pub struct ApiDoc;

/// Declares the `bearer` scheme used by the routes that need a signed-in user, so that
/// Swagger UI offers an Authorize button.
struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .description(Some("Token returned by POST /auth/login"))
                        .build(),
                ),
            );
        }
    }
}
