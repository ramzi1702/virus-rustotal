//! URL checker: fetch a website safely and rate it, without running its code.
//!
//! The analysis is static, like the file scanner: we read the page as data, never execute
//! it. Redirects are followed by hand so the SSRF guard ([`guard`]) runs on every hop, and
//! the body is capped so a huge page cannot exhaust memory. The scoring lives in [`inspect`].

mod guard;
mod inspect;

use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::{StatusCode, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use vt_core::models::ScanSeverity;

use crate::error::ApiError;
use inspect::{PageData, assess, registrable_domain};

/// Most redirect hops followed before giving up.
const MAX_REDIRECTS: usize = 5;
/// Time budget for a single HTTP request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest page body read, in bytes. Beyond this the rest is ignored.
const MAX_BODY_BYTES: usize = 512 * 1024;
/// How the checker identifies itself to the websites it visits.
const USER_AGENT: &str = "VirusRustotal-URLCheck/1.0";

/// Which security headers a site sends, and which it is missing.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SecurityHeaders {
    pub present: Vec<String>,
    pub missing: Vec<String>,
}

/// Addresses and links found inside the page.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Indicators {
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub domains: Vec<String>,
}

/// The result of checking one URL.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UrlReport {
    /// The URL as submitted (after parsing/normalisation).
    pub url: String,
    /// Where the redirects ended up (equal to `url` when there were none).
    pub final_url: String,
    /// Each redirect destination that was followed, in order.
    pub redirects: Vec<String>,
    /// HTTP status of the final response.
    pub http_status: u16,
    /// The final page is served over HTTPS.
    pub https: bool,
    /// The `Server` header, if the site sends one.
    pub server: Option<String>,
    pub security_headers: SecurityHeaders,
    pub indicators: Indicators,
    pub severity: ScanSeverity,
    pub checked_at: DateTime<Utc>,
}

/// One followed response: where it landed and what it returned.
struct Hop {
    url: Url,
    status: StatusCode,
    response: reqwest::Response,
}

/// Fetches the start URL, following redirects by hand and checking each hop.
async fn follow(
    client: &reqwest::Client,
    start: Url,
    redirects: &mut Vec<String>,
) -> Result<(Hop, bool), ApiError> {
    let mut current = start;
    let mut downgrade = false;

    for _ in 0..=MAX_REDIRECTS {
        // Re-check every hop: a safe first address does not make the next one safe.
        let target = guard::parse_url(current.as_str())?;
        guard::resolve_public_addrs(&target).await?;

        let response = client
            .get(current.clone())
            .send()
            .await
            .map_err(|e| ApiError::Fetch(e.to_string()))?;
        let status = response.status();

        if status.is_redirection() {
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok());
            if let Some(location) = location {
                let next = current
                    .join(location)
                    .map_err(|e| ApiError::Fetch(format!("bad redirect target: {e}")))?;
                if current.scheme() == "https" && next.scheme() == "http" {
                    downgrade = true;
                }
                redirects.push(next.to_string());
                current = next;
                continue;
            }
        }

        return Ok((
            Hop {
                url: current,
                status,
                response,
            },
            downgrade,
        ));
    }

    Err(ApiError::Fetch(format!(
        "too many redirects (over {MAX_REDIRECTS})"
    )))
}

/// Reads the response body up to [`MAX_BODY_BYTES`], then decodes it loosely as text.
async fn read_capped_body(mut response: reqwest::Response) -> Result<String, ApiError> {
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| ApiError::Fetch(e.to_string()))?
    {
        let room = MAX_BODY_BYTES - bytes.len();
        if chunk.len() >= room {
            bytes.extend_from_slice(&chunk[..room]);
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Checks a URL and returns its report. This is the only public entry point.
pub async fn check_url(raw_url: &str) -> Result<UrlReport, ApiError> {
    let start = guard::parse_url(raw_url)?;
    let submitted_host = start.host.clone();
    let submitted_url = start.url.to_string();

    let client = reqwest::Client::builder()
        .redirect(Policy::none()) // we follow redirects ourselves, checking each hop
        // VR-113: the client resolves names only to public addresses (no DNS rebinding),
        // and never goes through a proxy, which would resolve the name itself.
        .dns_resolver(guard::PublicOnlyResolver)
        .no_proxy()
        .timeout(REQUEST_TIMEOUT)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| ApiError::Internal(e.into()))?;

    let mut redirects: Vec<String> = Vec::new();
    let (hop, downgrade) = follow(&client, start.url, &mut redirects).await?;

    let final_url = hop.url.clone();
    let final_host = final_url.host_str().unwrap_or("").to_string();
    let self_domain = registrable_domain(&final_host);
    let https = final_url.scheme() == "https";
    let http_status = hop.status.as_u16();

    let server = hop
        .response
        .headers()
        .get(reqwest::header::SERVER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let header_names: Vec<String> = hop
        .response
        .headers()
        .keys()
        .map(|k| k.as_str().to_ascii_lowercase())
        .collect();

    let body = read_capped_body(hop.response).await?;

    // A net change of registrable domain between the submitted URL and the final one.
    let submitted_domain = registrable_domain(&submitted_host);
    let cross_domain = if submitted_domain != self_domain {
        Some((submitted_domain, self_domain.clone()))
    } else {
        None
    };

    let page = PageData {
        https,
        downgrade,
        cross_domain,
        redirect_count: redirects.len(),
        header_names: &header_names,
        self_domain: &self_domain,
        body: &body,
    };
    let (severity, security_headers, indicators) = assess(&page);

    Ok(UrlReport {
        url: submitted_url,
        final_url: final_url.to_string(),
        redirects,
        http_status,
        https,
        server,
        security_headers,
        indicators,
        severity,
        checked_at: Utc::now(),
    })
}
