//! Pure inspection of a fetched page: no network here, so it is easy to test.
//!
//! It turns the facts gathered about a website into security findings, the indicators
//! found in the page, and a 0-100 score, the same shape as the file scan severity.

use std::net::IpAddr;
use std::sync::LazyLock;

use regex::Regex;

use vt_core::models::{ScanSeverity, SeverityLevel};

use super::{Indicators, SecurityHeaders};

/// Security response headers we look for. The first three are the ones that weigh on the
/// score; HSTS only makes sense over HTTPS and is handled separately.
const CORE_HEADERS: &[&str] = &[
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
];
const OTHER_HEADERS: &[&str] = &["referrer-policy", "strict-transport-security"];

/// Longest indicator lists kept, so one page cannot produce a huge report.
const MAX_INDICATORS: usize = 50;

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s"'<>()]+"#).unwrap());
static PASSWORD_FIELD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<input[^>]+type\s*=\s*["']?password"#).unwrap());
static FORM_ACTION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<form[^>]+action\s*=\s*["']([^"']+)["']"#).unwrap());
static META_REFRESH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh"#).unwrap());
/// The classic obfuscated-payload shape: `eval` wrapping a decoder or a packed function,
/// e.g. `eval(atob(...))` or `eval(function(p,a,c,k,e,d){...})`. This is deliberately
/// narrow: `eval(` or `atob(` on their own appear in plenty of legitimate scripts, so
/// flagging them alone produced false positives on normal sites.
static OBFUSCATED_EVAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)eval\s*\(\s*(?:window\.)?(?:atob|unescape|decodeuricomponent|string\.fromcharcode|function)\b").unwrap()
});

/// Phishing wording often found on fake login pages.
const PHISHING_PHRASES: &[&str] = &[
    "verify your account",
    "account has been suspended",
    "confirm your password",
    "unusual activity",
    "update your payment",
    "your account will be closed",
    "sign in to continue",
];

/// Everything the pure analysis needs about a fetched page.
pub struct PageData<'a> {
    /// The final URL is served over HTTPS.
    pub https: bool,
    /// HTTPS turned into HTTP somewhere in the redirect chain.
    pub downgrade: bool,
    /// A redirect crossed to a different registrable domain: (from, to).
    pub cross_domain: Option<(String, String)>,
    /// Number of redirect hops followed.
    pub redirect_count: usize,
    /// Lower-cased names of the response headers that are present.
    pub header_names: &'a [String],
    /// Registrable domain of the final host, used to judge brand mentions.
    pub self_domain: &'a str,
    /// The page body, decoded and capped.
    pub body: &'a str,
}

/// Registrable domain, naively the last two labels (`www.a.co.uk` -> `co.uk`).
/// Good enough to tell `paypal.com` from `paypal.evil.com`; it is not a full public
/// suffix list, which is a deliberate simplification.
pub fn registrable_domain(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    let n = labels.len();
    if n >= 2 {
        format!("{}.{}", labels[n - 2], labels[n - 1])
    } else {
        host.to_string()
    }
}

fn has_offsite_login(body: &str, self_domain: &str) -> bool {
    if !PASSWORD_FIELD_RE.is_match(body) {
        return false;
    }
    FORM_ACTION_RE.captures_iter(body).any(|cap| {
        let action = &cap[1];
        // Only absolute URLs can point off-site; a relative action stays on this domain.
        match reqwest::Url::parse(action) {
            Ok(url) => url
                .host_str()
                .map(|h| registrable_domain(h) != self_domain)
                .unwrap_or(false),
            Err(_) => false,
        }
    })
}

fn looks_obfuscated(body: &str) -> bool {
    OBFUSCATED_EVAL_RE.is_match(body)
}

/// Collects the links in the page, plus the domains and IPs they point to, deduplicated
/// and capped. IPs and domains come from the hosts of real links, not from scanning the
/// page text: a dotted number like a version string is not a network indicator.
fn indicators(body: &str) -> Indicators {
    let mut urls = Vec::new();
    let mut domains = Vec::new();
    let mut ips = Vec::new();

    for m in URL_RE.find_iter(body) {
        let value = m
            .as_str()
            .trim_end_matches(['.', ',', ')', '"', '\''])
            .to_string();
        if urls.contains(&value) || urls.len() >= MAX_INDICATORS {
            continue;
        }

        if let Ok(url) = reqwest::Url::parse(&value)
            && let Some(host) = url.host_str()
        {
            // A host that parses as an IP literal is an IP indicator; otherwise a domain.
            let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = unbracketed.parse::<IpAddr>() {
                let ip = ip.to_string();
                if !ips.contains(&ip) && ips.len() < MAX_INDICATORS {
                    ips.push(ip);
                }
            } else {
                let host = host.to_string();
                if !domains.contains(&host) && domains.len() < MAX_INDICATORS {
                    domains.push(host);
                }
            }
        }
        urls.push(value);
    }

    Indicators { urls, ips, domains }
}

/// Splits the present and missing security headers.
fn classify_headers(present: &[String]) -> SecurityHeaders {
    let has = |name: &str| present.iter().any(|h| h == name);
    let all = CORE_HEADERS.iter().chain(OTHER_HEADERS.iter());

    let mut present_out = Vec::new();
    let mut missing_out = Vec::new();
    for &name in all {
        if has(name) {
            present_out.push(name.to_string());
        } else {
            missing_out.push(name.to_string());
        }
    }
    SecurityHeaders {
        present: present_out,
        missing: missing_out,
    }
}

/// Produces the score, the header breakdown and the indicators for a fetched page.
pub fn assess(page: &PageData) -> (ScanSeverity, SecurityHeaders, Indicators) {
    let mut score: u32 = 0;
    let mut details: Vec<String> = Vec::new();

    // 1. Transport
    if !page.https {
        score += 15;
        details.push("Site is not served over HTTPS (+15)".to_string());
    }
    if page.downgrade {
        score += 25;
        details.push("A redirect downgrades HTTPS to HTTP (+25)".to_string());
    }

    // 2. Redirects
    if let Some((from, to)) = &page.cross_domain {
        score += 15;
        details.push(format!(
            "Redirects to a different domain: {from} -> {to} (+15)"
        ));
    }
    if page.redirect_count > 3 {
        score += 10;
        details.push(format!(
            "Long redirect chain ({} hops) (+10)",
            page.redirect_count
        ));
    }

    // 3. Missing security headers
    let headers = classify_headers(page.header_names);
    let has = |name: &str| page.header_names.iter().any(|h| h == name);
    let mut missing_core: Vec<&str> = CORE_HEADERS.iter().copied().filter(|h| !has(h)).collect();
    if page.https && !has("strict-transport-security") {
        missing_core.push("strict-transport-security");
    }
    if !missing_core.is_empty() {
        // A hardening gap, not a sign of danger: it weighs little and is capped, so it
        // never drowns out the real threat signals below.
        let points = (missing_core.len() as u32 * 2).min(6);
        score += points;
        details.push(format!(
            "Missing security headers: {} (+{points})",
            missing_core.join(", ")
        ));
    }

    // 4. Page content
    let lower_body = page.body.to_ascii_lowercase();
    if has_offsite_login(page.body, page.self_domain) {
        score += 30;
        details.push("A login form sends the password to another domain (+30)".to_string());
    }
    if looks_obfuscated(page.body) {
        score += 20;
        details.push("Obfuscated or hidden JavaScript (+20)".to_string());
    }
    if META_REFRESH_RE.is_match(page.body) {
        score += 10;
        details.push("Automatic meta-refresh redirect (+10)".to_string());
    }
    let has_password = PASSWORD_FIELD_RE.is_match(page.body);
    if has_password && PHISHING_PHRASES.iter().any(|p| lower_body.contains(p)) {
        score += 15;
        details.push("Phishing-style wording next to a login form (+15)".to_string());
    }

    let score = score.min(100);
    let level = match score {
        0 => SeverityLevel::Clean,
        1..=30 => SeverityLevel::Low,
        31..=60 => SeverityLevel::Medium,
        61..=85 => SeverityLevel::High,
        _ => SeverityLevel::Critical,
    };

    (
        ScanSeverity {
            score,
            level,
            details,
        },
        headers,
        indicators(page.body),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> PageData<'static> {
        PageData {
            https: true,
            downgrade: false,
            cross_domain: None,
            redirect_count: 0,
            header_names: &[],
            self_domain: "example.com",
            body: "",
        }
    }

    #[test]
    fn registrable_domain_takes_last_two_labels() {
        assert_eq!(registrable_domain("www.paypal.com"), "paypal.com");
        assert_eq!(registrable_domain("paypal.com"), "paypal.com");
        assert_eq!(registrable_domain("a.b.evil.net"), "evil.net");
        assert_eq!(registrable_domain("localhost"), "localhost");
    }

    #[test]
    fn a_clean_https_page_with_headers_scores_zero() {
        let headers: Vec<String> = CORE_HEADERS
            .iter()
            .chain(["strict-transport-security"].iter())
            .map(|s| s.to_string())
            .collect();
        let page = PageData {
            header_names: &headers,
            ..base()
        };
        let (sev, _, _) = assess(&page);
        assert_eq!(sev.score, 0);
        assert_eq!(sev.level, SeverityLevel::Clean);
    }

    #[test]
    fn plain_http_with_no_headers_adds_up() {
        let page = PageData {
            https: false,
            ..base()
        };
        let (sev, headers, _) = assess(&page);
        // 15 (no https) + 6 (three core headers missing: 3 x 2, HSTS not counted over http)
        assert_eq!(sev.score, 21);
        assert_eq!(sev.level, SeverityLevel::Low);
        assert_eq!(headers.missing.len(), 5);
        assert!(headers.present.is_empty());
    }

    #[test]
    fn offsite_login_form_is_flagged() {
        let body =
            r#"<form action="https://evil.net/steal"><input type="password" name="p"></form>"#;
        let page = PageData {
            body,
            self_domain: "bank.com",
            ..base()
        };
        let (sev, _, _) = assess(&page);
        assert!(sev.details.iter().any(|d| d.contains("another domain")));
        assert!(sev.score >= 30);
    }

    #[test]
    fn same_domain_login_form_is_not_flagged() {
        let body = r#"<form action="https://www.bank.com/login"><input type="password"></form>"#;
        let page = PageData {
            body,
            self_domain: "bank.com",
            ..base()
        };
        let (sev, _, _) = assess(&page);
        assert!(!sev.details.iter().any(|d| d.contains("another domain")));
    }

    #[test]
    fn obfuscation_and_meta_refresh_are_flagged() {
        let body = r#"<meta http-equiv="refresh" content="0;url=http://x"><script>eval(atob('AAAA'))</script>"#;
        let page = PageData { body, ..base() };
        let (sev, _, _) = assess(&page);
        assert!(sev.details.iter().any(|d| d.contains("Obfuscated")));
        assert!(sev.details.iter().any(|d| d.contains("meta-refresh")));
    }

    #[test]
    fn the_demo_page_triggers_every_content_signal() {
        // tools/url-check-demo/index.html is a harmless page made for the presentation.
        // If the heuristics change, this test shows the demo page needs updating too.
        let body = include_str!("../../../../tools/url-check-demo/index.html");
        let page = PageData {
            self_domain: "netlify.app",
            body,
            ..base()
        };
        let (sev, _, ind) = assess(&page);

        for signal in ["another domain", "Obfuscated", "meta-refresh", "Phishing"] {
            assert!(
                sev.details.iter().any(|d| d.contains(signal)),
                "the demo page no longer triggers: {signal}"
            );
        }
        // 30 + 20 + 10 + 15 for the page, plus 6 for the missing headers: 81.
        assert_eq!(sev.score, 81);
        assert_eq!(sev.level, SeverityLevel::High);

        // The links in the page fill the indicators card.
        assert_eq!(ind.ips, vec!["203.0.113.7"]);
        for domain in ["example.org", "example.net", "example.com"] {
            assert!(
                ind.domains.contains(&domain.to_string()),
                "missing {domain}"
            );
        }
    }

    #[test]
    fn missing_headers_weigh_little_and_are_capped() {
        let header =
            |names: &[&str]| -> Vec<String> { names.iter().map(|s| s.to_string()).collect() };

        // HTTPS, nothing set: four headers missing (three core + HSTS) -> 4 x 2 = 8, capped at 6.
        let none = PageData { ..base() };
        assert_eq!(assess(&none).0.score, 6);

        // Only HSTS missing -> 2 points.
        let almost = header(&[
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
        ]);
        let page = PageData {
            header_names: &almost,
            ..base()
        };
        assert_eq!(assess(&page).0.score, 2);

        // Missing headers alone can never push a site past "low".
        assert_eq!(assess(&none).0.level, SeverityLevel::Low);
    }

    #[test]
    fn common_legit_javascript_is_not_flagged_as_obfuscated() {
        // These appear on normal sites and must not trip the obfuscation check on their own.
        for body in [
            "const data = atob(token);",             // atob alone
            "window.eval = noop; analytics.eval(x)", // eval as a property, not eval(decoder)
            r#"<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ">"#, // inline base64 asset
            "String.fromCharCode(65, 66, 67)", // used without eval
        ] {
            let page = PageData { body, ..base() };
            let (sev, _, _) = assess(&page);
            assert!(
                !sev.details.iter().any(|d| d.contains("Obfuscated")),
                "false positive on: {body}"
            );
        }
    }

    #[test]
    fn phishing_wording_needs_a_password_field() {
        let wording = "Please verify your account or it will be closed";
        let without = PageData {
            body: wording,
            ..base()
        };
        assert!(
            !assess(&without)
                .0
                .details
                .iter()
                .any(|d| d.contains("Phishing"))
        );

        let with = format!(r#"{wording}<input type="password">"#);
        let page = PageData {
            body: &with,
            ..base()
        };
        assert!(
            assess(&page)
                .0
                .details
                .iter()
                .any(|d| d.contains("Phishing"))
        );
    }

    #[test]
    fn downgrade_and_cross_domain_redirect_score_high() {
        let page = PageData {
            https: false,
            downgrade: true,
            cross_domain: Some(("good.com".to_string(), "evil.net".to_string())),
            redirect_count: 5,
            ..base()
        };
        let (sev, _, _) = assess(&page);
        // 15 + 25 + 15 + 10 + 6 (missing core headers over http) = 71
        assert_eq!(sev.score, 71);
        assert_eq!(sev.level, SeverityLevel::High);
    }

    #[test]
    fn indicators_come_from_links_not_loose_numbers() {
        // The bare "8.8.8.8" and the version-like "1.5.75.75" must be ignored; only the
        // host of a real link counts as an IP indicator.
        let body = "see http://a.test/x and http://a.test/x and http://b.test/y at 8.8.8.8, \
                    version 1.5.75.75, and http://203.0.113.9/payload";
        let page = PageData { body, ..base() };
        let (_, _, ind) = assess(&page);
        assert_eq!(ind.urls.len(), 3);
        assert!(ind.domains.contains(&"a.test".to_string()));
        assert!(ind.domains.contains(&"b.test".to_string()));
        assert_eq!(ind.ips, vec!["203.0.113.9"]);
    }

    #[test]
    fn score_is_capped_at_100() {
        let body = r#"<meta http-equiv="refresh"><form action="http://evil.net/x"><input type="password"></form>eval(atob('verify your account'))"#;
        let page = PageData {
            https: false,
            downgrade: true,
            cross_domain: Some(("a.com".to_string(), "evil.net".to_string())),
            redirect_count: 9,
            body,
            self_domain: "a.com",
            ..base()
        };
        let (sev, _, _) = assess(&page);
        assert_eq!(sev.score, 100);
        assert_eq!(sev.level, SeverityLevel::Critical);
    }
}
