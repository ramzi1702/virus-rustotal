//! Guard against Server-Side Request Forgery (SSRF).
//!
//! When the server fetches a URL that a user typed, an attacker can point it at an
//! internal address (the database, a cloud metadata service, localhost) and make the
//! server reach things the attacker cannot. This module decides which addresses are safe
//! to fetch: only public, routable ones. Every redirect hop is checked again, because the
//! first address being safe does not make the next one safe.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use reqwest::Url;

use crate::error::ApiError;

/// A URL that passed the scheme and host checks, ready to be resolved.
pub struct SafeTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
}

/// Parses and validates a URL string: it must be http or https and have a host.
pub fn parse_url(raw: &str) -> Result<SafeTarget, ApiError> {
    let raw = raw.trim();
    let url = Url::parse(raw).map_err(|e| ApiError::InvalidUrl(e.to_string()))?;

    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(ApiError::InvalidUrl(format!(
                "scheme '{other}' is not allowed"
            )));
        }
    }

    let host = url
        .host_str()
        .ok_or_else(|| ApiError::InvalidUrl("missing host".to_string()))?
        .to_string();

    let port = url
        .port_or_known_default()
        .ok_or_else(|| ApiError::InvalidUrl("missing port".to_string()))?;

    Ok(SafeTarget { url, host, port })
}

/// True when the address is a normal public one we may fetch. Everything private,
/// local, link-local or otherwise special is rejected.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();

    // 100.64.0.0/10, carrier-grade NAT (not covered by the std helpers).
    let is_shared = a == 100 && (64..=127).contains(&b);
    // 198.18.0.0/15, network benchmarking.
    let is_benchmarking = a == 198 && (b == 18 || b == 19);
    // 240.0.0.0/4, reserved for future use (includes 255.255.255.255).
    let is_reserved = a >= 240;
    // 0.0.0.0/8, "this network".
    let is_this_network = a == 0;

    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || is_shared
        || is_benchmarking
        || is_reserved
        || is_this_network)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();

    // An IPv4 address written in IPv6 form (::ffff:a.b.c.d) must be judged as that IPv4,
    // so ::ffff:127.0.0.1 cannot slip through.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    // The deprecated ::a.b.c.d compatible form (but not :: or ::1, handled below): judge
    // its embedded IPv4 too, so ::10.0.0.1 is blocked.
    if segments[..6] == [0, 0, 0, 0, 0, 0] && !ip.is_loopback() && !ip.is_unspecified() {
        let v4 = Ipv4Addr::from((u32::from(segments[6]) << 16) | u32::from(segments[7]));
        return is_public_v4(v4);
    }
    // fc00::/7, unique local addresses.
    let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
    // fe80::/10, link-local.
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;

    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local)
}

/// Resolves the host and returns its addresses, failing if any of them is not public.
///
/// All resolved addresses must be public: if a name returns one public and one internal
/// address, we refuse it rather than risk connecting to the internal one.
pub async fn resolve_public_addrs(target: &SafeTarget) -> Result<Vec<IpAddr>, ApiError> {
    let host_port = format!("{}:{}", target.host, target.port);

    let addrs: Vec<IpAddr> = tokio::net::lookup_host(host_port)
        .await
        .map_err(|e| ApiError::Fetch(format!("cannot resolve host: {e}")))?
        .map(|sock| sock.ip())
        .collect();

    if addrs.is_empty() {
        return Err(ApiError::Fetch(
            "host did not resolve to any address".to_string(),
        ));
    }
    if !addrs.iter().copied().all(is_public_ip) {
        return Err(ApiError::BlockedAddress);
    }
    Ok(addrs)
}

/// DNS resolver given to the HTTP client: it only ever hands out public addresses.
///
/// Checking a host with [`resolve_public_addrs`] and then letting the HTTP client resolve
/// it a second time leaves a gap (DNS rebinding): an attacker's DNS server can answer with
/// a public address for the check and `127.0.0.1` a moment later for the real connection.
/// With this resolver the client cannot connect anywhere the check did not approve, on
/// the first request and on every redirect.
pub struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            // Port 0: reqwest puts the URL's port back in afterwards.
            let addrs: Vec<std::net::SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err(format!("{host} did not resolve to any address").into());
            }
            if !addrs.iter().all(|a| is_public_ip(a.ip())) {
                return Err(format!("{host} resolves to an internal address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse().unwrap())
    }
    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().unwrap())
    }

    #[test]
    fn public_v4_addresses_are_allowed() {
        for s in ["8.8.8.8", "1.1.1.1", "93.184.216.34", "140.82.121.4"] {
            assert!(is_public_ip(v4(s)), "{s} should be public");
        }
    }

    #[test]
    fn internal_v4_addresses_are_blocked() {
        for s in [
            "127.0.0.1",       // loopback
            "0.0.0.0",         // unspecified
            "10.0.0.5",        // private
            "172.16.0.1",      // private
            "192.168.1.1",     // private
            "169.254.169.254", // link-local (cloud metadata)
            "100.64.0.1",      // carrier-grade NAT
            "198.18.0.1",      // benchmarking
            "255.255.255.255", // broadcast
            "240.0.0.1",       // reserved
            "224.0.0.1",       // multicast
        ] {
            assert!(!is_public_ip(v4(s)), "{s} should be blocked");
        }
    }

    #[test]
    fn internal_v6_addresses_are_blocked() {
        for s in [
            "::1",          // loopback
            "::",           // unspecified
            "fe80::1",      // link-local
            "fc00::1",      // unique local
            "fd12:3456::1", // unique local
            "ff02::1",      // multicast
        ] {
            assert!(!is_public_ip(v6(s)), "{s} should be blocked");
        }
    }

    #[test]
    fn public_v6_address_is_allowed() {
        assert!(is_public_ip(v6("2606:4700:4700::1111")));
    }

    #[test]
    fn ipv4_hidden_in_ipv6_is_judged_as_ipv4() {
        // ::ffff:127.0.0.1 and ::ffff:169.254.169.254 must not slip through.
        assert!(!is_public_ip(v6("::ffff:127.0.0.1")));
        assert!(!is_public_ip(v6("::ffff:169.254.169.254")));
        assert!(!is_public_ip(v6("::ffff:10.0.0.1")));
        assert!(is_public_ip(v6("::ffff:8.8.8.8")));
        // The deprecated ::a.b.c.d compatible form must be judged the same way.
        assert!(!is_public_ip(v6("::10.0.0.1")));
    }

    #[test]
    fn parse_url_accepts_http_and_https() {
        assert!(parse_url("http://example.com").is_ok());
        let t = parse_url("https://example.com/path?q=1").unwrap();
        assert_eq!(t.host, "example.com");
        assert_eq!(t.port, 443);
    }

    #[test]
    fn parse_url_rejects_other_schemes_and_junk() {
        assert!(parse_url("ftp://example.com").is_err());
        assert!(parse_url("file:///etc/passwd").is_err());
        assert!(parse_url("javascript:alert(1)").is_err());
        assert!(parse_url("not a url").is_err());
        assert!(parse_url("http://").is_err());
    }

    #[test]
    fn parse_url_keeps_explicit_port() {
        let t = parse_url("http://example.com:8080/x").unwrap();
        assert_eq!(t.port, 8080);
    }

    /// Even if the first check is skipped or fooled, a client built with the resolver
    /// refuses to connect to a name that points to the machine itself.
    #[tokio::test]
    async fn the_http_client_cannot_reach_localhost_by_name() {
        // A real server on this machine, so a refusal cannot be a plain "connection refused".
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });

        let client = reqwest::Client::builder()
            .dns_resolver(PublicOnlyResolver)
            .no_proxy()
            .build()
            .unwrap();
        let err = client
            .get(format!("http://localhost:{port}/"))
            .send()
            .await
            .expect_err("localhost must not be reachable");
        let mut source: Option<&dyn std::error::Error> = Some(&err);
        let mut chain = String::new();
        while let Some(e) = source {
            chain.push_str(&e.to_string());
            chain.push(' ');
            source = e.source();
        }
        assert!(
            chain.contains("internal address"),
            "unexpected error: {chain}"
        );
    }
}
