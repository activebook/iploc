use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::Client;

use crate::cli::IpFamilyFilter;
use crate::error::IplocError;
use crate::http::{BindFamily, ProxyMode, build_http_client};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryFormat {
    PlainText,
    CloudflareTrace,
}

#[derive(Debug, Clone)]
pub struct DiscoveryEndpoint {
    pub url: String,
    pub format: DiscoveryFormat,
}

#[derive(Debug, Clone, Default)]
pub struct DiscoveredExitIps {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
    pub v4_error: Option<String>,
    pub v6_error: Option<String>,
}

pub fn default_v4_endpoints() -> Vec<DiscoveryEndpoint> {
    vec![
        DiscoveryEndpoint {
            url: "https://ipv4.icanhazip.com".to_string(),
            format: DiscoveryFormat::PlainText,
        },
        DiscoveryEndpoint {
            url: "https://api.ipify.org".to_string(),
            format: DiscoveryFormat::PlainText,
        },
        DiscoveryEndpoint {
            url: "https://api-ipv4.ip.sb/ip".to_string(),
            format: DiscoveryFormat::PlainText,
        },
        DiscoveryEndpoint {
            url: "https://1.1.1.1/cdn-cgi/trace".to_string(),
            format: DiscoveryFormat::CloudflareTrace,
        },
    ]
}

pub fn default_v6_endpoints() -> Vec<DiscoveryEndpoint> {
    vec![
        DiscoveryEndpoint {
            url: "https://ipv6.icanhazip.com".to_string(),
            format: DiscoveryFormat::PlainText,
        },
        DiscoveryEndpoint {
            url: "https://api6.ipify.org".to_string(),
            format: DiscoveryFormat::PlainText,
        },
        DiscoveryEndpoint {
            url: "https://api-ipv6.ip.sb/ip".to_string(),
            format: DiscoveryFormat::PlainText,
        },
    ]
}

pub async fn discover_exit_ips(
    family: IpFamilyFilter,
    timeout_ms: u64,
    proxy_mode: &ProxyMode,
) -> Result<DiscoveredExitIps, IplocError> {
    let per_endpoint_ms = timeout_ms.min(2500);
    let v4_client = build_http_client(per_endpoint_ms, proxy_mode, BindFamily::V4)?;
    let v6_client = build_http_client(per_endpoint_ms, proxy_mode, BindFamily::V6)?;

    let v4_endpoints = default_v4_endpoints();
    let v6_endpoints = default_v6_endpoints();

    discover_with_endpoints(
        family,
        &v4_client,
        &v6_client,
        &v4_endpoints,
        &v6_endpoints,
        per_endpoint_ms,
    )
    .await
}

pub async fn discover_with_endpoints(
    family: IpFamilyFilter,
    v4_client: &Client,
    v6_client: &Client,
    v4_endpoints: &[DiscoveryEndpoint],
    v6_endpoints: &[DiscoveryEndpoint],
    per_endpoint_ms: u64,
) -> Result<DiscoveredExitIps, IplocError> {
    let want_v4 = matches!(family, IpFamilyFilter::Both | IpFamilyFilter::V4Only);
    let want_v6 = matches!(family, IpFamilyFilter::Both | IpFamilyFilter::V6Only);

    let (v4_res, v6_res) = tokio::join!(
        async {
            if want_v4 {
                Some(probe_v4(v4_client, v4_endpoints, per_endpoint_ms).await)
            } else {
                None
            }
        },
        async {
            if want_v6 {
                Some(probe_v6(v6_client, v6_endpoints, per_endpoint_ms).await)
            } else {
                None
            }
        }
    );

    let mut out = DiscoveredExitIps::default();
    match v4_res {
        Some(Ok(ip)) => out.v4 = Some(ip),
        Some(Err(e)) => out.v4_error = Some(e),
        None => {}
    }
    match v6_res {
        Some(Ok(ip)) => out.v6 = Some(ip),
        Some(Err(e)) => out.v6_error = Some(e),
        None => {}
    }

    Ok(out)
}

async fn probe_v4(
    client: &Client,
    endpoints: &[DiscoveryEndpoint],
    per_endpoint_ms: u64,
) -> Result<Ipv4Addr, String> {
    let mut last_err = "no IPv4 discovery endpoints configured".to_string();
    for ep in endpoints {
        match fetch_body(client, &ep.url, per_endpoint_ms).await {
            Ok(body) => {
                if let Some(ip) =
                    extract_ip_text(&body, ep.format).and_then(|s| s.parse::<Ipv4Addr>().ok())
                {
                    return Ok(ip);
                }
                last_err = format!("unexpected IPv4 payload from {}", ep.url);
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

async fn probe_v6(
    client: &Client,
    endpoints: &[DiscoveryEndpoint],
    per_endpoint_ms: u64,
) -> Result<Ipv6Addr, String> {
    let mut last_err = "no IPv6 discovery endpoints configured".to_string();
    for ep in endpoints {
        match fetch_body(client, &ep.url, per_endpoint_ms).await {
            Ok(body) => {
                if let Some(ip) =
                    extract_ip_text(&body, ep.format).and_then(|s| s.parse::<Ipv6Addr>().ok())
                {
                    return Ok(ip);
                }
                last_err = format!("unexpected IPv6 payload from {}", ep.url);
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

async fn fetch_body(client: &Client, url: &str, timeout_ms: u64) -> Result<String, String> {
    let resp = client
        .get(url)
        .timeout(Duration::from_millis(timeout_ms))
        .send()
        .await
        .map_err(classify_reqwest_err)?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }

    let text = resp
        .text()
        .await
        .map_err(|_| "failed reading response".to_string())?;
    if text.len() > 16 * 1024 {
        return Err("oversized response".to_string());
    }
    Ok(text)
}

fn classify_reqwest_err(err: reqwest::Error) -> String {
    if err.is_timeout() {
        return "timeout".to_string();
    }
    let mut chain = String::new();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(e) = cur {
        chain.push_str(&e.to_string().to_ascii_lowercase());
        chain.push(' ');
        cur = e.source();
    }
    if chain.contains("unreachable") || chain.contains("cannot assign requested address") {
        "network unreachable (no outbound route)".to_string()
    } else if err.is_connect() {
        "connection failed".to_string()
    } else {
        "request failed".to_string()
    }
}

pub fn extract_ip_text(body: &str, format: DiscoveryFormat) -> Option<&str> {
    match format {
        DiscoveryFormat::PlainText => {
            let trimmed = body.trim();
            if trimmed.is_empty() || trimmed.contains('<') {
                None
            } else {
                Some(trimmed)
            }
        }
        DiscoveryFormat::CloudflareTrace => body
            .lines()
            .find_map(|line| line.strip_prefix("ip="))
            .map(str::trim),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cloudflare_trace_ip() {
        let trace = "fl=397f349\nh=1.1.1.1\nip=34.122.135.21\nts=1796077567.000\n";
        assert_eq!(
            extract_ip_text(trace, DiscoveryFormat::CloudflareTrace),
            Some("34.122.135.21")
        );
    }

    #[test]
    fn rejects_html_captive_portal_in_plain_text() {
        assert_eq!(
            extract_ip_text(
                "<html><body>Sign in</body></html>",
                DiscoveryFormat::PlainText
            ),
            None
        );
    }
}
