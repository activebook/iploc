use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::{Client, Proxy, Url};

use crate::error::IplocError;

#[derive(Debug, Clone)]
pub enum ProxyMode {
    SystemEnv,
    Explicit(String),
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindFamily {
    Any,
    V4,
    V6,
}

pub fn build_http_client(
    timeout_ms: u64,
    proxy_mode: &ProxyMode,
    bind_family: BindFamily,
) -> Result<Client, IplocError> {
    let mut builder = Client::builder()
        .user_agent(concat!("iploc/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_millis(timeout_ms))
        .connect_timeout(Duration::from_millis(timeout_ms.min(2500)));

    #[cfg(target_os = "android")]
    {
        // Standalone Android/Termux CLI binaries have no JVM Context for rustls-platform-verifier.
        let certs: Vec<reqwest::Certificate> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter_map(|der| reqwest::Certificate::from_der(der.as_ref()).ok())
            .collect();
        builder = builder.tls_certs_only(certs);
    }

    match proxy_mode {
        ProxyMode::SystemEnv => {}
        ProxyMode::None => {
            builder = builder.no_proxy();
        }
        ProxyMode::Explicit(raw_url) => {
            let parsed = validate_proxy_url(raw_url)?;
            let proxy = Proxy::all(parsed)
                .map_err(|e| IplocError::Usage(format!("Invalid proxy URL '{raw_url}': {e}")))?;
            builder = builder.proxy(proxy);
        }
    }

    // Only bind a local source IP family when not routing through a proxy, because
    // local proxy servers (e.g., 127.0.0.1:1080) use IPv4 loopback even for IPv6 exits.
    if matches!(proxy_mode, ProxyMode::None)
        || (matches!(proxy_mode, ProxyMode::SystemEnv) && !has_system_proxy_env())
    {
        match bind_family {
            BindFamily::Any => {}
            BindFamily::V4 => {
                builder = builder.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            }
            BindFamily::V6 => {
                builder = builder.local_address(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
            }
        }
    }

    builder
        .build()
        .map_err(|e| IplocError::Runtime(format!("Failed to initialize HTTP client: {e}")))
}

pub fn validate_proxy_url(raw: &str) -> Result<Url, IplocError> {
    let url = Url::parse(raw.trim())
        .map_err(|e| IplocError::Usage(format!("Invalid proxy URL '{raw}': {e}")))?;
    match url.scheme() {
        "http" | "https" | "socks5" | "socks5h" | "socks4" | "socks4a" => Ok(url),
        other => Err(IplocError::Usage(format!(
            "Unsupported proxy scheme '{other}' in '{raw}' (expected http, https, or socks5)"
        ))),
    }
}

/// Returns the active proxy string with embedded username/password scrubbed.
pub fn active_proxy_display(proxy_mode: &ProxyMode) -> Option<String> {
    match proxy_mode {
        ProxyMode::None => None,
        ProxyMode::Explicit(raw) => Some(scrub_url_credentials(raw)),
        ProxyMode::SystemEnv => detect_system_proxy_env().map(|raw| scrub_url_credentials(&raw)),
    }
}

pub fn has_system_proxy_env() -> bool {
    detect_system_proxy_env().is_some()
}

fn detect_system_proxy_env() -> Option<String> {
    for key in [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub fn scrub_url_credentials(raw: &str) -> String {
    if let Ok(mut url) = Url::parse(raw.trim()) {
        if !url.username().is_empty() || url.password().is_some() {
            let _ = url.set_username("");
            let _ = url.set_password(None);
        }
        let s = url.to_string();
        if url.path() == "/" && url.query().is_none() && url.fragment().is_none() {
            return s.trim_end_matches('/').to_string();
        }
        return s;
    }
    raw.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_proxy_credentials() {
        assert_eq!(
            scrub_url_credentials("socks5://alice:secret@127.0.0.1:1080"),
            "socks5://127.0.0.1:1080"
        );
        assert_eq!(
            scrub_url_credentials("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn validates_proxy_schemes() {
        assert!(validate_proxy_url("socks5://127.0.0.1:1080").is_ok());
        assert!(validate_proxy_url("http://proxy.local:3128").is_ok());
        assert!(validate_proxy_url("ftp://proxy.local:21").is_err());
    }
}
