use std::net::IpAddr;

use clap::{ArgAction, Parser};

use crate::error::IplocError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamilyFilter {
    Both,
    V4Only,
    V6Only,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Human,
    Short,
    Json,
    IpOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetInput {
    Ip(IpAddr),
    Host(String),
}

#[derive(Debug, Parser)]
#[command(
    name = "iploc",
    version,
    about = "Discover real public exit IPs, compare GeoIP providers, and adjudicate physical location via active latency probing and BGP.",
    long_about = None,
    after_help = "Examples:\n  iploc                         Check your public IPv4 & IPv6 exit locations\n  iploc 108.165.201.139         Compare GeoIP providers (auto-verifies conflicts >= 300 km)\n  iploc --deep 108.165.201.139  Force active latency probing, RIPE IPmap, BGP & local RTT\n  iploc --no-verify 108.165.201.139  Skip automatic active verification on conflicts\n  iploc -4 -s                   Compact single-line IPv4 summary\n  iploc --json 1.1.1.1 | jq     Machine-readable JSON output"
)]
pub struct Cli {
    /// IPv4/IPv6 addresses, hostnames, or '-' to read from stdin
    #[arg(value_name = "TARGETS")]
    pub targets: Vec<String>,

    /// Query or resolve IPv4 only
    #[arg(short = '4', long = "ipv4", conflicts_with = "ipv6")]
    pub ipv4: bool,

    /// Query or resolve IPv6 only
    #[arg(short = '6', long = "ipv6", conflicts_with = "ipv4")]
    pub ipv6: bool,

    /// Force deep verification (Globalping latency, RIPE IPmap, RIPEstat BGP, rDNS, TCP RTT)
    #[arg(short = 'd', long = "deep", conflicts_with = "no_verify")]
    pub deep: bool,

    /// Skip automatic active verification when GeoIP providers disagree by >= 300 km
    #[arg(long = "no-verify", conflicts_with = "deep")]
    pub no_verify: bool,

    /// Compact single-line output per IP
    #[arg(short = 's', long = "short", conflicts_with_all = ["json", "ip_only"])]
    pub short: bool,

    /// Emit structured JSON output to stdout
    #[arg(short = 'j', long = "json", conflicts_with_all = ["short", "ip_only"])]
    pub json: bool,

    /// Print discovered public exit IP(s) only and skip geolocation lookups
    #[arg(long = "ip-only", conflicts_with_all = ["short", "json"])]
    pub ip_only: bool,

    /// Comma-separated provider IDs or 'all' (default: 8 balanced providers + keyed if configured)
    #[arg(short = 'p', long = "providers", value_name = "LIST")]
    pub providers: Option<String>,

    /// Per-provider HTTP timeout in milliseconds (default: 3000; --deep defaults to 5000 for active/BGP verification)
    #[arg(short = 't', long = "timeout", value_name = "MS")]
    pub timeout: Option<u64>,

    /// Route HTTP requests through an explicit proxy URL (http://, https://, socks5://)
    #[arg(long = "proxy", value_name = "URL", conflicts_with = "no_proxy")]
    pub proxy: Option<String>,

    /// Ignore all system/environment proxies to inspect the direct connection
    #[arg(long = "no-proxy", conflicts_with = "proxy")]
    pub no_proxy: bool,

    /// Show extended details (coordinates, timezone, failed provider errors)
    #[arg(short = 'v', long = "verbose", action = ArgAction::SetTrue)]
    pub verbose: bool,

    /// Disable ANSI color output (also respects NO_COLOR)
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// Print all supported providers and exit
    #[arg(long = "list-providers")]
    pub list_providers: bool,
}

impl Cli {
    pub fn family_filter(&self) -> IpFamilyFilter {
        if self.ipv4 {
            IpFamilyFilter::V4Only
        } else if self.ipv6 {
            IpFamilyFilter::V6Only
        } else {
            IpFamilyFilter::Both
        }
    }

    pub fn output_format(&self) -> OutputFormat {
        if self.json {
            OutputFormat::Json
        } else if self.short {
            OutputFormat::Short
        } else if self.ip_only {
            OutputFormat::IpOnly
        } else {
            OutputFormat::Human
        }
    }

    pub fn provider_timeout_ms(&self) -> Result<u64, IplocError> {
        let ms = self.timeout.unwrap_or(3000);
        if ms == 0 {
            return Err(IplocError::Usage(
                "--timeout must be greater than 0 ms".to_string(),
            ));
        }
        Ok(ms)
    }

    pub fn deep_timeout_ms(&self) -> Result<u64, IplocError> {
        let ms = self.timeout.unwrap_or(5000);
        if ms == 0 {
            return Err(IplocError::Usage(
                "--timeout must be greater than 0 ms".to_string(),
            ));
        }
        Ok(ms)
    }
}

pub fn parse_target_token(raw: &str) -> Result<TargetInput, IplocError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IplocError::Usage("Empty target provided".to_string()));
    }

    // Strip optional square brackets around IPv6 literals like [2606:4700::1111]
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(TargetInput::Ip(ip));
    }

    // Reject obvious URLs or malformed host strings early with an actionable error.
    if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains(' ') {
        return Err(IplocError::Usage(format!(
            "Invalid IP or hostname '{trimmed}' (pass an IP address or bare hostname, not a URL or CIDR)"
        )));
    }

    if !is_plausible_hostname(trimmed) {
        return Err(IplocError::Usage(format!(
            "Invalid IP or hostname '{trimmed}'"
        )));
    }

    Ok(TargetInput::Host(trimmed.to_string()))
}

fn is_plausible_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let mut has_label = false;
    for label in host.split('.') {
        has_label = true;
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    has_label
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_debug_assert() {
        Cli::command().debug_assert();
    }

    #[test]
    fn rejects_conflicting_flags() {
        assert!(Cli::try_parse_from(["iploc", "--short", "--json"]).is_err());
        assert!(Cli::try_parse_from(["iploc", "-4", "-6"]).is_err());
        assert!(
            Cli::try_parse_from(["iploc", "--proxy", "http://127.0.0.1:8080", "--no-proxy"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["iploc", "--ip-only", "--json"]).is_err());
        assert!(Cli::try_parse_from(["iploc", "--deep", "--no-verify"]).is_err());
    }

    #[test]
    fn parses_valid_targets() {
        assert_eq!(
            parse_target_token("108.165.201.139").unwrap(),
            TargetInput::Ip("108.165.201.139".parse().unwrap())
        );
        assert_eq!(
            parse_target_token("[2606:4700:4700::1111]").unwrap(),
            TargetInput::Ip("2606:4700:4700::1111".parse().unwrap())
        );
        assert_eq!(
            parse_target_token("jp1.com").unwrap(),
            TargetInput::Host("jp1.com".to_string())
        );
    }

    #[test]
    fn rejects_invalid_targets() {
        assert!(parse_target_token("").is_err());
        assert!(parse_target_token("foo..bar").is_err());
        assert!(parse_target_token("https://example.com").is_err());
        assert!(parse_target_token("108.165.201.0/24").is_err());
        assert!(parse_target_token("-bad.example.com").is_err());
    }
}
