use std::net::IpAddr;

use ipnet::IpNet;
use reqwest::Client;

use crate::model::{GeofeedInfo, GeofeedScope, clean_opt_str, normalize_country_code};

const MAX_GEOFEED_BYTES: usize = 2 * 1024 * 1024;

pub async fn fetch_and_match_geofeed(
    client: &Client,
    url: &str,
    scope: GeofeedScope,
    ip: IpAddr,
) -> GeofeedInfo {
    let base_err = |msg: String| GeofeedInfo {
        url: url.to_string(),
        scope,
        matched_prefix: None,
        country_code: None,
        region: None,
        city: None,
        postal: None,
        raw_line: None,
        error: Some(msg),
    };

    let Ok(parsed_url) = reqwest::Url::parse(url) else {
        return base_err("invalid geofeed URL".to_string());
    };
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return base_err(format!(
            "unsupported geofeed URL scheme '{}'",
            parsed_url.scheme()
        ));
    }

    let mut resp = match client.get(parsed_url).send().await {
        Ok(r) => r,
        Err(e) => {
            let msg = if e.is_timeout() {
                "geofeed timeout".to_string()
            } else {
                "geofeed fetch failed".to_string()
            };
            return base_err(msg);
        }
    };

    if !resp.status().is_success() {
        return base_err(format!("HTTP {}", resp.status().as_u16()));
    }

    if let Some(len) = resp.content_length()
        && len as usize > MAX_GEOFEED_BYTES
    {
        return base_err("geofeed exceeds 2 MiB size limit".to_string());
    }

    let mut buf = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > MAX_GEOFEED_BYTES {
                    return base_err("geofeed exceeds 2 MiB size limit".to_string());
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return base_err("failed reading geofeed stream".to_string()),
        }
    }

    let text = String::from_utf8_lossy(&buf);
    match parse_and_match_csv(&text, ip) {
        Some(matched) => GeofeedInfo {
            url: url.to_string(),
            scope,
            matched_prefix: Some(matched.prefix.to_string()),
            country_code: matched.country_code,
            region: matched.region,
            city: matched.city,
            postal: matched.postal,
            raw_line: Some(matched.raw_line),
            error: None,
        },
        None => GeofeedInfo {
            url: url.to_string(),
            scope,
            matched_prefix: None,
            country_code: None,
            region: None,
            city: None,
            postal: None,
            raw_line: None,
            error: None,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedGeofeedRow {
    pub prefix: IpNet,
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub postal: Option<String>,
    pub raw_line: String,
}

/// Parses RFC 8805 CSV text and returns the longest-prefix match containing `ip`.
/// Trims stray tabs/whitespace around fields (real-world geofeeds like acedatacenter.com
/// sometimes include trailing tabs before commas).
pub fn parse_and_match_csv(csv_text: &str, ip: IpAddr) -> Option<MatchedGeofeedRow> {
    let mut best: Option<MatchedGeofeedRow> = None;

    for raw_line in csv_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.is_empty() {
            continue;
        }

        let prefix_str = parts[0].trim();
        let prefix = if let Ok(net) = prefix_str.parse::<IpNet>() {
            net
        } else if let Ok(addr) = prefix_str.parse::<IpAddr>() {
            IpNet::from(addr)
        } else {
            continue;
        };

        if !prefix.contains(&ip) {
            continue;
        }

        let is_better = best
            .as_ref()
            .is_none_or(|cur| prefix.prefix_len() >= cur.prefix.prefix_len());

        if is_better {
            let country_code = parts
                .get(1)
                .and_then(|s| normalize_country_code(Some((*s).to_string())));
            let region = parts
                .get(2)
                .and_then(|s| clean_opt_str(Some((*s).to_string())));
            let city = parts
                .get(3)
                .and_then(|s| clean_opt_str(Some((*s).to_string())));
            let postal = parts
                .get(4)
                .and_then(|s| clean_opt_str(Some((*s).to_string())));

            best = Some(MatchedGeofeedRow {
                prefix,
                country_code,
                region,
                city,
                postal,
                raw_line: line.to_string(),
            });
        }
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_longest_prefix_and_handles_stray_tabs() {
        let csv = "\
# RFC 8805 test geofeed
108.165.0.0/16,US,US-UT,Provo,84057
108.165.201.0/24\t,US,US-UT,Orem,84097
108.165.205.0/24,BR,BR-RJ,Rio de Janeiro,
";
        let row = parse_and_match_csv(csv, "108.165.201.139".parse().unwrap()).unwrap();
        assert_eq!(row.prefix.to_string(), "108.165.201.0/24");
        assert_eq!(row.country_code.as_deref(), Some("US"));
        assert_eq!(row.region.as_deref(), Some("US-UT"));
        assert_eq!(row.city.as_deref(), Some("Orem"));
        assert_eq!(row.postal.as_deref(), Some("84097"));
    }

    #[test]
    fn returns_none_when_no_prefix_matches() {
        let csv = "108.165.205.0/24,BR,BR-RJ,Rio de Janeiro,\n";
        assert!(parse_and_match_csv(csv, "108.165.201.139".parse().unwrap()).is_none());
    }
}
