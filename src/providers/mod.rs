use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::Instant;

use futures::future::join_all;
use reqwest::Client;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
use serde::de::DeserializeOwned;

use crate::error::IplocError;
use crate::model::{PipelineKind, ProviderResult};

pub mod extra;
pub mod geojs;
pub mod ip2location;
pub mod ip_api;
pub mod ipapiis;
pub mod ipgeolocation;
pub mod ipinfo;
pub mod ipsb;
pub mod ipwhois;

pub trait GeoProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn pipeline(&self) -> PipelineKind;
    fn description(&self) -> &'static str;
    fn is_default(&self) -> bool;
    fn is_keyed(&self) -> bool {
        false
    }
    fn is_auto_enabled(&self) -> bool {
        self.is_default()
    }
    fn lookup<'a>(
        &'a self,
        client: &'a Client,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = ProviderResult> + Send + 'a>>;
}

pub fn all_providers() -> Vec<Box<dyn GeoProvider>> {
    vec![
        Box::new(ip_api::IpApiProvider::default()),
        Box::new(ipsb::IpSbProvider::default()),
        Box::new(geojs::GeoJsProvider::default()),
        Box::new(extra::IpGuideProvider::default()),
        Box::new(ipinfo::IpInfoProvider::default()),
        Box::new(ipwhois::IpWhoisProvider::default()),
        Box::new(ip2location::Ip2LocationProvider::default()),
        Box::new(extra::IpLocateProvider::default()),
        Box::new(ipgeolocation::IpGeolocationProvider::default()),
        Box::new(ipapiis::IpApiIsProvider::default()),
        Box::new(extra::DbIpProvider::default()),
        Box::new(extra::IpQueryProvider::default()),
        Box::new(extra::Ip9Provider::default()),
    ]
}

pub fn resolve_provider_selection(
    spec: Option<&str>,
) -> Result<Vec<Box<dyn GeoProvider>>, IplocError> {
    let available = all_providers();
    let Some(raw) = spec else {
        return Ok(available
            .into_iter()
            .filter(|p| p.is_auto_enabled())
            .collect());
    };

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IplocError::Usage(
            "--providers cannot be empty (use 'all' or a comma-separated list like ip-api,ipinfo)"
                .to_string(),
        ));
    }

    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(available);
    }

    let valid_ids: Vec<&'static str> = available.iter().map(|p| p.id()).collect();
    let mut selected = Vec::new();
    let mut seen = Vec::new();

    for token in trimmed.split(',') {
        let name = token.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if !valid_ids.iter().any(|id| *id == name) {
            return Err(IplocError::Usage(format!(
                "Unknown provider '{name}'. Available providers: {}",
                valid_ids.join(", ")
            )));
        }
        if !seen.contains(&name) {
            seen.push(name);
        }
    }

    if seen.is_empty() {
        return Err(IplocError::Usage(
            "No providers selected in --providers".to_string(),
        ));
    }

    for id in seen {
        if let Some(p) = all_providers().into_iter().find(|p| p.id() == id) {
            selected.push(p);
        }
    }

    Ok(selected)
}

pub async fn lookup_all(
    client: &Client,
    providers: &[Box<dyn GeoProvider>],
    ip: IpAddr,
) -> Vec<ProviderResult> {
    let futs = providers.iter().map(|p| p.lookup(client, ip));
    join_all(futs).await
}

pub async fn fetch_json_timed<T: DeserializeOwned>(
    client: &Client,
    url: &str,
    bearer_token: Option<&str>,
) -> Result<(T, u64), (String, u64)> {
    let start = Instant::now();
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

    if let Some(token) = bearer_token {
        let header_val = format!("Bearer {token}");
        if let Ok(val) = HeaderValue::from_str(&header_val) {
            headers.insert(AUTHORIZATION, val);
        }
    }

    let resp = match client.get(url).headers(headers).send().await {
        Ok(r) => r,
        Err(e) => {
            let ms = start.elapsed().as_millis() as u64;
            let msg = if e.is_timeout() {
                "timeout".to_string()
            } else if e.is_connect() {
                "connection failed".to_string()
            } else {
                "request failed".to_string()
            };
            return Err((msg, ms));
        }
    };

    let status = resp.status();
    if status.as_u16() == 429 {
        let ms = start.elapsed().as_millis() as u64;
        return Err(("rate limited (HTTP 429)".to_string(), ms));
    }
    if !status.is_success() {
        let ms = start.elapsed().as_millis() as u64;
        return Err((format!("HTTP {}", status.as_u16()), ms));
    }

    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(_) => {
            let ms = start.elapsed().as_millis() as u64;
            return Err(("failed reading response body".to_string(), ms));
        }
    };

    let ms = start.elapsed().as_millis() as u64;
    match serde_json::from_slice::<T>(&bytes) {
        Ok(parsed) => Ok((parsed, ms)),
        Err(_) => Err(("invalid JSON response".to_string(), ms)),
    }
}

pub fn parse_opt_f64_str(s: Option<&str>) -> Option<f64> {
    let trimmed = s?.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("nil")
        || trimmed.eq_ignore_ascii_case("null")
    {
        return None;
    }
    trimmed.parse::<f64>().ok().filter(|v| v.is_finite())
}

pub fn deserialize_opt_f64_lenient<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    let val: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Number(n)) => n.as_f64().filter(|v| v.is_finite()),
        Some(serde_json::Value::String(s)) => parse_opt_f64_str(Some(&s)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_and_custom_provider_lists() {
        let defs = resolve_provider_selection(None).unwrap();
        let default_ids: Vec<&str> = defs.iter().map(|p| p.id()).collect();
        // 8 keyless defaults (plus ipgeolocation / ipapiis if their keys are set in env)
        assert!(default_ids.len() >= 8);
        assert!(default_ids.contains(&"ipguide"));
        assert!(default_ids.contains(&"iplocate"));

        let all = resolve_provider_selection(Some("all")).unwrap();
        assert_eq!(all.len(), 13);

        let custom = resolve_provider_selection(Some("ipinfo, ip-api, ipinfo")).unwrap();
        assert_eq!(custom.len(), 2);
        assert_eq!(custom[0].id(), "ipinfo");
        assert_eq!(custom[1].id(), "ip-api");

        let keyed_and_extra =
            resolve_provider_selection(Some("ipgeolocation,ipapiis,ip9")).unwrap();
        assert_eq!(keyed_and_extra.len(), 3);
        assert_eq!(keyed_and_extra[0].id(), "ipgeolocation");
        assert_eq!(keyed_and_extra[1].id(), "ipapiis");
        assert_eq!(keyed_and_extra[2].id(), "ip9");

        assert!(resolve_provider_selection(Some("nonexistent")).is_err());
        assert!(resolve_provider_selection(Some("")).is_err());
    }
}
