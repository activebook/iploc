use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use reqwest::Client;
use serde::Deserialize;

use crate::countries::country_name_from_alpha2;
use crate::model::{
    PipelineKind, ProviderResult, RiskFlags, clean_opt_str, normalize_country_code, parse_asn,
    parse_org_from_as_string,
};
use crate::providers::{GeoProvider, fetch_json_timed};

#[derive(Debug, Clone)]
pub struct IpInfoProvider {
    pub base_url: String,
    pub token: Option<String>,
}

impl Default for IpInfoProvider {
    fn default() -> Self {
        let token = std::env::var("IPINFO_TOKEN")
            .ok()
            .and_then(|s| clean_opt_str(Some(s)));
        Self {
            base_url: "https://ipinfo.io".to_string(),
            token,
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpInfoResponse {
    hostname: Option<String>,
    city: Option<String>,
    region: Option<String>,
    country: Option<String>,
    loc: Option<String>,
    org: Option<String>,
    postal: Option<String>,
    timezone: Option<String>,
    bogon: Option<bool>,
}

impl GeoProvider for IpInfoProvider {
    fn id(&self) -> &'static str {
        "ipinfo"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::ProbeHybrid
    }

    fn description(&self) -> &'static str {
        "ipinfo.io (active probe network + geofeed fallback; optional IPINFO_TOKEN)"
    }

    fn is_default(&self) -> bool {
        true
    }

    fn lookup<'a>(
        &'a self,
        client: &'a Client,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = ProviderResult> + Send + 'a>> {
        Box::pin(async move {
            let base = self.base_url.trim_end_matches('/');
            let url = format!("{base}/{ip}/json");
            let (data, latency_ms) =
                match fetch_json_timed::<IpInfoResponse>(client, &url, self.token.as_deref()).await
                {
                    Ok(v) => v,
                    Err((msg, ms)) => {
                        return ProviderResult::err(self.id(), self.pipeline(), ms, msg);
                    }
                };

            if data.bogon == Some(true) {
                return ProviderResult::err(self.id(), self.pipeline(), latency_ms, "bogon IP");
            }

            let country_code = normalize_country_code(data.country);
            let country = country_code
                .as_deref()
                .and_then(country_name_from_alpha2)
                .map(str::to_string);
            let (lat, lon) = parse_loc(data.loc.as_deref());
            let asn = data.org.as_deref().and_then(parse_asn);
            let org = data.org.as_deref().and_then(parse_org_from_as_string);
            let ok = country_code.is_some();

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region: clean_opt_str(data.region),
                city: clean_opt_str(data.city),
                postal: clean_opt_str(data.postal),
                latitude: lat,
                longitude: lon,
                timezone: clean_opt_str(data.timezone),
                asn,
                org,
                isp: None,
                reverse_dns: clean_opt_str(data.hostname),
                flags: RiskFlags::default(),
                error: if ok {
                    None
                } else {
                    Some("no location returned".to_string())
                },
            }
        })
    }
}

fn parse_loc(raw: Option<&str>) -> (Option<f64>, Option<f64>) {
    let Some(s) = raw else {
        return (None, None);
    };
    let Some((lat_s, lon_s)) = s.split_once(',') else {
        return (None, None);
    };
    let lat = lat_s.trim().parse::<f64>().ok().filter(|v| v.is_finite());
    let lon = lon_s.trim().parse::<f64>().ok().filter(|v| v.is_finite());
    (lat, lon)
}
