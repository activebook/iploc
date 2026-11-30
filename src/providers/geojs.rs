use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use reqwest::Client;
use serde::Deserialize;

use crate::countries::country_name_from_alpha2;
use crate::model::{
    PipelineKind, ProviderResult, RiskFlags, clean_opt_str, normalize_country_code,
    parse_org_from_as_string,
};
use crate::providers::{GeoProvider, fetch_json_timed, parse_opt_f64_str};

#[derive(Debug, Clone)]
pub struct GeoJsProvider {
    pub base_url: String,
}

impl Default for GeoJsProvider {
    fn default() -> Self {
        Self {
            base_url: "https://get.geojs.io".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct GeoJsResponse {
    country_code: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    latitude: Option<String>,
    longitude: Option<String>,
    timezone: Option<String>,
    asn: Option<u32>,
    organization_name: Option<String>,
    organization: Option<String>,
}

impl GeoProvider for GeoJsProvider {
    fn id(&self) -> &'static str {
        "geojs"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::Maxmind
    }

    fn description(&self) -> &'static str {
        "get.geojs.io (MaxMind GeoLite2 fast edge lookup)"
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
            let url = format!("{base}/v1/ip/geo/{ip}.json");
            let (data, latency_ms) = match fetch_json_timed::<GeoJsResponse>(client, &url, None)
                .await
            {
                Ok(v) => v,
                Err((msg, ms)) => return ProviderResult::err(self.id(), self.pipeline(), ms, msg),
            };

            let country_code = normalize_country_code(data.country_code);
            let country = clean_opt_str(data.country).or_else(|| {
                country_code
                    .as_deref()
                    .and_then(country_name_from_alpha2)
                    .map(str::to_string)
            });
            let org = clean_opt_str(data.organization_name).or_else(|| {
                data.organization
                    .as_deref()
                    .and_then(parse_org_from_as_string)
            });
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
                postal: None,
                latitude: parse_opt_f64_str(data.latitude.as_deref()),
                longitude: parse_opt_f64_str(data.longitude.as_deref()),
                timezone: clean_opt_str(data.timezone),
                asn: data.asn.filter(|&a| a > 0),
                org,
                isp: None,
                reverse_dns: None,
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
