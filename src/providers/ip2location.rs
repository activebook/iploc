use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use reqwest::Client;
use serde::Deserialize;

use crate::countries::country_name_from_alpha2;
use crate::model::{
    PipelineKind, ProviderResult, RiskFlags, clean_opt_str, normalize_country_code, parse_asn,
};
use crate::providers::{GeoProvider, fetch_json_timed};

#[derive(Debug, Clone)]
pub struct Ip2LocationProvider {
    pub base_url: String,
    pub key: Option<String>,
}

impl Default for Ip2LocationProvider {
    fn default() -> Self {
        let key = std::env::var("IP2LOCATION_KEY")
            .ok()
            .and_then(|s| clean_opt_str(Some(s)));
        Self {
            base_url: "https://api.ip2location.io".to_string(),
            key,
        }
    }
}

#[derive(Debug, Deserialize)]
struct Ip2LocationResponse {
    country_code: Option<String>,
    country_name: Option<String>,
    region_name: Option<String>,
    city_name: Option<String>,
    zip_code: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    asn: Option<String>,
    #[serde(rename = "as")]
    as_org: Option<String>,
    is_proxy: Option<bool>,
    error: Option<Ip2LocationError>,
}

#[derive(Debug, Deserialize)]
struct Ip2LocationError {
    error_message: Option<String>,
}

impl GeoProvider for Ip2LocationProvider {
    fn id(&self) -> &'static str {
        "ip2location"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::IndependentDb
    }

    fn description(&self) -> &'static str {
        "api.ip2location.io (independent commercial GeoIP DB; optional IP2LOCATION_KEY)"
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
            let url = match &self.key {
                Some(k) => format!("{base}/?ip={ip}&key={k}"),
                None => format!("{base}/?ip={ip}"),
            };

            let (data, latency_ms) =
                match fetch_json_timed::<Ip2LocationResponse>(client, &url, None).await {
                    Ok(v) => v,
                    Err((msg, ms)) => {
                        return ProviderResult::err(self.id(), self.pipeline(), ms, msg);
                    }
                };

            if let Some(api_err) = data.error {
                let msg = api_err
                    .error_message
                    .unwrap_or_else(|| "API error".to_string());
                return ProviderResult::err(self.id(), self.pipeline(), latency_ms, msg);
            }

            let country_code = normalize_country_code(data.country_code);
            let country = clean_opt_str(data.country_name).or_else(|| {
                country_code
                    .as_deref()
                    .and_then(country_name_from_alpha2)
                    .map(str::to_string)
            });
            let asn = data.asn.as_deref().and_then(parse_asn);
            let ok = country_code.is_some();

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region: clean_opt_str(data.region_name),
                city: clean_opt_str(data.city_name),
                postal: clean_opt_str(data.zip_code),
                latitude: data.latitude.filter(|v| v.is_finite()),
                longitude: data.longitude.filter(|v| v.is_finite()),
                timezone: None,
                asn,
                org: clean_opt_str(data.as_org),
                isp: None,
                reverse_dns: None,
                flags: RiskFlags {
                    proxy: data.is_proxy,
                    ..RiskFlags::default()
                },
                error: if ok {
                    None
                } else {
                    Some("no location returned".to_string())
                },
            }
        })
    }
}
