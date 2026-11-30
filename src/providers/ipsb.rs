use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use reqwest::Client;
use serde::Deserialize;

use crate::countries::country_name_from_alpha2;
use crate::model::{
    PipelineKind, ProviderResult, RiskFlags, clean_opt_str, normalize_country_code,
};
use crate::providers::{GeoProvider, fetch_json_timed};

#[derive(Debug, Clone)]
pub struct IpSbProvider {
    pub base_url: String,
}

impl Default for IpSbProvider {
    fn default() -> Self {
        Self {
            base_url: "https://api.ip.sb".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpSbResponse {
    country_code: Option<String>,
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    postal_code: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    timezone: Option<String>,
    asn: Option<u32>,
    asn_organization: Option<String>,
    organization: Option<String>,
    isp: Option<String>,
}

impl GeoProvider for IpSbProvider {
    fn id(&self) -> &'static str {
        "ipsb"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::Maxmind
    }

    fn description(&self) -> &'static str {
        "api.ip.sb (MaxMind GeoIP2 database)"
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
            let url = format!("{base}/geoip/{ip}");
            let (data, latency_ms) = match fetch_json_timed::<IpSbResponse>(client, &url, None)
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
                postal: clean_opt_str(data.postal_code),
                latitude: data.latitude.filter(|v| v.is_finite()),
                longitude: data.longitude.filter(|v| v.is_finite()),
                timezone: clean_opt_str(data.timezone),
                asn: data.asn.filter(|&a| a > 0),
                org: clean_opt_str(data.asn_organization)
                    .or_else(|| clean_opt_str(data.organization)),
                isp: clean_opt_str(data.isp),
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
