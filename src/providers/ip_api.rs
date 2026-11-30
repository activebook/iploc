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
pub struct IpApiProvider {
    pub base_url: String,
}

impl Default for IpApiProvider {
    fn default() -> Self {
        Self {
            base_url: "http://ip-api.com".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IpApiResponse {
    status: String,
    message: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    region_name: Option<String>,
    city: Option<String>,
    zip: Option<String>,
    lat: Option<f64>,
    lon: Option<f64>,
    timezone: Option<String>,
    isp: Option<String>,
    org: Option<String>,
    #[serde(rename = "as")]
    as_field: Option<String>,
    reverse: Option<String>,
    mobile: Option<bool>,
    proxy: Option<bool>,
    hosting: Option<bool>,
}

impl GeoProvider for IpApiProvider {
    fn id(&self) -> &'static str {
        "ip-api"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::MaxmindHybrid
    }

    fn description(&self) -> &'static str {
        "ip-api.com (MaxMind/hybrid topology + hosting/proxy flags)"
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
            let url = format!(
                "{base}/json/{ip}?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query"
            );
            let (data, latency_ms) = match fetch_json_timed::<IpApiResponse>(client, &url, None)
                .await
            {
                Ok(v) => v,
                Err((msg, ms)) => return ProviderResult::err(self.id(), self.pipeline(), ms, msg),
            };

            if data.status != "success" {
                let err = data.message.unwrap_or_else(|| "lookup failed".to_string());
                return ProviderResult::err(self.id(), self.pipeline(), latency_ms, err);
            }

            let country_code = normalize_country_code(data.country_code);
            let country = clean_opt_str(data.country).or_else(|| {
                country_code
                    .as_deref()
                    .and_then(country_name_from_alpha2)
                    .map(str::to_string)
            });
            let asn = data.as_field.as_deref().and_then(parse_asn);
            let ok = country_code.is_some();

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region: clean_opt_str(data.region_name),
                city: clean_opt_str(data.city),
                postal: clean_opt_str(data.zip),
                latitude: data.lat.filter(|v| v.is_finite()),
                longitude: data.lon.filter(|v| v.is_finite()),
                timezone: clean_opt_str(data.timezone),
                asn,
                org: clean_opt_str(data.org),
                isp: clean_opt_str(data.isp),
                reverse_dns: clean_opt_str(data.reverse),
                flags: RiskFlags {
                    hosting: data.hosting,
                    proxy: data.proxy,
                    vpn: None,
                    mobile: data.mobile,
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
