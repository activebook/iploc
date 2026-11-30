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
pub struct IpWhoisProvider {
    pub base_url: String,
}

impl Default for IpWhoisProvider {
    fn default() -> Self {
        Self {
            base_url: "https://ipwho.is".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpWhoisResponse {
    success: bool,
    message: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    postal: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    connection: Option<IpWhoisConnection>,
    timezone: Option<IpWhoisTimezone>,
}

#[derive(Debug, Deserialize)]
struct IpWhoisConnection {
    asn: Option<u32>,
    org: Option<String>,
    isp: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpWhoisTimezone {
    id: Option<String>,
}

impl GeoProvider for IpWhoisProvider {
    fn id(&self) -> &'static str {
        "ipwhois"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::WhoisGeofeed
    }

    fn description(&self) -> &'static str {
        "ipwho.is (WHOIS / RFC 8805 geofeed oriented lookup)"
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
            let url = format!("{base}/{ip}");
            let (data, latency_ms) = match fetch_json_timed::<IpWhoisResponse>(client, &url, None)
                .await
            {
                Ok(v) => v,
                Err((msg, ms)) => return ProviderResult::err(self.id(), self.pipeline(), ms, msg),
            };

            if !data.success {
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

            let (asn, org, isp) = match data.connection {
                Some(c) => (
                    c.asn.filter(|&a| a > 0),
                    clean_opt_str(c.org),
                    clean_opt_str(c.isp),
                ),
                None => (None, None, None),
            };
            let tz = data.timezone.and_then(|t| clean_opt_str(t.id));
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
                latitude: data.latitude.filter(|v| v.is_finite()),
                longitude: data.longitude.filter(|v| v.is_finite()),
                timezone: tz,
                asn,
                org,
                isp,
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
