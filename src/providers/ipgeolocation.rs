use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use reqwest::Client;
use serde::Deserialize;

use crate::countries::country_name_from_alpha2;
use crate::model::{
    PipelineKind, ProviderResult, RiskFlags, clean_opt_str, normalize_country_code, parse_asn,
};
use crate::providers::{GeoProvider, deserialize_opt_f64_lenient, fetch_json_timed};

#[derive(Debug, Clone)]
pub struct IpGeolocationProvider {
    pub base_url: String,
    pub api_key: Option<String>,
}

impl Default for IpGeolocationProvider {
    fn default() -> Self {
        let api_key = std::env::var("IPGEOLOCATION_KEY")
            .ok()
            .and_then(|s| clean_opt_str(Some(s)));
        Self {
            base_url: "https://api.ipgeolocation.io".to_string(),
            api_key,
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpGeolocationResponse {
    location: Option<IpGeolocationLocation>,
    asn: Option<IpGeolocationAsn>,
    company: Option<IpGeolocationCompany>,
    time_zone: Option<IpGeolocationTimeZone>,
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpGeolocationLocation {
    country_code2: Option<String>,
    country_name: Option<String>,
    state_prov: Option<String>,
    city: Option<String>,
    zipcode: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_f64_lenient")]
    latitude: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64_lenient")]
    longitude: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct IpGeolocationAsn {
    as_number: Option<String>,
    organization: Option<String>,
    #[serde(rename = "type")]
    asn_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpGeolocationCompany {
    name: Option<String>,
    #[serde(rename = "type")]
    company_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpGeolocationTimeZone {
    name: Option<String>,
}

impl GeoProvider for IpGeolocationProvider {
    fn id(&self) -> &'static str {
        "ipgeolocation"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::IndependentDb
    }

    fn description(&self) -> &'static str {
        "api.ipgeolocation.io v3 (commercial GeoIP DB; auto-enabled by IPGEOLOCATION_KEY)"
    }

    fn is_default(&self) -> bool {
        false
    }

    fn is_keyed(&self) -> bool {
        true
    }

    fn is_auto_enabled(&self) -> bool {
        self.api_key.is_some()
    }

    fn lookup<'a>(
        &'a self,
        client: &'a Client,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = ProviderResult> + Send + 'a>> {
        Box::pin(async move {
            let Some(ref key) = self.api_key else {
                return ProviderResult::err(
                    self.id(),
                    self.pipeline(),
                    0,
                    "missing IPGEOLOCATION_KEY env var",
                );
            };

            let base = self.base_url.trim_end_matches('/');
            let url = format!("{base}/v3/ipgeo?apiKey={key}&ip={ip}");
            let (data, latency_ms) =
                match fetch_json_timed::<IpGeolocationResponse>(client, &url, None).await {
                    Ok(v) => v,
                    Err((msg, ms)) => {
                        return ProviderResult::err(self.id(), self.pipeline(), ms, msg);
                    }
                };

            if data.location.is_none()
                && let Some(msg) = clean_opt_str(data.message)
            {
                return ProviderResult::err(self.id(), self.pipeline(), latency_ms, msg);
            }

            let loc = data.location;
            let country_code = loc
                .as_ref()
                .and_then(|l| normalize_country_code(l.country_code2.clone()));
            let country = loc
                .as_ref()
                .and_then(|l| clean_opt_str(l.country_name.clone()))
                .or_else(|| {
                    country_code
                        .as_deref()
                        .and_then(country_name_from_alpha2)
                        .map(str::to_string)
                });

            let (asn_num, asn_org, asn_type) = match data.asn {
                Some(a) => (
                    a.as_number.as_deref().and_then(parse_asn),
                    clean_opt_str(a.organization),
                    clean_opt_str(a.asn_type),
                ),
                None => (None, None, None),
            };
            let (comp_name, comp_type) = match data.company {
                Some(c) => (clean_opt_str(c.name), clean_opt_str(c.company_type)),
                None => (None, None),
            };

            let hosting = match (comp_type.as_deref(), asn_type.as_deref()) {
                (Some(t), _) | (_, Some(t)) if t.eq_ignore_ascii_case("hosting") => Some(true),
                (Some(_), _) | (_, Some(_)) => Some(false),
                _ => None,
            };

            let ok = country_code.is_some();

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region: loc
                    .as_ref()
                    .and_then(|l| clean_opt_str(l.state_prov.clone())),
                city: loc.as_ref().and_then(|l| clean_opt_str(l.city.clone())),
                postal: loc.as_ref().and_then(|l| clean_opt_str(l.zipcode.clone())),
                latitude: loc.as_ref().and_then(|l| l.latitude),
                longitude: loc.as_ref().and_then(|l| l.longitude),
                timezone: data.time_zone.and_then(|tz| clean_opt_str(tz.name)),
                asn: asn_num,
                org: asn_org.or(comp_name),
                isp: None,
                reverse_dns: None,
                flags: RiskFlags {
                    hosting,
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
