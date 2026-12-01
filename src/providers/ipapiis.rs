use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;

use crate::countries::{country_code_from_name, country_name_from_alpha2};
use crate::model::{
    PipelineKind, ProviderResult, RiskFlags, clean_opt_str, normalize_country_code, parse_asn,
    parse_org_from_as_string,
};
use crate::providers::{GeoProvider, deserialize_opt_f64_lenient, fetch_json_timed};

#[derive(Debug, Clone)]
pub struct IpApiIsProvider {
    pub base_url: String,
    pub api_key: Option<String>,
}

impl Default for IpApiIsProvider {
    fn default() -> Self {
        let api_key = std::env::var("IPAPIIS_KEY")
            .ok()
            .and_then(|s| clean_opt_str(Some(s)));
        Self {
            base_url: "https://api.ipapi.is".to_string(),
            api_key,
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpApiIsResponse {
    error: Option<String>,
    is_bogon: Option<bool>,
    hostname: Option<String>,
    is_datacenter: Option<bool>,
    is_proxy: Option<bool>,
    is_mobile: Option<bool>,
    is_vpn: Option<Value>,
    vpn: Option<Value>,
    company: Option<Value>,
    asn: Option<Value>,
    location: Option<IpApiIsLocation>,
    // Keyless / anonymous tier top-level geo fields
    country: Option<String>,
    region: Option<String>,
    city: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_f64_lenient")]
    lat: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64_lenient")]
    lon: Option<f64>,
    timezone: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpApiIsLocation {
    country_code: Option<String>,
    country: Option<String>,
    state: Option<String>,
    city: Option<String>,
    zip: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_f64_lenient")]
    latitude: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64_lenient")]
    longitude: Option<f64>,
    timezone: Option<String>,
}

fn extract_company_fields(company: Option<&Value>) -> (Option<String>, Option<String>) {
    match company {
        Some(Value::String(s)) => (clean_opt_str(Some(s.clone())), None),
        Some(Value::Object(obj)) => {
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .and_then(|s| clean_opt_str(Some(s.to_string())));
            let comp_type = obj
                .get("type")
                .and_then(Value::as_str)
                .and_then(|s| clean_opt_str(Some(s.to_string())));
            (name, comp_type)
        }
        _ => (None, None),
    }
}

fn extract_asn_fields(asn: Option<&Value>) -> (Option<u32>, Option<String>, Option<String>) {
    match asn {
        Some(Value::String(s)) => (parse_asn(s), parse_org_from_as_string(s), None),
        Some(Value::Number(n)) => {
            let num = n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v > 0);
            (num, None, None)
        }
        Some(Value::Object(obj)) => {
            let num = match obj.get("asn") {
                Some(Value::Number(n)) => n
                    .as_u64()
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v > 0),
                Some(Value::String(s)) => parse_asn(s),
                _ => None,
            };
            let org = obj
                .get("org")
                .and_then(Value::as_str)
                .and_then(|s| clean_opt_str(Some(s.to_string())))
                .or_else(|| {
                    obj.get("descr")
                        .and_then(Value::as_str)
                        .and_then(|s| clean_opt_str(Some(s.to_string())))
                });
            let asn_type = obj
                .get("type")
                .and_then(Value::as_str)
                .and_then(|s| clean_opt_str(Some(s.to_string())));
            (num, org, asn_type)
        }
        _ => (None, None, None),
    }
}

fn parse_truthy_vpn(is_vpn: Option<&Value>, vpn_obj: Option<&Value>) -> Option<bool> {
    if vpn_obj.is_some_and(Value::is_object) {
        return Some(true);
    }
    match is_vpn? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => Some(!s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("false")),
        Value::Object(obj) => Some(!obj.is_empty()),
        Value::Number(n) => Some(n.as_f64().is_some_and(|v| v != 0.0)),
        Value::Array(arr) => Some(!arr.is_empty()),
        Value::Null => None,
    }
}

impl GeoProvider for IpApiIsProvider {
    fn id(&self) -> &'static str {
        "ipapiis"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::IndependentDb
    }

    fn description(&self) -> &'static str {
        "api.ipapi.is (independent WHOIS/geofeed/VPN DB; auto-enabled by IPAPIIS_KEY)"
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
            let base = self.base_url.trim_end_matches('/');
            let url = match &self.api_key {
                Some(key) => format!("{base}/?q={ip}&key={key}"),
                None => format!("{base}/?q={ip}"),
            };

            let (data, latency_ms) =
                match fetch_json_timed::<IpApiIsResponse>(client, &url, None).await {
                    Ok(v) => v,
                    Err((msg, ms)) => {
                        return ProviderResult::err(self.id(), self.pipeline(), ms, msg);
                    }
                };

            if let Some(err) = clean_opt_str(data.error) {
                return ProviderResult::err(self.id(), self.pipeline(), latency_ms, err);
            }

            let loc = data.location;
            let raw_country_name = loc
                .as_ref()
                .and_then(|l| clean_opt_str(l.country.clone()))
                .or_else(|| clean_opt_str(data.country));

            let country_code = loc
                .as_ref()
                .and_then(|l| normalize_country_code(l.country_code.clone()))
                .or_else(|| raw_country_name.as_deref().and_then(country_code_from_name));

            let country = country_code
                .as_deref()
                .and_then(country_name_from_alpha2)
                .map(str::to_string)
                .or(raw_country_name);

            let region = loc
                .as_ref()
                .and_then(|l| clean_opt_str(l.state.clone()))
                .or_else(|| clean_opt_str(data.region));
            let city = loc
                .as_ref()
                .and_then(|l| clean_opt_str(l.city.clone()))
                .or_else(|| clean_opt_str(data.city));
            let postal = loc.as_ref().and_then(|l| clean_opt_str(l.zip.clone()));
            let latitude = loc.as_ref().and_then(|l| l.latitude).or(data.lat);
            let longitude = loc.as_ref().and_then(|l| l.longitude).or(data.lon);
            let timezone = loc
                .and_then(|l| clean_opt_str(l.timezone))
                .or_else(|| clean_opt_str(data.timezone));

            let (asn_num, asn_org, asn_type) = extract_asn_fields(data.asn.as_ref());
            let (comp_name, comp_type) = extract_company_fields(data.company.as_ref());

            let hosting = match data.is_datacenter {
                Some(b) => Some(b),
                None => match (comp_type.as_deref(), asn_type.as_deref()) {
                    (Some(t), _) | (_, Some(t)) if t.eq_ignore_ascii_case("hosting") => Some(true),
                    _ => None,
                },
            };

            let vpn = parse_truthy_vpn(data.is_vpn.as_ref(), data.vpn.as_ref());

            let ok = data.is_bogon != Some(true) && country_code.is_some();
            let err_msg = if ok {
                None
            } else if data.is_bogon == Some(true) {
                Some("bogon/non-public IP".to_string())
            } else {
                Some("no location returned".to_string())
            };

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region,
                city,
                postal,
                latitude,
                longitude,
                timezone,
                asn: asn_num,
                org: asn_org.or(comp_name),
                isp: None,
                reverse_dns: clean_opt_str(data.hostname),
                flags: RiskFlags {
                    hosting,
                    proxy: data.is_proxy,
                    vpn,
                    mobile: data.is_mobile,
                },
                error: err_msg,
            }
        })
    }
}
