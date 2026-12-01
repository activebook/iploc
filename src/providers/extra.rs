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

// --- dbip ---

#[derive(Debug, Clone)]
pub struct DbIpProvider {
    pub base_url: String,
}

impl Default for DbIpProvider {
    fn default() -> Self {
        Self {
            base_url: "https://api.db-ip.com".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DbIpResponse {
    country_code: Option<String>,
    country_name: Option<String>,
    state_prov: Option<String>,
    city: Option<String>,
    error: Option<String>,
}

impl GeoProvider for DbIpProvider {
    fn id(&self) -> &'static str {
        "dbip"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::WhoisGeofeed
    }

    fn description(&self) -> &'static str {
        "api.db-ip.com (DB-IP free lookup; WHOIS/geofeed biased)"
    }

    fn is_default(&self) -> bool {
        false
    }

    fn lookup<'a>(
        &'a self,
        client: &'a Client,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = ProviderResult> + Send + 'a>> {
        Box::pin(async move {
            let base = self.base_url.trim_end_matches('/');
            let url = format!("{base}/v2/free/{ip}");
            let (data, latency_ms) = match fetch_json_timed::<DbIpResponse>(client, &url, None)
                .await
            {
                Ok(v) => v,
                Err((msg, ms)) => return ProviderResult::err(self.id(), self.pipeline(), ms, msg),
            };
            if let Some(err) = clean_opt_str(data.error) {
                return ProviderResult::err(self.id(), self.pipeline(), latency_ms, err);
            }
            let country_code = normalize_country_code(data.country_code);
            let country = clean_opt_str(data.country_name).or_else(|| {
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
                region: clean_opt_str(data.state_prov),
                city: clean_opt_str(data.city),
                postal: None,
                latitude: None,
                longitude: None,
                timezone: None,
                asn: None,
                org: None,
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

// --- ipguide ---

#[derive(Debug, Clone)]
pub struct IpGuideProvider {
    pub base_url: String,
}

impl Default for IpGuideProvider {
    fn default() -> Self {
        Self {
            base_url: "https://ip.guide".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpGuideResponse {
    network: Option<IpGuideNetwork>,
    location: Option<IpGuideLocation>,
}

#[derive(Debug, Deserialize)]
struct IpGuideNetwork {
    autonomous_system: Option<IpGuideAsn>,
}

#[derive(Debug, Deserialize)]
struct IpGuideAsn {
    asn: Option<u32>,
    organization: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpGuideLocation {
    city: Option<String>,
    country: Option<String>,
    timezone: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
}

impl GeoProvider for IpGuideProvider {
    fn id(&self) -> &'static str {
        "ipguide"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::BgpHybrid
    }

    fn description(&self) -> &'static str {
        "ip.guide (BGP + GeoLite2 hybrid lookup)"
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
            let (data, latency_ms) = match fetch_json_timed::<IpGuideResponse>(client, &url, None)
                .await
            {
                Ok(v) => v,
                Err((msg, ms)) => return ProviderResult::err(self.id(), self.pipeline(), ms, msg),
            };
            let (asn, org) = data
                .network
                .and_then(|n| n.autonomous_system)
                .map(|a| (a.asn.filter(|&v| v > 0), clean_opt_str(a.organization)))
                .unwrap_or((None, None));
            let loc = data.location;
            let country = loc.as_ref().and_then(|l| clean_opt_str(l.country.clone()));
            let country_code = country
                .as_deref()
                .and_then(crate::countries::country_code_from_name);
            let city = loc.as_ref().and_then(|l| clean_opt_str(l.city.clone()));
            let ok = country_code.is_some() || country.is_some();

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region: None,
                city,
                postal: None,
                latitude: loc
                    .as_ref()
                    .and_then(|l| l.latitude)
                    .filter(|v| v.is_finite()),
                longitude: loc
                    .as_ref()
                    .and_then(|l| l.longitude)
                    .filter(|v| v.is_finite()),
                timezone: loc.and_then(|l| clean_opt_str(l.timezone)),
                asn,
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

// --- ipquery ---

#[derive(Debug, Clone)]
pub struct IpQueryProvider {
    pub base_url: String,
}

impl Default for IpQueryProvider {
    fn default() -> Self {
        Self {
            base_url: "https://api.ipquery.io".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpQueryResponse {
    isp: Option<IpQueryIsp>,
    location: Option<IpQueryLocation>,
    risk: Option<IpQueryRisk>,
}

#[derive(Debug, Deserialize)]
struct IpQueryIsp {
    asn: Option<String>,
    org: Option<String>,
    isp: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpQueryLocation {
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    state: Option<String>,
    zipcode: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    timezone: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpQueryRisk {
    is_mobile: Option<bool>,
    is_vpn: Option<bool>,
    is_proxy: Option<bool>,
    is_datacenter: Option<bool>,
}

impl GeoProvider for IpQueryProvider {
    fn id(&self) -> &'static str {
        "ipquery"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::WhoisGeofeed
    }

    fn description(&self) -> &'static str {
        "api.ipquery.io (WHOIS/geofeed + risk signals)"
    }

    fn is_default(&self) -> bool {
        false
    }

    fn lookup<'a>(
        &'a self,
        client: &'a Client,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = ProviderResult> + Send + 'a>> {
        Box::pin(async move {
            let base = self.base_url.trim_end_matches('/');
            let url = format!("{base}/{ip}");
            let (data, latency_ms) = match fetch_json_timed::<IpQueryResponse>(client, &url, None)
                .await
            {
                Ok(v) => v,
                Err((msg, ms)) => return ProviderResult::err(self.id(), self.pipeline(), ms, msg),
            };

            let loc = data.location;
            let country_code = loc
                .as_ref()
                .and_then(|l| normalize_country_code(l.country_code.clone()));
            let country = loc
                .as_ref()
                .and_then(|l| clean_opt_str(l.country.clone()))
                .or_else(|| {
                    country_code
                        .as_deref()
                        .and_then(country_name_from_alpha2)
                        .map(str::to_string)
                });
            let (asn, org, isp) = match data.isp {
                Some(i) => (
                    i.asn.as_deref().and_then(parse_asn),
                    clean_opt_str(i.org),
                    clean_opt_str(i.isp),
                ),
                None => (None, None, None),
            };
            let flags = match data.risk {
                Some(r) => RiskFlags {
                    hosting: r.is_datacenter,
                    proxy: r.is_proxy,
                    vpn: r.is_vpn,
                    mobile: r.is_mobile,
                },
                None => RiskFlags::default(),
            };
            let ok = country_code.is_some();

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region: loc.as_ref().and_then(|l| clean_opt_str(l.state.clone())),
                city: loc.as_ref().and_then(|l| clean_opt_str(l.city.clone())),
                postal: loc.as_ref().and_then(|l| clean_opt_str(l.zipcode.clone())),
                latitude: loc
                    .as_ref()
                    .and_then(|l| l.latitude)
                    .filter(|v| v.is_finite()),
                longitude: loc
                    .as_ref()
                    .and_then(|l| l.longitude)
                    .filter(|v| v.is_finite()),
                timezone: loc.and_then(|l| clean_opt_str(l.timezone)),
                asn,
                org,
                isp,
                reverse_dns: None,
                flags,
                error: if ok {
                    None
                } else {
                    Some("no location returned".to_string())
                },
            }
        })
    }
}

// --- iplocate ---

#[derive(Debug, Clone)]
pub struct IpLocateProvider {
    pub base_url: String,
}

impl Default for IpLocateProvider {
    fn default() -> Self {
        Self {
            base_url: "https://www.iplocate.io".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct IpLocateResponse {
    country: Option<String>,
    country_code: Option<String>,
    city: Option<String>,
    subdivision: Option<String>,
    postal_code: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    time_zone: Option<String>,
    asn: Option<IpLocateAsn>,
    privacy: Option<IpLocatePrivacy>,
}

#[derive(Debug, Deserialize)]
struct IpLocateAsn {
    asn: Option<String>,
    name: Option<String>,
    #[serde(rename = "type")]
    asn_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct IpLocatePrivacy {
    is_hosting: Option<bool>,
    is_proxy: Option<bool>,
    is_vpn: Option<bool>,
}

impl GeoProvider for IpLocateProvider {
    fn id(&self) -> &'static str {
        "iplocate"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::WhoisGeofeed
    }

    fn description(&self) -> &'static str {
        "iplocate.io (WHOIS/geofeed + privacy/VPN classification)"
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
            let url = format!("{base}/api/lookup/{ip}");
            let (data, latency_ms) = match fetch_json_timed::<IpLocateResponse>(client, &url, None)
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
            let (asn, org, hosting_type) = match data.asn {
                Some(a) => (
                    a.asn.as_deref().and_then(parse_asn),
                    clean_opt_str(a.name),
                    a.asn_type
                        .as_deref()
                        .map(|t| t.eq_ignore_ascii_case("hosting")),
                ),
                None => (None, None, None),
            };
            let flags = match data.privacy {
                Some(p) => RiskFlags {
                    hosting: match (p.is_hosting, hosting_type) {
                        (Some(true), _) | (_, Some(true)) => Some(true),
                        (Some(false), _) => Some(false),
                        _ => None,
                    },
                    proxy: p.is_proxy,
                    vpn: p.is_vpn,
                    mobile: None,
                },
                None => RiskFlags {
                    hosting: hosting_type,
                    ..RiskFlags::default()
                },
            };
            let ok = country_code.is_some();

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region: clean_opt_str(data.subdivision),
                city: clean_opt_str(data.city),
                postal: clean_opt_str(data.postal_code),
                latitude: data.latitude.filter(|v| v.is_finite()),
                longitude: data.longitude.filter(|v| v.is_finite()),
                timezone: clean_opt_str(data.time_zone),
                asn,
                org,
                isp: None,
                reverse_dns: None,
                flags,
                error: if ok {
                    None
                } else {
                    Some("no location returned".to_string())
                },
            }
        })
    }
}

// --- ip9 ---

#[derive(Debug, Clone)]
pub struct Ip9Provider {
    pub base_url: String,
}

impl Default for Ip9Provider {
    fn default() -> Self {
        Self {
            base_url: "https://ip9.com.cn".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct Ip9Response {
    ret: Option<u16>,
    msg: Option<String>,
    data: Option<Ip9Data>,
}

#[derive(Debug, Deserialize)]
struct Ip9Data {
    country_code: Option<String>,
    country: Option<String>,
    prov: Option<String>,
    city: Option<String>,
    post_code: Option<String>,
    isp: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_f64_lenient")]
    lat: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_opt_f64_lenient")]
    lng: Option<f64>,
    ip_asn: Option<String>,
    ip_type: Option<String>,
}

impl GeoProvider for Ip9Provider {
    fn id(&self) -> &'static str {
        "ip9"
    }

    fn pipeline(&self) -> PipelineKind {
        PipelineKind::ProbeHybrid
    }

    fn description(&self) -> &'static str {
        "ip9.com.cn (CN domestic probe/DB; Chinese city/ISP labels; extra)"
    }

    fn is_default(&self) -> bool {
        false
    }

    fn lookup<'a>(
        &'a self,
        client: &'a Client,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = ProviderResult> + Send + 'a>> {
        Box::pin(async move {
            let base = self.base_url.trim_end_matches('/');
            let url = format!("{base}/get?ip={ip}");
            let (resp, latency_ms) = match fetch_json_timed::<Ip9Response>(client, &url, None).await
            {
                Ok(v) => v,
                Err((msg, ms)) => return ProviderResult::err(self.id(), self.pipeline(), ms, msg),
            };

            if resp.ret != Some(200) {
                let err = clean_opt_str(resp.msg).unwrap_or_else(|| "API error".to_string());
                return ProviderResult::err(self.id(), self.pipeline(), latency_ms, err);
            }

            let Some(data) = resp.data else {
                return ProviderResult::err(
                    self.id(),
                    self.pipeline(),
                    latency_ms,
                    "no data returned",
                );
            };

            let country_code = normalize_country_code(data.country_code);
            let country = country_code
                .as_deref()
                .and_then(country_name_from_alpha2)
                .map(str::to_string)
                .or_else(|| clean_opt_str(data.country));

            let asn = data.ip_asn.as_deref().and_then(parse_asn);
            let hosting = data
                .ip_type
                .as_deref()
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .map(|t| t.eq_ignore_ascii_case("IDC"));

            let isp = clean_opt_str(data.isp);
            let ok = country_code.is_some();

            ProviderResult {
                id: self.id().to_string(),
                pipeline: self.pipeline(),
                ok,
                latency_ms,
                country_code,
                country,
                region: clean_opt_str(data.prov),
                city: clean_opt_str(data.city),
                postal: clean_opt_str(data.post_code),
                latitude: data.lat,
                longitude: data.lng,
                timezone: None,
                asn,
                org: isp.clone(),
                isp,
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
