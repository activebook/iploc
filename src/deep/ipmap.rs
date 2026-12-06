use std::net::IpAddr;
use std::time::Duration;

use reqwest::Client;
use serde_json::Value;

use crate::countries::country_name_from_alpha2;
use crate::model::{IpmapInfo, clean_opt_str, normalize_country_code};

pub async fn fetch_ipmap_info(client: &Client, base_url: &str, ip: IpAddr) -> IpmapInfo {
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/v1/locate/{ip}/best?client=iploc");

    let resp = match client
        .get(&url)
        .timeout(Duration::from_millis(2500))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return IpmapInfo {
                error: Some(if e.is_timeout() {
                    "RIPE IPmap timeout".to_string()
                } else {
                    "RIPE IPmap request failed".to_string()
                }),
                ..IpmapInfo::default()
            };
        }
    };

    if !resp.status().is_success() {
        return IpmapInfo {
            error: Some(format!("RIPE IPmap HTTP {}", resp.status().as_u16())),
            ..IpmapInfo::default()
        };
    }

    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => {
            return IpmapInfo {
                error: Some("invalid RIPE IPmap JSON".to_string()),
                ..IpmapInfo::default()
            };
        }
    };

    parse_ipmap_response(&val, ip)
}

pub fn parse_ipmap_response(val: &Value, ip: IpAddr) -> IpmapInfo {
    let loc = val.get("location").and_then(Value::as_object);

    let country_code = loc
        .and_then(|o| o.get("countryCodeAlpha2"))
        .and_then(Value::as_str)
        .and_then(|s| normalize_country_code(Some(s.to_string())));

    let country = loc
        .and_then(|o| o.get("countryName"))
        .and_then(Value::as_str)
        .and_then(|s| clean_opt_str(Some(s.to_string())))
        .or_else(|| {
            country_code
                .as_deref()
                .and_then(country_name_from_alpha2)
                .map(str::to_string)
        });

    let city = loc
        .and_then(|o| {
            o.get("cityName")
                .or_else(|| o.get("cityNameAscii"))
                .and_then(Value::as_str)
        })
        .and_then(|s| clean_opt_str(Some(s.to_string())));

    let latitude = loc
        .and_then(|o| o.get("latitude"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    let longitude = loc
        .and_then(|o| o.get("longitude"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());

    let lat_contrib = loc
        .and_then(|o| o.get("contributions"))
        .and_then(|c| c.get("latency"))
        .and_then(Value::as_object);

    let min_rtt_ms = lat_contrib
        .and_then(|l| l.get("minRtt"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0);

    let radius_obj = lat_contrib
        .and_then(|l| l.get("radius"))
        .and_then(Value::as_object);

    let max_distance_km = radius_obj
        .and_then(|r| r.get("maxDistanceMetres"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|m| m / 1000.0);

    let probe_lat = radius_obj
        .and_then(|r| r.get("latitude"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    let probe_lon = radius_obj
        .and_then(|r| r.get("longitude"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());

    let mut anycast: Option<bool> = None;
    let mut num_clusters: Option<usize> = None;

    let ip_key = ip.to_string();
    let contrib_map = val
        .get("metadata")
        .and_then(|m| m.get("service"))
        .and_then(|s| s.get("contributions"))
        .and_then(Value::as_object);

    let engines = contrib_map
        .and_then(|m| m.get(&ip_key).or_else(|| m.values().next()))
        .and_then(|entry| entry.get("engines"))
        .and_then(Value::as_array);

    if let Some(arr) = engines {
        for eng in arr {
            let name = eng.get("engine").and_then(Value::as_str).unwrap_or("");
            let meta = eng.get("metadata").and_then(Value::as_object);
            if name == "latency" {
                if let Some(nc) = meta
                    .and_then(|m| m.get("numClusters"))
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                {
                    num_clusters = Some(nc);
                }
                if let Some(ac) = meta.and_then(|m| m.get("anycast")).and_then(Value::as_bool) {
                    anycast = Some(anycast == Some(true) || ac);
                }
            } else if name == "simple-anycast"
                && let Some(ac) = meta.and_then(|m| m.get("anycast")).and_then(Value::as_bool)
                && ac
            {
                anycast = Some(true);
            }
        }
    }

    IpmapInfo {
        country_code,
        country,
        city,
        latitude,
        longitude,
        min_rtt_ms,
        max_distance_km,
        probe_lat,
        probe_lon,
        anycast,
        num_clusters,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipmap_anycast_and_cache_miss() {
        let anycast_json = serde_json::json!({
            "location": {
                "cityName": "Taipei",
                "countryName": "Taiwan",
                "countryCodeAlpha2": "TW",
                "latitude": 25.04776,
                "longitude": 121.53185,
                "contributions": {
                    "latency": {
                        "minRtt": 0.406,
                        "radius": { "latitude": 25.07, "longitude": 121.58, "maxDistanceMetres": 19287 }
                    }
                }
            },
            "metadata": {
                "service": {
                    "contributions": {
                        "1.1.1.1": {
                            "engines": [
                                { "engine": "simple-anycast", "metadata": { "anycast": true } },
                                { "engine": "latency", "metadata": { "numClusters": 40, "anycast": true } }
                            ]
                        }
                    }
                }
            }
        });
        let info = parse_ipmap_response(&anycast_json, "1.1.1.1".parse().unwrap());
        assert_eq!(info.anycast, Some(true));
        assert_eq!(info.num_clusters, Some(40));
        assert_eq!(info.country_code.as_deref(), Some("TW"));
        assert!((info.min_rtt_ms.unwrap() - 0.406).abs() < 1e-6);

        let miss_json = serde_json::json!({
            "location": null,
            "metadata": { "service": { "contributions": { "58.30.0.0": { "engines": [] } } } }
        });
        let miss = parse_ipmap_response(&miss_json, "58.30.0.0".parse().unwrap());
        assert_eq!(miss.country_code, None);
        assert_eq!(miss.anycast, None);
        assert_eq!(miss.error, None);
    }
}
