use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use reqwest::Client;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde::Deserialize;

use crate::deep::globalping::detect_pairwise_anycast_min_pairs;
use crate::geo::{FIBER_MAX_KM_PER_MS_RTT, country_approx_coords, haversine_km};
use crate::model::{
    ActiveProbeSummary, LocationCluster, ProbeProtocol, VantageMeasurement, clean_opt_str,
    normalize_country_code, parse_asn,
};

const EARLY_STOP_MIN_NODES: usize = 45;
const EARLY_STOP_STABLE_POLLS: usize = 2;

#[derive(Debug, Deserialize)]
struct DispatchResp {
    uuid: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReportResp {
    data: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct CheckHostNodeEntry {
    continent: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
    city: Option<String>,
    asn: Option<String>,
    isp: Option<String>,
    datacenter: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    checks: Option<Vec<CheckHostProbeItem>>,
}

#[derive(Debug, Deserialize)]
struct CheckHostProbeItem {
    status: Option<i64>,
    connectiontime: Option<f64>,
}

enum CheckPollErr {
    Timeout,
    Fatal(String),
}

pub async fn run_checkhost_adjudication(
    client: &Client,
    base_url: &str,
    ip: IpAddr,
    clusters: &[LocationCluster],
    protocols: &[ProbeProtocol],
    poll_interval_ms: u64,
    stage_timeout_ms: u64,
) -> ActiveProbeSummary {
    let base = base_url.trim_end_matches('/');
    let mut protocols_tried = Vec::new();
    let mut last_probes: Vec<VantageMeasurement> = Vec::new();
    let mut any_stage_timeout = false;

    if protocols.is_empty() {
        return ActiveProbeSummary {
            source: "check-host.cc".to_string(),
            protocol_used: None,
            protocols_tried,
            probes: last_probes,
            anycast_detected: false,
            third_location_warning: None,
            error: Some("no protocols selected for Check-Host.cc".to_string()),
        };
    }

    for &proto in protocols {
        protocols_tried.push(proto);

        let uuid = match dispatch_worldwide_check(client, base, ip, proto).await {
            Ok(id) => id,
            Err(e) => {
                return ActiveProbeSummary {
                    source: "check-host.cc".to_string(),
                    protocol_used: None,
                    protocols_tried,
                    probes: last_probes,
                    anycast_detected: false,
                    third_location_warning: None,
                    error: Some(e),
                };
            }
        };

        match poll_report(client, base, &uuid, poll_interval_ms, stage_timeout_ms).await {
            Ok(data) => {
                let converted = convert_report(&data, clusters);
                let has_reply = converted.iter().any(|p| p.min_rtt_ms.is_some());
                last_probes = converted;
                if has_reply {
                    let min_pairs = if last_probes.len() >= 10 { 2 } else { 1 };
                    let anycast_detected =
                        detect_pairwise_anycast_min_pairs(&last_probes, min_pairs);
                    return ActiveProbeSummary {
                        source: "check-host.cc".to_string(),
                        protocol_used: Some(proto),
                        protocols_tried,
                        probes: last_probes,
                        anycast_detected,
                        third_location_warning: None,
                        error: None,
                    };
                }
            }
            Err(CheckPollErr::Timeout) => {
                any_stage_timeout = true;
            }
            Err(CheckPollErr::Fatal(e)) => {
                return ActiveProbeSummary {
                    source: "check-host.cc".to_string(),
                    protocol_used: None,
                    protocols_tried,
                    probes: last_probes,
                    anycast_detected: false,
                    third_location_warning: None,
                    error: Some(e),
                };
            }
        }
    }

    let summary_err = if any_stage_timeout {
        "Check-Host.cc target dropped or timed out on all probes".to_string()
    } else {
        "Check-Host.cc target dropped all probes".to_string()
    };

    ActiveProbeSummary {
        source: "check-host.cc".to_string(),
        protocol_used: None,
        protocols_tried,
        probes: last_probes,
        anycast_detected: false,
        third_location_warning: None,
        error: Some(summary_err),
    }
}

async fn dispatch_worldwide_check(
    client: &Client,
    base: &str,
    ip: IpAddr,
    proto: ProbeProtocol,
) -> Result<String, String> {
    let (url, body) = match proto {
        ProbeProtocol::Icmp => (
            format!("{base}/ping"),
            serde_json::json!({
                "target": ip.to_string(),
                "timeout": 1000
            }),
        ),
        ProbeProtocol::Tcp443 => (
            format!("{base}/tcp"),
            serde_json::json!({
                "target": ip.to_string(),
                "port": 443,
                "timeout": 1500
            }),
        ),
        ProbeProtocol::Tcp80 => (
            format!("{base}/tcp"),
            serde_json::json!({
                "target": ip.to_string(),
                "port": 80,
                "timeout": 1500
            }),
        ),
    };

    let resp = client
        .post(&url)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .json(&body)
        .timeout(Duration::from_millis(4000))
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "Check-Host.cc dispatch timeout".to_string()
            } else {
                "Check-Host.cc dispatch failed".to_string()
            }
        })?;

    let status = resp.status().as_u16();
    if status == 429 {
        return Err("Check-Host.cc rate limit reached".to_string());
    }
    if !resp.status().is_success() {
        return Err(format!("Check-Host.cc HTTP {status}"));
    }

    let parsed: DispatchResp = resp
        .json()
        .await
        .map_err(|_| "invalid Check-Host.cc dispatch JSON".to_string())?;

    if let Some(uuid) = parsed.uuid.filter(|u| !u.trim().is_empty()) {
        Ok(uuid)
    } else if let Some(err) = parsed.error.filter(|e| !e.trim().is_empty()) {
        Err(format!("Check-Host.cc: {err}"))
    } else {
        Err("missing Check-Host.cc UUID".to_string())
    }
}

async fn poll_report(
    client: &Client,
    base: &str,
    uuid: &str,
    poll_interval_ms: u64,
    stage_timeout_ms: u64,
) -> Result<BTreeMap<String, CheckHostNodeEntry>, CheckPollErr> {
    let url = format!("{base}/report/{uuid}");
    let deadline = Instant::now() + Duration::from_millis(stage_timeout_ms);
    let interval = Duration::from_millis(poll_interval_ms.max(10));
    let mut last_data: Option<BTreeMap<String, CheckHostNodeEntry>> = None;
    let mut prev_len: usize = 0;
    let mut unchanged_polls: usize = 0;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return match last_data {
                Some(d) if !d.is_empty() => Ok(d),
                _ => Err(CheckPollErr::Timeout),
            };
        }

        let resp = client
            .get(&url)
            .header(ACCEPT, "application/json")
            .timeout(Duration::from_millis(3000))
            .send()
            .await
            .map_err(|e| {
                CheckPollErr::Fatal(if e.is_timeout() {
                    "Check-Host.cc poll timeout".to_string()
                } else {
                    "Check-Host.cc poll request failed".to_string()
                })
            })?;

        let status = resp.status().as_u16();
        if status == 429 {
            return Err(CheckPollErr::Fatal(
                "Check-Host.cc rate limit reached".to_string(),
            ));
        }
        if !resp.status().is_success() {
            return Err(CheckPollErr::Fatal(format!(
                "Check-Host.cc poll HTTP {status}"
            )));
        }

        let parsed: ReportResp = resp
            .json()
            .await
            .map_err(|_| CheckPollErr::Fatal("invalid Check-Host.cc report JSON".to_string()))?;

        let data = parse_report_data(parsed.data)?;
        let len = data.len();
        if len >= EARLY_STOP_MIN_NODES && len == prev_len {
            unchanged_polls += 1;
            if unchanged_polls >= EARLY_STOP_STABLE_POLLS {
                return Ok(data);
            }
        } else {
            prev_len = len;
            unchanged_polls = 0;
        }
        last_data = Some(data);

        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return match last_data {
                Some(d) if !d.is_empty() => Ok(d),
                _ => Err(CheckPollErr::Timeout),
            };
        }
        tokio::time::sleep(interval.min(rem)).await;
    }
}

fn parse_report_data(
    val: Option<serde_json::Value>,
) -> Result<BTreeMap<String, CheckHostNodeEntry>, CheckPollErr> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(BTreeMap::new()),
        Some(serde_json::Value::Array(arr)) if arr.is_empty() => Ok(BTreeMap::new()),
        Some(serde_json::Value::Object(map)) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                if let Ok(entry) = serde_json::from_value::<CheckHostNodeEntry>(v) {
                    out.insert(k, entry);
                }
            }
            Ok(out)
        }
        Some(_) => Err(CheckPollErr::Fatal(
            "invalid Check-Host.cc report data".to_string(),
        )),
    }
}

fn is_tor_or_anonymous_node(key: &str, entry: &CheckHostNodeEntry) -> bool {
    if key.to_ascii_uppercase().starts_with("T1-") {
        return true;
    }
    if entry
        .country_code
        .as_deref()
        .is_some_and(|c| c.trim().eq_ignore_ascii_case("T1"))
    {
        return true;
    }
    if entry
        .continent
        .as_deref()
        .is_some_and(|c| c.trim().eq_ignore_ascii_case("AN"))
    {
        return true;
    }
    if entry
        .city
        .as_deref()
        .is_some_and(|c| c.to_ascii_lowercase().contains("onion"))
    {
        return true;
    }
    false
}

fn convert_report(
    data: &BTreeMap<String, CheckHostNodeEntry>,
    clusters: &[LocationCluster],
) -> Vec<VantageMeasurement> {
    let mut out = Vec::new();
    for (key, entry) in data {
        if is_tor_or_anonymous_node(key, entry) {
            continue;
        }
        let Some(cc) = normalize_country_code(entry.country_code.clone()) else {
            continue;
        };
        let city = clean_opt_str(entry.city.clone());
        let Some((lat, lon)) =
            resolve_node_coords(&cc, city.as_deref(), entry.latitude, entry.longitude)
        else {
            continue;
        };

        let target_cluster_id = clusters
            .iter()
            .min_by(|a, b| {
                haversine_km(lat, lon, a.latitude, a.longitude).total_cmp(&haversine_km(
                    lat,
                    lon,
                    b.latitude,
                    b.longitude,
                ))
            })
            .map(|c| c.id);

        let min_rtt_ms = entry
            .checks
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|c| c.status == Some(1))
            .filter_map(|c| c.connectiontime)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| if v < 0.5 { 0.5 } else { v })
            .reduce(f64::min);

        let (avg_rtt_ms, loss_pct, max_physical_km) = if let Some(rtt) = min_rtt_ms {
            (Some(rtt), 0.0, Some(rtt * FIBER_MAX_KM_PER_MS_RTT))
        } else {
            (None, 100.0, None)
        };

        let asn = entry.asn.as_deref().and_then(parse_asn);
        let network = clean_opt_str(entry.isp.clone().or_else(|| entry.datacenter.clone()));

        out.push(VantageMeasurement {
            city,
            state: None,
            country_code: cc,
            latitude: lat,
            longitude: lon,
            asn,
            network,
            target_cluster_id,
            min_rtt_ms,
            avg_rtt_ms,
            packet_loss_pct: loss_pct,
            max_physical_km,
        });
    }

    out.sort_by(|a, b| match (a.min_rtt_ms, b.min_rtt_ms) {
        (Some(ra), Some(rb)) => ra
            .total_cmp(&rb)
            .then_with(|| a.country_code.cmp(&b.country_code))
            .then_with(|| a.city.cmp(&b.city)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a
            .country_code
            .cmp(&b.country_code)
            .then_with(|| a.city.cmp(&b.city)),
    });

    out
}

fn is_large_country(cc: &str) -> bool {
    matches!(
        cc,
        "US" | "CA" | "RU" | "CN" | "BR" | "AU" | "IN" | "ID" | "KZ" | "MX"
    )
}

fn resolve_node_coords(
    cc: &str,
    city: Option<&str>,
    raw_lat: Option<f64>,
    raw_lon: Option<f64>,
) -> Option<(f64, f64)> {
    // 1) Known city table takes priority (fills null coordinates & fixes corrupt metadata).
    if let Some(c) = city
        && let Some(coords) = known_city_coords(cc, c)
    {
        return Some(coords);
    }

    // 2) Validate raw node coordinates against bounds and country centroid distance.
    if let (Some(lat), Some(lon)) = (raw_lat, raw_lon)
        && lat.is_finite()
        && lon.is_finite()
        && (-90.0..=90.0).contains(&lat)
        && (-180.0..=180.0).contains(&lon)
        && (lat.abs() > 1e-4 || lon.abs() > 1e-4)
    {
        let within_country_sanity = match country_approx_coords(cc) {
            Some((clat, clon)) => {
                let limit_km = if is_large_country(cc) { 6000.0 } else { 2500.0 };
                haversine_km(lat, lon, clat, clon) <= limit_km
            }
            None => true,
        };
        if within_country_sanity {
            return Some((lat, lon));
        }
    }

    // 3) Compact country centroid fallback (skip huge multi-region countries).
    if !is_large_country(cc) {
        return country_approx_coords(cc);
    }

    None
}

fn normalize_city_key(raw: &str) -> String {
    let base = raw.split('(').next().unwrap_or(raw).trim();
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        let lower = ch.to_ascii_lowercase();
        match lower {
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'ă' => out.push('a'),
            'é' | 'è' | 'ê' | 'ë' => out.push('e'),
            'í' | 'ì' | 'î' | 'ï' => out.push('i'),
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' => out.push('o'),
            'ú' | 'ù' | 'û' | 'ü' => out.push('u'),
            'ñ' => out.push('n'),
            'ç' => out.push('c'),
            'ð' => out.push('d'),
            'þ' => out.push_str("th"),
            c if c.is_ascii_alphanumeric() || c == ' ' => out.push(c),
            '-' | '_' => out.push(' '),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn known_city_coords(cc: &str, city: &str) -> Option<(f64, f64)> {
    let norm = normalize_city_key(city);
    let coords = match (cc, norm.as_str()) {
        // Europe (fills Check-Host.cc nulls + fixes DE-KOB-Starlink / DE-FAL-Nexthost / IS-REY-Flokinet)
        ("AL", "tirana") => (41.3275, 19.8187),
        ("AT", "vienna") => (48.2082, 16.3738),
        ("BA", "novi travnik") => (44.1714, 17.6582),
        ("BG", "sofia") => (42.6977, 23.3219),
        ("CH", "zurich") => (47.3769, 8.5417),
        ("CH", "bern") => (46.9480, 7.4474),
        ("DE", "frankfurt" | "frankfurt am main") => (50.1109, 8.6821),
        ("DE", "nuernberg" | "nuremberg" | "nurnberg") => (49.4521, 11.0767),
        ("DE", "limburg" | "limburg an der lahn") => (50.3833, 8.0667),
        ("DE", "langen") => (49.9896, 8.6657),
        ("DE", "koblenz") => (50.3569, 7.5890),
        ("DE", "duesseldorf" | "dusseldorf") => (51.2277, 6.7735),
        ("DE", "falkenstein") => (50.4777, 12.3649),
        ("DK", "glostrup" | "glostrup municipality" | "copenhagen") => (55.6667, 12.4000),
        ("ES", "madrid") => (40.4168, -3.7038),
        ("ES", "barcelona") => (41.3874, 2.1686),
        ("FI", "helsinki") => (60.1699, 24.9384),
        ("FR", "paris") => (48.8566, 2.3522),
        ("GB", "london") => (51.5074, -0.1278),
        ("HU", "budapest") => (47.4979, 19.0402),
        ("IS", "reykjavik") => (64.1466, -21.9426),
        ("IT", "milan") => (45.4642, 9.1900),
        ("LT", "pilaite" | "vilnius") => (54.7031, 25.1836),
        ("LV", "riga") => (56.9496, 24.1052),
        ("MD", "chisinau") => (47.0105, 28.8638),
        ("NL", "amsterdam") => (52.3676, 4.9041),
        ("NO", "oslo") => (59.9139, 10.7522),
        ("PL", "warsaw") => (52.2297, 21.0122),
        ("RO", "bucharest") => (44.4268, 26.1025),
        ("SE", "stockholm") => (59.3293, 18.0686),
        ("CZ", "prague") => (50.0755, 14.4378),

        // Middle East & Asia
        ("AE", "dubai") => (25.2048, 55.2708),
        ("CN", "beijing") => (39.9042, 116.4074),
        ("CN", "shanghai") => (31.2304, 121.4737),
        ("CN", "guangzhou") => (23.1291, 113.2644),
        ("CN", "shenzhen") => (22.5431, 114.0579),
        ("CN", "hohhot") => (40.8426, 111.7492),
        ("HK", "hong kong") => (22.3193, 114.1694),
        ("IL", "petach tikwa" | "petah tikva" | "petah tikwa") => (32.0840, 34.8878),
        ("IL", "netanja" | "netanya") => (32.3215, 34.8532),
        ("IL", "tel aviv") => (32.0853, 34.7818),
        ("IN", "bangalore" | "bengaluru") => (12.9716, 77.5946),
        ("IN", "mumbai") => (19.0760, 72.8777),
        ("IR", "tehran") => (35.6892, 51.3890),
        ("JP", "tokyo") => (35.6762, 139.6503),
        ("JP", "osaka") => (34.6937, 135.5023),
        ("KR", "seoul") => (37.5665, 126.9780),
        ("SG", "singapore") => (1.3521, 103.8198),
        ("TW", "taipei") => (25.0330, 121.5654),

        // Americas, Oceania, Africa
        ("AU", "sydney") => (-33.8688, 151.2093),
        ("AU", "melbourne") => (-37.8136, 144.9631),
        ("BR", "sao paulo") => (-23.5505, -46.6333),
        ("CA", "montreal") => (45.5017, -73.5673),
        ("CA", "toronto") => (43.6532, -79.3832),
        ("US", "los angeles") => (34.0522, -118.2437),
        ("US", "dallas") => (32.7767, -96.7970),
        ("US", "houston") => (29.7604, -95.3698),
        ("US", "miami") => (25.7617, -80.1918),
        ("US", "new york") => (40.7128, -74.0060),
        ("US", "ashburn") => (39.0438, -77.4874),
        ("US", "seattle") => (47.6062, -122.3321),
        ("US", "chicago") => (41.8781, -87.6298),
        ("US", "san jose") => (37.3382, -121.8863),
        ("ZA", "johannesburg") => (-26.2041, 28.0473),

        _ => return None,
    };
    Some(coords)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_tor_resolves_null_and_fixes_bad_coordinates() {
        let mut data = BTreeMap::new();
        data.insert(
            "T1-TOR-1".to_string(),
            CheckHostNodeEntry {
                continent: Some("AN".into()),
                country_code: Some("T1".into()),
                city: Some("Onion".into()),
                asn: None,
                isp: None,
                datacenter: None,
                latitude: Some(37.5625),
                longitude: Some(-122.0004),
                checks: Some(vec![CheckHostProbeItem {
                    status: Some(1),
                    connectiontime: Some(2.0),
                }]),
            },
        );
        data.insert(
            "JP-TOK-Pumpcloud".to_string(),
            CheckHostNodeEntry {
                continent: Some("AS".into()),
                country_code: Some("JP".into()),
                city: Some("Tokyo".into()),
                asn: Some("AS206675".into()),
                isp: Some("Pumpcloud".into()),
                datacenter: None,
                latitude: None,
                longitude: None,
                checks: Some(vec![CheckHostProbeItem {
                    status: Some(1),
                    connectiontime: Some(0.0),
                }]),
            },
        );
        data.insert(
            "IS-REY-Flokinet".to_string(),
            CheckHostNodeEntry {
                continent: Some("EU".into()),
                country_code: Some("IS".into()),
                city: Some("Reykjavik (Miðborg)".into()),
                asn: Some("AS200651".into()),
                isp: Some("Flokinet".into()),
                datacenter: None,
                latitude: Some(60.192059), // Bad API coord (Helsinki!)
                longitude: Some(24.945831),
                checks: Some(vec![CheckHostProbeItem {
                    status: Some(1),
                    connectiontime: Some(45.0),
                }]),
            },
        );
        data.insert(
            "DE-KOB-Starlink".to_string(),
            CheckHostNodeEntry {
                continent: Some("EU".into()),
                country_code: Some("DE".into()),
                city: Some("Koblenz".into()),
                asn: Some("AS14593".into()),
                isp: Some("Starlink".into()),
                datacenter: None,
                latitude: Some(30.1105), // Bad API coord (Texas!)
                longitude: Some(-97.3153),
                checks: Some(vec![CheckHostProbeItem {
                    status: Some(0),
                    connectiontime: Some(0.0),
                }]),
            },
        );
        data.insert(
            "DE-UNKNOWN-BadCoord".to_string(),
            CheckHostNodeEntry {
                continent: Some("EU".into()),
                country_code: Some("DE".into()),
                city: Some("UnknownTownXYZ".into()),
                asn: Some("AS99999".into()),
                isp: None,
                datacenter: None,
                latitude: Some(30.1105), // Bogus Texas coords > 2500km from DE -> fallback to DE centroid
                longitude: Some(-97.3153),
                checks: Some(vec![CheckHostProbeItem {
                    status: Some(1),
                    connectiontime: Some(30.0),
                }]),
            },
        );

        let probes = convert_report(&data, &[]);
        assert_eq!(probes.len(), 4);
        assert!(probes.iter().all(|p| p.country_code != "T1"));

        let jp = probes.iter().find(|p| p.country_code == "JP").unwrap();
        assert!((jp.latitude - 35.6762).abs() < 0.1);
        assert!((jp.min_rtt_ms.unwrap() - 0.5).abs() < 1e-6);
        assert_eq!(jp.asn, Some(206675));

        let is = probes.iter().find(|p| p.country_code == "IS").unwrap();
        assert!((is.latitude - 64.1466).abs() < 0.1);
        assert!(is.longitude < -20.0);

        let koblenz = probes
            .iter()
            .find(|p| p.city.as_deref() == Some("Koblenz"))
            .unwrap();
        assert!((koblenz.latitude - 50.3569).abs() < 0.1);
        assert_eq!(koblenz.min_rtt_ms, None);
        assert_eq!(koblenz.packet_loss_pct, 100.0);

        let unknown_de = probes
            .iter()
            .find(|p| p.city.as_deref() == Some("UnknownTownXYZ"))
            .unwrap();
        assert!((unknown_de.latitude - 50.1109).abs() < 0.1);
    }

    #[test]
    fn rejects_unlisted_large_country_bad_coords() {
        assert_eq!(
            resolve_node_coords("US", Some("UnknownSmallTown"), Some(50.0), Some(8.0)),
            None
        );
    }

    #[test]
    fn parses_empty_array_and_null_report_data() {
        let arr: ReportResp = serde_json::from_str(r#"{"status":200,"data":[]}"#).unwrap();
        let parsed = parse_report_data(arr.data);
        assert!(parsed.is_ok_and(|m| m.is_empty()));

        let null_resp: ReportResp = serde_json::from_str(r#"{"status":200,"data":null}"#).unwrap();
        let parsed_null = parse_report_data(null_resp.data);
        assert!(parsed_null.is_ok_and(|m| m.is_empty()));
    }
}
