use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use reqwest::Client;
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::geo::{
    ANYCAST_MIN_PROBE_DIST_KM, FIBER_MAX_KM_PER_MS_RTT, GEO_TOLERANCE_KM, haversine_km,
};
use crate::model::{
    ActiveProbeSummary, LocationCluster, ProbeProtocol, VantageMeasurement, clean_opt_str,
    normalize_country_code,
};

const PROBE_CACHE_TTL_SECS: u64 = 3600;
const SAME_ASN_BONUS_KM: f64 = 40.0;
const SAME_ASN_MAX_DIST_KM: f64 = 250.0;
const CANDIDATE_DEDUP_KM: f64 = 150.0;
const MAX_CANDIDATE_CLUSTERS: usize = 3;

#[derive(Debug, Clone, Deserialize)]
pub struct OnlineProbe {
    pub location: OnlineProbeLocation,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OnlineProbeLocation {
    pub country: String,
    pub state: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub latitude: f64,
    pub longitude: f64,
    pub network: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct LocationRequest {
    country: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asn: Option<u32>,
    limit: usize,
}

#[derive(Debug, Deserialize)]
struct CreateMeasurementResp {
    id: String,
}

#[derive(Debug, Deserialize)]
struct MeasurementPollResp {
    status: String,
    #[serde(default)]
    results: Vec<MeasurementResultItem>,
}

#[derive(Debug, Deserialize)]
struct MeasurementResultItem {
    probe: MeasurementProbeInfo,
    result: MeasurementResultBody,
}

#[derive(Debug, Deserialize)]
struct MeasurementProbeInfo {
    city: Option<String>,
    state: Option<String>,
    country: String,
    latitude: f64,
    longitude: f64,
    asn: Option<u32>,
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MeasurementResultBody {
    status: String,
    stats: Option<PingStats>,
}

#[derive(Debug, Deserialize)]
struct PingStats {
    min: Option<f64>,
    avg: Option<f64>,
    rcv: Option<u32>,
    loss: Option<f64>,
}

pub fn default_probe_cache_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(
            PathBuf::from(xdg)
                .join("iploc")
                .join("globalping-probes.json"),
        );
    }
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(|h| {
        PathBuf::from(h)
            .join(".cache")
            .join("iploc")
            .join("globalping-probes.json")
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run_globalping_adjudication(
    client: &Client,
    base_url: &str,
    ip: IpAddr,
    clusters: &[LocationCluster],
    target_asn: Option<u32>,
    open_tcp_ports: &[u16],
    is_proxied: bool,
    cache_path: Option<&Path>,
    poll_interval_ms: u64,
    stage_timeout_ms: u64,
) -> ActiveProbeSummary {
    let base = base_url.trim_end_matches('/');

    let empty_err = |msg: String, tried: Vec<ProbeProtocol>| ActiveProbeSummary {
        source: "globalping".to_string(),
        protocol_used: None,
        protocols_tried: tried,
        probes: Vec::new(),
        anycast_detected: false,
        third_location_warning: None,
        error: Some(msg),
    };

    let probes_list = match load_or_fetch_probes(client, base, cache_path).await {
        Ok(p) => p,
        Err(e) => return empty_err(e, Vec::new()),
    };

    let selected_clusters = dedup_candidate_clusters(clusters);
    let locations = select_probes_for_candidates(&probes_list, &selected_clusters, target_asn);
    if locations.is_empty() {
        return empty_err(
            "no online Globalping probes available near candidate locations".to_string(),
            Vec::new(),
        );
    }

    let protocol_ladder = choose_protocol_ladder(open_tcp_ports, is_proxied);
    let mut protocols_tried = Vec::new();
    let mut reuse_measurement_id: Option<String> = None;
    let mut last_probes: Vec<VantageMeasurement> = Vec::new();
    let mut any_stage_timeout = false;

    for proto in protocol_ladder {
        protocols_tried.push(proto);

        let created = create_measurement_with_fallback(
            client,
            base,
            ip,
            proto,
            &locations,
            reuse_measurement_id.as_deref(),
        )
        .await;

        let measurement_id = match created {
            Ok(id) => id,
            Err(e) => {
                return ActiveProbeSummary {
                    source: "globalping".to_string(),
                    protocol_used: None,
                    protocols_tried,
                    probes: last_probes,
                    anycast_detected: false,
                    third_location_warning: None,
                    error: Some(e),
                };
            }
        };

        reuse_measurement_id = Some(measurement_id.clone());

        match poll_measurement(
            client,
            base,
            &measurement_id,
            poll_interval_ms,
            stage_timeout_ms,
        )
        .await
        {
            Ok(resp) => {
                let converted = convert_measurements(&resp.results, clusters);
                let has_reply = converted.iter().any(|p| p.min_rtt_ms.is_some());
                last_probes = converted;
                if has_reply {
                    let anycast_detected = detect_pairwise_anycast(&last_probes);
                    return ActiveProbeSummary {
                        source: "globalping".to_string(),
                        protocol_used: Some(proto),
                        protocols_tried,
                        probes: last_probes,
                        anycast_detected,
                        third_location_warning: None,
                        error: None,
                    };
                }
            }
            Err(PollErr::Timeout) => {
                any_stage_timeout = true;
            }
            Err(PollErr::Fatal(e)) => {
                return ActiveProbeSummary {
                    source: "globalping".to_string(),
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
        "target dropped or timed out on all ICMP, TCP:443, and TCP:80 probes".to_string()
    } else {
        "target dropped all ICMP, TCP:443, and TCP:80 probes".to_string()
    };

    ActiveProbeSummary {
        source: "globalping".to_string(),
        protocol_used: None,
        protocols_tried,
        probes: last_probes,
        anycast_detected: false,
        third_location_warning: None,
        error: Some(summary_err),
    }
}

pub(crate) fn choose_protocol_ladder(
    open_tcp_ports: &[u16],
    is_proxied: bool,
) -> [ProbeProtocol; 3] {
    if !is_proxied && !open_tcp_ports.contains(&443) && open_tcp_ports.contains(&80) {
        [
            ProbeProtocol::Icmp,
            ProbeProtocol::Tcp80,
            ProbeProtocol::Tcp443,
        ]
    } else {
        [
            ProbeProtocol::Icmp,
            ProbeProtocol::Tcp443,
            ProbeProtocol::Tcp80,
        ]
    }
}

fn dedup_candidate_clusters(clusters: &[LocationCluster]) -> Vec<&LocationCluster> {
    let mut selected: Vec<&LocationCluster> = Vec::new();
    for c in clusters {
        let too_close = selected.iter().any(|existing| {
            haversine_km(
                existing.latitude,
                existing.longitude,
                c.latitude,
                c.longitude,
            ) < CANDIDATE_DEDUP_KM
        });
        if !too_close {
            selected.push(c);
            if selected.len() >= MAX_CANDIDATE_CLUSTERS {
                break;
            }
        }
    }
    selected
}

fn select_probes_for_candidates(
    online: &[OnlineProbe],
    candidates: &[&LocationCluster],
    target_asn: Option<u32>,
) -> Vec<LocationRequest> {
    if online.is_empty() || candidates.is_empty() {
        return Vec::new();
    }

    let mut used_indices: Vec<usize> = Vec::new();
    let mut raw_requests: Vec<LocationRequest> = Vec::new();

    for cand in candidates {
        let mut scored: Vec<(usize, f64, f64)> = online
            .iter()
            .enumerate()
            .filter(|(idx, p)| {
                !used_indices.contains(idx)
                    && p.location.latitude.is_finite()
                    && p.location.longitude.is_finite()
            })
            .map(|(idx, p)| {
                let raw_dist = haversine_km(
                    p.location.latitude,
                    p.location.longitude,
                    cand.latitude,
                    cand.longitude,
                );
                let same_asn = target_asn.is_some() && p.location.asn == target_asn;
                let adj = if same_asn && raw_dist <= SAME_ASN_MAX_DIST_KM {
                    (raw_dist - SAME_ASN_BONUS_KM).max(0.0)
                } else {
                    raw_dist
                };
                (idx, adj, raw_dist)
            })
            .collect();

        scored.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

        let Some(&(idx1, _, dist1)) = scored.first() else {
            continue;
        };
        used_indices.push(idx1);
        raw_requests.push(probe_to_location_request(&online[idx1]));

        // Pick a second probe within max(d1 + 200 km, 400 km), preferring ASN diversity.
        let radius2 = (dist1 + 200.0).max(400.0);
        let asn1 = online[idx1].location.asn;
        let idx2_opt = scored
            .iter()
            .skip(1)
            .find(|(_, _, d)| *d <= radius2)
            .and_then(|_| {
                scored
                    .iter()
                    .skip(1)
                    .find(|(idx, _, d)| *d <= radius2 && online[*idx].location.asn != asn1)
                    .map(|(idx, _, _)| *idx)
            })
            .or_else(|| scored.get(1).map(|(idx, _, _)| *idx));

        if let Some(idx2) = idx2_opt {
            used_indices.push(idx2);
            raw_requests.push(probe_to_location_request(&online[idx2]));
        }
    }

    merge_location_requests(raw_requests)
}

fn probe_to_location_request(probe: &OnlineProbe) -> LocationRequest {
    let country = probe.location.country.trim().to_ascii_uppercase();
    // Globalping's `state` parameter strictly accepts 2-letter US state codes.
    let state = if country == "US" {
        clean_opt_str(probe.location.state.clone())
            .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
            .map(|s| s.to_ascii_uppercase())
    } else {
        None
    };
    LocationRequest {
        country,
        state,
        city: clean_opt_str(probe.location.city.clone()),
        asn: probe.location.asn.filter(|&a| a > 0),
        limit: 1,
    }
}

type LocationKey = (String, Option<String>, Option<String>, Option<u32>);

fn merge_location_requests(items: Vec<LocationRequest>) -> Vec<LocationRequest> {
    let mut grouped: BTreeMap<LocationKey, usize> = BTreeMap::new();
    for item in items {
        let key = (item.country, item.state, item.city, item.asn);
        *grouped.entry(key).or_insert(0) += item.limit;
    }
    grouped
        .into_iter()
        .map(|((country, state, city, asn), limit)| LocationRequest {
            country,
            state,
            city,
            asn,
            limit,
        })
        .collect()
}

async fn load_or_fetch_probes(
    client: &Client,
    base: &str,
    cache_path: Option<&Path>,
) -> Result<Vec<OnlineProbe>, String> {
    if let Some(path) = cache_path
        && is_cache_fresh(path)
        && let Ok(bytes) = std::fs::read(path)
        && let Ok(parsed) = serde_json::from_slice::<Vec<OnlineProbe>>(&bytes)
        && !parsed.is_empty()
    {
        return Ok(parsed);
    }

    let url = format!("{base}/v1/probes");
    let resp = client
        .get(&url)
        .header(ACCEPT, "application/json")
        .header(ACCEPT_ENCODING, "gzip")
        .timeout(Duration::from_millis(5000))
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "Globalping probe list timeout".to_string()
            } else {
                "Globalping probe list request failed".to_string()
            }
        })?;

    if !resp.status().is_success() {
        return Err(format!(
            "Globalping /v1/probes HTTP {}",
            resp.status().as_u16()
        ));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|_| "failed reading Globalping probe list".to_string())?;
    let parsed = serde_json::from_slice::<Vec<OnlineProbe>>(&bytes)
        .map_err(|_| "invalid Globalping probe list JSON".to_string())?;

    if let Some(path) = cache_path {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, &bytes);
    }

    Ok(parsed)
}

fn is_cache_fresh(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(age) = SystemTime::now().duration_since(modified) else {
        return false;
    };
    age.as_secs() < PROBE_CACHE_TTL_SECS
}

async fn create_measurement_with_fallback(
    client: &Client,
    base: &str,
    ip: IpAddr,
    proto: ProbeProtocol,
    locations: &[LocationRequest],
    reuse_id: Option<&str>,
) -> Result<String, String> {
    // 1) Try reusing previous measurement ID if present.
    if let Some(prev_id) = reuse_id {
        match post_measurement(client, base, ip, proto, Value::String(prev_id.to_string())).await {
            Ok(id) => return Ok(id),
            Err(PostErr::Unprocessable) => {
                // Fall back to explicit locations array.
            }
            Err(PostErr::Fatal(e)) => return Err(e),
        }
    }

    // 2) Full structured locations (country + state_if_US + city + asn).
    let val_full = serde_json::to_value(locations).map_err(|_| "JSON encode error".to_string())?;
    match post_measurement(client, base, ip, proto, val_full).await {
        Ok(id) => return Ok(id),
        Err(PostErr::Unprocessable) => {}
        Err(PostErr::Fatal(e)) => return Err(e),
    }

    // 3) Relaxed level 1: drop ASN (keep country, state_if_US, city).
    let no_asn: Vec<LocationRequest> = locations
        .iter()
        .map(|l| LocationRequest {
            asn: None,
            ..l.clone()
        })
        .collect();
    let merged_no_asn = merge_location_requests(no_asn);
    let val_no_asn =
        serde_json::to_value(&merged_no_asn).map_err(|_| "JSON encode error".to_string())?;
    match post_measurement(client, base, ip, proto, val_no_asn).await {
        Ok(id) => return Ok(id),
        Err(PostErr::Unprocessable) => {}
        Err(PostErr::Fatal(e)) => return Err(e),
    }

    // 4) Relaxed level 2: drop city & ASN (keep country + state_if_US).
    let country_only: Vec<LocationRequest> = locations
        .iter()
        .map(|l| LocationRequest {
            city: None,
            asn: None,
            ..l.clone()
        })
        .collect();
    let merged_country = merge_location_requests(country_only);
    let val_country =
        serde_json::to_value(&merged_country).map_err(|_| "JSON encode error".to_string())?;
    match post_measurement(client, base, ip, proto, val_country).await {
        Ok(id) => Ok(id),
        Err(PostErr::Unprocessable) => {
            Err("Globalping rejected probe location selection (HTTP 422)".to_string())
        }
        Err(PostErr::Fatal(e)) => Err(e),
    }
}

enum PostErr {
    Unprocessable,
    Fatal(String),
}

async fn post_measurement(
    client: &Client,
    base: &str,
    ip: IpAddr,
    proto: ProbeProtocol,
    locations_val: Value,
) -> Result<String, PostErr> {
    let url = format!("{base}/v1/measurements");

    let measurement_options = match proto {
        ProbeProtocol::Icmp => serde_json::json!({
            "packets": 2,
            "protocol": "ICMP"
        }),
        ProbeProtocol::Tcp443 => serde_json::json!({
            "packets": 2,
            "protocol": "TCP",
            "port": 443
        }),
        ProbeProtocol::Tcp80 => serde_json::json!({
            "packets": 2,
            "protocol": "TCP",
            "port": 80
        }),
    };

    let body = serde_json::json!({
        "type": "ping",
        "target": ip.to_string(),
        "locations": locations_val,
        "measurementOptions": measurement_options
    });

    let resp = client
        .post(&url)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .json(&body)
        .timeout(Duration::from_millis(4000))
        .send()
        .await
        .map_err(|e| {
            PostErr::Fatal(if e.is_timeout() {
                "Globalping measurement request timeout".to_string()
            } else {
                "Globalping measurement request failed".to_string()
            })
        })?;

    let status = resp.status().as_u16();
    if status == 422 {
        return Err(PostErr::Unprocessable);
    }
    if status == 429 {
        return Err(PostErr::Fatal(
            "Globalping rate limit reached (250 free tests/hour)".to_string(),
        ));
    }
    if !resp.status().is_success() {
        return Err(PostErr::Fatal(format!("Globalping HTTP {status}")));
    }

    let parsed: CreateMeasurementResp = resp
        .json()
        .await
        .map_err(|_| PostErr::Fatal("invalid Globalping create response JSON".to_string()))?;
    Ok(parsed.id)
}

enum PollErr {
    Timeout,
    Fatal(String),
}

async fn poll_measurement(
    client: &Client,
    base: &str,
    id: &str,
    poll_interval_ms: u64,
    stage_timeout_ms: u64,
) -> Result<MeasurementPollResp, PollErr> {
    let url = format!("{base}/v1/measurements/{id}");
    let deadline = Instant::now() + Duration::from_millis(stage_timeout_ms);
    let interval = Duration::from_millis(poll_interval_ms.max(10));
    let mut etag: Option<String> = None;
    let mut last_parsed: Option<MeasurementPollResp> = None;

    let finish_or_timeout =
        |last: Option<MeasurementPollResp>| -> Result<MeasurementPollResp, PollErr> {
            if let Some(p) = last
                && p.results.iter().any(|r| r.result.status == "finished")
            {
                Ok(p)
            } else {
                Err(PollErr::Timeout)
            }
        };

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return finish_or_timeout(last_parsed);
        }

        let mut req = client
            .get(&url)
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "gzip")
            .timeout(Duration::from_millis(3000));
        if let Some(tag) = &etag {
            req = req.header(IF_NONE_MATCH, tag);
        }

        let resp = req.send().await.map_err(|e| {
            PollErr::Fatal(if e.is_timeout() {
                "Globalping poll timeout".to_string()
            } else {
                "Globalping poll request failed".to_string()
            })
        })?;

        if resp.status().as_u16() == 304 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return finish_or_timeout(last_parsed);
            }
            tokio::time::sleep(interval.min(rem)).await;
            continue;
        }
        if resp.status().as_u16() == 429 {
            return Err(PollErr::Fatal(
                "Globalping rate limit reached (250 free tests/hour)".to_string(),
            ));
        }
        if !resp.status().is_success() {
            return Err(PollErr::Fatal(format!(
                "Globalping poll HTTP {}",
                resp.status().as_u16()
            )));
        }

        if let Some(new_tag) = resp.headers().get(ETAG).and_then(|v| v.to_str().ok()) {
            etag = Some(new_tag.to_string());
        }

        let parsed: MeasurementPollResp = resp
            .json()
            .await
            .map_err(|_| PollErr::Fatal("invalid Globalping poll response JSON".to_string()))?;

        if parsed.status != "in-progress" {
            return Ok(parsed);
        }
        last_parsed = Some(parsed);

        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return finish_or_timeout(last_parsed);
        }
        tokio::time::sleep(interval.min(rem)).await;
    }
}

fn convert_measurements(
    items: &[MeasurementResultItem],
    clusters: &[LocationCluster],
) -> Vec<VantageMeasurement> {
    let mut out = Vec::new();
    for item in items {
        let cc = normalize_country_code(Some(item.probe.country.clone()))
            .unwrap_or_else(|| item.probe.country.trim().to_ascii_uppercase());
        let lat = item.probe.latitude;
        let lon = item.probe.longitude;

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

        let (min_rtt_ms, avg_rtt_ms, loss_pct) = match &item.result.stats {
            Some(s) if item.result.status == "finished" && s.rcv.unwrap_or(0) > 0 => (
                s.min.filter(|v| v.is_finite() && *v >= 0.0),
                s.avg.filter(|v| v.is_finite() && *v >= 0.0),
                s.loss.filter(|v| v.is_finite()).unwrap_or(0.0),
            ),
            Some(s) => (
                None,
                None,
                s.loss.filter(|v| v.is_finite()).unwrap_or(100.0),
            ),
            None => (None, None, 100.0),
        };

        let max_physical_km = min_rtt_ms.map(|r| r * FIBER_MAX_KM_PER_MS_RTT);

        out.push(VantageMeasurement {
            city: clean_opt_str(item.probe.city.clone()),
            state: clean_opt_str(item.probe.state.clone()),
            country_code: cc,
            latitude: lat,
            longitude: lon,
            asn: item.probe.asn.filter(|&a| a > 0),
            network: clean_opt_str(item.probe.network.clone()),
            target_cluster_id,
            min_rtt_ms,
            avg_rtt_ms,
            packet_loss_pct: loss_pct,
            max_physical_km,
        });
    }
    out
}

pub fn detect_pairwise_anycast(probes: &[VantageMeasurement]) -> bool {
    detect_pairwise_anycast_min_pairs(probes, 1)
}

pub fn detect_pairwise_anycast_min_pairs(probes: &[VantageMeasurement], min_pairs: usize) -> bool {
    let target = min_pairs.max(1);
    let mut disjoint_pairs = 0usize;
    for i in 0..probes.len() {
        let Some(r_i) = probes[i].min_rtt_ms else {
            continue;
        };
        for j in (i + 1)..probes.len() {
            let Some(r_j) = probes[j].min_rtt_ms else {
                continue;
            };
            let d = haversine_km(
                probes[i].latitude,
                probes[i].longitude,
                probes[j].latitude,
                probes[j].longitude,
            );
            if d > ANYCAST_MIN_PROBE_DIST_KM {
                let rad_sum = r_i * FIBER_MAX_KM_PER_MS_RTT
                    + r_j * FIBER_MAX_KM_PER_MS_RTT
                    + GEO_TOLERANCE_KM;
                if rad_sum < d {
                    disjoint_pairs += 1;
                    if disjoint_pairs >= target {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(
        cc: &str,
        state: Option<&str>,
        city: &str,
        asn: u32,
        lat: f64,
        lon: f64,
    ) -> OnlineProbe {
        OnlineProbe {
            location: OnlineProbeLocation {
                country: cc.to_string(),
                state: state.map(str::to_string),
                city: Some(city.to_string()),
                asn: Some(asn),
                latitude: lat,
                longitude: lon,
                network: None,
            },
        }
    }

    #[test]
    fn probe_selection_prefers_same_asn_and_keeps_state_us_only() {
        let online = vec![
            probe("JP", None, "Tokyo", 2914, 35.69, 139.69),
            probe("JP", None, "Tokyo", 206264, 35.70, 139.70),
            probe("US", Some("UT"), "Ogden", 18450, 41.22, -111.97),
            probe("US", Some("UT"), "Salt Lake City", 7922, 40.76, -111.89),
            probe("CN", None, "Beijing", 4837, 39.91, 116.40),
        ];
        let clusters = [
            LocationCluster {
                id: 0,
                country_code: "JP".into(),
                country: "Japan".into(),
                region: Some("Tokyo".into()),
                city: Some("Tokyo".into()),
                latitude: 35.68,
                longitude: 139.75,
                count: 3,
                providers: vec![],
                approx_coords: false,
            },
            LocationCluster {
                id: 1,
                country_code: "US".into(),
                country: "United States".into(),
                region: Some("Utah".into()),
                city: Some("Orem".into()),
                latitude: 40.29,
                longitude: -111.67,
                count: 3,
                providers: vec![],
                approx_coords: false,
            },
        ];
        let refs: Vec<&LocationCluster> = clusters.iter().collect();
        let reqs = select_probes_for_candidates(&online, &refs, Some(206264));
        assert_eq!(reqs.len(), 4);
        assert!(
            reqs.iter()
                .any(|r| r.country == "JP" && r.asn == Some(206264))
        );
        assert!(
            reqs.iter()
                .any(|r| r.country == "US" && r.state.as_deref() == Some("UT"))
        );
        assert!(reqs.iter().all(|r| r.country == "US" || r.state.is_none()));
    }
}
