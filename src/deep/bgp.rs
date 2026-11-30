use std::collections::BTreeSet;
use std::net::IpAddr;

use chrono::{Duration, Utc};
use reqwest::Client;
use serde::Deserialize;

use crate::deep::communities::decode_communities;
use crate::model::{BgpCommunitySignal, BgpInfo, clean_opt_str};

#[derive(Debug, Deserialize)]
struct PrefixOverviewResponse {
    data: Option<PrefixOverviewData>,
}

#[derive(Debug, Deserialize)]
struct PrefixOverviewData {
    resource: Option<String>,
    announced: Option<bool>,
    asns: Option<Vec<PrefixOverviewAsn>>,
}

#[derive(Debug, Deserialize)]
struct PrefixOverviewAsn {
    asn: u32,
    holder: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LookingGlassResponse {
    data: Option<LookingGlassData>,
}

#[derive(Debug, Deserialize)]
struct LookingGlassData {
    rrcs: Option<Vec<LookingGlassRrc>>,
}

#[derive(Debug, Deserialize)]
struct LookingGlassRrc {
    peers: Option<Vec<LookingGlassPeer>>,
}

#[derive(Debug, Deserialize)]
struct LookingGlassPeer {
    as_path: Option<String>,
    community: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RoutingHistoryResponse {
    data: Option<RoutingHistoryData>,
}

#[derive(Debug, Deserialize)]
struct RoutingHistoryData {
    by_origin: Option<Vec<RoutingHistoryOrigin>>,
}

#[derive(Debug, Deserialize)]
struct RoutingHistoryOrigin {
    origin: Option<String>,
    prefixes: Option<Vec<RoutingHistoryPrefix>>,
}

#[derive(Debug, Deserialize)]
struct RoutingHistoryPrefix {
    timelines: Option<Vec<serde_json::Value>>,
}

pub async fn fetch_bgp_info(client: &Client, base_url: &str, ip: IpAddr) -> BgpInfo {
    let base = base_url.trim_end_matches('/');
    let overview_url = format!("{base}/data/prefix-overview/data.json?resource={ip}");

    let overview = match fetch_ripestat::<PrefixOverviewResponse>(client, &overview_url).await {
        Ok(r) => r,
        Err(e) => {
            return BgpInfo {
                prefix: None,
                origin_asns: Vec::new(),
                origin_holder: None,
                asn_churn_12m: None,
                historical_asns_12m: Vec::new(),
                geo_signals: Vec::new(),
                error: Some(e),
            };
        }
    };

    let Some(data) = overview.data else {
        return BgpInfo {
            prefix: None,
            origin_asns: Vec::new(),
            origin_holder: None,
            asn_churn_12m: None,
            historical_asns_12m: Vec::new(),
            geo_signals: Vec::new(),
            error: Some("RIPEstat prefix-overview returned empty data".to_string()),
        };
    };

    let prefix = clean_opt_str(data.resource);
    let asns = data.asns.unwrap_or_default();
    let origin_asns: Vec<u32> = asns.iter().map(|a| a.asn).collect();
    let origin_holder = asns.first().and_then(|a| clean_opt_str(a.holder.clone()));

    let Some(ref pfx) = prefix else {
        return BgpInfo {
            prefix: None,
            origin_asns,
            origin_holder,
            asn_churn_12m: None,
            historical_asns_12m: Vec::new(),
            geo_signals: Vec::new(),
            error: if data.announced == Some(false) {
                Some("prefix not announced in BGP".to_string())
            } else {
                None
            },
        };
    };

    let lg_url = format!("{base}/data/looking-glass/data.json?resource={pfx}");
    let start_12m = (Utc::now() - Duration::days(365))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string();
    let rh_url =
        format!("{base}/data/routing-history/data.json?resource={pfx}&starttime={start_12m}");

    let (lg_res, rh_res) = tokio::join!(
        fetch_ripestat::<LookingGlassResponse>(client, &lg_url),
        fetch_ripestat::<RoutingHistoryResponse>(client, &rh_url),
    );

    let geo_signals = match lg_res {
        Ok(lg) => extract_geo_signals(lg, &origin_asns),
        Err(_) => Vec::new(),
    };

    let historical_asns_12m = match rh_res {
        Ok(rh) => extract_historical_asns(rh),
        Err(_) => Vec::new(),
    };
    let asn_churn_12m = if historical_asns_12m.is_empty() {
        None
    } else {
        Some(historical_asns_12m.len())
    };

    BgpInfo {
        prefix,
        origin_asns,
        origin_holder,
        asn_churn_12m,
        historical_asns_12m,
        geo_signals,
        error: None,
    }
}

async fn fetch_ripestat<T: serde::de::DeserializeOwned>(
    client: &Client,
    url: &str,
) -> Result<T, String> {
    let resp = client.get(url).send().await.map_err(|e| {
        if e.is_timeout() {
            "RIPEstat timeout".to_string()
        } else {
            "RIPEstat request failed".to_string()
        }
    })?;

    if !resp.status().is_success() {
        return Err(format!("RIPEstat HTTP {}", resp.status().as_u16()));
    }

    resp.json::<T>()
        .await
        .map_err(|_| "invalid RIPEstat JSON".to_string())
}

fn extract_geo_signals(lg: LookingGlassResponse, origin_asns: &[u32]) -> Vec<BgpCommunitySignal> {
    let mut seen_tokens = BTreeSet::new();
    let mut out = Vec::new();

    let Some(rrcs) = lg.data.and_then(|d| d.rrcs) else {
        return out;
    };

    for rrc in rrcs {
        let Some(peers) = rrc.peers else { continue };
        for peer in peers {
            let path_vec: Vec<u32> = peer
                .as_path
                .as_deref()
                .unwrap_or("")
                .split_whitespace()
                .filter_map(|t| t.parse::<u32>().ok())
                .collect();
            let comm_str = peer.community.as_deref().unwrap_or("");
            if comm_str.is_empty() {
                continue;
            }
            let tokens: Vec<&str> = comm_str.split_whitespace().collect();
            for sig in decode_communities(&path_vec, origin_asns, &tokens) {
                if seen_tokens.insert(sig.token.clone()) {
                    out.push(sig);
                }
            }
        }
    }

    // Prioritize specific city/MSA signals ahead of generic country/ISO signals.
    out.sort_by_key(|s| {
        let has_city = u8::from(s.city.is_none());
        let is_iso = u8::from(s.carrier.starts_with("ISO"));
        (has_city, is_iso, s.token.clone())
    });

    out
}

fn extract_historical_asns(rh: RoutingHistoryResponse) -> Vec<u32> {
    let mut set = BTreeSet::new();
    let Some(by_origin) = rh.data.and_then(|d| d.by_origin) else {
        return Vec::new();
    };
    for entry in by_origin {
        let has_activity = entry.prefixes.as_ref().is_some_and(|pfxs| {
            pfxs.iter()
                .any(|p| p.timelines.as_ref().is_some_and(|t| !t.is_empty()))
        });
        if has_activity
            && let Some(orig) = entry.origin.as_deref()
            && let Ok(asn) = orig.trim().parse::<u32>()
            && asn > 0
        {
            set.insert(asn);
        }
    }
    set.into_iter().collect()
}
