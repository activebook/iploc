use std::collections::HashMap;
use std::net::IpAddr;

use reqwest::Client;

use crate::model::{
    BgpInfo, Consensus, ConsensusStatus, DeepInfo, DeepVerdict, GeofeedInfo, GeofeedScope,
    RdapInfo, VerdictConfidence,
};

pub mod bgp;
pub mod communities;
pub mod geofeed;
pub mod probe;
pub mod rdap;

#[derive(Debug, Clone)]
pub struct DeepEndpoints {
    pub rdap_base: String,
    pub ripestat_base: String,
}

impl Default for DeepEndpoints {
    fn default() -> Self {
        Self {
            rdap_base: "https://rdap.org".to_string(),
            ripestat_base: "https://stat.ripe.net".to_string(),
        }
    }
}

pub async fn run_deep_verification(
    client: &Client,
    ip: IpAddr,
    consensus: &Consensus,
    timeout_ms: u64,
    endpoints: &DeepEndpoints,
) -> DeepInfo {
    let (rdap_res, bgp_res, net_res) = tokio::join!(
        rdap::fetch_rdap_info(client, &endpoints.rdap_base, ip),
        bgp::fetch_bgp_info(client, &endpoints.ripestat_base, ip),
        probe::probe_network(ip, timeout_ms),
    );

    let geofeed = resolve_geofeed(client, &rdap_res, ip).await;
    let verdict = synthesize_verdict(consensus, &rdap_res, geofeed.as_ref(), &bgp_res);

    DeepInfo {
        rdap: rdap_res,
        geofeed,
        bgp: bgp_res,
        network: net_res,
        verdict,
    }
}

async fn resolve_geofeed(client: &Client, rdap_res: &RdapInfo, ip: IpAddr) -> Option<GeofeedInfo> {
    if let Some(alloc) = &rdap_res.allocation
        && let Some(url) = &alloc.geofeed_url
    {
        return Some(geofeed::fetch_and_match_geofeed(client, url, GeofeedScope::Direct, ip).await);
    }
    if let Some(parent) = &rdap_res.parent
        && let Some(url) = &parent.geofeed_url
    {
        return Some(
            geofeed::fetch_and_match_geofeed(client, url, GeofeedScope::Inherited, ip).await,
        );
    }
    None
}

pub fn synthesize_verdict(
    consensus: &Consensus,
    rdap_res: &RdapInfo,
    geofeed: Option<&GeofeedInfo>,
    bgp_res: &BgpInfo,
) -> DeepVerdict {
    // Tally country codes supported by BGP geographic communities.
    // Carrier MSA/country tags (e.g. NTT 2914:1408) carry higher weight than generic ISO tags.
    let mut bgp_country_scores: HashMap<String, (usize, String, Option<String>)> = HashMap::new();
    for sig in &bgp_res.geo_signals {
        let Some(cc) = &sig.country_code else {
            continue;
        };
        let weight = if sig.city.is_some() {
            3
        } else if !sig.carrier.starts_with("ISO") {
            2
        } else {
            1
        };
        let country = sig.country.clone().unwrap_or_else(|| cc.clone());
        bgp_country_scores
            .entry(cc.clone())
            .and_modify(|(score, _, city)| {
                *score += weight;
                if city.is_none() && sig.city.is_some() {
                    *city = sig.city.clone();
                }
            })
            .or_insert((weight, country, sig.city.clone()));
    }

    let mut ranked_bgp: Vec<(String, usize, String, Option<String>)> = bgp_country_scores
        .into_iter()
        .map(|(cc, (score, country, city))| (cc, score, country, city))
        .collect();
    ranked_bgp.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    // If BGP looking-glass carrier communities point to >= 3 distinct countries simultaneously,
    // the prefix is Anycast rather than hosted in a single physical city.
    if ranked_bgp.len() >= 3 {
        let regions: Vec<String> = ranked_bgp.iter().map(|(cc, _, _, _)| cc.clone()).collect();
        let region_list = regions.join(", ");
        let sample_tokens: Vec<String> = bgp_res
            .geo_signals
            .iter()
            .filter(|s| s.city.is_some())
            .take(4)
            .map(|s| s.token.clone())
            .collect();
        let token_note = if sample_tokens.is_empty() {
            String::new()
        } else {
            format!(" ({})", sample_tokens.join(", "))
        };
        return DeepVerdict {
            confidence: VerdictConfidence::Medium,
            country_code: None,
            country: None,
            city: None,
            geofeed_mismatch: false,
            summary: format!(
                "Anycast network — simultaneously announced across {} countries ({region_list})",
                ranked_bgp.len()
            ),
            explanation: format!(
                "BGP looking glass shows active carrier ingress in multiple regions simultaneously{token_note}. Anycast routes traffic to the nearest PoP rather than a single fixed host city."
            ),
        };
    }

    let top_bgp = ranked_bgp.first();
    let second_bgp = ranked_bgp.get(1);
    let bgp_is_consistent =
        top_bgp.is_some() && second_bgp.is_none_or(|s| top_bgp.is_some_and(|t| t.1 > s.1));

    let gf_cc = geofeed.and_then(|g| g.country_code.as_deref());
    let gf_scope = geofeed.map(|g| g.scope);

    if bgp_is_consistent && let Some((bgp_cc, _, bgp_country, bgp_city)) = top_bgp {
        let geofeed_mismatch = gf_cc.is_some_and(|c| !c.eq_ignore_ascii_case(bgp_cc));

        let place = match bgp_city {
            Some(city) => format!("{city}, {bgp_country} ({bgp_cc})"),
            None => format!("{bgp_country} ({bgp_cc})"),
        };
        let summary = format!("Likely physically hosted in {place}");

        let primary_sig = bgp_res
            .geo_signals
            .iter()
            .find(|s| s.country_code.as_deref() == Some(bgp_cc.as_str()));
        let sig_desc = primary_sig
            .map(|s| format!("{} {}", s.carrier, s.token))
            .unwrap_or_else(|| "BGP routing communities".to_string());

        let mut explanation = format!("Confirmed by BGP transit ingress ({sig_desc}).");
        if geofeed_mismatch {
            let gf_place = geofeed
                .and_then(|g| match (&g.city, g.country_code.as_deref()) {
                    (Some(c), Some(cc)) => Some(format!("{cc}/{c}")),
                    (None, Some(cc)) => Some(cc.to_string()),
                    _ => None,
                })
                .unwrap_or_else(|| "other region".to_string());
            if gf_scope == Some(GeofeedScope::Inherited) {
                let parent_cidr = rdap_res
                    .parent
                    .as_ref()
                    .and_then(|p| p.cidr.as_deref())
                    .unwrap_or("the parent block");
                explanation.push_str(&format!(
                    " Conflicting {gf_place} results trace to an inherited RFC 8805 geofeed on {parent_cidr}."
                ));
            } else {
                explanation.push_str(&format!(
                    " Conflicting {gf_place} results match a stale RFC 8805 geofeed entry."
                ));
            }
        }
        if let Some(churn) = bgp_res.asn_churn_12m
            && churn >= 2
        {
            explanation.push_str(&format!(
                " Prefix changed across {churn} origin ASNs in the past 12 months."
            ));
        }

        return DeepVerdict {
            confidence: VerdictConfidence::High,
            country_code: Some(bgp_cc.clone()),
            country: Some(bgp_country.clone()),
            city: bgp_city.clone(),
            geofeed_mismatch,
            summary,
            explanation,
        };
    }

    // Fallback when no decisive BGP geo-communities are visible.
    if matches!(
        consensus.status,
        ConsensusStatus::Unanimous | ConsensusStatus::Majority
    ) && let (Some(cc), Some(country)) = (&consensus.country_code, &consensus.country)
    {
        let gf_matches = gf_cc.is_some_and(|c| c.eq_ignore_ascii_case(cc));
        let geofeed_mismatch = gf_cc.is_some_and(|c| !c.eq_ignore_ascii_case(cc));
        let place = match &consensus.city {
            Some(city) => format!("{city}, {country} ({cc})"),
            None => format!("{country} ({cc})"),
        };
        let conf = if gf_matches && consensus.status == ConsensusStatus::Unanimous {
            VerdictConfidence::High
        } else {
            VerdictConfidence::Medium
        };
        let mut explanation = if gf_matches {
            "GeoIP provider consensus aligns with published RFC 8805 geofeed.".to_string()
        } else {
            "No BGP location communities were observed; relying on multi-provider consensus."
                .to_string()
        };
        if geofeed_mismatch {
            explanation
                .push_str(" Note: an inherited/published geofeed points to a different country.");
        }
        return DeepVerdict {
            confidence: conf,
            country_code: Some(cc.clone()),
            country: Some(country.clone()),
            city: consensus.city.clone(),
            geofeed_mismatch,
            summary: format!("Consistent with {place}"),
            explanation,
        };
    }

    let mut explanation = "BGP routing tables showed no unambiguous carrier location communities to break provider disagreement.".to_string();
    if let Some(churn) = bgp_res.asn_churn_12m
        && churn >= 2
    {
        explanation.push_str(&format!(
            " Prefix saw {churn} origin ASNs in 12 months, suggesting recent IP leasing or migration."
        ));
    }

    DeepVerdict {
        confidence: VerdictConfidence::Inconclusive,
        country_code: None,
        country: None,
        city: None,
        geofeed_mismatch: false,
        summary: "Inconclusive — no decisive BGP location communities observed".to_string(),
        explanation,
    }
}
