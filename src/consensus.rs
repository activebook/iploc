use std::collections::HashMap;

use crate::countries::country_name_from_alpha2;
use crate::geo::{
    AUTO_VERIFY_KM, METRO_MERGE_RADIUS_KM, SOFT_CONFLICT_KM, cluster_providers, haversine_km,
};
use crate::model::{
    Consensus, ConsensusStatus, CountryVote, LocationCluster, ProviderResult, RiskFlags,
};

const PROVIDER_PRIORITY: &[&str] = &[
    "ipinfo",
    "ip-api",
    "ipsb",
    "geojs",
    "ipguide",
    "ipgeolocation",
    "ipapiis",
    "ip2location",
    "iplocate",
    "ipwhois",
    "ipquery",
    "dbip",
    "ip9",
];

pub fn provider_rank(id: &str) -> usize {
    PROVIDER_PRIORITY
        .iter()
        .position(|&p| p == id)
        .unwrap_or(PROVIDER_PRIORITY.len())
}

pub fn compute_consensus(results: &[ProviderResult]) -> Consensus {
    let queried = results.len();
    let responding: Vec<&ProviderResult> = results
        .iter()
        .filter(|r| r.ok && r.country_code.is_some())
        .collect();
    let responded = responding.len();

    let asn = pick_dominant_asn(results);
    let org = pick_dominant_org(results, asn);
    let flags = merge_flags(results);

    if responded == 0 {
        return Consensus {
            status: ConsensusStatus::NoData,
            country_code: None,
            country: None,
            region: None,
            city: None,
            latitude: None,
            longitude: None,
            timezone: None,
            asn,
            org,
            flags,
            country_votes: Vec::new(),
            clusters: Vec::new(),
            max_distance_km: 0.0,
            cross_border_metro: false,
            responded,
            queried,
        };
    }

    // Group votes by uppercase ISO 3166-1 alpha-2 country code.
    let mut by_country: HashMap<String, Vec<&ProviderResult>> = HashMap::new();
    for r in &responding {
        if let Some(code) = &r.country_code {
            by_country.entry(code.clone()).or_default().push(*r);
        }
    }

    let mut country_votes: Vec<CountryVote> = by_country
        .iter()
        .map(|(code, voters)| {
            let country = country_name_from_alpha2(code)
                .map(str::to_string)
                .or_else(|| {
                    voters
                        .iter()
                        .filter_map(|v| v.country.as_ref())
                        .max_by_key(|c| c.len())
                        .cloned()
                })
                .unwrap_or_else(|| code.clone());

            let mut cities: Vec<String> = Vec::new();
            for v in voters {
                if let Some(city) = &v.city
                    && !cities
                        .iter()
                        .any(|existing| existing.eq_ignore_ascii_case(city))
                {
                    cities.push(city.clone());
                }
            }
            CountryVote {
                country_code: code.clone(),
                country,
                count: voters.len(),
                cities,
            }
        })
        .collect();

    // Sort descending by vote count, then best provider rank, then country code for determinism.
    country_votes.sort_by(|a, b| {
        b.count.cmp(&a.count).then_with(|| {
            let ra = by_country
                .get(&a.country_code)
                .and_then(|v| v.iter().map(|p| provider_rank(&p.id)).min())
                .unwrap_or(usize::MAX);
            let rb = by_country
                .get(&b.country_code)
                .and_then(|v| v.iter().map(|p| provider_rank(&p.id)).min())
                .unwrap_or(usize::MAX);
            ra.cmp(&rb)
                .then_with(|| a.country_code.cmp(&b.country_code))
        })
    });

    let (clusters, max_distance_km) = cluster_providers(&responding, provider_rank);

    let status = if country_votes.len() >= 2 {
        let top = country_votes[0].count;
        let second = country_votes[1].count;
        if top * 2 > responded && top.saturating_sub(second) >= 2 {
            ConsensusStatus::Majority
        } else {
            ConsensusStatus::Conflict
        }
    } else if responded == 1 {
        ConsensusStatus::Single
    } else if clusters.len() >= 2 && max_distance_km >= AUTO_VERIFY_KM {
        let total_clustered: usize = clusters.iter().map(|c| c.count).sum();
        let top_c = &clusters[0];
        let second_c = &clusters[1];
        if top_c.count * 2 > total_clustered && top_c.count.saturating_sub(second_c.count) >= 2 {
            ConsensusStatus::Majority
        } else {
            ConsensusStatus::RegionalConflict
        }
    } else {
        ConsensusStatus::Unanimous
    };

    let cross_border_metro =
        country_votes.len() >= 2 && clusters.len() >= 2 && max_distance_km < METRO_MERGE_RADIUS_KM;

    match status {
        ConsensusStatus::Unanimous | ConsensusStatus::Majority | ConsensusStatus::Single => {
            let win_code = &country_votes[0].country_code;
            let win_country = country_votes[0].country.clone();
            let voters = &by_country[win_code];
            let win_cluster: Option<&LocationCluster> =
                clusters.iter().find(|c| c.country_code == *win_code);

            let city = win_cluster
                .and_then(|c| c.city.clone())
                .or_else(|| pick_dominant_city(voters));
            let region = win_cluster
                .and_then(|c| c.region.clone())
                .or_else(|| pick_region(voters, city.as_deref()));
            let timezone =
                pick_most_frequent(voters.iter().filter_map(|v| v.timezone.as_deref()), voters);
            let (latitude, longitude) = match win_cluster {
                Some(c) if !c.approx_coords => (Some(c.latitude), Some(c.longitude)),
                _ => (
                    median_of(voters.iter().filter_map(|v| v.latitude)),
                    median_of(voters.iter().filter_map(|v| v.longitude)),
                ),
            };

            Consensus {
                status,
                country_code: Some(win_code.clone()),
                country: Some(win_country),
                region,
                city,
                latitude,
                longitude,
                timezone,
                asn,
                org,
                flags,
                country_votes,
                clusters,
                max_distance_km,
                cross_border_metro,
                responded,
                queried,
            }
        }
        ConsensusStatus::RegionalConflict => {
            let win_code = &country_votes[0].country_code;
            let win_country = country_votes[0].country.clone();
            Consensus {
                status,
                country_code: Some(win_code.clone()),
                country: Some(win_country),
                region: None,
                city: None,
                latitude: None,
                longitude: None,
                timezone: None,
                asn,
                org,
                flags,
                country_votes,
                clusters,
                max_distance_km,
                cross_border_metro,
                responded,
                queried,
            }
        }
        _ => Consensus {
            status,
            country_code: None,
            country: None,
            region: None,
            city: None,
            latitude: None,
            longitude: None,
            timezone: None,
            asn,
            org,
            flags,
            country_votes,
            clusters,
            max_distance_km,
            cross_border_metro,
            responded,
            queried,
        },
    }
}

/// Returns true when spatial conflict is large enough to trigger automatic active verification.
pub fn should_auto_verify(consensus: &Consensus) -> bool {
    if consensus.clusters.len() < 2 || consensus.max_distance_km < AUTO_VERIFY_KM {
        return false;
    }
    match consensus.status {
        ConsensusStatus::Conflict | ConsensusStatus::RegionalConflict => true,
        ConsensusStatus::Majority => {
            let Some(top) = consensus.clusters.first() else {
                return false;
            };
            consensus.clusters.iter().skip(1).any(|c| {
                c.count >= 2
                    && haversine_km(top.latitude, top.longitude, c.latitude, c.longitude)
                        >= AUTO_VERIFY_KM
            })
        }
        _ => false,
    }
}

/// Returns true when Globalping probing is physically meaningful (>= 150 km spread and not a
/// cross-border metro like Hong Kong vs Shenzhen).
pub fn should_deep_probe_globalping(consensus: &Consensus) -> bool {
    consensus.clusters.len() >= 2
        && consensus.max_distance_km >= SOFT_CONFLICT_KM
        && !consensus.cross_border_metro
}

fn pick_dominant_city(voters: &[&ProviderResult]) -> Option<String> {
    let mut counts: HashMap<String, (usize, usize, String)> = HashMap::new();
    for v in voters {
        if let Some(city) = &v.city {
            let key = city.to_ascii_lowercase();
            let rank = provider_rank(&v.id);
            counts
                .entry(key)
                .and_modify(|(c, best_r, _)| {
                    *c += 1;
                    if rank < *best_r {
                        *best_r = rank;
                    }
                })
                .or_insert((1, rank, city.clone()));
        }
    }
    counts
        .into_values()
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
        .map(|(_, _, display)| display)
}

fn pick_region(voters: &[&ProviderResult], chosen_city: Option<&str>) -> Option<String> {
    if let Some(city) = chosen_city {
        let matching: Vec<&str> = voters
            .iter()
            .filter(|v| {
                v.city
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(city))
            })
            .filter_map(|v| v.region.as_deref())
            .collect();
        if !matching.is_empty() {
            return pick_most_frequent(matching.into_iter(), voters);
        }
    }
    pick_most_frequent(voters.iter().filter_map(|v| v.region.as_deref()), voters)
}

fn pick_most_frequent<'a, I>(items: I, priority_order: &[&ProviderResult]) -> Option<String>
where
    I: Iterator<Item = &'a str>,
{
    let mut counts: HashMap<String, (usize, usize, String)> = HashMap::new();
    for item in items {
        let key = item.to_ascii_lowercase();
        let best_rank_for_item = priority_order
            .iter()
            .filter(|v| {
                v.region
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(item))
                    || v.timezone
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(item))
            })
            .map(|v| provider_rank(&v.id))
            .min()
            .unwrap_or(PROVIDER_PRIORITY.len());
        counts
            .entry(key)
            .and_modify(|(c, _, _)| *c += 1)
            .or_insert((1, best_rank_for_item, item.to_string()));
    }
    counts
        .into_values()
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
        .map(|(_, _, display)| display)
}

fn pick_dominant_asn(results: &[ProviderResult]) -> Option<u32> {
    let mut counts: HashMap<u32, (usize, usize)> = HashMap::new();
    for r in results {
        if let Some(asn) = r.asn {
            let rank = provider_rank(&r.id);
            counts
                .entry(asn)
                .and_modify(|(c, best_r)| {
                    *c += 1;
                    if rank < *best_r {
                        *best_r = rank;
                    }
                })
                .or_insert((1, rank));
        }
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.1.cmp(&a.1.1)))
        .map(|(asn, _)| asn)
}

fn pick_dominant_org(results: &[ProviderResult], asn: Option<u32>) -> Option<String> {
    let mut candidates: Vec<&ProviderResult> = results
        .iter()
        .filter(|r| r.org.is_some() && (asn.is_none() || r.asn == asn || r.asn.is_none()))
        .collect();
    candidates.sort_by_key(|r| provider_rank(&r.id));
    candidates
        .first()
        .and_then(|r| r.org.clone())
        .or_else(|| results.iter().find_map(|r| r.org.clone()))
}

fn merge_flags(results: &[ProviderResult]) -> RiskFlags {
    RiskFlags {
        hosting: merge_bool(results.iter().filter_map(|r| r.flags.hosting)),
        proxy: merge_bool(results.iter().filter_map(|r| r.flags.proxy)),
        vpn: merge_bool(results.iter().filter_map(|r| r.flags.vpn)),
        mobile: merge_bool(results.iter().filter_map(|r| r.flags.mobile)),
    }
}

fn merge_bool<I: Iterator<Item = bool>>(iter: I) -> Option<bool> {
    let mut saw_false = false;
    for val in iter {
        if val {
            return Some(true);
        }
        saw_false = true;
    }
    if saw_false { Some(false) } else { None }
}

fn median_of<I: Iterator<Item = f64>>(iter: I) -> Option<f64> {
    let mut vals: Vec<f64> = iter.filter(|v| v.is_finite()).collect();
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        Some(vals[mid])
    } else {
        Some((vals[mid - 1] + vals[mid]) / 2.0)
    }
}
