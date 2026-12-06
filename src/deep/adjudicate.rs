use std::collections::{HashMap, HashSet};

use crate::geo::{
    AUTO_VERIFY_KM, FIBER_EXPECTED_KM_PER_MS_RTT, FIBER_MAX_KM_PER_MS_RTT, GEO_TOLERANCE_KM,
    haversine_km,
};
use crate::model::{
    ActiveProbeSummary, BgpInfo, Consensus, ConsensusStatus, DeepVerdict, IpmapInfo,
    LocationCluster, NetworkProbeInfo, ProbeProtocol, VantageMeasurement, VerdictConfidence,
};

const NEAR_PROBE_RADIUS_KM: f64 = 400.0;
const THIRD_LOC_CHECK_RADIUS_KM: f64 = 250.0;

pub fn adjudicate(
    consensus: &Consensus,
    active: Option<&ActiveProbeSummary>,
    ipmap: Option<&IpmapInfo>,
    bgp: &BgpInfo,
    network: &NetworkProbeInfo,
) -> DeepVerdict {
    // 1. Anycast detection (fastest & highest-priority physical invariant).
    if let Some(act) = active
        && act.anycast_detected
    {
        let proto_slug = act.protocol_used.map_or("ping", |p| p.slug());
        let mut replying: Vec<&VantageMeasurement> = act
            .probes
            .iter()
            .filter(|p| p.min_rtt_ms.is_some())
            .collect();
        replying.sort_by(|a, b| {
            a.min_rtt_ms
                .unwrap_or(f64::INFINITY)
                .total_cmp(&b.min_rtt_ms.unwrap_or(f64::INFINITY))
        });
        let mut seen_cc = HashSet::new();
        let pops: Vec<String> = replying
            .into_iter()
            .filter(|p| seen_cc.insert(p.country_code.as_str()))
            .filter_map(|p| {
                p.min_rtt_ms
                    .map(|r| format!("{} ({:.1} ms)", p.country_code, r))
            })
            .take(4)
            .collect();
        let pop_note = if pops.is_empty() {
            "multiple distant probes".to_string()
        } else {
            pops.join(", ")
        };
        return DeepVerdict {
            confidence: VerdictConfidence::High,
            is_anycast: true,
            country_code: None,
            country: None,
            region: None,
            city: None,
            latitude: None,
            longitude: None,
            method: format!("active_{proto_slug}_anycast"),
            warning: None,
            summary: format!("Anycast network — low latency from disjoint regions ({pop_note})"),
            explanation: "Speed-of-light disks from simultaneous active probes do not intersect on Earth, proving multiple distributed PoPs announce this IP.".to_string(),
        };
    }

    if let Some(im) = ipmap
        && im.anycast == Some(true)
        && im.num_clusters.unwrap_or(0) >= 3
    {
        let nc = im.num_clusters.unwrap_or(3);
        return DeepVerdict {
            confidence: VerdictConfidence::High,
            is_anycast: true,
            country_code: None,
            country: None,
            region: None,
            city: None,
            latitude: None,
            longitude: None,
            method: "ipmap_anycast".to_string(),
            warning: None,
            summary: format!(
                "Anycast network — RIPE IPmap detects {nc} disjoint latency clusters"
            ),
            explanation: "RIPE IPmap active/Atlas latency observations show disjoint speed-of-light clusters across multiple regions simultaneously.".to_string(),
        };
    }

    let ranked_bgp = rank_bgp_countries(bgp);
    if ranked_bgp.len() >= 3 {
        let regions: Vec<String> = ranked_bgp.iter().map(|(cc, _, _, _)| cc.clone()).collect();
        return DeepVerdict {
            confidence: VerdictConfidence::Medium,
            is_anycast: true,
            country_code: None,
            country: None,
            region: None,
            city: None,
            latitude: None,
            longitude: None,
            method: "bgp_anycast".to_string(),
            warning: None,
            summary: format!(
                "Anycast network — announced across {} countries ({})",
                ranked_bgp.len(),
                regions.join(", ")
            ),
            explanation:
                "BGP looking glass shows active carrier ingress across multiple regions simultaneously."
                    .to_string(),
        };
    }

    // 2. Active physics-based Globalping adjudication.
    if let Some(act) = active {
        let valid_probes: Vec<&VantageMeasurement> = act
            .probes
            .iter()
            .filter(|p| p.min_rtt_ms.is_some())
            .collect();
        if !valid_probes.is_empty()
            && !consensus.clusters.is_empty()
            && let Some(verdict) =
                evaluate_active_probes(consensus, act, &valid_probes, ipmap, &ranked_bgp)
        {
            return verdict;
        }
    }

    // 3. Cross-border metro fallback (< 150 km across borders, ping cannot separate).
    if consensus.cross_border_metro {
        if let Some(verdict) = try_bgp_verdict(consensus, bgp, &ranked_bgp, active, ipmap) {
            return verdict;
        }
        return DeepVerdict {
            confidence: VerdictConfidence::Inconclusive,
            is_anycast: false,
            country_code: None,
            country: None,
            region: None,
            city: None,
            latitude: None,
            longitude: None,
            method: "cross_border_metro".to_string(),
            warning: None,
            summary: format!(
                "Cross-border metro conflict ({:.0} km apart) — unresolvable by latency",
                consensus.max_distance_km
            ),
            explanation: "Competing countries are within 150 km (< 1.5 ms fiber delay, below network jitter) and BGP looking glass showed no unambiguous carrier location communities.".to_string(),
        };
    }

    // 4. Passive BGP communities fallback.
    if let Some(verdict) = try_bgp_verdict(consensus, bgp, &ranked_bgp, active, ipmap) {
        return verdict;
    }

    // 5. Passive RIPE IPmap cached latency hit.
    if let Some(im) = ipmap
        && let (Some(im_cc), Some(im_rtt)) = (&im.country_code, im.min_rtt_ms)
        && im_rtt < 30.0
        && !(consensus.status == ConsensusStatus::RegionalConflict
            && im.city.is_none()
            && consensus
                .country_code
                .as_deref()
                .is_some_and(|cc| cc.eq_ignore_ascii_case(im_cc)))
    {
        let matched = consensus
            .clusters
            .iter()
            .find(|c| c.country_code.eq_ignore_ascii_case(im_cc));
        let place = match (&im.city, &im.country) {
            (Some(c), Some(cn)) => format!("{c}, {cn} ({im_cc})"),
            (None, Some(cn)) => format!("{cn} ({im_cc})"),
            _ => im_cc.clone(),
        };
        return DeepVerdict {
            confidence: VerdictConfidence::Medium,
            is_anycast: false,
            country_code: Some(im_cc.clone()),
            country: im
                .country
                .clone()
                .or_else(|| matched.map(|m| m.country.clone())),
            region: matched.and_then(|m| m.region.clone()),
            city: im
                .city
                .clone()
                .or_else(|| matched.and_then(|m| m.city.clone())),
            latitude: im.latitude.or_else(|| matched.map(|m| m.latitude)),
            longitude: im.longitude.or_else(|| matched.map(|m| m.longitude)),
            method: "ipmap_latency".to_string(),
            warning: None,
            summary: format!("Consistent with {place}"),
            explanation: format!(
                "RIPE IPmap reports a recent Atlas minimum RTT of {im_rtt:.2} ms (<= {:.0} km radius).",
                im.max_distance_km
                    .unwrap_or(im_rtt * FIBER_MAX_KM_PER_MS_RTT)
            ),
        };
    }

    // 6. Consensus fallback when no large unresolved disagreement remains.
    if matches!(
        consensus.status,
        ConsensusStatus::Unanimous | ConsensusStatus::Majority
    ) && !crate::consensus::should_auto_verify(consensus)
        && let (Some(cc), Some(country)) = (&consensus.country_code, &consensus.country)
    {
        let place = match &consensus.city {
            Some(city) => format!("{city}, {country} ({cc})"),
            None => format!("{country} ({cc})"),
        };
        let ptr_matches = network.ptr_geo_hint.as_deref().is_some();
        let conf = if consensus.status == ConsensusStatus::Unanimous && ptr_matches {
            VerdictConfidence::High
        } else {
            VerdictConfidence::Medium
        };
        let mut explanation =
            "GeoIP providers agree without a major spatial split; no contradicting active/BGP evidence found."
                .to_string();
        if let Some(hint) = &network.ptr_geo_hint {
            explanation.push_str(&format!(" PTR hint: {hint}."));
        }
        return DeepVerdict {
            confidence: conf,
            is_anycast: false,
            country_code: Some(cc.clone()),
            country: Some(country.clone()),
            region: consensus.region.clone(),
            city: consensus.city.clone(),
            latitude: consensus.latitude,
            longitude: consensus.longitude,
            method: "consensus".to_string(),
            warning: None,
            summary: format!("Consistent with {place}"),
            explanation,
        };
    }

    // 7. Inconclusive.
    let mut reasons = Vec::new();
    if let Some(act) = active {
        if let Some(err) = &act.error {
            reasons.push(err.clone());
        } else if !act.probes.is_empty() {
            reasons.push("active probe RTTs fell within noise margin".to_string());
        }
    } else {
        reasons.push("active probing did not run".to_string());
    }
    reasons
        .push("BGP looking glass showed no unambiguous carrier location communities".to_string());
    if let Some(churn) = bgp.asn_churn_12m
        && churn >= 2
    {
        reasons.push(format!(
            "prefix changed across {churn} origin ASNs in 12 months"
        ));
    }
    if let Some(hint) = &network.ptr_geo_hint {
        reasons.push(format!("rDNS suggests {hint}"));
    }

    DeepVerdict {
        confidence: VerdictConfidence::Inconclusive,
        is_anycast: false,
        country_code: None,
        country: None,
        region: None,
        city: None,
        latitude: None,
        longitude: None,
        method: "inconclusive".to_string(),
        warning: None,
        summary: "Inconclusive — unable to physically separate competing locations".to_string(),
        explanation: format!("{}.", reasons.join("; ")),
    }
}

struct CandidateScore<'a> {
    cluster: &'a LocationCluster,
    refuted: bool,
    refute_reason: Option<String>,
    effective_rtt_ms: f64,
    global_residual: f64,
    min_near_probe_dist_km: f64,
    min_near_rtt_ms: f64,
    nearest_probe_label: String,
}

fn evaluate_active_probes(
    consensus: &Consensus,
    act: &ActiveProbeSummary,
    valid_probes: &[&VantageMeasurement],
    ipmap: Option<&IpmapInfo>,
    ranked_bgp: &[(String, usize, String, Option<String>)],
) -> Option<DeepVerdict> {
    let proto = act.protocol_used?;
    let mut scored: Vec<CandidateScore<'_>> = Vec::with_capacity(consensus.clusters.len());

    for cl in &consensus.clusters {
        let mut refuted = false;
        let mut refute_reason: Option<String> = None;
        let mut max_violation = 0.0_f64;

        let mut near_probes: Vec<(&VantageMeasurement, f64, f64)> = Vec::new();
        let mut closest_probe: Option<(&VantageMeasurement, f64, f64)> = None;
        let mut residual_sum = 0.0_f64;

        for &p in valid_probes {
            let Some(rtt) = p.min_rtt_ms else { continue };
            let dist = haversine_km(p.latitude, p.longitude, cl.latitude, cl.longitude);
            let max_km = rtt * FIBER_MAX_KM_PER_MS_RTT;

            if dist > max_km + GEO_TOLERANCE_KM {
                refuted = true;
                let excess = dist - max_km;
                if excess > max_violation {
                    max_violation = excess;
                    let p_name = format_probe_short(p);
                    let cl_name = format_cluster_short(cl);
                    refute_reason = Some(format!(
                        "{p_name} measured {rtt:.2} ms (speed-of-light limit <= {max_km:.0} km), refuting {cl_name} ({dist:.0} km away)"
                    ));
                }
            }

            let exp_rtt = dist / FIBER_EXPECTED_KM_PER_MS_RTT;
            let sol_min = dist / FIBER_MAX_KM_PER_MS_RTT;
            let violation_pen = if rtt + 1.5 < sol_min {
                1000.0 + (sol_min - rtt) * 10.0
            } else {
                0.0
            };
            residual_sum += (rtt - exp_rtt).abs() + violation_pen;

            if dist <= NEAR_PROBE_RADIUS_KM {
                near_probes.push((p, dist, rtt));
            }
            if closest_probe.is_none_or(|(_, prev_d, _)| dist < prev_d) {
                closest_probe = Some((p, dist, rtt));
            }
        }

        let (effective_rtt_ms, min_near_probe_dist_km, min_near_rtt_ms, nearest_probe_label) =
            if !near_probes.is_empty() {
                let best_near = near_probes.iter().min_by(|a, b| {
                    let ea = (a.2 - a.1 / FIBER_EXPECTED_KM_PER_MS_RTT).max(0.1);
                    let eb = (b.2 - b.1 / FIBER_EXPECTED_KM_PER_MS_RTT).max(0.1);
                    ea.total_cmp(&eb)
                });
                let (bp, bd, br) = best_near.copied().unwrap_or(near_probes[0]);
                let eff = (br - bd / FIBER_EXPECTED_KM_PER_MS_RTT).max(0.1);
                (eff, bd, br, format_probe_short(bp))
            } else if let Some((cp, cd, cr)) = closest_probe {
                let eff = (cr - cd / FIBER_EXPECTED_KM_PER_MS_RTT).max(0.1);
                (eff, cd, cr, format_probe_short(cp))
            } else {
                (f64::INFINITY, f64::INFINITY, f64::INFINITY, String::new())
            };

        let global_residual = residual_sum / (valid_probes.len().max(1) as f64);

        scored.push(CandidateScore {
            cluster: cl,
            refuted,
            refute_reason,
            effective_rtt_ms,
            global_residual,
            min_near_probe_dist_km,
            min_near_rtt_ms,
            nearest_probe_label,
        });
    }

    scored.sort_by(|a, b| {
        a.refuted
            .cmp(&b.refuted)
            .then_with(|| a.effective_rtt_ms.total_cmp(&b.effective_rtt_ms))
            .then_with(|| a.global_residual.total_cmp(&b.global_residual))
            .then_with(|| b.cluster.count.cmp(&a.cluster.count))
    });

    let best = scored.first()?;
    let runner_up = scored.get(1);

    // Third-location anomaly guard: warn (or pinpoint via Check-Host.cc worldwide sweep).
    if scored.iter().all(|s| s.refuted) {
        if act.source.contains("check-host.cc")
            && let Some(located) =
                try_locate_third_location(valid_probes, proto, act, ranked_bgp, ipmap)
        {
            return Some(located);
        }
        let witness = best
            .refute_reason
            .clone()
            .unwrap_or_else(|| "speed-of-light constraints refuted all candidate clusters".into());
        let mut warning = format!(
            "All claimed locations exceed speed-of-light bounds ({} measured {:.1} ms); host is likely in another region",
            best.nearest_probe_label, best.min_near_rtt_ms
        );
        if let Some(extra) = closest_worldwide_warning_note(valid_probes, &act.source) {
            warning.push_str(&format!(" ({extra})"));
        }
        return Some(DeepVerdict {
            confidence: VerdictConfidence::Inconclusive,
            is_anycast: false,
            country_code: None,
            country: None,
            region: None,
            city: None,
            latitude: None,
            longitude: None,
            method: format!("active_{}", proto.slug()),
            warning: Some(warning),
            summary: "Inconclusive — speed-of-light limits refute all candidate locations"
                .to_string(),
            explanation: witness,
        });
    }

    let excess_threshold = if consensus.flags.hosting == Some(true) {
        40.0
    } else {
        55.0
    };
    let excess_rtt =
        best.min_near_rtt_ms - best.min_near_probe_dist_km / FIBER_EXPECTED_KM_PER_MS_RTT;
    let third_loc_anomaly =
        best.min_near_probe_dist_km <= THIRD_LOC_CHECK_RADIUS_KM && excess_rtt > excess_threshold;

    if third_loc_anomaly {
        if act.source.contains("check-host.cc")
            && let Some(located) =
                try_locate_third_location(valid_probes, proto, act, ranked_bgp, ipmap)
        {
            return Some(located);
        }
        let mut warning = format!(
            "Nearest probe ({}) measured {:.1} ms — server appears outside all claimed candidate locations",
            best.nearest_probe_label, best.min_near_rtt_ms
        );
        if let Some(extra) = closest_worldwide_warning_note(valid_probes, &act.source) {
            warning.push_str(&format!(" ({extra})"));
        }
        let all_others_refuted = scored.iter().skip(1).all(|s| s.refuted);
        let delta = runner_up.map_or(0.0, |r| r.effective_rtt_ms - best.effective_rtt_ms);
        if excess_rtt > 70.0 || (!all_others_refuted && delta < 15.0) {
            return Some(DeepVerdict {
                confidence: VerdictConfidence::Inconclusive,
                is_anycast: false,
                country_code: None,
                country: None,
                region: None,
                city: None,
                latitude: None,
                longitude: None,
                method: format!("active_{}", proto.slug()),
                warning: Some(warning),
                summary: format!(
                    "Inconclusive — nearest probe to {} measured {:.1} ms",
                    format_cluster_short(best.cluster),
                    best.min_near_rtt_ms
                ),
                explanation: "Even the closest candidate shows unexpectedly high RTT, suggesting the host is located outside the GeoIP candidates.".to_string(),
            });
        }
        // Strong relative margin despite elevated RTT: downgrade to Medium + warning.
        let c = best.cluster;
        let place = format_cluster_place(c);
        return Some(DeepVerdict {
            confidence: VerdictConfidence::Medium,
            is_anycast: false,
            country_code: Some(c.country_code.clone()),
            country: Some(c.country.clone()),
            region: c.region.clone(),
            city: c.city.clone(),
            latitude: Some(c.latitude),
            longitude: Some(c.longitude),
            method: format!("active_{}", proto.slug()),
            warning: Some(warning),
            summary: format!("Closest match: {place} (elevated RTT warning)"),
            explanation: format!(
                "{} probe measured {:.1} ms via {}; runner-up locations are physically farther, though elevated local RTT suggests another nearby city/region.",
                best.nearest_probe_label,
                best.min_near_rtt_ms,
                proto.label()
            ),
        });
    }

    let all_others_refuted = scored.iter().skip(1).all(|s| s.refuted);
    let delta = runner_up.map_or(f64::INFINITY, |r| {
        r.effective_rtt_ms - best.effective_rtt_ms
    });
    let ratio = runner_up.map_or(f64::INFINITY, |r| {
        r.effective_rtt_ms / best.effective_rtt_ms.max(0.1)
    });
    let borderline_spread = consensus.max_distance_km < AUTO_VERIFY_KM;

    let is_high = !best.refuted
        && best.effective_rtt_ms < 25.0
        && ((all_others_refuted
            && (!borderline_spread || (best.effective_rtt_ms < 3.0 && delta >= 7.0)))
            || (delta >= 15.0 && ratio >= 2.5));

    let is_medium = !best.refuted
        && (all_others_refuted
            || (borderline_spread
                && best.effective_rtt_ms < 3.0
                && runner_up.is_some_and(|r| r.effective_rtt_ms >= 10.0)
                && ratio >= 3.0)
            || (!borderline_spread && delta >= 8.0 && ratio >= 1.5));

    let confidence = if is_high {
        VerdictConfidence::High
    } else if is_medium {
        VerdictConfidence::Medium
    } else {
        // Active RTTs were inconclusive / within noise margin; allow passive BGP/IPmap to resolve.
        return None;
    };

    let c = best.cluster;
    let place = format_cluster_place(c);
    let cluster_short = format_cluster_short(c);
    let probe_tag = if best
        .nearest_probe_label
        .eq_ignore_ascii_case(&cluster_short)
    {
        best.nearest_probe_label.clone()
    } else {
        format!("{} ({cluster_short})", best.nearest_probe_label)
    };
    let source_label = active_source_label(&act.source);
    let mut exp_parts = vec![format!(
        "{probe_tag} measured {:.2} ms vs {:.2} ms from {} via {source_label} {}",
        best.min_near_rtt_ms,
        runner_up.map_or(best.min_near_rtt_ms, |r| r.min_near_rtt_ms),
        runner_up.map_or_else(
            || "other probes".to_string(),
            |r| r.nearest_probe_label.clone()
        ),
        proto.label()
    )];

    if let Some(witness) = runner_up.and_then(|r| r.refute_reason.as_ref()) {
        exp_parts.push(witness.clone());
    }

    if let Some((bgp_cc, _, _, bgp_city)) = ranked_bgp.first()
        && bgp_cc.eq_ignore_ascii_case(&c.country_code)
    {
        let loc = match bgp_city {
            Some(ct) => format!("{ct}, {}", c.country_code),
            None => c.country_code.clone(),
        };
        exp_parts.push(format!("Corroborated by BGP ingress ({loc})"));
    }

    if let Some(im) = ipmap
        && im
            .country_code
            .as_deref()
            .is_some_and(|cc| cc.eq_ignore_ascii_case(&c.country_code))
        && im.min_rtt_ms.is_some()
    {
        exp_parts.push(format!(
            "RIPE IPmap agrees ({})",
            im.city.as_deref().unwrap_or(c.country_code.as_str())
        ));
    }

    Some(DeepVerdict {
        confidence,
        is_anycast: false,
        country_code: Some(c.country_code.clone()),
        country: Some(c.country.clone()),
        region: c.region.clone(),
        city: c.city.clone(),
        latitude: Some(c.latitude),
        longitude: Some(c.longitude),
        method: format!("active_{}", proto.slug()),
        warning: None,
        summary: format!("Likely physically hosted in {place}"),
        explanation: format!("{}.", exp_parts.join(". ")),
    })
}

fn clean_carrier_name(carrier: &str) -> &str {
    match carrier {
        "NTT AS2914" => "NTT",
        "Cogent AS174" => "Cogent",
        other => other,
    }
}

fn rank_bgp_countries(bgp: &BgpInfo) -> Vec<(String, usize, String, Option<String>)> {
    let mut bgp_country_scores: HashMap<String, (usize, String, Option<String>)> = HashMap::new();
    for sig in &bgp.geo_signals {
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

    let mut ranked: Vec<(String, usize, String, Option<String>)> = bgp_country_scores
        .into_iter()
        .map(|(cc, (score, country, city))| (cc, score, country, city))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
}

fn try_bgp_verdict(
    consensus: &Consensus,
    bgp: &BgpInfo,
    ranked_bgp: &[(String, usize, String, Option<String>)],
    active: Option<&ActiveProbeSummary>,
    ipmap: Option<&IpmapInfo>,
) -> Option<DeepVerdict> {
    let top_bgp = ranked_bgp.first()?;
    let second_bgp = ranked_bgp.get(1);
    let consistent = second_bgp.is_none_or(|s| top_bgp.1 > s.1);
    if !consistent {
        return None;
    }

    let (bgp_cc, _, bgp_country, bgp_city) = top_bgp;
    let in_geoip_clusters = consensus
        .clusters
        .iter()
        .any(|c| c.country_code.eq_ignore_ascii_case(bgp_cc));
    let ipmap_corroborates = ipmap
        .and_then(|im| im.country_code.as_deref())
        .is_some_and(|cc| cc.eq_ignore_ascii_case(bgp_cc));

    // In a RegionalConflict, all GeoIP providers agree on one country and only disagree on region/city.
    // A foreign BGP transit PoP (without IPmap corroboration) or a country-only tag cannot break the regional tie.
    if consensus.status == ConsensusStatus::RegionalConflict
        && ((!in_geoip_clusters && !ipmap_corroborates)
            || (in_geoip_clusters && bgp_city.is_none()))
    {
        return None;
    }

    // Do not let passive BGP transit peering override unanimous/majority GeoIP country on a stable prefix.
    if !in_geoip_clusters
        && !ipmap_corroborates
        && bgp.asn_churn_12m.unwrap_or(0) < 2
        && matches!(
            consensus.status,
            ConsensusStatus::Unanimous | ConsensusStatus::Majority
        )
    {
        return None;
    }

    let matched_cluster = consensus
        .clusters
        .iter()
        .find(|c| {
            c.country_code.eq_ignore_ascii_case(bgp_cc)
                && (bgp_city.is_none()
                    || c.city.as_deref().is_some_and(|mc| {
                        bgp_city
                            .as_deref()
                            .is_some_and(|bc| mc.eq_ignore_ascii_case(bc))
                    }))
        })
        .or_else(|| {
            consensus
                .clusters
                .iter()
                .find(|c| c.country_code.eq_ignore_ascii_case(bgp_cc))
        });

    let city = bgp_city
        .clone()
        .or_else(|| matched_cluster.and_then(|c| c.city.clone()));
    let region = matched_cluster.and_then(|c| c.region.clone());
    let lat = matched_cluster.map(|c| c.latitude);
    let lon = matched_cluster.map(|c| c.longitude);

    let place = match &city {
        Some(c) => format!("{c}, {bgp_country} ({bgp_cc})"),
        None => format!("{bgp_country} ({bgp_cc})"),
    };
    let short_place = match &city {
        Some(c) => format!("{c}, {bgp_cc}"),
        None => bgp_country.clone(),
    };

    let sig_desc = bgp
        .geo_signals
        .iter()
        .filter(|s| s.country_code.as_deref() == Some(bgp_cc.as_str()))
        .max_by_key(|s| usize::from(s.city.is_some()))
        .map(|s| {
            let carrier = clean_carrier_name(&s.carrier);
            if carrier.starts_with("ISO") {
                short_place.clone()
            } else {
                format!("{carrier} ({short_place})")
            }
        })
        .unwrap_or_else(|| "BGP routing".to_string());

    let mut explanation = format!("Confirmed by BGP transit ingress ({sig_desc}).");
    if let Some(act) = active
        && let Some(err) = &act.error
    {
        explanation.push_str(&format!(" Active probing unavailable ({err})."));
    }
    if let Some(im) = ipmap
        && im
            .country_code
            .as_deref()
            .is_some_and(|cc| cc.eq_ignore_ascii_case(bgp_cc))
        && let Some(rtt) = im.min_rtt_ms
    {
        explanation.push_str(&format!(" RIPE IPmap agrees ({rtt:.2} ms min RTT)."));
    }
    if let Some(churn) = bgp.asn_churn_12m
        && churn >= 2
    {
        explanation.push_str(&format!(
            " Prefix changed across {churn} origin ASNs in the past 12 months."
        ));
    }

    Some(DeepVerdict {
        confidence: VerdictConfidence::High,
        is_anycast: false,
        country_code: Some(bgp_cc.clone()),
        country: Some(bgp_country.clone()),
        region,
        city,
        latitude: lat,
        longitude: lon,
        method: "bgp_communities".to_string(),
        warning: None,
        summary: format!("Likely physically hosted in {place}"),
        explanation,
    })
}

fn format_probe_short(p: &VantageMeasurement) -> String {
    match (&p.city, &p.state) {
        (Some(c), Some(st)) if p.country_code == "US" => format!("{c}, {st}"),
        (Some(c), _) => format!("{c}, {}", p.country_code),
        (None, _) => p.country_code.clone(),
    }
}

fn format_cluster_short(c: &LocationCluster) -> String {
    match (&c.city, &c.region) {
        (Some(city), Some(reg)) if c.country_code == "US" && !city.eq_ignore_ascii_case(reg) => {
            format!("{city}, {reg}")
        }
        (Some(city), _) => format!("{city}, {}", c.country_code),
        (None, Some(reg)) => format!("{reg}, {}", c.country_code),
        (None, None) => c.country_code.clone(),
    }
}

fn format_cluster_place(c: &LocationCluster) -> String {
    let mut parts = Vec::new();
    if let Some(city) = &c.city {
        parts.push(city.clone());
    }
    if let Some(reg) = &c.region
        && !c
            .city
            .as_deref()
            .is_some_and(|ct| ct.eq_ignore_ascii_case(reg))
    {
        parts.push(reg.clone());
    }
    parts.push(format!("{} ({})", c.country, c.country_code));
    parts.join(", ")
}

fn active_source_label(source: &str) -> &'static str {
    match source {
        "check-host.cc" => "Check-Host.cc",
        "globalping+check-host.cc" => "Globalping + Check-Host.cc",
        _ => "Globalping",
    }
}

fn closest_worldwide_warning_note(
    valid_probes: &[&VantageMeasurement],
    source: &str,
) -> Option<String> {
    if !source.contains("check-host.cc") {
        return None;
    }
    let fastest = valid_probes.iter().copied().min_by(|a, b| {
        a.min_rtt_ms
            .unwrap_or(f64::INFINITY)
            .total_cmp(&b.min_rtt_ms.unwrap_or(f64::INFINITY))
    })?;
    let rtt = fastest.min_rtt_ms?;
    Some(format!(
        "closest worldwide probe was {} ({:.1} ms)",
        format_probe_short(fastest),
        rtt
    ))
}

fn try_locate_third_location(
    valid_probes: &[&VantageMeasurement],
    proto: ProbeProtocol,
    act: &ActiveProbeSummary,
    ranked_bgp: &[(String, usize, String, Option<String>)],
    ipmap: Option<&IpmapInfo>,
) -> Option<DeepVerdict> {
    let fastest = valid_probes.iter().copied().min_by(|a, b| {
        a.min_rtt_ms
            .unwrap_or(f64::INFINITY)
            .total_cmp(&b.min_rtt_ms.unwrap_or(f64::INFINITY))
    })?;
    let r_min = fastest.min_rtt_ms?;
    if r_min > 25.0 {
        return None;
    }

    // Verify no other probe contradicts fastest via speed-of-light bounds.
    for &p in valid_probes {
        let Some(p_rtt) = p.min_rtt_ms else { continue };
        let dist = haversine_km(p.latitude, p.longitude, fastest.latitude, fastest.longitude);
        if dist > p_rtt * FIBER_MAX_KM_PER_MS_RTT + GEO_TOLERANCE_KM {
            return None;
        }
    }

    let other_cc = valid_probes
        .iter()
        .copied()
        .filter(|p| !p.country_code.eq_ignore_ascii_case(&fastest.country_code))
        .filter_map(|p| p.min_rtt_ms.map(|r| (p, r)))
        .min_by(|a, b| a.1.total_cmp(&b.1));
    let r_other_cc = other_cc.map_or(f64::INFINITY, |(_, r)| r);
    let country_margin = r_other_cc - r_min;

    let country_name = crate::countries::country_name_from_alpha2(&fastest.country_code)
        .unwrap_or(fastest.country_code.as_str());

    let (confidence, city) = if r_min <= 5.0 && country_margin >= 5.0 {
        (VerdictConfidence::High, fastest.city.clone())
    } else if r_min <= 15.0 && country_margin >= 8.0 {
        (VerdictConfidence::Medium, fastest.city.clone())
    } else {
        (VerdictConfidence::Medium, None)
    };

    let place = match &city {
        Some(ct) => format!("{ct}, {country_name} ({})", fastest.country_code),
        None => format!("{country_name} ({})", fastest.country_code),
    };
    let source_label = active_source_label(&act.source);
    let max_km = r_min * FIBER_MAX_KM_PER_MS_RTT;

    let mut exp_parts = vec![format!(
        "Worldwide {source_label} {} sweep measured {:.1} ms from {} (<= {max_km:.0} km radius)",
        proto.label(),
        r_min,
        format_probe_short(fastest)
    )];
    if let Some((op, or)) = other_cc {
        exp_parts.push(format!(
            "next closest country was {} ({or:.1} ms)",
            format_probe_short(op)
        ));
    }
    if let Some((bgp_cc, _, _, bgp_city)) = ranked_bgp.first()
        && bgp_cc.eq_ignore_ascii_case(&fastest.country_code)
    {
        let loc = match bgp_city {
            Some(ct) => format!("{ct}, {}", fastest.country_code),
            None => fastest.country_code.clone(),
        };
        exp_parts.push(format!("Corroborated by BGP ingress ({loc})"));
    }
    if let Some(im) = ipmap
        && im
            .country_code
            .as_deref()
            .is_some_and(|cc| cc.eq_ignore_ascii_case(&fastest.country_code))
        && im.min_rtt_ms.is_some()
    {
        exp_parts.push(format!(
            "RIPE IPmap agrees ({})",
            im.city.as_deref().unwrap_or(fastest.country_code.as_str())
        ));
    }

    Some(DeepVerdict {
        confidence,
        is_anycast: false,
        country_code: Some(fastest.country_code.clone()),
        country: Some(country_name.to_string()),
        region: None,
        city,
        latitude: Some(fastest.latitude),
        longitude: Some(fastest.longitude),
        method: format!("active_{}_global", proto.slug()),
        warning: Some(format!(
            "GeoIP providers appear outdated — worldwide {source_label} probes place this host outside all claimed GeoIP locations"
        )),
        summary: format!("Likely physically hosted near {place} (outside GeoIP candidates)"),
        explanation: format!("{}.", exp_parts.join(". ")),
    })
}
