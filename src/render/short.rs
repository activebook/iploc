use owo_colors::OwoColorize;

use crate::model::{ConsensusStatus, DeepInfo, IplocReport, TargetReport, VerdictConfidence};

pub fn render(report: &IplocReport, use_color: bool) -> String {
    let mut lines = Vec::new();
    for res in &report.results {
        lines.push(render_line(res, use_color));
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn render_line(res: &TargetReport, use_color: bool) -> String {
    let ip_str = res.ip.to_string();

    if res.consensus.status == ConsensusStatus::NonPublic {
        let label = res.classification.to_ascii_uppercase();
        let note = res.classification_note.as_deref().unwrap_or("non-public");
        return if use_color {
            format!("{}  {}  {}", ip_str.bold(), label.yellow(), note.dimmed())
        } else {
            format!("{ip_str}  {label}  {note}")
        };
    }

    let asn_str = res
        .consensus
        .asn
        .map(|a| format!("AS{a}"))
        .unwrap_or_else(|| "—".to_string());

    if let Some(deep) = &res.deep {
        if deep.verdict.is_anycast {
            let hint = format!(" ({})", deep.verdict.method);
            return if use_color {
                format!(
                    "{}  {}  {}  {}{}",
                    ip_str.bold(),
                    "ANYCAST".cyan().bold(),
                    "Multi-PoP",
                    asn_str.dimmed(),
                    hint.dimmed()
                )
            } else {
                format!("{ip_str}  ANYCAST  Multi-PoP  {asn_str}{hint}")
            };
        }

        if (matches!(
            res.consensus.status,
            ConsensusStatus::Conflict | ConsensusStatus::RegionalConflict
        ) || (deep.verdict.method.ends_with("_global")
            && deep.verdict.country_code != res.consensus.country_code))
            && matches!(
                deep.verdict.confidence,
                VerdictConfidence::High | VerdictConfidence::Medium
            )
            && let Some(cc) = &deep.verdict.country_code
        {
            let cc_badge = format!("{cc}*");
            let place = format_short_place(
                deep.verdict.city.as_deref(),
                deep.verdict.region.as_deref(),
                deep.verdict.country.as_deref(),
            );
            let hints = collect_short_hints(deep);
            let suffix = if hints.is_empty() {
                String::new()
            } else {
                format!("  ({})", hints.join("; "))
            };
            return if use_color {
                format!(
                    "{}  {}  {}  {}{}",
                    ip_str.bold(),
                    cc_badge.green().bold(),
                    place,
                    asn_str.dimmed(),
                    suffix.dimmed()
                )
            } else {
                format!("{ip_str}  {cc_badge}  {place}  {asn_str}{suffix}")
            };
        }
    }

    match res.consensus.status {
        ConsensusStatus::Unanimous | ConsensusStatus::Majority | ConsensusStatus::Single => {
            let cc = res.consensus.country_code.as_deref().unwrap_or("??");
            let place = format_short_place(
                res.consensus.city.as_deref(),
                res.consensus.region.as_deref(),
                res.consensus.country.as_deref(),
            );
            if use_color {
                format!(
                    "{}  {}  {}  {}",
                    ip_str.bold(),
                    cc.green().bold(),
                    place,
                    asn_str.dimmed()
                )
            } else {
                format!("{ip_str}  {cc}  {place}  {asn_str}")
            }
        }
        ConsensusStatus::RegionalConflict => {
            let cc = res.consensus.country_code.as_deref().unwrap_or("??");
            let badge = format!("{cc}(SPLIT)");
            let cities = res
                .consensus
                .clusters
                .iter()
                .filter_map(|c| c.city.clone().or_else(|| c.region.clone()))
                .take(3)
                .collect::<Vec<_>>()
                .join(" / ");
            let place = if cities.is_empty() {
                "—".to_string()
            } else {
                cities
            };
            if use_color {
                format!(
                    "{}  {}  {}  {}",
                    ip_str.bold(),
                    badge.yellow().bold(),
                    place,
                    asn_str.dimmed()
                )
            } else {
                format!("{ip_str}  {badge}  {place}  {asn_str}")
            }
        }
        ConsensusStatus::Conflict => {
            let votes = res
                .consensus
                .country_votes
                .iter()
                .map(|v| format!("{}:{}", v.country_code, v.count))
                .collect::<Vec<_>>()
                .join(",");
            let cities = res
                .consensus
                .country_votes
                .iter()
                .filter_map(|v| {
                    v.cities
                        .first()
                        .cloned()
                        .or_else(|| Some(v.country_code.clone()))
                })
                .take(2)
                .collect::<Vec<_>>()
                .join(" / ");
            let badge = format!("CONFLICT({votes})");
            if use_color {
                format!(
                    "{}  {}  {}  {}",
                    ip_str.bold(),
                    badge.yellow().bold(),
                    cities,
                    asn_str.dimmed()
                )
            } else {
                format!("{ip_str}  {badge}  {cities}  {asn_str}")
            }
        }
        ConsensusStatus::NoData => {
            if use_color {
                format!(
                    "{}  {}  {}  {}",
                    ip_str.bold(),
                    "NO_DATA".red().bold(),
                    "—",
                    asn_str.dimmed()
                )
            } else {
                format!("{ip_str}  NO_DATA  —  {asn_str}")
            }
        }
        ConsensusStatus::NonPublic => unreachable!(),
    }
}

fn collect_short_hints(deep: &DeepInfo) -> Vec<String> {
    let mut hints = Vec::new();
    if let Some(act) = &deep.active_probe
        && let Some(fastest) =
            act.probes
                .iter()
                .filter(|p| p.min_rtt_ms.is_some())
                .min_by(|a, b| {
                    a.min_rtt_ms
                        .unwrap_or(f64::INFINITY)
                        .total_cmp(&b.min_rtt_ms.unwrap_or(f64::INFINITY))
                })
        && let Some(rtt) = fastest.min_rtt_ms
    {
        let label = fastest
            .city
            .as_deref()
            .map(|c| format!("{c},{}", fastest.country_code))
            .unwrap_or_else(|| fastest.country_code.clone());
        let proto = act.protocol_used.map(|p| p.slug()).unwrap_or("ping");
        hints.push(format!("{proto}:{rtt:.1}ms {label}"));
    }
    if let Some(sig) = deep.bgp.geo_signals.first() {
        let loc = match (&sig.city, &sig.country_code) {
            (Some(c), Some(sc)) => format!("{c},{sc}"),
            (None, Some(sc)) => sc.clone(),
            _ => sig.token.clone(),
        };
        hints.push(format!("bgp:{loc}"));
    }
    if let Some(im) = &deep.ipmap
        && let Some(cc) = &im.country_code
        && im.min_rtt_ms.is_some()
    {
        let loc = match &im.city {
            Some(c) => format!("{c},{cc}"),
            None => cc.clone(),
        };
        hints.push(format!("ipmap:{loc}"));
    }
    hints
}

fn format_short_place(city: Option<&str>, region: Option<&str>, country: Option<&str>) -> String {
    match (city, region) {
        (Some(c), Some(r)) if !c.eq_ignore_ascii_case(r) => format!("{c}, {r}"),
        (Some(c), _) => c.to_string(),
        (None, Some(r)) => r.to_string(),
        (None, None) => country.unwrap_or("—").to_string(),
    }
}
