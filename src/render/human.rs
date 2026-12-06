use std::collections::BTreeMap;
use std::fmt::Write as _;

use owo_colors::OwoColorize;
use unicode_width::UnicodeWidthStr;

use crate::geo::{AUTO_VERIFY_KM, haversine_km, is_placeholder_centroid};
use crate::model::{
    BgpInfo, ConsensusStatus, DeepInfo, IplocReport, ProviderResult, TargetReport, TcpProbeKind,
    VerdictConfidence,
};

pub fn render(report: &IplocReport, verbose: bool, use_color: bool) -> String {
    let mut out = String::new();

    if let Some(proxy) = &report.proxy {
        let line = format!("  Proxy: {proxy}");
        if use_color {
            let _ = writeln!(out, "{}\n", line.dimmed());
        } else {
            let _ = writeln!(out, "{line}\n");
        }
    }

    for (idx, res) in report.results.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        render_target(&mut out, res, verbose, use_color);
    }

    if !report.notes.is_empty() {
        out.push('\n');
        for note in &report.notes {
            let line = format!("  {note}");
            if use_color {
                let _ = writeln!(out, "{}", line.dimmed());
            } else {
                let _ = writeln!(out, "{line}");
            }
        }
    }

    out
}

fn render_target(out: &mut String, res: &TargetReport, verbose: bool, use_color: bool) {
    let badge = format!("[IPv{} · {}]", res.version, res.source.label());

    let mut extra_header = Vec::new();
    if let Some(from) = &res.resolved_from {
        extra_header.push(format!("from {from}"));
    }
    if let Some(rdns) = &res.hostname {
        extra_header.push(format!("rDNS: {rdns}"));
    }
    let extra_str = if extra_header.is_empty() {
        String::new()
    } else {
        format!("  ({})", extra_header.join(", "))
    };

    if use_color {
        let _ = writeln!(
            out,
            "{} {}  {}{}",
            "╭─".dimmed(),
            res.ip.bold().cyan(),
            badge.dimmed(),
            extra_str.dimmed()
        );
    } else {
        let _ = writeln!(out, "╭─ {}  {}{}", res.ip, badge, extra_str);
    }

    if res.consensus.status == ConsensusStatus::NonPublic {
        let label = res.classification.to_ascii_uppercase();
        let note = res
            .classification_note
            .as_deref()
            .unwrap_or("Non-public IP address");
        if use_color {
            let _ = writeln!(
                out,
                "{}  {:<9}  {}",
                "│".dimmed(),
                "Class".dimmed(),
                label.yellow().bold()
            );
            let _ = writeln!(out, "{}  {:<9}  {}", "│".dimmed(), "Note".dimmed(), note);
            let _ = writeln!(
                out,
                "{}",
                "╰─────────────────────────────────────────────────────────────────────────"
                    .dimmed()
            );
        } else {
            let _ = writeln!(out, "│  {:<9}  {}", "Class", label);
            let _ = writeln!(out, "│  {:<9}  {}", "Note", note);
            let _ = writeln!(
                out,
                "╰─────────────────────────────────────────────────────────────────────────"
            );
        }
        return;
    }

    // Location line
    let (loc_text, status_badge) = format_location_and_badge(res, use_color);
    if use_color {
        let _ = writeln!(
            out,
            "{}  {:<9}  {}   {}",
            "│".dimmed(),
            "Location".dimmed(),
            loc_text,
            status_badge
        );
    } else {
        let _ = writeln!(out, "│  {:<9}  {}   {}", "Location", loc_text, status_badge);
    }

    // Network line
    let net_text = match (res.consensus.asn, res.consensus.org.as_deref()) {
        (Some(asn), Some(org)) => format!("AS{asn} · {org}"),
        (Some(asn), None) => format!("AS{asn}"),
        (None, Some(org)) => org.to_string(),
        (None, None) => "Unknown network".to_string(),
    };
    let flag_labels = res.consensus.flags.labels();
    let flags_suffix = if flag_labels.is_empty() {
        String::new()
    } else {
        format!("  [{}]", flag_labels.join(" · "))
    };
    if use_color {
        let _ = writeln!(
            out,
            "{}  {:<9}  {}{}",
            "│".dimmed(),
            "Network".dimmed(),
            net_text,
            flags_suffix.magenta()
        );
    } else {
        let _ = writeln!(out, "│  {:<9}  {}{}", "Network", net_text, flags_suffix);
    }

    // Details line
    let details = format_details_line(res);
    if let Some(d) = details {
        if use_color {
            let _ = writeln!(out, "{}  {:<9}  {}", "│".dimmed(), "Details".dimmed(), d);
        } else {
            let _ = writeln!(out, "│  {:<9}  {}", "Details", d);
        }
    }

    if use_color {
        let _ = writeln!(
            out,
            "{}",
            "╰─────────────────────────────────────────────────────────────────────────".dimmed()
        );
    } else {
        let _ = writeln!(
            out,
            "╰─────────────────────────────────────────────────────────────────────────"
        );
    }

    // Conflict / RegionalConflict callout banner
    if res.consensus.status == ConsensusStatus::Conflict {
        out.push('\n');
        let title = if res.consensus.cross_border_metro {
            "  ! Cross-border metro conflict detected:"
        } else {
            "  ! Location conflict detected:"
        };
        if use_color {
            let _ = writeln!(out, "{}", title.yellow().bold());
        } else {
            let _ = writeln!(out, "{title}");
        }
        let total = res.consensus.responded;
        for v in &res.consensus.country_votes {
            let cities_str = if v.cities.is_empty() {
                String::new()
            } else {
                format!("{}, ", v.cities.join(" / "))
            };
            let line = format!(
                "    • {}/{} report {}{} ({})",
                v.count, total, cities_str, v.country, v.country_code
            );
            let _ = writeln!(out, "{line}");
        }
        if res.deep.is_none() {
            let tip = format!(
                "    Tip: Run `iploc {}` (without --no-verify) or `iploc --deep {}` to adjudicate via active latency & BGP.",
                res.ip, res.ip
            );
            if use_color {
                let _ = writeln!(out, "{}", tip.cyan());
            } else {
                let _ = writeln!(out, "{tip}");
            }
        }
    } else if res.consensus.status == ConsensusStatus::RegionalConflict {
        out.push('\n');
        let cc_name = res
            .consensus
            .country
            .as_deref()
            .or(res.consensus.country_code.as_deref())
            .unwrap_or("country");
        let title = format!(
            "  ! Regional location split within {cc_name} ({:.0} km spread):",
            res.consensus.max_distance_km
        );
        if use_color {
            let _ = writeln!(out, "{}", title.yellow().bold());
        } else {
            let _ = writeln!(out, "{title}");
        }
        let total_clustered: usize = res.consensus.clusters.iter().map(|c| c.count).sum();
        for cl in res.consensus.clusters.iter().take(4) {
            let place = match (&cl.city, &cl.region) {
                (Some(c), Some(r)) if !c.eq_ignore_ascii_case(r) => format!("{c}, {r}"),
                (Some(c), _) => c.clone(),
                (None, Some(r)) => r.clone(),
                (None, None) => cl.country.clone(),
            };
            let provs = cl.providers.join(", ");
            let line = format!(
                "    • {}/{} report {place} ({provs})",
                cl.count, total_clustered
            );
            let _ = writeln!(out, "{line}");
        }
        if res.deep.is_none() {
            let tip = format!(
                "    Tip: Run `iploc {}` (without --no-verify) or `iploc --deep {}` to adjudicate via active latency & BGP.",
                res.ip, res.ip
            );
            if use_color {
                let _ = writeln!(out, "{}", tip.cyan());
            } else {
                let _ = writeln!(out, "{tip}");
            }
        }
    }

    // Provider comparison table
    out.push('\n');
    render_provider_table(out, res, verbose, use_color);

    // Verification / Deep Verification section
    if let Some(deep) = &res.deep {
        out.push('\n');
        render_deep_section(out, deep, res.hostname.as_deref(), verbose, use_color);
    }
}

fn format_location_and_badge(res: &TargetReport, use_color: bool) -> (String, String) {
    let c = &res.consensus;
    match c.status {
        ConsensusStatus::Unanimous => {
            let place = format_full_place(
                c.city.as_deref(),
                c.region.as_deref(),
                c.country.as_deref(),
                c.country_code.as_deref(),
            );
            let badge = format!("● UNANIMOUS ({}/{})", c.responded, c.queried);
            if use_color {
                (place.bold().to_string(), badge.green().bold().to_string())
            } else {
                (place, badge)
            }
        }
        ConsensusStatus::Majority => {
            let top = if c.country_votes.len() == 1 {
                c.clusters.first().map(|cl| cl.count).unwrap_or(c.responded)
            } else {
                c.country_votes
                    .first()
                    .map(|v| v.count)
                    .unwrap_or(c.responded)
            };
            let place = format_full_place(
                c.city.as_deref(),
                c.region.as_deref(),
                c.country.as_deref(),
                c.country_code.as_deref(),
            );
            let badge = format!("◐ MAJORITY ({top}/{})", c.responded);
            if use_color {
                (place.bold().to_string(), badge.green().to_string())
            } else {
                (place, badge)
            }
        }
        ConsensusStatus::Single => {
            let place = format_full_place(
                c.city.as_deref(),
                c.region.as_deref(),
                c.country.as_deref(),
                c.country_code.as_deref(),
            );
            let badge = format!("○ SINGLE SOURCE (1/{})", c.queried);
            if use_color {
                (place.bold().to_string(), badge.yellow().to_string())
            } else {
                (place, badge)
            }
        }
        ConsensusStatus::RegionalConflict => {
            let cn = c
                .country
                .as_deref()
                .or(c.country_code.as_deref())
                .unwrap_or("Unknown");
            let cc = c.country_code.as_deref().unwrap_or("??");
            let cities: Vec<String> = c
                .clusters
                .iter()
                .filter_map(|cl| cl.city.clone().or_else(|| cl.region.clone()))
                .take(3)
                .collect();
            let summary = if cities.is_empty() {
                format!("{cn} ({cc}) — regional split")
            } else {
                format!("{cn} ({cc}) — {}", cities.join(" vs "))
            };
            let badge = "▲ REGION SPLIT".to_string();
            if use_color {
                (
                    summary.yellow().bold().to_string(),
                    badge.yellow().bold().to_string(),
                )
            } else {
                (summary, badge)
            }
        }
        ConsensusStatus::Conflict => {
            let summary = c
                .country_votes
                .iter()
                .map(|v| format!("{} ({} · {})", v.country, v.country_code, v.count))
                .collect::<Vec<_>>()
                .join(" vs ");
            let badge = if c.cross_border_metro {
                "▲ BORDER SPLIT".to_string()
            } else {
                "▲ SPLIT".to_string()
            };
            if use_color {
                (
                    format!("CONFLICT: {summary}").yellow().bold().to_string(),
                    badge.yellow().bold().to_string(),
                )
            } else {
                (format!("CONFLICT: {summary}"), badge)
            }
        }
        ConsensusStatus::NoData => {
            let msg = format!("Unavailable (0/{} providers responded)", c.queried);
            let badge = "✕ NO DATA".to_string();
            if use_color {
                (msg.red().to_string(), badge.red().bold().to_string())
            } else {
                (msg, badge)
            }
        }
        ConsensusStatus::NonPublic => (String::new(), String::new()),
    }
}

fn format_full_place(
    city: Option<&str>,
    region: Option<&str>,
    country: Option<&str>,
    cc: Option<&str>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(c) = city {
        parts.push(c.to_string());
    }
    if let Some(r) = region
        && !city.is_some_and(|c| c.eq_ignore_ascii_case(r))
    {
        parts.push(r.to_string());
    }
    match (country, cc) {
        (Some(cn), Some(code)) => parts.push(format!("{cn} ({code})")),
        (Some(cn), None) => parts.push(cn.to_string()),
        (None, Some(code)) => parts.push(code.to_string()),
        (None, None) => {}
    }
    if parts.is_empty() {
        "Unknown".to_string()
    } else {
        parts.join(", ")
    }
}

fn format_details_line(res: &TargetReport) -> Option<String> {
    let c = &res.consensus;
    if c.status == ConsensusStatus::Conflict {
        if c.cross_border_metro {
            return Some(format!(
                "Cross-border metro ({:.0} km apart — below physical ping resolution)",
                c.max_distance_km
            ));
        }
        if c.max_distance_km > 0.0 {
            return Some(format!(
                "Providers disagree across GeoIP pipelines ({:.0} km spread)",
                c.max_distance_km
            ));
        }
        return Some("Providers disagree across GeoIP pipelines".to_string());
    }
    if c.status == ConsensusStatus::RegionalConflict {
        return Some(format!(
            "Providers agree on {} ({}) but disagree by {:.0} km across regions",
            c.country.as_deref().unwrap_or("country"),
            c.country_code.as_deref().unwrap_or("??"),
            c.max_distance_km
        ));
    }

    let mut parts = Vec::new();
    if let Some(tz) = &c.timezone {
        parts.push(tz.clone());
    }
    if let (Some(lat), Some(lon)) = (c.latitude, c.longitude) {
        parts.push(format!("{lat:.4}, {lon:.4}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

fn render_provider_table(out: &mut String, res: &TargetReport, verbose: bool, use_color: bool) {
    let verdict_anycast = res.deep.as_ref().is_some_and(|d| d.verdict.is_anycast);
    let expected_cc = if verdict_anycast {
        None
    } else {
        res.deep
            .as_ref()
            .and_then(|d| d.verdict.country_code.as_deref())
            .or(res.consensus.country_code.as_deref())
    };
    let verdict_coords = if verdict_anycast {
        None
    } else {
        res.deep
            .as_ref()
            .and_then(|d| Some((d.verdict.latitude?, d.verdict.longitude?)))
    };

    let unresolved_conflict = !verdict_anycast
        && matches!(
            res.consensus.status,
            ConsensusStatus::Conflict | ConsensusStatus::RegionalConflict
        )
        && expected_cc.is_none();

    let any_ok = res.providers.iter().any(|p| p.ok);
    let visible: Vec<&ProviderResult> = res
        .providers
        .iter()
        .filter(|p| verbose || !any_ok || p.ok)
        .collect();
    let hidden_failures: Vec<&ProviderResult> = if !verbose && any_ok {
        res.providers.iter().filter(|p| !p.ok).collect()
    } else {
        Vec::new()
    };

    struct Row {
        id: String,
        pipeline: String,
        country: String,
        country_mismatch: bool,
        city_region: String,
        city_mismatch: bool,
        extra: String,
        latency: String,
        ok: bool,
    }

    let rows: Vec<Row> = visible
        .iter()
        .map(|p| {
            if !p.ok {
                return Row {
                    id: p.id.clone(),
                    pipeline: p.pipeline.label().to_string(),
                    country: "—".to_string(),
                    country_mismatch: false,
                    city_region: p.error.clone().unwrap_or_else(|| "failed".to_string()),
                    city_mismatch: false,
                    extra: "—".to_string(),
                    latency: format!("{} ms", p.latency_ms),
                    ok: false,
                };
            }
            let cc = p.country_code.as_deref().unwrap_or("—");
            let mismatch =
                expected_cc.is_some_and(|exp| cc != "—" && !cc.eq_ignore_ascii_case(exp));
            let country_disp = if mismatch {
                format!("{cc} ⚠")
            } else {
                cc.to_string()
            };

            let city_mismatch = !mismatch
                && expected_cc.is_some_and(|exp| cc.eq_ignore_ascii_case(exp))
                && verdict_coords.is_some_and(|(vlat, vlon)| {
                    if let (Some(plat), Some(plon)) = (p.latitude, p.longitude) {
                        !is_placeholder_centroid(
                            cc,
                            p.city.as_deref(),
                            p.region.as_deref(),
                            plat,
                            plon,
                        ) && haversine_km(plat, plon, vlat, vlon) >= AUTO_VERIFY_KM
                    } else {
                        false
                    }
                });

            let base_city_region = match (p.city.as_deref(), p.region.as_deref()) {
                (Some(c), Some(r)) if !c.eq_ignore_ascii_case(r) => format!("{c}, {r}"),
                (Some(c), _) => c.to_string(),
                (None, Some(r)) => r.to_string(),
                (None, None) => "—".to_string(),
            };
            let city_region = if city_mismatch {
                format!("{base_city_region} ⚠")
            } else {
                base_city_region
            };

            let extra = match (p.asn, p.latitude, p.longitude) {
                (Some(asn), Some(lat), Some(lon)) => format!("AS{asn} ({lat:.2},{lon:.2})"),
                (Some(asn), _, _) => format!("AS{asn}"),
                (None, Some(lat), Some(lon)) => format!("{lat:.2},{lon:.2}"),
                _ => "—".to_string(),
            };
            Row {
                id: p.id.clone(),
                pipeline: p.pipeline.label().to_string(),
                country: country_disp,
                country_mismatch: mismatch,
                city_region,
                city_mismatch,
                extra,
                latency: format!("{} ms", p.latency_ms),
                ok: true,
            }
        })
        .collect();

    let w_id = rows
        .iter()
        .map(|r| UnicodeWidthStr::width(r.id.as_str()))
        .max()
        .unwrap_or(8)
        .max(8);
    let w_pipe = rows
        .iter()
        .map(|r| UnicodeWidthStr::width(r.pipeline.as_str()))
        .max()
        .unwrap_or(8)
        .max(8);
    let w_cc = rows
        .iter()
        .map(|r| UnicodeWidthStr::width(r.country.as_str()))
        .max()
        .unwrap_or(7)
        .max(7);
    let w_city = rows
        .iter()
        .map(|r| UnicodeWidthStr::width(r.city_region.as_str()))
        .max()
        .unwrap_or(13)
        .max(13);
    let w_extra = if verbose {
        rows.iter()
            .map(|r| UnicodeWidthStr::width(r.extra.as_str()))
            .max()
            .unwrap_or(9)
            .max(9)
    } else {
        0
    };
    let w_lat = rows
        .iter()
        .map(|r| UnicodeWidthStr::width(r.latency.as_str()))
        .max()
        .unwrap_or(7)
        .max(7);

    let header = if verbose {
        format!(
            "  {:<w_id$}  {:<w_pipe$}  {:<w_cc$}  {:<w_city$}  {:<w_extra$}  {:>w_lat$}",
            "PROVIDER", "PIPELINE", "COUNTRY", "CITY / REGION", "ASN / COORDS", "LATENCY"
        )
    } else {
        format!(
            "  {:<w_id$}  {:<w_pipe$}  {:<w_cc$}  {:<w_city$}  {:>w_lat$}",
            "PROVIDER", "PIPELINE", "COUNTRY", "CITY / REGION", "LATENCY"
        )
    };
    if use_color {
        let _ = writeln!(out, "{}", header.dimmed());
    } else {
        let _ = writeln!(out, "{header}");
    }

    for r in &rows {
        let id_col = pad_right(&r.id, w_id);
        let pipe_col = pad_right(&r.pipeline, w_pipe);
        let cc_col = pad_right(&r.country, w_cc);
        let city_col = pad_right(&r.city_region, w_city);
        let lat_col = format!("{:>w_lat$}", r.latency);

        if !r.ok {
            let line = if verbose {
                let extra_col = pad_right(&r.extra, w_extra);
                format!("  {id_col}  {pipe_col}  {cc_col}  {city_col}  {extra_col}  {lat_col}")
            } else {
                format!("  {id_col}  {pipe_col}  {cc_col}  {city_col}  {lat_col}")
            };
            if use_color {
                let _ = writeln!(out, "{}", line.dimmed());
            } else {
                let _ = writeln!(out, "{line}");
            }
            continue;
        }

        let cc_styled = if use_color {
            if r.country_mismatch {
                cc_col.yellow().bold().to_string()
            } else if unresolved_conflict || verdict_anycast {
                cc_col.cyan().to_string()
            } else {
                cc_col.green().to_string()
            }
        } else {
            cc_col
        };
        let city_styled = if use_color && r.city_mismatch {
            city_col.yellow().bold().to_string()
        } else {
            city_col
        };
        let pipe_styled = if use_color {
            pipe_col.dimmed().to_string()
        } else {
            pipe_col
        };
        let lat_styled = if use_color {
            lat_col.dimmed().to_string()
        } else {
            lat_col
        };

        if verbose {
            let extra_col = pad_right(&r.extra, w_extra);
            let extra_styled = if use_color {
                extra_col.dimmed().to_string()
            } else {
                extra_col
            };
            let _ = writeln!(
                out,
                "  {id_col}  {pipe_styled}  {cc_styled}  {city_styled}  {extra_styled}  {lat_styled}"
            );
        } else {
            let _ = writeln!(
                out,
                "  {id_col}  {pipe_styled}  {cc_styled}  {city_styled}  {lat_styled}"
            );
        }
    }

    if !hidden_failures.is_empty() {
        let names = hidden_failures
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let msg = format!(
            "  Note: {} provider(s) unavailable ({names}); run with -v for details.",
            hidden_failures.len()
        );
        if use_color {
            let _ = writeln!(out, "\n{}", msg.dimmed());
        } else {
            let _ = writeln!(out, "\n{msg}");
        }
    }
}

fn pad_right(s: &str, width: usize) -> String {
    let display_w = UnicodeWidthStr::width(s);
    if display_w >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - display_w))
    }
}

fn render_deep_section(
    out: &mut String,
    deep: &DeepInfo,
    fallback_rdns: Option<&str>,
    verbose: bool,
    use_color: bool,
) {
    let rule = if deep.auto_triggered {
        "── Verification (Auto) ───────────────────────────────────────────────────"
    } else {
        "── Deep Verification ─────────────────────────────────────────────────────"
    };
    if use_color {
        let _ = writeln!(out, "{}", rule.bold().cyan());
    } else {
        let _ = writeln!(out, "{rule}");
    }

    // 1. Active Latency table (Globalping / Check-Host.cc)
    let active_replied = deep
        .active_probe
        .as_ref()
        .is_some_and(|a| a.protocol_used.is_some());
    if let Some(act) = &deep.active_probe {
        out.push('\n');
        let source_label = match act.source.as_str() {
            "check-host.cc" => "Check-Host.cc",
            "globalping+check-host.cc" => "Globalping + Check-Host.cc",
            _ => "Globalping",
        };
        let proto_suffix = act
            .protocol_used
            .map(|p| format!(" · {}", p.label()))
            .unwrap_or_default();
        write_subhead(
            out,
            &format!("Active Latency ({source_label}{proto_suffix})"),
            use_color,
        );
        if act.probes.is_empty() {
            if let Some(err) = &act.error {
                write_kv(out, "Status", err, use_color);
            }
        } else {
            let shown = if verbose {
                act.probes.iter().collect::<Vec<_>>()
            } else {
                select_display_probes(&act.probes)
            };

            struct ProbeRow {
                loc: String,
                asn: String,
                rtt: String,
                radius: String,
            }

            let mut rows = Vec::with_capacity(shown.len());
            for p in &shown {
                let loc = match (&p.city, &p.state) {
                    (Some(c), Some(st)) if p.country_code == "US" => format!("{c}, {st}"),
                    (Some(c), _) => format!("{c}, {}", p.country_code),
                    (None, _) => p.country_code.clone(),
                };
                let asn = p
                    .asn
                    .map(|a| format!("AS{a}"))
                    .unwrap_or_else(|| "—".to_string());
                let (rtt, radius) = match (p.min_rtt_ms, p.max_physical_km) {
                    (Some(r), Some(km)) => (format!("{r:.2} ms"), format!("<= {km:.0} km")),
                    _ => (format!("{:.0}% loss", p.packet_loss_pct), "—".to_string()),
                };
                rows.push(ProbeRow {
                    loc,
                    asn,
                    rtt,
                    radius,
                });
            }

            let w_loc = rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.loc.as_str()))
                .max()
                .unwrap_or(5)
                .max(16);
            let w_asn = rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.asn.as_str()))
                .max()
                .unwrap_or(3)
                .max(8);
            let w_rtt = rows
                .iter()
                .map(|r| UnicodeWidthStr::width(r.rtt.as_str()))
                .max()
                .unwrap_or(3)
                .max(9);

            let hdr = format!(
                "    {:<w_loc$}  {:<w_asn$}  {:>w_rtt$}  MAX RADIUS",
                "PROBE", "ASN", "RTT"
            );
            if use_color {
                let _ = writeln!(out, "{}", hdr.dimmed());
            } else {
                let _ = writeln!(out, "{hdr}");
            }

            for r in &rows {
                let loc_col = pad_right(&r.loc, w_loc);
                let asn_col = pad_right(&r.asn, w_asn);
                let rtt_col = format!("{:>w_rtt$}", r.rtt);
                if use_color {
                    let _ = writeln!(
                        out,
                        "    {loc_col}  {}  {rtt_col}  {}",
                        asn_col.dimmed(),
                        r.radius.dimmed()
                    );
                } else {
                    let _ = writeln!(out, "    {loc_col}  {asn_col}  {rtt_col}  {}", r.radius);
                }
            }

            let hidden = act.probes.len().saturating_sub(shown.len());
            if hidden > 0 {
                let note = format!(
                    "    ... and {hidden} more worldwide node(s) (run with -v for full list)"
                );
                if use_color {
                    let _ = writeln!(out, "{}", note.dimmed());
                } else {
                    let _ = writeln!(out, "{note}");
                }
            }
            if let Some(err) = &act.error {
                write_kv(out, "Status", err, use_color);
            }
        }
    }

    // 2. Compact Routing & Passive Signals
    let mut passive_rows: Vec<(&'static str, String)> = Vec::new();

    if let Some(err) = &deep.bgp.error {
        if verbose || !active_replied {
            passive_rows.push(("BGP", err.clone()));
        }
    } else {
        let prefix = deep.bgp.prefix.as_deref().unwrap_or("unknown");
        let asns = if deep.bgp.origin_asns.is_empty() {
            "unannounced".to_string()
        } else {
            deep.bgp
                .origin_asns
                .iter()
                .map(|a| format!("AS{a}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let holder_part = if verbose {
            deep.bgp
                .origin_holder
                .as_deref()
                .map(|h| format!(" ({h})"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let churn_part = match deep.bgp.asn_churn_12m {
            Some(c) if c >= 2 => format!(" ({c} ASNs in 12m — active leasing)"),
            Some(c) if verbose => format!(" ({c} ASN in 12m — stable)"),
            _ => String::new(),
        };
        passive_rows.push((
            "BGP Prefix",
            format!("{prefix} · {asns}{holder_part}{churn_part}"),
        ));

        if let Some(ingress) = summarize_bgp_ingress(&deep.bgp) {
            passive_rows.push(("BGP Ingress", ingress));
        } else if verbose {
            passive_rows.push((
                "BGP Ingress",
                "none decoded from BGP communities".to_string(),
            ));
        }

        if verbose {
            for (i, sig) in deep.bgp.geo_signals.iter().enumerate() {
                let label = if i == 0 { "Communities" } else { "" };
                passive_rows.push((
                    label,
                    format!("{} {} -> {}", sig.carrier, sig.token, sig.description),
                ));
            }
        }
    }

    if let Some(im) = &deep.ipmap
        && (im.anycast == Some(true) || im.min_rtt_ms.is_some() || im.country_code.is_some())
    {
        let best_place = im.country_code.as_ref().map(|cc| {
            let place = match (&im.city, &im.country) {
                (Some(c), Some(cn)) => format!("{c}, {cn} ({cc})"),
                (None, Some(cn)) => format!("{cn} ({cc})"),
                _ => cc.clone(),
            };
            let rtt_part = match (im.min_rtt_ms, im.max_distance_km) {
                (Some(r), Some(km)) => format!(" · {r:.2} ms (<= {km:.0} km)"),
                (Some(r), None) => format!(" · {r:.2} ms"),
                _ => String::new(),
            };
            format!("{place}{rtt_part}")
        });
        let val = if im.anycast == Some(true) {
            let base = im
                .num_clusters
                .map(|n| format!("Anycast ({n} disjoint latency clusters)"))
                .unwrap_or_else(|| "Anycast".to_string());
            if verbose && let Some(best) = best_place {
                format!("{base} · best: {best}")
            } else {
                base
            }
        } else if let Some(best) = best_place {
            best
        } else {
            "available".to_string()
        };
        passive_rows.push(("RIPE IPmap", val));
    }

    let mut local_parts = Vec::new();
    match (
        deep.network.tcp_rtt_ms,
        deep.network.tcp_probe_port,
        deep.network.tcp_probe_kind,
    ) {
        (Some(ms), Some(port), Some(TcpProbeKind::Reset)) => {
            local_parts.push(format!("{ms} ms (TCP:{port} RST)"));
        }
        (Some(ms), Some(port), _) => {
            local_parts.push(format!("{ms} ms (TCP:{port})"));
        }
        _ if verbose => {
            local_parts.push(
                deep.network
                    .tcp_probe_note
                    .clone()
                    .unwrap_or_else(|| "unreachable".to_string()),
            );
        }
        _ => {}
    }
    match (&deep.network.rdns, fallback_rdns) {
        (Some(ptr), _) => match &deep.network.ptr_geo_hint {
            Some(hint) => local_parts.push(format!("rDNS: {ptr} [{hint}]")),
            None => local_parts.push(format!("rDNS: {ptr}")),
        },
        (None, Some(fb)) => local_parts.push(format!("rDNS: {fb}")),
        (None, None) if verbose => local_parts.push("rDNS: none".to_string()),
        (None, None) => {}
    }
    if !local_parts.is_empty() {
        passive_rows.push(("Local Probe", local_parts.join(" · ")));
    }

    if !passive_rows.is_empty() {
        out.push('\n');
        write_subhead(out, "Routing & Passive Signals", use_color);
        for (k, v) in &passive_rows {
            write_kv(out, k, v, use_color);
        }
    }

    // 3. Verdict (bold headline + second-tier dimmed explanation)
    out.push('\n');
    write_subhead(out, "Verdict", use_color);
    let icon = if deep.verdict.is_anycast {
        "◈"
    } else {
        match deep.verdict.confidence {
            VerdictConfidence::High => "✓",
            VerdictConfidence::Medium => "◐",
            VerdictConfidence::Inconclusive => "?",
        }
    };
    let headline = format!("    {icon} {}", deep.verdict.summary);
    if use_color {
        if deep.verdict.is_anycast {
            let _ = writeln!(out, "{}", headline.cyan().bold());
        } else {
            match deep.verdict.confidence {
                VerdictConfidence::High => {
                    let _ = writeln!(out, "{}", headline.green().bold());
                }
                VerdictConfidence::Medium => {
                    let _ = writeln!(out, "{}", headline.cyan().bold());
                }
                VerdictConfidence::Inconclusive => {
                    let _ = writeln!(out, "{}", headline.yellow().bold());
                }
            }
        }
    } else {
        let _ = writeln!(out, "{headline}");
    }
    if let Some(warn) = &deep.verdict.warning {
        let wline = format!("      ⚠ {warn}");
        if use_color {
            let _ = writeln!(out, "{}", wline.yellow().bold());
        } else {
            let _ = writeln!(out, "{wline}");
        }
    }
    for line in wrap_text(&deep.verdict.explanation, 72) {
        let formatted = format!("      {line}");
        if use_color {
            let _ = writeln!(out, "{}", formatted.dimmed());
        } else {
            let _ = writeln!(out, "{formatted}");
        }
    }
}

fn summarize_bgp_ingress(bgp: &BgpInfo) -> Option<String> {
    struct Entry {
        score: usize,
        country: String,
        cities: Vec<String>,
    }

    let mut by_cc: BTreeMap<String, Entry> = BTreeMap::new();
    let mut carriers: Vec<String> = Vec::new();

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

        if !sig.carrier.starts_with("ISO") {
            let clean = match sig.carrier.as_str() {
                "NTT AS2914" => "NTT",
                "Cogent AS174" => "Cogent",
                other => other,
            };
            if !carriers.iter().any(|c| c == clean) {
                carriers.push(clean.to_string());
            }
        }

        let entry = by_cc.entry(cc.clone()).or_insert_with(|| Entry {
            score: 0,
            country: sig.country.clone().unwrap_or_else(|| cc.clone()),
            cities: Vec::new(),
        });
        entry.score += weight;
        if let Some(ct) = &sig.city
            && !entry.cities.iter().any(|x| x.eq_ignore_ascii_case(ct))
        {
            entry.cities.push(ct.clone());
        }
    }

    if by_cc.is_empty() {
        return None;
    }

    let mut ranked: Vec<(String, Entry)> = by_cc.into_iter().collect();
    ranked.sort_by(|a, b| b.1.score.cmp(&a.1.score).then_with(|| a.0.cmp(&b.0)));

    if ranked.len() >= 3 {
        let ccs: Vec<&str> = ranked.iter().map(|(cc, _)| cc.as_str()).collect();
        return Some(format!("Multi-region ({})", ccs.join(", ")));
    }

    let places: Vec<String> = ranked
        .iter()
        .take(2)
        .map(|(cc, e)| match e.cities.first() {
            Some(c) => format!("{c}, {cc}"),
            None => format!("{} ({cc})", e.country),
        })
        .collect();

    let carrier_note = if carriers.is_empty() {
        String::new()
    } else {
        format!(" (via {})", carriers.join(", "))
    };
    Some(format!("{}{carrier_note}", places.join(" / ")))
}

fn write_subhead(out: &mut String, title: &str, use_color: bool) {
    if use_color {
        let _ = writeln!(out, "  {}", title.bold());
    } else {
        let _ = writeln!(out, "  {title}");
    }
}

fn write_kv(out: &mut String, key: &str, val: &str, use_color: bool) {
    if use_color {
        let _ = writeln!(out, "    {:<12} {}", key.dimmed(), val);
    } else {
        let _ = writeln!(out, "    {:<12} {}", key, val);
    }
}

fn wrap_text(text: &str, max_width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= max_width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn select_display_probes(
    probes: &[crate::model::VantageMeasurement],
) -> Vec<&crate::model::VantageMeasurement> {
    const CAP: usize = 8;
    if probes.len() <= CAP {
        return probes.iter().collect();
    }

    let mut chosen_idx: Vec<usize> = Vec::with_capacity(CAP);
    let mut seen_loc: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();

    // 1. Top 4 fastest distinct (country_code, city) probes overall.
    for (idx, p) in probes.iter().enumerate() {
        let key = (p.country_code.as_str(), p.city.as_deref().unwrap_or(""));
        if p.min_rtt_ms.is_some() && seen_loc.insert(key) {
            chosen_idx.push(idx);
            if chosen_idx.len() >= 4 {
                break;
            }
        }
    }

    // 2. Ensure at least one fastest probe nearest each candidate cluster is shown.
    let mut seen_clusters: std::collections::HashSet<usize> = chosen_idx
        .iter()
        .filter_map(|&i| probes[i].target_cluster_id)
        .collect();
    for (idx, p) in probes.iter().enumerate() {
        if chosen_idx.len() >= CAP {
            break;
        }
        if let Some(cid) = p.target_cluster_id
            && seen_clusters.insert(cid)
            && !chosen_idx.contains(&idx)
        {
            chosen_idx.push(idx);
            seen_loc.insert((p.country_code.as_str(), p.city.as_deref().unwrap_or("")));
        }
    }

    // 3. Fill remaining slots up to CAP with distinct locations, then any remaining nodes.
    for (idx, p) in probes.iter().enumerate() {
        if chosen_idx.len() >= CAP {
            break;
        }
        if !chosen_idx.contains(&idx) {
            let key = (p.country_code.as_str(), p.city.as_deref().unwrap_or(""));
            if seen_loc.insert(key) {
                chosen_idx.push(idx);
            }
        }
    }
    for idx in 0..probes.len() {
        if chosen_idx.len() >= CAP {
            break;
        }
        if !chosen_idx.contains(&idx) {
            chosen_idx.push(idx);
        }
    }

    chosen_idx.sort_unstable();
    chosen_idx.into_iter().map(|i| &probes[i]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_right_accounts_for_wide_cjk_characters() {
        // "东京, 东京都" has 5 CJK chars (width 10) + ", " (width 2) = 12 display columns.
        let padded = pad_right("东京, 东京都", 16);
        assert_eq!(UnicodeWidthStr::width(padded.as_str()), 16);
        assert!(padded.ends_with("    "));
        assert!(!padded.ends_with("     "));

        // "北京" has 2 CJK chars = 4 display columns.
        let padded_bj = pad_right("北京", 10);
        assert_eq!(UnicodeWidthStr::width(padded_bj.as_str()), 10);
        assert_eq!(padded_bj, "北京      ");
    }
}
