use std::fmt::Write as _;

use owo_colors::OwoColorize;
use unicode_width::UnicodeWidthStr;

use crate::model::{
    ConsensusStatus, DeepInfo, GeofeedScope, IplocReport, ProviderResult, TargetReport,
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

    // Conflict callout banner
    if res.consensus.status == ConsensusStatus::Conflict {
        out.push('\n');
        let title = "  ! Location conflict detected:";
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
                "    Tip: Run `iploc --deep {}` to verify via BGP, RDAP, and geofeeds.",
                res.ip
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

    // Deep verification section
    if let Some(deep) = &res.deep {
        out.push('\n');
        render_deep_section(out, deep, res.hostname.as_deref(), use_color);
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
            let top = c
                .country_votes
                .first()
                .map(|v| v.count)
                .unwrap_or(c.responded);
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
        ConsensusStatus::Conflict => {
            let summary = c
                .country_votes
                .iter()
                .map(|v| format!("{} ({} · {})", v.country, v.country_code, v.count))
                .collect::<Vec<_>>()
                .join(" vs ");
            let badge = "▲ SPLIT".to_string();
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
        return Some("Providers disagree across GeoIP pipelines".to_string());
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
    let expected_cc = res
        .deep
        .as_ref()
        .and_then(|d| d.verdict.country_code.as_deref())
        .or(res.consensus.country_code.as_deref());
    let unresolved_conflict =
        res.consensus.status == ConsensusStatus::Conflict && expected_cc.is_none();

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
            let city_region = match (p.city.as_deref(), p.region.as_deref()) {
                (Some(c), Some(r)) if !c.eq_ignore_ascii_case(r) => format!("{c}, {r}"),
                (Some(c), _) => c.to_string(),
                (None, Some(r)) => r.to_string(),
                (None, None) => "—".to_string(),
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
            } else if unresolved_conflict {
                cc_col.yellow().to_string()
            } else {
                cc_col.green().to_string()
            }
        } else {
            cc_col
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
                "  {id_col}  {pipe_styled}  {cc_styled}  {city_col}  {extra_styled}  {lat_styled}"
            );
        } else {
            let _ = writeln!(
                out,
                "  {id_col}  {pipe_styled}  {cc_styled}  {city_col}  {lat_styled}"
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
    use_color: bool,
) {
    let rule = "── Deep Verification ─────────────────────────────────────────────────────";
    if use_color {
        let _ = writeln!(out, "{}", rule.bold().cyan());
    } else {
        let _ = writeln!(out, "{rule}");
    }

    // RDAP
    out.push('\n');
    write_subhead(out, "RDAP Ownership", use_color);
    if let Some(err) = &deep.rdap.error {
        write_kv(out, "Status", err, use_color);
    } else {
        if let Some(alloc) = &deep.rdap.allocation {
            let mut parts = Vec::new();
            if let Some(c) = &alloc.cidr {
                parts.push(c.clone());
            }
            if let Some(org) = &alloc.registrant {
                let reg = match &alloc.registrant_country {
                    Some(cc) => format!("{org} ({cc})"),
                    None => org.clone(),
                };
                parts.push(reg);
            } else if let Some(name) = &alloc.name {
                parts.push(name.clone());
            }
            if let Some(dt) = &alloc.last_changed {
                parts.push(format!("Updated {}", dt.split('T').next().unwrap_or(dt)));
            }
            write_kv(out, "Allocation", &parts.join(" · "), use_color);
        }
        if let Some(parent) = &deep.rdap.parent {
            let mut parts = Vec::new();
            if let Some(c) = &parent.cidr {
                parts.push(c.clone());
            }
            if let Some(org) = &parent.registrant {
                let reg = match &parent.registrant_country {
                    Some(cc) => format!("{org} ({cc})"),
                    None => org.clone(),
                };
                parts.push(reg);
            } else if let Some(name) = &parent.name {
                parts.push(name.clone());
            }
            write_kv(out, "Parent", &parts.join(" · "), use_color);
        }
    }

    // Geofeed
    out.push('\n');
    write_subhead(out, "RFC 8805 Geofeed", use_color);
    match &deep.geofeed {
        None => {
            write_kv(
                out,
                "Status",
                "none published in RDAP allocation or parent",
                use_color,
            );
        }
        Some(gf) => {
            let scope_label = match gf.scope {
                GeofeedScope::Direct => "Direct",
                GeofeedScope::Inherited => "Inherited",
            };
            if gf.scope == GeofeedScope::Inherited {
                write_kv(out, "Direct", "none published on allocation", use_color);
            }
            write_kv(out, scope_label, &gf.url, use_color);
            if let Some(err) = &gf.error {
                write_kv(out, "Entry", &format!("unavailable ({err})"), use_color);
            } else if let Some(prefix) = &gf.matched_prefix {
                let fields = [
                    gf.country_code.as_deref().unwrap_or(""),
                    gf.region.as_deref().unwrap_or(""),
                    gf.city.as_deref().unwrap_or(""),
                    gf.postal.as_deref().unwrap_or(""),
                ]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
                let suffix = if deep.verdict.geofeed_mismatch {
                    "  ⚠ Mismatches BGP"
                } else {
                    ""
                };
                let val = format!("{prefix} -> {fields}{suffix}");
                if use_color && deep.verdict.geofeed_mismatch {
                    let _ = writeln!(out, "    {:<12} {}", "Entry".dimmed(), val.yellow());
                } else {
                    write_kv(out, "Entry", &val, use_color);
                }
            } else {
                write_kv(out, "Entry", "no matching CIDR row in geofeed", use_color);
            }
        }
    }

    // BGP
    out.push('\n');
    write_subhead(out, "BGP Routing (RIPEstat)", use_color);
    if let Some(err) = &deep.bgp.error {
        write_kv(out, "Status", err, use_color);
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
        let holder = deep
            .bgp
            .origin_holder
            .as_deref()
            .map(|h| format!(" ({h})"))
            .unwrap_or_default();
        write_kv(
            out,
            "Prefix",
            &format!("{prefix} · Origin {asns}{holder}"),
            use_color,
        );

        if let Some(churn) = deep.bgp.asn_churn_12m {
            let msg = if churn >= 2 {
                format!("{churn} origin ASNs in last 12 months (active IP leasing/reassignment)")
            } else {
                format!("{churn} origin ASN in last 12 months (stable)")
            };
            write_kv(out, "Churn", &msg, use_color);
        }

        if deep.bgp.geo_signals.is_empty() {
            write_kv(
                out,
                "Geo Signals",
                "none decoded from BGP communities",
                use_color,
            );
        } else {
            for (i, sig) in deep.bgp.geo_signals.iter().enumerate() {
                let label = if i == 0 { "Geo Signals" } else { "" };
                let line = format!("{} {} -> {}", sig.carrier, sig.token, sig.description);
                write_kv(out, label, &line, use_color);
            }
        }
    }

    // Network signals
    out.push('\n');
    write_subhead(out, "Network Signals", use_color);
    let rdns_disp = match (&deep.network.rdns, fallback_rdns) {
        (Some(ptr), _) => ptr.clone(),
        (None, Some(fb)) => format!("{fb} (from GeoIP; local PTR unavailable)"),
        (None, None) => "none".to_string(),
    };
    write_kv(out, "rDNS (PTR)", &rdns_disp, use_color);
    let rtt_str = match (deep.network.tcp_rtt_ms, deep.network.tcp_probe_port) {
        (Some(ms), Some(port)) => format!("{ms} ms (TCP:{port})"),
        _ => deep
            .network
            .tcp_probe_note
            .clone()
            .unwrap_or_else(|| "unreachable".to_string()),
    };
    write_kv(out, "Local RTT", &rtt_str, use_color);

    // Verdict
    out.push('\n');
    write_subhead(out, "Verdict", use_color);
    let icon = match deep.verdict.confidence {
        VerdictConfidence::High => "✓",
        VerdictConfidence::Medium => "◐",
        VerdictConfidence::Inconclusive => "?",
    };
    let headline = format!("    {icon} {}", deep.verdict.summary);
    if use_color {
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
    } else {
        let _ = writeln!(out, "{headline}");
    }
    for line in wrap_text(&deep.verdict.explanation, 72) {
        let _ = writeln!(out, "      {line}");
    }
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
