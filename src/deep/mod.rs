use std::cmp::Ordering;
use std::net::IpAddr;
use std::path::PathBuf;

use reqwest::Client;

use crate::model::{ActiveProbeSummary, Consensus, DeepInfo, ProbeProtocol, VantageMeasurement};

pub mod adjudicate;
pub mod bgp;
pub mod checkhost;
pub mod communities;
pub mod globalping;
pub mod ipmap;
pub mod probe;

#[derive(Debug, Clone)]
pub struct DeepEndpoints {
    pub ripestat_base: String,
    pub ipmap_base: String,
    pub globalping_base: String,
    pub checkhost_base: String,
    pub probe_cache_path: Option<PathBuf>,
    pub globalping_poll_ms: u64,
    pub globalping_stage_timeout_ms: u64,
    pub checkhost_poll_ms: u64,
    pub checkhost_stage_timeout_ms: u64,
}

impl Default for DeepEndpoints {
    fn default() -> Self {
        Self {
            ripestat_base: "https://stat.ripe.net".to_string(),
            ipmap_base: "https://ipmap-api.ripe.net".to_string(),
            globalping_base: "https://api.globalping.io".to_string(),
            checkhost_base: "https://api.check-host.cc".to_string(),
            probe_cache_path: globalping::default_probe_cache_path(),
            globalping_poll_ms: 550,
            globalping_stage_timeout_ms: 7000,
            checkhost_poll_ms: 500,
            checkhost_stage_timeout_ms: 4000,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_deep_verification(
    client: &Client,
    ip: IpAddr,
    consensus: &Consensus,
    timeout_ms: u64,
    endpoints: &DeepEndpoints,
    run_globalping: bool,
    auto_triggered: bool,
    is_proxied: bool,
) -> DeepInfo {
    let (bgp_res, ipmap_res, net_res) = tokio::join!(
        bgp::fetch_bgp_info(client, &endpoints.ripestat_base, ip),
        ipmap::fetch_ipmap_info(client, &endpoints.ipmap_base, ip),
        probe::probe_network(ip, timeout_ms, is_proxied),
    );

    let ipmap_proves_anycast =
        ipmap_res.anycast == Some(true) && ipmap_res.num_clusters.unwrap_or(0) >= 3;

    let mut active_probe: Option<ActiveProbeSummary> =
        if run_globalping && !ipmap_proves_anycast && !consensus.clusters.is_empty() {
            let target_asn = bgp_res.origin_asns.first().copied().or(consensus.asn);
            Some(
                globalping::run_globalping_adjudication(
                    client,
                    &endpoints.globalping_base,
                    ip,
                    &consensus.clusters,
                    target_asn,
                    &net_res.open_tcp_ports,
                    is_proxied,
                    endpoints.probe_cache_path.as_deref(),
                    endpoints.globalping_poll_ms,
                    endpoints.globalping_stage_timeout_ms,
                )
                .await,
            )
        } else {
            None
        };

    // Trigger A: Keyless Check-Host.cc fallback when Globalping fails or drops a TCP-reachable IP.
    if let Some(gp) = &mut active_probe
        && gp.protocol_used.is_none()
        && should_fallback_to_checkhost(gp, &net_res.open_tcp_ports)
    {
        let protocols = choose_checkhost_ladder(gp, &net_res.open_tcp_ports, is_proxied);
        let ch = checkhost::run_checkhost_adjudication(
            client,
            &endpoints.checkhost_base,
            ip,
            &consensus.clusters,
            &protocols,
            endpoints.checkhost_poll_ms,
            endpoints.checkhost_stage_timeout_ms,
        )
        .await;

        if ch.protocol_used.is_some() {
            active_probe = Some(ch);
        } else if let Some(ch_err) = ch.error {
            let prev = gp.error.take().unwrap_or_default();
            if prev.is_empty() {
                gp.error = Some(format!("Check-Host.cc fallback failed ({ch_err})"));
            } else {
                gp.error = Some(format!("{prev}; Check-Host.cc fallback failed ({ch_err})"));
            }
        }
    }

    let mut verdict = adjudicate::adjudicate(
        consensus,
        active_probe.as_ref(),
        Some(&ipmap_res),
        &bgp_res,
        &net_res,
    );

    // Trigger B: One worldwide Check-Host.cc sweep to pinpoint third-location anomalies.
    if let Some(gp) = &active_probe
        && let Some(proto) = gp.protocol_used
        && verdict.warning.is_some()
        && !verdict.is_anycast
        && gp.source == "globalping"
    {
        let ch = checkhost::run_checkhost_adjudication(
            client,
            &endpoints.checkhost_base,
            ip,
            &consensus.clusters,
            &[proto],
            endpoints.checkhost_poll_ms,
            endpoints.checkhost_stage_timeout_ms,
        )
        .await;

        if ch.protocol_used.is_some() {
            let merged_probes = merge_probe_measurements(&gp.probes, &ch.probes);
            let min_pairs = if merged_probes.len() >= 10 { 2 } else { 1 };
            let anycast_detected =
                globalping::detect_pairwise_anycast_min_pairs(&merged_probes, min_pairs);
            active_probe = Some(ActiveProbeSummary {
                source: "globalping+check-host.cc".to_string(),
                protocol_used: Some(proto),
                protocols_tried: gp.protocols_tried.clone(),
                probes: merged_probes,
                anycast_detected,
                third_location_warning: None,
                error: None,
            });
            verdict = adjudicate::adjudicate(
                consensus,
                active_probe.as_ref(),
                Some(&ipmap_res),
                &bgp_res,
                &net_res,
            );
        }
    }

    if let (Some(act), Some(warn)) = (&mut active_probe, &verdict.warning) {
        act.third_location_warning = Some(warn.clone());
    }

    DeepInfo {
        auto_triggered,
        bgp: bgp_res,
        ipmap: Some(ipmap_res),
        active_probe,
        network: net_res,
        verdict,
    }
}

fn should_fallback_to_checkhost(gp: &ActiveProbeSummary, open_tcp_ports: &[u16]) -> bool {
    let tcp_reachable = open_tcp_ports.contains(&443) || open_tcp_ports.contains(&80);
    let dropped_only = gp
        .error
        .as_deref()
        .is_some_and(|e| e.starts_with("target dropped"));
    !dropped_only || tcp_reachable
}

fn choose_checkhost_ladder(
    gp: &ActiveProbeSummary,
    open_tcp_ports: &[u16],
    is_proxied: bool,
) -> Vec<ProbeProtocol> {
    let dropped_icmp = gp
        .error
        .as_deref()
        .is_some_and(|e| e.starts_with("target dropped"))
        && gp.protocols_tried.contains(&ProbeProtocol::Icmp);
    if dropped_icmp && !is_proxied {
        if open_tcp_ports.contains(&443) && open_tcp_ports.contains(&80) {
            return vec![
                ProbeProtocol::Tcp443,
                ProbeProtocol::Tcp80,
                ProbeProtocol::Icmp,
            ];
        } else if open_tcp_ports.contains(&443) {
            return vec![
                ProbeProtocol::Tcp443,
                ProbeProtocol::Icmp,
                ProbeProtocol::Tcp80,
            ];
        } else if open_tcp_ports.contains(&80) {
            return vec![
                ProbeProtocol::Tcp80,
                ProbeProtocol::Icmp,
                ProbeProtocol::Tcp443,
            ];
        }
    }
    globalping::choose_protocol_ladder(open_tcp_ports, is_proxied).to_vec()
}

fn merge_probe_measurements(
    primary: &[VantageMeasurement],
    worldwide: &[VantageMeasurement],
) -> Vec<VantageMeasurement> {
    let mut merged = Vec::with_capacity(primary.len() + worldwide.len());
    merged.extend(primary.iter().cloned());
    merged.extend(worldwide.iter().cloned());
    merged.sort_by(|a, b| match (a.min_rtt_ms, b.min_rtt_ms) {
        (Some(ra), Some(rb)) => ra
            .total_cmp(&rb)
            .then_with(|| a.country_code.cmp(&b.country_code))
            .then_with(|| a.city.cmp(&b.city)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a
            .country_code
            .cmp(&b.country_code)
            .then_with(|| a.city.cmp(&b.city)),
    });
    merged
}
