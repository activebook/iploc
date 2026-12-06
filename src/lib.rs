use std::collections::HashSet;
use std::io::{self, Read};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures::future::join_all;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{CLOUDFLARE, LookupIpStrategy, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use tokio::sync::Semaphore;

use crate::classify::classify_ip;
use crate::cli::{Cli, IpFamilyFilter, TargetInput, parse_target_token};
use crate::consensus::{compute_consensus, should_auto_verify, should_deep_probe_globalping};
use crate::deep::{DeepEndpoints, run_deep_verification};
use crate::discovery::discover_exit_ips;
use crate::error::IplocError;
use crate::http::{
    BindFamily, ProxyMode, active_proxy_display, build_http_client, validate_proxy_url,
};
use crate::model::{
    Consensus, ConsensusStatus, IplocReport, RiskFlags, TargetReport, TargetSource,
};
use crate::providers::{GeoProvider, lookup_all, resolve_provider_selection};

pub mod classify;
pub mod cli;
pub mod consensus;
pub mod countries;
pub mod deep;
pub mod discovery;
pub mod error;
pub mod geo;
pub mod http;
pub mod model;
pub mod providers;
pub mod render;

const MAX_CONCURRENT_TARGETS: usize = 4;

#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub ip: IpAddr,
    pub source: TargetSource,
    pub resolved_from: Option<String>,
}

pub fn format_provider_list() -> String {
    let providers = providers::all_providers();
    let mut out = String::from("Supported GeoIP providers:\n\n");
    for p in &providers {
        let tier = if p.is_default() {
            "default"
        } else if p.is_keyed() {
            if p.is_auto_enabled() {
                "keyed:on"
            } else {
                "keyed"
            }
        } else {
            "extra"
        };
        out.push_str(&format!(
            "  {:<14} [{:<8}] {:<15} {}\n",
            p.id(),
            tier,
            p.pipeline().label(),
            p.description()
        ));
    }
    out.push_str("\nUsage: iploc --providers ip-api,ipinfo   or   iploc --providers all\n");
    out
}

pub fn build_proxy_mode(cli: &Cli) -> Result<ProxyMode, IplocError> {
    if cli.no_proxy {
        Ok(ProxyMode::None)
    } else if let Some(raw) = &cli.proxy {
        validate_proxy_url(raw)?;
        Ok(ProxyMode::Explicit(raw.clone()))
    } else {
        Ok(ProxyMode::SystemEnv)
    }
}

pub async fn run_iploc<F>(cli: &Cli, on_status: F) -> Result<(IplocReport, bool), IplocError>
where
    F: Fn(&str),
{
    let provider_timeout_ms = cli.provider_timeout_ms()?;
    let deep_timeout_ms = cli.deep_timeout_ms()?;
    let proxy_mode = build_proxy_mode(cli)?;
    let family = cli.family_filter();
    let proxy_display = active_proxy_display(&proxy_mode);
    let is_proxied = proxy_display.is_some();

    // Validate provider selection before doing any network work.
    let selected_providers: Arc<Vec<Box<dyn GeoProvider>>> =
        Arc::new(resolve_provider_selection(cli.providers.as_deref())?);

    let (targets, notes) =
        resolve_targets(cli, family, provider_timeout_ms, &proxy_mode, &on_status).await?;

    if cli.ip_only {
        let results = targets
            .into_iter()
            .map(|t| TargetReport {
                ip: t.ip,
                version: ip_version(t.ip),
                source: t.source,
                resolved_from: t.resolved_from,
                hostname: None,
                classification: classify_ip(t.ip).slug().to_string(),
                classification_note: None,
                consensus: Consensus {
                    status: ConsensusStatus::NoData,
                    country_code: None,
                    country: None,
                    region: None,
                    city: None,
                    latitude: None,
                    longitude: None,
                    timezone: None,
                    asn: None,
                    org: None,
                    flags: RiskFlags::default(),
                    country_votes: Vec::new(),
                    clusters: Vec::new(),
                    max_distance_km: 0.0,
                    cross_border_metro: false,
                    responded: 0,
                    queried: 0,
                },
                providers: Vec::new(),
                deep: None,
            })
            .collect();

        return Ok((
            IplocReport {
                schema_version: 1,
                generated_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                proxy: proxy_display,
                results,
                notes,
            },
            false,
        ));
    }

    on_status("Querying GeoIP providers...");

    let provider_client = build_http_client(provider_timeout_ms, &proxy_mode, BindFamily::Any)?;
    let deep_client = if !cli.no_verify || cli.deep {
        Some(build_http_client(
            deep_timeout_ms,
            &proxy_mode,
            BindFamily::Any,
        )?)
    } else {
        None
    };

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TARGETS));
    let deep_endpoints = Arc::new(DeepEndpoints::default());
    let force_deep = cli.deep;
    let no_verify = cli.no_verify;

    let futures = targets.into_iter().map(|target| {
        let sem = Arc::clone(&sem);
        let providers = Arc::clone(&selected_providers);
        let client = provider_client.clone();
        let deep_cli = deep_client.clone();
        let endpoints = Arc::clone(&deep_endpoints);
        let status_cb = &on_status;
        async move {
            let _permit = sem.acquire().await;
            evaluate_target(
                target,
                &client,
                &providers,
                deep_cli.as_ref(),
                deep_timeout_ms,
                &endpoints,
                force_deep,
                no_verify,
                is_proxied,
                status_cb,
            )
            .await
        }
    });

    let results = join_all(futures).await;

    let any_public = results
        .iter()
        .any(|r| r.consensus.status != ConsensusStatus::NonPublic);
    let all_public_failed = any_public
        && results
            .iter()
            .filter(|r| r.consensus.status != ConsensusStatus::NonPublic)
            .all(|r| r.consensus.status == ConsensusStatus::NoData);

    let report = IplocReport {
        schema_version: 1,
        generated_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        proxy: proxy_display,
        results,
        notes,
    };

    Ok((report, all_public_failed))
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_target<F>(
    target: ResolvedTarget,
    provider_client: &reqwest::Client,
    providers: &[Box<dyn GeoProvider>],
    deep_client: Option<&reqwest::Client>,
    deep_timeout_ms: u64,
    endpoints: &DeepEndpoints,
    force_deep: bool,
    no_verify: bool,
    is_proxied: bool,
    on_status: &F,
) -> TargetReport
where
    F: Fn(&str),
{
    let class = classify_ip(target.ip);
    if !class.is_public() {
        return TargetReport {
            ip: target.ip,
            version: ip_version(target.ip),
            source: target.source,
            resolved_from: target.resolved_from,
            hostname: None,
            classification: class.slug().to_string(),
            classification_note: class.explanation().map(str::to_string),
            consensus: Consensus {
                status: ConsensusStatus::NonPublic,
                country_code: None,
                country: None,
                region: None,
                city: None,
                latitude: None,
                longitude: None,
                timezone: None,
                asn: None,
                org: None,
                flags: RiskFlags::default(),
                country_votes: Vec::new(),
                clusters: Vec::new(),
                max_distance_km: 0.0,
                cross_border_metro: false,
                responded: 0,
                queried: 0,
            },
            providers: Vec::new(),
            deep: None,
        };
    }

    let provider_results = lookup_all(provider_client, providers, target.ip).await;
    let consensus = compute_consensus(&provider_results);

    let auto_verify =
        !no_verify && (should_auto_verify(&consensus) || consensus.cross_border_metro);
    let should_run_verify = force_deep || auto_verify;

    let deep = if should_run_verify && let Some(d_client) = deep_client {
        if auto_verify && !force_deep {
            on_status("Conflict detected — running active latency & BGP adjudication...");
        } else {
            on_status("Running deep verification (Globalping, IPmap, BGP, local RTT)...");
        }
        let run_globalping = should_deep_probe_globalping(&consensus);
        let auto_triggered = !force_deep && auto_verify;
        Some(
            run_deep_verification(
                d_client,
                target.ip,
                &consensus,
                deep_timeout_ms,
                endpoints,
                run_globalping,
                auto_triggered,
                is_proxied,
            )
            .await,
        )
    } else {
        None
    };

    let hostname = deep
        .as_ref()
        .and_then(|d| d.network.rdns.clone())
        .or_else(|| provider_results.iter().find_map(|p| p.reverse_dns.clone()));

    TargetReport {
        ip: target.ip,
        version: ip_version(target.ip),
        source: target.source,
        resolved_from: target.resolved_from,
        hostname,
        classification: class.slug().to_string(),
        classification_note: None,
        consensus,
        providers: provider_results,
        deep,
    }
}

async fn resolve_targets<F>(
    cli: &Cli,
    family: IpFamilyFilter,
    timeout_ms: u64,
    proxy_mode: &ProxyMode,
    on_status: &F,
) -> Result<(Vec<ResolvedTarget>, Vec<String>), IplocError>
where
    F: Fn(&str),
{
    let raw_tokens = collect_raw_target_tokens(&cli.targets)?;

    if raw_tokens.is_empty() {
        on_status("Discovering public exit IP...");
        let discovered = discover_exit_ips(family, timeout_ms, proxy_mode).await?;
        let mut out = Vec::new();
        let mut notes = Vec::new();

        if let Some(v4) = discovered.v4 {
            out.push(ResolvedTarget {
                ip: IpAddr::V4(v4),
                source: TargetSource::ExitIp,
                resolved_from: None,
            });
        }
        if let Some(v6) = discovered.v6 {
            out.push(ResolvedTarget {
                ip: IpAddr::V6(v6),
                source: TargetSource::ExitIp,
                resolved_from: None,
            });
        }

        if out.is_empty() {
            let reason = match family {
                IpFamilyFilter::V4Only => discovered
                    .v4_error
                    .unwrap_or_else(|| "could not discover IPv4 exit address".to_string()),
                IpFamilyFilter::V6Only => discovered
                    .v6_error
                    .unwrap_or_else(|| "could not discover IPv6 exit address".to_string()),
                IpFamilyFilter::Both => {
                    let v4e = discovered.v4_error.unwrap_or_else(|| "failed".to_string());
                    let v6e = discovered.v6_error.unwrap_or_else(|| "failed".to_string());
                    format!("IPv4: {v4e}; IPv6: {v6e}")
                }
            };
            return Err(IplocError::Runtime(format!(
                "Failed to discover public exit IP ({reason})"
            )));
        }

        if family == IpFamilyFilter::Both && discovered.v6.is_none() {
            let reason = discovered
                .v6_error
                .unwrap_or_else(|| "no outbound IPv6 route".to_string());
            notes.push(format!("IPv6: unavailable ({reason})"));
        }
        if family == IpFamilyFilter::Both && discovered.v4.is_none() {
            let reason = discovered
                .v4_error
                .unwrap_or_else(|| "no outbound IPv4 route".to_string());
            notes.push(format!("IPv4: unavailable ({reason})"));
        }

        return Ok((out, notes));
    }

    on_status("Resolving targets...");
    let mut parsed_inputs = Vec::new();
    for tok in raw_tokens {
        parsed_inputs.push(parse_target_token(&tok)?);
    }

    let needs_dns = parsed_inputs
        .iter()
        .any(|t| matches!(t, TargetInput::Host(_)));
    let resolver = if needs_dns {
        let strategy = match family {
            IpFamilyFilter::V4Only => LookupIpStrategy::Ipv4Only,
            IpFamilyFilter::V6Only => LookupIpStrategy::Ipv6Only,
            IpFamilyFilter::Both => LookupIpStrategy::Ipv4AndIpv6,
        };
        Some(build_dns_resolver(strategy)?)
    } else {
        None
    };

    let mut out = Vec::new();
    let mut seen_ips = HashSet::new();
    let mut notes = Vec::new();

    for input in parsed_inputs {
        match input {
            TargetInput::Ip(ip) => {
                if !matches_family(ip, family) {
                    notes.push(format!("Skipped {ip} (filtered out by -4/-6 flag)"));
                    continue;
                }
                if seen_ips.insert(ip) {
                    out.push(ResolvedTarget {
                        ip,
                        source: TargetSource::Target,
                        resolved_from: None,
                    });
                }
            }
            TargetInput::Host(host) => {
                let res = resolver
                    .as_ref()
                    .ok_or_else(|| IplocError::Runtime("DNS resolver missing".to_string()))?;
                let lookup =
                    tokio::time::timeout(Duration::from_millis(3000), res.lookup_ip(&host))
                        .await
                        .map_err(|_| {
                            IplocError::Usage(format!("DNS lookup timed out for '{host}'"))
                        })?
                        .map_err(|_| {
                            IplocError::Usage(format!("Could not resolve hostname '{host}'"))
                        })?;

                let mut matched = Vec::new();
                for ip in lookup.iter() {
                    if matches_family(ip, family) {
                        matched.push(ip);
                    }
                }
                if matched.is_empty() {
                    return Err(IplocError::Usage(format!(
                        "Hostname '{host}' returned no matching IP addresses for the selected family"
                    )));
                }
                for ip in matched {
                    if seen_ips.insert(ip) {
                        out.push(ResolvedTarget {
                            ip,
                            source: TargetSource::Target,
                            resolved_from: Some(host.clone()),
                        });
                    }
                }
            }
        }
    }

    if out.is_empty() {
        return Err(IplocError::Usage(
            "No targets remained after applying -4/-6 family filter".to_string(),
        ));
    }

    Ok((out, notes))
}

fn collect_raw_target_tokens(cli_targets: &[String]) -> Result<Vec<String>, IplocError> {
    if cli_targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut read_stdin_once = false;

    for tok in cli_targets {
        if tok == "-" {
            if read_stdin_once {
                continue;
            }
            read_stdin_once = true;
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf).map_err(|e| {
                IplocError::Usage(format!("Failed reading targets from stdin: {e}"))
            })?;
            for line in buf.lines() {
                let clean = line.trim();
                if clean.is_empty() || clean.starts_with('#') {
                    continue;
                }
                for part in clean.split_whitespace() {
                    out.push(part.to_string());
                }
            }
        } else {
            out.push(tok.clone());
        }
    }

    if read_stdin_once && out.is_empty() {
        return Err(IplocError::Usage(
            "No targets provided on stdin".to_string(),
        ));
    }

    Ok(out)
}

fn matches_family(ip: IpAddr, family: IpFamilyFilter) -> bool {
    match family {
        IpFamilyFilter::Both => true,
        IpFamilyFilter::V4Only => ip.is_ipv4(),
        IpFamilyFilter::V6Only => ip.is_ipv6(),
    }
}

fn ip_version(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 4 } else { 6 }
}

pub(crate) fn build_dns_resolver(strategy: LookupIpStrategy) -> Result<TokioResolver, IplocError> {
    let mut builder = TokioResolver::builder_tokio().unwrap_or_else(|_| {
        TokioResolver::builder_with_config(
            ResolverConfig::udp_and_tcp(&CLOUDFLARE),
            TokioRuntimeProvider::default(),
        )
    });
    builder.options_mut().ip_strategy = strategy;
    builder
        .build()
        .map_err(|e| IplocError::Runtime(format!("Failed to initialize DNS resolver: {e}")))
}
