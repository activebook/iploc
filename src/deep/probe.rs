use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use hickory_resolver::config::LookupIpStrategy;
use tokio::net::TcpStream;

use crate::build_dns_resolver;
use crate::model::NetworkProbeInfo;

pub async fn probe_network(ip: IpAddr, timeout_ms: u64) -> NetworkProbeInfo {
    let probe_timeout = Duration::from_millis(timeout_ms.min(2000));
    let (rdns, (tcp_rtt_ms, tcp_probe_port, tcp_probe_note)) = tokio::join!(
        lookup_ptr(ip, probe_timeout),
        measure_tcp_rtt(ip, probe_timeout),
    );

    NetworkProbeInfo {
        rdns,
        tcp_rtt_ms,
        tcp_probe_port,
        tcp_probe_note,
    }
}

pub async fn lookup_ptr(ip: IpAddr, timeout: Duration) -> Option<String> {
    let resolver = build_dns_resolver(LookupIpStrategy::Ipv4AndIpv6).ok()?;
    let res = tokio::time::timeout(timeout, resolver.reverse_lookup(ip))
        .await
        .ok()?
        .ok()?;
    let first = res.answers().iter().find_map(|rec| match &rec.data {
        hickory_resolver::proto::rr::RData::PTR(ptr) => Some(ptr.to_string()),
        _ => None,
    })?;
    let trimmed = first.trim_end_matches('.').trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

async fn measure_tcp_rtt(
    ip: IpAddr,
    timeout: Duration,
) -> (Option<u64>, Option<u16>, Option<String>) {
    for port in [443u16, 80u16] {
        let addr = SocketAddr::new(ip, port);
        let start = Instant::now();
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(_stream)) => {
                let ms = start.elapsed().as_millis().max(1) as u64;
                return (Some(ms), Some(port), None);
            }
            Ok(Err(_)) => {
                // Port refused or unreachable; try fallback port.
            }
            Err(_) => {
                // Timeout; try fallback port.
            }
        }
    }
    (
        None,
        None,
        Some("unreachable (ports 443/80 closed or filtered)".to_string()),
    )
}
