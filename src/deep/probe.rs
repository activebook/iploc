use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use futures::future::join_all;
use hickory_resolver::config::LookupIpStrategy;
use tokio::net::TcpStream;

use crate::build_dns_resolver;
use crate::model::{NetworkProbeInfo, TcpProbeKind};

const PROBE_PORTS: &[u16] = &[443, 80, 22, 53];

pub async fn probe_network(ip: IpAddr, timeout_ms: u64, is_proxied: bool) -> NetworkProbeInfo {
    let dns_timeout = Duration::from_millis(timeout_ms.min(2000));
    let tcp_timeout = Duration::from_millis(timeout_ms.min(1500));

    let (rdns, tcp) = tokio::join!(
        lookup_ptr(ip, dns_timeout),
        measure_tcp_rtt(ip, tcp_timeout, is_proxied),
    );

    let ptr_geo_hint = rdns.as_deref().and_then(parse_ptr_geo_hint);

    NetworkProbeInfo {
        rdns,
        tcp_rtt_ms: tcp.rtt_ms,
        tcp_probe_port: tcp.port,
        tcp_probe_kind: tcp.kind,
        open_tcp_ports: tcp.open_ports,
        ptr_geo_hint,
        tcp_probe_note: tcp.note,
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

struct TcpMeasurement {
    rtt_ms: Option<u64>,
    port: Option<u16>,
    kind: Option<TcpProbeKind>,
    open_ports: Vec<u16>,
    note: Option<String>,
}

async fn probe_single_port(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    is_proxied: bool,
) -> Option<(u16, u64, TcpProbeKind)> {
    let addr = SocketAddr::new(ip, port);
    let start = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => {
            let ms = start.elapsed().as_millis().max(1) as u64;
            Some((port, ms, TcpProbeKind::Open))
        }
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
            let ms = start.elapsed().as_millis() as u64;
            if !is_proxied && ms >= 1 {
                Some((port, ms, TcpProbeKind::Reset))
            } else {
                None
            }
        }
        _ => None,
    }
}

async fn measure_tcp_rtt(ip: IpAddr, timeout: Duration, is_proxied: bool) -> TcpMeasurement {
    let results = join_all(
        PROBE_PORTS
            .iter()
            .map(|&port| probe_single_port(ip, port, timeout, is_proxied)),
    )
    .await;

    let mut open_ports = Vec::new();
    let mut best_open: Option<(u16, u64)> = None;
    let mut best_reset: Option<(u16, u64)> = None;

    for item in results.into_iter().flatten() {
        let (port, ms, kind) = item;
        match kind {
            TcpProbeKind::Open => {
                if matches!(port, 443 | 80) {
                    open_ports.push(port);
                }
                if best_open.is_none_or(|(_, prev_ms)| ms < prev_ms) {
                    best_open = Some((port, ms));
                }
            }
            TcpProbeKind::Reset => {
                if best_reset.is_none_or(|(_, prev_ms)| ms < prev_ms) {
                    best_reset = Some((port, ms));
                }
            }
        }
    }

    if let Some((port, ms)) = best_open {
        TcpMeasurement {
            rtt_ms: Some(ms),
            port: Some(port),
            kind: Some(TcpProbeKind::Open),
            open_ports,
            note: None,
        }
    } else if let Some((port, ms)) = best_reset {
        TcpMeasurement {
            rtt_ms: Some(ms),
            port: Some(port),
            kind: Some(TcpProbeKind::Reset),
            open_ports,
            note: None,
        }
    } else {
        TcpMeasurement {
            rtt_ms: None,
            port: None,
            kind: None,
            open_ports,
            note: Some("unreachable (ports 443/80/22/53 closed or filtered)".to_string()),
        }
    }
}

/// Conservative PTR hostname geographic hint extractor for cloud regions, backbone routers,
/// and provincial ISP reverse zones.
pub fn parse_ptr_geo_hint(hostname: &str) -> Option<String> {
    let lower = hostname.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }

    // AWS / cloud region tokens
    const CLOUD_REGIONS: &[(&str, &str)] = &[
        ("ap-northeast-1", "Tokyo, JP (cloud region)"),
        ("ap-northeast-2", "Seoul, KR (cloud region)"),
        ("ap-northeast-3", "Osaka, JP (cloud region)"),
        ("ap-southeast-1", "Singapore, SG (cloud region)"),
        ("ap-southeast-2", "Sydney, AU (cloud region)"),
        ("ap-east-1", "Hong Kong, HK (cloud region)"),
        ("ap-south-1", "Mumbai, IN (cloud region)"),
        ("us-east-1", "Ashburn, US (cloud region)"),
        ("us-east-2", "Ohio, US (cloud region)"),
        ("us-west-1", "Northern California, US (cloud region)"),
        ("us-west-2", "Oregon, US (cloud region)"),
        ("ca-central-1", "Montreal, CA (cloud region)"),
        ("eu-central-1", "Frankfurt, DE (cloud region)"),
        ("eu-west-1", "Dublin, IE (cloud region)"),
        ("eu-west-2", "London, GB (cloud region)"),
        ("eu-west-3", "Paris, FR (cloud region)"),
        ("eu-north-1", "Stockholm, SE (cloud region)"),
        ("sa-east-1", "Sao Paulo, BR (cloud region)"),
        ("cn-north-1", "Beijing, CN (cloud region)"),
        ("cn-northwest-1", "Ningxia, CN (cloud region)"),
    ];
    for (token, hint) in CLOUD_REGIONS {
        if lower.contains(token) {
            return Some((*hint).to_string());
        }
    }

    // Specific Tier-1 backbone city tags (NTT/Cogent/Level3/PCCW)
    const ROUTER_TAGS: &[(&str, &str)] = &[
        ("tokyjp", "Tokyo, JP (backbone tag)"),
        ("osakjp", "Osaka, JP (backbone tag)"),
        ("sngpsg", "Singapore, SG (backbone tag)"),
        ("honghk", "Hong Kong, HK (backbone tag)"),
        ("frnkge", "Frankfurt, DE (backbone tag)"),
        ("lndnuk", "London, GB (backbone tag)"),
        ("amstnl", "Amsterdam, NL (backbone tag)"),
        ("parsfr", "Paris, FR (backbone tag)"),
        ("asbnva", "Ashburn, US (backbone tag)"),
        ("snjsca", "San Jose, US (backbone tag)"),
        ("lsanca", "Los Angeles, US (backbone tag)"),
        ("nycmny", "New York, US (backbone tag)"),
        ("chcgil", "Chicago, US (backbone tag)"),
        ("dllstx", "Dallas, US (backbone tag)"),
        ("sttlwa", "Seattle, US (backbone tag)"),
        ("miamfl", "Miami, US (backbone tag)"),
    ];
    for (tag, hint) in ROUTER_TAGS {
        if lower.contains(tag) {
            return Some((*hint).to_string());
        }
    }

    // Delimited IATA codes on known transit/backbone domains
    let is_backbone = [
        "gin.ntt.net",
        "cogentco.com",
        "twelve99.net",
        "telia.net",
        "he.net",
        "pccwbtn.net",
        "level3.net",
        "alter.net",
        "gtt.net",
    ]
    .iter()
    .any(|dom| lower.ends_with(dom));
    if is_backbone {
        const IATA_TAGS: &[(&str, &str)] = &[
            ("nrt", "Tokyo, JP (IATA)"),
            ("hnd", "Tokyo, JP (IATA)"),
            ("tyo", "Tokyo, JP (IATA)"),
            ("kix", "Osaka, JP (IATA)"),
            ("sin", "Singapore, SG (IATA)"),
            ("hkg", "Hong Kong, HK (IATA)"),
            ("icn", "Seoul, KR (IATA)"),
            ("tpe", "Taipei, TW (IATA)"),
            ("syd", "Sydney, AU (IATA)"),
            ("fra", "Frankfurt, DE (IATA)"),
            ("lhr", "London, GB (IATA)"),
            ("ams", "Amsterdam, NL (IATA)"),
            ("cdg", "Paris, FR (IATA)"),
            ("iad", "Ashburn, US (IATA)"),
            ("lax", "Los Angeles, US (IATA)"),
            ("sjc", "San Jose, US (IATA)"),
            ("sfo", "San Francisco, US (IATA)"),
            ("sea", "Seattle, US (IATA)"),
            ("ord", "Chicago, US (IATA)"),
            ("dfw", "Dallas, US (IATA)"),
            ("jfk", "New York, US (IATA)"),
            ("ewr", "Newark, US (IATA)"),
            ("mia", "Miami, US (IATA)"),
            ("atl", "Atlanta, US (IATA)"),
            ("slc", "Salt Lake City, US (IATA)"),
        ];
        for label in lower.split(['.', '-', '_']) {
            let stem = label.trim_end_matches(|c: char| c.is_ascii_digit());
            for (iata, hint) in IATA_TAGS {
                if stem == *iata {
                    return Some((*hint).to_string());
                }
            }
        }
    }

    // Chinese provincial in-addr.arpa / ISP labels (e.g. "hebei.182.61.in-addr.arpa")
    if lower.ends_with(".in-addr.arpa") || lower.ends_with(".ip6.arpa") || lower.contains("163data")
    {
        const CN_PROVINCES: &[(&str, &str)] = &[
            ("beijing", "Beijing, CN (PTR)"),
            ("shanghai", "Shanghai, CN (PTR)"),
            ("tianjin", "Tianjin, CN (PTR)"),
            ("chongqing", "Chongqing, CN (PTR)"),
            ("hebei", "Hebei, CN (PTR)"),
            ("henan", "Henan, CN (PTR)"),
            ("shandong", "Shandong, CN (PTR)"),
            ("jiangsu", "Jiangsu, CN (PTR)"),
            ("zhejiang", "Zhejiang, CN (PTR)"),
            ("guangdong", "Guangdong, CN (PTR)"),
            ("fujian", "Fujian, CN (PTR)"),
            ("hubei", "Hubei, CN (PTR)"),
            ("hunan", "Hunan, CN (PTR)"),
            ("sichuan", "Sichuan, CN (PTR)"),
            ("shaanxi", "Shaanxi, CN (PTR)"),
            ("liaoning", "Liaoning, CN (PTR)"),
            ("anhui", "Anhui, CN (PTR)"),
        ];
        for label in lower.split(['.', '-', '_']) {
            for (prov, hint) in CN_PROVINCES {
                if label == *prov {
                    return Some((*hint).to_string());
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_conservative_ptr_geo_hints() {
        assert_eq!(
            parse_ptr_geo_hint("ec2-54-1-2-3.ap-northeast-1.compute.amazonaws.com").as_deref(),
            Some("Tokyo, JP (cloud region)")
        );
        assert_eq!(
            parse_ptr_geo_hint("ae-5.r25.tokyjp05.jp.bb.gin.ntt.net").as_deref(),
            Some("Tokyo, JP (backbone tag)")
        );
        assert_eq!(
            parse_ptr_geo_hint("be3025.ccr41.lax05.atlas.cogentco.com").as_deref(),
            Some("Los Angeles, US (IATA)")
        );
        assert_eq!(
            parse_ptr_geo_hint("hebei.182.61.in-addr.arpa").as_deref(),
            Some("Hebei, CN (PTR)")
        );
        assert_eq!(parse_ptr_geo_hint("relax.example.com"), None);
    }
}
