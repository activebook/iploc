use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineKind {
    MaxmindHybrid,
    Maxmind,
    ProbeHybrid,
    WhoisGeofeed,
    IndependentDb,
    BgpHybrid,
}

impl PipelineKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::MaxmindHybrid => "MaxMind/Hybrid",
            Self::Maxmind => "MaxMind",
            Self::ProbeHybrid => "Probe/Hybrid",
            Self::WhoisGeofeed => "WHOIS/Geofeed",
            Self::IndependentDb => "Independent DB",
            Self::BgpHybrid => "BGP/Hybrid",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFlags {
    pub hosting: Option<bool>,
    pub proxy: Option<bool>,
    pub vpn: Option<bool>,
    pub mobile: Option<bool>,
}

impl RiskFlags {
    pub fn labels(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.hosting == Some(true) {
            out.push("Hosting");
        }
        if self.proxy == Some(true) {
            out.push("Proxy");
        }
        if self.vpn == Some(true) {
            out.push("VPN");
        }
        if self.mobile == Some(true) {
            out.push("Mobile");
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderResult {
    pub id: String,
    pub pipeline: PipelineKind,
    pub ok: bool,
    pub latency_ms: u64,
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub postal: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub isp: Option<String>,
    pub reverse_dns: Option<String>,
    pub flags: RiskFlags,
    pub error: Option<String>,
}

impl ProviderResult {
    pub fn err(
        id: impl Into<String>,
        pipeline: PipelineKind,
        latency_ms: u64,
        msg: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            pipeline,
            ok: false,
            latency_ms,
            country_code: None,
            country: None,
            region: None,
            city: None,
            postal: None,
            latitude: None,
            longitude: None,
            timezone: None,
            asn: None,
            org: None,
            isp: None,
            reverse_dns: None,
            flags: RiskFlags::default(),
            error: Some(msg.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetSource {
    ExitIp,
    Target,
}

impl TargetSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::ExitIp => "Exit IP",
            Self::Target => "Target",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsensusStatus {
    Unanimous,
    Majority,
    Conflict,
    RegionalConflict,
    Single,
    NoData,
    NonPublic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryVote {
    pub country_code: String,
    pub country: String,
    pub count: usize,
    pub cities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocationCluster {
    pub id: usize,
    pub country_code: String,
    pub country: String,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    pub count: usize,
    pub providers: Vec<String>,
    pub approx_coords: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Consensus {
    pub status: ConsensusStatus,
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub flags: RiskFlags,
    pub country_votes: Vec<CountryVote>,
    pub clusters: Vec<LocationCluster>,
    pub max_distance_km: f64,
    pub cross_border_metro: bool,
    pub responded: usize,
    pub queried: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpCommunitySignal {
    pub token: String,
    pub carrier: String,
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpInfo {
    pub prefix: Option<String>,
    pub origin_asns: Vec<u32>,
    pub origin_holder: Option<String>,
    pub asn_churn_12m: Option<usize>,
    pub historical_asns_12m: Vec<u32>,
    pub geo_signals: Vec<BgpCommunitySignal>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpProbeKind {
    Open,
    Reset,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProbeInfo {
    pub rdns: Option<String>,
    pub tcp_rtt_ms: Option<u64>,
    pub tcp_probe_port: Option<u16>,
    pub tcp_probe_kind: Option<TcpProbeKind>,
    pub open_tcp_ports: Vec<u16>,
    pub ptr_geo_hint: Option<String>,
    pub tcp_probe_note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpmapInfo {
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub min_rtt_ms: Option<f64>,
    pub max_distance_km: Option<f64>,
    pub probe_lat: Option<f64>,
    pub probe_lon: Option<f64>,
    pub anycast: Option<bool>,
    pub num_clusters: Option<usize>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeProtocol {
    Icmp,
    Tcp443,
    Tcp80,
}

impl ProbeProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Icmp => "ICMP",
            Self::Tcp443 => "TCP:443",
            Self::Tcp80 => "TCP:80",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Icmp => "icmp",
            Self::Tcp443 => "tcp443",
            Self::Tcp80 => "tcp80",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VantageMeasurement {
    pub city: Option<String>,
    pub state: Option<String>,
    pub country_code: String,
    pub latitude: f64,
    pub longitude: f64,
    pub asn: Option<u32>,
    pub network: Option<String>,
    pub target_cluster_id: Option<usize>,
    pub min_rtt_ms: Option<f64>,
    pub avg_rtt_ms: Option<f64>,
    pub packet_loss_pct: f64,
    pub max_physical_km: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveProbeSummary {
    pub source: String,
    pub protocol_used: Option<ProbeProtocol>,
    pub protocols_tried: Vec<ProbeProtocol>,
    pub probes: Vec<VantageMeasurement>,
    pub anycast_detected: bool,
    pub third_location_warning: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictConfidence {
    High,
    Medium,
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepVerdict {
    pub confidence: VerdictConfidence,
    pub is_anycast: bool,
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub method: String,
    pub warning: Option<String>,
    pub summary: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepInfo {
    pub auto_triggered: bool,
    pub bgp: BgpInfo,
    pub ipmap: Option<IpmapInfo>,
    pub active_probe: Option<ActiveProbeSummary>,
    pub network: NetworkProbeInfo,
    pub verdict: DeepVerdict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetReport {
    pub ip: IpAddr,
    pub version: u8,
    pub source: TargetSource,
    pub resolved_from: Option<String>,
    pub hostname: Option<String>,
    pub classification: String,
    pub classification_note: Option<String>,
    pub consensus: Consensus,
    pub providers: Vec<ProviderResult>,
    pub deep: Option<DeepInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IplocReport {
    pub schema_version: u32,
    pub generated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    pub results: Vec<TargetReport>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub notes: Vec<String>,
}

pub fn clean_opt_str(s: Option<String>) -> Option<String> {
    let raw = s?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "-"
        || trimmed.eq_ignore_ascii_case("nil")
        || trimmed.eq_ignore_ascii_case("null")
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn normalize_country_code(s: Option<String>) -> Option<String> {
    let cleaned = clean_opt_str(s)?;
    let upper = cleaned.to_ascii_uppercase();
    if upper.len() == 2 && upper.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(upper)
    } else {
        None
    }
}

pub fn parse_asn(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first = trimmed.split_whitespace().next()?;
    let digits = first
        .strip_prefix("AS")
        .or_else(|| first.strip_prefix("as"))
        .unwrap_or(first);
    let num: u32 = digits.parse().ok()?;
    if num == 0 { None } else { Some(num) }
}

pub fn parse_org_from_as_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(first) = trimmed.split_whitespace().next()
        && parse_asn(first).is_some()
    {
        let rest = trimmed[first.len()..].trim();
        return clean_opt_str(Some(rest.to_string()));
    }
    clean_opt_str(Some(trimmed.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_asn_variants() {
        assert_eq!(parse_asn("AS206264 Amarutu Technology Ltd"), Some(206264));
        assert_eq!(parse_asn("as13335"), Some(13335));
        assert_eq!(parse_asn("13335"), Some(13335));
        assert_eq!(parse_asn("-"), None);
        assert_eq!(parse_asn(""), None);
        assert_eq!(parse_asn("0"), None);
    }

    #[test]
    fn extracts_org_from_as_string() {
        assert_eq!(
            parse_org_from_as_string("AS206264 Amarutu Technology Ltd").as_deref(),
            Some("Amarutu Technology Ltd")
        );
        assert_eq!(parse_org_from_as_string("AS206264"), None);
        assert_eq!(
            parse_org_from_as_string("Cloudflare, Inc.").as_deref(),
            Some("Cloudflare, Inc.")
        );
    }

    #[test]
    fn normalizes_country_codes_and_strings() {
        assert_eq!(
            normalize_country_code(Some(" jp ".into())).as_deref(),
            Some("JP")
        );
        assert_eq!(normalize_country_code(Some("-".into())), None);
        assert_eq!(normalize_country_code(Some("USA".into())), None);
        assert_eq!(clean_opt_str(Some("nil".into())), None);
        assert_eq!(
            clean_opt_str(Some("  Tokyo  ".into())).as_deref(),
            Some("Tokyo")
        );
    }
}
