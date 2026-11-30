use iploc::classify::{IpClassification, classify_ip};
use iploc::consensus::compute_consensus;
use iploc::model::{ConsensusStatus, PipelineKind, ProviderResult, RiskFlags};

fn make_ok(
    id: &str,
    cc: &str,
    country: &str,
    city_region: (&str, &str),
    coords: (f64, f64),
    asn: u32,
) -> ProviderResult {
    ProviderResult {
        id: id.to_string(),
        pipeline: PipelineKind::MaxmindHybrid,
        ok: true,
        latency_ms: 100,
        country_code: Some(cc.to_string()),
        country: Some(country.to_string()),
        region: Some(city_region.1.to_string()),
        city: Some(city_region.0.to_string()),
        postal: None,
        latitude: Some(coords.0),
        longitude: Some(coords.1),
        timezone: Some("UTC".to_string()),
        asn: Some(asn),
        org: Some("Example Org".to_string()),
        isp: None,
        reverse_dns: None,
        flags: RiskFlags::default(),
        error: None,
    }
}

#[test]
fn unanimous_consensus_computes_median_and_merges_flags() {
    let mut p1 = make_ok(
        "ipinfo",
        "AU",
        "Australia",
        ("Brisbane", "Queensland"),
        (-27.46, 153.02),
        13335,
    );
    p1.flags.hosting = Some(true);
    let mut p2 = make_ok(
        "ip-api",
        "AU",
        "Australia",
        ("South Brisbane", "Queensland"),
        (-27.47, 153.01),
        13335,
    );
    p2.flags.proxy = Some(false);
    let p3 = make_ok(
        "ipwhois",
        "AU",
        "Australia",
        ("Brisbane", "Queensland"),
        (-27.48, 153.03),
        13335,
    );

    let c = compute_consensus(&[p1, p2, p3]);
    assert_eq!(c.status, ConsensusStatus::Unanimous);
    assert_eq!(c.country_code.as_deref(), Some("AU"));
    assert_eq!(c.city.as_deref(), Some("Brisbane"));
    assert_eq!(c.asn, Some(13335));
    assert_eq!(c.flags.hosting, Some(true));
    assert_eq!(c.flags.proxy, Some(false));
    assert!((c.latitude.unwrap() - (-27.47)).abs() < 1e-6);
    assert!((c.longitude.unwrap() - 153.02).abs() < 1e-6);
}

#[test]
fn detects_majority_when_strict_margin_holds() {
    let results = vec![
        make_ok(
            "ipinfo",
            "US",
            "United States",
            ("Denver", "Colorado"),
            (39.73, -104.99),
            100,
        ),
        make_ok(
            "ip-api",
            "US",
            "United States",
            ("Denver", "Colorado"),
            (39.74, -104.98),
            100,
        ),
        make_ok(
            "ipsb",
            "US",
            "United States",
            ("Denver", "Colorado"),
            (39.75, -104.97),
            100,
        ),
        make_ok(
            "geojs",
            "US",
            "United States",
            ("Aurora", "Colorado"),
            (39.72, -104.83),
            100,
        ),
        make_ok(
            "ipwhois",
            "CA",
            "Canada",
            ("Toronto", "Ontario"),
            (43.65, -79.38),
            100,
        ),
    ];
    let c = compute_consensus(&results);
    assert_eq!(c.status, ConsensusStatus::Majority);
    assert_eq!(c.country_code.as_deref(), Some("US"));
    assert_eq!(c.city.as_deref(), Some("Denver"));
    assert_eq!(c.country_votes.len(), 2);
}

#[test]
fn detects_conflict_on_split_and_close_votes() {
    let split_3_3 = vec![
        make_ok(
            "ip-api",
            "JP",
            "Japan",
            ("Tokyo", "Tokyo"),
            (35.68, 139.75),
            206264,
        ),
        make_ok(
            "ipsb",
            "JP",
            "Japan",
            ("Tokyo", "Tokyo"),
            (35.68, 139.75),
            206264,
        ),
        make_ok(
            "geojs",
            "JP",
            "Japan",
            ("Tokyo", "Tokyo"),
            (35.68, 139.75),
            206264,
        ),
        make_ok(
            "ipinfo",
            "US",
            "United States",
            ("Orem", "Utah"),
            (40.29, -111.67),
            206264,
        ),
        make_ok(
            "ipwhois",
            "US",
            "United States",
            ("Provo-Orem", "Utah"),
            (40.28, -111.71),
            206264,
        ),
        make_ok(
            "ip2location",
            "US",
            "United States",
            ("Orem", "Utah"),
            (40.29, -111.69),
            206264,
        ),
    ];
    let c = compute_consensus(&split_3_3);
    assert_eq!(c.status, ConsensusStatus::Conflict);
    assert_eq!(c.country_code, None);
    assert_eq!(c.country_votes.len(), 2);
    assert_eq!(c.responded, 6);

    // 3 vs 2 is too close (margin < 2) -> Conflict
    let close_3_2 = &split_3_3[..5];
    let c2 = compute_consensus(close_3_2);
    assert_eq!(c2.status, ConsensusStatus::Conflict);
}

#[test]
fn handles_single_and_zero_responders() {
    let single = vec![
        make_ok(
            "ip-api",
            "JP",
            "Japan",
            ("Tokyo", "Tokyo"),
            (35.68, 139.75),
            206264,
        ),
        ProviderResult::err("ipinfo", PipelineKind::ProbeHybrid, 3000, "timeout"),
    ];
    let c1 = compute_consensus(&single);
    assert_eq!(c1.status, ConsensusStatus::Single);
    assert_eq!(c1.country_code.as_deref(), Some("JP"));

    let none = vec![
        ProviderResult::err("ipinfo", PipelineKind::ProbeHybrid, 3000, "timeout"),
        ProviderResult::err("ip-api", PipelineKind::MaxmindHybrid, 120, "HTTP 500"),
    ];
    let c0 = compute_consensus(&none);
    assert_eq!(c0.status, ConsensusStatus::NoData);
    assert_eq!(c0.responded, 0);
}

#[test]
fn classifies_non_public_ips() {
    assert_eq!(
        classify_ip("192.168.1.1".parse().unwrap()),
        IpClassification::PrivateRfc1918
    );
    assert_eq!(
        classify_ip("100.64.10.1".parse().unwrap()),
        IpClassification::Cgnat
    );
    assert_eq!(
        classify_ip("fd00::1".parse().unwrap()),
        IpClassification::UniqueLocalV6
    );
    assert_eq!(
        classify_ip("8.8.8.8".parse().unwrap()),
        IpClassification::Public
    );
}
