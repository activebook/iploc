use iploc::classify::{IpClassification, classify_ip};
use iploc::consensus::{compute_consensus, should_auto_verify, should_deep_probe_globalping};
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
    assert!(!should_auto_verify(&c));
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
    // Single outlier cluster (< 2 votes) does not trigger auto-verify.
    assert!(!should_auto_verify(&c));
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
    assert!(should_auto_verify(&c));
    assert!(should_deep_probe_globalping(&c));

    // 3 vs 2 is too close (margin < 2) -> Conflict
    let close_3_2 = &split_3_3[..5];
    let c2 = compute_consensus(close_3_2);
    assert_eq!(c2.status, ConsensusStatus::Conflict);
    assert!(should_auto_verify(&c2));
}

#[test]
fn detects_intra_country_regional_conflict_across_us_states_and_china() {
    let us_split = vec![
        make_ok(
            "ipinfo",
            "US",
            "United States",
            ("Los Angeles", "California"),
            (34.05, -118.24),
            100,
        ),
        make_ok(
            "ip-api",
            "US",
            "United States",
            ("Los Angeles", "California"),
            (34.04, -118.25),
            100,
        ),
        make_ok(
            "ipwhois",
            "US",
            "United States",
            ("Ashburn", "Virginia"),
            (39.04, -77.49),
            100,
        ),
        make_ok(
            "iplocate",
            "US",
            "United States",
            ("Reston", "Virginia"),
            (38.96, -77.36),
            100,
        ),
    ];
    let c_us = compute_consensus(&us_split);
    assert_eq!(c_us.status, ConsensusStatus::RegionalConflict);
    assert_eq!(c_us.country_code.as_deref(), Some("US"));
    assert_eq!(c_us.city, None);
    assert!(c_us.max_distance_km > 3500.0);
    assert!(should_auto_verify(&c_us));

    let cn_split = vec![
        make_ok(
            "ipinfo",
            "CN",
            "China",
            ("Shijiazhuang", "Hebei"),
            (38.04, 114.48),
            4837,
        ),
        make_ok(
            "ipwhois",
            "CN",
            "China",
            ("Baoding", "Hebei"),
            (38.87, 115.46),
            4837,
        ),
        make_ok(
            "ip-api",
            "CN",
            "China",
            ("Chengde", "Hebei"),
            (40.95, 117.96),
            4837,
        ),
        make_ok(
            "iplocate",
            "CN",
            "China",
            ("Shanghai", "Shanghai"),
            (31.22, 121.46),
            4837,
        ),
    ];
    let c_cn = compute_consensus(&cn_split);
    assert_eq!(c_cn.status, ConsensusStatus::RegionalConflict);
    assert_eq!(c_cn.country_code.as_deref(), Some("CN"));
    assert!(c_cn.max_distance_km > 1000.0);
    assert!(should_auto_verify(&c_cn));
}

#[test]
fn merges_nearby_cross_state_metro_and_flags_cross_border_metro() {
    // Council Bluffs, IA vs Omaha, NE (~6 km) -> Unanimous, no active verification needed.
    let ia_ne = vec![
        make_ok(
            "ipinfo",
            "US",
            "United States",
            ("Council Bluffs", "Iowa"),
            (41.2619, -95.8608),
            396982,
        ),
        make_ok(
            "ip-api",
            "US",
            "United States",
            ("Omaha", "Nebraska"),
            (41.2565, -95.9345),
            396982,
        ),
    ];
    let c_metro = compute_consensus(&ia_ne);
    assert_eq!(c_metro.status, ConsensusStatus::Unanimous);
    assert!(!should_auto_verify(&c_metro));
    assert!(!should_deep_probe_globalping(&c_metro));

    // Hong Kong vs Shenzhen (~27 km) -> Conflict, cross_border_metro = true, skip Globalping!
    let hk_sz = vec![
        make_ok(
            "ipinfo",
            "HK",
            "Hong Kong",
            ("Hong Kong", "Hong Kong"),
            (22.3193, 114.1694),
            100,
        ),
        make_ok(
            "ip-api",
            "CN",
            "China",
            ("Shenzhen", "Guangdong"),
            (22.5431, 114.0579),
            100,
        ),
    ];
    let c_border = compute_consensus(&hk_sz);
    assert_eq!(c_border.status, ConsensusStatus::Conflict);
    assert!(c_border.cross_border_metro);
    assert!(!should_auto_verify(&c_border));
    assert!(!should_deep_probe_globalping(&c_border));
}

#[test]
fn borderline_spread_skips_auto_verify_but_allows_deep_probe_and_majority_distant_triggers() {
    // Shanghai vs Hangzhou (~165 km): stays Unanimous, no auto-verify, but --deep probes Globalping.
    let sh_hz = vec![
        make_ok(
            "ipinfo",
            "CN",
            "China",
            ("Shanghai", "Shanghai"),
            (31.2304, 121.4737),
            4134,
        ),
        make_ok(
            "ip-api",
            "CN",
            "China",
            ("Hangzhou", "Zhejiang"),
            (30.2741, 120.1551),
            4134,
        ),
    ];
    let c_borderline = compute_consensus(&sh_hz);
    assert_eq!(c_borderline.status, ConsensusStatus::Unanimous);
    assert!(!should_auto_verify(&c_borderline));
    assert!(should_deep_probe_globalping(&c_borderline));

    // Majority 5 Denver vs 2 Toronto -> Majority, but >=2 distant dissenters triggers auto-verify!
    let maj_5_2 = vec![
        make_ok(
            "ipinfo",
            "US",
            "United States",
            ("Denver", "CO"),
            (39.73, -104.99),
            100,
        ),
        make_ok(
            "ip-api",
            "US",
            "United States",
            ("Denver", "CO"),
            (39.74, -104.98),
            100,
        ),
        make_ok(
            "ipsb",
            "US",
            "United States",
            ("Denver", "CO"),
            (39.75, -104.97),
            100,
        ),
        make_ok(
            "geojs",
            "US",
            "United States",
            ("Aurora", "CO"),
            (39.72, -104.83),
            100,
        ),
        make_ok(
            "ipguide",
            "US",
            "United States",
            ("Denver", "CO"),
            (39.73, -104.99),
            100,
        ),
        make_ok(
            "ipwhois",
            "CA",
            "Canada",
            ("Toronto", "ON"),
            (43.65, -79.38),
            100,
        ),
        make_ok(
            "iplocate",
            "CA",
            "Canada",
            ("Toronto", "ON"),
            (43.66, -79.39),
            100,
        ),
    ];
    let c_maj = compute_consensus(&maj_5_2);
    assert_eq!(c_maj.status, ConsensusStatus::Majority);
    assert!(should_auto_verify(&c_maj));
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
