use std::net::IpAddr;
use std::time::Duration;

use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use iploc::consensus::compute_consensus;
use iploc::deep::{DeepEndpoints, run_deep_verification};
use iploc::model::{
    GeofeedScope, IplocReport, PipelineKind, ProviderResult, RiskFlags, TargetReport, TargetSource,
    VerdictConfidence,
};
use iploc::render::{human, json, short};

fn sample_provider(
    id: &str,
    pipeline: PipelineKind,
    cc: &str,
    country: &str,
    city: &str,
    region: &str,
) -> ProviderResult {
    ProviderResult {
        id: id.to_string(),
        pipeline,
        ok: true,
        latency_ms: 120,
        country_code: Some(cc.to_string()),
        country: Some(country.to_string()),
        region: Some(region.to_string()),
        city: Some(city.to_string()),
        postal: None,
        latitude: Some(35.6836),
        longitude: Some(139.7492),
        timezone: Some("Asia/Tokyo".to_string()),
        asn: Some(206264),
        org: Some("Amarutu Technology Ltd".to_string()),
        isp: None,
        reverse_dns: Some("jp1.com".to_string()),
        flags: RiskFlags {
            hosting: Some(true),
            proxy: Some(true),
            vpn: None,
            mobile: Some(false),
        },
        error: None,
    }
}

#[tokio::test]
async fn deep_verification_resolves_conflict_using_bgp_and_inherited_geofeed() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    // Child RDAP allocation
    Mock::given(method("GET"))
        .and(path("/rdap/ip/108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "cidr0_cidrs": [{ "v4prefix": "108.165.201.0", "length": 24 }],
            "handle": "NET-108-165-201-0-1",
            "name": "INTERLIR",
            "type": "ALLOCATION",
            "events": [{ "eventAction": "last changed", "eventDate": "2026-05-13T12:10:47-04:00" }],
            "entities": [{
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "InterLIR LLC"],
                    ["adr", {"label": "8 The Green Street\nDover\nDE\n19901\nUnited States"}, "text", ["","","","","","",""]]
                ]]
            }],
            "links": [{ "rel": "up", "href": format!("{base}/rdap/ip/108.165.0.0/16") }]
        })))
        .mount(&server)
        .await;

    // Parent RDAP allocation with broken geofeed remark
    Mock::given(method("GET"))
        .and(path("/rdap/ip/108.165.0.0/16"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "cidr0_cidrs": [{ "v4prefix": "108.165.0.0", "length": 16 }],
            "name": "ACE-NETWORK-7",
            "type": "DIRECT ALLOCATION",
            "remarks": [{
                "title": "Registration Comments",
                "description": [format!("Geofeed {base}/geofeed.csv")]
            }],
            "entities": [{
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Ace Data Centers, Inc."],
                    ["adr", {"label": "727 North 1550 East\nOrem\nUT\n84097\nUnited States"}, "text", ["","","","","","",""]]
                ]]
            }]
        })))
        .mount(&server)
        .await;

    // RFC 8805 CSV with real-world stray tab bug
    Mock::given(method("GET"))
        .and(path("/geofeed.csv"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "108.165.201.0/24\t,US,US-UT,Orem,84097\n108.165.205.0/24,BR,BR-RJ,Rio de Janeiro,\n",
        ))
        .mount(&server)
        .await;

    // RIPEstat prefix-overview
    Mock::given(method("GET"))
        .and(path("/ripestat/data/prefix-overview/data.json"))
        .and(query_param("resource", "108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "resource": "108.165.201.0/24",
                "announced": true,
                "asns": [{ "asn": 206264, "holder": "AMARUTU-TECHNOLOGY Amarutu Technology Ltd" }]
            }
        })))
        .mount(&server)
        .await;

    // RIPEstat looking-glass with NTT Tokyo community 2914:1408 + ISO 65102:392
    Mock::given(method("GET"))
        .and(path("/ripestat/data/looking-glass/data.json"))
        .and(query_param("resource", "108.165.201.0/24"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "rrcs": [{
                    "rrc": "RRC01",
                    "peers": [{
                        "as_path": "15692 2914 206264",
                        "community": "2914:410 2914:1408 2914:2401 2914:3400"
                    }, {
                        "as_path": "18106 206264",
                        "community": "65102:392"
                    }]
                }]
            }
        })))
        .mount(&server)
        .await;

    // RIPEstat routing-history showing 4 origin ASNs
    Mock::given(method("GET"))
        .and(path("/ripestat/data/routing-history/data.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "by_origin": [
                    { "origin": "206264", "prefixes": [{ "timelines": [{}] }] },
                    { "origin": "200658", "prefixes": [{ "timelines": [{}] }] },
                    { "origin": "215474", "prefixes": [{ "timelines": [{}] }] },
                    { "origin": "401152", "prefixes": [{ "timelines": [{}] }] }
                ]
            }
        })))
        .mount(&server)
        .await;

    let providers = vec![
        sample_provider(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "JP",
            "Japan",
            "Tokyo",
            "Tokyo",
        ),
        sample_provider(
            "ipsb",
            PipelineKind::Maxmind,
            "JP",
            "Japan",
            "Tokyo",
            "Tokyo",
        ),
        sample_provider(
            "geojs",
            PipelineKind::Maxmind,
            "JP",
            "Japan",
            "Tokyo",
            "Tokyo",
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Orem",
            "Utah",
        ),
        sample_provider(
            "ipwhois",
            PipelineKind::WhoisGeofeed,
            "US",
            "United States",
            "Provo-Orem",
            "Utah",
        ),
        sample_provider(
            "ip2location",
            PipelineKind::IndependentDb,
            "US",
            "United States",
            "Orem",
            "Utah",
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        rdap_base: format!("{base}/rdap"),
        ripestat_base: format!("{base}/ripestat"),
    };

    let deep = run_deep_verification(&client, ip, &consensus, 1000, &endpoints).await;

    assert_eq!(
        deep.geofeed.as_ref().unwrap().scope,
        GeofeedScope::Inherited
    );
    assert_eq!(
        deep.geofeed.as_ref().unwrap().country_code.as_deref(),
        Some("US")
    );
    assert_eq!(deep.bgp.asn_churn_12m, Some(4));
    assert_eq!(deep.verdict.confidence, VerdictConfidence::High);
    assert_eq!(deep.verdict.country_code.as_deref(), Some("JP"));
    assert_eq!(deep.verdict.city.as_deref(), Some("Tokyo"));
    assert!(deep.verdict.geofeed_mismatch);
    assert!(
        deep.verdict
            .explanation
            .contains("inherited RFC 8805 geofeed")
    );

    // Verify all 3 renderers cleanly handle deep verdict without ANSI when use_color = false.
    let report = IplocReport {
        schema_version: 1,
        generated_at: "2026-11-30T22:15:00Z".to_string(),
        proxy: None,
        results: vec![TargetReport {
            ip,
            version: 4,
            source: TargetSource::Target,
            resolved_from: None,
            hostname: Some("jp1.com".to_string()),
            classification: "public".to_string(),
            classification_note: None,
            consensus,
            providers,
            deep: Some(deep),
        }],
        notes: vec![],
    };

    let human_out = human::render(&report, false, false);
    assert!(!human_out.contains('\x1b'));
    assert!(human_out.contains("Deep Verification"));
    assert!(human_out.contains("Mismatches BGP"));
    assert!(human_out.contains("Tokyo, Japan (JP)"));

    let short_out = short::render(&report, false);
    assert!(!short_out.contains('\x1b'));
    assert!(short_out.contains("108.165.201.139  JP*  Tokyo  AS206264"));

    let json_out = json::render(&report);
    assert!(!json_out.contains('\x1b'));
    let val: serde_json::Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(val["results"][0]["deep"]["verdict"]["country_code"], "JP");
}

#[test]
fn deep_verification_detects_anycast_across_multiple_countries() {
    use iploc::deep::synthesize_verdict;
    use iploc::model::{BgpCommunitySignal, BgpInfo, RdapInfo};

    let providers = vec![
        sample_provider(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "AU",
            "Australia",
            "Brisbane",
            "Queensland",
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "AU",
            "Australia",
            "Brisbane",
            "Queensland",
        ),
    ];
    let consensus = compute_consensus(&providers);
    let rdap = RdapInfo {
        allocation: None,
        parent: None,
        error: None,
    };
    let bgp = BgpInfo {
        prefix: Some("1.1.1.0/24".to_string()),
        origin_asns: vec![13335],
        origin_holder: Some("CLOUDFLARENET".to_string()),
        asn_churn_12m: Some(1),
        historical_asns_12m: vec![13335],
        geo_signals: vec![
            BgpCommunitySignal {
                token: "2914:1008".into(),
                carrier: "NTT AS2914".into(),
                country_code: Some("US".into()),
                country: Some("United States".into()),
                city: Some("San Jose".into()),
                description: "San Jose, US".into(),
            },
            BgpCommunitySignal {
                token: "2914:1201".into(),
                carrier: "NTT AS2914".into(),
                country_code: Some("DE".into()),
                country: Some("Germany".into()),
                city: Some("Frankfurt".into()),
                description: "Frankfurt, DE".into(),
            },
            BgpCommunitySignal {
                token: "2914:1408".into(),
                carrier: "NTT AS2914".into(),
                country_code: Some("JP".into()),
                country: Some("Japan".into()),
                city: Some("Tokyo".into()),
                description: "Tokyo, JP".into(),
            },
        ],
        error: None,
    };

    let verdict = synthesize_verdict(&consensus, &rdap, None, &bgp);
    assert_eq!(verdict.confidence, VerdictConfidence::Medium);
    assert_eq!(verdict.country_code, None);
    assert!(verdict.summary.contains("Anycast network"));
}
