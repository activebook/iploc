use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use iploc::consensus::compute_consensus;
use iploc::deep::adjudicate::adjudicate;
use iploc::deep::{DeepEndpoints, run_deep_verification};
use iploc::model::{
    ActiveProbeSummary, BgpCommunitySignal, BgpInfo, IplocReport, IpmapInfo, NetworkProbeInfo,
    PipelineKind, ProbeProtocol, ProviderResult, RiskFlags, TargetReport, TargetSource,
    VantageMeasurement, VerdictConfidence,
};
use iploc::render::{human, json, short};

fn sample_provider(
    id: &str,
    pipeline: PipelineKind,
    cc: &str,
    country: &str,
    city: &str,
    region: &str,
    coords: (f64, f64),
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
        latitude: Some(coords.0),
        longitude: Some(coords.1),
        timezone: Some("UTC".to_string()),
        asn: Some(206264),
        org: Some("Example Network".to_string()),
        isp: None,
        reverse_dns: Some("host.example.com".to_string()),
        flags: RiskFlags {
            hosting: Some(true),
            proxy: Some(false),
            vpn: None,
            mobile: Some(false),
        },
        error: None,
    }
}

fn mock_probes_json() -> serde_json::Value {
    serde_json::json!([
        {
            "location": {
                "country": "JP", "state": null, "city": "Tokyo",
                "asn": 3258, "latitude": 35.69, "longitude": 139.69, "network": "JP Net"
            }
        },
        {
            "location": {
                "country": "JP", "state": null, "city": "Tokyo",
                "asn": 2914, "latitude": 35.68, "longitude": 139.75, "network": "NTT"
            }
        },
        {
            "location": {
                "country": "US", "state": "UT", "city": "Ogden",
                "asn": 18450, "latitude": 41.22, "longitude": -111.97, "network": "Utah Net"
            }
        },
        {
            "location": {
                "country": "US", "state": "UT", "city": "Salt Lake City",
                "asn": 7922, "latitude": 40.76, "longitude": -111.89, "network": "Comcast"
            }
        },
        {
            "location": {
                "country": "US", "state": "CA", "city": "Los Angeles",
                "asn": 174, "latitude": 34.05, "longitude": -118.24, "network": "Cogent"
            }
        },
        {
            "location": {
                "country": "US", "state": "VA", "city": "Ashburn",
                "asn": 14618, "latitude": 39.04, "longitude": -77.49, "network": "Amazon"
            }
        }
    ])
}

async fn mount_empty_ripestat_and_ipmap(server: &MockServer, ip: &str) {
    Mock::given(method("GET"))
        .and(path("/ripestat/data/prefix-overview/data.json"))
        .and(query_param("resource", ip))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": { "resource": format!("{ip}/24"), "announced": true, "asns": [{ "asn": 206264, "holder": "EXAMPLE" }] }
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/ripestat/data/looking-glass/data.json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": { "rrcs": [] } })),
        )
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/ripestat/data/routing-history/data.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "data": { "by_origin": [] } })),
        )
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("/ipmap/v1/locate/{ip}/best")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "location": null,
            "metadata": { "service": { "contributions": {} } }
        })))
        .mount(server)
        .await;
}

struct SeqPollResponder {
    calls: AtomicUsize,
    finished_body: serde_json::Value,
}

impl Respond for SeqPollResponder {
    fn respond(&self, _req: &Request) -> ResponseTemplate {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"v1\"")
                .set_body_json(serde_json::json!({ "status": "in-progress", "results": [] }))
        } else {
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"v2\"")
                .set_body_json(&self.finished_body)
        }
    }
}

#[tokio::test]
async fn globalping_icmp_adjudicates_tokyo_vs_utah_and_renders_cleanly() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    mount_empty_ripestat_and_ipmap(&server, "108.165.201.139").await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/probes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(mock_probes_json()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/gp/v1/measurements"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(serde_json::json!({ "id": "m-icmp-1" })),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/measurements/m-icmp-1"))
        .respond_with(SeqPollResponder {
            calls: AtomicUsize::new(0),
            finished_body: serde_json::json!({
                "status": "finished",
                "results": [
                    {
                        "probe": { "city": "Tokyo", "state": null, "country": "JP", "latitude": 35.69, "longitude": 139.69, "asn": 3258, "network": "JP Net" },
                        "result": { "status": "finished", "stats": { "min": 1.48, "avg": 1.9, "rcv": 2, "loss": 0 } }
                    },
                    {
                        "probe": { "city": "Ogden", "state": "UT", "country": "US", "latitude": 41.22, "longitude": -111.97, "asn": 18450, "network": "Utah Net" },
                        "result": { "status": "finished", "stats": { "min": 102.38, "avg": 104.0, "rcv": 2, "loss": 0 } }
                    }
                ]
            }),
        })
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
            (35.68, 139.75),
        ),
        sample_provider(
            "ipsb",
            PipelineKind::Maxmind,
            "JP",
            "Japan",
            "Tokyo",
            "Tokyo",
            (35.68, 139.75),
        ),
        sample_provider(
            "geojs",
            PipelineKind::Maxmind,
            "JP",
            "Japan",
            "Tokyo",
            "Tokyo",
            (35.68, 139.75),
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Orem",
            "Utah",
            (40.29, -111.67),
        ),
        sample_provider(
            "ipwhois",
            PipelineKind::WhoisGeofeed,
            "US",
            "United States",
            "Provo",
            "Utah",
            (40.28, -111.71),
        ),
        sample_provider(
            "ip2location",
            PipelineKind::IndependentDb,
            "US",
            "United States",
            "Orem",
            "Utah",
            (40.29, -111.69),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 10,
        globalping_stage_timeout_ms: 1500,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 80,
    };

    let deep =
        run_deep_verification(&client, ip, &consensus, 1000, &endpoints, true, true, false).await;

    assert!(deep.auto_triggered);
    assert_eq!(deep.verdict.confidence, VerdictConfidence::High);
    assert_eq!(deep.verdict.country_code.as_deref(), Some("JP"));
    assert_eq!(deep.verdict.city.as_deref(), Some("Tokyo"));
    assert_eq!(deep.verdict.method, "active_icmp");
    assert_eq!(
        deep.active_probe.as_ref().unwrap().protocol_used,
        Some(ProbeProtocol::Icmp)
    );

    let report = IplocReport {
        schema_version: 1,
        generated_at: "2026-12-05T12:00:00Z".to_string(),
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
    assert!(human_out.contains("Verification (Auto)"));
    assert!(human_out.contains("Active Latency (Globalping · ICMP)"));
    assert!(human_out.contains("PROBE"));
    assert!(human_out.contains("ASN"));
    assert!(human_out.contains("RTT"));
    assert!(human_out.contains("MAX RADIUS"));
    assert!(human_out.contains("Routing & Passive Signals"));
    assert!(human_out.contains("Tokyo, Japan (JP)"));
    assert!(!human_out.contains("RDAP Ownership"));
    assert!(!human_out.contains("RFC 8805"));

    let short_out = short::render(&report, false);
    assert!(!short_out.contains('\x1b'));
    assert!(short_out.contains("108.165.201.139  JP*  Tokyo  AS206264  (icmp:1.5ms Tokyo,JP)"));

    let json_out = json::render(&report);
    assert!(!json_out.contains('\x1b'));
    let val: serde_json::Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(val["results"][0]["deep"]["verdict"]["country_code"], "JP");
    assert_eq!(
        val["results"][0]["deep"]["verdict"]["method"],
        "active_icmp"
    );
}

#[tokio::test]
async fn globalping_falls_back_icmp_to_tcp443_to_tcp80_and_never_uses_traceroute() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "198.51.100.10".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    mount_empty_ripestat_and_ipmap(&server, "198.51.100.10").await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/probes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(mock_probes_json()))
        .mount(&server)
        .await;

    let stage_calls = AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/gp/v1/measurements"))
        .respond_with(move |req: &Request| {
            let body: serde_json::Value = req.body_json().unwrap();
            assert_eq!(body["type"], "ping"); // Never traceroute or mtr!
            assert!(body["measurementOptions"].get("ipVersion").is_none());
            let proto = body["measurementOptions"]["protocol"].as_str().unwrap();
            let port = body["measurementOptions"]["port"].as_u64();
            let n = stage_calls.fetch_add(1, Ordering::SeqCst);
            let id = match (n, proto, port) {
                (0, "ICMP", None) => "m-1",
                (1, "TCP", Some(443)) => {
                    assert_eq!(body["locations"], "m-1");
                    "m-2"
                }
                (2, "TCP", Some(80)) => {
                    assert_eq!(body["locations"], "m-2");
                    "m-3"
                }
                other => panic!("unexpected measurement sequence: {other:?}"),
            };
            ResponseTemplate::new(202).set_body_json(serde_json::json!({ "id": id }))
        })
        .mount(&server)
        .await;

    // ICMP & TCP:443 -> 100% loss
    for m_path in ["/gp/v1/measurements/m-1", "/gp/v1/measurements/m-2"] {
        Mock::given(method("GET"))
            .and(path(m_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "finished",
                "results": [
                    {
                        "probe": { "city": "Los Angeles", "state": "CA", "country": "US", "latitude": 34.05, "longitude": -118.24, "asn": 174 },
                        "result": { "status": "finished", "stats": { "min": null, "avg": null, "rcv": 0, "loss": 100 } }
                    },
                    {
                        "probe": { "city": "Ashburn", "state": "VA", "country": "US", "latitude": 39.04, "longitude": -77.49, "asn": 14618 },
                        "result": { "status": "finished", "stats": { "min": null, "avg": null, "rcv": 0, "loss": 100 } }
                    }
                ]
            })))
            .mount(&server)
            .await;
    }

    // TCP:80 -> succeeds in Los Angeles!
    Mock::given(method("GET"))
        .and(path("/gp/v1/measurements/m-3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "finished",
            "results": [
                {
                    "probe": { "city": "Los Angeles", "state": "CA", "country": "US", "latitude": 34.05, "longitude": -118.24, "asn": 174 },
                    "result": { "status": "finished", "stats": { "min": 1.9, "avg": 2.2, "rcv": 2, "loss": 0 } }
                },
                {
                    "probe": { "city": "Ashburn", "state": "VA", "country": "US", "latitude": 39.04, "longitude": -77.49, "asn": 14618 },
                    "result": { "status": "finished", "stats": { "min": 64.5, "avg": 65.1, "rcv": 2, "loss": 0 } }
                }
            ]
        })))
        .mount(&server)
        .await;

    let providers = vec![
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Los Angeles",
            "California",
            (34.05, -118.24),
        ),
        sample_provider(
            "ipwhois",
            PipelineKind::WhoisGeofeed,
            "US",
            "United States",
            "Ashburn",
            "Virginia",
            (39.04, -77.49),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 10,
        globalping_stage_timeout_ms: 1500,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 80,
    };

    let deep = run_deep_verification(
        &client, ip, &consensus, 1000, &endpoints, true, false, false,
    )
    .await;
    let act = deep.active_probe.as_ref().unwrap();
    assert_eq!(
        act.protocols_tried,
        vec![
            ProbeProtocol::Icmp,
            ProbeProtocol::Tcp443,
            ProbeProtocol::Tcp80
        ]
    );
    assert_eq!(act.protocol_used, Some(ProbeProtocol::Tcp80));
    assert_eq!(deep.verdict.confidence, VerdictConfidence::High);
    assert_eq!(deep.verdict.city.as_deref(), Some("Los Angeles"));
    assert_eq!(deep.verdict.method, "active_tcp80");
}

#[tokio::test]
async fn globalping_handles_422_relaxation_and_429_rate_limit_cleanly() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    mount_empty_ripestat_and_ipmap(&server, "108.165.201.139").await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/probes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(mock_probes_json()))
        .mount(&server)
        .await;

    let attempts = AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/gp/v1/measurements"))
        .respond_with(move |_req: &Request| {
            let n = attempts.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // First strict location attempt -> 422 -> relax ASN!
                ResponseTemplate::new(422)
            } else {
                // Second attempt -> 429 rate limited
                ResponseTemplate::new(429)
            }
        })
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
            (35.68, 139.75),
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Orem",
            "Utah",
            (40.29, -111.67),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 10,
        globalping_stage_timeout_ms: 1500,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 80,
    };

    let deep =
        run_deep_verification(&client, ip, &consensus, 1000, &endpoints, true, true, false).await;
    let err = deep
        .active_probe
        .as_ref()
        .unwrap()
        .error
        .as_deref()
        .unwrap();
    assert!(err.contains("rate limit"));
    assert_eq!(deep.verdict.confidence, VerdictConfidence::Inconclusive);
}

#[tokio::test]
async fn globalping_all_protocols_dropped_reports_gracefully_without_traceroute() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "110.242.68.66".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    mount_empty_ripestat_and_ipmap(&server, "110.242.68.66").await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/probes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(mock_probes_json()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/gp/v1/measurements"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(serde_json::json!({ "id": "m-drop" })),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/measurements/m-drop"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "finished",
            "results": [{
                "probe": { "city": "Tokyo", "state": null, "country": "JP", "latitude": 35.69, "longitude": 139.69, "asn": 3258 },
                "result": { "status": "finished", "stats": { "min": null, "avg": null, "rcv": 0, "loss": 100 } }
            }]
        })))
        .mount(&server)
        .await;

    let providers = vec![
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "CN",
            "China",
            "Shijiazhuang",
            "Hebei",
            (38.04, 114.48),
        ),
        sample_provider(
            "iplocate",
            PipelineKind::WhoisGeofeed,
            "CN",
            "China",
            "Shanghai",
            "Shanghai",
            (31.22, 121.46),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 10,
        globalping_stage_timeout_ms: 1500,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 80,
    };

    let deep =
        run_deep_verification(&client, ip, &consensus, 1000, &endpoints, true, true, false).await;
    let act = deep.active_probe.as_ref().unwrap();
    assert_eq!(act.protocol_used, None);
    assert_eq!(act.protocols_tried.len(), 3);
    assert!(act.error.as_deref().unwrap().contains("dropped"));
    assert_eq!(deep.verdict.confidence, VerdictConfidence::Inconclusive);
}

#[tokio::test]
async fn ipmap_anycast_short_circuits_globalping() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/ripestat/data/prefix-overview/data.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": { "resource": "1.1.1.0/24", "announced": true, "asns": [{ "asn": 13335, "holder": "CLOUDFLARE" }] }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ripestat/data/looking-glass/data.json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": { "rrcs": [] } })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ripestat/data/routing-history/data.json"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "data": { "by_origin": [] } })),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/ipmap/v1/locate/1.1.1.1/best"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "location": { "cityName": "Taipei", "countryName": "Taiwan", "countryCodeAlpha2": "TW", "latitude": 25.05, "longitude": 121.53 },
            "metadata": { "service": { "contributions": { "1.1.1.1": { "engines": [
                { "engine": "latency", "metadata": { "numClusters": 40, "anycast": true } }
            ] } } } }
        })))
        .mount(&server)
        .await;

    // Notice Globalping is NOT mounted — calling it would 404 or fail; ipmap must short-circuit it!
    let providers = vec![
        sample_provider(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "AU",
            "Australia",
            "Brisbane",
            "Queensland",
            (-27.46, 153.02),
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Los Angeles",
            "California",
            (34.05, -118.24),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 10,
        globalping_stage_timeout_ms: 1500,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 80,
    };

    let deep = run_deep_verification(
        &client, ip, &consensus, 1000, &endpoints, true, false, false,
    )
    .await;
    assert!(deep.active_probe.is_none());
    assert!(deep.verdict.is_anycast);
    assert_eq!(deep.verdict.confidence, VerdictConfidence::High);
    assert_eq!(deep.verdict.method, "ipmap_anycast");
}

#[test]
fn adjudicator_detects_disjoint_sol_anycast_and_third_location_warning() {
    let providers = vec![
        sample_provider(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "JP",
            "Japan",
            "Tokyo",
            "Tokyo",
            (35.68, 139.75),
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Orem",
            "Utah",
            (40.29, -111.67),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let bgp = BgpInfo {
        prefix: None,
        origin_asns: vec![206264],
        origin_holder: None,
        asn_churn_12m: None,
        historical_asns_12m: vec![],
        geo_signals: vec![],
        error: None,
    };
    let net = NetworkProbeInfo {
        rdns: None,
        tcp_rtt_ms: None,
        tcp_probe_port: None,
        tcp_probe_kind: None,
        open_tcp_ports: vec![],
        ptr_geo_hint: None,
        tcp_probe_note: None,
    };

    // Case A: Disjoint speed-of-light disks -> Anycast
    let anycast_probes = ActiveProbeSummary {
        source: "globalping".into(),
        protocol_used: Some(ProbeProtocol::Icmp),
        protocols_tried: vec![ProbeProtocol::Icmp],
        probes: vec![
            VantageMeasurement {
                city: Some("Tokyo".into()),
                state: None,
                country_code: "JP".into(),
                latitude: 35.69,
                longitude: 139.69,
                asn: Some(3258),
                network: None,
                target_cluster_id: Some(0),
                min_rtt_ms: Some(1.1),
                avg_rtt_ms: Some(1.2),
                packet_loss_pct: 0.0,
                max_physical_km: Some(112.0),
            },
            VantageMeasurement {
                city: Some("Frankfurt".into()),
                state: None,
                country_code: "DE".into(),
                latitude: 50.11,
                longitude: 8.68,
                asn: Some(3320),
                network: None,
                target_cluster_id: Some(1),
                min_rtt_ms: Some(1.3),
                avg_rtt_ms: Some(1.5),
                packet_loss_pct: 0.0,
                max_physical_km: Some(133.0),
            },
        ],
        anycast_detected: true,
        third_location_warning: None,
        error: None,
    };
    let v_any = adjudicate(&consensus, Some(&anycast_probes), None, &bgp, &net);
    assert!(v_any.is_anycast);
    assert_eq!(v_any.confidence, VerdictConfidence::High);

    // Case B: Third-location anomaly (Tokyo 72 ms, Utah 185 ms -> actually in Singapore)
    let third_loc_probes = ActiveProbeSummary {
        source: "globalping".into(),
        protocol_used: Some(ProbeProtocol::Icmp),
        protocols_tried: vec![ProbeProtocol::Icmp],
        probes: vec![
            VantageMeasurement {
                city: Some("Tokyo".into()),
                state: None,
                country_code: "JP".into(),
                latitude: 35.69,
                longitude: 139.69,
                asn: Some(3258),
                network: None,
                target_cluster_id: Some(0),
                min_rtt_ms: Some(72.0),
                avg_rtt_ms: Some(73.0),
                packet_loss_pct: 0.0,
                max_physical_km: Some(7351.0),
            },
            VantageMeasurement {
                city: Some("Ogden".into()),
                state: Some("UT".into()),
                country_code: "US".into(),
                latitude: 41.22,
                longitude: -111.97,
                asn: Some(18450),
                network: None,
                target_cluster_id: Some(1),
                min_rtt_ms: Some(185.0),
                avg_rtt_ms: Some(186.0),
                packet_loss_pct: 0.0,
                max_physical_km: Some(18888.0),
            },
        ],
        anycast_detected: false,
        third_location_warning: None,
        error: None,
    };
    let v_third = adjudicate(&consensus, Some(&third_loc_probes), None, &bgp, &net);
    assert!(v_third.warning.is_some());
    assert_ne!(v_third.confidence, VerdictConfidence::High);

    // Case C: BGP >= 3 countries -> Anycast
    let bgp_any = BgpInfo {
        prefix: Some("1.1.1.0/24".into()),
        origin_asns: vec![13335],
        origin_holder: Some("CLOUDFLARE".into()),
        asn_churn_12m: None,
        historical_asns_12m: vec![],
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
    let v_bgp_any = adjudicate(
        &consensus,
        None,
        Some(&IpmapInfo::default()),
        &bgp_any,
        &net,
    );
    assert!(v_bgp_any.is_anycast);
    assert_eq!(v_bgp_any.confidence, VerdictConfidence::Medium);
}

#[test]
fn regional_conflict_ignores_foreign_bgp_peering_without_corroboration() {
    let providers = vec![
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "CN",
            "China",
            "Baoding",
            "Hebei",
            (38.87, 115.46),
        ),
        sample_provider(
            "iplocate",
            PipelineKind::WhoisGeofeed,
            "CN",
            "China",
            "Shanghai",
            "Shanghai",
            (31.22, 121.46),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let bgp = BgpInfo {
        prefix: Some("110.240.0.0/12".into()),
        origin_asns: vec![4837],
        origin_holder: Some("CHINA169-Backbone".into()),
        asn_churn_12m: Some(1),
        historical_asns_12m: vec![4837],
        geo_signals: vec![BgpCommunitySignal {
            token: "2914:1403".into(),
            carrier: "NTT AS2914".into(),
            country_code: Some("JP".into()),
            country: Some("Japan".into()),
            city: Some("Osaka".into()),
            description: "Osaka, JP (MSA origin)".into(),
        }],
        error: None,
    };
    let net = NetworkProbeInfo {
        rdns: None,
        tcp_rtt_ms: None,
        tcp_probe_port: None,
        tcp_probe_kind: None,
        open_tcp_ports: vec![],
        ptr_geo_hint: None,
        tcp_probe_note: None,
    };

    let verdict = adjudicate(&consensus, None, Some(&IpmapInfo::default()), &bgp, &net);
    assert_eq!(verdict.confidence, VerdictConfidence::Inconclusive);
    assert_eq!(verdict.country_code, None);
}

#[tokio::test]
async fn globalping_stage_poll_timeout_advances_to_next_protocol() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "198.51.100.20".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    mount_empty_ripestat_and_ipmap(&server, "198.51.100.20").await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/probes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(mock_probes_json()))
        .mount(&server)
        .await;

    let stage_calls = AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/gp/v1/measurements"))
        .respond_with(move |_req: &Request| {
            let n = stage_calls.fetch_add(1, Ordering::SeqCst);
            let id = match n {
                0 => "m-icmp",
                1 => "m-tcp443",
                2 => "m-tcp80",
                other => panic!("unexpected measurement stage: {other}"),
            };
            ResponseTemplate::new(202).set_body_json(serde_json::json!({ "id": id }))
        })
        .mount(&server)
        .await;

    // ICMP finishes cleanly with 100% loss.
    Mock::given(method("GET"))
        .and(path("/gp/v1/measurements/m-icmp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "finished",
            "results": [
                {
                    "probe": { "city": "Los Angeles", "state": "CA", "country": "US", "latitude": 34.05, "longitude": -118.24, "asn": 174 },
                    "result": { "status": "finished", "stats": { "min": null, "avg": null, "rcv": 0, "loss": 100 } }
                },
                {
                    "probe": { "city": "Ashburn", "state": "VA", "country": "US", "latitude": 39.04, "longitude": -77.49, "asn": 14618 },
                    "result": { "status": "finished", "stats": { "min": null, "avg": null, "rcv": 0, "loss": 100 } }
                }
            ]
        })))
        .mount(&server)
        .await;

    // TCP:443 stays in-progress indefinitely so stage_timeout_ms expires -> must advance to TCP:80!
    Mock::given(method("GET"))
        .and(path("/gp/v1/measurements/m-tcp443"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "in-progress",
            "results": []
        })))
        .mount(&server)
        .await;

    // TCP:80 succeeds in Los Angeles!
    Mock::given(method("GET"))
        .and(path("/gp/v1/measurements/m-tcp80"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "finished",
            "results": [
                {
                    "probe": { "city": "Los Angeles", "state": "CA", "country": "US", "latitude": 34.05, "longitude": -118.24, "asn": 174 },
                    "result": { "status": "finished", "stats": { "min": 2.1, "avg": 2.4, "rcv": 2, "loss": 0 } }
                },
                {
                    "probe": { "city": "Ashburn", "state": "VA", "country": "US", "latitude": 39.04, "longitude": -77.49, "asn": 14618 },
                    "result": { "status": "finished", "stats": { "min": 65.0, "avg": 66.0, "rcv": 2, "loss": 0 } }
                }
            ]
        })))
        .mount(&server)
        .await;

    let providers = vec![
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Los Angeles",
            "California",
            (34.05, -118.24),
        ),
        sample_provider(
            "ipwhois",
            PipelineKind::WhoisGeofeed,
            "US",
            "United States",
            "Ashburn",
            "Virginia",
            (39.04, -77.49),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 15,
        globalping_stage_timeout_ms: 80,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 80,
    };

    let deep = run_deep_verification(
        &client, ip, &consensus, 1000, &endpoints, true, false, false,
    )
    .await;
    let act = deep.active_probe.as_ref().unwrap();
    assert_eq!(
        act.protocols_tried,
        vec![
            ProbeProtocol::Icmp,
            ProbeProtocol::Tcp443,
            ProbeProtocol::Tcp80
        ]
    );
    assert_eq!(act.protocol_used, Some(ProbeProtocol::Tcp80));
    assert!(act.error.is_none());
    assert_eq!(deep.verdict.confidence, VerdictConfidence::High);
    assert_eq!(deep.verdict.city.as_deref(), Some("Los Angeles"));
    assert_eq!(deep.verdict.method, "active_tcp80");
}

#[allow(clippy::too_many_arguments)]
fn ch_node(
    cc: &str,
    continent: &str,
    city: &str,
    lat: Option<f64>,
    lon: Option<f64>,
    asn: &str,
    status: i64,
    rtt: f64,
) -> serde_json::Value {
    serde_json::json!({
        "continent": continent,
        "countryCode": cc,
        "city": city,
        "asn": asn,
        "isp": "MockISP",
        "datacenter": "MockDC",
        "latitude": lat,
        "longitude": lon,
        "checks": [{
            "status": status,
            "connectiontime": rtt
        }]
    })
}

#[tokio::test]
async fn globalping_429_falls_back_to_checkhost_worldwide_and_adjudicates() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    mount_empty_ripestat_and_ipmap(&server, "108.165.201.139").await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/probes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(mock_probes_json()))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/gp/v1/measurements"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/ch/ping"))
        .respond_with(|req: &Request| {
            let body: serde_json::Value = req.body_json().unwrap();
            assert_eq!(body["target"], "108.165.201.139");
            assert!(body.get("region").is_none());
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true,
                "uuid": "ch-ping-1"
            }))
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/ch/report/ch-ping-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "T1-TOR-1": ch_node("T1", "AN", "Onion", Some(37.56), Some(-122.00), "", 1, 1.0),
                "JP-TOK-Pumpcloud": ch_node("JP", "AS", "Tokyo", None, None, "AS206675", 1, 2.0),
                "IS-REY-Flokinet": ch_node("IS", "EU", "Reykjavik (Miðborg)", Some(60.19), Some(24.94), "AS200651", 1, 195.0),
                "US-LOS-DCX": ch_node("US", "NA", "Los Angeles", Some(34.05), Some(-118.27), "AS29802", 1, 108.0),
                "DE-FRA-VMHEAVEN": ch_node("DE", "EU", "Frankfurt am Main", Some(50.08), Some(8.47), "AS215607", 1, 210.0),
                "NL-AMS-Aluy": ch_node("NL", "EU", "Amsterdam", Some(52.37), Some(4.89), "AS211507", 1, 212.0),
                "FR-PAR-Datacamp": ch_node("FR", "EU", "Paris", None, None, "AS212238", 1, 215.0),
                "GB-LON-ABR": ch_node("GB", "EU", "London", Some(51.50), Some(-0.11), "AS203758", 1, 218.0),
                "CH-ZUR-Privatelayer": ch_node("CH", "EU", "Zurich", Some(47.39), Some(8.51), "AS51852", 1, 220.0),
                "ES-BCN-Coldhosting": ch_node("ES", "EU", "Barcelona", Some(41.38), Some(2.04), "AS197795", 1, 225.0),
                "NO-OSL-Servetheworldas": ch_node("NO", "EU", "Oslo", Some(59.91), Some(10.84), "AS34989", 1, 228.0),
                "RO-BUC-Flokinet": ch_node("RO", "EU", "Bucharest", Some(44.43), Some(26.10), "AS200651", 1, 232.0)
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
            (35.68, 139.75),
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Orem",
            "Utah",
            (40.29, -111.67),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 10,
        globalping_stage_timeout_ms: 80,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 40,
    };

    let deep =
        run_deep_verification(&client, ip, &consensus, 1000, &endpoints, true, true, false).await;
    let act = deep.active_probe.as_ref().unwrap();
    assert_eq!(act.source, "check-host.cc");
    assert_eq!(act.protocol_used, Some(ProbeProtocol::Icmp));
    assert!(act.probes.iter().all(|p| p.country_code != "T1"));
    assert_eq!(deep.verdict.confidence, VerdictConfidence::High);
    assert_eq!(deep.verdict.country_code.as_deref(), Some("JP"));
    assert_eq!(deep.verdict.city.as_deref(), Some("Tokyo"));
    assert!(!deep.verdict.is_anycast);

    let report = IplocReport {
        schema_version: 1,
        generated_at: "2026-12-05T12:00:00Z".to_string(),
        proxy: None,
        results: vec![TargetReport {
            ip,
            version: 4,
            source: TargetSource::Target,
            resolved_from: None,
            hostname: None,
            classification: "public".to_string(),
            classification_note: None,
            consensus,
            providers,
            deep: Some(deep),
        }],
        notes: vec![],
    };

    let human_compact = human::render(&report, false, false);
    assert!(human_compact.contains("Active Latency (Check-Host.cc · ICMP)"));
    assert!(human_compact.contains("more worldwide node(s) (run with -v for full list)"));

    let human_verbose = human::render(&report, true, false);
    assert!(!human_verbose.contains("more worldwide node(s)"));
    assert!(human_verbose.contains("Bucharest, RO"));
}

#[tokio::test]
async fn globalping_third_location_anomaly_triggers_checkhost_global_locator() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "198.51.100.50".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    mount_empty_ripestat_and_ipmap(&server, "198.51.100.50").await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/probes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {
                "location": {
                    "country": "US", "state": "UT", "city": "Ogden",
                    "asn": 18450, "latitude": 41.22, "longitude": -111.97, "network": "Utah Net"
                }
            },
            {
                "location": {
                    "country": "GB", "state": null, "city": "London",
                    "asn": 2914, "latitude": 51.50, "longitude": -0.12, "network": "NTT"
                }
            }
        ])))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/gp/v1/measurements"))
        .respond_with(
            ResponseTemplate::new(202).set_body_json(serde_json::json!({ "id": "m-third" })),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/measurements/m-third"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "finished",
            "results": [
                {
                    "probe": { "city": "Ogden", "state": "UT", "country": "US", "latitude": 41.22, "longitude": -111.97, "asn": 18450 },
                    "result": { "status": "finished", "stats": { "min": 185.0, "avg": 186.0, "rcv": 2, "loss": 0 } }
                },
                {
                    "probe": { "city": "London", "state": null, "country": "GB", "latitude": 51.50, "longitude": -0.12, "asn": 2914 },
                    "result": { "status": "finished", "stats": { "min": 170.0, "avg": 171.0, "rcv": 2, "loss": 0 } }
                }
            ]
        })))
        .mount(&server)
        .await;

    let ch_calls = AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/ch/ping"))
        .respond_with(move |_req: &Request| {
            let n = ch_calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                n, 0,
                "third-location locator must spend at most 1 Check-Host.cc request"
            );
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true,
                "uuid": "ch-third-1"
            }))
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/ch/report/ch-third-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "SG-SIN-FDCServers": ch_node("SG", "AS", "Singapore", Some(1.29), Some(103.85), "AS30058", 1, 2.0),
                "KR-SEL-Kdatacenter": ch_node("KR", "AS", "Seoul", Some(37.40), Some(126.97), "AS45996", 1, 72.0),
                "DE-FRA-VMHEAVEN": ch_node("DE", "EU", "Frankfurt am Main", Some(50.08), Some(8.47), "AS215607", 1, 168.0)
            }
        })))
        .mount(&server)
        .await;

    let providers = vec![
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Orem",
            "Utah",
            (40.29, -111.67),
        ),
        sample_provider(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "GB",
            "United Kingdom",
            "London",
            "England",
            (51.51, -0.12),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 10,
        globalping_stage_timeout_ms: 500,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 40,
    };

    let deep =
        run_deep_verification(&client, ip, &consensus, 1000, &endpoints, true, true, false).await;
    let act = deep.active_probe.as_ref().unwrap();
    assert_eq!(act.source, "globalping+check-host.cc");
    assert_eq!(deep.verdict.method, "active_icmp_global");
    assert_eq!(deep.verdict.country_code.as_deref(), Some("SG"));
    assert_eq!(deep.verdict.city.as_deref(), Some("Singapore"));
    assert_eq!(deep.verdict.confidence, VerdictConfidence::High);
    assert!(deep.verdict.warning.is_some());
    assert!(!deep.verdict.is_anycast);

    let report = IplocReport {
        schema_version: 1,
        generated_at: "2026-12-05T12:00:00Z".to_string(),
        proxy: None,
        results: vec![TargetReport {
            ip,
            version: 4,
            source: TargetSource::Target,
            resolved_from: None,
            hostname: None,
            classification: "public".to_string(),
            classification_note: None,
            consensus,
            providers,
            deep: Some(deep),
        }],
        notes: vec![],
    };
    let short_out = short::render(&report, false);
    assert!(short_out.contains("SG*"));
}

#[tokio::test]
async fn checkhost_falls_back_icmp_to_tcp443_and_detects_worldwide_anycast() {
    let server = MockServer::start().await;
    let base = server.uri();
    let ip: IpAddr = "1.1.1.2".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    mount_empty_ripestat_and_ipmap(&server, "1.1.1.2").await;

    Mock::given(method("GET"))
        .and(path("/gp/v1/probes"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/ch/ping"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "success": true,
            "uuid": "ch-any-icmp"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/ch/report/ch-any-icmp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "US-LOS-DCX": ch_node("US", "NA", "Los Angeles", Some(34.05), Some(-118.27), "AS29802", 0, 0.0),
                "DE-FRA-VMHEAVEN": ch_node("DE", "EU", "Frankfurt am Main", Some(50.08), Some(8.47), "AS215607", 0, 0.0)
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/ch/tcp"))
        .respond_with(|req: &Request| {
            let body: serde_json::Value = req.body_json().unwrap();
            assert_eq!(body["port"], 443);
            assert!(body.get("region").is_none());
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "success": true,
                "uuid": "ch-any-tcp"
            }))
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/ch/report/ch-any-tcp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data": {
                "US-LOS-DCX": ch_node("US", "NA", "Los Angeles", Some(34.05), Some(-118.27), "AS29802", 1, 1.0),
                "DE-FRA-VMHEAVEN": ch_node("DE", "EU", "Frankfurt am Main", Some(50.08), Some(8.47), "AS215607", 1, 1.0),
                "DE-NBG-Hetzner": ch_node("DE", "EU", "Nuernberg", None, None, "AS24940", 1, 2.0),
                "DE-LIM-OVH": ch_node("DE", "EU", "Limburg", None, None, "AS16276", 1, 2.0),
                "JP-TOK-Pumpcloud": ch_node("JP", "AS", "Tokyo", None, None, "AS206675", 1, 1.0),
                "SG-SIN-FDCServers": ch_node("SG", "AS", "Singapore", Some(1.29), Some(103.85), "AS30058", 1, 1.0),
                "GB-LON-ABR": ch_node("GB", "EU", "London", Some(51.50), Some(-0.11), "AS203758", 1, 2.0),
                "AU-SYD-Onidel": ch_node("AU", "AU", "Sydney", Some(-33.86), Some(151.20), "AS152900", 1, 2.0),
                "BR-SAO-ServerSP": ch_node("BR", "SA", "Sao Paulo", Some(-23.63), Some(-46.63), "AS214456", 1, 2.0),
                "ZA-JOH-Virtarix": ch_node("ZA", "AF", "Johannesburg", Some(-26.20), Some(28.03), "AS328364", 1, 2.0)
            }
        })))
        .mount(&server)
        .await;

    let providers = vec![
        sample_provider(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "DE",
            "Germany",
            "Frankfurt",
            "Hesse",
            (50.11, 8.68),
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Los Angeles",
            "California",
            (34.05, -118.24),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let endpoints = DeepEndpoints {
        ripestat_base: format!("{base}/ripestat"),
        ipmap_base: format!("{base}/ipmap"),
        globalping_base: format!("{base}/gp"),
        checkhost_base: format!("{base}/ch"),
        probe_cache_path: None,
        globalping_poll_ms: 10,
        globalping_stage_timeout_ms: 500,
        checkhost_poll_ms: 10,
        checkhost_stage_timeout_ms: 40,
    };

    let deep =
        run_deep_verification(&client, ip, &consensus, 1000, &endpoints, true, true, false).await;
    let act = deep.active_probe.as_ref().unwrap();
    assert_eq!(act.source, "check-host.cc");
    assert_eq!(
        act.protocols_tried,
        vec![ProbeProtocol::Icmp, ProbeProtocol::Tcp443]
    );
    assert_eq!(act.protocol_used, Some(ProbeProtocol::Tcp443));
    assert!(act.anycast_detected);
    assert!(deep.verdict.is_anycast);
    assert_eq!(deep.verdict.method, "active_tcp443_anycast");
    assert!(deep.verdict.summary.contains("DE (1.0 ms)"));
    // Summary must deduplicate by country instead of repeating DE multiple times.
    assert_eq!(deep.verdict.summary.matches("DE (").count(), 1);
}

#[tokio::test]
#[ignore = "hits live api.check-host.cc; run with cargo test --test deep_mock live_checkhost -- --ignored"]
async fn live_checkhost_smoke_adjudicates_108_165_201_139() {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .unwrap();
    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let act = iploc::deep::checkhost::run_checkhost_adjudication(
        &client,
        "https://api.check-host.cc",
        ip,
        &[],
        &[ProbeProtocol::Icmp, ProbeProtocol::Tcp443],
        500,
        4000,
    )
    .await;
    assert_eq!(act.source, "check-host.cc");
    assert_eq!(act.protocol_used, Some(ProbeProtocol::Icmp));
    assert!(act.probes.len() >= 20);
    assert!(act.probes.iter().all(|p| p.country_code != "T1"));
    let fastest = act.probes.first().unwrap();
    assert_eq!(fastest.country_code, "JP");
}

#[test]
fn human_verification_ux_hides_raw_bgp_tags_tables_latency_and_dims_explanation() {
    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let providers = vec![
        sample_provider(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "JP",
            "Japan",
            "Tokyo",
            "Tokyo",
            (35.68, 139.75),
        ),
        sample_provider(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "US",
            "United States",
            "Orem",
            "Utah",
            (40.29, -111.67),
        ),
    ];
    let consensus = compute_consensus(&providers);
    let active = ActiveProbeSummary {
        source: "globalping".into(),
        protocol_used: Some(ProbeProtocol::Icmp),
        protocols_tried: vec![ProbeProtocol::Icmp],
        probes: vec![
            VantageMeasurement {
                city: Some("Tokyo".into()),
                state: None,
                country_code: "JP".into(),
                latitude: 35.69,
                longitude: 139.69,
                asn: Some(153371),
                network: None,
                target_cluster_id: Some(0),
                min_rtt_ms: Some(0.94),
                avg_rtt_ms: Some(1.10),
                packet_loss_pct: 0.0,
                max_physical_km: Some(96.0),
            },
            VantageMeasurement {
                city: Some("Ogden".into()),
                state: Some("UT".into()),
                country_code: "US".into(),
                latitude: 41.22,
                longitude: -111.97,
                asn: Some(18450),
                network: None,
                target_cluster_id: Some(1),
                min_rtt_ms: Some(108.09),
                avg_rtt_ms: Some(109.0),
                packet_loss_pct: 0.0,
                max_physical_km: Some(11036.0),
            },
        ],
        anycast_detected: false,
        third_location_warning: None,
        error: None,
    };
    let bgp = BgpInfo {
        prefix: Some("108.165.201.0/24".into()),
        origin_asns: vec![206264],
        origin_holder: Some("Amarutu Technology Ltd".into()),
        asn_churn_12m: Some(5),
        historical_asns_12m: vec![206264, 1, 2, 3, 4],
        geo_signals: vec![
            BgpCommunitySignal {
                token: "2914:1408".into(),
                carrier: "NTT AS2914".into(),
                country_code: Some("JP".into()),
                country: Some("Japan".into()),
                city: Some("Tokyo".into()),
                description: "Tokyo, JP (MSA origin)".into(),
            },
            BgpCommunitySignal {
                token: "174:21201".into(),
                carrier: "Cogent AS174".into(),
                country_code: None,
                country: None,
                city: None,
                description: "Asia Pacific customer/internal route".into(),
            },
        ],
        error: None,
    };
    let ipmap = IpmapInfo {
        country_code: Some("JP".into()),
        country: Some("Japan".into()),
        city: Some("Tokyo".into()),
        latitude: Some(35.69),
        longitude: Some(139.69),
        min_rtt_ms: Some(8.98),
        max_distance_km: Some(867.0),
        probe_lat: None,
        probe_lon: None,
        anycast: Some(false),
        num_clusters: None,
        error: None,
    };
    let net = NetworkProbeInfo {
        rdns: Some("jp1.com".into()),
        tcp_rtt_ms: Some(147),
        tcp_probe_port: Some(80),
        tcp_probe_kind: None,
        open_tcp_ports: vec![80],
        ptr_geo_hint: None,
        tcp_probe_note: None,
    };
    let verdict = adjudicate(&consensus, Some(&active), Some(&ipmap), &bgp, &net);
    let report = IplocReport {
        schema_version: 1,
        generated_at: "2026-12-05T12:00:00Z".to_string(),
        proxy: None,
        results: vec![TargetReport {
            ip,
            version: 4,
            source: TargetSource::Target,
            resolved_from: None,
            hostname: Some("jp1.com".into()),
            classification: "public".into(),
            classification_note: None,
            consensus,
            providers,
            deep: Some(iploc::model::DeepInfo {
                auto_triggered: true,
                bgp,
                ipmap: Some(ipmap),
                active_probe: Some(active),
                network: net,
                verdict,
            }),
        }],
        notes: vec![],
    };

    let compact = human::render(&report, false, false);
    let compact_flat = compact.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(!compact.contains('\x1b'));
    assert!(compact.contains("PROBE"));
    assert!(compact.contains("ASN"));
    assert!(compact.contains("RTT"));
    assert!(compact.contains("MAX RADIUS"));
    assert!(compact.contains("Routing & Passive Signals"));
    assert!(compact.contains("5 ASNs in 12m — active leasing"));
    assert!(compact.contains("Tokyo, JP (via NTT)"));
    assert!(compact_flat.contains("Corroborated by BGP ingress (Tokyo, JP)"));
    assert!(!compact.contains("2914:1408"));
    assert!(!compact.contains("174:21201"));
    assert!(!compact.contains("Communities"));

    let verbose = human::render(&report, true, false);
    assert!(verbose.contains("Communities"));
    assert!(verbose.contains("2914:1408"));
    assert!(verbose.contains("Amarutu Technology Ltd"));

    let colored = human::render(&report, false, true);
    assert!(colored.contains("\x1b[2m      Tokyo, JP measured 0.94 ms"));
}
