use std::net::IpAddr;
use std::time::Duration;

use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use iploc::cli::IpFamilyFilter;
use iploc::discovery::{DiscoveryEndpoint, DiscoveryFormat, discover_with_endpoints};
use iploc::providers::GeoProvider;
use iploc::providers::extra::{
    DbIpProvider, Ip9Provider, IpGuideProvider, IpLocateProvider, IpQueryProvider,
};
use iploc::providers::geojs::GeoJsProvider;
use iploc::providers::ip_api::IpApiProvider;
use iploc::providers::ip2location::Ip2LocationProvider;
use iploc::providers::ipapiis::IpApiIsProvider;
use iploc::providers::ipgeolocation::IpGeolocationProvider;
use iploc::providers::ipinfo::IpInfoProvider;
use iploc::providers::ipsb::IpSbProvider;
use iploc::providers::ipwhois::IpWhoisProvider;

#[tokio::test]
async fn all_ten_providers_parse_real_schemas() {
    let server = MockServer::start().await;
    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/json/108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status":"success","country":"Japan","countryCode":"JP","regionName":"Tokyo",
            "city":"Tokyo","zip":"100-0001","lat":35.6836,"lon":139.7492,"timezone":"Asia/Tokyo",
            "isp":"Ace Data Centers","org":"InterLIR LLC","as":"AS206264 Amarutu Technology Ltd",
            "reverse":"jp1.com","mobile":false,"proxy":true,"hosting":true
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/geoip/108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "region":"Tokyo","organization":"Ace Data Centers II","isp":"Ace Data Centers II",
            "city":"Tokyo","asn_organization":"Amarutu Technology Ltd","postal_code":"100-0001",
            "asn":206264,"latitude":35.6836,"country":"Japan","timezone":"Asia/Tokyo",
            "country_code":"JP","longitude":139.7492
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/ip/geo/108.165.201.139.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "asn":206264,"city":"Tokyo","country":"Japan","country_code":"JP",
            "latitude":"35.6836","longitude":"139.7492","organization":"AS206264 Amarutu Technology Ltd",
            "organization_name":"Amarutu Technology Ltd","region":"Tokyo","timezone":"Asia/Tokyo"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/108.165.201.139/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ip":"108.165.201.139","hostname":"jp1.com","city":"Orem","region":"Utah",
            "country":"US","loc":"40.2972,-111.6705","org":"AS206264 Amarutu Technology Ltd",
            "postal":"84097","timezone":"America/Denver"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ip":"108.165.201.139","success":true,"country":"United States","country_code":"US",
            "region":"Utah","city":"Provo-Orem","latitude":40.2794,"longitude":-111.7179,"postal":"84058",
            "connection":{"asn":206264,"org":"InterLIR LLC","isp":"Amarutu Technology Ltd"},
            "timezone":{"id":"America/Denver"}
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ip":"108.165.201.139","country_code":"US","country_name":"United States of America",
            "region_name":"Utah","city_name":"Orem","latitude":40.29688,"longitude":-111.6948,
            "zip_code":"84057","asn":"206264","as":"Amarutu Technology Ltd","is_proxy":false
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v2/free/108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "countryCode":"US","countryName":"United States","stateProv":"Utah","city":"Orem"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/108.165.201.139.ipguide"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let server_ipguide = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "network":{"autonomous_system":{"asn":206264,"organization":"Amarutu Technology Ltd"}},
            "location":{"city":"Tokyo","country":"Japan","timezone":"Asia/Tokyo","latitude":35.6836,"longitude":139.7492}
        })))
        .mount(&server_ipguide)
        .await;

    let server_ipquery = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "isp":{"asn":"AS206264","org":"Amarutu Technology Ltd","isp":"Amarutu Technology Ltd"},
            "location":{"country":"United States","country_code":"US","city":"Orem","state":"Utah","zipcode":"","latitude":40.3111,"longitude":-111.7034,"timezone":"America/Denver"},
            "risk":{"is_mobile":false,"is_vpn":false,"is_proxy":false,"is_datacenter":false}
        })))
        .mount(&server_ipquery)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/lookup/108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "country":"United States","country_code":"US","city":"Orem","subdivision":"Utah",
            "postal_code":"84057","latitude":40.2969,"longitude":-111.6946,"time_zone":"America/Denver",
            "asn":{"asn":"AS206264","name":"Amarutu Technology Ltd","type":"isp"},
            "privacy":{"is_hosting":true,"is_proxy":false,"is_vpn":true}
        })))
        .mount(&server)
        .await;

    let base = server.uri();
    let r_ip_api = IpApiProvider {
        base_url: base.clone(),
    }
    .lookup(&client, ip)
    .await;
    assert!(r_ip_api.ok);
    assert_eq!(r_ip_api.country_code.as_deref(), Some("JP"));
    assert_eq!(r_ip_api.asn, Some(206264));
    assert_eq!(r_ip_api.flags.proxy, Some(true));

    let r_ipsb = IpSbProvider {
        base_url: base.clone(),
    }
    .lookup(&client, ip)
    .await;
    assert!(r_ipsb.ok);
    assert_eq!(r_ipsb.country_code.as_deref(), Some("JP"));

    let r_geojs = GeoJsProvider {
        base_url: base.clone(),
    }
    .lookup(&client, ip)
    .await;
    assert!(r_geojs.ok);
    assert!((r_geojs.latitude.unwrap() - 35.6836).abs() < 1e-4);

    let r_ipinfo = IpInfoProvider {
        base_url: base.clone(),
        token: None,
    }
    .lookup(&client, ip)
    .await;
    assert!(r_ipinfo.ok);
    assert_eq!(r_ipinfo.country_code.as_deref(), Some("US"));
    assert_eq!(r_ipinfo.country.as_deref(), Some("United States"));
    assert_eq!(r_ipinfo.city.as_deref(), Some("Orem"));

    let r_ipwhois = IpWhoisProvider {
        base_url: base.clone(),
    }
    .lookup(&client, ip)
    .await;
    assert!(r_ipwhois.ok);
    assert_eq!(r_ipwhois.city.as_deref(), Some("Provo-Orem"));

    let r_ip2loc = Ip2LocationProvider {
        base_url: base.clone(),
        key: None,
    }
    .lookup(&client, ip)
    .await;
    assert!(r_ip2loc.ok);
    assert_eq!(r_ip2loc.asn, Some(206264));

    let r_dbip = DbIpProvider {
        base_url: base.clone(),
    }
    .lookup(&client, ip)
    .await;
    assert!(r_dbip.ok);
    assert_eq!(r_dbip.city.as_deref(), Some("Orem"));

    let r_ipguide = IpGuideProvider {
        base_url: server_ipguide.uri(),
    }
    .lookup(&client, ip)
    .await;
    assert!(r_ipguide.ok);
    assert_eq!(r_ipguide.country_code.as_deref(), Some("JP"));

    let r_ipquery = IpQueryProvider {
        base_url: server_ipquery.uri(),
    }
    .lookup(&client, ip)
    .await;
    assert!(r_ipquery.ok);
    assert_eq!(r_ipquery.country_code.as_deref(), Some("US"));

    let r_iplocate = IpLocateProvider { base_url: base }
        .lookup(&client, ip)
        .await;
    assert!(r_iplocate.ok);
    assert_eq!(r_iplocate.flags.vpn, Some(true));
    assert_eq!(r_iplocate.flags.hosting, Some(true));
}

#[tokio::test]
async fn handles_geojs_nil_coords_rate_limits_timeouts_and_no_secret_leak() {
    let server = MockServer::start().await;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/v1/ip/geo/1.1.1.1.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "asn":13335,"ip":"1.1.1.1","latitude":"nil","longitude":"nil","organization":"AS13335 Cloudflare, Inc."
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/1.1.1.1/json"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(600))
                .set_body_string("{}"),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/geoip/1.1.1.1"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>bad gateway</html>"))
        .mount(&server)
        .await;

    let r_geojs = GeoJsProvider {
        base_url: server.uri(),
    }
    .lookup(&client, ip)
    .await;
    assert!(!r_geojs.ok);
    assert_eq!(r_geojs.latitude, None);

    let r_429 = IpInfoProvider {
        base_url: server.uri(),
        token: Some("super_secret_token".into()),
    }
    .lookup(&client, ip)
    .await;
    assert!(!r_429.ok);
    assert_eq!(r_429.error.as_deref(), Some("rate limited (HTTP 429)"));
    assert!(!r_429.error.unwrap().contains("super_secret_token"));

    let r_timeout = Ip2LocationProvider {
        base_url: server.uri(),
        key: Some("secret_ip2loc_key".into()),
    }
    .lookup(&client, ip)
    .await;
    assert!(!r_timeout.ok);
    assert_eq!(r_timeout.error.as_deref(), Some("timeout"));
    assert!(!r_timeout.error.unwrap().contains("secret_ip2loc_key"));

    let r_html = IpSbProvider {
        base_url: server.uri(),
    }
    .lookup(&client, ip)
    .await;
    assert!(!r_html.ok);
    assert_eq!(r_html.error.as_deref(), Some("invalid JSON response"));
}

#[tokio::test]
async fn discovery_falls_back_across_endpoints() {
    let server = MockServer::start().await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/err"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/portal"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>Login</html>"))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/trace"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("fl=1\nip=34.122.135.21\ncolo=ORD\n"),
        )
        .mount(&server)
        .await;

    let base = server.uri();
    let v4_eps = vec![
        DiscoveryEndpoint {
            url: format!("{base}/err"),
            format: DiscoveryFormat::PlainText,
        },
        DiscoveryEndpoint {
            url: format!("{base}/portal"),
            format: DiscoveryFormat::PlainText,
        },
        DiscoveryEndpoint {
            url: format!("{base}/trace"),
            format: DiscoveryFormat::CloudflareTrace,
        },
    ];

    let res = discover_with_endpoints(IpFamilyFilter::V4Only, &client, &client, &v4_eps, &[], 1500)
        .await
        .unwrap();
    assert_eq!(res.v4, Some("34.122.135.21".parse().unwrap()));
    assert!(res.v6.is_none());
}

#[tokio::test]
async fn ipgeolocation_v3_parses_schema_respects_key_and_never_leaks_secret() {
    let server = MockServer::start().await;
    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/v3/ipgeo"))
        .and(query_param("apiKey", "good_secret_key"))
        .and(query_param("ip", "108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ip": "108.165.201.139",
            "location": {
                "country_code2": "JP",
                "country_name": "Japan",
                "state_prov": "Tokyo",
                "city": "Tokyo",
                "zipcode": "100-0001",
                "latitude": "35.68360",
                "longitude": "139.74920"
            },
            "asn": {
                "as_number": "AS206264",
                "organization": "Amarutu Technology Ltd",
                "type": "HOSTING"
            },
            "company": {
                "name": "Amarutu Technology Ltd",
                "type": "HOSTING"
            },
            "time_zone": {
                "name": "Asia/Tokyo"
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v3/ipgeo"))
        .and(query_param("apiKey", "bad_secret_key"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "message": "Invalid API key"
        })))
        .mount(&server)
        .await;

    let without_key = IpGeolocationProvider {
        base_url: server.uri(),
        api_key: None,
    };
    assert!(!without_key.is_default());
    assert!(without_key.is_keyed());
    assert!(!without_key.is_auto_enabled());
    let missing_res = without_key.lookup(&client, ip).await;
    assert!(!missing_res.ok);
    assert_eq!(
        missing_res.error.as_deref(),
        Some("missing IPGEOLOCATION_KEY env var")
    );

    let with_key = IpGeolocationProvider {
        base_url: server.uri(),
        api_key: Some("good_secret_key".to_string()),
    };
    assert!(!with_key.is_default());
    assert!(with_key.is_auto_enabled());
    let ok_res = with_key.lookup(&client, ip).await;
    assert!(ok_res.ok);
    assert_eq!(ok_res.country_code.as_deref(), Some("JP"));
    assert_eq!(ok_res.city.as_deref(), Some("Tokyo"));
    assert_eq!(ok_res.asn, Some(206264));
    assert_eq!(ok_res.flags.hosting, Some(true));
    assert!((ok_res.latitude.unwrap() - 35.6836).abs() < 1e-4);

    let bad_key = IpGeolocationProvider {
        base_url: server.uri(),
        api_key: Some("bad_secret_key".to_string()),
    };
    let err_res = bad_key.lookup(&client, ip).await;
    assert!(!err_res.ok);
    assert_eq!(err_res.error.as_deref(), Some("HTTP 401"));
    assert!(!err_res.error.unwrap().contains("bad_secret_key"));
}

#[tokio::test]
async fn ipapiis_handles_keyless_keyed_bogon_and_never_leaks_secret() {
    let keyless_server = MockServer::start().await;
    let keyed_server = MockServer::start().await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let ip: IpAddr = "108.165.201.139".parse().unwrap();
    let bogon_ip: IpAddr = "127.0.0.1".parse().unwrap();

    Mock::given(method("GET"))
        .and(path("/"))
        .and(query_param("q", "108.165.201.139"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ip": "108.165.201.139",
            "hostname": "jp1.com",
            "is_bogon": false,
            "company": "InterLIR LLC",
            "asn": "AS206264 Amarutu Technology Ltd",
            "city": "Orem",
            "region": "Utah",
            "country": "United States",
            "lat": 40.2969,
            "lon": -111.69465,
            "timezone": "America/Denver",
            "docs": "https://ipapi.is/free-tier.html?ref=api"
        })))
        .mount(&keyless_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/"))
        .and(query_param("q", "108.165.201.139"))
        .and(query_param("key", "good_ipapiis_key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ip": "108.165.201.139",
            "hostname": "jp1.com",
            "is_bogon": false,
            "is_mobile": false,
            "is_datacenter": true,
            "is_proxy": false,
            "is_vpn": "NordVPN",
            "vpn": {"service": "NordVPN"},
            "company": {"name": "InterLIR LLC", "type": "business"},
            "asn": {"asn": 206264, "org": "Amarutu Technology Ltd", "type": "hosting"},
            "location": {
                "country": "United States",
                "country_code": "US",
                "state": "Utah",
                "city": "Orem",
                "zip": "84057",
                "latitude": 40.2969,
                "longitude": -111.69465,
                "timezone": "America/Denver"
            }
        })))
        .mount(&keyed_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/"))
        .and(query_param("q", "127.0.0.1"))
        .and(query_param("key", "good_ipapiis_key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ip": "127.0.0.1",
            "hostname": null,
            "is_bogon": true
        })))
        .mount(&keyed_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/"))
        .and(query_param("key", "bad_ipapiis_key"))
        .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
            "error": "Invalid API Key",
            "error_code": "ERR_FORBIDDEN_INVALID_API_KEY"
        })))
        .mount(&keyed_server)
        .await;

    let keyless = IpApiIsProvider {
        base_url: keyless_server.uri(),
        api_key: None,
    };
    assert!(!keyless.is_default());
    assert!(keyless.is_keyed());
    assert!(!keyless.is_auto_enabled());

    let r_keyless = keyless.lookup(&client, ip).await;
    assert!(r_keyless.ok);
    assert_eq!(r_keyless.country_code.as_deref(), Some("US"));
    assert_eq!(r_keyless.country.as_deref(), Some("United States"));
    assert_eq!(r_keyless.city.as_deref(), Some("Orem"));
    assert_eq!(r_keyless.asn, Some(206264));
    assert_eq!(r_keyless.org.as_deref(), Some("Amarutu Technology Ltd"));
    assert_eq!(r_keyless.reverse_dns.as_deref(), Some("jp1.com"));

    let keyed = IpApiIsProvider {
        base_url: keyed_server.uri(),
        api_key: Some("good_ipapiis_key".to_string()),
    };
    assert!(!keyed.is_default());
    assert!(keyed.is_auto_enabled());

    let r_keyed = keyed.lookup(&client, ip).await;
    assert!(r_keyed.ok);
    assert_eq!(r_keyed.country_code.as_deref(), Some("US"));
    assert_eq!(r_keyed.postal.as_deref(), Some("84057"));
    assert_eq!(r_keyed.flags.hosting, Some(true));
    assert_eq!(r_keyed.flags.vpn, Some(true));
    assert_eq!(r_keyed.flags.proxy, Some(false));
    assert_eq!(r_keyed.flags.mobile, Some(false));

    Mock::given(method("GET"))
        .and(path("/"))
        .and(query_param("q", "136.226.50.55"))
        .and(query_param("key", "good_ipapiis_key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ip": "136.226.50.55",
            "is_bogon": false,
            "is_datacenter": false,
            "asn": {"asn": 22616, "org": "Zscaler", "type": "hosting"},
            "location": {"country": "United States", "country_code": "US", "city": "San Jose"}
        })))
        .mount(&keyed_server)
        .await;

    let r_bogon = keyed.lookup(&client, bogon_ip).await;
    assert!(!r_bogon.ok);
    assert_eq!(r_bogon.error.as_deref(), Some("bogon/non-public IP"));

    let r_swg = keyed
        .lookup(&client, "136.226.50.55".parse().unwrap())
        .await;
    assert!(r_swg.ok);
    assert_eq!(r_swg.flags.hosting, Some(false));

    let bad_key = IpApiIsProvider {
        base_url: keyed_server.uri(),
        api_key: Some("bad_ipapiis_key".to_string()),
    };
    let err_res = bad_key.lookup(&client, ip).await;
    assert!(!err_res.ok);
    assert_eq!(err_res.error.as_deref(), Some("HTTP 403"));
    assert!(!err_res.error.unwrap().contains("bad_ipapiis_key"));
}

#[tokio::test]
async fn ip9_parses_cn_v4_v6_empty_coords_and_errors() {
    let server = MockServer::start().await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/get"))
        .and(query_param("ip", "58.30.0.0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ret": 200,
            "data": {
                "ip": "58.30.0.0",
                "country": "中国",
                "country_code": "cn",
                "prov": "北京",
                "city": "北京",
                "post_code": "100000",
                "isp": "国研科技/歌华有线",
                "lng": "116.41",
                "lat": "39.93"
            },
            "qt": 0.001
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/get"))
        .and(query_param("ip", "2606:4700:4700::1111"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ret": 200,
            "data": {
                "ip": "2606:4700:4700::1111",
                "country": "美国",
                "country_code": "us",
                "prov": "",
                "city": "",
                "post_code": "",
                "isp": "Cloudflare",
                "lng": "",
                "lat": ""
            },
            "qt": 0.001
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/get"))
        .and(query_param("ip", "8.8.8.8"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "ret": 400,
            "msg": "invalid parameter"
        })))
        .mount(&server)
        .await;

    let provider = Ip9Provider {
        base_url: server.uri(),
    };
    assert!(!provider.is_default());
    assert!(!provider.is_keyed());
    assert!(!provider.is_auto_enabled());

    let r_cn = provider.lookup(&client, "58.30.0.0".parse().unwrap()).await;
    assert!(r_cn.ok);
    assert_eq!(r_cn.country_code.as_deref(), Some("CN"));
    assert_eq!(r_cn.country.as_deref(), Some("China"));
    assert_eq!(r_cn.city.as_deref(), Some("北京"));
    assert_eq!(r_cn.isp.as_deref(), Some("国研科技/歌华有线"));
    assert!((r_cn.latitude.unwrap() - 39.93).abs() < 1e-4);
    assert!((r_cn.longitude.unwrap() - 116.41).abs() < 1e-4);

    let r_v6 = provider
        .lookup(&client, "2606:4700:4700::1111".parse().unwrap())
        .await;
    assert!(r_v6.ok);
    assert_eq!(r_v6.country_code.as_deref(), Some("US"));
    assert_eq!(r_v6.country.as_deref(), Some("United States"));
    assert_eq!(r_v6.latitude, None);
    assert_eq!(r_v6.longitude, None);

    let r_err = provider.lookup(&client, "8.8.8.8".parse().unwrap()).await;
    assert!(!r_err.ok);
    assert_eq!(r_err.error.as_deref(), Some("invalid parameter"));
}
