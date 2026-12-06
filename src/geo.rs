use std::collections::{HashMap, HashSet};

use crate::countries::country_name_from_alpha2;
use crate::model::{LocationCluster, PipelineKind, ProviderResult};

pub const EARTH_RADIUS_KM: f64 = 6371.0088;
pub const METRO_MERGE_RADIUS_KM: f64 = 150.0;
pub const SOFT_CONFLICT_KM: f64 = 150.0;
pub const AUTO_VERIFY_KM: f64 = 300.0;
pub const FIBER_MAX_KM_PER_MS_RTT: f64 = 102.1;
pub const FIBER_EXPECTED_KM_PER_MS_RTT: f64 = 68.0;
pub const GEO_TOLERANCE_KM: f64 = 150.0;
pub const ANYCAST_MIN_PROBE_DIST_KM: f64 = 1000.0;

/// Great-circle distance in kilometers between two WGS-84 coordinates using Haversine.
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let phi1 = lat1.to_radians();
    let phi2 = lat2.to_radians();
    let d_phi = (lat2 - lat1).to_radians();
    let d_lam = (lon2 - lon1).to_radians();
    let sin_phi = (d_phi * 0.5).sin();
    let sin_lam = (d_lam * 0.5).sin();
    let a = (sin_phi * sin_phi + phi1.cos() * phi2.cos() * sin_lam * sin_lam).clamp(0.0, 1.0);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).max(0.0).sqrt());
    EARTH_RADIUS_KM * c
}

/// Known synthetic country/geographic centroids frequently returned by GeoIP databases
/// when only country-level accuracy is known (even when a city/region string is also populated).
const KNOWN_CENTROIDS: &[(&str, f64, f64, &[&str])] = &[
    (
        "CN",
        34.7725,
        113.7266,
        &["zhengzhou", "kaifeng", "郑州", "开封"],
    ),
    (
        "CN",
        35.8617,
        104.1954,
        &["lanzhou", "baiyin", "兰州", "白银"],
    ),
    (
        "US",
        37.7510,
        -97.8220,
        &["wichita", "cheney", "hutchinson"],
    ),
    ("US", 39.8283, -98.5795, &["lebanon"]),
    ("AU", -33.4940, 143.2104, &["balranald"]),
    ("AU", -25.2744, 133.7751, &[]),
    ("BR", -14.2350, -51.9253, &[]),
    ("IN", 21.9974, 79.0011, &["chhindwara"]),
    ("IN", 20.5937, 78.9629, &[]),
    ("DE", 51.2993, 9.4910, &["kassel"]),
    ("CA", 60.0000, -95.0000, &[]),
    ("CA", 56.1304, -106.3468, &[]),
    ("RU", 61.5240, 105.3188, &[]),
];

/// Returns true if `(lat, lon)` is invalid, Null Island, country-only, or a known country centroid.
pub fn is_placeholder_centroid(
    cc: &str,
    city: Option<&str>,
    region: Option<&str>,
    lat: f64,
    lon: f64,
) -> bool {
    if !lat.is_finite() || !lon.is_finite() || lat.abs() > 90.0 || lon.abs() > 180.0 {
        return true;
    }
    if lat.abs() < 0.01 && lon.abs() < 0.01 {
        return true;
    }
    if city.is_none() && region.is_none() {
        return true;
    }
    let city_lower = city.map(|c| c.to_ascii_lowercase());
    for (c_cc, c_lat, c_lon, allowed) in KNOWN_CENTROIDS {
        if cc.eq_ignore_ascii_case(c_cc) && haversine_km(lat, lon, *c_lat, *c_lon) <= 20.0 {
            let matches_real_city = city_lower
                .as_deref()
                .is_some_and(|cl| allowed.iter().any(|kw| cl.contains(kw)));
            if !matches_real_city {
                return true;
            }
        }
    }
    false
}

/// Curated approximate country coordinates used solely as a fallback when an entire country
/// camp has zero providers with usable city coordinates (e.g., `dbip`-only country vote).
pub fn country_approx_coords(alpha2: &str) -> Option<(f64, f64)> {
    let code = alpha2.trim().to_ascii_uppercase();
    let coords = match code.as_str() {
        "AE" => (25.2048, 55.2708),
        "AF" => (34.5553, 69.2075),
        "AL" => (41.3275, 19.8187),
        "AM" => (40.1792, 44.4991),
        "AR" => (-34.6037, -58.3816),
        "AT" => (48.2082, 16.3738),
        "AU" => (-33.8688, 151.2093),
        "AZ" => (40.4093, 49.8671),
        "BA" => (43.8563, 18.4131),
        "BD" => (23.8103, 90.4125),
        "BE" => (50.8503, 4.3517),
        "BG" => (42.6977, 23.3219),
        "BH" => (26.2285, 50.5860),
        "BO" => (-16.4897, -68.1193),
        "BR" => (-23.5505, -46.6333),
        "BY" => (53.9006, 27.5590),
        "CA" => (43.6532, -79.3832),
        "CH" => (47.3769, 8.5417),
        "CL" => (-33.4489, -70.6693),
        "CN" => (35.8617, 104.1954),
        "CO" => (4.7110, -74.0721),
        "CR" => (9.9281, -84.0907),
        "CY" => (35.1856, 33.3823),
        "CZ" => (50.0755, 14.4378),
        "DE" => (50.1109, 8.6821),
        "DK" => (55.6761, 12.5683),
        "DZ" => (36.7538, 3.0588),
        "EC" => (-0.1807, -78.4678),
        "EE" => (59.4370, 24.7536),
        "EG" => (30.0444, 31.2357),
        "ES" => (40.4168, -3.7038),
        "ET" => (9.0320, 38.7469),
        "FI" => (60.1699, 24.9384),
        "FR" => (48.8566, 2.3522),
        "GB" => (51.5074, -0.1278),
        "GE" => (41.7151, 44.8271),
        "GH" => (5.6037, -0.1870),
        "GR" => (37.9838, 23.7275),
        "HK" => (22.3193, 114.1694),
        "HR" => (45.8150, 15.9819),
        "HU" => (47.4979, 19.0402),
        "ID" => (-6.2088, 106.8456),
        "IE" => (53.3498, -6.2603),
        "IL" => (32.0853, 34.7818),
        "IN" => (19.0760, 72.8777),
        "IQ" => (33.3152, 44.3661),
        "IR" => (35.6892, 51.3890),
        "IS" => (64.1466, -21.9426),
        "IT" => (45.4642, 9.1900),
        "JO" => (31.9454, 35.9284),
        "JP" => (35.6762, 139.6503),
        "KE" => (-1.2921, 36.8219),
        "KH" => (11.5564, 104.9282),
        "KR" => (37.5665, 126.9780),
        "KW" => (29.3759, 47.9774),
        "KZ" => (51.1605, 71.4704),
        "LA" => (17.9757, 102.6331),
        "LB" => (33.8938, 35.5018),
        "LK" => (6.9271, 79.8612),
        "LT" => (54.6872, 25.2797),
        "LU" => (49.6116, 6.1319),
        "LV" => (56.9496, 24.1052),
        "MA" => (33.5731, -7.5898),
        "MD" => (47.0105, 28.8638),
        "MK" => (41.9981, 21.4254),
        "MM" => (16.8409, 96.1735),
        "MO" => (22.1987, 113.5439),
        "MT" => (35.8989, 14.5146),
        "MX" => (19.4326, -99.1332),
        "MY" => (3.1390, 101.6869),
        "NG" => (6.5244, 3.3792),
        "NL" => (52.3676, 4.9041),
        "NO" => (59.9139, 10.7522),
        "NP" => (27.7172, 85.3240),
        "NZ" => (-36.8485, 174.7633),
        "OM" => (23.5880, 58.3829),
        "PA" => (8.9824, -79.5199),
        "PE" => (-12.0464, -77.0428),
        "PH" => (14.5995, 120.9842),
        "PK" => (24.8607, 67.0011),
        "PL" => (52.2297, 21.0122),
        "PT" => (38.7223, -9.1393),
        "PY" => (-25.2637, -57.5759),
        "QA" => (25.2854, 51.5310),
        "RO" => (44.4268, 26.1025),
        "RS" => (44.7866, 20.4489),
        "RU" => (55.7558, 37.6173),
        "SA" => (24.7136, 46.6753),
        "SE" => (59.3293, 18.0686),
        "SG" => (1.3521, 103.8198),
        "SI" => (46.0569, 14.5058),
        "SK" => (48.1486, 17.1077),
        "TH" => (13.7563, 100.5018),
        "TN" => (36.8065, 10.1815),
        "TR" => (41.0082, 28.9784),
        "TW" => (25.0330, 121.5654),
        "UA" => (50.4501, 30.5234),
        "US" => (39.8283, -98.5795),
        "UY" => (-34.9011, -56.1645),
        "UZ" => (41.2995, 69.2401),
        "VE" => (10.4806, -66.9036),
        "VN" => (10.8231, 106.6297),
        "ZA" => (-26.2041, 28.0473),
        _ => return None,
    };
    Some(coords)
}

pub fn median_f64(mut vals: Vec<f64>) -> Option<f64> {
    vals.retain(|v| v.is_finite());
    if vals.is_empty() {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        Some(vals[mid])
    } else {
        Some((vals[mid - 1] + vals[mid]) * 0.5)
    }
}

struct DraftCluster<'a> {
    country_code: String,
    members: Vec<&'a ProviderResult>,
    usable_coords: Vec<(f64, f64)>,
    approx_coords: Option<(f64, f64)>,
}

impl<'a> DraftCluster<'a> {
    fn center(&self) -> Option<(f64, f64)> {
        if !self.usable_coords.is_empty() {
            let lat = median_f64(self.usable_coords.iter().map(|c| c.0).collect())?;
            let lon = median_f64(self.usable_coords.iter().map(|c| c.1).collect())?;
            Some((lat, lon))
        } else {
            self.approx_coords
        }
    }
}

/// Clusters responding providers into geographic metro groups (150 km merge radius within the
/// same country) while filtering out placeholder country centroids so they do not contaminate
/// coordinates or create false conflicts.
pub fn cluster_providers<F>(
    responding: &[&ProviderResult],
    rank_fn: F,
) -> (Vec<LocationCluster>, f64)
where
    F: Fn(&str) -> usize,
{
    let mut sorted: Vec<&ProviderResult> = responding.to_vec();
    sorted.sort_by(|a, b| {
        rank_fn(&a.id)
            .cmp(&rank_fn(&b.id))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut drafts: Vec<DraftCluster<'_>> = Vec::new();
    let mut deferred: Vec<&ProviderResult> = Vec::new();

    // Pass 1: cluster providers that have non-placeholder coordinates.
    for p in &sorted {
        let Some(cc) = p.country_code.as_deref() else {
            continue;
        };
        let usable = match (p.latitude, p.longitude) {
            (Some(lat), Some(lon))
                if !is_placeholder_centroid(
                    cc,
                    p.city.as_deref(),
                    p.region.as_deref(),
                    lat,
                    lon,
                ) =>
            {
                Some((lat, lon))
            }
            _ => None,
        };

        let Some((lat, lon)) = usable else {
            deferred.push(*p);
            continue;
        };

        let mut best_idx: Option<usize> = None;
        let mut best_dist = f64::INFINITY;
        for (idx, cl) in drafts.iter().enumerate() {
            if !cl.country_code.eq_ignore_ascii_case(cc) {
                continue;
            }
            if let Some((clat, clon)) = cl.center() {
                let d = haversine_km(clat, clon, lat, lon);
                if d <= METRO_MERGE_RADIUS_KM && d < best_dist {
                    best_dist = d;
                    best_idx = Some(idx);
                }
            }
        }

        if let Some(idx) = best_idx {
            drafts[idx].members.push(*p);
            drafts[idx].usable_coords.push((lat, lon));
        } else {
            drafts.push(DraftCluster {
                country_code: cc.to_ascii_uppercase(),
                members: vec![*p],
                usable_coords: vec![(lat, lon)],
                approx_coords: None,
            });
        }
    }

    // Track countries that already have at least one real-coord cluster before fallback synthesis.
    let real_countries: HashSet<String> = drafts.iter().map(|d| d.country_code.clone()).collect();

    // Pass 2: attach placeholder/missing-coord providers to matching city clusters, or synthesize
    // an approximate country cluster if no real cluster exists for that country yet.
    for p in deferred {
        let Some(cc) = p.country_code.as_deref() else {
            continue;
        };
        let cc_upper = cc.to_ascii_uppercase();

        if let Some(p_city) = p.city.as_deref() {
            let matching_idx = drafts
                .iter()
                .enumerate()
                .filter(|(_, d)| d.country_code == cc_upper)
                .filter(|(_, d)| {
                    d.members.iter().any(|m| {
                        m.city
                            .as_deref()
                            .is_some_and(|mc| mc.eq_ignore_ascii_case(p_city))
                    })
                })
                .max_by_key(|(_, d)| d.members.len())
                .map(|(idx, _)| idx);

            if let Some(idx) = matching_idx {
                drafts[idx].members.push(p);
                continue;
            }
        }

        if !real_countries.contains(&cc_upper) {
            if let Some(existing_fb) = drafts
                .iter_mut()
                .find(|d| d.country_code == cc_upper && d.approx_coords.is_some())
            {
                existing_fb.members.push(p);
            } else if let Some(approx) = country_approx_coords(&cc_upper) {
                drafts.push(DraftCluster {
                    country_code: cc_upper,
                    members: vec![p],
                    usable_coords: Vec::new(),
                    approx_coords: Some(approx),
                });
            }
        }
    }

    struct ScoredCluster {
        cluster: LocationCluster,
        pipeline_diversity: usize,
        best_rank: usize,
    }

    let mut finalized: Vec<ScoredCluster> = Vec::new();
    for d in drafts {
        let Some((lat, lon)) = d.center() else {
            continue;
        };
        let country = country_name_from_alpha2(&d.country_code)
            .map(str::to_string)
            .or_else(|| {
                d.members
                    .iter()
                    .filter_map(|m| m.country.as_ref())
                    .max_by_key(|c| c.len())
                    .cloned()
            })
            .unwrap_or_else(|| d.country_code.clone());

        let city = pick_cluster_city(&d.members, &rank_fn);
        let region = pick_cluster_region(&d.members, city.as_deref(), &rank_fn);
        let count = d.members.len();
        let providers: Vec<String> = d.members.iter().map(|m| m.id.clone()).collect();
        let pipelines: HashSet<PipelineKind> = d.members.iter().map(|m| m.pipeline).collect();
        let best_rank = d
            .members
            .iter()
            .map(|m| rank_fn(&m.id))
            .min()
            .unwrap_or(usize::MAX);

        finalized.push(ScoredCluster {
            cluster: LocationCluster {
                id: 0,
                country_code: d.country_code,
                country,
                region,
                city,
                latitude: lat,
                longitude: lon,
                count,
                providers,
                approx_coords: d.approx_coords.is_some(),
            },
            pipeline_diversity: pipelines.len(),
            best_rank,
        });
    }

    finalized.sort_by(|a, b| {
        b.cluster
            .count
            .cmp(&a.cluster.count)
            .then_with(|| b.pipeline_diversity.cmp(&a.pipeline_diversity))
            .then_with(|| a.best_rank.cmp(&b.best_rank))
            .then_with(|| a.cluster.country_code.cmp(&b.cluster.country_code))
            .then_with(|| a.cluster.city.cmp(&b.cluster.city))
    });

    let mut clusters: Vec<LocationCluster> = finalized
        .into_iter()
        .enumerate()
        .map(|(idx, mut item)| {
            item.cluster.id = idx;
            item.cluster
        })
        .collect();

    // Ensure distinct IDs and compute maximum pairwise spread.
    let mut max_distance_km = 0.0_f64;
    for i in 0..clusters.len() {
        for j in (i + 1)..clusters.len() {
            let d = haversine_km(
                clusters[i].latitude,
                clusters[i].longitude,
                clusters[j].latitude,
                clusters[j].longitude,
            );
            if d > max_distance_km {
                max_distance_km = d;
            }
        }
    }
    if clusters.len() < 2 {
        max_distance_km = 0.0;
    }

    // Touch id assignment cleanly (already 0..N).
    for (idx, c) in clusters.iter_mut().enumerate() {
        c.id = idx;
    }

    (clusters, max_distance_km)
}

fn pick_cluster_city<F>(members: &[&ProviderResult], rank_fn: &F) -> Option<String>
where
    F: Fn(&str) -> usize,
{
    let mut counts: HashMap<String, (usize, usize, String)> = HashMap::new();
    for m in members {
        if let Some(city) = &m.city {
            let key = city.to_ascii_lowercase();
            let r = rank_fn(&m.id);
            counts
                .entry(key)
                .and_modify(|(c, best_r, _)| {
                    *c += 1;
                    if r < *best_r {
                        *best_r = r;
                    }
                })
                .or_insert((1, r, city.clone()));
        }
    }
    counts
        .into_values()
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
        .map(|(_, _, display)| display)
}

fn pick_cluster_region<F>(
    members: &[&ProviderResult],
    chosen_city: Option<&str>,
    rank_fn: &F,
) -> Option<String>
where
    F: Fn(&str) -> usize,
{
    let iter_regions = |filtered: Vec<&ProviderResult>| -> Option<String> {
        let mut counts: HashMap<String, (usize, usize, String)> = HashMap::new();
        for m in filtered {
            if let Some(reg) = &m.region {
                let key = reg.to_ascii_lowercase();
                let r = rank_fn(&m.id);
                counts
                    .entry(key)
                    .and_modify(|(c, best_r, _)| {
                        *c += 1;
                        if r < *best_r {
                            *best_r = r;
                        }
                    })
                    .or_insert((1, r, reg.clone()));
            }
        }
        counts
            .into_values()
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)))
            .map(|(_, _, display)| display)
    };

    if let Some(city) = chosen_city {
        let matching: Vec<&ProviderResult> = members
            .iter()
            .copied()
            .filter(|m| {
                m.city
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(city))
            })
            .collect();
        if let Some(r) = iter_regions(matching) {
            return Some(r);
        }
    }
    iter_regions(members.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RiskFlags;

    fn make_prov(
        id: &str,
        pipeline: PipelineKind,
        cc: &str,
        city: Option<&str>,
        region: Option<&str>,
        coords: Option<(f64, f64)>,
    ) -> ProviderResult {
        ProviderResult {
            id: id.to_string(),
            pipeline,
            ok: true,
            latency_ms: 80,
            country_code: Some(cc.to_string()),
            country: country_name_from_alpha2(cc).map(str::to_string),
            region: region.map(str::to_string),
            city: city.map(str::to_string),
            postal: None,
            latitude: coords.map(|c| c.0),
            longitude: coords.map(|c| c.1),
            timezone: None,
            asn: Some(4837),
            org: None,
            isp: None,
            reverse_dns: None,
            flags: RiskFlags::default(),
            error: None,
        }
    }

    #[test]
    fn haversine_distances_are_accurate_and_safe_at_antipodes() {
        // Tokyo to Orem, UT (~8855 km)
        let tokyo_orem = haversine_km(35.6836, 139.7492, 40.2972, -111.6705);
        assert!((8800.0..8900.0).contains(&tokyo_orem));

        // NYC to Newark (~15 km)
        let nyc_newark = haversine_km(40.7128, -74.0060, 40.7357, -74.1724);
        assert!((10.0..20.0).contains(&nyc_newark));

        // Council Bluffs, IA to Omaha, NE (~6 km)
        let cb_omaha = haversine_km(41.2619, -95.8608, 41.2565, -95.9345);
        assert!((4.0..10.0).contains(&cb_omaha));

        // Hong Kong to Shenzhen (~27 km)
        let hk_sz = haversine_km(22.3193, 114.1694, 22.5431, 114.0579);
        assert!((20.0..35.0).contains(&hk_sz));

        // Exact antipodes must not produce NaN
        let antipodal = haversine_km(0.0, 0.0, 0.0, 180.0);
        assert!(antipodal.is_finite());
        assert!((antipodal - std::f64::consts::PI * EARTH_RADIUS_KM).abs() < 1.0);
    }

    #[test]
    fn centroid_detection_filters_synthetic_centroids_but_keeps_real_cities() {
        // Chengde with CN centroid (34.77, 113.72) -> placeholder
        assert!(is_placeholder_centroid(
            "CN",
            Some("Chengde"),
            Some("Hebei"),
            34.77,
            113.72
        ));
        // Zhengzhou at (34.77, 113.72) -> real city
        assert!(!is_placeholder_centroid(
            "CN",
            Some("Zhengzhou"),
            Some("Henan"),
            34.77,
            113.72
        ));
        // Null Island -> placeholder
        assert!(is_placeholder_centroid(
            "US",
            Some("Ashburn"),
            Some("VA"),
            0.0,
            0.0
        ));
        // Country-only -> placeholder
        assert!(is_placeholder_centroid("DE", None, None, 50.11, 8.68));
    }

    #[test]
    fn clustering_merges_metro_and_isolates_centroids_like_110_242_68_66() {
        let p_ipapi = make_prov(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "CN",
            Some("Chengde"),
            Some("Hebei"),
            Some((40.95, 117.96)),
        );
        // ipsb reports Chengde but with CN centroid (34.77, 113.72)
        let p_ipsb = make_prov(
            "ipsb",
            PipelineKind::Maxmind,
            "CN",
            Some("Chengde"),
            Some("Hebei"),
            Some((34.77, 113.72)),
        );
        // geojs reports CN only with CN centroid
        let p_geojs = make_prov(
            "geojs",
            PipelineKind::Maxmind,
            "CN",
            None,
            None,
            Some((34.77, 113.72)),
        );
        let p_ipinfo = make_prov(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "CN",
            Some("Shijiazhuang"),
            Some("Hebei"),
            Some((38.04, 114.48)),
        );
        let p_ipwhois = make_prov(
            "ipwhois",
            PipelineKind::WhoisGeofeed,
            "CN",
            Some("Baoding"),
            Some("Hebei Sheng"),
            Some((38.87, 115.46)),
        );
        let p_ip2loc = make_prov(
            "ip2location",
            PipelineKind::IndependentDb,
            "CN",
            Some("Baoding"),
            Some("Hebei"),
            Some((38.85, 115.49)),
        );
        let p_iplocate = make_prov(
            "iplocate",
            PipelineKind::WhoisGeofeed,
            "CN",
            Some("Shanghai"),
            None,
            Some((31.22, 121.46)),
        );

        let refs = vec![
            &p_ipapi,
            &p_ipsb,
            &p_geojs,
            &p_ipinfo,
            &p_ipwhois,
            &p_ip2loc,
            &p_iplocate,
        ];
        let (clusters, max_dist) = cluster_providers(&refs, |id| match id {
            "ipinfo" => 0,
            "ip-api" => 1,
            "ipsb" => 2,
            "geojs" => 3,
            "ipwhois" => 4,
            "ip2location" => 5,
            "iplocate" => 6,
            _ => 99,
        });

        // Baoding+Shijiazhuang (3), Chengde (2, including centroid-contaminated ipsb), Shanghai (1)
        assert_eq!(clusters.len(), 3);
        assert_eq!(clusters[0].count, 3);
        assert_eq!(clusters[1].count, 2);
        assert_eq!(clusters[1].city.as_deref(), Some("Chengde"));
        // Chengde's lat/lon should NOT be dragged toward Henan (34.77)!
        assert!((clusters[1].latitude - 40.95).abs() < 0.1);
        assert_eq!(clusters[2].count, 1);
        assert_eq!(clusters[2].city.as_deref(), Some("Shanghai"));
        assert!(max_dist > 1000.0);
    }

    #[test]
    fn keeps_cross_border_metros_in_separate_clusters() {
        let p_hk = make_prov(
            "ipinfo",
            PipelineKind::ProbeHybrid,
            "HK",
            Some("Hong Kong"),
            None,
            Some((22.3193, 114.1694)),
        );
        let p_sz = make_prov(
            "ip-api",
            PipelineKind::MaxmindHybrid,
            "CN",
            Some("Shenzhen"),
            Some("Guangdong"),
            Some((22.5431, 114.0579)),
        );
        let (clusters, max_dist) =
            cluster_providers(&[&p_hk, &p_sz], |id| if id == "ipinfo" { 0 } else { 1 });
        assert_eq!(clusters.len(), 2);
        assert!(max_dist < 50.0);
    }
}
