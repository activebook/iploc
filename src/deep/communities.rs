use crate::countries::{country_from_iso_numeric, country_name_from_alpha2};
use crate::model::BgpCommunitySignal;

/// Decodes geographic BGP communities from a looking-glass observation.
///
/// Only checks carrier communities (e.g., NTT `2914:*`, Cogent `174:*`) when
/// the carrier appears adjacent to an origin ASN in `as_path` so intermediate
/// downstream peering tags aren't mistaken for the origin location.
pub fn decode_communities(
    as_path: &[u32],
    origin_asns: &[u32],
    community_tokens: &[&str],
) -> Vec<BgpCommunitySignal> {
    let mut signals = Vec::new();

    let ntt_adjacent = is_carrier_adjacent_to_origin(as_path, origin_asns, 2914);
    let cogent_adjacent = is_carrier_adjacent_to_origin(as_path, origin_asns, 174);

    for &raw_tok in community_tokens {
        let tok = raw_tok.trim();
        let Some((left_s, right_s)) = tok.split_once(':') else {
            continue;
        };
        let (Ok(asn), Ok(val)) = (left_s.parse::<u32>(), right_s.parse::<u16>()) else {
            continue;
        };

        if asn == 2914 && ntt_adjacent {
            if let Some(sig) = decode_ntt(tok, val) {
                signals.push(sig);
            }
        } else if asn == 174 && cogent_adjacent {
            if let Some(sig) = decode_cogent(tok, val) {
                signals.push(sig);
            }
        } else if asn == 65102
            && let Some((a2, cname)) = country_from_iso_numeric(val)
        {
            signals.push(BgpCommunitySignal {
                token: tok.to_string(),
                carrier: "ISO-3166 community".to_string(),
                country_code: Some(a2.to_string()),
                country: Some(cname.to_string()),
                city: None,
                description: format!("{cname} ({a2}, ISO numeric {val})"),
            });
        }
    }

    signals
}

fn is_carrier_adjacent_to_origin(as_path: &[u32], origin_asns: &[u32], carrier_asn: u32) -> bool {
    if as_path.is_empty() {
        return false;
    }
    // Strip trailing prepends of the origin ASN to inspect the immediate upstream hop.
    let mut idx = as_path.len();
    let tail = as_path[idx - 1];
    if !origin_asns.is_empty() && !origin_asns.contains(&tail) {
        return false;
    }
    while idx > 0 && as_path[idx - 1] == tail {
        idx -= 1;
    }
    idx > 0 && as_path[idx - 1] == carrier_asn
}

fn decode_ntt(token: &str, val: u16) -> Option<BgpCommunitySignal> {
    // Official NTT DATA GIN origin communities (https://www.gin.ntt.net/support-center/policies-procedures/routing/)
    let msa: Option<(&str, &str)> = match val {
        // North America MSA origins
        1001 => Some(("US", "Reston, VA")),
        1002 => Some(("US", "Atlanta, GA")),
        1003 => Some(("US", "Chicago, IL")),
        1004 => Some(("US", "Dallas / Houston, TX")),
        1005 => Some(("US", "Los Angeles, CA")),
        1006 => Some(("US", "Miami, FL")),
        1007 => Some(("US", "Seattle, WA")),
        1008 => Some(("US", "San Jose / San Francisco Bay Area, CA")),
        1009 => Some(("US", "New York / Newark")),
        1010 => Some(("US", "Sacramento, CA")),
        1011 => Some(("US", "Boston, MA")),
        1012 => Some(("CA", "Toronto")),
        1013 => Some(("US", "Denver, CO")),
        1014 => Some(("US", "Phoenix, AZ")),
        // EU MSA origins
        1201 => Some(("DE", "Frankfurt / Dusseldorf")),
        1202 => Some(("CH", "Geneva")),
        1203 => Some(("GB", "London")),
        1204 => Some(("ES", "Madrid")),
        1205 => Some(("FR", "Paris")),
        1206 => Some(("NL", "Amsterdam")),
        1207 => Some(("PL", "Warsaw")),
        1208 => Some(("BG", "Sofia")),
        1209 => Some(("HU", "Budapest")),
        1210 => Some(("RO", "Bucharest")),
        1211 => Some(("BE", "Brussels")),
        1212 => Some(("IT", "Milan")),
        1213 => Some(("DE", "Munich")),
        1214 => Some(("SE", "Stockholm")),
        1215 => Some(("AT", "Vienna")),
        1216 => Some(("ES", "Barcelona")),
        1217 => Some(("ES", "Valencia")),
        1218 => Some(("LU", "Luxembourg City")),
        1219 => Some(("FR", "Marseille")),
        1220 => Some(("DE", "Berlin")),
        1221 => Some(("GB", "Manchester")),
        1222 => Some(("IE", "Dublin")),
        // Asia / Pacific MSA origins
        1401 => Some(("MY", "Kuala Lumpur")),
        1402 => Some(("HK", "Chai Wan / New Territories, Hong Kong")),
        1403 => Some(("JP", "Osaka")),
        1404 => Some(("KR", "Seoul")),
        1405 => Some(("SG", "Singapore")),
        1406 => Some(("AU", "Sydney")),
        1407 => Some(("TW", "Taipei")),
        1408 => Some(("JP", "Tokyo")),
        1409 => Some(("HK", "Tseung Kwan O, Hong Kong")),
        1410 => Some(("ID", "Jakarta")),
        1411 => Some(("BN", "Bandar Seri Begawan")),
        1412 => Some(("TH", "Bangkok")),
        // South America MSA origins
        1601 => Some(("BR", "Sao Paulo")),
        _ => None,
    };

    if let Some((cc, city)) = msa {
        let country = country_name_from_alpha2(cc).unwrap_or(cc).to_string();
        return Some(BgpCommunitySignal {
            token: token.to_string(),
            carrier: "NTT AS2914".to_string(),
            country_code: Some(cc.to_string()),
            country: Some(country.clone()),
            city: Some(city.to_string()),
            description: format!("{city}, {cc} (MSA origin)"),
        });
    }

    let country_code = match val {
        2000 => Some("US"),
        2001 => Some("CA"),
        2201 => Some("GB"),
        2202 => Some("DE"),
        2203 => Some("NL"),
        2204 => Some("FR"),
        2205 => Some("ES"),
        2206 => Some("CH"),
        2207 => Some("PL"),
        2208 => Some("BG"),
        2209 => Some("HU"),
        2210 => Some("RO"),
        2211 => Some("BE"),
        2212 => Some("IT"),
        2213 => Some("SE"),
        2214 => Some("AT"),
        2215 => Some("LU"),
        2216 => Some("IE"),
        2401 => Some("JP"),
        2402 => Some("AU"),
        2403 => Some("HK"),
        2404 => Some("TW"),
        2405 => Some("KR"),
        2406 => Some("SG"),
        2407 => Some("MY"),
        2408 => Some("ID"),
        2409 => Some("BN"),
        2410 => Some("TH"),
        2601 => Some("BR"),
        _ => None,
    };

    if let Some(cc) = country_code {
        let country = country_name_from_alpha2(cc).unwrap_or(cc).to_string();
        return Some(BgpCommunitySignal {
            token: token.to_string(),
            carrier: "NTT AS2914".to_string(),
            country_code: Some(cc.to_string()),
            country: Some(country.clone()),
            city: None,
            description: format!("{country} ({cc}) country origin"),
        });
    }

    None
}

fn decode_cogent(token: &str, val: u16) -> Option<BgpCommunitySignal> {
    let cc = match val {
        22009 => Some("IT"),
        22010 => Some("NL"),
        22011 => Some("PT"),
        22012 => Some("GB"),
        22013 => Some("US"),
        22014 => Some("SE"),
        _ => None,
    };
    if let Some(code) = cc {
        let country = country_name_from_alpha2(code).unwrap_or(code).to_string();
        return Some(BgpCommunitySignal {
            token: token.to_string(),
            carrier: "Cogent AS174".to_string(),
            country_code: Some(code.to_string()),
            country: Some(country.clone()),
            city: None,
            description: format!("{country} ({code})"),
        });
    }

    let region = match val {
        21001 => Some("North America customer/internal route"),
        21101 => Some("Europe customer/internal route"),
        21201 => Some("Asia Pacific customer/internal route"),
        21301 => Some("South America customer/internal route"),
        21401 => Some("Australia customer/internal route"),
        _ => None,
    };
    region.map(|desc| BgpCommunitySignal {
        token: token.to_string(),
        carrier: "Cogent AS174".to_string(),
        country_code: if val == 21401 {
            Some("AU".to_string())
        } else {
            None
        },
        country: if val == 21401 {
            Some("Australia".to_string())
        } else {
            None
        },
        city: None,
        description: desc.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ntt_tokyo_and_iso_numeric_when_adjacent() {
        let sigs = decode_communities(
            &[15692, 2914, 206264],
            &[206264],
            &["2914:1408", "2914:2401", "65102:392"],
        );
        assert_eq!(sigs.len(), 3);
        assert_eq!(sigs[0].country_code.as_deref(), Some("JP"));
        assert_eq!(sigs[0].city.as_deref(), Some("Tokyo"));
        assert_eq!(sigs[1].country_code.as_deref(), Some("JP"));
        assert_eq!(sigs[2].country_code.as_deref(), Some("JP"));
    }

    #[test]
    fn ignores_non_adjacent_carrier_communities() {
        let sigs = decode_communities(&[2914, 6939, 206264], &[206264], &["2914:1408"]);
        assert!(sigs.is_empty());
    }

    #[test]
    fn handles_origin_as_path_prepending() {
        let sigs = decode_communities(&[327960, 174, 206264, 206264], &[206264], &["174:21201"]);
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].carrier, "Cogent AS174");
    }
}
