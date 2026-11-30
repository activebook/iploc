use std::net::IpAddr;

use reqwest::Client;
use reqwest::header::{ACCEPT, HeaderValue};
use serde_json::Value;

use crate::model::{RdapBlockInfo, RdapInfo, clean_opt_str};

pub async fn fetch_rdap_info(client: &Client, base_url: &str, ip: IpAddr) -> RdapInfo {
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/ip/{ip}");
    let alloc = match fetch_rdap_block(client, &url).await {
        Ok(b) => b,
        Err(e) => {
            return RdapInfo {
                allocation: None,
                parent: None,
                error: Some(e),
            };
        }
    };

    let parent = if let Some(parent_url) = &alloc.parent_url {
        fetch_rdap_block(client, parent_url).await.ok()
    } else {
        None
    };

    RdapInfo {
        allocation: Some(alloc),
        parent,
        error: None,
    }
}

async fn fetch_rdap_block(client: &Client, url: &str) -> Result<RdapBlockInfo, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "invalid RDAP URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("unsupported RDAP URL scheme".to_string());
    }

    let resp = client
        .get(parsed)
        .header(
            ACCEPT,
            HeaderValue::from_static("application/rdap+json, application/json"),
        )
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "RDAP timeout".to_string()
            } else {
                "RDAP lookup failed".to_string()
            }
        })?;

    if !resp.status().is_success() {
        return Err(format!("RDAP HTTP {}", resp.status().as_u16()));
    }

    let val: Value = resp
        .json()
        .await
        .map_err(|_| "invalid RDAP JSON".to_string())?;

    Ok(parse_rdap_block(&val))
}

pub fn parse_rdap_block(val: &Value) -> RdapBlockInfo {
    let cidr = extract_cidr(val);
    let handle = val
        .get("handle")
        .and_then(Value::as_str)
        .and_then(|s| clean_opt_str(Some(s.to_string())));
    let name = val
        .get("name")
        .and_then(Value::as_str)
        .and_then(|s| clean_opt_str(Some(s.to_string())));
    let allocation_type = val
        .get("type")
        .and_then(Value::as_str)
        .and_then(|s| clean_opt_str(Some(s.to_string())));
    let last_changed = extract_last_changed(val);
    let (registrant, adr_country) = extract_registrant(val);
    let top_country = val
        .get("country")
        .and_then(Value::as_str)
        .and_then(|s| clean_opt_str(Some(s.to_string())))
        .map(|code| {
            crate::countries::country_name_from_alpha2(&code)
                .map(str::to_string)
                .unwrap_or(code)
        });
    let registrant_country = top_country.or(adr_country);

    let mut geofeed_url = extract_link_by_rel(val, "geofeed");
    if geofeed_url.is_none() {
        geofeed_url = extract_geofeed_from_remarks(val);
    }
    let parent_url = extract_link_by_rel(val, "up");

    RdapBlockInfo {
        cidr,
        handle,
        name,
        allocation_type,
        registrant,
        registrant_country,
        last_changed,
        geofeed_url,
        parent_url,
    }
}

fn extract_cidr(val: &Value) -> Option<String> {
    if let Some(arr) = val.get("cidr0_cidrs").and_then(Value::as_array) {
        for item in arr {
            let prefix = item
                .get("v4prefix")
                .or_else(|| item.get("v6prefix"))
                .and_then(Value::as_str);
            let len = item.get("length").and_then(Value::as_u64);
            if let (Some(p), Some(l)) = (prefix, len) {
                return Some(format!("{p}/{l}"));
            }
        }
    }
    let start = val.get("startAddress").and_then(Value::as_str);
    let end = val.get("endAddress").and_then(Value::as_str);
    match (start, end) {
        (Some(s), Some(e)) => Some(format!("{s} - {e}")),
        _ => None,
    }
}

fn extract_last_changed(val: &Value) -> Option<String> {
    let events = val.get("events")?.as_array()?;
    let mut fallback_reg = None;
    for ev in events {
        let action = ev.get("eventAction").and_then(Value::as_str).unwrap_or("");
        let date = ev.get("eventDate").and_then(Value::as_str);
        if action.eq_ignore_ascii_case("last changed") {
            return date.map(str::to_string);
        }
        if action.eq_ignore_ascii_case("registration") {
            fallback_reg = date.map(str::to_string);
        }
    }
    fallback_reg
}

fn extract_registrant(val: &Value) -> (Option<String>, Option<String>) {
    let Some(entities) = val.get("entities").and_then(Value::as_array) else {
        return (None, None);
    };

    // Prefer entity with role "registrant"; fall back to first entity with a vcard fn.
    let mut chosen = None;
    for ent in entities {
        if let Some(roles) = ent.get("roles").and_then(Value::as_array)
            && roles.iter().any(|r| r.as_str() == Some("registrant"))
        {
            chosen = Some(ent);
            break;
        }
    }
    if chosen.is_none() {
        chosen = entities.first();
    }

    let Some(ent) = chosen else {
        return (None, None);
    };

    let Some(vcard) = ent.get("vcardArray").and_then(Value::as_array) else {
        return (None, None);
    };
    let Some(props) = vcard.get(1).and_then(Value::as_array) else {
        return (None, None);
    };

    let mut fn_name = None;
    let mut org_name = None;
    let mut country = None;

    for prop in props {
        let Some(arr) = prop.as_array() else { continue };
        let key = arr.first().and_then(Value::as_str).unwrap_or("");
        match key {
            "fn" => {
                fn_name = arr
                    .get(3)
                    .and_then(Value::as_str)
                    .and_then(|s| clean_opt_str(Some(s.to_string())));
            }
            "org" => {
                org_name = arr
                    .get(3)
                    .and_then(Value::as_str)
                    .and_then(|s| clean_opt_str(Some(s.to_string())));
            }
            "adr" => {
                country = extract_country_from_adr(arr);
            }
            _ => {}
        }
    }

    (org_name.or(fn_name), country)
}

fn extract_country_from_adr(arr: &[Value]) -> Option<String> {
    // Try structured address element [6] first.
    if let Some(parts) = arr.get(3).and_then(Value::as_array)
        && let Some(c) = parts.get(6).and_then(Value::as_str)
        && let Some(cleaned) = clean_opt_str(Some(c.to_string()))
    {
        return Some(cleaned);
    }

    // Fall back to the last non-empty line of params.label (common in ARIN RDAP).
    let label = arr.get(1)?.get("label")?.as_str()?;
    let last_line = label.lines().rev().map(str::trim).find(|l| !l.is_empty())?;
    let cleaned = clean_opt_str(Some(last_line.to_string()))?;
    if crate::countries::is_known_country_name(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

fn extract_link_by_rel(val: &Value, rel: &str) -> Option<String> {
    let links = val.get("links")?.as_array()?;
    for link in links {
        if link.get("rel").and_then(Value::as_str) == Some(rel)
            && let Some(href) = link.get("href").and_then(Value::as_str)
        {
            return Some(href.trim().to_string());
        }
    }
    None
}

fn extract_geofeed_from_remarks(val: &Value) -> Option<String> {
    let remarks = val.get("remarks")?.as_array()?;
    for rem in remarks {
        let Some(descs) = rem.get("description").and_then(Value::as_array) else {
            continue;
        };
        for desc in descs {
            let Some(line) = desc.as_str() else { continue };
            if line.to_ascii_lowercase().contains("geofeed")
                && let Some(url) = find_http_url(line)
            {
                return Some(url);
            }
        }
    }
    None
}

fn find_http_url(text: &str) -> Option<String> {
    let idx = text.find("https://").or_else(|| text.find("http://"))?;
    let slice = &text[idx..];
    let raw = slice.split_whitespace().next()?;
    let trimmed = raw.trim_end_matches([',', ';', ')', ']', '"', '\'']);
    if trimmed.len() > "http://".len() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_geofeed_from_arin_remarks_and_parent_link() {
        let json = serde_json::json!({
            "cidr0_cidrs": [{ "v4prefix": "108.165.0.0", "length": 16 }],
            "name": "ACE-NETWORK-7",
            "type": "DIRECT ALLOCATION",
            "remarks": [{
                "title": "Registration Comments",
                "description": [
                    "https://www.acedatacenter.com | https://www.aceips.com",
                    "Geofeed https://www.acedatacenter.com/geofeed.csv"
                ]
            }],
            "entities": [{
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "Ace Data Centers, Inc."],
                    ["adr", {"label": "727 North 1550 East\nOrem\nUT\n84097\nUnited States"}, "text", ["", "", "", "", "", "", ""]]
                ]]
            }],
            "links": [
                { "rel": "up", "href": "https://rdap.arin.net/registry/ip/108.0.0.0/8" }
            ]
        });

        let block = parse_rdap_block(&json);
        assert_eq!(block.cidr.as_deref(), Some("108.165.0.0/16"));
        assert_eq!(block.registrant.as_deref(), Some("Ace Data Centers, Inc."));
        assert_eq!(block.registrant_country.as_deref(), Some("United States"));
        assert_eq!(
            block.geofeed_url.as_deref(),
            Some("https://www.acedatacenter.com/geofeed.csv")
        );
        assert_eq!(
            block.parent_url.as_deref(),
            Some("https://rdap.arin.net/registry/ip/108.0.0.0/8")
        );
    }

    #[test]
    fn rejects_street_address_as_country_in_apnic_rdap() {
        let json = serde_json::json!({
            "cidr0_cidrs": [{ "v4prefix": "1.1.1.0", "length": 24 }],
            "entities": [{
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "APNIC Research and Development"],
                    ["adr", {"label": "6 Cordelia St"}, "text", ["", "", "", "", "", "", ""]]
                ]]
            }]
        });
        let block = parse_rdap_block(&json);
        assert_eq!(
            block.registrant.as_deref(),
            Some("APNIC Research and Development")
        );
        assert_eq!(block.registrant_country, None);
    }
}
