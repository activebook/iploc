/// Maps ISO 3166-1 alpha-2 country codes (and numeric codes for BGP communities) to names.
pub fn country_name_from_alpha2(code: &str) -> Option<&'static str> {
    let upper = code.trim();
    COUNTRIES
        .iter()
        .find(|(a2, _, _)| a2.eq_ignore_ascii_case(upper))
        .map(|(_, _, name)| *name)
}

pub fn country_from_iso_numeric(num: u16) -> Option<(&'static str, &'static str)> {
    COUNTRIES
        .iter()
        .find(|(_, n, _)| *n == num)
        .map(|(a2, _, name)| (*a2, *name))
}

pub fn country_code_from_name(candidate: &str) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() == 2 && country_name_from_alpha2(trimmed).is_some() {
        return Some(trimmed.to_ascii_uppercase());
    }
    if let Some((a2, _, _)) = COUNTRIES
        .iter()
        .find(|(_, _, name)| name.eq_ignore_ascii_case(trimmed))
    {
        return Some((*a2).to_string());
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "united states of america" => Some("US".to_string()),
        "the netherlands" => Some("NL".to_string()),
        "czech republic" => Some("CZ".to_string()),
        "korea, republic of" | "republic of korea" => Some("KR".to_string()),
        "russian federation" => Some("RU".to_string()),
        "viet nam" => Some("VN".to_string()),
        "türkiye" | "turkiye" => Some("TR".to_string()),
        _ => None,
    }
}

pub fn is_known_country_name(candidate: &str) -> bool {
    country_code_from_name(candidate).is_some()
}

const COUNTRIES: &[(&str, u16, &str)] = &[
    ("AD", 20, "Andorra"),
    ("AE", 784, "United Arab Emirates"),
    ("AF", 4, "Afghanistan"),
    ("AG", 28, "Antigua and Barbuda"),
    ("AL", 8, "Albania"),
    ("AM", 51, "Armenia"),
    ("AO", 24, "Angola"),
    ("AR", 32, "Argentina"),
    ("AT", 40, "Austria"),
    ("AU", 36, "Australia"),
    ("AZ", 31, "Azerbaijan"),
    ("BA", 70, "Bosnia and Herzegovina"),
    ("BD", 50, "Bangladesh"),
    ("BE", 56, "Belgium"),
    ("BG", 100, "Bulgaria"),
    ("BH", 48, "Bahrain"),
    ("BN", 96, "Brunei"),
    ("BO", 68, "Bolivia"),
    ("BR", 76, "Brazil"),
    ("BS", 44, "Bahamas"),
    ("BY", 112, "Belarus"),
    ("BZ", 84, "Belize"),
    ("CA", 124, "Canada"),
    ("CH", 756, "Switzerland"),
    ("CL", 152, "Chile"),
    ("CM", 120, "Cameroon"),
    ("CN", 156, "China"),
    ("CO", 170, "Colombia"),
    ("CR", 188, "Costa Rica"),
    ("CU", 192, "Cuba"),
    ("CY", 196, "Cyprus"),
    ("CZ", 203, "Czechia"),
    ("DE", 276, "Germany"),
    ("DK", 208, "Denmark"),
    ("DO", 214, "Dominican Republic"),
    ("DZ", 12, "Algeria"),
    ("EC", 218, "Ecuador"),
    ("EE", 233, "Estonia"),
    ("EG", 818, "Egypt"),
    ("ES", 724, "Spain"),
    ("ET", 231, "Ethiopia"),
    ("FI", 246, "Finland"),
    ("FR", 250, "France"),
    ("GB", 826, "United Kingdom"),
    ("GE", 268, "Georgia"),
    ("GH", 288, "Ghana"),
    ("GR", 300, "Greece"),
    ("GT", 320, "Guatemala"),
    ("HK", 344, "Hong Kong"),
    ("HR", 191, "Croatia"),
    ("HU", 348, "Hungary"),
    ("ID", 360, "Indonesia"),
    ("IE", 372, "Ireland"),
    ("IL", 376, "Israel"),
    ("IN", 356, "India"),
    ("IQ", 368, "Iraq"),
    ("IR", 364, "Iran"),
    ("IS", 352, "Iceland"),
    ("IT", 380, "Italy"),
    ("JM", 388, "Jamaica"),
    ("JO", 400, "Jordan"),
    ("JP", 392, "Japan"),
    ("KE", 404, "Kenya"),
    ("KG", 417, "Kyrgyzstan"),
    ("KH", 116, "Cambodia"),
    ("KR", 410, "South Korea"),
    ("KW", 414, "Kuwait"),
    ("KZ", 398, "Kazakhstan"),
    ("LA", 418, "Laos"),
    ("LB", 422, "Lebanon"),
    ("LI", 438, "Liechtenstein"),
    ("LK", 144, "Sri Lanka"),
    ("LT", 440, "Lithuania"),
    ("LU", 442, "Luxembourg"),
    ("LV", 428, "Latvia"),
    ("MA", 504, "Morocco"),
    ("MC", 492, "Monaco"),
    ("MD", 498, "Moldova"),
    ("ME", 499, "Montenegro"),
    ("MK", 807, "North Macedonia"),
    ("MM", 104, "Myanmar"),
    ("MN", 496, "Mongolia"),
    ("MO", 446, "Macao"),
    ("MT", 470, "Malta"),
    ("MU", 480, "Mauritius"),
    ("MX", 484, "Mexico"),
    ("MY", 458, "Malaysia"),
    ("NG", 566, "Nigeria"),
    ("NL", 528, "Netherlands"),
    ("NO", 578, "Norway"),
    ("NP", 524, "Nepal"),
    ("NZ", 554, "New Zealand"),
    ("OM", 512, "Oman"),
    ("PA", 591, "Panama"),
    ("PE", 604, "Peru"),
    ("PH", 608, "Philippines"),
    ("PK", 586, "Pakistan"),
    ("PL", 616, "Poland"),
    ("PR", 630, "Puerto Rico"),
    ("PT", 620, "Portugal"),
    ("PY", 600, "Paraguay"),
    ("QA", 634, "Qatar"),
    ("RO", 642, "Romania"),
    ("RS", 688, "Serbia"),
    ("RU", 643, "Russia"),
    ("SA", 682, "Saudi Arabia"),
    ("SC", 690, "Seychelles"),
    ("SE", 752, "Sweden"),
    ("SG", 702, "Singapore"),
    ("SI", 705, "Slovenia"),
    ("SK", 703, "Slovakia"),
    ("TH", 764, "Thailand"),
    ("TN", 788, "Tunisia"),
    ("TR", 792, "Turkey"),
    ("TW", 158, "Taiwan"),
    ("TZ", 834, "Tanzania"),
    ("UA", 804, "Ukraine"),
    ("UG", 800, "Uganda"),
    ("US", 840, "United States"),
    ("UY", 858, "Uruguay"),
    ("UZ", 860, "Uzbekistan"),
    ("VE", 862, "Venezuela"),
    ("VN", 704, "Vietnam"),
    ("ZA", 710, "South Africa"),
    ("ZM", 894, "Zambia"),
    ("ZW", 716, "Zimbabwe"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_alpha2_and_numeric() {
        assert_eq!(country_name_from_alpha2("jp"), Some("Japan"));
        assert_eq!(country_name_from_alpha2("US"), Some("United States"));
        assert_eq!(country_from_iso_numeric(392), Some(("JP", "Japan")));
        assert_eq!(country_from_iso_numeric(840), Some(("US", "United States")));
    }
}
