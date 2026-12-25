//! Locale consistency: browser **timezone** vs **IP geo**.
//!
//! The timezone is a device setting that follows the device (phones update it
//! on arrival), so a timezone in another world region than the IP is the
//! classic sign of a proxy or VPN exit elsewhere.
//!
//! The browser **language** is deliberately not scored. It says where a person
//! is from, not where they are: a Russian speaker on a Dubai IP with a Dubai
//! clock is a traveller or a resident, not a spoof. The homepage greets the
//! visitor in it instead.
//!
//! The region tables are geographic facts, not a curated blocklist, and every
//! unknown maps to nothing (fail-open).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Region {
    Europe,
    Cis,
    Americas,
    EastAsia,
    SeAsia,
    SouthAsia,
    MidEast,
    Africa,
    Oceania,
}

/// World region of an ISO-3166 alpha-2 country code (covers the countries the
/// geo-RTT model knows; unknown → `None`, fail-open).
pub fn region_of_country(cc: &str) -> Option<Region> {
    use Region::*;
    Some(match cc {
        "DE" | "NL" | "FR" | "GB" | "IE" | "BE" | "LU" | "CH" | "AT" | "CZ" | "PL" | "SE"
        | "NO" | "FI" | "DK" | "ES" | "PT" | "IT" | "GR" | "RO" | "BG" | "HU" | "HR" | "RS"
        | "SK" | "SI" | "LT" | "LV" | "EE" | "IS" | "BA" | "XK" | "MD" => Europe,
        "RU" | "UA" | "BY" | "KZ" | "UZ" | "AZ" | "AM" | "GE" => Cis,
        "US" | "CA" | "MX" | "CO" | "BR" | "CL" | "AR" | "PY" | "PE" | "UY" => Americas,
        "CN" | "JP" | "KR" | "TW" | "HK" | "MN" => EastAsia,
        "SG" | "MY" | "TH" | "ID" | "VN" | "PH" => SeAsia,
        "IN" | "PK" | "BD" | "LK" | "NP" => SouthAsia,
        "AE" | "OM" | "SA" | "QA" | "BH" | "KW" | "IR" | "IL" | "TR" | "CY" => MidEast,
        "MA" | "DZ" | "TN" | "EG" | "GH" | "NG" | "KE" | "ZA" => Africa,
        "AU" | "NZ" => Oceania,
        _ => return None,
    })
}

/// World region implied by an IANA timezone (e.g. `Europe/Berlin`,
/// `Asia/Tokyo`). The area prefix decides unless the zone's own country sits
/// in another region of [`region_of_country`]: `Europe/Istanbul` is Turkey,
/// `Pacific/Honolulu` the US, `Europe/Kaliningrad` Russia. Pinned against
/// tzdata's `zone.tab` by `every_zone_agrees_with_its_country`. Ambiguous
/// zones (UTC/GMT/Etc) → `None`.
pub fn region_of_tz(tz: &str) -> Option<Region> {
    use Region::*;
    let (area, city) = tz.split_once('/').unwrap_or((tz, ""));
    Some(match area {
        "Europe" => match city {
            "Moscow" | "Minsk" | "Kiev" | "Kyiv" | "Simferopol" | "Volgograd" | "Samara"
            | "Kaliningrad" | "Kirov" | "Astrakhan" | "Saratov" | "Ulyanovsk" => Cis,
            "Istanbul" | "Nicosia" => MidEast,
            _ => Europe,
        },
        "America" => Americas,
        "Pacific" => match city {
            "Honolulu" | "Johnston" | "Easter" | "Galapagos" => Americas,
            _ => Oceania,
        },
        "Australia" => Oceania,
        "Africa" => match city {
            "Ceuta" => Europe,
            _ => Africa,
        },
        "Atlantic" => match city {
            "Canary" | "Madeira" | "Azores" | "Reykjavik" | "Faroe" | "Faeroe" => Europe,
            _ => return None,
        },
        "Asia" => match city {
            "Tokyo" | "Seoul" | "Shanghai" | "Hong_Kong" | "Taipei" | "Chongqing" | "Macau"
            | "Harbin" | "Ulaanbaatar" | "Urumqi" | "Hovd" | "Choibalsan" => EastAsia,
            "Bangkok" | "Ho_Chi_Minh" | "Saigon" | "Jakarta" | "Singapore" | "Manila"
            | "Kuala_Lumpur" | "Yangon" | "Phnom_Penh" | "Vientiane" | "Pontianak" | "Makassar"
            | "Jayapura" | "Kuching" => SeAsia,
            "Kolkata" | "Calcutta" | "Karachi" | "Dhaka" | "Colombo" | "Kathmandu" => SouthAsia,
            "Dubai" | "Riyadh" | "Qatar" | "Tehran" | "Jerusalem" | "Tel_Aviv" | "Istanbul"
            | "Baghdad" | "Kuwait" | "Muscat" | "Nicosia" | "Famagusta" | "Bahrain" | "Beirut"
            | "Amman" => MidEast,
            "Almaty" | "Tashkent" | "Samarkand" | "Baku" | "Yerevan" | "Tbilisi" | "Bishkek"
            | "Qyzylorda" | "Qostanay" | "Aqtobe" | "Aqtau" | "Atyrau" | "Oral"
            | "Yekaterinburg" | "Omsk" | "Novosibirsk" | "Barnaul" | "Tomsk" | "Novokuznetsk"
            | "Krasnoyarsk" | "Irkutsk" | "Chita" | "Yakutsk" | "Khandyga" | "Vladivostok"
            | "Ust-Nera" | "Magadan" | "Sakhalin" | "Srednekolymsk" | "Kamchatka" | "Anadyr" => Cis,
            _ => return None,
        },
        _ => return None,
    })
}

/// Timezone vs IP region. Returns `(score, reason)`; 0 when they agree or
/// either is unknown (UTC, an unlisted country).
pub fn score_timezone_vs_ip(tz: &str, cc: &str) -> (u32, Option<String>) {
    match (region_of_tz(tz), region_of_country(cc)) {
        (Some(tr), Some(ir)) if tr != ir => (
            12,
            Some(format!(
                "Timezone region ({tr:?}) inconsistent with IP region ({ir:?})"
            )),
        ),
        _ => (0, None),
    }
}

/// Whether the browser timezone and GeoIP country resolve to different world
/// regions. Unknown countries/timezones fail open. This is exposed separately
/// from [`score_timezone_vs_ip`] so cross-signal rules (for example, extreme geo-RTT plus
/// a remote timezone) do not have to parse a human-readable reason string.
pub fn timezone_country_mismatch(tz: &str, cc: &str) -> bool {
    matches!((region_of_tz(tz), region_of_country(cc)), (Some(tr), Some(ir)) if tr != ir)
}

/// Extract the primary language subtag from a `lang-REGION` tag (`pt-BR` → `pt`).
pub fn primary_subtag(tag: &str) -> String {
    tag.split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timezone_vs_ip_scores() {
        let (s, r) = score_timezone_vs_ip("Asia/Tokyo", "DE");
        assert_eq!(s, 12);
        assert!(r.unwrap().contains("Timezone region"));
        assert!(timezone_country_mismatch("Asia/Tokyo", "DE"));
        assert!(!timezone_country_mismatch("Europe/Berlin", "DE"));
        assert!(!timezone_country_mismatch("UTC", "DE"));
    }

    #[test]
    fn coherent_or_unknown_is_clean() {
        assert_eq!(score_timezone_vs_ip("Europe/Berlin", "DE").0, 0);
        assert_eq!(score_timezone_vs_ip("Asia/Dubai", "AE").0, 0);
        assert_eq!(score_timezone_vs_ip("America/Sao_Paulo", "BR").0, 0);
        assert_eq!(score_timezone_vs_ip("UTC", "JP").0, 0); // ambiguous tz
        assert_eq!(score_timezone_vs_ip("Europe/Berlin", "ZZ").0, 0); // unknown country
    }

    #[test]
    fn residents_are_not_a_locale_mismatch() {
        // Zones whose area prefix names another region than their own
        // country's.
        for (tz, cc) in [
            ("Europe/Istanbul", "TR"),
            ("Pacific/Honolulu", "US"),
            ("Europe/Kaliningrad", "RU"),
            ("Europe/Ulyanovsk", "RU"),
            ("Africa/Ceuta", "ES"),
            ("Pacific/Easter", "CL"),
        ] {
            assert!(!timezone_country_mismatch(tz, cc), "{tz} in {cc}");
        }
        // A real mismatch still is one.
        assert!(timezone_country_mismatch("Europe/Prague", "TR"));
        assert!(timezone_country_mismatch("Europe/Prague", "AE"));
        assert!(timezone_country_mismatch("Asia/Novosibirsk", "DE"));
    }

    /// Every zone of tzdata's `zone.tab` agrees with the country it serves,
    /// wherever both tables know an answer.
    #[test]
    fn every_zone_agrees_with_its_country() {
        let Ok(tab) = std::fs::read_to_string("/usr/share/zoneinfo/zone.tab") else {
            return; // no tzdata on this host
        };
        let mut checked = 0;
        for line in tab.lines().filter(|l| !l.starts_with('#')) {
            let fields: Vec<&str> = line.split('\t').collect();
            let (Some(countries), Some(tz)) = (fields.first(), fields.get(2)) else {
                continue;
            };
            for cc in countries.split(',') {
                if let (Some(zone), Some(country)) = (region_of_tz(tz), region_of_country(cc)) {
                    assert_eq!(zone, country, "{tz} serves {cc}");
                    checked += 1;
                }
            }
        }
        assert!(checked > 100, "only {checked} zones checked");
    }

    #[test]
    fn subtag_extraction() {
        assert_eq!(primary_subtag("pt-BR"), "pt");
        assert_eq!(primary_subtag("en_US"), "en");
        assert_eq!(primary_subtag("ZH-hans-CN"), "zh");
    }
}
