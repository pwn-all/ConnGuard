//! Geo-vs-RTT plausibility scoring.
//!
//! ConnGuard measures the TCP handshake on its listener and geolocates the
//! peer independently. A calibrated band describes round trips to a specific
//! verifier. Anomalously low or high latency contributes an anonymization
//! signal alongside other observations.
//!
//! Operators can use a country or regional profile, choose a built-in measured
//! location, or disable checks against geographic bands with
//! `SERVER_LOCATION=off`.
//! An unresolved IP or missing band contributes no geography penalty.

use std::net::IpAddr;
use std::sync::Arc;
#[cfg(not(test))]
use std::sync::OnceLock;

use maxminddb::{Reader, geoip2};
use serde::Serialize;

/// Robust RTT centre and permissible deviation for a country.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttProfile {
    pub mean_ms: u16,
    /// Allowed deviation above the centre.
    pub gap_ms: u16,
    /// Allowed deviation below the centre: `gap_ms` for a symmetric row.
    pub below_ms: u16,
    /// `true` when the country inherits a nearby measured country's baseline.
    pub estimated: bool,
}

const fn measured(mean_ms: u16, gap_ms: u16) -> RttProfile {
    RttProfile {
        mean_ms,
        gap_ms,
        below_ms: gap_ms,
        estimated: false,
    }
}

/// A band whose floor and ceiling were sized apart, each by its own samples;
/// the centre is their midpoint.
const fn band(low_ms: u16, high_ms: u16) -> RttProfile {
    let mean_ms = low_ms + (high_ms - low_ms) / 2;
    RttProfile {
        mean_ms,
        gap_ms: high_ms - mean_ms,
        below_ms: mean_ms - low_ms,
        estimated: false,
    }
}

/// Where this server is: every band is a round trip to it. `SERVER_LOCATION`
/// names it; Mumbai when unset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerLocation {
    /// A host in Mumbai, IN.
    Mumbai,
    /// A host in Kuala Lumpur, MY.
    KualaLumpur,
    /// A host in Frankfurt, DE.
    Frankfurt,
    Custom,
    Off,
}

impl ServerLocation {
    /// `SERVER_LOCATION` as the environment holds it. Unset or empty is Mumbai;
    /// case, spaces, `-` and `_` do not matter, `kl` names Kuala Lumpur too and
    /// `fra` Frankfurt. Any other value is an error, on which `main` refuses to
    /// start: another host's bands misjudge every round trip, and no bands
    /// would judge none.
    pub fn from_env(var: Result<String, std::env::VarError>) -> Result<Self, String> {
        let value = match var {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return Ok(Self::Mumbai),
            Err(std::env::VarError::NotUnicode(raw)) => {
                return Err(format!("SERVER_LOCATION={raw:?} is not UTF-8"));
            }
        };
        let key: String = value
            .chars()
            .filter(|c| !matches!(c, '-' | '_') && !c.is_whitespace())
            .flat_map(char::to_lowercase)
            .collect();
        match key.as_str() {
            "" | "mumbai" => Ok(Self::Mumbai),
            "kualalumpur" | "kl" => Ok(Self::KualaLumpur),
            "frankfurt" | "fra" => Ok(Self::Frankfurt),
            "custom" => Ok(Self::Custom),
            "off" => Ok(Self::Off),
            _ => Err(format!(
                "SERVER_LOCATION={value:?} names no host with measured RTT bands \
                 (mumbai, kuala-lumpur, frankfurt, custom, off)"
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Mumbai => "Mumbai",
            Self::KualaLumpur => "Kuala Lumpur",
            Self::Frankfurt => "Frankfurt",
            Self::Custom => "custom profile",
            Self::Off => "off",
        }
    }

    /// GeoLite's country for the host's own addresses there.
    pub fn country(self) -> Option<&'static str> {
        match self {
            Self::Mumbai => Some("IN"),
            Self::KualaLumpur => Some("MY"),
            Self::Frankfurt => Some("DE"),
            Self::Custom | Self::Off => None,
        }
    }

    /// The server's coordinates, for the light-in-fiber floor under every band
    /// ([`crate::rtt_budget::server_leg_floor_ms`]). None at Mumbai: its bands
    /// stay as measured, and that floor would raise 26 estimated ones (Pacific
    /// islands, Antarctica, BN, BT, IO, TL).
    fn site(self) -> Option<(f64, f64)> {
        match self {
            Self::Mumbai | Self::Custom | Self::Off => None,
            Self::KualaLumpur => Some((3.14, 101.69)),
            Self::Frankfurt => Some((50.11, 8.68)),
        }
    }
}

/// `SERVER_LOCATION` read from this process's environment
/// ([`ServerLocation::from_env`]): `main` checks it before serving.
pub fn read_server_location() -> Result<ServerLocation, String> {
    ServerLocation::from_env(std::env::var("SERVER_LOCATION"))
}

/// This server's location, read from `SERVER_LOCATION` once. `None` (no band
/// judges any round trip) is never served: `main` refuses to start on it.
#[cfg(not(test))]
pub fn server_location() -> Option<ServerLocation> {
    static AT: OnceLock<Option<ServerLocation>> = OnceLock::new();
    *AT.get_or_init(|| read_server_location().ok())
}

#[cfg(test)]
thread_local! {
    static TEST_LOCATION: std::cell::Cell<Option<ServerLocation>> =
        const { std::cell::Cell::new(Some(ServerLocation::Mumbai)) };
}

/// Tests judge at Mumbai, whatever the shell's `SERVER_LOCATION`, unless
/// [`at_location`] moves their thread.
#[cfg(test)]
pub fn server_location() -> Option<ServerLocation> {
    TEST_LOCATION.with(|at| at.get())
}

/// Runs `f` with this thread's verdicts judged at `at`.
#[cfg(test)]
pub(crate) fn at_location<R>(at: Option<ServerLocation>, f: impl FnOnce() -> R) -> R {
    let was = TEST_LOCATION.with(|cell| cell.replace(at));
    let out = f();
    TEST_LOCATION.with(|cell| cell.set(was));
    out
}

fn measured_profile(at: ServerLocation, cc: &str) -> Option<RttProfile> {
    match at {
        ServerLocation::Mumbai => mumbai_profile(cc),
        ServerLocation::KualaLumpur => kuala_lumpur_profile(cc),
        ServerLocation::Frankfurt => frankfurt_profile(cc),
        ServerLocation::Custom | ServerLocation::Off => None,
    }
}

/// Directly calibrated profiles. The centre is a trimmed/robust mean of stable
/// per-probe averages, and the gap covers robust route variance rather than the
/// single largest observation. See `docs/rtt-bands.md` for the exact formula
/// and source measurements. Values are to the Mumbai host, in milliseconds.
fn mumbai_profile(cc: &str) -> Option<RttProfile> {
    Some(match cc {
        // South/Central Asia
        "IN" => measured(20, 25),
        "BD" => measured(47, 15),
        "LK" => measured(65, 30),
        "NP" => measured(45, 20),
        "PK" => measured(235, 110),
        "KZ" => measured(220, 40),
        "UZ" => measured(225, 40),
        "KG" => measured(235, 40),
        "TJ" => measured(235, 40),
        "TM" => measured(230, 40),

        // Gulf / Middle East / Caucasus
        "AE" => measured(105, 25),
        "OM" => measured(125, 20),
        "SA" => measured(160, 45),
        "QA" => measured(145, 30),
        "BH" => measured(140, 25),
        "KW" => measured(145, 30),
        "IR" => measured(210, 35),
        "IL" => measured(190, 25),
        "TR" => measured(170, 30),
        "CY" => measured(200, 45),
        "AZ" => measured(210, 25),
        "GE" => measured(205, 35),
        "AM" => measured(180, 30),
        "JO" => measured(195, 35),
        "LB" => measured(220, 55),
        "IQ" => measured(225, 45),

        // East / South-East Asia
        "SG" => measured(60, 18),
        "MY" => measured(70, 20),
        "TH" => measured(85, 20),
        "ID" => measured(80, 35),
        "VN" => measured(108, 25),
        "PH" => measured(115, 30),
        "HK" => measured(98, 30),
        "TW" => measured(185, 100),
        "CN" => measured(245, 115),
        "JP" => measured(128, 22),
        "KR" => measured(155, 45),
        "MN" => measured(190, 25),
        "LA" => measured(91, 20),
        "KH" => measured(75, 25),
        "MM" => measured(155, 70),

        // Oceania
        "AU" => measured(200, 105),
        "NZ" => measured(235, 65),

        // Western / Central Europe
        "DE" => measured(135, 35),
        "NL" => measured(132, 25),
        "FR" => measured(125, 25),
        "GB" => measured(140, 30),
        "IE" => measured(145, 25),
        "BE" => measured(155, 25),
        "LU" => measured(165, 25),
        "CH" => measured(145, 35),
        "AT" => measured(135, 25),
        "IT" => measured(150, 40),
        "ES" => measured(140, 35),
        "PT" => measured(155, 35),
        "NO" => measured(165, 35),
        "SE" => measured(155, 40),
        "FI" => measured(160, 30),
        "DK" => measured(175, 30),
        "IS" => measured(190, 45),

        // Eastern / Southern Europe
        "PL" => measured(160, 40),
        "CZ" => measured(140, 30),
        "SK" => measured(145, 30),
        "HU" => measured(145, 30),
        "SI" => measured(155, 30),
        "HR" => measured(180, 35),
        "RS" => measured(165, 35),
        "BA" => measured(190, 35),
        "XK" => measured(150, 20),
        "RO" => measured(155, 35),
        "BG" => measured(165, 30),
        "GR" => measured(180, 35),
        "UA" => measured(160, 30),
        "MD" => measured(165, 30),
        "BY" => measured(180, 40),
        "LT" => measured(160, 30),
        "LV" => measured(175, 30),
        "EE" => measured(180, 30),
        "RU" => measured(185, 90),
        "MK" => measured(160, 30),
        "AL" => measured(190, 35),
        "ME" => measured(180, 35),

        // Africa
        "MA" => measured(130, 25),
        "DZ" => measured(175, 35),
        "TN" => measured(145, 30),
        "EG" => measured(195, 45),
        "GH" => measured(255, 35),
        "NG" => measured(240, 25),
        "KE" => measured(270, 155),
        "ZA" => measured(270, 150),
        "BJ" => measured(252, 25),
        "BF" => measured(253, 25),
        "CG" => measured(292, 30),
        "SL" => measured(264, 30),
        "UG" => measured(268, 30),
        "AO" => measured(246, 30),
        "RE" => measured(225, 30),
        "SC" => measured(306, 35),
        "NA" => measured(326, 40),

        // North/Central America and Caribbean
        "US" => measured(245, 65),
        "CA" => measured(225, 50),
        "MX" => measured(285, 35),
        "PR" => measured(316, 30),
        "CR" => measured(305, 40),
        "PA" => measured(325, 40),

        // South America
        "CO" => measured(310, 35),
        "BR" => measured(295, 75),
        "CL" => measured(340, 45),
        "AR" => measured(370, 50),
        "PY" => measured(255, 25),
        "PE" => measured(325, 35),
        "UY" => measured(390, 35),
        "EC" => measured(330, 35),
        "BO" => measured(375, 35),
        _ => return None,
    })
}

/// The same countries to the Kuala Lumpur host, as `(floor, ceiling)`, each
/// half sized on its own from probe pings, residential and mobile lines and
/// direct visits. The floor is the fastest sample less max(15 ms, 20%), no
/// higher than 1.5x light in fiber from the country's nearest anchor (a faster
/// route no probe took) and no lower than light in fiber less the anchor reach.
/// The ceiling covers Mumbai's gap and 50 ms of mobile last mile above the
/// centre, the slowest probe short of an outlier and every residential or
/// mobile line (never an outlier: those are the visitors). See
/// `docs/rtt-bands.md`.
fn kuala_lumpur_profile(cc: &str) -> Option<RttProfile> {
    Some(match cc {
        // South/Central Asia
        "IN" => band(30, 105),
        "BD" => band(35, 110),
        "LK" => band(25, 100),
        "NP" => band(45, 255),
        "PK" => band(60, 235),
        "KZ" => band(75, 290),
        "UZ" => band(80, 295),
        "KG" => band(75, 320),
        "TJ" => band(75, 320),

        // Gulf / Middle East / Caucasus
        "AE" => band(75, 155),
        "OM" => band(65, 210),
        "SA" => band(95, 260),
        "QA" => band(85, 210),
        "BH" => band(90, 215),
        "KW" => band(95, 285),
        "IR" => band(80, 445),
        "IL" => band(110, 250),
        "TR" => band(105, 250),
        "CY" => band(115, 245),
        "AZ" => band(95, 290),
        "GE" => band(105, 365),
        "AM" => band(105, 505),
        "JO" => band(110, 360),
        "LB" => band(110, 330),
        "IQ" => band(100, 290),

        // East / South-East Asia
        "SG" => band(1, 65),
        "MY" => band(1, 60),
        "TH" => band(15, 95),
        "ID" => band(1, 85),
        "VN" => band(15, 100),
        "PH" => band(20, 95),
        "HK" => band(20, 90),
        "TW" => band(45, 185),
        "CN" => band(35, 355),
        "JP" => band(55, 150),
        "KR" => band(65, 145),
        "MN" => band(75, 185),
        "LA" => band(20, 100),
        "KH" => band(10, 105),
        "MM" => band(15, 105),

        // Oceania
        "AU" => band(50, 275),
        "NZ" => band(130, 280),

        // Western / Central Europe
        "DE" => band(125, 220),
        "NL" => band(130, 215),
        "FR" => band(130, 295),
        "GB" => band(130, 220),
        "IE" => band(135, 230),
        "BE" => band(130, 285),
        "LU" => band(120, 215),
        "CH" => band(125, 230),
        "AT" => band(135, 240),
        "IT" => band(125, 220),
        "ES" => band(125, 230),
        "PT" => band(130, 220),
        "NO" => band(140, 230),
        "SE" => band(140, 265),
        "FI" => band(130, 290),
        "DK" => band(140, 235),
        "IS" => band(155, 250),

        // Eastern / Southern Europe
        "PL" => band(135, 230),
        "CZ" => band(135, 245),
        "SK" => band(135, 225),
        "HU" => band(135, 255),
        "SI" => band(140, 265),
        "HR" => band(135, 235),
        "RS" => band(135, 250),
        "BA" => band(135, 245),
        "XK" => band(145, 235),
        "RO" => band(125, 240),
        "BG" => band(130, 240),
        "GR" => band(130, 255),
        "UA" => band(120, 245),
        "MD" => band(125, 245),
        "BY" => band(130, 255),
        "LT" => band(130, 235),
        "LV" => band(130, 240),
        "EE" => band(130, 275),
        "RU" => band(80, 290),
        "MK" => band(130, 270),
        "AL" => band(135, 255),
        "ME" => band(135, 275),

        // Africa
        "MA" => band(135, 400),
        "DZ" => band(155, 345),
        "TN" => band(130, 270),
        "EG" => band(115, 275),
        "GH" => band(165, 310),
        "NG" => band(150, 360),
        "KE" => band(105, 390),
        "ZA" => band(125, 495),
        "BJ" => band(160, 315),
        "BF" => band(170, 315),
        "CG" => band(140, 390),
        "SL" => band(190, 365),
        "UG" => band(115, 375),
        "AO" => band(145, 355),
        "RE" => band(85, 195),
        "SC" => band(75, 285),
        "NA" => band(140, 405),

        // North/Central America and Caribbean
        "US" => band(135, 330),
        "CA" => band(165, 300),
        "MX" => band(190, 320),
        "PR" => band(205, 350),
        "CR" => band(220, 390),
        "PA" => band(245, 360),

        // South America
        "CO" => band(240, 360),
        "BR" => band(220, 435),
        "CL" => band(215, 415),
        "AR" => band(210, 445),
        "PY" => band(245, 420),
        "PE" => band(255, 375),
        "UY" => band(230, 350),
        "EC" => band(250, 415),
        "BO" => band(270, 400),

        // Rows of their own: measured lines read above the anchored band.
        "AF" => band(70, 445),
        "AS" => band(145, 475),
        "BT" => band(40, 170),
        "CU" => band(255, 510),
        "CV" => band(190, 410),
        "DM" => band(255, 445),
        "FK" => band(210, 725),
        "GW" => band(190, 485),
        "IO" => band(50, 365),
        "LC" => band(255, 420),
        "MW" => band(110, 605),
        "PS" => band(110, 340),
        "SB" => band(95, 435),
        "SN" => band(185, 370),
        "SX" => band(220, 395),
        _ => return None,
    })
}

/// The bands to the Frankfurt host, sized like the Kuala Lumpur ones but from
/// probe pings alone. The floor is the fastest sample less max(15 ms, 20%), no
/// higher than 1.5x light in fiber from the country's nearest anchor and no
/// lower than light in fiber less the anchor reach. Without residential or
/// mobile lines the ceiling allows 70 ms of last mile above the centre (Kuala
/// Lumpur's 50), and covers Mumbai's gap and the slowest probe short of an
/// outlier; a country spanning more than 25 ms of light (Russia's Far East,
/// Hawaii) has no outliers, its slow probes are its far regions. Jordan,
/// Montenegro and Réunion had no probe: their nearest measured neighbour's band
/// widened by the estimate margin. See `docs/rtt-bands.md`.
fn frankfurt_profile(cc: &str) -> Option<RttProfile> {
    Some(match cc {
        // South/Central Asia
        "IN" => band(90, 220),
        "BD" => band(110, 250),
        "LK" => band(110, 210),
        "NP" => band(100, 250),
        "PK" => band(85, 250),
        "KZ" => band(40, 155),
        "UZ" => band(65, 150),
        "KG" => band(60, 165),
        "TJ" => band(70, 170),

        // Gulf / Middle East / Caucasus
        "AE" => band(70, 195),
        "OM" => band(75, 195),
        "SA" => band(45, 145),
        "QA" => band(65, 160),
        "BH" => band(65, 175),
        "KW" => band(60, 150),
        "IR" => band(55, 155),
        "IL" => band(40, 135),
        "TR" => band(20, 110),
        "CY" => band(35, 130),
        "AZ" => band(50, 150),
        "GE" => band(40, 135),
        "AM" => band(40, 135),
        "JO" => band(25, 150), // no probe: IL's band and the estimate margin
        "LB" => band(40, 140),
        "IQ" => band(50, 145),

        // East / South-East Asia
        "SG" => band(120, 230),
        "MY" => band(120, 235),
        "TH" => band(130, 255),
        "ID" => band(130, 270),
        "VN" => band(130, 285),
        "PH" => band(145, 255),
        "HK" => band(135, 260),
        "TW" => band(140, 325),
        "CN" => band(85, 330),
        "JP" => band(140, 315),
        "KR" => band(125, 320),
        "MN" => band(85, 180),
        "LA" => band(130, 255),
        "KH" => band(140, 280),
        "MM" => band(125, 330),

        // Oceania
        "AU" => band(200, 405),
        "NZ" => band(220, 355),

        // Western / Central Europe
        "DE" => band(1, 75),
        "NL" => band(1, 80),
        "FR" => band(1, 80),
        "GB" => band(1, 90),
        "IE" => band(5, 95),
        "BE" => band(1, 90),
        "LU" => band(1, 80),
        "CH" => band(1, 80),
        "AT" => band(1, 85),
        "IT" => band(1, 85),
        "ES" => band(5, 100),
        "PT" => band(25, 115),
        "NO" => band(5, 95),
        "SE" => band(1, 95),
        "FI" => band(5, 95),
        "DK" => band(5, 95),
        "IS" => band(25, 115),

        // Eastern / Southern Europe
        "PL" => band(1, 90),
        "CZ" => band(1, 85),
        "SK" => band(1, 85),
        "HU" => band(1, 90),
        "SI" => band(1, 85),
        "HR" => band(5, 90),
        "RS" => band(5, 95),
        "BA" => band(5, 95),
        "XK" => band(10, 100),
        "RO" => band(4, 100),
        "BG" => band(5, 95),
        "GR" => band(15, 110),
        "UA" => band(10, 100),
        "MD" => band(15, 105),
        "BY" => band(5, 100),
        "LT" => band(10, 100),
        "LV" => band(10, 100),
        "EE" => band(10, 100),
        "RU" => band(10, 155),
        "MK" => band(10, 100),
        "AL" => band(15, 105),
        "ME" => band(1, 110), // no probe: RS's band and the estimate margin

        // Africa
        "MA" => band(20, 110),
        "DZ" => band(20, 130),
        "TN" => band(20, 105),
        "EG" => band(40, 165),
        "GH" => band(75, 180),
        "NG" => band(60, 190),
        "KE" => band(90, 305),
        "ZA" => band(130, 325),
        "BJ" => band(70, 180),
        "BF" => band(60, 195),
        "CG" => band(90, 215),
        "SL" => band(75, 200),
        "UG" => band(85, 260),
        "AO" => band(95, 210),
        "RE" => band(81, 200), // no probe: SC's band and the estimate margin
        "SC" => band(90, 185),
        "NA" => band(120, 220),

        // North/Central America and Caribbean
        "US" => band(60, 190),
        "CA" => band(65, 175),
        "MX" => band(110, 215),
        "PR" => band(95, 200),
        "CR" => band(115, 230),
        "PA" => band(125, 230),

        // South America
        "CO" => band(115, 220),
        "BR" => band(85, 270),
        "CL" => band(160, 285),
        "AR" => band(160, 300),
        "PY" => band(135, 265),
        "PE" => band(145, 255),
        "UY" => band(130, 235),
        "EC" => band(135, 255),
        "BO" => band(155, 275),

        _ => return None,
    })
}

/// Nearest measured network/geographic anchor for sparse countries and
/// territories. This explicit map covers ISO-3166 alpha-2 without a database.
fn nearest_anchor(cc: &str) -> Option<&'static str> {
    Some(match cc {
        // Europe and European territories
        "AD" | "MC" => "FR",
        "LI" => "CH",
        "SM" | "VA" => "IT",
        "MT" => "IT",
        "GI" => "ES",
        "FO" => "DK",
        "AX" => "FI",
        "GG" | "IM" | "JE" => "GB",
        "SJ" => "NO",
        // South/Central Asia and Indian Ocean
        "AF" => "PK",
        "BT" => "IN",
        "MV" => "LK",
        "IO" => "IN",
        "TM" => "UZ", // only Mumbai's table has its own row
        // Middle East
        "PS" => "IL",
        "SY" => "LB",
        "YE" => "OM",
        // East/South-East Asian territories
        "BN" => "MY",
        "MO" => "HK",
        "KP" => "KR",
        "TL" => "ID",
        // Oceania and Pacific islands
        "AS" | "CK" | "FJ" | "FM" | "GU" | "KI" | "MH" | "MP" | "NC" | "NF" | "NR" | "NU"
        | "PF" | "PG" | "PN" | "PW" | "SB" | "TK" | "TO" | "TV" | "VU" | "WF" | "WS" => "AU",
        // North Africa / West Africa
        "EH" => "MA",
        "LY" => "TN",
        "MR" => "MA",
        "CI" | "CV" | "GM" | "GN" | "GW" | "LR" | "ML" | "NE" | "SN" | "TG" => "GH",
        // Central/East/Southern Africa
        "BI" | "CD" | "CF" | "CM" | "DJ" | "ER" | "ET" | "GA" | "GQ" | "KM" | "MG" | "MW"
        | "MZ" | "RW" | "SD" | "SO" | "SS" | "ST" | "SZ" | "TZ" | "YT" | "ZM" | "ZW" => "KE",
        "TD" => "CG",
        "MU" => "RE",
        "BW" | "LS" | "SH" => "ZA",
        // North America, Greenland, Caribbean, Central America
        "BM" | "GL" | "PM" => "CA",
        "AG" | "AI" | "AW" | "BB" | "BL" | "BQ" | "BS" | "CU" | "CW" | "DM" | "DO" | "GD"
        | "GP" | "HT" | "JM" | "KN" | "KY" | "LC" | "MF" | "MQ" | "MS" | "SX" | "TC" | "TT"
        | "VC" | "VG" | "VI" => "PR",
        "BZ" | "GT" | "HN" | "NI" | "SV" => "CR",
        // South America and South Atlantic
        "GF" | "GY" | "SR" => "BR",
        "FK" | "GS" => "AR",
        "VE" => "CO",
        // Remote/empty ISO territories: nearest operational route profile
        "AQ" | "BV" | "CC" | "CX" | "HM" | "TF" | "UM" => "AU",
        // Directly measured codes are handled before this map.
        _ => return None,
    })
}

/// Profile for every supported ISO country. Sparse countries inherit the nearest
/// measured anchor and add an uncertainty margin, so estimates are deliberately
/// less eager to classify either too-fast or too-slow paths.
pub fn expected_profile(cc: &str) -> Option<RttProfile> {
    expected_profile_at(server_location()?, cc)
}

pub(crate) fn expected_profile_at(at: ServerLocation, cc: &str) -> Option<RttProfile> {
    match at {
        ServerLocation::Off => return None,
        ServerLocation::Custom => {
            let (low, high) = crate::rtt_profile::bounds(cc)?;
            return Some(band(low, high));
        }
        _ => {}
    }
    let mut profile = match measured_profile(at, cc) {
        Some(profile) => profile,
        None => {
            let mut profile = measured_profile(at, nearest_anchor(cc)?)?;
            let margin = (profile.mean_ms / 10).max(15);
            profile.gap_ms = profile.gap_ms.saturating_add(margin);
            profile.below_ms = profile.below_ms.saturating_add(margin);
            profile.estimated = true;
            profile
        }
    };
    // No direct path beats light in fiber from the country's nearest anchor,
    // so no floor (the strong too-fast tell) sits under it.
    if let Some(physics) = at
        .site()
        .and_then(|site| crate::rtt_budget::server_leg_floor_ms(cc, site))
    {
        profile.below_ms = profile
            .below_ms
            .min(profile.mean_ms.saturating_sub(physics as u16));
    }
    Some(profile)
}

/// Compatibility view used by floor/gap scoring: `(mean-below, mean+gap)`.
pub fn expected_band(cc: &str) -> Option<(u16, u16)> {
    expected_profile(cc).map(|p| {
        (
            p.mean_ms.saturating_sub(p.below_ms).max(1),
            p.mean_ms.saturating_add(p.gap_ms),
        )
    })
}

/// Allowed jitter (ms) below the floor before a sample counts as too-fast.
///
/// Real ping varies more on longer paths: a country whose clean RTT is >100 ms
/// routinely swings ±15 ms (occasionally ±20), whereas a <100 ms (nearby)
/// country stays within ~10 ms. The tolerance follows the *country's expected
/// RTT* (the floor), not the measured sample, which on a far path can itself
/// jitter below 100 ms.
fn slack_for(floor_ms: f64) -> f64 {
    if floor_ms > 100.0 { 20.0 } else { 10.0 }
}

/// How far one measured round trip may read off its path's own, either way. A
/// band's centre is an average of probes, and one client's RTT is not precise
/// enough to be judged right at an edge (5%, as the RTT only supports the
/// MSS/MTU evidence; 6% would pass a full tunnel claiming Albania at 238 ms
/// against its 225 ceiling). Every comparison with a band reads the measurement
/// this much in the visitor's favour: a slow one at its least
/// ([`rtt_at_least`]), a fast one at its most ([`rtt_at_most`]). The bands
/// themselves hold no such margin.
pub(crate) const RTT_MARGIN: f64 = 0.05;

/// The least a measured `rtt_ms` may stand for: what the too-slow tests read.
pub(crate) fn rtt_at_least(rtt_ms: f64) -> f64 {
    rtt_ms * (1.0 - RTT_MARGIN)
}

/// The most a measured `rtt_ms` may stand for: what the too-fast tests read,
/// and what a budget's reach starts from ([`crate::rtt_budget::budget`]).
pub(crate) fn rtt_at_most(rtt_ms: f64) -> f64 {
    rtt_ms * (1.0 + RTT_MARGIN)
}

/// Weight for an RTT that clears the country's robust `mean + gap` allowance.
/// The gap already includes normal route variance and extra uncertainty for an
/// estimated country, so crossing it is a strong connection-only signal.
pub const HIGH_GEO_RTT_PENALTY: u32 = 30;

/// Weight for the HTTP/3 per-IP fallback (`fallback_tcp_setup_above_ceiling`):
/// one handshake that may be a NAT neighbour's or a retransmitted one. With the
/// locale's 12 it stays below the 45 sensitive-site floor, and it never feeds
/// the timezone bonus.
pub const UNCONFIRMED_RTT_PENALTY: u32 = 15;

/// Extra weight when the browser timezone independently points to a different
/// world region. Together the signals are strong enough to challenge, while an
/// in-range congested/mobile route remains unscored.
pub const HIGH_RTT_TIMEZONE_BONUS: u32 = 18;

/// Authoritative "is this RTT below the physical floor for `cc`" test, shared
/// by the `/me` scorer ([`crate::bot_score`]) and the v21 risk model
/// ([`crate::fp_v21`]), so there is one geo-floor table. The RTT is read at its
/// most ([`rtt_at_most`]).
pub fn rtt_below_floor(cc: &str, rtt_ms: f64) -> bool {
    match expected_band(cc) {
        Some((low, _)) => rtt_at_most(rtt_ms) + slack_for(low as f64) < low as f64,
        None => false, // unknown country → fail-open
    }
}

/// Authoritative "is this RTT implausibly high for `cc`" test — the
/// tunnel/detour tell for a full VPN whose entry and exit both ride inside the
/// tunnel, so the passive L4 handshake RTT and the active L7 app RTT are
/// inflated *equally* and the L4-vs-L7 gap check sees nothing. Normal
/// carrier/route variation is in the profile gap itself; only the measurement's
/// own margin applies on top ([`rtt_at_least`]), as a wider one would miss the
/// tunnels this test is for.
pub fn rtt_above_ceiling(cc: &str, rtt_ms: f64) -> bool {
    match expected_band(cc) {
        Some((_, high)) => rtt_at_least(rtt_ms) > high as f64,
        None => false, // unknown country → fail-open
    }
}

/// APP RTT includes WebSocket dispatch and browser work in addition to the wire
/// path. Give it a fixed processing allowance above the TCP profile and a 120
/// ms minimum ceiling for countries near the server. This still uses the
/// country profile rather than a global far-away threshold.
pub(crate) fn app_rtt_above_allowance(cc: &str, rtt_ms: f64) -> bool {
    match expected_band(cc) {
        Some((_, high)) => rtt_at_least(rtt_ms) > (high as f64 + 40.0).max(120.0),
        None => false,
    }
}

/// Keep the SETUP contradiction gate when callers promote an APP observation to
/// a high-geo penalty or use it to corroborate timezone risk. Only pass an
/// exact/token-bound TCP baseline; a NAT neighbour cannot contradict this APP.
/// `lag_ms` and `setup_lag_ms` are what the server's lag may have added to the
/// app and the setup RTT ([`WsPairs::lag_ms`], [`WsPairs::setup_lag_ms`]).
pub(crate) fn app_geo_extreme(
    cc: Option<&str>,
    app_ms: Option<f64>,
    trusted_tcp_ms: Option<f64>,
    setup_ms: Option<f64>,
    samples: u8,
    lag_ms: f64,
    setup_lag_ms: f64,
) -> bool {
    let (Some(cc), Some(app)) = (cc, app_ms) else {
        return false;
    };
    samples >= 5
        && app_rtt_above_allowance(cc, app - lag_ms)
        && !trusted_tcp_ms.is_some_and(|tcp| {
            let (app, setup_ms) = unlagged(lag_ms, setup_lag_ms, app, setup_ms, tcp);
            setup_contradicts_tcp(app, tcp, setup_ms)
        })
}

/// The setup RTT sits on the TCP RTT, closer to it than to the app RTT: the
/// first frame came back one round trip after the 101, so an app RTT above both
/// grew after it. A direct client reads setup = TCP + about 1 ms, as the
/// server's sockets set TCP_NODELAY (`hello_tap`). A relay's setup reads its
/// app RTT, leg included, so a small leg that keeps it inside the window still
/// sits nearer the app RTT: the app-geo tier and `app_geo_extreme` (a leg of 40
/// ms or more) stand.
fn setup_contradicts_tcp(app: f64, tcp: f64, setup_ms: Option<f64>) -> bool {
    tcp >= 25.0
        && setup_ms
            .filter(|&s| s <= app * 3.0 + 250.0)
            .is_some_and(|s| s >= tcp * 0.8 && s <= tcp * 1.25 + 15.0 && s - tcp < app - s)
}

/// Why [`rtt_penalty`] scores an RTT above the country's range.
const ABOVE_RANGE: &str = "RTT above allowed geo range (tunnel/detour likely)";

/// Compare a measured RTT (ms) against the expected band for `cc` and return a
/// `(score_delta, reason)`. `reason` is `""` when there is nothing to add.
///
/// Both physical-floor violations and extreme ceiling violations are strong. A
/// merely slow RTT inside the widened tolerance remains unscored.
pub(crate) fn rtt_penalty(cc: &str, measured_ms: f64) -> (u32, &'static str) {
    let Some((low, _high)) = expected_band(cc) else {
        return (0, "");
    };
    let low = low as f64;
    let fastest = rtt_at_most(measured_ms);

    if fastest + slack_for(low) < low {
        // Below the physical floor for the claimed country -> proxy/VPN exit
        // near the server. Scale by how deep below the floor the sample sits:
        // the margin decides whether it is below, not how deep.
        let deficit_ratio = (low - measured_ms) / low;
        if deficit_ratio > 0.6 {
            (40, "RTT impossibly low for geo (proxy/VPN)")
        } else {
            (25, "RTT below geo floor (proxy likely)")
        }
    } else if rtt_above_ceiling(cc, measured_ms) {
        // Above the robust direct-path allowance -> a full-tunnel VPN whose
        // symmetric legs hide from the L4/L7 gap check, or congested/sat/tunnel.
        (HIGH_GEO_RTT_PENALTY, ABOVE_RANGE)
    } else {
        (0, "")
    }
}

/// [`rtt_penalty`] for this client's own handshakes that agree: the median of
/// three as `(m, m)`, or two captured ones as `(low, high)`. Above the ceiling
/// only when the low one is, below the floor only when the high one is, so a
/// single straddling outlier scores nothing.
pub(crate) fn agreed_rtt_penalty(cc: &str, low_ms: f64, high_ms: f64) -> (u32, &'static str) {
    if rtt_above_ceiling(cc, low_ms) {
        rtt_penalty(cc, low_ms)
    } else if rtt_below_floor(cc, high_ms) {
        rtt_penalty(cc, high_ms)
    } else {
        (0, "")
    }
}

/// [`rtt_above_ceiling`] for a reading that may hold up to `overhead_ms` on
/// top of its round trip. The larger of that and the measurement's own
/// margin ([`RTT_MARGIN`]) comes off, not both: each says how far the reading
/// may sit above the path.
fn above_ceiling_less(cc: &str, rtt_ms: f64, overhead_ms: f64) -> bool {
    match expected_band(cc) {
        Some((_, high)) => (rtt_ms - overhead_ms).min(rtt_at_least(rtt_ms)) > high as f64,
        None => false,
    }
}

/// Margin an HTTP/3 connection's QUIC minimum RTT must clear above the country
/// ceiling, or [`RTT_MARGIN`] when that is more ([`above_ceiling_less`]). Its
/// samples come from the page's own transfer, queued on a slow link (3-6 ms
/// over the /ws handshakes at 4 Mbit/s), where a TCP handshake is not.
pub(crate) const QUIC_CEILING_MARGIN_MS: f64 = 10.0;

/// [`agreed_rtt_penalty`] for an HTTP/3 connection's own QUIC RTT: above the
/// ceiling (less [`QUIC_CEILING_MARGIN_MS`]) on the minimum, below the floor
/// on the smoothed value.
pub(crate) fn quic_rtt_penalty(cc: &str, min_ms: f64, smoothed_ms: f64) -> (u32, &'static str) {
    if quic_rtt_above_ceiling(cc, min_ms) {
        (HIGH_GEO_RTT_PENALTY, ABOVE_RANGE)
    } else if rtt_below_floor(cc, smoothed_ms) {
        rtt_penalty(cc, smoothed_ms)
    } else {
        (0, "")
    }
}

/// The ceiling half of [`quic_rtt_penalty`], for the timezone bonus.
pub(crate) fn quic_rtt_above_ceiling(cc: &str, min_ms: f64) -> bool {
    above_ceiling_less(cc, min_ms, QUIC_CEILING_MARGIN_MS)
}

/// Margin this client's own `/ws` path (the setup RTT capped by the app RTT)
/// must clear above the country ceiling in
/// [`fallback_tcp_setup_above_ceiling`], or [`RTT_MARGIN`] when that is more
/// ([`above_ceiling_less`]): the setup holds the page's `onopen` work on top of
/// the round trip (about 1-5 ms over TCP), as the QUIC RTT holds its queue.
pub(crate) const SETUP_CEILING_MARGIN_MS: f64 = 10.0;

/// Safe H3 fallback when the sniffer missed the exact WebSocket handshake RTT.
/// The per-IP TCP value is not trusted alone (it might belong to a NAT
/// neighbour), but a simultaneous country-ceiling breach on this client's own
/// `/ws` path independently corroborates the slow path. That path is the
/// token-bound SETUP RTT, one round trip with TCP_NODELAY, capped by the APP
/// RTT of the same connections so a `ready` frame sent late cannot carry it.
/// Both must be high. The own path is read less what the server's lag may have
/// added to each RTT (`lag_ms`, `setup_lag_ms`, [`WsPairs::lag_ms`]).
pub(crate) fn fallback_tcp_setup_above_ceiling(
    cc: &str,
    fallback_tcp_ms: f64,
    setup_ms: f64,
    app_ms: f64,
    samples: u8,
    lag_ms: f64,
    setup_lag_ms: f64,
) -> bool {
    let own = (setup_ms - setup_lag_ms).min(app_ms - lag_ms);
    samples >= 5
        && rtt_above_ceiling(cc, fallback_tcp_ms)
        && above_ceiling_less(cc, own, SETUP_CEILING_MARGIN_MS)
}

/// What the WebSocket pings (`crate::ws_rtt::Pongs`) and the server's lag
/// probe add to [`app_rtt_penalty`] and [`relay_leg`]. The default is the
/// rule without them.
#[derive(Default, Clone, Copy)]
pub struct WsPairs {
    /// The app RTT capped per connection at its ping RTT + 10 ms
    /// (`ws_rtt::AppRttRecord::net_rtt_us`). Every baseline takes it: the
    /// ping rides the `/ws` path whatever the baseline is.
    pub net_app_ms: Option<f64>,
    /// The paired gap and ratio (`ws_rtt::PairedRtt`), only beside the page
    /// load's three exact `/ws` handshakes as the trusted baseline.
    pub gap_ms: Option<f64>,
    pub ratio: Option<f64>,
    /// What the server runtime's lag may have added to the net app RTT, ms
    /// (`ws_rtt::AppRttRecord::lag_us`; 0 while it kept up). Every rule that
    /// reads it as too high reads it less this ([`unlagged`]): the lag cannot
    /// make a tier, and a leg longer than the lag still clears one. The paired
    /// gap and ratio are net of it already; the below-floor arm, which lag
    /// cannot reach, reads the raw app RTT.
    pub lag_ms: f64,
    /// Likewise for the setup RTT (`ws_rtt::AppRttRecord::setup_lag_us`):
    /// the setup's own, which the app RTT never holds.
    pub setup_lag_ms: f64,
}

/// An app RTT and a setup RTT each less what the server runtime's lag may have
/// added to it ([`WsPairs::lag_ms`], [`WsPairs::setup_lag_ms`]), for the rules
/// that read one as too high, over the handshake RTT `tcp`. The setup took a
/// round trip at least: the lag takes it no lower than the handshake, so a
/// setup the lag may explain all of reads as on the handshake
/// (`setup_contradicts_tcp`), a stall's shape, which only lowers a finding.
fn unlagged(
    lag_ms: f64,
    setup_lag_ms: f64,
    app: f64,
    setup_ms: Option<f64>,
    tcp: f64,
) -> (f64, Option<f64>) {
    (
        app - lag_ms,
        setup_ms.map(|setup| (setup - setup_lag_ms).max(setup.min(tcp))),
    )
}

/// What `/me` shows as `server.relay_leg` beside a `network.relay_leg`
/// finding ([`relay_leg`]).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct RelayLeg {
    /// The gap the tier compared, as [`relay_leg_class`]: no times.
    pub leg: &'static str,
    /// The browser's own WebSocket pings show the same leg (`ws_ping` relay
    /// or relay_far), so it is not page-script time. 0 points.
    pub ping: bool,
}

/// One of the L7-vs-L4 gap tiers ([`gap_tier`]).
struct GapTier {
    points: u32,
    kind: &'static str,
    /// The gap the tier compared, ms.
    gap_ms: f64,
    /// The setup RTT sat on the TCP RTT (`setup_contradicts_tcp`): the excess
    /// came after the first frame, a client-side stall rather than a hidden
    /// leg. `kind` is then `network.app_rtt`'s whole reason
    /// ([`app_rtt_penalty`]) and [`relay_leg`] names no leg.
    stall: bool,
}

/// The opposite of `setup_contradicts_tcp`: the setup RTT is itself FAR above
/// the passive TCP RTT, so the detour was already present on the very first
/// frame — a second, independent server-authoritative app-layer sample
/// confirming a real network path (not transient client jitter). A direct
/// client (setup ≈ tcp, same path) never satisfies this; only the
/// TCP-terminates-near-server / real-client-far spread does. Throttled-tab
/// setup outliers are filtered first so they carry no signal (fail-open). The
/// premise needs TCP_NODELAY on the server's sockets: under Nagle the 101 waits
/// for the ACK of the TLS session tickets, and a direct client reads 2x its TCP
/// RTT (Linux adds its 40 ms delayed ACK), past both bars from 40-80 ms.
fn setup_agrees(app: f64, tcp: f64, setup_ms: Option<f64>) -> bool {
    setup_ms
        .filter(|&s| s <= app * 3.0 + 250.0)
        .is_some_and(|s| s - tcp > 80.0 && s > tcp * 1.5)
}

/// The claimed country's own physical L7 ceiling: no direct path from there
/// can produce an app RTT past it, so a far-country client's naturally-large
/// RTT can't satisfy the moderate gap tier on bufferbloat alone.
fn app_floor(cc: Option<&str>) -> f64 {
    match cc.and_then(expected_band) {
        Some((_, high)) => (high as f64 + 40.0).max(240.0),
        None => 240.0,
    }
}

/// The L7-vs-L4 gap tiers over a trusted handshake baseline `tcp` (this
/// connection's own, or the page load's agreeing `/ws` ones). An app RTT that
/// dwarfs the handshake RTT means the TCP connection terminated near the server
/// (small handshake) while the WS frames still had to reach a distant client
/// (large app RTT): a leg the passive RTT can't see. A huge ratio is a
/// near-certain terminating proxy (35), a large one a relay near the server
/// (25), and a *moderate* one — roughly doubled, past the claimed country's
/// physical ceiling, over ≥5 samples — a VPN/relay whose exit is farther from
/// the server (15). All tiers require an absolute gap floor so ordinary TLS/JS
/// app-over-handshake overhead never trips them. `app` is the app RTT compared
/// (capped by the pings) and, like `setup_ms`, less the server's lag
/// ([`unlagged`]); `pairs` can only lower the gap and ratio.
fn gap_tier(
    cc: Option<&str>,
    app: f64,
    tcp: f64,
    setup_ms: Option<f64>,
    samples: u8,
    pairs: WsPairs,
) -> Option<GapTier> {
    // Needs a real handshake baseline (>=1 ms) so a sub-millisecond
    // same-datacenter measurement can't produce a huge ratio.
    if tcp < 1.0 {
        return None;
    }
    // Second, independent app-layer sample: the /ws CONNECTION-SETUP RTT
    // (server-timed — GET /ws arrival → first client frame ≈ one cold RTT,
    // before any challenge warm-up). `setup_contradicts` means that setup RTT
    // sat right on top of the passive TCP RTT, i.e. the extra latency only
    // appeared AFTER the socket warmed up — a mid-session main-thread stall on
    // the client, not a relay in the path. It dampens the strong tiers and
    // suppresses the moderate one.
    let setup_contradicts = setup_contradicts_tcp(app, tcp, setup_ms);
    // Each connection against its own handshake (`ws_rtt::PairedRtt`):
    // a queue that built after one handshake is no relay. Min'd with
    // the medians' values, so pairing never raises them.
    let gap = pairs
        .gap_ms
        .map_or(app - tcp, |paired| paired.min(app - tcp));
    let ratio_above = |k: f64| app > tcp * k && pairs.ratio.is_none_or(|r| r > k);
    let tier = |points, kind, stall| {
        Some(GapTier {
            points,
            kind,
            gap_ms: gap,
            stall,
        })
    };

    // The ratio is the confidence discriminator: a handshake RTT tiny
    // relative to the app RTT means TCP terminated right at the server
    // while the human is far — a near-certain terminating proxy. A more
    // modest excess is a weaker relay/detour tell. All tiers require a
    // large absolute gap floor (100–125 ms) because the app RTT is a full
    // JS round-trip (event-loop dispatch, JSON, an async crypto digest): a
    // genuinely fast local client on a busy/slow event loop can add tens
    // of ms of turnaround, so only a gap far beyond any plausible L7
    // overhead — a real network detour — is scored.
    if gap > 120.0 && ratio_above(8.0) {
        return if setup_contradicts {
            tier(
                25,
                "WebSocket app-RTT far exceeds TCP handshake RTT (setup RTT uncorroborated)",
                true,
            )
        } else {
            tier(35, "TCP-terminating proxy", false)
        };
    }
    if gap > 120.0 && ratio_above(3.0) {
        return if setup_contradicts {
            tier(
                15,
                "WebSocket app-RTT exceeds TCP handshake RTT (setup RTT uncorroborated)",
                true,
            )
        } else {
            tier(25, "proxy relay near server", false)
        };
    }

    // Moderate relay/tunnel-detour tier. A VPN whose exit is NOT next to the
    // server still inserts one extra network leg, so the L7 round trip roughly
    // doubles the handshake RTT with an intercontinental-sized absolute detour
    // (tcp 138 ms / app 283.5 ms, ratio 2.05×), which the 3× tier above misses.
    // The floors sit above legitimate inflation (loaded-latency bufferbloat, a
    // throttled background tab, the probe's own concurrent CPU/IO load) and
    // below such a VPN:
    //   • ws samples ≥ 5 — the scored value is the MIN over the rounds, but
    //     min-of-N only strips IMPULSES, not a constant offset sustained
    //     across the ~2 s clustered window; a min over just 3 samples is too
    //     weak a denoiser for a 1.8× discriminator;
    //   • gap > 125 ms and app > tcp·1.8 — clean direct paths measure
    //     app/tcp ≲ 1.15 (a relay's extra leg ~doubles it);
    //   • app past the CLAIMED country's own physical ceiling — no direct
    //     path from there can produce this L7 time, so a far-country
    //     client's naturally-large RTT can't satisfy it via bufferbloat —
    //     UNLESS the setup RTT independently corroborates the spread
    //     (`setup_agrees`), which already rules out the single-sample
    //     inflation the ceiling guards against;
    //   • not contradicted by the setup RTT.
    // Weight 15 is only corroborating: alone it stays in the "clean" band and
    // under the v21 high-confidence flip.
    if samples >= 5
        && gap > 125.0
        && ratio_above(1.8)
        && (setup_agrees(app, tcp, setup_ms) || rtt_at_least(app) >= app_floor(cc))
        && !setup_contradicts
    {
        return tier(15, "relay/tunnel detour", false);
    }
    None
}

/// The coarse class `/me` and `me_verdict` show for a gap tier's gap, ms
/// (a tier needs more than 120).
pub(crate) fn relay_leg_class(gap_ms: f64) -> &'static str {
    if gap_ms < 250.0 {
        "120-250"
    } else if gap_ms < 500.0 {
        "250-500"
    } else {
        "500+"
    }
}

/// The network leg hidden behind the TCP handshake, as `network.relay_leg`:
/// the gap tiers ([`gap_tier`]) over a trusted baseline (`trusted_tcp_ms`,
/// never the h3 per-IP fallback, which may be a NAT neighbour's), with the
/// class of the leg. Shared by the `/me` scorer and the v21 model, as
/// [`app_rtt_penalty`] is. An intermediate server that terminates TCP adds
/// such a leg (HTTP/SOCKS proxies, residential and mobile proxy networks,
/// PEPs); so can a queue that built after the handshakes, or a whole-browser
/// stall.
///
/// Beside a geo-RTT finding (`beside_geo`, which judged the visible leg) the
/// raw JS time may be the renderer's, so the leg is found there only when every
/// `/ws` connection's compared app RTT is bounded by its own ping RTT
/// (`stack_bound`) and the pongs do not trail the replies (`ping_class` not
/// `late`). Otherwise `ping_class` (`ws_rtt::AppRttRecord::ping_class`) only
/// sets `RelayLeg::ping`: the pings are the same path measured again, so they
/// show that the leg is not page-script time, not that a relay exists, and
/// never change the points. The reason quotes no client data.
#[allow(clippy::too_many_arguments)]
pub(crate) fn relay_leg(
    cc: Option<&str>,
    app_ms: Option<f64>,
    trusted_tcp_ms: Option<f64>,
    setup_ms: Option<f64>,
    samples: u8,
    pairs: WsPairs,
    beside_geo: bool,
    stack_bound: bool,
    ping_class: &str,
) -> Option<(u32, String, RelayLeg)> {
    // Pongs slower than their replies (`late`) cap nothing: the compared app
    // RTT is the raw JS time, a whole-browser stall's shape.
    if beside_geo && (!stack_bound || ping_class == "late") {
        return None;
    }
    let (Some(raw), Some(tcp)) = (app_ms, trusted_tcp_ms) else {
        return None;
    };
    // The JS time above the browser network stack's own round trip is spent
    // inside the browser, not on a relay's leg; the server's lag on neither.
    let app = pairs.net_app_ms.map_or(raw, |net| net.min(raw));
    let (app, setup_ms) = unlagged(pairs.lag_ms, pairs.setup_lag_ms, app, setup_ms, tcp);
    let tier = gap_tier(cc, app, tcp, setup_ms, samples, pairs).filter(|t| !t.stall)?;
    let leg = relay_leg_class(tier.gap_ms);
    let ping = matches!(ping_class, "relay" | "relay_far");
    let also = if ping {
        "; the browser's own WebSocket pings show it too"
    } else {
        ""
    };
    let reason = format!(
        "Hidden network leg: the WebSocket round trip exceeds the TCP handshake by {leg} ms ({}{also})",
        tier.kind
    );
    Some((tier.points, reason, RelayLeg { leg, ping }))
}

/// The TLS reply timing's bars (`p0f_fp::RelayTiming`), µs, for its classes on
/// `/me` and `me_verdict tls_relay=` and the sniffer's counters; 0 points. The
/// observed min(G, H) per connection is at most ~30 ms on a direct device
/// (Wi-Fi, LTE, 5G, roaming, L3 VPNs) and at least 236 ms through a proxy. One
/// view alone is not enough: G alone reached 160 ms on a roaming phone and H 72
/// ms when Safari ran two full handshakes at once, so the single-view classes
/// are logged only.
pub(crate) const TLS_RELAY_US: u32 = 50_000;
pub(crate) const TLS_RELAY_FAR_US: u32 = 100_000;

/// Every class [`relay_class`] returns but `-`, in `capture_stats` order.
pub(crate) const RELAY_CLASSES: [&str; 11] = [
    "near",
    "gap_only",
    "tls_only",
    "relay",
    "relay_far",
    "nots_near",
    "nots_gap_only",
    "nots_tls_only",
    "nots_relay",
    "nots_relay_far",
    "pend",
];

/// The class of one connection's TLS reply timing, or of the page's three `/ws`
/// minima: `-` without a hello, `pend` before the reply, then by min(G, H):
/// `relay_far`, `relay`, else one view alone (`gap_only`, `tls_only`) or
/// `near`. `nots_` when the values are raw arrival times (no TCP timestamps:
/// Windows clients and exits), which no rule scores.
pub(crate) fn relay_class(t: Option<&crate::p0f_fp::RelayTiming>) -> &'static str {
    let Some((gap, hidden, stamped)) =
        t.and_then(|t| Some((t.hello_gap_us?, t.hidden_us, t.stamped)))
    else {
        return "-";
    };
    let Some(hidden) = hidden else {
        return "pend";
    };
    let lo = gap.min(hidden);
    let i = if lo >= TLS_RELAY_FAR_US {
        4
    } else if lo >= TLS_RELAY_US {
        3
    } else if gap >= TLS_RELAY_US {
        1
    } else if hidden >= TLS_RELAY_US {
        2
    } else {
        0
    };
    RELAY_CLASSES[if stamped { i } else { i + 5 }]
}

/// Application-layer (WebSocket) RTT against the claimed country — a
/// `(score, reason)` derived from the actively-measured L7 round-trip (see
/// [`crate::ws_rtt`]). Shared by the `/me` scorer ([`crate::bot_score`]) and
/// the v21 model ([`crate::fp_v21`]) so the app-RTT rule has one definition,
/// mirroring [`rtt_below_floor`].
///
///  1. **App-geo tier.** With a passive TCP-handshake RTT that is itself in
///     the country's band, an app RTT past the country's app allowance over
///     ≥5 samples is a tunnel or detour (30). The L7-vs-L4 gap over a trusted
///     baseline is [`relay_leg`]'s, except its downgrades when the setup RTT
///     contradicts it (25/15, a client-side stall, not a leg); over the
///     untrusted one (below) only its moderate tier is judged here.
///  2. **Geo-floor fallback.** When no passive handshake RTT exists (SYN missed),
///     the app RTT itself is checked against the country's physical floor, so the
///     proxy-near-server signal isn't lost — *without* double-counting the passive
///     geo penalty in the (normal) case where the handshake RTT was measured.
///
/// `setup_ms` is the server-timed connection-setup RTT (a second, independent
/// app-layer sample); when it lands on top of the passive TCP RTT the extra L7
/// latency is a client-side stall, not a relay, so the gap tiers are dampened
/// and the others suppressed. `samples` is the WS round count behind `app_ms`.
/// `tcp_trusted` is true when `tcp_ms` is THIS connection's own exact TCP
/// handshake RTT; false when it is a per-IP fallback (an HTTP/3 connection has
/// no TCP handshake of its own and reuses the peer's page-load RTT) — over an
/// untrusted baseline only the moderate tier can fire and the baseline must be
/// ≥30 ms. `None`/absent inputs score 0 (fail-open). `pairs` (the WebSocket
/// pings and the lag probe, [`WsPairs`]) can only lower the result; the default
/// changes nothing.
pub fn app_rtt_penalty(
    cc: Option<&str>,
    app_ms: Option<f64>,
    tcp_ms: Option<f64>,
    tcp_trusted: bool,
    setup_ms: Option<f64>,
    samples: u8,
    pairs: WsPairs,
) -> (u32, &'static str) {
    let Some(raw) = app_ms else {
        return (0, "");
    };
    // The JS time above the browser network stack's own round trip is spent
    // inside the browser, not on a relay's leg.
    let app = pairs.net_app_ms.map_or(raw, |net| net.min(raw));

    if let Some(tcp) = tcp_ms {
        if tcp >= 1.0 {
            // Every tier reads a high app or setup RTT, which the server's lag
            // would raise: they read each less its own.
            let (app, setup_ms) = unlagged(pairs.lag_ms, pairs.setup_lag_ms, app, setup_ms, tcp);
            // The setup RTT on top of the passive TCP RTT: a client-side
            // stall after warm-up, not a detour (see `gap_tier`). The gap
            // tiers' downgrades under it stay here and name no hidden leg.
            let setup_contradicts = setup_contradicts_tcp(app, tcp, setup_ms);
            if tcp_trusted
                && let Some(stall) =
                    gap_tier(cc, app, tcp, setup_ms, samples, pairs).filter(|t| t.stall)
            {
                return (stall.points, stall.kind);
            }

            // Above `mean + gap + APP processing allowance`. Require the normal
            // five-sample WS cluster and no setup contradiction before treating
            // it as network.
            if samples >= 5
                && cc.is_some_and(|cc| app_rtt_above_allowance(cc, app))
                && cc.is_none_or(|cc| !rtt_above_ceiling(cc, tcp))
                && !setup_contradicts
            {
                return (
                    HIGH_GEO_RTT_PENALTY,
                    "WebSocket app-RTT above allowed geo range (tunnel/detour likely)",
                );
            }

            // HTTP/3 / QUIC baseline (`tcp_trusted == false`). A QUIC connection has
            // no TCP handshake of its OWN, so `tcp` is the peer's per-IP page-load
            // handshake RTT (the TCP request before the Alt-Svc upgrade) — a fine
            // relay baseline for this peer, but on a shared VPN/CGNAT exit a low-RTT
            // neighbour could contribute it and fabricate a gap. So over H3 restrict
            // to the MODERATE tier and demand a non-local baseline (`tcp >= 30`): a
            // LAN neighbour's sub-floor RTT can't stand in for the client's own path,
            // and the huge-ratio strong tiers a tiny baseline would trip are off the
            // table entirely. It never names a hidden leg (`relay_leg`).
            if !tcp_trusted
                && samples >= 5
                && tcp >= 30.0
                && app - tcp > 125.0
                && app > tcp * 1.8
                && (setup_agrees(app, tcp, setup_ms) || rtt_at_least(app) >= app_floor(cc))
                && !setup_contradicts
            {
                return (
                    15,
                    "WebSocket app-RTT well above TCP handshake RTT (relay/tunnel detour)",
                );
            }
        }

        // A passive handshake RTT exists: the geo-floor case is already the
        // passive geo penalty's job, so don't re-score it here.
        return (0, "");
    }

    // (2) No passive handshake sample — fall back to the geo-floor check on the
    // actively-measured app RTT (still physically impossible = proxy near server).
    match cc {
        // The raw app RTT: a lower one must never add a finding.
        Some(cc) if rtt_below_floor(cc, raw) => (
            25,
            "WebSocket app-RTT below geo floor (proxy/VPN near server)",
        ),
        Some(cc) if samples >= 5 && app_rtt_above_allowance(cc, app - pairs.lag_ms) => (
            HIGH_GEO_RTT_PENALTY,
            "WebSocket app-RTT above allowed geo range (tunnel/detour likely)",
        ),
        _ => (0, ""),
    }
}

/// GeoLite placed some of this host's own addresses (`found`), none of them
/// in `at`'s country.
fn misplaced(at: ServerLocation, found: &[String]) -> bool {
    at.country()
        .is_some_and(|country| !found.is_empty() && !found.iter().any(|cc| cc == country))
}

/// GeoLite2 Country or City reader. Cloned cheaply (the reader is shared behind an `Arc`)
/// and held in the app state. `None` means the database was unavailable at start.
#[derive(Clone)]
pub struct GeoDb(Option<Arc<Reader<Vec<u8>>>>);

impl GeoDb {
    /// When the database was built, Unix seconds.
    pub(crate) fn built(&self) -> Option<u64> {
        let built = self.0.as_ref()?.metadata().build_time().ok()?;
        let since = built.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(since.as_secs())
    }

    /// No database: every lookup fails open, as when the file is missing,
    /// without the startup log line.
    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self(None)
    }

    /// An IPv4 database placing 0.0.0.0/1 in country `cc`, and 128.0.0.0/1
    /// nowhere.
    #[cfg(test)]
    pub(crate) fn lower_half_in(cc: &str) -> Self {
        use crate::asn::mmdb_string;
        let mut record = vec![0xe1]; // a map of one
        mmdb_string(&mut record, "country");
        record.push(0xe1);
        mmdb_string(&mut record, "iso_code");
        mmdb_string(&mut record, cc);
        let db =
            crate::asn::lower_half_mmdb("GeoLite2-Country", std::time::SystemTime::now(), &record);
        Self(Some(Arc::new(Reader::from_source(db).unwrap())))
    }

    /// Choose the City database for regional profiles and the Country database
    /// otherwise. The detector can start with geography unavailable.
    pub fn open(path: &str) -> Self {
        let regional = crate::rtt_profile::regional();
        let path = if regional {
            crate::rtt_profile::CITY_DB_PATH
        } else {
            path
        };
        match server_location() {
            Some(ServerLocation::Off) => eprintln!("geo-RTT: disabled by SERVER_LOCATION=off"),
            Some(at) => eprintln!("geo-RTT: bands measured to {}", at.name()),
            None => {
                eprintln!("geo-RTT: SERVER_LOCATION names no measured host; geo-RTT check disabled")
            }
        }
        match Reader::open_readfile(path) {
            Ok(reader) if regional && !reader.metadata().database_type.ends_with("-City") => {
                eprintln!("GeoIP: {path} is not a City database; geo-RTT check disabled");
                GeoDb(None)
            }
            Ok(reader) => {
                eprintln!("GeoIP: loaded {path}");
                GeoDb(Some(Arc::new(reader)))
            }
            Err(e) => {
                eprintln!("GeoIP: {path} unavailable ({e}); geo-RTT check disabled");
                GeoDb(None)
            }
        }
    }

    /// Warns at start when GeoLite puts none of this host's own addresses in
    /// the country of `SERVER_LOCATION`: the variable is then unset or wrong
    /// here, and every band judges round trips to another host.
    pub fn check_location(&self, own: &[IpAddr]) {
        let Some(at) = server_location() else {
            return;
        };
        let found: Vec<String> = own.iter().filter_map(|&ip| self.country_code(ip)).collect();
        if let Some(country) = at.country()
            && misplaced(at, &found)
        {
            eprintln!(
                "geo-RTT: WARNING: this host's addresses are in {} by GeoLite, but the bands \
                 are {}'s ({}): set SERVER_LOCATION",
                found.join(","),
                at.name(),
                country
            );
        }
    }

    /// ISO alpha-2 country code for `ip`, if the database is loaded and resolves it.
    pub fn country_code(&self, ip: IpAddr) -> Option<String> {
        let reader = self.0.as_ref()?;
        let result = reader.lookup(ip).ok()?;
        let country: geoip2::Country = result.decode().ok()??;
        country
            .country
            .iso_code
            .map(|code| code.to_ascii_uppercase())
    }

    /// The first-level subdivision key used by a regional RTT profile.
    pub fn rtt_region(&self, ip: IpAddr) -> Option<String> {
        if !crate::rtt_profile::regional() {
            return None;
        }
        let city: geoip2::City = self.0.as_ref()?.lookup(ip).ok()?.decode().ok()??;
        subdivision_key(&city)
    }
}

fn subdivision_key(city: &geoip2::City<'_>) -> Option<String> {
    let country = city.country.iso_code?;
    let region = city.subdivisions.first()?.iso_code?;
    Some(format!("{country}-{region}").to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_the_first_geoip_subdivision() {
        let city: geoip2::City = serde_json::from_str(
            r#"{"country":{"iso_code":"DE"},"subdivisions":[{"iso_code":"HE"},{"iso_code":"ABC"}]}"#,
        )
        .unwrap();
        assert_eq!(subdivision_key(&city).as_deref(), Some("DE-HE"));
        let unknown = serde_json::from_str(r#"{"country":{"iso_code":"DE"}}"#).unwrap();
        assert_eq!(subdivision_key(&unknown), None);
    }

    /// `WsPairs::default()`: the rule without the pings.
    const NO_PINGS: WsPairs = WsPairs {
        net_app_ms: None,
        gap_ms: None,
        ratio: None,
        lag_ms: 0.0,
        setup_lag_ms: 0.0,
    };

    #[test]
    fn the_test_database_places_the_lower_half_alone() {
        let geo = GeoDb::lower_half_in("GB");
        let cc = |ip: [u8; 4]| geo.country_code(IpAddr::from(ip));
        assert_eq!(cc([81, 2, 69, 160]).as_deref(), Some("GB"));
        assert_eq!(cc([185, 199, 108, 64]), None);
    }

    #[test]
    fn too_fast_for_far_country_is_flagged() {
        // Claims Australia (floor 95 ms) but answers in 2 ms -> the IP is a
        // proxy/VPN exit near the server.
        let (delta, reason) = rtt_penalty("AU", 2.0);
        assert_eq!(delta, 40);
        assert!(!reason.is_empty());
    }

    #[test]
    fn mildly_below_floor_is_softer() {
        // SG floor 42 ms; 30 ms is below but not impossibly so (deficit < 60%).
        let (delta, _) = rtt_penalty("SG", 30.0);
        assert_eq!(delta, 25);
    }

    #[test]
    fn in_band_is_clean() {
        assert_eq!(rtt_penalty("DE", 140.0), (0, "")); // Germany 135 ± 35
        assert_eq!(rtt_penalty("US", 220.0), (0, "")); // USA 245 ± 65
        assert_eq!(rtt_penalty("SG", 70.0), (0, "")); // Singapore 60 ± 18
        assert_eq!(rtt_penalty("IN", 5.0), (0, "")); // India can be ~1-2 ms
    }

    #[test]
    fn adaptive_jitter_tolerance() {
        // DE floor 100: 92 ms is within the jitter tolerance.
        assert_eq!(rtt_penalty("DE", 92.0), (0, ""));
        // SG floor 42: 28 ms is not.
        assert!(rtt_penalty("SG", 28.0).0 > 0);
    }

    #[test]
    fn far_above_is_strong_signal() {
        // DE profile is 135 ± 35: up to 170 ms is in range, and up to
        // 170 / 0.95 = 178.9 ms within the measurement's margin.
        assert_eq!(
            rtt_penalty("DE", 500.0),
            (
                HIGH_GEO_RTT_PENALTY,
                "RTT above allowed geo range (tunnel/detour likely)"
            )
        );
        assert_eq!(rtt_penalty("DE", 178.9), (0, ""));
        assert_eq!(rtt_penalty("DE", 179.0).0, HIGH_GEO_RTT_PENALTY);
    }

    #[test]
    fn unknown_country_skips() {
        assert_eq!(rtt_penalty("ZZ", 1.0), (0, ""));
    }

    /// The gap tier as `(points, kind)`; `(0, "")` without one. [`relay_leg`]
    /// finds it with no geo finding beside it, except the setup-contradicted
    /// downgrades, which `app_rtt_penalty` keeps.
    fn gap(
        cc: Option<&str>,
        app: f64,
        tcp: f64,
        setup: Option<f64>,
        samples: u8,
        pairs: WsPairs,
    ) -> (u32, &'static str) {
        let net = pairs.net_app_ms.map_or(app, |net| net.min(app));
        let (net, unlagged_setup) = unlagged(pairs.lag_ms, pairs.setup_lag_ms, net, setup, tcp);
        let tier = gap_tier(cc, net, tcp, unlagged_setup, samples, pairs);
        let found = relay_leg(
            cc,
            Some(app),
            Some(tcp),
            setup,
            samples,
            pairs,
            false,
            false,
            "-",
        );
        let leg_tier = tier.as_ref().filter(|t| !t.stall);
        assert_eq!(found.as_ref().map(|f| f.0), leg_tier.map(|t| t.points));
        if let (Some((_, reason, leg)), Some(t)) = (&found, leg_tier) {
            assert!(reason.ends_with(&format!("({})", t.kind)), "{reason}");
            assert_eq!(leg.leg, relay_leg_class(t.gap_ms));
        }
        if let Some(t) = tier.as_ref().filter(|t| t.stall) {
            assert_eq!(
                app_rtt_penalty(cc, Some(app), Some(tcp), true, setup, samples, pairs),
                (t.points, t.kind)
            );
        }
        tier.map_or((0, ""), |t| (t.points, t.kind))
    }

    #[test]
    fn app_rtt_terminating_proxy_gap_is_strong() {
        // TCP handshake terminated near the server (2 ms) but the WS round-trip to
        // the real client is 150 ms — the classic TCP-terminating proxy.
        assert_eq!(
            gap(Some("AU"), 150.0, 2.0, None, 6, NO_PINGS),
            (35, "TCP-terminating proxy")
        );
        // The gap is the hidden leg's finding, not the app-RTT rule's.
        assert_eq!(
            app_rtt_penalty(Some("AU"), Some(150.0), Some(2.0), true, None, 6, NO_PINGS),
            (0, "")
        );
    }

    #[test]
    fn app_rtt_moderate_gap_is_softer() {
        // gap 170 ms, ratio ~6.7× — over the softer threshold, under the strong one.
        assert_eq!(
            gap(Some("DE"), 200.0, 30.0, None, 6, NO_PINGS),
            (25, "proxy relay near server")
        );
    }

    #[test]
    fn app_rtt_direct_client_is_clean() {
        // A far direct client: app RTT barely above the handshake RTT.
        assert_eq!(gap(Some("AU"), 145.0, 140.0, None, 6, NO_PINGS), (0, ""));
        assert_eq!(
            app_rtt_penalty(
                Some("AU"),
                Some(145.0),
                Some(140.0),
                true,
                None,
                6,
                NO_PINGS
            ),
            (0, "")
        );
        // A near direct client: ratio is high but the absolute gap is tiny, so
        // the absolute-gap floor keeps it clean.
        assert_eq!(gap(Some("IN"), 8.0, 2.0, None, 6, NO_PINGS), (0, ""));
        assert_eq!(
            app_rtt_penalty(Some("IN"), Some(8.0), Some(2.0), true, None, 6, NO_PINGS),
            (0, "")
        );
    }

    #[test]
    fn app_rtt_moderate_tier_fires_on_a_vpn() {
        // A VPN: passive TCP handshake 138 ms but WS app RTT 283.5 ms — ratio
        // 2.05×, under the 3× tier. DE ceiling 170 ⇒ app floor max(210, 240) =
        // 240; 283.5 clears it.
        assert_eq!(
            gap(Some("DE"), 283.5, 138.0, None, 6, NO_PINGS),
            (15, "relay/tunnel detour")
        );
        // Past Germany's app allowance too: the app-geo tier fires as well.
        let (d, r) = app_rtt_penalty(
            Some("DE"),
            Some(283.5),
            Some(138.0),
            true,
            None,
            6,
            NO_PINGS,
        );
        assert_eq!(d, HIGH_GEO_RTT_PENALTY);
        assert!(r.contains("allowed geo range"));
    }

    #[test]
    fn app_rtt_moderate_tier_clean_when_app_below_tcp() {
        // Without a VPN: app RTT at/below the handshake RTT.
        assert_eq!(gap(Some("US"), 190.0, 210.0, None, 6, NO_PINGS), (0, ""));
        assert_eq!(
            app_rtt_penalty(
                Some("US"),
                Some(190.0),
                Some(210.0),
                true,
                None,
                6,
                NO_PINGS
            ),
            (0, "")
        );
    }

    #[test]
    fn app_rtt_moderate_tier_needs_five_samples() {
        // The same VPN but only 3 clustered samples — too weak a denoiser for
        // the moderate discriminator, so it must NOT fire (fail-open).
        assert_eq!(gap(Some("DE"), 283.5, 138.0, None, 3, NO_PINGS), (0, ""));
        assert_eq!(
            app_rtt_penalty(
                Some("DE"),
                Some(283.5),
                Some(138.0),
                true,
                None,
                3,
                NO_PINGS
            ),
            (0, "")
        );
    }

    #[test]
    fn app_rtt_moderate_tier_rejects_far_country_bufferbloat() {
        // A direct US client (band ceiling 310) on a loaded link: gap 115 (<
        // 125) AND app 300 below the US app floor 350 — clean two ways.
        assert_eq!(gap(Some("US"), 300.0, 185.0, None, 6, NO_PINGS), (0, ""));
        assert_eq!(
            app_rtt_penalty(
                Some("US"),
                Some(300.0),
                Some(185.0),
                true,
                None,
                6,
                NO_PINGS
            ),
            (0, "")
        );
    }

    #[test]
    fn app_rtt_moderate_tier_rejects_small_gap() {
        // The relay-gap tier stays below 125 ms, but APP 240 exceeds Germany's
        // independent 210 ms APP allowance and must still be retained.
        assert_eq!(gap(Some("DE"), 240.0, 130.0, None, 6, NO_PINGS), (0, ""));
        let (d, r) = app_rtt_penalty(
            Some("DE"),
            Some(240.0),
            Some(130.0),
            true,
            None,
            6,
            NO_PINGS,
        );
        assert_eq!(d, HIGH_GEO_RTT_PENALTY);
        assert!(r.contains("allowed geo range"));
    }

    #[test]
    fn app_rtt_setup_contradiction_dampens_strong_tier() {
        // Huge L4/L7 gap (would be tier-1 35) but the connection-SETUP RTT sits on
        // top of the passive TCP RTT — the detour appeared only after warm-up, a
        // client-side stall, not a relay. Dampen to 25 + a hedged reason,
        // kept by `app_rtt_penalty` as `network.app_rtt`: no hidden leg.
        assert_eq!(
            gap(Some("US"), 300.0, 30.0, Some(33.0), 6, NO_PINGS),
            (
                25,
                "WebSocket app-RTT far exceeds TCP handshake RTT (setup RTT uncorroborated)"
            )
        );
        // And the near-server tier to 15.
        assert_eq!(
            gap(Some("DE"), 200.0, 30.0, Some(33.0), 6, NO_PINGS),
            (
                15,
                "WebSocket app-RTT exceeds TCP handshake RTT (setup RTT uncorroborated)"
            )
        );
        for (cc, app) in [("US", 300.0), ("DE", 200.0)] {
            let leg = |beside_geo| {
                relay_leg(
                    Some(cc),
                    Some(app),
                    Some(30.0),
                    Some(33.0),
                    6,
                    NO_PINGS,
                    beside_geo,
                    true,
                    "relay",
                )
            };
            assert!(leg(false).is_none() && leg(true).is_none(), "{cc}");
            // The h3 per-IP baseline judges only the moderate tier.
            assert_eq!(
                app_rtt_penalty(
                    Some(cc),
                    Some(app),
                    Some(30.0),
                    false,
                    Some(33.0),
                    6,
                    NO_PINGS
                ),
                (0, "")
            );
        }
    }

    #[test]
    fn app_rtt_setup_contradiction_suppresses_moderate_tier() {
        // The same VPN, but setup RTT ≈ TCP RTT ⇒ the moderate tier is fully
        // suppressed (no relay in the path from the very first frame).
        assert_eq!(
            gap(Some("DE"), 283.5, 138.0, Some(150.0), 6, NO_PINGS),
            (0, "")
        );
        assert_eq!(
            app_rtt_penalty(
                Some("DE"),
                Some(283.5),
                Some(138.0),
                true,
                Some(150.0),
                6,
                NO_PINGS
            ),
            (0, "")
        );
    }

    #[test]
    fn app_rtt_setup_agreement_overrides_high_band_ceiling() {
        // A VPN exit that geolocates to a HIGH-band country (RU: band 95–275 ⇒
        // app floor 315). app 283.9 is under that floor, so the app RTT alone
        // would stay clean — but the SETUP RTT (286.6) independently confirms
        // the tcp→app spread (a second app-layer sample from the first frame),
        // so the tier fires.
        assert_eq!(
            gap(Some("RU"), 283.9, 137.0, Some(286.6), 6, NO_PINGS),
            (15, "relay/tunnel detour")
        );
        // Inside Russia's app allowance: nothing for the app-RTT rule.
        assert_eq!(
            app_rtt_penalty(
                Some("RU"),
                Some(283.9),
                Some(137.0),
                true,
                Some(286.6),
                6,
                NO_PINGS
            ),
            (0, "")
        );
    }

    #[test]
    fn app_rtt_high_band_without_setup_stays_conservative() {
        // Same high-band country and app RTT but NO setup sample to corroborate:
        // the country-ceiling guard still applies, so a lone in-band app RTT is not
        // flagged (preserves the far-country false-positive protection).
        assert_eq!(gap(Some("RU"), 283.9, 137.0, None, 6, NO_PINGS), (0, ""));
    }

    #[test]
    fn setup_tells_a_far_direct_client_from_a_relay_hop() {
        // (tcp, app, setup) of direct paths with TCP_NODELAY on the server's
        // sockets: the setup reads on the TCP RTT. With the app RTT on it too
        // there is no excess to explain; a renderer stall that lifts it 70 ms
        // after the first frame leaves the setup on the TCP RTT, the stall's
        // shape.
        for (tcp, app, setup) in [
            (30.2, 30.8, 32.7),
            (150.2, 151.2, 155.3),
            (300.2, 300.9, 302.0),
            (500.2, 501.0, 502.4),
        ] {
            assert!(!setup_agrees(app, tcp, Some(setup)), "{tcp}");
            assert!(setup_contradicts_tcp(app + 70.0, tcp, Some(setup)), "{tcp}");
            assert!(!setup_agrees(app + 70.0, tcp, Some(setup)), "{tcp}");
        }
        // The same 150 ms path under Nagle: the 101 waits for the tickets' ACK,
        // Linux's delayed one, and the setup agrees with a detour.
        assert!(setup_agrees(150.9, 150.2, Some(344.9)));
        // There a far direct client without pings whose renderer lifts its app
        // RTT past the moderate bars, inside the US app floor (350), reads as a
        // detour; with its setup on the TCP RTT it reads as the stall it is.
        assert_eq!(
            gap(Some("US"), 345.0, 190.0, Some(420.0), 6, NO_PINGS),
            (15, "relay/tunnel detour")
        );
        assert_eq!(
            gap(Some("US"), 345.0, 190.0, Some(191.0), 6, NO_PINGS),
            (0, "")
        );
        // A SOCKS relay 150 ms from the client and 150 ms from the server: the
        // setup carries the leg as the app RTT does, and corroborates it there.
        let (tcp, app, setup) = (150.2, 301.4, 304.5);
        assert!(setup_agrees(app, tcp, Some(setup)));
        assert!(!setup_contradicts_tcp(app, tcp, Some(setup)));
        assert_eq!(
            gap(Some("US"), app, tcp, Some(setup), 6, NO_PINGS),
            (15, "relay/tunnel detour")
        );
    }

    /// With TCP_NODELAY a relay's setup reads its app RTT, so one whose leg is
    /// small next to the server's sits inside the contradiction window, but on
    /// the app RTT: the excess was there at the first frame, no stall.
    #[test]
    fn a_small_relay_leg_keeps_the_app_geo_tier() {
        const APP_GEO: &str = "WebSocket app-RTT above allowed geo range (tunnel/detour likely)";
        let penalty = |cc, app, tcp, setup| {
            app_rtt_penalty(Some(cc), Some(app), Some(tcp), true, setup, 6, NO_PINGS)
        };
        let extreme = |cc, app, tcp, setup| {
            app_geo_extreme(Some(cc), Some(app), Some(tcp), setup, 6, 0.0, 0.0)
        };
        // US (180-310 ms, app allowance 350, 368.4 at the RTT's margin): the
        // server's leg 290 ms, the client's 85. The window reaches 1.25 x 290 +
        // 15 = 377.5 ms.
        let (tcp, app) = (290.0, 375.0);
        let relay = Some(377.0);
        assert!(!setup_contradicts_tcp(app, tcp, relay));
        assert_eq!(
            penalty("US", app, tcp, relay),
            (HIGH_GEO_RTT_PENALTY, APP_GEO)
        );
        assert!(extreme("US", app, tcp, relay));
        // Under Nagle it reads the app RTT plus the server's leg: the same
        // outcome.
        assert_eq!(
            penalty("US", app, tcp, Some(650.0)),
            (HIGH_GEO_RTT_PENALTY, APP_GEO)
        );
        assert!(extreme("US", app, tcp, Some(650.0)));
        // A direct client on that path whose renderer stalls 85 ms after the
        // first frame: the setup sits on the TCP RTT and nothing scores.
        let direct = Some(292.0);
        assert!(setup_contradicts_tcp(app, tcp, direct));
        assert_eq!(penalty("US", app, tcp, direct), (0, ""));
        assert!(!extreme("US", app, tcp, direct));
        // The midpoint decides: a ready frame late by less than half the
        // excess still reads as the stall.
        assert!(setup_contradicts_tcp(app, tcp, Some(332.0)));
        assert!(!setup_contradicts_tcp(app, tcp, Some(334.0)));
        // DE (100-170 ms, allowance 210, 221.1 at the margin): the server's leg
        // 170, the client's 52.
        assert_eq!(
            penalty("DE", 222.0, 170.0, Some(224.0)),
            (HIGH_GEO_RTT_PENALTY, APP_GEO)
        );
        assert!(extreme("DE", 222.0, 170.0, Some(224.0)));
        assert_eq!(penalty("DE", 222.0, 170.0, Some(171.5)), (0, ""));
        assert!(!extreme("DE", 222.0, 170.0, Some(171.5)));
        // A full tunnel reads all three alike: no excess, nothing contradicted.
        assert!(!setup_contradicts_tcp(401.0, 400.0, Some(402.0)));
        assert!(extreme("US", 401.0, 400.0, Some(402.0)));
    }

    #[test]
    fn app_rtt_busy_event_loop_on_fast_client_is_clean() {
        // A genuinely fast local client (2 ms handshake) whose app RTT is inflated
        // to ~90 ms by a busy/slow event loop: huge ratio but the gap is under the
        // 120 ms floor, so no false positive.
        assert_eq!(gap(Some("IN"), 90.0, 2.0, None, 6, NO_PINGS), (0, ""));
        assert_eq!(
            app_rtt_penalty(Some("IN"), Some(90.0), Some(2.0), true, None, 6, NO_PINGS),
            (0, "")
        );
    }

    #[test]
    fn app_rtt_geo_floor_fallback_only_without_tcp() {
        // No passive handshake sample: fall back to the geo floor on the app RTT.
        let (d, _) = app_rtt_penalty(Some("AU"), Some(2.0), None, true, None, 6, NO_PINGS);
        assert_eq!(d, 25);
        // In-band app RTT with no handshake sample stays clean.
        assert_eq!(
            app_rtt_penalty(Some("DE"), Some(140.0), None, true, None, 6, NO_PINGS),
            (0, "")
        );
        // Nor is there a hidden leg without a handshake to compare with.
        assert!(
            relay_leg(
                Some("AU"),
                Some(150.0),
                None,
                None,
                6,
                NO_PINGS,
                false,
                false,
                "-"
            )
            .is_none()
        );
    }

    #[test]
    fn app_rtt_no_double_count_when_tcp_present() {
        // Both legs terminate near the server (proxy). The passive geo penalty
        // already scores the below-floor handshake RTT, so the app-RTT rule must
        // NOT add a second penalty for the same geo-floor violation.
        assert_eq!(
            app_rtt_penalty(Some("AU"), Some(2.0), Some(1.5), true, None, 6, NO_PINGS),
            (0, "")
        );
        assert_eq!(gap(Some("AU"), 2.0, 1.5, None, 6, NO_PINGS), (0, ""));
    }

    #[test]
    fn app_rtt_absent_measurement_is_fail_open() {
        assert_eq!(
            app_rtt_penalty(Some("AU"), None, Some(2.0), true, None, 6, NO_PINGS),
            (0, "")
        );
        assert_eq!(
            app_rtt_penalty(None, None, None, true, None, 6, NO_PINGS),
            (0, "")
        );
        assert!(
            relay_leg(
                Some("AU"),
                None,
                Some(2.0),
                None,
                6,
                NO_PINGS,
                false,
                false,
                "-"
            )
            .is_none()
        );
        // A sub-millisecond baseline can produce any ratio: no tier.
        assert_eq!(gap(None, 150.0, 0.5, None, 6, NO_PINGS), (0, ""));
    }

    #[test]
    fn relay_leg_class_bounds() {
        for (gap_ms, class) in [
            (120.1, "120-250"),
            (249.9, "120-250"),
            (250.0, "250-500"),
            (499.9, "250-500"),
            (500.0, "500+"),
        ] {
            assert_eq!(relay_leg_class(gap_ms), class, "{gap_ms}");
        }
    }

    #[test]
    fn tls_relay_class_bounds() {
        use crate::p0f_fp::RelayTiming;
        let t = |gap: u32, hidden: Option<u32>, stamped| RelayTiming {
            captured_at: 0,
            hello_gap_us: Some(gap),
            hidden_us: hidden,
            stamped,
        };
        let near = 2_000;
        for (gap, hidden, class) in [
            (near, near, "near"),
            (49_999, 49_999, "near"),
            (50_000, 50_000, "relay"),
            (99_999, 50_000, "relay"),
            (100_000, 100_000, "relay_far"),
            // One view alone, as a roaming phone's hello or a busy
            // phone's reply can reach it.
            (160_000, near, "gap_only"),
            (49_999, 100_000, "tls_only"),
            (near, 72_000, "tls_only"),
            (100_000, 49_999, "gap_only"),
        ] {
            assert_eq!(relay_class(Some(&t(gap, Some(hidden), true))), class);
            let nots = relay_class(Some(&t(gap, Some(hidden), false)));
            assert_eq!(nots, format!("nots_{class}"));
            assert!(RELAY_CLASSES.contains(&class) && RELAY_CLASSES.contains(&nots));
        }
        assert_eq!(relay_class(Some(&t(300_000, None, true))), "pend");
        assert_eq!(relay_class(Some(&t(300_000, None, false))), "pend");
        let no_hello = RelayTiming {
            hello_gap_us: None,
            ..t(0, Some(300_000), true)
        };
        assert_eq!(relay_class(Some(&no_hello)), "-");
        assert_eq!(relay_class(None), "-");
        assert!(RELAY_CLASSES.contains(&"pend") && !RELAY_CLASSES.contains(&"-"));
    }

    /// An HTTP proxy in Germany: TCP 160 ms, net app 277-283 ms, a hidden leg
    /// of 117-119 ms paired, under the tiers' 120 ms.
    #[test]
    fn relay_leg_floor_misses_a_118_ms_leg() {
        for app in [277.0, 283.0] {
            for pairs in [NO_PINGS, paired(118.0, 1.73)] {
                for setup in [None, Some(480.0)] {
                    assert!(
                        relay_leg(
                            Some("DE"),
                            Some(app),
                            Some(160.0),
                            setup,
                            18,
                            pairs,
                            false,
                            false,
                            "relay"
                        )
                        .is_none(),
                        "{app} {setup:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn relay_leg_beside_geo_needs_the_stack_bound() {
        let leg_of = |beside_geo, stack_bound, class| {
            relay_leg(
                Some("DE"),
                Some(200.0),
                Some(30.0),
                None,
                6,
                NO_PINGS,
                beside_geo,
                stack_bound,
                class,
            )
        };
        let leg = |beside_geo, stack_bound| leg_of(beside_geo, stack_bound, "relay");
        assert!(leg(true, false).is_none());
        let (points, _, found) = leg(true, true).expect("bounded by the pings");
        assert_eq!(
            (points, found),
            (
                25,
                RelayLeg {
                    leg: "120-250",
                    ping: true
                }
            )
        );
        // Without a geo finding, the gap tier with or without pongs.
        assert_eq!(leg(false, false).map(|l| l.0), Some(25));
        // Pongs that trail the replies cap nothing: the compared app RTT is the
        // raw JS time, so no leg beside geo; without geo, the gap tier.
        assert!(leg_of(true, true, "late").is_none());
        assert_eq!(leg_of(false, true, "late").map(|l| l.0), Some(25));
    }

    #[test]
    fn relay_leg_ping_is_reported_not_scored() {
        let leg = |class| {
            relay_leg(
                Some("DE"),
                Some(330.0),
                Some(30.0),
                None,
                18,
                net(320.0),
                false,
                true,
                class,
            )
            .expect("a terminating-proxy gap")
        };
        let (points, reason, found) = leg("relay");
        assert_eq!(points, 35);
        assert_eq!(
            reason,
            "Hidden network leg: the WebSocket round trip exceeds the TCP handshake by 250-500 ms (TCP-terminating proxy; the browser's own WebSocket pings show it too)"
        );
        assert_eq!(
            found,
            RelayLeg {
                leg: "250-500",
                ping: true
            }
        );
        assert_eq!(leg("relay_far"), (points, reason, found));
        for class in ["nopong", "lag", "late", "nobase", "near", "-", ""] {
            let (p, reason, found) = leg(class);
            assert_eq!(p, points, "{class}");
            assert!(!found.ping, "{class}");
            assert!(
                reason.ends_with("(TCP-terminating proxy)"),
                "{class}: {reason}"
            );
        }
    }

    // ---- HTTP/3 (untrusted per-IP baseline) ----

    #[test]
    fn app_rtt_h3_fires_on_a_vpn() {
        // A VPN over H3: exit in Austria (135 ± 25), per-IP page-load TCP RTT
        // 137 ms, WS app RTT 284 ms (ratio 2.07×), setup RTT 286.6 ms
        // independently confirming the spread. tcp_trusted=false (QUIC has no
        // TCP handshake of its own). APP exceeds Austria's independent
        // allowance.
        let (d, r) = app_rtt_penalty(
            Some("AT"),
            Some(284.0),
            Some(137.0),
            false,
            Some(286.6),
            6,
            NO_PINGS,
        );
        assert_eq!(d, HIGH_GEO_RTT_PENALTY);
        assert!(r.contains("allowed geo range"));
    }

    #[test]
    fn app_rtt_h3_fires_via_app_floor_without_setup() {
        // The same VPN without a usable setup sample: APP still clears the
        // country's allowance, so it remains a high RTT signal.
        let (d, _) = app_rtt_penalty(
            Some("AT"),
            Some(284.0),
            Some(137.0),
            false,
            None,
            6,
            NO_PINGS,
        );
        assert_eq!(d, HIGH_GEO_RTT_PENALTY);
    }

    #[test]
    fn app_rtt_h3_high_app_survives_local_neighbour_baseline() {
        // A shared-exit LAN neighbour contributes a sub-floor 5 ms baseline
        // while this browser is genuinely far (setup 286 ⇒ setup_agrees). An
        // untrusted H3 baseline cannot prove an L4/L7 gap, but the
        // independently measured APP RTT exceeds Austria's allowance and setup
        // corroborates it.
        assert_eq!(
            app_rtt_penalty(
                Some("AT"),
                Some(284.0),
                Some(5.0),
                false,
                Some(286.0),
                6,
                NO_PINGS
            )
            .0,
            HIGH_GEO_RTT_PENALTY
        );
    }

    #[test]
    fn app_rtt_h3_high_geo_is_independent_of_untrusted_tcp() {
        // A huge L7/L4 ratio (300 / 32 ≈ 9.4×) that would trip the strong tier (35)
        // on a trusted baseline. The untrusted baseline still cannot assert the
        // 35-point terminating-proxy tier, but APP geo excess independently earns 30.
        let (d, _) = app_rtt_penalty(
            Some("AT"),
            Some(300.0),
            Some(32.0),
            false,
            None,
            6,
            NO_PINGS,
        );
        assert_eq!(d, HIGH_GEO_RTT_PENALTY);
    }

    #[test]
    fn app_rtt_h3_direct_client_is_clean() {
        // A direct in-country H3 client: per-IP TCP 137 ms, app 150 ms (ratio
        // 1.1×), gap 13 ms — well under every floor, so nothing fires.
        assert_eq!(
            app_rtt_penalty(
                Some("AT"),
                Some(150.0),
                Some(137.0),
                false,
                Some(145.0),
                6,
                NO_PINGS
            ),
            (0, "")
        );
    }

    // ---- Mumbai's bands accept direct routes ----

    #[test]
    fn greece_accepts_direct_routes_and_flags_near_exits() {
        // A direct Athens connection reads ~156 ms to Mumbai; the floor is 145.
        assert_eq!(rtt_penalty("GR", 156.0), (0, ""));
        assert!(!rtt_below_floor("GR", 156.0));
        // A proxy exit near the server (20 ms) is too fast.
        assert!(rtt_penalty("GR", 20.0).0 >= 25);
    }

    #[test]
    fn floors_accept_direct_routes_near_them() {
        // Direct routes near their country's floor.
        assert_eq!(rtt_penalty("CH", 125.0), (0, "")); // Zurich 124-125 ms
        assert_eq!(rtt_penalty("PK", 135.0), (0, "")); // Karachi ~136 ms
        assert_eq!(rtt_penalty("MA", 121.0), (0, "")); // Fez ~122 ms
        // Each floor catches an impossibly-fast proxy exit near the server.
        assert!(rtt_penalty("CH", 10.0).0 >= 25);
        assert!(rtt_penalty("PK", 10.0).0 >= 25);
        assert!(rtt_penalty("MA", 10.0).0 >= 25);
    }

    // ---- Full-tunnel VPN caught by the too-high-for-geo tier ----

    #[test]
    fn full_tunnel_vpn_flagged_by_high_rtt() {
        // A phone in Japan behind a VPN exit in Romania (155 ± 35): the passive
        // TCP RTT is 404 ms, ~2× Romania's ceiling of 190. A full tunnel keeps
        // L4 and L7 RTTs equal, so the app-gap check sees nothing; the
        // geo-ceiling tier catches it.
        let (d, r) = rtt_penalty("RO", 404.0);
        assert_eq!(d, HIGH_GEO_RTT_PENALTY);
        assert!(r.contains("tunnel/detour"));
        assert!(rtt_above_ceiling("RO", 414.0));
        // 190 / 0.95 = 200 ms with the measurement's margin.
        assert_eq!(rtt_penalty("RO", 199.9), (0, ""));
        assert_eq!(rtt_penalty("RO", 200.5).0, HIGH_GEO_RTT_PENALTY);
    }

    #[test]
    fn high_rtt_tier_catches_near_server_detour() {
        // India is 20 ± 25 ms: a sustained TCP RTT of 180 ms to Mumbai is far
        // above it.
        assert!(rtt_above_ceiling("IN", 180.0));
        assert_eq!(rtt_penalty("IN", 180.0).0, HIGH_GEO_RTT_PENALTY);
    }

    #[test]
    fn app_rtt_above_ceiling_only_without_tcp() {
        // No passive handshake (H3 / SYN missed): the app RTT itself is checked
        // against the geo ceiling, so a full-tunnel VPN over QUIC is caught
        // too.
        let (d, r) = app_rtt_penalty(Some("RO"), Some(404.0), None, true, None, 6, NO_PINGS);
        assert_eq!(d, HIGH_GEO_RTT_PENALTY);
        assert!(r.contains("above allowed geo range"));
        // With a passive TCP RTT present, the too-high case is the passive penalty's
        // job, so the app-RTT rule must not double-count it.
        assert_eq!(
            app_rtt_penalty(
                Some("RO"),
                Some(404.0),
                Some(404.0),
                true,
                None,
                6,
                NO_PINGS
            ),
            (0, "")
        );
    }

    // ---- Mumbai's bands accept the probes' extremes ----

    #[test]
    fn floors_accept_the_fastest_probes() {
        // (cc, fastest average RTT of a probe to Mumbai). Each must be in band:
        // no proxy finding on a direct connection.
        let real_mins = [
            ("NG", 210.0),
            ("PT", 127.0),
            ("CL", 297.0),
            ("GH", 221.0),
            ("ZA", 136.0),
            ("KE", 124.0),
            ("KR", 127.0),
            ("ID", 52.0),
            ("CH", 112.0),
            ("BG", 147.0),
            ("IR", 187.0),
            ("CA", 189.0),
            ("HU", 129.0),
            ("SK", 125.0),
            ("RO", 138.0),
            ("HK", 84.0),
            ("AR", 328.0),
        ];
        for (cc, rtt) in real_mins {
            assert_eq!(
                rtt_penalty(cc, rtt),
                (0, ""),
                "{cc} @ {rtt}ms should be clean"
            );
        }
        // ...and every one catches an impossibly-fast proxy exit near the
        // server.
        for (cc, _) in real_mins {
            assert!(
                rtt_penalty(cc, 5.0).0 >= 25,
                "{cc} must still flag a 5ms proxy"
            );
        }
    }

    #[test]
    fn ceilings_accept_slow_direct_routes() {
        // (cc, slowest legitimate avg RTT observed). A genuine slow route must not
        // trip the too-high tunnel/detour tier.
        let real_max = [
            ("KZ", 210.0),
            ("TW", 256.0),
            ("CN", 346.0),
            ("RU", 271.0),
            ("AR", 378.0),
            ("BR", 365.0),
        ];
        for (cc, rtt) in real_max {
            assert!(
                !rtt_above_ceiling(cc, rtt),
                "{cc} @ {rtt}ms is a real route, not a tunnel"
            );
            assert_eq!(
                rtt_penalty(cc, rtt),
                (0, ""),
                "{cc} @ {rtt}ms should be clean"
            );
        }
    }

    /// ISO-3166 alpha-2 plus XK, which GeoIP providers commonly return for Kosovo.
    const EVERY_COUNTRY: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW XK";

    #[test]
    fn every_iso_country_has_a_profile() {
        for at in [
            ServerLocation::Mumbai,
            ServerLocation::KualaLumpur,
            ServerLocation::Frankfurt,
        ] {
            let missing: Vec<_> = EVERY_COUNTRY
                .split_ascii_whitespace()
                .filter(|cc| expected_profile_at(at, cc).is_none())
                .collect();
            assert!(
                missing.is_empty(),
                "missing RTT profiles at {at:?}: {missing:?}"
            );
        }
    }

    #[test]
    fn sparse_country_uses_wider_nearest_anchor_profile() {
        let france = expected_profile("FR").unwrap();
        let monaco = expected_profile("MC").unwrap();
        assert!(!france.estimated);
        assert!(monaco.estimated);
        assert_eq!(monaco.mean_ms, france.mean_ms);
        assert!(monaco.gap_ms > france.gap_ms);
    }

    #[test]
    fn mean_plus_gap_is_the_exact_tcp_high_boundary() {
        // Read at the measurement's least: mean + gap is the ceiling the
        // RTT less its margin must clear.
        let de = expected_profile("DE").unwrap();
        let upper = f64::from(de.mean_ms + de.gap_ms);
        let edge = upper / (1.0 - RTT_MARGIN);
        assert!(!rtt_above_ceiling("DE", upper + 0.1));
        assert!(!rtt_above_ceiling("DE", edge - 0.1));
        assert!(rtt_above_ceiling("DE", edge + 0.1));
        assert!((rtt_at_least(edge) - upper).abs() < 1e-9);
        assert!((rtt_at_most(100.0) - 105.0).abs() < 1e-9);
    }

    #[test]
    fn app_high_needs_reliable_cluster_and_respects_processing_allowance() {
        // Germany TCP upper=170; APP upper=max(170+40,120)=210, which the
        // app RTT less its margin must clear: 221.1 ms.
        assert_eq!(
            app_rtt_penalty(
                Some("DE"),
                Some(221.0),
                Some(140.0),
                true,
                None,
                6,
                NO_PINGS
            ),
            (0, "")
        );
        assert_eq!(
            app_rtt_penalty(
                Some("DE"),
                Some(222.0),
                Some(140.0),
                true,
                None,
                4,
                NO_PINGS
            ),
            (0, "")
        );
        assert_eq!(
            app_rtt_penalty(
                Some("DE"),
                Some(222.0),
                Some(140.0),
                true,
                None,
                5,
                NO_PINGS
            )
            .0,
            HIGH_GEO_RTT_PENALTY
        );
    }

    #[test]
    fn no_pings_is_the_default() {
        let d = WsPairs::default();
        assert_eq!(
            (d.net_app_ms, d.gap_ms, d.ratio, d.lag_ms, d.setup_lag_ms),
            (
                NO_PINGS.net_app_ms,
                NO_PINGS.gap_ms,
                NO_PINGS.ratio,
                NO_PINGS.lag_ms,
                NO_PINGS.setup_lag_ms
            )
        );
    }

    fn net(net_app_ms: f64) -> WsPairs {
        WsPairs {
            net_app_ms: Some(net_app_ms),
            ..WsPairs::default()
        }
    }

    fn paired(gap_ms: f64, ratio: f64) -> WsPairs {
        WsPairs {
            gap_ms: Some(gap_ms),
            ratio: Some(ratio),
            ..WsPairs::default()
        }
    }

    /// A phone near the server with a slow renderer: JS 143.6 ms over a
    /// 9.8 ms handshake, its pings 10.5 ms. The JS time above the ping is
    /// spent in the browser.
    #[test]
    fn net_app_rtt_silences_a_slow_renderer() {
        let slow = |pairs| gap(Some("IN"), 143.6, 9.8, None, 6, pairs);
        assert_eq!(slow(NO_PINGS), (35, "TCP-terminating proxy"));
        assert_eq!(slow(net(20.5)), (0, ""));
        // Never above the JS RTT itself.
        assert_eq!(slow(net(400.0)), slow(NO_PINGS));
        // Nor past India's app allowance once capped.
        let app = |pairs| app_rtt_penalty(Some("IN"), Some(143.6), Some(9.8), true, None, 6, pairs);
        assert_eq!(app(NO_PINGS).0, HIGH_GEO_RTT_PENALTY);
        assert_eq!(app(net(20.5)), (0, ""));

        // The app-geo tier: DE allows 210 ms of app RTT. A 140 ms handshake
        // keeps the gap tiers out of it.
        let geo = |tcp, pairs| app_rtt_penalty(Some("DE"), Some(300.0), tcp, true, None, 6, pairs);
        assert_eq!(geo(Some(140.0), NO_PINGS).0, HIGH_GEO_RTT_PENALTY);
        assert_eq!(geo(Some(140.0), net(150.0)), (0, ""));
        assert_eq!(geo(None, NO_PINGS).0, HIGH_GEO_RTT_PENALTY);
        assert_eq!(geo(None, net(150.0)), (0, ""));
        // The extreme the timezone bonus reads takes the net app RTT too.
        assert!(app_geo_extreme(
            Some("DE"),
            Some(300.0),
            Some(30.0),
            None,
            6,
            0.0,
            0.0
        ));
        assert!(!app_geo_extreme(
            Some("DE"),
            Some(42.0),
            Some(30.0),
            None,
            6,
            0.0,
            0.0
        ));
    }

    #[test]
    fn paired_gap_decides_the_gap_tiers() {
        // A queue that built after the first two handshakes (51/50/241 ms):
        // the median app RTT is 362 ms, but each connection against its own
        // handshake gaps 1 ms at least.
        let queue = |pairs| gap(None, 362.0, 51.0, None, 6, pairs);
        assert_eq!(queue(NO_PINGS).0, 25);
        assert_eq!(queue(paired(1.0, 1.02)), (0, ""));
        // Handshakes 10/10/200 ms beside a 180 ms app RTT: the agreeing pair.
        let relay = |pairs| gap(None, 180.0, 10.0, None, 6, pairs);
        assert_eq!(relay(NO_PINGS).0, 35);
        assert_eq!(relay(paired(170.0, 18.0)).0, 35);
        // Pairing never raises: min'd with the medians' gap and ratio.
        assert_eq!(relay(paired(400.0, 40.0)), relay(NO_PINGS));
        // A paired ratio alone brings a tier down.
        assert_eq!(relay(paired(170.0, 5.0)).0, 25);
    }

    #[test]
    fn untrusted_branch_ignores_paired_values_but_takes_the_net_app() {
        // The h3 per-IP baseline (the moderate tier of the VPN above): no
        // pairing over it.
        let vpn =
            |pairs| app_rtt_penalty(None, Some(284.0), Some(137.0), false, Some(286.6), 6, pairs);
        assert_eq!(vpn(NO_PINGS).0, 15);
        assert_eq!(vpn(paired(1.0, 1.01)), vpn(NO_PINGS));
        // The app-geo tier over an untrusted baseline, silenced by a net app
        // RTT below DE's 210 ms allowance.
        let geo =
            |pairs| app_rtt_penalty(Some("DE"), Some(300.0), Some(30.0), false, None, 6, pairs);
        assert_eq!(geo(NO_PINGS).0, HIGH_GEO_RTT_PENALTY);
        assert_eq!(geo(paired(1.0, 1.01)), geo(NO_PINGS));
        assert_eq!(geo(net(42.0)), (0, ""));
    }

    #[test]
    fn below_floor_keeps_the_raw_app_rtt() {
        // DE: floor 100 ms (slack 10), app allowance 210 ms; no handshake.
        let no_tcp =
            |app, pairs| app_rtt_penalty(Some("DE"), Some(app), None, true, None, 6, pairs);
        assert_eq!(no_tcp(20.0, NO_PINGS).0, 25);
        // A net app RTT below the floor adds nothing over a raw one above it.
        assert_eq!(no_tcp(140.0, net(20.0)), (0, ""));
        // Above the allowance raw, below it net: nothing.
        assert_eq!(no_tcp(300.0, NO_PINGS).0, HIGH_GEO_RTT_PENALTY);
        assert_eq!(no_tcp(300.0, net(20.0)), (0, ""));
    }

    fn lag(lag_ms: f64) -> WsPairs {
        WsPairs {
            lag_ms,
            ..WsPairs::default()
        }
    }

    fn setup_lag(setup_lag_ms: f64) -> WsPairs {
        WsPairs {
            setup_lag_ms,
            ..WsPairs::default()
        }
    }

    #[test]
    fn a_late_setup_reads_only_the_setup_less_its_lag() {
        // A ready frame read late discounts the setup RTT, never the app RTT
        // its prompt replies measured: a relay 300 ms behind a 30 ms
        // handshake keeps its leg with a setup lag of 280 ms only while the
        // setup stands off the handshake; once the lag may explain all of it
        // the setup reads on the handshake, a stall's shape (25, no leg).
        let leg = |setup, pairs| {
            relay_leg(
                None,
                Some(300.0),
                Some(30.0),
                Some(setup),
                6,
                pairs,
                false,
                false,
                "-",
            )
            .map(|found| (found.0, found.2.leg))
        };
        assert_eq!(leg(300.0, setup_lag(200.0)), Some((35, "250-500")));
        assert_eq!(leg(300.0, setup_lag(280.0)), None);
        let stall =
            |pairs| app_rtt_penalty(None, Some(300.0), Some(30.0), true, Some(300.0), 6, pairs);
        assert_eq!(stall(setup_lag(280.0)).0, 25);
        // The app lag does not reach the setup: 100 ms of it leave a 300 ms
        // setup off the handshake, and the leg less it (a ratio under 8).
        assert_eq!(leg(300.0, lag(100.0)), Some((25, "120-250")));
        // The server's lag adds no corroboration either (`setup_agrees`): a 200
        // ms setup over a 100 ms handshake lifts a 230 ms app RTT, under the
        // 240 ms floor, to the moderate tier; with 30 ms of setup lag not.
        let moderate = |pairs| {
            relay_leg(
                None,
                Some(230.0),
                Some(100.0),
                Some(200.0),
                6,
                pairs,
                false,
                false,
                "-",
            )
            .map(|found| found.0)
        };
        assert_eq!(moderate(NO_PINGS), Some(15));
        assert_eq!(moderate(setup_lag(30.0)), None);
    }

    #[test]
    fn a_late_batch_reads_its_times_less_our_lag() {
        // Timed while the server's runtime fell behind: every tier that reads a
        // high app or setup RTT reads it less the lag, whatever the baseline. A
        // tier stays only while the rest still clears it.
        let proxy = |pairs| {
            relay_leg(
                Some("IN"),
                Some(143.6),
                Some(9.8),
                None,
                6,
                pairs,
                false,
                false,
                "-",
            )
            .map(|found| (found.0, found.2.leg))
        };
        // A 133.8 ms gap clears 120 by 13.8: lag of 10 ms leaves it, 30 ms
        // could make the margin.
        assert_eq!(proxy(NO_PINGS), Some((35, "120-250")));
        assert_eq!(proxy(lag(10.0)), Some((35, "120-250")));
        assert_eq!(proxy(lag(30.0)), None);
        // A relay ~330 ms behind a 3.7 ms handshake, its ready frame read late
        // by up to 65 ms. Lag alone could make the gap only past ~207 ms.
        let hidden = |pairs| {
            relay_leg(
                Some("IN"),
                Some(337.1),
                Some(3.7),
                Some(368.9),
                18,
                WsPairs {
                    net_app_ms: Some(330.5),
                    ..pairs
                },
                false,
                true,
                "relay_far",
            )
            .map(|found| (found.0, found.2.leg))
        };
        assert_eq!(hidden(NO_PINGS), Some((35, "250-500")));
        assert_eq!(hidden(lag(65.0)), Some((35, "250-500")));
        assert_eq!(hidden(lag(100.0)), Some((35, "120-250")));
        assert_eq!(hidden(lag(210.0)), None);
        // Lag alone: a client 10 ms away, every read held up ~140 ms.
        assert_eq!(
            relay_leg(
                Some("IN"),
                Some(150.0),
                Some(9.8),
                Some(150.0),
                18,
                lag(140.0),
                false,
                false,
                "-"
            ),
            None
        );

        // The setup the lag may explain all of reads on the handshake: a
        // stall's shape, so the downgrade stands (no 35 for a relay leg).
        let stall =
            |pairs| app_rtt_penalty(None, Some(300.0), Some(30.0), true, Some(30.0), 6, pairs);
        assert_eq!(stall(NO_PINGS).0, 25);
        assert_eq!(stall(lag(30.0)).0, 25);
        assert_eq!(stall(lag(200.0)), (0, ""));
        let leg = |setup, pairs| {
            relay_leg(
                None,
                Some(300.0),
                Some(30.0),
                Some(setup),
                6,
                pairs,
                false,
                false,
                "-",
            )
            .map(|found| found.0)
        };
        assert_eq!(leg(30.0, lag(30.0)), None);
        // A relay's setup reads its leg: 50 ms of lag leaves it a relay.
        assert_eq!(leg(300.0, NO_PINGS), Some(35));
        assert_eq!(leg(300.0, lag(50.0)), Some(35));
        assert_eq!(
            app_rtt_penalty(
                None,
                Some(300.0),
                Some(30.0),
                true,
                Some(300.0),
                6,
                lag(50.0)
            ),
            (0, "")
        );

        // The moderate tier over the h3 per-IP baseline: 147 ms over a
        // 137 ms handshake clears 125 by 22.
        let vpn =
            |pairs| app_rtt_penalty(None, Some(284.0), Some(137.0), false, Some(286.6), 6, pairs);
        assert_eq!(vpn(NO_PINGS).0, 15);
        assert_eq!(vpn(lag(15.0)).0, 15);
        assert_eq!(vpn(lag(30.0)), (0, ""));
        // The app-geo tier: DE allows 210 ms, 300 clears it by 90.
        for (tcp, trusted) in [(Some(140.0), true), (Some(30.0), false), (None, true)] {
            let geo =
                |pairs| app_rtt_penalty(Some("DE"), Some(300.0), tcp, trusted, None, 6, pairs);
            assert_eq!(geo(NO_PINGS).0, HIGH_GEO_RTT_PENALTY, "{tcp:?}");
            assert_eq!(geo(lag(60.0)).0, HIGH_GEO_RTT_PENALTY, "{tcp:?}");
            assert_eq!(geo(lag(100.0)), (0, ""), "{tcp:?}");
        }
        // The extreme the timezone bonus reads, likewise.
        let extreme =
            |lag_ms| app_geo_extreme(Some("DE"), Some(300.0), Some(30.0), None, 6, lag_ms, 0.0);
        assert!(extreme(60.0));
        assert!(!extreme(100.0));
        // And the h3 per-IP + setup rule's own path (NL ceiling 157 + 10),
        // each RTT less its own lag.
        let own = |lag_ms, setup_lag_ms| {
            fallback_tcp_setup_above_ceiling("NL", 214.0, 182.0, 180.0, 6, lag_ms, setup_lag_ms)
        };
        assert!(own(10.0, 0.0));
        assert!(!own(20.0, 0.0));
        assert!(own(0.0, 10.0));
        assert!(!own(0.0, 20.0));

        // Lag only adds: a raw app RTT below the floor still holds.
        let floor = |pairs| app_rtt_penalty(Some("DE"), Some(20.0), None, true, None, 6, pairs);
        assert_eq!(floor(lag(500.0)), floor(NO_PINGS));
        assert_eq!(floor(lag(500.0)).0, 25);
    }

    #[test]
    fn h3_fallback_requires_both_tcp_and_token_bound_setup_to_be_high() {
        let fallback = fallback_tcp_setup_above_ceiling;
        // Per country: the per-IP and app RTTs, and the setup under Nagle and
        // with TCP_NODELAY. Under Nagle the setup reads about 2x the app RTT +
        // 40 ms, with TCP_NODELAY one round trip of the client's own /ws path,
        // about the app RTT.
        for (cc, per_ip, app, nagle, nodelay) in [
            ("CZ", 140.0, 142.0, 325.0, 143.0),
            ("NL", 214.0, 154.0, 345.0, 156.0),
            ("AL", 238.0, 228.0, 506.0, 230.0),
        ] {
            // Their own paths sit under the ceiling + 10 ms (CZ 170, NL 157, AL
            // 225): only the untrusted per-IP RTT breaches, so nothing scores,
            // and Nagle's doubled setup does not carry it.
            assert!(!fallback(cc, per_ip, nodelay, app, 6, 0.0, 0.0), "{cc}");
            assert!(!fallback(cc, per_ip, nagle, app, 6, 0.0, 0.0), "{cc}");
        }
        // A full tunnel at 238 ms claiming AL: per-IP and own path both breach.
        assert!(fallback("AL", 238.0, 240.0, 238.5, 6, 0.0, 0.0));
        // Too few APP rounds cannot promote an untrusted per-IP fallback.
        assert!(!fallback("AL", 238.0, 240.0, 238.5, 4, 0.0, 0.0));
        // Nor a per-IP RTT in band.
        assert!(!fallback("AL", 220.0, 240.0, 238.5, 6, 0.0, 0.0));
        // An own path 180 ms against NL's 157 ceiling, under its 197 app
        // allowance (the app rungs' bar): the per-IP 214 is corroborated.
        assert!(fallback("NL", 214.0, 182.0, 180.0, 6, 0.0, 0.0));
        // The margin: the capped path must clear the ceiling by 10 ms.
        assert!(!fallback("NL", 214.0, 167.0, 167.0, 6, 0.0, 0.0));
        assert!(fallback("NL", 214.0, 167.5, 167.5, 6, 0.0, 0.0));
        // A direct NL client on a 150 ms path whose ready frame was sent 50
        // ms late on two of three connections (setup median 200): the app
        // RTT caps it, so a late ready frame is no slow path.
        assert!(!fallback("NL", 214.0, 200.0, 151.0, 6, 0.0, 0.0));
    }

    // ---- Bands keyed by the server's location ----

    #[test]
    fn server_location_reads_its_setting() {
        use ServerLocation::*;
        use std::env::VarError::NotPresent;
        for (setting, at) in [
            (Err(NotPresent), Some(Mumbai)),
            (Ok(""), Some(Mumbai)),
            (Ok("mumbai"), Some(Mumbai)),
            (Ok("kuala-lumpur"), Some(KualaLumpur)),
            (Ok(" Kuala-Lumpur\n"), Some(KualaLumpur)),
            (Ok("kuala_lumpur"), Some(KualaLumpur)),
            (Ok("Kuala Lumpur"), Some(KualaLumpur)),
            (Ok("kualalumpur"), Some(KualaLumpur)),
            (Ok("KL"), Some(KualaLumpur)),
            (Ok("frankfurt"), Some(Frankfurt)),
            (Ok(" Frankfurt\n"), Some(Frankfurt)),
            (Ok("FRA"), Some(Frankfurt)),
            (Ok("custom"), Some(Custom)),
            (Ok("off"), Some(Off)),
            (Ok("tokyo"), None),
            (Ok("kuala"), None),
        ] {
            let read = ServerLocation::from_env(setting.clone().map(str::to_owned));
            assert_eq!(read.clone().ok(), at, "{setting:?}");
            if at.is_none() {
                assert!(
                    read.unwrap_err()
                        .contains("mumbai, kuala-lumpur, frankfurt")
                );
            }
        }
    }

    #[test]
    fn the_service_reads_server_location_from_its_environment() {
        // The real reader, run in a child of this test binary with the
        // variable set or unset: a test cannot set its own process's.
        const CHILD: &str = "CONNGUARD_LOCATION_CHILD";
        if std::env::var_os(CHILD).is_some() {
            println!("read={:?}", read_server_location());
            return;
        }
        for (setting, read) in [
            (None, "Ok(Mumbai)"),
            (Some("kuala_lumpur"), "Ok(KualaLumpur)"),
            (
                Some("tokyo"),
                "Err(\"SERVER_LOCATION=\\\"tokyo\\\" names no host",
            ),
        ] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "geo_rtt::tests::the_service_reads_server_location_from_its_environment",
                    "--exact",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env_remove("SERVER_LOCATION");
            if let Some(value) = setting {
                child.env("SERVER_LOCATION", value);
            }
            let out = child.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains(&format!("read={read}")),
                "{setting:?}: {stdout}"
            );
        }
    }

    #[test]
    fn a_host_elsewhere_than_its_setting_is_reported() {
        use ServerLocation::*;
        let cc = |list: &[&str]| list.iter().map(|c| c.to_string()).collect::<Vec<_>>();
        // A Kuala Lumpur host (MY) left at the default.
        assert!(misplaced(Mumbai, &cc(&["MY"])));
        assert!(!misplaced(KualaLumpur, &cc(&["MY"])));
        // A Frankfurt host is DE in GeoLite.
        assert!(!misplaced(Frankfurt, &cc(&["DE"])));
        assert!(misplaced(Frankfurt, &cc(&["IN"])));
        // An IPv6 block registered elsewhere beside the right IPv4 one, or
        // no address GeoLite knows: nothing to report.
        assert!(!misplaced(Mumbai, &cc(&["LT", "IN"])));
        assert!(!misplaced(Mumbai, &[]));
        assert!(!misplaced(Custom, &cc(&["DE"])));
        assert!(expected_profile_at(Off, "DE").is_none());
    }

    #[test]
    fn direct_visits_are_judged_by_the_servers_own_bands() {
        let kl = Some(ServerLocation::KualaLumpur);
        // Direct fixed and mobile lines to the Kuala Lumpur host. Mumbai's
        // bands read the Czech ones above range.
        for (cc, rtt) in [
            ("CZ", 175.0),
            ("CZ", 185.0),
            ("CZ", 200.0),
            ("CZ", 220.0),
            ("AE", 100.0),
        ] {
            assert_eq!(
                at_location(kl, || rtt_penalty(cc, rtt)),
                (0, ""),
                "{cc} {rtt}"
            );
        }
        // An h3 visit without /ws handshakes is judged on its QUIC round trip,
        // which a phone's radio makes slower.
        for quic in [225.0, 250.0] {
            assert_eq!(
                at_location(kl, || quic_rtt_penalty("CZ", quic, quic)),
                (0, "")
            );
            assert!(!at_location(kl, || quic_rtt_above_ceiling("CZ", quic)));
        }
        assert_eq!(expected_band("CZ"), Some((110, 170)));
        assert_eq!(at_location(kl, || expected_band("CZ")), Some((135, 245)));
        // Mumbai's read the slower ones above range; 175 sits within the
        // measurement's margin there (170 / 0.95 = 178.9).
        assert_eq!(rtt_penalty("CZ", 185.0).0, HIGH_GEO_RTT_PENALTY);
        assert_eq!(rtt_penalty("CZ", 175.0), (0, ""));
        assert_eq!(rtt_penalty("AE", 100.0), (0, ""));
        // A UAE address at 320 ms (a home-routed roaming SIM) is above range at
        // both, a Czech exit 20 ms from the server too fast at both; a
        // Philippine address at 130 ms and a German one at 95 ms are out of
        // band at Kuala Lumpur only.
        for at in [Some(ServerLocation::Mumbai), kl] {
            assert_eq!(
                at_location(at, || rtt_penalty("AE", 320.0)).0,
                HIGH_GEO_RTT_PENALTY
            );
            assert!(at_location(at, || rtt_penalty("CZ", 20.0)).0 >= 25);
        }
        assert_eq!(
            at_location(kl, || rtt_penalty("PH", 130.0)).0,
            HIGH_GEO_RTT_PENALTY
        );
        assert_eq!(rtt_penalty("PH", 130.0), (0, ""));
        assert!(at_location(kl, || rtt_below_floor("DE", 95.0)));
        assert!(!rtt_below_floor("DE", 95.0));
    }

    /// Residential and mobile lines to the Kuala Lumpur host as `CC:ms`, each a
    /// median handshake RTT: 207 in the countries probes measured, 158 in
    /// anchored ones.
    const KUALA_LUMPUR_LINES: &str = "
        AD:161.6 AD:163.2 AE:99.4 AE:108.0 AF:306.4 AF:312.2 AG:308.1 AL:202.2 AL:209.4
        AM:221.6 AM:503.5 AO:325.2 AO:341.8 AR:386.4 AR:387.7 AS:348.4 AT:172.1 AT:211.2
        AU:161.2 AU:253.5 AW:296.9 AW:297.4 AX:192.0 AX:192.0 AZ:234.7 AZ:242.1 BA:201.3
        BA:222.1 BB:317.6 BB:324.6 BD:56.6 BD:60.6 BE:208.1 BE:208.5 BF:266.9 BF:267.6
        BG:196.3 BG:217.1 BH:150.5 BH:164.2 BJ:279.6 BL:304.0 BM:248.8 BM:300.3 BN:30.5
        BN:32.0 BO:359.5 BQ:266.6 BQ:295.6 BR:368.6 BR:371.7 BS:259.4 BS:285.0 BT:119.7
        BT:120.9 BW:366.9 BY:195.3 BY:223.4 BZ:285.0 BZ:398.2 CA:250.7 CA:261.8 CD:339.6
        CF:349.1 CG:377.8 CH:163.7 CH:202.6 CI:247.0 CI:255.6 CK:253.6 CL:362.1 CL:362.7
        CM:278.1 CM:284.9 CN:206.6 CN:286.5 CO:301.2 CR:280.9 CR:372.1 CU:438.9 CV:242.7
        CV:409.2 CW:319.6 CW:358.8 CY:189.3 CY:202.2 CZ:177.5 CZ:205.6 DE:173.5 DE:198.2
        DJ:158.0 DJ:269.6 DK:187.2 DK:213.5 DM:379.1 DO:277.1 DO:309.7 DZ:221.9 DZ:340.3
        EC:340.4 EE:195.7 EE:271.4 EG:224.6 ES:159.2 ES:187.7 ET:299.7 ET:306.0 FI:193.6
        FI:261.7 FJ:220.8 FJ:277.8 FK:631.2 FM:136.1 FO:203.4 FR:288.4 FR:290.4 GA:355.5
        GB:171.8 GB:215.7 GD:320.5 GD:322.8 GE:287.3 GE:363.8 GH:252.3 GH:267.5 GI:176.1
        GI:204.0 GL:314.5 GM:241.1 GN:259.3 GN:277.9 GQ:271.4 GR:198.5 GR:254.4 GT:299.5
        GT:299.6 GU:105.3 GU:116.6 GW:418.9 GY:306.4 GY:317.2 HK:43.7 HK:44.3 HN:294.5
        HN:310.9 HR:192.2 HR:197.9 HT:309.8 HT:317.3 HU:208.1 HU:218.6 ID:27.6 ID:81.0
        IE:173.0 IE:179.5 IL:208.6 IL:217.0 IM:184.5 IN:57.8 IN:59.4 IO:317.0 IQ:231.1
        IQ:255.4 IS:204.4 IS:215.1 IT:170.9 IT:173.3 JE:184.8 JM:290.1 JM:291.6 JO:229.9
        JO:355.3 JP:119.6 JP:134.5 KE:284.6 KG:255.2 KG:280.5 KH:57.1 KH:65.0 KR:90.7
        KR:96.9 KW:233.6 KW:238.8 KY:288.6 KY:340.5 KZ:204.5 KZ:240.9 LA:57.0 LA:84.1
        LB:238.0 LB:316.3 LC:327.8 LC:377.3 LI:160.4 LI:181.2 LK:49.9 LK:88.9 LR:296.1
        LS:341.7 LS:379.2 LT:181.6 LT:186.9 LU:168.8 LU:211.2 LV:191.1 LV:193.6 LY:199.1
        LY:250.2 MA:280.5 MA:396.0 MC:180.9 MC:183.2 MD:198.3 MD:227.7 ME:200.8 ME:249.2
        MF:281.3 MG:287.3 MK:192.9 MK:216.1 ML:235.5 ML:250.4 MM:35.7 MM:62.4 MN:127.8
        MN:137.7 MO:41.5 MO:42.6 MP:87.8 MR:294.1 MR:301.0 MT:176.5 MT:182.9 MU:113.7
        MU:208.2 MV:54.4 MV:95.2 MW:420.8 MX:250.4 MX:319.5 MY:10.4 MY:14.4 MZ:341.2
        MZ:367.7 NA:260.2 NA:403.5 NC:282.2 NE:330.6 NG:279.8 NG:324.3 NI:305.2 NI:325.6
        NL:169.2 NL:170.1 NO:181.9 NO:188.7 NP:76.3 NP:254.6 NR:216.6 NZ:213.4 NZ:215.6
        OM:108.0 OM:206.4 PA:308.6 PA:320.0 PE:319.4 PE:329.6 PF:275.6 PG:227.8 PH:36.6
        PH:91.1 PK:116.4 PK:124.9 PL:183.5 PL:211.1 PM:275.1 PR:311.7 PR:315.1 PS:243.3
        PS:333.0 PT:175.6 PT:190.5 PY:417.1 QA:109.4 QA:181.1 RO:192.0 RO:192.9 RS:202.2
        RS:212.4 RW:304.7 RW:370.2 SA:194.4 SA:256.2 SB:309.8 SC:282.4 SD:354.9 SE:226.6
        SE:262.4 SG:17.1 SG:22.5 SI:192.5 SI:213.3 SK:178.8 SK:182.1 SL:353.6 SM:159.1
        SM:204.6 SN:232.1 SN:368.5 SO:249.8 SO:259.4 SR:347.6 SS:315.6 SV:278.1 SV:320.1
        SX:278.8 SX:381.9 SY:214.7 SY:249.7 SZ:364.4 TC:303.6 TC:320.3 TG:283.6 TH:45.4
        TH:84.8 TJ:268.6 TJ:283.0 TL:81.4 TN:166.5 TN:267.1 TR:201.5 TR:235.2 TT:297.7
        TT:337.5 TV:263.5 TW:103.6 TW:154.2 TZ:287.1 UA:201.3 UA:243.6 UG:294.6 UG:328.0
        US:268.5 US:274.1 UY:300.8 UZ:239.0 UZ:248.1 VC:319.5 VC:369.2 VE:305.3 VE:345.3
        VG:318.5 VG:325.9 VI:284.3 VN:47.4 VN:61.8 WF:216.1 WS:234.4 YE:188.0 ZA:319.9
        ZA:375.1 ZM:347.5 ZM:374.7 ZW:330.0 ZW:396.9
    ";

    #[test]
    fn kuala_lumpur_lines_read_in_band() {
        // A country's slowest line is a residential or mobile visitor, never an
        // outlier: every line must read in band.
        let lines: Vec<(&str, f64)> = KUALA_LUMPUR_LINES
            .split_ascii_whitespace()
            .map(|line| {
                let (cc, ms) = line.split_once(':').unwrap();
                (cc, ms.parse().unwrap())
            })
            .collect();
        assert_eq!(lines.len(), 365);
        let judged: Vec<_> = at_location(Some(ServerLocation::KualaLumpur), || {
            lines
                .iter()
                .map(|&(cc, ms)| (cc, ms, rtt_penalty(cc, ms).0))
                .filter(|&(.., points)| points > 0)
                .collect()
        });
        assert!(judged.is_empty(), "{judged:?}");
    }

    #[test]
    fn kuala_lumpur_floors_stand_on_physics() {
        let kl = ServerLocation::KualaLumpur;
        let site = kl.site().unwrap();
        for cc in EVERY_COUNTRY.split_ascii_whitespace() {
            let low = at_location(Some(kl), || expected_band(cc)).unwrap().0;
            if let Some(physics) = crate::rtt_budget::server_leg_floor_ms(cc, site) {
                assert!(f64::from(low) >= physics.floor(), "{cc}: {low} < {physics}");
            }
        }
        // An exit 8 ms from the server whose address GeoLite places far away:
        // "impossibly low" at Kuala Lumpur, too fast at Mumbai. Symmetric
        // bands, widened to Mumbai's gaps or a slow sample, would put these
        // floors at 1-15 ms.
        for cc in ["TW", "PK", "OM", "AF", "YE", "MV"] {
            assert_eq!(at_location(Some(kl), || rtt_penalty(cc, 8.0)).0, 40, "{cc}");
            assert!(rtt_penalty(cc, 8.0).0 >= 25, "{cc}");
        }
        // A Moroccan claim at 55 ms: too fast at both (floor 135 at Kuala
        // Lumpur).
        assert_eq!(at_location(Some(kl), || rtt_penalty("MA", 55.0)).0, 25);
        assert_eq!(rtt_penalty("MA", 55.0).0, 25);
        // Mumbai's bands stay as measured: symmetric, no physics floor.
        for cc in EVERY_COUNTRY.split_ascii_whitespace() {
            let p = expected_profile_at(ServerLocation::Mumbai, cc).unwrap();
            assert_eq!(p.below_ms, p.gap_ms, "{cc}");
        }
    }

    /// Every ping the Frankfurt table was sized on, as `CC:ms`.
    const FRANKFURT_PROBES: &str = "AE:135.1 AE:119.9 AE:122.7 AE:95.0 AE:132.2 AL:30.1 AL:37.5 AM:80.3 AM:66.2 AM:57.1 AO:142.1 AO:142.0 AR:225.5 AR:248.0 AR:232.3 AR:231.0 AR:246.4 AR:219.6 AR:225.0 AT:19.7 AT:24.2 AT:14.1 AT:6.9 AT:12.0 AT:12.4 AT:12.0 AT:12.1 AT:12.1 AU:301.3 AU:261.1 AU:301.4 AU:314.2 AU:318.6 AU:317.6 AU:286.0 AU:277.0 AU:304.0 AU:303.0 AZ:82.7 AZ:80.0 AZ:78.7 AZ:75.7 BA:27.2 BA:22.5 BD:162.6 BD:188.0 BD:183.2 BD:210.4 BD:189.4 BD:177.1 BD:171.4 BD:292.1 BD:166.8 BD:154.9 BD:172.1 BD:177.9 BD:180.7 BD:190.6 BD:160.4 BD:182.7 BE:19.8 BE:34.2 BE:12.6 BF:125.0 BG:25.4 BG:29.6 BG:24.6 BG:24.4 BG:33.1 BG:23.8 BG:23.0 BH:95.4 BH:115.1 BJ:111.0 BO:200.3 BO:228.2 BO:203.0 BR:189.9 BR:191.3 BR:217.1 BR:190.2 BR:192.2 BR:202.6 BR:191.3 BR:109.8 BR:192.1 BR:214.2 BR:229.4 BR:207.2 BR:205.2 BR:205.7 BR:149.1 BR:213.9 BR:218.1 BR:195.9 BR:173.4 BR:214.4 BR:156.8 BR:197.5 BR:206.1 BR:180.1 BR:216.0 BR:200.8 BR:214.6 BR:208.3 BR:175.3 BR:199.7 BR:172.2 BR:192.5 BR:239.8 BR:226.1 BR:189.1 BR:205.8 BR:203.4 BR:178.1 BR:192.6 BR:132.4 BR:177.0 BR:204.0 BR:176.6 BY:28.2 BY:30.8 BY:23.9 BY:27.7 CA:94.7 CA:94.2 CA:104.7 CA:93.9 CA:93.4 CA:102.8 CA:103.3 CA:91.6 CA:103.4 CA:96.1 CA:106.6 CA:95.6 CA:144.6 CA:98.4 CA:95.2 CA:157.5 CA:136.1 CA:94.4 CA:90.1 CA:135.7 CA:93.0 CA:145.0 CA:135.4 CG:143.5 CH:12.5 CH:14.3 CH:6.5 CH:12.1 CH:7.0 CH:9.0 CH:12.9 CH:20.6 CH:8.4 CH:20.3 CH:7.0 CL:226.0 CL:215.2 CL:205.3 CL:215.9 CL:223.6 CL:204.7 CL:208.8 CL:222.8 CL:209.0 CL:208.2 CL:218.1 CN:222.6 CN:235.5 CN:218.9 CN:234.5 CN:194.2 CN:200.2 CN:200.6 CN:237.5 CN:173.5 CN:237.0 CN:234.3 CN:225.8 CN:298.3 CN:274.4 CN:202.1 CN:210.8 CN:191.2 CN:157.0 CN:205.0 CN:161.0 CN:210.0 CN:218.0 CN:271.0 CN:230.0 CO:150.6 CO:149.6 CO:150.6 CO:149.0 CO:156.3 CO:171.0 CR:144.9 CR:173.9 CY:55.7 CY:63.1 CY:54.2 CY:61.8 CZ:15.8 CZ:13.3 CZ:7.2 DE:9.6 DE:6.5 DE:5.6 DE:4.0 DE:3.6 DE:1.3 DE:2.1 DE:0.8 DE:1.4 DE:6.6 DE:2.8 DE:1.2 DE:10.3 DE:14.9 DE:3.1 DE:4.0 DE:5.7 DE:0.6 DE:0.9 DE:1.3 DE:1.5 DE:1.2 DE:1.5 DE:1.7 DE:1.1 DE:19.1 DE:1.9 DE:1.4 DE:1.1 DE:2.2 DK:21.2 DK:34.1 DK:30.9 DK:22.0 DZ:59.0 EC:174.9 EC:192.0 EC:181.3 EC:192.1 EE:44.3 EE:32.3 EE:25.4 EG:59.6 EG:128.5 EG:13.5 ES:41.4 ES:35.9 ES:38.0 ES:31.6 ES:25.6 ES:24.2 ES:23.8 ES:34.9 ES:34.8 ES:29.0 ES:25.0 ES:28.1 ES:34.8 FI:24.9 FI:33.6 FI:25.1 FI:28.9 FI:28.4 FR:10.6 FR:33.4 FR:4.0 FR:11.9 FR:9.1 FR:15.8 FR:18.2 FR:9.3 FR:9.8 FR:9.3 FR:9.3 FR:16.6 FR:13.2 FR:9.3 FR:9.4 FR:9.0 FR:9.5 GB:25.0 GB:17.5 GB:19.7 GB:17.2 GB:18.2 GB:16.8 GB:16.4 GB:20.8 GB:21.0 GB:21.9 GB:16.6 GB:15.4 GB:15.8 GB:15.4 GB:17.4 GB:15.0 GB:18.0 GB:16.6 GE:69.6 GE:66.4 GE:65.9 GH:110.3 GR:32.1 GR:46.3 GR:30.8 GR:49.3 HK:170.0 HK:193.4 HK:185.6 HK:253.2 HK:178.9 HK:230.3 HK:178.2 HK:179.0 HK:242.0 HK:178.4 HR:22.4 HR:25.3 HR:21.0 HU:19.8 HU:31.3 HU:16.9 HU:18.3 HU:17.9 ID:265.6 ID:175.6 ID:166.1 ID:164.3 ID:170.4 ID:167.3 ID:166.0 ID:167.0 IE:30.0 IE:24.4 IE:21.8 IE:24.7 IE:22.2 IL:68.2 IL:72.2 IL:66.8 IL:64.0 IL:63.6 IL:66.7 IL:67.0 IL:66.5 IL:67.3 IN:125.3 IN:166.5 IN:162.3 IN:161.6 IN:131.6 IN:140.8 IN:144.6 IN:129.3 IN:147.2 IN:158.2 IN:184.1 IN:150.0 IN:122.0 IN:138.0 IN:184.6 IQ:75.2 IR:79.4 IR:133.9 IR:203.1 IR:90.7 IR:78.8 IR:74.8 IR:85.0 IR:97.4 IR:83.6 IR:91.1 IR:83.8 IR:82.4 IR:90.4 IR:84.9 IR:96.9 IR:83.3 IR:83.5 IR:81.9 IS:45.9 IS:44.6 IT:13.2 IT:16.8 IT:9.1 IT:17.9 IT:17.6 IT:9.9 IT:11.2 IT:10.8 JP:238.9 JP:270.3 JP:231.6 JP:267.3 JP:231.0 JP:243.6 JP:249.2 JP:220.0 JP:249.0 KE:128.7 KE:151.1 KE:152.4 KG:102.4 KG:78.5 KG:94.6 KH:230.7 KH:188.3 KR:217.6 KR:288.5 KR:285.3 KR:219.0 KW:78.7 KZ:94.2 KZ:87.9 KZ:74.4 KZ:92.7 KZ:95.1 KZ:92.0 KZ:77.9 KZ:84.4 KZ:195.5 KZ:76.2 KZ:75.5 LA:184.7 LA:183.6 LB:70.0 LK:140.7 LT:25.5 LT:28.4 LT:30.2 LT:31.2 LU:11.2 LU:7.4 LV:28.5 LV:30.6 LV:27.5 MA:41.9 MA:38.8 MA:37.9 MD:35.9 MD:36.4 MD:34.9 MD:36.5 MD:34.6 MD:33.7 MK:29.7 MK:35.8 MK:26.9 MM:259.3 MN:107.8 MX:146.7 MX:154.4 MX:145.9 MX:137.7 MX:147.0 MY:173.4 MY:165.0 MY:155.2 NA:151.3 NG:119.5 NG:119.9 NG:105.1 NG:122.1 NL:9.4 NL:17.3 NL:16.8 NL:9.4 NL:8.4 NL:8.8 NL:9.1 NL:10.7 NL:14.0 NL:12.1 NL:10.6 NL:14.8 NL:14.3 NL:10.5 NL:12.9 NL:20.1 NL:9.0 NL:12.5 NL:10.9 NL:7.3 NL:9.2 NL:13.4 NL:13.7 NL:12.2 NL:11.6 NL:12.9 NL:10.7 NL:11.0 NL:12.9 NO:29.8 NO:27.7 NO:23.0 NO:23.5 NO:23.7 NP:178.4 NZ:287.3 NZ:327.5 NZ:281.6 NZ:279.0 OM:126.9 PA:36.2 PA:160.9 PE:182.9 PE:184.8 PE:183.8 PE:184.3 PH:183.9 PH:181.3 PK:137.9 PK:154.3 PK:123.2 PL:21.5 PL:23.8 PL:19.6 PL:54.0 PL:18.0 PL:23.0 PL:20.8 PL:24.0 PL:17.3 PL:23.0 PL:17.5 PR:123.2 PR:133.6 PR:129.1 PT:52.2 PT:51.3 PT:44.1 PT:42.7 PT:42.5 PY:173.3 PY:217.7 QA:91.0 RO:30.6 RO:23.2 RO:18.6 RO:33.5 RO:21.5 RO:40.5 RO:25.5 RO:25.1 RO:39.4 RS:27.5 RS:29.1 RS:26.8 RS:23.8 RS:23.3 RU:39.0 RU:34.3 RU:40.0 RU:41.8 RU:45.0 RU:33.4 RU:42.0 RU:34.9 RU:36.2 RU:40.5 RU:43.5 RU:62.4 RU:46.7 RU:46.3 RU:44.8 RU:34.6 RU:46.1 RU:36.7 RU:41.4 RU:42.3 RU:46.3 RU:45.8 RU:36.4 RU:46.5 RU:36.1 RU:43.0 RU:43.3 RU:37.5 RU:42.7 RU:141.0 RU:40.5 RU:149.8 RU:60.6 RU:50.5 RU:45.6 RU:68.0 RU:64.5 RU:61.5 RU:62.4 RU:102.0 RU:45.8 RU:58.5 RU:49.5 RU:70.1 RU:44.1 RU:58.5 RU:59.6 RU:82.6 RU:50.6 RU:50.9 RU:69.1 RU:99.4 RU:85.5 RU:66.0 RU:63.7 RU:56.4 RU:38.1 RU:61.7 RU:56.5 RU:32.5 RU:35.5 RU:31.9 RU:32.9 RU:45.0 RU:47.4 RU:84.3 RU:64.8 RU:40.6 RU:48.8 RU:85.7 RU:78.4 RU:74.1 RU:131.2 RU:35.0 RU:38.0 RU:62.0 RU:153.3 RU:37.4 RU:33.4 RU:35.5 RU:43.4 RU:34.2 RU:34.8 RU:41.8 SA:82.8 SA:63.2 SC:116.4 SE:28.8 SE:23.4 SE:27.0 SE:27.6 SE:25.5 SE:21.1 SE:19.6 SE:24.0 SE:18.0 SE:24.1 SG:166.3 SG:179.0 SG:159.8 SG:152.1 SG:151.8 SG:154.8 SG:244.0 SG:159.0 SG:154.6 SI:17.8 SI:19.3 SI:16.4 SI:16.1 SI:15.9 SK:13.6 SK:14.6 SK:12.9 SL:129.2 TH:192.6 TH:182.2 TH:179.0 TH:259.1 TJ:100.0 TJ:103.7 TN:37.5 TR:43.4 TR:40.4 TR:38.4 TR:36.0 TR:44.0 TR:36.5 TR:37.4 TR:37.2 TR:45.5 TR:49.6 TR:43.8 TR:35.6 TR:44.2 TR:35.4 TR:44.3 TW:215.6 TW:208.9 TW:287.7 TW:204.0 TW:247.2 UA:32.0 UA:30.3 UA:30.1 UA:36.5 UA:44.0 UA:54.3 UA:36.5 UA:27.8 UA:27.7 UA:46.3 UA:30.5 UA:34.7 UA:30.9 UA:32.5 UA:30.9 UA:32.4 UA:30.5 UA:31.9 UG:188.1 US:94.8 US:163.6 US:97.7 US:122.4 US:113.2 US:94.4 US:148.1 US:150.7 US:150.0 US:111.2 US:89.1 US:120.9 US:145.6 US:145.5 US:90.4 US:109.2 US:98.3 US:157.8 US:94.7 US:88.9 US:100.2 US:111.5 US:86.3 US:97.9 US:139.4 US:139.8 US:150.1 US:130.7 US:156.3 US:111.7 US:103.6 US:149.2 US:124.8 US:131.5 US:176.1 US:98.7 US:98.0 US:166.8 US:104.8 US:151.1 US:92.1 US:109.1 US:83.8 US:158.3 US:97.5 US:90.7 US:159.9 US:146.3 US:91.9 US:99.0 US:101.5 US:107.8 US:147.7 US:146.3 US:111.9 US:151.8 US:84.7 US:82.6 US:81.3 US:156.3 US:128.2 US:116.3 US:112.5 US:144.9 US:152.4 US:147.1 US:156.1 US:150.2 US:147.1 US:137.7 US:150.4 US:152.4 US:162.4 US:152.6 US:137.9 US:122.4 US:124.9 US:127.7 US:117.2 US:120.9 US:134.9 US:111.9 US:104.3 US:99.7 US:98.0 US:96.9 US:106.8 US:101.8 US:128.4 US:122.9 US:115.0 US:116.9 US:101.5 US:100.4 US:91.3 US:91.7 US:110.7 US:90.4 US:78.6 US:102.7 US:148.4 US:81.4 US:188.0 US:109.0 US:146.0 US:145.0 US:156.0 US:78.0 US:119.0 US:120.0 US:92.0 US:146.0 US:90.0 US:149.0 US:148.3 US:102.3 US:81.2 UY:166.2 UY:232.0 UY:164.4 UZ:82.3 VN:213.8 VN:210.2 VN:210.3 VN:221.5 VN:223.2 VN:222.9 XK:31.3 XK:31.9 XK:31.4 XK:29.9 ZA:168.6 ZA:173.4 ZA:175.3";

    #[test]
    fn frankfurt_judges_its_probes_and_its_neighbours_by_its_own_bands() {
        let fra = Some(ServerLocation::Frankfurt);
        // In sample, every ping reads in band but six: two nodes that are not
        // where their country says (EG at 14 ms, PA at 36: too fast, rightly)
        // and four on routes far slower than their country's others, which the
        // fit left out as outliers.
        let judged: Vec<_> = at_location(fra, || {
            FRANKFURT_PROBES
                .split_ascii_whitespace()
                .filter_map(|s| {
                    let (cc, ms) = s.split_once(':').unwrap();
                    let ms: f64 = ms.parse().unwrap();
                    (rtt_penalty(cc, ms).0 > 0).then(|| s.to_owned())
                })
                .collect()
        });
        assert_eq!(
            judged,
            [
                "BD:292.1", "EG:13.5", "IR:203.1", "KZ:195.5", "PA:36.2", "SG:244.0"
            ]
        );
        at_location(fra, || {
            // Direct visitors near the host: a Czech line and a slow German
            // one, in band; Mumbai's bands read the first as an exit near the
            // server.
            assert_eq!(rtt_penalty("CZ", 15.0), (0, ""));
            assert_eq!(rtt_penalty("DE", 70.0), (0, ""));
            // A datacentre exit in Frankfurt claiming India or the US: too fast.
            assert_eq!(rtt_penalty("IN", 8.0).0, 40);
            assert!(rtt_penalty("US", 20.0).0 >= 25);
            // A German address answering from Japan's distance: above range.
            assert_eq!(rtt_penalty("DE", 250.0).0, HIGH_GEO_RTT_PENALTY);
            // Russia's Far East (Khabarovsk 131, Sakhalin 153 ms) is in band.
            assert_eq!(rtt_penalty("RU", 153.0), (0, ""));
            // No probe in Jordan: its row is Israel's band (40-135) widened
            // by the estimate margin; Turkmenistan is anchored to Uzbekistan.
            assert_eq!(expected_band("JO"), Some((25, 150)));
            assert!(
                expected_profile_at(ServerLocation::Frankfurt, "TM")
                    .unwrap()
                    .estimated
            );
        });
        assert!(rtt_penalty("CZ", 15.0).0 >= 25);
    }

    #[test]
    fn frankfurt_floors_stand_on_physics() {
        let fra = ServerLocation::Frankfurt;
        let site = fra.site().unwrap();
        for cc in EVERY_COUNTRY.split_ascii_whitespace() {
            let low = at_location(Some(fra), || expected_band(cc)).unwrap().0;
            if let Some(physics) = crate::rtt_budget::server_leg_floor_ms(cc, site) {
                assert!(f64::from(low) >= physics.floor(), "{cc}: {low} < {physics}");
            }
        }
    }

    #[test]
    fn turkmenistan_is_estimated_at_kuala_lumpur() {
        // No sample there: Uzbekistan's band plus the estimate margin, as every
        // unmeasured country; Mumbai's table has its own row.
        let kl = ServerLocation::KualaLumpur;
        let tm = expected_profile_at(kl, "TM").unwrap();
        let uz = expected_profile_at(kl, "UZ").unwrap();
        assert!(tm.estimated && !uz.estimated);
        assert_eq!(tm.mean_ms, uz.mean_ms);
        assert_eq!(tm.gap_ms, uz.gap_ms + (uz.mean_ms / 10).max(15));
        assert!(
            !expected_profile_at(ServerLocation::Mumbai, "TM")
                .unwrap()
                .estimated
        );
        // A Turkmen line at 300 ms (routed through Iran or Russia) is in band.
        assert_eq!(at_location(Some(kl), || rtt_penalty("TM", 300.0)), (0, ""));
    }

    #[test]
    fn a_host_without_measured_bands_judges_no_round_trip() {
        at_location(None, || {
            assert_eq!(expected_band("CZ"), None);
            assert_eq!(rtt_penalty("CZ", 20.0), (0, ""));
            assert_eq!(rtt_penalty("CZ", 400.0), (0, ""));
            assert!(!app_rtt_above_allowance("CZ", 900.0));
        });
    }
}
