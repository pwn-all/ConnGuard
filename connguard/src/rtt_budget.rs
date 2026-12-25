//! How far the round trip through a connection's exit leaves room to go.
//!
//! Through a VPN or a relay every round trip the server times runs client →
//! exit → server. The exit's own leg is expected no faster than its GeoIP
//! country's floor to this server (the low end of
//! [`crate::geo_rtt::expected_band`], measured to this server's
//! [`crate::geo_rtt::ServerLocation`]), so the rest of the round trip, the
//! budget, bounds the client → exit leg. A country no leg within the budget
//! reaches is not where the client is, whatever the device's timezone or
//! language says, and the homepage's "Probably from" never names one. Display
//! only: nothing here is scored, logged or hashed.
//!
//! The client → exit leg is bounded twice, and the larger bound counts:
//! light in fiber over the great-circle distance between the two countries
//! ([`FIBER_KM_PER_RTT_MS`], [`ANCHOR_REACH_KM`]), and, from the countries
//! whose routes to Europe were measured far slower than that, those routes
//! ([`SLOW_TO_EUROPE`], to the exits they were measured to). Every other pair
//! stays at the physics bound, so a fast submarine corridor (London-New York,
//! Tokyo-Seattle) is never ruled out by an assumed detour.

use std::sync::OnceLock;

use serde::Serialize;

/// The budget for one connection, as `/me` shows it (`server.rtt_budget`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RttBudget {
    /// The connection's GeoIP country: where the exit is.
    pub exit_cc: String,
    /// The round trip the budget starts from, ms.
    pub rtt_ms: f64,
    /// Which of this client's measurements that is (`bot_score::rtt_budget`):
    /// `ws_tcp`, `tcp`, `quic` or `app`.
    pub rtt_source: &'static str,
    /// The exit country's floor to this server, ms.
    pub exit_floor_ms: u16,
    /// `rtt_ms` plus its margin ([`crate::geo_rtt::RTT_MARGIN`]) −
    /// `exit_floor_ms`, at least 0: the most the client → exit leg can take.
    pub budget_ms: f64,
    /// The countries whose leg to the exit needs more than the budget, sorted.
    /// Never `exit_cc`; a country without anchors is never listed.
    pub out_of_reach: Vec<&'static str>,
}

/// Light in fiber (refractive index ~1.47) covers ~204 km per ms one way, so
/// at best ~102 km of great-circle distance per ms of round trip.
const FIBER_KM_PER_RTT_MS: f64 = 100.0;

/// A country's anchors are its zone cities and [`HUBS`]; nearly every place
/// people or data centres are lies within this distance of one, so this much
/// comes off the distance at each end. The few places farther out (the
/// Andamans, Norilsk, the Australian interior) are a few ms short at most.
const ANCHOR_REACH_KM: f64 = 1_000.0;

/// Routes to a European exit measured far slower than light in fiber, in km of
/// great-circle distance per ms of round trip: the fastest of 2-6 probes per
/// country and target to Vienna, Frankfurt, London and Athens, plus a quarter
/// for a faster route no probe took. Applied between the anchors themselves:
/// such routes run through the same few gateways wherever in the country they
/// start. Only for the client's side: the exit's country is GeoIP's, and a
/// VPN's "virtual location" in the Gulf may be a server in Europe.
const SLOW_TO_EUROPE: &[(&str, f64)] = &[
    ("AE", 53.0), // Fujairah - London 130 ms over 5,557 km (42.7); Abu Dhabi - Vienna 118 ms
    ("BH", 59.0), // Manama - Frankfurt 94 ms over 4,436 km (47.4)
    ("IR", 59.0), // Tehran - London 94 ms over 4,402 km (46.8)
    ("KW", 64.0), // Kuwait City - London 90 ms over 4,645 km (51.3)
    ("OM", 60.0), // Muscat - London 121 ms over 5,825 km (48.2)
    ("QA", 65.0), // Doha - London 100 ms over 5,217 km (52.2)
    ("SA", 78.0), // Jeddah - London 76 ms over 4,752 km (62.6)
];

/// The exits [`SLOW_TO_EUROPE`] was measured to. Not France or Italy: they are
/// unmeasured, and the Gulf's cables land there, hundreds of km nearer than
/// Paris or Rome.
const SLOW_TO_EUROPE_EXITS: &[&str] = &["AT", "DE", "GB", "GR"];

/// The budget `rtt_ms` leaves past `exit_cc`'s floor, from the most the
/// measured round trip may stand for ([`crate::geo_rtt::rtt_at_most`]): a
/// country is ruled out only past the measurement's margin. `None` without a
/// profile for the country.
/// `profile` is the exit's RTT profile key: its region under a regional
/// profile, else `exit_cc` itself.
pub fn budget(
    exit_cc: &str,
    profile: &str,
    rtt_ms: f64,
    rtt_source: &'static str,
) -> Option<RttBudget> {
    let (floor, _) = crate::geo_rtt::expected_band(profile)?;
    let reach = crate::geo_rtt::rtt_at_most(rtt_ms);
    let budget_ms = ((reach - floor as f64).max(0.0) * 10.0).round() / 10.0;
    Some(RttBudget {
        exit_cc: exit_cc.to_owned(),
        rtt_ms: (rtt_ms * 10.0).round() / 10.0,
        rtt_source,
        exit_floor_ms: floor,
        budget_ms,
        out_of_reach: out_of_reach(exit_cc, budget_ms),
    })
}

/// Every country with anchors whose leg to `exit_cc` needs more than
/// `budget_ms`, sorted.
pub fn out_of_reach(exit_cc: &str, budget_ms: f64) -> Vec<&'static str> {
    let Some(legs) = legs_to(exit_cc) else {
        return Vec::new();
    };
    countries()
        .iter()
        .zip(legs)
        .filter(|&(_, &floor)| floor > budget_ms)
        .map(|(&cc, _)| cc)
        .collect()
}

/// The countries with anchors, sorted: [`ZONE_CITIES`]' codes.
const COUNTRIES: usize = 247;

fn countries() -> &'static [&'static str] {
    static CODES: OnceLock<Vec<&'static str>> = OnceLock::new();
    CODES.get_or_init(|| {
        ZONE_CITIES
            .chunk_by(|a, b| a.0 == b.0)
            .map(|rows| rows[0].0)
            .collect()
    })
}

/// [`leg_floor_ms`] from every country in [`countries`] to `exit`, worked out
/// on the exit's first budget: a few hundred µs to ~1 ms of great circles
/// that depend on the two countries alone.
fn legs_to(exit: &str) -> Option<&'static [f64]> {
    static LEGS: [OnceLock<Box<[f64]>>; COUNTRIES] = [const { OnceLock::new() }; COUNTRIES];
    let codes = countries();
    let at = codes.binary_search(&exit).ok()?;
    let row = LEGS.get(at)?.get_or_init(|| {
        codes
            .iter()
            .map(|origin| leg_floor_ms(origin, exit).unwrap_or(0.0))
            .collect()
    });
    Some(row)
}

/// The least round trip, ms, from a client in `origin` to an exit in `exit`.
/// `None` when either has no anchors; 0 for the exit's own country.
pub fn leg_floor_ms(origin: &str, exit: &str) -> Option<f64> {
    if origin == exit {
        return Some(0.0);
    }
    let km = anchors(origin)
        .flat_map(|a| anchors(exit).map(move |b| great_circle_km(a, b)))
        .reduce(f64::min)?;
    let physics = (km - 2.0 * ANCHOR_REACH_KM).max(0.0) / FIBER_KM_PER_RTT_MS;
    let routed = SLOW_TO_EUROPE
        .iter()
        .find(|(cc, _)| *cc == origin)
        .filter(|_| SLOW_TO_EUROPE_EXITS.contains(&exit))
        .map_or(0.0, |(_, km_per_ms)| km / km_per_ms);
    Some(physics.max(routed))
}

/// The least round trip, ms, from anywhere in `cc` to a server at `site`
/// (lat, lon): light in fiber from the nearest anchor, less
/// [`ANCHOR_REACH_KM`] at the client's end. `None` without anchors.
pub fn server_leg_floor_ms(cc: &str, site: (f64, f64)) -> Option<f64> {
    let km = anchors(cc)
        .map(|a| great_circle_km(a, site))
        .reduce(f64::min)?;
    Some((km - ANCHOR_REACH_KM).max(0.0) / FIBER_KM_PER_RTT_MS)
}

fn anchors(cc: &str) -> impl Iterator<Item = (f64, f64)> + '_ {
    let start = ZONE_CITIES.partition_point(|row| row.0 < cc);
    ZONE_CITIES[start..]
        .iter()
        .take_while(move |row| row.0 == cc)
        .map(|&(_, _, lat, lon)| (lat, lon))
        .chain(
            HUBS.iter()
                .filter(move |row| row.0 == cc)
                .map(|&(_, lat, lon)| (lat, lon)),
        )
        .map(|(lat, lon)| (lat as f64, lon as f64))
}

/// The country of an IANA timezone, by its city, so that an older path to the
/// same city (`America/Buenos_Aires`) finds it too. `None` for UTC and any
/// zone the table does not know.
pub fn country_of_zone(tz: &str) -> Option<&'static str> {
    let city = match tz.rsplit_once('/')?.1 {
        // Renamed zones that browsers still report under the old name.
        "Asmera" => "Asmara",
        "Calcutta" => "Kolkata",
        "Coral_Harbour" => "Atikokan",
        "Enderbury" => "Kanton",
        "Faeroe" => "Faroe",
        "Godthab" => "Nuuk",
        "Katmandu" => "Kathmandu",
        "Kiev" => "Kyiv",
        "Ponape" => "Pohnpei",
        "Rangoon" => "Yangon",
        "Saigon" => "Ho_Chi_Minh",
        "Truk" => "Chuuk",
        city => city,
    };
    ZONE_CITIES
        .iter()
        .find(|row| row.1.rsplit_once('/').is_some_and(|(_, c)| c == city))
        .map(|row| row.0)
}

fn great_circle_km((lat1, lon1): (f64, f64), (lat2, lon2): (f64, f64)) -> f64 {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dp = p2 - p1;
    let dl = (lon2 - lon1).to_radians();
    let h = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6_371.0 * h.sqrt().min(1.0).asin()
}

/// Cities and data-centre hubs of large countries that bring the rest of the
/// country within [`ANCHOR_REACH_KM`] of an anchor: Miami lies 1,300 km from
/// the nearest US zone city, Mumbai 1,650 km from Kolkata.
const HUBS: &[(&str, f32, f32)] = &[
    ("CD", 0.52, 25.19),    // Kisangani
    ("CL", -23.65, -70.40), // Antofagasta
    ("CN", 39.90, 116.40),  // Beijing
    ("CN", 23.13, 113.26),  // Guangzhou
    ("CN", 30.67, 104.07),  // Chengdu
    ("CN", 45.80, 126.53),  // Harbin
    ("DZ", 22.79, 5.52),    // Tamanrasset
    ("ID", 3.59, 98.67),    // Medan
    ("IN", 19.08, 72.88),   // Mumbai
    ("IN", 28.61, 77.21),   // Delhi
    ("IN", 13.08, 80.27),   // Chennai
    ("IR", 27.18, 56.27),   // Bandar Abbas
    ("JP", 26.21, 127.68),  // Naha
    ("LY", 32.12, 20.07),   // Benghazi
    ("MZ", -15.12, 39.27),  // Nampula
    ("NG", 12.00, 8.52),    // Kano
    ("NO", 69.65, 18.96),   // Tromso
    ("NZ", -43.53, 172.64), // Christchurch
    ("PK", 31.55, 74.34),   // Lahore
    ("RU", 59.94, 30.31),   // Saint Petersburg
    ("SA", 21.49, 39.19),   // Jeddah
    ("SD", 12.05, 24.88),   // Nyala
    ("TR", 37.91, 40.24),   // Diyarbakir
    ("US", 25.76, -80.19),  // Miami
    ("US", 32.78, -96.80),  // Dallas
    ("VN", 21.03, 105.85),  // Hanoi
    ("ZA", -33.92, 18.42),  // Cape Town
];

/// The principal city of every tzdata zone, by country, sorted: generated
/// from zone.tab (tzdata 2026c), one row per country and zone.
#[rustfmt::skip]
const ZONE_CITIES: &[(&str, &str, f32, f32)] = &[
    ("AD", "Europe/Andorra", 42.50, 1.52),
    ("AE", "Asia/Dubai", 25.30, 55.30),
    ("AF", "Asia/Kabul", 34.52, 69.20),
    ("AG", "America/Antigua", 17.05, -61.80),
    ("AI", "America/Anguilla", 18.20, -63.07),
    ("AL", "Europe/Tirane", 41.33, 19.83),
    ("AM", "Asia/Yerevan", 40.18, 44.50),
    ("AO", "Africa/Luanda", -8.80, 13.23),
    ("AQ", "Antarctica/Casey", -66.28, 110.52),
    ("AQ", "Antarctica/Davis", -68.58, 77.97),
    ("AQ", "Antarctica/DumontDUrville", -66.67, 140.02),
    ("AQ", "Antarctica/Mawson", -67.60, 62.88),
    ("AQ", "Antarctica/McMurdo", -77.83, 166.60),
    ("AQ", "Antarctica/Palmer", -64.80, -64.10),
    ("AQ", "Antarctica/Rothera", -67.57, -68.13),
    ("AQ", "Antarctica/Syowa", -69.01, 39.59),
    ("AQ", "Antarctica/Troll", -72.01, 2.53),
    ("AQ", "Antarctica/Vostok", -78.40, 106.90),
    ("AR", "America/Argentina/Buenos_Aires", -34.60, -58.45),
    ("AR", "America/Argentina/Catamarca", -28.47, -65.78),
    ("AR", "America/Argentina/Cordoba", -31.40, -64.18),
    ("AR", "America/Argentina/Jujuy", -24.18, -65.30),
    ("AR", "America/Argentina/La_Rioja", -29.43, -66.85),
    ("AR", "America/Argentina/Mendoza", -32.88, -68.82),
    ("AR", "America/Argentina/Rio_Gallegos", -51.63, -69.22),
    ("AR", "America/Argentina/Salta", -24.78, -65.42),
    ("AR", "America/Argentina/San_Juan", -31.53, -68.52),
    ("AR", "America/Argentina/San_Luis", -33.32, -66.35),
    ("AR", "America/Argentina/Tucuman", -26.82, -65.22),
    ("AR", "America/Argentina/Ushuaia", -54.80, -68.30),
    ("AS", "Pacific/Pago_Pago", -14.27, -170.70),
    ("AT", "Europe/Vienna", 48.22, 16.33),
    ("AU", "Antarctica/Macquarie", -54.50, 158.95),
    ("AU", "Australia/Adelaide", -34.92, 138.58),
    ("AU", "Australia/Brisbane", -27.47, 153.03),
    ("AU", "Australia/Broken_Hill", -31.95, 141.45),
    ("AU", "Australia/Darwin", -12.47, 130.83),
    ("AU", "Australia/Eucla", -31.72, 128.87),
    ("AU", "Australia/Hobart", -42.88, 147.32),
    ("AU", "Australia/Lindeman", -20.27, 149.00),
    ("AU", "Australia/Lord_Howe", -31.55, 159.08),
    ("AU", "Australia/Melbourne", -37.82, 144.97),
    ("AU", "Australia/Perth", -31.95, 115.85),
    ("AU", "Australia/Sydney", -33.87, 151.22),
    ("AW", "America/Aruba", 12.50, -69.97),
    ("AX", "Europe/Mariehamn", 60.10, 19.95),
    ("AZ", "Asia/Baku", 40.38, 49.85),
    ("BA", "Europe/Sarajevo", 43.87, 18.42),
    ("BB", "America/Barbados", 13.10, -59.62),
    ("BD", "Asia/Dhaka", 23.72, 90.42),
    ("BE", "Europe/Brussels", 50.83, 4.33),
    ("BF", "Africa/Ouagadougou", 12.37, -1.52),
    ("BG", "Europe/Sofia", 42.68, 23.32),
    ("BH", "Asia/Bahrain", 26.38, 50.58),
    ("BI", "Africa/Bujumbura", -3.38, 29.37),
    ("BJ", "Africa/Porto-Novo", 6.48, 2.62),
    ("BL", "America/St_Barthelemy", 17.88, -62.85),
    ("BM", "Atlantic/Bermuda", 32.28, -64.77),
    ("BN", "Asia/Brunei", 4.93, 114.92),
    ("BO", "America/La_Paz", -16.50, -68.15),
    ("BQ", "America/Kralendijk", 12.15, -68.28),
    ("BR", "America/Araguaina", -7.20, -48.20),
    ("BR", "America/Bahia", -12.98, -38.52),
    ("BR", "America/Belem", -1.45, -48.48),
    ("BR", "America/Boa_Vista", 2.82, -60.67),
    ("BR", "America/Campo_Grande", -20.45, -54.62),
    ("BR", "America/Cuiaba", -15.58, -56.08),
    ("BR", "America/Eirunepe", -6.67, -69.87),
    ("BR", "America/Fortaleza", -3.72, -38.50),
    ("BR", "America/Maceio", -9.67, -35.72),
    ("BR", "America/Manaus", -3.13, -60.02),
    ("BR", "America/Noronha", -3.85, -32.42),
    ("BR", "America/Porto_Velho", -8.77, -63.90),
    ("BR", "America/Recife", -8.05, -34.90),
    ("BR", "America/Rio_Branco", -9.97, -67.80),
    ("BR", "America/Santarem", -2.43, -54.87),
    ("BR", "America/Sao_Paulo", -23.53, -46.62),
    ("BS", "America/Nassau", 25.08, -77.35),
    ("BT", "Asia/Thimphu", 27.47, 89.65),
    ("BW", "Africa/Gaborone", -24.65, 25.92),
    ("BY", "Europe/Minsk", 53.90, 27.57),
    ("BZ", "America/Belize", 17.50, -88.20),
    ("CA", "America/Atikokan", 48.76, -91.62),
    ("CA", "America/Blanc-Sablon", 51.42, -57.12),
    ("CA", "America/Cambridge_Bay", 69.11, -105.05),
    ("CA", "America/Creston", 49.10, -116.52),
    ("CA", "America/Dawson", 64.07, -139.42),
    ("CA", "America/Dawson_Creek", 55.77, -120.23),
    ("CA", "America/Edmonton", 53.55, -113.47),
    ("CA", "America/Fort_Nelson", 58.80, -122.70),
    ("CA", "America/Glace_Bay", 46.20, -59.95),
    ("CA", "America/Goose_Bay", 53.33, -60.42),
    ("CA", "America/Halifax", 44.65, -63.60),
    ("CA", "America/Inuvik", 68.35, -133.72),
    ("CA", "America/Iqaluit", 63.73, -68.47),
    ("CA", "America/Moncton", 46.10, -64.78),
    ("CA", "America/Rankin_Inlet", 62.82, -92.08),
    ("CA", "America/Regina", 50.40, -104.65),
    ("CA", "America/Resolute", 74.70, -94.83),
    ("CA", "America/St_Johns", 47.57, -52.72),
    ("CA", "America/Swift_Current", 50.28, -107.83),
    ("CA", "America/Toronto", 43.65, -79.38),
    ("CA", "America/Vancouver", 49.27, -123.12),
    ("CA", "America/Whitehorse", 60.72, -135.05),
    ("CA", "America/Winnipeg", 49.88, -97.15),
    ("CC", "Indian/Cocos", -12.17, 96.92),
    ("CD", "Africa/Kinshasa", -4.30, 15.30),
    ("CD", "Africa/Lubumbashi", -11.67, 27.47),
    ("CF", "Africa/Bangui", 4.37, 18.58),
    ("CG", "Africa/Brazzaville", -4.27, 15.28),
    ("CH", "Europe/Zurich", 47.38, 8.53),
    ("CI", "Africa/Abidjan", 5.32, -4.03),
    ("CK", "Pacific/Rarotonga", -21.23, -159.77),
    ("CL", "America/Coyhaique", -45.57, -72.07),
    ("CL", "America/Punta_Arenas", -53.15, -70.92),
    ("CL", "America/Santiago", -33.45, -70.67),
    ("CL", "Pacific/Easter", -27.15, -109.43),
    ("CM", "Africa/Douala", 4.05, 9.70),
    ("CN", "Asia/Shanghai", 31.23, 121.47),
    ("CN", "Asia/Urumqi", 43.80, 87.58),
    ("CO", "America/Bogota", 4.60, -74.08),
    ("CR", "America/Costa_Rica", 9.93, -84.08),
    ("CU", "America/Havana", 23.13, -82.37),
    ("CV", "Atlantic/Cape_Verde", 14.92, -23.52),
    ("CW", "America/Curacao", 12.18, -69.00),
    ("CX", "Indian/Christmas", -10.42, 105.72),
    ("CY", "Asia/Famagusta", 35.12, 33.95),
    ("CY", "Asia/Nicosia", 35.17, 33.37),
    ("CZ", "Europe/Prague", 50.08, 14.43),
    ("DE", "Europe/Berlin", 52.50, 13.37),
    ("DE", "Europe/Busingen", 47.70, 8.68),
    ("DJ", "Africa/Djibouti", 11.60, 43.15),
    ("DK", "Europe/Copenhagen", 55.67, 12.58),
    ("DM", "America/Dominica", 15.30, -61.40),
    ("DO", "America/Santo_Domingo", 18.47, -69.90),
    ("DZ", "Africa/Algiers", 36.78, 3.05),
    ("EC", "America/Guayaquil", -2.17, -79.83),
    ("EC", "Pacific/Galapagos", -0.90, -89.60),
    ("EE", "Europe/Tallinn", 59.42, 24.75),
    ("EG", "Africa/Cairo", 30.05, 31.25),
    ("EH", "Africa/El_Aaiun", 27.15, -13.20),
    ("ER", "Africa/Asmara", 15.33, 38.88),
    ("ES", "Africa/Ceuta", 35.88, -5.32),
    ("ES", "Atlantic/Canary", 28.10, -15.40),
    ("ES", "Europe/Madrid", 40.40, -3.68),
    ("ET", "Africa/Addis_Ababa", 9.03, 38.70),
    ("FI", "Europe/Helsinki", 60.17, 24.97),
    ("FJ", "Pacific/Fiji", -18.13, 178.42),
    ("FK", "Atlantic/Stanley", -51.70, -57.85),
    ("FM", "Pacific/Chuuk", 7.42, 151.78),
    ("FM", "Pacific/Kosrae", 5.32, 162.98),
    ("FM", "Pacific/Pohnpei", 6.97, 158.22),
    ("FO", "Atlantic/Faroe", 62.02, -6.77),
    ("FR", "Europe/Paris", 48.87, 2.33),
    ("GA", "Africa/Libreville", 0.38, 9.45),
    ("GB", "Europe/London", 51.51, -0.13),
    ("GD", "America/Grenada", 12.05, -61.75),
    ("GE", "Asia/Tbilisi", 41.72, 44.82),
    ("GF", "America/Cayenne", 4.93, -52.33),
    ("GG", "Europe/Guernsey", 49.45, -2.54),
    ("GH", "Africa/Accra", 5.55, -0.22),
    ("GI", "Europe/Gibraltar", 36.13, -5.35),
    ("GL", "America/Danmarkshavn", 76.77, -18.67),
    ("GL", "America/Nuuk", 64.18, -51.73),
    ("GL", "America/Scoresbysund", 70.48, -21.97),
    ("GL", "America/Thule", 76.57, -68.78),
    ("GM", "Africa/Banjul", 13.47, -16.65),
    ("GN", "Africa/Conakry", 9.52, -13.72),
    ("GP", "America/Guadeloupe", 16.23, -61.53),
    ("GQ", "Africa/Malabo", 3.75, 8.78),
    ("GR", "Europe/Athens", 37.97, 23.72),
    ("GS", "Atlantic/South_Georgia", -54.27, -36.53),
    ("GT", "America/Guatemala", 14.63, -90.52),
    ("GU", "Pacific/Guam", 13.47, 144.75),
    ("GW", "Africa/Bissau", 11.85, -15.58),
    ("GY", "America/Guyana", 6.80, -58.17),
    ("HK", "Asia/Hong_Kong", 22.28, 114.15),
    ("HN", "America/Tegucigalpa", 14.10, -87.22),
    ("HR", "Europe/Zagreb", 45.80, 15.97),
    ("HT", "America/Port-au-Prince", 18.53, -72.33),
    ("HU", "Europe/Budapest", 47.50, 19.08),
    ("ID", "Asia/Jakarta", -6.17, 106.80),
    ("ID", "Asia/Jayapura", -2.53, 140.70),
    ("ID", "Asia/Makassar", -5.12, 119.40),
    ("ID", "Asia/Pontianak", -0.03, 109.33),
    ("IE", "Europe/Dublin", 53.33, -6.25),
    ("IL", "Asia/Jerusalem", 31.78, 35.22),
    ("IM", "Europe/Isle_of_Man", 54.15, -4.47),
    ("IN", "Asia/Kolkata", 22.53, 88.37),
    ("IO", "Indian/Chagos", -7.33, 72.42),
    ("IQ", "Asia/Baghdad", 33.35, 44.42),
    ("IR", "Asia/Tehran", 35.67, 51.43),
    ("IS", "Atlantic/Reykjavik", 64.15, -21.85),
    ("IT", "Europe/Rome", 41.90, 12.48),
    ("JE", "Europe/Jersey", 49.18, -2.11),
    ("JM", "America/Jamaica", 17.97, -76.79),
    ("JO", "Asia/Amman", 31.95, 35.93),
    ("JP", "Asia/Tokyo", 35.65, 139.74),
    ("KE", "Africa/Nairobi", -1.28, 36.82),
    ("KG", "Asia/Bishkek", 42.90, 74.60),
    ("KH", "Asia/Phnom_Penh", 11.55, 104.92),
    ("KI", "Pacific/Kanton", -2.78, -171.72),
    ("KI", "Pacific/Kiritimati", 1.87, -157.33),
    ("KI", "Pacific/Tarawa", 1.42, 173.00),
    ("KM", "Indian/Comoro", -11.68, 43.27),
    ("KN", "America/St_Kitts", 17.30, -62.72),
    ("KP", "Asia/Pyongyang", 39.02, 125.75),
    ("KR", "Asia/Seoul", 37.55, 126.97),
    ("KW", "Asia/Kuwait", 29.33, 47.98),
    ("KY", "America/Cayman", 19.30, -81.38),
    ("KZ", "Asia/Almaty", 43.25, 76.95),
    ("KZ", "Asia/Aqtau", 44.52, 50.27),
    ("KZ", "Asia/Aqtobe", 50.28, 57.17),
    ("KZ", "Asia/Atyrau", 47.12, 51.93),
    ("KZ", "Asia/Oral", 51.22, 51.35),
    ("KZ", "Asia/Qostanay", 53.20, 63.62),
    ("KZ", "Asia/Qyzylorda", 44.80, 65.47),
    ("LA", "Asia/Vientiane", 17.97, 102.60),
    ("LB", "Asia/Beirut", 33.88, 35.50),
    ("LC", "America/St_Lucia", 14.02, -61.00),
    ("LI", "Europe/Vaduz", 47.15, 9.52),
    ("LK", "Asia/Colombo", 6.93, 79.85),
    ("LR", "Africa/Monrovia", 6.30, -10.78),
    ("LS", "Africa/Maseru", -29.47, 27.50),
    ("LT", "Europe/Vilnius", 54.68, 25.32),
    ("LU", "Europe/Luxembourg", 49.60, 6.15),
    ("LV", "Europe/Riga", 56.95, 24.10),
    ("LY", "Africa/Tripoli", 32.90, 13.18),
    ("MA", "Africa/Casablanca", 33.65, -7.58),
    ("MC", "Europe/Monaco", 43.70, 7.38),
    ("MD", "Europe/Chisinau", 47.00, 28.83),
    ("ME", "Europe/Podgorica", 42.43, 19.27),
    ("MF", "America/Marigot", 18.07, -63.08),
    ("MG", "Indian/Antananarivo", -18.92, 47.52),
    ("MH", "Pacific/Kwajalein", 9.08, 167.33),
    ("MH", "Pacific/Majuro", 7.15, 171.20),
    ("MK", "Europe/Skopje", 41.98, 21.43),
    ("ML", "Africa/Bamako", 12.65, -8.00),
    ("MM", "Asia/Yangon", 16.78, 96.17),
    ("MN", "Asia/Hovd", 48.02, 91.65),
    ("MN", "Asia/Ulaanbaatar", 47.92, 106.88),
    ("MO", "Asia/Macau", 22.20, 113.54),
    ("MP", "Pacific/Saipan", 15.20, 145.75),
    ("MQ", "America/Martinique", 14.60, -61.08),
    ("MR", "Africa/Nouakchott", 18.10, -15.95),
    ("MS", "America/Montserrat", 16.72, -62.22),
    ("MT", "Europe/Malta", 35.90, 14.52),
    ("MU", "Indian/Mauritius", -20.17, 57.50),
    ("MV", "Indian/Maldives", 4.17, 73.50),
    ("MW", "Africa/Blantyre", -15.78, 35.00),
    ("MX", "America/Bahia_Banderas", 20.80, -105.25),
    ("MX", "America/Cancun", 21.08, -86.77),
    ("MX", "America/Chihuahua", 28.63, -106.08),
    ("MX", "America/Ciudad_Juarez", 31.73, -106.48),
    ("MX", "America/Hermosillo", 29.07, -110.97),
    ("MX", "America/Matamoros", 25.83, -97.50),
    ("MX", "America/Mazatlan", 23.22, -106.42),
    ("MX", "America/Merida", 20.97, -89.62),
    ("MX", "America/Mexico_City", 19.40, -99.15),
    ("MX", "America/Monterrey", 25.67, -100.32),
    ("MX", "America/Ojinaga", 29.57, -104.42),
    ("MX", "America/Tijuana", 32.53, -117.02),
    ("MY", "Asia/Kuala_Lumpur", 3.17, 101.70),
    ("MY", "Asia/Kuching", 1.55, 110.33),
    ("MZ", "Africa/Maputo", -25.97, 32.58),
    ("NA", "Africa/Windhoek", -22.57, 17.10),
    ("NC", "Pacific/Noumea", -22.27, 166.45),
    ("NE", "Africa/Niamey", 13.52, 2.12),
    ("NF", "Pacific/Norfolk", -29.05, 167.97),
    ("NG", "Africa/Lagos", 6.45, 3.40),
    ("NI", "America/Managua", 12.15, -86.28),
    ("NL", "Europe/Amsterdam", 52.37, 4.90),
    ("NO", "Europe/Oslo", 59.92, 10.75),
    ("NP", "Asia/Kathmandu", 27.72, 85.32),
    ("NR", "Pacific/Nauru", -0.52, 166.92),
    ("NU", "Pacific/Niue", -19.02, -169.92),
    ("NZ", "Pacific/Auckland", -36.87, 174.77),
    ("NZ", "Pacific/Chatham", -43.95, -176.55),
    ("OM", "Asia/Muscat", 23.60, 58.58),
    ("PA", "America/Panama", 8.97, -79.53),
    ("PE", "America/Lima", -12.05, -77.05),
    ("PF", "Pacific/Gambier", -23.13, -134.95),
    ("PF", "Pacific/Marquesas", -9.00, -139.50),
    ("PF", "Pacific/Tahiti", -17.53, -149.57),
    ("PG", "Pacific/Bougainville", -6.22, 155.57),
    ("PG", "Pacific/Port_Moresby", -9.50, 147.17),
    ("PH", "Asia/Manila", 14.59, 120.97),
    ("PK", "Asia/Karachi", 24.87, 67.05),
    ("PL", "Europe/Warsaw", 52.25, 21.00),
    ("PM", "America/Miquelon", 47.05, -56.33),
    ("PN", "Pacific/Pitcairn", -25.07, -130.08),
    ("PR", "America/Puerto_Rico", 18.47, -66.11),
    ("PS", "Asia/Gaza", 31.50, 34.47),
    ("PS", "Asia/Hebron", 31.53, 35.09),
    ("PT", "Atlantic/Azores", 37.73, -25.67),
    ("PT", "Atlantic/Madeira", 32.63, -16.90),
    ("PT", "Europe/Lisbon", 38.72, -9.13),
    ("PW", "Pacific/Palau", 7.33, 134.48),
    ("PY", "America/Asuncion", -25.27, -57.67),
    ("QA", "Asia/Qatar", 25.28, 51.53),
    ("RE", "Indian/Reunion", -20.87, 55.47),
    ("RO", "Europe/Bucharest", 44.43, 26.10),
    ("RS", "Europe/Belgrade", 44.83, 20.50),
    ("RU", "Asia/Anadyr", 64.75, 177.48),
    ("RU", "Asia/Barnaul", 53.37, 83.75),
    ("RU", "Asia/Chita", 52.05, 113.47),
    ("RU", "Asia/Irkutsk", 52.27, 104.33),
    ("RU", "Asia/Kamchatka", 53.02, 158.65),
    ("RU", "Asia/Khandyga", 62.66, 135.55),
    ("RU", "Asia/Krasnoyarsk", 56.02, 92.83),
    ("RU", "Asia/Magadan", 59.57, 150.80),
    ("RU", "Asia/Novokuznetsk", 53.75, 87.12),
    ("RU", "Asia/Novosibirsk", 55.03, 82.92),
    ("RU", "Asia/Omsk", 55.00, 73.40),
    ("RU", "Asia/Sakhalin", 46.97, 142.70),
    ("RU", "Asia/Srednekolymsk", 67.47, 153.72),
    ("RU", "Asia/Tomsk", 56.50, 84.97),
    ("RU", "Asia/Ust-Nera", 64.56, 143.23),
    ("RU", "Asia/Vladivostok", 43.17, 131.93),
    ("RU", "Asia/Yakutsk", 62.00, 129.67),
    ("RU", "Asia/Yekaterinburg", 56.85, 60.60),
    ("RU", "Europe/Astrakhan", 46.35, 48.05),
    ("RU", "Europe/Kaliningrad", 54.72, 20.50),
    ("RU", "Europe/Kirov", 58.60, 49.65),
    ("RU", "Europe/Moscow", 55.76, 37.62),
    ("RU", "Europe/Samara", 53.20, 50.15),
    ("RU", "Europe/Saratov", 51.57, 46.03),
    ("RU", "Europe/Ulyanovsk", 54.33, 48.40),
    ("RU", "Europe/Volgograd", 48.73, 44.42),
    ("RW", "Africa/Kigali", -1.95, 30.07),
    ("SA", "Asia/Riyadh", 24.63, 46.72),
    ("SB", "Pacific/Guadalcanal", -9.53, 160.20),
    ("SC", "Indian/Mahe", -4.67, 55.47),
    ("SD", "Africa/Khartoum", 15.60, 32.53),
    ("SE", "Europe/Stockholm", 59.33, 18.05),
    ("SG", "Asia/Singapore", 1.28, 103.85),
    ("SH", "Atlantic/St_Helena", -15.92, -5.70),
    ("SI", "Europe/Ljubljana", 46.05, 14.52),
    ("SJ", "Arctic/Longyearbyen", 78.00, 16.00),
    ("SK", "Europe/Bratislava", 48.15, 17.12),
    ("SL", "Africa/Freetown", 8.50, -13.25),
    ("SM", "Europe/San_Marino", 43.92, 12.47),
    ("SN", "Africa/Dakar", 14.67, -17.43),
    ("SO", "Africa/Mogadishu", 2.07, 45.37),
    ("SR", "America/Paramaribo", 5.83, -55.17),
    ("SS", "Africa/Juba", 4.85, 31.62),
    ("ST", "Africa/Sao_Tome", 0.33, 6.73),
    ("SV", "America/El_Salvador", 13.70, -89.20),
    ("SX", "America/Lower_Princes", 18.05, -63.05),
    ("SY", "Asia/Damascus", 33.50, 36.30),
    ("SZ", "Africa/Mbabane", -26.30, 31.10),
    ("TC", "America/Grand_Turk", 21.47, -71.13),
    ("TD", "Africa/Ndjamena", 12.12, 15.05),
    ("TF", "Indian/Kerguelen", -49.35, 70.22),
    ("TG", "Africa/Lome", 6.13, 1.22),
    ("TH", "Asia/Bangkok", 13.75, 100.52),
    ("TJ", "Asia/Dushanbe", 38.58, 68.80),
    ("TK", "Pacific/Fakaofo", -9.37, -171.23),
    ("TL", "Asia/Dili", -8.55, 125.58),
    ("TM", "Asia/Ashgabat", 37.95, 58.38),
    ("TN", "Africa/Tunis", 36.80, 10.18),
    ("TO", "Pacific/Tongatapu", -21.13, -175.20),
    ("TR", "Europe/Istanbul", 41.02, 28.97),
    ("TT", "America/Port_of_Spain", 10.65, -61.52),
    ("TV", "Pacific/Funafuti", -8.52, 179.22),
    ("TW", "Asia/Taipei", 25.05, 121.50),
    ("TZ", "Africa/Dar_es_Salaam", -6.80, 39.28),
    ("UA", "Europe/Kyiv", 50.43, 30.52),
    ("UA", "Europe/Simferopol", 44.95, 34.10),
    ("UG", "Africa/Kampala", 0.32, 32.42),
    ("UM", "Pacific/Midway", 28.22, -177.37),
    ("UM", "Pacific/Wake", 19.28, 166.62),
    ("US", "America/Adak", 51.88, -176.66),
    ("US", "America/Anchorage", 61.22, -149.90),
    ("US", "America/Boise", 43.61, -116.20),
    ("US", "America/Chicago", 41.85, -87.65),
    ("US", "America/Denver", 39.74, -104.98),
    ("US", "America/Detroit", 42.33, -83.05),
    ("US", "America/Indiana/Indianapolis", 39.77, -86.16),
    ("US", "America/Indiana/Knox", 41.30, -86.62),
    ("US", "America/Indiana/Marengo", 38.38, -86.34),
    ("US", "America/Indiana/Petersburg", 38.49, -87.28),
    ("US", "America/Indiana/Tell_City", 37.95, -86.76),
    ("US", "America/Indiana/Vevay", 38.75, -85.07),
    ("US", "America/Indiana/Vincennes", 38.68, -87.53),
    ("US", "America/Indiana/Winamac", 41.05, -86.60),
    ("US", "America/Juneau", 58.30, -134.42),
    ("US", "America/Kentucky/Louisville", 38.25, -85.76),
    ("US", "America/Kentucky/Monticello", 36.83, -84.85),
    ("US", "America/Los_Angeles", 34.05, -118.24),
    ("US", "America/Menominee", 45.11, -87.61),
    ("US", "America/Metlakatla", 55.13, -131.58),
    ("US", "America/New_York", 40.71, -74.01),
    ("US", "America/Nome", 64.50, -165.41),
    ("US", "America/North_Dakota/Beulah", 47.26, -101.78),
    ("US", "America/North_Dakota/Center", 47.12, -101.30),
    ("US", "America/North_Dakota/New_Salem", 46.84, -101.41),
    ("US", "America/Phoenix", 33.45, -112.07),
    ("US", "America/Sitka", 57.18, -135.30),
    ("US", "America/Yakutat", 59.55, -139.73),
    ("US", "Pacific/Honolulu", 21.31, -157.86),
    ("UY", "America/Montevideo", -34.91, -56.21),
    ("UZ", "Asia/Samarkand", 39.67, 66.80),
    ("UZ", "Asia/Tashkent", 41.33, 69.30),
    ("VA", "Europe/Vatican", 41.90, 12.45),
    ("VC", "America/St_Vincent", 13.15, -61.23),
    ("VE", "America/Caracas", 10.50, -66.93),
    ("VG", "America/Tortola", 18.45, -64.62),
    ("VI", "America/St_Thomas", 18.35, -64.93),
    ("VN", "Asia/Ho_Chi_Minh", 10.75, 106.67),
    ("VU", "Pacific/Efate", -17.67, 168.42),
    ("WF", "Pacific/Wallis", -13.30, -176.17),
    ("WS", "Pacific/Apia", -13.83, -171.73),
    ("YE", "Asia/Aden", 12.75, 45.20),
    ("YT", "Indian/Mayotte", -12.78, 45.23),
    ("ZA", "Africa/Johannesburg", -26.25, 28.00),
    ("ZM", "Africa/Lusaka", -15.42, 28.28),
    ("ZW", "Africa/Harare", -17.83, 31.05),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vpn_exit_in_austria_rules_out_the_dubai_timezone() {
        // A UAE clock behind an Austrian VPN exit, 173 ms. Austria's floor is
        // 110 ms, so the leg to the exit had 63 ms, 71.7 with the RTT's 5%
        // margin; the UAE needs 80 (the best measured UAE - Vienna round trip
        // is 118 ms).
        let b = budget("AT", "AT", 173.0, "ws_tcp").unwrap();
        assert_eq!((b.exit_floor_ms, b.budget_ms), (110, 71.7));
        // Japan and Indonesia come within the margin's reach.
        for far in ["AE", "AU", "SG", "AR", "NZ"] {
            assert!(b.out_of_reach.contains(&far), "{far}");
        }
        for near in ["CZ", "DE", "SK", "HU", "IT", "RU", "TR", "IL", "US"] {
            assert!(!b.out_of_reach.contains(&near), "{near}");
        }
        // A direct client in Czechia: 140 ms against Czechia's 110. No Gulf
        // route to Czechia was measured, so light in fiber (24 ms) keeps the
        // UAE within reach.
        let direct = budget("CZ", "CZ", 140.0, "tcp").unwrap();
        assert!(!direct.out_of_reach.contains(&"AE"));
        assert!(direct.out_of_reach.contains(&"JP") && !direct.out_of_reach.contains(&"DE"));
        // A client really in the UAE through the same exit takes 118 + 140.
        assert!(
            !budget("AT", "AT", 258.0, "ws_tcp")
                .unwrap()
                .out_of_reach
                .contains(&"AE")
        );
    }

    #[test]
    fn the_floor_is_this_servers_own() {
        use crate::geo_rtt::{ServerLocation, at_location};
        // The same exit seen from Kuala Lumpur: 196 ms, 205.8 with its margin.
        // Against Mumbai's Austrian floor (110) 95.8 ms are left and the UAE
        // (80) stays within reach; against the host's own (135) 70.8 are, and
        // the UAE is out.
        let mumbai = budget("AT", "AT", 196.0, "ws_tcp").unwrap();
        assert_eq!((mumbai.exit_floor_ms, mumbai.budget_ms), (110, 95.8));
        assert!(!mumbai.out_of_reach.contains(&"AE"));
        let kl = at_location(Some(ServerLocation::KualaLumpur), || {
            budget("AT", "AT", 196.0, "ws_tcp")
        })
        .unwrap();
        assert_eq!((kl.exit_floor_ms, kl.budget_ms), (135, 70.8));
        assert!(kl.out_of_reach.contains(&"AE") && !kl.out_of_reach.contains(&"CZ"));
        // No measured bands, no budget.
        assert_eq!(
            at_location(None, || budget("AT", "AT", 196.0, "ws_tcp")),
            None
        );
    }

    #[test]
    fn a_servers_leg_floor_is_light_from_the_nearest_anchor() {
        const KUALA_LUMPUR: (f64, f64) = (3.14, 101.69);
        let floor = |cc| server_leg_floor_ms(cc, KUALA_LUMPUR).unwrap();
        // Taipei 3,240 km away, Muscat 5,140, Darwin (not Sydney) 3,660;
        // Malaysia itself and Singapore within the reach.
        assert!((22.0..23.0).contains(&floor("TW")), "{}", floor("TW"));
        assert!((41.0..42.0).contains(&floor("OM")), "{}", floor("OM"));
        assert!((26.0..27.0).contains(&floor("AU")), "{}", floor("AU"));
        assert_eq!((floor("MY"), floor("SG")), (0.0, 0.0));
        assert_eq!(server_leg_floor_ms("XK", KUALA_LUMPUR), None);
    }

    #[test]
    fn no_floor_is_above_a_round_trip_measured_on_that_path() {
        // (client, exit, ms): the fastest probe to Vienna, Frankfurt, London or
        // Athens, and well-known submarine corridors' best data-centre round
        // trips.
        for (origin, exit, ms) in [
            ("AE", "AT", 117.6),
            ("AE", "DE", 127.4),
            ("AE", "GB", 130.2),
            ("AE", "GR", 152.8),
            ("BH", "DE", 93.5),
            ("KW", "DE", 82.0),
            ("KW", "GB", 90.5),
            ("OM", "GB", 120.8),
            ("QA", "GB", 99.9),
            ("QA", "DE", 107.0),
            ("SA", "DE", 66.7),
            ("SA", "GB", 75.9),
            ("SA", "AT", 87.2),
            ("IR", "AT", 83.6),
            ("IR", "DE", 84.0),
            ("IR", "GB", 94.1),
            ("IL", "GB", 56.4),
            ("IL", "AT", 60.3),
            ("TR", "DE", 38.1),
            ("CY", "GR", 20.3),
            ("EG", "AT", 64.3),
            ("MA", "AT", 45.6),
            ("RU", "AT", 42.2),
            ("IN", "AT", 144.6),
            ("US", "AT", 101.0),
            ("SG", "AT", 152.6),
            ("JP", "AT", 216.9),
            ("ZA", "AT", 185.9),
            ("BR", "AT", 200.5),
            ("KE", "AT", 126.5),
            ("NG", "AT", 114.4),
            ("US", "GB", 65.0),
            ("JP", "US", 85.0),
            ("AU", "US", 138.0),
            ("SG", "JP", 65.0),
            ("SG", "IN", 30.0),
            ("BR", "PT", 60.0),
        ] {
            let floor = leg_floor_ms(origin, exit).unwrap();
            assert!(
                floor <= ms,
                "{origin} - {exit}: floor {floor:.1} above {ms}"
            );
        }
    }

    #[test]
    fn the_measured_gulf_routes_bound_only_the_clients_side() {
        // A VPN's "virtual" UAE location may be a server in Frankfurt: a
        // German client behind it keeps the physics bound.
        let gulf = leg_floor_ms("AE", "DE").unwrap();
        let physics = leg_floor_ms("DE", "AE").unwrap();
        assert!(gulf > 80.0 && physics < 30.0, "{gulf} {physics}");
        // Outside Europe the UAE has the physics bound too.
        assert!(leg_floor_ms("AE", "IN").unwrap() < 1.0);
    }

    #[test]
    fn the_slow_gulf_routes_bound_only_the_exits_they_were_measured_to() {
        // The Gulf's cables land at Marseille and in Sicily, unmeasured: from
        // Frankfurt's 66.7 and 93.5 ms less the hop there, Jeddah and Manama
        // sit ~55 and ~81 ms from Marseille, Dubai ~95. France and Italy keep
        // the physics bound.
        for (origin, exit, ms) in [
            ("SA", "FR", 55.0),
            ("BH", "FR", 81.0),
            ("AE", "FR", 95.0),
            ("QA", "IT", 60.0),
            ("AE", "IT", 80.0),
        ] {
            let floor = leg_floor_ms(origin, exit).unwrap();
            assert!(floor < ms - 15.0, "{origin} - {exit}: {floor:.1}");
        }
        // A Saudi visitor on a Marseille exit (55 + 100 ms) keeps Saudi Arabia.
        assert!(
            !budget("FR", "FR", 155.0, "app")
                .unwrap()
                .out_of_reach
                .contains(&"SA")
        );
        // The measured exits keep the routed bound.
        for exit in SLOW_TO_EUROPE_EXITS {
            assert!(leg_floor_ms("AE", exit).unwrap() > 55.0, "{exit}");
        }
    }

    #[test]
    fn each_exits_legs_are_worked_out_once() {
        for (exit, budget_ms) in [("AT", 63.0), ("US", 40.0), ("RU", 0.0), ("AU", 120.0)] {
            let direct: Vec<_> = countries()
                .iter()
                .copied()
                .filter(|cc| leg_floor_ms(cc, exit).is_some_and(|floor| floor > budget_ms))
                .collect();
            assert_eq!(out_of_reach(exit, budget_ms), direct, "{exit}");
            let first = legs_to(exit).unwrap().as_ptr();
            assert_eq!(legs_to(exit).unwrap().as_ptr(), first, "{exit}");
        }
        assert_eq!(countries().len(), COUNTRIES);
        assert!(out_of_reach("XK", 0.0).is_empty());
    }

    #[test]
    fn a_regional_profile_moves_the_floor_and_not_the_exit() {
        let own = budget("DE", "DE", 150.0, "tcp").unwrap();
        let regional = budget("DE", "AT", 150.0, "tcp").unwrap();
        let austria = budget("AT", "AT", 150.0, "tcp").unwrap();
        assert_eq!(regional.exit_cc, "DE");
        assert_eq!(regional.exit_floor_ms, austria.exit_floor_ms);
        assert_ne!(regional.exit_floor_ms, own.exit_floor_ms);
        assert_eq!(
            regional.out_of_reach,
            out_of_reach("DE", regional.budget_ms)
        );
        assert_eq!(budget("DE", "ZZ", 150.0, "tcp"), None);
    }

    #[test]
    fn the_exit_and_its_neighbours_stay_within_any_budget() {
        // Germany's floor is 100 ms: 95 ms, plus its 5% margin, leaves none.
        let none = budget("DE", "DE", 95.0, "tcp").unwrap();
        assert_eq!(none.budget_ms, 0.0);
        assert!(!none.out_of_reach.contains(&"DE"));
        for near in ["AT", "CZ", "NL", "PL", "FR", "CH", "DK"] {
            assert!(!none.out_of_reach.contains(&near), "{near}");
        }
        let mut sorted = none.out_of_reach.clone();
        sorted.sort();
        assert_eq!(sorted, none.out_of_reach);
        // A country without a profile gives no budget; one without anchors
        // (Kosovo) is never out of reach.
        assert_eq!(budget("ZZ", "ZZ", 120.0, "tcp"), None);
        assert_eq!(leg_floor_ms("XK", "AU"), None);
        assert!(
            !budget("AU", "AU", 300.0, "tcp")
                .unwrap()
                .out_of_reach
                .contains(&"XK")
        );
    }

    #[test]
    fn every_country_has_anchors_on_the_globe() {
        assert!(
            ZONE_CITIES.windows(2).all(|w| w[0].0 <= w[1].0),
            "sorted for anchors()"
        );
        let countries = ZONE_CITIES.chunk_by(|a, b| a.0 == b.0).count();
        assert_eq!(countries, 247);
        let zones = ZONE_CITIES.iter().map(|&(cc, _, lat, lon)| (cc, lat, lon));
        for (cc, lat, lon) in zones.chain(HUBS.iter().copied()) {
            assert!(
                cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_uppercase()),
                "{cc}"
            );
            assert!(
                (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon),
                "{cc}"
            );
        }
        for (cc, _, _) in HUBS {
            assert!(anchors(cc).count() > 1, "{cc} has no zone city");
        }
        for (cc, _) in SLOW_TO_EUROPE {
            assert!(crate::geo_rtt::expected_band(cc).is_some(), "{cc}");
        }
        // Each zone finds its own country, so no two share a city name.
        for (cc, tz, _, _) in ZONE_CITIES {
            assert_eq!(country_of_zone(tz), Some(*cc), "{tz}");
        }
        for (old, cc) in [
            ("Africa/Asmera", "ER"),
            ("America/Buenos_Aires", "AR"),
            ("America/Coral_Harbour", "CA"),
            ("Pacific/Enderbury", "KI"),
            ("Pacific/Ponape", "FM"),
            ("Pacific/Truk", "FM"),
            ("Asia/Calcutta", "IN"),
            ("Asia/Katmandu", "NP"),
            ("Asia/Rangoon", "MM"),
            ("Asia/Saigon", "VN"),
            ("Atlantic/Faeroe", "FO"),
            ("America/Godthab", "GL"),
            ("Europe/Kiev", "UA"),
        ] {
            assert_eq!(country_of_zone(old), Some(cc), "{old}");
        }
        assert_eq!(country_of_zone("UTC"), None);
        assert_eq!(country_of_zone("Etc/UTC"), None);
        // Vienna - Dubai, 4,235 km.
        let km = great_circle_km((48.22, 16.33), (25.30, 55.30));
        assert!((km - 4_235.0).abs() < 5.0, "{km}");
    }
}
