//! IP → ASN / hosting-provider lookup for datacenter detection.
//!
//! A request that claims to be a desktop/mobile **browser** but originates from
//! a cloud/hosting **ASN** (AWS, GCP, Azure, OVH, Hetzner, DigitalOcean, …) is
//! suspicious: people browse from residential/mobile/business-ISP networks,
//! while scrapers, headless fleets and most commercial proxies run on hosting
//! IPs.
//!
//! Backed by MaxMind GeoLite2-ASN. Missing/unreadable DB is **non-fatal** — the
//! check stays dormant (fail-open), exactly like [`crate::geo_rtt::GeoDb`].
//!
//! Datacenter classification combines two cheap, robust tests:
//!   * a curated set of well-known hosting/cloud **ASN numbers**, and
//!   * case-insensitive **org-name** keyword matching (covers the long tail of
//!     hosting providers not in the number list).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use maxminddb::{Reader, geoip2};

/// Well-known hosting/cloud ASNs (the high-volume offenders). Not exhaustive —
/// the org-keyword pass below catches the rest.
const HOSTING_ASNS: &[u32] = &[
    16509, 14618, // Amazon AWS
    15169, 396982, // Google / Google Cloud
    8075,   // Microsoft / Azure
    16276,  // OVH
    24940,  // Hetzner
    14061,  // DigitalOcean
    63949,  // Akamai / Linode
    20473,  // Vultr / Choopa
    60781, 19318, 30633, // LeaseWeb (NL / US / other)
    51167, // Contabo
    31898, // Oracle Cloud
    45102, 37963, // Alibaba / Aliyun
    132203, 45090,  // Tencent
    9009,   // M247
    12876,  // Scaleway / Online SAS
    199524, // G-Core
    13335,  // Cloudflare (origin from here = worker/proxy, not a human browser)
    35916,  // MULTACOM
];

/// Lowercased substrings that mark a hosting/cloud org. Each one was checked
/// against every organisation in GeoLite2-ASN: none of them names an access
/// ISP. Short or ambiguous names are whole words instead ([`HOSTING_WORDS`]).
const HOSTING_KEYWORDS: &[&str] = &[
    "oracle",
    "hetzner",
    "digitalocean",
    "linode",
    "vultr",
    "leaseweb",
    "contabo",
    "alibaba",
    "aliyun",
    "tencent",
    "scaleway",
    "g-core",
    "gcore",
    "choopa",
    "datacamp",
    "m247",
    "cloudflare",
    "akamai",
    "fastly",
    "hosting",
    "hostng",
    "datacenter",
    "data center",
    "colocation",
    "server",
    "vps",
    "cloud",
    "dedicated",
    "quadranet",
    "psychz",
    "the constant company",
    "frantech",
    "buyvm",
    "hostwinds",
    "ovhcloud",
    "upcloud",
    "kamatera",
    "ionos",
    "godaddy",
    // Hosting brands VPN exits lease space from. Each, as a substring and as a
    // whole word, names only that company's orgs in GeoLite2-ASN. No VPN
    // company's own name: a list of them goes stale and says nothing of the
    // connection.
    "hostroyale",
    "clouvider",
    "zenlayer",
    "tzulo",
    // The whole phrase: "blix" alone is in Publix Super Markets.
    "blix solutions",
];

/// Hosting names that must be a whole word of the org, with words that undo
/// them. As substrings they match access networks: "aws" in Polish place names
/// (Puławska, Oławska), "azure" in a surname (Mazurek), "amazon" in Brazilian
/// ISPs (Amazonia Telecom), "google" in Google Fiber.
const HOSTING_WORDS: &[(&str, &[&str])] = &[
    (
        "amazon",
        &[
            "telecom",
            "telecomunicacoes",
            "internet",
            "digital",
            "servicos",
        ],
    ),
    ("aws", &[]),
    ("google", &["fiber"]),
    ("microsoft", &[]),
    ("azure", &[]),
    ("ovh", &[]),
    ("xtom", &[]),
];

/// "colo" as its own word or a colocation brand (firstcolo, zColo, ColoHouse,
/// Cologix), not the start of Colombia, Colorado, colon or Cologuard: as a
/// substring it matches Colombian and German (NetCologne) access networks.
fn colo_word(word: &str) -> bool {
    word == "colo"
        || word.ends_with("colo")
        || (word.starts_with("colo")
            && !["colom", "color", "colon", "cologu", "colos"]
                .iter()
                .any(|p| word.starts_with(p)))
}

/// GeoLite2-ASN reader; cloneable (shared `Arc`). `None` ⇒ DB unavailable.
#[derive(Clone)]
pub struct AsnDb(Option<Arc<Reader<Vec<u8>>>>);

/// The oldest build `AsnDb::unlisted` reads a missing record from. Space
/// announced after the build has none, an access network's new block as
/// much as a VPN's, and the share grows every week the file is not updated
/// (MaxMind rebuilds GeoLite2 twice a week); past this a missing record says
/// nothing, as a missing database does.
const UNLISTED_MAX_AGE: Duration = Duration::from_secs(35 * 86_400);

/// Resolved ASN info for an IP.
#[derive(Debug, Clone, Default)]
pub struct AsnInfo {
    pub number: Option<u32>,
    pub org: Option<String>,
    /// True when the ASN/org looks like a cloud/hosting provider.
    pub datacenter: bool,
    /// `datacenter` rests on the org name alone, not on a listed hosting ASN:
    /// an access ISP can be named like a hoster (see `rdns::keeps_datacenter`).
    pub by_name_only: bool,
    /// Prefix length of the matched allocation block in the ASN DB.
    /// **Informational only, not scored**: GeoLite2-ASN fragments residential
    /// ISPs into micro-blocks too, so a tiny (/29+) block does not tell a
    /// boutique VPN or BYOIP from an ordinary ISP fragment.
    pub prefix_len: Option<u8>,
}

impl AsnDb {
    /// When the database was built, Unix seconds.
    pub(crate) fn built(&self) -> Option<u64> {
        let built = self.0.as_ref()?.metadata().build_time().ok()?;
        let since = built.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(since.as_secs())
    }

    /// Load `GeoLite2-ASN.mmdb`. A missing/unreadable DB disables the check.
    /// No database: every lookup fails open, as when the file is missing,
    /// without the startup log line.
    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self(None)
    }

    /// An IPv4 database built a day ago with one record, AS64496 "Example
    /// Access ISP", for 0.0.0.0/1, and none for 128.0.0.0/1.
    #[cfg(test)]
    pub(crate) fn lower_half_listed() -> Self {
        Self::lower_half_listed_built(SystemTime::now() - Duration::from_secs(86_400))
    }

    /// [`Self::lower_half_listed`] with the build time `built`.
    #[cfg(test)]
    pub(crate) fn lower_half_listed_built(built: SystemTime) -> Self {
        Self::lower_half_of("Example Access ISP", built)
    }

    /// [`Self::lower_half_listed`] under another organisation's name.
    #[cfg(test)]
    pub(crate) fn lower_half_of(org: &str, built: SystemTime) -> Self {
        Self::lower_half_record(64496, org, built)
    }

    #[cfg(test)]
    pub(crate) fn lower_half_numbered(number: u16, org: &str) -> Self {
        Self::lower_half_record(number, org, SystemTime::now())
    }

    #[cfg(test)]
    fn lower_half_record(number: u16, org: &str, built: SystemTime) -> Self {
        let mut record = vec![0xe2]; // a map of two
        mmdb_string(&mut record, "autonomous_system_number");
        record.push(0xc2); // uint32 in two bytes
        record.extend(number.to_be_bytes());
        mmdb_string(&mut record, "autonomous_system_organization");
        mmdb_string(&mut record, org);
        let db = lower_half_mmdb("GeoLite2-ASN", built, &record);
        Self(Some(Arc::new(Reader::from_source(db).unwrap())))
    }

    pub fn open(path: &str) -> Self {
        match Reader::open_readfile(path) {
            Ok(reader) => {
                eprintln!("ASN: loaded {path}");
                if !fresh(&reader) {
                    eprintln!(
                        "ASN: {path} was built at epoch {}, over {} days ago; a missing record is not scored until it is updated",
                        reader.metadata().build_epoch,
                        UNLISTED_MAX_AGE.as_secs() / 86_400
                    );
                }
                AsnDb(Some(Arc::new(reader)))
            }
            Err(e) => {
                eprintln!("ASN: {path} unavailable ({e}); datacenter check disabled");
                AsnDb(None)
            }
        }
    }

    /// The database is loaded, built within [`UNLISTED_MAX_AGE`], and has no
    /// record for `ip`, a public unicast address: unannounced or newly leased
    /// space (the records cover about 72% of IPv4, about what BGP carries).
    /// Private and reserved space has no record either, so it never counts, nor
    /// does a missing or stale database.
    pub fn unlisted(&self, ip: IpAddr) -> bool {
        let Some(reader) = self.0.as_ref().filter(|r| fresh(r)) else {
            return false;
        };
        let unicast = match ip {
            // Not multicast or class E, nor IETF protocol assignments.
            IpAddr::V4(v4) => v4.octets()[0] < 224 && v4.octets()[..3] != [192, 0, 0],
            // Global unicast, not 6to4.
            IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000 && v6.segments()[0] != 0x2002,
        };
        unicast
            && crate::bot_score::is_public_ip(ip)
            && reader.lookup(ip).is_ok_and(|r| !r.has_data())
    }

    /// Look up ASN number + org for `ip` and classify hosting/datacenter.
    /// Returns `None` only when the DB is absent or the IP doesn't resolve.
    pub fn lookup(&self, ip: IpAddr) -> Option<AsnInfo> {
        let reader = self.0.as_ref()?;
        let result = reader.lookup(ip).ok()?;
        // Matched-block prefix length (network() adjusts a v4-in-v6 DB back to the
        // real v4 prefix). Best-effort — absent on error.
        let prefix_len = result.network().ok().map(|n| n.prefix());
        let asn: geoip2::Asn = result.decode().ok()??;
        let number = asn.autonomous_system_number;
        let org = asn.autonomous_system_organization.map(|s| s.to_owned());
        let datacenter = is_datacenter(number, org.as_deref());
        let by_name_only = datacenter && !is_datacenter(number, None);
        Some(AsnInfo {
            number,
            org,
            datacenter,
            by_name_only,
            prefix_len,
        })
    }
}

/// The database was built within [`UNLISTED_MAX_AGE`] (a build time ahead of
/// the clock counts as new).
fn fresh(reader: &Reader<Vec<u8>>) -> bool {
    SystemTime::now()
        // An unreadable build time counts as old, which turns the rule off.
        .duration_since(
            reader
                .metadata()
                .build_time()
                .unwrap_or(SystemTime::UNIX_EPOCH),
        )
        .unwrap_or_default()
        <= UNLISTED_MAX_AGE
}

/// Well-known **public DNS** provider org keywords. A recursive resolver from one
/// of these is a legitimate anycast public resolver (its geo/hosting-ASN says
/// nothing about the user), so the DNS-leak check must NOT flag it — this is the
/// carve-out that stops 8.8.8.8/1.1.1.1/9.9.9.9 being false-positive leaks.
// shortcut: matches the network owner's name, so a public resolver hosted in a
// partner's network is still flagged; match resolver prefixes if that matters.
const PUBLIC_DNS_KEYWORDS: &[&str] = &[
    "google",
    "cloudflare",
    "quad9",
    "woodynet", // AS42, which Quad9 queries from
    "opendns",
    "cisco umbrella",
    "neustar",
    "ultradns",
    "comodo",
    "cleanbrowsing",
    "adguard",
    "nextdns",
    "controld",
    "control d",
    "dns.watch",
    "verisign",
    "level 3",
    "level3",
    "he.net",
    "hurricane electric",
];

/// True when an ASN org string looks like a well-known public DNS provider.
pub fn is_public_dns(org: Option<&str>) -> bool {
    match org {
        Some(o) => {
            let lo = o.to_ascii_lowercase();
            PUBLIC_DNS_KEYWORDS.iter().any(|k| lo.contains(k))
        }
        None => false,
    }
}

/// Classify an ASN/org as hosting/datacenter via the number list or org keywords.
fn is_datacenter(asn: Option<u32>, org: Option<&str>) -> bool {
    if let Some(n) = asn
        && n != 0
        && HOSTING_ASNS.contains(&n)
    {
        return true;
    }
    let Some(org) = org else {
        return false;
    };
    let lo = org.to_ascii_lowercase();
    if HOSTING_KEYWORDS.iter().any(|k| lo.contains(k)) {
        return true;
    }
    let words: Vec<&str> = lo
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    HOSTING_WORDS
        .iter()
        .any(|(name, unless)| words.contains(name) && !unless.iter().any(|u| words.contains(u)))
        || words.iter().any(|w| colo_word(w))
}

/// A MaxMind DB string.
#[cfg(test)]
pub(crate) fn mmdb_string(out: &mut Vec<u8>, s: &str) {
    match s.len() {
        n @ 0..29 => out.push(0x40 | n as u8),
        n => out.extend([0x40 | 29, (n - 29) as u8]),
    }
    out.extend(s.as_bytes());
}

/// An IPv4 MaxMind DB of `database_type` built at `built` with one record,
/// the encoded map `record`, for 0.0.0.0/1, and none for 128.0.0.0/1.
#[cfg(test)]
pub(crate) fn lower_half_mmdb(database_type: &str, built: SystemTime, record: &[u8]) -> Vec<u8> {
    // MaxMind DB format 2.0: a one-node search tree of 24-bit records
    // (left: the data at offset 0, past the node count and the 16-byte
    // separator; right: the node count, no data), the data section, then
    // the metadata after its marker.
    let mut db = vec![0, 0, 17, 0, 0, 1];
    db.extend([0; 16]);
    db.extend(record);
    db.extend(b"\xab\xcd\xefMaxMind.com");
    db.push(0xe9); // a map of nine
    mmdb_string(&mut db, "binary_format_major_version");
    db.extend([0xa1, 2]); // uint16
    mmdb_string(&mut db, "binary_format_minor_version");
    db.push(0xa0);
    mmdb_string(&mut db, "build_epoch");
    // uint64 (extended type 9), big-endian without leading zero bytes.
    let epoch = built
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let bytes = epoch.to_be_bytes();
    let skip = (epoch.leading_zeros() / 8) as usize;
    db.extend([(8 - skip) as u8, 0x02]);
    db.extend(&bytes[skip..]);
    mmdb_string(&mut db, "database_type");
    mmdb_string(&mut db, database_type);
    mmdb_string(&mut db, "description");
    db.push(0xe0);
    mmdb_string(&mut db, "ip_version");
    db.extend([0xa1, 4]);
    mmdb_string(&mut db, "languages");
    db.extend([0x00, 0x04]); // an empty array (extended type 11)
    mmdb_string(&mut db, "node_count");
    db.extend([0xc1, 1]);
    mmdb_string(&mut db, "record_size");
    db.extend([0xa1, 24]);
    db
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datacenter_by_asn_number() {
        assert!(is_datacenter(Some(16509), None)); // AWS
        assert!(is_datacenter(Some(24940), None)); // Hetzner
        assert!(!is_datacenter(Some(3320), None)); // Deutsche Telekom (residential)
        assert!(!is_datacenter(Some(0), None));
        assert!(!is_datacenter(None, None));
    }

    #[test]
    fn datacenter_by_org_keyword() {
        assert!(is_datacenter(Some(99999), Some("DigitalOcean, LLC")));
        assert!(is_datacenter(None, Some("Hetzner Online GmbH")));
        assert!(is_datacenter(None, Some("Some Cloud Hosting Ltd")));
        assert!(!is_datacenter(None, Some("Comcast Cable Communications")));
        assert!(!is_datacenter(None, Some("Vodafone Mobile")));
    }

    #[test]
    fn access_networks_with_hosting_like_names_are_not_datacenters() {
        // Names the keywords would match as substrings.
        for org in [
            "COLOMBIA TELECOMUNICACIONES S.A. ESP BIC",
            "Colombia Movil",
            "Telmex Colombia S.A.",
            "NetCologne Gesellschaft fur Telekommunikation mbH",
            "University of Colorado Denver",
            "Google Fiber Inc.",
            "1&1 Versatel GmbH",
            "AMAZONIA TELECOMUNICACOES LTDA",
            "AMAZON+ SERVICOS DE INTERNET LTDA",
            "Pulawska Spoldzielnia Mieszkaniowa",
            "GTnet sp.j. Tomasz Gajewski Grzegorz Mazurek",
            "COMUNICACION CONSTANTE S.A",
        ] {
            assert!(!is_datacenter(None, Some(org)), "{org}");
        }
        for org in [
            "Amazon.com, Inc.",
            "Amazon Data Services Ireland Ltd",
            "Google LLC",
            "Google Cloud EMEA Ltd",
            "Microsoft Corporation",
            "OVH SAS",
            "The Constant Company, LLC",
            "firstcolo GmbH",
            "zColo",
            "Cologix, Inc",
            "ColoHouse LLC",
            "Colocation America Corporation",
            "Hostinger International Limited",
        ] {
            assert!(is_datacenter(None, Some(org)), "{org}");
        }
    }

    #[test]
    fn hoster_brand_keywords_classify() {
        for org in [
            "HostRoyale Technologies Pvt Ltd",
            "HostRoyale LLC",
            "Clouvider Limited",
            "ZENLAYER TECNOLOGIAS LTDA",
            "Zenlayer Inc",
            "xTom GmbH",
            "xTom Global Telecom Inc.",
            "tzulo, inc.",
            "Blix Solutions AS",
        ] {
            assert!(is_datacenter(None, Some(org)), "{org}");
        }
        // "xtom" only as a whole word, Blix only as its company's name; and no
        // VPN company's own name (`HOSTING_KEYWORDS` is not a VPN list).
        for org in [
            "Mxtomedia Ltd",
            "Publix Super Markets, Inc.",
            "PacketHub S.A.",
            "31173 Services AB",
            "Proton AG",
            "Mullvad VPN AB",
        ] {
            assert!(!is_datacenter(None, Some(org)), "{org}");
        }
    }

    #[test]
    fn public_dns_carveout() {
        assert!(is_public_dns(Some("Google LLC")));
        assert!(is_public_dns(Some("Cloudflare, Inc.")));
        assert!(is_public_dns(Some("Quad9")));
        assert!(is_public_dns(Some("WoodyNet, Inc.")));
        assert!(is_public_dns(Some("AdGuard Software Limited")));
        assert!(!is_public_dns(Some("Deutsche Telekom AG")));
        assert!(!is_public_dns(Some("Hetzner Online GmbH")));
        assert!(!is_public_dns(None));
    }

    #[test]
    fn missing_db_is_fail_open() {
        let db = AsnDb::open("/nonexistent/GeoLite2-ASN.mmdb");
        assert!(db.lookup("8.8.8.8".parse().unwrap()).is_none());
        assert!(!db.unlisted("198.41.0.4".parse().unwrap()));
    }

    #[test]
    fn only_public_space_without_a_record_is_unlisted() {
        let db = AsnDb::lower_half_listed();
        let info = db.lookup("8.8.8.8".parse().unwrap()).unwrap();
        assert_eq!(info.number, Some(64496));
        assert!(!db.unlisted("8.8.8.8".parse().unwrap()));
        assert!(db.lookup("198.41.0.4".parse().unwrap()).is_none());
        assert!(db.unlisted("198.41.0.4".parse().unwrap()));
        // No record, but not public unicast space; and an IPv6 address an
        // IPv4 database cannot look up.
        for ip in [
            "192.168.1.10",
            "198.51.100.7",
            "198.18.0.1",
            "192.0.0.1",
            "224.0.0.251",
            "240.0.0.1",
            "255.255.255.255",
            "2001:db8::1",
        ] {
            assert!(!db.unlisted(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn a_stale_database_lists_nothing_as_unlisted() {
        // In a stale build every block announced since has no record, an access
        // network's as much as a VPN's. Records still answer.
        let day = Duration::from_secs(86_400);
        let exit: IpAddr = "198.41.0.4".parse().unwrap();
        for (age, unlisted) in [(0, true), (34, true), (36, false), (136, false)] {
            let db = AsnDb::lower_half_listed_built(SystemTime::now() - day * age);
            assert_eq!(db.unlisted(exit), unlisted, "built {age} days ago");
            let info = db.lookup("8.8.8.8".parse().unwrap()).unwrap();
            assert_eq!(info.number, Some(64496), "built {age} days ago");
        }
        // A build time ahead of the clock (a skewed clock) is new.
        let db = AsnDb::lower_half_listed_built(SystemTime::now() + day);
        assert!(db.unlisted(exit));
    }
}
