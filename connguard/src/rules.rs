//! Rules of the built-in proxy (`rules` in `guard.json`): who is let in,
//! blocked, redirected, slowed down or asked for a second step. From top to
//! bottom, the first rule that applies decides. What only the check can tell
//! (VPN, proxy) is unknown before it, so a rule applies, does not, or is open.
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::drops::HTTPS_PORT;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Action {
    /// No check, straight to the site.
    Allow,
    Block,
    Redirect,
    /// A second step, also for a visitor the check finds nothing against.
    Challenge,
    /// A 429 above `per_minute` requests of one address; the next rules decide
    /// about the rest.
    Limit,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Network {
    Hosting,
    Tor,
    Vpn,
    Proxy,
    Relay,
    /// The check passed without measuring the visitor's network in full.
    Unknown,
}

/// As the User-Agent says.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Os {
    Windows,
    Macos,
    Ios,
    Android,
    Linux,
    Chromeos,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Client {
    Browser,
    /// The address's names in DNS confirm what the User-Agent says.
    SearchEngine,
    FakeSearchEngine,
    AiCrawler,
    Crawler,
    Tool,
}

/// An address or a prefix.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Net {
    ip: IpAddr,
    prefix: u8,
}

fn bits_of(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v4) => (u128::from(v4.to_bits()), 32),
        IpAddr::V6(v6) => (v6.to_bits(), 128),
    }
}

impl Net {
    pub(crate) fn contains(self, ip: IpAddr) -> bool {
        let ((net, width), (ip, other)) = (bits_of(self.ip), bits_of(ip));
        let masked = |bits: u128| bits.checked_shr(u32::from(width - self.prefix));
        width == other && masked(net) == masked(ip)
    }
}

impl TryFrom<String> for Net {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let (ip, prefix) = match text.split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix)),
            None => (text.as_str(), None),
        };
        ip.parse::<IpAddr>()
            .ok()
            .and_then(|ip| {
                let width = bits_of(ip).1;
                let prefix = prefix.map_or(Some(width), |p| p.parse().ok())?;
                (prefix <= width).then_some(Net { ip, prefix })
            })
            .ok_or_else(|| format!("{text:?} is no address or prefix"))
    }
}

impl From<Net> for String {
    fn from(net: Net) -> String {
        match net.prefix == bits_of(net.ip).1 {
            true => net.ip.to_string(),
            false => format!("{}/{}", net.ip, net.prefix),
        }
    }
}

/// Seconds since 1970, in JSON a date and time with its offset (RFC 3339).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Moment(i64);

impl TryFrom<String> for Moment {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        OffsetDateTime::parse(&text, &Rfc3339)
            .ok()
            .map(|at| Self(at.unix_timestamp()))
            // A year RFC 3339 has no room for could not be read again.
            .filter(|at| !String::from(*at).is_empty())
            .ok_or_else(|| format!("{text:?} is no time like 2027-01-31T18:00:00+01:00"))
    }
}

impl From<Moment> for String {
    fn from(at: Moment) -> String {
        OffsetDateTime::from_unix_timestamp(at.0)
            .ok()
            .and_then(|at| at.format(&Rfc3339).ok())
            .unwrap_or_default()
    }
}

/// An empty list would match everybody or nobody: it is a mistake either way.
fn filled<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Vec<T>, D::Error> {
    let list = Vec::deserialize(from)?;
    match list.is_empty() {
        true => Err(serde::de::Error::custom("a condition needs a value")),
        false => Ok(list),
    }
}

macro_rules! conditions {
    ($($(#[$doc:meta])* $name:ident: $kind:ty),* $(,)?) => {
        /// Each field asks for any of its values.
        #[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
        #[serde(default, deny_unknown_fields)]
        pub(crate) struct Conditions {
            $(
                $(#[$doc])*
                #[serde(deserialize_with = "filled", skip_serializing_if = "Vec::is_empty")]
                pub(crate) $name: Vec<$kind>,
            )*
        }

        impl Conditions {
            fn is_empty(&self) -> bool {
                $(self.$name.is_empty())&&*
            }
        }
    };
}

conditions! {
    /// ISO 3166-1 alpha-2, and `ZZ` for an address the database does not have.
    country: String,
    asn: u32,
    ip: Net,
    network: Network,
    os: Os,
    client: Client,
    /// A name, or `*.example.com` for all names below it.
    host: String,
    /// Exact, or everything below one ending in `/`.
    path: String,
    method: String,
    /// Any part of the User-Agent, in either case.
    user_agent: String,
}

/// Every code GeoIP databases use; `UK` for `GB` would never match.
pub(crate) const COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW ZZ";

impl Conditions {
    fn check(&self) -> Result<(), String> {
        if let Some(code) = self
            .country
            .iter()
            .find(|code| code.len() != 2 || !COUNTRIES.split(' ').any(|c| c == code.as_str()))
        {
            return Err(format!("{code:?} is no country code like GB"));
        }
        if !self.path.iter().all(|path| path.starts_with('/')) {
            return Err("a path must start with /".into());
        }
        // A visit is remembered with the first 4,096 characters of its path.
        // Each of them may be encoded three times, as `%252561`.
        if self.path.iter().any(|path| path.len() > 400) {
            return Err("a path has at most 400 characters".into());
        }
        // Requests do not have them, so the rule would never apply.
        let odd = |path: &String| {
            !path.is_ascii() || path.split('/').any(|segment| matches!(segment, "." | ".."))
        };
        if let Some(path) = self.path.iter().find(|path| odd(path)) {
            return Err(format!(
                "{path:?}: write a path without . and .. and as browsers send it, %C3%BC for ü"
            ));
        }
        let named = |host: &String| {
            let name = host.strip_prefix("*.").unwrap_or(host);
            !name.is_empty()
                && !name.ends_with('.')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._[]:".contains(&b))
                && (!name.contains(':') || name.starts_with('['))
        };
        if let Some(host) = self.host.iter().find(|host| !named(host)) {
            return Err(format!("{host:?} is no lower-case host name without port"));
        }
        let word = |m: &String| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase());
        if !self.method.iter().all(word) {
            return Err("a method is written in capitals, like POST".into());
        }
        if self.user_agent.iter().any(|part| part.trim().is_empty()) {
            return Err("a part of the User-Agent must not be empty".into());
        }
        Ok(())
    }

    /// What each field in use says; None is not known before the check.
    /// `strict` paths are those every server reads the same way.
    fn each(&self, facts: &Facts, strict: bool) -> impl Iterator<Item = Option<bool>> {
        let lower = match self.user_agent.is_empty() {
            true => String::new(),
            false => facts.user_agent.to_ascii_lowercase(),
        };
        let ua = |part: &String| lower.contains(&part.to_ascii_lowercase());
        let host = |name: &String| match name.strip_prefix('*') {
            Some(parent) => facts.host.len() > parent.len() && facts.host.ends_with(parent),
            None => facts.host == *name,
        };
        let path = |rule: &String| match strict {
            true => same_path(&facts.path, rule),
            false => loose_path(facts.segments.get_or_init(|| segments(&facts.path)), rule),
        };
        let network = self.network.iter().map(|&net| facts.on(net));
        [
            (
                self.country.is_empty(),
                Some(self.country.contains(&facts.country)),
            ),
            (self.asn.is_empty(), Some(self.asn.contains(&facts.asn))),
            (
                self.ip.is_empty(),
                Some(self.ip.iter().any(|net| net.contains(facts.ip))),
            ),
            (self.network.is_empty(), any(network)),
            (self.os.is_empty(), Some(self.os.contains(&facts.os))),
            (
                self.client.is_empty(),
                facts.client.map(|client| self.client.contains(&client)),
            ),
            (self.host.is_empty(), Some(self.host.iter().any(host))),
            (self.path.is_empty(), Some(self.path.iter().any(path))),
            (
                self.method.is_empty(),
                // Some servers take `post` for POST.
                Some(
                    self.method
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case(&facts.method)),
                ),
            ),
            (
                self.user_agent.is_empty(),
                Some(self.user_agent.iter().any(ua)),
            ),
        ]
        .into_iter()
        .filter_map(|(unused, says)| (!unused).then_some(says))
    }
}

/// True if one is, else open if one is.
fn any(all: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut known = true;
    for one in all {
        match one {
            Some(true) => return Some(true),
            Some(false) => {}
            None => known = false,
        }
    }
    known.then_some(false)
}

/// Only a path every server reads the same way: an encoded slash or a dot
/// segment could reach something else behind the proxy.
pub(crate) fn same_path(path: &str, rule: &str) -> bool {
    if path != rule && !(rule.ends_with('/') && path.starts_with(rule)) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    let ambiguous = ["//", "\\", "%2f", "%5c", "%2e", "%00", "%25", "%u", ";"]
        .iter()
        .any(|part| lower.contains(part))
        || path.split('/').any(|segment| matches!(segment, "." | ".."));
    !ambiguous
}

/// IIS reads `%u0061` as `a`, and a full-width letter as the plain one.
fn decode_u(path: &str) -> String {
    let lower = path.replace("%U", "%u");
    let mut parts = lower.split("%u");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let code = part
            .get(..4)
            .and_then(|hex| u32::from_str_radix(hex, 16).ok());
        match code.map(|c| {
            if (0xff01..=0xff5e).contains(&c) {
                c - 0xfee0
            } else {
                c
            }
        }) {
            Some(code) => {
                out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                out.push_str(&part[4..]);
            }
            None => out.extend(["%u", part]),
        }
    }
    out
}

/// The segments of a path in every way some server may read it: decoded, in
/// lower case, without what follows a `;` or a zero byte, nor the dots and
/// spaces Windows drops from the end of a name. `..` is left in.
fn segments(path: &str) -> Vec<String> {
    let mut path = path.to_owned();
    for _ in 0..3 {
        path = percent_encoding::percent_decode_str(&decode_u(&path))
            .decode_utf8_lossy()
            .into_owned();
    }
    path.to_ascii_lowercase()
        .split(['/', '\\'])
        .map(|segment| segment.split([';', '\0']).next().unwrap_or_default())
        .map(|segment| match segment {
            ".." => segment,
            _ => segment.trim_end_matches(|c: char| matches!(c, '.' | ' ') || c.is_control()),
        })
        .filter(|segment| !segment.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Whatever some server may read as this path, by its [`segments`]. How many of
/// them a `..` takes back depends on how often the server decodes, and whether an
/// empty one counts, so with a `..` any of them may be gone.
fn loose_path(path: &[String], rule: &str) -> bool {
    let decoded;
    // Mostly there is nothing to decode, and there can be hundreds of rules.
    let wanted: Vec<&str> =
        if rule.contains(['%', ';', '\\']) || rule.contains("./") || rule.ends_with('.') {
            decoded = segments(rule);
            decoded.iter().map(String::as_str).collect()
        } else {
            rule.split('/').filter(|part| !part.is_empty()).collect()
        };
    if path.iter().any(|segment| segment == "..") {
        let mut left = path.iter();
        return wanted
            .iter()
            .all(|one| left.any(|segment| segment.eq_ignore_ascii_case(one)));
    }
    let mut both = path.iter().zip(&wanted);
    both.all(|(segment, one)| segment.eq_ignore_ascii_case(one))
        && match rule.ends_with('/') {
            true => path.len() >= wanted.len(),
            false => path.len() == wanted.len(),
        }
}

/// What the check measured, as bits of the clearance.
pub(crate) const VPN: u8 = 1;
pub(crate) const PROXY: u8 = 2;
pub(crate) const RELAY: u8 = 4;
pub(crate) const UNMEASURED: u8 = 8;

pub(crate) fn bits(networks: &[Network]) -> u8 {
    networks.iter().fold(0, |bits, network| {
        bits | match network {
            Network::Vpn => VPN,
            Network::Proxy => PROXY,
            Network::Relay => RELAY,
            Network::Unknown => UNMEASURED,
            Network::Hosting | Network::Tor => 0,
        }
    })
}

/// A request as the rules see it.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Facts {
    pub(crate) ip: IpAddr,
    pub(crate) country: String,
    /// 0 without a record.
    pub(crate) asn: u32,
    pub(crate) hosting: bool,
    pub(crate) tor: bool,
    /// None before the check.
    pub(crate) measured: Option<u8>,
    /// None when DNS did not answer whether it is the search engine it says.
    pub(crate) client: Option<Client>,
    pub(crate) os: Os,
    pub(crate) host: String,
    pub(crate) path: String,
    /// Of the path, once a rule asks: it can be long, and the rules many.
    #[serde(skip)]
    pub(crate) segments: std::sync::OnceLock<Vec<String>>,
    pub(crate) query: String,
    pub(crate) method: String,
    /// As sent, its first 1,000 characters.
    pub(crate) user_agent: String,
    /// The visitor opens a page, so a redirect shows them another one.
    pub(crate) navigation: bool,
    pub(crate) now: u64,
}

impl Facts {
    fn on(&self, network: Network) -> Option<bool> {
        let measured = |bit| match self.client {
            Some(Client::SearchEngine) => Some(false),
            _ => self.measured.map(|bits| bits & bit != 0),
        };
        match network {
            // Its crawlers run in data centres too.
            Network::Hosting => match self.client {
                Some(Client::SearchEngine) => Some(false),
                None if self.hosting => None,
                _ => Some(self.hosting),
            },
            Network::Tor => Some(self.tor),
            Network::Vpn => measured(VPN),
            Network::Proxy => measured(PROXY),
            Network::Relay => measured(RELAY),
            Network::Unknown => measured(UNMEASURED),
        }
    }

    /// For the site and the event list: `tor, vpn`.
    pub(crate) fn networks(&self) -> String {
        use Network::*;
        [
            (Hosting, "hosting"),
            (Tor, "tor"),
            (Vpn, "vpn"),
            (Proxy, "proxy"),
            (Relay, "relay"),
            (Unknown, "unknown"),
        ]
        .iter()
        .filter(|(network, _)| self.on(*network) == Some(true))
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
    }
}

fn yes() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    pub(crate) name: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub(crate) enabled: bool,
    /// Only reported, never acted on.
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) dry_run: bool,
    /// For the operators: who asked for it, and why.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) note: String,
    /// All of its fields have to hold; without any the rule applies to everybody.
    #[serde(default, skip_serializing_if = "Conditions::is_empty")]
    pub(crate) when: Conditions,
    /// Any of its fields exempts from the rule.
    #[serde(default, skip_serializing_if = "Conditions::is_empty")]
    pub(crate) unless: Conditions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) from: Option<Moment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) until: Option<Moment>,
    pub(crate) action: Action,
    /// Where `redirect` leads: `https://host/…` or `/…`. `{path}` is the
    /// requested path with its query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) per_minute: Option<u32>,
    /// What `block` tells the visitor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) message: Option<String>,
}

const PATH: &str = "{path}";

impl Rule {
    fn check(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.chars().count() > 100 {
            return Err("a rule needs a name of at most 100 characters".into());
        }
        self.when.check()?;
        self.unless.check()?;
        if let (Some(from), Some(until)) = (self.from, self.until)
            && from >= until
        {
            return Err("from must be before until".into());
        }
        for (given, action, field) in [
            (self.to.is_some(), Action::Redirect, "to"),
            (self.per_minute.is_some(), Action::Limit, "per_minute"),
        ] {
            if given != (self.action == action) {
                return Err(format!("{field} belongs to {action:?}, and only there"));
            }
        }
        if self.message.is_some() && self.action != Action::Block {
            return Err("message belongs to Block only".into());
        }
        if self.message.as_ref().is_some_and(|m| m.len() > 1000) {
            return Err("message is longer than 1000 bytes".into());
        }
        if self.per_minute == Some(0) {
            return Err("per_minute must be at least 1".into());
        }
        if let Some(to) = &self.to {
            target_ok(to)?;
        }
        let when = &self.when;
        // Anybody can send any User-Agent.
        if self.action == Action::Allow
            && when.country.is_empty()
            && when.asn.is_empty()
            && when.ip.is_empty()
            && when.network.is_empty()
            && when.host.is_empty()
            && when.path.is_empty()
            && when.client != [Client::SearchEngine]
        {
            return Err(
                "allow needs an address, network, country, host, path or search-engine: \
                 everything else is the client's word"
                    .into(),
            );
        }
        Ok(())
    }

    /// Open (None) while it hangs on what is not known yet.
    fn applies(&self, facts: &Facts) -> Option<bool> {
        let now = facts.now as i64;
        if !self.enabled
            || self.from.is_some_and(|from| now < from.0)
            || self.until.is_some_and(|until| now >= until.0)
            || self.to.is_some() && self.target(facts).is_none()
        {
            return Some(false);
        }
        let when = {
            let mut known = true;
            let mut holds = true;
            for one in self.when.each(facts, self.action == Action::Allow) {
                holds &= one != Some(false);
                known &= one.is_some();
            }
            (known || !holds).then_some(holds)
        };
        // In doubt about the spelling of a path nobody is let in: neither by the
        // exception from a block nor past the exception from an allow.
        let unless = self.unless.each(facts, self.action != Action::Allow);
        match (when, any(unless)) {
            (Some(false), _) | (_, Some(true)) => Some(false),
            (Some(true), Some(false)) => Some(true),
            _ => None,
        }
    }

    /// Where the visitor is sent. None for anything but a page, and where the
    /// rule would send them on for ever.
    pub(crate) fn target(&self, facts: &Facts) -> Option<String> {
        let to = self.to.as_deref()?;
        if !facts.navigation || !facts.path.starts_with('/') {
            return None;
        }
        let rest = to.strip_prefix("https://");
        let (host, path) = match rest {
            Some(rest) => rest.split_at(rest.find(['/', '{', '?', '#']).unwrap_or(rest.len())),
            None => ("", to),
        };
        // Another port is another site.
        let port = format!(":{}", *HTTPS_PORT);
        let bare = host.strip_suffix(":443").or(host.strip_suffix(&port));
        let name = bare.unwrap_or(host).trim_end_matches('.');
        if host.is_empty() || name.eq_ignore_ascii_case(&facts.host) {
            let path = path.split(['?', '#']).next().unwrap_or_default();
            // Sites add the last slash, or take it away, by a redirect of their own.
            let bare = |path: &str| path.trim_end_matches('/').to_owned();
            let again = match path.split_once(PATH) {
                Some((before, _)) => {
                    let rest = facts.path.strip_prefix(before.trim_end_matches('/'));
                    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                }
                None => bare(&facts.path) == bare(path),
            };
            if again {
                return None;
            }
        }
        let asked = format!("{}{}", facts.path, facts.query);
        // Some clients send letters as they are, a header must not.
        let asked = percent_encoding::utf8_percent_encode(&asked, percent_encoding::CONTROLS);
        Some(to.replace(PATH, &asked.to_string()))
    }

    /// Whichever of the two blocks: nobody has to take the check to learn it.
    fn same_answer(&self, other: &Rule) -> bool {
        (self.action, &self.to) == (other.action, &other.to)
    }

    /// Its visitors are known by more than their own word, so their requests
    /// are no flood.
    pub(crate) fn vouches(&self) -> bool {
        self.action == Action::Allow
            && (!self.when.ip.is_empty()
                || !self.when.asn.is_empty()
                || self.when.client == [Client::SearchEngine])
    }

    fn conditions(&self) -> [&Conditions; 2] {
        [&self.when, &self.unless]
    }
}

/// Lower case, without port and final dot.
pub(crate) fn host_name(authority: &str) -> String {
    let name = match authority.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => authority,
    };
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn target_ok(to: &str) -> Result<(), String> {
    let bad = Err("to must be https://host/… or /…, with {path} for the requested one".into());
    if !to.bytes().all(|b| b.is_ascii_graphic()) || to.matches(PATH).count() > 1 {
        return bad;
    }
    // `//host` and `/{path}` would lead to whatever host the path names.
    let full = match to.strip_prefix('/') {
        Some(rest) if rest.starts_with(['/', '\\', '{']) => return bad,
        Some(_) => format!("https://site.example{to}"),
        None => to.to_owned(),
    };
    let host_ends = full
        .strip_prefix("https://")
        .is_some_and(|rest| !rest.starts_with(['/', '{']));
    let full = full.replace(PATH, "/x");
    let url = match url::Url::parse(&full) {
        Ok(url) if host_ends && url.username().is_empty() && url.password().is_none() => url,
        _ => return bad,
    };
    // Browsers rewrite `/a/../b`, and the rule would not know its own target.
    let end = full.find(['?', '#']).unwrap_or(full.len());
    let path = full[..end].splitn(4, '/').nth(3).unwrap_or_default();
    match url.path()[1..] == *path {
        true => Ok(()),
        false => Err(format!(
            "to: write the path as browsers send it, {}",
            url.path()
        )),
    }
}

/// Whether a redirect to `to` leads somewhere. `rules` end with the one that
/// redirects: those before it may send the visitor back, or on for ever. None:
/// they do if the check, or DNS, says so.
fn settles(rules: &[Rule], facts: &Facts, to: &str) -> Option<bool> {
    let mut at = facts.clone();
    let mut to = to.to_owned();
    // Sites add the last slash, or take it away, by a redirect of their own.
    let place = |at: &Facts| (at.host.clone(), at.path.trim_end_matches('/').to_owned());
    let mut seen = Vec::new();
    let mut never = Some(false);
    for _ in 0..10 {
        let from = url::Url::parse(&format!("https://{}{}", at.host, at.path));
        let Ok(url) = from.and_then(|from| from.join(&to)) else {
            return Some(true);
        };
        let host = url.host_str().unwrap_or_default();
        at.host = match url.port().filter(|port| *port != *HTTPS_PORT) {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        at.path = url.path().to_owned();
        at.query = url
            .query()
            .map_or(String::new(), |query| format!("?{query}"));
        at.segments = Default::default();
        if place(&at) == place(facts) {
            return never;
        }
        // Others going to and fro: that ends where one of them brings them back.
        if seen.contains(&place(&at)) {
            return Some(true);
        }
        seen.push(place(&at));
        let mut deciding = rules
            .iter()
            .filter(|rule| !rule.dry_run && rule.action != Action::Limit);
        // An open one may let them go on.
        let next = deciding.find(|rule| match rule.applies(&at) {
            Some(applies) => applies,
            None => rule.action == Action::Redirect,
        });
        let Some((rule, next)) = next.and_then(|rule| Some((rule, rule.target(&at)?))) else {
            return Some(true);
        };
        if rule.applies(&at).is_none() {
            never = None;
        }
        to = next;
    }
    never
}

/// What the rules say about a request.
#[derive(Default)]
pub(crate) struct Outcome<'a> {
    /// Applied and left the decision to the next ones: limits and dry runs.
    pub(crate) passed: Vec<&'a Rule>,
    /// Never one of `passed`.
    pub(crate) decided: Option<&'a Rule>,
    /// The check, or DNS, has to answer first.
    pub(crate) open: bool,
}

pub(crate) fn evaluate<'a>(rules: &'a [Rule], facts: &Facts) -> Outcome<'a> {
    let mut outcome = Outcome::default();
    let mut waiting: Option<&Rule> = None;
    let mut limited = false;
    for (n, rule) in rules.iter().enumerate() {
        let applies = rule.applies(facts);
        if applies == Some(false) {
            continue;
        }
        if rule.dry_run || rule.action == Action::Limit {
            match applies {
                // An open rule may yet let them past this one.
                Some(true) if waiting.is_none() && !limited => outcome.passed.push(rule),
                None if !rule.dry_run => limited = true,
                _ => {}
            }
            continue;
        }
        // An open rule matters only if its answer is another one, an open limit
        // only for those who may be let in.
        if waiting.is_some_and(|before| !before.same_answer(rule))
            || limited && matches!(rule.action, Action::Allow | Action::Challenge)
        {
            break;
        }
        if applies == Some(true) {
            let to = rule.target(facts);
            match to.map(|to| settles(&rules[..=n], facts, &to)) {
                Some(Some(false)) => continue,
                // It leads back or not, by what the check measures.
                Some(None) => {}
                _ => {
                    outcome.decided = Some(rule);
                    return outcome;
                }
            }
        }
        waiting = Some(rule);
    }
    outcome.open = waiting.is_some() || limited;
    outcome
}

pub(crate) fn check(rules: &[Rule]) -> Result<(), String> {
    if rules.len() > 500 {
        return Err("more than 500 rules".into());
    }
    let mut names = std::collections::HashSet::new();
    for rule in rules {
        rule.check()
            .map_err(|e| format!("rule {:?}: {e}", rule.name))?;
        // Events and counters go by name.
        if !names.insert(&rule.name) {
            return Err(format!("two rules are named {:?}", rule.name));
        }
    }
    Ok(())
}

/// The rule of a new installation.
pub(crate) fn search_engines() -> Rule {
    Rule {
        name: "Search engines".into(),
        enabled: true,
        dry_run: false,
        note: String::new(),
        when: Conditions {
            client: vec![Client::SearchEngine],
            ..Conditions::default()
        },
        unless: Conditions::default(),
        from: None,
        until: None,
        action: Action::Allow,
        to: None,
        per_minute: None,
        message: None,
    }
}

/// Whether some rule asks for one of these, in use or on trial.
pub(crate) fn uses(rules: &[Rule], wanted: impl Fn(&Conditions) -> bool) -> bool {
    rules
        .iter()
        .filter(|rule| rule.enabled)
        .any(|rule| rule.conditions().into_iter().any(&wanted))
}

#[cfg(test)]
pub(crate) fn rules(json: &str) -> Vec<Rule> {
    let rules: Vec<Rule> = serde_json::from_str(json).unwrap();
    check(&rules).unwrap();
    rules
}

#[cfg(test)]
pub(crate) fn facts_for_tests() -> Facts {
    Facts {
        ip: "192.0.2.7".parse().unwrap(),
        country: "DE".into(),
        asn: 64496,
        hosting: false,
        tor: false,
        measured: None,
        client: Some(Client::Browser),
        os: Os::Android,
        host: "shop.example".into(),
        path: "/cart".into(),
        segments: Default::default(),
        query: "?id=1".into(),
        method: "GET".into(),
        user_agent: "Mozilla/5.0 (Linux; Android 16)".into(),
        navigation: true,
        now: 1_800_000_000,
    }
}

#[cfg(test)]
mod tests {
    use super::{facts_for_tests as facts, *};

    /// `block:name`, `open` or `-`.
    fn says(rules: &[Rule], facts: &Facts) -> String {
        let outcome = evaluate(rules, facts);
        match outcome.decided {
            Some(rule) => format!("{:?}:{}", rule.action, rule.name).to_lowercase(),
            None if outcome.open => "open".into(),
            None => "-".into(),
        }
    }

    #[test]
    fn the_first_rule_that_applies_decides() {
        let rules = rules(
            r#"[
            {"name": "off", "enabled": false, "action": "block"},
            {"name": "later", "from": "2099-01-01T00:00:00Z", "action": "block"},
            {"name": "over", "until": "2020-01-01T00:00:00+02:00", "action": "block"},
            {"name": "trial", "dry_run": true, "action": "block"},
            {"name": "slow", "action": "limit", "per_minute": 60},
            {"name": "office", "when": {"ip": ["192.0.2.0/29", "2001:db8::/32"]}, "action": "allow"},
            {"name": "geo", "when": {"country": ["RU", "ZZ"], "os": ["android"]},
             "unless": {"asn": [1], "host": ["*.shop.example"]}, "action": "block"},
            {"name": "all", "when": {"method": ["POST"]}, "action": "challenge"}
        ]"#,
        );
        let base = facts();
        assert_eq!(says(&rules, &base), "allow:office");
        let passed = evaluate(&rules, &base).passed;
        assert_eq!(
            passed.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["trial", "slow"]
        );
        let away = Facts {
            ip: "192.0.2.9".parse().unwrap(),
            country: "RU".into(),
            ..base
        };
        assert_eq!(says(&rules, &away), "block:geo");
        for exempt in [
            Facts {
                asn: 1,
                ..away.clone()
            },
            Facts {
                host: "m.shop.example".into(),
                ..away.clone()
            },
            Facts {
                os: Os::Linux,
                ..away.clone()
            },
        ] {
            assert_eq!(says(&rules, &exempt), "-");
        }
        let post = Facts {
            method: "POST".into(),
            country: "DE".into(),
            ..away
        };
        assert_eq!(says(&rules, &post), "challenge:all");
    }

    #[test]
    fn limits_wait_for_what_may_let_the_visitor_past_them() {
        let limit = r#"{"name": "slow", "action": "limit", "per_minute": 1}"#;
        let vpn_limit =
            r#"{"name": "vpns", "when": {"network": ["vpn"]}, "action": "limit", "per_minute": 1}"#;
        let allow_clean = r#"{"name": "clean", "when": {"country": ["DE"]}, "unless": {"network": ["vpn"]}, "action": "allow"}"#;
        let allow = r#"{"name": "in", "when": {"country": ["DE"]}, "action": "allow"}"#;
        let block = r#"{"name": "de", "when": {"country": ["DE"]}, "action": "block"}"#;
        let told = |list: &[&str], measured| {
            let rules = rules(&format!("[{}]", list.join(",")));
            let facts = Facts {
                measured,
                ..facts()
            };
            let passed = evaluate(&rules, &facts).passed.len();
            (says(&rules, &facts), passed)
        };
        assert_eq!(told(&[allow_clean, limit], None), ("open".into(), 0));
        assert_eq!(told(&[allow_clean, limit], Some(VPN)), ("-".into(), 1));
        assert_eq!(
            told(&[allow_clean, limit], Some(0)),
            ("allow:clean".into(), 0)
        );
        assert_eq!(told(&[vpn_limit, allow], None), ("open".into(), 0));
        assert_eq!(told(&[vpn_limit, allow], Some(VPN)), ("allow:in".into(), 1));
        assert_eq!(told(&[vpn_limit, block], None), ("block:de".into(), 0));
        assert_eq!(told(&[vpn_limit], None), ("open".into(), 0));
        assert_eq!(told(&[vpn_limit, limit], None), ("open".into(), 0));
        assert_eq!(told(&[vpn_limit, limit], Some(0)), ("-".into(), 1));
        let challenge = r#"{"name": "all", "action": "challenge"}"#;
        assert_eq!(told(&[vpn_limit, challenge], None), ("open".into(), 0));
        let trial = vpn_limit.replace("\"action\"", "\"dry_run\": true, \"action\"");
        assert_eq!(told(&[&trial, allow], None), ("allow:in".into(), 0));
    }

    #[test]
    fn what_the_check_measures_is_open_before_it_unless_nothing_depends_on_it() {
        let block_vpn = r#"{"name": "vpn", "when": {"network": ["vpn"]}, "action": "block"}"#;
        let block_de = r#"{"name": "de", "when": {"country": ["DE"]}, "action": "block", "message": "Not here."}"#;
        let allow_de = r#"{"name": "in", "when": {"country": ["DE"]}, "action": "allow"}"#;
        let of = |list: &[&str]| rules(&format!("[{}]", list.join(",")));
        let base = facts();
        let known = |bits| Facts {
            measured: Some(bits),
            ..facts()
        };
        assert_eq!(says(&of(&[block_vpn]), &base), "open");
        assert_eq!(
            says(&of(&[block_vpn, block_de]), &base),
            "block:de",
            "either way"
        );
        assert_eq!(says(&of(&[block_vpn, allow_de]), &base), "open");
        assert_eq!(says(&of(&[block_vpn]), &known(VPN | PROXY)), "block:vpn");
        assert_eq!(says(&of(&[block_vpn, allow_de]), &known(PROXY)), "allow:in");
        assert_eq!(
            says(&of(&[block_vpn]), &known(UNMEASURED)),
            "-",
            "not seen is not proven"
        );
        let strict =
            rules(r#"[{"name": "x", "when": {"network": ["vpn", "unknown"]}, "action": "block"}]"#);
        assert_eq!(says(&strict, &known(UNMEASURED)), "block:x");
        // Hosting and Tor are known by the address, a search engine has no VPN.
        let hosted =
            rules(r#"[{"name": "x", "when": {"network": ["vpn", "hosting"]}, "action": "block"}]"#);
        let server = Facts {
            hosting: true,
            ..facts()
        };
        assert_eq!(says(&hosted, &server), "block:x");
        let engine = Facts {
            client: Some(Client::SearchEngine),
            ..facts()
        };
        assert_eq!(says(&of(&[block_vpn]), &engine), "-");
        assert_eq!(server.networks(), "hosting");
        // A search engine's crawlers run there too, once DNS says it is one.
        for (client, answer) in [(Some(Client::SearchEngine), "-"), (None, "open")] {
            let crawler = Facts {
                client,
                hosting: true,
                ..facts()
            };
            let hosting =
                rules(r#"[{"name": "x", "when": {"network": ["hosting"]}, "action": "block"}]"#);
            assert_eq!(says(&hosting, &crawler), answer);
        }
        assert_eq!(known(VPN | RELAY).networks(), "vpn, relay");
        // A trial never holds anybody up.
        let trial = block_vpn.replace("\"action\"", "\"dry_run\": true, \"action\"");
        assert_eq!(says(&of(&[&trial]), &base), "-");
        // An exemption that is not known yet keeps the rule open.
        let unless =
            rules(r#"[{"name": "x", "unless": {"client": ["search-engine"]}, "action": "block"}]"#);
        let asking = Facts {
            client: None,
            ..facts()
        };
        assert_eq!(says(&unless, &asking), "open");
        assert_eq!(says(&unless, &engine), "-");
    }

    #[test]
    fn a_block_covers_every_spelling_of_a_path_and_an_exception_only_the_plain_one() {
        let block =
            rules(r#"[{"name": "x", "when": {"path": ["/admin/", "/Login"]}, "action": "block"}]"#);
        let allow =
            rules(r#"[{"name": "x", "when": {"path": ["/admin/", "/login"]}, "action": "allow"}]"#);
        for (path, blocked, allowed) in [
            ("/admin/", true, true),
            ("/admin/a", true, true),
            ("/admin", true, false),
            ("/login", true, true),
            ("/LOGIN/", true, false),
            ("//admin/a", true, false),
            ("/%61dmin/a", true, false),
            ("/%2561dmin/a", true, false),
            ("/x/..%2fadmin/a", true, false),
            ("/x/../admin/a", true, false),
            ("/admin;a=1/b", true, false),
            ("/x\\..\\admin\\b", true, false),
            ("/administrator", false, false),
            ("/login2", false, false),
            ("/admin/../x", true, false),
            ("/admin/5%2f..%2f..%2f..", true, false),
            ("/x/../admin/5%5c%2e%2e%5c%2e%2e", true, false),
            // Browsers never send a `..`, so nobody else is hit.
            ("/x/admin/..", true, false),
            ("/login/../x", true, false),
            ("/a%252fb/../admin/x", true, false),
            ("/a%2fb/../admin/x", true, false),
            ("/admin%2f..%2fx", true, false),
            ("/x/../y", false, false),
            ("/x%2fadmin/a", false, false),
            ("/%2561dmin", true, false),
            ("/%u0061dmin/a", true, false),
            ("/%uff41dmin/a", true, false),
            ("/x%u002fadmin", false, false),
            ("/admin./a", true, false),
            ("/login%20.", true, false),
            ("/login%00.html", true, false),
            ("/%u00", false, false),
        ] {
            let facts = Facts {
                path: path.into(),
                ..facts()
            };
            assert_eq!(says(&block, &facts) == "block:x", blocked, "block {path}");
            assert_eq!(says(&allow, &facts) == "allow:x", allowed, "allow {path}");
        }
        // The exception from an allow holds in every spelling.
        let allow = rules(
            r#"[{"name": "x", "when": {"path": ["/api/"]}, "unless": {"path": ["/api/admin/"]}, "action": "allow"}]"#,
        );
        for (path, allowed) in [
            ("/api/cart", true),
            ("/api/administrator", true),
            ("/api/admin/a", false),
            ("/api/admin", false),
            ("/api/%61dmin/a", false),
            ("/api/Admin/a", false),
            ("/api//../admin/a", false),
        ] {
            let facts = Facts {
                path: path.into(),
                ..facts()
            };
            assert_eq!(says(&allow, &facts) == "allow:x", allowed, "allow {path}");
        }
        let post = rules(r#"[{"name": "x", "when": {"method": ["POST"]}, "action": "block"}]"#);
        let lower = Facts {
            method: "post".into(),
            ..facts()
        };
        assert_eq!(says(&post, &lower), "block:x");
    }

    #[test]
    fn a_redirect_moves_pages_only_and_never_back_to_itself() {
        let to = |to: &str, facts: &Facts| {
            let rule = rules(&format!(
                r#"[{{"name": "x", "action": "redirect", "to": "{to}"}}]"#
            ));
            let found = evaluate(&rule, facts).decided?.target(facts);
            Some(found.unwrap())
        };
        let page = facts();
        assert_eq!(
            to("https://m.shop.example{path}", &page).unwrap(),
            "https://m.shop.example/cart?id=1"
        );
        assert_eq!(
            to("https://a.example/x?from={path}", &page).unwrap(),
            "https://a.example/x?from=/cart?id=1"
        );
        assert_eq!(to("/sorry?why=os", &page).unwrap(), "/sorry?why=os");
        assert_eq!(to("/de{path}", &page).unwrap(), "/de/cart?id=1");
        for (target, path) in [
            ("/sorry", "/sorry"),
            ("/de{path}", "/de/cart"),
            ("https://shop.example{path}", "/cart"),
            ("https://SHOP.example:443/", "/"),
            ("https://shop.example", "/"),
            ("/de{path}", "/de"),
        ] {
            let there = Facts {
                path: path.into(),
                ..facts()
            };
            assert_eq!(to(target, &there), None, "{target}");
        }
        let script = Facts {
            navigation: false,
            ..facts()
        };
        assert_eq!(to("/sorry", &script), None);
        let alike = Facts {
            path: "/delivery".into(),
            ..facts()
        };
        assert_eq!(to("/de{path}", &alike).unwrap(), "/de/delivery?id=1");
    }

    #[test]
    fn two_redirects_do_not_send_a_visitor_to_and_fro() {
        let both = rules(
            r#"[
            {"name": "geo", "when": {"country": ["DE"]}, "action": "redirect", "to": "/de"},
            {"name": "app", "when": {"os": ["android"]}, "action": "redirect", "to": "/app"},
            {"name": "moved", "when": {"path": ["/old"]}, "action": "redirect", "to": "https://shop.example/new"}
        ]"#,
        );
        let at = |path: &str, country: &str| Facts {
            path: path.into(),
            country: country.into(),
            ..facts()
        };
        assert_eq!(says(&both, &at("/", "DE")), "redirect:geo");
        assert_eq!(says(&both, &at("/de", "DE")), "-", "geo would fetch them");
        assert_eq!(says(&both, &at("/de/", "DE")), "-", "with the site's slash");
        assert_eq!(says(&both, &at("/app", "DE")), "redirect:geo");
        assert_eq!(says(&both, &at("/de", "FR")), "redirect:app");
        // An earlier rule that has done its work holds up no later one.
        let hosts = rules(
            r#"[
            {"name": "www", "action": "redirect", "to": "https://www.shop.example{path}"},
            {"name": "moved", "when": {"path": ["/old"]}, "action": "redirect", "to": "/new"}
        ]"#,
        );
        let www = |path: &str| Facts {
            host: "www.shop.example".into(),
            ..at(path, "DE")
        };
        assert_eq!(says(&hosts, &at("/old", "DE")), "redirect:www");
        assert_eq!(says(&hosts, &www("/old")), "redirect:moved");
        assert_eq!(says(&hosts, &www("/new")), "-");
        // Each would put its prefix before the other's.
        let prefixes = rules(
            r#"[
            {"name": "in", "when": {"path": ["/app/open"]}, "action": "allow"},
            {"name": "geo", "action": "redirect", "to": "/de{path}"},
            {"name": "app", "action": "redirect", "to": "/app{path}"},
            {"name": "open", "action": "redirect", "to": "/app/open"}
        ]"#,
        );
        assert_eq!(says(&prefixes, &at("/x", "DE")), "redirect:geo");
        assert_eq!(says(&prefixes, &at("/de/x", "DE")), "redirect:open");
        let three = rules(
            r#"[
            {"name": "1", "when": {"path": ["/1"]}, "action": "redirect", "to": "/2"},
            {"name": "2", "when": {"path": ["/2"]}, "action": "redirect", "to": "/3"},
            {"name": "3", "when": {"path": ["/3"]}, "action": "redirect", "to": "/1"},
            {"name": "port", "when": {"path": ["/p"]}, "action": "redirect", "to": "https://shop.example:8443{path}"}
        ]"#,
        );
        assert_eq!(says(&three, &at("/2", "DE")), "redirect:2");
        assert_eq!(says(&three, &at("/3", "DE")), "-");
        let pair = rules(
            r#"[
            {"name": "vpn", "when": {"network": ["vpn"], "path": ["/a"]}, "action": "block"},
            {"name": "a", "when": {"path": ["/a"]}, "action": "redirect", "to": "/b"},
            {"name": "b", "when": {"path": ["/b"]}, "action": "redirect", "to": "/a"},
            {"name": "old", "when": {"path": ["/old"]}, "action": "redirect", "to": "/a"}
        ]"#,
        );
        assert_eq!(
            says(&pair, &at("/b", "DE")),
            "-",
            "back again after the check"
        );
        assert_eq!(says(&pair, &at("/old", "DE")), "redirect:old");
        assert_eq!(says(&three, &at("/p", "DE")), "redirect:port");
        // The way back depends on the check as well: only it can tell.
        let help = rules(
            r#"[
            {"name": "back", "when": {"path": ["/vpn"]}, "unless": {"network": ["vpn"]}, "action": "redirect", "to": "/"},
            {"name": "help", "when": {"network": ["vpn"]}, "action": "redirect", "to": "/vpn"}
        ]"#,
        );
        for (path, measured, says_so) in [
            ("/", None, "open"),
            ("/", Some(0), "-"),
            ("/", Some(VPN), "redirect:help"),
            ("/vpn", Some(0), "redirect:back"),
            ("/vpn", Some(VPN), "-"),
        ] {
            let facts = Facts {
                measured,
                ..at(path, "DE")
            };
            assert_eq!(says(&help, &facts), says_so, "{path} {measured:?}");
        }
        let home = rules(
            r#"[
            {"name": "home", "when": {"network": ["vpn"], "path": ["/de/"]}, "action": "redirect", "to": "/"},
            {"name": "geo", "when": {"country": ["DE"], "path": ["/"]}, "action": "redirect", "to": "/de/"}
        ]"#,
        );
        for (measured, says_so) in [(None, "open"), (Some(0), "redirect:geo"), (Some(VPN), "-")] {
            let facts = Facts {
                measured,
                ..at("/", "DE")
            };
            assert_eq!(says(&home, &facts), says_so, "{measured:?}");
        }
    }

    #[test]
    fn mistakes_are_refused() {
        for (rule, why) in [
            (r#"{"action": "block", "wen": {}"#, "unknown field"),
            (
                r#"{"action": "block", "when": {"country": []}"#,
                "needs a value",
            ),
            (r#"{"action": "block", "when": {"country": ["UK"]}"#, "GB"),
            (r#"{"action": "block", "when": {"country": ["de"]}"#, "GB"),
            (
                r#"{"action": "block", "when": {"country": ["DE FR"]}"#,
                "GB",
            ),
            (r#"{"action": "block", "when": {"os": ["ubuntu"]}"#, "os"),
            (
                r#"{"action": "block", "when": {"ip": ["10.0.0.0/33"]}"#,
                "prefix",
            ),
            (
                r#"{"action": "block", "when": {"path": ["admin"]}"#,
                "start with /",
            ),
            (
                r#"{"action": "block", "when": {"host": ["Shop.example:443"]}"#,
                "host name",
            ),
            (
                r#"{"action": "block", "when": {"user_agent": [""]}"#,
                "empty",
            ),
            (
                r#"{"action": "block", "when": {"method": ["post"]}"#,
                "capitals",
            ),
            (r#"{"action": "block", "from": "tomorrow""#, "no time like"),
            (
                r#"{"action": "block", "until": "9999-12-31T23:59:59-05:00""#,
                "no time like",
            ),
            (
                r#"{"action": "block", "from": "2027-01-02T00:00:00Z", "until": "2027-01-01T00:00:00Z""#,
                "before",
            ),
            (r#"{"action": "block", "to": "/x""#, "to belongs"),
            (r#"{"action": "redirect""#, "to belongs"),
            (r#"{"action": "redirect", "to": "//evil.example""#, "https"),
            (r#"{"action": "redirect", "to": "/{path}""#, "https"),
            (
                r#"{"action": "redirect", "to": "http://a.example/""#,
                "https",
            ),
            (r#"{"action": "redirect", "to": "https://{path}""#, "https"),
            (r#"{"action": "redirect", "to": "/a/../b""#, "/b"),
            (
                r#"{"action": "redirect", "to": "https://a.example/%2e%2e/b?c""#,
                "/b",
            ),
            (
                r#"{"action": "redirect", "to": "https://u:p@a.example/""#,
                "https",
            ),
            (
                r#"{"action": "redirect", "to": "https://a.example/\r\nx""#,
                "https",
            ),
            (r#"{"action": "limit""#, "per_minute"),
            (r#"{"action": "limit", "per_minute": 0"#, "at least 1"),
            (r#"{"action": "allow""#, "allow needs"),
            (
                r#"{"action": "allow", "when": {"user_agent": ["bot"], "client": ["crawler"]}"#,
                "allow needs",
            ),
            (r#"{"action": "allow", "message": "hi""#, "message"),
        ] {
            let parsed = serde_json::from_str::<Rule>(&format!(r#"{rule}, "name": "x"}}"#));
            let error = match parsed {
                Ok(rule) => check(&[rule]).unwrap_err(),
                Err(e) => e.to_string(),
            };
            assert!(error.contains(why), "{rule}: {error}");
        }
        let twice = serde_json::from_str::<Vec<Rule>>(
            r#"[{"name": "x", "action": "block"}, {"name": "x", "action": "block"}]"#,
        );
        assert!(check(&twice.unwrap()).unwrap_err().contains("two rules"));
    }

    #[test]
    fn a_rule_is_written_as_it_was_read() {
        let json = r#"{"name":"x","note":"ticket 7","when":{"country":["DE"],"ip":["192.0.2.0/24","2001:db8::1"]},"until":"2027-01-31T17:00:00Z","action":"block"}"#;
        let rule: Rule = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&rule).unwrap(), json);
    }
}
