//! Reverse DNS (PTR) of the connecting address, read as a keyword class.
//!
//! Whoever runs an address block names it in its reverse zone, and those
//! names follow habits: hosting providers say `vps`, `server`, `cloud`,
//! `compute`; access networks say `dsl`, `cable`, `pool`, `dynamic`, `cpe`;
//! VPN and proxy operators often say so outright. The class is a derivation
//! from the name, never a list of addresses or providers.
//!
//! The lookup leaves the server: the address goes to a resolver on loopback
//! that does not forward, and from it only to the name servers of the reverse
//! zone. So it is off unless `RDNS_LOOKUPS=1` and `RDNS_RESOLVER` names that
//! resolver; the system resolver (systemd-resolved, which forwards to public
//! services) is never asked. When on, the page request starts the lookup and
//! `/me`, seconds later, reads the cache; a lookup that has not finished scores
//! nothing (fail-open). A bounded number of lookups run at once, each with a
//! timeout, and an address and its name leave memory within 30 minutes.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::Serialize;
use tokio::sync::Semaphore;

/// What the reverse name says about the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PtrClass {
    /// An access network: DSL, cable, fibre, mobile, a dynamic pool.
    Residential,
    /// A server, VPS or cloud instance.
    Hosting,
    /// A VPN, proxy or Tor exit, by its operator's own name for it.
    Vpn,
}

/// A resolved reverse name and its class, if the words gave one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Ptr {
    pub name: String,
    pub class: Option<PtrClass>,
}

/// Words a VPN, proxy or anonymizer operator puts in its reverse names.
const VPN_WORDS: &[&str] = &[
    "vpn",
    "openvpn",
    "wireguard",
    "proxy",
    "proxies",
    "socks",
    "socks5",
    "torexit",
    "anonymizer",
];

/// Words of hosting reverse names. Not "host" (BT names its broadband
/// customers `host86-…`), not "static" (business lines), not "dc".
const HOSTING_WORDS: &[&str] = &[
    "vps",
    "vds",
    "kvm",
    "xen",
    "server",
    "servers",
    "srv",
    "dedicated",
    "dedi",
    "colo",
    "colocation",
    "cloud",
    "compute",
    "datacenter",
    "hosting",
    "hosted",
    "webhost",
    "instance",
];

/// Words of access-network reverse names. Not "client(s)": Hetzner names its
/// dedicated servers `…clients.your-server.de`.
const RESIDENTIAL_WORDS: &[&str] = &[
    "dyn",
    "dynamic",
    "dynip",
    "dhcp",
    "dialup",
    "dsl",
    "adsl",
    "vdsl",
    "xdsl",
    "sdsl",
    "cable",
    "catv",
    "cpe",
    "pool",
    "ppp",
    "pppoe",
    "cgn",
    "cgnat",
    "lte",
    "3g",
    "4g",
    "5g",
    "gprs",
    "umts",
    "hsdpa",
    "mobile",
    "broadband",
    "cust",
    "customer",
    "customers",
    "subscriber",
    "residential",
    "res",
    "home",
    "fiber",
    "fibre",
    "ftth",
    "fttb",
    "fttc",
    "fttp",
    "fttx",
    "gpon",
    "wireless",
    "wimax",
];

/// The words of a reverse name: its labels split at every non-alphanumeric
/// character, plus the letter runs of mixed tokens (`vps123` → `vps`,
/// `host86` → `host`), lowercased.
fn words(name: &str) -> Vec<String> {
    let lower = name.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        out.push(token.to_owned());
        for run in token.split(|c: char| c.is_ascii_digit()) {
            if !run.is_empty() && run != token {
                out.push(run.to_owned());
            }
        }
    }
    out
}

/// The class a reverse name's words give. A VPN word decides alone (an
/// operator naming its exit); hosting and access words decide only without
/// the other kind.
pub fn classify(name: &str) -> Option<PtrClass> {
    let words = words(name);
    let has = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
    let tor = words.iter().any(|w| w == "tor")
        && words
            .iter()
            .any(|w| matches!(w.as_str(), "exit" | "relay" | "node"));
    if tor || has(VPN_WORDS) {
        return Some(PtrClass::Vpn);
    }
    match (has(HOSTING_WORDS), has(RESIDENTIAL_WORDS)) {
        (true, false) => Some(PtrClass::Hosting),
        (false, true) => Some(PtrClass::Residential),
        _ => None,
    }
}

/// A reverse name as a finding shows it: DNS characters only, at most 80.
pub fn shown(name: &str) -> String {
    name.chars()
        .take(80)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '?'
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The lookup: one PTR question over UDP to the loopback resolver.
// ---------------------------------------------------------------------------

/// `4.3.2.1.in-addr.arpa`, or the 32 nibbles of an IPv6 address under `ip6.arpa`.
fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut name = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                for nibble in [byte & 0x0f, byte >> 4] {
                    name.push(char::from_digit(nibble as u32, 16).unwrap_or('0'));
                    name.push('.');
                }
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// A recursive PTR query for `qname` with transaction id `id`.
fn build_query(id: u16, qname: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(qname.len() + 18);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QDCOUNT 1
    for label in qname.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 12, 0, 1]); // PTR, IN
    q
}

/// A domain name at `pos`, following compression pointers (at most 16, so a
/// pointer loop ends), and the offset just past it in the original stream.
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0x00 if len == 0 => {
                return Some((name, end.unwrap_or(pos + 1)));
            }
            0x00 => {
                let label = msg.get(pos + 1..pos + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label));
                if name.len() > 255 {
                    return None;
                }
                pos += 1 + len;
            }
            0xc0 => {
                let target = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
                end.get_or_insert(pos + 2);
                jumps += 1;
                if jumps > 16 {
                    return None;
                }
                pos = target;
            }
            _ => return None,
        }
    }
}

/// The answer to query `id`: `Some(Some(name))` for the first PTR record,
/// `Some(None)` when the name does not exist or has no PTR, `None` for a
/// malformed, truncated, foreign or failed reply (worth asking again later).
fn parse_answer(msg: &[u8], id: u16) -> Option<Option<String>> {
    if msg.len() < 12 || u16::from_be_bytes([msg[0], msg[1]]) != id {
        return None;
    }
    let (flags, rcode) = (msg[2], msg[3] & 0x0f);
    if flags & 0x80 == 0 || flags & 0x02 != 0 {
        return None; // not a response, or truncated
    }
    match rcode {
        0 => {}
        3 => return Some(None), // NXDOMAIN
        _ => return None,
    }
    let questions = u16::from_be_bytes([msg[4], msg[5]]);
    let answers = u16::from_be_bytes([msg[6], msg[7]]);
    let mut pos = 12;
    for _ in 0..questions {
        pos = read_name(msg, pos)?.1 + 4;
    }
    for _ in 0..answers {
        pos = read_name(msg, pos)?.1;
        let header = msg.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let rdlen = u16::from_be_bytes([header[8], header[9]]) as usize;
        let rdata = pos + 10;
        msg.get(rdata..rdata + rdlen)?;
        if rtype == 12 {
            let (name, _) = read_name(msg, rdata)?;
            return Some((!name.is_empty()).then_some(name));
        }
        pos = rdata + rdlen;
    }
    Some(None)
}

/// The resolver to ask, from `RDNS_LOOKUPS` and `RDNS_RESOLVER`: none unless
/// lookups are `1`, and then `ip:port` (a bare ip is port 53) on loopback. The
/// systemd-resolved stubs (127.0.0.53, 127.0.0.54) forward to public services,
/// so they are refused, and nothing falls back to resolv.conf.
fn resolver_from(
    lookups: Option<&str>,
    resolver: Option<&str>,
) -> Result<Option<SocketAddr>, String> {
    if lookups != Some("1") {
        return Ok(None);
    }
    let text = resolver.ok_or("RDNS_RESOLVER is not set")?;
    let addr = text
        .parse::<SocketAddr>()
        .or_else(|_| text.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| format!("RDNS_RESOLVER {text:?} is not an ip or ip:port"))?;
    let stubs = [Ipv4Addr::new(127, 0, 0, 53), Ipv4Addr::new(127, 0, 0, 54)];
    match addr.ip() {
        ip if !ip.is_loopback() => Err(format!("RDNS_RESOLVER {addr} is not on loopback")),
        IpAddr::V4(v4) if stubs.contains(&v4) => Err(format!(
            "RDNS_RESOLVER {addr} is the systemd-resolved stub, which forwards"
        )),
        _ if addr.port() == 0 => Err(format!("RDNS_RESOLVER {addr} has no port")),
        _ => Ok(Some(addr)),
    }
}

const LOOKUP_TIMEOUT: Duration = Duration::from_millis(2500);

pub(crate) async fn query_ptr(resolver: SocketAddr, ip: IpAddr) -> Option<Option<String>> {
    let bind: SocketAddr = if resolver.is_ipv6() {
        "[::]:0".parse().ok()?
    } else {
        "0.0.0.0:0".parse().ok()?
    };
    let socket = tokio::net::UdpSocket::bind(bind).await.ok()?;
    socket.connect(resolver).await.ok()?;
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).ok()?;
    let id = u16::from_be_bytes(id);
    socket
        .send(&build_query(id, &reverse_name(ip)))
        .await
        .ok()?;
    let mut buf = vec![0u8; 1500];
    let deadline = tokio::time::Instant::now() + LOOKUP_TIMEOUT;
    loop {
        let n = tokio::time::timeout_at(deadline, socket.recv(&mut buf))
            .await
            .ok()?
            .ok()?;
        // A stray datagram with another id is not the answer; keep waiting.
        if let Some(answer) = parse_answer(&buf[..n], id) {
            return Some(answer);
        }
        if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id {
            return None;
        }
    }
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

/// How long an answer (a name, or no name) is reused, counted from the
/// request that put the address in the cache. With the sweep, an address and
/// its name leave memory within 30 minutes of that request.
const ANSWER_TTL: Duration = Duration::from_secs(29 * 60);
/// How long a failed lookup waits before it is tried again.
const RETRY_AFTER: Duration = Duration::from_secs(600);
/// How often stale entries are dropped, whether or not traffic comes.
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const MAX_ENTRIES: usize = 100_000;
const MAX_IN_FLIGHT: usize = 64;

#[derive(Clone)]
enum Entry {
    Pending(Instant),
    Answer(Instant, Option<Ptr>),
    Failed(Instant),
}

impl Entry {
    fn fresh(&self, now: Instant) -> bool {
        match self {
            Entry::Pending(at) => now.duration_since(*at) < LOOKUP_TIMEOUT * 2,
            Entry::Answer(at, _) => now.duration_since(*at) < ANSWER_TTL,
            Entry::Failed(at) => now.duration_since(*at) < RETRY_AFTER,
        }
    }
}

/// Reverse names of recent visitors, swept every `SWEEP_EVERY`. Disabled (no
/// resolver) unless `RDNS_LOOKUPS=1` and `RDNS_RESOLVER` names a loopback
/// resolver (`resolver_from`); then every call fails open.
pub struct RdnsCache {
    resolver: Option<SocketAddr>,
    entries: DashMap<IpAddr, Entry>,
    in_flight: Arc<Semaphore>,
}

impl RdnsCache {
    pub fn disabled() -> Self {
        RdnsCache {
            resolver: None,
            entries: DashMap::new(),
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        }
    }

    /// From the environment: on with `RDNS_LOOKUPS=1` and `RDNS_RESOLVER`
    /// naming a non-forwarding resolver on loopback (`resolver_from`). The
    /// address goes only there, and from it to the reverse zone's servers.
    pub fn from_env() -> Self {
        let mut cache = Self::disabled();
        let lookups = std::env::var("RDNS_LOOKUPS").ok();
        let resolver = std::env::var("RDNS_RESOLVER").ok();
        match resolver_from(lookups.as_deref(), resolver.as_deref()) {
            Ok(Some(r)) => {
                eprintln!("rDNS: PTR lookups on, resolver {r}");
                cache.resolver = Some(r);
            }
            Ok(None) => {}
            Err(reason) => eprintln!("rDNS: {reason}; lookups off"),
        }
        cache
    }

    fn sweep(&self, now: Instant) {
        self.entries.retain(|_, e| e.fresh(now));
    }

    /// Drops stale entries every `SWEEP_EVERY`; otherwise an address stays
    /// until it is seen again or the cap is reached. Nothing to do when
    /// lookups are off, and the task ends with the cache.
    pub fn spawn_sweep(self: &Arc<Self>) {
        if self.resolver.is_none() {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let _vital = crate::Vital;
            let mut every = tokio::time::interval(SWEEP_EVERY);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                every.tick().await;
                let Some(cache) = weak.upgrade() else { break };
                cache.sweep(Instant::now());
            }
        });
    }

    /// The reverse name of `ip` if a lookup already answered; otherwise
    /// starts one (when there is room) and returns `None`.
    pub fn lookup(self: &Arc<Self>, ip: IpAddr) -> Option<Ptr> {
        let resolver = self.resolver?;
        let now = Instant::now();
        if let Some(entry) = self.entries.get(&ip)
            && entry.fresh(now)
        {
            return match entry.value() {
                Entry::Answer(_, ptr) => ptr.clone(),
                _ => None,
            };
        }
        if !public(ip) {
            return None;
        }
        if self.entries.len() >= MAX_ENTRIES {
            self.entries.retain(|_, e| e.fresh(now));
            if self.entries.len() >= MAX_ENTRIES {
                return None; // flooded: fail open
            }
        }
        let Ok(permit) = self.in_flight.clone().try_acquire_owned() else {
            return None;
        };
        self.entries.insert(ip, Entry::Pending(now));
        let cache = Arc::clone(self);
        tokio::spawn(async move {
            let answer = query_ptr(resolver, ip).await;
            drop(permit);
            // Dated from the request, not the reply, so the lookup's own
            // seconds do not stretch the address's time in memory.
            let entry = match answer {
                Some(name) => Entry::Answer(
                    now,
                    name.map(|name| Ptr {
                        class: classify(&name),
                        name,
                    }),
                ),
                None => Entry::Failed(now),
            };
            cache.entries.insert(ip, entry);
        });
        None
    }

    /// A lookup is on its way.
    pub(crate) fn pending(&self, ip: IpAddr) -> bool {
        self.entries.get(&ip).is_some_and(|entry| {
            matches!(entry.value(), Entry::Pending(_)) && entry.fresh(Instant::now())
        })
    }

    #[cfg(test)]
    pub(crate) fn insert(&self, ip: IpAddr, name: &str) {
        self.entries.insert(
            ip,
            Entry::Answer(
                Instant::now(),
                Some(Ptr {
                    name: name.to_owned(),
                    class: classify(name),
                }),
            ),
        );
    }

    #[cfg(test)]
    pub(crate) fn with_resolver(resolver: SocketAddr) -> Self {
        RdnsCache {
            resolver: Some(resolver),
            ..Self::disabled()
        }
    }
}

/// Only public unicast addresses have a reverse zone worth asking.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || s[..2] == [0x2001, 0x0db8]
                || v6.to_ipv4_mapped().is_some())
        }
    }
}

/// The finding a reverse name gives, beside what the ASN already said. A VPN
/// name always speaks; a hosting name only where the ASN did not already
/// call the network a datacenter (one fact, not two).
pub(crate) fn finding(ptr: Option<&Ptr>, datacenter: bool, browser: bool) -> Option<(u32, String)> {
    let ptr = ptr?;
    match ptr.class? {
        PtrClass::Vpn => Some((
            30,
            format!(
                "Reverse DNS names the address a VPN or proxy exit ({})",
                shown(&ptr.name)
            ),
        )),
        PtrClass::Hosting if !datacenter => Some((
            if browser { 20 } else { 8 },
            format!(
                "Reverse DNS names a server address ({}) on a network the ASN does not class as hosting",
                shown(&ptr.name)
            ),
        )),
        _ => None,
    }
}

/// Whether the datacenter class survives the reverse name. An org named
/// like a hoster (no listed hosting ASN) whose address the operator itself
/// names as an access line (`dsl`, `pool`, `dynamic`…) is an ISP: "Server
/// Fast Telecom", "SIANET Datacenter e Provedores", "The Cloud Networks".
pub(crate) fn keeps_datacenter(datacenter: bool, by_name_only: bool, ptr: Option<&Ptr>) -> bool {
    datacenter && !(by_name_only && ptr.is_some_and(|p| p.class == Some(PtrClass::Residential)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names_by_their_words() {
        use PtrClass::*;
        for (name, class) in [
            (
                "ec2-3-120-1-2.eu-central-1.compute.amazonaws.com",
                Some(Hosting),
            ),
            ("static.88-198-1-2.clients.your-server.de", Some(Hosting)),
            ("vps-1a2b3c4d.vps.ovh.net", Some(Hosting)),
            ("srv123456.hostingserver.example", Some(Hosting)),
            ("cpe-72-1-2-3.nyc.res.rr.com", Some(Residential)),
            ("pool-71-1-2-3.nycmny.fios.verizon.net", Some(Residential)),
            ("dynamic-2-3-4-5.kabel-deutschland.de", Some(Residential)),
            ("adsl196-1-2-3.example.eg", Some(Residential)),
            ("5g-customer-1.example.ae", Some(Residential)),
            ("nl-ams-wg-001.relays.example.net", None),
            ("vpn-exit-12.example.net", Some(Vpn)),
            ("tor-exit-3.example.org", Some(Vpn)),
            ("proxy12.example.com", Some(Vpn)),
            // BT broadband: "host" is not a hosting word.
            ("host86-1-2-3.range86-1.btcentralplus.com", None),
            // Residential IPv6: "node" alone is not Tor.
            ("node-abc123.ipv6.example.net", None),
            // Both kinds of words: no class.
            ("dynamic-vps-1.example.net", None),
            ("c-73-1-2-3.hsd1.ca.comcast.net", None),
        ] {
            assert_eq!(classify(name), class, "{name}");
        }
    }

    #[test]
    fn reverse_name_of_both_families() {
        assert_eq!(
            reverse_name("203.0.113.13".parse().unwrap()),
            "13.113.0.203.in-addr.arpa"
        );
        assert_eq!(
            reverse_name("2001:db8::567:89ab".parse().unwrap()),
            "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    /// A reply as a resolver sends it: the question, then the answers.
    fn reply(id: u16, rcode: u8, answers: &[(u16, &[u8])]) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend_from_slice(&[0x81, 0x80 | rcode]);
        m.extend_from_slice(&[0, 1, 0, answers.len() as u8, 0, 0, 0, 0]);
        m.extend_from_slice(&build_query(0, "1.2.0.192.in-addr.arpa")[12..]);
        for (rtype, rdata) in answers {
            m.extend_from_slice(&[0xc0, 12]); // owner: the question's name
            m.extend_from_slice(&rtype.to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0x0e, 0x10]);
            m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            m.extend_from_slice(rdata);
        }
        m
    }

    #[test]
    fn answers_are_parsed_and_hostile_ones_fail_closed() {
        let ptr = b"\x03vps\x07example\x03net\x00";
        assert_eq!(
            parse_answer(&reply(7, 0, &[(12, ptr)]), 7),
            Some(Some("vps.example.net".into()))
        );
        // RFC 2317 delegation: a CNAME first, then the PTR.
        let cname = b"\x011\x040-25\x012\x010\x03192\x07in-addr\x04arpa\x00";
        assert_eq!(
            parse_answer(&reply(7, 0, &[(5, cname), (12, ptr)]), 7),
            Some(Some("vps.example.net".into()))
        );
        // A PTR whose name points back into the question (compression).
        let compressed = [0x03, b'p', b't', b'r', 0xc0, 12];
        assert_eq!(
            parse_answer(&reply(7, 0, &[(12, &compressed)]), 7),
            Some(Some("ptr.1.2.0.192.in-addr.arpa".into()))
        );
        assert_eq!(parse_answer(&reply(7, 3, &[]), 7), Some(None)); // NXDOMAIN
        assert_eq!(parse_answer(&reply(7, 0, &[]), 7), Some(None)); // no PTR
        assert_eq!(parse_answer(&reply(7, 2, &[]), 7), None); // SERVFAIL
        assert_eq!(parse_answer(&reply(8, 0, &[(12, ptr)]), 7), None); // other id
        // A pointer loop and a truncated record end, they do not hang.
        let looped = [0xc0, 0x30];
        let mut msg = reply(7, 0, &[(12, &looped)]);
        let at = msg.len() - 2;
        msg[at..].copy_from_slice(&[0xc0, (at & 0xff) as u8]);
        assert_eq!(parse_answer(&msg, 7), None);
        let mut cut = reply(7, 0, &[(12, ptr)]);
        cut.truncate(cut.len() - 4);
        assert_eq!(parse_answer(&cut, 7), None);
    }

    #[test]
    fn resolver_needs_both_switches_and_loopback() {
        assert_eq!(resolver_from(None, None), Ok(None));
        assert_eq!(resolver_from(Some("0"), Some("127.0.0.1:5335")), Ok(None));
        assert!(
            resolver_from(Some("1"), None).is_err(),
            "no fallback to resolv.conf"
        );
        for refused in [
            "nonsense",
            "1.1.1.1:53",
            "8.8.8.8",
            "127.0.0.53",
            "127.0.0.53:53",
            "127.0.0.54:53",
            "127.0.0.1:0",
        ] {
            assert!(
                resolver_from(Some("1"), Some(refused)).is_err(),
                "{refused}"
            );
        }
        for (given, used) in [
            ("127.0.0.1:5335", "127.0.0.1:5335"),
            ("[::1]:5335", "[::1]:5335"),
            ("::1", "[::1]:53"),
        ] {
            assert_eq!(
                resolver_from(Some("1"), Some(given)),
                Ok(used.parse().ok()),
                "{given}"
            );
        }
    }

    #[test]
    fn stale_entries_leave_memory_on_the_sweep() {
        let cache = RdnsCache::with_resolver("127.0.0.1:5335".parse().unwrap());
        let ip: IpAddr = "81.2.69.160".parse().unwrap();
        let now = Instant::now();
        let second = Duration::from_secs(1);
        cache.entries.insert(ip, Entry::Answer(now, None));
        cache.sweep(now);
        assert_eq!(cache.entries.len(), 1);
        cache.sweep(now + ANSWER_TTL + second);
        assert!(cache.entries.is_empty());
        cache.entries.insert(ip, Entry::Failed(now));
        cache.sweep(now + RETRY_AFTER + second);
        assert!(cache.entries.is_empty());
        cache.entries.insert(ip, Entry::Pending(now));
        cache.sweep(now + LOOKUP_TIMEOUT * 2 + second);
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn windows_fit_the_notice() {
        assert!(RETRY_AFTER < ANSWER_TTL);
        assert!(ANSWER_TTL + SWEEP_EVERY <= Duration::from_secs(30 * 60));
    }

    #[tokio::test]
    async fn the_sweep_runs_only_when_on_and_holds_no_strong_reference() {
        let off = Arc::new(RdnsCache::disabled());
        off.spawn_sweep();
        assert_eq!(Arc::weak_count(&off), 0, "no task for a disabled cache");

        let cache = Arc::new(RdnsCache::with_resolver("127.0.0.1:5335".parse().unwrap()));
        let ip: IpAddr = "81.2.69.160".parse().unwrap();
        let Some(old) = Instant::now().checked_sub(LOOKUP_TIMEOUT * 2 + Duration::from_secs(1))
        else {
            return;
        };
        cache.entries.insert(ip, Entry::Pending(old));
        cache.spawn_sweep();
        assert_eq!(Arc::weak_count(&cache), 1);
        // The first tick comes at once.
        for _ in 0..50 {
            if cache.entries.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(cache.entries.is_empty());
        assert_eq!(Arc::strong_count(&cache), 1, "the task keeps only a Weak");
    }

    #[tokio::test]
    async fn an_answer_is_dated_from_the_request_that_asked() {
        // A resolver that takes 300 ms to say NXDOMAIN.
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = server.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut m = buf[..n].to_vec();
                m[2..4].copy_from_slice(&[0x81, 0x83]);
                server.send_to(&m, from).await.unwrap();
            }
        });
        let cache = Arc::new(RdnsCache::with_resolver(addr));
        let ip: IpAddr = "81.2.69.160".parse().unwrap();
        assert_eq!(cache.lookup(ip), None);
        let asked = Instant::now();
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if matches!(cache.entries.get(&ip).as_deref(), Some(Entry::Answer(..))) {
                break;
            }
        }
        assert!(matches!(
            cache.entries.get(&ip).as_deref(),
            Some(Entry::Answer(_, None))
        ));
        // ANSWER_TTL after the request the address is stale, however long
        // the resolver took.
        cache.sweep(asked + ANSWER_TTL);
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn findings_beside_the_asn() {
        let ptr = |name: &str| Ptr {
            name: name.into(),
            class: classify(name),
        };
        let vpn = ptr("vpn-exit-1.example.net");
        let host = ptr("vps-1.vps.example.net");
        let home = ptr("dynamic-1.pool.example.net");
        let (points, reason) = finding(Some(&vpn), true, true).unwrap();
        assert_eq!(points, 30);
        assert_eq!(
            crate::bot_score::detection_signal(&reason).code,
            "network.rdns"
        );
        assert_eq!(finding(Some(&host), false, true).unwrap().0, 20);
        assert_eq!(finding(Some(&host), false, false).unwrap().0, 8);
        assert_eq!(finding(Some(&host), true, true), None);
        assert_eq!(finding(Some(&home), false, true), None);
        assert_eq!(finding(None, false, true), None);
        // A client-chosen reverse name cannot steer the code.
        let hostile = ptr("decoy.webrtc.rtt.vpn.example");
        let (_, reason) = finding(Some(&hostile), false, true).unwrap();
        assert_eq!(
            crate::bot_score::detection_signal(&reason).code,
            "network.rdns"
        );

        assert!(!keeps_datacenter(true, true, Some(&home)));
        assert!(keeps_datacenter(true, false, Some(&home)));
        assert!(keeps_datacenter(true, true, Some(&host)));
        assert!(keeps_datacenter(true, true, None));
        assert!(!keeps_datacenter(false, true, None));
    }

    #[tokio::test]
    async fn lookup_answers_from_a_resolver_and_caches() {
        // A one-shot resolver on loopback that answers any PTR question.
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = server.recv_from(&mut buf).await {
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let mut m = id.to_be_bytes().to_vec();
                m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                m.extend_from_slice(&buf[12..n]);
                m.extend_from_slice(&[0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 60]);
                let name = b"\x07dynamic\x04pool\x07example\x00";
                m.extend_from_slice(&(name.len() as u16).to_be_bytes());
                m.extend_from_slice(name);
                server.send_to(&m, from).await.unwrap();
            }
        });
        let cache = Arc::new(RdnsCache::with_resolver(addr));
        let ip: IpAddr = "81.2.69.160".parse().unwrap();
        assert_eq!(cache.lookup(ip), None, "the first request only starts it");
        let mut answer = None;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            answer = cache.lookup(ip);
            if answer.is_some() {
                break;
            }
        }
        assert_eq!(
            answer,
            Some(Ptr {
                name: "dynamic.pool.example".into(),
                class: Some(PtrClass::Residential)
            })
        );
        // Private addresses are never looked up; a disabled cache never asks.
        let private: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(cache.lookup(private), None);
        assert!(!cache.entries.contains_key(&private));
        assert_eq!(Arc::new(RdnsCache::disabled()).lookup(ip), None);
    }
}
