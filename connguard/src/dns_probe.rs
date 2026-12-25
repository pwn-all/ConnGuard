//! DNS-leak / resolver-geo detection via a minimal authoritative DNS responder.
//!
//! Each home-page render embeds a `dns-prefetch` hint for a per-page-load
//! hostname `<token>.<zone>` (token = the honeypot token). The client's
//! **recursive resolver** then queries this server, which is authoritative for
//! `<zone>`, and the *resolver's* source IP is recorded against the token.
//! `/me` compares the resolver's geo-country to the connection IP's geo-country
//! — a mismatch is a classic VPN/proxy **DNS leak** (the tunnel forwarded
//! traffic from one country while DNS resolved through another).
//!
//! ## Opt-in & safe by default
//! The responder only starts when `DNS_BIND_ADDR` is set (e.g. `0.0.0.0:53`), so
//! it never binds port 53 on a host where `systemd-resolved` or similar owns it.
//! It also needs an **NS delegation** of `<zone>` to this server's public IP (a
//! one-time DNS config at your provider). Until both exist, the prefetch resolves
//! normally (NXDOMAIN) and the check stays fully dormant (fail-open).
//!
//! Env: `DNS_BIND_ADDR` (e.g. `0.0.0.0:53`), `DNS_PROBE_ZONE` (e.g.
//! `dns.example.com`), `DNS_ANSWER_IP` (A record to return; default 0.0.0.0).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;

const DNS_TTL_SECS: u64 = 600;
const MAX_DNS_ENTRIES: usize = 50_000;
/// Max responses/second to a single source IP. UDP source is spoofable, so this
/// caps how hard the responder can be abused as a reflection/amplification source
/// against any one victim. Fixed-window per-IP, with a hard bound on tracked IPs.
const MAX_RESP_PER_SEC: u32 = 20;

#[derive(Default)]
struct ResponseLimiter {
    second: u64,
    counts: HashMap<IpAddr, u32>,
}

impl ResponseLimiter {
    fn allow(&mut self, ip: IpAddr, second: u64) -> bool {
        if self.second != second {
            self.counts.clear();
            self.second = second;
        }
        if let Some(count) = self.counts.get_mut(&ip) {
            if *count >= MAX_RESP_PER_SEC {
                return false;
            }
            *count += 1;
            return true;
        }
        if self.counts.len() >= MAX_DNS_ENTRIES {
            return false;
        }
        self.counts.insert(ip, 1);
        true
    }
}

struct DnsObs {
    ts: u64,
    resolver: Option<IpAddr>,
}

/// Which recursive resolver looked up each page's probe hostname, by its first
/// label.
#[derive(Default)]
pub struct DnsProbe {
    by_label: DashMap<String, DnsObs>,
}

/// Not the page token: DNS shows names to everybody on the way.
fn label(token: &str) -> String {
    let hash = Sha256::digest([b"connguard-dns\n", token.as_bytes()].concat());
    hex::encode(&hash[..16])
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl DnsProbe {
    /// The name for the page of `token`; only names given out are recorded.
    pub fn name_for(&self, token: &str, zone: &str) -> String {
        let label = label(token);
        // Bounded: under a flood of pages the oldest tenth goes.
        if self.by_label.len() >= MAX_DNS_ENTRIES {
            let mut times: Vec<_> = self.by_label.iter().map(|o| o.ts).collect();
            times.sort_unstable();
            if let Some(oldest) = times.get(times.len() / 10) {
                self.by_label.retain(|_, o| o.ts > *oldest);
            }
        }
        let (ts, resolver) = (now_secs(), None);
        self.by_label.insert(label.clone(), DnsObs { ts, resolver });
        format!("{label}.{zone}")
    }

    pub fn record(&self, label: &str, resolver: IpAddr) {
        if let Some(mut seen) = self.by_label.get_mut(label) {
            seen.resolver = Some(resolver);
        }
    }

    /// Drop records past their TTL. Runs every minute, so a
    /// resolver address is not kept much longer than that.
    pub fn sweep(&self) {
        let cutoff = now_secs().saturating_sub(DNS_TTL_SECS);
        self.by_label.retain(|_, o| o.ts >= cutoff);
    }

    /// The recursive resolver IP that looked up `token`'s hostname, if recent.
    pub fn resolver_for_token(&self, token: &str) -> Option<IpAddr> {
        let o = self.by_label.get(&label(token))?;
        let fresh = now_secs().saturating_sub(o.ts) <= DNS_TTL_SECS;
        o.resolver.filter(|_| fresh)
    }
}

/// Extract the per-page token (leftmost QNAME label) from a DNS query, requiring
/// the name to sit under `<zone>`. Returns `None` for non-matching / malformed
/// queries. No name compression is expected in a question section.
pub fn parse_query_token(buf: &[u8], zone: &str) -> Option<String> {
    // An answer (QR) is no question: two responders would go on for ever.
    if buf.len() < 12 || buf[2] & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount < 1 {
        return None;
    }
    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None; // compression pointer not valid in a question QNAME
        }
        let label = buf.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
        if labels.len() > 16 {
            return None;
        }
    }
    let name = labels.join(".");
    let zone = zone.to_ascii_lowercase();
    let token = if let Some(stripped) = name.strip_suffix(&format!(".{zone}")) {
        stripped.split('.').next_back()?.to_string()
    } else {
        return None;
    };
    if token.is_empty() { None } else { Some(token) }
}

/// Build a minimal authoritative response: echo the question and, for an A query,
/// answer with `answer_a` (TTL 30). Non-A queries get an authoritative no-answer.
pub fn build_response(query: &[u8], answer_a: Ipv4Addr) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // Walk to the end of the question's QNAME.
    let mut pos = 12;
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        pos += len;
    }
    let qtype_pos = pos;
    let qend = pos + 4; // QTYPE + QCLASS
    if qend > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[qtype_pos], query[qtype_pos + 1]]);

    let mut resp = Vec::with_capacity(qend + 16);
    resp.extend_from_slice(&query[0..2]); // ID
    resp.extend_from_slice(&[0x84, 0x00]); // flags: QR=1, AA=1
    resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    let ancount: u16 = if qtype == 1 { 1 } else { 0 };
    resp.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    resp.extend_from_slice(&query[12..qend]); // question
    if qtype == 1 {
        resp.extend_from_slice(&[0xc0, 0x0c]); // NAME → pointer to offset 12
        resp.extend_from_slice(&[0x00, 0x01]); // TYPE A
        resp.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        resp.extend_from_slice(&30u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&[0x00, 0x04]); // RDLENGTH
        resp.extend_from_slice(&answer_a.octets());
    }
    Some(resp)
}

/// Run the authoritative responder forever. Only call this when opted in.
pub async fn serve(
    probe: Arc<DnsProbe>,
    bind: SocketAddr,
    zone: String,
    answer_a: Ipv4Addr,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(bind).await?;
    println!("🧭 DNS-leak responder on udp://{bind} authoritative for *.{zone}");
    // Per-source-IP fixed-window rate limiter (anti-reflection).
    let mut limiter = ResponseLimiter::default();
    let mut buf = [0u8; 1500];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let q = &buf[..n];
        // Only answer names under `zone`; ignore everything else so this isn't
        // a general open reflector. (Also drops the work for junk traffic.)
        let Some(token) = parse_query_token(q, &zone) else {
            continue;
        };
        if !limiter.allow(src.ip(), now_secs()) {
            continue;
        }
        if let Some(resp) = build_response(q, answer_a) {
            // src.ip() is the recursive resolver that performed the lookup.
            probe.record(&token, src.ip());
            let _ = sock.send_to(&resp, src).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_rate_limit_resets_and_does_not_overflow() {
        let mut limiter = ResponseLimiter::default();
        let ip = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_RESP_PER_SEC {
            assert!(limiter.allow(ip, 100));
        }
        for _ in 0..100 {
            assert!(!limiter.allow(ip, 100));
        }
        assert_eq!(limiter.counts[&ip], MAX_RESP_PER_SEC);
        assert!(limiter.allow(ip, 101));
    }

    #[test]
    fn response_limiter_is_bounded_during_a_spoofed_source_flood() {
        let mut limiter = ResponseLimiter::default();
        for n in 0..MAX_DNS_ENTRIES {
            assert!(limiter.allow(Ipv4Addr::from(n as u32).into(), 100));
        }
        let extra = "203.0.113.1".parse().unwrap();
        assert!(!limiter.allow(extra, 100));
        assert_eq!(limiter.counts.len(), MAX_DNS_ENTRIES);
        assert!(limiter.allow(Ipv4Addr::from(1).into(), 100));
        assert!(limiter.allow(extra, 101));
        assert_eq!(limiter.counts.len(), 1);
    }

    #[test]
    fn a_flood_of_pages_does_not_keep_a_new_one_out() {
        let probe = DnsProbe::default();
        let now = now_secs();
        for n in 0..MAX_DNS_ENTRIES {
            let ts = now - 1 - (n % 100) as u64;
            let seen = DnsObs { ts, resolver: None };
            probe.by_label.insert(n.to_string(), seen);
        }
        let name = probe.name_for("tok", "dns.example.com");
        let ip = "192.0.2.1".parse().unwrap();
        probe.record(name.split('.').next().unwrap(), ip);
        assert_eq!(probe.resolver_for_token("tok"), Some(ip));
        assert!((40_000..50_000).contains(&probe.by_label.len()));
    }

    // A real DNS query for "abc123.dns.example.com" type A, built by hand.
    fn query_for(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0x00, 0x01]); // class IN
        q
    }

    #[test]
    fn parses_token_under_zone() {
        let q = query_for("abc123.dns.example.com", 1);
        assert_eq!(
            parse_query_token(&q, "dns.example.com"),
            Some("abc123".into())
        );
    }

    #[test]
    fn rejects_other_zone() {
        let q = query_for("abc123.evil.com", 1);
        assert_eq!(parse_query_token(&q, "dns.example.com"), None);
    }

    #[test]
    fn builds_a_response() {
        let q = query_for("abc123.dns.example.com", 1);
        let r = build_response(&q, Ipv4Addr::new(203, 0, 113, 5)).unwrap();
        assert_eq!(&r[0..2], &q[0..2]); // ID echoed
        assert_eq!(r[2] & 0x80, 0x80); // QR set
        assert_eq!(r[3] & 0x04, 0x00); // (AA in byte 2)
        assert_eq!(r[2] & 0x04, 0x04); // AA set
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1); // ANCOUNT = 1
        assert_eq!(&r[r.len() - 4..], &[203, 0, 113, 5]); // A rdata
    }

    #[test]
    fn record_and_lookup() {
        let p = DnsProbe::default();
        let name = p.name_for("tok", "dns.example.com");
        assert!(!name.contains("tok"));
        assert_eq!(p.resolver_for_token("tok"), None);
        p.record(
            name.strip_suffix(".dns.example.com").unwrap(),
            "9.9.9.9".parse().unwrap(),
        );
        p.record("made-up", "9.9.9.9".parse().unwrap());
        assert_eq!(p.by_label.len(), 1);
        assert_eq!(
            p.resolver_for_token("tok"),
            Some("9.9.9.9".parse().unwrap())
        );
        assert_eq!(p.resolver_for_token("nope"), None);
    }

    #[test]
    fn sweep_drops_records_past_their_ttl() {
        let p = DnsProbe::default();
        for (token, resolver) in [("old", "9.9.9.9"), ("new", "1.1.1.1")] {
            p.name_for(token, "example.com");
            p.record(&label(token), resolver.parse().unwrap());
        }
        p.by_label.get_mut(&label("old")).unwrap().ts = now_secs() - DNS_TTL_SECS - 1;
        p.sweep();
        assert!(!p.by_label.contains_key(&label("old")));
        assert_eq!(
            p.resolver_for_token("new"),
            Some("1.1.1.1".parse().unwrap())
        );
    }
}
