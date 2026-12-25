//! The page's own WebRTC endpoint, on UDP 3478, answering only this service's
//! pages.
//!
//! The probe points `RTCPeerConnection` at this server so the server sees the
//! address the browser's UDP traffic leaves from. A split-tunnel VPN or a
//! proxy that carries only HTTP shows a different address here than on the
//! page's HTTP connection, and the comparison happens server-side, so the
//! client cannot fake it.
//!
//! Browsers send no credentials to a plain STUN server, so a STUN endpoint
//! cannot tell this service's pages from anyone else's. TURN can. Each page
//! gets a single-use username `<expiry>:<page token>` and the password
//! `base64(HMAC-SHA256(key, username))`. The browser's first Allocate gets a
//! 401 challenge (REALM, NONCE), and its retry carries MESSAGE-INTEGRITY (RFC
//! 5389 §15.4, RFC 5766 long-term credentials). Only a retry that verifies is
//! recorded, and it is answered 403: nothing is ever relayed. STUN Binding
//! requests and every other message are dropped, so the endpoint offers other
//! clients neither a reflexive address nor a relay.
//!
//! The page names the endpoint by host name (IPv4 only: no AAAA record) and,
//! when the host has a public IPv6 address, by that address too
//! ([`enable_v6`]). A VPN that carries only IPv4 then lets the IPv6 Allocate
//! leave from the visitor's own network.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::web_service::AppState;

const MAGIC_COOKIE: u32 = 0x2112_A442;
const ALLOCATE_REQUEST: u16 = 0x0003;
const ALLOCATE_ERROR: u16 = 0x0113;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_FINGERPRINT: u16 = 0x8028;
const FINGERPRINT_XOR: u32 = 0x5354_554E;

const REALM: &str = "connguard";
/// A nonce stays valid for this bucket and the one before it.
const NONCE_BUCKET_SECS: u64 = 300;
/// Challenges (401/438) sent to one address per minute; beyond that the
/// endpoint stays silent, so it cannot be used as a reflector.
const CHALLENGES_PER_MINUTE: u32 = 30;
const MAX_TRACKED_SOURCES: usize = 100_000;
/// The username's expiry may not lie further ahead than this.
const MAX_CREDENTIAL_LIFETIME_SECS: u64 = 3600;

/// The endpoint is bound and answering. Pages carry TURN credentials only
/// while it is, so a failed bind never leaves the probe waiting on nothing.
static TURN_READY: AtomicBool = AtomicBool::new(false);
static TURN_PORT: AtomicU16 = AtomicU16::new(0);
/// The host's public IPv6 address, once [`enable_v6`] found it bindable.
static TURN_V6: OnceLock<Ipv6Addr> = OnceLock::new();

/// The endpoint's UDP port while it is listening.
pub(crate) fn turn_port() -> Option<u16> {
    TURN_READY
        .load(Ordering::Acquire)
        .then(|| TURN_PORT.load(Ordering::Acquire))
}

/// The endpoint's IPv6 address, while it is listening.
pub(crate) fn turn_v6() -> Option<Ipv6Addr> {
    turn_port().and(TURN_V6.get().copied())
}

/// Which IPv6 address pages also send their Allocate to. `setting` is
/// `TURN_V6_ADDR`: `off`, an address, or unset for the source address the host
/// routes to the IPv6 internet with (`routed`). The endpoint must answer from
/// there, so `bind` is that address, or `[::]` when it is the routed one: a
/// `[::]` socket's replies leave from the routed address, and a browser drops
/// TURN replies from any address but the one it asked.
fn v6_choice(
    setting: Option<&str>,
    bind: SocketAddr,
    routed: Option<Ipv6Addr>,
) -> Result<Option<Ipv6Addr>, String> {
    let public = |addr: Ipv6Addr| crate::bot_score::is_public_ip(IpAddr::V6(addr));
    let addr = match setting.map(str::trim).filter(|s| !s.is_empty()) {
        Some("off") => return Ok(None),
        Some(text) => match text.parse() {
            Ok(addr) if public(addr) => addr,
            Ok(addr) => return Err(format!("TURN_V6_ADDR {addr} is not a public address")),
            Err(_) => return Err(format!("TURN_V6_ADDR {text:?} is not an IPv6 address")),
        },
        None => match routed.filter(|addr| public(*addr)) {
            Some(addr) => addr,
            None => return Ok(None),
        },
    };
    match bind.ip() {
        IpAddr::V6(ip) if ip == addr || (ip.is_unspecified() && routed == Some(addr)) => {
            Ok(Some(addr))
        }
        IpAddr::V6(ip) if ip.is_unspecified() => Err(format!(
            "the endpoint on [::] answers from the routed address, not from {addr}"
        )),
        ip => Err(format!("the endpoint listens on {ip}, not on {addr}")),
    }
}

/// The source address of the host's route to the IPv6 internet. Connecting a
/// UDP socket only looks the route up; nothing is sent.
fn routed_v6() -> Option<Ipv6Addr> {
    let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    socket
        .connect((
            Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
            53,
        ))
        .ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V6(addr) => Some(addr),
        IpAddr::V4(_) => None,
    }
}

/// Offer pages the endpoint's IPv6 address ([`v6_choice`]) once it can be
/// bound. An address still in duplicate address detection is neither a route's
/// source nor bindable, so the lookup is retried with the bind.
pub(crate) async fn enable_v6(bind: SocketAddr) {
    let setting = std::env::var("TURN_V6_ADDR").ok();
    if setting.as_deref().map(str::trim) == Some("off") {
        eprintln!("IPv6 leak check off: TURN_V6_ADDR=off");
        return;
    }
    for attempt in 1..=5 {
        let why = match v6_choice(setting.as_deref(), bind, routed_v6()) {
            Ok(Some(addr)) => match std::net::UdpSocket::bind((addr, 0)) {
                Ok(_) => {
                    let _ = TURN_V6.set(addr);
                    println!("🛰  IPv6 leak check via [{addr}]:{}", bind.port());
                    return;
                }
                Err(e) => format!("cannot bind {addr} ({e})"),
            },
            Ok(None) => "no public IPv6 route".to_string(),
            Err(e) => e,
        };
        if attempt == 5 {
            eprintln!("IPv6 leak check off: {why}");
        } else {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }
}

/// The endpoint's own key, derived from the service secret.
pub(crate) fn turn_key(secret: &[u8]) -> Vec<u8> {
    hmac_sha256(secret, b"connguard-turn-v1")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn password(key: &[u8], username: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(hmac_sha256(key, username.as_bytes()))
}

/// The single-use TURN username and password for one page token.
pub(crate) fn credentials(key: &[u8], token: &str, now: u64, lifetime: u64) -> (String, String) {
    let username = format!("{}:{token}", now + lifetime);
    let pass = password(key, &username);
    (username, pass)
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Bind and answer until the socket fails.
pub(crate) async fn serve(state: AppState, bind: SocketAddr) -> anyhow::Result<()> {
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    let key = turn_key(&state.fp_cfg.secret);
    let limiter = Limiter::default();
    TURN_PORT.store(socket.local_addr()?.port(), Ordering::Release);
    TURN_READY.store(true, Ordering::Release);
    println!("🛰  WebRTC probe endpoint (TURN, own pages only) on udp://{bind}");
    let mut buf = [0u8; 1500];
    // Challenged addresses go once their minute is over, traffic or not.
    let mut sweep = tokio::time::interval(std::time::Duration::from_secs(10));
    loop {
        let received = tokio::select! {
            received = socket.recv_from(&mut buf) => received,
            _ = sweep.tick() => {
                limiter.sweep(now_epoch_secs());
                continue;
            }
        };
        let (len, src) = match received {
            Ok(received) => received,
            Err(e) => {
                TURN_READY.store(false, Ordering::Release);
                return Err(e.into());
            }
        };
        let reply = handle(
            &buf[..len],
            src,
            &key,
            now_epoch_secs(),
            &limiter,
            |token, ip| state.honeypot.record_udp_egress(token, ip),
        );
        if let Some(reply) = reply {
            let _ = socket.send_to(&reply, src).await;
        }
    }
}

/// Budget for challenges per address, an IPv6 one with its /64. It is kept for
/// the minute it was challenged in: the page's IPv6 Allocate brings the
/// visitor's own address here.
#[derive(Default)]
struct Limiter {
    seen: dashmap::DashMap<[u8; 16], (u64, u32)>,
}

impl Limiter {
    fn allow(&self, ip: IpAddr, now: u64) -> bool {
        let minute = now / 60;
        let key = crate::drops::key_of(ip);
        // No sweep here: at the cap it would cost every datagram a scan.
        if self.seen.len() >= MAX_TRACKED_SOURCES && !self.seen.contains_key(&key) {
            return false;
        }
        let mut entry = self.seen.entry(key).or_insert((minute, 0));
        if entry.0 != minute {
            *entry = (minute, 0);
        }
        entry.1 += 1;
        entry.1 <= CHALLENGES_PER_MINUTE
    }

    /// Drops the addresses of past minutes.
    fn sweep(&self, now: u64) {
        self.seen.retain(|_, (m, _)| *m == now / 60);
    }
}

/// One parsed STUN message.
struct Message<'a> {
    kind: u16,
    txid: &'a [u8],
    attrs: Vec<(u16, &'a [u8], usize)>,
}

impl<'a> Message<'a> {
    fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < 20 || buf[0] & 0xC0 != 0 {
            return None;
        }
        let kind = u16::from_be_bytes([buf[0], buf[1]]);
        let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if cookie != MAGIC_COOKIE || len % 4 != 0 || 20 + len != buf.len() {
            return None;
        }
        let mut attrs = Vec::new();
        let mut at = 20;
        while at + 4 <= buf.len() {
            let t = u16::from_be_bytes([buf[at], buf[at + 1]]);
            let l = usize::from(u16::from_be_bytes([buf[at + 2], buf[at + 3]]));
            let value = buf.get(at + 4..at + 4 + l)?;
            attrs.push((t, value, at));
            at += 4 + l.div_ceil(4) * 4;
        }
        (at == buf.len()).then_some(Message {
            kind,
            txid: &buf[8..20],
            attrs,
        })
    }

    fn attr(&self, t: u16) -> Option<&'a [u8]> {
        self.attrs.iter().find(|a| a.0 == t).map(|a| a.1)
    }

    fn attr_offset(&self, t: u16) -> Option<usize> {
        self.attrs.iter().find(|a| a.0 == t).map(|a| a.2)
    }
}

fn nonce(key: &[u8], ip: IpAddr, bucket: u64) -> String {
    let mac = hmac_sha256(key, format!("nonce|{ip}|{bucket}").as_bytes());
    hex::encode(&mac[..12])
}

fn nonce_valid(key: &[u8], ip: IpAddr, now: u64, value: &[u8]) -> bool {
    let bucket = now / NONCE_BUCKET_SECS;
    [bucket, bucket.saturating_sub(1)]
        .iter()
        .any(|b| nonce(key, ip, *b).as_bytes() == value)
}

/// The reply to one datagram, if any. `record(token, ip)` is called for an
/// Allocate whose MESSAGE-INTEGRITY verifies against the page's credentials.
fn handle(
    buf: &[u8],
    src: SocketAddr,
    key: &[u8],
    now: u64,
    limiter: &Limiter,
    record: impl FnOnce(&str, IpAddr),
) -> Option<Vec<u8>> {
    let msg = Message::parse(buf)?;
    if msg.kind != ALLOCATE_REQUEST {
        return None; // Binding and everything else: silence.
    }
    let ip = src.ip();
    let challenge = |code: u16, reason: &str| {
        limiter.allow(ip, now).then(|| {
            let mut out = Builder::new(ALLOCATE_ERROR, msg.txid);
            out.error_code(code, reason);
            out.attr(ATTR_REALM, REALM.as_bytes());
            out.attr(
                ATTR_NONCE,
                nonce(key, ip, now / NONCE_BUCKET_SECS).as_bytes(),
            );
            out.finish()
        })
    };
    let Some(integrity_at) = msg.attr_offset(ATTR_MESSAGE_INTEGRITY) else {
        return challenge(401, "Unauthorized");
    };
    let (Some(username), Some(realm), Some(nonce_value), Some(integrity)) = (
        msg.attr(ATTR_USERNAME),
        msg.attr(ATTR_REALM),
        msg.attr(ATTR_NONCE),
        msg.attr(ATTR_MESSAGE_INTEGRITY),
    ) else {
        return None;
    };
    if realm != REALM.as_bytes() || integrity.len() != 20 {
        return None;
    }
    if !nonce_valid(key, ip, now, nonce_value) {
        return challenge(438, "Stale Nonce");
    }
    let username = std::str::from_utf8(username).ok()?;
    let (expiry, token) = username.split_once(':')?;
    let expiry: u64 = expiry.parse().ok()?;
    if expiry < now || expiry > now + MAX_CREDENTIAL_LIFETIME_SECS || token.is_empty() {
        return None;
    }
    // RFC 5389 §15.4: HMAC over the message up to MESSAGE-INTEGRITY, with the
    // header length pointing at the end of that attribute.
    let long_term_key = {
        use md5::Digest;
        md5::Md5::digest(format!("{username}:{REALM}:{}", password(key, username)).as_bytes())
    };
    let mut signed = buf[..integrity_at].to_vec();
    let length = (integrity_at - 20 + 24) as u16;
    signed[2..4].copy_from_slice(&length.to_be_bytes());
    let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&long_term_key)
        .expect("HMAC accepts any key");
    mac.update(&signed);
    mac.verify_slice(integrity).ok()?;

    record(token, ip);
    let mut out = Builder::new(ALLOCATE_ERROR, msg.txid);
    out.error_code(403, "Forbidden: probe endpoint, nothing is relayed");
    Some(out.finish())
}

struct Builder {
    buf: Vec<u8>,
}

impl Builder {
    fn new(kind: u16, txid: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&kind.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        buf.extend_from_slice(txid);
        Builder { buf }
    }

    fn attr(&mut self, t: u16, value: &[u8]) {
        self.buf.extend_from_slice(&t.to_be_bytes());
        self.buf
            .extend_from_slice(&(value.len() as u16).to_be_bytes());
        self.buf.extend_from_slice(value);
        self.buf.resize(self.buf.len().div_ceil(4) * 4, 0);
    }

    fn error_code(&mut self, code: u16, reason: &str) {
        let mut value = vec![0, 0, (code / 100) as u8, (code % 100) as u8];
        value.extend_from_slice(reason.as_bytes());
        self.attr(ATTR_ERROR_CODE, &value);
    }

    /// Set the length and append FINGERPRINT (CRC-32 over the message so far).
    fn finish(mut self) -> Vec<u8> {
        let length = (self.buf.len() - 20 + 8) as u16;
        self.buf[2..4].copy_from_slice(&length.to_be_bytes());
        let crc = crc32(&self.buf) ^ FINGERPRINT_XOR;
        self.buf.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
        self.buf.extend_from_slice(&4u16.to_be_bytes());
        self.buf.extend_from_slice(&crc.to_be_bytes());
        self.buf
    }
}

/// CRC-32 (IEEE 802.3), as STUN's FINGERPRINT uses.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// `--turn-selftest <addr>`: run the endpoint alone with a fixed key for the
/// real-browser test (tests/browser/test_turn.py). Prints the page token and
/// its credentials, then one `egress <ip>` line per verified Allocate.
pub(crate) async fn selftest(bind: SocketAddr) -> anyhow::Result<()> {
    use std::io::Write;
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    let key = turn_key(b"selftest-secret");
    let token = "0123456789abcdef0123456789abcdef";
    let (username, pass) = credentials(&key, token, now_epoch_secs(), 600);
    println!("listening {}", socket.local_addr()?);
    println!("credentials {username} {pass}");
    std::io::stdout().flush()?;
    let limiter = Limiter::default();
    let mut buf = [0u8; 1500];
    loop {
        let (len, src) = socket.recv_from(&mut buf).await?;
        let reply = handle(
            &buf[..len],
            src,
            &key,
            now_epoch_secs(),
            &limiter,
            |t, ip| {
                println!("egress {t} {ip}");
                let _ = std::io::stdout().flush();
            },
        );
        if let Some(reply) = reply {
            socket.send_to(&reply, src).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn src() -> SocketAddr {
        "198.51.100.9:53000".parse().unwrap()
    }

    /// An Allocate as a browser builds it: REQUESTED-TRANSPORT UDP, then, on
    /// the retry, USERNAME, REALM, NONCE and MESSAGE-INTEGRITY.
    fn allocate(auth: Option<(&str, &str, &str)>) -> Vec<u8> {
        let mut b = Builder::new(ALLOCATE_REQUEST, &[7; 12]);
        b.attr(0x0019, &[17, 0, 0, 0]);
        if let Some((user, pass, nonce_value)) = auth {
            b.attr(ATTR_USERNAME, user.as_bytes());
            b.attr(ATTR_REALM, REALM.as_bytes());
            b.attr(ATTR_NONCE, nonce_value.as_bytes());
            let at = b.buf.len();
            let length = (at - 20 + 24) as u16;
            b.buf[2..4].copy_from_slice(&length.to_be_bytes());
            let key = {
                use md5::Digest;
                md5::Md5::digest(format!("{user}:{REALM}:{pass}").as_bytes())
            };
            let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&key).unwrap();
            mac.update(&b.buf);
            let integrity = mac.finalize().into_bytes();
            b.attr(ATTR_MESSAGE_INTEGRITY, &integrity);
        }
        b.finish()
    }

    fn error_code(reply: &[u8]) -> u16 {
        let msg = Message::parse(reply).expect("well-formed reply");
        assert_eq!(msg.kind, ALLOCATE_ERROR);
        let v = msg.attr(ATTR_ERROR_CODE).unwrap();
        u16::from(v[2]) * 100 + u16::from(v[3])
    }

    #[test]
    fn only_a_page_credential_is_recorded_and_nothing_is_relayed() {
        let key = turn_key(b"secret");
        let limiter = Limiter::default();
        let (user, pass) = credentials(&key, "tok", NOW, 600);
        let mut recorded = None;

        // First Allocate: challenged, with a nonce for this address.
        let reply = handle(&allocate(None), src(), &key, NOW, &limiter, |_, _| {}).unwrap();
        assert_eq!(error_code(&reply), 401);
        let challenge = Message::parse(&reply).unwrap();
        assert_eq!(challenge.attr(ATTR_REALM).unwrap(), REALM.as_bytes());
        let nonce_value = std::str::from_utf8(challenge.attr(ATTR_NONCE).unwrap())
            .unwrap()
            .to_owned();
        assert!(
            challenge.attr(0x0020).is_none(),
            "a challenge never reveals the mapped address"
        );

        // The retry with the page's password is recorded and refused.
        let reply = handle(
            &allocate(Some((&user, &pass, &nonce_value))),
            src(),
            &key,
            NOW,
            &limiter,
            |t, ip| recorded = Some((t.to_owned(), ip)),
        )
        .unwrap();
        assert_eq!(error_code(&reply), 403);
        assert_eq!(recorded, Some(("tok".to_owned(), src().ip())));

        // A wrong password, someone else's nonce or an expired username: silence.
        let mut called = false;
        for (u, p, n, at) in [
            (user.as_str(), "wrong", nonce_value.as_str(), NOW),
            (user.as_str(), pass.as_str(), "0000", NOW),
            (
                user.as_str(),
                pass.as_str(),
                nonce_value.as_str(),
                NOW + 700,
            ),
        ] {
            let reply = handle(
                &allocate(Some((u, p, n))),
                src(),
                &key,
                at,
                &limiter,
                |_, _| called = true,
            );
            assert!(
                reply.is_none() || error_code(reply.as_ref().unwrap()) == 438,
                "{u} {p} {n}"
            );
        }
        assert!(!called);
    }

    #[test]
    fn stun_binding_and_garbage_get_no_answer() {
        let key = turn_key(b"secret");
        let limiter = Limiter::default();
        let binding = Builder::new(0x0001, &[1; 12]).finish();
        assert!(handle(&binding, src(), &key, NOW, &limiter, |_, _| {}).is_none());
        assert!(
            handle(
                b"\x16\x03\x01garbage",
                src(),
                &key,
                NOW,
                &limiter,
                |_, _| {}
            )
            .is_none()
        );
        assert!(handle(&[0u8; 19], src(), &key, NOW, &limiter, |_, _| {}).is_none());
    }

    #[test]
    fn challenges_are_rate_limited_per_address() {
        let key = turn_key(b"secret");
        let limiter = Limiter::default();
        let answered = (0..50)
            .filter(|_| handle(&allocate(None), src(), &key, NOW, &limiter, |_, _| {}).is_some())
            .count();
        assert_eq!(answered, CHALLENGES_PER_MINUTE as usize);
        // A new minute, a new budget.
        assert!(handle(&allocate(None), src(), &key, NOW + 60, &limiter, |_, _| {}).is_some());
    }

    #[test]
    fn challenged_addresses_go_with_their_minute() {
        let limiter = Limiter::default();
        let v6: IpAddr = "2001:db8::77".parse().unwrap();
        let minute = NOW - NOW % 60;
        let key = crate::drops::key_of(v6);
        assert!(limiter.allow(v6, minute));
        // Within its minute the address and its count stay.
        limiter.sweep(minute + 59);
        assert_eq!(limiter.seen.get(&key).map(|e| *e), Some((minute / 60, 1)));
        limiter.sweep(minute + 60);
        assert!(limiter.seen.is_empty());
        // A day on, with traffic from elsewhere, nothing of it is left.
        assert!(limiter.allow(v6, NOW));
        assert!(limiter.allow(src().ip(), NOW + 86_400));
        limiter.sweep(NOW + 86_400);
        assert_eq!(limiter.seen.len(), 1);
        assert!(!limiter.seen.contains_key(&key));
    }

    #[test]
    fn one_ipv6_network_is_one_source() {
        let limiter = Limiter::default();
        let within = |n: u128| IpAddr::V6((0x2001_0db8_u128 << 96 | n).into());
        let answered = (0..200).filter(|n| limiter.allow(within(*n), NOW)).count();
        assert_eq!(answered, CHALLENGES_PER_MINUTE as usize);
        assert_eq!(limiter.seen.len(), 1);
        assert!(limiter.allow(within(1 << 64), NOW));
    }

    #[test]
    fn the_ipv6_address_is_public_and_where_the_endpoint_listens() {
        let any: SocketAddr = "[::]:3478".parse().unwrap();
        let host: Ipv6Addr = "2a00:1450:4001:80b::1".parse().unwrap();
        let routed = Some(host);
        assert_eq!(v6_choice(Some("off"), any, routed), Ok(None));
        assert_eq!(v6_choice(None, any, routed), Ok(Some(host)));
        assert_eq!(v6_choice(Some(""), any, routed), Ok(Some(host)));
        // No route, or only a private one: no check, and nothing to report.
        for routed in [None, Some("fd00::1"), Some("fe80::1")] {
            let routed = routed.map(|a| a.parse().unwrap());
            assert_eq!(v6_choice(None, any, routed), Ok(None), "{routed:?}");
        }
        // A literal names the address; a wrong one is a configuration error.
        assert_eq!(
            v6_choice(Some("2a00:1450:4001:80b::1"), any, routed),
            Ok(Some(host))
        );
        assert!(v6_choice(Some("::1"), any, routed).is_err());
        // On [::] the replies leave from the routed address, so another one
        // (or one still in DAD, not yet routed) would never be answered from.
        assert!(v6_choice(Some("2a00:1450::5"), any, routed).is_err());
        assert!(v6_choice(Some("2a00:1450::5"), any, None).is_err());
        assert!(v6_choice(Some("garbage"), any, routed).is_err());
        // The endpoint must listen on that address.
        assert!(v6_choice(None, "0.0.0.0:3478".parse().unwrap(), routed).is_err());
        let one: SocketAddr = "[2a00:1450::5]:3478".parse().unwrap();
        assert!(v6_choice(None, one, routed).is_err());
        assert_eq!(
            v6_choice(Some("2a00:1450::5"), one, routed),
            Ok(Some("2a00:1450::5".parse().unwrap()))
        );
    }

    #[test]
    fn fingerprint_matches_rfc_5769_crc() {
        // CRC-32 check value of "123456789" (IEEE 802.3).
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
