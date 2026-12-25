//! ICMP echo to the address of a page's `/ws` connections, timed against the
//! page load's TCP handshakes. Off unless `ICMP_PROBE=1`.
//!
//! An IP-level VPN (WireGuard, OpenVPN, IPsec, most VPN apps) carries the
//! client's own packets, so every round trip the server times runs client →
//! exit → server and the latency triangle shows no gap. An echo request to the
//! connection's address stops at whatever holds that address, the VPN exit
//! included: the handshake minus the fastest echo is the leg behind it
//! (CalcuLatency, USENIX Security 2024). A home router behind Wi-Fi, a carrier
//! gateway answering for the radio leg, a DS-Lite AFTR or a roaming home
//! network make the same shape, so the class is logged with 0 points
//! (`icmp_class`).
//!
//! The server sends this packet unasked, so it stays off until the operator
//! turns it on and tells the visitors. On, a `/ws` upgrade that passed
//! the page-token-for-address check starts one burst of four echo requests per
//! public IPv4 address per sniffer TTL, within a global budget, carrying the
//! connection's observed source port as the echo id: on shared IPv4 with port
//! ranges (MAP-E, A+P) the border relay hands it to the CPE that holds the
//! visitor's port. Anything else sends nothing. The socket takes echo replies
//! only, and a classic BPF filter drops in the kernel every reply that does not
//! carry this process's random magic. Only the fastest reply time and the
//! counts are kept, keyed by the page token, for the sniffer TTL.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use dashmap::{DashMap, mapref::entry::Entry};
use tokio::io::unix::AsyncFd;

/// Echo requests per burst, and the gap between them.
const ECHOES: u8 = 4;
const ECHO_GAP: Duration = Duration::from_millis(25);
/// A burst is done at its last reply or this long after it started.
const BURST_WAIT: Duration = Duration::from_secs(2);
/// A request is forgotten this long after it left.
const IN_FLIGHT: Duration = Duration::from_secs(5);
const SWEEP_EVERY: Duration = Duration::from_secs(10);
/// Global budget: bursts per second, and the most saved up.
const BURSTS_PER_SEC: f64 = 25.0;
const BURST_BUDGET: f64 = 50.0;
const MAX_TOKENS: usize = 20_000;
const RCVBUF: libc::c_int = 64 * 1024;
const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;
/// The payload: the per-process magic, then the burst's nonce.
const NONCE: usize = 12;
const PAYLOAD: usize = 4 + NONCE;
/// `ICMP_FILTER` (linux/icmp.h), at level `SOL_RAW`: a mask of the types to drop.
const ICMP_FILTER: libc::c_int = 1;

/// A page token's burst as `/me` reads it: counts and the fastest reply only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IcmpResult {
    pub(crate) min_rtt_us: Option<u32>,
    pub(crate) replies: u8,
    /// All four replies came, or the burst started `BURST_WAIT` ago.
    pub(crate) done: bool,
}

struct Burst {
    addr: Ipv4Addr,
    nonce: [u8; NONCE],
    started: Instant,
    at_secs: u64,
    sent: u8,
    replies: u8,
    min_rtt_us: Option<u32>,
}

impl Burst {
    fn done(&self, now: Instant) -> bool {
        self.replies >= ECHOES || now.saturating_duration_since(self.started) >= BURST_WAIT
    }
}

/// An echo request waiting for its reply: whose burst, and when it left.
struct InFlight {
    token: Arc<str>,
    sent: Instant,
}

struct Bucket {
    bursts: f64,
    at: Instant,
}

impl Bucket {
    fn take(&mut self, now: Instant) -> bool {
        let refill = now.saturating_duration_since(self.at).as_secs_f64() * BURSTS_PER_SEC;
        self.bursts = (self.bursts + refill).min(BURST_BUDGET);
        self.at = self.at.max(now);
        if self.bursts < 1.0 {
            return false;
        }
        self.bursts -= 1.0;
        true
    }
}

pub(crate) struct IcmpProbe {
    on: bool,
    /// `None` while off, and in tests that only record their bursts.
    sock: Option<Arc<AsyncFd<OwnedFd>>>,
    /// `ICMP_PROBE_ONLY`: (network, mask) pairs; empty = every public address.
    only: Vec<(u32, u32)>,
    magic: [u8; 4],
    ttl_secs: u64,
    bucket: Mutex<Bucket>,
    /// Address → when its burst started (epoch seconds).
    marks: DashMap<Ipv4Addr, u64>,
    results: DashMap<Arc<str>, Burst>,
    /// (address, id, seq) of the requests not answered yet.
    in_flight: DashMap<(Ipv4Addr, u16, u16), InFlight>,
    /// Every burst admitted, (address, id): the tests' probe-call counter.
    #[cfg(test)]
    bursts: Mutex<Vec<(Ipv4Addr, u16)>>,
}

impl IcmpProbe {
    /// Sends nothing, keeps nothing.
    pub(crate) fn off(ttl_secs: u64) -> Self {
        IcmpProbe {
            on: false,
            sock: None,
            only: Vec::new(),
            magic: [0; 4],
            ttl_secs,
            bucket: Mutex::new(Bucket {
                bursts: BURST_BUDGET,
                at: Instant::now(),
            }),
            marks: DashMap::new(),
            results: DashMap::new(),
            in_flight: DashMap::new(),
            #[cfg(test)]
            bursts: Mutex::new(Vec::new()),
        }
    }

    /// From the environment: on only with `ICMP_PROBE=1` (the operator's
    /// decision); `ICMP_PROBE_ONLY=<cidr,...>` confines it to those IPv4
    /// prefixes. Must run on the runtime that reads the replies. The process
    /// holds CAP_NET_RAW for its packet capture already.
    pub(crate) fn from_env(ttl_secs: u64) -> Self {
        let on = std::env::var("ICMP_PROBE").ok();
        let only = std::env::var("ICMP_PROBE_ONLY").ok();
        Self::from_vars(on.as_deref(), only.as_deref(), ttl_secs)
    }

    fn from_vars(on: Option<&str>, only: Option<&str>, ttl_secs: u64) -> Self {
        if on != Some("1") {
            return Self::off(ttl_secs);
        }
        match Self::open(only, ttl_secs) {
            Ok(probe) => {
                eprintln!(
                    "icmp: echo probe on{}",
                    only.map_or_else(String::new, |o| format!(" (only {o})"))
                );
                probe
            }
            Err(e) => {
                eprintln!("icmp: echo probe off ({e})");
                Self::off(ttl_secs)
            }
        }
    }

    fn open(only: Option<&str>, ttl_secs: u64) -> Result<Self, String> {
        let only = only.map(prefixes).transpose()?.unwrap_or_default();
        let mut magic = [0u8; 4];
        getrandom::fill(&mut magic).map_err(|e| e.to_string())?;
        let fd = raw_socket(magic).map_err(|e| e.to_string())?;
        // SAFETY: `fd` is an `OwnedFd`: open until the `AsyncFd` that owns it
        // is dropped, and never replaced.
        let sock = unsafe { AsyncFd::register(fd) }.map_err(|e| e.to_string())?;
        Ok(IcmpProbe {
            on: true,
            sock: Some(Arc::new(sock)),
            only,
            magic,
            ..Self::off(ttl_secs)
        })
    }

    /// Starts the reply reader and the sweep; nothing while off. Both end
    /// with the probe.
    pub(crate) fn spawn(self: &Arc<Self>) {
        if !self.on {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let _vital = crate::Vital;
            let mut every = tokio::time::interval(SWEEP_EVERY);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                every.tick().await;
                let Some(probe) = weak.upgrade() else { break };
                probe.sweep(Instant::now(), now_secs());
            }
        });
        let Some(sock) = self.sock.clone() else {
            return;
        };
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let _vital = crate::Vital;
            let mut buf = [0u8; 512];
            loop {
                let Ok(mut ready) = sock.readable().await else {
                    return;
                };
                match ready.try_io(|fd| recv(fd.get_ref(), &mut buf)) {
                    Ok(Ok(n)) => {
                        let Some(probe) = weak.upgrade() else { return };
                        probe.on_reply(&buf[..n], Instant::now());
                    }
                    Ok(Err(_)) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(_would_block) => {}
                }
            }
        });
    }

    /// Starts the burst for the page `token` whose `/ws` connection came
    /// from `peer` (canonical, the port as observed), if `admit` lets it.
    /// Never blocks; the result is read with [`IcmpProbe::result`].
    pub(crate) fn probe(self: &Arc<Self>, token: &str, peer: SocketAddr) {
        let Some((addr, nonce)) = self.admit(token, peer, Instant::now(), now_secs()) else {
            return;
        };
        let id = peer.port();
        #[cfg(test)]
        self.bursts.lock().unwrap().push((addr, id));
        let Some(sock) = self.sock.clone() else {
            return;
        };
        let probe = Arc::clone(self);
        let token: Arc<str> = token.into();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(ECHO_GAP);
            for seq in 0..u16::from(ECHOES) {
                every.tick().await;
                let packet = echo_request(id, seq, probe.magic, nonce);
                let key = (addr, id, seq);
                let flight = InFlight {
                    token: token.clone(),
                    sent: Instant::now(),
                };
                probe.in_flight.insert(key, flight);
                if send_to(sock.get_ref(), &packet, addr).is_err() {
                    probe.in_flight.remove(&key);
                    continue;
                }
                if let Some(mut burst) = probe.results.get_mut(&*token) {
                    burst.sent += 1;
                }
            }
        });
    }

    /// A public IPv4 address (inside `ICMP_PROBE_ONLY` if set) with no
    /// burst within the sniffer TTL, a token without one, room for its
    /// result and a burst left in the budget; otherwise nothing (fail-open).
    fn admit(
        &self,
        token: &str,
        peer: SocketAddr,
        now: Instant,
        now_secs: u64,
    ) -> Option<(Ipv4Addr, [u8; NONCE])> {
        if !self.on {
            return None;
        }
        let IpAddr::V4(addr) = crate::web_service::canonical_ip(peer.ip()) else {
            return None;
        };
        let inside = |&(net, mask): &(u32, u32)| u32::from(addr) & mask == net;
        if !crate::bot_score::is_public_ip(IpAddr::V4(addr))
            || !(self.only.is_empty() || self.only.iter().any(inside))
            || self.results.len() >= MAX_TOKENS
            || self.results.contains_key(token)
        {
            return None;
        }
        let mut nonce = [0u8; NONCE];
        getrandom::fill(&mut nonce).ok()?;
        match self.marks.entry(addr) {
            Entry::Occupied(mark) if now_secs <= mark.get().saturating_add(self.ttl_secs) => {
                return None;
            }
            mark => {
                if !self.bucket.lock().ok()?.take(now) {
                    return None;
                }
                mark.insert(now_secs);
            }
        }
        let burst = Burst {
            addr,
            nonce,
            started: now,
            at_secs: now_secs,
            sent: 0,
            replies: 0,
            min_rtt_us: None,
        };
        self.results.insert(token.into(), burst);
        Some((addr, nonce))
    }

    /// One packet off the socket: an echo reply to one of this probe's requests
    /// from the address it went to, with the burst's magic and nonce, while the
    /// burst is not done yet. Anything else is ignored.
    fn on_reply(&self, packet: &[u8], now: Instant) {
        let Some(reply) = parse_reply(packet, self.magic) else {
            return;
        };
        let key = (reply.src, reply.id, reply.seq);
        let Some((token, sent)) = self.in_flight.get(&key).map(|f| (f.token.clone(), f.sent))
        else {
            return;
        };
        let Some(mut burst) = self.results.get_mut(&*token) else {
            return;
        };
        if burst.addr != reply.src || burst.nonce != reply.nonce || burst.done(now) {
            return;
        }
        if self.in_flight.remove(&key).is_none() {
            return;
        }
        let rtt =
            u32::try_from(now.saturating_duration_since(sent).as_micros()).unwrap_or(u32::MAX);
        burst.replies += 1;
        burst.min_rtt_us = Some(burst.min_rtt_us.map_or(rtt, |min| min.min(rtt)));
    }

    /// The burst of page `token`, if its address is `ip` and it is within
    /// the sniffer TTL. A burst none of whose requests left reads as none.
    pub(crate) fn result(&self, token: &str, ip: IpAddr) -> Option<IcmpResult> {
        let (now, now_secs) = (Instant::now(), now_secs());
        let burst = self.results.get(token)?;
        if IpAddr::V4(burst.addr) != ip || now_secs > burst.at_secs.saturating_add(self.ttl_secs) {
            return None;
        }
        let done = burst.done(now);
        (!(done && burst.sent == 0)).then_some(IcmpResult {
            min_rtt_us: burst.min_rtt_us,
            replies: burst.replies,
            done,
        })
    }

    /// Results and address marks go at the sniffer TTL, requests nobody
    /// answered after `IN_FLIGHT`.
    fn sweep(&self, now: Instant, now_secs: u64) {
        let fresh = |at: u64| now_secs <= at.saturating_add(self.ttl_secs);
        self.results.retain(|_, b| fresh(b.at_secs));
        self.marks.retain(|_, at| fresh(*at));
        self.in_flight
            .retain(|_, f| now.saturating_duration_since(f.sent) <= IN_FLIGHT);
    }
}

/// The ICMP comparison as a class, no times: `-` not probed (off, IPv6, a
/// private or unlisted address, the budget, or another page of the address
/// within the TTL), `pending` the burst not done, `noreply`, `nobase` no
/// trusted end-to-end TCP RTT to compare with, then by the gap between that
/// handshake and the fastest echo: `near` under max(25 ms, a quarter of
/// the handshake), `leg_far` 100 ms or more with a handshake of three echoes
/// or more, `leg` otherwise (`AppRttRecord::ping_class`'s thresholds).
pub(crate) fn icmp_class(r: Option<&IcmpResult>, tcp_low_ms: Option<f64>) -> &'static str {
    let Some(r) = r else { return "-" };
    if !r.done {
        return "pending";
    }
    let Some(icmp_us) = r.min_rtt_us.filter(|_| r.replies > 0) else {
        return "noreply";
    };
    let Some(tcp) = tcp_low_ms else {
        return "nobase";
    };
    let icmp = f64::from(icmp_us) / 1000.0;
    let gap = tcp - icmp;
    if gap < 25f64.max(tcp / 4.0) {
        "near"
    } else if gap >= 100.0 && tcp >= 3.0 * icmp {
        "leg_far"
    } else {
        "leg"
    }
}

/// `ICMP_PROBE_ONLY`'s IPv4 prefixes (a bare address is a /32). Set but
/// empty is an error, not "every public address": an unset template
/// variable must not lift the confinement.
fn prefixes(list: &str) -> Result<Vec<(u32, u32)>, String> {
    let only: Vec<_> = list
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let bad = || format!("bad ICMP_PROBE_ONLY entry {entry:?}");
            let (ip, len) = entry.split_once('/').unwrap_or((entry, "32"));
            let ip: Ipv4Addr = ip.parse().map_err(|_| bad())?;
            let len: u32 = len.parse().ok().filter(|l| *l <= 32).ok_or_else(bad)?;
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            Ok((u32::from(ip) & mask, mask))
        })
        .collect::<Result<_, String>>()?;
    if only.is_empty() {
        return Err("empty ICMP_PROBE_ONLY".into());
    }
    Ok(only)
}

/// RFC 1071: zero over a message whose checksum field is right.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn echo_request(id: u16, seq: u16, magic: [u8; 4], nonce: [u8; NONCE]) -> [u8; 8 + PAYLOAD] {
    let mut p = [0u8; 8 + PAYLOAD];
    p[0] = ECHO_REQUEST;
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[8..12].copy_from_slice(&magic);
    p[12..].copy_from_slice(&nonce);
    let sum = checksum(&p);
    p[2..4].copy_from_slice(&sum.to_be_bytes());
    p
}

#[derive(Debug, PartialEq, Eq)]
struct Reply {
    src: Ipv4Addr,
    id: u16,
    seq: u16,
    nonce: [u8; NONCE],
}

/// An IPv4 datagram as a raw socket reads it: an echo reply, code 0, with a
/// valid checksum and `magic` leading its payload.
fn parse_reply(packet: &[u8], magic: [u8; 4]) -> Option<Reply> {
    let ihl = usize::from(*packet.first()? & 0x0f) * 4;
    if packet[0] >> 4 != 4 || ihl < 20 || packet.len() < ihl || packet[9] != 1 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]])).min(packet.len());
    let icmp = packet.get(ihl..total)?;
    if icmp.len() < 8 + PAYLOAD
        || icmp[0] != ECHO_REPLY
        || icmp[1] != 0
        || checksum(icmp) != 0
        || icmp[8..12] != magic
    {
        return None;
    }
    Some(Reply {
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        id: u16::from_be_bytes([icmp[4], icmp[5]]),
        seq: u16::from_be_bytes([icmp[6], icmp[7]]),
        nonce: icmp[12..8 + PAYLOAD].try_into().ok()?,
    })
}

/// Classic BPF over the IPv4 datagram a raw socket reads: keep an echo
/// reply whose payload starts with `magic`, drop the rest in the kernel.
fn filter_program(magic: u32) -> [libc::sock_filter; 7] {
    const LDX_B_MSH: u16 = 0x01 | 0x10 | 0xa0; // X = 4 * ([k] & 0xf)
    const LD_B_IND: u16 = 0x10 | 0x40; // A = [X + k], one byte
    const LD_W_IND: u16 = 0x40; // A = [X + k], four bytes
    const JEQ_K: u16 = 0x05 | 0x10;
    const RET_K: u16 = 0x06;
    let op = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    [
        op(LDX_B_MSH, 0, 0, 0),
        op(LD_B_IND, 0, 0, 0),
        op(JEQ_K, 0, 3, u32::from(ECHO_REPLY)),
        op(LD_W_IND, 0, 0, 8),
        op(JEQ_K, 0, 1, magic),
        op(RET_K, 0, 0, 0xffff),
        op(RET_K, 0, 0, 0),
    ]
}

/// A non-blocking raw ICMP socket that takes echo replies only, filtered on
/// `magic`, with a 64 KiB receive buffer: a reply flood drops in the kernel.
fn raw_socket(magic: [u8; 4]) -> io::Result<OwnedFd> {
    // SAFETY: socket(2) returns a new descriptor or -1.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is open and owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let types: u32 = !(1 << ECHO_REPLY);
    setsockopt(&fd, libc::SOL_RAW, ICMP_FILTER, &types)?;
    let program = filter_program(u32::from_be_bytes(magic));
    let fprog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };
    setsockopt(&fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fprog)?;
    setsockopt(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &RCVBUF)?;
    Ok(fd)
}

fn setsockopt<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` points to a live `T` of the given size.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (value as *const T).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn send_to(fd: &OwnedFd, packet: &[u8], addr: Ipv4Addr) -> io::Result<()> {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(addr.octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: `packet` and `sin` outlive the call.
    let r = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&sin as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn recv(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buf` is writable for its length.
    let r = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
    usize::try_from(r).map_err(|_| io::Error::last_os_error())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
impl IcmpProbe {
    /// On, but without a socket: admits bursts as a live probe does and only
    /// records them (`bursts`).
    pub(crate) fn recording(ttl_secs: u64) -> Self {
        IcmpProbe {
            on: true,
            magic: *b"cgIP",
            ..Self::off(ttl_secs)
        }
    }

    /// Off, holding one finished burst: four replies, the fastest `rtt_us`.
    pub(crate) fn with_result(token: &str, ip: Ipv4Addr, rtt_us: u32) -> Self {
        let probe = Self::off(90);
        probe.put_result(token, ip, rtt_us);
        probe
    }

    /// Gives `token` a finished burst from `ip`, as [`IcmpProbe::with_result`].
    pub(crate) fn put_result(&self, token: &str, ip: Ipv4Addr, rtt_us: u32) {
        let burst = Burst {
            addr: ip,
            nonce: [0; NONCE],
            started: Instant::now(),
            at_secs: now_secs(),
            sent: ECHOES,
            replies: ECHOES,
            min_rtt_us: Some(rtt_us),
        };
        self.results.insert(token.into(), burst);
    }

    /// The bursts admitted so far: (address, echo id).
    pub(crate) fn bursts(&self) -> Vec<(Ipv4Addr, u16)> {
        self.bursts.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 160);
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn peer(ip: Ipv4Addr, port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    /// The echo reply `addr` would send to `request`, as a raw socket reads
    /// it: an IPv4 header with `options` extra bytes, then the ICMP message.
    fn reply_from(addr: Ipv4Addr, request: &[u8], options: usize) -> Vec<u8> {
        let mut icmp = request.to_vec();
        icmp[0] = ECHO_REPLY;
        icmp[2..4].copy_from_slice(&[0, 0]);
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let ihl = 20 + options;
        let mut ip = vec![0x40 | (ihl / 4) as u8, 0];
        ip.extend(((ihl + icmp.len()) as u16).to_be_bytes());
        ip.extend([0, 0, 0x40, 0, 57, 1, 0, 0]);
        ip.extend(addr.octets());
        ip.extend([203, 0, 113, 13]);
        ip.extend(std::iter::repeat_n(1u8, options));
        ip.extend(icmp);
        ip
    }

    /// A small interpreter for the cBPF instructions `filter_program` uses:
    /// the bytes the kernel would keep (0 = drop).
    fn run_filter(program: &[libc::sock_filter], packet: &[u8]) -> u32 {
        let (mut a, mut x, mut pc) = (0u32, 0usize, 0usize);
        loop {
            let i = &program[pc];
            pc += 1;
            match i.code {
                0xb1 => x = 4 * usize::from(packet[i.k as usize] & 0x0f),
                0x50 => match packet.get(x + i.k as usize) {
                    Some(&b) => a = u32::from(b),
                    None => return 0,
                },
                0x40 => match packet.get(x + i.k as usize..x + i.k as usize + 4) {
                    Some(w) => a = u32::from_be_bytes(w.try_into().unwrap()),
                    None => return 0,
                },
                0x15 => pc += usize::from(if a == i.k { i.jt } else { i.jf }),
                0x06 => return i.k,
                code => panic!("opcode {code:#x}"),
            }
        }
    }

    #[test]
    fn echo_request_checksum_and_parse_roundtrip() {
        let nonce = *b"nonce-twelve";
        let request = echo_request(40_123, 2, *b"cgIP", nonce);
        assert_eq!((request[0], request[1]), (ECHO_REQUEST, 0));
        assert_eq!(checksum(&request), 0);
        assert_eq!(&request[8..12], b"cgIP");
        for options in [0, 4, 40] {
            let reply = reply_from(PUBLIC, &request, options);
            assert_eq!(
                parse_reply(&reply, *b"cgIP"),
                Some(Reply {
                    src: PUBLIC,
                    id: 40_123,
                    seq: 2,
                    nonce
                }),
                "{options}"
            );
        }
        // RFC 1071 over an odd length pads with a zero byte.
        assert_eq!(checksum(&[0xff]), !0xff00);
    }

    #[test]
    fn the_echo_id_is_the_connection_s_port() {
        let probe = Arc::new(IcmpProbe::recording(90));
        let ws = peer(PUBLIC, 40_123);
        let (addr, nonce) = probe.admit(TOKEN, ws, Instant::now(), now_secs()).unwrap();
        assert_eq!(addr, PUBLIC);
        let request = echo_request(ws.port(), 0, probe.magic, nonce);
        assert_eq!(u16::from_be_bytes([request[4], request[5]]), 40_123);
        // Through `probe`, an IPv4-mapped peer too.
        let mapped = Arc::new(IcmpProbe::recording(90));
        let v6: SocketAddr = "[::ffff:81.2.69.160]:51000".parse().unwrap();
        mapped.probe(TOKEN, v6);
        assert_eq!(mapped.bursts(), [(PUBLIC, 51_000)]);
    }

    #[test]
    fn reply_must_match() {
        let probe = IcmpProbe::recording(90);
        let t0 = Instant::now();
        let (_, nonce) = probe
            .admit(TOKEN, peer(PUBLIC, 40_000), t0, now_secs())
            .unwrap();
        for seq in 0..4 {
            let flight = InFlight {
                token: TOKEN.into(),
                sent: t0,
            };
            probe.in_flight.insert((PUBLIC, 40_000, seq), flight);
        }
        let request = |id, seq, magic, nonce| echo_request(id, seq, magic, nonce);
        let at = t0 + Duration::from_millis(30);
        let replies = |p: &IcmpProbe| p.results.get(TOKEN).unwrap().replies;
        let ours = request(40_000, 0, probe.magic, nonce);
        let mut wrong_type = reply_from(PUBLIC, &ours, 0);
        wrong_type[20] = ECHO_REQUEST;
        let mut bad_sum = reply_from(PUBLIC, &ours, 0);
        bad_sum[22] ^= 1;
        for bad in [
            reply_from(Ipv4Addr::new(81, 2, 69, 161), &ours, 0),
            reply_from(PUBLIC, &request(40_001, 0, probe.magic, nonce), 0),
            reply_from(PUBLIC, &request(40_000, 7, probe.magic, nonce), 0),
            reply_from(
                PUBLIC,
                &request(40_000, 0, probe.magic, *b"other-nonce!"),
                0,
            ),
            reply_from(PUBLIC, &request(40_000, 0, *b"xxxx", nonce), 0),
            wrong_type,
            bad_sum,
        ] {
            probe.on_reply(&bad, at);
        }
        assert_eq!(replies(&probe), 0);
        // A forged reply cancels nothing: the real one still counts, once.
        probe.on_reply(&reply_from(PUBLIC, &ours, 0), at);
        probe.on_reply(&reply_from(PUBLIC, &ours, 0), at);
        assert_eq!(replies(&probe), 1);
        let late = reply_from(PUBLIC, &request(40_000, 1, probe.magic, nonce), 0);
        probe.on_reply(&late, t0 + Duration::from_millis(12));
        let burst = probe.results.get(TOKEN).unwrap();
        assert_eq!((burst.replies, burst.min_rtt_us), (2, Some(12_000)));
        drop(burst);
        // After the burst is done nothing more counts.
        let after = reply_from(PUBLIC, &request(40_000, 2, probe.magic, nonce), 0);
        probe.on_reply(&after, t0 + BURST_WAIT);
        assert_eq!(replies(&probe), 2);
    }

    #[test]
    fn never_probes() {
        let probe = IcmpProbe {
            only: prefixes("81.2.69.0/24, 203.0.113.13").unwrap(),
            ..IcmpProbe::recording(90)
        };
        let now = Instant::now();
        for ip in [
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.9",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "198.51.100.7",
            "81.2.70.1",
        ] {
            let p = peer(ip.parse().unwrap(), 40_000);
            assert_eq!(probe.admit(TOKEN, p, now, now_secs()), None, "{ip}");
        }
        let v6: SocketAddr = "[2a00:1450:4001::1]:40000".parse().unwrap();
        assert_eq!(probe.admit(TOKEN, v6, now, now_secs()), None);
        assert!(
            probe
                .admit(TOKEN, peer(PUBLIC, 40_000), now, now_secs())
                .is_some()
        );
        assert!(prefixes("81.2.69.0/33").is_err() && prefixes("host").is_err());
    }

    #[test]
    fn one_burst_per_address_per_sniffer_ttl() {
        let probe = Arc::new(IcmpProbe::recording(90));
        let (now, secs) = (Instant::now(), now_secs());
        assert!(
            probe
                .admit(TOKEN, peer(PUBLIC, 40_000), now, secs)
                .is_some()
        );
        // Another page of the address, or the same page again, within 90 s.
        let other = "fedcba9876543210fedcba9876543210";
        assert_eq!(
            probe.admit(other, peer(PUBLIC, 40_001), now, secs + 90),
            None
        );
        assert_eq!(probe.admit(TOKEN, peer(PUBLIC, 40_000), now, secs), None);
        let ip = IpAddr::V4(PUBLIC);
        assert_eq!(
            icmp_class(probe.result(other, ip).as_ref(), Some(180.0)),
            "-"
        );
        // Past the TTL the address may be probed again.
        assert!(
            probe
                .admit(other, peer(PUBLIC, 40_001), now, secs + 91)
                .is_some()
        );
    }

    #[test]
    fn results_are_per_token() {
        let probe = IcmpProbe::with_result(TOKEN, PUBLIC, 2_000);
        let ip = IpAddr::V4(PUBLIC);
        assert_eq!(probe.result(TOKEN, ip).unwrap().min_rtt_us, Some(2_000));
        assert_eq!(probe.result("fedcba9876543210fedcba9876543210", ip), None);
        // The token's result only for its own address.
        assert_eq!(probe.result(TOKEN, "81.2.69.161".parse().unwrap()), None);
    }

    #[test]
    fn budget_exhausted_sends_nothing() {
        let probe = Arc::new(IcmpProbe::recording(90));
        {
            let mut bucket = probe.bucket.lock().unwrap();
            let now = Instant::now();
            *bucket = Bucket {
                bursts: BURST_BUDGET,
                at: now,
            };
            for _ in 0..50 {
                assert!(bucket.take(now));
            }
            assert!(!bucket.take(now));
            // 25 a second come back.
            assert!(bucket.take(now + Duration::from_millis(50)));
            assert!(!bucket.take(now + Duration::from_millis(50)));
            bucket.at = Instant::now() + Duration::from_secs(60);
        }
        probe.probe(TOKEN, peer(PUBLIC, 40_000));
        assert!(probe.bursts().is_empty());
        assert_eq!(probe.result(TOKEN, IpAddr::V4(PUBLIC)), None);
        // The address was not marked: it gets its burst once there is budget.
        probe.bucket.lock().unwrap().at = Instant::now() - Duration::from_secs(1);
        probe.probe(TOKEN, peer(PUBLIC, 40_000));
        assert_eq!(probe.bursts(), [(PUBLIC, 40_000)]);
    }

    #[test]
    fn sweep_drops_results_after_the_sniffer_ttl() {
        let probe = IcmpProbe::recording(90);
        let (t0, secs) = (Instant::now(), now_secs());
        probe.admit(TOKEN, peer(PUBLIC, 40_000), t0, secs).unwrap();
        let flight = InFlight {
            token: TOKEN.into(),
            sent: t0,
        };
        probe.in_flight.insert((PUBLIC, 40_000, 0), flight);
        probe.sweep(t0 + Duration::from_secs(5), secs + 90);
        assert_eq!((probe.results.len(), probe.marks.len()), (1, 1));
        assert_eq!(probe.in_flight.len(), 1);
        probe.sweep(t0 + Duration::from_secs(6), secs + 90);
        assert_eq!(probe.in_flight.len(), 0);
        probe.sweep(t0 + Duration::from_secs(91), secs + 91);
        assert_eq!((probe.results.len(), probe.marks.len()), (0, 0));
    }

    #[test]
    fn off_without_icmp_probe() {
        for on in [None, Some(""), Some("0"), Some("true")] {
            let probe = Arc::new(IcmpProbe::from_vars(on, Some("81.2.69.0/24"), 90));
            assert!(!probe.on && probe.sock.is_none(), "{on:?}");
            probe.probe(TOKEN, peer(PUBLIC, 40_000));
            assert!(probe.bursts().is_empty() && probe.results.is_empty());
        }
        // ICMP_PROBE_ONLY set to nothing (an unset template variable) keeps
        // it off rather than probing every public address.
        for only in ["", " ", ", ,"] {
            assert!(prefixes(only).is_err(), "{only:?}");
            let probe = Arc::new(IcmpProbe::from_vars(Some("1"), Some(only), 90));
            assert!(!probe.on && probe.sock.is_none(), "{only:?}");
            probe.probe(TOKEN, peer(PUBLIC, 40_000));
            assert!(probe.bursts().is_empty(), "{only:?}");
        }
    }

    #[test]
    fn the_filter_program_accepts_only_our_magic() {
        let magic = *b"cgIP";
        let program = filter_program(u32::from_be_bytes(magic));
        let nonce = *b"nonce-twelve";
        let ours = echo_request(40_000, 0, magic, nonce);
        for options in [0, 4, 40] {
            assert_eq!(
                run_filter(&program, &reply_from(PUBLIC, &ours, options)),
                0xffff
            );
        }
        let foreign = echo_request(40_000, 0, *b"ping", nonce);
        assert_eq!(run_filter(&program, &reply_from(PUBLIC, &foreign, 0)), 0);
        // An echo request carries the magic only if its sender copied it.
        let mut request = reply_from(PUBLIC, &ours, 0);
        request[20] = ECHO_REQUEST;
        assert_eq!(run_filter(&program, &request), 0);
        // A truncated reply is dropped, not read past its end.
        assert_eq!(run_filter(&program, &reply_from(PUBLIC, &ours, 0)[..27]), 0);
    }

    #[test]
    fn icmp_class_thresholds() {
        let done = |icmp_ms: u32| IcmpResult {
            min_rtt_us: Some(icmp_ms * 1000),
            replies: 4,
            done: true,
        };
        assert_eq!(icmp_class(None, Some(66.0)), "-");
        let pending = IcmpResult {
            done: false,
            ..done(60)
        };
        assert_eq!(icmp_class(Some(&pending), Some(66.0)), "pending");
        let silent = IcmpResult {
            min_rtt_us: None,
            replies: 0,
            ..done(60)
        };
        assert_eq!(icmp_class(Some(&silent), Some(66.0)), "noreply");
        assert_eq!(icmp_class(Some(&done(60)), None), "nobase");
        for (tcp, icmp, class) in [
            (66.0, 60, "near"),
            (180.0, 120, "leg"),
            (250.0, 30, "leg_far"),
            (120.0, 10, "leg_far"),
            (300.0, 150, "leg"),
        ] {
            assert_eq!(
                icmp_class(Some(&done(icmp)), Some(tcp)),
                class,
                "{tcp}/{icmp}"
            );
        }
    }
}
