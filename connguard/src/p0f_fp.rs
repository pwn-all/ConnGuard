// src/p0f_fp.rs
//
// SYN fingerprint sniffer -> in-memory map
// Primary key: (src_ip, src_port)
// Fallback key: src_ip (last seen for this IP)
//
// Dependencies:
//   dashmap = "6"
//   pcap = "2.4.0"
//   etherparse = "0.21"

use dashmap::DashMap;
use etherparse::{LaxNetSlice, LaxSlicedPacket, NetSlice, SlicedPacket, TransportSlice};
use pcap::{Active, Capture};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// ===== PUBLIC API =====

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    DarwinOk,
    DarwinVpn,
    WindowsNorm,
    WindowsVpn, // Windows stack on a reduced path MTU (`reduced_path_mtu`)
    UnixOk,
    UnixVpn,
    BotScanner, // crafted SYN: scanner / raw-socket bot (masscan, zmap, ...)
    SparseSyn,  // scanner-shaped SYN with one tell only: crafted, or a tiny embedded stack
    TcpValid,   // valid SYN whose option layout names no single OS family
    #[allow(dead_code)]
    Anomaly,
}

impl Label {
    /// Every label, in declaration order: `ALL[label as usize] == label`.
    pub const ALL: [Label; 10] = [
        Label::DarwinOk,
        Label::DarwinVpn,
        Label::WindowsNorm,
        Label::WindowsVpn,
        Label::UnixOk,
        Label::UnixVpn,
        Label::BotScanner,
        Label::SparseSyn,
        Label::TcpValid,
        Label::Anomaly,
    ];

    #[inline(always)]
    pub fn as_str(self) -> &'static str {
        match self {
            Label::DarwinOk => "DARWIN_OK",
            Label::DarwinVpn => "DARWIN_VPN",
            Label::WindowsNorm => "WINDOWS_OK",
            Label::WindowsVpn => "WINDOWS_VPN",
            Label::UnixOk => "UNIX_OK",
            Label::UnixVpn => "UNIX_VPN",
            Label::BotScanner => "BOT_SCANNER",
            Label::SparseSyn => "SPARSE_SYN",
            Label::TcpValid => "TCP_VALID",
            Label::Anomaly => "ANOMALY",
        }
    }
}

/// key = (src_ip, src_port)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpPort {
    pub ip: IpAddr,
    pub port: u16,
}

/// Raw TCP/IP SYN signature components, captured for fingerprinting. These are
/// the OS-stack-defining parts of the p0f signature; together they form a stable
/// per-stack network fingerprint that is independent of the network path (unlike
/// MSS/RTT). `Copy` so `Record` stays `Copy`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SynSig {
    /// Initial-TTL class (64 / 128 / 255) — OS family.
    pub ttl_c: u8,
    /// Observed IP TTL / IPv6 hop-limit on the SYN. With `ttl_c` this gives the
    /// network hop count (`ttl_c - raw_ttl`) — a near-zero distance from a public
    /// IP means the peer is co-located with the server (proxy/VPN exit).
    pub raw_ttl: u8,
    /// Advertised TCP window size.
    pub win: u16,
    /// Window-scale shift (valid only when `has_ws`).
    pub ws: u8,
    pub has_ws: bool,
    /// TCP timestamps option present.
    pub ts: bool,
    /// TCP option *layout* (order), as raw option codes; length in `opt_len`.
    pub opt_arr: [u8; 16],
    pub opt_len: u8,
    /// TCP TSval from the SYN's timestamp option (0 = absent). The client's TCP
    /// timestamp clock at SYN time — a foundation for cross-connection clock-skew
    /// device linkage and a crafted-stack tell when present-but-zero.
    pub tsval: u32,
    /// The SYN's IP-layer bits. `None` when not captured, or for a page
    /// load's `/ws` SYNs that did not all carry the same bits.
    pub ip: Option<IpLayer>,
    /// IPv6 extension headers and IPv4 options ahead of TCP. Kept apart from
    /// `ip`: these are ANDed across SYNs of one connection or page load, not
    /// shown, and scored (`ip_layer_anomaly`).
    pub ip_ext: IpExt,
    /// The SYN arrived in IP fragments ([`FRAGMENTED_SYN`]), or another SYN of
    /// this (ip, port) did within the sniffer TTL. Kept apart from `ip` too:
    /// the `/ws` aggregate drops `ip` when the three SYNs differ in any bit
    /// (ECN varies per connection on Apple stacks), and this one is scored.
    pub fragmented: bool,
}

/// IP-layer bits of a SYN, shown and counted, never scored on their own.
///
/// On IPv4, DF, ID and TOS describe whoever last wrote the IP header. IPv6-only
/// carriers reach a host without an AAAA record only through RFC 7915
/// NAT64/464XLAT translators, which clear DF on every SYN and choose the ID; pf
/// scrub and `set ip df 0` rewrite these fields too. ECN setup changes from one
/// connection to the next (a retransmitted SYN drops ECE/CWR), and the record
/// keeps the last SYN. No consumer may treat these bits as a client tell
/// outside `crafted_syn`. The raw ID, DSCP, flow label and TFO cookie are never
/// stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct IpLayer {
    /// Don't Fragment. `None` on IPv6, whose base header has no DF bit.
    pub df: Option<bool>,
    /// The IP identification is 0. `None` on IPv6.
    pub id_zero: Option<bool>,
    /// ECN codepoint of the IPv4 TOS or IPv6 traffic class (0-3).
    pub ip_ecn: u8,
    pub tcp_ecn: SynEcn,
}

/// The ECN negotiation a SYN asks for, from its AE, CWR and ECE flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SynEcn {
    #[default]
    Off,
    /// CWR and ECE: classic ECN (RFC 3168).
    Classic,
    /// AE, CWR and ECE: Accurate ECN.
    Accurate,
    /// Any other combination.
    Other,
}

impl SynEcn {
    pub fn from_flags(ae: bool, cwr: bool, ece: bool) -> Self {
        match (ae, cwr, ece) {
            (false, false, false) => SynEcn::Off,
            (false, true, true) => SynEcn::Classic,
            (true, true, true) => SynEcn::Accurate,
            _ => SynEcn::Other,
        }
    }
}

/// The IP-layer headers a SYN carried beyond the base header, as bits. No
/// default OS stack adds any; DPI-circumvention tools and operator telemetry
/// leaking past a domain edge do. `*_DROPPED` marks kinds this kernel never
/// answers (`seg6_enabled=0`, `accept_source_route=0`, no NetLabel DOI).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IpExt {
    pub v6_ext: u8,
    pub v4_opts: u8,
}

pub const V6_HBH: u8 = 1;
pub const V6_DEST: u8 = 2;
/// A routing header of a type other than 2/3/4 with segments-left 0.
pub const V6_ROUTING: u8 = 4;
/// A Fragment header with offset 0 and M clear.
pub const V6_ATOMIC_FRAG: u8 = 8;
/// AH, a type 2/3/4 routing header, or segments-left above 0.
pub const V6_DROPPED: u8 = 16;
pub const V4_OPTIONS: u8 = 1;
/// LSRR, SSRR, CIPSO or a malformed option list.
pub const V4_DROPPED: u8 = 2;

impl IpExt {
    /// The bits two SYNs share: a header stands only if every copy carried it.
    pub fn and(self, other: IpExt) -> IpExt {
        IpExt {
            v6_ext: self.v6_ext & other.v6_ext,
            v4_opts: self.v4_opts & other.v4_opts,
        }
    }
}

/// The finding for a SYN whose IP layer carried headers the kernel accepted.
/// Kinds it drops are never scored: on an exact record they can only be a
/// packet the server never answered.
pub(crate) fn ip_layer_anomaly(ext: &IpExt) -> Option<&'static str> {
    if ext.v6_ext & (V6_HBH | V6_DEST | V6_ROUTING) != 0 && ext.v6_ext & V6_DROPPED == 0 {
        Some(
            "Anomalous TCP SYN at the IP layer: IPv6 extension headers ahead of TCP, which no default OS stack or browser adds to a SYN",
        )
    } else if ext.v4_opts & V4_OPTIONS != 0 && ext.v4_opts & V4_DROPPED == 0 {
        Some(
            "Anomalous TCP SYN at the IP layer: IPv4 header options, which no default OS stack or browser adds to a SYN",
        )
    } else {
        None
    }
}

/// The finding for a SYN that arrived in IP fragments. Every OS sets DF on
/// its SYNs, which are 52 to 64 bytes (120 at most with IP options), and no
/// real link has an MTU below 576 (IPv4) or 1280 (IPv6): nmap `-f`, zapret2's
/// `ipfrag` on a SYN and raw-socket evasion tools fragment one.
pub(crate) const FRAGMENTED_SYN: &str =
    "Anomalous TCP SYN: sent in IP fragments, which no operating system does";

/// The IPv6 extension headers ahead of the transport, or `None` for a real
/// fragment (`fragment_of` reads those). Options the kernel refuses drop the
/// packet (`v6_options_ok`).
fn v6_ext_bits(exts: &etherparse::Ipv6ExtensionsSlice, limits: &OptLimits) -> Option<u8> {
    use etherparse::Ipv6ExtensionSlice::*;
    let opts = |h: &[u8], hbh: bool, bit: u8| {
        if v6_options_ok(h, hbh, limits) {
            bit
        } else {
            V6_DROPPED
        }
    };
    let mut bits = 0;
    for ext in exts.clone() {
        bits |= match ext {
            HopByHop(h) => opts(h.slice(), true, V6_HBH),
            DestinationOptions(h) => opts(h.slice(), false, V6_DEST),
            Routing(rh) => {
                let (kind, segments_left) = (rh.slice()[2], rh.slice()[3]);
                if matches!(kind, 2..=4) || segments_left != 0 {
                    V6_DROPPED
                } else {
                    V6_ROUTING
                }
            }
            Fragment(frag) => {
                if frag.is_fragmenting_payload() {
                    return None;
                }
                V6_ATOMIC_FRAG
            }
            Authentication(_) => V6_DROPPED,
        };
    }
    Some(bits)
}

/// IPv4 header options as the `ip_options_compile` of Linux 6.12 reads a
/// received packet's: EOL ends the list, NOP is one byte, unknown options pass.
/// A malformed TLV, Record Route or Timestamp with a bad pointer, length or
/// overflow, a second one of either, a short Router Alert, a source route
/// (`accept_source_route` is off on hosts) or CIPSO (no DOI) drops the packet.
fn v4_opt_bits(opts: &[u8]) -> u8 {
    if opts.is_empty() {
        return 0;
    }
    let bits = V4_OPTIONS;
    let (mut i, mut rr, mut ts) = (0, false, false);
    while let Some(&kind) = opts.get(i) {
        match kind {
            0 => break,
            1 => {
                i += 1;
                continue;
            }
            _ => {}
        }
        let len = opts.get(i + 1).map_or(0, |&l| l as usize);
        if len < 2 || i + len > opts.len() {
            return bits | V4_DROPPED;
        }
        // The pointer (1-based), and Timestamp's overflow and flags.
        let ptr = opts.get(i + 2).map_or(0, |&p| p as usize);
        let oflw_flags = opts.get(i + 3).copied().unwrap_or(0);
        let ok = match kind {
            // LSRR, CIPSO, SSRR.
            131 | 134 | 137 => false,
            // Record Route.
            7 => {
                !std::mem::replace(&mut rr, true)
                    && len >= 3
                    && ptr >= 4
                    && (ptr > len || ptr + 3 <= len)
            }
            // Timestamp: four bytes per entry, eight with an address.
            68 => {
                let room = if matches!(oflw_flags & 0x0f, 1 | 3) {
                    7
                } else {
                    3
                };
                // A full one counts its overflow, which may not wrap.
                let full_ok = oflw_flags & 0x0f == 3 || oflw_flags >> 4 != 15;
                !std::mem::replace(&mut ts, true)
                    && len >= 4
                    && ptr >= 5
                    && if ptr <= len {
                        ptr + room <= len
                    } else {
                        full_ok
                    }
            }
            // Router Alert.
            148 => len >= 4,
            _ => true,
        };
        if !ok {
            return bits | V4_DROPPED;
        }
        i += len;
    }
    bits
}

/// Linux's limits on the options of a Hop-by-Hop (index 0) or Destination
/// Options header (1): `max_hbh_opts_number` / `max_dst_opts_number` (a
/// negative count also refuses unknown options) and `max_hbh_length` /
/// `max_dst_opts_length`.
#[derive(Debug, Clone, Copy)]
struct OptLimits {
    max_count: [i64; 2],
    max_len: [u64; 2],
}

impl OptLimits {
    const DEFAULT: OptLimits = OptLimits {
        max_count: [8; 2],
        max_len: [i32::MAX as u64; 2],
    };

    fn from_proc() -> Self {
        let read = |name: &str, default: i64| {
            std::fs::read_to_string(format!("/proc/sys/net/ipv6/{name}"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(default)
        };
        let [count, len] = [Self::DEFAULT.max_count[0], Self::DEFAULT.max_len[0] as i64];
        OptLimits {
            max_count: [
                read("max_hbh_opts_number", count),
                read("max_dst_opts_number", count),
            ],
            max_len: [
                read("max_hbh_length", len).max(0) as u64,
                read("max_dst_opts_length", len).max(0) as u64,
            ],
        }
    }
}

/// A Hop-by-Hop (`hbh`) or Destination Options header `h`, from its next header
/// byte on, as the `ip6_parse_tlv` of Linux 6.12 reads it: padding runs of at
/// most 7 zero bytes, at most `max_count` other options, and every one of those
/// either known and well formed or unknown with the skip action (`00` in its
/// top bits). Hop-by-Hop sits right behind the base header, which places its
/// options for IOAM's alignment rule.
fn v6_options_ok(h: &[u8], hbh: bool, limits: &OptLimits) -> bool {
    let which = usize::from(!hbh);
    let max_count = limits.max_count[which];
    if h.len() as u64 > limits.max_len[which] {
        return false;
    }
    let (mut i, mut pad, mut count) = (2, 0, 0);
    while let Some(&kind) = h.get(i) {
        if kind == 0 {
            pad += 1;
            if pad > 7 {
                return false;
            }
            i += 1;
            continue;
        }
        let Some(len) = h.get(i + 1).map(|&l| usize::from(l) + 2) else {
            return false;
        };
        let Some(data) = h.get(i + 2..i + len) else {
            return false;
        };
        if kind == 1 {
            pad += len;
            if pad > 7 || data.iter().any(|&b| b != 0) {
                return false;
            }
        } else {
            count += 1;
            let ok = match (hbh, kind) {
                // Router Alert.
                (true, 0x05) => data.len() == 2,
                // IOAM, ignored unless an interface enables it.
                (true, 0x31) => (40 + i) % 4 == 0,
                // Jumbo Payload beside a non-zero payload length, CALIPSO
                // with no DOI, Home Address with no Mobile IPv6 state.
                (true, 0xc2 | 0x07) | (false, 0xc9) => false,
                _ => max_count >= 0 && kind >> 6 == 0,
            };
            if !ok || count > max_count.unsigned_abs() {
                return false;
            }
            pad = 0;
        }
        i += len;
    }
    true
}

/// Running totals of one label's SYN IP-layer bits. Counts only: no address,
/// port or time.
#[derive(Default)]
struct IpLayerCounts {
    syns: AtomicU64,
    v4_syns: AtomicU64,
    df_clear: AtomicU64,
    id_zero: AtomicU64,
    df_clear_id_zero: AtomicU64,
    ip_ecn_set: AtomicU64,
    ecn_classic: AtomicU64,
    ecn_accurate: AtomicU64,
    ecn_other: AtomicU64,
}

impl IpLayerCounts {
    fn add(&self, ip: IpLayer) {
        let bump = |counter: &AtomicU64, hit: bool| {
            if hit {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        };
        let df_clear = ip.df == Some(false);
        let id_zero = ip.id_zero == Some(true);
        bump(&self.syns, true);
        bump(&self.v4_syns, ip.df.is_some());
        bump(&self.df_clear, df_clear);
        bump(&self.id_zero, id_zero);
        bump(&self.df_clear_id_zero, df_clear && id_zero);
        bump(&self.ip_ecn_set, ip.ip_ecn != 0);
        bump(&self.ecn_classic, ip.tcp_ecn == SynEcn::Classic);
        bump(&self.ecn_accurate, ip.tcp_ecn == SynEcn::Accurate);
        bump(&self.ecn_other, ip.tcp_ecn == SynEcn::Other);
    }

    fn snapshot(&self, label: Label) -> IpLayerStats {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        IpLayerStats {
            label: label.as_str(),
            syns: get(&self.syns),
            v4_syns: get(&self.v4_syns),
            df_clear: get(&self.df_clear),
            id_zero: get(&self.id_zero),
            df_clear_id_zero: get(&self.df_clear_id_zero),
            ip_ecn_set: get(&self.ip_ecn_set),
            ecn_classic: get(&self.ecn_classic),
            ecn_accurate: get(&self.ecn_accurate),
            ecn_other: get(&self.ecn_other),
        }
    }
}

/// One label's SYN IP-layer totals since start (`/api/fp/debug` `syn_ip`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct IpLayerStats {
    pub label: &'static str,
    pub syns: u64,
    pub v4_syns: u64,
    pub df_clear: u64,
    pub id_zero: u64,
    pub df_clear_id_zero: u64,
    pub ip_ecn_set: u64,
    pub ecn_classic: u64,
    pub ecn_accurate: u64,
    pub ecn_other: u64,
}

impl SynSig {
    /// Normalised, network-path-independent stack signature string, e.g.
    /// `64:65535:7:MNWNNTS:1` = `ttl_class:window:wscale:option-layout:timestamps`.
    /// MSS is deliberately excluded (path-dependent) — it is exposed separately.
    /// So are the IP-layer bits (`ip`): middleboxes rewrite them and ECN setup
    /// flips between connections of one host, so a real Mac would change its
    /// v21 network hash and report temporal drift.
    pub fn as_string(&self) -> String {
        let mut opts = String::with_capacity(self.opt_len as usize);
        for &c in &self.opt_arr[..self.opt_len as usize] {
            opts.push(match c {
                MSS => 'M',
                NOP => 'N',
                WS => 'W',
                SACKOK => 'S',
                TS => 'T',
                EOL => 'E',
                _ => 'O',
            });
        }
        let ws = if self.has_ws { self.ws as i16 } else { -1 };
        format!(
            "{}:{}:{}:{}:{}",
            self.ttl_c, self.win, ws, opts, self.ts as u8
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Record {
    pub label: Label,
    pub ts: u64, // epoch seconds (wall clock) — TTL cleanup & lookup
    /// SYN capture time in microseconds (libpcap clock). Used as the t0 for the
    /// passive handshake-RTT measurement; not used for eviction.
    pub syn_us: u64,
    /// Passive handshake RTT in microseconds (time between the client's SYN and
    /// its handshake-completing ACK). 0 = not measured yet.
    pub rtt_us: u32,
    /// TCP MSS advertised in the client SYN (0 = absent/unknown). The path MTU is
    /// `mss + 40` (IPv4 + TCP header overhead). Stored so the scoring layer can
    /// treat a reduced path-MTU as an explicit, standalone tunnel/VPN signal,
    /// not only folded into the OS label.
    pub mss: u16,
    /// Within-connection TCP timestamp clock frequency in Hz (0 = unknown),
    /// derived from (handshake-ACK TSval − SYN TSval) / handshake RTT. Reliable
    /// only when the RTT is large enough to span several clock ticks; corroborates
    /// the OS (Linux ~250/1000 Hz) and flags implausible/emulated clocks.
    pub ts_freq_hz: u16,
    /// The SYN's sequence number. The handshake-completing ACK carries it
    /// plus one, which names the SYN the kernel answered (`record_ack`).
    pub isn: u32,
    /// That ACK, or the first data segment in its place (`record_data`), was
    /// seen, whether or not it gave an RTT (Karn, a bogus gap).
    pub acked: bool,
    /// The TLS listener accepted this SYN's connection: until it accepts the
    /// next one, no other SYN and ACK on the (ip, port) take its place.
    pub accepted: bool,
    /// The ACK (time, TSval) naming this SYN while an accepted one held the
    /// place: read once the listener accepts this one's connection.
    pub held_ack: Option<(u64, u32)>,
    /// Raw TCP/IP stack signature (for the network fingerprint).
    pub sig: SynSig,
}

/// Passive TLS ClientHello fingerprint (JA4) captured for a connection. Stored
/// in a side map (not in `Record`, which stays `Copy`) because the ClientHello
/// arrives in a later packet than the SYN and JA4 is a heap `String`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ja4Rec {
    pub ts: u64,
    pub ja4: String,
    /// Raw (pre-hash) JA4, shown only; `None` when longer than
    /// `tls_fp::MAX_JA4_R`.
    pub ja4_r: Option<String>,
    /// `tls_fp::LEGACY_*` classes of the hello's cipher suites.
    pub legacy: u8,
    /// A cipher suite outside Chromium's set (`stack_fp::non_chromium_suites`).
    pub non_chromium_suites: bool,
    /// The ClientHello carried GREASE values — the hallmark of a modern
    /// mainstream browser TLS stack (absent in many naive scrapers).
    pub has_grease: bool,
    /// The captured ClientHello carried a cleartext SNI (server_name extension).
    /// `false` means no/omitted SNI (or an ECH-encrypted one) was observed on the
    /// wire — distinct from "no ClientHello captured", which yields no `Ja4Rec`.
    pub sni: bool,
    /// Full ClientHello ALPN offer and structural/semantic metadata. These are
    /// connection facts, not catalogue matches.
    pub alpn: Vec<String>,
    pub semantic_issues: u8,
    pub client_hello_bytes: u16,
    pub quic_version: Option<u32>,
    pub quic_initial_valid: Option<bool>,
    /// A QUIC hello's Initials began at packet number 0 (Chromium's at 1);
    /// `None` for a TCP hello.
    pub quic_pn_zero: Option<bool>,
    /// `tls_fp::MARK_*` bits of the hello (`ClientHello::marks`).
    pub marks: u8,
}

/// The TLS reply timing of one TCP connection to 443, from inbound headers only
/// (`P0fFp::track_relay`). A relay that terminates TCP acknowledges the
/// server's packets itself, while the client's answers cross a leg the server
/// cannot see.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RelayTiming {
    /// The connection's SYN record time (epoch seconds): copies live as long
    /// as it does (`P0fFp::is_fresh`).
    pub captured_at: u64,
    /// G: the first payload (the ClientHello) after the handshake ACK, µs.
    /// `None`: no hello yet.
    pub hello_gap_us: Option<u32>,
    /// H: the first payload acknowledging server data (the TLS reply) after the
    /// latest pure ACK that advanced over that data, µs; 0 when the reply
    /// acknowledged more than that ACK did. `None`: not read yet, or later than
    /// the hello + 3 s.
    pub hidden_us: Option<u32>,
    /// Every TSval the values used was present, so both are bounded by the
    /// sender's clock; raw arrival differences otherwise (Windows sends no
    /// TCP timestamps).
    pub stamped: bool,
}

/// The longest a TLS reply may trail its hello and still be read as one: a
/// missed reply must not be replaced by a later request's think time.
const RELAY_REPLY_WINDOW_US: u64 = 3_000_000;
/// The slowest TCP timestamp clock in use (100 Hz), the tick a clock too
/// coarse to read over its handshake is taken at: it can only leave the
/// arrival value.
const RELAY_FALLBACK_TICK_US: u64 = 10_000;

/// `a` is after `b` in TCP sequence space.
fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// One connection's relay clock (`P0fFp::track_relay`). Arrival times are
/// the capture's µs; TSvals the client's own.
#[derive(Clone, Copy, Debug, Default)]
struct RelayClock {
    ts: u64,
    syn_us: u64,
    syn_tsval: Option<u32>,
    /// The first segment after the SYN (the handshake ACK, or the hello in
    /// its place).
    est_us: u64,
    est_tsval: Option<u32>,
    /// The server's ISN + 1: what the handshake ACK acknowledged.
    srv_next: u32,
    hello: Option<(u64, Option<u32>)>,
    /// The highest acknowledgement a pure ACK carried, and that ACK when it
    /// passed `srv_next`.
    acked: u32,
    ack: Option<(u64, Option<u32>)>,
    frozen: Option<RelayTiming>,
}

impl RelayClock {
    /// µs per tick of the client's TCP timestamp clock, over its handshake (the
    /// SYN to the handshake ACK). Under 30 ticks it is the longest tick that
    /// fits, span / (ticks - 1), which never under-reads the clock (a relay
    /// keeps its legs) and still bounds a near client's uplink queue (a 1 kHz
    /// clock at a 20 ms RTT); under 2 the fallback. Both are the client's
    /// packets, so a resent SYN-ACK (Karn) moves the arrival and the TSval span
    /// alike.
    fn tick_us(&self) -> u64 {
        let (Some(syn), Some(est)) = (self.syn_tsval, self.est_tsval) else {
            return RELAY_FALLBACK_TICK_US;
        };
        let ticks = u64::from(est.wrapping_sub(syn));
        let span = self.est_us.saturating_sub(self.syn_us);
        if !(2..1 << 31).contains(&ticks) || span == 0 {
            return RELAY_FALLBACK_TICK_US;
        }
        let tick = if ticks < 30 {
            span / (ticks - 1)
        } else {
            span / ticks
        };
        tick.clamp(1, RELAY_FALLBACK_TICK_US)
    }

    /// `arrival` µs between two of the client's segments, bounded by their
    /// TSvals: the sender stamps TSval before any queue, so the bound removes
    /// uplink queues (ACK prioritisation included), serialisation and the
    /// server's receive stalls. It only ever lowers a value; a backwards or
    /// wrapped TSval leaves the arrival value.
    fn bound(&self, arrival: u64, from: Option<u32>, to: Option<u32>) -> u32 {
        let stamped = match (from, to) {
            (Some(a), Some(b)) => Some(u64::from(b.wrapping_sub(a)))
                .filter(|d| *d < 1 << 31)
                .map(|d| d.saturating_mul(self.tick_us())),
            _ => None,
        };
        let v = stamped.map_or(arrival, |s| s.min(arrival));
        u32::try_from(v).unwrap_or(u32::MAX)
    }

    /// The values so far: the hello gap once there is a hello, no hidden
    /// round trip before the reply.
    fn open(&self) -> RelayTiming {
        let gap = self
            .hello
            .map(|(at, tsval)| self.bound(at.saturating_sub(self.est_us), self.est_tsval, tsval));
        RelayTiming {
            captured_at: self.ts,
            hello_gap_us: gap,
            hidden_us: None,
            stamped: self.syn_tsval.is_some()
                && self.est_tsval.is_some()
                && self.hello.is_some_and(|(_, t)| t.is_some()),
        }
    }

    /// One non-SYN segment to 443 (`ack` its acknowledgement number, `data`
    /// whether it carries payload). Returns the timing when this segment was
    /// the TLS reply. Both values are differences between two segments the
    /// client sent, so which of the server's transmissions an ACK answered
    /// (Karn) never enters: a resent flight moves the reference to the ACK that
    /// completed it.
    fn step(&mut self, at: u64, ack: u32, data: bool, tsval: Option<u32>) -> Option<RelayTiming> {
        if self.frozen.is_some() {
            return None;
        }
        if data {
            // The hello's segments acknowledge only the SYN-ACK.
            if !seq_after(ack, self.srv_next) {
                self.hello.get_or_insert((at, tsval));
                return None;
            }
            // The reply. Without its hello (not captured) there is no gap
            // to read, and the reply's own wait must not stand for one.
            let Some((hello_us, _)) = self.hello else {
                self.frozen = Some(RelayTiming {
                    captured_at: self.ts,
                    hello_gap_us: None,
                    hidden_us: None,
                    stamped: false,
                });
                return self.frozen;
            };
            let mut t = self.open();
            t.hidden_us = match self.ack {
                _ if at.saturating_sub(hello_us) > RELAY_REPLY_WINDOW_US => None,
                Some((ack_us, ack_tsval)) if ack == self.acked => {
                    t.stamped &= ack_tsval.is_some() && tsval.is_some();
                    Some(self.bound(at.saturating_sub(ack_us), ack_tsval, tsval))
                }
                // The reply acknowledged more than any pure ACK read: the
                // endpoint's ACK rode on it (a delayed ACK) or was missed.
                _ => {
                    t.stamped &= tsval.is_some();
                    Some(0)
                }
            };
            self.frozen = Some(t);
            return self.frozen;
        }
        // Window updates and duplicate or SACK ACKs do not advance.
        if seq_after(ack, self.acked) {
            self.acked = ack;
            self.ack = Some((at, tsval));
        }
        None
    }
}

pub struct P0fFp {
    // Exact match for a TCP connection
    map_ip_port: DashMap<IpPort, Record>,
    // Fallback: last seen label per IP (NAT/multi-port, delayed capture, etc.)
    map_ip_last: DashMap<IpAddr, Record>,

    // TLS JA4, keyed exactly like the SYN records (exact + per-IP fallback).
    map_ja4_port: DashMap<IpPort, Ja4Rec>,
    map_ja4_last: DashMap<IpAddr, Ja4Rec>,
    // QUIC JA4q, kept apart: a UDP port number says nothing about the TCP
    // connection with the same number (another tab, a /ws socket, a neighbour).
    // Per 4-tuple, the last few hellos completed there, each under its flow's
    // DCID.
    map_ja4q_port: DashMap<IpPort, Vec<QuicJa4>>,
    map_ja4q_last: DashMap<IpAddr, Ja4Rec>,

    // In-progress QUIC Initial CRYPTO reassembly — a QUIC ClientHello (curl
    // --http3, PQ Chrome) routinely spans two Initial packets.
    map_quic_crypto: DashMap<QuicFlow, QuicCrypto>,

    // SYNs of an (ip, port) with another ISN than its record's, kept beside
    // it until the handshake-completing ACK says which one the kernel
    // answered (`record_ack`): a decoy sent beside the real SYN must not
    // stand for the connection. At most `MAX_PENDING_SYNS` each.
    map_syn_pending: DashMap<IpPort, Vec<Record>>,

    // Karn's rule: connections whose SYN-ACK the kernel retransmitted, with the
    // wall-clock µs of the mark (the clock of `cap_us`). Their handshake ACK may
    // answer either SYN-ACK, so the RTT of a SYN seen at or before the mark is
    // ambiguous and never measured (see `void_rtt`).
    karn_void: DashMap<IpPort, u64>,

    // The TLS reply timing of each TCP connection to 443 whose SYN was
    // captured (`track_relay`), kept off `Record`, which is mirrored to
    // `map_ip_last`: it is never read for another connection.
    map_relay: DashMap<IpPort, RelayClock>,

    // IP datagrams under reassembly (`defragment`), with the fragments,
    // kept bytes and queues they hold per family (IPv4, IPv6) against
    // `frag_limits`, and the fragment count of each IPv4 source with one.
    map_frag: DashMap<FragKey, FragQueues>,
    frag_limits: FragLimits,
    frag_held: [AtomicU64; 2],
    frag_kept: [AtomicU64; 2],
    frag_queues: [AtomicU64; 2],
    frag_peers: DashMap<Ipv4Addr, FragPeer>,
    // The kernel's limits on IPv6 options (`v6_options_ok`).
    opt_limits: OptLimits,
    // This host's addresses on the capture interface, refreshed every
    // minute: the kernel reassembles only datagrams to these. Empty: not
    // known, so not checked.
    local_addrs: RwLock<Vec<IpAddr>>,

    ttl_secs: u64,
    // New keys the TCP and QUIC tables still take before the next `cleanup`:
    // anyone can send SYNs and Initials from forged addresses.
    room: [AtomicI64; 2],
    running: AtomicBool,
    health: CaptureHealth,
    // SYN IP-layer totals, indexed by `label as usize`.
    ip_stats: [IpLayerCounts; Label::ALL.len()],
}

/// Is the sniffer seeing every packet? Every verdict fails open on a missing
/// fingerprint, so under capture loss a clean verdict may only mean the sniffer
/// missed that client. Two independent views: libpcap's own drop counter, and
/// TLS ClientHellos (read by the TLS listeners) whose SYN the sniffer never
/// captured.
#[derive(Default)]
struct CaptureHealth {
    /// libpcap totals since start, summed from per-window deltas: libpcap's
    /// own u32 counters wrap and restart with every capture handle.
    pcap_received: AtomicU64,
    pcap_dropped: AtomicU64,
    /// Interface drops. Reported only: Linux counts frames of unhandled
    /// protocols here, so it rises on a healthy capture too.
    pcap_if_dropped: AtomicU64,
    /// TCP ClientHellos the TLS listeners read from peers other than this host
    /// ([`crate::hello_tap`]), and those with no SYN record for their
    /// connection.
    hellos: AtomicU64,
    hellos_without_syn: AtomicU64,
    /// Reported only, never a degraded window. Of those hellos, the ones sent
    /// in more than one TLS record, and those after a warning alert; TCP
    /// connections whose first bytes were not a readable ClientHello; UDP
    /// payloads in which a second Initial of the same connection follows the
    /// decrypted one (GRO-merged, walked: `quic_fp::walk_initials`); UDP/443
    /// datagrams the snaplen cut.
    hellos_multi_record: AtomicU64,
    hellos_after_alert: AtomicU64,
    hellos_unparsed: AtomicU64,
    quic_multi_initial: AtomicU64,
    quic_truncated: AtomicU64,
    /// IP fragments refused because the reassembly budget was full: a
    /// fragmented SYN may have been missed.
    frag_refused: AtomicU64,
    /// Reported only. SYNs with another ISN than a fresh record of their
    /// (ip, port) (port reuse, a decoy), and those a handshake ACK then
    /// named in the record's place (`P0fFp::promote`).
    syn_other_isn: AtomicU64,
    syn_picked_by_ack: AtomicU64,
    /// TCP connections to 443 whose TLS reply was read, per
    /// `geo_rtt::RELAY_CLASSES` entry of their own timing: counts only.
    relay_class: [AtomicU64; crate::geo_rtt::RELAY_CLASSES.len()],
    /// Epoch seconds until which verdicts count the capture as degraded.
    degraded_until: AtomicU64,
    /// The state last logged.
    logged_degraded: AtomicBool,
    /// Health windows closed, and those that were degraded themselves.
    windows: AtomicU64,
    degraded_windows: AtomicU64,
    /// Epoch seconds of the last window closed; 0 before the first.
    last_window_at: AtomicU64,
    /// Highest drop rate of a window with at least 10 drops this period.
    worst_window_drop_ppm: AtomicU32,
    /// Log-only coverage: TCP `/me` POSTs, and those whose own SYN was captured.
    tcp_me: AtomicU64,
    tcp_me_exact: AtomicU64,
    /// Log-only: homepage loads, those not watched for their report (the
    /// watch was full), those whose probe did not report in time, and those
    /// that reported after their server-only verdict.
    pages: AtomicU64,
    pages_unwatched: AtomicU64,
    pages_unreported: AtomicU64,
    pages_late: AtomicU64,
    /// Log-only, this period: `/me` POSTs on a reduced MSS (`note_me_mss`),
    /// per (IPv6, MSS, SYN family letter), each a count per [`MssNet`].
    mss_me: Mutex<BTreeMap<(bool, u16, char), [u64; 3]>>,
    /// No capture is open: it failed to open or `next_packet` failed, and the
    /// sniffer is waiting to reopen it.
    down: AtomicBool,
    /// Loss over [`SUSTAINED_LOSS_PERIODS`] periods in a row (see [`SustainedLoss`]).
    sustained_loss: AtomicBool,
    /// The last closed period, for `/api/fp/debug`.
    last_period: Mutex<Option<HealthPeriod>>,
}

/// One health window's deltas, taken every [`HEALTH_WINDOW`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct HealthWindow {
    received: u64,
    dropped: u64,
    hellos: u64,
    hellos_without_syn: u64,
    frag_refused: u64,
}

impl HealthWindow {
    /// At least 1% of packets dropped by libpcap, or at least a fifth of the
    /// ClientHellos arriving without their SYN. Both need a minimum count, so
    /// one stray packet on a quiet server does not degrade every verdict. One
    /// refused fragment is enough: the budget is full only under a flood.
    fn degraded(&self) -> bool {
        let drop_loss = self.dropped >= 10 && self.dropped * 100 >= self.received.max(1);
        let syn_loss = self.hellos_without_syn >= 5 && self.hellos_without_syn * 5 >= self.hellos;
        drop_loss || syn_loss || self.frag_refused >= 1
    }

    fn drop_ppm(&self) -> u32 {
        drop_ppm(self.dropped, self.received)
    }
}

fn drop_ppm(dropped: u64, received: u64) -> u32 {
    u32::try_from(dropped.saturating_mul(1_000_000) / received.max(1)).unwrap_or(u32::MAX)
}

/// How often the sniffer evaluates capture health.
const HEALTH_WINDOW: Duration = Duration::from_secs(10);
/// How long one degraded window marks verdicts as degraded.
const DEGRADED_HOLD_SECS: u64 = 60;
/// How often the cleaner thread logs a `capture_stats` summary.
const HEALTH_PERIOD: Duration = Duration::from_secs(900);
/// Distinct (IP version, MSS, family) keys one period's `mss_me=` names
/// beyond those of [`MSS_ME_WATCHED`] values.
const MSS_ME_VALUES: usize = 64;
/// Common mobile-carrier clamps and PPPoE's: with `bot_score::VPN_ONLY_MSS_V4`
/// the values `mss_me=` always names, so other values cannot push them out past
/// the cap.
const MSS_ME_WATCHED: [u16; 8] = [1344, 1360, 1380, 1400, 1410, 1420, 1440, 1452];

/// The network of a `/me` verdict's address, for `mss_me=`: a hosting one
/// (`ServerSignals::datacenter`), one with no ASN record
/// (`ServerSignals::asn_unlisted`), or another (an access network).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MssNet {
    Hosting = 0,
    Unlisted = 1,
    Other = 2,
}
/// Lossy periods in a row that make the loss sustained.
const SUSTAINED_LOSS_PERIODS: u8 = 3;
/// Wait before reopening a failed capture: doubles from the first value to the
/// second, and starts over once a capture stayed open for the second.
const REOPEN_BACKOFF: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));

/// One [`HEALTH_PERIOD`]'s capture summary: the counters' growth over it, and
/// the state when it closed. Windows close only on packets, so a quiet
/// period has none and `last_window_age_s` says how long the sniffer has been
/// idle.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct HealthPeriod {
    pub secs: u64,
    pub windows: u64,
    pub degraded_windows: u64,
    pub received: u64,
    pub dropped: u64,
    pub hellos: u64,
    pub hellos_without_syn: u64,
    pub tcp_me: u64,
    pub tcp_me_exact: u64,
    pub pages: u64,
    pub pages_unwatched: u64,
    pub pages_unreported: u64,
    pub pages_late: u64,
    pub worst_window_drop_ppm: u32,
    pub last_window_age_s: Option<u64>,
    pub down: bool,
    /// TLS replies read, per `geo_rtt::RELAY_CLASSES` entry.
    pub tls_relay: [u64; crate::geo_rtt::RELAY_CLASSES.len()],
}

impl HealthPeriod {
    fn drop_ppm(&self) -> u32 {
        drop_ppm(self.dropped, self.received)
    }

    /// At least 0.1% of packets dropped, and at least 100 of them.
    fn lossy(&self) -> bool {
        self.dropped >= 100 && self.drop_ppm() >= 1000
    }

    fn line(&self) -> String {
        let relay: Vec<String> = crate::geo_rtt::RELAY_CLASSES
            .iter()
            .zip(self.tls_relay)
            .filter(|(_, n)| *n > 0)
            .map(|(class, n)| format!("{class}:{n}"))
            .collect();
        format!(
            "capture_stats period_s={} windows={} degraded_windows={} recv={} drop={} drop_ppm={} worst_window_drop_ppm={} hellos={} hellos_without_syn={} tcp_me={} tcp_me_exact={} pages={} pages_unwatched={} pages_unreported={} pages_late={} last_window_age_s={} down={} tls_relay={}",
            self.secs,
            self.windows,
            self.degraded_windows,
            self.received,
            self.dropped,
            self.drop_ppm(),
            self.worst_window_drop_ppm,
            self.hellos,
            self.hellos_without_syn,
            self.tcp_me,
            self.tcp_me_exact,
            self.pages,
            self.pages_unwatched,
            self.pages_unreported,
            self.pages_late,
            self.last_window_age_s
                .map_or_else(|| "none".to_owned(), |s| s.to_string()),
            self.down,
            if relay.is_empty() {
                "none".to_owned()
            } else {
                relay.join(",")
            }
        )
    }
}

/// Whether capture loss is sustained: on after [`SUSTAINED_LOSS_PERIODS`]
/// lossy periods in a row, off at the first period that is not.
#[derive(Debug, Default)]
struct SustainedLoss {
    run: u8,
    on: bool,
}

impl SustainedLoss {
    /// Feed one closed period; returns the new state when it changed.
    fn push(&mut self, lossy: bool) -> Option<bool> {
        self.run = if lossy { self.run.saturating_add(1) } else { 0 };
        let on = self.run >= SUSTAINED_LOSS_PERIODS;
        (on != self.on).then(|| {
            self.on = on;
            on
        })
    }
}

/// The cleaner thread's period bookkeeping: the counters when the open period
/// began (as a [`HealthPeriod`] of totals), and the loss streak.
#[derive(Default)]
struct PeriodState {
    base: HealthPeriod,
    loss: SustainedLoss,
}

/// Capture-health counters for the operator (`/api/fp/debug`).
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct CaptureHealthSnapshot {
    pub degraded: bool,
    pub down: bool,
    pub sustained_loss: bool,
    pub pcap_received: u64,
    pub pcap_dropped: u64,
    pub pcap_if_dropped: u64,
    pub tls_hellos: u64,
    pub tls_hellos_without_syn: u64,
    pub tls_hellos_multi_record: u64,
    pub tls_hellos_after_alert: u64,
    pub tls_hellos_unparsed: u64,
    pub quic_multi_initial_datagrams: u64,
    pub quic_truncated_datagrams: u64,
    /// IP fragments refused since start (reassembly budget full).
    pub frag_refused: u64,
    pub syns_other_isn: u64,
    pub syns_picked_by_ack: u64,
    pub last_period: Option<HealthPeriod>,
}

/// One QUIC connection's first flight: its address, and the version and
/// Destination Connection ID every Initial of the client's first flight
/// repeats. An Initial of another connection on the same 4-tuple (a
/// version-negotiation retry, a DPI decoy) is another flow, so it can neither
/// merge into this hello nor clear it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct QuicFlow {
    ip: IpAddr,
    port: u16,
    version: u32,
    dcid: Vec<u8>,
}

/// A JA4q record and the Destination Connection ID of the first flight it
/// came from, which quinn names the connection by
/// (`Incoming::orig_dst_cid()`): a request reads its own connection's hello,
/// not the last one completed on its 4-tuple (a decoy's, an earlier
/// connection's behind a NAT that reused the port).
struct QuicJa4 {
    dcid: Vec<u8>,
    rec: Ja4Rec,
}

/// JA4q records kept per 4-tuple, the oldest dropped first. Each needs its own
/// complete hello, as a record on another port would, so the bound only stops
/// one 4-tuple from growing without limit.
const MAX_QUIC_HELLOS_PER_PORT: usize = 4;

/// Accumulated QUIC CRYPTO `(offset, data)` chunks across a client's Initial
/// packets, awaiting a complete ClientHello.
struct QuicCrypto {
    ts: u64,
    chunks: Vec<(u64, Vec<u8>)>,
    initial_valid: bool,
    /// One of the Initials carrying the hello was numbered 0: packet numbers
    /// never repeat, so it was the connection's first packet.
    pn_zero: bool,
}

/// Max bytes buffered for one QUIC ClientHello before giving up (real
/// ClientHellos are well under this). TCP's is rustls's own
/// ([`crate::tls_fp::HelloStream`]).
const MAX_CH_BYTES: usize = 16 * 1024;
/// CRYPTO chunks kept per QUIC flow: Chrome splits its hello into a few dozen.
const MAX_CH_CHUNKS: usize = 512;
/// Max concurrent in-progress QUIC ClientHello reassemblies (memory bound).
const MAX_CH_PARTIALS: usize = 10_000;
/// Stale partial-ClientHello TTL (seconds) — a ClientHello completes in ~1 RTT.
const CH_PARTIAL_TTL_SECS: u64 = 10;
/// How often the cleaner re-reads the capture interface's addresses.
const LOCAL_ADDRS_REFRESH: Duration = Duration::from_secs(60);
/// How often the cleaner thread starts a round (`cleanup`), unless a round
/// takes longer.
const CLEANUP_PERIOD: Duration = Duration::from_secs(1);
/// Keys in the largest TCP table, and in the largest QUIC table: over
/// `CROWDED_KEYS`, only accepted connections stay longer than
/// `CROWDED_TTL_SECS`; at `MAX_KEYS`, no new one is taken.
const CROWDED_KEYS: usize = 100_000;
const CROWDED_TTL_SECS: u64 = 5;
const MAX_KEYS: usize = 400_000;
/// `P0fFp::room`'s tables.
const TCP_TABLES: usize = 0;
const QUIC_TABLES: usize = 1;
/// Copies of one SYN (same (ip,port) and ISN) this close together are one
/// connection's: their extra IP headers stand only if every copy carried them.
const SYN_COPY_WINDOW_US: u64 = 10_000_000;
/// SYNs with other ISNs kept beside one (ip,port)'s record; a further one
/// drops the oldest.
const MAX_PENDING_SYNS: usize = 8;
/// The capture filter's ports: the tap reads nothing sent to another port.
const TCP_PORTS: [u16; 3] = [80, 443, 8443];
const QUIC_PORTS: [u16; 2] = [443, 8443];
/// Bytes kept of a datagram under reassembly from its TCP header on: the header
/// and the start of its data, which `ingest_tcp` does not read (the TCP
/// ClientHello comes from [`crate::hello_tap`]). The rest is only summed for
/// the checksum.
const FRAG_KEPT_BYTES: u32 = 4160;

/// One IP datagram under reassembly, keyed as Linux keys it: source,
/// destination and identification (IPv4 adds the protocol, always TCP here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragKey {
    src: IpAddr,
    dst: IpAddr,
    id: u32,
}

/// What a reassembled datagram takes from its offset-0 fragment.
#[derive(Debug, Clone, Copy)]
struct FragHead {
    raw_ttl: u8,
    ip: IpLayer,
    /// IPv4 options, or the IPv6 headers ahead of the Fragment header.
    ip_ext: IpExt,
    /// The Fragment header's next header, where the reassembled payload's
    /// header chain starts; TCP on IPv4.
    next: u8,
    /// Bytes ahead of the payload: the IPv4 header, or the IPv6 headers
    /// between the base header and the Fragment header.
    hdr_len: u32,
}

/// One IP fragment, as [`fragment_of`] decodes it.
#[derive(Debug)]
struct FragPiece<'a> {
    key: FragKey,
    /// Not an IPv4 fragment of another protocol: those are only counted
    /// (`FragLimits::max_dist`), as their kernel queues are keyed apart.
    tcp: bool,
    /// Position of `data` in the reassembled payload, in bytes.
    offset: u32,
    /// MF (IPv4) or M (IPv6): more fragments follow.
    more: bool,
    data: &'a [u8],
    /// This fragment's ECN codepoint.
    ecn: u8,
    /// On the offset-0 fragment only.
    head: Option<FragHead>,
}

/// What one fragment did to its datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FragStep {
    Queued,
    /// A duplicate, or a fragment the kernel answers with an error and drops
    /// on its own: the datagram goes on.
    Ignored,
    /// An overlap or a contradiction: the kernel drops the whole datagram.
    Killed,
}

/// A datagram under reassembly: Linux's fragment queue (`ip_frag_queue`,
/// `ip6_frag_queue`, `inet_frag_queue_insert`), so it completes exactly when
/// the kernel's does. Of the payload, the IPv6 headers and
/// [`FRAG_KEPT_BYTES`] from the TCP header on are kept.
struct FragPartial {
    /// Capture time of the fragment that opened it: the kernel's timer starts
    /// there, and only `ip_frag_reinit` restarts it.
    first_us: u64,
    /// Its source's fragment count at its last fragment (IPv4's
    /// `ipq.rid`, see `FragLimits::max_dist`).
    rid: u32,
    /// Fragment runs, start to end. A fragment that extends the highest one
    /// from its end joins its run; any other opens a run of its own.
    runs: BTreeMap<u32, u32>,
    /// The last fragment's end once seen (`last`), else the highest end.
    len: u32,
    last: bool,
    /// Payload bytes accepted; accepted fragments never overlap.
    meat: u32,
    /// Unfolded sum of every accepted byte as 16-bit words: fragments start
    /// at multiples of 8, so the sums of the pieces add up to the payload's.
    sum: u64,
    kept: Vec<(u32, Vec<u8>)>,
    kept_bytes: u64,
    /// Payload bytes from here on are not kept. Unbounded until the first
    /// fragment shows where TCP starts: the kernel accepts any number of
    /// 2 KiB Destination Options headers ahead of it.
    keep_end: u32,
    frags: u64,
    /// `1 << ecn` of every accepted fragment (`ip_frag_ecn_table`).
    ecn: u8,
    head: Option<FragHead>,
    /// Its upper layer is not TCP to a service port, or it carries a header
    /// the kernel drops: never read, its bytes let go. Its runs stay, so later
    /// fragments meet the queue the kernel still holds.
    foreign: bool,
}

impl FragPartial {
    fn new(first_us: u64) -> Self {
        FragPartial {
            first_us,
            rid: 0,
            runs: BTreeMap::new(),
            len: 0,
            last: false,
            meat: 0,
            sum: 0,
            kept: Vec::new(),
            kept_bytes: 0,
            keep_end: u32::MAX,
            frags: 0,
            ecn: 0,
            head: None,
            foreign: false,
        }
    }

    /// One fragment, by the kernel's rules: the end of the datagram may not
    /// move once the last fragment fixed it, nothing may lie past it, a
    /// fragment may not be empty, and a non-last one is cut to a multiple of 8
    /// bytes (IPv6 refuses it instead, and keeps the queue). The length a
    /// duplicate fixes stays, as in the kernel.
    fn add(&mut self, piece: &FragPiece, v6: bool) -> FragStep {
        let offset = piece.offset;
        let mut end = offset + piece.data.len() as u32;
        if v6 && end > 65_535 {
            return FragStep::Ignored;
        }
        if !piece.more {
            if end < self.len || self.last && end != self.len {
                return FragStep::Killed;
            }
            self.last = true;
            self.len = end;
        } else {
            if end % 8 != 0 {
                if v6 {
                    return FragStep::Ignored;
                }
                end &= !7;
            }
            if end > self.len {
                if self.last {
                    return FragStep::Killed;
                }
                self.len = end;
            }
        }
        if end == offset {
            return FragStep::Killed;
        }
        let step = self.insert(offset, end);
        if step != FragStep::Queued {
            return step;
        }
        let data = &piece.data[..(end - offset) as usize];
        self.meat += end - offset;
        self.sum += word_sum(data);
        self.ecn |= 1 << (piece.ecn & 3);
        self.frags += 1;
        if let Some(head) = piece.head {
            self.head = Some(head);
            match upper_layer(head, data) {
                Upper::Foreign => {
                    self.foreign = true;
                    self.kept = Vec::new();
                    self.kept_bytes = 0;
                }
                Upper::Tcp { off, .. } => self.keep_to(off as u32 + FRAG_KEPT_BYTES),
                // The headers run on past this fragment: keep every byte.
                Upper::Unknown => {}
            }
        }
        if !self.foreign && offset < self.keep_end {
            let keep = &data[..(end.min(self.keep_end) - offset) as usize];
            self.kept_bytes += keep.len() as u64;
            self.kept.push((offset, keep.to_vec()));
        }
        FragStep::Queued
    }

    /// Let go of the kept bytes from `keep_end` on.
    fn keep_to(&mut self, keep_end: u32) {
        self.keep_end = keep_end;
        self.kept.retain(|(offset, _)| *offset < keep_end);
        for (offset, bytes) in &mut self.kept {
            bytes.truncate((keep_end - *offset) as usize);
        }
        self.kept_bytes = self.kept.iter().map(|(_, b)| b.len() as u64).sum();
    }

    /// Place `offset..end` among the runs. Past the highest fragment it joins
    /// that run when it starts at its end and overlaps it when it starts
    /// before; below it, one inside a single run is a duplicate and any other
    /// overlap kills the datagram, also one that spans two adjacent runs.
    fn insert(&mut self, offset: u32, end: u32) -> FragStep {
        match self.runs.last_key_value().map(|(&s, &e)| (s, e)) {
            Some((start, tail)) if tail < end => {
                if offset < tail {
                    return FragStep::Killed;
                }
                self.runs
                    .insert(if offset == tail { start } else { offset }, end);
            }
            Some(_) => {
                // Runs are disjoint: only the one starting last below `end`
                // can reach past `offset`.
                if let Some((&s, &e)) = self.runs.range(..end).next_back()
                    && e > offset
                {
                    return if s <= offset && end <= e {
                        FragStep::Ignored
                    } else {
                        FragStep::Killed
                    };
                }
                self.runs.insert(offset, end);
            }
            None => {
                self.runs.insert(offset, end);
            }
        }
        FragStep::Queued
    }

    fn complete(&self) -> bool {
        self.last && self.head.is_some() && self.meat == self.len
    }
}

/// Queues one key may hold at once (`FragQueues`). A fragment that would
/// open another is refused, as over the budget.
const MAX_FRAG_QUEUES: usize = 8;

/// Every queue the kernel may hold for one key. The capture cannot always
/// tell: a fragment that arrives while a queue's timer may or may not have
/// fired (`FragLimits::early_us` to `timeout_us`) joins that queue and also
/// opens one of its own, and each is followed until it completes, dies or
/// times out. A real datagram completes within a round trip, so only an
/// evader's ever holds more than one.
#[derive(Default)]
struct FragQueues {
    queues: Vec<FragPartial>,
    /// One of them ended since the last fragment (completed, killed or timed
    /// out), which leaves the kernel no queue: the next fragment opens one.
    reopen: bool,
}

/// An IPv4 source's fragment count (Linux's `inet_peer` `rid`), kept while
/// it has a datagram under reassembly here.
struct FragPeer {
    rid: u32,
    /// Keys in `map_frag` from this source.
    keys: u32,
}

/// The kernel's reassembly limits, per family (IPv4, IPv6).
#[derive(Debug, Clone, Copy)]
struct FragLimits {
    /// How long a datagram may take to complete, from its first fragment:
    /// `ipfrag_time` / `ip6frag_time`, plus as much as the kernel's timer may
    /// fire late.
    timeout_us: [u64; 2],
    /// The earliest the kernel's timer may fire: `ipfrag_time` /
    /// `ip6frag_time` (it never fires early), less 100 ms for the skew
    /// between the capture's clock and the kernel's jiffies. From here to
    /// `timeout_us` the kernel may or may not still hold the queue.
    early_us: [u64; 2],
    /// `ipfrag_high_thresh` / 256 fragments held: the kernel charges every
    /// fragment at least 256 bytes, so it refuses before this does.
    max_frags: [u64; 2],
    /// `ipfrag_high_thresh` bytes kept.
    max_bytes: [u64; 2],
    /// `ipfrag_high_thresh` / 128 queues: the kernel charges each its
    /// struct, 200 bytes (`ipq`) and 184 (`frag_queue`) on 6.12 x86-64.
    max_queues: [u64; 2],
    /// `ipfrag_max_dist` (0: off). An IPv4 queue whose source sent more
    /// fragments than this, of any protocol and to any queue, since the
    /// queue's last one is purged and its timer restarted on its next
    /// (`ip_frag_too_far`, `ip_frag_reinit`); IPv6 has no such rule.
    max_dist: u32,
}

impl FragLimits {
    /// Linux's defaults.
    const TIMEOUT_SECS: [u64; 2] = [30, 60];
    const HIGH_THRESH: u64 = 4 << 20;
    const MAX_DIST: u32 = 64;
    /// A raised `ip6frag_time` counts as 60 s: fragments are held for
    /// `MAX_HOLD_SECS` at most, the timer's lateness and the
    /// cleaner's round (`CLEANUP_PERIOD`) included.
    const MAX_TIMEOUT_SECS: u64 = 60;
    #[cfg(test)]
    const MAX_HOLD_SECS: u64 = 67;
    /// The `CONFIG_HZ` choices Linux offers.
    const HZ: [u64; 4] = [100, 250, 300, 1000];
    #[cfg(test)]
    const DEFAULT: FragLimits = FragLimits::new(Self::TIMEOUT_SECS, [Self::HIGH_THRESH; 2]);

    const fn capped(secs: u64) -> u64 {
        if secs < Self::MAX_TIMEOUT_SECS {
            secs
        } else {
            Self::MAX_TIMEOUT_SECS
        }
    }

    const fn hold_us(secs: u64) -> u64 {
        let secs = Self::capped(secs);
        secs * 1_000_000 + Self::timer_slack_us(secs)
    }

    const fn early_us(secs: u64) -> u64 {
        (Self::capped(secs) * 1_000_000).saturating_sub(100_000)
    }

    /// How late the kernel may drop a datagram whose timer runs `secs`. The
    /// timer wheel never fires early: it rounds the expiry up to its level's
    /// granularity (`calc_index`), 8^n jiffies on level n, which holds the
    /// timers due in 63 << 3(n-1) jiffies or more. A 30 s timer at HZ 250 fires
    /// up to 2.048 s late, a 60 s one at HZ 100 up to 5.12 s. The largest over
    /// the HZ choices, plus the jiffy the first fragment arrived in and 100 ms
    /// for the timer softirq.
    const fn timer_slack_us(secs: u64) -> u64 {
        let (mut slack, mut i) = (0, 0);
        while i < Self::HZ.len() {
            let hz = Self::HZ[i];
            let mut level = 0;
            while secs * hz >= 63 << (3 * level) {
                level += 1;
            }
            let late = ((1 << (3 * level)) + 1) * 1_000_000 / hz;
            if late > slack {
                slack = late;
            }
            i += 1;
        }
        slack + 100_000
    }

    const fn new(timeout_secs: [u64; 2], high_thresh: [u64; 2]) -> Self {
        FragLimits {
            timeout_us: [
                Self::hold_us(timeout_secs[0]),
                Self::hold_us(timeout_secs[1]),
            ],
            early_us: [
                Self::early_us(timeout_secs[0]),
                Self::early_us(timeout_secs[1]),
            ],
            max_frags: [high_thresh[0] / 256, high_thresh[1] / 256],
            max_bytes: high_thresh,
            max_queues: [high_thresh[0] / 128, high_thresh[1] / 128],
            max_dist: Self::MAX_DIST,
        }
    }

    /// This host's limits, read once at start; one that cannot be read keeps
    /// Linux's default.
    fn from_proc() -> Self {
        let read = |path: &str, default: u64| {
            std::fs::read_to_string(path)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(default)
        };
        let [v4, v6] = Self::TIMEOUT_SECS;
        let max_dist = read("/proc/sys/net/ipv4/ipfrag_max_dist", Self::MAX_DIST.into());
        FragLimits {
            max_dist: u32::try_from(max_dist).unwrap_or(Self::MAX_DIST),
            ..FragLimits::new(
                [
                    read("/proc/sys/net/ipv4/ipfrag_time", v4),
                    read("/proc/sys/net/ipv6/ip6frag_time", v6),
                ],
                [
                    read("/proc/sys/net/ipv4/ipfrag_high_thresh", Self::HIGH_THRESH),
                    read("/proc/sys/net/ipv6/ip6frag_high_thresh", Self::HIGH_THRESH),
                ],
            )
        }
    }
}

/// Decode a frame (Ethernet II, at most one 802.1Q tag) as one IP fragment,
/// by hand: etherparse parses no fragment's data. `None` for a whole datagram and
/// for a fragment the kernel drops before reassembly; the regular path reads
/// no fragment.
fn fragment_of<'a>(frame: &'a [u8], opt_limits: &OptLimits) -> Option<FragPiece<'a>> {
    let (ether, ip) = match frame.get(12..14)? {
        [0x81, 0x00] => (frame.get(16..18)?, frame.get(18..)?),
        ether => (ether, frame.get(14..)?),
    };
    match ether {
        [0x08, 0x00] => v4_fragment(ip),
        [0x86, 0xdd] => v6_fragment(ip, opt_limits),
        _ => None,
    }
}

/// An IPv4 fragment, past `ip_rcv`'s checks: the header checksum, the
/// lengths, and options it does not drop (`v4_opt_bits`).
fn v4_fragment(ip: &[u8]) -> Option<FragPiece<'_>> {
    // Every captured packet passes here: the fragment test comes first.
    let flags = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]);
    let (more, offset) = (flags & 0x2000 != 0, u32::from(flags & 0x1fff) * 8);
    if !more && offset == 0 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ip[0] >> 4 != 4
        || ihl < 20
        || total < ihl
        || total > ip.len()
        || fold(word_sum(&ip[..ihl])) != 0xffff
    {
        return None;
    }
    let v4_opts = v4_opt_bits(&ip[20..ihl]);
    if v4_opts & V4_DROPPED != 0 {
        return None;
    }
    let id = u16::from_be_bytes([ip[4], ip[5]]);
    let addr = |at: usize| IpAddr::V4(Ipv4Addr::new(ip[at], ip[at + 1], ip[at + 2], ip[at + 3]));
    Some(FragPiece {
        key: FragKey {
            src: addr(12),
            dst: addr(16),
            id: u32::from(id),
        },
        tcp: ip[9] == 6,
        offset,
        more,
        data: &ip[ihl..total],
        ecn: ip[1] & 3,
        head: (offset == 0).then_some(FragHead {
            raw_ttl: ip[8],
            ip: IpLayer {
                df: Some(flags & 0x4000 != 0),
                id_zero: Some(id == 0),
                ip_ecn: ip[1] & 3,
                tcp_ecn: SynEcn::Off,
            },
            ip_ext: IpExt {
                v4_opts,
                ..IpExt::default()
            },
            next: 6,
            hdr_len: ihl as u32,
        }),
    })
}

/// An IPv6 fragment (offset or M set) behind headers the kernel accepts:
/// Hop-by-Hop first, Destination Options (both with options it takes,
/// `v6_options_ok`), routing headers of a type other than 2-4 with no segments
/// left. The Fragment header is RFC 8200's: bytes 2-3 are the offset in 8-byte
/// units, shifted left by 3, and M.
fn v6_fragment<'a>(ip: &'a [u8], opt_limits: &OptLimits) -> Option<FragPiece<'a>> {
    if ip.len() < 40 || ip[0] >> 4 != 6 {
        return None;
    }
    // A jumbogram (payload length 0) carries no Fragment header.
    let end = 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    if end == 40 || end > ip.len() {
        return None;
    }
    let ip = &ip[..end];
    let (mut next, mut at, mut bits) = (ip[6], 40, 0);
    while next != 44 {
        let (nh, len) = (*ip.get(at)?, (usize::from(*ip.get(at + 1)?) + 1) * 8);
        bits |= match next {
            0 if at == 40 => V6_HBH,
            60 => V6_DEST,
            43 if !matches!(ip.get(at + 2..at + 4)?, [2..=4, _] | [_, 1..=255]) => V6_ROUTING,
            _ => return None,
        };
        if next != 43 && !v6_options_ok(ip.get(at..at + len)?, next == 0, opt_limits) {
            return None;
        }
        next = nh;
        at += len;
    }
    let frag = ip.get(at..at + 8)?;
    let raw = u16::from_be_bytes([frag[2], frag[3]]);
    let (offset, more) = (u32::from(raw >> 3) * 8, raw & 1 != 0);
    // An atomic fragment is a whole datagram.
    if offset == 0 && !more {
        return None;
    }
    let data = &ip[at + 8..];
    // RFC 8200 §4.5 as Linux applies it: a first fragment without every
    // header through the upper-layer header is dropped (Parameter Problem,
    // code 3) before its queue is looked up.
    if offset == 0 && v6_head_truncated(frag[0], data) {
        return None;
    }
    let addr = |at: usize| {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&ip[at..at + 16]).unwrap(),
        ))
    };
    let ecn = (ip[1] >> 4) & 3;
    Some(FragPiece {
        key: FragKey {
            src: addr(8),
            dst: addr(24),
            id: u32::from_be_bytes([frag[4], frag[5], frag[6], frag[7]]),
        },
        tcp: true,
        offset,
        more,
        data,
        ecn,
        head: (offset == 0).then_some(FragHead {
            raw_ttl: ip[7],
            ip: IpLayer {
                ip_ecn: ecn,
                ..IpLayer::default()
            },
            ip_ext: IpExt {
                v6_ext: bits,
                ..IpExt::default()
            },
            next: frag[0],
            hdr_len: (at - 40) as u32,
        }),
    })
}

/// Linux's `ipv6frag_thdr_truncated` from the Fragment header on: the
/// headers after it walked as `ipv6_skip_exthdr` walks them, then room for
/// the upper-layer header. A chain it cannot read counts as complete.
fn v6_head_truncated(mut next: u8, data: &[u8]) -> bool {
    let mut at = 0usize;
    while matches!(next, 0 | 43 | 44 | 51 | 60) {
        let (Some(&nh), Some(&len)) = (data.get(at), data.get(at + 1)) else {
            return false;
        };
        at += match next {
            44 => 8,
            51 => (usize::from(len) + 2) * 4,
            _ => (usize::from(len) + 1) * 8,
        };
        next = nh;
    }
    let need = match next {
        59 => return false,
        6 => 20,
        17 | 58 => 8,
        _ => 1,
    };
    at + need > data.len()
}

/// The upper layer of a reassembled payload that begins with `data`.
enum Upper {
    /// TCP to a service port at `off`, behind the IPv6 headers `v6_ext`.
    Tcp { off: usize, v6_ext: u8 },
    /// Anything else, or a header the kernel drops.
    Foreign,
    /// `data` ends first.
    Unknown,
}

/// Where TCP starts in a datagram's payload: behind the Destination Options
/// and routing headers the kernel accepts after the Fragment header.
fn upper_layer(head: FragHead, data: &[u8]) -> Upper {
    let (mut next, mut at, mut bits) = (head.next, 0usize, 0u8);
    while next != 6 {
        let (Some(&nh), Some(&len)) = (data.get(at), data.get(at + 1)) else {
            return Upper::Unknown;
        };
        bits |= match next {
            60 => V6_DEST,
            43 => match data.get(at + 2..at + 4) {
                None => return Upper::Unknown,
                Some([2..=4, _] | [_, 1..=255]) => return Upper::Foreign,
                Some(_) => V6_ROUTING,
            },
            _ => return Upper::Foreign,
        };
        next = nh;
        at += (usize::from(len) + 1) * 8;
    }
    match data.get(at + 2..at + 4) {
        Some(&[hi, lo]) if TCP_PORTS.contains(&u16::from_be_bytes([hi, lo])) => Upper::Tcp {
            off: at,
            v6_ext: bits,
        },
        Some(_) => Upper::Foreign,
        None => Upper::Unknown,
    }
}

/// `data` as big-endian 16-bit words, summed without folding; an odd last
/// byte is the high byte of a word.
fn word_sum(data: &[u8]) -> u64 {
    data.chunks(2)
        .map(|w| u64::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)])))
        .sum()
}

/// One's-complement fold to 16 bits: 0xffff when a checksummed span is intact.
fn fold(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// The TCP pseudo-header of a datagram of `key` with `tcp_len` TCP bytes.
fn pseudo_header_sum(key: FragKey, tcp_len: u32) -> u64 {
    let addr = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => word_sum(&v4.octets()),
        IpAddr::V6(v6) => word_sum(&v6.octets()),
    };
    addr(key.src) + addr(key.dst) + u64::from(tcp_len >> 16) + u64::from(tcp_len & 0xffff) + 6
}

impl P0fFp {
    /// Start sniffer in background threads.
    /// ttl_secs MUST be > 0 when using (ip,port) keys (port reuse).
    pub fn start(iface: String, ttl_secs: u64) -> Arc<Self> {
        assert!(ttl_secs > 0, "ttl_secs must be > 0");

        let this = Arc::new(Self {
            opt_limits: OptLimits::from_proc(),
            ..Self::new(ttl_secs, FragLimits::from_proc())
        });
        this.refresh_local_addrs(&iface);

        // Sniffer thread
        {
            let st = this.clone();
            let iface = iface.clone();
            thread::Builder::new()
                .name("p0f_fp_sniffer".into())
                .spawn(move || {
                    let _vital = crate::Vital;
                    sniffer_loop(&st, &iface);
                })
                .expect("spawn p0f_fp_sniffer");
        }

        // Cleaner thread
        {
            let st = this.clone();
            thread::Builder::new()
                .name("p0f_fp_cleaner".into())
                .spawn(move || {
                    let _vital = crate::Vital;
                    // The period runs on this thread's clock: the sniffer
                    // blocks for as long as no packet arrives.
                    let mut period = PeriodState::default();
                    let mut period_start = Instant::now();
                    let mut addrs_read = Instant::now();
                    while st.running.load(Ordering::Relaxed) {
                        let round = Instant::now();
                        st.cleanup();
                        if addrs_read.elapsed() >= LOCAL_ADDRS_REFRESH {
                            addrs_read = Instant::now();
                            st.refresh_local_addrs(&iface);
                        }
                        let elapsed = period_start.elapsed();
                        if elapsed >= HEALTH_PERIOD {
                            period_start = Instant::now();
                            st.close_period(&mut period, elapsed.as_secs(), now_epoch_secs());
                        }
                        thread::sleep(CLEANUP_PERIOD.saturating_sub(round.elapsed()));
                    }
                })
                .expect("spawn p0f_fp_cleaner");
        }

        this
    }

    fn new(ttl_secs: u64, frag_limits: FragLimits) -> Self {
        Self {
            map_ip_port: DashMap::new(),
            map_ip_last: DashMap::new(),
            map_syn_pending: DashMap::new(),
            map_ja4_port: DashMap::new(),
            map_ja4_last: DashMap::new(),
            map_ja4q_port: DashMap::new(),
            map_ja4q_last: DashMap::new(),
            map_quic_crypto: DashMap::new(),
            karn_void: DashMap::new(),
            map_relay: DashMap::new(),
            map_frag: DashMap::new(),
            frag_limits,
            frag_held: Default::default(),
            frag_kept: Default::default(),
            frag_queues: Default::default(),
            frag_peers: DashMap::new(),
            opt_limits: OptLimits::DEFAULT,
            local_addrs: RwLock::new(Vec::new()),
            ttl_secs,
            room: [MAX_KEYS, MAX_KEYS].map(|n| AtomicI64::new(n as i64)),
            running: AtomicBool::new(true),
            health: CaptureHealth::default(),
            ip_stats: Default::default(),
        }
    }

    /// A fingerprint store with no sniffer or cleaner thread, fed only through
    /// [`P0fFp::ingest_ethernet`]: tests replay frames through the real parser.
    #[cfg(test)]
    pub(crate) fn detached(ttl_secs: u64) -> Self {
        Self::new(ttl_secs, FragLimits::DEFAULT)
    }

    /// How long a record is kept, about 90 s.
    pub(crate) fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    /// Re-read `iface`'s addresses. A failed lookup empties the list, which
    /// turns the destination check off rather than refusing every fragment.
    fn refresh_local_addrs(&self, iface: &str) {
        let devices = pcap::Device::list().unwrap_or_default();
        let of = |name: &str| {
            let device = devices.iter().find(|d| d.name == name);
            device.map_or(&[][..], |d| &d.addresses)
        };
        let mut addrs: Vec<IpAddr> = of(iface).iter().map(|a| a.addr).collect();
        // Behind a balancer the service's address is on the loopback interface.
        if !addrs.is_empty() {
            addrs.extend(of("lo").iter().map(|a| a.addr).filter(|a| !a.is_loopback()));
        }
        if let Ok(mut local) = self.local_addrs.write() {
            *local = addrs;
        }
    }

    fn is_local(&self, dst: IpAddr) -> bool {
        self.local_addrs
            .read()
            .map_or(true, |local| local.is_empty() || local.contains(&dst))
    }

    /// Optional stop.
    #[allow(dead_code)]
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
    }

    /// True while the capture lost packets in the last minute, or was not
    /// running within the sniffer TTL: a missing fingerprint may then be a
    /// dropped packet rather than a quiet client. Verdicts use it to lower the
    /// confidence of a clean answer, never to add a finding.
    pub fn capture_degraded(&self) -> bool {
        self.health.down.load(Ordering::Relaxed)
            || now_epoch_secs() < self.health.degraded_until.load(Ordering::Relaxed)
    }

    pub fn capture_health(&self) -> CaptureHealthSnapshot {
        let h = &self.health;
        CaptureHealthSnapshot {
            degraded: self.capture_degraded(),
            down: h.down.load(Ordering::Relaxed),
            sustained_loss: h.sustained_loss.load(Ordering::Relaxed),
            pcap_received: h.pcap_received.load(Ordering::Relaxed),
            pcap_dropped: h.pcap_dropped.load(Ordering::Relaxed),
            pcap_if_dropped: h.pcap_if_dropped.load(Ordering::Relaxed),
            tls_hellos: h.hellos.load(Ordering::Relaxed),
            tls_hellos_without_syn: h.hellos_without_syn.load(Ordering::Relaxed),
            tls_hellos_multi_record: h.hellos_multi_record.load(Ordering::Relaxed),
            tls_hellos_after_alert: h.hellos_after_alert.load(Ordering::Relaxed),
            tls_hellos_unparsed: h.hellos_unparsed.load(Ordering::Relaxed),
            quic_multi_initial_datagrams: h.quic_multi_initial.load(Ordering::Relaxed),
            quic_truncated_datagrams: h.quic_truncated.load(Ordering::Relaxed),
            frag_refused: h.frag_refused.load(Ordering::Relaxed),
            syns_other_isn: h.syn_other_isn.load(Ordering::Relaxed),
            syns_picked_by_ack: h.syn_picked_by_ack.load(Ordering::Relaxed),
            last_period: h.last_period.lock().map(|p| *p).unwrap_or_default(),
        }
    }

    /// SYN IP-layer totals of every label that has seen a SYN.
    pub fn ip_layer_stats(&self) -> Vec<IpLayerStats> {
        Label::ALL
            .iter()
            .map(|&label| self.ip_stats[label as usize].snapshot(label))
            .filter(|stats| stats.syns > 0)
            .collect()
    }

    /// A `/me` POST with client signals, not a live re-POST, whose exact SYN
    /// (over HTTP/3 its page load's `/ws` ones) advertised a reduced `mss`,
    /// the family of that SYN's label (`p0f_label`: `W`indows, `D`arwin,
    /// `U`nix, `-` none) and the network of its address. Logged per period
    /// as `mss_me=`, the check on `bot_score::VPN_ONLY_MSS_V4`: a value
    /// there that access networks send in numbers, under some family, is a
    /// carrier's too. Counts only: no address, port or time. Past
    /// [`MSS_ME_VALUES`] keys a period's new ones count under MSS 0, unless
    /// the value is a watched one.
    pub(crate) fn note_me_mss(&self, v6: bool, mss: u16, syn_label: &str, net: MssNet) {
        let family = match syn_label.split('_').next() {
            Some("WINDOWS") => 'W',
            Some("DARWIN") => 'D',
            Some("UNIX") => 'U',
            _ => '-',
        };
        let watched = |mss: u16| {
            crate::bot_score::VPN_ONLY_MSS_V4.contains(&mss) || MSS_ME_WATCHED.contains(&mss)
        };
        let Ok(mut counts) = self.health.mss_me.lock() else {
            return;
        };
        let key = (v6, mss, family);
        let key = if watched(mss)
            || counts.contains_key(&key)
            || counts.keys().filter(|k| !watched(k.1)).count() < MSS_ME_VALUES
        {
            key
        } else {
            (v6, 0, family)
        };
        counts.entry(key).or_default()[net as usize] += 1;
    }

    /// The period's `mss_me=` text, starting the next period's counts.
    pub(crate) fn take_mss_me(&self) -> String {
        let counts = self
            .health
            .mss_me
            .lock()
            .map(|mut counts| std::mem::take(&mut *counts))
            .unwrap_or_default();
        if counts.is_empty() {
            return "-".to_owned();
        }
        counts
            .iter()
            .map(|(&(v6, mss, family), [hosting, unlisted, other])| {
                let version = if v6 { 6 } else { 4 };
                let mss = if mss == 0 {
                    "other".to_owned()
                } else {
                    mss.to_string()
                };
                format!("{version}/{mss}/{family}:{hosting}:{unlisted}:{other}")
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    /// A TCP `/me` with client signals; `exact`: its own SYN record was found.
    /// Logged per period, never part of `capture_degraded`: a live rescore
    /// past the SYN TTL misses its record legitimately.
    pub fn note_tcp_me(&self, exact: bool) {
        self.health.tcp_me.fetch_add(1, Ordering::Relaxed);
        if exact {
            self.health.tcp_me_exact.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A homepage load; `watched`: kept for its server-only verdict.
    pub fn note_page(&self, watched: bool) {
        self.health.pages.fetch_add(1, Ordering::Relaxed);
        if !watched {
            self.health.pages_unwatched.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A page's server-only verdict was logged.
    pub fn note_unreported_page(&self) {
        self.health.pages_unreported.fetch_add(1, Ordering::Relaxed);
    }

    /// A page's report came after its server-only verdict.
    pub fn note_late_report(&self) {
        self.health.pages_late.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn page_counts(&self) -> [u64; 4] {
        let h = &self.health;
        [
            &h.pages,
            &h.pages_unwatched,
            &h.pages_unreported,
            &h.pages_late,
        ]
        .map(|c| c.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(crate) fn tcp_me_counts(&self) -> (u64, u64) {
        let h = &self.health;
        (
            h.tcp_me.load(Ordering::Relaxed),
            h.tcp_me_exact.load(Ordering::Relaxed),
        )
    }

    /// After an outage the hold lasts one sniffer TTL: connections opened
    /// during it have no SYN or ClientHello record until theirs would have
    /// expired anyway. The next window then logs "capture healthy again".
    fn capture_up(&self) {
        let h = &self.health;
        if h.down.swap(false, Ordering::Relaxed) {
            h.degraded_until
                .fetch_max(now_epoch_secs() + self.ttl_secs, Ordering::Relaxed);
            h.logged_degraded.store(true, Ordering::Relaxed);
            eprintln!("p0f: capture restored");
        }
    }

    fn capture_down(&self, reason: &str) {
        if !self.health.down.swap(true, Ordering::Relaxed) {
            eprintln!("p0f: capture stopped: {reason}; retrying");
        }
    }

    /// Add one window's libpcap counts to the running totals, from the handle's
    /// current counters (`stat`) and those at the previous window (`last`).
    /// Returns the window's (received, dropped).
    fn add_pcap_window(&self, stat: pcap::Stat, last: &mut pcap::Stat) -> (u64, u64) {
        let h = &self.health;
        let received = stat.received.wrapping_sub(last.received) as u64;
        let dropped = stat.dropped.wrapping_sub(last.dropped) as u64;
        h.pcap_received.fetch_add(received, Ordering::Relaxed);
        h.pcap_dropped.fetch_add(dropped, Ordering::Relaxed);
        h.pcap_if_dropped.fetch_add(
            stat.if_dropped.wrapping_sub(last.if_dropped) as u64,
            Ordering::Relaxed,
        );
        *last = stat;
        (received, dropped)
    }

    /// The counters a period diffs, as totals.
    fn period_totals(&self) -> HealthPeriod {
        let h = &self.health;
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        HealthPeriod {
            windows: load(&h.windows),
            degraded_windows: load(&h.degraded_windows),
            received: load(&h.pcap_received),
            dropped: load(&h.pcap_dropped),
            hellos: load(&h.hellos),
            hellos_without_syn: load(&h.hellos_without_syn),
            tcp_me: load(&h.tcp_me),
            tcp_me_exact: load(&h.tcp_me_exact),
            pages: load(&h.pages),
            pages_unwatched: load(&h.pages_unwatched),
            pages_unreported: load(&h.pages_unreported),
            pages_late: load(&h.pages_late),
            tls_relay: std::array::from_fn(|i| load(&h.relay_class[i])),
            ..Default::default()
        }
    }

    /// Close the period that began at `ps.base`, `secs` long: log its
    /// `capture_stats` line, keep it for `/api/fp/debug`, and track sustained
    /// loss, logging its transitions.
    fn close_period(&self, ps: &mut PeriodState, secs: u64, now: u64) -> HealthPeriod {
        let h = &self.health;
        let totals = self.period_totals();
        let base = std::mem::replace(&mut ps.base, totals);
        let last_window_at = h.last_window_at.load(Ordering::Relaxed);
        let period = HealthPeriod {
            secs,
            windows: totals.windows.saturating_sub(base.windows),
            degraded_windows: totals
                .degraded_windows
                .saturating_sub(base.degraded_windows),
            received: totals.received.saturating_sub(base.received),
            dropped: totals.dropped.saturating_sub(base.dropped),
            hellos: totals.hellos.saturating_sub(base.hellos),
            hellos_without_syn: totals
                .hellos_without_syn
                .saturating_sub(base.hellos_without_syn),
            tcp_me: totals.tcp_me.saturating_sub(base.tcp_me),
            tcp_me_exact: totals.tcp_me_exact.saturating_sub(base.tcp_me_exact),
            pages: totals.pages.saturating_sub(base.pages),
            pages_unwatched: totals.pages_unwatched.saturating_sub(base.pages_unwatched),
            pages_unreported: totals
                .pages_unreported
                .saturating_sub(base.pages_unreported),
            pages_late: totals.pages_late.saturating_sub(base.pages_late),
            worst_window_drop_ppm: h.worst_window_drop_ppm.swap(0, Ordering::Relaxed),
            last_window_age_s: (last_window_at != 0).then(|| now.saturating_sub(last_window_at)),
            down: h.down.load(Ordering::Relaxed),
            tls_relay: std::array::from_fn(|i| {
                totals.tls_relay[i].saturating_sub(base.tls_relay[i])
            }),
        };
        eprintln!("{} mss_me={}", period.line(), self.take_mss_me());
        if let Ok(mut last) = h.last_period.lock() {
            *last = Some(period);
        }
        if let Some(on) = ps.loss.push(period.lossy()) {
            h.sustained_loss.store(on, Ordering::Relaxed);
            if on {
                eprintln!(
                    "p0f: sustained capture loss (>=0.1% dropped for 3 periods): revisit the capture path (narrower BPF filter, ring size, AF_XDP/eBPF)"
                );
            } else {
                eprintln!("p0f: capture loss no longer sustained");
            }
        }
        period
    }

    /// Close one health window: `window` holds the deltas since the previous
    /// call. A degraded window holds the degraded state for
    /// [`DEGRADED_HOLD_SECS`]; entering and leaving it is logged.
    fn health_tick(&self, window: HealthWindow, now: u64) {
        let h = &self.health;
        h.windows.fetch_add(1, Ordering::Relaxed);
        h.last_window_at.store(now, Ordering::Relaxed);
        if window.dropped >= 10 {
            h.worst_window_drop_ppm
                .fetch_max(window.drop_ppm(), Ordering::Relaxed);
        }
        if window.degraded() {
            h.degraded_windows.fetch_add(1, Ordering::Relaxed);
            h.degraded_until
                .store(now + DEGRADED_HOLD_SECS, Ordering::Relaxed);
        }
        let degraded = now < h.degraded_until.load(Ordering::Relaxed);
        if h.logged_degraded.swap(degraded, Ordering::Relaxed) != degraded {
            if degraded {
                eprintln!(
                    "p0f: capture degraded: {} of {} packets dropped, {} of {} ClientHellos without a SYN, {} IP fragments refused in {}s",
                    window.dropped,
                    window.received,
                    window.hellos_without_syn,
                    window.hellos,
                    window.frag_refused,
                    HEALTH_WINDOW.as_secs()
                );
            } else {
                eprintln!("p0f: capture healthy again");
            }
        }
    }

    /// A record stamped at `ts` (epoch seconds) is still within the sniffer TTL.
    pub fn is_fresh(&self, ts: u64) -> bool {
        now_epoch_secs() <= ts.saturating_add(self.ttl_secs)
    }

    /// Exact lookup by (ip,port).
    #[inline]
    pub fn lookup_exact(&self, ip: IpAddr, port: u16) -> Option<Record> {
        self.map_ip_port.get(&IpPort { ip, port }).map(|v| *v)
    }

    /// Fallback lookup by ip only (last seen).
    #[inline]
    pub fn lookup_ip_last(&self, ip: IpAddr) -> Option<Record> {
        self.map_ip_last.get(&ip).map(|v| *v)
    }

    /// True when a *fresh exact* `(ip,port)` SYN record exists. Exact matches are
    /// per-connection and trustworthy; the per-IP fallback can belong to a
    /// different client behind the same NAT/CGNAT IP, so high-weight rules should
    /// only fire on an exact match.
    #[inline]
    pub fn has_exact(&self, ip: IpAddr, port: u16) -> bool {
        let now = now_epoch_secs();
        self.map_ip_port
            .get(&IpPort { ip, port })
            .is_some_and(|r| now <= r.ts.saturating_add(self.ttl_secs))
    }

    /// True when a fresh exact `(ip,port)` record exists **and** carries a measured
    /// handshake RTT (`rtt_us != 0`). Stricter than [`has_exact`]: `lookup_rtt_us`
    /// falls through to the per-IP `ip_last` record when the exact record's RTT is
    /// still 0 (SYN captured but the completing ACK never seen), which could hand a
    /// NAT/CGNAT neighbour's RTT to the geo-floor rule. Gate that rule on this.
    #[inline]
    pub fn rtt_is_exact(&self, ip: IpAddr, port: u16) -> bool {
        let now = now_epoch_secs();
        self.map_ip_port
            .get(&IpPort { ip, port })
            .is_some_and(|r| now <= r.ts.saturating_add(self.ttl_secs) && r.rtt_us != 0)
    }

    /// True when a fresh exact `(ip,port)` record exists **and** carries an MSS
    /// (`mss != 0`). Same rationale as [`rtt_is_exact`]: gate the reduced-MTU tunnel
    /// rule on this so a fallback MSS can't misattribute a neighbour's tunnel here.
    #[inline]
    pub fn mss_is_exact(&self, ip: IpAddr, port: u16) -> bool {
        let now = now_epoch_secs();
        self.map_ip_port
            .get(&IpPort { ip, port })
            .is_some_and(|r| now <= r.ts.saturating_add(self.ttl_secs) && r.mss != 0)
    }

    /// True when a fresh exact `(ip,port)` record carries a measured TCP timestamp
    /// clock frequency (`ts_freq_hz != 0`). Same NAT-neighbour rationale as
    /// [`rtt_is_exact`]: `lookup_ts_freq` falls through to the per-IP fallback when
    /// the exact record's freq is 0, so gate the ts-freq plausibility rule on this.
    #[inline]
    pub fn ts_freq_is_exact(&self, ip: IpAddr, port: u16) -> bool {
        let now = now_epoch_secs();
        self.map_ip_port
            .get(&IpPort { ip, port })
            .is_some_and(|r| now <= r.ts.saturating_add(self.ttl_secs) && r.ts_freq_hz != 0)
    }

    /// This TCP connection's own JA4 record, while fresh; never the per-IP
    /// fallback. One lookup, so the record and its exactness agree.
    #[inline]
    pub fn lookup_ja4_exact(&self, ip: IpAddr, port: u16) -> Option<Ja4Rec> {
        let now = now_epoch_secs();
        self.map_ja4_port
            .get(&IpPort { ip, port })
            .filter(|r| now <= r.ts.saturating_add(self.ttl_secs))
            .map(|r| r.value().clone())
    }

    /// The JA4q record of the QUIC connection at `(ip, port)` whose first
    /// flight had Destination Connection ID `dcid` (quinn's
    /// `Incoming::orig_dst_cid()`), while fresh. Another flow on the same
    /// 4-tuple is never this connection's, whenever it completed.
    #[inline]
    pub fn lookup_ja4q_exact(&self, ip: IpAddr, port: u16, dcid: &[u8]) -> Option<Ja4Rec> {
        let now = now_epoch_secs();
        self.map_ja4q_port
            .get(&IpPort { ip, port })?
            .iter()
            .find(|q| q.dcid == dcid && now <= q.rec.ts.saturating_add(self.ttl_secs))
            .map(|q| q.rec.clone())
    }

    /// Extract one field from this connection's fingerprint: exact (ip,port)
    /// record first, then the per-IP fallback, each only while fresh (within
    /// `ttl_secs`). `f` pulls the field and returns `None` when it's absent/zero,
    /// in which case the next record is tried. The single freshness check here is
    /// what every per-field `lookup_*` below shares.
    #[inline]
    fn lookup_field<T>(
        &self,
        ip: IpAddr,
        port: u16,
        f: impl Fn(&Record) -> Option<T>,
    ) -> Option<T> {
        let now = now_epoch_secs();
        let fresh = |rec: &Record| now <= rec.ts.saturating_add(self.ttl_secs);
        if let Some(rec) = self.lookup_exact(ip, port) {
            if fresh(&rec) {
                if let Some(v) = f(&rec) {
                    return Some(v);
                }
            }
        }
        self.lookup_ip_last(ip)
            .filter(fresh)
            .and_then(|rec| f(&rec))
    }

    /// Main lookup:
    /// 1) try exact (ip,port)
    /// 2) if not found (or expired), fallback to last by ip
    #[inline]
    pub fn lookup_label(&self, ip: IpAddr, port: u16) -> Option<&'static str> {
        let now = now_epoch_secs();

        if let Some(rec) = self.lookup_exact(ip, port) {
            if now <= rec.ts.saturating_add(self.ttl_secs) {
                return Some(rec.label.as_str());
            }
        }

        if let Some(rec) = self.lookup_ip_last(ip) {
            if now <= rec.ts.saturating_add(self.ttl_secs) {
                return Some(rec.label.as_str());
            }
        }

        None
    }

    /// Parse one captured Ethernet frame (`cap_us` = kernel arrival time, µs) into
    /// the SYN / ACK / QUIC maps. The sniffer loop's whole per-packet
    /// path, separate so recorded or crafted frames replay through the real parser.
    pub(crate) fn ingest_ethernet(&self, data: &[u8], cap_us: u64) {
        // An IP fragment goes to reassembly.
        if let Some(piece) = fragment_of(data, &self.opt_limits) {
            return self.defragment(piece, cap_us);
        }
        let sliced = match SlicedPacket::from_ethernet(data) {
            Ok(s) => s,
            Err(_) => return self.ingest_truncated(data, cap_us),
        };

        // Source IP + initial-TTL (IPv4 TTL or IPv6 hop limit), from either IP
        // version — so IPv6 clients are fingerprinted exactly like IPv4 ones.
        let (src_ip, raw_ttl, ip_layer, ip_ext): (IpAddr, u8, IpLayer, IpExt) = match &sliced.net {
            Some(NetSlice::Ipv4(ip4)) => (
                IpAddr::V4(Ipv4Addr::from(ip4.header().source())),
                ip4.header().ttl(),
                IpLayer {
                    df: Some(ip4.header().dont_fragment()),
                    id_zero: Some(ip4.header().identification() == 0),
                    ip_ecn: ip4.header().ecn().value(),
                    tcp_ecn: SynEcn::Off,
                },
                IpExt {
                    v4_opts: v4_opt_bits(ip4.header().options()),
                    ..IpExt::default()
                },
            ),
            Some(NetSlice::Ipv6(ip6)) => {
                let Some(v6_ext) = v6_ext_bits(ip6.extensions(), &self.opt_limits) else {
                    return;
                };
                (
                    IpAddr::V6(Ipv6Addr::from(ip6.header().source())),
                    ip6.header().hop_limit(),
                    IpLayer {
                        ip_ecn: ip6.header().ecn().value(),
                        ..IpLayer::default()
                    },
                    IpExt {
                        v6_ext,
                        ..IpExt::default()
                    },
                )
            }
            _ => return,
        };

        match &sliced.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                self.ingest_tcp(src_ip, raw_ttl, ip_layer, ip_ext, false, tcp, cap_us)
            }
            Some(TransportSlice::Udp(udp)) if QUIC_PORTS.contains(&udp.destination_port()) => {
                // QUIC Initial (UDP/443): decrypt with the deterministic initial
                // keys, recover the ClientHello, derive JA4q. Keyed by the client
                // UDP (ip, src_port) — the same 4-tuple the h3 /me request uses.
                let src_port = udp.source_port();
                self.handle_quic(src_ip, src_port, now_epoch_secs(), udp.payload());
            }
            _ => {}
        }
    }

    /// One TCP segment, whole or reassembled from IP fragments (`fragmented`),
    /// with its IP header's `raw_ttl`, `ip_layer` and `ip_ext`. The filter's
    /// IPv6 extension-header and fragment terms admit every port.
    #[allow(clippy::too_many_arguments)]
    fn ingest_tcp(
        &self,
        src_ip: IpAddr,
        raw_ttl: u8,
        ip_layer: IpLayer,
        ip_ext: IpExt,
        fragmented: bool,
        tcp: &etherparse::TcpSlice,
        cap_us: u64,
    ) {
        if !TCP_PORTS.contains(&tcp.destination_port()) {
            return;
        }
        let src_port = tcp.source_port();

        if tcp.syn() {
            // A SYN|ACK to a service port is backscatter from a reflection
            // flood spoofing this host, not a client. A SYN|RST or SYN|FIN
            // opens nothing: Linux drops both at the listener (a SYN|RST reads
            // as a reset on a connection), so neither may overwrite the
            // connection's real SYN.
            if tcp.ack() || tcp.rst() || tcp.fin() {
                return;
            }
            // A fragmented SYN marks its (ip, port) for the sniffer TTL: a
            // whole copy beside it or after it (a retransmission, a decoy)
            // does not clear it.
            let fragmented = fragmented
                || self
                    .lookup_exact(src_ip, src_port)
                    .is_some_and(|old| old.sig.fragmented && self.is_fresh(old.ts));
            // Client SYN: fingerprint and (re)stamp the record with t0.
            let ttl_c = ttl_class(raw_ttl);
            let win = tcp.window_size();
            let (opt_order, mss, ws, ts_present, has_ws, tsval) =
                parse_tcp_options_fast(tcp.options());
            let ip = IpLayer {
                tcp_ecn: SynEcn::from_flags(tcp.ns(), tcp.cwr(), tcp.ece()),
                ..ip_layer
            };
            let label = classify(
                raw_ttl,
                ttl_c,
                win,
                ws,
                has_ws,
                mss,
                &opt_order,
                ip,
                fragmented,
                src_ip.is_ipv6(),
            );
            // A label missing from `Label::ALL` goes uncounted rather
            // than panicking the sniffer (release aborts on panic).
            if let Some(counts) = self.ip_stats.get(label as usize) {
                counts.add(ip);
            }

            let sig = SynSig {
                ttl_c,
                raw_ttl,
                win,
                ws,
                has_ws,
                ts: ts_present,
                opt_arr: opt_order.arr,
                opt_len: opt_order.len,
                tsval,
                ip: Some(ip),
                ip_ext,
                fragmented,
            };

            // `ts` stays on the wall clock (now_epoch_secs) so TTL
            // cleanup/lookup are unaffected; `cap_us` is the RTT t0.
            let isn = tcp.sequence_number();
            self.upsert(
                src_ip,
                src_port,
                label,
                now_epoch_secs(),
                cap_us,
                mss,
                isn,
                sig,
            );
        } else {
            if !tcp.payload().is_empty() {
                // Data segments' payloads are not read. The TCP ClientHello
                // comes from the TLS listener ([`crate::hello_tap`]), which
                // gets only what the kernel accepted: a DPI bypass's decoy (bad
                // checksum, out of window) is captured here but never reaches
                // the socket. Their sequence number is read: with no pure ACK
                // read, a connection's first data segment completed its
                // handshake and names its SYN. The relay clock below notes only
                // that a payload exists.
                if tcp.ack() && !tcp.rst() {
                    self.record_data(src_ip, src_port, tcp.sequence_number());
                }
            } else if tcp.ack() && !tcp.fin() && !tcp.rst() {
                // Pure handshake-completing ACK (no payload, not FIN/RST):
                // one RTT sample + the ACK's TSval for the clock estimate.
                let seq = tcp.sequence_number();
                self.record_ack(src_ip, src_port, seq, cap_us, tcp_tsval(tcp.options()));
            }
            // After those, so a SYN the ACK picked has taken the record.
            self.relay_segment(src_ip, tcp, cap_us);
        }
    }

    /// A non-SYN TCP segment, whole or cut by the snaplen, for the relay
    /// clock: 443 only (the 8443 listener serves the beacon, which has no
    /// `/me`, and one source port may talk to both), FIN and RST ignored.
    fn relay_segment(&self, src_ip: IpAddr, tcp: &etherparse::TcpSlice, cap_us: u64) {
        if tcp.destination_port() == 443 && tcp.ack() && !tcp.fin() && !tcp.rst() {
            self.track_relay(
                src_ip,
                tcp.source_port(),
                cap_us,
                tcp.sequence_number(),
                tcp.acknowledgment_number(),
                !tcp.payload().is_empty(),
                tcp_tsval_opt(tcp.options()),
            );
        }
    }

    /// The relay triangle on one connection: G, the ClientHello's wait after
    /// the handshake ACK, and H, the TLS reply's lag behind the latest pure ACK
    /// of the server's flight. A client sends its hello and its reply within
    /// its own processing time; a relay that terminates TCP acknowledges at
    /// once, while the hello waits for its upstream connect and the reply for
    /// the leg behind it. A clock starts only at the first segment after a
    /// fresh exact SYN (sequence number ISN + 1), so there is never a per-IP
    /// fallback and a SYN flood adds none. The host's own outbound connections
    /// to port 443 pass the capture filter too and are not timed.
    #[allow(clippy::too_many_arguments)]
    fn track_relay(
        &self,
        ip: IpAddr,
        port: u16,
        at: u64,
        seq: u32,
        ack: u32,
        data: bool,
        tsval: Option<u32>,
    ) {
        let key = IpPort { ip, port };
        if let Some(mut clock) = self.map_relay.get_mut(&key) {
            let frozen = clock.step(at, ack, data, tsval);
            drop(clock);
            if let Some(t) = frozen {
                self.count_relay(&t);
            }
            return;
        }
        let Some(rec) = self
            .lookup_exact(ip, port)
            .filter(|r| self.is_fresh(r.ts) && r.isn.wrapping_add(1) == seq)
        else {
            return;
        };
        if self.is_own(ip) {
            return;
        }
        let clock = RelayClock {
            ts: rec.ts,
            syn_us: rec.syn_us,
            syn_tsval: rec.sig.ts.then_some(rec.sig.tsval),
            est_us: at,
            est_tsval: tsval,
            srv_next: ack,
            // The handshake ACK lost or carried by the hello: G = 0.
            hello: data.then_some((at, tsval)),
            acked: ack,
            ack: None,
            frozen: None,
        };
        self.map_relay.insert(key, clock);
    }

    /// Count a frozen timing's own class (`capture_stats tls_relay=`).
    fn count_relay(&self, t: &RelayTiming) {
        let class = crate::geo_rtt::relay_class(Some(t));
        if let Some(i) = crate::geo_rtt::RELAY_CLASSES
            .iter()
            .position(|c| *c == class)
        {
            self.health.relay_class[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// This host's addresses on the capture interface, as read at start.
    pub fn own_addrs(&self) -> Vec<IpAddr> {
        self.local_addrs
            .read()
            .map(|local| local.clone())
            .unwrap_or_default()
    }

    /// `ip` is one of this host's addresses on the capture interface (known).
    fn is_own(&self, ip: IpAddr) -> bool {
        self.local_addrs
            .read()
            .is_ok_and(|local| local.contains(&ip))
    }

    /// The relay timing of this exact connection while its SYN record is
    /// fresh: frozen after the TLS reply, else the hello gap so far with no
    /// hidden round trip. Never a per-IP fallback.
    pub fn lookup_relay_exact(&self, ip: IpAddr, port: u16) -> Option<RelayTiming> {
        let clock = *self.map_relay.get(&IpPort { ip, port })?;
        if !self.is_fresh(clock.ts) {
            return None;
        }
        Some(clock.frozen.unwrap_or_else(|| clock.open()))
    }

    /// This connection's hello was read and its TLS reply not yet: the
    /// handler may be ahead of the sniffer (`web_service::settle_relay`).
    pub fn relay_pending(&self, ip: IpAddr, port: u16) -> bool {
        self.map_relay
            .get(&IpPort { ip, port })
            .is_some_and(|c| c.frozen.is_none() && c.hello.is_some() && self.is_fresh(c.ts))
    }

    /// Feed one IP fragment to its datagram's reassembly. A datagram completes
    /// here when the kernel's completes (`FragPartial`, `FragQueues`), and its
    /// TCP segment is then read as if it had arrived whole.
    fn defragment(&self, piece: FragPiece, cap_us: u64) {
        if !self.is_local(piece.key.dst) {
            return;
        }
        let fam = usize::from(piece.key.dst.is_ipv6());
        // Linux counts every IPv4 fragment a source sends, of any protocol,
        // against the queues it has open (`FragLimits::max_dist`).
        let rid = match piece.key.src {
            IpAddr::V4(src) if self.frag_limits.max_dist > 0 => {
                self.frag_peers.get_mut(&src).map_or(0, |mut peer| {
                    peer.rid = peer.rid.wrapping_add(1);
                    peer.rid
                })
            }
            _ => 0,
        };
        if !piece.tcp {
            return;
        }
        // Over its memory threshold the kernel refuses every fragment and
        // evicts nothing, so an evader cannot flush a datagram by flooding.
        // A refusal degrades the capture instead. The kernel holds every
        // byte, so counting the whole fragment still leaves it full first.
        let keep = piece.data.len() as u64;
        if self.frag_held[fam].load(Ordering::Relaxed) >= self.frag_limits.max_frags[fam]
            || self.frag_kept[fam].load(Ordering::Relaxed) + keep > self.frag_limits.max_bytes[fam]
        {
            self.health.frag_refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let key = piece.key;
        let (opened, done, empty) = {
            let mut opened = false;
            let mut q = self.map_frag.entry(key).or_insert_with(|| {
                opened = true;
                FragQueues::default()
            });
            let done = self.feed(&mut q, &piece, fam, rid, cap_us);
            (opened, done, q.queues.is_empty())
        };
        let closed = empty
            && self
                .map_frag
                .remove_if(&key, |_, q| q.queues.is_empty())
                .is_some();
        match (opened, closed) {
            (true, false) => self.hold_peer(key.src, rid),
            (false, true) => self.release_peer(key.src),
            _ => {}
        }
        for p in done {
            self.read_reassembled(key, p, cap_us);
        }
    }

    /// One fragment to every queue the kernel may hold for its key, and to a
    /// queue of its own where the kernel may hold none. Returns the queues it
    /// completed.
    fn feed(
        &self,
        q: &mut FragQueues,
        piece: &FragPiece,
        fam: usize,
        rid: u32,
        cap_us: u64,
    ) -> Vec<FragPartial> {
        let limits = &self.frag_limits;
        let held = q.queues.len();
        // A queue the kernel's timer must have dropped is gone; one it may have
        // dropped stays, and this fragment opens a queue beside it.
        q.queues.retain(|p| {
            let live = cap_us <= p.first_us.saturating_add(limits.timeout_us[fam]);
            if !live {
                self.drop_queue(fam, p);
            }
            live
        });
        let reopen = std::mem::take(&mut q.reopen)
            || q.queues.len() < held
            || q.queues.is_empty()
            || q.queues
                .iter()
                .any(|p| cap_us > p.first_us.saturating_add(limits.early_us[fam]));
        let too_far = |p: &FragPartial| {
            fam == 0
                && limits.max_dist > 0
                && p.frags > 0
                && rid.wrapping_sub(p.rid) > limits.max_dist
        };
        // A queue this fragment restarts is the one it would open.
        if reopen && !q.queues.iter().any(too_far) {
            if q.queues.len() >= MAX_FRAG_QUEUES
                || self.frag_queues[fam].load(Ordering::Relaxed) >= limits.max_queues[fam]
            {
                self.health.frag_refused.fetch_add(1, Ordering::Relaxed);
            } else {
                self.frag_queues[fam].fetch_add(1, Ordering::Relaxed);
                q.queues.push(FragPartial::new(cap_us));
            }
        }
        let mut done = Vec::new();
        let mut i = 0;
        while i < q.queues.len() {
            let p = &mut q.queues[i];
            if too_far(p) {
                self.release_frags(fam, p);
                *p = FragPartial::new(cap_us);
            }
            p.rid = rid;
            let step = self.add_charged(fam, p, piece);
            let complete = step == FragStep::Queued && p.complete();
            // A duplicate, or a fragment the kernel refuses on its own (an
            // IPv6 queue it opened for one stays, timer running).
            if !complete && step != FragStep::Killed {
                i += 1;
                continue;
            }
            let p = q.queues.remove(i);
            self.drop_queue(fam, &p);
            if complete {
                done.push(p);
            }
            q.reopen = true;
        }
        done
    }

    /// Add one fragment to `p`, charging the reassembly budget.
    fn add_charged(&self, fam: usize, p: &mut FragPartial, piece: &FragPiece) -> FragStep {
        let held = (p.frags, p.kept_bytes);
        let step = p.add(piece, fam == 1);
        self.frag_held[fam].fetch_add(p.frags - held.0, Ordering::Relaxed);
        if p.kept_bytes >= held.1 {
            self.frag_kept[fam].fetch_add(p.kept_bytes - held.1, Ordering::Relaxed);
        } else {
            self.frag_kept[fam].fetch_sub(held.1 - p.kept_bytes, Ordering::Relaxed);
        }
        step
    }

    /// A completed datagram's TCP segment, past the kernel's last checks: the
    /// datagram within 65,535 bytes, no ECN-capable fragment beside a
    /// not-ECT one (RFC 3168 §5.3), and the TCP checksum over every byte, so
    /// two hosts behind one CGNAT that share an IP ID cannot assemble a
    /// hybrid segment.
    fn read_reassembled(&self, key: FragKey, p: FragPartial, cap_us: u64) {
        let Some(head) = p.head else {
            return;
        };
        if p.foreign || head.hdr_len + p.len > 65_535 || p.ecn & 1 != 0 && p.ecn != 1 {
            return;
        }
        let mut payload = vec![0; p.len.min(p.keep_end) as usize];
        for (offset, bytes) in &p.kept {
            payload[*offset as usize..][..bytes.len()].copy_from_slice(bytes);
        }
        let Upper::Tcp { off, v6_ext } = upper_layer(head, &payload) else {
            return;
        };
        let tcp_len = p.len - off as u32;
        let sum = p.sum - word_sum(&payload[..off]) + pseudo_header_sum(key, tcp_len);
        if fold(sum) != 0xffff {
            return;
        }
        let Ok(tcp) = etherparse::TcpSlice::from_slice(&payload[off..]) else {
            return;
        };
        // Only the first bytes were kept: a longer data segment is not read.
        if tcp_len > FRAG_KEPT_BYTES && !tcp.syn() {
            return;
        }
        let ip = IpLayer {
            ip_ecn: if p.ecn & 8 != 0 { 3 } else { head.ip.ip_ecn },
            ..head.ip
        };
        let ip_ext = IpExt {
            v6_ext: head.ip_ext.v6_ext | v6_ext,
            ..head.ip_ext
        };
        self.ingest_tcp(key.src, head.raw_ttl, ip, ip_ext, true, &tcp, cap_us);
    }

    /// Return a queue's fragments' share of the reassembly budget.
    fn release_frags(&self, fam: usize, p: &FragPartial) {
        self.frag_held[fam].fetch_sub(p.frags, Ordering::Relaxed);
        self.frag_kept[fam].fetch_sub(p.kept_bytes, Ordering::Relaxed);
    }

    /// Return a queue's whole share of the reassembly budget.
    fn drop_queue(&self, fam: usize, p: &FragPartial) {
        self.release_frags(fam, p);
        self.frag_queues[fam].fetch_sub(1, Ordering::Relaxed);
    }

    /// A key from `src` opened with its source's count at `rid`: count its
    /// source's fragments from now on.
    fn hold_peer(&self, src: IpAddr, rid: u32) {
        if let IpAddr::V4(src) = src
            && self.frag_limits.max_dist > 0
        {
            self.frag_peers
                .entry(src)
                .or_insert(FragPeer { rid, keys: 0 })
                .keys += 1;
        }
    }

    /// A key from `src` closed: its source's count goes with its last one.
    fn release_peer(&self, src: IpAddr) {
        if let IpAddr::V4(src) = src {
            if let Some(mut peer) = self.frag_peers.get_mut(&src) {
                peer.keys = peer.keys.saturating_sub(1);
            }
            self.frag_peers.remove_if(&src, |_, peer| peer.keys == 0);
        }
    }

    /// Drop the queues the kernel's timer has dropped by `now_us` at the
    /// latest (`FragLimits::timeout_us`).
    fn prune_frags(&self, now_us: u64) {
        let mut closed = Vec::new();
        self.map_frag.retain(|key, q| {
            let fam = usize::from(key.dst.is_ipv6());
            let held = q.queues.len();
            q.queues.retain(|p| {
                let live = now_us <= p.first_us.saturating_add(self.frag_limits.timeout_us[fam]);
                if !live {
                    self.drop_queue(fam, p);
                }
                live
            });
            q.reopen |= q.queues.len() < held;
            if q.queues.is_empty() {
                closed.push(key.src);
            }
            !q.queues.is_empty()
        });
        for src in closed {
            self.release_peer(src);
        }
    }

    /// A frame the strict parse refused. GRO hands the tap one frame per merged
    /// burst, so a frame can be longer than [`CAPTURE_SNAPLEN`]; libpcap then
    /// keeps its first bytes and the IP length no longer matches. SYNs and ACKs
    /// are never that long. A cut UDP/443 datagram is counted, not read; a cut
    /// TCP segment's header goes to the relay clock (its payload is not read,
    /// see `ingest_tcp`).
    fn ingest_truncated(&self, data: &[u8], cap_us: u64) {
        let Ok(sliced) = LaxSlicedPacket::from_ethernet(data) else {
            return;
        };
        let (src_ip, ip_payload) = match &sliced.net {
            Some(LaxNetSlice::Ipv4(ip4)) => (
                IpAddr::V4(Ipv4Addr::from(ip4.header().source())),
                ip4.payload(),
            ),
            Some(LaxNetSlice::Ipv6(ip6)) => (
                IpAddr::V6(Ipv6Addr::from(ip6.header().source())),
                ip6.payload(),
            ),
            _ => return,
        };
        if !ip_payload.incomplete || ip_payload.fragmented {
            return;
        }
        match &sliced.transport {
            Some(TransportSlice::Udp(udp))
                if udp.destination_port() == 443
                    && udp.payload().first().is_some_and(|b| b & 0x80 != 0) =>
            {
                self.health.quic_truncated.fetch_add(1, Ordering::Relaxed);
            }
            // A GRO-merged burst of TCP data: a hello or a TLS reply the
            // relay clock must not miss, or a later request would stand for
            // the reply.
            Some(TransportSlice::Tcp(tcp)) => self.relay_segment(src_ip, tcp, cap_us),
            _ => {}
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn upsert(
        &self,
        ip: IpAddr,
        port: u16,
        label: Label,
        now: u64,
        syn_us: u64,
        mss: u16,
        isn: u32,
        sig: SynSig,
    ) {
        let key = IpPort { ip, port };
        let mut rec = Record {
            label,
            ts: now,
            syn_us,
            rtt_us: 0,
            mss,
            ts_freq_hz: 0,
            isn,
            acked: false,
            accepted: false,
            held_ack: None,
            sig,
        };
        // `lookup_exact` copies the record, so no map guard is held across
        // the inserts below.
        match self
            .lookup_exact(ip, port)
            .filter(|old| self.is_fresh(old.ts))
        {
            // A SYN after its handshake's ACK opens nothing: the kernel
            // challenge-ACKs it. Only the fragment mark stays; the relay
            // clock runs on.
            Some(old) if old.isn == isn && old.acked => {
                if rec.sig.fragmented {
                    self.mark_fragmented(key);
                }
                return;
            }
            // A duplicate or retransmitted SYN of this connection (a DPI
            // tool's fooled copy beside the original, reordering): its extra
            // IP headers stand only if every copy carried them.
            Some(old) if old.isn == isn => {
                if syn_us.abs_diff(old.syn_us) <= SYN_COPY_WINDOW_US {
                    rec.sig.ip_ext = rec.sig.ip_ext.and(old.sig.ip_ext);
                }
                rec.accepted = old.accepted;
            }
            // Another handshake on this (ip, port): a decoy, or port reuse.
            // The kernel answers the SYN it holds and challenge-ACKs this
            // one, unless it dropped the first (a broken checksum) or the
            // client reset it; the ACK tells which. Either way the relay
            // clock ends: a decoy can only erase it.
            Some(_) => {
                self.map_relay.remove(&key);
                self.health.syn_other_isn.fetch_add(1, Ordering::Relaxed);
                if rec.sig.fragmented {
                    self.mark_fragmented(key);
                }
                return self.add_pending(key, rec);
            }
            None => {
                if !self.has_room(TCP_TABLES) {
                    return;
                }
                self.map_syn_pending.remove(&key);
                self.map_relay.remove(&key);
            }
        }

        // Exact connection key. A TCP JA4 under it is dropped when the TLS
        // listener accepts the connection (`new_tcp_connection`), not here: the
        // sniffer can read this SYN after the listener read the hello.
        self.map_ip_port.insert(key, rec);

        // Last-seen per IP (always overwrite), but never a fragmented SYN:
        // the fallback speaks for the address's other connections, and a
        // CGNAT neighbour's `nmap -f` must not reach this visitor's first
        // paint.
        if !rec.sig.fragmented {
            self.map_ip_last.insert(ip, rec);
        }
    }

    /// Whether these tables take another key before the next `cleanup`.
    fn has_room(&self, tables: usize) -> bool {
        self.room[tables].fetch_sub(1, Ordering::Relaxed) > 0
    }

    /// A fragmented SYN marks its (ip, port) for the sniffer TTL, whichever
    /// SYN of it the kernel answered.
    fn mark_fragmented(&self, key: IpPort) {
        if let Some(mut e) = self.map_ip_port.get_mut(&key) {
            e.sig.fragmented = true;
        }
    }

    /// Keep `rec` beside its (ip, port)'s record until an ACK picks one. A
    /// copy of a SYN already kept replaces it, as copies of the record's do.
    fn add_pending(&self, key: IpPort, mut rec: Record) {
        if !self.has_room(TCP_TABLES) {
            return;
        }
        let mut pending = self.map_syn_pending.entry(key).or_default();
        pending.retain(|p| self.is_fresh(p.ts));
        if let Some(p) = pending.iter_mut().find(|p| p.isn == rec.isn) {
            if rec.syn_us.abs_diff(p.syn_us) <= SYN_COPY_WINDOW_US {
                rec.sig.ip_ext = rec.sig.ip_ext.and(p.sig.ip_ext);
            }
            rec.held_ack = p.held_ack;
            *p = rec;
            return;
        }
        if pending.len() >= MAX_PENDING_SYNS {
            pending.remove(0);
        }
        pending.push(rec);
    }

    /// The SYN of `key` with this ISN, kept beside its record, was the one
    /// the kernel answered: it takes the record's place, and the per-IP
    /// fallback's while that holds the SYN it replaces or an older one. The
    /// other SYNs kept beside it go. False when none has this ISN, or while
    /// the record's connection is the one the listener accepted.
    fn promote(&self, key: IpPort, isn: u32) -> bool {
        if self
            .map_ip_port
            .get(&key)
            .is_some_and(|e| e.accepted && self.is_fresh(e.ts))
        {
            return false;
        }
        let Some(mut rec) = self
            .map_syn_pending
            .remove_if(&key, |_, v| {
                v.iter().any(|r| r.isn == isn && self.is_fresh(r.ts))
            })
            .and_then(|(_, v)| v.into_iter().find(|r| r.isn == isn))
        else {
            return false;
        };
        // The record may have expired since this SYN arrived beside it.
        let replaced = match self.map_ip_port.get_mut(&key) {
            Some(mut e) => {
                rec.sig.fragmented |= e.sig.fragmented;
                Some(std::mem::replace(&mut *e, rec))
            }
            None => None,
        };
        if replaced.is_none() {
            self.map_ip_port.insert(key, rec);
        }
        self.health
            .syn_picked_by_ack
            .fetch_add(1, Ordering::Relaxed);
        if !rec.sig.fragmented {
            let replaced_us = replaced.map(|r| r.syn_us);
            let behind =
                |last: &Record| Some(last.syn_us) == replaced_us || last.syn_us <= rec.syn_us;
            if self
                .map_ip_last
                .get(&key.ip)
                .is_none_or(|last| behind(&last))
            {
                self.map_ip_last.insert(key.ip, rec);
            }
        }
        true
    }

    /// Whether a segment of `key` with sequence number `isn` + 1, its
    /// connection's first after the SYN, names a SYN whose handshake was not
    /// seen to complete: the record's own (the SYNs kept beside it then go),
    /// or one kept beside it, which then takes its place ([`Self::promote`]).
    fn names_unacked_syn(&self, key: IpPort, isn: u32) -> bool {
        let held = self.map_ip_port.get(&key).map(|e| (e.isn, e.acked));
        match held {
            // The connection's SYN is known: the others kept beside it go.
            Some((own, false)) if own == isn => {
                self.map_syn_pending.remove(&key);
                true
            }
            Some((own, true)) if own == isn => false,
            _ => self.promote(key, isn),
        }
    }

    /// A data segment with ACK set. The first of a connection whose pure ACK
    /// was not read (lost on the path or by the capture, or never sent)
    /// completed its handshake, so its `seq` names the SYN as that ACK's
    /// would ([`Self::record_ack`]). It measures no RTT: its gap from the SYN
    /// includes the client's own time. A pure ACK read after it (reordered)
    /// measures none either.
    fn record_data(&self, ip: IpAddr, port: u16, seq: u32) {
        let key = IpPort { ip, port };
        let isn = seq.wrapping_sub(1);
        if self.names_unacked_syn(key, isn)
            && let Some(mut e) = self.map_ip_port.get_mut(&key)
            && e.isn == isn
        {
            e.acked = true;
        }
    }

    /// Record the handshake-completing ACK for an in-flight connection and
    /// derive a one-shot RTT sample: `rtt = ack_us - syn_us`.
    ///
    /// The ACK's sequence number `seq` is its SYN's ISN plus one, so it names
    /// the SYN the kernel answered; one kept beside the record takes its place
    /// ([`Self::promote`]), and an ACK that names none is not read. Only the
    /// *first* such ACK is used (later ones are ignored via the `acked` guard),
    /// so this is the 3rd-packet handshake RTT and not a later data-segment
    /// ACK.
    ///
    /// `ack_tsval` is the TCP TSval from the ACK's timestamp option (0 if
    /// absent). Combined with the SYN's TSval (same connection → same timestamp
    /// offset, so this is valid even with per-connection TSval randomization)
    /// it yields the within-connection clock frequency when the RTT spans
    /// enough ticks.
    #[inline]
    fn record_ack(&self, ip: IpAddr, port: u16, seq: u32, ack_us: u64, ack_tsval: u32) {
        // RTT samples above this are treated as bogus (port reuse against a stale
        // SYN, clock step, ...) and dropped.
        const MAX_RTT_US: u64 = 30_000_000; // 30 s
        // Only estimate clock frequency when the RTT spans enough ticks to be
        // reliable (a 2 ms RTT advances a 1 kHz clock by ~2 — too coarse).
        const MIN_FREQ_RTT_US: u32 = 30_000; // 30 ms

        // Update the exact (ip,port) record in place, then mirror into ip-last if
        // it still refers to the same handshake. Lock the two maps sequentially
        // (never nested) to avoid any cross-map lock-ordering hazard; the Karn
        // mark is read under each, and `void_rtt` holds no lock while taking one.
        let key = IpPort { ip, port };
        let isn = seq.wrapping_sub(1);
        if !self.names_unacked_syn(key, isn) {
            if let Some(mut pending) = self.map_syn_pending.get_mut(&key)
                && let Some(rec) = pending.iter_mut().find(|r| r.isn == isn)
            {
                rec.held_ack.get_or_insert((ack_us, ack_tsval));
            }
            return;
        }
        let karn_voided = |syn_us: u64| self.karn_void.get(&key).is_some_and(|m| *m >= syn_us);
        let measured = {
            let mut e = match self.map_ip_port.get_mut(&key) {
                Some(e) => e,
                None => return,
            };
            if e.acked || e.isn != isn {
                return;
            }
            e.acked = true;
            if e.syn_us == 0 || ack_us < e.syn_us || karn_voided(e.syn_us) {
                return;
            }
            let rtt = ack_us - e.syn_us;
            if rtt > MAX_RTT_US {
                return;
            }
            e.rtt_us = rtt as u32;
            // Within-connection TCP timestamp clock frequency (Hz).
            if e.sig.ts
                && e.sig.tsval != 0
                && ack_tsval > e.sig.tsval
                && e.rtt_us >= MIN_FREQ_RTT_US
            {
                let dticks = (ack_tsval - e.sig.tsval) as f64;
                let dsecs = e.rtt_us as f64 / 1_000_000.0;
                let freq = dticks / dsecs;
                if (1.0..=5000.0).contains(&freq) {
                    e.ts_freq_hz = freq.round() as u16;
                }
            }
            (e.syn_us, e.rtt_us, e.ts_freq_hz)
        };

        if let Some(mut last) = self.map_ip_last.get_mut(&ip) {
            // Checked again: a mark set while this sample was taken may have
            // cleared `ip_last` before the copy below.
            if last.syn_us == measured.0 && !karn_voided(measured.0) {
                last.rtt_us = measured.1;
                last.ts_freq_hz = measured.2;
            }
        }
    }

    /// Karn's rule for the connection `(ip, port)`, whose SYN-ACK the kernel
    /// retransmitted: its handshake RTT (and the clock rate derived from it) is
    /// dropped, whether its ACK was already read or arrives later. A SYN seen
    /// after the mark (port reuse) is measured normally. The map locks are taken
    /// one at a time; `record_ack` reads the mark under its record's lock.
    pub fn void_rtt(&self, ip: IpAddr, port: u16) {
        let key = IpPort { ip, port };
        let mark = now_epoch_us();
        self.karn_void.insert(key, mark);
        let voided = self.map_ip_port.get_mut(&key).and_then(|mut e| {
            (e.syn_us <= mark).then(|| {
                e.rtt_us = 0;
                e.ts_freq_hz = 0;
                e.syn_us
            })
        });
        if let Some(syn_us) = voided
            && let Some(mut last) = self.map_ip_last.get_mut(&ip)
            && last.syn_us == syn_us
        {
            last.rtt_us = 0;
            last.ts_freq_hz = 0;
        }
    }

    /// Fresh handshake RTT for this exact peer only, without a per-IP fallback.
    pub fn lookup_exact_rtt_us(&self, ip: IpAddr, port: u16) -> Option<u32> {
        let now = now_epoch_secs();
        self.map_ip_port
            .get(&IpPort { ip, port })
            .filter(|r| now <= r.ts.saturating_add(self.ttl_secs) && r.rtt_us != 0)
            .map(|r| r.rtt_us)
    }

    /// Passive handshake RTT in microseconds for this connection, if measured.
    /// Tries the exact (ip,port) record first, then the per-IP fallback.
    #[inline]
    pub fn lookup_rtt_us(&self, ip: IpAddr, port: u16) -> Option<u32> {
        let now = now_epoch_secs();

        if let Some(rec) = self.lookup_exact(ip, port) {
            if now <= rec.ts.saturating_add(self.ttl_secs) && rec.rtt_us != 0 {
                return Some(rec.rtt_us);
            }
        }
        if let Some(rec) = self.lookup_ip_last(ip) {
            if now <= rec.ts.saturating_add(self.ttl_secs) && rec.rtt_us != 0 {
                return Some(rec.rtt_us);
            }
        }
        None
    }

    /// Record a TLS JA4 fingerprint derived from this connection's ClientHello.
    /// Keyed by (ip,port) plus a per-IP fallback, mirroring the SYN records, in
    /// the maps of its transport: `quic_dcid` is a QUIC hello's flow DCID,
    /// `None` a TCP hello.
    #[inline]
    pub(crate) fn record_ja4(
        &self,
        quic_dcid: Option<&[u8]>,
        ip: IpAddr,
        port: u16,
        now: u64,
        ja4: String,
        ja4_r: Option<String>,
        ch: crate::tls_fp::ClientHello,
        quic_version: Option<u32>,
        quic_initial_valid: Option<bool>,
        quic_pn_zero: Option<bool>,
    ) {
        let tables = match quic_dcid {
            Some(_) => QUIC_TABLES,
            None => TCP_TABLES,
        };
        // Up to 4 KB, and only shown: not once the tables are crowded.
        let roomy = self.room[tables].load(Ordering::Relaxed) > (MAX_KEYS - CROWDED_KEYS) as i64;
        let rec = Ja4Rec {
            ts: now,
            ja4,
            ja4_r: ja4_r.filter(|_| roomy),
            // From the whole list: a long one leaves no `ja4_r`.
            legacy: crate::tls_fp::legacy_classes(&ch.ciphers),
            non_chromium_suites: crate::stack_fp::non_chromium_suites(ch.ciphers.iter().copied()),
            has_grease: ch.has_grease,
            sni: ch.sni,
            semantic_issues: ch.semantic_issues,
            client_hello_bytes: ch.hello_len.min(u16::MAX as usize) as u16,
            quic_version,
            quic_initial_valid,
            quic_pn_zero,
            marks: ch.marks(),
            alpn: ch.alpns,
        };
        let key = IpPort { ip, port };
        if !self.has_room(tables) {
            return;
        }
        let Some(dcid) = quic_dcid else {
            self.map_ja4_port.insert(key, rec.clone());
            self.map_ja4_last.insert(ip, rec);
            return;
        };
        {
            let mut hellos = self.map_ja4q_port.entry(key).or_default();
            // A retransmitted first flight completes again with the same
            // hello: it becomes the newest. Another hello under the DCID (the
            // client's own, an on-path sender's) is not the one quinn
            // accepted, so the first one completed stays.
            if let Some(i) = hellos.iter().position(|q| q.dcid == dcid) {
                let mut again = rec.clone();
                again.ts = hellos[i].rec.ts;
                if again != hellos[i].rec {
                    return;
                }
                hellos.remove(i);
            } else if hellos.len() >= MAX_QUIC_HELLOS_PER_PORT {
                hellos.remove(0);
            }
            hellos.push(QuicJa4 {
                dcid: dcid.to_vec(),
                rec: rec.clone(),
            });
        }
        self.map_ja4q_last.insert(ip, rec);
    }

    /// Feed one captured QUIC client UDP payload into JA4q reassembly. Decrypts
    /// its Initials (deterministic initial keys; every one of a GRO-merged
    /// first flight), accumulates their CRYPTO chunks across payloads, and
    /// once the ClientHello is complete derives + stores JA4q.
    fn handle_quic(&self, ip: IpAddr, port: u16, now: u64, pkt: &[u8]) {
        let Some(walk) = crate::quic_fp::walk_initials(pkt) else {
            return;
        };
        // UDP GRO merged this datagram with the next ones of the same first
        // flight (reported only).
        if walk.merged {
            self.health
                .quic_multi_initial
                .fetch_add(1, Ordering::Relaxed);
        }
        // A CRYPTO-less Initial (padding, ACK) says nothing about the hello;
        // a malformed one ends the read. The 1200-byte floor applies to the
        // whole payload: the datagrams GRO merged are not seen one by one.
        let (mut chunks, mut initial_valid, mut pn_zero) = (Vec::new(), true, false);
        for initial in &walk.initials {
            let Some(more) = crate::quic_fp::extract_crypto(&initial.frames) else {
                break;
            };
            if more.is_empty() {
                continue;
            }
            chunks.extend(more);
            initial_valid &= initial.datagram_len >= 1200
                && initial.dcid_len <= 20
                && initial.scid_len <= 20
                && (1..=4).contains(&initial.packet_number_len);
            pn_zero |= initial.packet_number == 0;
        }
        if chunks.is_empty() {
            return;
        }
        let key = QuicFlow {
            ip,
            port,
            version: walk.initials[0].version,
            dcid: walk.initials[0].dcid.clone(),
        };
        // Bound the map: QUIC Initials arrive over spoofable
        // UDP and each self-decrypts, so an unbounded entry-per-flow is a
        // memory-exhaustion DoS. Drop new keys once full (existing keys still update).
        if !self.map_quic_crypto.contains_key(&key) && self.map_quic_crypto.len() >= MAX_CH_PARTIALS
        {
            return;
        }
        let assembled = {
            let mut e = self
                .map_quic_crypto
                .entry(key.clone())
                .or_insert_with(|| QuicCrypto {
                    ts: now,
                    chunks: Vec::new(),
                    initial_valid,
                    pn_zero,
                });
            e.ts = now;
            e.initial_valid &= initial_valid;
            e.pn_zero |= pn_zero;
            e.chunks.extend(chunks);
            let total: usize = e.chunks.iter().map(|c| c.1.len()).sum();
            if total > MAX_CH_BYTES || e.chunks.len() > MAX_CH_CHUNKS {
                e.chunks.clear();
                None
            } else if let Some(hs) = crate::quic_fp::assemble_contiguous(&e.chunks) {
                match crate::quic_fp::handshake_total_len(&hs) {
                    Some(need) if hs.len() >= need => Some(hs[..need].to_vec()),
                    _ => None,
                }
            } else {
                // Conflicting retransmissions: fingerprint nothing for this flow.
                e.chunks.clear();
                None
            }
        };
        if let Some(hs) = assembled {
            let initials = self
                .map_quic_crypto
                .get(&key)
                .map(|e| (e.initial_valid, e.pn_zero));
            if let Some((ja4, ja4_r, ch)) = crate::quic_fp::ja4q_from_handshake(&hs) {
                self.record_ja4(
                    Some(&key.dcid),
                    ip,
                    port,
                    now,
                    ja4,
                    ja4_r,
                    ch,
                    // The version of the flow that completed.
                    Some(key.version),
                    initials.map(|i| i.0),
                    initials.map(|i| i.1),
                );
            }
            self.map_quic_crypto.remove(&key);
        }
    }

    /// The TLS listener accepted a TCP connection from `(ip, port)`, opened by
    /// the SYN with this ISN (`None`: not known, as under SYN cookies). A TCP
    /// JA4 still under that key is a previous connection's (NAT port reuse):
    /// without this, a hello the listener cannot read would inherit it as
    /// exact. That SYN's record keeps the place from here on: a SYN and an ACK
    /// from a forged address are captured like the visitor's own.
    ///
    /// shortcut: the place is kept for the sniffer TTL, not for the
    /// connection's life, and only if the capture read the SYN before this call
    /// and, where the ISN is not known, on a port not used shortly before; store
    /// the ISN with the connection if a later forged SYN ever matters.
    pub(crate) fn new_tcp_connection(&self, ip: IpAddr, port: u16, isn: Option<u32>) {
        let key = IpPort { ip, port };
        self.map_ja4_port.remove(&key);
        let earlier = self
            .map_ip_port
            .get_mut(&key)
            .is_some_and(|mut e| std::mem::take(&mut e.accepted));
        if let Some(isn) = isn {
            let kept = self
                .map_syn_pending
                .get(&key)
                .and_then(|v| v.iter().find(|r| r.isn == isn).map(|r| r.held_ack));
            match kept {
                Some(Some((at, tsval))) => {
                    self.record_ack(ip, port, isn.wrapping_add(1), at, tsval)
                }
                Some(None) => {
                    self.promote(key, isn);
                }
                None => {}
            }
        }
        let accepted = self.map_ip_port.get_mut(&key).and_then(|mut e| {
            e.accepted = isn.map_or(e.acked && !earlier, |isn| e.isn == isn);
            e.accepted.then_some(e.syn_us)
        });
        if let Some(syn_us) = accepted
            && let Some(mut last) = self.map_ip_last.get_mut(&ip)
            && last.syn_us == syn_us
        {
            last.accepted = true;
        }
    }

    /// A TCP ClientHello as the TLS listener read it ([`crate::hello_tap`]),
    /// joined from `records` TLS records after `alerts` warning alerts.
    /// `count`: the peer is not this host, so the hello feeds capture health.
    pub(crate) fn record_tcp_hello(
        &self,
        ip: IpAddr,
        port: u16,
        ch: crate::tls_fp::ClientHello,
        records: u32,
        alerts: u8,
        count: bool,
    ) {
        if count {
            // The SYN arrived a round trip before the hello, and its record
            // lives `ttl_secs`: a hello without one means the SYN was not
            // captured (or the sniffer is more than a round trip behind).
            self.health.hellos.fetch_add(1, Ordering::Relaxed);
            if !self.map_ip_port.contains_key(&IpPort { ip, port }) {
                self.health
                    .hellos_without_syn
                    .fetch_add(1, Ordering::Relaxed);
            }
            if records > 1 {
                self.health
                    .hellos_multi_record
                    .fetch_add(1, Ordering::Relaxed);
            }
            if alerts > 0 {
                self.health
                    .hellos_after_alert
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        let (ja4, ja4_r) = crate::tls_fp::ja4(&ch);
        self.record_ja4(
            None,
            ip,
            port,
            now_epoch_secs(),
            ja4,
            ja4_r,
            ch,
            None,
            None,
            None,
        );
    }

    /// A TCP connection to the TLS listener from a peer other than this host
    /// whose first bytes were not a readable ClientHello.
    pub(crate) fn note_tls_unparsed(&self) {
        self.health.hellos_unparsed.fetch_add(1, Ordering::Relaxed);
    }

    /// Passive TLS JA4 for this connection, if a ClientHello was captured on
    /// its transport (`quic`: JA4q from a QUIC Initial, the newest record on
    /// the 4-tuple). Exact (ip,port) first, then per-IP fallback;
    /// TTL-checked like the other lookups.
    #[inline]
    pub fn lookup_ja4(&self, ip: IpAddr, port: u16, quic: bool) -> Option<Ja4Rec> {
        let now = now_epoch_secs();
        let fresh = |rec: &Ja4Rec| now <= rec.ts.saturating_add(self.ttl_secs);
        let key = IpPort { ip, port };
        let (by_port, by_ip) = if quic {
            let last = self.map_ja4q_port.get(&key).and_then(|hellos| {
                let q = hellos.last().filter(|q| fresh(&q.rec))?;
                Some(q.rec.clone())
            });
            (last, &self.map_ja4q_last)
        } else {
            let rec = self.map_ja4_port.get(&key).filter(|rec| fresh(rec));
            (rec.map(|rec| rec.clone()), &self.map_ja4_last)
        };
        by_port.or_else(|| {
            by_ip
                .get(&ip)
                .filter(|rec| fresh(rec))
                .map(|rec| rec.clone())
        })
    }

    /// Normalised TCP/IP stack signature string for this connection, if captured.
    /// Exact (ip,port) first, then per-IP fallback. Empty/uncaptured -> `None`.
    #[inline]
    pub fn lookup_sig(&self, ip: IpAddr, port: u16) -> Option<String> {
        self.lookup_field(ip, port, |r| {
            (r.sig.opt_len != 0).then(|| r.sig.as_string())
        })
    }

    /// Network hop count from the SYN's TTL (`ttl_c - raw_ttl`), if captured.
    /// Exact (ip,port) first, then per-IP fallback.
    #[inline]
    pub fn lookup_hops(&self, ip: IpAddr, port: u16) -> Option<u8> {
        self.lookup_field(ip, port, |r| {
            (r.sig.raw_ttl != 0).then(|| r.sig.ttl_c.saturating_sub(r.sig.raw_ttl))
        })
    }

    /// Within-connection TCP timestamp clock frequency (Hz) for this connection,
    /// if it could be reliably estimated. Exact (ip,port) first, then per-IP.
    #[inline]
    pub fn lookup_ts_freq(&self, ip: IpAddr, port: u16) -> Option<u16> {
        self.lookup_field(ip, port, |r| (r.ts_freq_hz != 0).then_some(r.ts_freq_hz))
    }

    /// TCP TSval (timestamp clock at SYN) for this connection, if the SYN carried
    /// a timestamp option. Exact (ip,port) first, then per-IP fallback.
    #[inline]
    #[allow(dead_code)]
    pub fn lookup_tsval(&self, ip: IpAddr, port: u16) -> Option<u32> {
        self.lookup_field(ip, port, |r| r.sig.ts.then_some(r.sig.tsval))
    }

    /// Advertised TCP MSS for this connection, if captured. Tries the exact
    /// (ip,port) record first, then the per-IP fallback. 0/absent yields `None`.
    #[inline]
    pub fn lookup_mss(&self, ip: IpAddr, port: u16) -> Option<u16> {
        self.lookup_field(ip, port, |r| (r.mss != 0).then_some(r.mss))
    }

    fn cleanup(&self) {
        let now = now_epoch_secs();
        let cutoff = now.saturating_sub(self.ttl_secs);
        let since = |keys: usize| {
            let brief = now.saturating_sub(CROWDED_TTL_SECS);
            if keys > CROWDED_KEYS {
                cutoff.max(brief)
            } else {
                cutoff
            }
        };
        let tcp_keys = || {
            [
                self.map_ip_port.len(),
                self.map_ip_last.len(),
                self.map_syn_pending.len(),
            ]
            .into_iter()
            .max()
            .unwrap_or(0)
        };
        let tcp = since(tcp_keys());
        let keep = |v: &Record| v.ts >= if v.accepted { cutoff } else { tcp };
        self.map_ip_port.retain(|_, v| keep(v));
        self.map_ip_last.retain(|_, v| keep(v));
        self.map_syn_pending.retain(|_, v| {
            v.retain(keep);
            !v.is_empty()
        });
        // Of accepted connections only, so no SYN flood fills these: a client
        // could otherwise open many to have its own hello forgotten.
        self.map_ja4_port.retain(|_, v| v.ts >= cutoff);
        self.map_ja4_last.retain(|_, v| v.ts >= cutoff);
        let quic_keys: usize = self.map_ja4q_port.iter().map(|hellos| hellos.len()).sum();
        let quic = since(quic_keys.max(self.map_ja4q_last.len()));
        let mut quic_hellos = 0;
        self.map_ja4q_port.retain(|_, hellos| {
            hellos.retain(|q| q.rec.ts >= quic);
            quic_hellos += hellos.len();
            !hellos.is_empty()
        });
        self.map_ja4q_last.retain(|_, v| v.ts >= quic);
        self.karn_void
            .retain(|_, mark| *mark >= cutoff.saturating_mul(1_000_000));
        self.map_relay.retain(|_, v| v.ts >= tcp);
        for (tables, keys) in [
            (TCP_TABLES, tcp_keys().max(self.map_ja4_port.len())),
            (QUIC_TABLES, quic_hellos),
        ] {
            self.room[tables].store(MAX_KEYS as i64 - keys as i64, Ordering::Relaxed);
        }

        // in-progress reassemblies use a shorter TTL.
        let ch_cutoff = now_epoch_secs().saturating_sub(CH_PARTIAL_TTL_SECS);
        self.map_quic_crypto.retain(|_, v| v.ts >= ch_cutoff);
        self.prune_frags(now_epoch_us());
    }
}

/// ===== time =====

#[inline(always)]
fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs()
}

/// Wall-clock microseconds, the clock of libpcap's `cap_us`.
fn now_epoch_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_micros() as u64
}

/// ===== fingerprint logic =====

#[inline(always)]
fn ttl_class(observed: u8) -> u8 {
    if observed <= 64 {
        64
    } else if observed <= 128 {
        128
    } else {
        255
    }
}

// TCP option codes
const EOL: u8 = 0;
const NOP: u8 = 1;
const MSS: u8 = 2;
const WS: u8 = 3;
const SACKOK: u8 = 4;
const TS: u8 = 8;
const OTHER: u8 = 250;

#[derive(Clone, Copy)]
struct OptBuf {
    arr: [u8; 16],
    len: u8,
}
impl OptBuf {
    #[inline(always)]
    fn new() -> Self {
        Self {
            arr: [0; 16],
            len: 0,
        }
    }
    #[inline(always)]
    fn push(&mut self, v: u8) {
        let i = self.len as usize;
        if i < self.arr.len() {
            self.arr[i] = v;
            self.len += 1;
        }
    }
    /// The layout starts with `pattern` and carries nothing after it but
    /// padding (NOP, EOL) and options the parser does not name, such as a TCP
    /// Fast Open cookie request.
    fn starts_with_layout(&self, pattern: &[u8]) -> bool {
        let opts = &self.arr[..self.len as usize];
        opts.starts_with(pattern)
            && opts[pattern.len()..]
                .iter()
                .all(|&o| matches!(o, NOP | EOL | OTHER))
    }
}

#[inline(always)]
fn parse_tcp_options_fast(raw: &[u8]) -> (OptBuf, u16, u8, bool, bool, u32) {
    // returns:
    // (opt_order_buf, mss_or_0, ws_or_0, ts_present, has_ws, tsval_or_0)
    let mut order = OptBuf::new();
    let mut mss: u16 = 0;
    let mut ws: u8 = 0;
    let mut ts_present = false;
    let mut has_ws = false;
    let mut tsval: u32 = 0;

    let mut i = 0usize;
    let n = raw.len();

    while i < n {
        let kind = raw[i];

        match kind {
            0 => {
                order.push(EOL);
                break;
            }
            1 => {
                order.push(NOP);
                i += 1;
                continue;
            }
            _ => {
                if i + 1 >= n {
                    break;
                }
                let len = raw[i + 1] as usize;
                if len < 2 || i + len > n {
                    break;
                }

                match kind {
                    2 if len == 4 => {
                        order.push(MSS);
                        mss = u16::from_be_bytes([raw[i + 2], raw[i + 3]]);
                    }
                    3 if len == 3 => {
                        order.push(WS);
                        ws = raw[i + 2];
                        has_ws = true;
                    }
                    4 if len == 2 => {
                        order.push(SACKOK);
                    }
                    8 if len == 10 => {
                        order.push(TS);
                        ts_present = true;
                        // TSval (first 4 bytes of the timestamp option) — the
                        // client's TCP timestamp clock at SYN time. Stored for
                        // forensic/clock analysis; a present-but-zero TSval is an
                        // unusual (crafted/old) stack tell.
                        tsval =
                            u32::from_be_bytes([raw[i + 2], raw[i + 3], raw[i + 4], raw[i + 5]]);
                    }
                    _ => {
                        order.push(OTHER);
                    }
                }

                i += len;
            }
        }
    }

    (order, mss, ws, ts_present, has_ws, tsval)
}

/// Just the TCP TSval (option kind 8). Used on the pure-ACK RTT path, which only
/// needs the timestamp — avoids re-running the full option/MSS/WS parse there.
fn tcp_tsval(raw: &[u8]) -> u32 {
    tcp_tsval_opt(raw).unwrap_or(0)
}

/// [`tcp_tsval`], `None` without a timestamp option.
fn tcp_tsval_opt(raw: &[u8]) -> Option<u32> {
    let (mut i, n) = (0usize, raw.len());
    while i < n {
        match raw[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= n {
                    break;
                }
                let len = raw[i + 1] as usize;
                if len < 2 || i + len > n {
                    break;
                }
                if kind == 8 && len == 10 {
                    return Some(u32::from_be_bytes([
                        raw[i + 2],
                        raw[i + 3],
                        raw[i + 4],
                        raw[i + 5],
                    ]));
                }
                i += len;
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptProfile {
    Darwin,
    Windows,
    Unix,
    Other,
}

/// The OS family from the SYN's option layout alone. The kernel fixes the
/// layout; window, TTL and shift vary with version, tuning, tethering and
/// middleboxes, so none of them is read here.
fn detect_opt_profile(opt: &OptBuf) -> OptProfile {
    // Linux/Android: the default, without SACK, without timestamps, and with
    // the timestamp overwritten by NOPs (middleboxes that strip it).
    const UNIX: [&[u8]; 4] = [
        &[MSS, SACKOK, TS, NOP, WS],
        &[MSS, NOP, NOP, TS, NOP, WS],
        &[MSS, NOP, NOP, SACKOK, NOP, WS],
        &[
            MSS, SACKOK, NOP, NOP, NOP, NOP, NOP, NOP, NOP, NOP, NOP, NOP, NOP, WS,
        ],
    ];
    const WINDOWS: &[u8] = &[MSS, NOP, WS, NOP, NOP, SACKOK];
    // macOS/iOS. With the timestamp stripped it has 17 options, more than
    // OptBuf keeps, and stays unclassified.
    const DARWIN: &[u8] = &[MSS, NOP, WS, NOP, NOP, TS, SACKOK, EOL];
    // M,N,W,S,T (FreeBSD, or Windows with timestamps on), M,N,N,S or no
    // window scaling name no single family: Other.
    if opt.starts_with_layout(DARWIN) {
        OptProfile::Darwin
    } else if opt.starts_with_layout(WINDOWS) {
        OptProfile::Windows
    } else if UNIX.iter().any(|p| opt.starts_with_layout(p)) {
        OptProfile::Unix
    } else {
        OptProfile::Other
    }
}

/// What ticks a SYN's TCP timestamps (`Record::ts_freq_hz`). Linux before 4.13
/// ticked them with jiffies (HZ 100, 250 or 300; an HZ=1000 kernel reads as 1
/// ms, a false negative); 4.13 and later, and Darwin, tick every 1 ms. Observed
/// rates are 97-309 Hz for jiffies and 877-1068 Hz for 1 ms clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClockClass {
    Millis,
    Jiffies,
    Other,
}

impl ClockClass {
    pub(crate) fn of_hz(hz: u16) -> Self {
        match hz {
            50..=400 => ClockClass::Jiffies,
            700..=1300 => ClockClass::Millis,
            _ => ClockClass::Other,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ClockClass::Millis => "ms",
            ClockClass::Jiffies => "jiffies",
            ClockClass::Other => "other",
        }
    }
}

/// The handshake a clock class is read over. One tick moves a 1 ms clock by
/// at most 2% over 50 ms; to read under 400 Hz it needs the ACK queued 0.6 x
/// the measured RTT longer than the SYN (30 ms more at 50 ms). `record_ack`
/// derives a rate from 30 ms on, for the implausible-clock rule.
pub(crate) const CLOCK_CLASS_MIN_RTT_US: u32 = 50_000;

/// The class of a clock rate measured over a `rtt_us` handshake; `None`
/// without a rate or over a shorter handshake.
pub(crate) fn clock_class(hz: u16, rtt_us: u32) -> Option<ClockClass> {
    (hz != 0 && rtt_us >= CLOCK_CLASS_MIN_RTT_US).then(|| ClockClass::of_hz(hz))
}

/// Path MTU from a SYN's MSS: the MSS plus the base IP and TCP headers, 40
/// bytes over IPv4 and 60 over IPv6. Reduced at 1440 or below, so PPPoE (1492)
/// and native IPv6 at 1500 (MSS 1440) stay above the cutoff.
pub(crate) fn path_mtu(mss: u16, v6: bool) -> (u16, bool) {
    let mtu = mss.saturating_add(if v6 { 60 } else { 40 });
    (mtu, mss != 0 && mtu <= 1440)
}

/// A clamped MSS is a path observation. GTP mobile cores, roaming SIMs,
/// tethering, a reduced link MTU or a tunnel can all produce it, and the bands
/// overlap, so it never names a tunnel family. `bot_score` counts it only
/// beside independent tunnel evidence.
#[inline(always)]
fn reduced_path_mtu(mss: u16, v6: bool) -> bool {
    path_mtu(mss, v6).1
}

/// Plausibility of the IP TTL.
///
/// Hop count = (initial TTL guess) - (observed TTL). Real Internet paths are
/// virtually always < 32 hops. A larger apparent distance means the sender
/// forged a low TTL (common with raw-socket scanners / spoofing) and is a strong
/// "not an ordinary client" signal.
#[inline(always)]
fn ttl_hops_plausible(raw_ttl: u8, ttl_c: u8) -> bool {
    ttl_c.saturating_sub(raw_ttl) <= 32
}

/// How strongly a SYN looks hand-crafted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Crafted {
    No,
    /// The scanner shape with a single tell. Tiny embedded stacks (lwIP, uIP)
    /// send the same: MSS as the only option and a 5840 or 8192 window.
    Shape,
    /// Two independent tells: no ordinary stack, embedded or not, sends this.
    Corroborated,
}

/// Crafted-SYN / scanner detection.
///
/// Every mainstream general-purpose stack (Windows, macOS/iOS, Linux, Android)
/// emits a SYN carrying an MSS option, a Window-Scale option and (almost always)
/// SACK-permitted. Packet-crafting tools -- masscan, zmap, hping, unicornscan and
/// most raw-socket bot frameworks -- omit the bulk of these and advertise
/// tell-tale tiny, unscaled initial windows.
#[inline(always)]
fn crafted_syn(
    win: u16,
    has_ws: bool,
    mss: u16,
    opt: &OptBuf,
    hops_ok: bool,
    ip: IpLayer,
    fragmented: bool,
) -> Crafted {
    // A missing optional feature is not proof by itself: TCP legally permits SYNs
    // without MSS/WS/SACK, and embedded/old stacks exist. Require the conjunction
    // used by raw scanners: almost no option negotiation, plus either a classic
    // tiny unscaled window or a forged low TTL.
    let sparse = mss == 0 || opt.len <= 1;
    if !sparse {
        return Crafted::No;
    }
    //    masscan=1024, hping=512, nmap small windows, old crafted tools.
    let tiny_window = !has_ws && matches!(win, 512 | 1024 | 2048 | 3072 | 4096 | 5840 | 8192);
    // Initial-TTL inference is approximate and long paths do exist, so a low TTL
    // counts only on an already sparse SYN.
    let forged_ttl = !hops_ok;
    if !tiny_window && !forged_ttl {
        return Crafted::No;
    }
    // Every stack, embedded ones included, sends at least MSS.
    let no_options = opt.len == 0;
    // A fragmentable datagram with ID 0: kernels either set DF or number their
    // datagrams. DF alone is no tell, because lwIP leaves it clear too. pf
    // scrub (no-df) turns an Apple SYN (ID 0 with DF) into this shape, so it
    // counts only here, on an already sparse one.
    let zero_id_fragmentable = ip.df == Some(false) && ip.id_zero == Some(true);
    // No OS fragments a SYN; `nmap -f` and raw-socket evasion tools do.
    let tells = [
        tiny_window,
        forged_ttl,
        no_options,
        zero_id_fragmentable,
        fragmented,
    ]
    .into_iter()
    .filter(|&t| t)
    .count();
    if tells >= 2 {
        Crafted::Corroborated
    } else {
        Crafted::Shape
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn classify(
    raw_ttl: u8,
    ttl_c: u8,
    win: u16,
    ws: u8,
    has_ws: bool,
    mss: u16,
    opt: &OptBuf,
    ip: IpLayer,
    fragmented: bool,
    v6: bool,
) -> Label {
    let hops_ok = ttl_hops_plausible(raw_ttl, ttl_c);

    // Crafted / scanner SYNs are User-Agent-independent and take precedence over
    // every OS profile below.
    match crafted_syn(win, has_ws, mss, opt, hops_ok, ip, fragmented) {
        Crafted::Corroborated => return Label::BotScanner,
        Crafted::Shape => return Label::SparseSyn,
        Crafted::No => {}
    }

    // Lack of window scaling is valid TCP and appears on old/embedded clients.
    // It lowers OS-family confidence but is not an abuse finding. RFC 7323
    // §2.3 caps the shift at 14; a larger one names no stack.
    if !has_ws || ws > 14 {
        return Label::TcpValid;
    }

    // The shift is ilog2(receive buffer) - 15: buffer tuning, not the OS.
    // Linux-UA SYNs in the zardaxt corpus range 2..13, Windows ones 2/4/8/9,
    // so it decides neither the family nor a tunnel.
    let reduced = reduced_path_mtu(mss, v6);
    match detect_opt_profile(opt) {
        OptProfile::Darwin if reduced => Label::DarwinVpn,
        OptProfile::Darwin => Label::DarwinOk,
        // Windows takes its MSS from the interface MTU (WWAN, tethering,
        // Hyper-V switch, VPN adapter), or a router clamps it in flight. The
        // label records that, nothing more.
        OptProfile::Windows if reduced => Label::WindowsVpn,
        OptProfile::Windows => Label::WindowsNorm,
        OptProfile::Unix if reduced => Label::UnixVpn,
        OptProfile::Unix => Label::UnixOk,
        OptProfile::Other => Label::TcpValid,
    }
}

/// ===== sniffer =====

/// BPF capture filter, coarse on purpose: the SYN and pure-ACK flags and the
/// QUIC packet type are told apart in userspace on the etherparse-decoded
/// packet.
// - TCP to the service ports (SYN, handshake ACK; TLS data is captured but not
//   read: the ClientHello comes from `hello_tap`), either version.
// - UDP to 443/8443 whose first payload byte has the long-header bit: QUIC
//   Initials, the only packets `handle_quic` reads. 1-RTT short headers (h3
//   upload and ACK bulk) would only fill the ring. Bytes are indexed only at
//   an explicit per-version offset: libpcap's `udp[8]` follows the IPv4 IHL
//   but rejects every IPv6 packet, and `ip6[48]` is the first payload byte
//   when UDP directly follows the IPv6 base header.
// - IPv6 with Hop-by-Hop (0), Routing (43), Fragment (44), AH (51) or
//   Destination Options (60) after the base header: libpcap's `tcp` and
//   `port` read only the base next-header, so they never match a SYN behind
//   one. This term admits every port and protocol; userspace keeps TCP to
//   80/443/8443 and UDP to 443/8443, and ignores the QUIC short headers it
//   lets through.
// IPv4 options need no term: the IPv4 port test reads past the IHL.
// Without the fragment term below (`capture_filter_with_fragments`) this is
// the fallback filter.
const CAPTURE_FILTER: &str = "(tcp and (dst port 80 or dst port 443 or dst port 8443)) \
    or (udp and (dst port 443 or dst port 8443) \
        and ((ip and udp[8] & 0x80 != 0) or (ip6 and ip6[6] == 17 and ip6[48] & 0x80 != 0))) \
    or (ip6 and (ip6[6] == 0 or ip6[6] == 43 or ip6[6] == 44 or ip6[6] == 51 or ip6[6] == 60))";

/// IPv4 fragments, MF or offset set, of every protocol: the port test reads no
/// fragment past the first, and a first fragment to another port must reach
/// `defragment` too, or its datagram's later fragments, which the kernel frees
/// once it completes, would sit in the budget for the whole timeout. Other
/// protocols' fragments are only counted: Linux counts each against its
/// source's open queues (`FragLimits::max_dist`). IPv6 fragments pass the
/// extension-header term, and `defragment` drops any not addressed to this
/// host.
const IPV4_FRAGMENTS: &str = "(ip[6:2] & 0x3fff != 0)";

/// The capture filter with IPv4 fragments, inbound only: this host's own
/// fragments never reach the reassembly map.
fn capture_filter_with_fragments() -> String {
    format!("{CAPTURE_FILTER} or (inbound and {IPV4_FRAGMENTS})")
}

/// Bytes kept per frame. GRO merges a QUIC first flight's datagrams into one
/// frame (Firefox's GSO pair: 2,504 B), which must fit whole; TCP ClientHellos
/// come from `hello_tap`. In immediate mode libpcap 1.10 uses TPACKET_V2 slots
/// of TPACKET_ALIGN(68 + snaplen) bytes in page-sized blocks: 4028 fills one 4
/// KiB slot exactly, 4029 would need 8 KiB blocks and double the ring. A longer
/// UDP/443 frame is counted.
const CAPTURE_SNAPLEN: i32 = 4028;
/// 32,768 slots of 4 KiB.
pub(crate) const CAPTURE_BUFFER_BYTES: i32 = 128 * 1024 * 1024;

/// Keep a capture open on `iface`. A capture that fails to open or dies is
/// reopened with backoff; meanwhile `down` makes verdicts read the capture as
/// degraded. (A panic aborts the process: release builds set panic = "abort".)
fn sniffer_loop(st: &Arc<P0fFp>, iface: &str) {
    let (min_wait, max_wait) = REOPEN_BACKOFF;
    let mut wait = min_wait;
    // The ClientHello and fragment counters are the store's and run on
    // across reopens.
    let mut base = HealthWindow::default();
    while st.running.load(Ordering::Relaxed) {
        let reason = match open_capture(iface) {
            Ok(mut cap) => {
                st.capture_up();
                let opened = Instant::now();
                let reason = run_capture(st, &mut cap, &mut base);
                if opened.elapsed() >= max_wait {
                    wait = min_wait;
                }
                reason
            }
            Err(reason) => reason,
        };
        if !st.running.load(Ordering::Relaxed) {
            break;
        }
        st.capture_down(&reason);
        thread::sleep(wait);
        wait = (wait * 2).min(max_wait);
    }
}

fn open_capture(iface: &str) -> Result<Capture<Active>, String> {
    // immediate_mode(true) reduces "UNKNOWN" due to race between SYN and first
    // HTTP request. libpcap 1.10 on Linux never returns from a blocking
    // next_packet() while the filtered capture is idle (the read timeout only
    // bounds each poll(), which libpcap repeats), so health windows close only
    // on packets and `running` is seen at the next packet. The period summary
    // runs on the cleaner thread for that reason.
    let mut cap = Capture::from_device(iface)
        .and_then(|d| {
            d.promisc(true)
                .snaplen(CAPTURE_SNAPLEN)
                .buffer_size(CAPTURE_BUFFER_BYTES)
                .immediate_mode(true) // low latency for correlation
                .timeout(200)
                .open()
        })
        .map_err(|e| format!("open {iface}: {e}"))?;

    // Two kinds of packets are captured:
    //   1) Client SYN (SYN set, ACK clear)            -> fingerprint, stamp t0.
    //   2) Pure ACK to the service ports (80/443)     -> handshake step 3, t1.
    // The pure ACK (flags == ACK only, == 16) is the 3rd packet of the TCP
    // handshake; (t1 - t0) is one passive RTT sample. Restricting the ACK to
    // the listening ports keeps this from matching every established-connection
    // ACK.
    //
    // NOTE: in libpcap's filter language `&` binds tighter than the relational
    // operators, so `tcp[13] & 2 != 0` means `(tcp[13] & 2) != 0`. Do not
    // silently ignore a compile error here, though: if the filter fails to
    // compile the capture would deliver *every* packet and pollute the maps, so
    // bail out instead. `inbound` needs Linux's packet-type metadata; without
    // the fragment term the sniffer still records every whole SYN.
    if let Err(e) = cap.filter(&capture_filter_with_fragments(), true) {
        eprintln!("p0f: fragment filter: {e}; capturing without IPv4 fragments");
        cap.filter(CAPTURE_FILTER, true)
            .map_err(|e| format!("filter: {e}"))?;
    }
    Ok(cap)
}

/// Read packets from `cap` until `next_packet` fails or the store stops;
/// returns why. Closes a health window every [`HEALTH_WINDOW`] (on a packet);
/// `base` holds the store's counters at the previous one.
fn run_capture(st: &P0fFp, cap: &mut Capture<Active>, base: &mut HealthWindow) -> String {
    let mut window_start = Instant::now();
    // A new handle's counters start at zero.
    let mut last = pcap::Stat {
        received: 0,
        dropped: 0,
        if_dropped: 0,
    };
    while st.running.load(Ordering::Relaxed) {
        if window_start.elapsed() >= HEALTH_WINDOW {
            window_start = Instant::now();
            let h = &st.health;
            let totals = HealthWindow {
                hellos: h.hellos.load(Ordering::Relaxed),
                hellos_without_syn: h.hellos_without_syn.load(Ordering::Relaxed),
                frag_refused: h.frag_refused.load(Ordering::Relaxed),
                ..Default::default()
            };
            let mut window = HealthWindow {
                hellos: totals.hellos - base.hellos,
                hellos_without_syn: totals.hellos_without_syn - base.hellos_without_syn,
                frag_refused: totals.frag_refused - base.frag_refused,
                ..Default::default()
            };
            if let Ok(stat) = cap.stats() {
                (window.received, window.dropped) = st.add_pcap_window(stat, &mut last);
            }
            *base = totals;
            st.health_tick(window, now_epoch_secs());
        }
        let pkt = match cap.next_packet() {
            Ok(p) => p,
            // Not seen from libpcap 1.10 on Linux (see `open_capture`); harmless.
            Err(pcap::Error::TimeoutExpired) => continue,
            // Any other error (interface down, capture closed, ...) is persistent:
            // reopen instead of spinning at 100% CPU on a dead capture.
            Err(e) => return format!("next_packet: {e}"),
        };

        // libpcap packet timestamp (wall clock) in microseconds. This is the
        // kernel's arrival time for the packet and is the most accurate t0/t1 for
        // RTT — far better than calling now_epoch_secs() after userspace parsing.
        let cap_us = {
            let ts = pkt.header.ts;
            (ts.tv_sec as i64 * 1_000_000 + ts.tv_usec as i64).max(0) as u64
        };

        // A packet that panics is a bug, and must not end the service.
        let read = std::panic::AssertUnwindSafe(|| st.ingest_ethernet(pkt.data, cap_us));
        let _ = std::panic::catch_unwind(read);
    }
    "stopped".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(ttl_secs: u64) -> P0fFp {
        P0fFp::detached(ttl_secs)
    }

    const EXT_SRC6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    const EXT_DST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1);
    const EXT_SRC4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 50);
    const OPT_MSS_1440: [u8; 4] = [2, 4, 0x05, 0xa0];
    const TCP: u8 = 6;
    const UDP: u8 = 17;

    /// Ethernet, an IPv6 base header, then `exts` (kind, bytes: each one's
    /// next-header byte is filled in here) and a `proto` payload.
    fn v6_frame(exts: &[(u8, Vec<u8>)], proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for (i, (_, ext)) in exts.iter().enumerate() {
            body.push(exts.get(i + 1).map_or(proto, |e| e.0));
            body.extend_from_slice(&ext[1..]);
        }
        body.extend_from_slice(payload);
        let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd];
        f.extend([0x60, 0, 0, 0]);
        f.extend((body.len() as u16).to_be_bytes());
        f.extend([exts.first().map_or(proto, |e| e.0), 52]);
        f.extend(EXT_SRC6.octets());
        f.extend(EXT_DST6.octets());
        f.extend(body);
        f
    }

    /// Ethernet, an IPv4 header (DF) carrying `options`, then a `proto` payload.
    fn v4_frame(options: &[u8], proto: u8, payload: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let header_len = 20 + options.len();
        let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        f.extend([0x40 | (header_len / 4) as u8, 0]);
        f.extend(((header_len + payload.len()) as u16).to_be_bytes());
        f.extend([0x12, 0x34, 0x40, 0, 52, proto, 0, 0]);
        f.extend(EXT_SRC4.octets());
        f.extend([198, 51, 100, 1]);
        f.extend_from_slice(options);
        f.extend_from_slice(payload);
        f
    }

    /// A Linux SYN's TCP header (M,S,T,N,W, MSS 1440), or a SYN-ACK.
    fn linux_syn(port: u16, dport: u16, ack: bool) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend(port.to_be_bytes());
        t.extend(dport.to_be_bytes());
        t.extend(1_000u32.to_be_bytes());
        let (ack_no, flags) = if ack { (2_000u32, 0x12) } else { (0, 0x02) };
        t.extend(ack_no.to_be_bytes());
        // 40-byte header, window 64800.
        t.extend([10 << 4, flags, 0xfd, 0x20, 0, 0, 0, 0]);
        t.extend(OPT_MSS_1440);
        t.extend([4, 2, 8, 10, 0, 0, 0x30, 0x39, 0, 0, 0, 0, 1, 3, 3, 7]);
        t
    }

    fn udp_datagram(port: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut u = Vec::new();
        u.extend(port.to_be_bytes());
        u.extend(dport.to_be_bytes());
        u.extend(((8 + payload.len()) as u16).to_be_bytes());
        u.extend([0, 0]);
        u.extend_from_slice(payload);
        u
    }

    /// Hop-by-Hop or Destination Options with one PadN.
    fn padn(kind: u8) -> (u8, Vec<u8>) {
        (kind, vec![0, 0, 1, 4, 0, 0, 0, 0])
    }

    fn routing(kind: u8, segments_left: u8) -> (u8, Vec<u8>) {
        let mut rh = vec![0, 0, kind, segments_left, 0, 0, 0, 0];
        if kind == 4 {
            // A segment routing header carries its one segment.
            rh[1] = 2;
            rh.extend(EXT_SRC6.octets());
        }
        (43, rh)
    }

    /// A Fragment header with raw bytes 2-3 (offset << 3 | M).
    fn fragment(raw: u16) -> (u8, Vec<u8>) {
        let [hi, lo] = raw.to_be_bytes();
        (44, vec![0, 0, hi, lo, 0, 0, 0, 0x77])
    }

    fn auth() -> (u8, Vec<u8>) {
        (51, vec![0, 1, 0, 0, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1])
    }

    #[test]
    fn clock_class_bands() {
        use ClockClass::*;
        // (Hz, handshake ms): jiffies clocks, then 1 ms clocks.
        for (hz, ms) in [
            (98, 180.0),
            (105, 184.0),
            (299, 361.0),
            (309, 81.0),
            (400, 50.0),
        ] {
            assert_eq!(clock_class(hz, (ms * 1000.0) as u32), Some(Jiffies), "{hz}");
        }
        for (hz, ms) in [(877, 100.0), (1068, 75.0), (980, 55.0)] {
            assert_eq!(clock_class(hz, (ms * 1000.0) as u32), Some(Millis), "{hz}");
        }
        assert_eq!(clock_class(400, 49_900), None);
        assert_eq!(clock_class(0, 180_000), None);
        for (hz, ms) in [(24, 1000.0), (500, 100.0), (3000, 100.0)] {
            assert_eq!(clock_class(hz, (ms * 1000.0) as u32), Some(Other), "{hz}");
        }
        assert_eq!(
            [Millis, Jiffies, Other].map(ClockClass::as_str),
            ["ms", "jiffies", "other"]
        );
    }

    #[test]
    fn capture_filter_compiles() {
        // The runtime bails out (capturing nothing) if this filter fails to
        // compile, so guard the exact string against typos / libpcap changes.
        let cap = pcap::Capture::dead(pcap::Linktype::ETHERNET).expect("dead capture");
        let bpf = cap
            .compile(CAPTURE_FILTER, true)
            .expect("BPF filter must compile");
        let syn = linux_syn(40_000, 443, false);
        for frame in [
            v6_frame(&[], TCP, &syn),
            v4_frame(&[], TCP, &syn),
            v4_frame(&[148, 4, 0, 0], TCP, &syn),
            // libpcap's `tcp` and `port` read only the IPv6 base next-header.
            v6_frame(&[padn(0)], TCP, &syn),
            v6_frame(&[padn(60)], TCP, &syn),
            v6_frame(&[routing(0, 0)], TCP, &syn),
            v6_frame(&[fragment(0)], TCP, &syn),
        ] {
            assert!(bpf.filter(&frame), "{}", hex::encode(&frame));
        }
        assert!(!bpf.filter(&v6_frame(&[], TCP, &linux_syn(40_000, 22, false))));

        // QUIC: long headers only (Initial 0xc3, Handshake 0xe3), on either
        // version and behind IPv4 options; never a short header or port 53.
        let quic = |first: u8, dport: u16| {
            let mut p = vec![first, 0, 0, 0, 1, 8];
            p.resize(64, 0);
            udp_datagram(50_000, dport, &p)
        };
        for (first, dport, admitted) in [
            (0xc3, 443, true),
            (0xe3, 443, true),
            (0xc3, 8443, true),
            (0x43, 443, false),
            (0x43, 8443, false),
            (0xc3, 53, false),
        ] {
            for frame in [
                v4_frame(&[], UDP, &quic(first, dport)),
                v4_frame(&[148, 4, 0, 0], UDP, &quic(first, dport)),
                v6_frame(&[], UDP, &quic(first, dport)),
            ] {
                assert_eq!(
                    bpf.filter(&frame),
                    admitted,
                    "{first:#x} to {dport}: {}",
                    hex::encode(&frame)
                );
            }
        }
        for initial in chrome155_initials() {
            assert!(bpf.filter(&udp_frame(50_000, &initial)));
        }

        // With IPv4 fragments: `inbound` compiles on Linux, and reads
        // metadata the userspace interpreter does not have, so the term is
        // matched without it here.
        cap.compile(&capture_filter_with_fragments(), true)
            .expect("fragment filter must compile");
        let bpf = cap
            .compile(&format!("{CAPTURE_FILTER} or {IPV4_FRAGMENTS}"), true)
            .unwrap();
        let seg = linux_syn(40_000, 443, false);
        let v4_fragment = |payload: &[u8], proto: u8, flags_off: u16| {
            let mut f = v4_frame(&[], proto, payload);
            f[20..22].copy_from_slice(&flags_off.to_be_bytes());
            f
        };
        // Every fragment passes, first or not, also a first fragment to
        // another port (its datagram must complete here as in the kernel)
        // and a UDP one (counted against its source's queues); not a whole
        // datagram to another port, DF or not.
        assert!(bpf.filter(&v4_fragment(&seg[..8], TCP, 0x2000)));
        assert!(bpf.filter(&v4_fragment(&seg[8..], TCP, 1)));
        assert!(bpf.filter(&v4_fragment(&seg[8..], UDP, 1)));
        assert!(!bpf.filter(&v4_frame(&[], UDP, &udp_datagram(50_000, 53, &[0; 8]))));
        let ssh = linux_syn(40_000, 22, false);
        assert!(bpf.filter(&v4_fragment(&ssh[..8], TCP, 0x2000)));
        assert!(bpf.filter(&v4_fragment(&ssh[8..], TCP, 1)));
        assert!(!bpf.filter(&v4_fragment(&ssh, TCP, 0x4000)));
        assert!(!bpf.filter(&v4_fragment(&ssh, TCP, 0)));
        // IPv6 fragments, first or not, pass the extension-header term.
        assert!(bpf.filter(&v6_frame(&[fragment(1)], TCP, &ssh[..24])));
        assert!(bpf.filter(&v6_frame(&[fragment(3 << 3)], TCP, &seg[24..])));
    }

    /// The record an IP-layer test frame from port `port` left, if any.
    fn ext_record(f: &P0fFp, frame: &[u8], port: u16, cap_us: u64) -> Option<Record> {
        f.ingest_ethernet(frame, cap_us);
        let ip = if frame[12] == 0x86 {
            IpAddr::V6(EXT_SRC6)
        } else {
            IpAddr::V4(EXT_SRC4)
        };
        f.lookup_exact(ip, port)
    }

    const V6_REASON: &str = "Anomalous TCP SYN at the IP layer: IPv6 extension headers ahead of TCP, which no default OS stack or browser adds to a SYN";
    const V4_REASON: &str = "Anomalous TCP SYN at the IP layer: IPv4 header options, which no default OS stack or browser adds to a SYN";

    #[test]
    fn ipv6_extension_headers_the_kernel_answers_are_an_anomaly() {
        let f = fp(60);
        let syn = |port| linux_syn(port, 443, false);
        for (port, exts, bits, reason) in [
            (40_001, vec![padn(60)], V6_DEST, Some(V6_REASON)),
            (40_002, vec![padn(0)], V6_HBH, Some(V6_REASON)),
            (40_003, vec![routing(0, 0)], V6_ROUTING, Some(V6_REASON)),
            (
                40_004,
                vec![padn(0), padn(60)],
                V6_HBH | V6_DEST,
                Some(V6_REASON),
            ),
            // Linux drops these: SRH with seg6_enabled=0, AH without an SA,
            // a routing header with segments left.
            (40_005, vec![routing(4, 0)], V6_DROPPED, None),
            (40_006, vec![auth()], V6_DROPPED, None),
            (40_007, vec![padn(60), auth()], V6_DEST | V6_DROPPED, None),
            (40_008, vec![routing(0, 1)], V6_DROPPED, None),
            (40_009, vec![], 0, None),
            // Options it refuses: an unknown one whose action says discard,
            // PadN past 7 bytes (ip6_parse_tlv).
            (
                40_014,
                vec![(0, vec![0, 0, 0x7f, 4, 0, 0, 0, 0])],
                V6_DROPPED,
                None,
            ),
            (
                40_015,
                vec![(60, vec![0, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])],
                V6_DROPPED,
                None,
            ),
        ] {
            let rec = ext_record(&f, &v6_frame(&exts, TCP, &syn(port)), port, 1_000_000)
                .unwrap_or_else(|| panic!("{port}: no record"));
            assert_eq!(rec.label, Label::UnixOk, "{port}");
            assert_eq!(rec.sig.ip_ext.v6_ext, bits, "{port}");
            assert_eq!(ip_layer_anomaly(&rec.sig.ip_ext), reason, "{port}");
        }
    }

    #[test]
    fn atomic_fragments_are_recorded_and_real_fragments_are_not_read() {
        let f = fp(60);
        let syn = |port| linux_syn(port, 443, false);
        // Offset 0 and M clear, also with the reserved bits set.
        for (port, raw) in [(40_010, 0x0000), (40_011, 0x0006)] {
            let rec = ext_record(
                &f,
                &v6_frame(&[fragment(raw)], TCP, &syn(port)),
                port,
                1_000_000,
            )
            .unwrap_or_else(|| panic!("{raw:#06x}: no record"));
            assert_eq!(rec.sig.ip_ext.v6_ext, V6_ATOMIC_FRAG);
            assert_eq!(ip_layer_anomaly(&rec.sig.ip_ext), None);
        }
        // A non-first fragment (offset 32, last) whose data looks like a SYN.
        // A first fragment (M set).
        let last = f.lookup_ip_last(IpAddr::V6(EXT_SRC6)).unwrap();
        for (port, raw) in [(40_012, 4 << 3), (40_013, 1)] {
            let frame = v6_frame(&[fragment(raw)], TCP, &syn(port));
            assert!(
                ext_record(&f, &frame, port, 2_000_000).is_none(),
                "{raw:#06x}"
            );
        }
        assert_eq!(
            f.lookup_ip_last(IpAddr::V6(EXT_SRC6)).unwrap().syn_us,
            last.syn_us
        );
    }

    #[test]
    fn ipv4_options_the_kernel_answers_are_an_anomaly() {
        let f = fp(60);
        let syn = |port| linux_syn(port, 443, false);
        let lsrr = vec![131, 7, 4, 10, 99, 0, 1, 0];
        let dropped = V4_OPTIONS | V4_DROPPED;
        for (port, options, bits, reason) in [
            (40_020, vec![148, 4, 0, 0], V4_OPTIONS, Some(V4_REASON)), // Router Alert
            (40_021, vec![1, 1, 1, 1], V4_OPTIONS, Some(V4_REASON)),
            (40_022, lsrr, dropped, None),
            (40_023, vec![148, 8, 0, 0], dropped, None), // TLV past the end
            (40_025, vec![7, 7, 0, 0, 0, 0, 0, 1], dropped, None), // Record Route, pointer 0
            (40_026, vec![68, 8, 9, 0xf0, 0, 0, 0, 0], dropped, None), // full Timestamp, overflow 15
            (40_024, vec![], 0, None),
        ] {
            let rec = ext_record(&f, &v4_frame(&options, TCP, &syn(port)), port, 1_000_000)
                .unwrap_or_else(|| panic!("{options:?}: no record"));
            assert_eq!(rec.label, Label::UnixOk, "{options:?}");
            assert_eq!(rec.sig.ip_ext.v4_opts, bits, "{options:?}");
            assert_eq!(ip_layer_anomaly(&rec.sig.ip_ext), reason, "{options:?}");
        }
    }

    #[test]
    fn the_widened_filter_admits_nothing_userspace_reads_off_its_ports() {
        let f = fp(60);
        let ip = IpAddr::V6(EXT_SRC6);
        ext_record(
            &f,
            &v6_frame(&[], TCP, &linux_syn(40_030, 443, false)),
            40_030,
            1_000_000,
        )
        .expect("plain SYN");
        let dest = || vec![padn(60)];
        let ssh = v6_frame(&dest(), TCP, &linux_syn(40_031, 22, false));
        assert!(ext_record(&f, &ssh, 40_031, 2_000_000).is_none());
        assert_eq!(f.lookup_ip_last(ip).unwrap().syn_us, 1_000_000);

        // QUIC behind a Destination Options header: read on 443, not on 53.
        let initial = &chrome155_initials()[0];
        f.ingest_ethernet(
            &v6_frame(&dest(), UDP, &udp_datagram(50_000, 53, initial)),
            1,
        );
        assert!(f.map_quic_crypto.is_empty());
        f.ingest_ethernet(
            &v6_frame(&dest(), UDP, &udp_datagram(50_000, 443, initial)),
            1,
        );
        assert_eq!(f.map_quic_crypto.len(), 1);

        // A SYN-ACK to 443 neither records nor answers a SYN.
        let syn_ack = v6_frame(&[], TCP, &linux_syn(40_030, 443, true));
        f.ingest_ethernet(&syn_ack, 1_020_000);
        let rec = f.lookup_exact(ip, 40_030).unwrap();
        assert_eq!((rec.syn_us, rec.rtt_us), (1_000_000, 0));
        assert!(
            ext_record(
                &f,
                &v6_frame(&[], TCP, &linux_syn(40_032, 443, true)),
                40_032,
                1
            )
            .is_none()
        );
    }

    #[test]
    fn extra_ip_headers_stand_only_if_every_copy_of_the_syn_carried_them() {
        let anomaly = |first: bool, second: bool, gap_us: u64| {
            let f = fp(60);
            let port = 40_040;
            let syn = |dest: bool| {
                let exts = if dest { vec![padn(60)] } else { vec![] };
                v6_frame(&exts, TCP, &linux_syn(port, 443, false))
            };
            ext_record(&f, &syn(first), port, 1_000_000);
            let rec = ext_record(&f, &syn(second), port, 1_000_000 + gap_us).unwrap();
            ip_layer_anomaly(&rec.sig.ip_ext).is_some()
        };
        assert!(!anomaly(true, false, 1_000));
        assert!(!anomaly(false, true, 1_000));
        assert!(anomaly(true, true, 1_000));
        // Eleven seconds on, the second SYN is a new connection.
        assert!(anomaly(false, true, 11_000_000));
    }

    #[test]
    fn rtt_from_handshake_ack() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let port = 51000;

        // SYN at t0, ACK 18.5 ms later -> 18500 us.
        f.upsert(
            ip,
            port,
            Label::UnixOk,
            now_epoch_secs(),
            1_000_000_000,
            1460,
            1_000,
            SynSig::default(),
        );
        f.record_ack(ip, port, 1_001, 1_000_018_500, 0);

        assert_eq!(f.lookup_rtt_us(ip, port), Some(18_500));
        // Mirrored into the per-IP fallback too.
        assert_eq!(f.lookup_ip_last(ip).unwrap().rtt_us, 18_500);
    }

    #[test]
    fn exact_rtt_rejects_expired_and_neighbour_captures() {
        let f = fp(90);
        let ip = "192.0.2.7".parse().unwrap();
        f.upsert(
            ip,
            12000,
            Label::UnixOk,
            now_epoch_secs(),
            1_000_000,
            1460,
            1_000,
            SynSig::default(),
        );
        f.record_ack(ip, 12000, 1_001, 1_140_000, 0);
        assert_eq!(f.lookup_exact_rtt_us(ip, 12000), Some(140_000));
        assert_eq!(f.lookup_exact_rtt_us(ip, 12001), None);
        assert_eq!(f.lookup_rtt_us(ip, 12001), Some(140_000));
        f.map_ip_port
            .get_mut(&IpPort { ip, port: 12000 })
            .unwrap()
            .ts = now_epoch_secs().saturating_sub(91);
        assert_eq!(f.lookup_exact_rtt_us(ip, 12000), None);
    }

    #[test]
    fn rtt_only_first_ack_counts() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let port = 40000;

        f.upsert(
            ip,
            port,
            Label::WindowsNorm,
            now_epoch_secs(),
            2_000_000_000,
            1460,
            1_000,
            SynSig::default(),
        );
        f.record_ack(ip, port, 1_001, 2_000_005_000, 0); // handshake ACK -> 5 ms
        f.record_ack(ip, port, 1_001, 2_000_900_000, 0); // later data ACK -> ignored

        assert_eq!(f.lookup_rtt_us(ip, port), Some(5_000));
    }

    #[test]
    fn rtt_rejects_bogus_samples() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5));
        let port = 33333;

        // ACK before SYN (clock skew) and an absurdly large gap are both dropped.
        f.upsert(
            ip,
            port,
            Label::UnixOk,
            now_epoch_secs(),
            5_000_000_000,
            1460,
            1_000,
            SynSig::default(),
        );
        f.record_ack(ip, port, 1_001, 4_999_000_000, 0); // earlier than SYN
        assert_eq!(f.lookup_rtt_us(ip, port), None);

        f.record_ack(ip, port, 1_001, 5_000_000_000 + 31_000_000, 0); // > 30 s
        assert_eq!(f.lookup_rtt_us(ip, port), None);
    }

    // curl TLS1.2 ClientHello (229B), JA4 =
    // t12d2708h2_a2460661a67a_eed5f1524d5c.
    const CH_TLS12: &str = "16030100e0010000dc0303460d97f18eb5ca8a893189dc7b3b37c5167a5690bc7b82ffde843202cde22809000036c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f0100007dff0100010000000014001200000f626f742e70776e2d616c6c2e636f6d000b000403000102000a000c000a001d0017001e001800190010000e000c02683208687474702f312e310016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602";

    #[test]
    fn clock_freq_from_handshake() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
        let port = 45000;
        let mut sig = SynSig::default();
        sig.ts = true;
        sig.tsval = 1000;
        // SYN at t0 (TSval 1000); handshake ACK +100 ms with TSval 1100 → 1000 Hz.
        f.upsert(
            ip,
            port,
            Label::UnixOk,
            now_epoch_secs(),
            1_000_000_000,
            1460,
            1_000,
            sig,
        );
        f.record_ack(ip, port, 1_001, 1_000_100_000, 1100);
        assert_eq!(f.lookup_ts_freq(ip, port), Some(1000));
    }

    #[test]
    fn karn_void_drops_a_measured_rtt_and_any_later_ack() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30));
        let port = 46000;
        let sig = SynSig {
            ts: true,
            tsval: 1000,
            ..Default::default()
        };
        // SYN, then the ACK one retransmission timeout later (SYN-ACK resent).
        let syn = now_epoch_us() - 1_200_000;
        f.upsert(
            ip,
            port,
            Label::UnixOk,
            now_epoch_secs(),
            syn,
            1460,
            1_000,
            sig,
        );
        f.record_ack(ip, port, 1_001, syn + 1_140_000, 2140);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), Some(1_140_000));
        assert_eq!(f.lookup_ts_freq(ip, port), Some(1000));

        f.void_rtt(ip, port);
        let exact = f.lookup_exact(ip, port).unwrap();
        assert_eq!((exact.rtt_us, exact.ts_freq_hz), (0, 0));
        let last = f.lookup_ip_last(ip).unwrap();
        assert_eq!((last.rtt_us, last.ts_freq_hz), (0, 0));
        assert!(!f.rtt_is_exact(ip, port));
        assert_eq!(f.lookup_exact_rtt_us(ip, port), None);
        assert_eq!(f.lookup_rtt_us(ip, port), None);
        // The SYN fingerprint itself stays exact.
        assert!(f.has_exact(ip, port));
        // A later pure ACK (acknowledging server data) does not re-measure.
        f.record_ack(ip, port, 1_001, syn + 1_300_000, 2300);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), None);
        assert_eq!(f.lookup_ip_last(ip).unwrap().rtt_us, 0);
    }

    #[test]
    fn karn_void_before_the_ack_is_read_skips_it_and_port_reuse_measures() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 31));
        let port = 46001;
        let syn_at = |port: u16, syn_us: u64, isn: u32| {
            let sig = SynSig::default();
            f.upsert(
                ip,
                port,
                Label::UnixOk,
                now_epoch_secs(),
                syn_us,
                1460,
                isn,
                sig,
            )
        };
        let syn = now_epoch_us() - 1_200_000;
        syn_at(port, syn, 1_000);
        // The acceptor runs before the sniffer has read the handshake ACK.
        f.void_rtt(ip, port);
        f.record_ack(ip, port, 1_001, syn + 1_140_000, 0);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), None);
        assert_eq!(f.lookup_ip_last(ip).unwrap().rtt_us, 0);

        // A mark that lands before the SYN is even read still covers it.
        let late = 46002;
        f.void_rtt(ip, late);
        syn_at(late, syn, 1_000);
        f.record_ack(ip, late, 1_001, syn + 1_140_000, 0);
        assert_eq!(f.lookup_exact_rtt_us(ip, late), None);

        // The same port reused by a new connection (a new ISN) after the mark.
        let reused = now_epoch_us() + 1_000;
        syn_at(port, reused, 9_000);
        f.record_ack(ip, port, 9_001, reused + 140_000, 0);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), Some(140_000));
        assert_eq!(f.lookup_ip_last(ip).unwrap().rtt_us, 140_000);
        // A mark for a connection the sniffer never saw changes nothing else.
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 32));
        f.void_rtt(other, port);
        assert!(f.lookup_exact(other, port).is_none());
    }

    // ---- Several SYNs of one (ip, port) ----

    /// A SYN of `port` from 203.0.113.34 with this label and ISN, `at_us`.
    fn syn_with(f: &P0fFp, port: u16, label: Label, isn: u32, at_us: u64, fragmented: bool) {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 34));
        let sig = SynSig {
            fragmented,
            ..Default::default()
        };
        f.upsert(ip, port, label, now_epoch_secs(), at_us, 1460, isn, sig);
    }

    #[test]
    fn a_syn_after_its_handshake_ack_leaves_the_record() {
        // Linux challenge-ACKs a SYN on an established connection, whether it
        // repeats the connection's ISN or not.
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 34));
        let port = 46_100;
        syn_with(&f, port, Label::UnixOk, 1_000, 1_000_000, false);
        f.record_ack(ip, port, 1_001, 1_020_000, 0);
        syn_with(&f, port, Label::WindowsNorm, 1_000, 1_200_000, false);
        syn_with(&f, port, Label::WindowsNorm, 7_000, 1_300_000, false);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!(
            (rec.label, rec.isn, rec.rtt_us),
            (Label::UnixOk, 1_000, 20_000)
        );
        assert_eq!(f.lookup_ip_last(ip).unwrap().label, Label::UnixOk);
        // A copy in fragments still marks the port.
        syn_with(&f, port, Label::WindowsNorm, 1_000, 1_400_000, true);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!((rec.label, rec.sig.fragmented), (Label::UnixOk, true));
    }

    #[test]
    fn port_reuse_takes_the_record_when_its_ack_arrives() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 34));
        let port = 46_101;
        syn_with(&f, port, Label::UnixOk, 1_000, 1_000_000, false);
        f.record_ack(ip, port, 1_001, 1_020_000, 0);
        // The next connection from this port, with a new ISN.
        syn_with(&f, port, Label::WindowsNorm, 5_000, 2_000_000, false);
        assert_eq!(f.lookup_exact(ip, port).unwrap().label, Label::UnixOk);
        f.record_ack(ip, port, 5_001, 2_030_000, 0);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!((rec.label, rec.rtt_us), (Label::WindowsNorm, 30_000));
        let last = f.lookup_ip_last(ip).unwrap();
        assert_eq!((last.label, last.rtt_us), (Label::WindowsNorm, 30_000));
        assert!(f.map_syn_pending.is_empty());
        let health = f.capture_health();
        assert_eq!((health.syns_other_isn, health.syns_picked_by_ack), (1, 1));
    }

    #[test]
    fn a_syn_kept_beside_an_expired_record_still_takes_its_place() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 34));
        let port = 46_108;
        syn_with(&f, port, Label::UnixOk, 1_000, 1_000_000, false);
        syn_with(&f, port, Label::WindowsNorm, 5_000, 2_000_000, false);
        let key = IpPort { ip, port };
        f.map_ip_port.get_mut(&key).unwrap().ts = now_epoch_secs() - 91;
        f.cleanup();
        assert!(f.lookup_exact(ip, port).is_none());
        f.record_ack(ip, port, 5_001, 2_030_000, 0);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!((rec.label, rec.rtt_us), (Label::WindowsNorm, 30_000));
    }

    #[test]
    fn an_ack_that_names_no_syn_is_not_read() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 34));
        let port = 46_102;
        syn_with(&f, port, Label::UnixOk, 1_000, 1_000_000, false);
        syn_with(&f, port, Label::WindowsNorm, 7_000, 1_001_000, false);
        // Another connection's ACK (a SYN the capture missed).
        f.record_ack(ip, port, 9_001, 1_020_000, 0);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!((rec.isn, rec.acked, rec.rtt_us), (1_000, false, 0));
        f.record_ack(ip, port, 1_001, 1_040_000, 0);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), Some(40_000));
    }

    #[test]
    fn the_syns_kept_beside_a_record_are_bounded() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 34));
        let port = 46_103;
        // A decoy first, the real SYN, then as many decoys as fit beside it.
        syn_with(&f, port, Label::WindowsNorm, 7_000, 1_000_000, false);
        syn_with(&f, port, Label::UnixOk, 1_000, 1_001_000, false);
        for n in 1..MAX_PENDING_SYNS as u32 {
            syn_with(
                &f,
                port,
                Label::WindowsNorm,
                7_000 + n,
                1_001_000 + u64::from(n),
                false,
            );
        }
        let key = IpPort { ip, port };
        assert_eq!(f.map_syn_pending.get(&key).unwrap().len(), MAX_PENDING_SYNS);
        f.record_ack(ip, port, 1_001, 1_041_000, 0);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!((rec.label, rec.rtt_us), (Label::UnixOk, 40_000));
        assert!(f.map_syn_pending.is_empty());
        // One more pushes out the oldest kept.
        let port = 46_104;
        let key = IpPort { ip, port };
        syn_with(&f, port, Label::WindowsNorm, 7_000, 1_000_000, false);
        for n in 1..=MAX_PENDING_SYNS as u32 + 1 {
            syn_with(
                &f,
                port,
                Label::WindowsNorm,
                7_000 + n,
                1_000_000 + u64::from(n),
                false,
            );
        }
        let kept = f.map_syn_pending.get(&key).unwrap();
        assert_eq!(kept.len(), MAX_PENDING_SYNS);
        assert_eq!(kept[0].isn, 7_002);
    }

    #[test]
    fn a_fragmented_decoy_marks_the_connection_it_did_not_open() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 34));
        let port = 46_105;
        syn_with(&f, port, Label::UnixOk, 1_000, 1_000_000, false);
        syn_with(&f, port, Label::WindowsNorm, 7_000, 1_001_000, true);
        f.record_ack(ip, port, 1_001, 1_020_000, 0);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!((rec.label, rec.sig.fragmented), (Label::UnixOk, true));
        assert!(!f.lookup_ip_last(ip).unwrap().sig.fragmented);
        // A fragmented SYN the ACK picks keeps its mark, and a whole decoy
        // beside it does not clear it.
        let port = 46_106;
        syn_with(&f, port, Label::WindowsNorm, 7_000, 1_000_000, false);
        syn_with(&f, port, Label::UnixOk, 1_000, 1_001_000, true);
        syn_with(&f, port, Label::WindowsNorm, 7_001, 1_002_000, false);
        f.record_ack(ip, port, 1_001, 1_021_000, 0);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!(
            (rec.label, rec.sig.fragmented, rec.rtt_us),
            (Label::UnixOk, true, 20_000)
        );
    }

    #[test]
    fn cleanup_drops_expired_syns_kept_beside_a_record() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 34));
        syn_with(&f, 46_107, Label::UnixOk, 1_000, 1_000_000, false);
        syn_with(&f, 46_107, Label::WindowsNorm, 7_000, 1_001_000, false);
        syn_with(&f, 46_107, Label::WindowsNorm, 7_001, 1_002_000, false);
        let key = IpPort { ip, port: 46_107 };
        f.map_syn_pending.get_mut(&key).unwrap()[0].ts = now_epoch_secs() - 91;
        f.cleanup();
        assert_eq!(f.map_syn_pending.get(&key).unwrap().len(), 1);
        f.map_syn_pending.get_mut(&key).unwrap()[0].ts = now_epoch_secs() - 91;
        f.cleanup();
        assert!(f.map_syn_pending.is_empty());
    }

    #[test]
    fn a_first_data_segment_names_its_syn_when_no_pure_ack_was_read() {
        // Port reuse: a Windows SYN beside a neighbour's acknowledged Linux
        // record. Its pure ACK is lost (on the path or by the capture), so its
        // ClientHello, ACK set and seq ISN+1, completes the handshake.
        use etherparse::{PacketBuilder, PacketBuilderStep, TcpHeader};
        let f = fp(90);
        let (ip, port) = (IpAddr::V4(CLIENT), 50_122);
        let syn = |label, isn, at_us| {
            let sig = SynSig::default();
            f.upsert(ip, port, label, now_epoch_secs(), at_us, 1460, isn, sig)
        };
        syn(Label::UnixOk, 1_000, 1_000_000);
        f.record_ack(ip, port, 1_001, 1_020_000, 0);
        syn(Label::WindowsNorm, 7_000, 2_000_000);
        let ch = hex::decode(CH_TLS12).unwrap();
        // A segment without ACK, or a reset, completes no handshake.
        let odd = |flags: fn(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>| {
            let b = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
                .ipv4(CLIENT.octets(), [198, 51, 100, 1], 52)
                .tcp(port, 443, 7_001, 64_240);
            let b = flags(b);
            let mut out = Vec::with_capacity(b.size(ch.len()));
            b.write(&mut out, &ch).unwrap();
            out
        };
        f.ingest_ethernet(&odd(|b| b.psh()), 2_080_000);
        f.ingest_ethernet(&odd(|b| b.ack(2_000).rst()), 2_085_000);
        assert_eq!(f.lookup_exact(ip, port).unwrap().label, Label::UnixOk);
        f.ingest_ethernet(&tcp_data_frame(port, 7_001, &ch), 2_090_000);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!(
            (rec.label, rec.isn, rec.acked, rec.rtt_us),
            (Label::WindowsNorm, 7_000, true, 0)
        );
        assert_eq!(f.lookup_ip_last(ip).unwrap().label, Label::WindowsNorm);
        assert_eq!(f.capture_health().syns_picked_by_ack, 1);
        // Its gap from the SYN includes the client's own time, so a pure ACK
        // read after it measures nothing; a SYN repeating its ISN opens
        // nothing.
        f.record_ack(ip, port, 7_001, 2_095_000, 0);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), None);
        syn(Label::UnixOk, 7_000, 2_200_000);
        assert_eq!(f.lookup_exact(ip, port).unwrap().label, Label::WindowsNorm);
    }

    #[test]
    fn a_first_data_segment_confirms_its_own_syn() {
        // The pure ACK lost again, with a decoy kept beside the real SYN:
        // the ClientHello names the real one, and the decoy goes, so its
        // forged ACK names nothing kept.
        let f = fp(90);
        let (ip, port) = (IpAddr::V4(CLIENT), 50_123);
        f.ingest_ethernet(&ipv4_syn_frame(CLIENT, port, 64_240, &[]), 1_000_000);
        let real = f.lookup_exact(ip, port).unwrap();
        let sig = SynSig::default();
        f.upsert(
            ip,
            port,
            Label::WindowsNorm,
            now_epoch_secs(),
            1_001_000,
            1460,
            7_000,
            sig,
        );
        let ch = hex::decode(CH_TLS12).unwrap();
        f.ingest_ethernet(&tcp_data_frame(port, 1_001, &ch), 1_090_000);
        assert!(f.map_syn_pending.is_empty());
        f.record_ack(ip, port, 7_001, 1_100_000, 0);
        let rec = f.lookup_exact(ip, port).unwrap();
        assert_eq!(
            (rec.label, rec.isn, rec.acked, rec.rtt_us),
            (real.label, 1_000, true, 0)
        );
        assert_eq!(f.capture_health().syns_picked_by_ack, 0);
    }

    #[test]
    fn a_forged_handshake_does_not_replace_the_accepted_connection() {
        let f = fp(90);
        let (ip, port) = (IpAddr::V4(CLIENT), 50_131);
        let syn = |label, isn, at_us| {
            let sig = SynSig::default();
            f.upsert(ip, port, label, now_epoch_secs(), at_us, 1460, isn, sig)
        };
        let label = || f.lookup_exact(ip, port).unwrap().label;
        syn(Label::UnixOk, 1_000, 1_000_000);
        f.record_ack(ip, port, 1_001, 1_020_000, 0);
        f.new_tcp_connection(ip, port, Some(1_000));
        // A SYN and its ACK, or its first data, that the kernel never accepted.
        syn(Label::WindowsNorm, 7_000, 2_000_000);
        f.record_ack(ip, port, 7_001, 2_010_000, 0);
        f.record_data(ip, port, 7_001);
        assert_eq!(label(), Label::UnixOk);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), Some(20_000));
        // The port used again: the ACK read before the listener's accept counts.
        syn(Label::WindowsNorm, 9_000, 3_000_000);
        f.record_ack(ip, port, 9_001, 3_030_000, 0);
        syn(Label::WindowsNorm, 9_000, 3_000_000);
        assert_eq!(label(), Label::UnixOk);
        f.new_tcp_connection(ip, port, Some(9_000));
        assert_eq!(label(), Label::WindowsNorm);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), Some(30_000));
        // Accepted before the capture read its ACK, beside a decoy.
        syn(Label::UnixOk, 11_000, 4_000_000);
        f.new_tcp_connection(ip, port, Some(11_000));
        f.record_ack(ip, port, 11_001, 4_040_000, 0);
        assert_eq!(label(), Label::UnixOk);
        assert_eq!(f.lookup_exact_rtt_us(ip, port), Some(40_000));
        // Under SYN cookies the kernel names no SYN: the first data does.
        syn(Label::WindowsNorm, 13_000, 5_000_000);
        f.record_ack(ip, port, 13_001, 5_050_000, 0);
        f.new_tcp_connection(ip, port, None);
        f.record_data(ip, port, 13_001);
        assert_eq!(label(), Label::WindowsNorm);
        // On a port not used before, the ACK did, and that SYN keeps the place.
        let port = 50_136;
        let syn = |label, isn, at_us| {
            let sig = SynSig::default();
            f.upsert(ip, port, label, now_epoch_secs(), at_us, 1460, isn, sig)
        };
        syn(Label::WindowsNorm, 1_000, 6_000_000);
        f.record_ack(ip, port, 1_001, 6_050_000, 0);
        f.new_tcp_connection(ip, port, None);
        syn(Label::UnixOk, 15_000, 7_000_000);
        f.record_ack(ip, port, 15_001, 7_050_000, 0);
        assert_eq!(f.lookup_exact(ip, port).unwrap().label, Label::WindowsNorm);
    }

    #[test]
    fn a_syn_flood_stops_at_the_cap_and_accepted_connections_outlast_it() {
        let f = fp(90);
        let visitor = IpAddr::V4(CLIENT);
        let syn = |ip, port, at| {
            f.upsert(
                ip,
                port,
                Label::UnixOk,
                at,
                1,
                1460,
                1_000,
                SynSig::default(),
            )
        };
        let now = now_epoch_secs();
        syn(visitor, 50_132, now - 20);
        f.new_tcp_connection(visitor, 50_132, Some(1_000));
        // A copy of the SYN, read after the listener accepted.
        syn(visitor, 50_132, now - 20);
        for n in 0..CROWDED_KEYS as u32 {
            syn(IpAddr::V4(Ipv4Addr::from(n)), 1, now - 20);
        }
        syn(visitor, 50_133, now);
        f.cleanup();
        assert_eq!((f.map_ip_port.len(), f.map_ip_last.len()), (2, 1));
        assert!(f.lookup_exact(visitor, 50_132).is_some());
        f.room[TCP_TABLES].store(1, Ordering::Relaxed);
        syn(visitor, 50_134, now);
        syn(visitor, 50_135, now);
        assert_eq!(f.map_ip_port.len(), 3);
        f.cleanup();
        syn(visitor, 50_135, now);
        assert_eq!(f.map_ip_port.len(), 4);
    }

    #[test]
    fn cleanup_prunes_old_karn_marks() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 33));
        f.void_rtt(ip, 46003);
        f.karn_void
            .insert(IpPort { ip, port: 46004 }, now_epoch_us() - 91_000_000);
        f.cleanup();
        assert!(f.karn_void.contains_key(&IpPort { ip, port: 46003 }));
        assert!(!f.karn_void.contains_key(&IpPort { ip, port: 46004 }));
    }

    #[test]
    fn clock_freq_skipped_for_tiny_rtt() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21));
        let port = 45001;
        let mut sig = SynSig::default();
        sig.ts = true;
        sig.tsval = 1000;
        // 2 ms RTT is too coarse to estimate frequency → none.
        f.upsert(
            ip,
            port,
            Label::UnixOk,
            now_epoch_secs(),
            2_000_000_000,
            1460,
            1_000,
            sig,
        );
        f.record_ack(ip, port, 1_001, 2_000_002_000, 1002);
        assert_eq!(f.lookup_ts_freq(ip, port), None);
    }

    #[test]
    fn ipv6_clients_are_fingerprinted() {
        let f = fp(90);
        let ip = IpAddr::V6("2001:db8::1234".parse().unwrap());
        let port = 44100;
        // SYN fingerprint keyed by the IPv6 address.
        f.upsert(
            ip,
            port,
            Label::UnixOk,
            now_epoch_secs(),
            1_000_000,
            1460,
            1_000,
            SynSig::default(),
        );
        assert_eq!(f.lookup_label(ip, port), Some("UNIX_OK"));
        // JA4 for an IPv6 client.
        let ch = hex::decode(CH_TLS12).unwrap();
        tcp_hello(&f, ip, port, &ch);
        assert_eq!(
            f.lookup_ja4(ip, port, false).unwrap().ja4,
            "t12d2708h2_a2460661a67a_eed5f1524d5c"
        );
    }

    /// A one-record ClientHello as the TLS listener reads it, from a peer that
    /// is not this host.
    fn tcp_hello(f: &P0fFp, ip: IpAddr, port: u16, record: &[u8]) {
        let ch = crate::tls_fp::parse_client_hello(record).unwrap();
        f.record_tcp_hello(ip, port, ch, 1, 0, true);
    }

    #[test]
    fn ja4_single_segment() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
        let ch = hex::decode(CH_TLS12).unwrap();
        tcp_hello(&f, ip, 44001, &ch);
        assert_eq!(
            f.lookup_ja4(ip, 44001, false).unwrap().ja4,
            "t12d2708h2_a2460661a67a_eed5f1524d5c"
        );
    }

    #[test]
    fn tcp_payload_frames_record_no_ja4() {
        // A DPI bypass's decoys: a hello at the connection's next sequence
        // number with a broken checksum, and one far out of window. The
        // kernel drops both; the sniffer must not read them either.
        let f = fp(90);
        let (ip, port) = (IpAddr::V4(CLIENT), 50_120);
        f.ingest_ethernet(&ipv4_syn_frame(CLIENT, port, 64_240, &[]), 1_000_000);
        let syn = |f: &P0fFp| {
            f.lookup_exact(ip, port)
                .map(|r| (r.label.as_str(), r.mss, r.syn_us, r.rtt_us))
        };
        let before = syn(&f);
        assert!(before.is_some());
        let ch = hex::decode(CH_TLS12).unwrap();
        let mut bad_sum = tcp_data_frame(port, 1_001, &ch);
        // TCP checksum: Ethernet (14) + IPv4 (20) + 16.
        bad_sum[50] ^= 0xff;
        f.ingest_ethernet(&bad_sum, 1_020_000);
        f.ingest_ethernet(
            &tcp_data_frame(port, 1_001u32.wrapping_sub(10_000), &ch),
            1_020_100,
        );
        // Nor a GRO-merged hello frame, whole or cut by the snaplen.
        f.ingest_ethernet(&tcp_data_frame(port, 1_001, &chrome155_hello()), 1_020_200);
        f.ingest_ethernet(cut(&hello_burst(port), SNAPLEN), 1_020_300);
        assert!(f.lookup_ja4(ip, port, false).is_none());
        assert!(f.lookup_ja4(ip, port, true).is_none());
        assert_eq!(syn(&f), before);
        assert_eq!(f.capture_health().tls_hellos, 0);
    }

    #[test]
    fn scanner_label_for_crafted_syn() {
        // No MSS, no window scale, tiny window -> crafted SYN.
        let empty = OptBuf::new();
        assert_eq!(
            classify(
                64,
                64,
                1024,
                0,
                false,
                0,
                &empty,
                IpLayer::default(),
                false,
                false
            ),
            Label::BotScanner
        );
    }

    #[test]
    fn unfamiliar_but_well_formed_syn_is_neutral() {
        let mut opts = OptBuf::new();
        for kind in [MSS, SACKOK, NOP, WS] {
            opts.push(kind);
        }
        assert_eq!(
            classify(
                58,
                64,
                64_240,
                7,
                true,
                1460,
                &opts,
                IpLayer::default(),
                false,
                false
            ),
            Label::TcpValid
        );
    }

    #[test]
    fn missing_optional_mss_alone_is_not_a_scanner() {
        let mut opts = OptBuf::new();
        opts.push(SACKOK);
        opts.push(NOP);
        opts.push(WS);
        assert_eq!(
            classify(
                120,
                128,
                65_535,
                8,
                true,
                0,
                &opts,
                IpLayer::default(),
                false,
                false
            ),
            Label::TcpValid
        );
    }

    /// The IP-layer bits of an IPv4 SYN without ECN.
    fn v4(df: bool, id_zero: bool) -> IpLayer {
        IpLayer {
            df: Some(df),
            id_zero: Some(id_zero),
            ..IpLayer::default()
        }
    }

    /// An lwIP-style SYN: MSS as the only option, no window scaling, a 5840
    /// window, DF clear and a non-zero IP-ID.
    fn embedded_syn(win: u16, raw_ttl: u8, ip: IpLayer) -> Label {
        let mut opts = OptBuf::new();
        opts.push(MSS);
        classify(raw_ttl, 64, win, 0, false, 1460, &opts, ip, false, false)
    }

    #[test]
    fn one_scanner_tell_is_a_sparse_syn_not_a_scanner() {
        let lwip = v4(false, false);
        // Tiny window only: what an embedded stack sends.
        assert_eq!(embedded_syn(5840, 52, lwip), Label::SparseSyn);
        assert_eq!(embedded_syn(8192, 52, IpLayer::default()), Label::SparseSyn);
        // Forged low TTL only, on an otherwise ordinary-sized window.
        assert_eq!(embedded_syn(65_535, 20, lwip), Label::SparseSyn);
        // Neither tell: an MSS-only SYN with a large window stays neutral.
        assert_eq!(embedded_syn(65_535, 52, lwip), Label::TcpValid);
    }

    #[test]
    fn two_scanner_tells_stay_decisive() {
        // Tiny window + forged TTL.
        assert_eq!(embedded_syn(1024, 20, v4(true, false)), Label::BotScanner);
        // Tiny window + a fragmentable datagram numbered 0.
        assert_eq!(embedded_syn(1024, 52, v4(false, true)), Label::BotScanner);
        // ID 0 with DF set is ordinary (older Linux) and adds nothing.
        assert_eq!(embedded_syn(1024, 52, v4(true, true)), Label::SparseSyn);
    }

    /// An Ethernet/IPv4 SYN.
    fn ipv4_syn_frame(
        src: Ipv4Addr,
        port: u16,
        window: u16,
        options: &[etherparse::TcpOptionElement],
    ) -> Vec<u8> {
        use etherparse::PacketBuilder;
        let syn = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(src.octets(), [198, 51, 100, 1], 52)
            .tcp(port, 443, 1_000, window)
            .syn()
            .options(options)
            .unwrap();
        let mut out = Vec::with_capacity(syn.size(0));
        syn.write(&mut out, &[]).unwrap();
        out
    }

    /// An Ethernet/IPv6 SYN, hop limit 52.
    fn ipv6_syn_frame(
        src: Ipv6Addr,
        port: u16,
        window: u16,
        options: &[etherparse::TcpOptionElement],
    ) -> Vec<u8> {
        use etherparse::PacketBuilder;
        let dst: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
        let syn = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv6(src.octets(), dst.octets(), 52)
            .tcp(port, 443, 1_000, window)
            .syn()
            .options(options)
            .unwrap();
        let mut out = Vec::with_capacity(syn.size(0));
        syn.write(&mut out, &[]).unwrap();
        out
    }

    #[test]
    fn reduced_path_mtu_counts_the_ipv6_header() {
        use etherparse::TcpOptionElement::*;
        let linux = |mss| {
            [
                MaximumSegmentSize(mss),
                SelectiveAcknowledgementPermitted,
                Timestamp(3_000_000_000, 0),
                Noop,
                WindowScale(7),
            ]
        };
        let f = fp(60);
        // Native IPv6 at 1500 sends MSS 1440; 60 bytes of headers put MSS 1390
        // at MTU 1450, above the cutoff.
        let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        for (port, mss, label) in [
            (40_000, 1440, "UNIX_OK"),
            (40_001, 1400, "UNIX_OK"),
            (40_002, 1390, "UNIX_OK"),
            (40_003, 1380, "UNIX_VPN"),
        ] {
            f.ingest_ethernet(&ipv6_syn_frame(v6, port, 65_535, &linux(mss)), 1_000_000);
            assert_eq!(
                f.lookup_label(IpAddr::V6(v6), port),
                Some(label),
                "MSS {mss}"
            );
        }
        // IPv4 has its own cutoff, MSS 1400.
        let v4 = Ipv4Addr::new(203, 0, 113, 7);
        for (port, mss, label) in [(40_004, 1400, "UNIX_VPN"), (40_005, 1401, "UNIX_OK")] {
            f.ingest_ethernet(&ipv4_syn_frame(v4, port, 65_535, &linux(mss)), 1_000_000);
            assert_eq!(
                f.lookup_label(IpAddr::V4(v4), port),
                Some(label),
                "MSS {mss}"
            );
        }
    }

    #[test]
    fn syn_ip_header_fields_reach_the_classifier() {
        // An MSS-only, tiny-window SYN (one tell) with the given IPv4 ID and
        // flags byte (0x40 = DF).
        let label_for = |id: u16, flags: u8| {
            use etherparse::TcpOptionElement;
            let f = fp(60);
            let ip = Ipv4Addr::new(203, 0, 113, 9);
            let mut frame = ipv4_syn_frame(
                ip,
                40_000,
                1024,
                &[TcpOptionElement::MaximumSegmentSize(1460)],
            );
            frame[14 + 4..14 + 6].copy_from_slice(&id.to_be_bytes());
            frame[14 + 6] = flags;
            f.ingest_ethernet(&frame, 1_000_000);
            let rec = f.lookup_exact(IpAddr::V4(ip), 40_000).unwrap();
            assert_eq!(rec.sig.ip, Some(v4(flags & 0x40 != 0, id == 0)));
            rec.label.as_str()
        };
        assert_eq!(label_for(0, 0x00), "BOT_SCANNER"); // DF clear, ID 0
        assert_eq!(label_for(0, 0x40), "SPARSE_SYN"); // DF set
        assert_eq!(label_for(0xbeef, 0x00), "SPARSE_SYN"); // numbered
    }

    /// Chrome 155 SYNs from a Linux 6.12 host (its address rewritten to a
    /// documentation one, checksums redone): IPv4 window 64240 MSS 1460, IPv6
    /// window 64800 MSS 1440, both M,S,T,N,W shift 7. Re-capture only the
    /// host's own outbound SYN, never visitor traffic.
    #[test]
    fn current_linux_chrome_syns_are_unix() {
        for (hex, ip, port) in [
            (
                include_str!("../tests/fixtures/linux612_chrome155_syn_v4.hex"),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 13)),
                0xbb9e,
            ),
            (
                include_str!("../tests/fixtures/linux612_chrome155_syn_v6.hex"),
                IpAddr::V6("2001:db8:12:ea33::1".parse().unwrap()),
                0xbeec,
            ),
        ] {
            let f = fp(60);
            f.ingest_ethernet(&fixture(hex), 1_000_000);
            assert_eq!(f.lookup_label(ip, port), Some("UNIX_OK"), "{ip}");
        }
    }

    /// An Ethernet/IPv4 SYN from 203.0.113.10:40001 with these raw TCP
    /// options and DF set. `apple` adds what macOS sends beside them: ECE|CWR
    /// and IP ID 0 (PacketBuilder writes ID 0 either way).
    fn raw_syn_frame(raw_ttl: u8, window: u16, options: &[u8], apple: bool) -> Vec<u8> {
        use etherparse::PacketBuilder;
        let mut options = options.to_vec();
        options.resize(options.len().next_multiple_of(4), EOL);
        let tcp = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4([203, 0, 113, 10], [198, 51, 100, 1], raw_ttl)
            .tcp(40_001, 443, 1_000, window)
            .syn();
        let tcp = if apple { tcp.ece().cwr() } else { tcp };
        let syn = tcp.options_raw(&options).unwrap();
        let mut frame = Vec::with_capacity(syn.size(0));
        syn.write(&mut frame, &[]).unwrap();
        frame
    }

    /// The record one SYN frame leaves for its source.
    fn ingest_syn(f: &P0fFp, frame: &[u8]) -> Record {
        f.ingest_ethernet(frame, 1_000_000);
        let sliced = SlicedPacket::from_ethernet(frame).unwrap();
        let ip = match sliced.net {
            Some(NetSlice::Ipv4(ip4)) => IpAddr::V4(ip4.header().source_addr()),
            Some(NetSlice::Ipv6(ip6)) => IpAddr::V6(ip6.header().source_addr()),
            _ => unreachable!(),
        };
        let Some(TransportSlice::Tcp(tcp)) = sliced.transport else {
            unreachable!()
        };
        f.lookup_exact(ip, tcp.source_port()).unwrap()
    }

    /// The label of [`raw_syn_frame`].
    fn syn_label(raw_ttl: u8, window: u16, options: &[u8], apple: bool) -> &'static str {
        ingest_syn(&fp(60), &raw_syn_frame(raw_ttl, window, options, apple))
            .label
            .as_str()
    }

    const OPT_MSS_1460: [u8; 4] = [2, 4, 0x05, 0xb4];
    const OPT_TS: [u8; 10] = [8, 10, 0, 0, 0x30, 0x39, 0, 0, 0, 0];

    fn opts(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    /// Windows: MSS, NOP, WS, NOP, NOP, SACK-permitted.
    fn windows_opts(shift: u8) -> Vec<u8> {
        opts(&[&OPT_MSS_1460, &[1, 3, 3, shift, 1, 1, 4, 2]])
    }

    /// Linux: MSS, SACK-permitted, timestamps, NOP, WS.
    fn linux_opts(shift: u8) -> Vec<u8> {
        opts(&[&OPT_MSS_1460, &[4, 2], &OPT_TS, &[1, 3, 3, shift]])
    }

    /// macOS/iOS: MSS, NOP, WS, NOP, NOP, timestamps, SACK-permitted, EOL.
    fn darwin_opts(mss: [u8; 4], shift: u8) -> Vec<u8> {
        opts(&[&mss, &[1, 3, 3, shift, 1, 1], &OPT_TS, &[4, 2, 0]])
    }

    #[test]
    fn the_os_family_comes_from_the_option_layout() {
        // Windows 10/11, Windows 7, and the Windows layout at any TTL.
        assert_eq!(
            syn_label(116, 64_240, &windows_opts(8), false),
            "WINDOWS_OK"
        );
        assert_eq!(syn_label(116, 8_192, &windows_opts(2), false), "WINDOWS_OK");
        assert_eq!(syn_label(52, 64_240, &windows_opts(8), false), "WINDOWS_OK");
        // macOS: 65535, shift 6, ECE|CWR, ID 0; shift 10 with a full MSS is no
        // VPN.
        assert_eq!(
            syn_label(52, 65_535, &darwin_opts(OPT_MSS_1460, 6), true),
            "DARWIN_OK"
        );
        assert_eq!(
            syn_label(52, 65_535, &darwin_opts(OPT_MSS_1460, 10), true),
            "DARWIN_OK"
        );
        assert_eq!(
            syn_label(52, 65_535, &darwin_opts([2, 4, 0x05, 0x64], 6), true), // MSS 1380
            "DARWIN_VPN"
        );
        // Linux: a timestamp a middlebox overwrote with NOPs, a TTL a
        // tethering hack raised, a TCP Fast Open cookie request after WS.
        let ts_stripped = opts(&[&OPT_MSS_1460, &[4, 2], &[1; 10], &[1, 3, 3, 7]]);
        assert_eq!(syn_label(52, 64_240, &ts_stripped, false), "UNIX_OK");
        assert_eq!(syn_label(120, 64_240, &linux_opts(7), false), "UNIX_OK");
        let tfo = opts(&[&linux_opts(7), &[34, 2, 1, 1]]);
        assert_eq!(syn_label(52, 64_240, &tfo, false), "UNIX_OK");
        // Without SACK, and without timestamps.
        let no_sack = opts(&[&OPT_MSS_1460, &[1, 1], &OPT_TS, &[1, 3, 3, 7]]);
        assert_eq!(syn_label(52, 64_240, &no_sack, false), "UNIX_OK");
        let no_ts = opts(&[&OPT_MSS_1460, &[1, 1, 4, 2, 1, 3, 3, 7]]);
        assert_eq!(syn_label(52, 64_240, &no_ts, false), "UNIX_OK");
    }

    #[test]
    fn layouts_of_no_single_family_stay_unclassified() {
        // M,N,W,S,T: FreeBSD, or Windows with timestamps on.
        let mnwst = opts(&[&OPT_MSS_1460, &[1, 3, 3, 8, 4, 2], &OPT_TS]);
        assert_eq!(syn_label(116, 64_240, &mnwst, false), "TCP_VALID");
        // M,N,N,S: no window scaling.
        let mnns = opts(&[&OPT_MSS_1460, &[1, 1, 4, 2]]);
        assert_eq!(syn_label(52, 64_240, &mnns, false), "TCP_VALID");
        // A shift no OS sends.
        assert_eq!(syn_label(52, 64_240, &linux_opts(15), false), "TCP_VALID");
        // macOS with its timestamp stripped: 17 options, more than are kept.
        let darwin_no_ts = opts(&[&OPT_MSS_1460, &[1, 3, 3, 6, 1, 1], &[1; 10], &[4, 2, 0]]);
        assert_eq!(syn_label(52, 65_535, &darwin_no_ts, true), "TCP_VALID");
        // A known option after a family's layout is not padding.
        let linux_then_sack = opts(&[&linux_opts(7), &[4, 2]]);
        assert_eq!(syn_label(52, 64_240, &linux_then_sack, false), "TCP_VALID");
    }

    fn layout(kinds: &[u8]) -> OptBuf {
        let mut opt = OptBuf::new();
        for &kind in kinds {
            opt.push(kind);
        }
        opt
    }

    #[test]
    fn window_scale_shift_decides_neither_family_nor_tunnel() {
        let unix = layout(&[MSS, SACKOK, TS, NOP, WS]);
        let darwin = layout(&[MSS, NOP, WS, NOP, NOP, TS, SACKOK, EOL]);
        let windows = layout(&[MSS, NOP, WS, NOP, NOP, SACKOK]);
        let label = |opt: &OptBuf, ttl_c: u8, mss: u16, ws: u8| {
            classify(
                ttl_c - 8,
                ttl_c,
                65_535,
                ws,
                true,
                mss,
                opt,
                IpLayer::default(),
                false,
                false,
            )
        };
        // A roaming phone (MSS 1380, shift 9) is the same clamp as shift
        // 7, and no MSS value earns a typed label: the bands overlap.
        for (mss, ws) in [(1380, 7), (1380, 9), (1380, 10), (1360, 9)] {
            assert_eq!(label(&unix, 64, mss, ws), Label::UnixVpn, "{mss} {ws}");
        }
        assert_eq!(label(&unix, 64, 1460, 12), Label::UnixOk);
        assert_eq!(label(&darwin, 64, 1460, 10), Label::DarwinOk);
        assert_eq!(label(&darwin, 64, 1380, 6), Label::DarwinVpn);
        assert_eq!(label(&windows, 128, 1460, 2), Label::WindowsNorm);
    }

    #[test]
    fn window_scale_above_14_has_no_family() {
        let unix = layout(&[MSS, SACKOK, TS, NOP, WS]);
        assert_eq!(
            classify(
                56,
                64,
                65_535,
                15,
                true,
                1460,
                &unix,
                IpLayer::default(),
                false,
                false
            ),
            Label::TcpValid
        );
    }

    /// TCP Fast Open (kind 34, or 254 with the TFO experiment ID) is shown as
    /// 'O' and is no family's tell; SACK off keeps the OS check; M,N,W (SACK
    /// and timestamps off) looks like Windows with SACK off and names none.
    #[test]
    fn tfo_and_sack_off_keep_the_os_check() {
        const WINDOWS_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let os_check = |options: &[u8]| {
            let label = syn_label(52, 64_240, options, false);
            crate::web_service::verdict_inputs(label, Some(WINDOWS_UA)).2
        };
        let no_sack = opts(&[&OPT_MSS_1460, &[1, 1], &OPT_TS, &[1, 3, 3, 7]]);
        assert_eq!(os_check(&no_sack), "OS_MISMATCH");
        let tfo = opts(&[&linux_opts(7), &[34, 2, 1, 1]]);
        assert_eq!(os_check(&tfo), "OS_MISMATCH");
        let tfo_exp = opts(&[&linux_opts(7), &[254, 4, 0xf9, 0x89]]);
        assert_eq!(os_check(&tfo_exp), "OS_MISMATCH");
        let mnw = opts(&[&OPT_MSS_1460, &[1, 3, 3, 7]]);
        assert_eq!(os_check(&mnw), "TCP_VALID");

        let (order, ..) = parse_tcp_options_fast(&tfo);
        let sig = SynSig {
            opt_arr: order.arr,
            opt_len: order.len,
            ..SynSig::default()
        };
        assert_eq!(sig.as_string(), "0:0:-1:MSTNWONN:0");
    }

    #[test]
    fn labels_index_their_own_counters() {
        // No `_` arm: a new label does not compile here until it gets its
        // slot, and that slot must then hold it in `Label::ALL`.
        let slot = |label: Label| match label {
            Label::DarwinOk => 0,
            Label::DarwinVpn => 1,
            Label::WindowsNorm => 2,
            Label::WindowsVpn => 3,
            Label::UnixOk => 4,
            Label::UnixVpn => 5,
            Label::BotScanner => 6,
            Label::SparseSyn => 7,
            Label::TcpValid => 8,
            Label::Anomaly => 9,
        };
        for (i, label) in Label::ALL.iter().enumerate() {
            assert_eq!(*label as usize, i, "{}", label.as_str());
            assert_eq!(slot(*label), i, "{}", label.as_str());
        }
    }

    #[test]
    fn a_syn_ack_to_our_port_is_not_a_client_syn() {
        // Backscatter of a reflection flood spoofing this host: a third-party
        // server's ECN-setup SYN-ACK (ECE without CWR) to port 443.
        use etherparse::PacketBuilder;
        let reflector = Ipv4Addr::new(203, 0, 113, 12);
        let syn_ack = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(reflector.octets(), [198, 51, 100, 1], 52)
            .tcp(80, 443, 1_000, 65_535)
            .syn()
            .ack(2_000)
            .ece()
            .options(&[etherparse::TcpOptionElement::MaximumSegmentSize(1460)])
            .unwrap();
        let mut frame = Vec::with_capacity(syn_ack.size(0));
        syn_ack.write(&mut frame, &[]).unwrap();
        let f = fp(60);
        f.ingest_ethernet(&frame, 1_000_000);
        assert!(f.ip_layer_stats().is_empty());
        assert!(f.lookup_exact(IpAddr::V4(reflector), 80).is_none());
        assert_eq!(f.lookup_label(IpAddr::V4(reflector), 80), None);
    }

    #[test]
    fn a_syn_with_rst_fin_or_ack_leaves_the_connections_syn_alone() {
        // Segments of the connection's own address and port that carry SYN
        // but open nothing: the kernel drops them or reads a reset.
        use etherparse::{
            PacketBuilder, PacketBuilderStep, TcpHeader, TcpOptionElement::MaximumSegmentSize,
        };
        let f = fp(60);
        let (ip, port) = (IpAddr::V4(CLIENT), 50_130);
        f.ingest_ethernet(&ipv4_syn_frame(CLIENT, port, 64_240, &[]), 1_000_000);
        let syn = |f: &P0fFp| {
            f.lookup_exact(ip, port)
                .map(|r| (r.label.as_str(), r.mss, r.syn_us, r.sig.win))
        };
        let before = syn(&f);
        assert!(before.is_some());
        let stats = f.ip_layer_stats();
        let fake = |flags: fn(PacketBuilderStep<TcpHeader>) -> PacketBuilderStep<TcpHeader>| {
            let b = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
                .ipv4(CLIENT.octets(), [198, 51, 100, 1], 52)
                .tcp(port, 443, 1_001, 1_024)
                .syn()
                .options(&[MaximumSegmentSize(536)])
                .unwrap();
            let b = flags(b);
            let payload = [0x16, 0x03, 0x01, 0x00, 0x00];
            let mut out = Vec::with_capacity(b.size(payload.len()));
            b.write(&mut out, &payload).unwrap();
            out
        };
        f.ingest_ethernet(&fake(|b| b.rst()), 1_020_000);
        f.ingest_ethernet(&fake(|b| b.fin()), 1_020_050);
        f.ingest_ethernet(&fake(|b| b.ack(2_000).psh()), 1_020_100);
        assert_eq!(syn(&f), before);
        assert_eq!(f.ip_layer_stats(), stats);
    }

    #[test]
    fn apple_ecn_is_recorded_but_not_in_the_stack_string() {
        let f = fp(60);
        let darwin = darwin_opts(OPT_MSS_1460, 6);
        let ecn = ingest_syn(&f, &raw_syn_frame(52, 65_535, &darwin, true));
        assert_eq!(
            ecn.sig.ip,
            Some(IpLayer {
                df: Some(true),
                id_zero: Some(true),
                ip_ecn: 0,
                tcp_ecn: SynEcn::Classic,
            })
        );
        let plain = ingest_syn(&f, &raw_syn_frame(52, 65_535, &darwin, false));
        assert_eq!(plain.sig.ip.unwrap().tcp_ecn, SynEcn::Off);
        assert_eq!((ecn.label, plain.label), (Label::DarwinOk, Label::DarwinOk));
        assert_eq!(ecn.sig.as_string(), plain.sig.as_string());
    }

    #[test]
    fn chrome155_syns_carry_their_ip_layer() {
        let f = fp(60);
        let v4_syn = fixture(include_str!(
            "../tests/fixtures/linux612_chrome155_syn_v4.hex"
        ));
        assert_eq!(
            ingest_syn(&f, &v4_syn).sig.ip,
            Some(IpLayer {
                df: Some(true),
                id_zero: Some(false),
                ip_ecn: 0,
                tcp_ecn: SynEcn::Off,
            })
        );
        // IPv6 has neither DF nor an ID; ECT(1) in the traffic class.
        let mut v6_syn = fixture(include_str!(
            "../tests/fixtures/linux612_chrome155_syn_v6.hex"
        ));
        let v6 = ingest_syn(&f, &v6_syn).sig.ip.unwrap();
        assert_eq!((v6.df, v6.id_zero, v6.ip_ecn), (None, None, 0));
        v6_syn[14 + 1] = (v6_syn[14 + 1] & 0xcf) | 0x10;
        let ect1 = ingest_syn(&f, &v6_syn);
        assert_eq!(ect1.sig.ip.unwrap().ip_ecn, 1);
        assert_eq!(ect1.label, Label::UnixOk);
    }

    #[test]
    fn nat64_shaped_full_syn_is_no_crafted_tell() {
        // RFC 7915 translators and pf scrub (no-df) clear DF; behind pf an
        // Apple or older-Linux SYN keeps its ID 0. On a full-option SYN that
        // is no tell.
        let f = fp(60);
        let mut frame = raw_syn_frame(52, 64_240, &linux_opts(7), false);
        let with_df = ingest_syn(&f, &frame);
        frame[14 + 6] = 0;
        let translated = ingest_syn(&f, &frame);
        assert_eq!(translated.sig.ip, Some(v4(false, true)));
        assert_eq!(
            (with_df.label, translated.label),
            (Label::UnixOk, Label::UnixOk)
        );
    }

    #[test]
    fn ecn_setup_flags() {
        assert_eq!(SynEcn::from_flags(false, false, false), SynEcn::Off);
        assert_eq!(SynEcn::from_flags(false, true, true), SynEcn::Classic);
        assert_eq!(SynEcn::from_flags(true, true, true), SynEcn::Accurate);
        assert_eq!(SynEcn::from_flags(false, false, true), SynEcn::Other);
        assert_eq!(SynEcn::from_flags(false, true, false), SynEcn::Other);
        assert_eq!(SynEcn::from_flags(true, false, false), SynEcn::Other);
        let mut ae = raw_syn_frame(52, 64_240, &linux_opts(7), true);
        ae[14 + 20 + 12] |= 1; // AE, the old NS bit
        let f = fp(60);
        assert_eq!(
            ingest_syn(&f, &ae).sig.ip.unwrap().tcp_ecn,
            SynEcn::Accurate
        );
        assert_eq!(
            serde_json::to_value(SynEcn::Accurate).unwrap(),
            serde_json::json!("accurate")
        );
    }

    /// Linux 6.12 with `tcp_ecn=1`: the SYN asks for ECN, its retransmission
    /// does not (see tests/fixtures/README.md). The record keeps the last SYN.
    #[test]
    fn a_retransmitted_syn_without_ecn_replaces_the_first() {
        let frames: Vec<_> = include_str!("../tests/fixtures/linux612_ecn_syn_retransmit.hex")
            .lines()
            .map(fixture)
            .collect();
        let f = fp(60);
        let first = ingest_syn(&f, &frames[0]);
        assert_eq!(first.sig.ip.unwrap().tcp_ecn, SynEcn::Classic);
        let again = ingest_syn(&f, &frames[1]);
        assert_eq!(again.sig.ip, Some(v4(true, false)));
        assert_eq!(again.label, first.label);
    }

    #[test]
    fn ip_layer_totals_per_label() {
        let f = fp(60);
        let darwin = darwin_opts(OPT_MSS_1460, 6);
        ingest_syn(&f, &raw_syn_frame(52, 65_535, &darwin, true));
        ingest_syn(&f, &raw_syn_frame(52, 65_535, &darwin, false));
        let mut nat64 = raw_syn_frame(52, 64_240, &linux_opts(7), false);
        nat64[14 + 6] = 0;
        ingest_syn(&f, &nat64);
        ingest_syn(
            &f,
            &fixture(include_str!(
                "../tests/fixtures/linux612_chrome155_syn_v4.hex"
            )),
        );
        let mut v6 = fixture(include_str!(
            "../tests/fixtures/linux612_chrome155_syn_v6.hex"
        ));
        v6[14 + 1] |= 0x30; // CE
        ingest_syn(&f, &v6);
        let empty = IpLayerStats {
            label: "",
            syns: 0,
            v4_syns: 0,
            df_clear: 0,
            id_zero: 0,
            df_clear_id_zero: 0,
            ip_ecn_set: 0,
            ecn_classic: 0,
            ecn_accurate: 0,
            ecn_other: 0,
        };
        assert_eq!(
            f.ip_layer_stats(),
            [
                IpLayerStats {
                    label: "DARWIN_OK",
                    syns: 2,
                    v4_syns: 2,
                    id_zero: 2,
                    ecn_classic: 1,
                    ..empty
                },
                IpLayerStats {
                    label: "UNIX_OK",
                    syns: 3,
                    v4_syns: 2,
                    df_clear: 1,
                    id_zero: 1,
                    df_clear_id_zero: 1,
                    ip_ecn_set: 1,
                    ..empty
                },
            ]
        );
    }

    #[test]
    fn capture_health_windows() {
        let quiet = HealthWindow {
            received: 50_000,
            dropped: 9,
            hellos: 400,
            hellos_without_syn: 4,
            frag_refused: 0,
        };
        assert!(!quiet.degraded(), "a few stray losses are not degradation");
        assert!(
            HealthWindow {
                dropped: 600,
                ..quiet
            }
            .degraded(),
            "1.2% dropped"
        );
        assert!(
            HealthWindow {
                hellos: 20,
                hellos_without_syn: 5,
                ..quiet
            }
            .degraded(),
            "a quarter of ClientHellos without their SYN"
        );

        let f = fp(60);
        assert!(!f.capture_degraded());
        let now = now_epoch_secs();
        f.health_tick(
            HealthWindow {
                dropped: 600,
                ..quiet
            },
            now,
        );
        assert!(f.capture_degraded());
        assert!(f.capture_health().degraded);
        // A healthy window does not clear the hold early; it expires.
        f.health_tick(quiet, now);
        assert!(f.capture_degraded());
        f.health_tick(quiet, now + DEGRADED_HOLD_SECS);
        assert!(!f.health.logged_degraded.load(Ordering::Relaxed));
    }

    #[test]
    fn pcap_totals_survive_a_counter_wrap() {
        let f = fp(90);
        let stat = |received, dropped, if_dropped| pcap::Stat {
            received,
            dropped,
            if_dropped,
        };
        let mut last = stat(u32::MAX - 5, u32::MAX - 1, u32::MAX);
        assert_eq!(f.add_pcap_window(stat(10, 3, 0), &mut last), (16, 5));
        assert_eq!(last, stat(10, 3, 0));
        let h = f.capture_health();
        assert_eq!(
            (h.pcap_received, h.pcap_dropped, h.pcap_if_dropped),
            (16, 5, 1)
        );
        assert_eq!(f.add_pcap_window(stat(20, 7, 4), &mut last), (10, 4));
        let h = f.capture_health();
        assert_eq!(
            (h.pcap_received, h.pcap_dropped, h.pcap_if_dropped),
            (26, 9, 5)
        );
    }

    #[test]
    fn a_lossy_period_needs_both_the_count_and_the_rate() {
        let period = |dropped, received| HealthPeriod {
            dropped,
            received,
            ..Default::default()
        };
        assert!(period(100, 100_000).lossy(), "1,000 ppm");
        assert!(!period(99, 100_000).lossy(), "below the count floor");
        assert!(!period(150, 1_000_000).lossy(), "150 ppm");
        assert_eq!(period(1, 0).drop_ppm(), 1_000_000);
    }

    #[test]
    fn sustained_loss_takes_three_lossy_periods_in_a_row() {
        let mut loss = SustainedLoss::default();
        let pushes: Vec<_> = [true, true, false, true, true, true]
            .into_iter()
            .map(|lossy| loss.push(lossy))
            .collect();
        assert_eq!(pushes, [None, None, None, None, None, Some(true)]);
        assert_eq!(loss.push(true), None);
        assert_eq!(loss.push(false), Some(false));
        assert_eq!(loss.push(false), None);
        for _ in 0..300 {
            loss.push(true);
        }
        assert!(loss.on);
    }

    #[test]
    fn health_ticks_feed_the_period_counters() {
        let f = fp(90);
        let now = now_epoch_secs();
        let window = |dropped, received| HealthWindow {
            dropped,
            received,
            ..Default::default()
        };
        f.health_tick(window(1, 1), now);
        assert_eq!(f.health.worst_window_drop_ppm.load(Ordering::Relaxed), 0);
        f.health_tick(window(600, 50_000), now + 10);
        let h = &f.health;
        assert_eq!(h.windows.load(Ordering::Relaxed), 2);
        assert_eq!(h.degraded_windows.load(Ordering::Relaxed), 1);
        assert_eq!(h.last_window_at.load(Ordering::Relaxed), now + 10);
        assert_eq!(h.worst_window_drop_ppm.load(Ordering::Relaxed), 12_000);
    }

    #[test]
    fn closing_a_period_diffs_the_counters_and_keeps_the_last() {
        let f = fp(90);
        let now = 1_800_000_000;
        assert_eq!(
            f.close_period(&mut PeriodState::default(), 900, now)
                .last_window_age_s,
            None,
            "no window ever closed"
        );

        let mut ps = PeriodState::default();
        f.health_tick(HealthWindow::default(), now);
        let lossy = HealthWindow {
            received: 50_000,
            dropped: 600,
            ..Default::default()
        };
        f.health_tick(lossy, now + 10);
        f.note_tcp_me(true);
        f.note_tcp_me(false);
        f.note_page(true);
        f.note_page(true);
        f.note_page(false);
        f.note_unreported_page();
        f.note_late_report();
        let first = f.close_period(&mut ps, 900, now + 20);
        assert_eq!((first.windows, first.tcp_me, first.tcp_me_exact), (2, 2, 1));
        let pages =
            |p: &HealthPeriod| (p.pages, p.pages_unwatched, p.pages_unreported, p.pages_late);
        assert_eq!(pages(&first), (3, 1, 1, 1));
        assert_eq!(first.worst_window_drop_ppm, 12_000);
        assert_eq!(first.last_window_age_s, Some(10));
        assert_eq!(f.capture_health().last_period, Some(first));

        let second = f.close_period(&mut ps, 901, now + 920);
        assert_eq!((second.secs, second.windows), (901, 0));
        assert_eq!(pages(&second), (0, 0, 0, 0));
        assert_eq!(second.worst_window_drop_ppm, 0);
        assert_eq!(second.last_window_age_s, Some(910));
        assert_eq!(f.capture_health().last_period, Some(second));

        // The libpcap totals are diffed too, and three lossy periods in a
        // row make the loss sustained until a clean one.
        let mut last = pcap::Stat {
            received: 0,
            dropped: 0,
            if_dropped: 0,
        };
        let mut pcap_period = |received: u32, dropped: u32| {
            let stat = pcap::Stat {
                received: last.received.wrapping_add(received),
                dropped: last.dropped.wrapping_add(dropped),
                if_dropped: 0,
            };
            f.add_pcap_window(stat, &mut last);
            f.close_period(&mut ps, 900, now + 2_000)
        };
        for _ in 0..2 {
            assert_eq!(pcap_period(100_000, 100).dropped, 100);
            assert!(!f.capture_health().sustained_loss);
        }
        let third = pcap_period(100_000, 200);
        assert_eq!((third.received, third.dropped), (100_000, 200));
        assert!(f.capture_health().sustained_loss);
        pcap_period(100_000, 99);
        assert!(!f.capture_health().sustained_loss);
    }

    #[test]
    fn capture_stats_line_format() {
        let period = HealthPeriod {
            secs: 900,
            windows: 88,
            degraded_windows: 1,
            received: 200_000,
            dropped: 300,
            hellos: 1_200,
            hellos_without_syn: 3,
            tcp_me: 40,
            tcp_me_exact: 38,
            pages: 52,
            pages_unwatched: 0,
            pages_unreported: 6,
            pages_late: 1,
            worst_window_drop_ppm: 12_000,
            last_window_age_s: None,
            down: false,
            tls_relay: [0; crate::geo_rtt::RELAY_CLASSES.len()],
        };
        assert_eq!(
            period.line(),
            "capture_stats period_s=900 windows=88 degraded_windows=1 recv=200000 drop=300 drop_ppm=1500 worst_window_drop_ppm=12000 hellos=1200 hellos_without_syn=3 tcp_me=40 tcp_me_exact=38 pages=52 pages_unwatched=0 pages_unreported=6 pages_late=1 last_window_age_s=none down=false tls_relay=none"
        );
        let mut tls_relay = [0; crate::geo_rtt::RELAY_CLASSES.len()];
        (tls_relay[0], tls_relay[4], tls_relay[10]) = (2, 1, 3);
        let period = HealthPeriod {
            last_window_age_s: Some(7),
            down: true,
            tls_relay,
            ..period
        };
        assert!(
            period
                .line()
                .ends_with(" last_window_age_s=7 down=true tls_relay=near:2,relay_far:1,pend:3")
        );
    }

    #[test]
    fn mss_me_counts_values_per_network_and_starts_over_each_period() {
        let f = fp(90);
        assert_eq!(f.take_mss_me(), "-");
        f.note_me_mss(false, 1344, "DARWIN_VPN", MssNet::Other);
        f.note_me_mss(false, 1240, "UNIX_VPN", MssNet::Hosting);
        f.note_me_mss(false, 1240, "UNIX_VPN", MssNet::Unlisted);
        f.note_me_mss(false, 1240, "UNIX_VPN", MssNet::Hosting);
        f.note_me_mss(false, 1240, "DARWIN_VPN", MssNet::Other);
        f.note_me_mss(false, 1240, "TCP_VALID", MssNet::Other);
        f.note_me_mss(true, 1220, "WINDOWS_VPN", MssNet::Other);
        assert_eq!(
            f.take_mss_me(),
            "4/1240/-:0:0:1,4/1240/D:0:0:1,4/1240/U:2:1:0,4/1344/D:0:0:1,6/1220/W:0:0:1"
        );
        assert_eq!(f.take_mss_me(), "-");
        // Past the cap a period's new values count under MSS 0; known ones,
        // and the VPN-only and carrier values, still count under their own.
        for mss in 0..MSS_ME_VALUES as u16 {
            f.note_me_mss(false, 600 + mss, "UNIX_VPN", MssNet::Other);
        }
        f.note_me_mss(false, 1239, "UNIX_VPN", MssNet::Unlisted);
        f.note_me_mss(false, 1241, "UNIX_VPN", MssNet::Unlisted);
        f.note_me_mss(false, 600, "UNIX_VPN", MssNet::Hosting);
        for watched in [1240, 1265, 1344, 1360, 1380, 1400, 1410, 1420, 1440, 1452] {
            f.note_me_mss(false, watched, "UNIX_VPN", MssNet::Other);
            f.note_me_mss(false, watched, "DARWIN_VPN", MssNet::Unlisted);
        }
        let text = f.take_mss_me();
        assert!(
            text.starts_with("4/other/U:0:2:0,4/600/U:1:0:1,4/601/U:0:0:1,"),
            "{text}"
        );
        for watched in [1240, 1265, 1344, 1452] {
            assert!(
                text.contains(&format!(",4/{watched}/D:0:1:0,4/{watched}/U:0:0:1")),
                "{text}"
            );
        }
        assert_eq!(text.split(',').count(), 1 + MSS_ME_VALUES + 20);
    }

    #[test]
    fn a_stopped_capture_stays_degraded_one_ttl_past_its_restore() {
        let f = fp(90);
        let h = f.capture_health();
        assert!(!h.down && !h.sustained_loss && !h.degraded);
        f.capture_down("next_packet: The interface went down");
        assert!(f.capture_degraded());
        assert!(f.capture_health().down && f.capture_health().degraded);
        f.capture_up();
        assert!(!f.capture_health().down);
        // Connections opened during the outage have no record: the verdicts
        // stay degraded for one TTL after the restore.
        assert!(f.capture_degraded());
        let until = f.health.degraded_until.load(Ordering::Relaxed);
        let now = now_epoch_secs();
        assert!(until >= now + 89 && until <= now + 90, "{until} vs {now}");
        // The next window reads the hold as degraded without logging a new
        // degraded episode, and the one after it expires logs the recovery.
        f.health_tick(HealthWindow::default(), now);
        assert!(f.health.logged_degraded.load(Ordering::Relaxed));
        f.health_tick(HealthWindow::default(), until);
        assert!(!f.health.logged_degraded.load(Ordering::Relaxed));
        // A first open (never down) sets no hold.
        let g = fp(90);
        g.capture_up();
        assert!(!g.capture_degraded());
    }

    fn fixture(hex: &str) -> Vec<u8> {
        hex::decode(hex.split_whitespace().collect::<String>()).unwrap()
    }

    fn chrome155_hello() -> Vec<u8> {
        fixture(include_str!("../tests/fixtures/chrome155_client_hello.hex"))
    }

    /// Chrome 155's QUIC first flight: two 1250-byte datagrams, one per line.
    fn chrome155_initials() -> Vec<Vec<u8>> {
        include_str!("../tests/fixtures/chrome155_quic_initials.hex")
            .lines()
            .map(fixture)
            .collect()
    }

    /// The Destination Connection ID of a first flight's Initial: quinn's
    /// `Incoming::orig_dst_cid()` for its connection.
    fn flight_dcid(datagram: &[u8]) -> Vec<u8> {
        crate::quic_fp::decrypt_initial_detailed(datagram)
            .unwrap()
            .dcid
    }

    const CLIENT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 40);

    /// An Ethernet/IPv4 client→443 TCP data segment.
    fn tcp_data_frame(port: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        use etherparse::PacketBuilder;
        let b = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(CLIENT.octets(), [198, 51, 100, 1], 52)
            .tcp(port, 443, seq, 64_240)
            .ack(2_000);
        let mut out = Vec::with_capacity(b.size(payload.len()));
        b.write(&mut out, payload).unwrap();
        out
    }

    /// An Ethernet/IPv4 client→443 UDP datagram.
    fn udp_frame(port: u16, payload: &[u8]) -> Vec<u8> {
        use etherparse::PacketBuilder;
        let b = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(CLIENT.octets(), [198, 51, 100, 1], 52)
            .udp(port, 443);
        let mut out = Vec::with_capacity(b.size(payload.len()));
        b.write(&mut out, payload).unwrap();
        out
    }

    /// What libpcap hands over for a frame longer than its snaplen.
    fn cut(frame: &[u8], snaplen: usize) -> &[u8] {
        assert!(frame.len() > snaplen);
        &frame[..snaplen]
    }

    const SNAPLEN: usize = CAPTURE_SNAPLEN as usize;

    /// Chrome 155's hello followed by 3000 more bytes of the same burst, with
    /// the IP length of the whole frame.
    fn hello_burst(port: u16) -> Vec<u8> {
        let mut payload = chrome155_hello();
        payload.extend(std::iter::repeat_n(0x17, 3_000));
        tcp_data_frame(port, 1_001, &payload)
    }

    #[test]
    fn gro_merged_first_flights_give_the_ja4q_of_their_datagrams() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_104);
        // Firefox 158 (neqo) sends its first flight with GSO as two 1252-byte
        // datagrams, each a 995/992-byte Initial plus ~255 zero bytes outside
        // the QUIC packet; GRO on the receiving socket merges them.
        let firefox = fixture(include_str!(
            "../tests/fixtures/firefox158_quic_gso_first_flight.hex"
        ));
        assert_eq!(firefox.len(), 2504);
        let flights = [
            ("chrome155", chrome155_initials()),
            (
                "firefox158",
                vec![firefox[..1252].to_vec(), firefox[1252..].to_vec()],
            ),
            ("quic-go v2", quic_go_v2_initials().to_vec()),
            // curl_cffi 0.16.3 chrome150: two 1200-byte Initials, merged to
            // 2400 B.
            (
                "curl_cffi chrome150",
                include_str!("../tests/fixtures/curlcffi0163_chrome150_quic_initials.hex")
                    .lines()
                    .map(fixture)
                    .collect(),
            ),
        ];
        for (name, datagrams) in flights {
            let f = fp(90);
            for (n, datagram) in datagrams.iter().enumerate() {
                f.ingest_ethernet(&udp_frame(port, datagram), n as u64);
            }
            let alone = f.lookup_ja4(ip, port, true).expect(name);
            assert_eq!(alone.quic_initial_valid, Some(true), "{name}");
            assert_eq!(f.capture_health().quic_multi_initial_datagrams, 0);

            // UDP GRO: Chrome 155's first flight as one payload (2500 B).
            let f = fp(90);
            f.ingest_ethernet(&udp_frame(port, &datagrams.concat()), 1);
            let merged = f.lookup_ja4(ip, port, true).expect(name);
            assert_eq!(
                (&merged.ja4, &merged.ja4_r, merged.quic_version),
                (&alone.ja4, &alone.ja4_r, alone.quic_version),
                "{name}"
            );
            assert_eq!(merged.quic_initial_valid, Some(true), "{name}");
            assert_eq!(f.capture_health().quic_multi_initial_datagrams, 1);
            assert!(f.map_quic_crypto.is_empty(), "{name}");
            // The sniffer cannot tell curl_cffi's hello from Chrome's.
            if ["chrome155", "curl_cffi chrome150"].contains(&name) {
                assert_eq!(merged.ja4, CHROME155_QUIC_JA4, "{name}");
            }
        }
    }

    /// First flights that carry a whole hello, datagram by datagram, with
    /// whether they begin at packet number 0.
    fn numbered_flights() -> Vec<(&'static str, Vec<Vec<u8>>, bool)> {
        let lines = |hex: &str| hex.lines().map(fixture).collect::<Vec<_>>();
        let firefox = fixture(include_str!(
            "../tests/fixtures/firefox158_quic_gso_first_flight.hex"
        ));
        vec![
            // quiche: 1, 2.
            ("chrome155", chrome155_initials(), false),
            // neqo: 23, 24.
            (
                "firefox158",
                vec![firefox[..1252].to_vec(), firefox[1252..].to_vec()],
                false,
            ),
            (
                "curl_cffi chrome150",
                lines(include_str!(
                    "../tests/fixtures/curlcffi0163_chrome150_quic_initials.hex"
                )),
                true,
            ),
            (
                "quinn",
                lines(include_str!(
                    "../tests/fixtures/quinn0.11_quic_initials.hex"
                )),
                true,
            ),
            ("quic-go v2", quic_go_v2_initials().to_vec(), true),
        ]
    }

    #[test]
    fn a_first_flight_numbered_from_zero_is_kept_with_its_hello() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_112);
        for (name, datagrams, zero) in numbered_flights() {
            let f = fp(90);
            for (n, datagram) in datagrams.iter().enumerate() {
                f.ingest_ethernet(&udp_frame(port, datagram), n as u64);
            }
            let rec = f.lookup_ja4(ip, port, true).expect(name);
            assert_eq!(rec.quic_pn_zero, Some(zero), "{name}");
            // GRO-merged into one payload.
            let f = fp(90);
            f.ingest_ethernet(&udp_frame(port, &datagrams.concat()), 1);
            let merged = f.lookup_ja4(ip, port, true).expect(name);
            assert_eq!(merged.quic_pn_zero, Some(zero), "{name}");
            // The unanswered client sends the flight again from packet 2: the
            // hello first completed stays, numbered from 0.
            if zero {
                let again: Vec<Vec<u8>> = (2..)
                    .zip(&datagrams)
                    .map(|(pn, d)| crate::quic_fp::tests::renumbered(d, pn))
                    .collect();
                for (n, datagram) in again.iter().enumerate() {
                    f.ingest_ethernet(&udp_frame(port, datagram), 10 + n as u64);
                }
                let rec = f.lookup_ja4(ip, port, true).expect(name);
                assert_eq!(rec.quic_pn_zero, Some(true), "{name}");
                // Its first packet lost: only the copy from 2 was read.
                let f = fp(90);
                for (n, datagram) in again.iter().enumerate() {
                    f.ingest_ethernet(&udp_frame(port, datagram), n as u64);
                }
                let rec = f.lookup_ja4(ip, port, true).expect(name);
                assert_eq!(rec.quic_pn_zero, Some(false), "{name}");
            }
        }
        // A TCP hello has no packet numbers.
        let f = fp(90);
        let hello = crate::tls_fp::parse_client_hello(&chrome155_hello()).unwrap();
        f.record_tcp_hello(ip, port, hello, 1, 0, false);
        let rec = f.lookup_ja4(ip, port, false).expect("TCP JA4");
        assert_eq!(rec.quic_pn_zero, None);
    }

    /// The sniffer's bit through `/me`'s signals: kept with the connection's
    /// own record of the hello quinn read, and a QUIC part under a Chrome UA
    /// for every stack but Chromium's and Firefox's.
    #[test]
    fn a_first_initial_numbered_zero_is_a_quic_part_under_a_chrome_ua() {
        const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        const PN: &str = "QUIC first Initial packet is numbered 0, not Chromium's: its QUIC stack numbers a connection's first packet 1";
        let port = 50_113;
        let addr = std::net::SocketAddr::new(IpAddr::V4(CLIENT), port);
        for (name, datagrams, zero) in numbered_flights() {
            let f = fp(90);
            let mut chunks = Vec::new();
            for (n, datagram) in datagrams.iter().enumerate() {
                f.ingest_ethernet(&udp_frame(port, datagram), n as u64);
                for initial in crate::quic_fp::walk_initials(datagram).unwrap().initials {
                    chunks.extend(crate::quic_fp::extract_crypto(&initial.frames).unwrap());
                }
            }
            // The same CRYPTO bytes, as quinn's session hands them to the tap.
            let first = crate::quic_fp::decrypt_initial_detailed(&datagrams[0]).unwrap();
            let mut tap = crate::quic_hello::HelloTap::default();
            let hs = crate::quic_fp::assemble_contiguous(&chunks).unwrap();
            tap.feed(&hs, first.version);
            let hello = tap.hello.expect(name);
            let signals = |dcid: &[u8]| {
                let mut s = crate::bot_score::collect_server_signals(
                    &f,
                    &crate::geo_rtt::GeoDb::disabled(),
                    &crate::asn::AsnDb::disabled(),
                    addr,
                    axum::http::Version::HTTP_3,
                    Some(dcid),
                    Some(CHROME),
                    true,
                    Default::default(),
                    String::new(),
                );
                let mut extensions = axum::http::Extensions::new();
                extensions.insert(hello.clone());
                crate::web_service::apply_quic_hello(&mut s, &extensions);
                s
            };
            let s = signals(&first.dcid);
            assert_eq!(s.quic_pn_zero, Some(zero), "{name}");
            let reason = s.quic_stack.map(|q| q.1).unwrap_or_default();
            assert_eq!(reason.contains(PN), zero, "{name}: {reason}");
            // Another flow on the 4-tuple (an earlier connection, a decoy):
            // not this connection's record, so nothing.
            let s = signals(&[9; 8]);
            assert_eq!(s.quic_pn_zero, None, "{name}");
            let reason = s.quic_stack.map(|q| q.1).unwrap_or_default();
            assert!(!reason.contains(PN), "{name}: {reason}");
        }
    }

    #[test]
    fn a_hostile_merged_payload_stops_the_walk_without_an_invalid_initial() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_109);
        let second = &chrome155_initials()[1];
        for (name, payload, merged) in crate::quic_fp::tests::hostile_merged_payloads() {
            let f = fp(90);
            f.ingest_ethernet(&udp_frame(port, &payload), 1);
            assert!(f.lookup_ja4(ip, port, true).is_none(), "{name}");
            assert_eq!(
                f.capture_health().quic_multi_initial_datagrams,
                u64::from(merged),
                "{name}"
            );
            // The first Initial was read and left valid: Chrome's copy of
            // the second datagram completes the hello.
            f.ingest_ethernet(&udp_frame(port, second), 2);
            let rec = f.lookup_ja4(ip, port, true).expect(name);
            assert_eq!(rec.ja4, CHROME155_QUIC_JA4, "{name}");
            assert_eq!(rec.quic_initial_valid, Some(true), "{name}");
        }
    }

    #[test]
    fn a_crypto_less_merged_initial_does_not_end_the_hello() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_110);
        let [first, second] = <[Vec<u8>; 2]>::try_from(chrome155_initials()).unwrap();
        let padding = crate::quic_fp::tests::padding_initial(&first);
        let f = fp(90);
        f.ingest_ethernet(&udp_frame(port, &[first, padding, second].concat()), 1);
        let rec = f.lookup_ja4(ip, port, true).expect("JA4q");
        assert_eq!(rec.ja4, CHROME155_QUIC_JA4);
        assert_eq!(rec.quic_initial_valid, Some(true));
    }

    #[test]
    fn an_unpadded_initial_is_invalid_unless_its_payload_reaches_1200_bytes() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_111);
        // Chrome 155's hello in three CRYPTO-only Initials, none padded.
        let initials = crate::quic_fp::tests::unpadded_initials(&chrome155_initials(), 700);
        assert_eq!(initials.len(), 3);
        assert!(initials.iter().all(|i| i.len() < 1200));
        // Sent one per datagram, as a bot's short Initials arrive.
        let f = fp(90);
        for (n, initial) in initials.iter().enumerate() {
            f.ingest_ethernet(&udp_frame(port, initial), n as u64);
        }
        let rec = f.lookup_ja4(ip, port, true).expect("JA4q");
        assert_eq!(rec.ja4, CHROME155_QUIC_JA4);
        assert_eq!(rec.quic_initial_valid, Some(false));
        // One short Initial is enough.
        let f = fp(90);
        f.ingest_ethernet(&udp_frame(port, &initials[..2].concat()), 1);
        f.ingest_ethernet(&udp_frame(port, &initials[2]), 2);
        let rec = f.lookup_ja4(ip, port, true).expect("JA4q");
        assert_eq!(rec.quic_initial_valid, Some(false));
        // Merged into one payload of 1200 bytes or more: its length is the
        // floor, GRO hid the datagrams' own.
        let f = fp(90);
        f.ingest_ethernet(&udp_frame(port, &initials.concat()), 1);
        let rec = f.lookup_ja4(ip, port, true).expect("JA4q");
        assert_eq!(rec.ja4, CHROME155_QUIC_JA4);
        assert_eq!(rec.quic_initial_valid, Some(true));
    }

    #[test]
    fn udp_datagram_past_the_cut_is_counted_not_read() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_105);
        let mut payload = chrome155_initials().concat();
        payload.extend(chrome155_initials().concat());
        let f = fp(90);
        f.ingest_ethernet(cut(&udp_frame(port, &payload), SNAPLEN), 1);
        assert_eq!(f.capture_health().quic_truncated_datagrams, 1);
        assert!(f.lookup_ja4(ip, port, true).is_none());
        assert!(f.map_quic_crypto.is_empty());
        assert_eq!(f.capture_health().quic_multi_initial_datagrams, 0);
    }

    const CHROME155_QUIC_JA4: &str = "q13d0311h3_55b375c5d22e_653d80c3fe9d";

    #[test]
    fn quic_and_tcp_hellos_on_one_port_number_stay_apart() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_106);
        let tcp = |f: &P0fFp| tcp_hello(f, ip, port, &chrome155_hello());
        let dcid = flight_dcid(&chrome155_initials()[0]);
        let quic = |f: &P0fFp| {
            for datagram in chrome155_initials() {
                f.ingest_ethernet(&udp_frame(port, &datagram), 1);
            }
        };
        for tcp_first in [true, false] {
            let f = fp(90);
            if tcp_first {
                tcp(&f);
                quic(&f);
            } else {
                quic(&f);
                tcp(&f);
            }
            assert!(f.lookup_ja4_exact(ip, port).is_some());
            assert!(f.lookup_ja4q_exact(ip, port, &dcid).is_some());
            // Exact, and as the per-IP fallback of another port.
            for other in [port, port + 1] {
                let q = f.lookup_ja4(ip, other, true).unwrap();
                assert_eq!(
                    (q.ja4.as_str(), q.quic_version),
                    (CHROME155_QUIC_JA4, Some(1))
                );
                let t = f.lookup_ja4(ip, other, false).unwrap();
                assert_eq!(t.ja4, "t13d1516h2_8daaf6152771_806a8c22fdea");
                assert_eq!(t.quic_version, None);
            }
        }
        // A port that only saw a TCP hello has no QUIC record of its own.
        let f = fp(90);
        tcp(&f);
        assert!(f.lookup_ja4_exact(ip, port).is_some());
        assert!(f.lookup_ja4q_exact(ip, port, &dcid).is_none());
        assert!(f.lookup_ja4(ip, port, true).is_none());
    }

    /// quic-go 0.54's v2 first flight: two 1280-byte datagrams.
    fn quic_go_v2_initials() -> [Vec<u8>; 2] {
        [
            fixture(include_str!(
                "../tests/fixtures/quic-go0.54_v2_initial_datagram.hex"
            )),
            fixture(include_str!(
                "../tests/fixtures/quic-go0.54_v2_initial_datagram2.hex"
            )),
        ]
    }

    #[test]
    fn quic_v2_hello_recorded_after_second_datagram() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_107);
        let [first, second] = quic_go_v2_initials();
        let f = fp(90);
        f.ingest_ethernet(&udp_frame(port, &first), 1);
        assert!(f.lookup_ja4(ip, port, true).is_none());
        f.ingest_ethernet(&udp_frame(port, &second), 2);
        let rec = f.lookup_ja4(ip, port, true).expect("JA4q");
        assert_eq!(rec.quic_version, Some(crate::quic_fp::QUIC_V2));
        assert_eq!(rec.quic_initial_valid, Some(true));
        assert_eq!(rec.alpn, ["h3"]);
        assert_eq!(rec.ja4, "q13d0312h3_55b375c5d22e_c183556c78e2");
        assert!(f.map_quic_crypto.is_empty());
    }

    #[test]
    fn foreign_initial_between_chrome_initials_does_not_replace_chrome() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_108);
        let [chrome1, chrome2] = <[Vec<u8>; 2]>::try_from(chrome155_initials()).unwrap();
        let [go1, go2] = quic_go_v2_initials();
        let ingest = |datagrams: &[&Vec<u8>]| {
            let f = fp(90);
            for (n, d) in datagrams.iter().enumerate() {
                f.ingest_ethernet(&udp_frame(port, d), n as u64);
            }
            f.lookup_ja4(ip, port, true)
                .map(|r| (r.ja4, r.quic_version))
        };
        let chrome = Some((CHROME155_QUIC_JA4.to_owned(), Some(1)));
        assert_eq!(ingest(&[&chrome1, &chrome2]), chrome);
        // Another connection on the same 4-tuple (a v2-first client's attempt,
        // a DPI decoy) completes in between: Chrome's hello still completes,
        // last, as its own flow.
        assert_eq!(ingest(&[&chrome1, &go1, &go2, &chrome2]), chrome);
        // Its first Initial alone neither merges into Chrome's hello nor
        // clears it.
        assert_eq!(ingest(&[&go1, &chrome1, &chrome2]), chrome);
        assert_eq!(ingest(&[&chrome1, &go1, &chrome2]), chrome);
    }

    #[test]
    fn a_quic_hello_is_found_by_its_flows_dcid_whichever_completed_last() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_112);
        let chrome = chrome155_initials();
        let dcid = flight_dcid(&chrome[0]);
        // A decoy on the 4-tuple: Chrome's hello in short Initials of
        // another connection.
        let decoy_dcid = [0xd5; 8];
        let decoy = crate::quic_fp::tests::unpadded_initials_of(&chrome, 700, &decoy_dcid);
        let valid = |f: &P0fFp, dcid: &[u8]| {
            f.lookup_ja4q_exact(ip, port, dcid)
                .map(|r| (r.ja4, r.quic_initial_valid))
        };
        let real = Some((CHROME155_QUIC_JA4.to_owned(), Some(true)));
        let fake = Some((CHROME155_QUIC_JA4.to_owned(), Some(false)));
        for decoy_last in [true, false] {
            let f = fp(90);
            let (first, second) = if decoy_last {
                (&chrome, &decoy)
            } else {
                (&decoy, &chrome)
            };
            for (n, datagram) in first.iter().chain(second).enumerate() {
                f.ingest_ethernet(&udp_frame(port, datagram), n as u64);
            }
            assert_eq!(valid(&f, &dcid), real, "decoy last: {decoy_last}");
            assert_eq!(valid(&f, &decoy_dcid), fake, "decoy last: {decoy_last}");
            // Neither flow is a third connection's.
            assert_eq!(valid(&f, &[0x5a; 8]), None);
            assert_eq!(valid(&f, &dcid[..4]), None);
            // Without a connection, the last one completed.
            let last = f.lookup_ja4(ip, port, true).unwrap().quic_initial_valid;
            assert_eq!(last, Some(!decoy_last));
        }

        // Chrome's first flight sent again (no answer in time) completes again
        // as its own record.
        let f = fp(90);
        for datagram in chrome.iter().chain(&decoy).chain(&chrome) {
            f.ingest_ethernet(&udp_frame(port, datagram), 1);
        }
        assert_eq!(f.map_ja4q_port.get(&IpPort { ip, port }).unwrap().len(), 2);
        assert_eq!(valid(&f, &dcid), real);
        assert_eq!(valid(&f, &decoy_dcid), fake);
        assert_eq!(
            f.lookup_ja4(ip, port, true).unwrap().quic_initial_valid,
            Some(true)
        );

        // Four more flows on the 4-tuple push the oldest out: it fails open.
        for n in 0..MAX_QUIC_HELLOS_PER_PORT as u8 {
            let other = [0xe0 | n; 8];
            for datagram in crate::quic_fp::tests::unpadded_initials_of(&chrome, 700, &other) {
                f.ingest_ethernet(&udp_frame(port, &datagram), 2);
            }
        }
        let kept = f.map_ja4q_port.get(&IpPort { ip, port }).unwrap().len();
        assert_eq!(kept, MAX_QUIC_HELLOS_PER_PORT);
        assert_eq!(valid(&f, &decoy_dcid), None);
        assert_eq!(valid(&f, &dcid), None);
    }

    #[test]
    fn a_later_hello_under_the_connections_dcid_does_not_replace_it() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_113);
        let chrome = chrome155_initials();
        let dcid = flight_dcid(&chrome[0]);
        // The same hello resealed as short Initials of Chrome's DCID: invalid.
        let short = crate::quic_fp::tests::unpadded_initials_of(&chrome, 700, &dcid);
        let real = Some((CHROME155_QUIC_JA4.to_owned(), Some(true)));
        let fake = Some((CHROME155_QUIC_JA4.to_owned(), Some(false)));
        for (first, second, kept) in [(&chrome, &short, &real), (&short, &chrome, &fake)] {
            let f = fp(90);
            for (n, datagram) in first.iter().chain(second).enumerate() {
                f.ingest_ethernet(&udp_frame(port, datagram), n as u64);
            }
            let rec = f.lookup_ja4q_exact(ip, port, &dcid);
            assert_eq!(rec.map(|r| (r.ja4, r.quic_initial_valid)), *kept);
            assert_eq!(f.map_ja4q_port.get(&IpPort { ip, port }).unwrap().len(), 1);
            let last = f.lookup_ja4(ip, port, true).unwrap().quic_initial_valid;
            assert_eq!(Some(last), kept.as_ref().map(|k| k.1));
        }
    }

    /// No certificate: the test reads quinn's `Incoming`, which comes before
    /// rustls is asked for one.
    #[derive(Debug)]
    struct NoCert;

    impl rustls::server::ResolvesServerCert for NoCert {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
            None
        }
    }

    #[tokio::test]
    async fn quinn_names_a_connection_by_the_dcid_its_hello_is_kept_under() {
        use std::sync::Arc;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCert));
        tls.alpn_protocols = vec![b"h3".to_vec()];
        // The listener's config (`h3_server::serve`).
        let tapped = crate::quic_hello::TapServerConfig::new(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(tapped)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();

        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        // The client's datagrams pass a socket that shows them to the sniffer
        // on their way to the server.
        let wire = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _connecting = client
            .connect_with(config, wire.local_addr().unwrap(), "localhost")
            .unwrap();
        let f = fp(90);
        let ip = IpAddr::V4(CLIENT);
        let mut buf = vec![0u8; 2048];
        let port = loop {
            let wait = std::time::Duration::from_secs(5);
            let (n, from) = tokio::time::timeout(wait, wire.recv_from(&mut buf))
                .await
                .expect("the client's first flight")
                .unwrap();
            f.ingest_ethernet(&udp_frame(from.port(), &buf[..n]), 1);
            wire.send_to(&buf[..n], server.local_addr().unwrap())
                .await
                .unwrap();
            if f.lookup_ja4(ip, from.port(), true).is_some() {
                break from.port();
            }
        };
        let incoming = server.accept().await.expect("an incoming connection");
        let rec = f
            .lookup_ja4q_exact(ip, port, &incoming.orig_dst_cid())
            .expect("the hello of quinn's connection");
        assert_eq!(rec.quic_version, Some(crate::quic_fp::QUIC_V1));
        assert_eq!(rec.alpn, ["h3"]);
        incoming.ignore();
    }

    #[test]
    fn cleanup_drops_stale_quic_hellos_one_by_one() {
        let (ip, port) = (IpAddr::V4(CLIENT), 50_113);
        let chrome = chrome155_initials();
        let dcid = flight_dcid(&chrome[0]);
        let f = fp(90);
        let now = now_epoch_secs();
        for datagram in &chrome {
            f.handle_quic(ip, port, now - 91, datagram);
        }
        let other = [0x77; 8];
        for datagram in crate::quic_fp::tests::unpadded_initials_of(&chrome, 700, &other) {
            f.handle_quic(ip, port, now, &datagram);
        }
        // Stale before the cleaner runs.
        assert!(f.lookup_ja4q_exact(ip, port, &dcid).is_none());
        assert!(f.lookup_ja4q_exact(ip, port, &other).is_some());
        f.cleanup();
        assert_eq!(f.map_ja4q_port.get(&IpPort { ip, port }).unwrap().len(), 1);
        assert!(f.lookup_ja4q_exact(ip, port, &other).is_some());

        let f = fp(90);
        for datagram in &chrome {
            f.handle_quic(ip, port, now - 91, datagram);
        }
        f.cleanup();
        assert!(!f.map_ja4q_port.contains_key(&IpPort { ip, port }));
    }

    #[test]
    fn exact_ja4_is_this_connections_and_a_new_connection_drops_it() {
        let f = fp(90);
        let (ip, a, b) = (IpAddr::V4(CLIENT), 50_107, 50_108);
        let syn = |port| {
            f.upsert(
                ip,
                port,
                Label::UnixOk,
                now_epoch_secs(),
                1,
                1460,
                1_000,
                SynSig::default(),
            )
        };
        syn(a);
        let hello = chrome155_hello();
        tcp_hello(&f, ip, a, &hello);
        let exact = f.lookup_ja4_exact(ip, a).expect("exact JA4");
        let marks = crate::tls_fp::parse_client_hello(&hello).unwrap().marks();
        assert_eq!(exact.marks, marks);
        assert_eq!(
            marks,
            crate::tls_fp::MARK_ALPS_NEW | crate::tls_fp::MARK_CC_BROTLI
        );
        // Another port of the address has only the per-IP fallback.
        assert!(f.lookup_ja4_exact(ip, b).is_none());
        assert_eq!(f.lookup_ja4(ip, b, false).unwrap().ja4, exact.ja4);
        // A QUIC flow under A's port number.
        for datagram in chrome155_initials() {
            f.ingest_ethernet(&udp_frame(a, &datagram), 2);
        }
        // The sniffer may read a SYN after the listener read its hello: the
        // SYN keeps the JA4.
        syn(a);
        assert!(f.lookup_ja4_exact(ip, a).is_some());
        // Port reuse (NAT): the listener accepts a new connection on A, whose
        // hello it cannot read.
        f.new_tcp_connection(ip, a, None);
        assert!(f.lookup_ja4_exact(ip, a).is_none());
        assert_eq!(f.lookup_ja4(ip, a, false).unwrap().ja4, exact.ja4);
        // A TCP connection says nothing about the UDP flow.
        let dcid = flight_dcid(&chrome155_initials()[0]);
        assert!(f.lookup_ja4q_exact(ip, a, &dcid).is_some());
    }

    #[test]
    fn a_legacy_suite_in_this_connections_hello_reaches_the_verdict() {
        // Safari 16 on a Mac: judged by the legacy-suite rule alone.
        const SAFARI_16: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15";
        let f = fp(90);
        let (ip, port) = (IpAddr::V4(CLIENT), 50_110);
        let ch = hex::decode(CH_TLS12).unwrap();
        let rc4 = crate::tls_fp::with_ciphers_prepended(&ch, &[0x0005]);
        tcp_hello(&f, ip, port, &rc4);
        let collect = |port| {
            crate::bot_score::collect_server_signals(
                &f,
                &crate::geo_rtt::GeoDb::disabled(),
                &crate::asn::AsnDb::disabled(),
                std::net::SocketAddr::new(ip, port),
                http::Version::HTTP_2,
                None,
                Some(SAFARI_16),
                false,
                crate::honeypot::HpSummary::default(),
                String::new(),
            )
        };
        let legacy = |s: &crate::bot_score::ServerSignals| {
            crate::bot_score::merge(s.clone(), None, true)
                .reasons
                .into_iter()
                .filter(|r| r.contains("offers cipher suites no current browser sends (RC4)"))
                .count()
        };
        let s = collect(port);
        assert!(s.ja4_exact);
        assert_eq!(s.tls_legacy_suites, crate::tls_fp::LEGACY_RC4);
        assert_eq!(legacy(&s), 1);
        let mut zeroed = s.clone();
        zeroed.tls_legacy_suites = 0;
        let points = |s| crate::bot_score::merge(s, None, true).score;
        assert_eq!((points(s), points(zeroed)), (25, 1));
        // Another port of the address has the per-IP fallback only.
        let s = collect(port + 1);
        assert!(!s.ja4_exact && s.ja4.is_some());
        assert_eq!(s.tls_legacy_suites, 0);
        assert_eq!(legacy(&s), 0);
        // Behind 31,000 more suites: no `ja4_r`, and the classes are those
        // of the whole list.
        let padded: Vec<u16> = std::iter::once(0x0005)
            .chain(std::iter::repeat_n(0x1301, 31_000))
            .collect();
        tcp_hello(
            &f,
            ip,
            port + 2,
            &crate::tls_fp::with_ciphers_prepended(&ch, &padded),
        );
        let rec = f.lookup_ja4_exact(ip, port + 2).unwrap();
        let sibling = crate::bot_score::SiblingHello::from_rec(&rec);
        assert_eq!(sibling.legacy, crate::tls_fp::LEGACY_RC4);
        assert_eq!((rec.ja4_r, rec.legacy), (None, crate::tls_fp::LEGACY_RC4));
        let s = collect(port + 2);
        assert_eq!(s.tls_legacy_suites, crate::tls_fp::LEGACY_RC4);
        assert_eq!(legacy(&s), 1);
    }

    #[test]
    fn client_hello_without_a_captured_syn_is_counted() {
        let f = fp(90);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let ch = hex::decode(CH_TLS12).unwrap();
        tcp_hello(&f, ip, 50_000, &ch);
        f.upsert(
            ip,
            50_001,
            Label::UnixOk,
            now_epoch_secs(),
            1,
            1460,
            1_000,
            SynSig::default(),
        );
        tcp_hello(&f, ip, 50_001, &ch);
        let h = f.capture_health();
        assert_eq!((h.tls_hellos, h.tls_hellos_without_syn), (2, 1));
        // The host's own traffic (`count` false) is recorded but not counted.
        let hello = crate::tls_fp::parse_client_hello(&ch).unwrap();
        f.record_tcp_hello(ip, 50_002, hello, 2, 1, false);
        assert!(f.lookup_ja4_exact(ip, 50_002).is_some());
        let h = f.capture_health();
        assert_eq!(
            (
                h.tls_hellos,
                h.tls_hellos_without_syn,
                h.tls_hellos_multi_record,
                h.tls_hellos_after_alert
            ),
            (2, 1, 0, 0)
        );
    }

    // ---- IP-fragmented SYNs ----

    const EXT_DST4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);

    /// A Linux SYN (M,S,T,N,W, MSS 1440) from `port` to 443 carrying `data`,
    /// written by PacketBuilder so its TCP checksum is real for the test
    /// addresses: the TCP segment, i.e. the IP payload.
    fn real_syn(v6: bool, port: u16, data: &[u8]) -> Vec<u8> {
        use etherparse::{PacketBuilder, TcpOptionElement::*};
        let ip = if v6 {
            PacketBuilder::ipv6(EXT_SRC6.octets(), EXT_DST6.octets(), 52)
        } else {
            PacketBuilder::ipv4(EXT_SRC4.octets(), EXT_DST4.octets(), 52)
        };
        let tcp = ip
            .tcp(port, 443, 1_000, 64_800)
            .syn()
            .options(&[
                MaximumSegmentSize(1440),
                SelectiveAcknowledgementPermitted,
                Timestamp(12_345, 0),
                Noop,
                WindowScale(7),
            ])
            .unwrap();
        let mut out = Vec::new();
        tcp.write(&mut out, data).unwrap();
        out.split_off(if v6 { 40 } else { 20 })
    }

    /// An IPv4 fragment of `seg` from `off`, `len` bytes or to its end, with
    /// IP ID `id` and etherparse's header checksum.
    fn v4_piece(seg: &[u8], id: u16, off: usize, len: usize, more: bool) -> Vec<u8> {
        v4_piece_of(TCP, seg, id, (off, len, more))
    }

    /// The same, of a `proto` datagram.
    fn v4_piece_of(
        proto: u8,
        seg: &[u8],
        id: u16,
        (off, len, more): (usize, usize, bool),
    ) -> Vec<u8> {
        let data = &seg[off..(off + len).min(seg.len())];
        let mut ip = etherparse::Ipv4Header::new(
            data.len() as u16,
            52,
            etherparse::IpNumber(proto),
            EXT_SRC4.octets(),
            EXT_DST4.octets(),
        )
        .unwrap();
        ip.identification = id;
        ip.dont_fragment = false;
        ip.more_fragments = more;
        ip.fragment_offset = etherparse::IpFragOffset::try_new((off / 8) as u16).unwrap();
        ip.header_checksum = ip.calc_header_checksum();
        let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        f.extend_from_slice(&ip.to_bytes());
        f.extend_from_slice(data);
        f
    }

    /// An IPv6 fragment of `body` (the fragmentable part) from `off`, behind
    /// `before` and a Fragment header encoded by hand per RFC 8200 (bytes 2-3:
    /// offset << 3 | M) whose next header is `next`.
    fn v6_piece(
        before: &[(u8, Vec<u8>)],
        next: u8,
        body: &[u8],
        id: u32,
        (off, len, more): (usize, usize, bool),
    ) -> Vec<u8> {
        let data = &body[off..(off + len).min(body.len())];
        let [hi, lo] = (((off / 8) << 3) as u16 | u16::from(more)).to_be_bytes();
        let mut fragment = vec![0, 0, hi, lo];
        fragment.extend(id.to_be_bytes());
        let mut exts = before.to_vec();
        exts.push((44, fragment));
        v6_frame(&exts, next, data)
    }

    /// `seg` cut at `cuts` into IPv4 fragments of IP ID `id`.
    fn v4_split(seg: &[u8], id: u16, cuts: &[usize]) -> Vec<Vec<u8>> {
        let bounds: Vec<usize> = [0]
            .iter()
            .chain(cuts)
            .chain([&seg.len()])
            .copied()
            .collect();
        bounds
            .windows(2)
            .map(|w| v4_piece(seg, id, w[0], w[1] - w[0], w[1] < seg.len()))
            .collect()
    }

    /// `body` cut at `cuts` into IPv6 fragments behind `before`.
    fn v6_split(before: &[(u8, Vec<u8>)], next: u8, body: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
        let bounds: Vec<usize> = [0]
            .iter()
            .chain(cuts)
            .chain([&body.len()])
            .copied()
            .collect();
        bounds
            .windows(2)
            .map(|w| {
                v6_piece(
                    before,
                    next,
                    body,
                    0x77,
                    (w[0], w[1] - w[0], w[1] < body.len()),
                )
            })
            .collect()
    }

    /// The record `frames` (fed 1 ms apart) left for `port` of the test
    /// client of their IP version.
    fn frag_record(f: &P0fFp, frames: &[Vec<u8>], port: u16) -> Option<Record> {
        for (i, frame) in frames.iter().enumerate() {
            f.ingest_ethernet(frame, 1_000_000_000 + i as u64 * 1_000);
        }
        let ip = if frames[0][12] == 0x86 {
            IpAddr::V6(EXT_SRC6)
        } else {
            IpAddr::V4(EXT_SRC4)
        };
        f.lookup_exact(ip, port)
    }

    #[test]
    fn an_ipv4_syn_in_fragments_is_reassembled_and_marked() {
        let seg = real_syn(false, 41_001, &[]);
        let pieces = v4_split(&seg, 0x4242, &[8]);
        let rec = frag_record(&fp(60), &pieces, 41_001).expect("record");
        assert!(rec.sig.fragmented);
        assert_eq!((rec.label, rec.mss), (Label::UnixOk, 1440));
        assert_eq!(rec.sig.as_string(), "64:64800:7:MSTNW:1");
        assert_eq!(rec.sig.ip.unwrap().df, Some(false));
        let reversed: Vec<_> = pieces.into_iter().rev().collect();
        let same = frag_record(&fp(60), &reversed, 41_001).expect("out of order");
        assert!(same.sig.fragmented);
        assert_eq!(same.label, rec.label);
        assert_eq!(same.sig.as_string(), rec.sig.as_string());
    }

    #[test]
    fn an_ipv6_first_fragment_must_carry_the_tcp_header() {
        for (port, cut, recorded) in [
            (41_011, 24, true),
            // The tail at offset 32 with M clear.
            (41_012, 32, true),
            // Linux answers these with a Parameter Problem (code 3).
            (41_013, 8, false),
            (41_014, 16, false),
        ] {
            let pieces = v6_split(&[], TCP, &real_syn(true, port, &[]), &[cut]);
            let rec = frag_record(&fp(60), &pieces, port);
            assert_eq!(rec.is_some(), recorded, "split at {cut}");
            assert!(rec.is_none_or(|r| r.sig.fragmented && r.label == Label::UnixOk));
        }
    }

    #[test]
    fn ipv6_headers_around_the_fragment_header() {
        let syn = |port| real_syn(true, port, &[]);
        // Fragment, then Destination Options and TCP inside the fragments.
        let body = [vec![TCP, 0, 1, 4, 0, 0, 0, 0], syn(41_021)].concat();
        let rec = frag_record(&fp(60), &v6_split(&[], 60, &body, &[32]), 41_021);
        assert_eq!(rec.expect("Fragment, DestOpts").sig.ip_ext.v6_ext, V6_DEST);
        // Destination Options ahead of the Fragment header.
        let rec = frag_record(
            &fp(60),
            &v6_split(&[padn(60)], TCP, &syn(41_022), &[24]),
            41_022,
        );
        assert_eq!(rec.expect("DestOpts, Fragment").sig.ip_ext.v6_ext, V6_DEST);
        // Only the first fragment's next header counts.
        let seg = syn(41_023);
        let pieces = [
            v6_piece(&[], TCP, &seg, 0x77, (0, 24, true)),
            v6_piece(&[], UDP, &seg, 0x77, (24, 16, false)),
        ];
        assert!(frag_record(&fp(60), &pieces, 41_023).is_some());
        // A first fragment of another upper layer: the kernel reassembles a
        // UDP datagram, and the TCP head that follows is a duplicate.
        let pieces = [
            v6_piece(&[], UDP, &seg, 0x77, (0, 24, true)),
            v6_piece(&[], TCP, &seg, 0x77, (0, 24, true)),
            v6_piece(&[], TCP, &seg, 0x77, (24, 16, false)),
        ];
        let f = fp(60);
        assert!(frag_record(&f, &pieces, 41_023).is_none());
        assert!(f.map_frag.is_empty());
    }

    #[test]
    fn a_header_chain_past_the_kept_bytes_is_followed_to_tcp() {
        // Destination Options of 2,048 bytes (eight skipped options, PadN):
        // Linux takes any number of them inside the fragments, so TCP can
        // start past FRAG_KEPT_BYTES. With one, the 1,232-byte first fragment
        // lacks the TCP header (Parameter Problem); with two or more the
        // kernel cannot read the chain that far and lets it through.
        let dest_opts = |next: u8| {
            let mut h = vec![next, 255];
            for _ in 0..8 {
                h.extend([0x1e, 253]);
                h.extend([0; 253]);
            }
            h.extend([1, 4, 0, 0, 0, 0]);
            h
        };
        for (n, port) in [(1, 41_024), (2, 41_025), (3, 41_026)] {
            let mut body: Vec<u8> = (1..=n)
                .flat_map(|i| dest_opts(if i < n { 60 } else { TCP }))
                .collect();
            body.extend(real_syn(true, port, &[]));
            let cuts: Vec<usize> = (1_232..body.len()).step_by(1_232).collect();
            let pieces = v6_split(&[], 60, &body, &cuts);
            let reversed: Vec<_> = pieces.iter().rev().cloned().collect();
            for frames in [pieces, reversed] {
                let f = fp(60);
                let rec = frag_record(&f, &frames, port);
                assert_eq!(rec.is_some(), n > 1, "{n} headers");
                assert!(rec.is_none_or(|r| r.sig.fragmented && r.sig.ip_ext.v6_ext == V6_DEST));
                assert!(n == 1 || f.map_frag.is_empty());
            }
        }
        // Once the first fragment shows where TCP starts, the bytes past
        // FRAG_KEPT_BYTES from there are let go.
        let seg = real_syn(false, 41_027, &[0x5a; 5_000]);
        let pieces = v4_split(&seg, 0x4240, &[1264, 2528, 3792]);
        let f = fp(60);
        f.ingest_ethernet(&pieces[3], 1);
        f.ingest_ethernet(&pieces[2], 2);
        assert_eq!(f.frag_kept[0].load(Ordering::Relaxed), 1_248 + 1_264);
        f.ingest_ethernet(&pieces[0], 3);
        assert_eq!(f.frag_kept[0].load(Ordering::Relaxed), 368 + 1_264 + 1_264);
        f.ingest_ethernet(&pieces[1], 4);
        assert!(f.lookup_exact(IpAddr::V4(EXT_SRC4), 41_027).is_some());
        assert_eq!(f.frag_kept[0].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn overlapping_fragments_follow_the_kernel() {
        let v4 = |port| real_syn(false, port, &[]);
        let piece = |seg: &[u8], off, len, more| v4_piece(seg, 0x4243, off, len, more);
        // A conflicting copy of the head: the first one wins, whole.
        let (seg, decoy) = (v4(41_031), real_syn(false, 41_032, &[]));
        let f = fp(60);
        let frames = [
            piece(&seg, 0, 24, true),
            piece(&decoy, 0, 24, true),
            piece(&seg, 24, 16, false),
        ];
        let rec = frag_record(&f, &frames, 41_031).expect("first head");
        assert_eq!(rec.mss, 1440);
        assert!(f.lookup_exact(IpAddr::V4(EXT_SRC4), 41_032).is_none());
        // A conflicting copy inside one run is ignored.
        let seg = v4(41_033);
        let mut bad = seg.clone();
        bad[8..16].fill(0xee);
        let frames = [
            piece(&seg, 0, 16, true),
            piece(&bad, 8, 8, true),
            piece(&seg, 16, 24, false),
        ];
        assert!(frag_record(&fp(60), &frames, 41_033).is_some());
        // The datagram dies on a partial overlap (identical bytes too), on a
        // copy spanning two runs, an empty fragment, a second different end
        // and a fragment past the end.
        let seg = v4(41_034);
        let longer = [&seg[..], &[0; 8]].concat();
        for (case, frames) in [
            (
                "partial overlap",
                vec![piece(&seg, 0, 16, true), piece(&seg, 8, 32, false)],
            ),
            (
                "two runs",
                vec![
                    piece(&seg, 0, 8, true),
                    piece(&seg, 24, 16, false),
                    piece(&seg, 8, 8, true),
                    piece(&seg, 0, 16, true),
                    piece(&seg, 16, 8, true),
                ],
            ),
            (
                "empty",
                vec![
                    piece(&seg, 0, 8, true),
                    piece(&seg, 8, 0, true),
                    piece(&seg, 8, 32, false),
                ],
            ),
            (
                "second end",
                vec![
                    piece(&seg, 8, 32, false),
                    piece(&longer, 8, 40, false),
                    piece(&seg, 0, 8, true),
                ],
            ),
            (
                "past the end",
                vec![
                    piece(&seg, 8, 32, false),
                    piece(&longer, 40, 8, true),
                    piece(&seg, 0, 8, true),
                ],
            ),
        ] {
            assert!(frag_record(&fp(60), &frames, 41_034).is_none(), "{case}");
        }
        // A non-last IPv4 fragment is cut to a multiple of 8 bytes.
        let frames = [piece(&seg, 0, 12, true), piece(&seg, 8, 32, false)];
        assert!(frag_record(&fp(60), &frames, 41_034).is_some());
        // A non-last IPv6 one is refused, and the datagram goes on (the kernel
        // keeps its queue).
        let seg = real_syn(true, 41_035, &[]);
        let f = fp(60);
        let frames = [
            v6_piece(&[], TCP, &seg, 0x77, (0, 24, true)),
            v6_piece(&[], TCP, &seg, 0x77, (24, 14, true)),
        ];
        assert!(frag_record(&f, &frames, 41_035).is_none());
        let tail = [v6_piece(&[], TCP, &seg, 0x77, (24, 16, false))];
        assert!(frag_record(&f, &tail, 41_035).is_some());
        // Alone, it leaves the empty queue the kernel opened for it, whose
        // timer runs from that fragment.
        let f = fp(60);
        frag_record(&f, &frames[1..], 41_035);
        assert_eq!(f.map_frag.len(), 1);
        assert_eq!(f.frag_queues[1].load(Ordering::Relaxed), 1);
        assert_eq!(f.frag_held[1].load(Ordering::Relaxed), 0);
        f.prune_frags(1_000_000_000 + FragLimits::DEFAULT.timeout_us[1] + 1);
        assert!(f.map_frag.is_empty());
        assert_eq!(f.frag_queues[1].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn checksums_decide_as_the_kernel_does() {
        let mut seg = real_syn(false, 41_041, &[]);
        seg[30] ^= 1;
        assert!(frag_record(&fp(60), &v4_split(&seg, 0x4244, &[8]), 41_041).is_none());
        // A fragment with a bad header checksum never reaches reassembly.
        let seg = real_syn(false, 41_042, &[]);
        let [head, tail] = <[_; 2]>::try_from(v4_split(&seg, 0x4245, &[8])).unwrap();
        let mut bad = tail.clone();
        bad[14 + 10] ^= 1;
        let f = fp(60);
        assert!(frag_record(&f, &[head, bad], 41_042).is_none());
        assert!(frag_record(&f, &[tail], 41_042).is_some());
    }

    #[test]
    fn fragments_expire_on_the_kernel_s_timers() {
        let t0 = 1_000_000_000;
        let ingest = |f: &P0fFp, frame: &[u8], ms: u64| f.ingest_ethernet(frame, t0 + ms * 1_000);
        let syn4 = real_syn(false, 41_051, &[]);
        let [head, tail] = <[_; 2]>::try_from(v4_split(&syn4, 0x4246, &[8])).unwrap();
        let f = fp(60);
        ingest(&f, &head, 0);
        ingest(&f, &tail, 12_000);
        assert!(f.lookup_exact(IpAddr::V4(EXT_SRC4), 41_051).is_some());
        // ipfrag_time is 30 s, but the kernel's timer fires up to 2.048 s late
        // at HZ 250: a tail at +31.8 s still completes the datagram.
        let f = fp(60);
        ingest(&f, &head, 0);
        f.prune_frags(t0 + 32_000_000);
        assert_eq!(f.map_frag.len(), 1);
        f.prune_frags(t0 + 33_000_000);
        assert!(f.map_frag.is_empty());
        assert_eq!(f.frag_held[0].load(Ordering::Relaxed), 0);
        // Without a prune in between, the tail meets the head while the kernel
        // may still hold it, then an expired one.
        for (ms, recorded) in [(30_100, true), (31_800, true), (33_000, false)] {
            let f = fp(60);
            ingest(&f, &head, 0);
            ingest(&f, &tail, ms);
            let rec = f.lookup_exact(IpAddr::V4(EXT_SRC4), 41_051);
            assert_eq!(rec.is_some(), recorded, "tail at +{ms} ms");
        }
        // IPv6 waits 60 s, and up to 5.12 s more (a 60 s timer at HZ 100).
        let [head, tail] =
            <[_; 2]>::try_from(v6_split(&[], TCP, &real_syn(true, 41_052, &[]), &[24])).unwrap();
        let f = fp(60);
        ingest(&f, &head, 0);
        f.prune_frags(t0 + 65_000_000);
        assert_eq!(f.map_frag.len(), 1);
        f.prune_frags(t0 + 66_000_000);
        assert!(f.map_frag.is_empty());
        let f = fp(60);
        ingest(&f, &head, 0);
        ingest(&f, &tail, 60_600);
        assert!(f.lookup_exact(IpAddr::V6(EXT_SRC6), 41_052).is_some());
        // The slack: 513 jiffies at HZ 250 for 30 s and at HZ 100 for 60 s,
        // plus 100 ms. A raised ip6frag_time counts as 60 s, so pieces are
        // never held longer than `MAX_HOLD_SECS`.
        // The cleaner drops them on its next round, which may start a
        // CLEANUP_PERIOD later and take up to half a second.
        let limits = FragLimits::new([30, 300], [1; 2]);
        assert_eq!(limits.timeout_us, [32_152_000, 65_230_000]);
        assert_eq!(limits.early_us, [29_900_000, 59_900_000]);
        for secs in 0..=3_600 {
            let held = FragLimits::hold_us(secs) + CLEANUP_PERIOD.as_micros() as u64 + 500_000;
            assert!(held <= FragLimits::MAX_HOLD_SECS * 1_000_000);
        }
    }

    #[test]
    fn long_and_finely_cut_syns_are_reassembled() {
        // 5,000 bytes of data: only the first 4,160 are kept, every byte is
        // checksummed.
        let seg = real_syn(false, 41_061, &[0x5a; 5_000]);
        let f = fp(60);
        let rec = frag_record(&f, &v4_split(&seg, 0x4247, &[1264, 2528, 3792]), 41_061);
        assert!(rec.is_some_and(|r| r.sig.fragmented));
        let mut bad = seg.clone();
        bad[4_900] ^= 1;
        let rec = frag_record(
            &fp(60),
            &v4_split(&bad, 0x4247, &[1264, 2528, 3792]),
            41_061,
        );
        assert!(rec.is_none());
        // 80 fragments of 8 bytes, last first.
        let seg = real_syn(false, 41_062, &[7; 600]);
        let cuts: Vec<usize> = (8..640).step_by(8).collect();
        let mut pieces = v4_split(&seg, 0x4248, &cuts);
        assert_eq!(pieces.len(), 80);
        pieces.reverse();
        let f = fp(60);
        assert!(frag_record(&f, &pieces, 41_062).is_some());
        assert_eq!(f.frag_held[0].load(Ordering::Relaxed), 0);
        assert_eq!(f.frag_kept[0].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_full_reassembly_budget_refuses_and_degrades_the_capture() {
        let limits = |frags, bytes| FragLimits {
            max_frags: [frags; 2],
            max_bytes: [bytes; 2],
            ..FragLimits::DEFAULT
        };
        let heads = |n: u16| -> Vec<Vec<u8>> {
            (0..n)
                .map(|i| v4_piece(&real_syn(false, 41_070 + i, &[1; 600]), i, 0, 512, true))
                .collect()
        };
        // Two fragments held at most; then a third is refused.
        let f = P0fFp::new(60, limits(2, 1 << 20));
        frag_record(&f, &heads(3), 41_070);
        assert_eq!(f.map_frag.len(), 2);
        assert_eq!(f.capture_health().frag_refused, 1);
        // 600 bytes kept at most: the second 512-byte head is refused.
        let f = P0fFp::new(60, limits(100, 600));
        frag_record(&f, &heads(2), 41_070);
        assert_eq!(f.map_frag.len(), 1);
        assert_eq!(f.capture_health().frag_refused, 1);
        assert!(
            HealthWindow {
                frag_refused: 1,
                ..Default::default()
            }
            .degraded()
        );
        // A datagram that completes gives its share back.
        let seg = real_syn(false, 41_079, &[1; 600]);
        let f = P0fFp::new(60, limits(2, 1 << 20));
        assert!(frag_record(&f, &v4_split(&seg, 9, &[512]), 41_079).is_some());
        assert_eq!(f.frag_held[0].load(Ordering::Relaxed), 0);
        assert_eq!(f.frag_kept[0].load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_tail_etherparse_misreads_makes_no_record_alone() {
        // An IPv6 fragment at offset 32 with M clear whose eight data bytes
        // start like a SYN to 443.
        let frame = fixture(
            "020000000002020000000001 86dd 6000000000302c34 20010db8000000000000000000000009 \
             2a0247800012ea330000000000000001 0600002000001111 \
             a02801bb000003e800000000a002faf000000000020405b40402080a112c6f4b0000000001030307",
        );
        let f = fp(60);
        f.ingest_ethernet(&frame, 1);
        assert!(f.map_ip_port.is_empty());
        assert_eq!(f.map_frag.len(), 1);
    }

    #[test]
    fn linux_ping6_fragments_decode() {
        let frames: Vec<Vec<u8>> = include_str!("../tests/fixtures/linux612_ping6_frag.hex")
            .lines()
            .map(fixture)
            .collect();
        let first = fragment_of(&frames[0], &OptLimits::DEFAULT).expect("first fragment");
        let last = fragment_of(&frames[1], &OptLimits::DEFAULT).expect("last fragment");
        assert_eq!((first.offset, first.more), (0, true));
        assert_eq!((last.offset, last.more), (1448, false));
        assert_eq!(first.key, last.key);
        assert_eq!(first.key.id, 0x903c_4f48);
        assert_eq!(first.head.map(|h| h.next), Some(58));
        // ICMPv6: not this sniffer's, and nothing kept.
        let f = fp(60);
        f.ingest_ethernet(&frames[0], 1);
        let foreign = |q: &FragQueues| q.queues.iter().all(|p| p.foreign && p.kept.is_empty());
        assert!(f.map_frag.iter().all(|q| foreign(&q)));
        f.ingest_ethernet(&frames[1], 2);
        assert!(f.map_frag.is_empty() && f.map_ip_port.is_empty());
    }

    #[test]
    fn a_nat64_whole_syn_is_not_a_fragment() {
        // RFC 7915 translators clear DF; MF clear and offset 0 is no fragment.
        let seg = real_syn(false, 41_081, &[]);
        let frame = v4_piece(&seg, 0x4249, 0, seg.len(), false);
        assert!(fragment_of(&frame, &OptLimits::DEFAULT).is_none());
        let rec = frag_record(&fp(60), &[frame], 41_081).expect("record");
        assert!(!rec.sig.fragmented);
        assert_eq!(rec.sig.ip.unwrap().df, Some(false));
    }

    #[test]
    fn a_fragmented_client_hello_is_not_read_either() {
        // The TCP hello comes from the TLS listener, which gets the kernel's
        // reassembly: the sniffer reads a reassembled data segment no more than
        // a whole one, and the datagram still frees its share.
        use etherparse::PacketBuilder;
        let tcp = PacketBuilder::ipv4(EXT_SRC4.octets(), EXT_DST4.octets(), 52)
            .tcp(41_091, 443, 1_001, 64_240)
            .ack(2_000);
        let mut seg = Vec::new();
        tcp.write(&mut seg, &chrome155_hello()).unwrap();
        let seg = seg.split_off(20);
        let f = fp(60);
        let pieces = v4_split(&seg, 2, &[600, 1200]);
        frag_record(&f, &pieces[..2], 41_091);
        assert_eq!(f.map_frag.len(), 1);
        frag_record(&f, &pieces[2..], 41_091);
        assert!(f.lookup_ja4(IpAddr::V4(EXT_SRC4), 41_091, false).is_none());
        assert!(f.map_frag.is_empty());
        for counter in [&f.frag_held[0], &f.frag_kept[0], &f.frag_queues[0]] {
            assert_eq!(counter.load(Ordering::Relaxed), 0);
        }
        assert_eq!(f.capture_health().tls_hellos, 0);
    }

    #[test]
    fn a_fragmented_syn_marks_its_port_and_stays_off_the_per_ip_fallback() {
        let f = fp(60);
        let ip = IpAddr::V4(EXT_SRC4);
        frag_record(
            &f,
            &v4_split(&real_syn(false, 41_101, &[]), 0x4250, &[8]),
            41_101,
        );
        assert!(f.lookup_ip_last(ip).is_none());
        // A whole copy on the same port keeps the mark.
        f.ingest_ethernet(
            &v4_frame(&[], TCP, &linux_syn(41_101, 443, false)),
            2_000_000_000,
        );
        let rec = f.lookup_exact(ip, 41_101).unwrap();
        assert!(rec.sig.fragmented);
        assert!(f.lookup_ip_last(ip).is_none());
        // Another port's whole SYN is the fallback; the marked one never.
        f.ingest_ethernet(
            &v4_frame(&[], TCP, &linux_syn(41_102, 443, false)),
            2_100_000_000,
        );
        assert!(!f.lookup_ip_last(ip).unwrap().sig.fragmented);
        frag_record(
            &f,
            &v4_split(&real_syn(false, 41_103, &[]), 0x4251, &[8]),
            41_103,
        );
        assert_eq!(f.lookup_ip_last(ip).unwrap().syn_us, 2_100_000_000);
    }

    /// Feed `frame` at `ms` milliseconds past a fixed start.
    fn at_ms(f: &P0fFp, frame: &[u8], ms: u64) {
        f.ingest_ethernet(frame, 1_000_000_000 + ms * 1_000);
    }

    #[test]
    fn a_fragment_the_kernel_may_take_for_a_new_queue_also_opens_one() {
        let seg = real_syn(false, 41_141, &[]);
        let piece = |off, len, more| v4_piece(&seg, 0x4260, off, len, more);
        let rec = |f: &P0fFp| f.lookup_exact(IpAddr::V4(EXT_SRC4), 41_141);
        // A stale 8-byte head, then a fresh 16/24 datagram with its ID: once
        // the kernel's timer fired (30.113 s here) the fresh datagram
        // completes. Before +30 s it overlaps the head and dies; until +32.152
        // s the stale queue may live on beside it.
        for (ms, recorded) in [(29_000, false), (30_113, true), (32_000, true)] {
            let f = fp(60);
            at_ms(&f, &piece(0, 8, true), 0);
            at_ms(&f, &piece(0, 16, true), ms);
            at_ms(&f, &piece(16, 24, false), ms + 1);
            assert_eq!(rec(&f).is_some(), recorded, "+{ms} ms");
        }
        // The timer fires between two fragments the capture cannot tell
        // apart: a stale queue at 1,000, a fragment at 2,000 the stale queue
        // takes, then the real head and tail on the kernel's new queue.
        let far = vec![0x5a; 2_008];
        let f = fp(60);
        at_ms(&f, &v4_piece(&far, 0x4260, 1_000, 8, true), 0);
        at_ms(&f, &v4_piece(&far, 0x4260, 2_000, 8, true), 30_050);
        at_ms(&f, &piece(0, 8, true), 30_200);
        at_ms(&f, &piece(8, 32, false), 30_201);
        assert!(rec(&f).is_some_and(|r| r.sig.fragmented));
        // A queue that dies beside another leaves the next fragment a fresh
        // queue: if the kernel still held the stale head, the 16-byte head
        // killed it, and the 8/32 datagram after it completes on its own.
        let f = fp(60);
        at_ms(&f, &piece(0, 8, true), 0);
        at_ms(&f, &piece(0, 16, true), 30_050);
        at_ms(&f, &piece(0, 8, true), 30_200);
        at_ms(&f, &piece(8, 32, false), 30_201);
        assert!(rec(&f).is_some());
        // So does a queue that times out beside another, whether the cleaner
        // or the next fragment finds it gone: the kernel's timer may have
        // fired after the last fragment the stale queue took.
        for pruned in [false, true] {
            let f = fp(60);
            at_ms(&f, &v4_piece(&far, 0x4260, 1_000, 8, true), 0);
            at_ms(&f, &v4_piece(&far, 0x4260, 2_000, 8, true), 30_500);
            if pruned {
                f.prune_frags(1_000_000_000 + 32_500_000);
            }
            at_ms(&f, &piece(0, 8, true), 33_000);
            at_ms(&f, &piece(8, 32, false), 33_001);
            assert!(rec(&f).is_some(), "pruned: {pruned}");
        }
        // An evader forks a key MAX_FRAG_QUEUES ways at most: a fragment
        // that would open one more is refused and degrades the capture.
        let f = fp(60);
        let key = FragKey {
            src: IpAddr::V4(EXT_SRC4),
            dst: IpAddr::V4(EXT_DST4),
            id: 0x4260,
        };
        at_ms(&f, &v4_piece(&far, 0x4260, 1_000, 8, true), 0);
        for i in 0..MAX_FRAG_QUEUES {
            at_ms(
                &f,
                &v4_piece(&far, 0x4260, 1_008 + 8 * i, 8, true),
                30_000 + i as u64,
            );
        }
        assert_eq!(f.map_frag.get(&key).unwrap().queues.len(), MAX_FRAG_QUEUES);
        assert_eq!(f.capture_health().frag_refused, 1);
        assert_eq!(
            f.frag_queues[0].load(Ordering::Relaxed),
            MAX_FRAG_QUEUES as u64
        );
        // Each queue holds its own copies (the stale one all nine, the one
        // the k-th window fragment opened 9 - k), and gives them back on its
        // timer.
        let max = MAX_FRAG_QUEUES as u64;
        let held = 1 + max + (2..=max).sum::<u64>();
        assert_eq!(f.frag_held[0].load(Ordering::Relaxed), held);
        f.prune_frags(1_000_000_000 + 33_000_000);
        assert_eq!(
            f.map_frag.get(&key).unwrap().queues.len(),
            MAX_FRAG_QUEUES - 1
        );
        f.prune_frags(1_000_000_000 + 64_000_000);
        assert!(f.map_frag.is_empty() && f.frag_peers.is_empty());
        for counter in [&f.frag_held[0], &f.frag_kept[0], &f.frag_queues[0]] {
            assert_eq!(counter.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn a_refused_ipv6_fragment_starts_its_queue_s_timer() {
        // A refused fragment (24-38, M) at 0, the head at +50 s: the kernel
        // times the queue from the refused fragment (Linux 6.12 expires it at
        // +61.26 s), and a fresh 32/8 datagram then completes.
        let seg = real_syn(true, 41_151, &[]);
        let piece = |off, len, more| v6_piece(&[], TCP, &seg, 0x78, (off, len, more));
        let f = fp(60);
        at_ms(&f, &piece(24, 14, true), 0);
        at_ms(&f, &piece(0, 24, true), 50_000);
        at_ms(&f, &piece(0, 32, true), 61_260);
        at_ms(&f, &piece(32, 8, false), 61_261);
        assert!(f.lookup_exact(IpAddr::V6(EXT_SRC6), 41_151).is_some());
        // The empty queues refused fragments leave count against the budget.
        let limits = FragLimits {
            max_queues: [2; 2],
            ..FragLimits::DEFAULT
        };
        let f = P0fFp::new(60, limits);
        for id in 0..3 {
            f.ingest_ethernet(&v6_piece(&[], TCP, &seg, id, (24, 14, true)), 1);
        }
        assert_eq!(f.map_frag.len(), 2);
        assert_eq!(f.capture_health().frag_refused, 1);
    }

    #[test]
    fn a_source_s_other_fragments_restart_its_ipv4_queue() {
        // ipfrag_max_dist 64: 64 other fragments of the source, of any
        // protocol, between a decoy head and the real head purge the decoy; 63
        // do not, and the decoy spoils the checksum.
        let seg = real_syn(false, 41_161, &[]);
        let decoy = real_syn(false, 41_162, &[]);
        for (n, proto, recorded) in [
            (64, TCP, true),
            (63, TCP, false),
            (64, UDP, true),
            (63, UDP, false),
        ] {
            let f = fp(60);
            let mut frames = vec![v4_piece(&decoy, 0x4270, 0, 8, true)];
            frames.extend((0..n).map(|i| v4_piece_of(proto, &seg, 0x5000 + i, (8, 8, true))));
            frames.extend(v4_split(&seg, 0x4270, &[8]));
            let rec = frag_record(&f, &frames, 41_161);
            assert_eq!(rec.is_some(), recorded, "{n} {proto}");
            // The count lives as long as the source's queues: the decoy's
            // completed, the TCP fragments' are open.
            assert_eq!(f.frag_peers.len(), usize::from(proto == TCP), "{n} {proto}");
            f.prune_frags(1_000_000_000 + 33_000_000);
            assert!(f.frag_peers.is_empty());
        }
        // The purge restarts the queue's timer: a tail 40 s after the decoy
        // and 25 s after the purge completes it.
        let f = fp(60);
        at_ms(&f, &v4_piece(&decoy, 0x4271, 0, 8, true), 0);
        for i in 0..65 {
            at_ms(&f, &v4_piece(&seg, 0x5100 + i, 8, 8, true), 15_000);
        }
        at_ms(&f, &v4_piece(&seg, 0x4271, 0, 8, true), 15_000);
        at_ms(&f, &v4_piece(&seg, 0x4271, 8, 32, false), 40_000);
        assert!(f.lookup_exact(IpAddr::V4(EXT_SRC4), 41_161).is_some());
        // IPv6 has no such rule.
        let seg = real_syn(true, 41_163, &[]);
        let decoy = real_syn(true, 41_164, &[]);
        let f = fp(60);
        let mut frames = vec![v6_piece(&[], TCP, &decoy, 0x79, (0, 24, true))];
        frames.extend((0..70).map(|i| v6_piece(&[], TCP, &seg, 0x100 + i, (24, 8, true))));
        frames.extend(v6_split(&[], TCP, &seg, &[24]).into_iter().map(|mut p| {
            p[14 + 40 + 7] = 0x79;
            p
        }));
        assert!(frag_record(&f, &frames, 41_163).is_none());
        assert!(f.frag_peers.is_empty());
    }

    #[test]
    fn a_datagram_to_another_port_completes_and_gives_its_share_back() {
        // The kernel completes and frees a datagram to any port at once, so
        // its fragments may not stay in the budget here: with the first
        // fragment captured (IPV4_FRAGMENTS) the queue completes as foreign.
        let limits = FragLimits {
            max_frags: [2; 2],
            ..FragLimits::DEFAULT
        };
        let f = P0fFp::new(60, limits);
        let mut ssh = real_syn(false, 41_131, &[]);
        ssh[2..4].copy_from_slice(&22u16.to_be_bytes());
        for id in 0..50 {
            let [head, tail] = <[_; 2]>::try_from(v4_split(&ssh, id, &[8])).unwrap();
            f.ingest_ethernet(&tail, 1);
            f.ingest_ethernet(&head, 2);
        }
        assert!(f.map_frag.is_empty());
        assert_eq!(f.capture_health().frag_refused, 0);
        assert_eq!(f.frag_held[0].load(Ordering::Relaxed), 0);
        let seg = real_syn(false, 41_132, &[]);
        assert!(frag_record(&f, &v4_split(&seg, 0x4254, &[8]), 41_132).is_some());
        // Tails whose first fragment never comes stay, and the third overflows
        // it.
        for id in 100..103 {
            f.ingest_ethernet(&v4_split(&ssh, id, &[8])[1], 3);
        }
        assert_eq!(f.capture_health().frag_refused, 1);
    }

    #[test]
    fn fragments_to_another_host_are_not_reassembled() {
        let pieces = v4_split(&real_syn(false, 41_111, &[]), 0x4252, &[8]);
        let f = fp(60);
        *f.local_addrs.write().unwrap() = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))];
        assert!(frag_record(&f, &pieces, 41_111).is_none());
        assert!(f.map_frag.is_empty());
        f.local_addrs.write().unwrap().push(IpAddr::V4(EXT_DST4));
        assert!(frag_record(&f, &pieces, 41_111).is_some());
    }

    #[test]
    fn fragmentation_is_a_crafted_syn_tell() {
        // nmap -sS -f: MSS only, window 1024, in fragments.
        let mut seg = real_syn(false, 41_121, &[]);
        seg.truncate(24);
        seg[12] = 6 << 4;
        seg[14..16].copy_from_slice(&1024u16.to_be_bytes());
        seg[16..18].fill(0);
        let sum = fold(
            word_sum(&seg)
                + pseudo_header_sum(
                    FragKey {
                        src: IpAddr::V4(EXT_SRC4),
                        dst: IpAddr::V4(EXT_DST4),
                        id: 0,
                    },
                    24,
                ),
        );
        seg[16..18].copy_from_slice(&(!sum).to_be_bytes());
        let rec = frag_record(&fp(60), &v4_split(&seg, 0x4253, &[8]), 41_121);
        assert_eq!(rec.map(|r| r.label), Some(Label::BotScanner));
        let whole = v4_piece(&seg, 0x4253, 0, seg.len(), false);
        assert_eq!(
            frag_record(&fp(60), &[whole], 41_121).map(|r| r.label),
            Some(Label::SparseSyn)
        );
    }

    /// Every case `tests/fixtures/linux612_fragment_cases.jsonl` holds was sent
    /// to a listener on Linux 6.12.113; `accepted` says whether the kernel
    /// answered with a SYN-ACK. The sniffer must make a record exactly then.
    /// Frames go 1 µs apart, or `gap_us` (the wait before each, as sent).
    #[test]
    fn every_measured_fragment_case_completes_as_linux_does() {
        let cases = include_str!("../tests/fixtures/linux612_fragment_cases.jsonl");
        for line in cases.lines() {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let name = case["case"].as_str().unwrap();
            let f = fp(60);
            let mut cap_us = 1_000;
            for (i, frame) in case["frames"].as_array().unwrap().iter().enumerate() {
                cap_us += case["gap_us"][i].as_u64().unwrap_or(1);
                f.ingest_ethernet(&fixture(frame.as_str().unwrap()), cap_us);
            }
            let ip: IpAddr = if case["v6"] == true {
                "fd00::8"
            } else {
                "10.8.8.8"
            }
            .parse()
            .unwrap();
            let rec = f.lookup_exact(ip, case["port"].as_u64().unwrap() as u16);
            assert_eq!(rec.is_some(), case["accepted"] == true, "{name}");
            let whole = name.contains("atomic") || name.contains("NAT64");
            assert!(rec.is_none_or(|r| r.sig.fragmented != whole), "{name}");
        }
    }

    /// Every case `tests/fixtures/linux612_decoy_syn_cases.jsonl` holds: a
    /// Linux 6.12 client's `connect()` and Windows-layout decoy SYNs with other
    /// ISNs from a raw socket on the same port, to a listener, as the sniffer's
    /// filter keeps them. `isn` is the SYN whose ISN the accepted connection's
    /// SYN-ACK acknowledged, `rtt_us` the gap from its last copy to the ACK.
    /// The record keeps that SYN, wherever the decoys fell.
    #[test]
    fn every_measured_decoy_syn_case_keeps_the_syn_linux_answered() {
        let cases = include_str!("../tests/fixtures/linux612_decoy_syn_cases.jsonl");
        let ip = IpAddr::V4(Ipv4Addr::new(10, 79, 0, 2));
        for line in cases.lines() {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let name = case["case"].as_str().unwrap();
            let f = fp(60);
            let mut cap_us = 1_000_000;
            for (i, frame) in case["frames"].as_array().unwrap().iter().enumerate() {
                cap_us += case["gap_us"][i].as_u64().unwrap();
                f.ingest_ethernet(&fixture(frame.as_str().unwrap()), cap_us);
            }
            let rec = f
                .lookup_exact(ip, case["port"].as_u64().unwrap() as u16)
                .unwrap();
            assert_eq!(u64::from(rec.isn), case["isn"].as_u64().unwrap(), "{name}");
            assert_eq!(rec.label, Label::UnixOk, "{name}");
            assert_eq!(
                u64::from(rec.rtt_us),
                case["rtt_us"].as_u64().unwrap(),
                "{name}"
            );
            assert_eq!(f.lookup_ip_last(ip).unwrap().isn, rec.isn, "{name}");
            // Only a decoy after the ACK is still kept, waiting for an ACK
            // of its own.
            let late = name.contains("after the ACK");
            assert_eq!(f.map_syn_pending.len(), usize::from(late), "{name}");
            let health = f.capture_health();
            assert!(health.syns_other_isn >= 1, "{name}");
            let decoy_first = name.contains("first");
            assert_eq!(health.syns_picked_by_ack, u64::from(decoy_first), "{name}");
        }
    }

    /// The relay clock's tests: one client connection to `dport`, replayed
    /// through `ingest_ethernet` from `ip`. TSvals tick every `tick_us` from
    /// `RELAY_TS0` at the SYN (`None`: no timestamp option, as Windows).
    #[derive(Clone, Copy)]
    struct RelayConn<'a> {
        f: &'a P0fFp,
        ip: IpAddr,
        port: u16,
        dport: u16,
        tick_us: Option<u64>,
        t0: u64,
        seq: u32,
    }

    const RELAY_TS0: u32 = 3_000_000_000;
    const RELAY_ISN: u32 = 1_000;
    /// The server's ISN + 1.
    const SRV: u32 = 2_000;

    impl<'a> RelayConn<'a> {
        fn open(f: &'a P0fFp, ip: IpAddr, port: u16, tick_us: Option<u64>) -> Self {
            Self::open_to(f, ip, port, 443, tick_us)
        }

        fn open_to(f: &'a P0fFp, ip: IpAddr, port: u16, dport: u16, tick_us: Option<u64>) -> Self {
            let c = RelayConn {
                f,
                ip,
                port,
                dport,
                tick_us,
                t0: 1_000_000_000,
                seq: RELAY_ISN,
            };
            c.frame(0, 0, None, 0, &[], |b| b.syn(), true);
            RelayConn {
                seq: RELAY_ISN + 1,
                ..c
            }
        }

        fn tsval(&self, sent: u64) -> Option<u32> {
            self.tick_us
                .map(|tick| RELAY_TS0.wrapping_add((sent / tick) as u32))
        }

        #[allow(clippy::too_many_arguments)]
        fn frame(
            &self,
            at: u64,
            sent: u64,
            ack: Option<u32>,
            seq: u32,
            payload: &[u8],
            flags: impl FnOnce(
                etherparse::PacketBuilderStep<etherparse::TcpHeader>,
            ) -> etherparse::PacketBuilderStep<etherparse::TcpHeader>,
            syn: bool,
        ) -> Vec<u8> {
            let out = self.build(sent, ack, seq, payload, flags, syn);
            self.f.ingest_ethernet(&out, self.t0 + at);
            out
        }

        fn build(
            &self,
            sent: u64,
            ack: Option<u32>,
            seq: u32,
            payload: &[u8],
            flags: impl FnOnce(
                etherparse::PacketBuilderStep<etherparse::TcpHeader>,
            ) -> etherparse::PacketBuilderStep<etherparse::TcpHeader>,
            syn: bool,
        ) -> Vec<u8> {
            use etherparse::{PacketBuilder, TcpOptionElement as O};
            let eth = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
            let ip = match self.ip {
                IpAddr::V4(a) => eth.ipv4(a.octets(), [198, 51, 100, 1], 52),
                IpAddr::V6(a) => eth.ipv6(a.octets(), EXT_DST6.octets(), 52),
            };
            let tcp = ip.tcp(
                self.port,
                self.dport,
                if syn { RELAY_ISN } else { seq },
                64_240,
            );
            let tcp = match ack {
                Some(n) => flags(tcp.ack(n)),
                None => flags(tcp),
            };
            let opts = match (self.tsval(sent), syn) {
                (Some(ts), true) => vec![
                    O::MaximumSegmentSize(1460),
                    O::SelectiveAcknowledgementPermitted,
                    O::Timestamp(ts, 0),
                    O::Noop,
                    O::WindowScale(7),
                ],
                (None, true) => vec![
                    O::MaximumSegmentSize(1460),
                    O::Noop,
                    O::WindowScale(8),
                    O::Noop,
                    O::Noop,
                    O::SelectiveAcknowledgementPermitted,
                ],
                (Some(ts), false) => vec![O::Noop, O::Noop, O::Timestamp(ts, 77)],
                (None, false) => Vec::new(),
            };
            let tcp = tcp.options(&opts).unwrap();
            let mut out = Vec::with_capacity(tcp.size(payload.len()));
            tcp.write(&mut out, payload).unwrap();
            out
        }

        /// A segment arriving `at` µs after the SYN, stamped when it was
        /// `sent`, acknowledging `ack` with `len` payload bytes.
        fn sent(&mut self, at: u64, sent: u64, ack: u32, len: usize) -> Vec<u8> {
            let seq = self.seq;
            self.seq = seq.wrapping_add(len as u32);
            self.frame(at, sent, Some(ack), seq, &vec![0x16; len], |b| b, false)
        }

        /// A segment stamped as it arrived (no queue on the way).
        fn at(&mut self, at: u64, ack: u32, len: usize) -> Vec<u8> {
            self.sent(at, at, ack, len)
        }

        /// [`Self::at`] as one GRO-merged frame cut by the snaplen.
        fn cut_at(&mut self, at: u64, ack: u32, len: usize) {
            let seq = self.seq;
            self.seq = seq.wrapping_add(len as u32);
            let frame = self.build(at, Some(ack), seq, &vec![0x17; len], |b| b, false);
            self.f.ingest_ethernet(cut(&frame, SNAPLEN), self.t0 + at);
        }

        fn timing(&self) -> Option<RelayTiming> {
            self.f.lookup_relay_exact(self.ip, self.port)
        }

        /// The handshake ACK at `rtt`, the hello after `gap`, two pure ACKs
        /// over a three-segment flight one `rtt` later, and the reply
        /// `hidden` after the last: what a direct client (or a relay with
        /// those legs) sends. Returns the reply's arrival.
        fn exchange(&mut self, rtt: u64, gap: u64, hidden: u64) -> u64 {
            self.at(rtt, SRV, 0);
            let hello = rtt + gap;
            self.at(hello, SRV, 517);
            let flight = hello + rtt;
            self.at(flight, SRV + 2_896, 0);
            self.at(flight + 100, SRV + 4_000, 0);
            let reply = flight + 100 + hidden;
            self.at(reply, SRV + 4_000, 80);
            reply
        }
    }

    /// The timing without its capture time.
    fn values(t: Option<RelayTiming>) -> Option<(Option<u32>, Option<u32>, bool)> {
        t.map(|t| (t.hello_gap_us, t.hidden_us, t.stamped))
    }

    #[test]
    fn a_direct_client_answers_within_its_own_processing_time() {
        for ip in [IpAddr::V4(CLIENT), IpAddr::V6(EXT_SRC6)] {
            let f = fp(90);
            // A microsecond clock, so the bound leaves the arrival values.
            let mut c = RelayConn::open(&f, ip, 50_200, Some(1));
            c.exchange(60_000, 300, 3_000);
            let t = c.timing().unwrap();
            assert_eq!(
                values(Some(t)),
                Some((Some(300), Some(3_000), true)),
                "{ip}"
            );
            assert!(f.is_fresh(t.captured_at));
            assert_eq!(crate::geo_rtt::relay_class(Some(&t)), "near");
        }
    }

    #[test]
    fn relays_that_terminate_tcp_show_their_hidden_legs() {
        let f = fp(90);
        // A CONNECT relay: the hello waits for its upstream connect, the
        // reply for the leg behind it; a 1 kHz clock advancing with them.
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_201, Some(1_000));
        c.exchange(60_000, 300_000, 300_000);
        assert_eq!(
            values(c.timing()),
            Some((Some(300_000), Some(300_000), true))
        );
        assert_eq!(
            crate::geo_rtt::relay_class(c.timing().as_ref()),
            "relay_far"
        );
        // A relay that confirms before it connects: only the reply lags.
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_202, Some(1));
        c.exchange(60_000, 500, 300_000);
        assert_eq!(values(c.timing()), Some((Some(500), Some(300_000), true)));
        assert_eq!(crate::geo_rtt::relay_class(c.timing().as_ref()), "tls_only");
    }

    #[test]
    fn the_client_s_timestamps_remove_an_uplink_queue() {
        // An uplink that lets pure ACKs pass its queue: the hello and the
        // reply arrive 400 ms after the client sent them.
        let shape = |tick: Option<u64>, port| {
            let f = fp(90);
            let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), port, tick);
            c.at(60_000, SRV, 0);
            c.sent(460_300, 60_300, SRV, 517);
            c.at(520_300, SRV + 2_896, 0);
            c.at(520_400, SRV + 4_000, 0);
            c.sent(923_400, 523_400, SRV + 4_000, 80);
            c.timing().unwrap()
        };
        let t = shape(Some(1_000), 50_203);
        assert!(t.stamped);
        assert!(t.hello_gap_us.unwrap() <= 1_000, "{t:?}");
        assert!(t.hidden_us.unwrap() <= 4_000, "{t:?}");
        assert_eq!(crate::geo_rtt::relay_class(Some(&t)), "near");
        // Without timestamps the raw values stay, and say so.
        let t = shape(None, 50_204);
        assert_eq!(values(Some(t)), Some((Some(400_300), Some(403_000), false)));
        assert_eq!(crate::geo_rtt::relay_class(Some(&t)), "nots_relay_far");
    }

    #[test]
    fn a_near_client_s_timestamps_still_remove_its_uplink_queue() {
        // 20 ms away a 1 kHz clock spans 20 ticks over the handshake. Data
        // waits 300 ms behind an upload while pure ACKs pass; the hello left
        // 5 ms after the ACK, the reply 8 ms after its pure ACK.
        let f = fp(90);
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_209, Some(1_000));
        c.at(20_000, SRV, 0);
        c.sent(325_000, 25_000, SRV, 517);
        c.at(345_000, SRV + 2_896, 0);
        c.at(345_100, SRV + 4_000, 0);
        c.sent(653_100, 353_100, SRV + 4_000, 80);
        let t = c.timing().unwrap();
        assert!(t.stamped);
        assert!(t.hello_gap_us.unwrap() <= 6_000, "{t:?}");
        assert!(t.hidden_us.unwrap() <= 9_000, "{t:?}");
        assert_eq!(crate::geo_rtt::relay_class(Some(&t)), "near");
        // A relay as near keeps its 70 ms legs.
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_219, Some(1_000));
        c.exchange(20_000, 70_000, 70_000);
        assert_eq!(values(c.timing()), Some((Some(70_000), Some(70_000), true)));
        assert_eq!(crate::geo_rtt::relay_class(c.timing().as_ref()), "relay");
    }

    #[test]
    fn a_reply_carrying_the_acknowledgement_reads_no_hidden_round_trip() {
        let f = fp(90);
        // The reply acknowledges more than the last pure ACK did.
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_205, Some(1));
        c.at(60_000, SRV, 0);
        c.at(60_300, SRV, 517);
        c.at(120_300, SRV + 2_896, 0);
        c.at(420_300, SRV + 4_000, 80);
        assert_eq!(values(c.timing()), Some((Some(300), Some(0), true)));
        // No pure ACK before the reply (a Windows delayed ACK rides on it).
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_206, None);
        c.at(60_000, SRV, 0);
        c.at(60_300, SRV, 517);
        c.at(420_300, SRV + 4_000, 80);
        assert_eq!(values(c.timing()), Some((Some(300), Some(0), false)));
        // The handshake ACK carried by the hello.
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_207, Some(1));
        c.at(60_000, SRV, 517);
        c.at(120_000, SRV + 4_000, 0);
        c.at(122_000, SRV + 4_000, 80);
        assert_eq!(values(c.timing()), Some((Some(0), Some(2_000), true)));
    }

    #[test]
    fn a_retransmitted_syn_ack_or_flight_does_not_move_either_value() {
        // Karn: the SYN-ACK was resent (the listener's mark) and the flight's
        // last segment too. The client's duplicate ACK does not advance; the
        // ACK that completed the flight is the reference.
        let f = fp(90);
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_208, Some(1_000));
        f.void_rtt(IpAddr::V4(CLIENT), 50_208);
        c.at(1_060_000, SRV, 0);
        c.at(1_060_300, SRV, 517);
        c.at(1_120_300, SRV + 2_896, 0);
        c.at(1_120_400, SRV + 2_896, 0);
        c.at(1_420_400, SRV + 4_000, 0);
        c.at(1_423_400, SRV + 4_000, 80);
        let t = c.timing().unwrap();
        assert!(t.stamped);
        assert!(t.hello_gap_us.unwrap() <= 1_000, "{t:?}");
        assert!((2_000..=4_000).contains(&t.hidden_us.unwrap()), "{t:?}");
        // The handshake's clock reading still holds: 1060 ticks over 1.06 s.
        let clock = *f
            .map_relay
            .get(&IpPort {
                ip: IpAddr::V4(CLIENT),
                port: 50_208,
            })
            .unwrap();
        assert_eq!(clock.tick_us(), 1_000);
    }

    #[test]
    fn the_tick_is_read_over_the_handshake() {
        let clock = |rtt_us: u64, ticks: u32| RelayClock {
            syn_us: 5_000_000,
            syn_tsval: Some(u32::MAX - 10),
            est_us: 5_000_000 + rtt_us,
            est_tsval: Some((u32::MAX - 10).wrapping_add(ticks)),
            ..Default::default()
        };
        // 1 kHz over 60 ms, a microsecond clock, a clamp at both ends.
        assert_eq!(clock(60_000, 60).tick_us(), 1_000);
        assert_eq!(clock(60_000, 60_000).tick_us(), 1);
        assert_eq!(clock(60_000, 600_000).tick_us(), 1);
        assert_eq!(clock(3_000_000, 30).tick_us(), RELAY_FALLBACK_TICK_US);
        // Under 30 ticks the longest tick that fits: a 1 kHz clock 20 ms or
        // 2 ms away, a 100 Hz one at 60 ms (clamped).
        assert_eq!(clock(20_000, 20).tick_us(), 1_052);
        assert_eq!(clock(2_500, 2).tick_us(), 2_500);
        assert_eq!(clock(60_000, 6).tick_us(), RELAY_FALLBACK_TICK_US);
        // Under 2 ticks, backwards, or no timestamps: the slowest clock.
        assert_eq!(clock(1_500, 1).tick_us(), RELAY_FALLBACK_TICK_US);
        assert_eq!(clock(60_000, 0).tick_us(), RELAY_FALLBACK_TICK_US);
        assert_eq!(
            clock(60_000, u32::MAX - 5).tick_us(),
            RELAY_FALLBACK_TICK_US
        );
        let none = RelayClock {
            syn_tsval: None,
            ..clock(60_000, 60)
        };
        assert_eq!(none.tick_us(), RELAY_FALLBACK_TICK_US);
        // A backwards or wrapped TSval delta keeps the arrival value.
        let c = clock(60_000, 60);
        assert_eq!(c.bound(300_000, Some(10), Some(5)), 300_000);
        assert_eq!(c.bound(300_000, Some(10), Some(10 + (1 << 31))), 300_000);
        assert_eq!(c.bound(300_000, Some(u32::MAX), Some(299)), 300_000);
        assert_eq!(c.bound(300_000, Some(u32::MAX), Some(9)), 10_000);
        assert_eq!(c.bound(300_000, None, Some(9)), 300_000);
        // The bound never raises a value.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..10_000 {
            let c = clock(next() % 2_000_000, next() as u32);
            let arrival = next() % 5_000_000;
            let (a, b) = (next() as u32, next() as u32);
            assert!(u64::from(c.bound(arrival, Some(a), Some(b))) <= arrival);
        }
        // Under 30 ticks a clock is never under-read, whatever its phase at
        // the SYN, so a relay's legs stay.
        for _ in 0..10_000 {
            let period = 1 + next() % RELAY_FALLBACK_TICK_US;
            let phase = next() % period;
            let span = 1 + next() % (30 * period);
            let ticks = (phase + span) / period - phase / period;
            if (2..30).contains(&ticks) {
                let tick = clock(span, ticks as u32).tick_us();
                assert!(tick >= period, "{period} {phase} {span} {tick}");
            }
        }
    }

    #[test]
    fn the_relay_clock_reads_only_its_own_connection() {
        let f = fp(90);
        let ip = IpAddr::V4(CLIENT);
        // A SYN alone creates no clock.
        let mut c = RelayConn::open(&f, ip, 50_210, Some(1));
        assert!(f.map_relay.is_empty());
        c.at(60_000, SRV, 0);
        assert!(!f.relay_pending(ip, 50_210));
        c.at(60_300, SRV, 517);
        assert!(f.relay_pending(ip, 50_210));
        // The open state: the gap so far, no hidden round trip.
        assert_eq!(values(c.timing()), Some((Some(300), None, true)));
        assert_eq!(crate::geo_rtt::relay_class(c.timing().as_ref()), "pend");
        // A copy of its own SYN after the ACK (duplicated or reordered on
        // the path) opens nothing and leaves the clock running.
        c.frame(60_400, 0, None, 0, &[], |b| b.syn(), true);
        assert_eq!(values(c.timing()), Some((Some(300), None, true)));
        assert!(f.relay_pending(ip, 50_210));
        // A window update and a reordered older ACK leave the reference.
        c.at(120_300, SRV + 4_000, 0);
        c.at(121_000, SRV + 4_000, 0);
        c.at(121_100, SRV + 2_000, 0);
        // FIN and RST are not the reply.
        let fin = c.seq;
        c.frame(
            122_000,
            122_000,
            Some(SRV + 4_000),
            fin,
            &[1; 24],
            |b| b.fin(),
            false,
        );
        c.frame(
            122_000,
            122_000,
            Some(SRV + 4_000),
            fin,
            &[1; 24],
            |b| b.rst(),
            false,
        );
        assert!(f.relay_pending(ip, 50_210));
        c.at(123_300, SRV + 4_000, 80);
        assert!(!f.relay_pending(ip, 50_210));
        assert_eq!(values(c.timing()), Some((Some(300), Some(3_000), true)));
        // Frozen after the reply.
        c.at(900_000, SRV + 9_000, 0);
        c.at(950_000, SRV + 9_000, 300);
        assert_eq!(values(c.timing()), Some((Some(300), Some(3_000), true)));
        // Never a per-IP fallback.
        assert_eq!(f.lookup_relay_exact(ip, 50_211), None);
        assert!(!f.relay_pending(ip, 50_211));
        // So does a copy of its own SYN after the reply; another handshake
        // on the key (port reuse, a decoy) ends the clock.
        c.frame(950_100, 0, None, 0, &[], |b| b.syn(), true);
        assert_eq!(values(c.timing()), Some((Some(300), Some(3_000), true)));
        let reuse = RELAY_ISN.wrapping_add(77_000);
        c.frame(950_200, 950_200, None, reuse, &[], |b| b.syn(), false);
        assert_eq!(c.timing(), None);
        // Expiry with the sniffer TTL, and cleanup removes it.
        let mut c = RelayConn::open(&f, ip, 50_212, Some(1));
        c.exchange(60_000, 300, 3_000);
        let key = IpPort { ip, port: 50_212 };
        f.map_relay.get_mut(&key).unwrap().ts = now_epoch_secs() - 91;
        assert_eq!(c.timing(), None);
        assert!(!f.relay_pending(ip, 50_212));
        f.cleanup();
        assert!(!f.map_relay.contains_key(&key));
    }

    #[test]
    fn ports_80_and_8443_and_our_own_connections_are_not_timed() {
        let f = fp(90);
        let ip = IpAddr::V4(CLIENT);
        for dport in [80, 8443] {
            let mut c = RelayConn::open_to(&f, ip, 50_220 + dport % 10, dport, Some(1));
            c.exchange(60_000, 300, 3_000);
        }
        assert!(f.map_relay.is_empty());
        // An 8443 segment from the 443 connection's source port.
        let mut c = RelayConn::open(&f, ip, 50_223, Some(1));
        c.at(60_000, SRV, 0);
        c.at(60_300, SRV, 517);
        let other = RelayConn { dport: 8443, ..c };
        other.frame(
            70_000,
            70_000,
            Some(SRV + 4_000),
            c.seq,
            &[1; 80],
            |b| b,
            false,
        );
        assert!(f.relay_pending(ip, 50_223));
        // This host's own connection to a server's 443 matches the filter.
        if let Ok(mut local) = f.local_addrs.write() {
            local.push(ip);
        }
        let mut c = RelayConn::open(&f, ip, 50_224, Some(1));
        c.exchange(60_000, 300, 3_000);
        assert_eq!(c.timing(), None);
    }

    #[test]
    fn our_sequence_numbers_wrap() {
        let f = fp(90);
        let ip = IpAddr::V4(CLIENT);
        let mut c = RelayConn::open(&f, ip, 50_230, Some(1));
        let srv = u32::MAX - 1_000;
        c.at(60_000, srv, 0);
        c.at(60_300, srv, 517);
        c.at(120_300, srv.wrapping_add(2_896), 0);
        // Not after the latest: reordered, it does not move the reference.
        c.at(120_350, srv.wrapping_add(1_448), 0);
        c.at(123_300, srv.wrapping_add(2_896), 80);
        assert_eq!(values(c.timing()), Some((Some(300), Some(3_000), true)));
        assert!(seq_after(3, u32::MAX - 3) && !seq_after(u32::MAX - 3, 3));
    }

    #[test]
    fn a_late_reply_is_not_read() {
        let f = fp(90);
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_231, Some(1));
        c.at(60_000, SRV, 0);
        c.at(60_300, SRV, 517);
        c.at(120_300, SRV + 4_000, 0);
        // The reply was missed; a request 3 s after the hello is not it.
        c.at(3_060_400, SRV + 4_000, 80);
        assert_eq!(values(c.timing()), Some((Some(300), None, true)));
        assert_eq!(crate::geo_rtt::relay_class(c.timing().as_ref()), "pend");
        // A missed hello gives no gap.
        let mut c = RelayConn::open(&f, IpAddr::V4(CLIENT), 50_232, Some(1));
        c.at(60_000, SRV, 0);
        c.at(120_300, SRV + 4_000, 80);
        assert_eq!(values(c.timing()), Some((None, None, false)));
        assert_eq!(crate::geo_rtt::relay_class(c.timing().as_ref()), "-");
    }

    #[test]
    fn a_hello_and_a_reply_cut_by_the_snaplen_are_still_read() {
        let f = fp(90);
        let ip = IpAddr::V4(CLIENT);
        let mut whole = RelayConn::open(&f, ip, 50_240, Some(1));
        whole.at(60_000, SRV, 0);
        whole.at(60_300, SRV, 5_000);
        whole.at(120_300, SRV + 4_000, 0);
        whole.at(123_300, SRV + 4_000, 5_000);
        // The same bursts GRO-merged: libpcap hands over the first bytes.
        let g = fp(90);
        let mut cut_conn = RelayConn::open(&g, ip, 50_240, Some(1));
        cut_conn.at(60_000, SRV, 0);
        cut_conn.cut_at(60_300, SRV, 5_000);
        cut_conn.at(120_300, SRV + 4_000, 0);
        assert!(g.relay_pending(ip, 50_240));
        cut_conn.cut_at(123_300, SRV + 4_000, 5_000);
        assert_eq!(values(cut_conn.timing()), values(whole.timing()));
        assert_eq!(
            values(cut_conn.timing()),
            Some((Some(300), Some(3_000), true))
        );
        // A cut UDP/443 frame is counted.
        let datagram = udp_frame(50_241, &[0xc0; 5_000]);
        g.ingest_ethernet(cut(&datagram, SNAPLEN), 1);
        assert_eq!(g.capture_health().quic_truncated_datagrams, 1);
    }

    #[test]
    fn capture_stats_count_each_connection_s_own_class_once() {
        let f = fp(90);
        let ip = IpAddr::V4(CLIENT);
        assert!(f.period_totals().line().ends_with(" tls_relay=none"));
        for port in [50_250, 50_251] {
            RelayConn::open(&f, ip, port, Some(1)).exchange(60_000, 300, 3_000);
        }
        let mut relay = RelayConn::open(&f, ip, 50_252, Some(1_000));
        relay.exchange(60_000, 300_000, 300_000);
        // Later segments of a frozen connection count nothing.
        relay.at(2_000_000, SRV + 9_000, 400);
        let totals = f.period_totals();
        assert!(
            totals.line().ends_with(" tls_relay=near:2,relay_far:1"),
            "{}",
            totals.line()
        );
        let mut ps = PeriodState::default();
        let first = f.close_period(&mut ps, 900, now_epoch_secs());
        assert_eq!(first.tls_relay.iter().sum::<u64>(), 3);
        RelayConn::open(&f, ip, 50_253, None).exchange(60_000, 300, 3_000);
        let second = f.close_period(&mut ps, 900, now_epoch_secs());
        assert!(
            second.line().ends_with(" tls_relay=nots_near:1"),
            "{}",
            second.line()
        );
    }

    fn collect(
        f: &P0fFp,
        ip: IpAddr,
        port: u16,
        version: http::Version,
    ) -> crate::bot_score::ServerSignals {
        crate::bot_score::collect_server_signals(
            f,
            &crate::geo_rtt::GeoDb::disabled(),
            &crate::asn::AsnDb::disabled(),
            std::net::SocketAddr::new(ip, port),
            version,
            None,
            Some("curl/8.14.1"),
            false,
            crate::honeypot::HpSummary::default(),
            String::new(),
        )
    }

    #[test]
    fn the_own_tls_relay_needs_this_tcp_connection_s_hello() {
        let f = fp(90);
        let ip = IpAddr::V4(CLIENT);
        let hello = hex::decode(CH_TLS12).unwrap();
        let mut c = RelayConn::open(&f, ip, 50_260, Some(1_000));
        c.exchange(60_000, 300_000, 300_000);
        // No hello read on the connection: nothing to time it against.
        let s = collect(&f, ip, 50_260, http::Version::HTTP_2);
        assert_eq!(
            (s.hello_gap_ms, s.tls_hidden_rtt_ms, s.tls_relay_own),
            (None, None, "-")
        );
        tcp_hello(&f, ip, 50_260, &hello);
        let s = collect(&f, ip, 50_260, http::Version::HTTP_2);
        assert_eq!(
            (s.hello_gap_ms, s.tls_hidden_rtt_ms),
            (Some(300.0), Some(300.0))
        );
        assert_eq!((s.tls_relay_own, s.tls_relay_page), ("relay_far", "-"));
        // Over HTTP/3 the port is a UDP one: the TCP clock under the same
        // number is another socket's.
        let s = collect(&f, ip, 50_260, http::Version::HTTP_3);
        assert_eq!(
            (s.hello_gap_ms, s.tls_hidden_rtt_ms, s.tls_relay_own),
            (None, None, "-")
        );
        let shown = serde_json::to_value(collect(&f, ip, 50_260, http::Version::HTTP_2)).unwrap();
        assert_eq!(shown["tls_relay_own"], "relay_far");
        assert_eq!(shown["hello_gap_ms"], 300.0);
        assert!(shown["ws_tls_hidden_rtt_ms"].is_null());
    }

    /// Log-only: every combination of relay values leaves the verdict as it
    /// was, `server` aside.
    #[test]
    fn the_tls_relay_classes_score_nothing() {
        let f = fp(90);
        let ip = IpAddr::V4(CLIENT);
        RelayConn::open(&f, ip, 50_261, Some(1)).at(60_000, SRV, 0);
        tcp_hello(&f, ip, 50_261, &hex::decode(CH_TLS12).unwrap());
        let base = collect(&f, ip, 50_261, http::Version::HTTP_2);
        let verdict = |s: crate::bot_score::ServerSignals, client| {
            let mut v =
                serde_json::to_value(crate::bot_score::merge(s, client, client.is_some())).unwrap();
            v.as_object_mut().unwrap().remove("server");
            v
        };
        let client: crate::bot_score::ClientSignals = serde_json::from_value(serde_json::json!({
            "js": {"webdriver": false, "plugins_count": 5, "languages": ["en-US"]}
        }))
        .unwrap();
        let classes = [
            "-",
            "pend",
            "near",
            "gap_only",
            "tls_only",
            "relay",
            "relay_far",
            "nots_relay_far",
        ];
        for client in [None, Some(&client)] {
            let before = verdict(base.clone(), client);
            for own in classes {
                for page in classes {
                    let mut s = base.clone();
                    (s.hello_gap_ms, s.tls_hidden_rtt_ms) = (Some(300.0), Some(300.0));
                    (s.ws_hello_gap_ms, s.ws_tls_hidden_rtt_ms) = (Some(300.0), Some(300.0));
                    (s.tls_relay_own, s.tls_relay_page) = (own, page);
                    assert_eq!(verdict(s, client), before, "{own}/{page}");
                }
            }
        }
    }
}
