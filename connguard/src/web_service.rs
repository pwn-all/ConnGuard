use axum::{
    Json, Router,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, get, get_service, post},
};
use axum_server::tls_rustls::RustlsConfig;
use bytes::Bytes;
use http_body::{Frame, SizeHint};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use subtle::ConstantTimeEq;

use serde_json::json;
use std::{
    fs,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, LazyLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::task;

use tower::{ServiceBuilder, limit::GlobalConcurrencyLimitLayer};
use tower_http::{
    compression::CompressionLayer, limit::RequestBodyLimitLayer, services::ServeDir,
    set_header::SetResponseHeaderLayer, timeout::TimeoutLayer,
};

#[derive(Clone, Copy)]
struct Ports {
    http: u16,
    https: u16,
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) fp: Arc<p0f_fp::P0fFp>,
    pub(crate) geo: crate::geo_rtt::GeoDb,
    /// IP → ASN / hosting-provider lookup for datacenter detection (fail-open).
    pub(crate) asn: crate::asn::AsnDb,
    /// DNS-leak resolver store (opt-in; populated by the authoritative responder).
    pub(crate) dns: Arc<crate::dns_probe::DnsProbe>,
    /// DNS-leak probe zone (e.g. `dns.verify.example.com`); `None` ⇒ feature off.
    pub(crate) dns_zone: Option<String>,
    /// Per-page-token request-timing tracker (rate + cadence regularity) for
    /// the page's delivered decoy tiles and admitted /me POSTs; nothing is
    /// keyed by IP.
    pub(crate) behavior: Arc<crate::behavior::BehaviorTracker>,
    /// Per-IP last time a real QUIC/HTTP-3 handshake was observed (epoch secs).
    /// Populated by the h3 listener; read to tell whether a client that claims a
    /// modern browser actually produced an HTTP/3 fingerprint.
    pub(crate) h3_seen: Arc<dashmap::DashMap<IpAddr, u64>>,
    /// Server-side honeypot-image download tracking (see [`Honeypot`]).
    pub(crate) honeypot: Arc<Honeypot>,
    /// v21 risk-model config (HMAC secret, salt, kill switches, retention).
    pub(crate) fp_cfg: Arc<crate::fp_v21::Config>,
    /// v21 short-retention temporal-linkage store.
    pub(crate) fp_temporal: Arc<crate::fp_v21::TemporalStore>,
    /// Per-token active application-layer RTT (three WebSocket `/ws` handshakes),
    /// used to unmask TCP-terminating proxies the passive TCP RTT can't see.
    pub(crate) app_rtt: Arc<crate::ws_rtt::AppRttStore>,
    /// Reverse DNS of recent visitors (off unless `RDNS_LOOKUPS=1` and
    /// `RDNS_RESOLVER` names our loopback resolver, see `rdns::resolver_from`).
    pub(crate) rdns: Arc<crate::rdns::RdnsCache>,
    /// ICMP echo to the address of a page's `/ws` connections (off unless
    /// `ICMP_PROBE=1`, see `icmp_probe`).
    pub(crate) icmp: Arc<crate::icmp_probe::IcmpProbe>,
    pub(crate) guard: Arc<crate::guard::Guard>,
    /// Path of the public diagnostic page, if it is served.
    pub(crate) public_check_path: Option<String>,
}

#[cfg(test)]
impl AppState {
    /// Production state minus the outside world: no packet capture (frames are
    /// replayed through `P0fFp::ingest_ethernet`), GeoIP/ASN lookups fail open,
    /// no DNS-leak zone, a fixed HMAC secret.
    pub(crate) fn for_tests() -> Self {
        AppState {
            fp: Arc::new(p0f_fp::P0fFp::detached(90)),
            geo: crate::geo_rtt::GeoDb::disabled(),
            asn: crate::asn::AsnDb::disabled(),
            dns: Arc::new(crate::dns_probe::DnsProbe::default()),
            dns_zone: None,
            behavior: Arc::new(crate::behavior::BehaviorTracker::default()),
            h3_seen: Arc::new(dashmap::DashMap::new()),
            honeypot: Arc::new(Honeypot::default()),
            fp_cfg: Arc::new(crate::fp_v21::Config::from_env(vec![7; 32])),
            fp_temporal: Arc::new(crate::fp_v21::TemporalStore::default()),
            app_rtt: Arc::new(crate::ws_rtt::AppRttStore::new()),
            rdns: Arc::new(crate::rdns::RdnsCache::disabled()),
            icmp: Arc::new(crate::icmp_probe::IcmpProbe::off(90)),
            guard: Arc::new(crate::guard::Guard::default()),
            public_check_path: Some("/".into()),
        }
    }
}

pub(crate) use crate::honeypot::Honeypot;
use crate::honeypot::{Scorer, VerdictBrief};

/// Window (seconds) within which a prior h3 handshake still "counts".
const H3_SEEN_TTL_SECS: u64 = 180;
const MAX_H3_SEEN_IPS: usize = 100_000;

impl AppState {
    /// Mark that `ip` just completed an HTTP/3 handshake.
    pub(crate) fn mark_h3(&self, ip: IpAddr) {
        let ip = canonical_ip(ip);
        let now = now_epoch_secs();
        if self.h3_seen.len() >= MAX_H3_SEEN_IPS && !self.h3_seen.contains_key(&ip) {
            expire_h3_seen(&self.h3_seen, now);
            if self.h3_seen.len() >= MAX_H3_SEEN_IPS {
                return; // fail open under a source-IP flood
            }
        }
        self.h3_seen.insert(ip, now);
    }
    /// Has `ip` produced an HTTP/3 handshake within the TTL window?
    pub(crate) fn ip_used_h3(&self, ip: IpAddr) -> bool {
        match self.h3_seen.get(&canonical_ip(ip)) {
            Some(t) => now_epoch_secs().saturating_sub(*t) <= H3_SEEN_TTL_SECS,
            None => false,
        }
    }
}

/// Drops the addresses whose last HTTP/3 handshake is past the window.
fn expire_h3_seen(seen: &dashmap::DashMap<IpAddr, u64>, now: u64) {
    seen.retain(|_, at| now.saturating_sub(*at) <= H3_SEEN_TTL_SECS);
}

#[inline]
fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const MAX_REQUEST_BODY_BYTES: usize = 128 * 1024;
const MAX_HTTP_CONCURRENCY: usize = 1024;
const SITE_ORIGIN: &str = "https://bot.pwn-all.com";
const COMPANY_ORIGIN: &str = "https://pwn-all.com";
const DEFAULT_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
script-src 'self'; \
img-src 'self' data:; \
style-src 'self' 'unsafe-inline'; \
connect-src 'self'; \
object-src 'none'; \
frame-ancestors 'none'; \
base-uri 'self'; \
form-action 'self';";
const CANVAS_TOOL_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
script-src 'self'; \
img-src 'self' data: blob:; \
style-src 'self' 'unsafe-inline'; \
connect-src 'self'; \
object-src 'none'; \
frame-ancestors 'none'; \
base-uri 'self'; \
form-action 'self';";
// pdf.js renders pages with a module Web Worker and pdf-lib writes the output;
// both stay same-origin (vendored), but the worker/print paths need blob: URLs.
const PDF_SIGN_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
script-src 'self' blob:; \
worker-src 'self' blob:; \
child-src 'self' blob:; \
img-src 'self' data: blob:; \
style-src 'self' 'unsafe-inline'; \
connect-src 'self' blob: data:; \
object-src 'none'; \
frame-ancestors 'none'; \
base-uri 'self'; \
form-action 'self';";
const EMAIL_SIGNATURE_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
script-src 'self'; \
img-src 'self' data: https:; \
style-src 'self' 'unsafe-inline'; \
connect-src 'self'; \
object-src 'none'; \
frame-ancestors 'none'; \
base-uri 'self'; \
form-action 'self';";
// detect-ai-photo runs an EfficientNet-B0 classifier in-browser via
// onnxruntime-web (WASM). Compiling WebAssembly under CSP needs
// 'wasm-unsafe-eval'; the model.onnx + .wasm runtime are fetched same-origin
// (connect-src 'self') and canvas preprocessing needs blob: images.
const DETECT_AI_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
script-src 'self' 'wasm-unsafe-eval'; \
img-src 'self' data: blob:; \
style-src 'self' 'unsafe-inline'; \
connect-src 'self'; \
object-src 'none'; \
frame-ancestors 'none'; \
base-uri 'self'; \
form-action 'self';";
const HOMEPAGE_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
script-src 'self'; \
img-src 'self' data:; \
style-src 'self' 'unsafe-inline'; \
connect-src 'self'; \
object-src 'none'; \
frame-ancestors 'none'; \
base-uri 'self'; \
form-action 'self'; \
require-trusted-types-for 'script';";
const HOMEPAGE_LINK_HEADERS: &[(&str, &str)] = &[
    (
        "link",
        r#"</.well-known/api-catalog>; rel="api-catalog"; type="application/linkset+json""#,
    ),
    (
        "link",
        r#"</openapi.json>; rel="service-desc"; type="application/openapi+json""#,
    ),
    (
        "link",
        r#"</docs/api>; rel="service-doc"; type="text/html""#,
    ),
];

const HOMEPAGE_LOCALE_DIRS: &[&str] = &[
    "am", "ar", "bn", "cn", "cz", "de", "es", "fa", "fr", "hi", "hu", "id", "it", "jp", "jv", "kr",
    "my", "pl", "pt", "ro", "ru", "sk", "sw", "th", "tl", "tr", "ua", "ur", "vi",
];
use crate::p0f_fp;

/// Extract an `Ipv4Addr` from either a plain V4 address or an IPv4-mapped
/// IPv6 address (`::ffff:x.x.x.x`), which is how dual-stack sockets present
/// IPv4 clients when the server binds on `[::]`.
///
/// Canonicalize an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to plain IPv4 so
/// the fingerprint lookup key matches what the packet sniffer recorded for the
/// IPv4 wire packet; native IPv4/IPv6 pass through unchanged (the sniffer now
/// fingerprints IPv6 too).
#[inline]
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Fill the DNS-leak signal on `server` from the (opt-in) DNS probe: look up the
/// recursive resolver that resolved this page-load's token hostname and compare
/// its geo-country to the connection IP's country. No-op when the feature is off
/// or no resolver was captured (fail-open).
/// Shared DNS-leak classifier: resolve the recursive resolver used for `hp_token`
/// and, given the connection IP's country `conn_cc`, return
/// `(resolver_cc, dns_leak, dns_resolver_hosting)`. Fail-open — a missing lookup or
/// a well-known public anycast resolver (Google/Cloudflare/Quad9/…) yields no flag,
/// so a legitimate foreign resolver never trips it.
fn classify_dns_leak(
    state: &AppState,
    conn_ip: &str,
    conn_cc: Option<&str>,
    hp_token: Option<&str>,
) -> (Option<String>, bool, bool) {
    let (Some(_zone), Some(tok)) = (&state.dns_zone, hp_token) else {
        return (None, false, false);
    };
    // The page resolved the name on the network it was served to: after a
    // hand-over (Wi-Fi to roaming) that resolver is not this connection's.
    if !conn_ip
        .parse()
        .is_ok_and(|ip| state.honeypot.valid_token_for_ip(tok, ip))
    {
        return (None, false, false);
    }
    let Some(resolver) = state.dns.resolver_for_token(tok) else {
        return (None, false, false);
    };
    let rcc = state.geo.country_code(resolver);
    // Without the resolver's ASN we cannot tell a public anycast resolver from an
    // ISP one (8.8.8.8/1.1.1.1 false positive), so flag nothing.
    let Some(rasn) = state.asn.lookup(resolver) else {
        return (rcc, false, false);
    };
    if crate::asn::is_public_dns(rasn.org.as_deref()) {
        return (rcc, false, false);
    }
    // Country mismatch is the strongest tell; else a same-country resolver in a
    // hosting/VPN ASN is a weaker tunnel-DNS tell. Mutually exclusive.
    // An unknown country on either side is neither.
    let (Some(resolver_cc), Some(conn_cc)) = (rcc.as_deref(), conn_cc) else {
        return (rcc, false, false);
    };
    let leak = resolver_cc != conn_cc;
    let hosting = !leak && rasn.datacenter;
    (rcc, leak, hosting)
}

/// `/me` path: fill the DNS-leak fields on a [`crate::bot_score::ServerSignals`].
pub(crate) fn apply_dns_leak(
    state: &AppState,
    server: &mut crate::bot_score::ServerSignals,
    hp_token: Option<&str>,
) {
    let (rcc, leak, hosting) =
        classify_dns_leak(state, &server.ip, server.geo_cc.as_deref(), hp_token);
    server.dns_resolver_cc = rcc;
    server.dns_leak = leak;
    server.dns_resolver_hosting = hosting;
}

/// v21 path: fill the DNS-leak flags on a [`crate::fp_v21::ServerObserved`], so the
/// displayed risk model scores tunnel DNS the same way `/me` does.
pub(crate) fn apply_dns_leak_observed(
    state: &AppState,
    so: &mut crate::fp_v21::ServerObserved,
    hp_token: Option<&str>,
) {
    let (_rcc, leak, hosting) =
        classify_dns_leak(state, &so.ip, so.geo_bucket.as_deref(), hp_token);
    so.dns_leak = leak;
    so.dns_resolver_hosting = hosting;
}

/// Fill the behavioral request-timing summary on `server` from the page token's series.
pub(crate) fn apply_behavior(
    state: &AppState,
    server: &mut crate::bot_score::ServerSignals,
    token: Option<&str>,
) {
    let Some(token) = token.filter(|t| !t.is_empty()) else {
        return;
    };
    let st = state
        .behavior
        .assess_session(token, crate::behavior::now_us());
    server.set_behavior(&st);
}

/// Fill the WebSocket app-layer RTT signal on `server` from the shared store,
/// keyed by the **per-page-load token** the probe echoes (the `/ws` socket is a
/// different connection from `/me`; the token — not the raw IP — binds the
/// measurement to this page load, defeating co-NAT mis-attribution/poisoning and
/// surviving dual-stack clients). Fail-open: absent token or no completed timing
/// handshake ⇒ fields stay at their unmeasured defaults and score nothing. The
/// `valid` gate also requires the client returned correct SHA-256 digests — a
/// real browser that actually ran the challenge, not a socket that only echoed.
pub(crate) fn apply_app_rtt(
    state: &AppState,
    server: &mut crate::bot_score::ServerSignals,
    token: Option<&str>,
) {
    let Some(token) = token else {
        return;
    };
    if let Some(rec) = state.app_rtt.lookup(token) {
        let peer_matches = rec.peer.ip().to_string() == server.ip
            || canonical_ip(rec.peer.ip()).to_string() == server.ip;
        if !peer_matches {
            return;
        }
        server.ws_rtt_ms = Some(rec.app_rtt_us as f64 / 1000.0);
        server.ws_rtt_samples = rec.samples;
        server.ws_rtt_connections = crate::ws_rtt::CONNECTIONS as u8;
        server.ws_rtt_valid = rec.is_valid() && rec.digest_ok;
        // The handshake RTTs and the SYN only while the sniffer would still
        // hold them (`AppRttRecord::tcp_fresh`).
        let tcp = rec.tcp_fresh(&state.fp);
        server.ws_tcp_window = rec.tcp_window(&state.fp);
        server.ws_tcp_rtt_ms = rec.tcp_rtt_us.filter(|_| tcp).map(|u| u as f64 / 1000.0);
        server.ws_tcp_pair_ms = rec
            .tcp_rtt_pair_us
            .filter(|_| tcp)
            .map(|(low, high)| (low as f64 / 1000.0, high as f64 / 1000.0));
        server.ws_setup_ms = rec.setup_us.map(|u| u as f64 / 1000.0);
        server.ws_stack_rtt_ms = match rec.pongs {
            crate::ws_rtt::Pongs::Rtt(stack) => Some(stack as f64 / 1000.0),
            _ => None,
        };
        server.ws_net_rtt_ms = Some(rec.net_rtt_us as f64 / 1000.0);
        // The pairings derive from the handshake RTTs: the same gate.
        let paired = rec.paired.filter(|_| tcp);
        server.ws_pair_gap_ms = paired.map(|p| p.gap_us as f64 / 1000.0);
        server.ws_pair_ratio = paired.map(|p| p.ratio);
        server.ws_stack_excess_ms = paired
            .and_then(|p| p.excess_us)
            .map(|us| us as f64 / 1000.0);
        server.ws_ping = rec.ping_class(tcp);
        server.ws_pong_late = rec.late_pongs;
        server.ws_rtt_lagged = rec.lag_us.is_some();
        server.ws_rtt_lag_ms = rec.lag_us.map_or(0.0, |us| us as f64 / 1000.0);
        server.ws_setup_lag_ms = rec.setup_lag_us as f64 / 1000.0;
        if server.ws_rtt_valid
            && tcp
            && let Some(syn) = rec.syn
        {
            server.apply_sibling_syn(&syn);
        }
        // Read independently of `fp_exact`: `merge` compares it with the
        // connection's own clock (`bot_score::load_clock_class`).
        if server.ws_rtt_valid && tcp {
            match rec.clock {
                crate::ws_rtt::WsClock::Agreed(hz) => server.ws_tcp_clock_hz = Some(hz),
                crate::ws_rtt::WsClock::Mixed => server.ws_tcp_clock_mixed = true,
                crate::ws_rtt::WsClock::Unread => {}
            }
        }
        // The echo against the page load's trusted end-to-end handshake: the
        // `/ws` ones that agree, else this connection's own exact SYN; never
        // a per-IP fallback or the QUIC RTT, which a NAT neighbour or the
        // client could shape. Shown and logged, never scored.
        let baseline = crate::bot_score::ws_tcp_agreed(server)
            .map(|(low, _)| low)
            .or(server.rtt_ms.filter(|_| server.rtt_exact));
        let echo = state.icmp.result(token, canonical_ip(rec.peer.ip()));
        server.icmp = crate::icmp_probe::icmp_class(echo.as_ref(), baseline);
        server.icmp_rtt_ms = echo
            .filter(|r| r.done)
            .and_then(|r| r.min_rtt_us)
            .map(|us| f64::from(us) / 1000.0);
        if server.ws_rtt_valid
            && let Some(hello) = &rec.hello
            && state.fp.is_fresh(hello.captured_at)
        {
            server.apply_sibling_hello(hello);
        }
        // The page's TLS reply timing, while the sniffer would still hold
        // it: shown and logged, never scored.
        if server.ws_rtt_valid
            && let Some(relay) = rec.relay.filter(|t| state.fp.is_fresh(t.captured_at))
        {
            server.ws_hello_gap_ms = relay.hello_gap_us.map(|us| f64::from(us) / 1000.0);
            server.ws_tls_hidden_rtt_ms = relay.hidden_us.map(|us| f64::from(us) / 1000.0);
            server.tls_relay_page = crate::geo_rtt::relay_class(Some(&relay));
        }
    }
}

/// The TLS reply often shares a segment with the first request, so a
/// handler can run before the sniffer thread read it. While this TCP
/// connection's relay clock has a hello and no reply, wait at most
/// `RELAY_SETTLE` steps of `RELAY_SETTLE_STEP`; nothing when it is closed,
/// absent or the request came over HTTP/3. A clock still open reads `pend`.
/// Returns the steps waited.
pub(crate) async fn settle_relay(
    fp: &crate::p0f_fp::P0fFp,
    addr: SocketAddr,
    version: axum::http::Version,
) -> u8 {
    if version == axum::http::Version::HTTP_3 {
        return 0;
    }
    let ip = canonical_ip(addr.ip());
    for waited in 0..RELAY_SETTLE {
        if !fp.relay_pending(ip, addr.port()) {
            return waited;
        }
        tokio::time::sleep(RELAY_SETTLE_STEP).await;
    }
    RELAY_SETTLE
}

const RELAY_SETTLE: u8 = 5;
const RELAY_SETTLE_STEP: Duration = Duration::from_millis(2);

/// When a trusted reverse proxy / CDN sits IN FRONT of this origin, forwarding
/// headers (`X-Forwarded-For`, `CF-Connecting-IP`, …) are present on EVERY genuine
/// request, which would make the proxy-header leak signal a mass false positive.
/// Set `TRUSTED_FRONT_PROXY=1` in that deployment to disable the signal. Unset
/// (default) assumes a directly-exposed origin — where these headers instead
/// reveal a *client-side* proxy, which is the tell we want.
pub(crate) static TRUSTED_FRONT_PROXY: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
    std::env::var("TRUSTED_FRONT_PROXY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
});

/// Forwarding/proxy request headers whose presence at a directly-exposed origin
/// (no trusted front proxy — see [`TRUSTED_FRONT_PROXY`]) reveals an intermediary
/// between the user and us. `Proxy-Connection` is deliberately excluded: some
/// browser/HTTP stacks emit it on *direct* connections, so it is not a reliable
/// intermediary tell.
const PROXY_HEADER_NAMES: &[&str] = &[
    "via",
    "x-forwarded-for",
    "forwarded",
    "x-real-ip",
    "client-ip",
    "x-client-ip",
    "cf-connecting-ip",
    "true-client-ip",
];

/// Fill the proxy/forwarding-header leak signal on `server` from the request
/// headers: which forwarding headers are present, and whether a forwarded client
/// IP resolves to a private/CGNAT address (a proxy leaking the internal client).
/// Fail-open: no such headers ⇒ empty/false (scores nothing).
pub(crate) fn apply_proxy_headers(
    server: &mut crate::bot_score::ServerSignals,
    headers: &HeaderMap,
) {
    (server.proxy_headers, server.proxy_private_client) = proxy_headers_of(headers);
}

/// [`apply_proxy_headers`]' two facts of a request, which v21 reads too
/// (`server_observed`).
pub(crate) fn proxy_headers_of(headers: &HeaderMap) -> (Vec<String>, bool) {
    // Disabled when a trusted front proxy is declared (else every request would
    // carry these headers → mass false positive). Fail-open: leaves fields empty.
    if *TRUSTED_FRONT_PROXY {
        return (Vec::new(), false);
    }
    let names = PROXY_HEADER_NAMES
        .iter()
        .filter(|n| headers.contains_key(**n))
        .map(|n| (*n).to_string())
        .collect();
    let private_client = forwarded_client_ip(headers)
        .map(crate::bot_score::is_private_or_cgnat)
        .unwrap_or(false);
    (names, private_client)
}

/// Extract a forwarded client IP from the request's forwarding headers: the
/// left-most `X-Forwarded-For` entry (the origin client), `X-Real-IP`, a CDN
/// client-IP header, or the `for=` field of `Forwarded` (RFC 7239). Best-effort;
/// returns the first that parses.
fn forwarded_client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(ip) = v.split(',').next().and_then(parse_hdr_ip)
    {
        return Some(ip);
    }
    for name in [
        "x-real-ip",
        "client-ip",
        "x-client-ip",
        "cf-connecting-ip",
        "true-client-ip",
    ] {
        if let Some(ip) = headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_hdr_ip)
        {
            return Some(ip);
        }
    }
    if let Some(v) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
        for element in v.split(',') {
            for parameter in element.split(';') {
                let Some((name, value)) = parameter.trim().split_once('=') else {
                    continue;
                };
                if name.trim().eq_ignore_ascii_case("for")
                    && let Some(ip) = parse_hdr_ip(value)
                {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Parse an IP from a forwarding-header token, tolerating surrounding quotes,
/// brackets, and a trailing `:port` (e.g. `"[2001:db8::1]:443"`, `203.0.113.5:8080`).
fn parse_hdr_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim().trim_matches('"');
    if let Some(rest) = s.strip_prefix('[') {
        // [v6] or [v6]:port
        return rest.split(']').next()?.parse().ok();
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip); // bare v4 or v6
    }
    // v4:port (a bare v6 would have parsed above)
    s.rsplit_once(':').and_then(|(host, _)| host.parse().ok())
}

/// The reverse name of the connecting address, if a lookup already answered
/// (the page request started it), and the datacenter class it may undo.
pub(crate) fn apply_rdns(state: &AppState, server: &mut crate::bot_score::ServerSignals) {
    let Ok(ip) = server.ip.parse::<IpAddr>() else {
        return;
    };
    server.rdns = state.rdns.lookup(ip);
    server.datacenter = crate::rdns::keeps_datacenter(
        server.datacenter,
        server.datacenter_by_name_only,
        server.rdns.as_ref(),
    );
}

/// The TLS facts of an HTTP/3 request from its own connection's ClientHello
/// (`quic_hello`), in place of the sniffer's, which may be a CGNAT
/// neighbour's per-IP fallback; and the QUIC stack against the UA: one
/// finding of its parts, the hello's sorted template first, then its
/// transport parameters, then a missing ALPS, then a first Initial numbered 0
/// (all under a Chromium UA), or its missing GREASE (under an iOS Safari UA).
/// Whether its extensions came sorted is kept under any UA, for `me_verdict`.
pub(crate) fn apply_quic_hello(
    server: &mut crate::bot_score::ServerSignals,
    extensions: &axum::http::Extensions,
) {
    if server.protocol != "h3" {
        return;
    }
    let Some(hello) = extensions.get::<Arc<crate::quic_hello::QuicHello>>() else {
        return;
    };
    // The sniffer's Initial checks hold only for this connection's own record
    // (by its first flight's DCID), of the hello quinn read.
    if !(server.ja4_exact && server.ja4.as_deref() == Some(hello.ja4q.as_str())) {
        server.quic_initial_valid = None;
        server.quic_pn_zero = None;
    }
    server.ja4 = Some(hello.ja4q.clone());
    server.tls_alpn = hello.alpn.clone();
    server.tls_semantic_issues = hello.semantic_issues;
    server.tls_client_hello_bytes = Some(hello.hello_bytes);
    server.tls_grease = Some(hello.tls_grease);
    server.tls_marks = Some(hello.marks);
    server.quic_version = Some(hello.version);
    server.ja4_exact = true;
    server.quic_tp = Some(
        hello
            .tps
            .as_ref()
            .map_or_else(|| "-".to_owned(), crate::quic_fp::QuicTps::summary),
    );
    server.quic_ext_sorted = Some(hello.extensions_ascending);
    server.quic_stack = server
        .user_agent
        .as_deref()
        .and_then(|ua| quic_stack_of(ua, hello, server.quic_pn_zero));
}

/// The QUIC stack of one connection's ClientHello against the UA, with
/// whether the sniffer saw that hello's first Initial numbered 0, as one
/// finding of its parts at the highest weight (see [`apply_quic_hello`]);
/// both scorers read it.
pub(crate) fn quic_stack_of(
    ua: &str,
    hello: &crate::quic_hello::QuicHello,
    pn_zero: Option<bool>,
) -> Option<(u32, String)> {
    let parts: Vec<(u32, String)> = [
        crate::stack_fp::quic_hello_mismatch(ua, hello.extensions_ascending),
        crate::stack_fp::quic_mismatch(ua, hello.version, hello.tps.as_ref()),
        crate::stack_fp::quic_alps_mismatch(ua, &hello.alpn, hello.marks),
        crate::stack_fp::quic_pn_mismatch(ua, pn_zero),
        crate::stack_fp::webkit_quic_mismatch(ua, hello.tls_grease),
    ]
    .into_iter()
    .flatten()
    .collect();
    let points = parts.iter().map(|p| p.0).max()?;
    let reasons: Vec<String> = parts.into_iter().map(|p| p.1).collect();
    Some((points, reasons.join("; ")))
}

/// An HTTP/3 POST's own connection RTT (`h3_server::QuicRtt`), which the
/// scorers judge only in place of the page's missing `/ws` handshakes
/// (`bot_score::quic_rtt_judged`). Nothing on TCP, which has its own SYN.
pub(crate) fn apply_quic_rtt(
    server: &mut crate::bot_score::ServerSignals,
    extensions: &axum::http::Extensions,
) {
    if server.protocol != "h3" {
        return;
    }
    server.quic_rtt_ms = extensions
        .get::<crate::h3_server::QuicRtt>()
        .map(|rtt| rtt.ms());
}

/// [`apply_quic_rtt`] for the v21 observation. Scored only: no hash takes it.
pub(crate) fn apply_quic_rtt_observed(
    so: &mut crate::fp_v21::ServerObserved,
    extensions: &axum::http::Extensions,
) {
    if so.protocol != "h3" {
        return;
    }
    so.quic_rtt_ms = extensions
        .get::<crate::h3_server::QuicRtt>()
        .map(|rtt| rtt.ms());
}

/// Validate the Fetch-Metadata tuple expected for a same-origin `/me` fetch.
/// Merely sending one arbitrary `Sec-Fetch-*` header must not bypass the signal.
/// Scored only under a UA whose browser sends the tuple
/// (`bot_score::fetch_metadata_judged`).
pub(crate) fn apply_fetch_metadata(
    server: &mut crate::bot_score::ServerSignals,
    headers: &HeaderMap,
    unsafe_method: bool,
) {
    let (missing, conflict) = fetch_metadata_flags(headers, unsafe_method);
    server.fetch_metadata_missing = missing;
    server.fetch_metadata_conflict = conflict;
}

/// Whether the request lacks the page's same-origin `fetch()` tuple, and the
/// finding's reason. Without the tuple the boolean is true and the reason
/// names what was sent instead: nothing (`None`, no `Sec-Fetch-*` at all), a
/// navigation's (`Sec-Fetch-Mode: navigate`, as when `/me` is opened directly
/// and as curl_cffi's profiles send on every request), or another shape (a
/// partial tuple, another site or mode). With the tuple, a header no browser
/// sends beside it: `Sec-Fetch-User`, which browsers send on navigations only
/// (Fetch Metadata §2.4), or a missing `Origin` on a request that is not GET
/// or HEAD (`unsafe_method`), where Fetch always adds it. A client that copied
/// the tuple onto its own request gets these wrong; any `Origin` value, `null`
/// included, is a browser's. Firefox's user pref
/// `network.http.sendOriginHeader` = 0 drops `Origin` from every POST and Chromium has no such setting, so the `Origin` rule
/// skips a UA naming Firefox.
pub(crate) fn fetch_metadata_flags(
    headers: &HeaderMap,
    unsafe_method: bool,
) -> (bool, Option<&'static str>) {
    if !valid_fetch_metadata(headers) {
        let sent = [
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "sec-fetch-user",
        ]
        .iter()
        .any(|name| headers.contains_key(*name));
        let navigation = navigation_request(headers);
        let shape = if !sent {
            None
        } else if navigation && unsafe_method {
            Some(crate::bot_score::FETCH_METADATA_NAVIGATION_POST_REASON)
        } else if navigation {
            Some(crate::bot_score::FETCH_METADATA_NAVIGATION_REASON)
        } else {
            Some(crate::bot_score::FETCH_METADATA_OTHER_REASON)
        };
        return (true, shape);
    }
    let firefox = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ua| ua.to_ascii_lowercase().contains("firefox"));
    // The valid tuple says mode `cors`: not a navigation.
    let conflict = if headers.contains_key("sec-fetch-user") {
        Some(crate::bot_score::FETCH_USER_OFF_NAVIGATION_REASON)
    } else if unsafe_method && !firefox && !headers.contains_key(header::ORIGIN) {
        Some(crate::bot_score::POST_WITHOUT_ORIGIN_REASON)
    } else {
        None
    };
    (false, conflict)
}

/// [`fetch_metadata_flags`] for the scanner page's own request, a
/// navigation's, judged only where every measured browser agrees
/// (tests/fixtures/page_navigation_fetch_metadata.json: Chrome 155, full and
/// headless shell, and Firefox 158 asking for the page typed, from a
/// bookmark, a same-origin or cross-site link, a new tab, a script, a form,
/// a reload, history, an iframe, an `<img>`, a link or speculation-rules
/// prefetch, a prerender, a page's `fetch()` and an extension's). Each sent
/// `Sec-Fetch-Site`, `-Mode` and `-Dest`, and `Sec-Fetch-User` only beside
/// `Sec-Fetch-Mode: navigate` (Fetch Metadata §2.4): none of the three is a
/// client that sends no Fetch-Metadata, part of them or `Sec-Fetch-User` off
/// a navigation one that set them by hand (Node's fetch sends a lone
/// `Sec-Fetch-Mode: cors`). The values are not judged: the browsers sent
/// several (`none` beside a same-origin Referer on Chrome's speculation-rules
/// prefetch, `same-origin` on Firefox's extension fetch, `cors`, `no-cors`,
/// `image`, `iframe`), and curl_cffi sends a typed navigation's. Not judged:
/// a prefetch (`Sec-Purpose`), and Android WebView (`; wv)`, or the
/// `Version/4.0 Chrome/` of older WebViews and WebView-based browsers), whose
/// app may fetch the page with its own HTTP client.
pub(crate) fn page_fetch_metadata_flags(headers: &HeaderMap) -> (bool, Option<&'static str>) {
    let webview = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ua| ua.contains("; wv)") || ua.contains("Version/4.0 Chrome/"));
    if webview || prefetch_request(headers) {
        return (false, None);
    }
    let tuple = ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"]
        .map(|name| headers.contains_key(name));
    let user = headers.contains_key("sec-fetch-user");
    if !tuple.contains(&true) && !user {
        (true, None)
    } else if tuple.contains(&false) {
        (true, Some(crate::bot_score::FETCH_METADATA_PARTIAL_REASON))
    } else if user && !navigation_request(headers) {
        (
            false,
            Some(crate::bot_score::FETCH_USER_OFF_NAVIGATION_REASON),
        )
    } else {
        (false, None)
    }
}

/// Apply semantics of browser-controlled request headers. Unlike exact header
/// order/value fingerprints, these checks survive browser releases and require
/// no catalogue: two claims made by the same request must agree.
pub(crate) fn apply_http_semantics(
    server: &mut crate::bot_score::ServerSignals,
    headers: &HeaderMap,
    json_post: bool,
) {
    server.json_content_type_invalid = json_post
        && !headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
            });
    server.ua_ch_platform_mismatch = ua_ch_platform_mismatch(
        server.user_agent.as_deref(),
        headers
            .get("sec-ch-ua-platform")
            .and_then(|v| v.to_str().ok()),
    );
    server.client_hints = client_hints_issue(server.user_agent.as_deref(), headers);
    server.ch_chromium_major = header_chromium_major(headers);
    server.accept_language = accept_language_primary(headers);
    server.accept_language_absent = accept_language_absent(headers);
    server.chrome_brand = names_google_chrome(headers);
}

/// Host of a request: `:authority` (HTTP/2 and HTTP/3) or the `Host` header,
/// lowercased, without port, IPv6 brackets or a trailing dot.
fn request_host(uri: &axum::http::Uri, headers: &HeaderMap) -> Option<String> {
    let raw = match uri.authority() {
        Some(authority) => authority.host().to_owned(),
        None => host_without_port(headers.get(header::HOST)?.to_str().ok()?),
    };
    let host = raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// A client-chosen name for a finding: printable, no spaces, at most 64 bytes.
fn shown_name(name: &str) -> String {
    name.chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// The TLS server name (SNI) and the Host of one request, judged together. A
/// browser takes both from the one URL it loads, and our certificate names a
/// single host, so connection coalescing cannot pair them either: they differ
/// only when a client set them apart (domain fronting, a forged Host), and a
/// connection without SNI that still names the site in HTTP was opened by
/// address by a script. `sni` is `None` when no TLS terminator reported the
/// connection (fail-open).
pub(crate) fn sni_host_issue(
    sni: Option<Option<&str>>,
    host: Option<&str>,
) -> Option<(u32, String)> {
    let sni = sni?.map(|name| name.trim_end_matches('.').to_ascii_lowercase());
    match (sni.as_deref(), host) {
        (Some(sni), Some(host)) if sni != host => Some((
            20,
            format!(
                "TLS server name (SNI) {} differs from the HTTP Host {}: domain fronting or a forged Host (a browser takes both from one URL)",
                shown_name(sni),
                shown_name(host)
            ),
        )),
        (None, Some(host)) if host.parse::<IpAddr>().is_err() => Some((
            15,
            format!(
                "No TLS server name (SNI) for the HTTP Host {}: the connection was opened by address and the site named only in HTTP",
                shown_name(host)
            ),
        )),
        (_, None) => Some((
            10,
            "No HTTP Host or :authority beside the TLS server name (SNI): every browser sends one"
                .into(),
        )),
        _ => None,
    }
}

/// [`sni_host_issue`] for a request, from the connection's
/// [`crate::stack_fp::TlsServerName`] extension.
pub(crate) fn request_sni_host(
    extensions: &axum::http::Extensions,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Option<(u32, String)> {
    let sni = extensions
        .get::<crate::stack_fp::TlsServerName>()
        .map(|name| name.0.as_deref());
    sni_host_issue(sni, request_host(uri, headers).as_deref())
}

/// Client hints (`sec-ch-ua`) against the User-Agent. Chromium attaches the
/// low-entropy hints to every secure request and derives them from the same
/// version as its UA. So a Chrome UA without them was replaced by automation
/// (a CDP User-Agent override drops them) or an extension; a Firefox or Safari
/// UA with them is Chromium in disguise; another Chromium major, or a
/// `HeadlessChrome` brand under a regular UA, gives the override away; a
/// GREASE brand Chromium cannot write ([`grease_misshapen`]) was written by
/// hand. The strongest finding wins.
pub(crate) fn client_hints_issue(ua: Option<&str>, headers: &HeaderMap) -> Option<(u32, String)> {
    let ua = ua?;
    let brands = headers.get("sec-ch-ua").and_then(|v| v.to_str().ok());
    let chrome = ua_major(ua, "Chrome/");
    match (brands, chrome) {
        (Some(b), _) if b.contains("HeadlessChrome") && !ua.contains("Headless") => Some((
            25,
            "Client hints name HeadlessChrome under a regular browser User-Agent".into(),
        )),
        (Some(_), None) if ua.contains("Firefox/") || ua.contains("Version/") => Some((
            20,
            format!(
                "User-Agent claims {}, but the browser sent Chromium client hints (sec-ch-ua)",
                if ua.contains("Firefox/") { "Firefox" } else { "Safari" }
            ),
        )),
        (Some(b), Some(version)) => {
            let hinted = brand_major(b, "Chromium").or_else(|| brand_major(b, "Google Chrome"))?;
            if hinted != version {
                return Some((
                    20,
                    format!("Client hints report Chromium {hinted} but the User-Agent says Chrome {version}"),
                ));
            }
            // Below 140 a legacy GREASE form can still be Chromium's own: an
            // enterprise policy kept it until about 133. Android WebView
            // sends an app's own brand list as given, without a GREASE entry
            // of its own.
            (hinted >= 140 && !ua.contains("; wv)") && grease_misshapen(b))
                .then(|| (15, crate::bot_score::GREASE_BRAND_REASON.into()))
        }
        // Android WebView (`; wv)`) sends hints only when the app opts in.
        (None, Some(version)) if version >= 90 && !ua.contains("; wv)") => Some((
            15,
            "Chrome User-Agent without client hints (sec-ch-ua): the User-Agent was replaced by automation or an extension".into(),
        )),
        _ => None,
    }
}

/// `sec-ch-ua` names the brand "Google Chrome" exactly ("Google Chrome for
/// Testing" does not match). Chromium, Edge, Brave, Opera, Electron and
/// default CEF never send it; stealth plugins add it to any engine they drive.
pub(crate) fn names_google_chrome(headers: &HeaderMap) -> bool {
    headers
        .get("sec-ch-ua")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| brand_major(v, "Google Chrome").is_some())
}

/// The Chromium major the request's `sec-ch-ua` names.
fn header_chromium_major(headers: &HeaderMap) -> Option<u32> {
    let brands = headers.get("sec-ch-ua")?.to_str().ok()?;
    brand_major(brands, "Chromium")
}

/// Client hints as the page's script reads them (`navigator.userAgentData`),
/// against the User-Agent and the request's own `sec-ch-ua` Chromium major
/// (`hdr_chromium`). `uach` is the probe's
/// `architecture:bitness:platformVersion:model`; `brands` and `full` are
/// `brands` and `fullVersionList` as (name, major). Since Chromium 93,
/// platformVersion is N.N.N or empty, and both lists and the header come from
/// one brand set. Automation, DevTools emulation and extensions write
/// `10.0`, `10_15_7` or `14`, or replace one list only. The UA's OS token is
/// frozen ("Windows NT 10.0" on Windows 10 and 11, "Android 10; K", macOS
/// 10_15_7), so only a Windows 7/8.1 or an unreduced Android UA has a version
/// to compare. The strongest part wins; ties go to the first below.
pub(crate) fn ua_ch_js_issue(
    ua: &str,
    uach: &str,
    brands: &[(String, String)],
    full: &[(String, String)],
    hdr_chromium: Option<u32>,
) -> Option<(u32, String)> {
    let brands = js_brand_majors(brands);
    let full = js_brand_majors(full);
    let js_chromium = brands
        .as_ref()
        .and_then(|list| list.iter().find(|(name, _)| name == "Chromium"))
        .map(|&(_, major)| major);
    let webview = ua.contains("; wv)");
    let pv = uach.splitn(4, ':').nth(2).unwrap_or("");
    let pv_major = platform_version_major(pv);
    let mut parts: Vec<(u32, String)> = Vec::new();
    // Chromium 90-92 wrote "10.0", "10_15_7" and Android's raw release, 93-94
    // "6.1.0" on Windows 7: the lowest major any channel claims decides.
    let claimed = [js_chromium, hdr_chromium, ua_major(ua, "Chrome/")]
        .into_iter()
        .flatten()
        .min();
    if let Some(cr) = claimed {
        // WebView apps may set their own metadata (androidx UserAgentMetadata).
        if cr >= 93 && !webview && !pv.is_empty() && pv_major.is_none() {
            parts.push((
                20,
                format!(
                    "Client hints (JavaScript) report platformVersion {}: Chromium 93 and later write N.N.N or nothing, so a User-Agent override (automation, DevTools emulation or an extension) set it",
                    shown_hint(pv)
                ),
            ));
        }
        if let Some(m) = pv_major {
            // Windows 7 and 8.1 report major 0 from Chromium 95 on.
            if let Some((x, y)) = windows_nt(ua)
                && x < 10
                && cr >= 95
                && m >= 1
            {
                parts.push((
                    15,
                    format!(
                        "Client hints (JavaScript) report Windows 10 or later (platformVersion {}) under a Windows NT {x}.{y} User-Agent",
                        shown_hint(pv)
                    ),
                ));
            }
            if let Some(n) = ua_major(ua, "Android ")
                && n != 10
                && !webview
                && m != n
            {
                parts.push((
                    15,
                    format!(
                        "Client hints (JavaScript) report Android {m} under an Android {n} User-Agent"
                    ),
                ));
            }
        }
    }
    // Names and majors only: Brave, Edge and others report their own full
    // versions, never compared.
    if let (Some(b), Some(f)) = (&brands, &full) {
        let sorted = |list: &[(String, u32)]| {
            let mut list = list.to_vec();
            list.sort();
            list
        };
        if sorted(b) != sorted(f) {
            parts.push((
                15,
                format!(
                    "Client hints (JavaScript): brands {} differ from fullVersionList {}",
                    shown_brands(b),
                    shown_brands(f)
                ),
            ));
        }
    }
    if let (Some(j), Some(h)) = (js_chromium, hdr_chromium)
        && j != h
    {
        parts.push((
            15,
            format!("Client hints (JavaScript) report Chromium {j}, the request's sec-ch-ua Chromium {h}"),
        ));
    }
    parts
        .into_iter()
        .reduce(|best, part| if part.0 > best.0 { part } else { best })
}

/// Which part of [`ua_ch_js_issue`] a reason comes from, for the decision log.
pub(crate) fn ua_ch_js_kind(reason: &str) -> Option<&'static str> {
    let rest = reason.strip_prefix("Client hints (JavaScript)")?;
    if rest.starts_with(" report platformVersion ") {
        Some("format")
    } else if rest.starts_with(" report Windows ") || rest.starts_with(" report Android ") {
        Some("os")
    } else if rest.starts_with(": brands ") {
        Some("brands")
    } else if rest.starts_with(" report Chromium ") {
        Some("channel")
    } else {
        None
    }
}

/// A probe's brand list as (name, major): at most 8 entries, names cut to 48
/// characters. `None` when empty or when a major is not 1-6 digits (the
/// headless shell under `--user-agent` reports empty full versions).
fn js_brand_majors(list: &[(String, String)]) -> Option<Vec<(String, u32)>> {
    let majors: Option<Vec<(String, u32)>> = list
        .iter()
        .take(8)
        .map(|(name, major)| {
            let digits =
                (1..=6).contains(&major.len()) && major.bytes().all(|b| b.is_ascii_digit());
            let major = major.parse().ok().filter(|_| digits)?;
            Some((name.chars().take(48).collect(), major))
        })
        .collect();
    majors.filter(|list| !list.is_empty())
}

/// Major of a platformVersion in Chromium's N.N.N form, 1-6 digits each.
fn platform_version_major(pv: &str) -> Option<u32> {
    let runs: Vec<&str> = pv.split('.').collect();
    let well_formed = runs.len() == 3
        && runs
            .iter()
            .all(|run| (1..=6).contains(&run.len()) && run.bytes().all(|b| b.is_ascii_digit()));
    well_formed.then(|| runs[0].parse().ok()).flatten()
}

/// `Windows NT X.Y` of a User-Agent.
fn windows_nt(ua: &str) -> Option<(u32, u32)> {
    let rest = &ua[ua.find("Windows NT ")? + "Windows NT ".len()..];
    let (x, rest) = rest.split_once('.')?;
    let y = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    Some((x.parse().ok()?, y.parse().ok()?))
}

/// A client-chosen client-hint value as a finding quotes it.
fn shown_hint(value: &str) -> String {
    shown_name(value).chars().take(24).collect()
}

/// A brand list as a finding quotes it: the first four entries.
fn shown_brands(list: &[(String, u32)]) -> String {
    let mut shown: Vec<String> = list
        .iter()
        .take(4)
        .map(|(name, major)| format!("{} {major}", shown_hint(name)))
        .collect();
    if list.len() > 4 {
        shown.push("…".into());
    }
    format!("[{}]", shown.join(", "))
}

/// Major version after `token` in a User-Agent (`Chrome/155.0.0.0` → 155).
pub(crate) fn ua_major(ua: &str, token: &str) -> Option<u32> {
    let rest = &ua[ua.find(token)? + token.len()..];
    rest.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// Major version of one brand in a `sec-ch-ua` list
/// (`"Chromium";v="155", "Not(A:Brand";v="24"`).
fn brand_major(header: &str, brand: &str) -> Option<u32> {
    header.split(',').find_map(|entry| {
        let (name, version) = entry.split_once(";v=")?;
        if name.trim().trim_matches('"') != brand {
            return None;
        }
        version
            .trim()
            .trim_matches('"')
            .split('.')
            .next()?
            .parse()
            .ok()
    })
}

/// The characters Chromium (105 and later) draws its GREASE brand from.
const GREASE_CHARS: &[u8] = b" (:-./);=?_";

/// A GREASE entry of a `sec-ch-ua` list in a shape Chromium cannot produce.
/// Since 105 Chromium writes `Not` + c[m % 11] + `A` + c[(m + 1) % 11] +
/// `Brand` with c = [`GREASE_CHARS`] and version 8, 99 or 24 (m its major),
/// and Edge, Brave, Opera and Yandex keep that code. Stealth plugins still
/// write the legacy `;Not A Brand`. Only the shape is checked, never the
/// brand for the major: a fork may seed with its own. A list without a
/// GREASE entry is not judged.
fn grease_misshapen(header: &str) -> bool {
    header.split(',').any(|entry| {
        let Some((name, version)) = entry.trim().split_once(";v=") else {
            return false;
        };
        // One quote off each end only: the legacy ` Not A;Brand` starts with
        // a space.
        let name = name.trim();
        let name = name.strip_prefix('"').unwrap_or(name);
        let name = name.strip_suffix('"').unwrap_or(name);
        if !(name.contains("Not") && name.contains("Brand")) {
            return false;
        }
        let version = version.trim().trim_matches('"');
        let b = name.as_bytes();
        let well_formed = b.len() == 11
            && name.starts_with("Not")
            && b[4] == b'A'
            && name.ends_with("Brand")
            && GREASE_CHARS.contains(&b[3])
            && GREASE_CHARS.contains(&b[5])
            && matches!(version, "8" | "99" | "24");
        !well_formed
    })
}

/// Primary language subtag of the first `Accept-Language` entry (`de-DE,de;q=0.9`
/// → `de`). Browsers build the header and `navigator.languages` from the same
/// setting; Chrome's Accept-Language reduction keeps only the first entry, so
/// only that one is compared.
fn accept_language_primary(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::ACCEPT_LANGUAGE)?.to_str().ok()?;
    let first = value.split(',').next()?.split(';').next()?.trim();
    let primary = first.split(['-', '_']).next()?.to_ascii_lowercase();
    (primary.len() >= 2 && primary.chars().all(|c| c.is_ascii_alphabetic())).then_some(primary)
}

/// No `Accept-Language` to compare: the header is missing, empty or `*`. A
/// non-ASCII value counts as present.
fn accept_language_absent(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .is_none_or(|v| v.to_str().is_ok_and(|v| matches!(v.trim(), "" | "*")))
}

fn ua_ch_platform_mismatch(ua: Option<&str>, ch_platform: Option<&str>) -> bool {
    let (Some(ua), Some(ch)) = (ua, ch_platform) else {
        return false;
    };
    let ua_family = ua_platform_family(ua);
    let ch_family = detect_device_os(Some(ch.trim_matches(|c| c == '"' || c == ' ')));
    ua_family != DeviceOs::Unknown && ch_family != DeviceOs::Unknown && ua_family != ch_family
}

fn ua_platform_family(ua: &str) -> DeviceOs {
    detect_device_os(Some(ua))
}

fn valid_fetch_metadata(headers: &HeaderMap) -> bool {
    let value = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    };
    matches!(
        (
            value("sec-fetch-site"),
            value("sec-fetch-mode"),
            value("sec-fetch-dest"),
        ),
        (Some("same-origin"), Some("cors"), Some("empty"))
    )
}

fn is_homepage_path(path: &str) -> bool {
    if path == "/" || path == "/index.html" {
        return true;
    }

    let trimmed = path.trim_start_matches('/');
    if let Some(locale) = trimmed.strip_suffix("/index.html") {
        return HOMEPAGE_LOCALE_DIRS.contains(&locale);
    }

    if path.ends_with('/') {
        let locale = trimmed.trim_end_matches('/');
        return HOMEPAGE_LOCALE_DIRS.contains(&locale);
    }

    false
}

async fn apply_homepage_link_headers(
    request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;

    if !is_homepage_path(&path) {
        return response;
    }

    for (name, value) in HOMEPAGE_LINK_HEADERS {
        response.headers_mut().append(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }

    response
}

// ─── MARKDOWN CONTENT NEGOTIATION ───────────────────────────────────────────

fn remove_html_section(html: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    loop {
        let lower = rest.to_ascii_lowercase();
        let mut search = 0usize;
        let found = loop {
            let Some(rel) = lower[search..].find(&open) else {
                break None;
            };
            let abs = search + rel;
            let after = abs + open.len();
            if matches!(
                rest.as_bytes().get(after).copied(),
                Some(b' ')
                    | Some(b'\t')
                    | Some(b'\n')
                    | Some(b'\r')
                    | Some(b'>')
                    | Some(b'/')
                    | None
            ) {
                break Some(abs);
            }
            search = abs + 1;
        };
        let Some(p) = found else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..p]);
        let lower_tail = rest[p..].to_ascii_lowercase();
        let Some(end_rel) = lower_tail.find(&close) else {
            break;
        };
        rest = &rest[p + end_rel + close.len()..];
    }
    out
}

fn extract_html_attr<'a>(tag_content: &'a str, attr: &str) -> Option<&'a str> {
    let lower = tag_content.to_ascii_lowercase();
    for quote in ['"', '\''] {
        let needle = format!("{attr}={quote}");
        if let Some(pos) = lower.find(&needle) {
            let start = pos + needle.len();
            if let Some(end) = tag_content[start..].find(quote) {
                return Some(&tag_content[start..start + end]);
            }
        }
    }
    None
}

fn decode_html_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
}

fn html_to_markdown(html: &str) -> String {
    let html = remove_html_section(html, "head");
    let html = remove_html_section(&html, "script");
    let html = remove_html_section(&html, "style");
    let html = remove_html_section(&html, "nav");
    let html = remove_html_section(&html, "footer");

    let mut out = String::with_capacity(html.len() / 2);
    let mut rest = html.as_str();
    let mut link_hrefs: Vec<String> = Vec::new();

    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            out.push_str(&decode_html_entities(rest));
            break;
        };
        if lt > 0 {
            out.push_str(&decode_html_entities(&rest[..lt]));
            rest = &rest[lt..];
            continue;
        }
        let gt = match rest[1..].find('>') {
            Some(p) => p + 1,
            None => {
                out.push_str(&decode_html_entities(rest));
                break;
            }
        };
        let inner = &rest[1..gt];
        rest = &rest[gt + 1..];

        let trimmed = inner.trim();
        let (closing, raw_name) = match trimmed.strip_prefix('/') {
            Some(t) => (true, t.split_ascii_whitespace().next().unwrap_or("")),
            None => (false, trimmed.split_ascii_whitespace().next().unwrap_or("")),
        };
        let name = raw_name.trim_end_matches('/').to_ascii_lowercase();

        match (closing, name.as_str()) {
            (false, "br") => out.push('\n'),
            (false, "hr") => out.push_str("\n\n---\n\n"),
            (false, "h1") => out.push_str("\n\n# "),
            (false, "h2") => out.push_str("\n\n## "),
            (false, "h3") => out.push_str("\n\n### "),
            (false, "h4") => out.push_str("\n\n#### "),
            (false, "h5") => out.push_str("\n\n##### "),
            (false, "h6") => out.push_str("\n\n###### "),
            (true, "h1")
            | (true, "h2")
            | (true, "h3")
            | (true, "h4")
            | (true, "h5")
            | (true, "h6") => {
                out.push('\n');
            }
            (false, "p")
            | (false, "div")
            | (false, "section")
            | (false, "article")
            | (false, "main") => {
                out.push_str("\n\n");
            }
            (true, "p")
            | (true, "div")
            | (true, "section")
            | (true, "article")
            | (true, "main") => {
                out.push_str("\n\n");
            }
            (false, "li") => out.push_str("\n- "),
            (false, "ul") | (false, "ol") => out.push('\n'),
            (true, "ul") | (true, "ol") => out.push_str("\n\n"),
            (false, "blockquote") => out.push_str("\n\n> "),
            (false, "code") => out.push('`'),
            (true, "code") => out.push('`'),
            (false, "pre") => out.push_str("\n\n```\n"),
            (true, "pre") => out.push_str("\n```\n\n"),
            (false, "strong") | (false, "b") => out.push_str("**"),
            (true, "strong") | (true, "b") => out.push_str("**"),
            (false, "em") | (false, "i") => out.push('*'),
            (true, "em") | (true, "i") => out.push('*'),
            (false, "a") => {
                let href = extract_html_attr(inner, "href").unwrap_or("").to_string();
                out.push('[');
                link_hrefs.push(href);
            }
            (true, "a") => {
                let href = link_hrefs.pop().unwrap_or_default();
                if href.is_empty() {
                    out.push(']');
                } else {
                    out.push_str("](");
                    out.push_str(&href);
                    out.push(')');
                }
            }
            (false, "img") => {
                let alt = extract_html_attr(inner, "alt").unwrap_or("");
                let src = extract_html_attr(inner, "src").unwrap_or("");
                if !src.is_empty() {
                    out.push_str(&format!("![{alt}]({src})"));
                }
            }
            _ => {}
        }
    }

    // Collapse runs of 3+ newlines to 2
    let mut result = String::with_capacity(out.len());
    let mut nl_count = 0u8;
    for ch in out.chars() {
        if ch == '\n' {
            nl_count += 1;
            if nl_count <= 2 {
                result.push('\n');
            }
        } else {
            nl_count = 0;
            result.push(ch);
        }
    }
    result.trim().to_string()
}

fn accepts_markdown(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',').any(|part| {
                part.trim()
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("text/markdown")
            })
        })
        .unwrap_or(false)
}

async fn markdown_content_negotiation(
    request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let wants_markdown = accepts_markdown(request.headers());
    let response = next.run(request).await;

    let is_html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.contains("text/html"))
        .unwrap_or(false);

    if !is_html {
        return response;
    }

    if !wants_markdown {
        let mut response = response;
        response
            .headers_mut()
            .append(header::VARY, HeaderValue::from_static("Accept"));
        return response;
    }

    let (mut parts, body) = response.into_parts();
    let bytes = match axum::body::to_bytes(body, 4 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return axum::http::Response::from_parts(parts, axum::body::Body::empty()),
    };
    let html = match std::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(_) => return axum::http::Response::from_parts(parts, axum::body::Body::from(bytes)),
    };

    let markdown = html_to_markdown(html);
    let token_estimate = (markdown.len() / 4).max(1);

    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/markdown; charset=utf-8"),
    );
    parts
        .headers
        .append(header::VARY, HeaderValue::from_static("Accept"));
    if let Ok(val) = HeaderValue::from_str(&token_estimate.to_string()) {
        parts
            .headers
            .insert(HeaderName::from_static("x-markdown-tokens"), val);
    }

    axum::http::Response::from_parts(parts, axum::body::Body::from(markdown))
}

// ─── END MARKDOWN CONTENT NEGOTIATION ───────────────────────────────────────

async fn apply_content_security_policy(
    request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let policy = content_security_policy(request.uri().path());
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .entry(HeaderName::from_static("content-security-policy"))
        .or_insert(HeaderValue::from_static(policy));
    response
}

/// The policy of an answer that names none.
pub(crate) fn content_security_policy(path: &str) -> &'static str {
    // Match the tool regardless of an optional `/{locale}` prefix, so the
    // localised copies under e.g. /de/tools/qr-code/ get the same CSP.
    let has_tool =
        |name: &str| path == format!("/tools/{name}") || path.contains(&format!("/tools/{name}/"));
    if has_tool("pdf-sign") {
        PDF_SIGN_CONTENT_SECURITY_POLICY
    } else if has_tool("image-manipulation") || has_tool("qr-code") || has_tool("steganography") {
        CANVAS_TOOL_CONTENT_SECURITY_POLICY
    } else if has_tool("detect-ai-photo") {
        DETECT_AI_CONTENT_SECURITY_POLICY
    } else if has_tool("email-signature") {
        EMAIL_SIGNATURE_CONTENT_SECURITY_POLICY
    } else if path == "/guard/pow-worker.js" {
        // A worker is judged by its own policy; this one compiles WebAssembly.
        crate::guard::CSP
    } else if is_homepage_path(path) {
        HOMEPAGE_CONTENT_SECURITY_POLICY
    } else {
        DEFAULT_CONTENT_SECURITY_POLICY
    }
}

/// Cache only successful static assets for a short period. Personalized HTML,
/// JSON decisions, admin responses and errors default to no-store: they carry
/// one visitor's address and verdict.
async fn apply_cache_policy(
    request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_ascii_lowercase();
    let mut response = next.run(request).await;
    if response.headers().contains_key(header::CACHE_CONTROL) {
        return response;
    }

    let cacheable_asset = [
        ".css", ".js", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2",
        ".ttf", ".wasm", ".onnx",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix));
    let value = if matches!(method, axum::http::Method::GET | axum::http::Method::HEAD)
        && (response.status().is_success() || response.status() == StatusCode::NOT_MODIFIED)
        && cacheable_asset
    {
        "public, max-age=3600"
    } else {
        "no-store, max-age=0"
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(value));
    response
}

static API_CATALOG_DOC: LazyLock<String> = LazyLock::new(|| {
    fs::read_to_string("static-web/.well-known/api-catalog")
        .expect("missing static-web/.well-known/api-catalog")
});
static OPENAPI_DOC: LazyLock<String> = LazyLock::new(|| {
    fs::read_to_string("static-web/openapi.json").expect("missing static-web/openapi.json")
});
static API_DOCS_HTML: LazyLock<String> = LazyLock::new(|| {
    fs::read_to_string("static-web/docs/api/index.html")
        .expect("missing static-web/docs/api/index.html")
});

/// The public diagnostic page. Outside `static-web`, whose files anyone can get.
const PUBLIC_CHECK_TEMPLATE: &str = include_str!("public_check.html");

/// First path segments that ConnGuard answers itself.
const OWN_SEGMENTS: [&str; 10] = [
    "api", "docs", "fonts", "guard", "h", "img", "me", "ping", "products", "ws",
];

/// Where the public diagnostic page is served, if anywhere.
pub(crate) fn public_check_from_env() -> Result<Option<String>, String> {
    let path = public_check_path(std::env::var("CONNGUARD_PUBLIC_CHECK_PATH").unwrap_or_default())?;
    let first = path.as_deref().and_then(|path| path.split('/').nth(1));
    let in_front = std::env::var("WAF_UPSTREAM").is_ok_and(|site| !site.is_empty());
    match in_front && first == Some("__connguard") {
        true => Err("CONNGUARD_PUBLIC_CHECK_PATH must not be below /__connguard".into()),
        false => Ok(path),
    }
}

fn public_check_path(path: String) -> Result<Option<String>, String> {
    match path.as_str() {
        "" => return Ok(Some("/".into())),
        "off" => return Ok(None),
        _ => {}
    }
    let own = |first: &str| OWN_SEGMENTS.contains(&first);
    let plain = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    };
    let mut parts = path.split('/').skip(1);
    if path == "/"
        || path.starts_with('/')
            && !own(parts.clone().next().unwrap_or_default())
            && parts.all(plain)
    {
        return Ok(Some(path));
    }
    Err(format!(
        "CONNGUARD_PUBLIC_CHECK_PATH must be off or a path like /public_check, not below one of {OWN_SEGMENTS:?}"
    ))
}

/// What `/` answers while the diagnostic page is off or elsewhere.
pub(crate) const VERIFIER_LANDING: &str = "ConnGuard verifier\nAPI documentation: /docs/api\n";

fn device_label_from_ua(user_agent: Option<&str>) -> String {
    let ua = match user_agent {
        Some(ua) if !ua.is_empty() => ua.to_ascii_lowercase(),
        _ => return "IoT".into(),
    };

    let os = if ua.contains("windows") {
        "Windows"
    } else if ua.contains("mac os x") || ua.contains("macos") {
        "macOS"
    } else if ua.contains("android") {
        "Android"
    } else if ua.contains("kaios") {
        // Before the iOS branch: "KAIOS/2.5" contains "ios".
        "KaiOS"
    } else if ua.contains("iphone") || ua.contains("ipad") || ua.contains("ios") {
        "iOS"
    } else if ua.contains("linux") {
        "Linux"
    } else {
        "Unknown"
    };

    let browser = if ua.contains("edg/") || ua.contains("edge/") {
        "Edge"
    } else if ua.contains("chrome") {
        "Chrome"
    } else if ua.contains("firefox") {
        "Mozilla"
    } else if ua.contains("safari") {
        "Safari"
    } else if ua.contains("opera") || ua.contains("opr/") {
        "Opera"
    } else if ua.contains("mozilla") {
        "Mozilla"
    } else {
        "IoT"
    };

    if browser == "IoT" {
        return "IoT".into();
    }

    let os = if os == "Unknown" {
        "Unknown device"
    } else {
        os
    };
    format!("{browser} on {os}")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeviceOs {
    Windows,
    Apple,
    UnixLike,
    Unknown,
}

fn detect_device_os(user_agent: Option<&str>) -> DeviceOs {
    let ua = match user_agent {
        Some(ua) if !ua.is_empty() => ua.to_ascii_lowercase(),
        _ => return DeviceOs::Unknown,
    };

    // Unix-like tokens before the Apple ones: KaiOS feature phones (JioPhone,
    // Nokia 8110 4G) say "KAIOS/2.5", which contains "ios". "cros " with its
    // space, or "Microsoft Office/16.0 (Macintosh…)" would read as Chrome OS.
    if ua.contains("windows") {
        DeviceOs::Windows
    } else if ua.contains("android")
        || ua.contains("kaios")
        || ua.contains("linux")
        || ua.contains("cros ")
        || ua.contains("chrome os")
    {
        DeviceOs::UnixLike
    } else if ua.contains("mac os x")
        || ua.contains("macos")
        || ua.contains("iphone")
        || ua.contains("ipad")
        || ua.contains("ios")
    {
        DeviceOs::Apple
    } else {
        DeviceOs::Unknown
    }
}

/// Every browser sends a platform group plus an engine token, whatever its OS
/// (FreeBSD, OpenBSD, Fuchsia, OpenHarmony name no family above). Crawlers
/// either put "compatible;" in the group (Googlebot, YandexBot) or omit the
/// group (bingbot's "Mozilla/5.0 AppleWebKit/..."), so they stay non-browsers.
fn browser_shaped_ua(ua: Option<&str>) -> bool {
    const TOOLS: [&str; 7] = [
        "bot", "crawl", "spider", "curl", "python", "wget", "go-http",
    ];
    let Some(ua) = ua else {
        return false;
    };
    let ua = ua.to_ascii_lowercase();
    let Some(rest) = ua.strip_prefix("mozilla/5.0 (") else {
        return false;
    };
    let group = rest.split(')').next().unwrap_or(rest);
    !group.contains("compatible")
        && (ua.contains("gecko/") || ua.contains("applewebkit/"))
        && !TOOLS.iter().any(|tool| ua.contains(tool))
}

/// The OS family a User-Agent claims, as the TCP cross-check groups them.
pub(crate) fn ua_os_name(user_agent: Option<&str>) -> Option<&'static str> {
    match detect_device_os(user_agent) {
        DeviceOs::Windows => Some("Windows"),
        DeviceOs::Apple => Some("Apple"),
        DeviceOs::UnixLike => Some("Linux/Android"),
        DeviceOs::Unknown => None,
    }
}

/// An OS mismatch where only the server's view is available (the first paint,
/// `GET /me`): a TCP-terminating relay in front of a real browser shows the
/// same SYN as a spoofed UA, and only the page's own report tells them apart.
pub(crate) const OS_MISMATCH_UNDECIDED: &str = "TCP/IP stack is not the User-Agent's OS: a relay or a spoofed UA (the page's own report decides)";

/// [`OS_MISMATCH_UNDECIDED`] on a page whose probe never reported
/// (`bot_score::merge_unreported`), under the same cap.
pub(crate) const OS_MISMATCH_UNREPORTED: &str = "TCP/IP stack is not the User-Agent's OS: a relay or a spoofed UA (the page never reported to tell them apart)";

/// The cap on [`OS_MISMATCH_UNDECIDED`]: observe, never a challenge alone.
pub(crate) const OS_MISMATCH_UNDECIDED_MAX: u32 = 50;

pub fn verdict_inputs(label: &str, user_agent: Option<&str>) -> (u32, &'static str, &'static str) {
    // A verdict starts at zero: a clean device/connection scores 0 and points are
    // only added for an actual finding (VPN/proxy, device-vs-network mismatch,
    // crafted SYN). The geo-vs-RTT check of the scorers adds to this.

    // A crafted-SYN / scanner fingerprint is decided at the network layer and is
    // independent of whatever User-Agent the client claims, so short-circuit it
    // before the per-OS cross-check below. Only a SYN with two independent
    // crafting tells is decisive; the bare scanner shape is also what tiny
    // embedded stacks send, so it is a moderate, additive finding.
    if label == "BOT_SCANNER" {
        return (95, "Crafted SYN: scanner/bot", "BOT_SCANNER");
    }
    if label == "SPARSE_SYN" {
        return (
            50,
            "Scanner-shaped TCP SYN (at most one option, no window scaling): crafted or embedded stack",
            "SPARSE_SYN",
        );
    }

    let dev = detect_device_os(user_agent);

    // Non-browser or missing User-Agent (curl, wget, python-requests, custom
    // bots). This is a User-Agent-layer signal that does not depend on the
    // passive fingerprint, so evaluate it even when no SYN was captured.
    if matches!(dev, DeviceOs::Unknown) && !browser_shaped_ua(user_agent) {
        return (26, "Non-browser / unrecognised User-Agent", "UA_NONBROWSER");
    }

    // No passive SYN was captured for this connection (sniffer race, packet loss,
    // a NATed/long-lived/reused connection, or a path the capture never saw). A
    // missing fingerprint is no evidence of abuse: score 0 and let the other
    // layers decide.
    if label == "UNKNOWN" {
        return (0, "OS fingerprint not captured", "UNKNOWN");
    }

    // A SYN WAS captured but its stack matches no known OS profile. Genuinely
    // unusual, but an exotic-yet-real stack is possible, so weight it as a
    // moderate finding rather than a near-certain block.
    if label == "ANOMALY" || label == "TCP_VALID" {
        return (0, "TCP stack valid; OS family uncertain", "TCP_VALID");
    }

    // A browser on an OS no stack profile names (FreeBSD, OpenHarmony): no
    // family to compare its SYN with, so missing evidence like the above.
    if matches!(dev, DeviceOs::Unknown) {
        return (
            0,
            "TCP stack not cross-checked: the User-Agent names an OS without a stack profile (OS family uncertain)",
            "TCP_VALID",
        );
    }

    // A recognised OS stack was captured. If it belongs to a DIFFERENT OS family
    // than the one the User-Agent claims, the UA is spoofed — the strongest
    // passive impersonation signal (e.g. curl_cffi/impersonate or a headless
    // engine claiming Windows from a Linux host). The matching `_` arms below
    // emit `OS_MISMATCH` with an explainable reason instead of a generic
    // "ANOMALY".
    match dev {
        DeviceOs::UnixLike => match label {
            "UNIX_OK" => (0, "Device: OK; Conn: clean", "UNIX_OK"),
            "UNIX_VPN" => (30, "VPN in connection", "UNIX_VPN"),
            _ => (
                70,
                "UA claims Linux/Android but TCP/IP stack differs (spoofed UA)",
                "OS_MISMATCH",
            ),
        },
        DeviceOs::Windows => match label {
            "WINDOWS_OK" => (0, "Device: OK; Conn: clean", "WINDOWS_OK"),
            "WINDOWS_VPN" => (45, "Using VPN/Proxy", "WINDOWS_VPN"),
            _ => (
                70,
                "UA claims Windows but TCP/IP stack is non-Windows (spoofed UA)",
                "OS_MISMATCH",
            ),
        },
        DeviceOs::Apple => match label {
            "DARWIN_OK" => (0, "Device: OK; Conn: clean", "DARWIN_OK"),
            "DARWIN_VPN" => (45, "Apple VPN", "DARWIN_VPN"),
            _ => (
                70,
                "UA claims Apple but TCP/IP stack is non-Apple (spoofed UA)",
                "OS_MISMATCH",
            ),
        },
        // Already handled above, but the match must be exhaustive.
        DeviceOs::Unknown => (26, "Non-browser / unrecognised User-Agent", "UA_NONBROWSER"),
    }
}

fn append_link_header(response: &mut Response, value: &'static str) {
    response.headers_mut().append(
        HeaderName::from_static("link"),
        HeaderValue::from_static(value),
    );
}

fn static_text_response(body: &str, content_type: &'static str) -> Response {
    let mut response = body.to_string().into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

async fn api_catalog() -> Response {
    let mut response = static_text_response(
        API_CATALOG_DOC.as_str(),
        "application/linkset+json; profile=\"https://www.rfc-editor.org/info/rfc9727\"",
    );
    append_link_header(
        &mut response,
        "</.well-known/api-catalog>; rel=\"api-catalog\"; type=\"application/linkset+json\"",
    );
    response
}

async fn openapi_json() -> Response {
    static_text_response(
        OPENAPI_DOC.as_str(),
        "application/openapi+json; charset=utf-8",
    )
}

async fn api_docs() -> Response {
    static_text_response(API_DOCS_HTML.as_str(), "text/html; charset=utf-8")
}

async fn api_status() -> Response {
    json_no_store(api_status_value())
}

pub(crate) fn api_status_value() -> serde_json::Value {
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| OffsetDateTime::now_utc().unix_timestamp().to_string());

    json!({
        "status": "ok",
        "service": "ConnGuard Detection API",
        "version": env!("CARGO_PKG_VERSION"),
        "time": now,
        "discovery": {
            "api_catalog": format!("{SITE_ORIGIN}/.well-known/api-catalog"),
            "openapi": format!("{SITE_ORIGIN}/openapi.json"),
            "api_docs": format!("{SITE_ORIGIN}/docs/api"),
            "server_observed": format!("{SITE_ORIGIN}/api/fp/server-observed"),
            "decision": format!("{SITE_ORIGIN}/api/fp/observation")
        }
    })
}

async fn agent_services() -> impl IntoResponse {
    Json(agent_services_value())
}

pub(crate) fn agent_services_value() -> serde_json::Value {
    json!({
        "services": [
            {
                "name": "Custom Software Development",
                "category": "engineering",
                "description": "Rust and Python systems, migrations, backend performance work, and secure delivery for production teams.",
                "url": format!("{COMPANY_ORIGIN}/services/coding/")
            },
            {
                "name": "Penetration Testing",
                "category": "security-assessment",
                "description": "Web, network, cloud, and red-team testing with business-readable remediation reports.",
                "url": format!("{COMPANY_ORIGIN}/services/pentest/")
            },
            {
                "name": "Ransomware Recovery",
                "category": "incident-response",
                "description": "Containment, forensic recovery, decryptor research, and insurer-ready incident reporting.",
                "url": format!("{COMPANY_ORIGIN}/services/ransomware-recovery/")
            },
            {
                "name": "BotGuard Protection",
                "category": "product",
                "description": "Bot, proxy, VPN, and suspicious traffic risk scoring for fraud-sensitive products.",
                "url": format!("{SITE_ORIGIN}/")
            },
            {
                "name": "DocGuard Protection",
                "category": "product",
                "description": "Document fraud and tampering detection for high-risk workflows.",
                "url": format!("{COMPANY_ORIGIN}/products/docguard.html")
            },
            {
                "name": "DarkWeb Monitor",
                "category": "product",
                "description": "Exposure monitoring across leaked credentials, stealer logs, and underground sources.",
                "url": format!("{COMPANY_ORIGIN}/products/darkweb-monitor.html")
            },
            {
                "name": "VulnScan",
                "category": "product",
                "description": "Automated attack-surface discovery and vulnerability scanning.",
                "url": format!("{COMPANY_ORIGIN}/products/vulnerability-scan-hub.html")
            }
        ]
    })
}

async fn agent_contact_options() -> impl IntoResponse {
    Json(agent_contact_options_value())
}

pub(crate) fn agent_contact_options_value() -> serde_json::Value {
    json!({
        "contacts": [
            {
                "type": "email",
                "label": "hello@pwn-all.com",
                "href": "mailto:hello@pwn-all.com",
                "security": "standard email"
            },
            {
                "type": "pgp-key",
                "label": "PGP public key",
                "href": format!("{COMPANY_ORIGIN}/files/publickey.hello@pwn-all.com-2abb4fae8b6df5e1c9c0581a376cf9b7c22ef53066bbdf4b16ade6b1570fe101.asc"),
                "security": "use for encrypted email"
            },
            {
                "type": "signal",
                "label": "Signal encrypted message",
                "href": "https://signal.me/#eu/Ut72cZr_nECUwnPWdQ4dRDgDESfI-ovZgg7SF_pRFKO6gCSriPNGZ5s_M4wRRNjH",
                "security": "encrypted messenger"
            }
        ]
    })
}

/// Build the JSON `/me` response, attaching the no-store cache directive and —
/// only once the in-process QUIC listener has successfully bound
/// — the `Alt-Svc` header that makes browsers upgrade to HTTP/3.
fn me_response(verdict: crate::bot_score::MeVerdict) -> Response {
    let mut resp = Json(verdict).into_response();
    let h = resp.headers_mut();
    // Per-connection verdict must never be cached.
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    if crate::bot_score::h3_enabled() {
        h.insert(
            HeaderName::from_static("alt-svc"),
            HeaderValue::from_static(crate::bot_score::ALT_SVC_H3),
        );
    }
    resp
}

/// `GET /me` — returns the server-side verdict for the calling connection plus
/// the HTTP version this request arrived over (the protocol seam the JS probe
/// reads to learn whether it reached us via h2/h3). No client merge yet.
async fn me_get(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    let version = req.version();
    let ua = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());
    let addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let http_fp = http_fingerprint(req.headers());

    settle_relay(&state.fp, addr, version).await;
    let mut server = crate::bot_score::collect_server_signals(
        &state.fp,
        &state.geo,
        &state.asn,
        addr,
        version,
        None,
        ua.as_deref(),
        state.ip_used_h3(addr.ip()),
        state.honeypot.summary_for_ip(addr.ip()),
        http_fp.clone(),
    );
    server.sni_host = request_sni_host(req.extensions(), req.uri(), req.headers());
    apply_rdns(&state, &mut server);
    // No page token on this first GET: do not attribute a shared-IP aggregate to
    // the caller. Behavior becomes available on the token-bearing POST.
    apply_behavior(&state, &mut server, None);
    apply_proxy_headers(&mut server, req.headers());
    apply_fetch_metadata(&mut server, req.headers(), false);
    apply_http_semantics(&mut server, req.headers(), false);
    apply_page_then_me(&state, &mut server, &req, addr.ip());
    // The first GET is issued immediately after the page response, before an
    // Alt-Svc upgrade or honeypot images have had a fair chance to complete — and
    // before the probe has echoed its page token, so the WS app-RTT signal (bound
    // to that token) is only applied on the subsequent valid POST below.
    let verdict = crate::bot_score::merge(server, None, false);
    log_me_verdict(&verdict, false);
    me_response(verdict)
}

/// `POST /me` — body is the browser probe's [`crate::bot_score::ClientSignals`].
/// We recompute the server signals for the connection (never trusting any
/// client-reported score), merge, and return the fused 0–100 verdict + reasons.
async fn me_post(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    const MAX_CLIENT_BODY: usize = 64 * 1024;
    let version = req.version();
    let ua = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());
    let addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let http_fp = http_fingerprint(req.headers());
    // Capture headers before the body consumes `req` (proxy-header leak check).
    let headers = req.headers().clone();
    let h2 = req
        .extensions()
        .get::<crate::stack_fp::ConnPrefix>()
        .and_then(|prefix| prefix.h2_print());
    let sni_host = request_sni_host(req.extensions(), req.uri(), req.headers());

    let body = match axum::body::to_bytes(req.into_body(), MAX_CLIENT_BODY).await {
        Ok(body) => body,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "client observation body too large",
            )
                .into_response();
        }
    };
    // Invalid or truncated JSON is not a client observation. Treat it as absent
    // (server/network signals still produce a verdict) instead of fabricating a
    // Default payload whose zero/empty fields look like headless anomalies.
    let client = crate::bot_score::ClientSignals::read(&body);
    if let Some(refused) = refuse_verdict_request(&state, client.as_ref(), addr.ip()) {
        return refused;
    }
    // Only an admitted report: a refused one is logged nowhere.
    note_report(&state, client.as_ref().and_then(|c| c.hp_token.as_deref()));

    settle_relay(&state.fp, addr, version).await;
    let mut server = crate::bot_score::collect_server_signals(
        &state.fp,
        &state.geo,
        &state.asn,
        addr,
        version,
        None,
        ua.as_deref(),
        state.ip_used_h3(addr.ip()),
        honeypot_summary(&state, client.as_ref(), addr.ip()),
        http_fp.clone(),
    );
    // This connection's own SYN, before a /ws sibling's may stand in for it.
    let own_syn = server.fp_exact;
    apply_udp_egress(&state, &mut server);
    server.h2 = h2;
    server.sni_host = sni_host;
    apply_rdns(&state, &mut server);
    if let Some(token) = client.as_ref().and_then(|c| c.hp_token.as_deref()) {
        // Bind H3 proof to this page load instead of letting another browser
        // behind the same NAT clear the protocol signal for this client.
        server.h3_seen = state.honeypot.h3_for_token(token, addr.ip());
    }
    apply_dns_leak(
        &state,
        &mut server,
        client.as_ref().and_then(|c| c.hp_token.as_deref()),
    );
    let live = client.as_ref().is_some_and(|c| c.live);
    let behavior_token = client
        .as_ref()
        .and_then(|c| c.hp_token.as_deref())
        .filter(|t| state.honeypot.valid_token_for_ip(t, addr.ip()));
    // A live re-POST is paced by the visitor's gestures, not by a schedule. A
    // client can opt its POSTs out of this series by setting live; it is still
    // capped at MAX_POSTS_PER_TOKEN verdicts per token, and decoy refetches
    // still count.
    if let Some(token) = behavior_token
        && !live
    {
        state
            .behavior
            .record_session(token, crate::behavior::now_us());
    }
    apply_behavior(&state, &mut server, behavior_token);
    apply_app_rtt(
        &state,
        &mut server,
        client.as_ref().and_then(|c| c.hp_token.as_deref()),
    );
    apply_proxy_headers(&mut server, &headers);
    apply_fetch_metadata(&mut server, &headers, true);
    apply_http_semantics(&mut server, &headers, true);
    let verdict = crate::bot_score::merge(server, client.as_ref(), true);
    state
        .guard
        .note_me(&state, client.as_ref(), &verdict, addr.ip());
    if verdict.client_seen {
        state.fp.note_tcp_me(own_syn);
    }
    note_me_mss(&state, &verdict, live);
    log_me_verdict(&verdict, live);
    if let Some(token) = client
        .as_ref()
        .and_then(|c| c.hp_token.as_deref())
        .filter(|_| !live)
    {
        pair_verdicts(&state, token, addr.ip(), Scorer::Me, me_brief(&verdict));
    }
    me_response(verdict)
}

/// Audit log of a scored `/me`, like v21's `risk_decision`: the /24 or /48
/// prefix, the scores and the finding codes, so a reported verdict can be traced
/// to what produced it. No raw IP or user agent. For some WebKit visitors it
/// adds the JA4 and the Safari version ([`webkit_stack_note`]), for a TCP
/// hello offering obsolete cipher classes their bits (`tls_legacy=0x01`), and
/// the fire bits of the rules on trial it judged (`shadow=`). A `GET /me` is
/// logged only when a rule on trial judged it (`get=1`).
pub(crate) fn log_me_verdict(v: &crate::bot_score::MeVerdict, live: bool) {
    if let Some(line) = me_verdict_line(v, live) {
        #[cfg(test)]
        LOGGED_ME_VERDICT.set(Some(line.clone()));
        eprintln!("{line}");
    }
}

/// A scored `/me` (not a live re-POST) on a reduced MSS, for `capture_stats`
/// (`P0fFp::note_me_mss`): the SYN's exact MSS and label, and its address's
/// network.
pub(crate) fn note_me_mss(state: &AppState, v: &crate::bot_score::MeVerdict, live: bool) {
    let s = &v.server;
    let (Some(mss), Ok(ip)) = (s.mss, s.ip.parse::<IpAddr>()) else {
        return;
    };
    if !v.client_seen || live || !s.mtu_reduced {
        return;
    }
    use crate::p0f_fp::MssNet;
    let net = if s.datacenter {
        MssNet::Hosting
    } else if s.asn_unlisted {
        MssNet::Unlisted
    } else {
        MssNet::Other
    };
    state.fp.note_me_mss(ip.is_ipv6(), mss, &s.p0f_label, net);
}

#[cfg(test)]
thread_local! {
    /// The last `me_verdict` line this thread logged: flow tests read what a
    /// handler logged, not a line rebuilt beside it.
    pub(crate) static LOGGED_ME_VERDICT: std::cell::Cell<Option<String>> =
        const { std::cell::Cell::new(None) };
}

/// The `me_verdict` line of a scored `/me`; `None` before client signals,
/// unless a rule on trial judged the `GET`: that line ends `get=1` and the UA's
/// engine family ([`ua_engine`]) in place of the page load's features, as a
/// `GET` carries no page token.
pub(crate) fn me_verdict_line(v: &crate::bot_score::MeVerdict, live: bool) -> Option<String> {
    if !v.client_seen && v.shadow.is_empty() {
        return None;
    }
    let prefix = v
        .server
        .ip
        .parse()
        .map(crate::fp_v21::ip_prefix)
        .unwrap_or_default();
    let codes = logged_codes(v.signals.iter().map(|s| s.code));
    // HTTP/3: the transport-parameter bits and the JA4q behind them, so a
    // QUIC stack finding can be audited (no parameter ids or values), and
    // whether the hello's extensions came sorted: the watch on the template
    // rule. A rendered POST line with `quic_ext=sorted` (coded
    // network.interception or protocol.quic_fingerprint) is an unmeasured
    // Chromium fork or a QUIC-terminating gateway; lines under other UAs show
    // whether Safari or Firefox ever sort. A GET /me is logged only when a
    // rule on trial judged it, so curl_cffi's own catch mostly is not. And
    // which ALPS codepoint the hello
    // carried: on a line with `quic_tp=g1v1r1` and `quic_ext=unsorted`, a
    // QUIC hello finding with `quic_alps=none` is the ALPS rule alone
    // (`stack_fp::quic_alps_mismatch`): Firefox under a Chrome UA, or a
    // Chromium fork with a QUIC stack of its own. And whether the sniffer saw
    // this connection's first Initial numbered 0 (`quic_pn0=`; `-` without
    // its own record of this hello): on a line with `quic_tp=g1v1r1`,
    // `quic_ext=unsorted` and `quic_alps=new|old`, a QUIC hello finding is
    // the packet-number rule alone (`stack_fp::quic_pn_mismatch`).
    use crate::tls_fp::{MARK_ALPS_NEW, MARK_ALPS_OLD};
    let either = MARK_ALPS_OLD | MARK_ALPS_NEW;
    let alps = match v.server.tls_marks.map(|m| m & either) {
        Some(0) => "none",
        Some(MARK_ALPS_OLD) => "old",
        Some(MARK_ALPS_NEW) => "new",
        Some(_) => "both",
        None => "-",
    };
    let quic = match &v.server.quic_tp {
        Some(tp) => format!(
            " quic_tp={tp} ja4q={} quic_ext={} quic_alps={alps} quic_pn0={}",
            v.server.ja4.as_deref().unwrap_or("-"),
            match v.server.quic_ext_sorted {
                Some(true) => "sorted",
                Some(false) => "unsorted",
                None => "-",
            },
            match v.server.quic_pn_zero {
                Some(true) => "yes",
                Some(false) => "no",
                None => "-",
            }
        ),
        None => String::new(),
    };
    // The HTTP/3 preface as a coarse class (order, GREASE, count), to find
    // the Chromium forks whose own stacks this check has not measured.
    let h3 = if v.protocol == "h3" {
        let class = v.server.h3.as_ref().map(crate::h3_tap::H3Print::class);
        format!(" h3={}", class.as_deref().unwrap_or("-"))
    } else {
        String::new()
    };
    // HTTP/3: JA4_a and the cipher hash of the page load's `/ws` hello the
    // TCP stack rules judged (`sibling_hello`), not its extension hash.
    let ws_hello = v
        .server
        .sibling_hello
        .as_ref()
        .and_then(|h| {
            let mut parts = h.ja4.split('_');
            Some(format!(" ws_hello={}_{}", parts.next()?, parts.next()?))
        })
        .unwrap_or_default();
    let webkit = webkit_stack_note(
        v.server.user_agent.as_deref(),
        v.server.ja4.as_deref(),
        v.server.ja4_exact,
        &v.signals,
    );
    // What the TURN endpoint saw over each IP version, without the address:
    // nothing, the connection's own path, or another one.
    let has = |code: &str| v.signals.iter().any(|s| s.code == code);
    let udp = match (&v.server.udp_egress, has("network.udp_egress")) {
        (None, _) => "none",
        (Some(_), false) => "same",
        (Some(_), true) => "split",
    };
    let udp6 = match (&v.server.udp_egress_v6, has("network.ipv6_leak")) {
        (None, _) => "none",
        (Some(_), false) => "seen",
        (Some(_), true) => "split",
    };
    // Tells the legacy-suite rule apart from the other parts of a TLS stack
    // finding (`stack_fp::legacy_suites`): the connection's own hello, or
    // over HTTP/3 the page load's `/ws` one.
    let ws_legacy = v.server.sibling_hello.as_ref().map_or(0, |h| h.legacy);
    let legacy = match v.server.tls_legacy_suites | ws_legacy {
        0 => String::new(),
        mask => format!(" tls_legacy={mask:#04x}"),
    };
    let (ja4, tls_issues) = (ja4_source(&v.server), tls_issues(&v.server));
    // Which client-hint part fired, to find the forks the check has not
    // measured (Samsung Internet, Whale, WebView2).
    let uach = v
        .signals
        .iter()
        .filter(|s| s.code == "consistency.client_hints_js")
        .find_map(|s| ua_ch_js_kind(&s.message))
        .map_or_else(String::new, |kind| format!(" uach={kind}"));
    // Rules on trial: each one the verdict judged, and whether it fired (in
    // shadow); absent where none judged it.
    let shadow = if v.shadow.is_empty() {
        String::new()
    } else {
        let flags: Vec<String> = v
            .shadow
            .iter()
            .map(|(rule, fired)| format!("{rule}:{}", u8::from(*fired)))
            .collect();
        format!(" shadow={}", flags.join(","))
    };
    Some(format!(
        "me_verdict ip_prefix={prefix} score={} action={} anonymity={} label={} proto={} codes={} udp={udp} udp6={udp6}{quic}{h3}{ws_hello}{webkit}{legacy}{uach} rtt_src={} ws_ping={} relay_leg={} clock={} icmp={} ja4={ja4} tls_relay={}/{} tls_issues={tls_issues} mods={} gated={} live={}{shadow} {}",
        v.score,
        v.action,
        v.anonymity,
        v.server.p0f_label,
        v.protocol,
        codes.join(","),
        crate::bot_score::rtt_source(&v.reasons),
        // The WebSocket ping comparison's class (`AppRttRecord::ping_class`),
        // no times: the relay tier's calibration.
        v.server.ws_ping,
        // The hidden leg's class only: no times, no late-pong count.
        v.server.relay_leg.map_or("-", |r| r.leg),
        // The TCP timestamp clock's class (`bot_score::load_clock_class`),
        // no rate: the clock relay's calibration under every UA.
        v.server.tcp_clock_class,
        // The ICMP echo comparison's class (`icmp_probe::icmp_class`), no
        // times: `-` while the probe is off.
        v.server.icmp,
        // The TLS reply timing's classes, this connection's and the page's
        // `/ws` (`geo_rtt::relay_class`), no times.
        v.server.tls_relay_own,
        v.server.tls_relay_page,
        mods_text(&v.modalities),
        u8::from(v.gated),
        u8::from(live),
        if v.client_seen {
            verdict_features(&v.server)
        } else {
            format!("get=1 ua={}", ua_engine(v.server.user_agent.as_deref()))
        }
    ))
}

/// The engine family a `get=1` line names (`stack_fp::ua_family`), which
/// nothing else on it shows: the rule's fires are counted per family (Firefox's
/// h2/h3 split is one class). No version or name.
fn ua_engine(ua: Option<&str>) -> &'static str {
    use crate::stack_fp::Family;
    match ua.and_then(crate::stack_fp::ua_family) {
        Some(Family::Chromium) => "chromium",
        Some(Family::Firefox) => "firefox",
        Some(Family::WebKit) => "webkit",
        None => "other",
    }
}

/// The ClientHello's rule bits (`tls_fp::ISSUE_*`), to tell which one a TLS
/// finding rests on and whether it collapsed into interception.
fn tls_issues(s: &crate::bot_score::ServerSignals) -> String {
    if s.ja4_exact {
        format!("{:#04x}", s.tls_semantic_issues)
    } else {
        "-".to_owned()
    }
}

/// Whether the hello judged was this connection's own, another one's from the
/// address, or none: a browser with its own SYN and no JA4 is never scored,
/// only logged.
fn ja4_source(s: &crate::bot_score::ServerSignals) -> &'static str {
    match (&s.ja4, s.ja4_exact) {
        (Some(_), true) => "exact",
        (Some(_), false) => "fallback",
        (None, _) => "none",
    }
}

/// The audit line of a page whose probe never reported
/// (`log_unreported_pages`), `me_verdict`'s counterpart: the /24 or /48
/// prefix, the scores and finding codes, whether it was a prefetch, the
/// TLS facts the stack rules read, and what the page fetched by then (its
/// decoys as `seq=`'s `hp=`, and whether its `/ws` timing completed).
pub(crate) fn page_verdict_line(v: &crate::bot_score::MeVerdict, prefetch: bool) -> String {
    let s = &v.server;
    let prefix = v
        .server
        .ip
        .parse()
        .map(crate::fp_v21::ip_prefix)
        .unwrap_or_default();
    format!(
        "page_verdict ip_prefix={prefix} score={} action={} anonymity={} label={} proto={} codes={} prefetch={} rtt_src={} ja4={} tls_issues={} mods={} gated={} hp={}/{}{}{} ws={}{}",
        v.score,
        v.action,
        v.anonymity,
        s.p0f_label,
        v.protocol,
        logged_codes(v.signals.iter().map(|s| s.code)).join(","),
        u8::from(prefetch),
        crate::bot_score::rtt_source(&v.reasons),
        ja4_source(s),
        tls_issues(s),
        mods_text(&v.modalities),
        u8::from(v.gated),
        s.honeypot_loaded,
        s.honeypot_total,
        if s.honeypot_trap { "t" } else { "" },
        if s.honeypot_css_conflict { "x" } else { "" },
        u8::from(s.ws_rtt_valid),
        if s.ws_rtt_lagged { "l" } else { "" }
    )
}

/// What the server itself measured of the page load behind a verdict, to
/// calibrate the behavioural rules (`scripts/verdict_telemetry.py`): which
/// `/me` of its page this is (`seq`, counted by the server), the decoys
/// delivered (`t` trap, `x` exclusive pointer beacons), the page token's
/// request-timing series and whether its `/ws` timing completed (`l`: while
/// the server itself fell behind, `ws_rtt::AppRttRecord::lag_us`). Rounded
/// counts only; nothing from the client's report.
pub(crate) fn verdict_features(s: &crate::bot_score::ServerSignals) -> String {
    let ratio = |r: Option<f64>| r.map_or_else(|| "-".to_owned(), |r| format!("{r:.2}"));
    format!(
        "seq={} hp={}/{}{}{} beh=n{},s{:.0},g{:.0},cv{},mad{},ac{},r{}/{} ws={}{}",
        s.honeypot_verdicts,
        s.honeypot_loaded,
        s.honeypot_total,
        if s.honeypot_trap { "t" } else { "" },
        if s.honeypot_css_conflict { "x" } else { "" },
        s.behavior_samples,
        s.behavior_span_secs,
        s.mean_gap_ms,
        ratio(s.cadence_cv),
        ratio(s.cadence_mad_ratio),
        ratio(s.cadence_autocorr),
        s.req_count_10s,
        s.req_count_60s,
        u8::from(s.ws_rtt_valid),
        if s.ws_rtt_lagged { "l" } else { "" }
    )
}

/// Audit log of a v21 decision, the counterpart of `me_verdict`: the prefix,
/// hashes, scores and codes (no raw PII).
pub(crate) fn log_risk_decision(
    so: &crate::fp_v21::ServerObserved,
    obs: &crate::fp_v21::Observation,
) {
    eprintln!(
        "risk_decision ip_prefix={} device_core={} bot_score={} action={} confidence={} prior={} drift={} rtt_src={} anonymity={} codes={} mods={} gated={}",
        so.ip_prefix,
        obs.device_core.hash,
        obs.risk.bot_score,
        obs.risk.final_action,
        obs.risk.confidence,
        obs.temporal.prior_observations,
        obs.temporal.drift_score,
        crate::bot_score::rtt_source(&obs.risk.reasons),
        obs.risk.anonymity,
        logged_codes(obs.risk.signals.iter().map(|s| s.code)).join(","),
        mods_text(&obs.risk.modalities),
        u8::from(obs.risk.gated)
    );
}

/// The finding codes a decision line carries: no `none` or coverage notes,
/// each code once, in the order found.
pub(crate) fn logged_codes(codes: impl IntoIterator<Item = &'static str>) -> Vec<&'static str> {
    let mut out = Vec::new();
    for code in codes {
        if code != "none" && !code.starts_with("coverage.") && !out.contains(&code) {
            out.push(code);
        }
    }
    out
}

/// The block gate's points per modality, `client:62+honeypot:15`, or `-`.
fn mods_text(modalities: &[(&str, u32)]) -> String {
    if modalities.is_empty() {
        return "-".into();
    }
    modalities
        .iter()
        .map(|(m, p)| format!("{m}:{p}"))
        .collect::<Vec<_>>()
        .join("+")
}

/// What `verdict_pair` keeps of a `/me` verdict.
pub(crate) fn me_brief(v: &crate::bot_score::MeVerdict) -> VerdictBrief {
    VerdictBrief {
        score: v.score,
        action: v.action,
        anonymity: v.anonymity,
        protocol: v.protocol,
        codes: logged_codes(v.signals.iter().map(|s| s.code)),
        detail: format!(
            "me_mods={} me_gated={}",
            mods_text(&v.modalities),
            u8::from(v.gated)
        ),
        page_ip: false,
    }
}

/// What `verdict_pair` keeps of a v21 decision: the action the page receives,
/// and the four parts its score sums.
pub(crate) fn v21_brief(
    so: &crate::fp_v21::ServerObserved,
    obs: &crate::fp_v21::Observation,
) -> VerdictBrief {
    let r = &obs.risk;
    VerdictBrief {
        score: r.bot_score,
        action: match r.final_action.as_str() {
            "allow" => "allow",
            "allow_log" => "allow_log",
            "challenge" => "challenge",
            "review_block" => "review_block",
            _ => "unknown",
        },
        anonymity: r.anonymity,
        protocol: match so.protocol.as_str() {
            "h3" => "h3",
            "h2" => "h2",
            _ => "h1",
        },
        codes: logged_codes(r.signals.iter().map(|s| s.code)),
        detail: format!(
            "v21_parts=a{},c{},p{},b{} v21_mods={} v21_gated={}",
            r.automation_score,
            r.contradiction_score,
            r.protocol_mismatch_score,
            r.browser_risk,
            mods_text(&r.modalities),
            u8::from(r.gated)
        ),
        page_ip: false,
    }
}

/// One line per homepage load with both scorers' verdicts side by side.
/// `shown`/`by` reconstruct the homepage's first paint (the probe's
/// `moreSevere` over `capV21`): v21 raises the page to challenge at most, and
/// wins a tie of ranks by a higher score. The page showed one scorer alone if
/// the other passed the probe's 9 s fetch timeout, and live re-scoring is not
/// covered. `agree` compares the uncapped ranks.
pub(crate) fn verdict_pair_line(page_ip: IpAddr, me: &VerdictBrief, v21: &VerdictBrief) -> String {
    use crate::bot_score::action_rank;
    fn list<'a>(codes: impl Iterator<Item = &'a &'static str>) -> String {
        let mut out: Vec<&str> = Vec::new();
        for &code in codes {
            if !out.contains(&code) {
                out.push(code);
            }
        }
        if out.is_empty() {
            "-".into()
        } else {
            out.join(",")
        }
    }
    let (rm, rv) = (action_rank(me.action), action_rank(v21.action));
    let rvs = rv.min(2);
    let by_v21 = rvs > rm || (rvs == rm && v21.score > me.score);
    let shown = match (by_v21, rv > 2) {
        (false, _) => me.action,
        (true, true) => "challenge",
        (true, false) => v21.action,
    };
    let agree = match rm.cmp(&rv) {
        std::cmp::Ordering::Equal => "same",
        std::cmp::Ordering::Greater => "me_stricter",
        std::cmp::Ordering::Less => "v21_stricter",
    };
    let from = |b: &VerdictBrief| if b.page_ip { "page" } else { "other" };
    let both = list(me.codes.iter().filter(|c| v21.codes.contains(c)));
    let only_me = list(me.codes.iter().filter(|c| !v21.codes.contains(c)));
    let only_v21 = list(v21.codes.iter().filter(|c| !me.codes.contains(c)));
    format!(
        "verdict_pair ip_prefix={} proto={}/{} me={}/{} v21={}/{} shown={shown} by={} agree={agree} anonymity={}/{} from={}/{} {} {} both={both} only_me={only_me} only_v21={only_v21}",
        crate::fp_v21::ip_prefix(canonical_ip(page_ip)),
        me.protocol,
        v21.protocol,
        me.score,
        me.action,
        v21.score,
        v21.action,
        if by_v21 { "v21" } else { "me" },
        me.anonymity,
        v21.anonymity,
        from(me),
        from(v21),
        me.detail,
        v21.detail,
    )
}

/// Keep one scorer's verdict on a homepage load and, once the other one's is
/// in, log both as one `verdict_pair` line (returned for tests).
pub(crate) fn pair_verdicts(
    state: &AppState,
    token: &str,
    ip: IpAddr,
    scorer: Scorer,
    brief: VerdictBrief,
) -> Option<String> {
    let (page_ip, me, v21) = state.honeypot.pair_verdict(token, ip, scorer, brief)?;
    let line = verdict_pair_line(page_ip, &me, &v21);
    eprintln!("{line}");
    Some(line)
}

/// ` ja4=… safari=…` for the WebKit verdicts worth reading back, empty for
/// every other one: a Safari-shaped UA outside the judged range (Safari 28,
/// or below the captured floor), whose hello can then be learned from the
/// journal, and a WebKit verdict that flagged the TLS, QUIC or HTTP/2 stack,
/// which can then be checked for a false positive. `-` for a JA4 that was not
/// this connection's own and for a UA outside Safari's own shape.
pub(crate) fn webkit_stack_note(
    ua: Option<&str>,
    ja4: Option<&str>,
    ja4_exact: bool,
    signals: &[crate::bot_score::DetectionSignal],
) -> String {
    let Some(ua) =
        ua.filter(|ua| crate::stack_fp::ua_family(ua) == Some(crate::stack_fp::Family::WebKit))
    else {
        return String::new();
    };
    let version = crate::stack_fp::safari_version(ua);
    let unjudged = version.is_some() && !crate::stack_fp::safari_judged(ua);
    let flagged = signals.iter().any(|s| match s.code {
        "protocol.tls_fingerprint" | "protocol.h2_fingerprint" | "protocol.quic_fingerprint" => {
            true
        }
        // Interception also collapses a foreign SYN or an SNI/Host mismatch
        // alone (iCloud Private Relay's egress): only its ClientHello and
        // preface parts are the stack's own. None of these
        // phrases fits in a quoted name, which has no spaces.
        "network.interception" => {
            s.message.contains("TLS ClientHello")
                || s.message.contains("QUIC ClientHello")
                || s.message.contains("HTTP/2 connection preface")
        }
        _ => false,
    });
    if !unjudged && !flagged {
        return String::new();
    }
    let ja4 = ja4.filter(|_| ja4_exact).unwrap_or("-");
    let safari = version.map_or_else(
        || "-".to_string(),
        |(major, minor)| format!("{major}.{minor}"),
    );
    format!(" ja4={ja4} safari={safari}")
}

/// Tailored CSP for the `/` risk-scanner page: same-origin scripts + the `/me`
/// fetch + data: images + the honeypot `<img>`s. No Trusted-Types requirement
/// (the probe is sink-safe), so it stays simple.
///
/// No inline `<script>` at all: the theme is auto-only (CSS `prefers-color-scheme`
/// in `public_check.html`), so `script-src` is a strict `'self'` with no hash.
/// `connect-src` names the beacon's port, not a host: any installation has its own.
pub(crate) const BOT_HOME_CSP: &str = "default-src 'self'; \
script-src 'self'; \
connect-src 'self' https://*:8443 wss:; \
img-src 'self' data:; \
style-src 'self' 'unsafe-inline'; \
object-src 'none'; \
base-uri 'self'; \
frame-ancestors 'none'; \
form-action 'self';";

fn score_hex(score: u32) -> &'static str {
    match score {
        0..=25 => "#21c07a",
        26..=50 => "#e3b341",
        _ => "#e5534b",
    }
}

/// Minimal HTML-attribute/text escaping. The User-Agent (and anything derived
/// from it) is attacker-controlled and gets interpolated into the page, so it
/// must be escaped to avoid reflected XSS.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// The country the homepage stage draws a flag for at first paint. Only a plain
/// ISO 3166 alpha-2 code reaches the page; anything else is the neutral "XX".
fn page_country(geo_cc: Option<&str>) -> &str {
    geo_cc
        .filter(|cc| cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_uppercase()))
        .unwrap_or("XX")
}

impl AppState {
    /// The name whose lookup shows the resolver of this page's visitor.
    pub(crate) fn dns_name(&self, token: &str) -> Option<String> {
        let zone = self.dns_zone.as_deref().filter(|zone| !zone.is_empty())?;
        Some(self.dns.name_for(token, zone))
    }
}

/// Server-render the `/` page with the per-connection signals already filled in,
/// so MSS/MTU/RTT/label/protocol are present at first paint (no JS round-trip).
pub(crate) fn home_html(
    verdict: &crate::bot_score::MeVerdict,
    hp_token: &str,
    hp_decoys: &str,
    turn: &str,
    dns_name: Option<&str>,
    base: &str,
) -> String {
    let s = &verdict.server;
    // ServerSignals.ip is already canonical (IPv4-mapped `::ffff:` stripped in
    // collect_server_signals), so no further stripping is needed here.
    let ip_disp = s.ip.clone();
    let device = device_label_from_ua(s.user_agent.as_deref());
    let rtt = match s.rtt_ms {
        Some(ms) => format!("{ms:.1} ms"),
        None => "n/a".into(),
    };
    let mtu = match (s.mtu, s.mss) {
        (Some(mtu), Some(mss)) => format!("{mtu} (mss {mss})"),
        _ => "n/a".into(),
    };
    let reason = verdict
        .reasons
        .first()
        .cloned()
        .unwrap_or_else(|| "—".into());

    // Render the passive fail-open decision immediately. A missed SYN lowers
    // coverage; it does not make the existing server verdict unavailable. This
    // keeps the service useful with JavaScript disabled while the probe can still
    // enrich the result progressively.
    let score_str = verdict.score.to_string();
    let action_str = verdict.action.to_uppercase();
    let color = score_hex(verdict.score);

    let html = PUBLIC_CHECK_TEMPLATE
        .replace("{{GEO_CC}}", page_country(s.geo_cc.as_deref()))
        .replace("{{IP}}", &html_escape(&ip_disp))
        .replace("{{DEVICE}}", &html_escape(&device))
        .replace("{{LABEL}}", &html_escape(&s.p0f_label))
        .replace("{{RTT}}", &rtt)
        .replace("{{MTU}}", &mtu)
        .replace("{{PROTO}}", &s.protocol.to_uppercase())
        .replace("{{SCORE}}", &score_str)
        .replace("{{ACTION}}", &action_str)
        .replace("{{COLOR}}", color)
        .replace("{{REASON}}", &html_escape(&reason));

    // DNS-leak probe (opt-in): a resource hint for the page's own name so the
    // client's recursive resolver queries our authoritative responder, letting us
    // geolocate the resolver vs the connection IP. Resource hints aren't gated by
    // connect-src CSP.
    let html = html
        .replace(
            "{{HP_DECOYS}}",
            &hp_decoys.replace(&format!("/h/{hp_token}/"), &format!("{base}/h/{hp_token}/")),
        )
        .replace("{{TURN}}", turn)
        .replace("{{BASE}}", base);
    match dns_name {
        Some(name) => {
            let hint = format!(
                "<link rel=\"dns-prefetch\" href=\"//{name}\">\
                 <link rel=\"preconnect\" href=\"//{name}\">\n</head>"
            );
            html.replacen("</head>", &hint, 1)
        }
        _ => html,
    }
}

/// The public diagnostic page: the live connection-risk scanner, server-rendered
/// with the network fingerprint already in place. The probe script then layers
/// the in-browser checks on top via `/me`.
async fn home_page(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    let version = req.version();
    let ua = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());
    let addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let http_fp = http_fingerprint(req.headers());

    settle_relay(&state.fp, addr, version).await;
    let mut server = crate::bot_score::collect_server_signals(
        &state.fp,
        &state.geo,
        &state.asn,
        addr,
        version,
        None,
        ua.as_deref(),
        state.ip_used_h3(addr.ip()),
        state.honeypot.summary_for_ip(addr.ip()),
        http_fp.clone(),
    );
    (
        server.fetch_metadata_missing,
        server.fetch_metadata_conflict,
    ) = page_fetch_metadata_flags(req.headers());
    let verdict = crate::bot_score::merge(server.clone(), None, false);
    // Start the reverse lookup now; `/me` reads it seconds later.
    state.rdns.lookup(canonical_ip(addr.ip()));

    // Mint a fresh per-page-load honeypot token; the page's decoys load from
    // /h/<token>/<n>.bmp so we can verify, server-side, which the client fetched.
    let (token, decoys) = state.honeypot.issue_page(addr.ip());
    // A HEAD's body is dropped, and the markdown negotiation swaps the page
    // for text: neither client gets a probe to run.
    if req.method() != axum::http::Method::HEAD && !accepts_markdown(req.headers()) {
        watch_page(
            &state,
            &token,
            addr.ip(),
            server,
            req.extensions(),
            req.uri(),
            req.headers(),
        );
    }
    let mut resp = Html(home_html(
        &verdict,
        &token,
        &decoys,
        &turn_attrs(&state, &token),
        state.dns_name(&token).as_deref(),
        state.guard.public_base(),
    ))
    .into_response();
    let h = resp.headers_mut();
    h.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(BOT_HOME_CSP),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    if crate::bot_score::h3_enabled() {
        h.insert(
            HeaderName::from_static("alt-svc"),
            HeaderValue::from_static(crate::bot_score::ALT_SVC_H3),
        );
    }
    resp
}

/// Keep the page request's server signals for the page's server-only verdict
/// (`log_unreported_pages`): what its first paint judged, plus the request's
/// own headers and its connection's HTTP/2 or HTTP/3 preface, which a `/me`
/// judges on its own request. Its Fetch-Metadata came with the first paint
/// ([`page_fetch_metadata_flags`]). The connection keeps the page's token
/// for a navigation to `/me` on it ([`apply_page_then_me`]).
pub(crate) fn watch_page(
    state: &AppState,
    token: &str,
    ip: IpAddr,
    mut server: crate::bot_score::ServerSignals,
    extensions: &axum::http::Extensions,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) {
    server.sni_host = request_sni_host(extensions, uri, headers);
    server.h2 = extensions
        .get::<crate::stack_fp::ConnPrefix>()
        .and_then(|prefix| prefix.h2_print());
    server.h3 = extensions
        .get::<crate::h3_tap::H3Tap>()
        .and_then(crate::h3_tap::H3Tap::print);
    apply_proxy_headers(&mut server, headers);
    apply_http_semantics(&mut server, headers, false);
    let watched = state
        .honeypot
        .watch(token, ip, server, prefetch_request(headers));
    state.fp.note_page(watched);
    if let Some(conn) = extensions.get::<crate::stack_fp::ConnRequests>() {
        conn.served_page(token);
    }
}

/// A page fetched ahead of a navigation, which runs no probe until the
/// visitor goes to it: Chrome 155 sends `Sec-Purpose: prefetch` on a
/// speculation-rules or `<link rel=prefetch>` fetch and `prefetch;prerender`
/// on a prerender.
pub(crate) fn prefetch_request(headers: &HeaderMap) -> bool {
    headers
        .get("sec-purpose")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("prefetch"))
}

/// `Sec-Fetch-Mode: navigate`: a document the visitor (or a client sending a
/// navigation's tuple, as curl_cffi does) asked for, not a page's `fetch()`.
pub(crate) fn navigation_request(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-mode")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|mode| mode.trim() == "navigate")
}

/// In shadow: a `GET /me` navigation over HTTP/2 or HTTP/3 on a connection that
/// was served the scanner page is judged while that page's token lives, the
/// page's first such navigation only, and fires when the connection asked for
/// nothing else ([`crate::stack_fp::EarlierRequests`]) and nothing of the page
/// was asked for from any address: no decoy, no report
/// ([`crate::honeypot::Honeypot::judge_navigation`]). A browser that rendered
/// the page fetched its decoys, which no cache holds, and sends its `/me`
/// navigation on the page's connection (full Chrome 155 and the headless shell,
/// h2 and h3, from a warm cache too, and with scripts off); Firefox 158 fetched
/// its page over h2 and everything else over h3, which the page's record shows.
/// HTTP/1.1 is not judged: a browser spreads a page's subresources over up to
/// six connections. Nor is a prefetch, or a `HEAD` (axum's `get` routes it
/// here; `h3_server` refuses it).
pub(crate) fn apply_page_then_me<B>(
    state: &AppState,
    server: &mut crate::bot_score::ServerSignals,
    req: &axum::http::Request<B>,
    ip: IpAddr,
) {
    let headers = req.headers();
    let judged = req.method() == axum::http::Method::GET
        && matches!(server.protocol, "h2" | "h3")
        && navigation_request(headers)
        && !prefetch_request(headers);
    server.page_then_me = req
        .extensions()
        .get::<crate::stack_fp::EarlierRequests>()
        .filter(|_| judged)
        .and_then(|earlier| {
            let untouched = state.honeypot.judge_navigation(earlier.page()?, ip)?;
            Some(untouched && !earlier.other())
        });
}

/// An admitted report (`/me` or the v21 observation; a refused one is logged
/// nowhere) named its page token: that page gets no server-only verdict, or
/// if it got one already, the report counts as late in `capture_stats`.
pub(crate) fn note_report(state: &AppState, token: Option<&str>) {
    if let Some(token) = token.filter(|t| !t.is_empty())
        && state.honeypot.note_report(token)
    {
        state.fp.note_late_report();
    }
}

/// The server-only verdict of every watched page whose probe did not report
/// within `honeypot::REPORT_DEADLINE`, one `page_verdict` line each (returned
/// for tests): the page request's signals, the decoys, WebRTC egress, DNS
/// resolver and `/ws` timing its page token collected by then.
pub(crate) fn log_unreported_pages(state: &AppState, now: Instant) -> Vec<String> {
    let mut lines = Vec::new();
    for page in state.honeypot.take_unreported(now) {
        let mut server = page.server;
        server.apply_honeypot(page.decoys);
        apply_udp_egress(state, &mut server);
        apply_rdns(state, &mut server);
        apply_dns_leak(state, &mut server, Some(&page.token));
        apply_app_rtt(state, &mut server, Some(&page.token));
        let verdict = crate::bot_score::merge_unreported(server, page.prefetch);
        let line = page_verdict_line(&verdict, page.prefetch);
        eprintln!("{line}");
        state.fp.note_unreported_page();
        lines.push(line);
    }
    lines
}

/// Server-observed HTTP request fingerprint: a deterministic hash of the stable
/// request headers (accept-language/encoding, sec-ch-ua family, UA). Because the
/// browser sends these and JS can't rewrite them, it survives client-side
/// anti-fingerprinting (Brave/RFP) that farbles JS-readable traits.
pub(crate) fn http_fingerprint(headers: &HeaderMap) -> String {
    use std::hash::{Hash, Hasher};
    let pick = |name: &str| -> &str {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    let raw = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        pick("accept-language"),
        pick("accept-encoding"),
        pick("sec-ch-ua"),
        pick("sec-ch-ua-platform"),
        pick("sec-ch-ua-mobile"),
        pick("user-agent"),
    );
    // DefaultHasher (SipHash13 with fixed keys) is deterministic across runs.
    let mut h = std::collections::hash_map::DefaultHasher::new();
    raw.hash(&mut h);
    format!("{:x}", h.finish())
}

/// Beacon endpoint. The client heartbeat fetches this (on the separate beacon
/// port) purely to force a *fresh TCP handshake* so the passive p0f sniffer
/// re-captures the OS fingerprint — i.e. continuous passive fingerprinting.
async fn ping() -> Response {
    let mut resp = (StatusCode::OK, "ok").into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    h.insert(
        HeaderName::from_static("access-control-allow-origin"),
        HeaderValue::from_static("*"),
    );
    resp
}

/// Load/persist the v21 HMAC secret: env `FP_HMAC_SECRET` (hex), else a
/// generated key persisted to `fp_secret.key` so hashes stay stable across
/// restarts (rotate by deleting the file or bumping `FP_SALT_VERSION`). A key
/// that cannot be read is an error: a new one would end every clearance.
fn fp_secret(given: Option<String>, path: &std::path::Path) -> Result<Vec<u8>, String> {
    let read = |hex: &str, from: &str| match hex::decode(hex.trim()) {
        Ok(key) if key.len() >= 16 => Ok(key),
        _ => Err(format!("{from}: not at least 32 hex digits")),
    };
    if let Some(hex) = given.filter(|hex| !hex.is_empty()) {
        return read(&hex, "FP_HMAC_SECRET");
    }
    let shown = path.display().to_string();
    match fs::read_to_string(path) {
        Ok(hex) if !hex.trim().is_empty() => return read(&hex, &shown),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{shown}: {e}")),
        _ => {}
    }
    let mut secret = vec![0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| e.to_string())?;
    crate::gate::replace_file(path, hex::encode(&secret).as_bytes(), 0o600)
        .map_err(|e| format!("{shown}: {e}"))?;
    Ok(secret)
}

/// Build the v21 server-observed signal set for a request. Over HTTP/3,
/// `quic_dcid` is its connection's original Destination Connection ID
/// (`h3_server::OrigDstCid`), which names the sniffer's record of it.
pub(crate) fn server_observed(
    state: &AppState,
    addr: SocketAddr,
    version: axum::http::Version,
    quic_dcid: Option<&[u8]>,
    headers: &HeaderMap,
) -> crate::fp_v21::ServerObserved {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());
    // Canonicalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to plain IPv4 so the lookup
    // key matches the sniffer's record and the network prefix is a real /24;
    // native IPv6 is used as-is (the sniffer now fingerprints IPv6 too).
    let canon_ip = canonical_ip(addr.ip());
    // Only this request's transport: JA4q over h3, of this connection's own
    // first flight, TCP JA4 otherwise; and no SYN over h3, whose UDP port
    // number says nothing about a TCP SYN's (see
    // `bot_score::collect_server_signals`).
    let quic = version == axum::http::Version::HTTP_3;
    let fp_exact = !quic && state.fp.has_exact(canon_ip, addr.port());
    let rtt_exact = !quic && state.fp.rtt_is_exact(canon_ip, addr.port());
    let mss_exact = !quic && state.fp.mss_is_exact(canon_ip, addr.port());
    let exact_rec = fp_exact
        .then(|| state.fp.lookup_exact(canon_ip, addr.port()))
        .flatten();
    // Identity/temporal hashes must never inherit a NAT neighbour's fallback
    // values. Missing exact data is neutral and remains None.
    let rtt_us = exact_rec.filter(|_| rtt_exact).map(|r| r.rtt_us);
    // Per-IP fallback RTT (possibly a neighbour's) — NOT used for any identity or
    // temporal hash, only as the untrusted app-RTT baseline over HTTP/3, which has
    // no TCP handshake of its own (see `fp_v21::build`).
    let rtt_us_any = state.fp.lookup_rtt_us(canon_ip, addr.port());
    let mss = exact_rec.filter(|_| mss_exact).map(|r| r.mss);
    let sig = exact_rec
        .filter(|r| r.sig.opt_len != 0)
        .map(|r| r.sig.as_string());
    let tcp_ts = exact_rec.filter(|r| r.sig.ts).map(|r| r.sig.tsval);
    let syn_ip = exact_rec.and_then(|r| r.sig.ip);
    let syn_fragmented = exact_rec.is_some_and(|r| r.sig.fragmented);
    let syn_ip_anomaly = exact_rec.and_then(|r| crate::p0f_fp::ip_layer_anomaly(&r.sig.ip_ext));
    let hops = exact_rec.and_then(|r| syn_hops(canon_ip, &r));
    let tcp_clock_hz = exact_rec
        .filter(|r| r.ts_freq_hz != 0)
        .map(|r| r.ts_freq_hz);
    let ja4_rec = if quic {
        quic_dcid.and_then(|dcid| state.fp.lookup_ja4q_exact(canon_ip, addr.port(), dcid))
    } else {
        state.fp.lookup_ja4_exact(canon_ip, addr.port())
    };
    let tls_marks = ja4_rec.as_ref().map(|r| r.marks);
    // What `/me`'s TCP stack rules read of the hello, kept from its whole
    // cipher list (never parsed from the bounded `ja4_r`).
    let tls_grease = ja4_rec.as_ref().map(|r| r.has_grease);
    let (tls_legacy_suites, tls_non_chromium_suites) = match &ja4_rec {
        Some(r) if !quic => (r.legacy, r.non_chromium_suites),
        _ => (0, false),
    };
    // From the captured ClientHello; false when none was captured.
    let sni_present = ja4_rec.as_ref().map(|r| r.sni).unwrap_or(false);
    let (
        ja4,
        ja4_r,
        alpn,
        tls_semantic_issues,
        tls_client_hello_bytes,
        quic_version,
        quic_initial_valid,
        quic_pn_zero,
    ) = match ja4_rec {
        Some(r) => (
            Some(r.ja4),
            r.ja4_r,
            r.alpn,
            r.semantic_issues,
            Some(r.client_hello_bytes),
            r.quic_version,
            r.quic_initial_valid,
            r.quic_pn_zero,
        ),
        None => (None, None, Vec::new(), 0, None, None, None, None),
    };
    let proto = crate::bot_score::protocol_tag(version);
    // One ASN lookup drives both the org label and the datacenter classification.
    let asn_info = state.asn.lookup(canon_ip);
    let rdns = state.rdns.lookup(canon_ip);
    let datacenter = asn_info.as_ref().is_some_and(|a| {
        crate::rdns::keeps_datacenter(a.datacenter, a.by_name_only, rdns.as_ref())
    });
    // What `ipv6_leak` and the UDP egress's network read of the connection.
    let udp = crate::bot_score::UdpEgress {
        asn: asn_info.as_ref().and_then(|a| a.number),
        asn_org: asn_info.as_ref().and_then(|a| a.org.clone()),
        ..Default::default()
    };
    let asn = asn_info.and_then(|a| a.org.or_else(|| a.number.map(|n| format!("AS{n}"))));
    let (proxy_headers, proxy_private_client) = proxy_headers_of(headers);
    crate::fp_v21::ServerObserved {
        ip: canon_ip.to_string(),
        ip_prefix: crate::fp_v21::ip_prefix(canon_ip),
        asn,
        geo_bucket: state.geo.country_code(canon_ip),
        geo_rtt_region: state.geo.rtt_region(canon_ip),
        rtt_ms: rtt_us.map(|u| u as f64 / 1000.0),
        rtt_ms_fallback: rtt_us_any.map(|u| u as f64 / 1000.0),
        mss,
        mtu: mss.map(|m| crate::bot_score::mtu_from_mss(m, canon_ip).0),
        p0f_sig: sig,
        p0f_label: exact_rec.map(|r| r.label.as_str()),
        hops,
        syn_ip,
        syn_fragmented,
        syn_ip_anomaly,
        tcp_ts,
        tcp_clock_hz,
        ja4,
        ja4_r,
        http_fp: http_fingerprint(headers),
        protocol: proto.to_owned(),
        h3_seen: state.ip_used_h3(addr.ip()),
        h3_available: crate::bot_score::h3_enabled(),
        alpn,
        tls_semantic_issues,
        // Filled by `apply_transport_observed` (an HTTP/3 observation only).
        accepted_alpn: None,
        tls_client_hello_bytes,
        quic_version,
        quic_initial_valid,
        quic_pn_zero,
        tls_marks,
        tls_grease,
        tls_legacy_suites,
        tls_non_chromium_suites,
        // Filled by `apply_app_rtt_observed` (an HTTP/3 observation only).
        sibling_hello: None,
        // Filled by `apply_decoys_observed` from the page token.
        decoys_rendered: false,
        decoys_against: false,
        css_finding: None,
        // Filled by `apply_transport_observed` from the request's connection.
        h2: None,
        h3: None,
        quic_stack: None,
        sni_host: None,
        user_agent: ua,
        // Outer ClientHello SNI presence. This does not imply ECH was absent.
        sni_present,
        // Exact-match gates for v21 network_risk (mirror bot_score). Per-value
        // predicates so a fallback rtt/mss (a NAT neighbour's) can't score.
        fp_exact,
        rtt_exact,
        mss_exact,
        // Bound to the per-page-load token, which `server_observed` (headers only)
        // does not have — filled by `apply_app_rtt_observed` from the token in the
        // observation body. Default to unmeasured here.
        ws_rtt_ms: None,
        ws_rtt_valid: false,
        ws_rtt_samples: 0,
        ws_rtt_connections: 0,
        ws_tcp_rtt_ms: None,
        ws_tcp_pair_ms: None,
        ws_setup_ms: None,
        ws_net_rtt_ms: None,
        ws_pair_gap_ms: None,
        ws_pair_ratio: None,
        ws_clock: Default::default(),
        ws_stack_rtt_ms: None,
        ws_ping: "-",
        ws_rtt_lag_ms: 0.0,
        ws_setup_lag_ms: 0.0,
        // Filled by `apply_quic_rtt_observed` (an HTTP/3 observation only).
        quic_rtt_ms: None,
        // Filled by `apply_app_rtt_observed`.
        ws_tcp_window: false,
        datacenter,
        asn_unlisted: state.asn.unlisted(canon_ip),
        rdns,
        proxy_headers,
        proxy_private_client,
        // The egress itself from the page token (`apply_decoys_observed`).
        udp,
        // Bound to the page-load token (headers-only here); filled by
        // `apply_dns_leak_observed` from the observation body. Default: unmeasured.
        dns_leak: false,
        dns_resolver_hosting: false,
        ua_ch_platform_mismatch: ua_ch_platform_mismatch(
            headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok()),
            headers
                .get("sec-ch-ua-platform")
                .and_then(|v| v.to_str().ok()),
        ),
        client_hints: client_hints_issue(
            headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok()),
            headers,
        ),
        ch_chromium_major: header_chromium_major(headers),
        chrome_brand: names_google_chrome(headers),
        accept_language: accept_language_primary(headers),
        accept_language_absent: accept_language_absent(headers),
        json_content_type_invalid: false,
        fetch_metadata_missing: false,
        fetch_metadata_conflict: None,
        capture_degraded: state.fp.capture_degraded(),
    }
}

/// Fill the WebSocket app-RTT fields on a [`crate::fp_v21::ServerObserved`] from
/// the store, keyed by the page-load token echoed in the observation body. Same
/// token-binding + digest gating as the `/me` path's [`apply_app_rtt`].
pub(crate) fn apply_app_rtt_observed(
    state: &AppState,
    so: &mut crate::fp_v21::ServerObserved,
    token: Option<&str>,
) {
    let Some(token) = token else {
        return;
    };
    if let Some(rec) = state.app_rtt.lookup(token) {
        let peer_matches =
            rec.peer.ip().to_string() == so.ip || canonical_ip(rec.peer.ip()).to_string() == so.ip;
        if !peer_matches {
            return;
        }
        so.ws_rtt_ms = Some(rec.app_rtt_us as f64 / 1000.0);
        so.ws_rtt_valid = rec.is_valid() && rec.digest_ok;
        so.ws_rtt_samples = rec.samples;
        so.ws_rtt_connections = crate::ws_rtt::CONNECTIONS as u8;
        let tcp = rec.tcp_fresh(&state.fp);
        so.ws_tcp_window = rec.tcp_window(&state.fp);
        so.ws_tcp_rtt_ms = rec.tcp_rtt_us.filter(|_| tcp).map(|u| u as f64 / 1000.0);
        so.ws_tcp_pair_ms = rec
            .tcp_rtt_pair_us
            .filter(|_| tcp)
            .map(|(low, high)| (low as f64 / 1000.0, high as f64 / 1000.0));
        so.ws_setup_ms = rec.setup_us.map(|u| u as f64 / 1000.0);
        so.ws_net_rtt_ms = Some(rec.net_rtt_us as f64 / 1000.0);
        so.ws_stack_rtt_ms = match rec.pongs {
            crate::ws_rtt::Pongs::Rtt(stack) => Some(stack as f64 / 1000.0),
            _ => None,
        };
        so.ws_ping = rec.ping_class(tcp);
        so.ws_rtt_lag_ms = rec.lag_us.map_or(0.0, |us| us as f64 / 1000.0);
        so.ws_setup_lag_ms = rec.setup_lag_us as f64 / 1000.0;
        let paired = rec.paired.filter(|_| tcp);
        so.ws_pair_gap_ms = paired.map(|p| p.gap_us as f64 / 1000.0);
        so.ws_pair_ratio = paired.map(|p| p.ratio);
        if so.ws_rtt_valid && tcp {
            so.ws_clock = rec.clock;
        }
        // The page load's own SYN for an observation without one (see
        // `ServerSignals::apply_sibling_syn`). Not the SYN timestamp: no
        // clock linkage across connections.
        if so.ws_rtt_valid
            && !so.fp_exact
            && tcp
            && let Some(syn) = rec.syn
        {
            so.fp_exact = true;
            so.p0f_label = Some(syn.label.as_str());
            if syn.mss != 0 {
                so.mss = Some(syn.mss);
                so.mss_exact = true;
                so.mtu = so
                    .ip
                    .parse()
                    .ok()
                    .map(|ip| crate::bot_score::mtu_from_mss(syn.mss, ip).0);
            }
            if syn.sig.opt_len != 0 {
                so.p0f_sig = Some(syn.sig.as_string());
            }
            so.syn_ip = syn.sig.ip;
            so.syn_fragmented = syn.sig.fragmented;
            so.syn_ip_anomaly = crate::p0f_fp::ip_layer_anomaly(&syn.sig.ip_ext);
            so.hops = so.ip.parse().ok().and_then(|ip| syn_hops(ip, &syn));
            so.tcp_clock_hz = (syn.ts_freq_hz != 0).then_some(syn.ts_freq_hz);
        }
        // The page load's `/ws` hello for an HTTP/3 observation, as `/me`
        // takes it (`ServerSignals::apply_sibling_hello`).
        if so.ws_rtt_valid
            && so.protocol == "h3"
            && (crate::bot_score::ua_expects_h3(so.user_agent.as_deref())
                || so
                    .user_agent
                    .as_deref()
                    .is_some_and(crate::stack_fp::safari_h3_judged))
            && let Some(hello) = &rec.hello
            && state.fp.is_fresh(hello.captured_at)
        {
            so.sibling_hello = Some(hello.clone());
        }
    }
}

/// What `/me` reads of a request's connection for its transport stack, for
/// the v21 observation: the TLS server name against the Host
/// ([`request_sni_host`]), the HTTP/2 preface (`me_post`), and over HTTP/3
/// the request preface and the QUIC ClientHello the listener read
/// (`h3_server`'s `POST /me`, [`apply_quic_hello`]) with the first packet
/// number the sniffer saw of it, each this connection's own. Scored only:
/// the protocol group keeps hashing the sniffer's view.
pub(crate) fn apply_transport_observed(
    so: &mut crate::fp_v21::ServerObserved,
    extensions: &axum::http::Extensions,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) {
    so.sni_host = request_sni_host(extensions, uri, headers);
    so.h2 = extensions
        .get::<crate::stack_fp::ConnPrefix>()
        .and_then(|prefix| prefix.h2_print());
    if so.protocol != "h3" {
        return;
    }
    so.h3 = extensions
        .get::<crate::h3_tap::H3Tap>()
        .and_then(crate::h3_tap::H3Tap::print);
    let Some(hello) = extensions.get::<Arc<crate::quic_hello::QuicHello>>() else {
        return;
    };
    // As `apply_quic_hello`: the sniffer's Initial checks count only when its
    // record is of the hello quinn read, and the semantics are that hello's.
    if so.ja4.as_deref() != Some(hello.ja4q.as_str()) {
        so.quic_initial_valid = None;
        so.quic_pn_zero = None;
    }
    so.tls_semantic_issues = hello.semantic_issues;
    so.accepted_alpn = Some(hello.alpn.clone());
    so.quic_stack = so
        .user_agent
        .as_deref()
        .and_then(|ua| quic_stack_of(ua, hello, so.quic_pn_zero));
}

/// Fill [`crate::fp_v21::ServerObserved::decoys_rendered`] and
/// `decoys_against` from the decoys the page token's page load fetched, as
/// `/me` reads them ([`honeypot_summary`]), and `udp` from the UDP egress
/// our TURN endpoint saw for that page ([`apply_udp_egress`]). The v21 body
/// has no hidden-page claim, so a lazy in-view decoy counts as delivered;
/// `decoys_rendered` needs every one of them requested regardless. Nor does
/// the lazy trap speak against a page here, as a hidden page's may not on
/// `/me`. Without a token, as on `/me`: the counts of the address's latest
/// page load, none when it was served no page, which speaks against it.
pub(crate) fn apply_decoys_observed(
    state: &AppState,
    so: &mut crate::fp_v21::ServerObserved,
    token: Option<&str>,
    ip: IpAddr,
) {
    let hp = match token.filter(|t| !t.is_empty()) {
        Some(token) => state.honeypot.summary(token, ip, false),
        None => state.honeypot.summary_for_ip(ip),
    };
    // A pointing device the UA's machine does not have is no browser of that
    // UA, and two pointers at once are no browser: `/me`'s findings.
    let css_device = so
        .user_agent
        .as_deref()
        .zip(hp.css_pointer)
        .zip(hp.css_small_screen)
        .and_then(|((ua, pointer), small)| {
            crate::bot_score::css_conflicts_with_ua(ua, pointer, small)
        });
    let other_device = css_device.is_some();
    so.css_finding = if hp.css_conflict {
        Some((20, crate::bot_score::DECOY_BEACON_CONFLICT.into()))
    } else {
        css_device.map(|reason| (12, reason))
    };
    so.decoys_rendered =
        !other_device && crate::bot_score::decoys_rendered(&hp, so.user_agent.as_deref());
    so.decoys_against = other_device || hp.css_conflict || (hp.total > 0 && hp.loaded == 0);
    (so.udp.udp, so.udp.v6) =
        crate::bot_score::UdpEgress::pick(&so.ip, hp.udp_egress_v4, hp.udp_egress_v6);
    so.udp.conn = so.ip.clone();
    udp_egress_context(state, &mut so.udp);
}

/// A public peer's hop count from its SYN (`ttl_c - raw_ttl`), as `/me`
/// reads it (`bot_score::ServerSignals::hops`).
fn syn_hops(ip: IpAddr, syn: &crate::p0f_fp::Record) -> Option<u8> {
    (crate::bot_score::is_public_ip(ip) && syn.sig.raw_ttl != 0)
        .then(|| syn.sig.ttl_c.saturating_sub(syn.sig.raw_ttl))
}

fn json_no_store(value: serde_json::Value) -> Response {
    let mut resp = Json(value).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    resp
}

/// `GET /api/fp/server-observed` — server-side request-derived values only.
async fn fp_server_observed(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    if !state.fp_cfg.telemetry_enabled {
        return json_no_store(serde_json::json!({"telemetry_disabled": true}));
    }
    let addr = conn_addr(&req);
    let so = server_observed(&state, addr, req.version(), None, req.headers());
    json_no_store(serde_json::json!({
        "server_observed": so,
        "js_collection_enabled": state.fp_cfg.js_collection_enabled,
        "notice_version": state.fp_cfg.salt_version,
    }))
}

/// `POST /api/fp/client-observed` — sink for JS-observed bucketed traits.
async fn fp_client_observed(State(state): State<AppState>) -> Response {
    json_no_store(serde_json::json!({
        "received": state.fp_cfg.telemetry_enabled,
        "js_collection_enabled": state.fp_cfg.js_collection_enabled,
    }))
}

/// `POST /api/fp/observation` — combine server + client traits, HMAC-hash, score,
/// and return the normalized v21 observation. Audit-logs the risk decision.
async fn fp_observation(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    if !state.fp_cfg.telemetry_enabled {
        return json_no_store(serde_json::json!({"telemetry_disabled": true}));
    }
    let version = req.version();
    let addr = conn_addr(&req);
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let body = match axum::body::to_bytes(body, 128 * 1024).await {
        Ok(body) => body,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "observation body exceeds 128 KiB",
            )
                .into_response();
        }
    };
    let cli: crate::fp_v21::ClientObserved = match serde_json::from_slice(&body) {
        Ok(cli) => cli,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid JSON observation").into_response(),
    };

    if let Some(token) = cli.hp_token.as_deref()
        && state.honeypot.admit_post(token, addr.ip()) == crate::honeypot::Admission::OverBudget
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "page token spent its verdict budget; reload to re-scan",
        )
            .into_response();
    }
    note_report(&state, cli.hp_token.as_deref());
    let mut so = server_observed(&state, addr, version, None, &headers);
    if let Some(token) = cli.hp_token.as_deref() {
        so.h3_seen = state.honeypot.h3_for_token(token, addr.ip());
    }
    so.json_content_type_invalid = !headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        });
    (so.fetch_metadata_missing, so.fetch_metadata_conflict) = fetch_metadata_flags(&headers, true);
    apply_transport_observed(&mut so, &parts.extensions, &parts.uri, &headers);
    apply_app_rtt_observed(&state, &mut so, cli.hp_token.as_deref());
    apply_dns_leak_observed(&state, &mut so, cli.hp_token.as_deref());
    apply_decoys_observed(&state, &mut so, cli.hp_token.as_deref(), addr.ip());
    let obs = crate::fp_v21::build(&state.fp_cfg, &so, &cli, &state.fp_temporal);
    state.guard.note_v21(&state, &cli, &obs, addr.ip());
    log_risk_decision(&so, &obs);
    if let Some(token) = cli.hp_token.as_deref() {
        pair_verdicts(&state, token, addr.ip(), Scorer::V21, v21_brief(&so, &obs));
    }

    json_no_store(serde_json::to_value(&obs).unwrap_or(serde_json::json!({})))
}

/// `GET /api/fp/debug` — admin-gated; shows normalized components (no secrets).
async fn fp_debug(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    let want = std::env::var("FP_DEBUG_TOKEN").ok();
    if !fp_debug_authorized(want.as_deref(), req.headers()) {
        return (StatusCode::FORBIDDEN, "debug disabled").into_response();
    }
    let addr = conn_addr(&req);
    let so = server_observed(&state, addr, req.version(), None, req.headers());
    json_no_store(fp_debug_value(&state, &so))
}

/// The `/api/fp/debug` gate: `want` is FP_DEBUG_TOKEN, which the request brings
/// as `Authorization: Bearer`: a URL ends up in logs. Fail-closed when either is
/// missing or the env token is empty. Constant-time comparison so the gate token
/// can't be recovered byte-by-byte via response timing.
pub(crate) fn fp_debug_authorized(want: Option<&str>, headers: &HeaderMap) -> bool {
    let got = headers.get(header::AUTHORIZATION);
    let got = got.and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "));
    match (want, got) {
        (Some(w), Some(g)) if !w.is_empty() => bool::from(w.as_bytes().ct_eq(g.as_bytes())),
        _ => false,
    }
}

/// The `/api/fp/debug` body for one request, shared by both listeners. The
/// observation is built against a throwaway temporal store, so operator calls
/// never join the drift history of real visitors.
pub(crate) fn fp_debug_value(
    state: &AppState,
    so: &crate::fp_v21::ServerObserved,
) -> serde_json::Value {
    let obs = crate::fp_v21::build(
        &state.fp_cfg,
        so,
        &crate::fp_v21::ClientObserved::default(),
        &crate::fp_v21::TemporalStore::default(),
    );
    serde_json::json!({
        "version": crate::fp_v21::SCHEMA_VERSION,
        "config": {
            "salt_version": state.fp_cfg.salt_version,
            "telemetry_enabled": state.fp_cfg.telemetry_enabled,
            "js_collection_enabled": state.fp_cfg.js_collection_enabled,
            "raw_retention_secs": state.fp_cfg.raw_retention_secs,
        },
        "capture": state.fp.capture_health(),
        "syn_ip": state.fp.ip_layer_stats(),
        "server_observed": so,
        "observation": obs,
        "disabled_research_signals_catalogue": crate::fp_v21::DISABLED_SIGNAL_CATALOGUE
            .iter().map(|(l, r)| serde_json::json!({"signal": l, "status": "disabled", "reason": r}))
            .collect::<Vec<_>>(),
    })
}

/// Extract the peer address from request extensions (ConnectInfo).
fn conn_addr(req: &axum::http::Request<axum::body::Body>) -> SocketAddr {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)))
}

/// Admit a `/me` request that carries a page token, or refuse it: 429 once the
/// token has spent its budget (the live-update cap enforced server-side), and
/// 410 for a live update whose token expired, which would otherwise be scored
/// as a page none of whose images arrived. The probe stops live updates on
/// either answer.
pub(crate) fn refuse_verdict_request(
    state: &AppState,
    client: Option<&crate::bot_score::ClientSignals>,
    ip: IpAddr,
) -> Option<Response> {
    let client = client?;
    let token = client.hp_token.as_deref().filter(|t| !t.is_empty())?;
    match state.honeypot.admit_verdict(token, ip) {
        crate::honeypot::Admission::Admitted => None,
        crate::honeypot::Admission::OverBudget => Some(
            (
                StatusCode::TOO_MANY_REQUESTS,
                "page token spent its verdict budget; reload to re-scan",
            )
                .into_response(),
        ),
        crate::honeypot::Admission::Unknown if client.live => {
            Some((StatusCode::GONE, "page token expired; reload to re-scan").into_response())
        }
        crate::honeypot::Admission::Unknown => None,
    }
}

/// Context for the UDP egress our TURN endpoint saw: whether it is the
/// connection's own network (same ASN, or the same /24 or /48), and its country.
/// For the IPv6 egress beside an IPv4 connection: its country, ASN and hosting
/// class (`bot_score::ipv6_leak`).
pub(crate) fn apply_udp_egress(state: &AppState, server: &mut crate::bot_score::ServerSignals) {
    let mut udp = server.udp_view();
    udp_egress_context(state, &mut udp);
    server.udp_egress_same_network = udp.same_network;
    server.udp_egress_cc = udp.cc;
    server.udp_egress_v6_cc = udp.v6_cc;
    server.udp_egress_v6_asn = udp.v6_asn;
    server.udp_egress_v6_org = udp.v6_org;
    server.udp_egress_v6_hosting = udp.v6_hosting;
    server.udp_egress_v6_by_name_only = udp.v6_by_name_only;
}

/// [`apply_udp_egress`] on a [`crate::bot_score::UdpEgress`], which v21 keeps
/// (`apply_decoys_observed`).
fn udp_egress_context(state: &AppState, udp: &mut crate::bot_score::UdpEgress) {
    if let Some(v6) = udp.v6.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) {
        let asn = state.asn.lookup(v6);
        udp.v6_cc = state.geo.country_code(v6);
        udp.v6_asn = asn.as_ref().and_then(|a| a.number);
        udp.v6_hosting = asn.as_ref().is_some_and(|a| a.datacenter);
        udp.v6_by_name_only = asn.as_ref().is_some_and(|a| a.by_name_only);
        udp.v6_org = asn.and_then(|a| a.org);
    }
    let Some(egress) = udp.udp.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) else {
        return;
    };
    let conn: Option<IpAddr> = udp.conn.parse().ok();
    let same_prefix = match (egress, conn) {
        (IpAddr::V4(a), Some(IpAddr::V4(b))) => a.octets()[..3] == b.octets()[..3],
        (IpAddr::V6(a), Some(IpAddr::V6(b))) => a.segments()[..3] == b.segments()[..3],
        _ => false,
    };
    let egress_asn = state.asn.lookup(egress).and_then(|a| a.number);
    udp.same_network = same_prefix || (egress_asn.is_some() && egress_asn == udp.asn);
    udp.cc = state.geo.country_code(egress);
}

/// `data-turn-*` attributes on `#cg-assets` for the page's WebRTC probe: the
/// endpoint port, its IPv6 address when it answers there too, and this page's
/// single-use credentials. Empty while the endpoint is not listening.
pub(crate) fn turn_attrs(state: &AppState, token: &str) -> String {
    turn_attrs_for(
        crate::turn::turn_port(),
        crate::turn::turn_v6(),
        &crate::turn::turn_key(&state.fp_cfg.secret),
        token,
        now_epoch_secs(),
    )
}

fn turn_attrs_for(
    port: Option<u16>,
    v6: Option<Ipv6Addr>,
    key: &[u8],
    token: &str,
    now: u64,
) -> String {
    let Some(port) = port else {
        return String::new();
    };
    let (user, pass) = crate::turn::credentials(key, token, now, 1800);
    let v6 = v6
        .map(|addr| format!(" data-turn-v6=\"{addr}\""))
        .unwrap_or_default();
    format!(
        " data-turn-port=\"{port}\" data-turn-user=\"{}\" data-turn-pass=\"{}\"{v6}",
        html_escape(&user),
        html_escape(&pass)
    )
}

/// What the page load behind this `/me` fetched. Prefer the page token the probe
/// echoes (correct under NAT/multi-tab); fall back to the IP's latest page,
/// counts only, when no token was sent.
pub(crate) fn honeypot_summary(
    state: &AppState,
    client: Option<&crate::bot_score::ClientSignals>,
    ip: IpAddr,
) -> crate::honeypot::HpSummary {
    match client.and_then(|c| c.hp_token.as_deref()) {
        Some(token) if !token.is_empty() => {
            let hidden = client.is_some_and(|c| c.assets.page_hidden);
            state.honeypot.summary(token, ip, hidden)
        }
        _ => state.honeypot.summary_for_ip(ip),
    }
}

/// `GET /h/{token}/{n}.bmp` — serve one of the page's decoy tiles (see
/// [`crate::honeypot`]) and record, server-side, when it was requested and
/// whether it was delivered. The random token ties the fetch to a specific page
/// load / IP and makes the URL unguessable + uncacheable. The request's
/// `Sec-Fetch-Dest` says whether a script asked ([`crate::honeypot::DecoyFetch`]).
async fn honeypot_img(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    axum::extract::Path((token, file)): axum::extract::Path<(String, String)>,
) -> Response {
    let tile = file
        .strip_suffix(".bmp")
        .and_then(|s| s.parse::<u8>().ok())
        .and_then(|n| Some((n, state.honeypot.tile(&token, n)?)));
    let Some((n, bytes)) = tile else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let fetch = crate::honeypot::DecoyFetch::of(&headers);
    state.honeypot.record_request(&token, n, addr.ip(), fetch);
    let response = (
        [
            (header::CONTENT_TYPE, "image/bmp"),
            (header::CACHE_CONTROL, "no-store, max-age=0"),
        ],
        bytes,
    )
        .into_response();
    track_asset_completion(response, state, token, n, addr.ip(), fetch)
}

/// Response-body wrapper that records a tile only after the downstream server
/// consumed the complete body. If the stream is cancelled/reset first, `Drop`
/// runs without marking it. This distinguishes a request from a completed asset
/// transfer on HTTP/1.1 and HTTP/2. The tile counts on the frame that ends the
/// body: hyper's HTTP/1.1 writer drops a body of known length once its last
/// byte is written, and HTTP/2 stops at `is_end_stream`, so neither polls on
/// to `Ready(None)`.
struct AssetCompletionBody {
    inner: axum::body::Body,
    honeypot: Arc<Honeypot>,
    behavior: Arc<crate::behavior::BehaviorTracker>,
    token: String,
    n: u8,
    ip: IpAddr,
    fetch: crate::honeypot::DecoyFetch,
    completed: bool,
}

impl http_body::Body for AssetCompletionBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        let ended = match &polled {
            Poll::Ready(None) => true,
            Poll::Ready(Some(Ok(_))) => self.inner.is_end_stream(),
            _ => false,
        };
        if ended && !self.completed {
            self.completed = true;
            if self
                .honeypot
                .record_fetch(&self.token, self.n, self.ip, false, self.fetch)
            {
                self.behavior
                    .record_session(&self.token, crate::behavior::now_us());
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn track_asset_completion(
    response: Response,
    state: AppState,
    token: String,
    n: u8,
    ip: IpAddr,
    fetch: crate::honeypot::DecoyFetch,
) -> Response {
    let (parts, body) = response.into_parts();
    Response::from_parts(
        parts,
        axum::body::Body::new(AssetCompletionBody {
            inner: body,
            honeypot: state.honeypot,
            behavior: state.behavior,
            token,
            n,
            ip,
            fetch,
            completed: false,
        }),
    )
}

static WS_RTT_SOCKETS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);

/// `GET /ws` — WebSocket endpoint for the active application-layer RTT probe.
///
/// Upgrades the connection and hands the socket to [`crate::ws_rtt::drive_ws_rtt`],
/// which runs `ready` → challenge → `sha256(nonce)` timing rounds and records
/// a median across three distinct TCP peers keyed by the page token. The subsequent `/me`
/// (and `/api/fp/observation`) verdict reads it back to compare against the passive
/// TCP RTT and the geo floor. Message/frame sizes are clamped — the protocol only
/// exchanges ~100-byte JSON frames.
async fn ws_rtt_handler(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(query): Query<WsRttQuery>,
    tcp: Option<axum::Extension<Arc<crate::drops::Socket>>>,
    headers: HeaderMap,
    ws: axum::extract::ws::WebSocketUpgrade,
) -> Response {
    if query.token.len() != 32
        || !query.token.bytes().all(|b| b.is_ascii_hexdigit())
        || !state.honeypot.valid_token_for_ip(&query.token, addr.ip())
    {
        return (StatusCode::FORBIDDEN, "invalid or expired page token").into_response();
    }
    let (Some(open), Ok(permit)) = (
        crate::drops::PROBES.enter(addr.ip()),
        WS_RTT_SOCKETS.try_acquire(),
    ) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "RTT probe capacity reached",
        )
            .into_response();
    };
    // The address completed a handshake and holds a page token bound to it,
    // so nobody can aim the echo elsewhere. Non-blocking; the `/ws` rounds
    // outlast the burst, so `POST /me` normally finds it done.
    state.icmp.probe(
        &query.token,
        SocketAddr::new(canonical_ip(addr.ip()), addr.port()),
    );
    // Stamp the moment the GET /ws request reaches the handler — BEFORE the upgrade
    // response is built — so `measure` can time the connection setup (this instant →
    // the first client frame ≈ one cold app-layer RTT). `Instant` is `Copy`, so it
    // moves cleanly into the upgrade closure (control never returns after upgrade).
    let accepted_at = Instant::now();
    // Recorded by our TLS listener before the upgrade (`hello_tap`).
    let hello = state
        .fp
        .lookup_ja4_exact(canonical_ip(addr.ip()), addr.port())
        .filter(|r| r.ja4.starts_with('t'));
    let ping = ws_ping_allowed(
        headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok()),
        hello.as_ref().map(|r| r.ja4.as_str()),
    );
    ws.max_message_size(crate::ws_rtt::MAX_WS_MSG)
        .max_frame_size(crate::ws_rtt::MAX_WS_MSG)
        .on_upgrade(move |socket| async move {
            let _permits = (open, permit, tcp);
            let probe = crate::ws_rtt::drive_ws_rtt(
                socket,
                state.app_rtt.clone(),
                state.fp.clone(),
                query.token,
                addr,
                accepted_at,
                ping,
            );
            let _ = tokio::time::timeout(Duration::from_secs(45), probe).await;
        })
}

/// Whether `/ws` sends a WebSocket ping after each reply (`ws_rtt::Pongs`):
/// a Chromium or Firefox UA whose `/ws` hello is not WebKit's. Chrome and
/// Firefox answer pings in their network code, without page script; WebKit
/// is unverified. Everyone else gets the rounds byte for byte as before
/// pings, without the round trip each ping adds.
fn ws_ping_allowed(ua: Option<&str>, hello_ja4: Option<&str>) -> bool {
    matches!(
        ua.and_then(crate::stack_fp::ua_family),
        Some(crate::stack_fp::Family::Chromium | crate::stack_fp::Family::Firefox)
    ) && !hello_ja4.is_some_and(crate::stack_fp::webkit_cipher_hash)
}

#[derive(serde::Deserialize)]
struct WsRttQuery {
    token: String,
}

/// Shared authorization bridge with HTTP/3. It never reads a client score.
async fn guard_endpoint(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
) -> Response {
    let addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let (parts, body) = req.into_parts();
    let body = match axum::body::to_bytes(body, 4096).await {
        Ok(body) => body,
        Err(_) => {
            return (StatusCode::PAYLOAD_TOO_LARGE, "guard request too large").into_response();
        }
    };
    guard_response(crate::guard::route_off_thread(state, parts, addr.ip(), false, body).await)
}

pub(crate) fn guard_response(reply: crate::h3_server::Reply) -> Response {
    let mut response = (reply.status, reply.body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&reply.content_type).unwrap(),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(reply.cache_control),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cross-origin-resource-policy", "same-site"),
        (
            "permissions-policy",
            "geolocation=(), camera=(), microphone=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if let Some(csp) = reply.csp {
        headers.insert("content-security-policy", HeaderValue::from_static(csp));
    }
    for (name, value) in [
        (header::SET_COOKIE, reply.set_cookie),
        (header::LOCATION, reply.location),
    ] {
        if let Some(value) = value.and_then(|value| HeaderValue::from_str(&value).ok()) {
            headers.insert(name, value);
        }
    }
    if crate::guard::later(reply.status) {
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    if crate::bot_score::h3_enabled() {
        headers.insert(
            "alt-svc",
            HeaderValue::from_static(crate::bot_score::ALT_SVC_H3),
        );
    }
    response
}

/// The status the application answered with, carried past [`CompressionLayer`]:
/// for a client that refuses every encoding, tower-http 0.7 overwrites it with
/// 406 after the handler ran, so a redeemed one-time code would be lost. Such a
/// client gets the plain answer instead.
#[derive(Clone, Copy)]
struct AppStatus(StatusCode);

fn keep_status<B>(mut response: http::Response<B>) -> http::Response<B> {
    let status = AppStatus(response.status());
    response.extensions_mut().insert(status);
    response
}

fn restore_status<B>(mut response: http::Response<B>) -> http::Response<B> {
    if let Some(AppStatus(status)) = response.extensions_mut().remove() {
        *response.status_mut() = status;
    }
    response
}

/// The HTTPS (TCP) application: every route and middleware layer. Kept apart
/// from [`launch_server`] so tests drive the same stack in-process.
pub(crate) fn build_app(state: AppState) -> Router {
    // Static file server
    let static_service = get_service(
        ServeDir::new("static-web")
            .precompressed_br()
            .precompressed_gzip(),
    )
    .handle_error(|err| async move {
        eprintln!("Static file error: {err}");
        (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
    });

    // Performance layers
    let perf_layers = ServiceBuilder::new()
        .layer(GlobalConcurrencyLimitLayer::new(MAX_HTTP_CONCURRENCY))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .map_response(restore_status)
        .layer(CompressionLayer::new())
        .map_response(keep_status)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ));

    // Security headers
    let security = ServiceBuilder::new()
        //.layer(SetResponseHeaderLayer::if_not_present(
        //    axum::http::header::SERVER,
        //    HeaderValue::from_static("PWN-ALL v2026.04.25"),
        //))
        .layer(SetResponseHeaderLayer::if_not_present(
            "permissions-policy".parse().unwrap(),
            HeaderValue::from_static("geolocation=(), camera=(), microphone=()"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            "strict-transport-security".parse().unwrap(),
            HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            "x-content-type-options".parse().unwrap(),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            "cross-origin-resource-policy".parse().unwrap(),
            HeaderValue::from_static("same-site"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            "referrer-policy".parse().unwrap(),
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            "x-frame-options".parse().unwrap(),
            HeaderValue::from_static("DENY"),
        ));

    let landing = get(|| async { VERIFIER_LANDING });
    let page = match state.public_check_path.as_deref() {
        Some("/") => Router::new()
            .route("/", get(home_page))
            .route("/index.html", get(home_page)),
        Some(path) => Router::new()
            .route("/", landing)
            .route(path, get(home_page)),
        None => Router::new().route("/", landing),
    };
    let app = page
        .route("/.well-known/api-catalog", get(api_catalog))
        .route("/openapi.json", get(openapi_json))
        .route("/docs/api", get(api_docs))
        .route("/api/status", get(api_status))
        .route("/api/agent/services", get(agent_services))
        .route("/api/agent/contact-options", get(agent_contact_options))
        // A page of earlier versions.
        .route(
            "/products/botguard.html",
            get(|| async { Redirect::permanent("/") }),
        )
        // Combined bot/VPN/proxy/spoof verdict for the calling connection.
        // GET = server signals only; POST = merge the browser probe's signals.
        .route("/me", get(me_get).post(me_post))
        .route("/ping", get(ping))
        // Active application-layer RTT probe: the browser opens this WSS socket on
        // page load; the challenge/response round-trips time the true end-to-end
        // path (see `ws_rtt`) to catch TCP-terminating proxies. `any` (not `get`)
        // so an HTTP/2 WebSocket, which arrives as Extended CONNECT (RFC 8441),
        // isn't 405'd before the upgrade extractor runs.
        .route("/ws", any(ws_rtt_handler))
        .route("/h/{token}/{file}", get(honeypot_img))
        // v21 consent-aware risk API.
        .route("/api/fp/server-observed", get(fp_server_observed))
        .route("/api/fp/client-observed", post(fp_client_observed))
        .route("/api/fp/observation", post(fp_observation))
        .route("/api/fp/debug", get(fp_debug))
        .route("/guard/check", any(guard_endpoint))
        .route("/guard/complete", any(guard_endpoint))
        .route("/guard/redeem", any(guard_endpoint))
        .fallback_service(static_service)
        .layer(middleware::from_fn_with_state(state.clone(), seal_verdicts))
        .layer(middleware::from_fn(apply_cache_policy))
        .layer(middleware::from_fn(markdown_content_negotiation))
        .layer(middleware::from_fn(gptbot_message))
        .layer(middleware::from_fn(crate::request_log::capture))
        .layer(perf_layers)
        .layer(security)
        .layer(middleware::from_fn(apply_content_security_policy))
        .layer(middleware::from_fn(apply_homepage_link_headers))
        .layer(middleware::from_fn(crate::request_log::access))
        .layer(middleware::from_fn(share_per_address))
        .with_state(state.clone());
    crate::waf::in_front(state, app)
}

/// See [`crate::guard::sealed`].
async fn seal_verdicts(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    let sealed = crate::guard::sealed(&state, req.uri().path(), req.extensions());
    let response = next.run(req).await;
    match sealed {
        Some(json) if response.status() == StatusCode::OK => {
            let (mut parts, _) = response.into_parts();
            parts.headers.remove(header::CONTENT_LENGTH);
            Response::from_parts(parts, axum::body::Body::from(json))
        }
        _ => response,
    }
}

/// Keeps one address from using up `MAX_HTTP_CONCURRENCY`, or the memory: it
/// may have so many answers open, until each is sent.
async fn share_per_address(mut req: axum::extract::Request, next: middleware::Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>();
    let ip = peer.map_or([0; 4].into(), |peer| peer.0.ip());
    let Some(open) = crate::drops::REQUESTS.enter(ip) else {
        // finish.js tries again on this one.
        let status = StatusCode::TOO_MANY_REQUESTS;
        return guard_response(crate::guard::error(status, "busy"));
    };
    // Before the request takes a place that all visitors share. That of a
    // CONNECT is a WebSocket.
    if req.method() != http::Method::CONNECT {
        let (parts, body) = req.into_parts();
        let body = axum::body::to_bytes(body, MAX_REQUEST_BODY_BYTES);
        let body = match tokio::time::timeout(Duration::from_secs(30), body).await {
            Ok(Ok(body)) => body,
            Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
            Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
        };
        req = axum::extract::Request::from_parts(parts, body.into());
    }
    let (parts, mut body) = next.run(req).await.into_parts();
    // A compressor waiting for a client that does not read keeps more than its
    // whole output.
    if parts.headers.contains_key(header::CONTENT_ENCODING) {
        body = match axum::body::to_bytes(body, usize::MAX).await {
            Ok(body) => body.into(),
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    // The closure holds the place until all is sent.
    let body = http_body_util::BodyExt::map_err(body, move |e| {
        let _ = &open;
        e
    });
    Response::from_parts(parts, axum::body::Body::new(body))
}

/// Ends connections that never finish a request's headers, and HTTP/2 ones
/// whose client is gone.
fn with_deadlines<A>(
    server: axum_server::Server<SocketAddr, A>,
    shutdown: &axum_server::Handle<SocketAddr>,
) -> axum_server::Server<SocketAddr, A> {
    let mut server = server.handle(shutdown.clone());
    let http = server.http_builder();
    http.http1().header_read_timeout(Duration::from_secs(30));
    http.http2().keep_alive_interval(Duration::from_secs(60));
    server
}

pub async fn launch_server(fp: Arc<p0f_fp::P0fFp>, shutdown: axum_server::Handle<SocketAddr>) {
    // Eagerly initialise LazyLock caches during startup (before any requests arrive),
    // so the blocking fs::read_to_string calls never happen on a request-handling thread.
    let _ = (
        API_CATALOG_DOC.as_str(),
        OPENAPI_DOC.as_str(),
        API_DOCS_HTML.as_str(),
    );

    let ports = Ports {
        http: 80,
        https: 443,
    };
    let geo = crate::geo_rtt::GeoDb::open("geoip/GeoLite2-Country.mmdb");
    geo.check_location(&fp.own_addrs());
    let asn = crate::asn::AsnDb::open("geoip/GeoLite2-ASN.mmdb");

    // DNS-leak responder (opt-in). Starts only when DNS_BIND_ADDR + DNS_PROBE_ZONE
    // are set, so it never touches port 53 by default. Needs an NS delegation of
    // the zone to this host's public IP to actually receive resolver queries.
    let dns = Arc::new(crate::dns_probe::DnsProbe::default());
    let dns_zone = match (
        std::env::var("DNS_BIND_ADDR"),
        std::env::var("DNS_PROBE_ZONE"),
    ) {
        (Ok(bind), Ok(zone)) if !bind.is_empty() && !zone.is_empty() => {
            match bind.parse::<SocketAddr>() {
                Ok(addr) => {
                    let answer_a = std::env::var("DNS_ANSWER_IP")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
                    let dns_srv = dns.clone();
                    let zone_c = zone.clone();
                    tokio::spawn(async move {
                        let _vital = crate::Vital;
                        if let Err(e) =
                            crate::dns_probe::serve(dns_srv, addr, zone_c, answer_a).await
                        {
                            eprintln!("DNS-leak responder exited: {e}");
                        }
                    });
                    Some(zone)
                }
                Err(_) => {
                    eprintln!("invalid DNS_BIND_ADDR; DNS-leak check disabled");
                    None
                }
            }
        }
        _ => None,
    };

    let given = std::env::var("FP_HMAC_SECRET").ok();
    let secret = fp_secret(given, "fp_secret.key".as_ref()).expect("invalid configuration");
    let guard = crate::guard::Guard::from_env(&secret).expect("invalid guard configuration");
    let fp_cfg = crate::fp_v21::Config::from_env(secret);
    if !fp_cfg.telemetry_enabled {
        eprintln!("⚠️  FP telemetry kill switch active (FP_TELEMETRY_DISABLED)");
    }
    let icmp = Arc::new(crate::icmp_probe::IcmpProbe::from_env(fp.ttl_secs()));
    let state = AppState {
        fp,
        geo,
        asn,
        dns,
        dns_zone,
        behavior: Arc::new(crate::behavior::BehaviorTracker::default()),
        h3_seen: Arc::new(dashmap::DashMap::new()),
        honeypot: Arc::new(Honeypot::default()),
        fp_cfg: Arc::new(fp_cfg),
        fp_temporal: Arc::new(crate::fp_v21::TemporalStore::default()),
        app_rtt: Arc::new(crate::ws_rtt::AppRttStore::new()),
        rdns: Arc::new(crate::rdns::RdnsCache::from_env()),
        icmp,
        public_check_path: public_check_from_env()
            .expect("invalid configuration")
            // There `/` is the site's.
            .filter(|path| guard.waf.is_none() || path != "/"),
        guard: Arc::new(guard),
    };
    let admin = crate::admin::address_from_env(state.guard.waf.is_some());
    if let Some(address) = admin.expect("invalid configuration") {
        task::spawn(crate::admin::serve(state.clone(), address));
    }
    let drain = drain_from_env().expect("invalid configuration");
    {
        let (guard, shutdown) = (state.guard.clone(), shutdown.clone());
        task::spawn(async move {
            let _vital = crate::Vital;
            use tokio::signal::unix::{SignalKind, signal};
            let mut end = signal(SignalKind::terminate()).expect("no signal handler");
            // The last minute's events are only in memory yet.
            tokio::select! {
                _ = end.recv() => {
                    if drain != 0 {
                        LEAVING.store(true, Ordering::Relaxed);
                        eprintln!("leaving: new visitors are served for {drain} s more");
                        tokio::time::sleep(Duration::from_secs(drain)).await;
                        shutdown.graceful_shutdown(Some(DRAIN_OPEN));
                        CLOSING.close();
                        let end = tokio::time::Instant::now() + DRAIN_OPEN;
                        let busy = || {
                            crate::drops::open_sockets() + crate::h3_server::connections() > 0
                        };
                        while busy() && tokio::time::Instant::now() < end {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                    guard.close();
                    std::process::exit(0);
                }
                // main() lets open requests end first.
                _ = tokio::signal::ctrl_c() => {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    guard.close();
                }
            }
        });
    }
    state.rdns.spawn_sweep();
    state.icmp.spawn();

    // Expired page and DNS records go within a minute, traffic or not.
    {
        let (honeypot, dns, guard) = (
            state.honeypot.clone(),
            state.dns.clone(),
            state.guard.clone(),
        );
        task::spawn(async move {
            let _vital = crate::Vital;
            let mut every = tokio::time::interval(Duration::from_secs(60));
            loop {
                every.tick().await;
                honeypot.sweep();
                dns.sweep();
                guard.sweep(&honeypot);
                // Else the memory of a flood's connections stays with the
                // allocator after they are gone.
                #[cfg(target_env = "gnu")]
                let _ = task::spawn_blocking(|| {
                    // SAFETY: only gives free pages back.
                    unsafe { libc::malloc_trim(0) }
                })
                .await;
            }
        });
    }
    // The `/ws` records' SYN, RTT and ClientHello copies go within a few
    // seconds of the sniffer's own records (about 90 s), a page
    // load's request times within a few seconds of their 2 minutes, the
    // addresses past the HTTP/3 window within a few seconds of its 180 s, and
    // the prefix-keyed comparison hashes within a few seconds of their
    // 15 minutes.
    {
        let (app_rtt, fp) = (state.app_rtt.clone(), state.fp.clone());
        let (behavior, h3_seen) = (state.behavior.clone(), state.h3_seen.clone());
        let (temporal, retention) = (state.fp_temporal.clone(), state.fp_cfg.raw_retention_secs);
        let guard = state.guard.clone();
        task::spawn(async move {
            let _vital = crate::Vital;
            let mut every = tokio::time::interval(Duration::from_secs(5));
            loop {
                every.tick().await;
                app_rtt.sweep(&fp);
                behavior.sweep(crate::behavior::now_us());
                expire_h3_seen(&h3_seen, now_epoch_secs());
                temporal.sweep(now_epoch_secs(), retention);
                guard.tick();
            }
        });
    }

    // A page whose probe has not reported within `REPORT_DEADLINE` gets its
    // server-only verdict a few seconds later, off the request threads.
    {
        let state = state.clone();
        task::spawn(async move {
            let _vital = crate::Vital;
            let mut every = tokio::time::interval(Duration::from_secs(5));
            loop {
                every.tick().await;
                let state = state.clone();
                let _ = task::spawn_blocking(move || {
                    log_unreported_pages(&state, Instant::now());
                })
                .await;
            }
        });
    }

    // Every limit counts an IPv6 client by its /64, and one host may own 65,536
    // of those: enough to flood the check unseen.
    let any = match state.guard.waf {
        Some(_) => "0.0.0.0",
        None => "[::]",
    };
    let sni_route = crate::sni_route::Route::from_env();
    task::spawn(redirect_http_to_https(
        any,
        ports,
        sni_route.as_ref().map(|route| route.hostname().to_owned()),
        shutdown.clone(),
    ));

    // TLS
    let tls_config = RustlsConfig::from_pem_file(
        PathBuf::from("ssl/fullchain.pem"),
        PathBuf::from("ssl/privkey.pem"),
    )
    .await
    .expect("Failed to load TLS certificate or key");

    let app = build_app(state.clone());

    let addr: SocketAddr = std::env::var("HTTPS_BIND_ADDR")
        .unwrap_or_else(|_| format!("{any}:443"))
        .parse()
        .expect("invalid HTTPS_BIND_ADDR");
    println!("🔒 HTTPS running on https://{}", addr);

    // The page's own WebRTC endpoint (TURN-shaped; answers our pages only).
    {
        let turn_state = state.clone();
        let turn_addr: SocketAddr = std::env::var("TURN_BIND_ADDR")
            .unwrap_or_else(|_| "[::]:3478".to_string())
            .parse()
            .expect("invalid TURN_BIND_ADDR");
        tokio::spawn(async move {
            let _vital = crate::Vital;
            if let Err(e) = crate::turn::serve(turn_state, turn_addr).await {
                eprintln!("WebRTC probe endpoint exited: {e:#}");
            }
        });
        // Its IPv6 address, for the dual-stack leak check.
        tokio::spawn(crate::turn::enable_v6(turn_addr));
    }

    // HTTP/3 (QUIC) on the same UDP port, sharing the rustls cert. Spawned
    // alongside the TCP server; the two coexist (different transports) and the
    // Alt-Svc header on TCP responses steers browsers onto h3.
    {
        let h3_state = state.clone();
        tokio::spawn(async move {
            let _vital = crate::Vital;
            let (cert, key) = ("ssl/fullchain.pem", "ssl/privkey.pem");
            if let Err(e) = crate::h3_server::serve(h3_state, addr, cert, key, &CLOSING).await {
                eprintln!("HTTP/3 listener exited: {e:#}");
            }
        });
    }

    // Beacon listener on a separate TCP port (same cert). The client heartbeat
    // opens a fresh connection here every interval; a different port means a
    // different connection pool => a brand-new TCP handshake => the passive p0f
    // sniffer re-fingerprints the OS. This is what makes the OS fingerprint scan
    // run continuously instead of only on the first connection.
    {
        let beacon_port: u16 = std::env::var("BEACON_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8443);
        let beacon_addr: SocketAddr = format!("[::]:{beacon_port}")
            .parse()
            .expect("invalid beacon addr");
        let beacon_tls = tls_config.clone();
        let beacon_fp = state.fp.clone();
        let end = shutdown.clone();
        tokio::spawn(async move {
            let _vital = crate::Vital;
            println!("📡 beacon (re-fingerprint) listener on https://{beacon_addr}");
            let beacon = Router::new()
                .fallback(ping)
                .layer(middleware::from_fn(gptbot_message))
                .layer(middleware::from_fn(crate::request_log::capture))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_secs(30),
                ))
                .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
                .layer(GlobalConcurrencyLimitLayer::new(MAX_HTTP_CONCURRENCY))
                .layer(middleware::from_fn(crate::request_log::access));
            let listener = match crate::hello_tap::listen(beacon_addr)
                .and_then(|l| axum_server::from_tcp_rustls(l, beacon_tls))
            {
                Ok(listener) => listener,
                Err(e) => return eprintln!("beacon listener exited: {e}"),
            };
            if let Err(e) = with_deadlines(listener, &end)
                .map(|tls| {
                    let tap = crate::hello_tap::HelloTap::new(beacon_fp.clone());
                    let gate = crate::stack_fp::KarnGate::new(tls.acceptor(tap), beacon_fp);
                    crate::drops::Capped(gate)
                })
                .serve(beacon.into_make_service_with_connect_info::<SocketAddr>())
                .await
            {
                eprintln!("beacon listener exited: {e}");
            }
        });
    }

    let listener = crate::hello_tap::listen(addr)
        .and_then(|l| axum_server::from_tcp_rustls(l, tls_config))
        .expect("HTTPS listener");
    let mut server = with_deadlines(listener, &shutdown);
    READY.store(true, Ordering::Relaxed);

    {
        let http = server.http_builder();
        http.http2()
            .adaptive_window(true)
            .max_concurrent_streams(Some(256))
            .initial_connection_window_size(Some(1_048_576))
            .initial_stream_window_size(Some(1_048_576));
    }

    // Each connection records its first decrypted bytes, so `/me` can read
    // the client's HTTP/2 preface (see stack_fp). Under it, Karn's rule drops
    // the handshake RTT of a connection whose SYN-ACK was resent; the port-80
    // redirect stays ungated, its RTT is only ever a per-IP fallback. Under
    // TLS, the hello tap reads the ClientHello for the TCP JA4 (hello_tap).
    // The beacon listener has the Karn gate and the tap too.
    let karn_fp = state.fp.clone();
    let tap = crate::hello_tap::HelloTap::new(state.fp.clone());
    server
        .map(|tls| {
            let connguard = crate::stack_fp::PrefixAcceptor::new(crate::stack_fp::KarnGate::new(
                tls.acceptor(tap),
                karn_fp,
            ));
            crate::sni_route::SniAcceptor::new(crate::drops::Capped(connguard), sni_route)
        })
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .unwrap();
    // The task that stops the service ends the process, once HTTP/3 is done too.
    if LEAVING.load(Ordering::Relaxed) {
        std::future::pending::<()>().await;
    }
}

pub(crate) const GPTBOT_USER_AGENT: &str = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.4; +https://openai.com/gptbot)";
/// Answers GPTBot with a text of the operator's instead of the page; off if unset.
static GPTBOT_MESSAGE: LazyLock<Option<String>> = LazyLock::new(|| match cfg!(test) {
    true => Some("a message".into()),
    false => std::env::var("GPTBOT_MESSAGE")
        .ok()
        .filter(|text| !text.is_empty()),
});

pub(crate) fn message_for_gptbot(headers: &HeaderMap) -> Option<&'static str> {
    headers
        .get(header::USER_AGENT)
        .filter(|value| value.as_bytes() == GPTBOT_USER_AGENT.as_bytes())
        .and(GPTBOT_MESSAGE.as_deref())
}

async fn gptbot_message(
    request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let mut response = if let Some(message) = message_for_gptbot(request.headers()) {
        (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            message,
        )
            .into_response()
    } else {
        next.run(request).await
    };
    if GPTBOT_MESSAGE.is_some() {
        response
            .headers_mut()
            .append(header::VARY, HeaderValue::from_static("User-Agent"));
    }
    response
}

/// Whether a balancer should send visitors here.
static READY: AtomicBool = AtomicBool::new(false);
static LEAVING: AtomicBool = AtomicBool::new(false);
/// Closed once HTTP/3 has to end its connections.
static CLOSING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
/// How long open requests may take once no new ones are accepted.
const DRAIN_OPEN: Duration = Duration::from_secs(10);
const HEALTH: &str = "/__connguard/health";

/// `CONNGUARD_DRAIN_SECS`: how long a service told to stop goes on while its
/// health says so, for a balancer to notice. 0: it stops at once.
pub(crate) fn drain_from_env() -> Result<u64, String> {
    match std::env::var("CONNGUARD_DRAIN_SECS") {
        Ok(secs) if !secs.is_empty() => (secs.parse().ok())
            .filter(|secs| *secs <= 60)
            .ok_or("CONNGUARD_DRAIN_SECS must be 0..60".into()),
        _ => Ok(0),
    }
}

async fn health() -> Response {
    let ready = READY.load(Ordering::Relaxed) && !LEAVING.load(Ordering::Relaxed);
    let (status, text) = match ready {
        true => (StatusCode::OK, "ready\n"),
        false => (StatusCode::SERVICE_UNAVAILABLE, "not ready\n"),
    };
    (status, [(header::CACHE_CONTROL, "no-store")], text).into_response()
}

async fn redirect_http_to_https(
    any: &str,
    ports: Ports,
    acme_host: Option<String>,
    shutdown: axum_server::Handle<SocketAddr>,
) {
    let _vital = crate::Vital;
    let redirect = move |headers: HeaderMap, uri: axum::http::Uri| {
        let ports = ports;

        async move {
            let hostname = headers
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(host_without_port)
                .unwrap_or_else(|| "localhost".to_string());

            let https_uri = if ports.https == 443 {
                format!("https://{}{}", hostname, uri)
            } else {
                format!("https://{}:{}{}", hostname, ports.https, uri)
            };

            Redirect::permanent(&https_uri)
        }
    };

    let mut app = Router::new().fallback(redirect);
    if let Some(acme_host) = acme_host {
        app = app.nest_service(
            "/.well-known/acme-challenge",
            Router::new()
                .fallback_service(ServeDir::new("static-web/.well-known/acme-challenge"))
                .layer(axum::middleware::from_fn(
                    move |req: axum::extract::Request, next: axum::middleware::Next| {
                        let acme_host = acme_host.clone();
                        async move {
                            if request_host(req.uri(), req.headers())
                                .is_some_and(|host| host.eq_ignore_ascii_case(&acme_host))
                            {
                                next.run(req).await
                            } else {
                                StatusCode::NOT_FOUND.into_response()
                            }
                        }
                    },
                )),
        );
    }
    let app = app
        .layer(middleware::from_fn(gptbot_message))
        .layer(middleware::from_fn(crate::request_log::capture))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(GlobalConcurrencyLimitLayer::new(MAX_HTTP_CONCURRENCY))
        .layer(middleware::from_fn(crate::request_log::access))
        // Outside the layers: it must not wait behind a flood.
        .route(HEALTH, axum::routing::get(health));

    let addr: SocketAddr = std::env::var("HTTP_BIND_ADDR")
        .unwrap_or_else(|_| format!("{any}:{}", ports.http))
        .parse()
        .expect("invalid HTTP_BIND_ADDR");
    println!("🌍 HTTP redirect on http://{}", addr);

    let listener = crate::hello_tap::listen(addr)
        .and_then(axum_server::from_tcp)
        .expect("HTTP listener");
    with_deadlines(listener, &shutdown)
        .map(crate::drops::Capped)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .unwrap();
}

fn host_without_port(host: &str) -> String {
    let host = host.trim();

    // Preserve bracketed IPv6 and strip optional :port suffix.
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            return host[..=end].to_string();
        }
        return host.to_string();
    }

    host.split(':').next().unwrap_or(host).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_node_that_leaves_is_not_ready() {
        for (ready, leaving, status) in [(false, false, 503), (true, false, 200), (true, true, 503)]
        {
            READY.store(ready, Ordering::Relaxed);
            LEAVING.store(leaving, Ordering::Relaxed);
            assert_eq!(health().await.status(), status);
        }
    }

    #[test]
    fn the_debug_gate_needs_the_exact_token() {
        let with =
            |value: &str| HeaderMap::from_iter([(header::AUTHORIZATION, value.parse().unwrap())]);
        for (want, value) in [
            (None, "Bearer a"),
            (Some("a"), "Bearer b"),
            (Some("a"), "Bearer "),
            (Some(""), "Bearer "),
            (Some("a"), "a"),
        ] {
            assert!(
                !fp_debug_authorized(want, &with(value)),
                "{want:?} {value:?}"
            );
        }
        assert!(!fp_debug_authorized(Some("a"), &HeaderMap::new()));
        assert!(fp_debug_authorized(Some("a"), &with("Bearer a")));
    }

    #[tokio::test]
    async fn an_answer_counts_until_it_is_sent_and_a_large_body_is_refused() {
        let ip: IpAddr = "9.9.9.50".parse().unwrap();
        let app = build_app(AppState::for_tests());
        let ask = |method: &str, path: &str, body: Vec<u8>| {
            let mut req = axum::extract::Request::builder()
                .method(method)
                .uri(path)
                .header("accept-encoding", "br")
                .body(axum::body::Body::from(body))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip, 40_000)));
            tower::ServiceExt::oneshot(app.clone(), req)
        };
        let answer = ask("GET", "/openapi.json", Vec::new()).await.unwrap();
        assert_eq!(answer.headers()["content-encoding"], "br");
        assert_eq!(crate::drops::REQUESTS.held(ip), 1);
        let sent = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
        assert!((1000..100_000).contains(&sent.unwrap().len()));
        assert_eq!(crate::drops::REQUESTS.held(ip), 0);
        // A route that reads no body itself.
        let large = ask("POST", "/docs/api", vec![b' '; MAX_REQUEST_BODY_BYTES + 1]);
        assert_eq!(large.await.unwrap().status(), 413);
    }

    #[test]
    fn a_damaged_key_is_an_error_and_not_replaced() {
        let path = std::env::temp_dir().join(format!("fp-secret-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let made = fp_secret(None, &path).unwrap();
        assert_eq!(fp_secret(None, &path).unwrap(), made);
        assert!(fp_secret(Some("xyz".into()), &path).is_err());
        assert_eq!(fp_secret(Some("ab".repeat(16)), &path).unwrap(), [0xab; 16]);
        fs::write(&path, "damaged").unwrap();
        assert!(fp_secret(None, &path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "damaged");
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn h3_handshake_addresses_go_with_their_window() {
        let state = AppState::for_tests();
        let now = now_epoch_secs();
        let (old, edge): (IpAddr, IpAddr) = (
            "2001:db8::77".parse().unwrap(),
            "192.0.2.4".parse().unwrap(),
        );
        state.h3_seen.insert(old, now - 3600);
        state.h3_seen.insert(edge, now - H3_SEEN_TTL_SECS);
        state.mark_h3("198.51.100.9".parse().unwrap());
        expire_h3_seen(&state.h3_seen, now);
        assert!(!state.h3_seen.contains_key(&old));
        assert!(state.h3_seen.contains_key(&edge));
        assert!(state.ip_used_h3("198.51.100.9".parse().unwrap()));
        expire_h3_seen(&state.h3_seen, now + H3_SEEN_TTL_SECS + 5);
        assert!(state.h3_seen.is_empty());
    }

    #[test]
    fn logged_codes_dedupes_in_order() {
        assert_eq!(
            logged_codes(["a", "coverage.x", "none", "b", "a"]),
            ["a", "b"]
        );
        assert!(logged_codes([]).is_empty());
    }

    /// The features `scripts/verdict_telemetry.py --self-test` parses: keep
    /// the two in step.
    #[test]
    fn verdict_features_round_server_measurements() {
        const CHROME_155: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let mut s = crate::bot_score::collect_server_signals(
            &crate::p0f_fp::P0fFp::detached(90),
            &crate::geo_rtt::GeoDb::disabled(),
            &crate::asn::AsnDb::disabled(),
            "203.0.113.7:50000".parse().unwrap(),
            axum::http::Version::HTTP_2,
            None,
            Some(CHROME_155),
            false,
            crate::honeypot::HpSummary {
                loaded: 4,
                total: 5,
                trap: true,
                verdicts: 2,
                order: "e@13 l@110".into(),
                ..Default::default()
            },
            String::new(),
        );
        s.behavior_samples = 7;
        s.behavior_span_secs = 6.8054;
        s.mean_gap_ms = 1134.24;
        s.cadence_cv = Some(2.1979);
        s.cadence_mad_ratio = Some(0.99954);
        s.cadence_autocorr = None;
        s.req_count_10s = 7;
        s.req_count_60s = 7;
        const FEATURES: &str = "seq=2 hp=4/5t beh=n7,s7,g1134,cv2.20,mad1.00,ac-,r7/7 ws=0";
        assert_eq!(verdict_features(&s), FEATURES);
        assert!(include_str!("../scripts/verdict_telemetry.py").contains(FEATURES));
        let mut ws = s.clone();
        ws.ws_rtt_valid = true;
        ws.honeypot_css_conflict = true;
        assert!(verdict_features(&ws).starts_with("seq=2 hp=4/5tx beh="));
        assert!(verdict_features(&ws).ends_with(" ws=1"));
        // Timed while the server itself fell behind.
        ws.ws_rtt_lagged = true;
        assert!(verdict_features(&ws).ends_with(" ws=1l"));

        let verdict =
            crate::bot_score::merge(s, Some(&crate::bot_score::ClientSignals::default()), true);
        let line = me_verdict_line(&verdict, false).unwrap();
        assert!(
            line.starts_with("me_verdict ip_prefix=203.0.113.0/24 score="),
            "{line}"
        );
        assert!(line.ends_with(&format!(" live=0 {FEATURES}")), "{line}");
        assert!(!line.contains("203.0.113.7"), "{line}");
        assert!(!line.contains("e@13"), "{line}");
        let json = serde_json::to_value(&verdict).unwrap();
        assert!(json["server"].get("honeypot_verdicts").is_none());
        assert_eq!(json["server"]["honeypot_order"], "e@13 l@110");
    }

    /// Over HTTP/3 the decision line names the page load's `/ws` hello the
    /// TCP stack rules judged: its JA4's first two parts and its legacy
    /// suites, nothing else of it, and nothing of one they do not judge
    /// (a Safari's outside the captured range, or a macOS Safari's).
    #[test]
    fn me_verdict_names_the_websocket_hello_it_judged() {
        use crate::bot_score::SiblingHello;
        const CHROME_155: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        const SAFARI_26: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
        const SAFARI_28: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/28.0 Safari/605.1.15";
        let line_as = |ua: &str, sibling: Option<&SiblingHello>| {
            let mut s = crate::bot_score::collect_server_signals(
                &crate::p0f_fp::P0fFp::detached(90),
                &crate::geo_rtt::GeoDb::disabled(),
                &crate::asn::AsnDb::disabled(),
                "203.0.113.7:50000".parse().unwrap(),
                axum::http::Version::HTTP_3,
                None,
                Some(ua),
                true,
                Default::default(),
                String::new(),
            );
            if let Some(hello) = sibling {
                s.apply_sibling_hello(hello);
            }
            let client = crate::bot_score::ClientSignals::default();
            me_verdict_line(&crate::bot_score::merge(s, Some(&client), true), false).unwrap()
        };
        let line = |sibling: Option<&SiblingHello>| line_as(CHROME_155, sibling);
        let hello = SiblingHello {
            ja4: "t13d1517h1_8daaf6152771_2295c334e001".into(),
            grease: true,
            marks: Some(crate::tls_fp::MARK_CC_BROTLI),
            legacy: 0,
            non_chromium_suites: false,
            captured_at: 0,
        };
        let ws = line(Some(&hello));
        assert!(ws.contains(" ws_hello=t13d1517h1_8daaf6152771 "), "{ws}");
        assert!(
            !ws.contains("2295c334e001") && !ws.contains("tls_legacy="),
            "{ws}"
        );
        assert!(!line(None).contains("ws_hello="));
        let rc4 = SiblingHello {
            legacy: crate::tls_fp::LEGACY_RC4,
            ..hello
        };
        assert!(line(Some(&rc4)).contains(" tls_legacy=0x01 "));
        for ua in [SAFARI_28, SAFARI_26] {
            let unjudged = line_as(ua, Some(&rc4));
            assert!(
                !unjudged.contains("ws_hello=") && !unjudged.contains("tls_legacy="),
                "{unjudged}"
            );
        }
        // An iOS Safari's own WebSocket hello: its two parts, nothing else.
        let safari_ws = SiblingHello {
            ja4: "t13d2013h1_a09f3c656075_7f0f34a4126d".into(),
            marks: Some(crate::tls_fp::MARK_CC_ZLIB),
            ..hello
        };
        let safari = line_as(
            crate::stack_fp::captured::IPHONE_SAFARI_27,
            Some(&safari_ws),
        );
        assert!(
            safari.contains(" ws_hello=t13d2013h1_a09f3c656075 "),
            "{safari}"
        );
        assert!(
            !safari.contains("7f0f34a4126d") && !safari.contains("safari="),
            "{safari}"
        );
    }

    /// Server signals of a request from 203.0.113.7 under `ua`.
    fn signals_of(version: axum::http::Version, ua: &str) -> crate::bot_score::ServerSignals {
        crate::bot_score::collect_server_signals(
            &crate::p0f_fp::P0fFp::detached(90),
            &crate::geo_rtt::GeoDb::disabled(),
            &crate::asn::AsnDb::disabled(),
            "203.0.113.7:50000".parse().unwrap(),
            version,
            None,
            Some(ua),
            true,
            Default::default(),
            String::new(),
        )
    }

    #[test]
    fn apply_quic_hello_joins_the_quic_parts() {
        use crate::quic_hello::tests::tapped;
        const CHROME_150: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
        const FIREFOX: &str =
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0";
        const TEMPLATE: &str = "QUIC ClientHello is not Chromium's: its extensions are in ascending codepoint order, a fixed template (Chromium shuffles them on every connection)";
        const NO_ALPS: &str = "QUIC ClientHello is not Chromium's: it offers h3 without ALPS, which Chromium's QUIC stack sends on every HTTP/3 connection";
        let applied = |version, ua, hello: Arc<crate::quic_hello::QuicHello>| {
            let mut s = signals_of(version, ua);
            let mut extensions = axum::http::Extensions::new();
            extensions.insert(hello);
            apply_quic_hello(&mut s, &extensions);
            (s.quic_stack, s.quic_ext_sorted)
        };
        let h3 = |ua, name| applied(axum::http::Version::HTTP_3, ua, tapped(name));
        assert_eq!(
            h3(CHROME_150, "curlcffi0163_chrome150"),
            (Some((45, TEMPLATE.into())), Some(true))
        );
        for name in ["chrome155_full", "chrome155_headless_shell"] {
            assert_eq!(h3(CHROME_150, name), (None, Some(false)), "{name}");
        }
        assert_eq!(
            h3(CHROME_150, "curl8.14_openssl3.5"),
            (
                Some((
                    30,
                    format!(
                        "QUIC transport parameters are not Chromium's (no GREASE parameter; no version list with a reserved version); {NO_ALPS}"
                    )
                )),
                Some(false)
            )
        );
        // Every part: one finding at the highest weight, the template first.
        let mut quinn = tapped("quinn0.11");
        Arc::get_mut(&mut quinn).unwrap().extensions_ascending = true;
        assert_eq!(
            applied(axum::http::Version::HTTP_3, CHROME_150, quinn),
            (
                Some((
                    45,
                    format!(
                        "{TEMPLATE}; QUIC transport parameters are not Chromium's (no version list with a reserved version); {NO_ALPS}"
                    )
                )),
                Some(true)
            )
        );
        // Firefox's hello under a Chrome UA: no ALPS, its only QUIC part.
        assert_eq!(
            h3(CHROME_150, "firefox158"),
            (Some((30, NO_ALPS.into())), Some(false))
        );
        // Not judged under another UA, but the bit is kept for the log.
        assert_eq!(h3(FIREFOX, "curlcffi0163_chrome150"), (None, Some(true)));
        assert_eq!(h3(FIREFOX, "firefox158"), (None, Some(false)));
        // Nothing on TCP.
        assert_eq!(
            applied(
                axum::http::Version::HTTP_2,
                CHROME_150,
                tapped("curlcffi0163_chrome150")
            ),
            (None, None)
        );
    }

    /// The sniffer's first-packet bit is judged only from this connection's
    /// own record of the hello quinn read; Safari's stack is never judged by
    /// it.
    #[test]
    fn a_first_initial_numbered_zero_counts_only_beside_its_own_hello() {
        use crate::quic_hello::tests::tapped;
        const CHROME_150: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
        const PN: &str = "QUIC first Initial packet is numbered 0, not Chromium's: its QUIC stack numbers a connection's first packet 1";
        let applied = |ua, name, exact, ja4: Option<&str>| {
            let hello = tapped(name);
            let mut s = signals_of(axum::http::Version::HTTP_3, ua);
            s.ja4_exact = exact;
            s.ja4 = Some(ja4.unwrap_or(&hello.ja4q).to_owned());
            s.quic_pn_zero = Some(true);
            // v21 reads the exact record only, and judges its bit alike.
            let mut so = crate::fp_v21::ServerObserved {
                protocol: "h3".into(),
                user_agent: Some(ua.into()),
                ja4: s.ja4.clone().filter(|_| exact),
                quic_pn_zero: exact.then_some(true),
                ..Default::default()
            };
            let mut extensions = axum::http::Extensions::new();
            extensions.insert(hello);
            apply_quic_hello(&mut s, &extensions);
            let uri = axum::http::Uri::from_static("https://example.test/api/fp/observation");
            apply_transport_observed(&mut so, &extensions, &uri, &HeaderMap::new());
            assert_eq!(so.quic_stack, s.quic_stack, "{name}");
            (s.quic_stack, s.quic_pn_zero)
        };
        // Chrome's own hello, numbered from 0: the only QUIC part.
        assert_eq!(
            applied(CHROME_150, "chrome155_full", true, None),
            (Some((30, PN.into())), Some(true))
        );
        // Beside the sorted template: one finding at its weight.
        let (stack, _) = applied(CHROME_150, "curlcffi0163_chrome150", true, None);
        let (points, reason) = stack.unwrap();
        assert_eq!(points, 45);
        assert!(reason.ends_with(&format!("; {PN}")), "{reason}");
        // The sniffer's hello is another one, or a per-IP fallback's.
        let other = Some("q13d0310h3_55b375c5d22e_000000000000");
        assert_eq!(
            applied(CHROME_150, "chrome155_full", true, other),
            (None, None)
        );
        assert_eq!(
            applied(CHROME_150, "chrome155_full", false, None),
            (None, None)
        );
        // Safari's own UA (Apple's stack; its first packet number was not
        // captured): its hellos pass, the bit stays for the log.
        for name in ["safari270_ios", "webkit_ios18"] {
            assert_eq!(
                applied(
                    crate::stack_fp::captured::IPHONE_SAFARI_27,
                    name,
                    true,
                    None
                ),
                (None, Some(true)),
                "{name}"
            );
        }
    }

    #[test]
    fn me_verdict_names_the_quic_hello_order() {
        const CHROME_150: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
        let verdict_marked = |version, sorted: Option<bool>, marks: Option<u8>| {
            let mut s = signals_of(version, CHROME_150);
            if version == axum::http::Version::HTTP_3 {
                s.quic_tp = Some("g1v1r1".into());
                s.ja4 = Some("q13d0311h3_55b375c5d22e_653d80c3fe9d".into());
                s.quic_ext_sorted = sorted;
                s.tls_marks = marks;
            }
            let client = crate::bot_score::ClientSignals::default();
            crate::bot_score::merge(s, Some(&client), true)
        };
        let verdict = |version, sorted| verdict_marked(version, sorted, None);
        let line = |v: &crate::bot_score::MeVerdict| me_verdict_line(v, false).unwrap();
        let sorted = verdict(axum::http::Version::HTTP_3, Some(true));
        assert!(
            line(&sorted).contains(
                " quic_tp=g1v1r1 ja4q=q13d0311h3_55b375c5d22e_653d80c3fe9d quic_ext=sorted quic_alps=- "
            ),
            "{}",
            line(&sorted)
        );
        let json = serde_json::to_value(&sorted).unwrap();
        assert!(json["server"].get("quic_ext_sorted").is_none(), "{json}");
        let unsorted = line(&verdict(axum::http::Version::HTTP_3, Some(false)));
        assert!(unsorted.contains(" quic_ext=unsorted "), "{unsorted}");
        // The hello's ALPS codepoint, as `stack_fp::quic_alps_mismatch` reads it.
        use crate::tls_fp::{MARK_ALPS_NEW, MARK_ALPS_OLD, MARK_CC_BROTLI};
        for (marks, logged) in [
            (MARK_ALPS_NEW | MARK_CC_BROTLI, "new"),
            (MARK_ALPS_OLD | MARK_CC_BROTLI, "old"),
            (MARK_ALPS_OLD | MARK_ALPS_NEW, "both"),
            (MARK_CC_BROTLI, "none"),
        ] {
            let v = verdict_marked(axum::http::Version::HTTP_3, Some(false), Some(marks));
            assert!(
                line(&v).contains(&format!(" quic_ext=unsorted quic_alps={logged} ")),
                "{}",
                line(&v)
            );
        }
        // Whether the sniffer saw this connection's first Initial numbered 0.
        for (pn_zero, logged) in [(Some(true), "yes"), (Some(false), "no"), (None, "-")] {
            let mut v = verdict(axum::http::Version::HTTP_3, Some(false));
            v.server.quic_pn_zero = pn_zero;
            assert!(
                line(&v).contains(&format!(" quic_alps=- quic_pn0={logged} ")),
                "{}",
                line(&v)
            );
        }
        let h2 = line(&verdict(axum::http::Version::HTTP_2, None));
        assert!(!h2.contains("quic_ext="), "{h2}");
        assert!(!h2.contains("quic_alps="), "{h2}");
        assert!(!h2.contains("quic_pn0="), "{h2}");
    }

    /// The WebSocket ping comparison's class follows `rtt_src`, without
    /// times; `-` when no `/ws` batch (or no ping) stands behind the verdict.
    #[test]
    fn me_verdict_line_names_the_ping_class() {
        const CHROME_155: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let line = |class: Option<&'static str>| {
            let mut s = crate::bot_score::collect_server_signals(
                &crate::p0f_fp::P0fFp::detached(90),
                &crate::geo_rtt::GeoDb::disabled(),
                &crate::asn::AsnDb::disabled(),
                "203.0.113.7:50000".parse().unwrap(),
                axum::http::Version::HTTP_2,
                None,
                Some(CHROME_155),
                false,
                Default::default(),
                String::new(),
            );
            if let Some(class) = class {
                s.ws_ping = class;
                s.ws_stack_excess_ms = Some(40.25);
            }
            let client = crate::bot_score::ClientSignals::default();
            me_verdict_line(&crate::bot_score::merge(s, Some(&client), true), false).unwrap()
        };
        let relay = line(Some("relay"));
        assert!(
            relay.contains(" rtt_src=- ws_ping=relay relay_leg=- clock=- icmp=- ja4="),
            "{relay}"
        );
        assert!(!relay.contains("40.2"), "{relay}");
        let none = line(None);
        assert!(
            none.contains(" rtt_src=- ws_ping=- relay_leg=- clock=- icmp=- ja4="),
            "{none}"
        );
    }

    /// The TCP clock's and the ICMP echo's classes follow the hidden leg's:
    /// no rate, no times.
    #[test]
    fn me_verdict_line_names_the_clock_and_icmp_classes() {
        const CHROME_155: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let line = |measured: bool| {
            let mut s = signals_of(axum::http::Version::HTTP_2, CHROME_155);
            if measured {
                s.ws_ping = "relay";
                // An agreed /ws clock of 104 Hz, an echo 2.25 ms away.
                s.ws_tcp_clock_hz = Some(104);
                s.icmp = "leg_far";
                s.icmp_rtt_ms = Some(2.25);
            }
            let client = crate::bot_score::ClientSignals::default();
            me_verdict_line(&crate::bot_score::merge(s, Some(&client), true), false).unwrap()
        };
        let measured = line(true);
        assert!(
            measured.contains(" ws_ping=relay relay_leg=- clock=jiffies icmp=leg_far ja4="),
            "{measured}"
        );
        assert!(
            !measured.contains("104") && !measured.contains("2.25"),
            "{measured}"
        );
        let none = line(false);
        assert!(
            none.contains(" ws_ping=- relay_leg=- clock=- icmp=- ja4="),
            "{none}"
        );
    }

    /// The hidden leg's class follows the ping class: no times, and not the
    /// late-pong count.
    #[test]
    fn me_verdict_line_names_the_relay_leg() {
        const CHROME_155: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let line = |class: &'static str| {
            let mut s = crate::bot_score::collect_server_signals(
                &crate::p0f_fp::P0fFp::detached(90),
                &crate::geo_rtt::GeoDb::disabled(),
                &crate::asn::AsnDb::disabled(),
                "203.0.113.7:50000".parse().unwrap(),
                axum::http::Version::HTTP_2,
                None,
                Some(CHROME_155),
                false,
                Default::default(),
                String::new(),
            );
            // Three agreeing 50 ms handshakes, a 330 ms round trip.
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 18;
            s.ws_rtt_connections = 3;
            s.ws_tcp_rtt_ms = Some(50.0);
            s.ws_rtt_ms = Some(331.7);
            s.ws_net_rtt_ms = Some(331.7);
            s.ws_stack_rtt_ms = Some(329.4);
            (s.ws_pair_gap_ms, s.ws_pair_ratio) = (Some(278.9), Some(6.6));
            s.ws_ping = class;
            s.ws_pong_late = Some(3);
            let client = crate::bot_score::ClientSignals::default();
            me_verdict_line(&crate::bot_score::merge(s, Some(&client), true), false).unwrap()
        };
        let relay = line("relay");
        assert!(
            relay.contains(" rtt_src=app ws_ping=relay relay_leg=250-500 clock=- icmp=- ja4="),
            "{relay}"
        );
        assert!(relay.contains("network.relay_leg"), "{relay}");
        for time in ["331", "329", "278", "6.6"] {
            assert!(!relay.contains(time), "{time}: {relay}");
        }
        assert!(!relay.contains("late"), "{relay}");
        let nopong = line("nopong");
        assert!(
            nopong.contains(" ws_ping=nopong relay_leg=250-500 clock=- icmp=- ja4="),
            "{nopong}"
        );
    }

    /// The TLS reply timing's two classes follow the hello's field, without
    /// the times.
    #[test]
    fn me_verdict_line_names_the_tls_relay_classes() {
        let mut s = crate::bot_score::collect_server_signals(
            &crate::p0f_fp::P0fFp::detached(90),
            &crate::geo_rtt::GeoDb::disabled(),
            &crate::asn::AsnDb::disabled(),
            "203.0.113.7:50000".parse().unwrap(),
            axum::http::Version::HTTP_2,
            None,
            Some("curl/8.14.1"),
            false,
            Default::default(),
            String::new(),
        );
        let client = crate::bot_score::ClientSignals::default();
        let plain = me_verdict_line(
            &crate::bot_score::merge(s.clone(), Some(&client), true),
            false,
        );
        assert!(
            plain
                .unwrap()
                .contains(" ja4=none tls_relay=-/- tls_issues=- ")
        );
        (s.ja4, s.ja4_exact) = (Some("t13d4907h2_0d8feac7bc37_7395dae3b2f3".into()), true);
        (s.hello_gap_ms, s.tls_hidden_rtt_ms) = (Some(312.5), Some(304.25));
        (s.ws_hello_gap_ms, s.ws_tls_hidden_rtt_ms) = (Some(1.75), Some(2.5));
        (s.tls_relay_own, s.tls_relay_page) = ("relay_far", "near");
        let line =
            me_verdict_line(&crate::bot_score::merge(s, Some(&client), true), false).unwrap();
        assert!(
            line.contains(" ja4=exact tls_relay=relay_far/near tls_issues="),
            "{line}"
        );
        for time in ["312", "304", "1.75", "2.5"] {
            assert!(!line.contains(time), "{time}: {line}");
        }
    }

    /// A rule on trial is logged as its name and a fire bit when the verdict
    /// judged it, and not at all otherwise; the telemetry script reads it.
    #[test]
    fn me_verdict_line_names_the_shadow_rules() {
        const CHROME_155: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let line = |loaded: u8, pointer: Option<&str>| {
            let mut s = signals_of(axum::http::Version::HTTP_2, CHROME_155);
            (s.honeypot_loaded, s.honeypot_total) = (loaded, 3);
            s.css_pointer = pointer.map(Into::into);
            let client = crate::bot_score::ClientSignals {
                hp_token: Some("0123456789abcdef0123456789abcdef".into()),
                ..Default::default()
            };
            me_verdict_line(&crate::bot_score::merge(s, Some(&client), true), false).unwrap()
        };
        let fired = line(3, None);
        assert!(
            fired.contains(" live=0 shadow=decoy_no_pointer:1 seq="),
            "{fired}"
        );
        assert!(!fired.contains("behavior.decoy_trap"), "{fired}");
        assert!(
            include_str!("../scripts/verdict_telemetry.py").contains("shadow=decoy_no_pointer:1")
        );
        let laid_out = line(3, Some("fine"));
        assert!(
            laid_out.contains(" live=0 shadow=decoy_no_pointer:0 seq="),
            "{laid_out}"
        );
        let partial = line(2, None);
        assert!(!partial.contains("shadow="), "{partial}");
        assert!(partial.contains(" live=0 seq="), "{partial}");

        // A GET is logged only when a rule judged it, marked, with the UA's
        // engine family and without the page load's features.
        let get = |judged: Option<bool>, ua: &str| {
            let mut s = signals_of(axum::http::Version::HTTP_2, ua);
            s.page_then_me = judged;
            me_verdict_line(&crate::bot_score::merge(s, None, false), false)
        };
        assert_eq!(get(None, CHROME_155), None);
        for bit in [false, true] {
            let line = get(Some(bit), CHROME_155).unwrap();
            let tail = format!(" live=0 shadow=page_then_me:{} get=1 ua=", u8::from(bit));
            assert!(line.ends_with(&format!("{tail}chromium")), "{line}");
            assert!(include_str!("../scripts/verdict_telemetry.py").contains(&tail));
        }
        for (ua, family) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0",
                "firefox",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/155.0.0.0 Mobile/15E148 Safari/604.1",
                "webkit",
            ),
            ("curl/8.14.1", "other"),
        ] {
            let line = get(Some(true), ua).unwrap();
            assert!(line.ends_with(&format!(" get=1 ua={family}")), "{line}");
            assert!(!line.contains("158") && !line.contains("CriOS"), "{line}");
        }
    }

    /// The `page_then_me` rule judges a `GET /me` navigation over HTTP/2 or
    /// HTTP/3 on a connection served a page whose token lives, once per page.
    #[test]
    fn page_then_me_judges_a_navigation_on_the_page_s_connection() {
        const CHROME_155: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        use axum::http::{Method, Version};
        let state = AppState::for_tests();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let elsewhere: IpAddr = "2001:db8::7".parse().unwrap();
        let request = |method: Method, path: &str, headers: &[(&str, &str)]| {
            let mut b = http::Request::builder()
                .method(method)
                .uri(format!("https://bot.pwn-all.com{path}"));
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            b.body(()).unwrap()
        };
        let nav = [("sec-fetch-mode", "navigate")];
        let judge = |version, method: Method, me: &[(&str, &str)], served: Option<&str>| {
            let conn = crate::stack_fp::ConnRequests::default();
            conn.note(&request(Method::GET, "/", &nav));
            if let Some(token) = served {
                conn.served_page(token);
            }
            let mut me = request(method, "/me", me);
            let earlier = conn.note(&me);
            me.extensions_mut().insert(earlier);
            let mut s = signals_of(version, CHROME_155);
            apply_page_then_me(&state, &mut s, &me, ip);
            s.page_then_me
        };
        let page = || state.honeypot.issue_page(ip).0;
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let token = page();
            assert_eq!(judge(version, Method::GET, &nav, Some(&token)), Some(true));
            // Once per page: a client polling `/me` is one page load.
            assert_eq!(judge(version, Method::GET, &nav, Some(&token)), None);
        }
        // Not judged, and the page's navigation not spent: HTTP/1.1, a
        // `fetch()`, no tuple, a prefetch, a `HEAD`.
        let token = page();
        let prefetch = [("sec-fetch-mode", "navigate"), ("sec-purpose", "prefetch")];
        let cors = [("sec-fetch-mode", "cors")];
        let (get, h2) = (Method::GET, Version::HTTP_2);
        let unjudged: [(Version, Method, &[(&str, &str)]); 5] = [
            (Version::HTTP_11, get.clone(), &nav),
            (h2, get.clone(), &cors),
            (h2, get.clone(), &[]),
            (h2, get.clone(), &prefetch),
            (h2, Method::HEAD, &nav),
        ];
        for (version, method, headers) in unjudged {
            assert_eq!(judge(version, method, headers, Some(&token)), None);
        }
        assert_eq!(judge(h2, get.clone(), &nav, Some(&token)), Some(true));
        // No page on the connection, or one whose token is not on record.
        assert_eq!(judge(h2, get.clone(), &nav, None), None);
        assert_eq!(judge(h2, get.clone(), &nav, Some("forged")), None);
        // Its page's decoy or report came, over any connection and from any
        // address: an IPv4 page whose QUIC left over IPv6.
        for from in [ip, elsewhere] {
            let token = page();
            state
                .honeypot
                .record_request(&token, 1, from, crate::honeypot::DecoyFetch::Image);
            assert_eq!(judge(h2, get.clone(), &nav, Some(&token)), Some(false));
            let token = page();
            state.honeypot.admit_verdict(&token, from);
            assert_eq!(judge(h2, get.clone(), &nav, Some(&token)), Some(false));
        }
    }

    #[test]
    fn ws_ping_allowed_needs_a_chromium_or_firefox_ua_and_no_webkit_hello() {
        const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        const EDGE: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";
        const CHROME_ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36";
        const FIREFOX: &str =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0";
        const FIREFOX_ANDROID: &str =
            "Mozilla/5.0 (Android 15; Mobile; rv:158.0) Gecko/158.0 Firefox/158.0";
        const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
        const CRIOS: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/155.0.0.0 Mobile/15E148 Safari/604.1";
        const FXIOS: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/158.0 Mobile/15E148 Safari/605.1.15";
        const CHROME_HELLO: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
        const WEBKIT_HELLO: &str = "t13d2014h2_a09f3c656075_14788d8d241b";
        for ua in [CHROME, EDGE, CHROME_ANDROID, FIREFOX, FIREFOX_ANDROID] {
            assert!(ws_ping_allowed(Some(ua), Some(CHROME_HELLO)), "{ua}");
            // No hello read (a plain-TCP listener, an expired record).
            assert!(ws_ping_allowed(Some(ua), None), "{ua}");
            assert!(!ws_ping_allowed(Some(ua), Some(WEBKIT_HELLO)), "{ua}");
        }
        for ua in [SAFARI, CRIOS, FXIOS, "curl/8.5.0", "python-requests/2.32.3"] {
            assert!(!ws_ping_allowed(Some(ua), Some(CHROME_HELLO)), "{ua}");
            assert!(!ws_ping_allowed(Some(ua), None), "{ua}");
        }
        assert!(!ws_ping_allowed(None, Some(CHROME_HELLO)));
    }

    #[test]
    fn verdict_pair_line_mirrors_the_homepage_choice() {
        let brief = |score, action, codes: &[&'static str], detail: &str| VerdictBrief {
            score,
            action,
            anonymity: 0,
            protocol: "h2",
            codes: codes.to_vec(),
            detail: detail.into(),
            page_ip: true,
        };
        let page: IpAddr = "203.0.113.77".parse().unwrap();
        let pair = |me: (u32, &'static str), v21: (u32, &'static str)| {
            let line = verdict_pair_line(
                page,
                &brief(me.0, me.1, &[], ""),
                &brief(v21.0, v21.1, &[], ""),
            );
            let field = |key: &str| {
                line.split(' ')
                    .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
                    .unwrap_or_else(|| panic!("{key} missing: {line}"))
                    .to_owned()
            };
            (field("shown"), field("by"), field("agree"))
        };
        let t = |shown: &str, by: &str, agree: &str| {
            (shown.to_owned(), by.to_owned(), agree.to_owned())
        };
        assert_eq!(
            pair((67, "challenge"), (15, "allow")),
            t("challenge", "me", "me_stricter")
        );
        // v21 lifts the page to challenge at most, but agree reads the real ranks.
        assert_eq!(
            pair((48, "observe"), (88, "review_block")),
            t("challenge", "v21", "v21_stricter")
        );
        // Equal ranks: the higher score wins, /me on a tie.
        assert_eq!(
            pair((30, "observe"), (45, "allow_log")),
            t("allow_log", "v21", "same")
        );
        assert_eq!(pair((1, "clean"), (0, "allow")), t("clean", "me", "same"));
        assert_eq!(
            pair((60, "challenge"), (60, "challenge")),
            t("challenge", "me", "same")
        );
        assert_eq!(
            pair((60, "challenge"), (70, "challenge")),
            t("challenge", "v21", "same")
        );
        assert_eq!(
            pair((80, "block"), (88, "review_block")),
            t("block", "me", "same")
        );
        // An action the probe does not know ranks as challenge.
        assert_eq!(
            pair((40, "observe"), (10, "unknown")),
            t("unknown", "v21", "v21_stricter")
        );
        assert_eq!(
            pair((80, "block"), (10, "unknown")),
            t("block", "me", "me_stricter")
        );

        let mut me = brief(
            67,
            "challenge",
            &[
                "behavior.asset_honeypot",
                "network.geo_rtt",
                "behavior.asset_honeypot",
                "protocol.http3",
            ],
            "me_mods=net:40+honeypot:15 me_gated=0",
        );
        me.anonymity = 40;
        let mut v21 = brief(
            15,
            "allow",
            &[
                "network.geo_rtt",
                "consistency.client_hints",
                "network.geo_rtt",
            ],
            "v21_parts=a0,c15,p0,b0 v21_mods=client:15 v21_gated=0",
        );
        v21.protocol = "h3";
        v21.page_ip = false;
        let line = verdict_pair_line("::ffff:203.0.113.77".parse().unwrap(), &me, &v21);
        assert_eq!(
            line,
            "verdict_pair ip_prefix=203.0.113.0/24 proto=h2/h3 me=67/challenge v21=15/allow \
             shown=challenge by=me agree=me_stricter anonymity=40/0 from=page/other \
             me_mods=net:40+honeypot:15 me_gated=0 v21_parts=a0,c15,p0,b0 v21_mods=client:15 \
             v21_gated=0 both=network.geo_rtt \
             only_me=behavior.asset_honeypot,protocol.http3 only_v21=consistency.client_hints"
        );
        let v6 = verdict_pair_line(
            "2001:db8:1:2::9".parse().unwrap(),
            &brief(1, "clean", &[], ""),
            &brief(0, "allow", &[], ""),
        );
        assert!(
            v6.starts_with("verdict_pair ip_prefix=2001:db8:1::/48 "),
            "{v6}"
        );
        assert!(v6.ends_with(" both=- only_me=- only_v21=-"), "{v6}");
        // Flat `key=value` tokens only: one `=` per token.
        assert!(
            line.split(' ')
                .skip(1)
                .all(|kv| kv.matches('=').count() == 1),
            "{line}"
        );
    }

    #[test]
    fn turn_attrs_name_the_ipv6_address_only_when_there_is_one() {
        let key = crate::turn::turn_key(b"secret");
        let attrs = |port, v6: Option<&str>| {
            turn_attrs_for(
                port,
                v6.map(|a| a.parse().unwrap()),
                &key,
                "tok",
                1_800_000_000,
            )
        };
        assert_eq!(attrs(None, Some("2001:db8:12:ea33::1")), "");
        let v4 = attrs(Some(3478), None);
        assert!(v4.starts_with(" data-turn-port=\"3478\" data-turn-user=\"1800001800:tok\""));
        assert!(!v4.contains("data-turn-v6"), "{v4}");
        let both = attrs(Some(3478), Some("2001:db8:12:ea33::1"));
        assert_eq!(both, format!("{v4} data-turn-v6=\"2001:db8:12:ea33::1\""));
    }

    #[test]
    fn sni_and_host_must_name_the_same_site() {
        let site = Some("bot.pwn-all.com");
        // A browser: one URL gives both, or no SNI at all when visiting by address.
        assert_eq!(sni_host_issue(Some(site), site), None);
        assert_eq!(sni_host_issue(Some(Some("BOT.pwn-all.com.")), site), None);
        assert_eq!(sni_host_issue(Some(None), Some("203.0.113.13")), None);
        assert_eq!(sni_host_issue(Some(None), Some("2001:db8::1")), None);
        // Not reported by a TLS terminator: not judged.
        assert_eq!(sni_host_issue(None, Some("example.com")), None);

        let (points, reason) = sni_host_issue(Some(Some("cdn.example")), site).unwrap();
        assert_eq!(points, 20);
        assert_eq!(
            crate::bot_score::detection_signal(&reason).code,
            "protocol.sni_host"
        );
        let (points, _) = sni_host_issue(Some(None), site).unwrap();
        assert_eq!(points, 15);
        let (points, _) = sni_host_issue(Some(site), Some("203.0.113.13")).unwrap();
        assert_eq!(points, 20);
        assert_eq!(sni_host_issue(Some(site), None).unwrap().0, 10);
        // Client-chosen names cannot steer the finding's code.
        let (_, reason) =
            sni_host_issue(Some(Some("vpn.rtt.tls.example")), Some("a b<script>")).unwrap();
        assert_eq!(
            crate::bot_score::detection_signal(&reason).code,
            "protocol.sni_host"
        );
        assert!(reason.contains("Host a?b?script?:"), "{reason}");
    }

    #[test]
    fn request_host_reads_authority_then_the_host_header() {
        let mut headers = HeaderMap::new();
        let origin_form: axum::http::Uri = "/me".parse().unwrap();
        assert_eq!(request_host(&origin_form, &headers), None);
        headers.insert(header::HOST, "Bot.Pwn-All.com:443".parse().unwrap());
        assert_eq!(
            request_host(&origin_form, &headers).as_deref(),
            Some("bot.pwn-all.com")
        );
        let absolute: axum::http::Uri = "https://[2001:db8::1]:443/me".parse().unwrap();
        assert_eq!(
            request_host(&absolute, &headers).as_deref(),
            Some("2001:db8::1")
        );
    }

    #[tokio::test]
    async fn gptbot_message_only_for_exact_user_agent() {
        for path in ["/", "/docs/api", "/message?text=hello%20owner"] {
            for agent in [
                None,
                Some("Mozilla/5.0"),
                Some("GPTBot/1.4"),
                Some(GPTBOT_USER_AGENT),
            ] {
                let mut app = Router::new()
                    .fallback(|| async { Html("<html>normal page</html>") })
                    .layer(middleware::from_fn(gptbot_message));
                let mut request = axum::http::Request::builder().uri(path);
                if let Some(agent) = agent {
                    request = request.header(header::USER_AGENT, agent);
                }
                let response = tower::Service::call(
                    &mut app,
                    request.body(axum::body::Body::empty()).unwrap(),
                )
                .await
                .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[header::VARY], "User-Agent");
                let matches = agent == Some(GPTBOT_USER_AGENT);
                assert_eq!(
                    response.headers()[header::CONTENT_TYPE],
                    if matches {
                        "text/plain; charset=utf-8"
                    } else {
                        "text/html; charset=utf-8"
                    }
                );
                if matches {
                    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                }
                let body = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                assert_eq!(
                    body.as_ref(),
                    if matches {
                        b"a message".as_slice()
                    } else {
                        b"<html>normal page</html>"
                    }
                );
            }
        }
    }

    #[test]
    fn homepage_path_detection_covers_root_and_locales() {
        assert!(is_homepage_path("/"));
        assert!(is_homepage_path("/index.html"));
        assert!(is_homepage_path("/ar/"));
        assert!(is_homepage_path("/vi/index.html"));
        assert!(!is_homepage_path("/docs/api"));
        assert!(!is_homepage_path("/services/pentest/"));
    }

    #[test]
    fn compact_homepage_elements_have_probe_renderers_and_terminal_failure_state() {
        let home = PUBLIC_CHECK_TEMPLATE;
        let probe = include_str!("../static-web/products/botguard-probe.js");
        let stage = include_str!("../static-web/products/home-stage.js");

        for (id, renderer, script) in [
            ("cg-summary", "getElementById(\"cg-summary\")", probe),
            ("tier-usual", "setHomeTier(\"tier-usual\"", probe),
            ("tier-gov", "setHomeTier(\"tier-gov\"", probe),
            ("tier-fin", "setHomeTier(\"tier-fin\"", probe),
            ("cg-rtts", "getElementById(\"cg-rtts\")", probe),
            ("cg-scene", "$(\"cg-scene\")", stage),
            ("cg-findings", "$(\"cg-findings\")", stage),
            ("cg-meter", "$(\"cg-meter\")", stage),
            ("cg-reveal", "$(\"cg-reveal\")", stage),
        ] {
            assert!(home.contains(&format!("id=\"{id}\"")), "home misses {id}");
            assert!(script.contains(renderer), "no script renders {id}");
        }
        // The stage listens before the probe runs: both deferred, stage first.
        let stage_at = home.find("home-stage.js?v=17").expect("stage script");
        let probe_at = home.find("botguard-probe.js?v=83").expect("probe script");
        assert!(stage_at < probe_at);
        for event in ["cg:stage", "cg:verdict", "cg:unavailable"] {
            assert!(
                probe.contains(&format!("emitHome(\"{event}\"")),
                "probe never emits {event}"
            );
            assert!(
                stage.contains(&format!("addEventListener(\"{event}\"")),
                "stage ignores {event}"
            );
        }
        // The flag starts from the server's geo country.
        assert!(home.contains("data-cc=\"{{GEO_CC}}\""));
        assert!(stage.contains("var REVEAL_AT = 80, ANON_REVEAL_AT = 70;"));
        // Fonts are self-hosted: the page makes no third-party requests.
        assert!(home.contains("url({{BASE}}/fonts/jetbrains-mono-latin.woff2)"));
        assert!(!home.contains("fonts.googleapis.com"));
        assert!(home.contains("Context risk for"));
        assert!(probe.contains("siteRisk.government"));
        assert!(probe.contains("siteRisk.financial"));
        assert!(probe.contains("server.ws_tcp_rtt_ms"));
        assert!(probe.contains("(median of 3 connections)"));
        assert!(probe.contains("server.ws_tcp_pair_ms"));
        assert!(probe.contains("(2 of 3 connections)"));
        assert!(probe.contains("(fallback)"));
        assert!(stage.contains("srv.ws_tcp_pair_ms"));
        // "Probably from" never names a country the round trip cannot reach.
        assert!(stage.contains("srv.rtt_budget.out_of_reach"));
        assert!(stage.contains("\"near the exit; \""));
        // ...nor lets a browser language alone take the card from the exit.
        assert!(stage.contains("if (src !== \"language\") placed[cc]"));
        assert!(stage.contains("lead(placed)"));
        assert!(probe.contains("run().catch(function () { renderHomeUnavailable(); });"));
        assert!(probe.contains("summary.setAttribute(\"data-complete\", \"1\")"));
    }

    #[test]
    fn dns_evidence_needs_the_page_s_own_address_and_two_countries() {
        let mut state = AppState::for_tests();
        state.dns_zone = Some("dns.example.com".into());
        state.asn = crate::asn::AsnDb::lower_half_listed();
        state.geo = crate::geo_rtt::GeoDb::lower_half_in("CZ");
        let wifi: IpAddr = "100.0.0.1".parse().unwrap();
        let token = state.honeypot.issue(wifi);
        let resolver = "9.0.0.1".parse().unwrap();
        let name = state.dns_name(&token).unwrap();
        state.dns.record(name.split('.').next().unwrap(), resolver);
        let leak = |ip: &str, cc| classify_dns_leak(&state, ip, cc, Some(&token));
        assert_eq!(
            leak("100.0.0.1", Some("AE")),
            (Some("CZ".into()), true, false)
        );
        // The phone left that Wi-Fi: its resolver says nothing of the SIM.
        assert_eq!(leak("101.0.0.1", Some("AE")), (None, false, false));
        // A hoster's resolver: another country's is a leak, the same one's a
        // tunnel's, and beside an unknown country neither.
        let mut hosted = state.clone();
        hosted.asn =
            crate::asn::AsnDb::lower_half_of("Hetzner Online GmbH", std::time::SystemTime::now());
        let kind = |cc| {
            let (_, leak, hosting) = classify_dns_leak(&hosted, "100.0.0.1", cc, Some(&token));
            (leak, hosting)
        };
        assert_eq!(kind(Some("AE")), (true, false));
        assert_eq!(kind(Some("CZ")), (false, true));
        assert_eq!(kind(None), (false, false));
    }

    #[test]
    fn a_prefetch_is_named_by_sec_purpose() {
        let with = |value: &str| {
            let mut h = HeaderMap::new();
            h.insert("sec-purpose", value.parse().unwrap());
            prefetch_request(&h)
        };
        assert!(with("prefetch"));
        assert!(with("prefetch;prerender"));
        assert!(!with(""));
        assert!(!prefetch_request(&HeaderMap::new()));
    }

    /// Every request Chrome 155 (full and headless shell) and Firefox 158 make
    /// for the page passes (tests/fixtures/README.md), what Node's
    /// fetch and urllib send does not, curl_cffi's typed navigation does, and
    /// an extension that strips the headers is the residual.
    #[test]
    fn page_fetch_metadata_is_judged_where_every_browser_agrees() {
        let path = format!(
            "{}/tests/fixtures/page_navigation_fetch_metadata.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let fixture: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let headers_of = |r: &serde_json::Value| {
            let mut headers = HeaderMap::new();
            for pair in r["headers"].as_array().unwrap() {
                headers.append(
                    header::HeaderName::from_bytes(pair[0].as_str().unwrap().as_bytes()).unwrap(),
                    pair[1].as_str().unwrap().parse().unwrap(),
                );
            }
            headers
        };
        let browsers = fixture["browsers"].as_array().unwrap();
        assert!(browsers.len() >= 80);
        for engine in [
            "Chrome 155 full",
            "Chrome 155 headless shell",
            "Firefox 158",
        ] {
            assert!(
                browsers
                    .iter()
                    .any(|r| r["browser"].as_str().unwrap().starts_with(engine))
            );
        }
        for r in browsers {
            assert_eq!(
                page_fetch_metadata_flags(&headers_of(r)),
                (false, None),
                "{} {}",
                r["browser"],
                r["scenario"]
            );
        }
        let clients: Vec<_> = fixture["clients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["client"].as_str().unwrap(),
                    page_fetch_metadata_flags(&headers_of(r)),
                )
            })
            .collect();
        assert_eq!(
            clients,
            [
                (
                    "Node 22 fetch, Chrome UA",
                    (true, Some(crate::bot_score::FETCH_METADATA_PARTIAL_REASON))
                ),
                ("Python 3.13 urllib, Chrome UA", (true, None)),
                ("curl_cffi 0.16.3 chrome150", (false, None)),
            ]
        );
        for r in fixture["header_stripping_extension"].as_array().unwrap() {
            assert_eq!(page_fetch_metadata_flags(&headers_of(r)), (true, None));
        }

        let flags = |pairs: &[(&str, &str)]| {
            let mut h = HeaderMap::new();
            for (name, value) in pairs {
                h.insert(
                    header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    value.parse().unwrap(),
                );
            }
            page_fetch_metadata_flags(&h)
        };
        let chrome = (
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
        );
        let cors = [
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
        ];
        // Sec-Fetch-User alone is part of the tuple too; beside a fetch's
        // tuple it contradicts it, beside a navigation's it does not.
        assert_eq!(
            flags(&[chrome, ("sec-fetch-user", "?1")]),
            (true, Some(crate::bot_score::FETCH_METADATA_PARTIAL_REASON))
        );
        assert_eq!(
            flags(&[chrome, cors[0], cors[1], cors[2], ("sec-fetch-user", "?1")]),
            (
                false,
                Some(crate::bot_score::FETCH_USER_OFF_NAVIGATION_REASON)
            )
        );
        assert_eq!(
            flags(&[
                chrome,
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-user", "?1"),
            ]),
            (false, None)
        );
        assert_eq!(flags(&[chrome]), (true, None));
        // Not judged: a prefetch, and an app's WebView, which may fetch the
        // page with its own HTTP client.
        assert_eq!(flags(&[chrome, ("sec-purpose", "prefetch")]), (false, None));
        for webview in [
            "Mozilla/5.0 (Linux; Android 15; Pixel 9 Build/AP3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (Linux; U; Android 12; en-us; M2101K6G Build/SKQ1.210908.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/112.0.5615.136 Mobile Safari/537.36 XiaoMi/MiuiBrowser/18.1.120601",
        ] {
            assert_eq!(
                flags(&[("user-agent", webview)]),
                (false, None),
                "{webview}"
            );
        }
    }

    // Every botguard-probe.js served under a ?v=, oldest first. Two branches
    // that both change the probe make the same ?v= bump, which merges cleanly;
    // their rows here differ and conflict. Resolve with main's number + 1.
    const PROBE_VERSIONS: &[(u32, &str)] = &[
        (
            50,
            "df3ad7057aae1b00d14c372f492abc2e857cbe00bef75dedc76aa02db18c80cf",
        ),
        (
            51,
            "9bc5f5590f0b069a061838ca8738fb6dee50c73be747fe4fc7ca1d8b926a35ed",
        ),
        (
            52,
            "a7683fba505e66311fdbe6bca3bed9b1d9ea6fdcd4f811ad2f061de3e5fd5f00",
        ),
        (
            53,
            "8d0a1adfb6003a23859c50ef2f757fef27d3ece559a811878725a8456709ac46",
        ),
        (
            54,
            "b3be6f2d4f7c90a203135da58f175619f33d5bec60735fc0d11bf57d39225acc",
        ),
        (
            55,
            "ed583fb8934deff624bb57fe9eccc4e3d50ea98ee3cbe37d92ab066c7c0164a1",
        ),
        (
            56,
            "7392b26288f9c98ea751bc18b2c4ba874a410eef1c58c5027954de26bb301cab",
        ),
        (
            57,
            "50104ef9fb412a66204dc46cbbdb2ff1ac297951d3a0ad2303931859ba7a7bc5",
        ),
        (
            58,
            "d274c2e28a024841264150a2e6cf30cef6f2d8ea3b4952d53d60ce8f89c45949",
        ),
        (
            59,
            "ac68a86d90d881ad6af0bbd8c20e5e7e2bbe29e6aefda287dc4ced830dba862a",
        ),
        (
            60,
            "8fcd76d5b7131b5fa3b46ba1711276d773cef079986d7994d79193f3065ecc11",
        ),
        (
            61,
            "7e76738a3f50191dd2d887e64759798c7ea83b8471e93082da0b9b2d29f51696",
        ),
        (
            62,
            "ca9d2e5ced4e246b52358b5468072acb155d0022a8aaa918479560e8261b42f1",
        ),
        (
            63,
            "0e996c7cdefd7178e460a07efb4ede0ecc604cb29030c2d7ad5c8824a48de63b",
        ),
        (
            64,
            "efae9db0c9cdab9c124102d2d64959f45f20e73eaba98c49345407e749ec97f4",
        ),
        (
            65,
            "376fa26f2b5fde657ea20f8548700818129a6552bb39518436de9a96bf1e7ba3",
        ),
        (
            66,
            "12857600e439487ac4b504b9a3d32eab31a93a46e0b97e18f17556776e632a91",
        ),
        (
            67,
            "aae77243c5942205305f499f41306a490a0f5b914bef68627d357cc0a4b12b9b",
        ),
        (
            68,
            "0f2f8934dec335be6b1060a8c6d9996b4bcc534e4fee962c673659119bb9e520",
        ),
        (
            69,
            "ff1b5989c4123fc38f565aabaf28067187623aee6efce3301b34c2ab44d44cfc",
        ),
        (
            70,
            "f4e17c69be8c67dc8d16d11daca5fa23bf1f6517551c3ab73b73cba08d22b977",
        ),
        (
            71,
            "6ad14fb46eb4e0067b46f98853250f70b9f2b055568ee494e256db09051aae83",
        ),
        (
            72,
            "84463717fc7b50382a80d66983b762a18ac06658abac29d3232296cb42437861",
        ),
        (
            73,
            "e1a23be817510037e237d21a49cc8972eddbd97d732537aa727764e90ac5d558",
        ),
        (
            74,
            "9f23f8b63ea2871f1ae0c257a562aef25503f9fdc98ae8cfc032ecc0655512d8",
        ),
        (
            75,
            "cf74a867541b4409bf994a4ec1e44b80d6cba396da90c7c77a9a2a52cd513c04",
        ),
        (
            76,
            "12580a1d8d7598b1fb61b128659e95613f6e6789d166b5bfa98c86c8efa69503",
        ),
        (
            77,
            "eab0e39fcc9548e8ef4a0fccb020b244719226cdd63b6b774d1178f99829d575",
        ),
        (
            78,
            "2824942cf8ae2eee1a459ba66e99a2c6d77b4707fac9ab2b2eacc87c0d46e4fa",
        ),
        (
            79,
            "03ed5b9dbeaf948c066f2474eb8e625100f9090d2edd704d957dd9f8d5499f47",
        ),
        (
            80,
            "de1736624791a1adea1dc3f74d6814aa5aedd8bae5e06ebf07d654bf745f5760",
        ),
        (
            81,
            "cc883da10b13a1e70ee00e4107e77ec96716fb401f0c2eb9dec764e65066ee74",
        ),
        (
            82,
            "000a21eca06a2d7f61083e290492818f8c9a2edee9380f248a22dbaa5e1b7bcb",
        ),
        (
            83,
            "b1f9a2d26b864c7c21c272e380bca84284d70c3d1b443d75205f018b9116cf72",
        ),
    ];

    #[test]
    fn probe_content_is_pinned_to_its_cache_version() {
        use sha2::{Digest, Sha256};
        let probe = include_bytes!("../static-web/products/botguard-probe.js");
        let sha = hex::encode(Sha256::digest(probe));
        let &(version, pinned) = PROBE_VERSIONS.last().unwrap();
        let next = version + 1;
        assert_eq!(
            sha, pinned,
            "botguard-probe.js is not the file served as ?v={version}: bump ?v= to {next} in \
             public_check.html, guard_check.html and the pin test, and append ({next}, \"{sha}\") \
             to PROBE_VERSIONS (a ?v= that main has not shipped yet may take the new hash in place)"
        );
        assert!(
            PROBE_VERSIONS.windows(2).all(|w| w[0].0 < w[1].0),
            "one ?v= per probe content"
        );
        let pin = format!("/products/botguard-probe.js?v={version}\"");
        for (page, html) in [
            ("public_check.html", PUBLIC_CHECK_TEMPLATE),
            ("guard_check.html", include_str!("guard_check.html")),
        ] {
            assert!(
                html.contains(&pin),
                "{page} does not load the probe as ?v={version}"
            );
        }
    }

    #[test]
    fn the_diagnostic_path_cannot_shadow_an_own_route() {
        let parsed = |path: &str| public_check_path(path.into());
        assert_eq!(parsed("off"), Ok(None));
        assert_eq!(parsed(""), Ok(Some("/".into())));
        for path in ["/", "/public_check", "/diagnostics/check", "/meter"] {
            assert_eq!(parsed(path), Ok(Some(path.into())));
        }
        for path in [
            "public",
            "//example.org",
            "/me",
            "/docs/check",
            "/abc?",
            "/%2f",
            "/path/",
            "/a.html",
            "/{x}",
        ] {
            assert!(parsed(path).is_err(), "{path}");
        }
        for entry in fs::read_dir("static-web").unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            assert!(
                name.contains('.') || OWN_SEGMENTS.contains(&name.as_str()),
                "{name}"
            );
        }
    }

    #[test]
    fn homepage_flag_country_is_a_plain_iso_code() {
        assert_eq!(page_country(Some("SK")), "SK");
        assert_eq!(page_country(None), "XX");
        assert_eq!(page_country(Some("sk")), "XX");
        assert_eq!(page_country(Some("\"><b")), "XX");
        assert_eq!(page_country(Some("SKX")), "XX");
    }

    #[test]
    fn parse_hdr_ip_handles_ports_brackets_quotes() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(parse_hdr_ip("203.0.113.5"), Some(v4));
        assert_eq!(parse_hdr_ip("203.0.113.5:8080"), Some(v4));
        assert_eq!(parse_hdr_ip(" 203.0.113.5 "), Some(v4));
        assert_eq!(parse_hdr_ip("\"203.0.113.5\""), Some(v4));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(parse_hdr_ip("2001:db8::1"), Some(v6)); // bare v6
        assert_eq!(parse_hdr_ip("[2001:db8::1]:443"), Some(v6));
        assert_eq!(parse_hdr_ip("::1"), Some("::1".parse().unwrap()));
        assert_eq!(parse_hdr_ip("unknown"), None);
        assert_eq!(parse_hdr_ip("10.0.0"), None); // malformed → no false IP
        assert_eq!(parse_hdr_ip(""), None);
    }

    #[test]
    fn forwarded_client_ip_precedence_and_parsing() {
        // X-Forwarded-For: left-most entry is the origin client.
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "10.1.2.3, 203.0.113.9".parse().unwrap());
        assert_eq!(forwarded_client_ip(&h), Some("10.1.2.3".parse().unwrap()));
        // Forwarded (RFC 7239): for="[v6]:port".
        let mut h2 = HeaderMap::new();
        h2.insert(
            "forwarded",
            "for=\"[2001:db8::1]:443\";proto=https".parse().unwrap(),
        );
        assert_eq!(
            forwarded_client_ip(&h2),
            Some("2001:db8::1".parse().unwrap())
        );
        let mut h2_mixed = HeaderMap::new();
        h2_mixed.insert(
            "forwarded",
            "by=203.0.113.1;proto=https, FOR=\"10.2.3.4:1234\""
                .parse()
                .unwrap(),
        );
        assert_eq!(
            forwarded_client_ip(&h2_mixed),
            Some("10.2.3.4".parse().unwrap())
        );
        // CDN client-IP header.
        let mut h3 = HeaderMap::new();
        h3.insert("cf-connecting-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(
            forwarded_client_ip(&h3),
            Some("198.51.100.7".parse().unwrap())
        );
        // Nothing forwarded → None (fail-open).
        assert_eq!(forwarded_client_ip(&HeaderMap::new()), None);
    }

    #[tokio::test]
    async fn asset_is_counted_only_after_body_completion() {
        let honeypot = Arc::new(Honeypot::default());
        let behavior = Arc::new(crate::behavior::BehaviorTracker::default());
        let ip: IpAddr = "203.0.113.80".parse().unwrap();
        let token = honeypot.issue(ip);

        let cancelled = AssetCompletionBody {
            inner: axum::body::Body::from(vec![1u8; 16]),
            honeypot: honeypot.clone(),
            behavior: behavior.clone(),
            token: token.clone(),
            n: 1,
            ip,
            fetch: crate::honeypot::DecoyFetch::Image,
            completed: false,
        };
        drop(cancelled);
        assert_eq!(honeypot.fetched_for_token(&token, ip), 0);

        let complete = AssetCompletionBody {
            inner: axum::body::Body::from(vec![1u8; 16]),
            honeypot: honeypot.clone(),
            behavior,
            token: token.clone(),
            n: 1,
            ip,
            fetch: crate::honeypot::DecoyFetch::Image,
            completed: false,
        };
        let bytes = axum::body::to_bytes(axum::body::Body::new(complete), 64)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(honeypot.fetched_for_token(&token, ip), 1);
    }

    /// hyper stops polling a body once it reports its end, so the frame that
    /// ends it is the delivery; `Ready(None)` after it does not count again.
    #[tokio::test]
    async fn asset_is_recorded_when_the_last_frame_leaves_the_body() {
        use http_body::Body as _;
        let honeypot = Arc::new(Honeypot::default());
        let behavior = Arc::new(crate::behavior::BehaviorTracker::default());
        let ip: IpAddr = "203.0.113.81".parse().unwrap();
        let token = honeypot.issue(ip);
        let mut body = Box::pin(AssetCompletionBody {
            inner: axum::body::Body::from(vec![1u8; 16]),
            honeypot: honeypot.clone(),
            behavior: behavior.clone(),
            token: token.clone(),
            n: 1,
            ip,
            fetch: crate::honeypot::DecoyFetch::Image,
            completed: false,
        });
        let samples = || {
            behavior
                .assess_session(&token, crate::behavior::now_us())
                .samples
        };
        let frame = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
        let data = frame.expect("a frame").unwrap().into_data().unwrap();
        assert_eq!(data.len(), 16);
        assert!(body.is_end_stream());
        assert_eq!(honeypot.fetched_for_token(&token, ip), 1);
        assert_eq!(samples(), 1);

        let end = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
        assert!(end.is_none());
        assert_eq!(honeypot.fetched_for_token(&token, ip), 1);
        assert_eq!(samples(), 1);
    }

    #[test]
    fn os_tokens_inside_other_tokens_name_the_right_family() {
        const NOKIA: &str =
            "Mozilla/5.0 (Mobile; Nokia_8110_4G; rv:48.0) Gecko/48.0 Firefox/48.0 KAIOS/2.5";
        const JIOPHONE: &str = "Mozilla/5.0 (Mobile; LYF/F300B/LYF-F300B-001-01-15-130718-i;Android; rv:48.0) Gecko/48.0 Firefox/48.0 KAIOS/2.5";
        for (ua, os) in [
            (NOKIA, DeviceOs::UnixLike),
            (JIOPHONE, DeviceOs::UnixLike),
            (
                "Microsoft Office/16.0 (Macintosh; Mac OS X 10_15_7)",
                DeviceOs::Apple,
            ),
            (
                "Mozilla/5.0 (X11; CrOS x86_64 16181.47.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
                DeviceOs::UnixLike,
            ),
            // iPadOS asks for the desktop site by default.
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
                DeviceOs::Apple,
            ),
            // Android Chrome's "desktop site".
            (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
                DeviceOs::UnixLike,
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/155.0.7727.47 Mobile/15E148 Safari/604.1",
                DeviceOs::Apple,
            ),
        ] {
            assert!(detect_device_os(Some(ua)) == os, "{ua}");
        }
        assert_eq!(ua_os_name(Some(NOKIA)), Some("Linux/Android"));
        assert_eq!(device_label_from_ua(Some(NOKIA)), "Mozilla on KaiOS");
    }

    #[test]
    fn ua_ch_platform_semantics_detect_only_real_contradictions() {
        assert!(ua_ch_platform_mismatch(
            Some("Mozilla/5.0 (Windows NT 10.0) Chrome/140"),
            Some("\"Linux\"")
        ));
        assert!(!ua_ch_platform_mismatch(
            Some("Mozilla/5.0 (Windows NT 10.0) Chrome/140"),
            Some("\"Windows\"")
        ));
        assert!(!ua_ch_platform_mismatch(
            Some("curl/8.0"),
            Some("\"Linux\"")
        ));
        assert!(!ua_ch_platform_mismatch(None, Some("\"Linux\"")));
        // A BSD Chromium sends "Linux" as its platform hint; its UA names no
        // family, so nothing contradicts it.
        assert!(!ua_ch_platform_mismatch(
            Some(
                "Mozilla/5.0 (X11; FreeBSD amd64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
            ),
            Some("\"Linux\"")
        ));
    }

    #[test]
    fn browser_ua_on_an_unprofiled_os_is_not_a_non_browser() {
        let code = |reason: &str| crate::bot_score::detection_signal(reason).code;
        for ua in [
            "Mozilla/5.0 (X11; FreeBSD amd64; rv:140.0) Gecko/20100101 Firefox/140.0",
            "Mozilla/5.0 (X11; OpenBSD amd64; rv:140.0) Gecko/20100101 Firefox/140.0",
            "Mozilla/5.0 (Fuchsia) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Phone; OpenHarmony 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 ArkWeb/4.1.6.1 Mobile",
        ] {
            assert!(detect_device_os(Some(ua)) == DeviceOs::Unknown, "{ua}");
            for label in ["UNIX_OK", "WINDOWS_OK", "DARWIN_OK", "TCP_VALID"] {
                let (score, reason, fin) = verdict_inputs(label, Some(ua));
                assert_eq!((score, fin), (0, "TCP_VALID"), "{ua} {label}");
                assert_eq!(code(reason), "coverage.os_family_uncertain", "{ua} {label}");
            }
            let (score, reason, fin) = verdict_inputs("UNKNOWN", Some(ua));
            assert_eq!((score, fin), (0, "UNKNOWN"), "{ua}");
            assert_eq!(code(reason), "coverage.os_fingerprint_missing");
            // The crafted-SYN checks run first, whatever the UA.
            assert_eq!(verdict_inputs("BOT_SCANNER", Some(ua)).0, 95);
            assert_eq!(verdict_inputs("SPARSE_SYN", Some(ua)).0, 50);
        }
    }

    #[test]
    fn crawlers_and_tools_stay_non_browser() {
        for ua in [
            None,
            Some(""),
            Some("curl/8.5.0"),
            Some("python-requests/2.32.3"),
            Some("Mozilla/5.0"),
            Some("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
            Some("Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"),
            Some(
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
            ),
        ] {
            assert!(!browser_shaped_ua(ua), "{ua:?}");
            for label in ["UNKNOWN", "UNIX_OK", "TCP_VALID"] {
                let (score, _, fin) = verdict_inputs(label, ua);
                assert_eq!((score, fin), (26, "UA_NONBROWSER"), "{ua:?} {label}");
            }
        }
    }

    #[test]
    fn webkit_stack_note_names_the_hello_and_the_safari_version() {
        const SAFARI_26: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
        const SAFARI_28: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/28.0 Mobile/15E148 Safari/604.1";
        const SAFARI_16_MACOS: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15";
        const CRIOS: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1";
        const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let signals = |reasons: &[&str]| -> Vec<crate::bot_score::DetectionSignal> {
            reasons
                .iter()
                .map(|r| crate::bot_score::detection_signal(r))
                .collect()
        };
        // What `merge` collapses transport mismatches into under a rendered page.
        let intercepted = |parts: &str| {
            format!(
                "Intercepting proxy between the browser and us: the page rendered normally, but the network stack is not the browser's ({parts})"
            )
        };
        let ja4 = Some("t13d2013h2_a09f3c656075_7f0f34a4126d");
        let foreign_hello = "TLS ClientHello is not WebKit's (JA4 t13d3013h2_1d37bd780c83_8537cf56674e): cipher set of another TLS stack";
        let foreign_preface = "HTTP/2 connection preface is not WebKit's (m,a,s,p)";
        let foreign_quic = crate::stack_fp::webkit_quic_mismatch(
            crate::stack_fp::captured::IPHONE_SAFARI_27,
            false,
        )
        .unwrap()
        .1;
        let tls = signals(&[foreign_hello]);
        // A judged Safari that scored nothing about its stack: nothing logged.
        assert_eq!(webkit_stack_note(Some(SAFARI_26), ja4, true, &[]), "");
        assert_eq!(
            webkit_stack_note(
                Some(SAFARI_26),
                ja4,
                true,
                &signals(&["Connection from datacenter/hosting network (AS9009)"])
            ),
            ""
        );
        for flagged in [
            foreign_hello.to_string(),
            foreign_preface.to_string(),
            foreign_quic.clone(),
            intercepted(foreign_hello),
            intercepted(&foreign_quic),
            intercepted(&format!(
                "{}; {foreign_preface}",
                verdict_inputs("LINUX_OK", Some(SAFARI_26)).1
            )),
        ] {
            let flagged = signals(&[&flagged]);
            assert_eq!(
                webkit_stack_note(Some(SAFARI_26), ja4, true, &flagged),
                " ja4=t13d2013h2_a09f3c656075_7f0f34a4126d safari=26.0",
                "{flagged:?}"
            );
        }
        // Interception made of a foreign SYN or an SNI/Host mismatch alone
        // (iCloud Private Relay's egress in front of Safari's own hello) did
        // not flag the stack, even when a quoted name tries to say so.
        for unflagged in [
            verdict_inputs("LINUX_OK", Some(SAFARI_26)).1.to_string(),
            sni_host_issue(Some(Some("cdn.example")), Some("bot.pwn-all.com"))
                .unwrap()
                .1,
            sni_host_issue(Some(Some("TLS ClientHello")), Some("bot.pwn-all.com"))
                .unwrap()
                .1,
        ] {
            let unflagged = signals(&[&intercepted(&unflagged)]);
            assert_eq!(unflagged[0].code, "network.interception");
            assert_eq!(
                webkit_stack_note(Some(SAFARI_26), ja4, true, &unflagged),
                "",
                "{unflagged:?}"
            );
        }
        assert_eq!(
            webkit_stack_note(Some(SAFARI_26), ja4, false, &tls),
            " ja4=- safari=26.0"
        );
        assert_eq!(
            webkit_stack_note(Some(SAFARI_26), None, true, &tls),
            " ja4=- safari=26.0"
        );
        // Safaris not judged yet are logged clean, to learn their hellos.
        assert_eq!(
            webkit_stack_note(Some(SAFARI_28), ja4, true, &[]),
            " ja4=t13d2013h2_a09f3c656075_7f0f34a4126d safari=28.0"
        );
        assert_eq!(
            webkit_stack_note(Some(SAFARI_16_MACOS), ja4, true, &[]),
            " ja4=t13d2013h2_a09f3c656075_7f0f34a4126d safari=16.6"
        );
        // Other iOS browsers only when their stack was flagged.
        assert_eq!(webkit_stack_note(Some(CRIOS), ja4, true, &[]), "");
        assert_eq!(
            webkit_stack_note(Some(CRIOS), ja4, true, &signals(&[foreign_preface])),
            " ja4=t13d2013h2_a09f3c656075_7f0f34a4126d safari=-"
        );
        assert_eq!(webkit_stack_note(Some(CHROME), ja4, true, &tls), "");
        assert_eq!(webkit_stack_note(None, ja4, true, &tls), "");
    }

    #[test]
    fn client_hints_must_match_the_user_agent() {
        const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        const FIREFOX: &str =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
        const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15";
        const WEBVIEW: &str = "Mozilla/5.0 (Linux; Android 15; Pixel 9 Build/AP3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36";
        let hints = |value: &str| {
            let mut h = HeaderMap::new();
            h.insert("sec-ch-ua", value.parse().unwrap());
            h
        };
        let weight = |ua: &str, h: &HeaderMap| client_hints_issue(Some(ua), h).map(|(w, _)| w);
        let real = hints(r#""Chromium";v="155", "Google Chrome";v="155", "Not(A:Brand";v="24""#);
        // Genuine browsers.
        assert_eq!(weight(CHROME, &real), None);
        assert_eq!(weight(FIREFOX, &HeaderMap::new()), None);
        assert_eq!(weight(SAFARI, &HeaderMap::new()), None);
        assert_eq!(weight(WEBVIEW, &HeaderMap::new()), None);
        assert_eq!(weight("curl/8.0", &HeaderMap::new()), None);
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";
        assert_eq!(
            weight(
                edge,
                &hints(r#""Microsoft Edge";v="155", "Chromium";v="155""#)
            ),
            None
        );
        // A CDP User-Agent override drops the hints entirely.
        assert_eq!(weight(CHROME, &HeaderMap::new()), Some(15));
        // Chromium wearing a Firefox or Safari UA still sends them.
        assert_eq!(weight(FIREFOX, &real), Some(20));
        assert_eq!(weight(SAFARI, &real), Some(20));
        // The UA was edited, the hints were not.
        assert_eq!(
            weight(
                CHROME,
                &hints(r#""Chromium";v="149", "Not(A:Brand";v="24""#)
            ),
            Some(20)
        );
        let (w, reason) = client_hints_issue(
            Some(CHROME),
            &hints(r#""HeadlessChrome";v="155", "Chromium";v="155""#),
        )
        .unwrap();
        assert_eq!(w, 25);
        assert_eq!(
            crate::bot_score::detection_signal(&reason).code,
            "consistency.client_hints"
        );
    }

    /// curl_cffi with only its UA switched to Chrome/79, below the
    /// Fetch-Metadata gate: its default `sec-ch-ua` (Chromium 150) costs it
    /// 20, more than the 10 the gate spares it. Without hints Chrome 79 is
    /// not judged (absence counts from Chrome 90).
    #[test]
    fn client_hints_name_an_old_ua_override() {
        const CHROME_79: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36";
        let mut cffi = HeaderMap::new();
        cffi.insert(
            "sec-ch-ua",
            r#""Not;A=Brand";v="8", "Chromium";v="150", "Google Chrome";v="150""#
                .parse()
                .unwrap(),
        );
        assert_eq!(
            client_hints_issue(Some(CHROME_79), &cffi),
            Some((
                20,
                "Client hints report Chromium 150 but the User-Agent says Chrome 79".into()
            ))
        );
        assert_eq!(client_hints_issue(Some(CHROME_79), &HeaderMap::new()), None);
    }

    #[test]
    fn grease_brand_must_fit_current_chromium() {
        use crate::bot_score::GREASE_BRAND_REASON;
        const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let issue = |ua: &str, value: &str| {
            let mut h = HeaderMap::new();
            h.insert("sec-ch-ua", value.parse().unwrap());
            client_hints_issue(Some(ua), &h)
        };
        let grease = Some((15, GREASE_BRAND_REASON.to_owned()));
        // Stealth on Chrome for Testing 155, the other legacy
        // forms, Chromium 103's, and a version or character outside the set.
        for value in [
            r#""Google Chrome";v="155", "Chromium";v="155", ";Not A Brand";v="99""#,
            r#""Chromium";v="155", " Not;A Brand";v="99""#,
            r#""Chromium";v="155", ".Not/A)Brand";v="99""#,
            r#""Chromium";v="155", "Not(A:Brand";v="100""#,
            r#""Chromium";v="155", "Not*A+Brand";v="24""#,
        ] {
            assert_eq!(issue(CHROME, value), grease, "{value}");
        }
        // Stealth on Chromium 158.
        assert_eq!(
            issue(
                &CHROME.replace("Chrome/155", "Chrome/158"),
                r#""Chromium";v="158", " Not A;Brand";v="99", "Google Chrome";v="158""#
            ),
            grease
        );

        // What Chromium writes: Chrome 155 and Chromium 158, the
        // flow fixture's 145, Edge without one, the headless shell under its
        // own UA, a legacy form below the policy era's end, a well-formed
        // brand of another major (only the shape is judged), and an Android
        // app's own list in its WebView.
        let shell = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.8059.84 Safari/537.36";
        let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";
        for (ua, value) in [
            (
                CHROME,
                r#""Chromium";v="155", "Google Chrome";v="155", "Not(A:Brand";v="24""#,
            ),
            (
                &CHROME.replace("Chrome/155", "Chrome/158"),
                r#""Chromium";v="158", "Not.A/Brand";v="24""#,
            ),
            (
                &CHROME.replace("Chrome/155", "Chrome/145"),
                r#""Chromium";v="145", "Not:A-Brand";v="99""#,
            ),
            (edge, r#""Microsoft Edge";v="155", "Chromium";v="155""#),
            (
                shell,
                r#""Chromium";v="155", "HeadlessChrome";v="155", "Not(A:Brand";v="24""#,
            ),
            (
                &CHROME.replace("Chrome/155", "Chrome/120"),
                r#""Chromium";v="120", " Not A;Brand";v="99""#,
            ),
            (CHROME, r#""Chromium";v="155", "Not_A Brand";v="8""#),
            (
                "Mozilla/5.0 (Linux; Android 14; K; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36",
                r#"" Not A;Brand";v="99", "Chromium";v="155", "MyApp";v="3""#,
            ),
        ] {
            assert_eq!(issue(ua, value), None, "{ua}: {value}");
        }

        // Stronger findings win.
        assert_eq!(
            issue(
                CHROME,
                r#""HeadlessChrome";v="155", "Chromium";v="155", ";Not A Brand";v="99""#
            )
            .map(|(w, _)| w),
            Some(25)
        );
        assert_eq!(
            issue(CHROME, r#""Chromium";v="149", ";Not A Brand";v="99""#).map(|(w, _)| w),
            Some(20)
        );
        let signal = crate::bot_score::detection_signal(GREASE_BRAND_REASON);
        assert_eq!(signal.code, "consistency.client_hints");
        assert_eq!(signal.axis, crate::bot_score::Axis::Automation);
    }

    /// Brand lists as the probe sends them: (name, major).
    fn brands(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|&(name, major)| (name.into(), major.into()))
            .collect()
    }

    const WIN: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
    const WIN7: &str = "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
    const MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
    const LNX: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
    const AND_K: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36";
    // Chrome measured, Not(A:Brand its GREASE brand.
    const CHROME_LISTS: &[(&str, &str)] = &[
        ("Google Chrome", "155"),
        ("Chromium", "155"),
        ("Not(A:Brand", "24"),
    ];

    /// One `ua_ch_js_issue` case: the probe's uach, both lists (`full` None:
    /// the same as `brands`) and the request's sec-ch-ua Chromium major.
    fn js_hints(
        ua: &str,
        uach: &str,
        b: &[(&str, &str)],
        full: Option<&[(&str, &str)]>,
        hdr: Option<u32>,
    ) -> Option<(u32, String)> {
        ua_ch_js_issue(ua, uach, &brands(b), &brands(full.unwrap_or(b)), hdr)
    }

    #[test]
    fn javascript_client_hints_of_real_browsers_stay_clean() {
        type List<'a> = &'a [(&'a str, &'a str)];
        let clean = |name: &str, ua: &str, uach: &str, b: List, full: Option<List>, hdr| {
            assert_eq!(js_hints(ua, uach, b, full, hdr), None, "{name}");
        };
        // Chrome 155's platformVersion by OS (from
        // Chromium's source and Microsoft's table), Brave's macOS clamp, and
        // Android under the frozen "Android 10; K".
        let cros = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        for (name, ua, uach) in [
            ("Linux", LNX, "x86:64::"),
            ("Windows 11", WIN, "x86:64:19.0.0:"),
            ("Windows 10", WIN, "x86:64:10.0.0:"),
            ("Windows 10 1607", WIN, "x86:64:3.0.0:"),
            ("Windows 7, reduced UA", WIN, "x86:64:0.1.0:"),
            ("Windows 7", WIN7, "x86:64:0.1.0:"),
            ("macOS 15", MAC, "arm:64:15.6.1:"),
            ("macOS 26", MAC, "arm:64:26.0.0:"),
            ("ChromeOS", cros, "x86:64:16181.61.0:"),
            ("old Linux kernel", LNX, "x86:64:6.5.0:"),
            ("Brave, its brand hidden", MAC, "arm:64:13.5.0:"),
            ("Android phone", AND_K, "::14.0.0:Pixel 8"),
            ("Android desktop site", LNX, "arm:64::"),
        ] {
            clean(name, ua, uach, CHROME_LISTS, None, Some(155));
        }
        let brave = [("Brave", "155"), ("Chromium", "155"), ("Not_A Brand", "24")];
        clean("Brave", MAC, "arm:64:13.5.0:", &brave, None, Some(155));
        let shell = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.8059.84 Safari/537.36";
        let headless = [
            ("HeadlessChrome", "155"),
            ("Chromium", "155"),
            ("Not(A:Brand", "24"),
        ];
        clean(
            "headless shell",
            shell,
            "x86:64::",
            &headless,
            None,
            Some(155),
        );
        // Its --user-agent leaves fullVersionList's versions empty.
        let blank = [
            ("HeadlessChrome", ""),
            ("Chromium", ""),
            ("Not(A:Brand", "24"),
        ];
        clean(
            "--user-agent",
            WIN,
            "x86:64::",
            &headless,
            Some(&blank),
            Some(155),
        );
        // Vanadium (GrapheneOS) writes the frozen values into the hints too.
        let vanadium = AND_K.replace("Chrome/155", "Chrome/156");
        let v156 = [
            ("Google Chrome", "156"),
            ("Chromium", "156"),
            ("Not(A:Brand", "24"),
        ];
        clean("Vanadium", &vanadium, "::10.0.0:K", &v156, None, Some(156));
        // Cromite answers no high-entropy hints.
        clean("Cromite", AND_K, ":::", CHROME_LISTS, Some(&[]), Some(155));
        // A WebView app may set its own metadata.
        let webview = "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36";
        clean(
            "WebView",
            webview,
            "::14:Pixel 8",
            CHROME_LISTS,
            None,
            Some(155),
        );
        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0";
        clean("Firefox", firefox, "", &[], None, None);
        // Chromium 90-92 wrote the OS's own form, 93-94 Windows 7 as 6.1.0;
        // fullVersionList came with 98.
        let c92 = [
            (" Not;A Brand", "99"),
            ("Chromium", "92"),
            ("Google Chrome", "92"),
        ];
        let chrome_92 = |ua: &str| ua.replace("Chrome/155.0.0.0", "Chrome/92.0.4515.159");
        clean(
            "92 Windows",
            &chrome_92(WIN),
            "x86:64:10.0:",
            &c92,
            Some(&[]),
            Some(92),
        );
        clean(
            "92 macOS",
            &chrome_92(MAC),
            "x86:64:10_15_7:",
            &c92,
            Some(&[]),
            Some(92),
        );
        let android_11 = chrome_92(AND_K).replace("Android 10; K", "Android 11; SM-G991B");
        clean(
            "92 Android",
            &android_11,
            "::11:SM-G991B",
            &c92,
            Some(&[]),
            Some(92),
        );
        let c94 = [
            ("Chromium", "94"),
            ("Google Chrome", "94"),
            (";Not A Brand", "99"),
        ];
        let win7_94 = WIN7.replace("Chrome/155", "Chrome/94");
        clean(
            "94 Windows 7",
            &win7_94,
            "x86:64:6.1.0:",
            &c94,
            Some(&[]),
            Some(94),
        );
        // Forks that add their own brand to both lists.
        let ddg = [
            ("DuckDuckGo", "156"),
            ("Chromium", "156"),
            ("Not(A:Brand", "24"),
        ];
        let win_156 = WIN.replace("Chrome/155", "Chrome/156");
        clean(
            "DuckDuckGo",
            &win_156,
            "x86:64:19.0.0:",
            &ddg,
            None,
            Some(156),
        );
        for (name, major, list) in [
            (
                "Yandex",
                150,
                &[
                    ("Not;A=Brand", "8"),
                    ("Chromium", "150"),
                    ("YaBrowser", "26"),
                    ("Yowser", "2"),
                ][..],
            ),
            (
                "Opera",
                154,
                &[("Chromium", "154"), ("Opera", "138"), ("Not A(Brand", "99")],
            ),
            (
                "Opera GX",
                153,
                &[
                    ("Opera GX", "137"),
                    ("Not_A Brand", "8"),
                    ("Chromium", "153"),
                ],
            ),
            (
                "Vivaldi",
                152,
                &[
                    ("Chromium", "152"),
                    ("Not?A_Brand", "24"),
                    ("Google Chrome", "152"),
                ],
            ),
        ] {
            let ua = LNX.replace("Chrome/155", &format!("Chrome/{major}"));
            clean(name, &ua, "x86:64::", list, None, Some(major));
        }
    }

    #[test]
    fn javascript_client_hints_set_by_an_override_fire() {
        let stealth = [
            ("Google Chrome", "155"),
            ("Chromium", "155"),
            (";Not A Brand", "99"),
        ];
        let engine = [("Chromium", "155"), ("Not(A:Brand", "24")];
        let shell = [
            ("HeadlessChrome", "155"),
            ("Chromium", "155"),
            ("Not(A:Brand", "24"),
        ];
        let pixel_8 = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36";
        let pixel_7 = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36";
        let android_13 = "Mozilla/5.0 (Linux; Android 13; SM-S911B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36";
        let devtools = [
            ("Not A;Brand", "99"),
            ("Chromium", "155"),
            ("Google Chrome", "155"),
        ];
        let fires = |ua: &str, uach: &str, b: &[(&str, &str)], full: &[(&str, &str)], hdr: u32| {
            let (points, reason) = js_hints(ua, uach, b, Some(full), Some(hdr)).expect(uach);
            (points, ua_ch_js_kind(&reason).unwrap(), reason)
        };
        // puppeteer-extra-plugin-stealth 2.11.2: both tells, the
        // stronger one reported.
        let (points, kind, reason) = fires(WIN, "x86:64:10.0:", &stealth, &engine, 155);
        assert_eq!((points, kind), (20, "format"));
        assert!(
            reason.starts_with("Client hints (JavaScript) report platformVersion 10.0: "),
            "{reason}"
        );
        assert_eq!(
            fires(MAC, "x86:64:10_15_7:", &stealth, &engine, 155).1,
            "format"
        );
        // Playwright's presets: Windows, Mac, Pixel 7.
        assert_eq!(fires(WIN, "x86:64:10.0:", &engine, &engine, 155).0, 20);
        assert_eq!(fires(MAC, "x86:64:10_15_7:", &engine, &engine, 155).0, 20);
        assert_eq!(fires(pixel_7, "arm:64:14:", &engine, &engine, 155).0, 20);
        // puppeteer setUserAgent with metadata: brands set, fullVersionList the engine's.
        let (points, kind, reason) = fires(WIN, "x86:64:19.0.0:", CHROME_LISTS, &engine, 155);
        assert_eq!((points, kind), (15, "brands"));
        assert_eq!(
            reason,
            "Client hints (JavaScript): brands [Google?Chrome 155, Chromium 155, Not?A:Brand 24] differ from fullVersionList [Chromium 155, Not?A:Brand 24]"
        );
        // The headless shell under the same metadata keeps its own full list.
        assert_eq!(
            fires(WIN, "x86:64:19.0.0:", CHROME_LISTS, &shell, 155).1,
            "brands"
        );
        // A Windows 7 UA (a UA switcher) on Windows 11.
        let (points, kind, reason) = fires(WIN7, "x86:64:19.0.0:", CHROME_LISTS, CHROME_LISTS, 155);
        assert_eq!((points, kind), (15, "os"));
        assert_eq!(
            reason,
            "Client hints (JavaScript) report Windows 10 or later (platformVersion 19.0.0) under a Windows NT 6.1 User-Agent"
        );
        // An unreduced Android UA naming another release.
        let (_, kind, reason) = fires(
            android_13,
            "::14.0.0:SM-S911B",
            CHROME_LISTS,
            CHROME_LISTS,
            155,
        );
        assert_eq!(kind, "os");
        assert_eq!(
            reason,
            "Client hints (JavaScript) report Android 14 under an Android 13 User-Agent"
        );
        // DevTools "Chrome — Windows": format and brands, the format reported.
        assert_eq!(
            fires(WIN, "x86:64:10.0:", &devtools, &engine, 155).1,
            "format"
        );
        // DevTools "Pixel 8".
        assert_eq!(
            fires(pixel_8, "::14:Pixel 8", &engine, &engine, 155).1,
            "format"
        );
        // The page's brands from another release than the request's.
        let older = [("Chromium", "154"), ("Not(A:Brand", "24")];
        let (points, kind, reason) = fires(WIN, "x86:64:19.0.0:", &older, &older, 155);
        assert_eq!((points, kind), (15, "channel"));
        assert_eq!(
            reason,
            "Client hints (JavaScript) report Chromium 154, the request's sec-ch-ua Chromium 155"
        );
    }

    #[test]
    fn javascript_client_hints_quote_client_text_safely() {
        // Long lists and names are capped; quoted values keep no spaces.
        let many: Vec<(String, String)> = (0..20)
            .map(|i| (format!("{} {i}", "x".repeat(60)), "1".into()))
            .collect();
        let (_, reason) = ua_ch_js_issue(
            WIN,
            "x86:64:19.0.0:",
            &many,
            &brands(CHROME_LISTS),
            Some(155),
        )
        .unwrap();
        assert_eq!(reason.matches(", ").count(), 4 + 2, "{reason}");
        assert!(
            reason.contains(&format!("{} 1, …]", "x".repeat(24))),
            "{reason}"
        );
        // Client-chosen words other branches key on stay this code.
        for (uach, brand) in [
            ("x86:64:decoy:", "Chromium"),
            ("x86:64:19.0.0:", "decoy"),
            ("x86:64:19.0.0:", "isTrusted"),
            ("x86:64:intercepting proxy:", "Chromium"),
        ] {
            let (_, reason) = ua_ch_js_issue(
                WIN,
                uach,
                &brands(&[(brand, "155"), ("Chromium", "155")]),
                &brands(&[("Chromium", "155")]),
                Some(155),
            )
            .unwrap();
            assert_eq!(
                crate::bot_score::detection_signal(&reason).code,
                "consistency.client_hints_js",
                "{reason}"
            );
        }
        // The header rule keeps its own code.
        for header in [
            "Client hints report Chromium 154 but the User-Agent says Chrome 155",
            "Chrome User-Agent without client hints (sec-ch-ua): the User-Agent was replaced by automation or an extension",
        ] {
            assert_eq!(
                crate::bot_score::detection_signal(header).code,
                "consistency.client_hints"
            );
            assert_eq!(ua_ch_js_kind(header), None);
        }
    }

    #[test]
    fn google_chrome_brand_is_the_exact_sec_ch_ua_brand() {
        let brand = |value: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(value) = value {
                h.insert("sec-ch-ua", value.parse().unwrap());
            }
            names_google_chrome(&h)
        };
        // Stealth on Chrome for Testing 155 and on Chromium 158.
        assert!(brand(Some(
            r#""Google Chrome";v="155", "Chromium";v="155", ";Not A Brand";v="99""#
        )));
        assert!(brand(Some(
            r#""Chromium";v="158", " Not A;Brand";v="99", "Google Chrome";v="158""#
        )));
        // Vanilla Chrome for Testing 155.
        assert!(!brand(Some(r#""Chromium";v="155", "Not(A:Brand";v="24""#)));
        assert!(!brand(Some(
            r#""Google Chrome for Testing";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#
        )));
        assert!(!brand(None));
    }

    #[test]
    fn accept_language_primary_subtag() {
        let lang = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT_LANGUAGE, v.parse().unwrap());
            accept_language_primary(&h)
        };
        assert_eq!(lang("de-DE,de;q=0.9,en-US;q=0.8").as_deref(), Some("de"));
        assert_eq!(lang("en-US,en;q=0").as_deref(), Some("en"));
        assert_eq!(lang("pt_BR").as_deref(), Some("pt"));
        assert_eq!(lang("*"), None);
        assert_eq!(accept_language_primary(&HeaderMap::new()), None);
    }

    #[test]
    fn accept_language_absent_means_nothing_to_compare() {
        let absent = |v: &[u8]| {
            let mut h = HeaderMap::new();
            h.insert(
                header::ACCEPT_LANGUAGE,
                header::HeaderValue::from_bytes(v).unwrap(),
            );
            accept_language_absent(&h)
        };
        assert!(accept_language_absent(&HeaderMap::new()));
        assert!(absent(b"*"));
        assert!(absent(b" * "));
        assert!(absent(b""));
        assert!(!absent(b"en-US"));
        // Not readable as ASCII: present.
        assert!(!absent("fr-\u{e9}".as_bytes()));
    }

    /// The captured `POST /me` requests (tests/fixtures/README.md) under the
    /// probe's `en-US`: only the headless shell wearing a Chrome UA and
    /// python-requests lack the header under a UA the rule judges; the
    /// shell's own HeadlessChrome UA and Firefox with an emptied list are
    /// left out.
    #[test]
    fn captured_posts_without_accept_language() {
        let path = format!(
            "{}/tests/fixtures/fetch_metadata_requests.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let fixture: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let mut absent = Vec::new();
        let mut missing = Vec::new();
        for r in ["browsers", "clients"]
            .iter()
            .flat_map(|k| fixture[k].as_array().unwrap())
            .filter(|r| r["method"] == "POST" && r["path"] == "/me")
        {
            let mut headers = HeaderMap::new();
            for pair in r["headers"].as_array().unwrap() {
                headers.append(
                    header::HeaderName::from_bytes(pair[0].as_str().unwrap().as_bytes()).unwrap(),
                    pair[1].as_str().unwrap().parse().unwrap(),
                );
            }
            let who = r["browser"].as_str().or(r["client"].as_str()).unwrap();
            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            if accept_language_absent(&headers) {
                absent.push(who);
            }
            if crate::bot_score::accept_language_finding(
                accept_language_primary(&headers).as_deref(),
                accept_language_absent(&headers),
                ua,
                Some("en-US"),
            )
            .is_some_and(|(_, r)| {
                crate::bot_score::detection_signal(&r).code == "consistency.accept_language_missing"
            }) {
                missing.push(who);
            }
        }
        assert_eq!(
            absent,
            [
                "Chrome 155 headless shell",
                "Chrome 155 headless shell, puppeteer setUserAgent with metadata",
                "Chrome 155 headless shell, UA override without acceptLanguage",
                "Firefox 153 (headless), empty intl.accept_languages",
                "Firefox 153 (headless), resistFingerprinting, empty intl.accept_languages",
                "python-requests, Chrome UA",
            ]
        );
        assert_eq!(
            missing,
            [
                "Chrome 155 headless shell, puppeteer setUserAgent with metadata",
                "Chrome 155 headless shell, UA override without acceptLanguage",
                "python-requests, Chrome UA",
            ]
        );
    }

    /// The captured `POST /me` requests: only puppeteer-extra-plugin-stealth
    /// writes a GREASE brand Chromium cannot. Chrome, Edge and Brave, and
    /// curl_cffi's Chrome 131, 136 and 150 profiles, send well-formed ones;
    /// its Edge 101 sends the legacy form below the gate.
    #[test]
    fn captured_posts_with_a_misshapen_grease_brand() {
        let path = format!(
            "{}/tests/fixtures/fetch_metadata_requests.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let fixture: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let mut grease = Vec::new();
        for r in ["browsers", "clients"]
            .iter()
            .flat_map(|k| fixture[k].as_array().unwrap())
            .filter(|r| r["method"] == "POST" && r["path"] == "/me")
        {
            let mut headers = HeaderMap::new();
            for pair in r["headers"].as_array().unwrap() {
                headers.append(
                    header::HeaderName::from_bytes(pair[0].as_str().unwrap().as_bytes()).unwrap(),
                    pair[1].as_str().unwrap().parse().unwrap(),
                );
            }
            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            if client_hints_issue(ua, &headers)
                .is_some_and(|(_, r)| r == crate::bot_score::GREASE_BRAND_REASON)
            {
                grease.push(r["browser"].as_str().or(r["client"].as_str()).unwrap());
            }
        }
        assert_eq!(
            grease,
            [
                "Chrome 155 full + puppeteer-extra-plugin-stealth",
                "Chrome 155 full + puppeteer-extra-plugin-stealth (2nd run)",
                "Chrome 155 headless shell + puppeteer-extra-plugin-stealth",
            ]
        );
    }

    #[test]
    fn fetch_metadata_requires_the_valid_same_origin_tuple() {
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(!valid_fetch_metadata(&headers));
        headers.insert("sec-fetch-mode", "cors".parse().unwrap());
        headers.insert("sec-fetch-dest", "empty".parse().unwrap());
        assert!(valid_fetch_metadata(&headers));
        headers.insert("sec-fetch-mode", "navigate".parse().unwrap());
        assert!(!valid_fetch_metadata(&headers));
    }

    #[test]
    fn fetch_metadata_conflict_follows_the_request_kind() {
        use crate::bot_score::{
            FETCH_METADATA_NAVIGATION_POST_REASON, FETCH_METADATA_NAVIGATION_REASON,
            FETCH_METADATA_OTHER_REASON, FETCH_USER_OFF_NAVIGATION_REASON,
            POST_WITHOUT_ORIGIN_REASON,
        };
        let mut tuple = HeaderMap::new();
        tuple.insert("sec-fetch-site", "same-origin".parse().unwrap());
        tuple.insert("sec-fetch-mode", "cors".parse().unwrap());
        tuple.insert("sec-fetch-dest", "empty".parse().unwrap());
        // GET carries no Origin; a POST always does.
        assert_eq!(fetch_metadata_flags(&tuple, false), (false, None));
        assert_eq!(
            fetch_metadata_flags(&tuple, true),
            (false, Some(POST_WITHOUT_ORIGIN_REASON))
        );
        let mut post = tuple.clone();
        post.insert(header::ORIGIN, "null".parse().unwrap());
        assert_eq!(fetch_metadata_flags(&post, true), (false, None));
        post.insert("sec-fetch-user", "?1".parse().unwrap());
        assert_eq!(
            fetch_metadata_flags(&post, true),
            (false, Some(FETCH_USER_OFF_NAVIGATION_REASON))
        );
        let mut get = tuple.clone();
        get.insert("sec-fetch-user", "?0".parse().unwrap());
        assert_eq!(
            fetch_metadata_flags(&get, false),
            (false, Some(FETCH_USER_OFF_NAVIGATION_REASON))
        );
        // No Sec-Fetch-* at all: the only shape the missing reason names.
        assert_eq!(fetch_metadata_flags(&HeaderMap::new(), false), (true, None));
        assert_eq!(fetch_metadata_flags(&HeaderMap::new(), true), (true, None));
        // A navigation's tuple (curl_cffi's default headers, or a person who
        // opened /me): named, and on a POST no navigation sends it.
        let mut navigation = HeaderMap::new();
        navigation.insert("sec-fetch-site", "none".parse().unwrap());
        navigation.insert("sec-fetch-mode", "navigate".parse().unwrap());
        navigation.insert("sec-fetch-dest", "document".parse().unwrap());
        navigation.insert("sec-fetch-user", "?1".parse().unwrap());
        assert_eq!(
            fetch_metadata_flags(&navigation, false),
            (true, Some(FETCH_METADATA_NAVIGATION_REASON))
        );
        assert_eq!(
            fetch_metadata_flags(&navigation, true),
            (true, Some(FETCH_METADATA_NAVIGATION_POST_REASON))
        );
        // A link's (same-origin) navigation, and a padded `navigate` beside
        // the fetch tuple's Site and Dest: still a navigation.
        navigation.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert_eq!(
            fetch_metadata_flags(&navigation, false),
            (true, Some(FETCH_METADATA_NAVIGATION_REASON))
        );
        get.insert("sec-fetch-mode", " navigate ".parse().unwrap());
        assert_eq!(
            fetch_metadata_flags(&get, false),
            (true, Some(FETCH_METADATA_NAVIGATION_REASON))
        );
        // Every other shape: Node's lone cors mode, Chromium 76-79's tuple
        // without Dest, another site, sendBeacon's no-cors, an iframe's
        // nested-navigate, a lone Sec-Fetch-User.
        let other = |pairs: &[(&'static str, &str)]| {
            let mut h = HeaderMap::new();
            for (name, value) in pairs {
                h.insert(*name, value.parse().unwrap());
            }
            h
        };
        for (n, headers) in [
            other(&[("sec-fetch-mode", "cors")]),
            other(&[
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-mode", "cors"),
            ]),
            other(&[
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "empty"),
            ]),
            other(&[
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-mode", "no-cors"),
                ("sec-fetch-dest", "empty"),
            ]),
            other(&[
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-mode", "nested-navigate"),
                ("sec-fetch-dest", "iframe"),
            ]),
            other(&[("sec-fetch-user", "?1")]),
        ]
        .iter()
        .enumerate()
        {
            for unsafe_method in [false, true] {
                assert_eq!(
                    fetch_metadata_flags(headers, unsafe_method),
                    (true, Some(FETCH_METADATA_OTHER_REASON)),
                    "{n} {unsafe_method}"
                );
            }
        }

        // Firefox with network.http.sendOriginHeader=0 POSTs the tuple
        // without Origin; Sec-Fetch-User still convicts a Firefox-shaped client.
        let mut firefox = tuple.clone();
        firefox.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0"
                .parse()
                .unwrap(),
        );
        assert_eq!(fetch_metadata_flags(&firefox, true), (false, None));
        firefox.insert("sec-fetch-user", "?1".parse().unwrap());
        assert_eq!(
            fetch_metadata_flags(&firefox, true),
            (false, Some(FETCH_USER_OFF_NAVIGATION_REASON))
        );
        let mut chrome = tuple.clone();
        chrome.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            fetch_metadata_flags(&chrome, true),
            (false, Some(POST_WITHOUT_ORIGIN_REASON))
        );
    }

    /// Captured requests (tests/fixtures/README.md): no browser request breaks
    /// either rule, each client that set the tuple by hand breaks one, and
    /// every request without the tuple is named by its shape.
    #[test]
    fn captured_requests_follow_the_fetch_metadata_rules() {
        use crate::bot_score::{
            FETCH_METADATA_NAVIGATION_POST_REASON, FETCH_METADATA_NAVIGATION_REASON,
            FETCH_METADATA_OTHER_REASON, FETCH_USER_OFF_NAVIGATION_REASON,
            POST_WITHOUT_ORIGIN_REASON,
        };
        let path = format!(
            "{}/tests/fixtures/fetch_metadata_requests.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let fixture: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let request = |r: &serde_json::Value| {
            let mut headers = HeaderMap::new();
            for pair in r["headers"].as_array().unwrap() {
                headers.append(
                    header::HeaderName::from_bytes(pair[0].as_str().unwrap().as_bytes()).unwrap(),
                    pair[1].as_str().unwrap().parse().unwrap(),
                );
            }
            let method = r["method"].as_str().unwrap();
            let who = r["browser"].as_str().or(r["client"].as_str()).unwrap();
            let label = format!("{who}: {method} {}", r["path"]);
            (headers, !matches!(method, "GET" | "HEAD"), label)
        };
        let browsers = fixture["browsers"].as_array().unwrap();
        let mut browser_posts = 0;
        let mut kinds = std::collections::BTreeMap::<(&str, &str), usize>::new();
        for r in browsers {
            let (headers, unsafe_method, label) = request(r);
            let flags = fetch_metadata_flags(&headers, unsafe_method);
            assert!(
                !matches!(
                    flags.1,
                    Some(FETCH_USER_OFF_NAVIGATION_REASON | POST_WITHOUT_ORIGIN_REASON)
                ),
                "{label}"
            );
            // The rules hold for every request, whatever its mode.
            let mode = headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok());
            assert!(
                !headers.contains_key("sec-fetch-user") || mode == Some("navigate"),
                "{label}"
            );
            assert!(
                !unsafe_method || headers.contains_key(header::ORIGIN),
                "{label}"
            );
            let method = r["method"].as_str().unwrap();
            let path = r["path"].as_str().unwrap();
            let expected = match (method, path) {
                ("GET", "/me" | "/plainget") | ("POST", "/me" | "/report") => (false, None),
                ("GET", "/") => (true, Some(FETCH_METADATA_NAVIGATION_REASON)),
                ("POST", "/beacon") => (true, Some(FETCH_METADATA_OTHER_REASON)),
                ("GET", "/ws") => (true, None),
                _ => panic!("{label}"),
            };
            assert_eq!(flags, expected, "{label}");
            *kinds.entry((method, path)).or_default() += 1;
            if r["method"] == "POST" && r["path"] == "/me" {
                browser_posts += 1;
            }
        }
        assert_eq!(browser_posts, 21);
        assert_eq!(
            kinds.into_iter().collect::<Vec<_>>(),
            [
                (("GET", "/"), 21),
                (("GET", "/me"), 21),
                (("GET", "/plainget"), 21),
                (("GET", "/ws"), 17),
                (("POST", "/beacon"), 21),
                (("POST", "/me"), 21),
                (("POST", "/report"), 21),
            ]
        );
        let clients = fixture["clients"].as_array().unwrap();
        for r in clients {
            let (headers, unsafe_method, label) = request(r);
            let expected = match r["conflict"].as_str().unwrap() {
                "sec-fetch-user" => FETCH_USER_OFF_NAVIGATION_REASON,
                _ => POST_WITHOUT_ORIGIN_REASON,
            };
            assert!(unsafe_method, "{label}");
            assert_eq!(
                fetch_metadata_flags(&headers, unsafe_method),
                (false, Some(expected)),
                "{label}"
            );
        }
        assert_eq!(clients.len(), 7);
        // Firefox with its Origin pref off: the tuple, no Origin on its POSTs,
        // and no finding.
        let origin_off = fixture["origin_off"].as_array().unwrap();
        for r in origin_off {
            let (headers, unsafe_method, label) = request(r);
            assert!(!headers.contains_key(header::ORIGIN), "{label}");
            assert_eq!(
                fetch_metadata_flags(&headers, unsafe_method),
                (false, None),
                "{label}"
            );
        }
        assert_eq!(
            origin_off.iter().filter(|r| r["method"] == "POST").count(),
            3
        );
        // Other clients under a Chrome UA, each named by the shape it sent.
        let shapes = fixture["shapes"].as_array().unwrap();
        for r in shapes {
            let (headers, unsafe_method, label) = request(r);
            let expected = match (r["shape"].as_str().unwrap(), unsafe_method) {
                ("navigation", false) => Some(FETCH_METADATA_NAVIGATION_REASON),
                ("navigation", true) => Some(FETCH_METADATA_NAVIGATION_POST_REASON),
                ("absent", _) => None,
                ("other", _) => Some(FETCH_METADATA_OTHER_REASON),
                (shape, _) => panic!("{label}: {shape}"),
            };
            assert_eq!(
                fetch_metadata_flags(&headers, unsafe_method),
                (true, expected),
                "{label}"
            );
        }
        assert_eq!(shapes.len(), 8);
        // curl_cffi's GET / is Chrome's own navigation in every name and in
        // the tuple: only Accept-Language's place and Accept's jxl differ.
        let navigation = |rows: &[serde_json::Value], who: &str, key: &str| {
            let r = rows
                .iter()
                .find(|r| r[key] == who && r["method"] == "GET" && r["path"] == "/")
                .unwrap();
            let (headers, _, _) = request(r);
            let names: std::collections::BTreeSet<String> =
                headers.keys().map(|n| n.as_str().to_owned()).collect();
            let tuple: Vec<_> = ["site", "mode", "dest", "user"]
                .iter()
                .map(|h| headers[format!("sec-fetch-{h}").as_str()].clone())
                .collect();
            (names, tuple)
        };
        let chrome = navigation(browsers, "Chrome 155 full (headless)", "browser");
        assert_eq!(chrome.0.len(), 13);
        assert_eq!(
            navigation(
                shapes,
                "curl_cffi 0.16.3 chrome150 (impersonate=\"chrome\")",
                "client"
            ),
            chrome
        );
        assert_eq!(chrome.1, ["none", "navigate", "document", "?1"]);
    }

    #[test]
    fn honeypot_tokens_are_ip_bound_and_deduplicate_tiles() {
        let hp = Honeypot::default();
        let owner: IpAddr = "203.0.113.10".parse().unwrap();
        let other: IpAddr = "203.0.113.11".parse().unwrap();
        let token = hp.issue(owner);
        hp.record_fetch(&token, 1, other, false, crate::honeypot::DecoyFetch::Image);
        assert_eq!(hp.fetched_for_token(&token, owner), 0);
        hp.record_fetch(&token, 1, owner, true, crate::honeypot::DecoyFetch::Image);
        hp.record_fetch(&token, 1, owner, true, crate::honeypot::DecoyFetch::Image);
        assert_eq!(hp.fetched_for_token(&token, owner), 1);
        assert!(hp.h3_for_token(&token, owner));
        assert_eq!(hp.fetched_for_token(&token, other), 0);
    }

    #[tokio::test]
    async fn api_catalog_uses_linkset_media_type() {
        let response = api_catalog().await;
        let response_headers = response.headers();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response_headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .starts_with("application/linkset+json")
        );
        assert!(
            response_headers
                .get_all("link")
                .iter()
                .any(|v| v.to_str().unwrap_or("").contains("rel=\"api-catalog\""))
        );
    }
}
