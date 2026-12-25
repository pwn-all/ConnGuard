//! v21 consent-aware anti-abuse risk model.
//!
//! This produces a *risk confidence score*, not a permanent identity claim. It
//! deliberately AVOIDS covert tracking. The following invasive techniques are
//! intentionally **NOT implemented** anywhere in this codebase — they are listed
//! as disabled research signals and there is no collection logic for them:
//!
//!   * DrawnApart-style GPU execution-timing fingerprinting
//!   * SensorID accelerometer/gyro calibration extraction
//!   * HSTS supercookies
//!   * favicon-cache supercookies
//!   * ETag supercookies
//!   * TCP clock-skew physical-device tracking
//!   * TLS session-ticket linkage as an identifier
//!
//! There is no durable continuity mechanism: no accounts, no passkeys, nothing
//! that outlives the short in-memory windows.
//!
//! All displayed hashes are **HMAC-SHA256** keyed with a rotating server secret +
//! salt version, truncated for display. Raw high-entropy component values are not
//! exposed in the UI (only buckets / short hashes); raw values are available only
//! through the admin-gated `/api/fp/debug` endpoint.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const SCHEMA_VERSION: u32 = 21;

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}

// ===========================================================================
// Config / kill switch
// ===========================================================================

#[derive(Clone)]
pub struct Config {
    /// HMAC key. Stable across restarts (loaded/persisted by the server).
    pub secret: Vec<u8>,
    /// Rotating salt version (e.g. a date). Bump to rotate all hashes.
    pub salt_version: String,
    /// Master kill switch — when off, no non-essential telemetry is processed.
    pub telemetry_enabled: bool,
    /// When false, the page must not run JS fingerprint collection.
    pub js_collection_enabled: bool,
    /// Raw-observation retention (seconds) for temporal linkage.
    pub raw_retention_secs: u64,
}

impl Config {
    pub fn from_env(secret: Vec<u8>) -> Self {
        let off = |k: &str| {
            std::env::var(k)
                .map(|v| v == "1" || v == "true")
                .unwrap_or(false)
        };
        Config {
            secret,
            salt_version: std::env::var("FP_SALT_VERSION").unwrap_or_else(|_| "2026-06-12".into()),
            telemetry_enabled: !off("FP_TELEMETRY_DISABLED"),
            js_collection_enabled: !off("FP_DISABLE_JS"),
            raw_retention_secs: std::env::var("FP_RAW_RETENTION_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(900), // 15 min default
        }
    }

    /// HMAC-SHA256( salt_version | label | canon ), hex, truncated to 12 chars.
    /// Never reveals the raw component values.
    pub fn hmac_short(&self, label: &str, canon: &str) -> String {
        type H = Hmac<Sha256>;
        let mut mac = H::new_from_slice(&self.secret).expect("hmac accepts any key length");
        mac.update(self.salt_version.as_bytes());
        mac.update(b"|");
        mac.update(label.as_bytes());
        mac.update(b"|");
        mac.update(canon.as_bytes());
        let out = mac.finalize().into_bytes();
        hex::encode(&out[..6]) // 12 hex chars
    }
}

// ===========================================================================
// Inputs
// ===========================================================================

/// Server-derived, request-observed values (built from the connection + headers).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ServerObserved {
    pub ip: String,
    pub ip_prefix: String,
    pub asn: Option<String>,
    pub geo_bucket: Option<String>,
    #[serde(skip)]
    pub geo_rtt_region: Option<String>,
    pub rtt_ms: Option<f64>,
    /// Per-IP fallback handshake RTT (possibly a NAT neighbour's), used ONLY as the
    /// UNTRUSTED app-RTT baseline over HTTP/3 — never for any identity/temporal hash.
    /// `rtt_ms` stays exact-only; this is the QUIC-path baseline (no TCP of its own).
    #[serde(skip)]
    pub rtt_ms_fallback: Option<f64>,
    pub mss: Option<u16>,
    pub mtu: Option<u16>,
    pub p0f_sig: Option<String>,
    /// The sniffer's label of the same SYN (`p0f_fp::Label`, e.g.
    /// `DARWIN_VPN`), read under the UA as `/me` reads it
    /// (`web_service::verdict_inputs`) for the MSS-only tunnel finding;
    /// `None` without that SYN. Scored only, never hashed.
    #[serde(skip)]
    pub p0f_label: Option<&'static str>,
    /// The same SYN's hop count (`ttl_c - raw_ttl`) from a public peer, as
    /// `/me`'s `ServerSignals::hops`. Scored only, never hashed.
    #[serde(skip)]
    pub hops: Option<u8>,
    /// DF, IP-ID-is-zero and ECN of this connection's own fresh exact SYN or,
    /// without one (always over h3), of the page load's three `/ws` SYNs when
    /// all three carry the same bits within the sniffer TTL. Shown in
    /// `network_fp.components`, in no hash, never scored: middleboxes rewrite
    /// these bits and ECN setup flips between connections.
    pub syn_ip: Option<crate::p0f_fp::IpLayer>,
    /// The same SYN (or all three `/ws` SYNs) arrived in IP fragments
    /// (`p0f_fp::FRAGMENTED_SYN`). Scored, never hashed.
    #[serde(skip)]
    pub syn_fragmented: bool,
    /// Extra IP headers on that SYN (`p0f_fp::ip_layer_anomaly`), as `/me`'s
    /// `ServerSignals::syn_ip_anomaly`. Scored, never hashed.
    #[serde(skip)]
    pub syn_ip_anomaly: Option<&'static str>,
    /// TCP TSval (timestamp clock at SYN), if the SYN carried a timestamp option.
    /// Foundation for cross-connection clock-skew device linkage.
    pub tcp_ts: Option<u32>,
    /// Within-connection TCP timestamp clock frequency (Hz), if reliably
    /// estimated — corroborates the OS and flags implausible/emulated clocks.
    pub tcp_clock_hz: Option<u16>,
    /// Passive TLS ClientHello fingerprint (JA4), if captured.
    pub ja4: Option<String>,
    /// Raw (pre-hash) JA4, for building a local signature catalogue; `None`
    /// also when longer than `tls_fp::MAX_JA4_R`.
    pub ja4_r: Option<String>,
    pub http_fp: String,
    pub protocol: String,
    pub h3_seen: bool,
    /// True only while the local HTTP/3 listener is successfully bound.
    pub h3_available: bool,
    pub alpn: Vec<String>,
    pub tls_semantic_issues: u8,
    /// HTTP/3 only: the ALPN of the hello the listener accepted, which is
    /// judged in place of the sniffer's `alpn` (that one stays in the protocol
    /// hash). `None` also says the listener's hello is not known.
    #[serde(skip)]
    pub accepted_alpn: Option<Vec<String>>,
    pub tls_client_hello_bytes: Option<u16>,
    pub quic_version: Option<u32>,
    pub quic_initial_valid: Option<bool>,
    /// `tls_fp::MARK_*` bits of the exact ClientHello (`None`: not captured).
    /// Reported in `protocol_fp.components` and read by the TCP stack rules
    /// (NSS's marks under a Firefox UA), never hashed.
    pub tls_marks: Option<u8>,
    /// The exact ClientHello's GREASE (`Ja4Rec::has_grease`; `None`: not
    /// captured), legacy suite classes (`Ja4Rec::legacy`) and suite outside
    /// Chromium's set (`Ja4Rec::non_chromium_suites`), as `/me`'s
    /// `ServerSignals` carries them. Kept from the hello's whole cipher list,
    /// never parsed from the bounded `ja4_r`. Scored only.
    #[serde(skip)]
    pub tls_grease: Option<bool>,
    #[serde(skip)]
    pub tls_legacy_suites: u8,
    #[serde(skip)]
    pub tls_non_chromium_suites: bool,
    /// HTTP/3 only: the page load's `/ws` TCP ClientHello within the sniffer
    /// TTL, under an `expected_h3` or iOS Safari 18+ UA
    /// (`stack_fp::safari_h3_judged`), as `/me` takes it
    /// (`bot_score::ServerSignals::apply_sibling_hello`). Scored only.
    #[serde(skip)]
    pub sibling_hello: Option<crate::bot_score::SiblingHello>,
    /// The page token's decoys show a page a CSS engine laid out
    /// (`bot_score::decoys_rendered`), half of what the interception
    /// collapse needs. Scored only.
    #[serde(skip)]
    pub decoys_rendered: bool,
    /// The page token's decoys (without a token, the counts of the address's
    /// latest page load, as on `/me`) speak against a browser that rendered
    /// the page: none of its tracked images fetched, or two mutually exclusive
    /// CSS pointer beacons (`web_service::apply_decoys_observed`). `/me` then
    /// keeps a SYN of another OS a block modality. Scored only.
    #[serde(skip)]
    pub decoys_against: bool,
    /// What those decoys' CSS beacons say against the browser, with `/me`'s
    /// points (`web_service::apply_decoys_observed`). Scored only.
    #[serde(skip)]
    pub css_finding: Option<(u32, String)>,
    /// This connection's HTTP/2 preface, as `/me` reads it
    /// (`bot_score::ServerSignals::h2`); `None` on HTTP/1.1 and HTTP/3.
    /// Scored only (`web_service::apply_transport_observed`).
    #[serde(skip)]
    pub h2: Option<crate::stack_fp::H2Print>,
    /// HTTP/3 only: this connection's request preface
    /// (`bot_score::ServerSignals::h3`). Scored only.
    #[serde(skip)]
    pub h3: Option<crate::h3_tap::H3Print>,
    /// HTTP/3 only: the QUIC stack of the ClientHello the listener read from
    /// this connection (`web_service::quic_stack_of`), as `/me`'s
    /// `bot_score::ServerSignals::quic_stack`; `protocol`, `ja4` and the
    /// hashes keep the sniffer's record. Scored only.
    #[serde(skip)]
    pub quic_stack: Option<(u32, String)>,
    /// HTTP/3 only: whether this connection's first QUIC Initial was numbered
    /// 0 (its exact record's `Ja4Rec::quic_pn_zero`), judged in `quic_stack`
    /// only beside the hello the listener read, as `/me`'s
    /// `bot_score::ServerSignals::quic_pn_zero`. Scored only.
    #[serde(skip)]
    pub quic_pn_zero: Option<bool>,
    /// The connection's TLS server name against this request's Host
    /// (`web_service::sni_host_issue`), as `/me`'s
    /// `bot_score::ServerSignals::sni_host`. Scored only.
    #[serde(skip)]
    pub sni_host: Option<(u32, String)>,
    pub user_agent: Option<String>,
    /// Whether a cleartext TLS SNI / `:authority` was observed for this request.
    /// Derived from the *captured* ClientHello (`Ja4Rec.sni`); `false` when no SNI
    /// was seen or no ClientHello was captured. When true, Encrypted Client Hello
    /// (ECH) was not in effect on this hop.
    pub sni_present: bool,
    /// The TCP/IP fingerprint (`p0f_sig`) came from a fresh **exact** `(ip,port)`
    /// match, not the per-IP fallback (a NAT/CGNAT neighbour's).
    pub fp_exact: bool,
    /// The `rtt_ms` is this connection's own measured RTT (exact record with a
    /// non-zero RTT), not a fallback admitted when the completing ACK was missed.
    /// The geo-RTT-below-floor rule only fires when true.
    pub rtt_exact: bool,
    /// The `mss` is this connection's own (exact record with a non-zero MSS), not a
    /// fallback. The reduced-MTU tunnel rule only fires when true.
    pub mss_exact: bool,
    /// Actively-measured application-layer (WebSocket) RTT in ms, if the browser
    /// completed the `/ws` timing handshake — compared against `rtt_ms` (passive
    /// TCP) + the geo floor to unmask TCP-terminating proxies. `None` = not measured.
    pub ws_rtt_ms: Option<f64>,
    /// The `ws_rtt_ms` measurement completed enough rounds to be scorable; the
    /// app-RTT rule only fires when true (fail-open on a truncated socket).
    pub ws_rtt_valid: bool,
    /// Completed challenge/response rounds behind `ws_rtt_ms`; the moderate app-RTT
    /// tier requires ≥5 (a stronger denoiser than the 3-round validity floor).
    pub ws_rtt_samples: u8,
    pub ws_rtt_connections: u8,
    /// Median of three exact TCP handshake RTTs. Same-session and
    /// NAT-safe; preferred over the observation request's RTT when present.
    pub ws_tcp_rtt_ms: Option<f64>,
    /// The two exact handshake RTTs (low, high) when one of the three was not
    /// captured (`bot_score::ServerSignals::ws_tcp_pair_ms`).
    pub ws_tcp_pair_ms: Option<(f64, f64)>,
    /// Server-timed `/ws` connection-SETUP round-trip (upgrade → first frame), ms —
    /// a second app-layer sample that dampens the gap tiers when it contradicts.
    pub ws_setup_ms: Option<f64>,
    /// `bot_score::ServerSignals::ws_net_rtt_ms`, `ws_pair_gap_ms` and
    /// `ws_pair_ratio`: scored, never shown.
    #[serde(skip)]
    pub ws_net_rtt_ms: Option<f64>,
    #[serde(skip)]
    pub ws_pair_gap_ms: Option<f64>,
    #[serde(skip)]
    pub ws_pair_ratio: Option<f64>,
    /// The clock of the page load's three `/ws` SYNs, for the old-kernel
    /// relay (`bot_score::old_kernel_relay`). Scored only.
    #[serde(skip)]
    pub(crate) ws_clock: crate::ws_rtt::WsClock,
    /// `bot_score::ServerSignals::ws_stack_rtt_ms` and `ws_ping`: the hidden
    /// leg's stack bound and ping flag (`geo_rtt::relay_leg`). Scored, never
    /// shown; the default `""` reads as no pings.
    #[serde(skip)]
    pub ws_stack_rtt_ms: Option<f64>,
    #[serde(skip)]
    pub ws_ping: &'static str,
    /// `bot_score::ServerSignals::ws_rtt_lag_ms` and `ws_setup_lag_ms`.
    /// Scored only.
    #[serde(skip)]
    pub ws_rtt_lag_ms: f64,
    #[serde(skip)]
    pub ws_setup_lag_ms: f64,
    /// HTTP/3 only: the QUIC connection's own `(min, smoothed)` RTT, ms
    /// (`bot_score::ServerSignals::quic_rtt_ms`). Scored, never hashed, and
    /// not serialized: `/api/fp/server-observed` does not read it.
    #[serde(skip)]
    pub quic_rtt_ms: Option<(f64, f64)>,
    /// `bot_score::ServerSignals::ws_tcp_window`. Scored only.
    #[serde(skip)]
    pub ws_tcp_window: bool,
    /// Peer IP sits in a hosting/datacenter ASN (GeoLite2-ASN). Strong VPN/bot tell.
    pub datacenter: bool,
    /// The loaded ASN database has no record of this public address
    /// (`AsnDb::unlisted`), as in `/me`. Scored only, never hashed.
    #[serde(skip)]
    pub asn_unlisted: bool,
    /// Reverse DNS of the peer, when a lookup already answered (`crate::rdns`).
    pub rdns: Option<crate::rdns::Ptr>,
    /// The request's forwarding header names, and whether one names a
    /// private or CGNAT client (`web_service::proxy_headers_of`), as `/me`'s.
    /// Scored only.
    #[serde(skip)]
    pub proxy_headers: Vec<String>,
    #[serde(skip)]
    pub proxy_private_client: bool,
    /// What the TURN endpoint saw of the page token's WebRTC traffic, with the
    /// connection's ASN number and organisation
    /// (`web_service::apply_decoys_observed`); its `conn` and `datacenter` are
    /// read from `ip` and `datacenter`. Scored only, never shown.
    #[serde(skip)]
    pub udp: crate::bot_score::UdpEgress,
    /// Recursive DNS resolver geolocates to a different country than the peer IP.
    pub dns_leak: bool,
    /// Same-country resolver in a hosting/VPN ASN (weaker tunnel-DNS tell).
    pub dns_resolver_hosting: bool,
    /// Request-header semantic contradictions, scored without a signature DB.
    pub ua_ch_platform_mismatch: bool,
    /// Client hints vs User-Agent (see `web_service::client_hints_issue`).
    #[serde(default)]
    pub client_hints: Option<(u32, String)>,
    /// The Chromium major `sec-ch-ua` names.
    pub ch_chromium_major: Option<u32>,
    /// `sec-ch-ua` names "Google Chrome" (see `web_service::names_google_chrome`).
    pub chrome_brand: bool,
    /// The observation POST's `Accept-Language`: primary subtag of its first
    /// entry, or none to compare (`web_service::accept_language_absent`).
    /// Scored only, never shown by `/api/fp/server-observed`.
    #[serde(skip)]
    pub accept_language: Option<String>,
    #[serde(skip)]
    pub accept_language_absent: bool,
    pub json_content_type_invalid: bool,
    /// The observation POST's Fetch-Metadata (`web_service::fetch_metadata_flags`).
    /// Scored only, never shown by `/api/fp/server-observed`.
    #[serde(skip)]
    pub fetch_metadata_missing: bool,
    #[serde(skip)]
    pub fetch_metadata_conflict: Option<&'static str>,
    /// The packet capture lost packets in the last minute, or was not running
    /// in the last 90 s (see `P0fFp::capture_degraded`): a missing fingerprint
    /// may be a dropped packet, so a clean verdict is at most low-confidence.
    /// Never adds a finding.
    pub capture_degraded: bool,
}

/// JS-observed, already-bucketed browser/runtime traits posted by the client.
/// Everything is optional/defaulted so a partial or hostile body never errors.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ClientObserved {
    pub consent: ConsentIn,
    /// Per-page-load token echoed by the probe, used only to bind the active
    /// WebSocket app-RTT measurement to this page load (never scored directly).
    pub hp_token: Option<String>,
    // device-core client parts
    pub platform: String,
    pub gpu: String,
    pub gl: String,
    pub audio: String,
    pub touch: String,
    // browser
    pub ua: String,
    pub uach: String,
    pub uach_platform: String,
    /// `navigator.userAgentData` brands and fullVersionList as (brand, major).
    /// Scored only (`web_service::ua_ch_js_issue`), never hashed.
    pub uach_brands: Vec<(String, String)>,
    pub uach_full: Vec<(String, String)>,
    pub intl: String,
    pub timezone: String,
    pub languages: String,
    pub capabilities: String,
    pub screen: String,
    pub storage_capability: String,
    // runtime/render
    pub webgl: String,
    pub webgpu: String,
    /// The WebGPU adapter's vendor (`bot_score::WebGpu::vendor`), empty for a
    /// fallback or missing adapter. Scored only (`bot_score::gpu_api_conflict`),
    /// never hashed.
    pub webgpu_vendor: String,
    pub canvas: String,
    pub audio_context: String,
    pub media_codecs: String,
    /// `media_codecs` as the probe's dedicated worker sees it. Scored only
    /// (`bot_score::chromium_posing_as_chrome`), never hashed.
    pub media_codecs_worker: String,
    /// The worker's `navigator.platform`, `None` when none answered. Scored
    /// only (`bot_score::{worker_platform_differs, old_kernel_relay}`), never
    /// hashed.
    pub worker_platform: Option<String>,
    /// The User-Agent a shared worker sees, empty when none answered. Scored
    /// only (`bot_score::overridden_browser`), never hashed.
    pub shared_ua: String,
    /// Whether a base-install font of the UA's OS renders. Scored only
    /// (`bot_score::os_fonts_conflict`), never hashed.
    pub fonts: crate::bot_score::OsFonts,
    pub wasm: String,
    /// The page's WebRTC candidate addresses the probe did not count as
    /// private, and its server-reflexive ones (`/me`'s `webrtc.public_ips`
    /// and `srflx_candidates`), for the WebRTC split
    /// (`bot_score::webrtc_split`). Scored only, never hashed.
    pub webrtc_public_ips: Vec<String>,
    pub webrtc_srflx: Vec<String>,
    // consistency signals
    pub webdriver: bool,
    pub automation: bool,
    /// The WebGL renderer a dedicated worker draws on; empty where none
    /// answered and in Brave. Scored against `gpu`, never hashed.
    pub gpu_worker: String,
    /// As `/me`'s `js.devtools_client`.
    pub devtools_client: bool,
    pub permission_anomaly: bool,
    // client-asserted auth fields: accepted for API compatibility, echoed in
    // `auth_continuity`, never scored (there is no WebAuthn ceremony)
    pub session_present: bool,
    pub webauthn_registered: bool,
    pub webauthn_available: bool,
    pub platform_attestation_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ConsentIn {
    pub notice_version: String,
    pub security_purpose: bool,
    pub analytics_consent: bool,
    pub tracking_consent: bool,
}
impl Default for ConsentIn {
    fn default() -> Self {
        ConsentIn {
            notice_version: "2026-06-12.2".into(),
            security_purpose: true, // security/anti-abuse is the basis of processing
            analytics_consent: false,
            tracking_consent: false,
        }
    }
}

// ===========================================================================
// Normalized observation (the v21 schema)
// ===========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub version: u32,
    pub timestamp: String,
    pub consent: ConsentOut,
    pub device_core: Group,
    pub network_fp: Group,
    pub protocol_fp: Group,
    pub browser_fp: Group,
    pub runtime_render_fp: Group,
    pub risk: Risk,
    pub temporal: Temporal,
    pub auth_continuity: AuthContinuity,
    pub disabled_research_signals: DisabledResearchSignals,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsentOut {
    pub notice_version: String,
    pub security_purpose: bool,
    pub analytics_consent: bool,
    pub tracking_consent: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Group {
    pub hash: String,
    pub components: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct Risk {
    /// Automation and spoofing evidence; decides `final_action`.
    pub bot_score: u32,
    pub site_risk: crate::bot_score::SiteRisk,
    /// Anonymity score (network path, locale, missing QUIC), grouped and
    /// capped as in `bot_score::anonymity_of`. Same value as `anonymity`.
    pub network_risk: u32,
    pub anonymity: u32,
    pub anonymity_flags: Vec<&'static str>,
    pub browser_risk: u32,
    pub protocol_mismatch_score: u32,
    /// Always 0: drift is reported in `Temporal::drift_score`, never scored.
    pub temporal_drift_score: u32,
    pub automation_score: u32,
    pub contradiction_score: u32,
    pub confidence: String, // low / medium / high
    pub evidence_confidence: String,
    pub evidence_families: Vec<String>,
    pub insufficient_evidence: bool,
    pub final_action: String,
    pub reasons: Vec<String>,
    pub signals: Vec<crate::bot_score::DetectionSignal>,
    /// Automation points per modality as the review_block gate counted them.
    /// Decision log only, as `MeVerdict::modalities`.
    #[serde(skip)]
    pub modalities: Vec<(&'static str, u32)>,
    /// The gate turned the score's review_block into a challenge.
    #[serde(skip)]
    pub gated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Temporal {
    pub prior_observations: u32,
    pub closest_prior_match_pct: u32,
    pub drift_score: String, // low / medium / high
}

/// Echo of client-asserted fields, never scored. ConnGuard runs no WebAuthn
/// ceremony: verified_device_binding is always false, last_verified_at always
/// None.
#[derive(Debug, Clone, Serialize)]
pub struct AuthContinuity {
    pub session_present: bool,
    pub webauthn_registered: bool,
    pub webauthn_available: bool,
    pub platform_attestation_type: Option<String>,
    pub verified_device_binding: bool,
    pub last_verified_at: Option<String>,
}

/// All intentionally-disabled invasive research signals. Every flag is `false`
/// and there is NO collection logic for any of them anywhere in the codebase.
#[derive(Debug, Clone, Serialize, Default)]
pub struct DisabledResearchSignals {
    pub drawnapart_gpu_timing: bool,
    pub sensorid_calibration: bool,
    pub hsts_supercookie: bool,
    pub favicon_supercookie: bool,
    pub etag_supercookie: bool,
    pub tcp_clock_skew_tracking: bool,
    pub tls_ticket_identifier_tracking: bool,
}

/// Static catalogue (label, reason) for the "not collected" UI panel.
pub const DISABLED_SIGNAL_CATALOGUE: &[(&str, &str)] = &[
    ("DrawnApart-style GPU execution timing", "side-channel"),
    ("SensorID calibration fingerprinting", "privacy"),
    ("HSTS supercookie", "privacy / consent"),
    ("favicon-cache supercookie", "privacy / consent"),
    ("ETag supercookie", "privacy / consent"),
    (
        "TCP clock-skew physical-device tracking",
        "privacy / brittleness",
    ),
    (
        "TLS session-ticket tracking as an identifier",
        "privacy / consent",
    ),
];

// ===========================================================================
// Bucketing helpers (no raw high-entropy values exposed)
// ===========================================================================

/// RTT bucket: ±10 ms ≤100 ms, ±20 ms >100 ms.
pub fn rtt_bucket(ms: f64) -> i64 {
    let tol = if ms > 100.0 { 20.0 } else { 10.0 };
    let size = tol * 2.0;
    ((ms / size).round() * size) as i64
}

/// IP → coarse network prefix (/24 v4, /48 v6): the normalized object never
/// holds the full client IP (that stays only in security logs).
pub fn ip_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ===========================================================================
// Builder
// ===========================================================================

/// Build the normalized observation: organise inputs into groups, HMAC-hash each
/// group, score risk, and run temporal linkage. Pure given the temporal store.
pub fn build(
    cfg: &Config,
    srv: &ServerObserved,
    cli: &ClientObserved,
    temporal: &TemporalStore,
) -> Observation {
    let rtt_bkt = srv.rtt_ms.map(rtt_bucket);

    // ---- device_core: client hardware/runtime traits only ----
    // A p0f signature is connection-scoped and can be absent or replaced by a
    // NAT-neighbour fallback, so it belongs in network_fp, never stable identity.
    let core_components = serde_json::json!({
        "platform_bucket": cli.platform,
        "gpu_bucket": cfg.hmac_short("gpu", &cli.gpu),
        "gl_bucket": cfg.hmac_short("gl", &cli.gl),
        "audio_bucket": cli.audio,
        "touch_bucket": cli.touch,
    });
    let core_canon = format!(
        "{}|{}|{}|{}|{}",
        cli.platform, cli.gpu, cli.gl, cli.audio, cli.touch
    );
    let device_core = Group {
        hash: cfg.hmac_short("device_core", &core_canon),
        components: core_components,
    };

    // ---- network_fp ----
    let net_canon = format!(
        "{}|{}|{}|{}|{}|{}",
        srv.ip_prefix,
        srv.asn.as_deref().unwrap_or(""),
        rtt_bkt.map(|b| b.to_string()).unwrap_or_default(),
        srv.mss.map(|m| m.to_string()).unwrap_or_default(),
        srv.p0f_sig.as_deref().unwrap_or(""),
        srv.http_fp,
    );
    let network_fp = Group {
        hash: cfg.hmac_short("network", &net_canon),
        components: serde_json::json!({
            "ip_prefix": srv.ip_prefix,
            "asn": srv.asn,
            "geo_bucket": srv.geo_bucket,
            "rtt_bucket": rtt_bkt,
            "mss": srv.mss,
            "mtu": srv.mtu,
            "p0f_sig": srv.p0f_sig,
            // Not in `net_canon`: see `ServerObserved::syn_ip`.
            "syn_ip": srv.syn_ip,
            "tcp_ts": srv.tcp_ts,
            "tcp_clock_hz": srv.tcp_clock_hz,
            "http_fp": srv.http_fp,
        }),
    };

    // ---- protocol_fp (HTTP/1·2·3 transport fingerprints) ----
    // NOTE: the protocol hash covers only the HTTP/1, 2 and 3 prints. HTTP/2 +
    // HTTP/3 fps are "not observed" unless that transport was actually seen.
    // The passive JA4, JA4_r and ALPN (sniffer, see `crate::tls_fp`) are reported
    // in `components` and compared on their own through `GroupSig::tls`: a pooled
    // connection whose ClientHello record expired has none, which is unknown, not
    // a different browser. Do not fold them back into `proto_canon`. The TLS
    // extension marks are shown only: in no hash, compared nowhere.
    let http1_fp = cfg.hmac_short("http1", &srv.http_fp);
    let h2_fp: Option<String> = (srv.protocol == "h2")
        .then(|| cfg.hmac_short("h2", &format!("{}|{}", srv.http_fp, srv.protocol)));
    let h3_fp: Option<String> = srv
        .h3_seen
        .then(|| cfg.hmac_short("h3", &format!("{}|h3", srv.http_fp)));
    let proto_canon = format!("{}|{:?}|{:?}", http1_fp, h2_fp, h3_fp);
    let protocol_fp = Group {
        hash: cfg.hmac_short("protocol", &proto_canon),
        components: serde_json::json!({
            "http1_fp": http1_fp,
            "h2_fp": h2_fp,
            "h3_fp": h3_fp,
            // Passive TLS ClientHello fingerprint (FoxIO JA4) + raw form.
            "ja4": srv.ja4,
            "ja4_r": srv.ja4_r,
            "alpn": srv.alpn,
            "tls_marks": srv.tls_marks.map(crate::tls_fp::mark_names),
            // SNI was sent in cleartext if this vhost was routed to; that also
            // means ECH (which would hide it) was not used on this hop.
            "sni_state": if srv.sni_present { "outer_sni_present" } else { "unknown" },
            // An ECH ClientHelloOuter may still contain a public-name SNI. SNI
            // presence alone cannot prove that ECH was not used.
            "ech_state": "unknown",
        }),
    };

    // ---- browser_fp ----
    let br_canon = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        cli.ua,
        cli.uach,
        cli.platform,
        cli.intl,
        cli.timezone,
        cli.languages,
        cli.capabilities,
        cli.screen
    );
    let browser_fp = Group {
        hash: cfg.hmac_short("browser", &br_canon),
        components: serde_json::json!({
            "ua_bucket": cfg.hmac_short("ua", &cli.ua),
            "uach_bucket": cli.uach,
            "platform": cli.platform,
            "intl": cli.intl,
            "timezone": cli.timezone,
            "languages": cli.languages,
            "capabilities": cli.capabilities,
            "screen_bucket": cli.screen,
            "storage_capability_bucket": cli.storage_capability,
        }),
    };

    // ---- runtime_render_fp (canvas intentionally bucketed/disabled) ----
    let rt_canon = format!(
        "{}|{}|{}|{}|{}",
        cli.webgl, cli.webgpu, cli.audio_context, cli.media_codecs, cli.wasm
    );
    let runtime_render_fp = Group {
        hash: cfg.hmac_short("runtime", &rt_canon),
        components: serde_json::json!({
            "webgl_bucket": cfg.hmac_short("webgl", &cli.webgl),
            "webgpu_bucket": cli.webgpu,
            // canvas read-back is a known fingerprinting/farbling surface;
            // pixels are not read, only whether the API exists is recorded.
            "canvas_bucket": if cli.canvas.is_empty() { "disabled" } else { &cli.canvas },
            "audio_context_bucket": cli.audio_context,
            "media_codecs_bucket": cli.media_codecs,
            "wasm_capability_bucket": cli.wasm,
        }),
    };

    // ---- temporal linkage ----
    let group_sig = GroupSig {
        device_core: device_core.hash.clone(),
        network: network_fp.hash.clone(),
        protocol: protocol_fp.hash.clone(),
        tls: srv
            .ja4
            .as_deref()
            .and_then(tls_stable_key)
            .map(|k| cfg.hmac_short("tls", &format!("{}|{}", srv.alpn.join(","), k))),
        browser: browser_fp.hash.clone(),
        runtime: runtime_render_fp.hash.clone(),
    };
    // Compare drift only within the same short-lived, HMAC-bucketed device
    // core. Prefix-only linkage would compare unrelated people behind a /24,
    // /48, office NAT or carrier network.
    let temporal_key = format!("{}:{}", srv.ip_prefix, device_core.hash);
    let temporal = temporal.link(&temporal_key, &group_sig, cfg.raw_retention_secs);

    // ---- auth continuity ----
    let auth_continuity = AuthContinuity {
        session_present: cli.session_present,
        webauthn_registered: cli.webauthn_registered,
        webauthn_available: cli.webauthn_available,
        platform_attestation_type: cli.platform_attestation_type.clone(),
        // WebAuthn is reported, never scored; no ceremony runs
        verified_device_binding: false,
        last_verified_at: None,
    };

    // ---- risk ----
    let risk = score(srv, cli);

    Observation {
        version: SCHEMA_VERSION,
        timestamp: now_rfc3339(),
        consent: ConsentOut {
            notice_version: cli.consent.notice_version.clone(),
            security_purpose: cli.consent.security_purpose,
            analytics_consent: cli.consent.analytics_consent,
            tracking_consent: cli.consent.tracking_consent,
        },
        device_core,
        network_fp,
        protocol_fp,
        browser_fp,
        runtime_render_fp,
        risk,
        temporal,
        auth_continuity,
        disabled_research_signals: DisabledResearchSignals::default(),
    }
}

// ===========================================================================
// Risk scoring (transparent, weighted; only navigator.webdriver and a crafted
// SYN reach review_block alone)
// ===========================================================================

fn ua_is_browser(ua: &str) -> bool {
    let ua = ua.to_ascii_lowercase();
    !(ua.is_empty()
        || ua.contains("bot")
        || ua.contains("curl")
        || ua.contains("python")
        || ua.contains("wget")
        || ua.contains("go-http"))
        && (ua.contains("mozilla")
            || ua.contains("chrome")
            || ua.contains("firefox")
            || ua.contains("safari"))
}

/// Same order as `bot_score::platform_family`, so both scorers agree on
/// KaiOS ("ios" inside "kaios"), "Microsoft" (not "cros "), CFNetwork's
/// "Darwin" and Windows by its own tokens (a bare "win" sits in app names).
pub(crate) fn plat_family(s: &str) -> &'static str {
    let s = s.to_ascii_lowercase();
    if s.contains("kaios") {
        "linux"
    } else if s.contains("android") {
        "android"
    } else if s.contains("iphone") || s.contains("ipad") || s.contains("ipod") || s.contains("ios")
    {
        "ios"
    } else if s.contains("cros ") || s.contains("chrome os") {
        "chromeos"
    } else if s.contains("darwin") {
        "mac"
    } else if s.contains("windows") || s.contains("win32") || s.contains("win64") {
        "win"
    } else if s.contains("mac") {
        "mac"
    } else if s.contains("linux") || s.contains("x11") {
        "linux"
    } else {
        "other"
    }
}

fn platform_compatible(a: &str, b: &str) -> bool {
    a == "other"
        || b == "other"
        || a == b
        || matches!((a, b), ("android", "linux") | ("linux", "android"))
        || matches!((a, b), ("ios", "mac") | ("mac", "ios"))
}

/// As `bot_score::nav_platform_compatible`: ChromeOS's navigator.platform is
/// "Linux <arch>" under a CrOS UA and a "Chrome OS" UA-CH.
fn nav_platform_compatible(nav: &str, other: &str) -> bool {
    platform_compatible(nav, other) || (nav == "linux" && other == "chromeos")
}

/// v21 policy bands, before `score`'s two-modality gate. The homepage
/// colours its tiers with the same cut-offs.
pub(crate) fn action_for(bot_score: u32) -> &'static str {
    match bot_score {
        0..=29 => "allow",
        30..=59 => "allow_log",
        60..=79 => "challenge",
        _ => "review_block",
    }
}

/// Produce the risk verdict. Contradictions accumulate; no single one of
/// them is decisive. Returns a confidence + action, never a permanent identity claim.
pub fn score(srv: &ServerObserved, cli: &ClientObserved) -> Risk {
    let mut reasons: Vec<String> = Vec::new();
    // Anonymity findings (network path, locale, missing QUIC) with their
    // points; grouped and capped by `bot_score::anonymity_of` below.
    let mut anon: Vec<(u32, String)> = Vec::new();
    fn note(
        anon: &mut Vec<(u32, String)>,
        reasons: &mut Vec<String>,
        points: u32,
        reason: impl Into<String>,
    ) {
        let reason = reason.into();
        anon.push((points, reason.clone()));
        reasons.push(reason);
    }
    let ua = srv.user_agent.as_deref().unwrap_or("");
    let claims_browser = ua_is_browser(ua);

    // ---- automation_score ----
    let mut automation = 0u32;
    if cli.webdriver {
        automation += 45;
        reasons.push("navigator.webdriver = true".into());
    }
    if cli.automation {
        automation += 25;
        reasons.push("automation driver properties present".into());
    }
    let mut devtools = 0;
    if cli.devtools_client {
        let browser = crate::bot_score::overridden_browser(ua, &cli.shared_ua);
        devtools = crate::bot_score::devtools_client_points(browser);
        automation += devtools;
        reasons.push(crate::bot_score::DEVTOOLS_CLIENT_REASON.into());
    }
    if cli.permission_anomaly {
        automation += 10;
        reasons.push("notification permission state is internally inconsistent".into());
    }

    // ---- contradiction_score ----
    let mut contradiction = 0u32;
    // The browser's own views naming another OS than the header User-Agent,
    // with their points and modality: a SYN of another OS shows the same
    // lie, so with it they count once (`merge`'s `tells_the_header_os_lie`).
    let mut os_lies: Vec<(&'static str, u32)> = Vec::new();
    // The UA's OS contradicted by a platform rule: the fonts rule would say it
    // again (as in `/me`).
    let mut os_claim_contradicted = srv.ua_ch_platform_mismatch;
    // UA-CH platform vs navigator.platform
    if !cli.uach_platform.is_empty()
        && plat_family(&cli.uach_platform) != "other"
        && plat_family(&cli.platform) != "other"
        && !nav_platform_compatible(plat_family(&cli.platform), plat_family(&cli.uach_platform))
    {
        contradiction += 20;
        reasons.push("UA-CH platform conflicts with navigator.platform".into());
        os_lies.push(("client", 20));
        os_claim_contradicted = true;
    }
    // Cross-check client-visible claims with the server-observed request UA.
    const UA_CONFLICT: u32 = 18;
    let ua_conflict = !cli.ua.is_empty() && cli.ua.trim() != ua.trim();
    let ua_family = plat_family(ua);
    if ua_conflict {
        contradiction += UA_CONFLICT;
        reasons.push("navigator.userAgent conflicts with HTTP User-Agent".into());
        if !platform_compatible(plat_family(&cli.ua), ua_family) {
            os_lies.push(("client", UA_CONFLICT));
        }
    }
    if (!cli.platform.is_empty() && !nav_platform_compatible(plat_family(&cli.platform), ua_family))
        || (!cli.uach_platform.is_empty()
            && !platform_compatible(plat_family(&cli.uach_platform), ua_family))
    {
        contradiction += 15;
        reasons.push("browser platform signals conflict with HTTP User-Agent OS".into());
        os_lies.push(("client", 15));
        os_claim_contradicted = true;
    }
    // navigator.platform overridden in the page, as `/me` compares it with
    // the worker's (`bot_score::score_contexts`).
    let worker_platform = cli.worker_platform.as_deref().unwrap_or("");
    let platform_overridden = crate::bot_score::worker_platform_differs(
        Some(ua),
        cli.touch.parse().unwrap_or(0),
        &cli.platform,
        worker_platform,
    );
    // Asked apart from the page's platform, which a client may leave out.
    let worker_other_os = !worker_platform.is_empty()
        && !nav_platform_compatible(plat_family(worker_platform), ua_family)
        || crate::bot_score::overridden_os(ua_family, &cli.shared_ua).is_some();
    let browser = crate::bot_score::overridden_browser(ua, &cli.shared_ua);
    if platform_overridden || browser.is_some() {
        let points = crate::bot_score::navigator_override_points(browser);
        contradiction += points;
        let mut differs = Vec::new();
        if platform_overridden {
            differs.push(format!("platform {} vs {worker_platform}", cli.platform));
        }
        differs.extend(browser.map(|b| format!("the browser itself is {b}")));
        reasons.push(crate::bot_score::navigator_override_reason(
            &differs.join("; "),
        ));
        if worker_other_os {
            os_lies.push(("client", points));
            os_claim_contradicted = true;
        }
    }
    // The CSS engine's own word; counted with the page's views, as v21 has no
    // modality for decoys.
    if let Some((points, reason)) = &srv.css_finding {
        contradiction += *points;
        reasons.push(reason.clone());
    }
    // The page's own client hints, as in `/me` (which also skips a replaced
    // userAgent/userAgentData getter; v21 has no contexts).
    if srv
        .client_hints
        .as_ref()
        .is_none_or(|(_, r)| r == crate::bot_score::GREASE_BRAND_REASON)
        && !srv.ua_ch_platform_mismatch
        && (cli.ua.is_empty() || cli.ua.trim() == ua.trim())
        && let Some((delta, reason)) = crate::web_service::ua_ch_js_issue(
            ua,
            &cli.uach,
            &cli.uach_brands,
            &cli.uach_full,
            srv.ch_chromium_major,
        )
    {
        contradiction += delta;
        reasons.push(reason);
    }
    // None of the UA's OS fonts renders, as in `/me`.
    if !os_claim_contradicted
        && let Some(reason) = crate::bot_score::os_fonts_conflict(
            ua,
            &cli.fonts,
            crate::bot_score::handheld_platform(
                Some(ua),
                Some(&cli.platform),
                Some(&cli.uach_platform),
            ),
        )
    {
        contradiction += 15;
        reasons.push(reason.into());
        os_lies.push(("client", 15));
    }
    // WebGL renderer vs claimed platform, the same hard boundaries as `/me`
    // (Direct3D off Windows, an Apple GPU off Apple, a phone GPU on a Mac…).
    let (gpu, replaced) = crate::bot_score::drawn_renderer(ua, &cli.gpu, &cli.gpu_worker);
    if replaced {
        contradiction += 20;
        reasons.push(crate::bot_score::GPU_REPLACED_REASON.into());
    }
    let gpu = gpu.to_ascii_lowercase();
    if let Some(why) = crate::bot_score::gpu_platform_conflict(&gpu, "", plat_family(&cli.platform))
    {
        contradiction += 15;
        reasons.push(format!(
            "WebGL GPU renderer conflicts with claimed platform ({why})"
        ));
        os_lies.push(("client", 15));
    } else if crate::stack_fp::ua_family(ua) == Some(crate::stack_fp::Family::Chromium)
        && crate::bot_score::gpu_api_conflict(
            &gpu,
            "",
            &cli.webgpu_vendor.to_ascii_lowercase(),
            false,
        )
    {
        // WebGPU and WebGL across the Apple boundary, as in `/me`.
        contradiction += 15;
        reasons.push(crate::bot_score::GPU_API_REASON.into());
    }
    // The observation POST's Accept-Language against the page's first
    // language, with `/me`'s UA gate. Unlike `/me`, v21's interception
    // collapse (below) does not fold it: behind a proxy that strips the
    // header this stays one finding, and +12 alone is `allow`.
    let mut accept_language = 0;
    if let Some((points, reason)) = crate::bot_score::accept_language_finding(
        srv.accept_language.as_deref(),
        srv.accept_language_absent,
        srv.user_agent.as_deref(),
        cli.languages.split(',').next().map(str::trim),
    ) {
        accept_language = points;
        contradiction += points;
        reasons.push(reason);
    }
    // A "Google Chrome" brand on an engine without H.264/AAC, as in `/me`.
    if crate::bot_score::chromium_posing_as_chrome(
        srv.chrome_brand,
        ua,
        &cli.media_codecs,
        &cli.media_codecs_worker,
    ) {
        contradiction += 15;
        reasons.push(crate::bot_score::MEDIA_CODECS_REASON.into());
    }
    // Locale coherence: timezone vs IP region, one source of truth in
    // `locale::score_timezone_vs_ip`. The browser language is not scored: it
    // says where a person is from, not where they are.
    let timezone_geo_mismatch = srv
        .geo_bucket
        .as_deref()
        .is_some_and(|cc| crate::locale::timezone_country_mismatch(cli.timezone.as_str(), cc));
    if let Some(cc) = srv.geo_bucket.as_deref() {
        let (ldelta, lreason) = crate::locale::score_timezone_vs_ip(cli.timezone.as_str(), cc);
        if ldelta > 0
            && let Some(r) = lreason
        {
            note(&mut anon, &mut reasons, ldelta, r);
        }
    }

    // ---- protocol_mismatch_score ----
    // Same-connection TLS/HTTP facts that must agree, then the transport stack
    // and the request headers.
    let mut protocol_mismatch = 0u32;
    // The GREASE brand's own points when it is one rewrite with
    // navigator.userAgent's conflict (the gate below).
    let mut rewrite_brand: Option<u32> = None;
    let alpn = srv.accepted_alpn.as_ref().unwrap_or(&srv.alpn);
    let hello_seen = srv.ja4.is_some() || srv.accepted_alpn.is_some();
    let alpn_matches = match srv.protocol.as_str() {
        "h2" => alpn.iter().any(|p| p == "h2"),
        "h3" => alpn.iter().any(|p| p.starts_with("h3")),
        _ => true,
    };
    let semantic: Option<(u32, &str)> =
        if srv.protocol == "h3" && srv.quic_initial_valid == Some(false) {
            Some((35, "QUIC Initial violated protocol invariants"))
        } else if hello_seen && !alpn_matches {
            Some((35, "negotiated HTTP protocol absent from TLS ALPN offer"))
        } else if hello_seen && crate::bot_score::h2_agreed_then_h1(&srv.protocol, alpn) {
            Some((35, "agreed to HTTP/2 in TLS ALPN, then spoke HTTP/1.1"))
        } else if hello_seen && srv.tls_semantic_issues & !crate::tls_fp::STACK_ISSUES != 0 {
            // Key-share order and size are a transport-stack part (below),
            // which a TLS-inspecting proxy in front of a browser can break.
            Some((30, "TLS ClientHello violates extension semantics"))
        } else {
            None
        };
    // `/me`'s transport-stack parts, in `merge`'s order: the TCP
    // ClientHello's (this connection's own exact one, or over HTTP/3 the
    // page load's `/ws` one; `bot_score::tcp_stack_parts`), the HTTP/2
    // preface, over HTTP/3 the request preface and the QUIC hello's parts
    // (under an `expected_h3` or iOS Safari 18+ UA, as `/me` scores them),
    // then the own exact hello's key shares (TCP or QUIC). A semantic
    // finding above already judged the hello, as in `/me`; a stronger QUIC
    // part (the 45-point sorted template) raises it instead of being dropped,
    // still one finding and never collapsed into interception. The stack is
    // scored once the rest of the evidence is known (the interception
    // collapse below).
    let expected_h3 = crate::bot_score::ua_expects_h3(srv.user_agent.as_deref());
    let quic_stack = srv
        .quic_stack
        .as_ref()
        .filter(|_| h3_judged(srv, expected_h3));
    let mut stack: Vec<(u32, String)> = Vec::new();
    if let Some((delta, reason)) = semantic {
        match quic_stack.filter(|(points, _)| *points > delta) {
            Some((points, quic)) => {
                protocol_mismatch += points;
                reasons.push(format!("{quic}; {reason}"));
            }
            None => {
                protocol_mismatch += delta;
                reasons.push(reason.into());
            }
        }
    } else {
        if let Some(hello) = tcp_hello(srv, expected_h3) {
            stack = crate::bot_score::tcp_stack_parts(ua, expected_h3, &hello);
        }
        if let Some(found) = srv
            .h2
            .as_ref()
            .and_then(|h2| crate::stack_fp::h2_mismatch(ua, h2))
        {
            stack.push(found);
        }
        if let Some(found) = srv
            .h3
            .as_ref()
            .and_then(|h3| crate::stack_fp::h3_mismatch(ua, h3))
        {
            stack.push(found);
        }
        if let Some(found) = quic_stack {
            stack.push(found.clone());
        }
        // Last, so a tie leaves the joined finding the code of the part it
        // ties with (as in `merge`).
        let (kdelta, kreason) = crate::bot_score::key_share_part(srv.tls_semantic_issues);
        if hello_seen && kdelta > 0 {
            stack.push((kdelta, kreason.into()));
        }
    }
    let (label_points, label_reason, final_label) = crate::web_service::verdict_inputs(
        srv.p0f_label.unwrap_or("UNKNOWN"),
        srv.user_agent.as_deref(),
    );
    // A crafted SYN is decisive, as in `/me`; its label counts the fragments
    // and the extra IP headers already.
    let crafted_syn = final_label == "BOT_SCANNER";
    if crafted_syn {
        protocol_mismatch += label_points;
        reasons.push(label_reason.into());
    }
    // A SYN sent in IP fragments (/me's `network.stack_anomaly`).
    if srv.syn_fragmented && !matches!(final_label, "BOT_SCANNER" | "SPARSE_SYN") {
        protocol_mismatch += 40;
        reasons.push(crate::p0f_fp::FRAGMENTED_SYN.into());
    }
    if srv.ua_ch_platform_mismatch {
        protocol_mismatch += 25;
        reasons.push("UA-CH platform contradicts the HTTP User-Agent OS".into());
        os_lies.push(("net", 25));
    } else if let Some((delta, reason)) = &srv.client_hints {
        // A GREASE brand beside navigator.userAgent conflicting with the
        // header: one UA switcher's header rule, counted once with the
        // stronger finding's points (as in `/me`). Alone it is the header-OS
        // lie too; beside the conflict it is that lie when the conflict is.
        let grease = reason == crate::bot_score::GREASE_BRAND_REASON;
        protocol_mismatch += if ua_conflict && grease {
            rewrite_brand = Some(*delta);
            delta.saturating_sub(UA_CONFLICT)
        } else {
            if grease {
                os_lies.push(("net", *delta));
            }
            *delta
        };
        reasons.push(reason.clone());
    }
    // A POST without Origin may be a proxy's doing: it does not cancel the
    // interception collapse below (`bot_score::path_can_cause`).
    let mut post_without_origin = 0;
    if srv.json_content_type_invalid && claims_browser {
        protocol_mismatch += 10;
        reasons.push(crate::bot_score::JSON_CONTENT_TYPE_REASON.into());
    } else if !srv.ua_ch_platform_mismatch
        && crate::bot_score::fetch_metadata_judged(srv.user_agent.as_deref())
        && let Some(reason) = crate::bot_score::fetch_metadata_finding(
            srv.fetch_metadata_missing,
            srv.fetch_metadata_conflict,
        )
    {
        // /me's `fetch_metadata_penalty`, behind the same two findings.
        protocol_mismatch += 10;
        if reason == crate::bot_score::POST_WITHOUT_ORIGIN_REASON {
            post_without_origin = 10;
        }
        reasons.push(reason.into());
    }
    // Clear when the request itself arrived over h3 (a genuine upgrade) — mirrors
    // the escape hatch in `bot_score::h3_penalty`; without it a browser whose
    // observation XHR came over h3 but whose `h3_seen` map entry hasn't landed yet
    // is wrongly penalized.
    // Under `/me`'s UA gate (`expected_h3`): not a headless or tool UA.
    if srv.h3_available && claims_browser && !srv.h3_seen && srv.protocol != "h3" && expected_h3 {
        note(&mut anon, &mut reasons, 8, crate::bot_score::NO_H3_REASON);
    }

    // ---- network_risk (geo-RTT, reduced MTU) ----
    // Each rule is gated on its OWN exactness predicate: `rtt_ms`/`mss` come
    // from fallback-capable lookups, and a per-IP fallback could be a NAT
    // neighbour's — scoring it flips confidence to "high" on the wrong client.
    // An exact SYN record can still carry rtt_us/mss == 0 (ACK missed), in
    // which case the lookup fell through to the fallback, so `fp_exact` alone
    // is not enough — `rtt_exact`/`mss_exact` require the value to be this
    // connection's.
    let geo_rtt_key = srv.geo_rtt_region.as_deref().or(srv.geo_bucket.as_deref());
    let mut geo_rtt_fired = false;
    // The page load's own /ws handshakes when at least two agree (mirrors
    // `bot_score::ws_tcp_agreed`): the median as (m, m), else the pair.
    let ws_tcp_agreed = if srv.ws_rtt_valid {
        srv.ws_tcp_rtt_ms.map(|m| (m, m)).or(srv.ws_tcp_pair_ms)
    } else {
        None
    };
    let use_passive_rtt = srv.rtt_exact && ws_tcp_agreed.is_none();
    // Over h3, the connection's own QUIC RTT in place of the batch's missing
    // handshakes (mirrors `bot_score::quic_rtt_judged`).
    let quic_rtt_judged = srv.quic_rtt_ms.filter(|_| {
        srv.protocol == "h3" && srv.ws_rtt_valid && srv.ws_tcp_window && ws_tcp_agreed.is_none()
    });
    let quic_rtt_extreme = matches!(
        (geo_rtt_key, quic_rtt_judged),
        (Some(cc), Some((min, _))) if crate::geo_rtt::quic_rtt_above_ceiling(cc, min)
    );
    let passive_rtt_extreme = use_passive_rtt
        && matches!(
            (geo_rtt_key, srv.rtt_ms),
            (Some(cc), Some(rtt)) if crate::geo_rtt::rtt_above_ceiling(cc, rtt)
        );
    let ws_tcp_rtt_extreme = matches!(
        (geo_rtt_key, ws_tcp_agreed),
        (Some(cc), Some((low, _))) if crate::geo_rtt::rtt_above_ceiling(cc, low)
    );
    let app_rtt_extreme = srv.ws_rtt_valid
        && crate::geo_rtt::app_geo_extreme(
            geo_rtt_key,
            srv.ws_net_rtt_ms.or(srv.ws_rtt_ms),
            ws_tcp_agreed
                .map(|(_, high)| high)
                .or(if srv.rtt_exact { srv.rtt_ms } else { None }),
            srv.ws_setup_ms,
            srv.ws_rtt_samples,
            srv.ws_rtt_lag_ms,
            srv.ws_setup_lag_ms,
        );
    // The h3 per-IP fallback may be a NAT neighbour's handshake: scored 15 at
    // most, after the app RTT, and never the strong tier the timezone needs.
    let h3_fallback_setup_extreme = srv.protocol == "h3"
        && srv.ws_rtt_valid
        && srv.ws_tcp_rtt_ms.is_none()
        && srv.ws_tcp_pair_ms.is_none()
        && matches!(
            (
                geo_rtt_key,
                srv.rtt_ms_fallback,
                srv.ws_setup_ms,
                srv.ws_net_rtt_ms.or(srv.ws_rtt_ms),
            ),
            (Some(cc), Some(tcp), Some(setup), Some(app))
                if crate::geo_rtt::fallback_tcp_setup_above_ceiling(
                    cc,
                    tcp,
                    setup,
                    app,
                    srv.ws_rtt_samples,
                    srv.ws_rtt_lag_ms,
                    srv.ws_setup_lag_ms,
                )
        );
    let high_geo_rtt_fired =
        passive_rtt_extreme || ws_tcp_rtt_extreme || quic_rtt_extreme || app_rtt_extreme;
    // Passive geo-RTT: below the country floor (proxy exit near the server) OR
    // far above its ceiling (a full-tunnel VPN whose symmetric legs hide from
    // the app-RTT gap check). Mirrors `bot_score`.
    if use_passive_rtt && let (Some(cc), Some(rtt)) = (geo_rtt_key, srv.rtt_ms) {
        let (delta, reason) = crate::geo_rtt::rtt_penalty(cc, rtt);
        if delta > 0 {
            note(&mut anon, &mut reasons, delta, reason);
            geo_rtt_fired = true;
        }
    }
    // The observation request may be H3, but its token-bound WebSocket has an
    // exact TCP handshake RTT. Apply the country profile to that same-session
    // connection before APP-gap scoring, and suppress duplicate APP evidence.
    if !geo_rtt_fired && let (Some(cc), Some((low, high))) = (geo_rtt_key, ws_tcp_agreed) {
        let (delta, reason) = crate::geo_rtt::agreed_rtt_penalty(cc, low, high);
        if delta > 0 {
            let source = if srv.ws_tcp_rtt_ms.is_some() {
                "WebSocket TCP"
            } else {
                "WebSocket TCP pair"
            };
            note(&mut anon, &mut reasons, delta, format!("{source} {reason}"));
            geo_rtt_fired = true;
        }
    }
    // Datacenter/hosting egress — a top VPN/bot tell; a browser UA weighs heavier
    // (a real person rarely browses from a datacenter IP). Mirrors `bot_score`,
    // which weighs by the same `expected_h3` (Safari's 10, as `/me`'s).
    if srv.datacenter {
        let who = srv.asn.as_deref().unwrap_or("hosting");
        if expected_h3 {
            note(
                &mut anon,
                &mut reasons,
                25,
                format!("Browser UA on a datacenter/hosting IP ({who})"),
            );
        } else {
            note(
                &mut anon,
                &mut reasons,
                10,
                format!("Connection from datacenter/hosting network ({who})"),
            );
        }
    }
    // The address's own reverse name, beside the ASN. Mirrors `bot_score`.
    if let Some((points, reason)) =
        crate::rdns::finding(srv.rdns.as_ref(), srv.datacenter, expected_h3)
    {
        note(&mut anon, &mut reasons, points, reason);
    }
    // DNS leak (resolver in another country) or same-country tunnel DNS in a hosting
    // ASN. Mutually exclusive (set in `apply_dns_leak_observed`). Mirrors `bot_score`.
    if srv.dns_leak {
        note(
            &mut anon,
            &mut reasons,
            15,
            "DNS resolver in a different country than the connection IP (VPN/proxy DNS leak)",
        );
    } else if srv.dns_resolver_hosting {
        note(
            &mut anon,
            &mut reasons,
            8,
            "DNS resolver in a hosting/VPN network rather than an ISP (possible tunnel DNS)",
        );
    }
    // The rest of `/me`'s path evidence, from the same inputs: a peer a few
    // hops away, forwarding headers, the page's UDP leaving from another
    // address or its IPv6 from another kind of network (the TURN endpoint), and
    // the page's WebRTC addresses beside them.
    let (points, reason) = crate::bot_score::hop_finding(srv.hops, srv.fp_exact);
    if points > 0 {
        note(&mut anon, &mut reasons, points, reason);
    }
    let (points, found) = crate::bot_score::proxy_findings(
        &srv.proxy_headers,
        srv.proxy_private_client,
        srv.datacenter,
    );
    if let Some(first) = found.first() {
        // One finding, as in `/me`: its points under its first reason.
        anon.push((points, first.clone()));
        reasons.extend(found);
    }
    let udp = crate::bot_score::UdpEgress {
        conn: srv.ip.clone(),
        datacenter: srv.datacenter,
        ..srv.udp.clone()
    };
    for reason in [
        crate::bot_score::udp_egress_split(&udp),
        crate::bot_score::ipv6_leak(&udp),
    ]
    .into_iter()
    .flatten()
    {
        note(&mut anon, &mut reasons, 25, reason);
    }
    if let Some((points, reason)) =
        crate::bot_score::webrtc_split(&udp, &cli.webrtc_public_ips, &cli.webrtc_srflx)
    {
        note(&mut anon, &mut reasons, points, reason);
    }
    // Active WebSocket app-RTT triangulation: L7 round-trip ≫ passive TCP
    // handshake RTT ⇒ TCP-terminating proxy near the server (with a geo-floor
    // fallback when the SYN was missed). The L4 baseline is this connection's exact
    // RTT when available; over HTTP/3 (no TCP handshake of its own) it falls back to
    // the peer's per-IP page-load RTT, which `app_rtt_penalty` treats as untrusted
    // (moderate tier + non-local-baseline guard). Over a trusted baseline the gap
    // is the hidden leg's (`network.relay_leg`), found beside geo-RTT only when
    // the pings bound the app RTT; the rest of the rung only without either.
    // Non-extreme L7 gaps are capped below the `network_risk >= 30`
    // high-confidence flip: that weaker, jitter-prone signal needs corroboration.
    // A validated app RTT that independently breaches the conservative geo
    // ceiling is promoted to the strong RTT weight.
    let (tcp_ms, tcp_trusted) = if let Some((_, high)) = ws_tcp_agreed {
        (Some(high), true)
    } else if srv.rtt_exact {
        (srv.rtt_ms, true)
    } else if srv.protocol == "h3" {
        (srv.rtt_ms_fallback, false)
    } else {
        (None, false)
    };
    // Mirrors `bot_score::app_rtt_baseline`: the net app RTT over every
    // baseline, the pairing only beside the three handshakes.
    let paired = ws_tcp_agreed.is_some() && srv.ws_tcp_rtt_ms.is_some();
    let pairs = crate::geo_rtt::WsPairs {
        net_app_ms: srv.ws_net_rtt_ms,
        gap_ms: srv.ws_pair_gap_ms.filter(|_| paired),
        ratio: srv.ws_pair_ratio.filter(|_| paired),
        lag_ms: srv.ws_rtt_lag_ms,
        setup_lag_ms: srv.ws_setup_lag_ms,
    };
    // The leg hidden behind the handshake, beside geo-RTT too when the pings
    // bound the app RTT; over a trusted baseline only, never the per-IP
    // fallback (mirrors `bot_score::relay_leg_finding`).
    let relay_leg = if srv.ws_rtt_valid && tcp_trusted {
        crate::geo_rtt::relay_leg(
            geo_rtt_key,
            srv.ws_rtt_ms,
            tcp_ms,
            srv.ws_setup_ms,
            srv.ws_rtt_samples,
            pairs,
            geo_rtt_fired,
            srv.ws_stack_rtt_ms.is_some(),
            srv.ws_ping,
        )
    } else {
        None
    };
    let relay_leg_found = relay_leg.is_some();
    if let Some((points, reason, _)) = relay_leg {
        let points = if app_rtt_extreme {
            points.max(crate::geo_rtt::HIGH_GEO_RTT_PENALTY)
        } else {
            points.min(24)
        };
        note(&mut anon, &mut reasons, points, reason);
    }
    let mut rung: Option<(u32, &'static str)> = None;
    if srv.ws_rtt_valid && !geo_rtt_fired && !relay_leg_found {
        let (delta, reason) = crate::geo_rtt::app_rtt_penalty(
            geo_rtt_key,
            srv.ws_rtt_ms,
            tcp_ms,
            tcp_trusted,
            srv.ws_setup_ms,
            srv.ws_rtt_samples,
            pairs,
        );
        if delta > 0 {
            // The validated app RTT is this client's own measurement. Once it is
            // also beyond the conservative geo ceiling, do not demote it below the
            // strong geo-RTT weight merely because an L4/L7 gap also fired.
            let points = if app_rtt_extreme {
                delta.max(crate::geo_rtt::HIGH_GEO_RTT_PENALTY)
            } else {
                delta.min(24)
            };
            rung = Some((points, reason));
        } else if app_rtt_extreme {
            // No L4/L7 gap, but the client's OWN active app-RTT is past the claimed
            // country's physical ceiling — a full tunnel (both legs equal) or, most
            // often, an HTTP/3 connection whose passive geo check is disabled (no TCP
            // handshake of its own, so `rtt_exact` is false and the block above never
            // ran). Unlike the passive per-IP fallback, the WebSocket RTT is measured
            // for THIS client, so a ceiling breach carries no NAT-neighbour FP risk.
            rung = Some((
                crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
                "app-RTT above allowed geo range (tunnel/detour likely)",
            ));
        }
    }
    if !geo_rtt_fired && !relay_leg_found && rung.is_none() && h3_fallback_setup_extreme {
        rung = Some((
            crate::geo_rtt::UNCONFIRMED_RTT_PENALTY,
            "H3 per-IP TCP RTT and token-bound setup RTT both exceed geo allowance (unconfirmed single sample)",
        ));
    }
    // The QUIC RTT stands only when it scores more (mirrors `bot_score::merge`).
    let (quic_delta, quic_reason) = match (geo_rtt_key, quic_rtt_judged) {
        (Some(cc), Some((min, smoothed))) => crate::geo_rtt::quic_rtt_penalty(cc, min, smoothed),
        _ => (0, ""),
    };
    if quic_delta > rung.map_or(0, |(points, _)| points) {
        note(
            &mut anon,
            &mut reasons,
            quic_delta,
            format!("QUIC {quic_reason}"),
        );
    } else if let Some((points, reason)) = rung {
        note(&mut anon, &mut reasons, points, reason);
    }

    // Extreme latency and a browser clock in a different world region are two
    // independent observations of the same remote full-tunnel path. The RTT
    // test already requires a very wide ratio + absolute-margin breach, so
    // together they add a bonus.
    if high_geo_rtt_fired && timezone_geo_mismatch {
        note(
            &mut anon,
            &mut reasons,
            crate::geo_rtt::HIGH_RTT_TIMEZONE_BONUS,
            "Extreme geo-RTT plus remote browser timezone strongly corroborate a tunnel/VPN",
        );
    }

    // ---- browser_risk (capability inconsistencies) ----
    let mut browser_risk = 0u32;
    if claims_browser && cli.capabilities == "000" {
        browser_risk += 8;
        reasons.push("modern browser UA without OPFS/WebRTC capabilities".into());
    }

    // Temporal drift is reported in `Observation::temporal`, never scored: one
    // browser reloading over h3 after h2 moves the protocol and network groups
    // (medium); iPhones share one device core, so strangers on a carrier /24 are
    // compared (medium, high when codecs differ); a UA-rotating box drifts the
    // same way. WebAuthn is not scored either: `webauthn_registered` is
    // client-asserted, and a CDP virtual authenticator asserts with UV.

    // ---- the SYN against the UA's OS ----
    // As in `merge`: a SYN of another OS than the UA's, or a scanner-shaped one
    // (`bot_score::foreign_syn_label`), is the browser lying about its OS or
    // another machine opening the TCP connection for it. On a page a CSS engine
    // laid out whose worker answered, with nothing in the browser's own views
    // against its identity (`bot_score::names_another_identity`), it is a
    // relay: anonymity, one finding with the transport stack's (below).
    // Otherwise it is automation evidence, counted once with the browser's
    // views that name another OS. Without those, and with no decoys against a
    // rendering browser, it is undecided (a slow relay): its points stay but it
    // is no block modality, nor are the transport findings unless the rest
    // blocks without it. v21 lacks some of `/me`'s identity evidence (the
    // worker's navigator, input and decoy traps), so it may find a relay where
    // `/me` does not, never the other way round.
    let foreign_syn = crate::bot_score::foreign_syn_label(final_label);
    let identity = reasons
        .iter()
        .any(|r| crate::bot_score::names_another_identity(r))
        || platform_overridden
        || browser.is_some()
        || worker_other_os;
    let rendered = srv.decoys_rendered && !cli.media_codecs_worker.is_empty() && !worker_other_os;
    let relay = foreign_syn && rendered && !identity;
    let undecided = foreign_syn && !relay && !identity && !srv.decoys_against;
    let mut relay_fact = relay.then(|| {
        crate::bot_score::relay_fact_of(
            final_label,
            srv.p0f_label.unwrap_or(""),
            srv.user_agent.as_deref(),
            srv.syn_ip_anomaly,
        )
    });

    // ---- the transport stack ----
    // One finding, as strong as its strongest part (as in `/me`). On a page a
    // CSS engine laid out (the token's decoys, server-verified) whose worker
    // answered, with nothing else against the browser, it is the path: a
    // TLS-inspecting proxy re-originating the browser's connection, one
    // anonymity finding (`network.interception`), as `merge` collapses it,
    // naming the relay's SYN when there is one.
    // The Accept-Language finding and a POST without Origin, which the proxy
    // may cause, neither cancel it nor fold into it. v21 lacks some of
    // `/me`'s evidence against the browser (the worker's navigator), so it
    // may collapse where `/me` does not, never the other way round.
    // The capability rule ("000": no OPFS either) cancels it only under an
    // `expected_h3` UA, the UAs whose missing OPFS cancels `/me`'s
    // (`bot_score::score_storage`). The TLS server name apart from the Host
    // is a transport finding of its own (as in `merge`): a script sets them
    // apart, or a fronting proxy in front of a browser, so it joins the
    // same collapse.
    let mut transport: Vec<(u32, String)> = Vec::new();
    if let Some(points) = stack.iter().map(|(p, _)| *p).max() {
        stack.sort_by_key(|(p, _)| std::cmp::Reverse(*p));
        let joined = stack
            .into_iter()
            .map(|(_, r)| r)
            .collect::<Vec<_>>()
            .join("; ");
        transport.push((points, joined));
    }
    if let Some(found) = &srv.sni_host {
        transport.push(found.clone());
    }
    // Extra IP headers on the SYN, as in `merge`: a relay's are the relay's
    // (`relay_fact`); seen alone, a filter on the path, no TLS touched.
    let ip_layer_only = transport.is_empty();
    if let Some(reason) = srv.syn_ip_anomaly
        && !crafted_syn
        && !srv.syn_fragmented
        && !relay
    {
        transport.push((40, reason.into()));
    }
    // The transport findings' points that stay automation.
    let mut transport_points = 0;
    if !transport.is_empty() {
        // An open DevTools window is a developer's, whose debugging proxy this may be.
        let against = automation - devtools + contradiction - accept_language + protocol_mismatch
            - post_without_origin
            + if expected_h3 { browser_risk } else { 0 };
        if rendered && against == 0 {
            let joined = relay_fact
                .take()
                .into_iter()
                .chain(transport.into_iter().map(|(_, r)| r))
                .collect::<Vec<_>>()
                .join("; ");
            let reason = if ip_layer_only {
                crate::bot_score::path_filter_reason(&joined)
            } else {
                crate::bot_score::interception_reason(&joined)
            };
            note(&mut anon, &mut reasons, 10, reason);
        } else {
            for (points, reason) in transport {
                protocol_mismatch += points;
                transport_points += points;
                reasons.push(reason);
            }
        }
    }
    if let Some(fact) = relay_fact {
        note(
            &mut anon,
            &mut reasons,
            10,
            crate::bot_score::relay_reason(&fact),
        );
    }
    // An old kernel's clock under a desktop Linux page, as in `merge`: one
    // relay finding per page load.
    if !anon.iter().any(|(_, r)| {
        matches!(
            crate::bot_score::detection_signal(r).code,
            "network.tcp_relay" | "network.interception"
        )
    }) && let Some(reason) =
        crate::bot_score::old_kernel_relay(&crate::bot_score::OldKernelRelay {
            ua,
            p0f_label: srv.p0f_label.unwrap_or(""),
            hint_mismatch: srv.ua_ch_platform_mismatch,
            platform: &cli.platform,
            worker_platform: cli.worker_platform.as_deref(),
            touch: cli.touch != "0",
            uach: &cli.uach,
            own: crate::bot_score::own_clock(srv.tcp_clock_hz, srv.rtt_exact, srv.rtt_ms),
            ws: match srv.ws_clock {
                crate::ws_rtt::WsClock::Agreed(hz) => Some(hz),
                _ => None,
            },
        })
    {
        note(&mut anon, &mut reasons, 10, reason);
    }
    // The SYN's own finding; the header-OS lies it counts once with leave
    // their scores (`folded`: client, net) but keep their gate modality.
    let mut syn_points = 0;
    let mut folded = [0u32; 2];
    if foreign_syn && !relay {
        syn_points = label_points;
        if final_label == "OS_MISMATCH"
            && let Some(strongest) = os_lies.iter().map(|&(_, p)| p).max()
        {
            syn_points = syn_points.max(strongest);
            for (modality, points) in os_lies {
                if modality == "client" {
                    contradiction -= points;
                    folded[0] += points;
                } else {
                    protocol_mismatch -= points;
                    folded[1] += points;
                }
            }
        }
        protocol_mismatch += syn_points;
        reasons.push(label_reason.into());
    }

    // ---- the tunnel finding a clamped MSS alone gives ----
    // As in `merge`: the SYN's `*_VPN` label under its own OS's UA (30 or
    // 45, `confirmed_vpn_points`), else a reduced path MTU (8; native IPv6
    // carries 20 more header bytes, so its full-path MSS is 1440), shown only
    // beside tunnel evidence a carrier does not produce. Interception counts
    // only beside a SYN that is not the UA's OS stack, the interceptor's own.
    // Seen in the QUIC layers alone it may be a phone app's own QUIC stack on a
    // GTP-clamped carrier path (`merge`'s `quic_only_interception`), but
    // that needs no check here: `/me` folds a foreign SYN into the same
    // interception (a transport finding of its own, or the relay's), so
    // interception beside one is never QUIC alone there.
    let mss_clamped = srv.mss_exact
        && match (srv.mss, srv.ip.parse::<std::net::IpAddr>()) {
            (Some(m), Ok(ip)) => crate::bot_score::mtu_from_mss(m, ip).1,
            _ => false,
        };
    let (mss_points, mss_reason) = if crate::bot_score::mss_only_vpn_label(final_label) {
        (label_points, label_reason)
    } else {
        crate::bot_score::mtu_penalty(mss_clamped, final_label)
    };
    let interceptor_syn = crate::bot_score::foreign_syn_label(final_label);
    // As in `merge`: an address with no ASN record only beside the clamp it
    // confirms, and a `UNIX_VPN` label whose MSS no carrier sends confirms
    // itself.
    if srv.asn_unlisted && mss_points > 0 {
        note(
            &mut anon,
            &mut reasons,
            crate::bot_score::NO_ASN_POINTS,
            crate::bot_score::NO_ASN_REASON,
        );
    }
    let vpn_mss = srv
        .ip
        .parse()
        .is_ok_and(|ip| crate::bot_score::vpn_only_mss(final_label, srv.mss, srv.mss_exact, ip));
    if mss_points > 0
        && (vpn_mss
            || anon.iter().any(|(points, reason)| {
                crate::bot_score::confirms_mss_only(*points, reason, interceptor_syn)
            }))
    {
        let points =
            crate::bot_score::confirmed_vpn_points(final_label, mss_points, srv.datacenter);
        note(&mut anon, &mut reasons, points, mss_reason);
    }

    // ---- combine ----
    // Two axes, as in `bot_score::merge`: the score and the action are the
    // automation/spoofing evidence; the network path, locale and missing QUIC
    // are anonymity, grouped and capped, reported beside it.
    let (network_risk, anonymity_flags) = crate::bot_score::anonymity_of(&anon);
    let raw: i64 =
        automation as i64 + contradiction as i64 + protocol_mismatch as i64 + browser_risk as i64;
    let bot_score = raw.clamp(0, 100) as u32;
    let confidence = if contradiction + folded[0] + automation >= 40 {
        "high"
    } else if bot_score >= 20 {
        "medium"
    } else {
        "low"
    };
    // ---- ≥2-modality action gate, as `bot_score::merge` ----
    // review_block needs two independent modalities with
    // `CORROBORATION_FLOOR` automation points each: what the page reported
    // (`client`) and what the server saw of the request itself (`net`); v21
    // has no request timing or decoys. navigator.webdriver and a crafted SYN
    // lift it, as in `/me`; the score still has to reach the band.
    let corroborating = |modalities: &[(&'static str, u32)]| {
        modalities
            .iter()
            .filter(|&&(_, p)| p >= crate::bot_score::CORROBORATION_FLOOR)
            .count()
    };
    // A UA switcher's rewrite counts once here too: in its trace's modality
    // (navigator.userAgent, as summed) or in its GREASE brand's, the trace
    // adding nothing, whichever corroborates. Reporting the trace beside the
    // brand never weakens the gate.
    let gate_of = |client: u32, net: u32| {
        let modalities = [("client", client), ("net", net)];
        match rewrite_brand {
            Some(brand) if corroborating(&modalities) < 2 => {
                let in_brand = [
                    ("client", client - UA_CONFLICT),
                    ("net", net - brand.saturating_sub(UA_CONFLICT) + brand),
                ];
                if corroborating(&in_brand) >= 2 {
                    in_brand
                } else {
                    modalities
                }
            }
            _ => modalities,
        }
    };
    let client_points = automation + contradiction + folded[0] + browser_risk;
    let mut net_points = protocol_mismatch + folded[1];
    if undecided {
        // As `merge` judges whether the rest blocks without the SYN: before
        // the header-OS lies fold into it.
        let without = net_points - syn_points;
        let blocks_without = action_for(
            (raw - syn_points as i64 + (folded[0] + folded[1]) as i64).clamp(0, 100) as u32,
        ) == "review_block"
            && (corroborating(&gate_of(client_points, without)) >= 2 || cli.webdriver);
        net_points = without - if blocks_without { 0 } else { transport_points };
    }
    let modalities = gate_of(client_points, net_points);
    let gated = action_for(bot_score) == "review_block"
        && corroborating(&modalities) < 2
        && !cli.webdriver
        && !crafted_syn;
    let final_action = if gated {
        "challenge"
    } else {
        action_for(bot_score)
    };

    if reasons.is_empty() {
        reasons.push("no risk signals".into());
    }

    let signals = reasons
        .iter()
        .map(|reason| crate::bot_score::detection_signal(reason))
        .collect();
    let mut evidence_families = Vec::new();
    if srv.fp_exact || srv.protocol == "h3" {
        evidence_families.push("transport".to_owned());
    }
    if srv.rtt_exact || srv.ws_rtt_valid {
        evidence_families.push("rtt".to_owned());
    }
    if hello_seen {
        evidence_families.push("tls".to_owned());
    }
    if srv.geo_bucket.is_some() {
        evidence_families.push("geo".to_owned());
    }
    if !cli.ua.is_empty() || !cli.platform.is_empty() {
        evidence_families.push("browser".to_owned());
    }
    let evidence_confidence = crate::bot_score::evidence_confidence(
        evidence_families.len(),
        // As `ServerSignals::may_have_missed`.
        srv.capture_degraded
            && !(srv.fp_exact && (srv.rtt_exact || srv.ws_rtt_valid))
            && final_action == "allow",
    );
    let insufficient_evidence = evidence_families.len() < 2;
    Risk {
        bot_score,
        site_risk: crate::bot_score::contextual_site_risk(bot_score, network_risk),
        network_risk,
        anonymity: network_risk,
        anonymity_flags,
        browser_risk,
        protocol_mismatch_score: protocol_mismatch,
        temporal_drift_score: 0,
        automation_score: automation,
        contradiction_score: contradiction,
        confidence: confidence.into(),
        evidence_confidence: evidence_confidence.into(),
        evidence_families,
        insufficient_evidence,
        final_action: final_action.into(),
        reasons,
        signals,
        modalities: modalities.into_iter().filter(|&(_, p)| p > 0).collect(),
        gated,
    }
}

/// The TCP ClientHello `/me`'s stack rules would judge (`bot_score::tcp_hello`):
/// this connection's own (`ja4` is exact-only here), or over HTTP/3 the page
/// load's `/ws` one under an `expected_h3` or iOS Safari 18+ UA.
fn tcp_hello(srv: &ServerObserved, expected_h3: bool) -> Option<crate::bot_score::TcpHello<'_>> {
    if let Some(ja4) = srv.ja4.as_deref().filter(|j| j.starts_with('t')) {
        return Some(crate::bot_score::TcpHello {
            ja4,
            non_chromium_suites: srv.tls_non_chromium_suites,
            grease: srv.tls_grease != Some(false),
            marks: srv.tls_marks,
            legacy: srv.tls_legacy_suites,
            own: true,
        });
    }
    srv.sibling_hello
        .as_ref()
        .filter(|_| h3_judged(srv, expected_h3))
        .map(crate::bot_score::TcpHello::sibling)
}

/// An HTTP/3 request under an `expected_h3` or iOS Safari 18+ UA, whose
/// `/ws` hello and QUIC stack `/me` judges (`bot_score::quic_stack_scored`).
fn h3_judged(srv: &ServerObserved, expected_h3: bool) -> bool {
    srv.protocol == "h3"
        && (expected_h3
            || srv
                .user_agent
                .as_deref()
                .is_some_and(crate::stack_fp::safari_h3_judged))
}

/// Timezone-vs-country and geo-floor checks delegate to the single source of
/// truth in [`crate::geo_rtt`].

// ===========================================================================
// Temporal linkage (drift-tolerant, in-memory, short retention)
// ===========================================================================

/// Group hashes used for similarity comparison.
#[derive(Clone)]
pub struct GroupSig {
    pub device_core: String,
    pub network: String,
    pub protocol: String,
    /// The ClientHello's ALPN and [`tls_stable_key`]; `None` when no
    /// ClientHello of this connection was captured.
    pub tls: Option<String>,
    pub browser: String,
    pub runtime: String,
}

/// The part of a JA4 one browser keeps from hello to hello: JA4_a without its
/// extension count (version, SNI, cipher count, first ALPN) and the JA4_b cipher
/// hash. PSK resumption adds an extension (full Chrome 155 fresh
/// t13d1518h2_8daaf6152771_4980c97edce0, resumed t13d1519h2_8daaf6152771_3d1b1b7bef36)
/// and Chrome field trials add 0x12e0, so the raw print flips between two loads.
/// The price: a stack that copies Chrome's ciphers and ALPN but not its
/// extensions is not drift here either.
fn tls_stable_key(ja4: &str) -> Option<String> {
    Some(format!(
        "{}{}_{}",
        ja4.get(..6)?,
        ja4.get(8..10)?,
        ja4.split('_').nth(1)?
    ))
}

struct StoredObs {
    ts: u64,
    sig: GroupSig,
}

/// Recent observations keyed by IP-prefix window. This is NOT a global identity
/// graph and does NOT attempt cross-site or cross-reset re-identification — it
/// reports drift-tolerant linkage within a short window; nothing is scored from it.
pub struct TemporalStore {
    by_key: DashMap<String, Mutex<VecDeque<StoredObs>>>,
}

const MAX_TEMPORAL_KEYS: usize = 100_000;
/// Observations compared per key.
const MAX_PER_KEY: usize = 5;

impl Default for TemporalStore {
    fn default() -> Self {
        TemporalStore {
            by_key: DashMap::new(),
        }
    }
}

impl TemporalStore {
    /// Compare the new signature against recent ones for the same key, record it,
    /// and return prior count + closest match % + drift bucket.
    pub fn link(&self, key: &str, sig: &GroupSig, retention_secs: u64) -> Temporal {
        let now = now_secs();
        if self.by_key.len() >= MAX_TEMPORAL_KEYS && !self.by_key.contains_key(key) {
            // Under a flood of concurrently-active keys, preserve the memory cap
            // and fail open for a new key rather than growing without bound. A
            // task sweeps every few seconds; here it would cost each request.
            return Temporal {
                prior_observations: 0,
                closest_prior_match_pct: 0,
                drift_score: "low".into(),
            };
        }
        let entry = self
            .by_key
            .entry(key.to_owned())
            .or_insert_with(|| Mutex::new(VecDeque::new()));
        let mut q = entry.lock().unwrap();
        // evict stale
        while let Some(front) = q.front() {
            if now.saturating_sub(front.ts) > retention_secs {
                q.pop_front();
            } else {
                break;
            }
        }
        let prior = q.len() as u32;
        let best = q
            .iter()
            .map(|o| similarity(&o.sig, sig))
            .fold(0.0_f64, f64::max);
        let closest_pct = (best * 100.0).round() as u32;
        // bound memory per key
        if q.len() >= MAX_PER_KEY {
            q.pop_front();
        }
        q.push_back(StoredObs {
            ts: now,
            sig: sig.clone(),
        });

        // Drift: high closeness + a stable core = low drift. No prior = unknown→low.
        let drift = if prior == 0 || closest_pct >= 80 {
            "low"
        } else if closest_pct >= 50 {
            "medium"
        } else {
            "high"
        };

        Temporal {
            prior_observations: prior,
            closest_prior_match_pct: closest_pct,
            drift_score: drift.into(),
        }
    }

    /// Drops what has left the window, traffic or not (15
    /// minutes by default): the observations older than it, and the keys left
    /// without one.
    pub fn sweep(&self, now: u64, retention_secs: u64) {
        self.by_key.retain(|_, queue| {
            let Ok(q) = queue.get_mut() else {
                return false;
            };
            q.retain(|obs| now.saturating_sub(obs.ts) <= retention_secs);
            !q.is_empty()
        });
    }
}

/// Weighted similarity across the five fingerprint groups (each match = its
/// weight). Device-core is weighted highest (most stable), network lowest. The
/// protocol group matches when the HTTP prints agree and the TLS prints agree
/// or one side has none.
fn similarity(a: &GroupSig, b: &GroupSig) -> f64 {
    let eq = |x: &str, y: &str| if x == y { 1.0 } else { 0.0 };
    let tls = match (&a.tls, &b.tls) {
        (Some(x), Some(y)) => eq(x, y),
        _ => 1.0,
    };
    let w_core = 0.40;
    let w_browser = 0.25;
    let w_protocol = 0.15;
    let w_runtime = 0.10;
    let w_network = 0.10;
    eq(&a.device_core, &b.device_core) * w_core
        + eq(&a.browser, &b.browser) * w_browser
        + eq(&a.protocol, &b.protocol) * tls * w_protocol
        + eq(&a.runtime, &b.runtime) * w_runtime
        + eq(&a.network, &b.network) * w_network
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            secret: b"test-secret-key-0123456789".to_vec(),
            salt_version: "v1".into(),
            telemetry_enabled: true,
            js_collection_enabled: true,
            raw_retention_secs: 900,
        }
    }

    fn srv() -> ServerObserved {
        ServerObserved {
            ip: "203.0.113.5".into(),
            ip_prefix: "203.0.113.0/24".into(),
            geo_bucket: Some("DE".into()),
            rtt_ms: Some(140.0),
            mss: Some(1460),
            mtu: Some(1500),
            p0f_sig: Some("64:65535:6:MNWNNTSE:1".into()),
            http_fp: "97fdc8eb".into(),
            protocol: "h2".into(),
            h3_seen: true,
            h3_available: true,
            alpn: vec!["h2".into()],
            user_agent: Some("Mozilla/5.0 Chrome/143".into()),
            ..Default::default()
        }
    }

    #[test]
    fn tcp_batch_supersedes_noisy_observation_handshake() {
        for protocol in ["h2", "h3"] {
            for median in [142.0, 147.0, 157.0] {
                let mut s = srv();
                s.protocol = protocol.into();
                s.geo_bucket = Some("CZ".into());
                s.rtt_exact = true;
                s.rtt_ms = Some(215.0);
                s.ws_rtt_valid = true;
                s.ws_rtt_connections = 3;
                s.ws_rtt_samples = 18;
                s.ws_tcp_rtt_ms = Some(median);
                s.ws_rtt_ms = Some(154.0);
                s.ws_setup_ms = Some(160.0);
                let obs = build(
                    &cfg(),
                    &s,
                    &ClientObserved::default(),
                    &TemporalStore::default(),
                );
                assert_eq!(obs.risk.network_risk, 0, "{:?}", obs.risk.reasons);
            }
        }
    }

    /// Mirrors `bot_score::a_one_round_trip_setup_tells_a_stall_from_a_small_relay_leg`.
    #[test]
    fn a_one_round_trip_setup_tells_a_stall_from_a_small_relay_leg() {
        let us = |app: f64, setup: f64| {
            let mut s = srv();
            s.geo_bucket = Some("US".into());
            s.rtt_exact = true;
            s.rtt_ms = Some(290.0);
            s.ws_rtt_valid = true;
            s.ws_rtt_connections = 3;
            s.ws_rtt_samples = 18;
            s.ws_tcp_rtt_ms = Some(290.0);
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            let cli = ClientObserved {
                languages: "en-US,en".into(),
                timezone: "Asia/Tokyo".into(),
                ..Default::default()
            };
            build(&cfg(), &s, &cli, &TemporalStore::default()).risk
        };
        // A far direct client, stalled or not: the setup on the TCP RTT.
        for (app, setup) in [(291.0, 292.0), (375.0, 292.0)] {
            let r = us(app, setup);
            // The timezone alone: the locale finding.
            assert_eq!(r.reasons.len(), 1, "{app}: {:?}", r.reasons);
            assert!(
                r.reasons[0].starts_with("Timezone region"),
                "{:?}",
                r.reasons
            );
        }
        // A relay 85 ms from the client: its setup on the app RTT, also under
        // Nagle (the app RTT plus the server's leg).
        for setup in [377.0, 650.0] {
            let r = us(375.0, setup);
            assert!(
                r.reasons.iter().any(
                    |r| r == "WebSocket app-RTT above allowed geo range (tunnel/detour likely)"
                ),
                "{setup}: {:?}",
                r.reasons
            );
            assert!(
                r.reasons.iter().any(|r| r.contains("strongly corroborate")),
                "{setup}: {:?}",
                r.reasons
            );
        }
    }

    #[test]
    fn setup_contradiction_is_not_promoted_back_to_high_geo_penalty() {
        let mut s = srv();
        s.geo_bucket = Some("CZ".into());
        s.ws_rtt_valid = true;
        s.ws_rtt_connections = 3;
        s.ws_rtt_samples = 18;
        s.ws_tcp_rtt_ms = Some(140.0);
        s.ws_rtt_ms = Some(284.0);
        s.ws_setup_ms = Some(145.0);
        let obs = build(
            &cfg(),
            &s,
            &ClientObserved::default(),
            &TemporalStore::default(),
        );
        assert_eq!(obs.risk.network_risk, 0, "{:?}", obs.risk.reasons);
    }

    #[test]
    fn reduced_path_mtu_counts_the_ipv6_header() {
        // Tunnel DNS corroborates a clamped MSS; native IPv6 at 1500 sends
        // MSS 1440, so 1400 there is MTU 1460, not a clamp.
        let mtu_reason = |ip: &str, mss: u16| {
            let mut s = srv();
            s.ip = ip.into();
            s.mss = Some(mss);
            s.mss_exact = true;
            s.dns_resolver_hosting = true;
            build(
                &cfg(),
                &s,
                &ClientObserved::default(),
                &TemporalStore::default(),
            )
            .risk
            .reasons
            .iter()
            .any(|r| r.starts_with("Reduced path MTU"))
        };
        assert!(!mtu_reason("2001:db8::5", 1400));
        assert!(mtu_reason("2001:db8::5", 1380));
        assert!(mtu_reason("203.0.113.5", 1400));
    }

    #[test]
    fn datacenter_vpn_scores_high_not_low() {
        // A browser on a datacenter VPN exit in Austria, with an East-Asia
        // clock, passive RTT 405 ms (~2× AT's 195 ceiling → tunnel tier) and
        // tunnel DNS: every signal must count.
        let store = TemporalStore::default();
        let mut s = srv();
        s.geo_bucket = Some("AT".into());
        s.rtt_ms = Some(405.0);
        s.rtt_exact = true;
        s.datacenter = true;
        s.asn = Some("Datacamp Limited".into());
        s.dns_resolver_hosting = true;
        let cli = ClientObserved {
            languages: "ru-RU,ru".into(),
            timezone: "Asia/Tokyo".into(),
            ..Default::default()
        };
        let obs = build(&cfg(), &s, &cli, &store);
        // Extreme geo-RTT, the corroborating remote timezone, the datacenter,
        // tunnel DNS and the locale are anonymity: high, but not automation.
        assert!(
            obs.risk.anonymity >= 70,
            "anonymity was {} ({:?})",
            obs.risk.anonymity,
            obs.risk.reasons
        );
        assert_eq!(obs.risk.network_risk, obs.risk.anonymity);
        assert_eq!(obs.risk.bot_score, 0, "{:?}", obs.risk.reasons);
        assert_eq!(obs.risk.final_action, "allow");
        assert_eq!(obs.risk.site_risk.government, 76, "strong authentication");
        let joined = obs.risk.reasons.join(" | ");
        assert!(joined.contains("datacenter"), "reasons: {joined}");
        assert!(
            joined.contains("tunnel DNS") || joined.contains("hosting/VPN"),
            "reasons: {joined}"
        );
        assert!(joined.contains("tunnel/detour"), "reasons: {joined}");
    }

    #[test]
    fn the_as_name_cannot_take_the_datacenter_finding_off_the_anonymity_axis() {
        // The reason quotes the AS organisation: "storage" in its name must not
        // make it `browser.storage`, which no anonymity group takes.
        for org in ["Net Cloud Storage LLC", "Example Hosting Ltd"] {
            let mut s = srv();
            s.datacenter = true;
            s.asn = Some(org.into());
            let r = build(
                &cfg(),
                &s,
                &ClientObserved::default(),
                &TemporalStore::default(),
            )
            .risk;
            assert_eq!(
                (r.bot_score, r.anonymity),
                (0, 25),
                "{org}: {:?}",
                r.reasons
            );
            assert!(
                r.signals.iter().any(|x| x.code == "network.datacenter"
                    && x.axis == crate::bot_score::Axis::Anonymity),
                "{org}: {:?}",
                r.reasons
            );
        }
    }

    fn nl_h3_without_ws_handshakes(quic: Option<(f64, f64)>) -> ServerObserved {
        let mut s = srv();
        s.geo_bucket = Some("NL".into());
        s.protocol = "h3".into();
        s.rtt_exact = false;
        s.rtt_ms = None;
        s.rtt_ms_fallback = Some(214.0);
        s.ws_rtt_valid = true;
        // Its own path past NL's 157 ceiling, under the 197 app allowance.
        s.ws_rtt_ms = Some(180.0);
        s.ws_setup_ms = Some(182.0);
        s.ws_rtt_samples = 18;
        s.ws_tcp_window = true;
        s.quic_rtt_ms = quic;
        s
    }

    #[test]
    fn h3_quic_rtt_mirrors_the_me_rung_and_stays_out_of_the_hash() {
        let store = TemporalStore::default();
        let none = ClientObserved::default();
        let build_risk = |s: &ServerObserved| build(&cfg(), s, &none, &store);
        let without = build_risk(&nl_h3_without_ws_handshakes(None));
        let with = build_risk(&nl_h3_without_ws_handshakes(Some((214.3, 216.0))));
        assert!(
            with.risk
                .reasons
                .iter()
                .any(|r| r == "QUIC RTT above allowed geo range (tunnel/detour likely)"),
            "{:?}",
            with.risk.reasons
        );
        assert!(!with.risk.reasons.iter().any(|r| r.starts_with("H3 per-IP")));
        assert_eq!(crate::bot_score::rtt_source(&with.risk.reasons), "quic");
        assert_eq!(with.risk.network_risk, crate::geo_rtt::HIGH_GEO_RTT_PENALTY);
        assert_eq!(with.network_fp.hash, without.network_fp.hash);
        // In band: the per-IP rung stands.
        let clean = build_risk(&nl_h3_without_ws_handshakes(Some((130.0, 133.0))));
        assert_eq!(clean.risk.reasons, without.risk.reasons);
        assert!(
            clean
                .risk
                .reasons
                .iter()
                .any(|r| r.starts_with("H3 per-IP")),
            "{:?}",
            clean.risk.reasons
        );
        let mut s = nl_h3_without_ws_handshakes(Some((214.3, 216.0)));
        s.ws_tcp_rtt_ms = Some(130.0);
        let ws = build_risk(&s);
        assert!(
            !ws.risk.reasons.iter().any(|r| r.starts_with("QUIC ")),
            "{:?}",
            ws.risk.reasons
        );
        let mut s = nl_h3_without_ws_handshakes(Some((214.3, 216.0)));
        s.ws_rtt_valid = false;
        let get = build_risk(&s);
        assert!(
            !get.risk.reasons.iter().any(|r| r.starts_with("QUIC ")),
            "{:?}",
            get.risk.reasons
        );
        // A batch old enough for agreeing handshakes to have aged out.
        let mut s = nl_h3_without_ws_handshakes(Some((214.3, 216.0)));
        s.ws_tcp_window = false;
        assert_eq!(build_risk(&s).risk.reasons, without.risk.reasons);
        // Never lowers the network risk.
        for (fallback, app, setup) in [
            (Some(214.0), 154.0, 156.0),
            (Some(214.0), 180.0, 182.0),
            (Some(300.0), 300.0, 300.0),
            (Some(135.0), 300.0, 300.0),
            (None, 250.0, 230.0),
        ] {
            let mut s = nl_h3_without_ws_handshakes(None);
            s.rtt_ms_fallback = fallback;
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            let base = build_risk(&s).risk.network_risk;
            for min in [2.0, 60.0, 130.0, 160.0, 214.0, 300.0] {
                for smoothed in [min, min + 150.0, 214.0, 300.0] {
                    if smoothed < min {
                        continue;
                    }
                    s.quic_rtt_ms = Some((min, smoothed));
                    let r = build_risk(&s).risk;
                    assert!(
                        r.network_risk >= base,
                        "{fallback:?} {app} ({min}, {smoothed}): {:?}",
                        r.reasons
                    );
                }
            }
        }
    }

    #[test]
    fn h3_app_rtt_above_ceiling_flags_tunnel() {
        // A browser on a Czech VPN exit over HTTP/3: no TCP handshake of its
        // own, so rtt_exact=false and the passive geo check is disabled. The
        // per-IP page-load RTT is an inflated 868 ms, but the ACTIVE WS app-RTT
        // is 419 ms, well above Czechia's APP allowance. There is no L4/L7 gap
        // (app < fallback), so only the active app-RTT ceiling check can catch
        // it.
        let store = TemporalStore::default();
        let mut s = srv();
        s.geo_bucket = Some("CZ".into());
        s.protocol = "h3".into();
        s.rtt_exact = false;
        s.rtt_ms = None;
        s.rtt_ms_fallback = Some(868.0);
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(419.0);
        s.ws_setup_ms = None; // isolate the independent APP-ceiling path
        s.ws_rtt_samples = 6;
        let obs = build(&cfg(), &s, &ClientObserved::default(), &store);
        let joined = obs.risk.reasons.join(" | ");
        assert!(
            joined.contains("app-RTT above allowed geo range"),
            "reasons: {joined}"
        );
        assert!(
            obs.risk.network_risk >= crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
            "network_risk {}",
            obs.risk.network_risk
        );
        // Confidence is about automation evidence; a tunnel alone is not.
        assert_eq!(obs.risk.confidence, "low");
        assert!(obs.risk.anonymity_flags.contains(&"tunnel latency"));
        // A genuine Czech visitor (app-RTT in-band) stays clean.
        let mut ok = s.clone();
        ok.ws_rtt_ms = Some(130.0);
        let obs_ok = build(&cfg(), &ok, &ClientObserved::default(), &store);
        assert!(
            !obs_ok
                .risk
                .reasons
                .join(" ")
                .contains("app-RTT above allowed"),
            "in-band app-RTT must not flag"
        );
    }

    #[test]
    fn exact_ws_tcp_geo_rule_covers_cz_nl_al_over_h3() {
        fn observed(cc: &str, tcp: f64, app: f64, setup: f64) -> ServerObserved {
            let mut s = srv();
            s.geo_bucket = Some(cc.into());
            s.protocol = "h3".into();
            s.rtt_exact = false;
            s.rtt_ms = None;
            s.rtt_ms_fallback = Some(tcp);
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 6;
            s.ws_tcp_rtt_ms = Some(tcp);
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            s
        }

        let clean = build(
            &cfg(),
            &observed("CZ", 140.0, 142.0, 325.0),
            &ClientObserved::default(),
            &TemporalStore::default(),
        );
        assert!(
            !clean.risk.reasons.join(" ").contains("WebSocket TCP RTT"),
            "{:?}",
            clean.risk.reasons
        );

        for (cc, tcp, app, setup) in [
            ("NL", 584.0, 167.0, 372.0),
            ("NL", 214.0, 154.0, 345.0),
            ("AL", 677.0, 218.0, 521.0),
            ("AL", 292.0, 210.0, 507.0),
            ("AL", 238.0, 228.0, 506.0),
        ] {
            let obs = build(
                &cfg(),
                &observed(cc, tcp, app, setup),
                &ClientObserved::default(),
                &TemporalStore::default(),
            );
            assert!(
                obs.risk.network_risk >= crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
                "{cc} tcp={tcp}: risk={} reasons={:?}",
                obs.risk.network_risk,
                obs.risk.reasons
            );
            assert!(
                obs.risk
                    .reasons
                    .join(" ")
                    .contains("WebSocket TCP RTT above allowed"),
                "{:?}",
                obs.risk.reasons
            );
        }
    }

    /// The v21 mirror of the app-RTT rule takes the pings' net app RTT and
    /// the paired gap as `/me` does (`bot_score::app_rtt_penalty`), its
    /// gap tiers still capped at 24.
    #[test]
    fn app_rtt_mirror_takes_the_net_app_rtt_and_pairs() {
        let app_note = |s: &ServerObserved| {
            let obs = build(
                &cfg(),
                s,
                &ClientObserved::default(),
                &TemporalStore::default(),
            );
            let reason = obs
                .risk
                .reasons
                .iter()
                .find(|r| r.contains("app-RTT") || r.starts_with("Hidden network leg"));
            reason.map(|r| (obs.risk.network_risk, r.clone()))
        };
        let measured = |app: f64, tcp: Option<f64>| {
            let mut s = srv();
            s.geo_bucket = None;
            (s.rtt_ms, s.rtt_exact) = (None, false);
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 18;
            s.ws_rtt_ms = Some(app);
            s.ws_tcp_rtt_ms = tcp;
            s
        };
        assert_eq!(app_note(&measured(20.0, Some(9.8))), None);
        // A slow renderer: its pings say the JS time is the browser's.
        let mut slow = measured(143.6, Some(9.8));
        let proxy = "Hidden network leg: the WebSocket round trip exceeds the TCP handshake by 120-250 ms (TCP-terminating proxy)";
        assert_eq!(app_note(&slow), Some((24, proxy.into())));
        slow.ws_net_rtt_ms = Some(20.5);
        assert_eq!(app_note(&slow), None);
        // A queue built after two of the three handshakes: paired, no gap.
        let mut queue = measured(362.0, Some(51.0));
        assert_eq!(app_note(&queue).map(|(points, _)| points), Some(24));
        (queue.ws_pair_gap_ms, queue.ws_pair_ratio) = (Some(1.0), Some(1.02));
        assert_eq!(app_note(&queue), None);
        // Over a pair of two the paired values are not used.
        (queue.ws_tcp_rtt_ms, queue.ws_tcp_pair_ms) = (None, Some((50.0, 51.0)));
        assert_eq!(app_note(&queue).map(|(points, _)| points), Some(24));
        // The app-geo extreme (RO over h3, no handshake) reads the net value.
        let mut ro = measured(404.0, None);
        (ro.geo_bucket, ro.protocol) = (Some("RO".into()), "h3".into());
        assert!(app_note(&ro).is_some());
        ro.ws_net_rtt_ms = Some(150.0);
        assert_eq!(app_note(&ro), None);
    }

    /// The hidden leg in v21 as in `/me` (`bot_score::relay_leg_finding`):
    /// the same RTT codes for the same page load, beside geo-RTT only with
    /// the pings' bound, never over the h3 per-IP fallback.
    #[test]
    fn relay_leg_mirror_agrees_with_me() {
        #[derive(Clone, Copy)]
        struct Load {
            cc: Option<&'static str>,
            h3_per_ip: Option<f64>,
            ws_tcp: Option<f64>,
            app: f64,
            net: f64,
            stack: Option<f64>,
            pair: Option<(f64, f64)>,
            setup: Option<f64>,
            samples: u8,
            ping: &'static str,
        }
        const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        const RTT: [&str; 3] = ["network.geo_rtt", "network.app_rtt", "network.relay_leg"];
        let codes = |signals: &[crate::bot_score::DetectionSignal]| {
            let mut codes: Vec<&str> = signals
                .iter()
                .map(|s| s.code)
                .filter(|c| RTT.contains(c))
                .collect();
            codes.sort_unstable();
            codes
        };
        let both = |l: &Load| {
            let mut me = crate::bot_score::collect_server_signals(
                &crate::p0f_fp::P0fFp::detached(90),
                &crate::geo_rtt::GeoDb::disabled(),
                &crate::asn::AsnDb::disabled(),
                "203.0.113.7:50000".parse().unwrap(),
                if l.h3_per_ip.is_some() {
                    axum::http::Version::HTTP_3
                } else {
                    axum::http::Version::HTTP_2
                },
                None,
                Some(CHROME_UA),
                false,
                Default::default(),
                String::new(),
            );
            me.geo_cc = l.cc.map(Into::into);
            me.rtt_ms = l.h3_per_ip;
            me.ws_rtt_valid = true;
            me.ws_rtt_connections = 3;
            me.ws_rtt_samples = l.samples;
            me.ws_tcp_rtt_ms = l.ws_tcp;
            me.ws_rtt_ms = Some(l.app);
            me.ws_net_rtt_ms = Some(l.net);
            me.ws_stack_rtt_ms = l.stack;
            (me.ws_pair_gap_ms, me.ws_pair_ratio) = (l.pair.map(|p| p.0), l.pair.map(|p| p.1));
            me.ws_setup_ms = l.setup;
            me.ws_ping = l.ping;
            let me = crate::bot_score::merge(me, None, false);
            let mut v = srv();
            v.geo_bucket = l.cc.map(Into::into);
            (v.rtt_ms, v.rtt_exact) = (None, false);
            if let Some(per_ip) = l.h3_per_ip {
                (v.protocol, v.rtt_ms_fallback) = ("h3".into(), Some(per_ip));
            }
            v.ws_rtt_valid = true;
            v.ws_rtt_connections = 3;
            v.ws_rtt_samples = l.samples;
            v.ws_tcp_rtt_ms = l.ws_tcp;
            v.ws_rtt_ms = Some(l.app);
            v.ws_net_rtt_ms = Some(l.net);
            v.ws_stack_rtt_ms = l.stack;
            (v.ws_pair_gap_ms, v.ws_pair_ratio) = (l.pair.map(|p| p.0), l.pair.map(|p| p.1));
            v.ws_setup_ms = l.setup;
            v.ws_ping = l.ping;
            let risk = score(&v, &ClientObserved::default());
            (me, risk)
        };
        let load = Load {
            cc: None,
            h3_per_ip: None,
            ws_tcp: Some(30.0),
            app: 200.0,
            net: 200.0,
            stack: None,
            pair: Some((170.0, 6.6)),
            setup: None,
            samples: 18,
            ping: "nopong",
        };
        for (name, l, expected, v21_points) in [
            // No geo: the 25 tier, capped at 24.
            (
                "no geo",
                Load { ..load },
                &["network.relay_leg"][..],
                Some(24),
            ),
            // A renderer beside geo (IN's ceiling under the handshakes).
            (
                "beside geo, no bound",
                Load {
                    cc: Some("IN"),
                    ws_tcp: Some(65.0),
                    app: 250.0,
                    net: 250.0,
                    pair: Some((185.0, 3.8)),
                    ..load
                },
                &["network.geo_rtt"][..],
                None,
            ),
            // The setup RTT on the handshakes: a client-side stall, the
            // dampened tier stays network.app_rtt.
            (
                "setup contradicted",
                Load {
                    setup: Some(33.0),
                    ..load
                },
                &["network.app_rtt"][..],
                None,
            ),
            // A whole-browser stall: every pong after its reply (`late`),
            // so the pings bound nothing.
            (
                "beside geo, late",
                Load {
                    cc: Some("IN"),
                    ws_tcp: Some(65.0),
                    app: 250.0,
                    net: 250.0,
                    stack: Some(280.0),
                    pair: Some((185.0, 3.8)),
                    ping: "late",
                    ..load
                },
                &["network.geo_rtt"][..],
                None,
            ),
            // Handshakes below Germany's floor, pings bounding the leg.
            (
                "beside geo, bound",
                Load {
                    cc: Some("DE"),
                    ws_tcp: Some(8.0),
                    app: 180.0,
                    net: 180.0,
                    stack: Some(170.0),
                    pair: Some((172.0, 22.5)),
                    samples: 6,
                    ping: "relay_far",
                    ..load
                },
                &["network.geo_rtt", "network.relay_leg"][..],
                None,
            ),
            // The 15 tier promoted by the app RTT's extremeness.
            (
                "proxy",
                Load {
                    cc: Some("DE"),
                    ws_tcp: Some(185.9),
                    app: 479.5,
                    net: 451.6,
                    stack: Some(441.6),
                    pair: Some((256.0, 2.35)),
                    setup: Some(489.3),
                    ping: "relay",
                    ..load
                },
                &["network.geo_rtt", "network.relay_leg"][..],
                Some(30),
            ),
            // The h3 per-IP baseline: never a hidden leg.
            (
                "untrusted h3",
                Load {
                    cc: Some("AT"),
                    h3_per_ip: Some(137.0),
                    ws_tcp: None,
                    app: 284.0,
                    net: 284.0,
                    pair: None,
                    setup: Some(286.6),
                    samples: 6,
                    ..load
                },
                &["network.app_rtt"][..],
                None,
            ),
            (
                "no tier",
                Load {
                    cc: Some("DE"),
                    ws_tcp: Some(140.0),
                    app: 150.0,
                    net: 150.0,
                    pair: Some((10.0, 1.07)),
                    ..load
                },
                &[][..],
                None,
            ),
        ] {
            let (me, risk) = both(&l);
            assert_eq!(codes(&me.signals), expected, "{name}: /me {:?}", me.reasons);
            assert_eq!(
                codes(&risk.signals),
                expected,
                "{name}: v21 {:?}",
                risk.reasons
            );
            assert_eq!(
                me.server.relay_leg.is_some(),
                expected.contains(&"network.relay_leg"),
                "{name}"
            );
            if let Some(points) = v21_points {
                let mut alone = l;
                alone.cc = None;
                if points == 30 {
                    // Promoted: keep the country, drop the geo finding.
                    alone.cc = Some("DE");
                    alone.ws_tcp = Some(140.0);
                    alone.pair = Some((311.6, 3.2));
                    alone.stack = None;
                }
                let (_, risk) = both(&alone);
                assert!(
                    risk.reasons
                        .iter()
                        .any(|r| r.starts_with("Hidden network leg")),
                    "{name}: {:?}",
                    risk.reasons
                );
                assert_eq!(risk.network_risk, points, "{name}: {:?}", risk.reasons);
            }
        }
        // Without the observation's ping fields (the Default `""`): no
        // ping, the same points.
        let mut quiet = srv();
        (quiet.geo_bucket, quiet.rtt_ms, quiet.rtt_exact) = (None, None, false);
        quiet.ws_rtt_valid = true;
        quiet.ws_rtt_samples = 18;
        quiet.ws_tcp_rtt_ms = Some(30.0);
        quiet.ws_rtt_ms = Some(200.0);
        assert_eq!(quiet.ws_ping, "");
        let risk = score(&quiet, &ClientObserved::default());
        let leg = risk
            .reasons
            .iter()
            .find(|r| r.starts_with("Hidden network leg"))
            .expect("the leg");
        assert!(leg.ends_with("(proxy relay near server)"), "{leg}");
        assert_eq!(risk.network_risk, 24);
    }

    #[test]
    fn app_rtt_mirror_reads_a_lagged_batch_less_the_lag() {
        let notes = |s: &ServerObserved| {
            build(
                &cfg(),
                s,
                &ClientObserved::default(),
                &TemporalStore::default(),
            )
            .risk
            .reasons
            .join(" ")
        };
        let measured = |app: f64, tcp: Option<f64>| {
            let mut s = srv();
            s.geo_bucket = None;
            (s.rtt_ms, s.rtt_exact) = (None, false);
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 18;
            s.ws_rtt_ms = Some(app);
            s.ws_tcp_rtt_ms = tcp;
            s
        };
        let mut slow = measured(143.6, Some(9.8));
        let mut ro = measured(404.0, None);
        (ro.geo_bucket, ro.protocol) = (Some("RO".into()), "h3".into());
        let mut fallback = measured(180.0, None);
        (fallback.geo_bucket, fallback.protocol) = (Some("NL".into()), "h3".into());
        (fallback.rtt_ms_fallback, fallback.ws_setup_ms) = (Some(214.0), Some(182.0));
        // Each finding stands while its time less the server's lag still clears
        // the bar (13.8, 174 and 13 ms past it), and goes where the lag could
        // have made it.
        for (s, note, gone) in [
            (&mut slow, "Hidden network leg", 30.0),
            (&mut ro, "app-RTT", 200.0),
            (
                &mut fallback,
                "per-IP TCP RTT and token-bound setup RTT",
                30.0,
            ),
        ] {
            assert!(notes(s).contains(note), "{}", notes(s));
            s.ws_rtt_lag_ms = 10.0;
            assert!(notes(s).contains(note), "{}", notes(s));
            s.ws_rtt_lag_ms = gone;
            assert!(!notes(s).contains(note), "{}", notes(s));
        }
        // The setup's own lag reads the setup less it, not the app RTT.
        let corroborated = "per-IP TCP RTT and token-bound setup RTT";
        fallback.ws_rtt_lag_ms = 0.0;
        assert!(notes(&fallback).contains(corroborated));
        fallback.ws_setup_lag_ms = 30.0;
        assert!(!notes(&fallback).contains(corroborated));
        slow.ws_rtt_lag_ms = 0.0;
        slow.ws_setup_lag_ms = 500.0;
        assert!(
            notes(&slow).contains("Hidden network leg"),
            "{}",
            notes(&slow)
        );
        // Lag only adds: below the floor still counts.
        let mut near = measured(20.0, None);
        near.geo_bucket = Some("DE".into());
        near.ws_rtt_lag_ms = 500.0;
        assert!(
            notes(&near).contains("app-RTT below geo floor"),
            "{}",
            notes(&near)
        );
    }

    /// Mirrors `bot_score::reported_h3_fallback_plus_setup_catches_vpn_when_ws_tcp_capture_is_missing`.
    #[test]
    fn h3_fallback_tcp_needs_token_bound_setup_corroboration() {
        let risk = |cc: &str, per_ip: f64, app: f64, setup: f64| {
            let mut s = srv();
            s.geo_bucket = Some(cc.into());
            s.protocol = "h3".into();
            s.rtt_exact = false;
            s.rtt_ms = None;
            s.rtt_ms_fallback = Some(per_ip);
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 6;
            s.ws_tcp_rtt_ms = None;
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            build(
                &cfg(),
                &s,
                &ClientObserved::default(),
                &TemporalStore::default(),
            )
            .risk
        };
        // Its own /ws path past the ceiling, the setup on it: NL at 180 ms, a
        // full tunnel claiming AL at 238.
        for (cc, per_ip, app, setup) in [("NL", 214.0, 180.0, 182.0), ("AL", 238.0, 238.5, 240.0)] {
            // One per-IP handshake, possibly a neighbour's: moderate (mirrors /me).
            let r = risk(cc, per_ip, app, setup);
            assert_eq!(
                r.network_risk,
                crate::geo_rtt::UNCONFIRMED_RTT_PENALTY,
                "{cc}: {:?}",
                r.reasons
            );
            assert!(
                r.reasons
                    .join(" ")
                    .contains("per-IP TCP RTT and token-bound setup RTT"),
                "{cc}: {:?}",
                r.reasons
            );
        }
        // An NL VPN: its own path (app 154 ms) in NL's band, with a setup of
        // one round trip or one under Nagle.
        for setup in [156.0, 345.0] {
            let r = risk("NL", 214.0, 154.0, setup);
            assert_eq!(r.network_risk, 0, "{setup}: {:?}", r.reasons);
            assert!(!r.reasons.join(" ").contains("RTT"), "{:?}", r.reasons);
        }
    }

    /// Mirrors `bot_score::the_h3_per_ip_fallback_never_reaches_the_timezone_bonus`.
    #[test]
    fn the_h3_per_ip_fallback_never_reaches_the_timezone_bonus() {
        // A slow own path (185 ms against CZ's 170 ceiling), and the clean 142
        // ms one with a setup of one round trip and one under Nagle (325).
        for (app, setup, fallback) in [
            (185.0, 187.0, true),
            (142.0, 143.0, false),
            (142.0, 325.0, false),
        ] {
            let mut s = srv();
            s.geo_bucket = Some("CZ".into());
            s.protocol = "h3".into();
            s.rtt_exact = false;
            s.rtt_ms = None;
            s.rtt_ms_fallback = Some(200.0);
            s.ws_rtt_valid = true;
            s.ws_rtt_connections = 3;
            s.ws_rtt_samples = 18;
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            let cli = ClientObserved {
                languages: "en-US,en".into(),
                timezone: "Asia/Tokyo".into(),
                ..Default::default()
            };
            let obs = build(&cfg(), &s, &cli, &TemporalStore::default());
            assert!(obs.risk.anonymity < 45, "{:?}", obs.risk.reasons);
            assert!(obs.risk.site_risk.financial < 51, "{:?}", obs.risk.reasons);
            assert!(
                !obs.risk
                    .reasons
                    .iter()
                    .any(|r| r.contains("strongly corroborate")),
                "{:?}",
                obs.risk.reasons
            );
            assert_eq!(
                obs.risk.reasons.iter().any(|r| r.starts_with("H3 per-IP")),
                fallback,
                "{app}/{setup}: {:?}",
                obs.risk.reasons
            );
        }
    }

    #[test]
    fn two_agreeing_ws_handshakes_score_like_the_median() {
        let mut s = srv();
        s.geo_bucket = Some("NL".into());
        s.protocol = "h3".into();
        s.rtt_exact = false;
        s.rtt_ms = None;
        s.rtt_ms_fallback = Some(214.0);
        s.ws_rtt_valid = true;
        s.ws_rtt_samples = 18;
        s.ws_tcp_pair_ms = Some((214.0, 230.0));
        s.ws_rtt_ms = Some(154.0);
        s.ws_setup_ms = Some(345.0);
        let obs = build(
            &cfg(),
            &s,
            &ClientObserved::default(),
            &TemporalStore::default(),
        );
        assert!(
            obs.risk.network_risk >= crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
            "{:?}",
            obs.risk.reasons
        );
        assert!(
            obs.risk
                .reasons
                .iter()
                .any(|r| r.starts_with("WebSocket TCP pair RTT above allowed")),
            "{:?}",
            obs.risk.reasons
        );
        assert!(!obs.risk.reasons.join(" ").contains("per-IP"));
    }

    #[test]
    fn extreme_passive_rtt_plus_remote_timezone_is_high_risk() {
        let store = TemporalStore::default();
        let mut s = srv();
        s.geo_bucket = Some("RO".into());
        s.rtt_ms = Some(404.0);
        s.rtt_exact = true;
        let cli = ClientObserved {
            languages: "en-US,en".into(),
            timezone: "Asia/Tokyo".into(),
            ..Default::default()
        };

        let obs = build(&cfg(), &s, &cli, &store);
        // RTT 30 + corroborating timezone 18 (RTT cap 40) + locale 12.
        assert_eq!(obs.risk.anonymity, 52, "{:?}", obs.risk.reasons);
        assert_eq!(obs.risk.bot_score, 0, "{:?}", obs.risk.reasons);
        assert_eq!(obs.risk.final_action, "allow");
        assert_eq!(obs.risk.site_risk.financial, 51);
        assert!(
            obs.risk
                .reasons
                .iter()
                .any(|r| r.contains("strongly corroborate")),
            "{:?}",
            obs.risk.reasons
        );
    }

    #[test]
    fn clean_residential_browser_stays_allow() {
        // Same-shaped genuine visitor: German residential (not datacenter, no DNS
        // leak), in-band RTT, coherent de locale/timezone. Must stay in "allow".
        let store = TemporalStore::default();
        let mut s = srv(); // DE, rtt 140, datacenter=false by default
        s.rtt_exact = true;
        let cli = ClientObserved {
            languages: "de-DE,de".into(),
            timezone: "Europe/Berlin".into(),
            ..Default::default()
        };
        let obs = build(&cfg(), &s, &cli, &store);
        assert_eq!(
            obs.risk.final_action, "allow",
            "bot_score {}",
            obs.risk.bot_score
        );
    }

    #[test]
    fn agreed_h2_then_http11_is_a_protocol_mismatch() {
        let mut s = srv();
        // Chrome 155 headless shell / Edge 156 / Brave, fresh; curl_cffi chrome identical.
        s.ja4 = Some("t13d1516h2_8daaf6152771_806a8c22fdea".into());
        s.alpn = vec!["h2".into(), "http/1.1".into()];
        s.protocol = "h1".into();
        let obs = build(
            &cfg(),
            &s,
            &ClientObserved::default(),
            &TemporalStore::default(),
        );
        assert!(obs.risk.protocol_mismatch_score >= 35);
        assert!(
            obs.risk
                .reasons
                .iter()
                .any(|r| r.contains("then spoke HTTP/1.1"))
        );
        s.alpn = vec!["http/1.1".into()];
        let obs = build(
            &cfg(),
            &s,
            &ClientObserved::default(),
            &TemporalStore::default(),
        );
        assert!(
            !obs.risk
                .reasons
                .iter()
                .any(|r| r.contains("then spoke HTTP/1.1"))
        );
    }

    #[test]
    fn key_share_order_and_size_are_a_stack_part() {
        let mut s = srv();
        s.ja4 = Some("t13d1516h2_8daaf6152771_806a8c22fdea".into());
        let risk = |s: &ServerObserved, cli: &ClientObserved| {
            build(&cfg(), s, cli, &TemporalStore::default()).risk
        };
        let worker = ClientObserved {
            media_codecs_worker: "110101".into(),
            ..Default::default()
        };
        for bit in [
            crate::tls_fp::ISSUE_KEY_SHARE_ORDER,
            crate::tls_fp::ISSUE_KEY_SHARE_LENGTH,
        ] {
            s.tls_semantic_issues = bit;
            s.decoys_rendered = false;
            let r = risk(&s, &worker);
            assert_eq!(r.protocol_mismatch_score, 30, "{bit:#04x} {:?}", r.reasons);
            assert!(r.reasons.iter().any(|x| x.starts_with("TLS key share")));
            assert!(
                !r.reasons
                    .iter()
                    .any(|x| x.contains("violates extension semantics"))
            );
            // A TLS-inspecting proxy in front of a page that rendered.
            s.decoys_rendered = true;
            let r = risk(&s, &worker);
            assert_eq!(r.protocol_mismatch_score, 0, "{bit:#04x} {:?}", r.reasons);
            assert_eq!(r.anonymity_flags, ["TLS interception"]);
        }
        // A semantic violation is never the path's.
        s.tls_semantic_issues = crate::tls_fp::ISSUE_KEY_SHARE_INVALID;
        let r = risk(&s, &worker);
        assert_eq!(r.protocol_mismatch_score, 30, "{:?}", r.reasons);
        assert!(
            r.reasons
                .iter()
                .any(|x| x.contains("violates extension semantics"))
        );
        assert!(r.anonymity_flags.is_empty(), "{:?}", r.reasons);
    }

    /// `srv()` on a TCP connection whose own ClientHello has no GREASE under
    /// its Chrome UA (curl's, or a TLS-inspecting proxy's).
    fn no_grease() -> ServerObserved {
        ServerObserved {
            tls_grease: Some(false),
            ..with_hello("t13d1516h2_8daaf6152771_806a8c22fdea", "no-grease")
        }
    }

    #[test]
    fn a_foreign_tls_stack_is_one_finding_unless_a_rendered_page_says_proxy() {
        const NO_GREASE: &str = "Browser UA but TLS ClientHello has no GREASE";
        let risk = |s: &ServerObserved, cli: &ClientObserved| {
            build(&cfg(), s, cli, &TemporalStore::default()).risk
        };
        let worker = ClientObserved {
            media_codecs_worker: "110101".into(),
            ..Default::default()
        };
        let stack_points = |r: &Risk| {
            r.reasons
                .iter()
                .any(|x| x.starts_with(NO_GREASE))
                .then_some(r.protocol_mismatch_score)
        };
        // No page behind it, or no worker answering: the client's own stack.
        let s = no_grease();
        let r = risk(&s, &worker);
        assert_eq!(stack_points(&r), Some(20), "{:?}", r.reasons);
        assert_eq!(
            crate::bot_score::detection_signal(&r.reasons[0]).code,
            "protocol.tls_fingerprint"
        );
        let rendered = ServerObserved {
            decoys_rendered: true,
            ..no_grease()
        };
        let r = risk(&rendered, &ClientObserved::default());
        assert_eq!(stack_points(&r), Some(20), "{:?}", r.reasons);

        // A page a CSS engine laid out, a worker that answered, nothing else
        // against the browser: a TLS-inspecting proxy, anonymity only.
        let r = risk(&rendered, &worker);
        assert_eq!((r.bot_score, r.protocol_mismatch_score), (0, 0));
        assert_eq!(r.anonymity_flags, ["TLS interception"]);
        let reason = r
            .reasons
            .iter()
            .find(|x| x.starts_with("Intercepting proxy"))
            .unwrap();
        assert!(reason.contains(NO_GREASE), "{reason}");
        assert_eq!(
            crate::bot_score::detection_signal(reason).code,
            "network.interception"
        );

        // Anything else against the browser keeps it automation.
        let webdriver = ClientObserved {
            webdriver: true,
            ..worker.clone()
        };
        let r = risk(&rendered, &webdriver);
        assert_eq!(stack_points(&r), Some(20), "{:?}", r.reasons);
        assert!(r.anonymity_flags.is_empty(), "{:?}", r.reasons);
        let missing = ServerObserved {
            fetch_metadata_missing: true,
            ..rendered.clone()
        };
        let r = risk(&missing, &worker);
        assert_eq!(stack_points(&r), Some(30), "{:?}", r.reasons);
        // Neither OPFS nor WebRTC: against a Chrome UA, as `/me`'s OPFS rule
        // is; not against Safari, which `/me` holds to no OPFS rule.
        let bare = ClientObserved {
            capabilities: "000".into(),
            ..worker.clone()
        };
        let r = risk(&rendered, &bare);
        assert_eq!(stack_points(&r), Some(20), "{:?}", r.reasons);
        assert!(r.anonymity_flags.is_empty(), "{:?}", r.reasons);
        let safari = ServerObserved {
            user_agent: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15".into()),
            ..rendered.clone()
        };
        let r = risk(&safari, &bare);
        assert_eq!(r.protocol_mismatch_score, 0, "{:?}", r.reasons);
        assert_eq!(r.anonymity_flags, ["TLS interception"], "{:?}", r.reasons);

        // What the proxy may cause itself neither cancels nor folds into it:
        // a POST without Origin, a stripped Accept-Language.
        let no_origin = ServerObserved {
            fetch_metadata_conflict: Some(crate::bot_score::POST_WITHOUT_ORIGIN_REASON),
            ..rendered.clone()
        };
        let r = risk(&no_origin, &worker);
        assert_eq!(r.protocol_mismatch_score, 10, "{:?}", r.reasons);
        assert_eq!(r.anonymity_flags, ["TLS interception"]);
        let stripped = ServerObserved {
            accept_language_absent: true,
            ..rendered.clone()
        };
        let english = ClientObserved {
            languages: "en-US".into(),
            ..worker.clone()
        };
        let r = risk(&stripped, &english);
        assert_eq!(r.contradiction_score, 12, "{:?}", r.reasons);
        assert_eq!(r.protocol_mismatch_score, 0, "{:?}", r.reasons);
        assert_eq!(r.anonymity_flags, ["TLS interception"]);

        // Interception confirms a clamped MSS only beside the interceptor's
        // own SYN, as in `merge`: with the UA's OS in the SYN (a Windows
        // stack's VPN label under a Windows UA) it runs on the device and
        // the clamp may be the carrier's; a Linux stack under that UA is
        // another machine's, and its reduced MTU counts.
        let windows = ServerObserved {
            user_agent: Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36".into()),
            mss: Some(1380),
            mss_exact: true,
            p0f_label: Some("WINDOWS_VPN"),
            ..rendered.clone()
        };
        let r = risk(&windows, &worker);
        assert_eq!(r.anonymity_flags, ["TLS interception"], "{:?}", r.reasons);
        let linux = ServerObserved {
            p0f_label: Some("UNIX_VPN"),
            ..windows
        };
        let r = risk(&linux, &worker);
        assert_eq!(r.bot_score, 0, "{:?}", r.reasons);
        assert_eq!(
            r.anonymity_flags,
            ["TLS interception", "reduced MTU"],
            "{:?}",
            r.reasons
        );
        assert_eq!(r.anonymity, 10, "{:?}", r.reasons);
    }

    #[test]
    fn the_tcp_stack_rules_judge_only_a_hello_me_would() {
        let risk = |s: &ServerObserved| {
            build(
                &cfg(),
                s,
                &ClientObserved::default(),
                &TemporalStore::default(),
            )
            .risk
        };
        // A semantic finding already judged the hello: no stack part beside it.
        let h1_only = ServerObserved {
            alpn: vec!["http/1.1".into()],
            ..no_grease()
        };
        let r = risk(&h1_only);
        assert_eq!(r.protocol_mismatch_score, 35, "{:?}", r.reasons);
        assert!(!r.reasons.iter().any(|x| x.contains("GREASE")));
        // A UA no stack rule judges.
        let curl = ServerObserved {
            user_agent: Some("curl/8.14.1".into()),
            ..no_grease()
        };
        assert_eq!(risk(&curl).protocol_mismatch_score, 0);
        // Over HTTP/3 the page load's /ws hello stands in, under an
        // `expected_h3` UA only.
        let ws = crate::bot_score::SiblingHello {
            ja4: "t13d1517h1_1d37bd780c83_x".into(),
            grease: false,
            marks: None,
            legacy: 0,
            non_chromium_suites: true,
            captured_at: 0,
        };
        let h3 = ServerObserved {
            protocol: "h3".into(),
            ja4: Some("q13d0311h3_55b375c5d22e_653d80c3fe9d".into()),
            alpn: vec!["h3".into()],
            sibling_hello: Some(ws),
            ..srv()
        };
        let r = risk(&h3);
        assert_eq!(r.protocol_mismatch_score, 30, "{:?}", r.reasons);
        assert!(
            r.reasons[0].starts_with(
                "TLS ClientHello on this page's WebSocket connections is not Chromium's"
            ),
            "{:?}",
            r.reasons
        );
        let tcp = ServerObserved {
            protocol: "h2".into(),
            ja4: None,
            alpn: vec![],
            ..h3.clone()
        };
        assert_eq!(risk(&tcp).protocol_mismatch_score, 0);
    }

    #[test]
    fn hmac_is_deterministic_and_short() {
        let c = cfg();
        let a = c.hmac_short("device_core", "x|y|z");
        let b = c.hmac_short("device_core", "x|y|z");
        assert_eq!(a, b);
        assert_eq!(a.len(), 12);
        // different label → different hash
        assert_ne!(a, c.hmac_short("network", "x|y|z"));
        // rotating salt changes everything
        let mut c2 = cfg();
        c2.salt_version = "v2".into();
        assert_ne!(a, c2.hmac_short("device_core", "x|y|z"));
    }

    #[test]
    fn raw_high_entropy_not_in_hash_output() {
        // The displayed hash must not contain the raw value.
        let c = cfg();
        let h = c.hmac_short("gpu", "Apple M4 Secret Renderer");
        assert!(!h.contains("Apple"));
    }

    #[test]
    fn p0f_changes_network_but_not_device_core() {
        let store = TemporalStore::default();
        let cli = ClientObserved {
            platform: "Win32".into(),
            gpu: "NVIDIA".into(),
            ..Default::default()
        };
        let mut a = srv();
        a.p0f_sig = Some("64:65535:7:MSNW:1".into());
        let mut b = a.clone();
        b.p0f_sig = Some("128:64240:8:MNNS:0".into());
        let oa = build(&cfg(), &a, &cli, &store);
        let ob = build(&cfg(), &b, &cli, &store);
        assert_eq!(oa.device_core.hash, ob.device_core.hash);
        assert_ne!(oa.network_fp.hash, ob.network_fp.hash);
    }

    #[test]
    fn syn_ecn_is_shown_but_not_hashed() {
        // A Mac whose SYN asked for ECN on one load and not on the next (a
        // retransmission), while its protocol group also moved (h3 seen).
        // Hashing the bits would add a second group move: "medium" drift.
        use crate::p0f_fp::{IpLayer, SynEcn};
        let cli = ClientObserved {
            platform: "MacIntel".into(),
            gpu: "Apple M4".into(),
            ..Default::default()
        };
        let ip = |tcp_ecn| IpLayer {
            df: Some(true),
            id_zero: Some(true),
            ip_ecn: 0,
            tcp_ecn,
        };
        let first = ServerObserved {
            fp_exact: true,
            syn_ip: Some(ip(SynEcn::Classic)),
            h3_seen: false,
            ..srv()
        };
        let second = ServerObserved {
            syn_ip: Some(ip(SynEcn::Off)),
            h3_seen: true,
            ..first.clone()
        };
        let store = TemporalStore::default();
        let o1 = build(&cfg(), &first, &cli, &store);
        let o2 = build(&cfg(), &second, &cli, &store);
        assert_eq!(o1.network_fp.hash, o2.network_fp.hash);
        assert_ne!(o1.protocol_fp.hash, o2.protocol_fp.hash);
        assert_eq!(o2.temporal.prior_observations, 1);
        assert_eq!(o2.temporal.drift_score, "low");
        assert_eq!(o2.risk.temporal_drift_score, 0);
        assert_eq!(o1.network_fp.components["syn_ip"]["tcp_ecn"], "classic");
        assert_eq!(o2.network_fp.components["syn_ip"]["tcp_ecn"], "off");
        // The same two moves through a hashed network field are "medium".
        let moved = ServerObserved {
            p0f_sig: Some("64:65535:6:MNWNNTSE:0".into()),
            ..second
        };
        let store = TemporalStore::default();
        build(&cfg(), &first, &cli, &store);
        assert_eq!(
            build(&cfg(), &moved, &cli, &store).temporal.drift_score,
            "medium"
        );
    }

    #[test]
    fn unrelated_devices_in_same_prefix_do_not_create_drift() {
        let store = TemporalStore::default();
        let a = ClientObserved {
            platform: "Win32".into(),
            gpu: "NVIDIA".into(),
            ..Default::default()
        };
        let b = ClientObserved {
            platform: "MacIntel".into(),
            gpu: "Apple M4".into(),
            ..Default::default()
        };
        let first = build(&cfg(), &srv(), &a, &store);
        let second = build(&cfg(), &srv(), &b, &store);
        assert_eq!(first.temporal.prior_observations, 0);
        assert_eq!(second.temporal.prior_observations, 0);
        assert_eq!(second.temporal.drift_score, "low");
    }

    #[test]
    fn platform_tokens_inside_other_tokens_agree_with_me() {
        for (value, family) in [
            (
                "Mozilla/5.0 (Mobile; Nokia_8110_4G; rv:48.0) Gecko/48.0 Firefox/48.0 KAIOS/2.5",
                "linux",
            ),
            ("X11; CrOS x86_64", "chromeos"),
            ("Microsoft Office/16.0 (Macintosh; Mac OS X 10_15_7)", "mac"),
            ("MyApp/1 CFNetwork/1410 Darwin/22.6.0", "mac"),
            ("Win32", "win"),
            ("Windows", "win"),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
                "mac",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
                "linux",
            ),
        ] {
            assert_eq!(plat_family(value), family, "{value}");
        }
    }

    #[test]
    fn a_mac_app_ua_without_a_windows_token_is_no_platform_conflict() {
        for ua in [
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) MyApp/3.1 Darwin/23.2.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Twine/2.6.2 Chrome/120.0.6099.291 Electron/28.2.1 Safari/537.36",
        ] {
            let mut s = srv();
            s.user_agent = Some(ua.into());
            let cli = ClientObserved {
                ua: ua.into(),
                platform: "MacIntel".into(),
                uach_platform: "macOS".into(),
                ..Default::default()
            };
            let obs = build(&cfg(), &s, &cli, &TemporalStore::default());
            assert_eq!(
                obs.risk.contradiction_score, 0,
                "{ua}: {:?}",
                obs.risk.reasons
            );
        }
    }

    #[test]
    fn android_linux_platform_pair_is_not_a_contradiction() {
        let store = TemporalStore::default();
        let mut s = srv();
        s.user_agent = Some("Mozilla/5.0 (Linux; Android 15) Chrome/143.0 Mobile".into());
        let cli = ClientObserved {
            ua: s.user_agent.clone().unwrap(),
            platform: "Linux armv8l".into(),
            uach_platform: "Android".into(),
            ..Default::default()
        };
        let obs = build(&cfg(), &s, &cli, &store);
        assert_eq!(obs.risk.contradiction_score, 0, "{:?}", obs.risk.reasons);
    }

    #[test]
    fn a_chromebook_platform_triple_is_not_a_contradiction() {
        let ua = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let mut s = srv();
        s.user_agent = Some(ua.into());
        let observe = |platform: &str, uach_platform: &str| {
            let cli = ClientObserved {
                ua: ua.into(),
                platform: platform.into(),
                uach_platform: uach_platform.into(),
                ..Default::default()
            };
            build(&cfg(), &s, &cli, &TemporalStore::default()).risk
        };
        for platform in ["Linux x86_64", "Linux aarch64"] {
            for uach in ["Chrome OS", "Chromium OS"] {
                let risk = observe(platform, uach);
                assert_eq!(
                    risk.contradiction_score, 0,
                    "{platform} {uach}: {:?}",
                    risk.reasons
                );
            }
        }
        // As in `/me`, a UA-CH saying Linux under a CrOS UA still conflicts.
        assert_eq!(observe("Linux x86_64", "Linux").contradiction_score, 15);
    }

    #[test]
    fn gpu_platform_check_matches_the_me_scorer() {
        let store = TemporalStore::default();
        let drawn = |platform: &str, gpu: &str, worker: &str| {
            let mut srv = srv();
            srv.user_agent = Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36".into());
            let cli = ClientObserved {
                platform: platform.into(),
                gpu: gpu.into(),
                gpu_worker: worker.into(),
                ..Default::default()
            };
            build(&cfg(), &srv, &cli, &store).risk.contradiction_score
        };
        let observe = |platform: &str, gpu: &str| {
            let cli = ClientObserved {
                platform: platform.into(),
                gpu: gpu.into(),
                ..Default::default()
            };
            build(&cfg(), &srv(), &cli, &store).risk.contradiction_score
        };
        let d3d = "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)";
        let metal = "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)";
        // Not only Apple GPUs: Direct3D under a Mac, Metal under Windows.
        assert_eq!(observe("MacIntel", d3d), 15);
        assert_eq!(observe("Win32", metal), 15);
        assert_eq!(observe("Win32", d3d), 0);
        assert_eq!(observe("MacIntel", metal), 0);
        // A page that names another GPU than its worker is judged by the
        // worker's; one that withholds it claims nothing.
        assert_eq!(drawn("Win32", metal, d3d), 20);
        assert_eq!(drawn("Win32", d3d, metal), 35);
        assert_eq!(drawn("Win32", "WebKit WebGL", d3d), 0);
        assert_eq!(drawn("Win32", d3d, d3d), 0);
        // Snapdragon laptops run Adreno on Windows.
        assert_eq!(
            observe(
                "Win32",
                "ANGLE (Qualcomm, Adreno (TM) X1-85 Direct3D11 vs_5_0 ps_5_0, D3D11)"
            ),
            0
        );
    }

    #[test]
    fn gpu_api_check_matches_the_me_scorer() {
        let store = TemporalStore::default();
        let d3d = "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)";
        let metal = "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)";
        let observe = |ua: &str, platform: &str, gpu: &str, webgpu_vendor: &str| {
            let mut s = srv();
            s.user_agent = Some(ua.into());
            let cli = ClientObserved {
                platform: platform.into(),
                gpu: gpu.into(),
                webgpu: "1".into(),
                webgpu_vendor: webgpu_vendor.into(),
                ..Default::default()
            };
            build(&cfg(), &s, &cli, &store)
        };
        let chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
        let obs = observe(chrome, "Win32", d3d, "apple");
        assert_eq!(obs.risk.contradiction_score, 15, "{:?}", obs.risk.reasons);
        assert!(
            obs.risk
                .signals
                .iter()
                .any(|x| x.code == "consistency.gpu_api"),
            "{:?}",
            obs.risk.signals
        );
        assert_eq!(
            observe(chrome, "Win32", d3d, "").risk.contradiction_score,
            0
        );
        assert_eq!(
            observe(chrome, "Win32", d3d, "nvidia")
                .risk
                .contradiction_score,
            0
        );
        assert_eq!(
            observe(safari, "MacIntel", "Apple GPU", "amd")
                .risk
                .contradiction_score,
            0
        );
        assert_eq!(
            observe(safari, "MacIntel", metal, "nvidia")
                .risk
                .contradiction_score,
            0
        );
        // Metal under Win32 is the platform finding; the adapter adds nothing.
        let obs = observe(chrome, "Win32", metal, "nvidia");
        assert_eq!(obs.risk.contradiction_score, 15, "{:?}", obs.risk.reasons);
        assert!(
            !obs.risk
                .signals
                .iter()
                .any(|x| x.code == "consistency.gpu_api"),
            "{:?}",
            obs.risk.signals
        );
        // Never hashed: no drift input.
        assert_eq!(
            observe(chrome, "Win32", d3d, "apple")
                .runtime_render_fp
                .hash,
            observe(chrome, "Win32", d3d, "").runtime_render_fp.hash
        );
    }

    #[test]
    fn codecless_engine_under_the_chrome_brand_matches_the_me_scorer() {
        let store = TemporalStore::default();
        let mut s = srv();
        s.chrome_brand = true;
        s.user_agent = Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
                .into(),
        );
        let mut cli = ClientObserved {
            media_codecs: "010001".into(),
            media_codecs_worker: "010001".into(),
            ..Default::default()
        };
        let risk = build(&cfg(), &s, &cli, &store).risk;
        assert_eq!(risk.contradiction_score, 15, "{:?}", risk.reasons);
        assert!(
            risk.signals
                .iter()
                .any(|x| x.code == "consistency.media_codecs"),
            "{:?}",
            risk.signals
        );
        // An older probe sends no worker view.
        cli.media_codecs_worker = String::new();
        assert_eq!(build(&cfg(), &s, &cli, &store).risk.contradiction_score, 0);
    }

    #[test]
    fn missing_os_fonts_match_the_me_scorer_and_count_once() {
        use crate::bot_score::{OsFonts, WINDOWS_FONTS_REASON};
        let mut s = srv();
        s.user_agent = Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
                .into(),
        );
        let observe = |platform: &str, uach_platform: &str, present: bool| ClientObserved {
            platform: platform.into(),
            uach_platform: uach_platform.into(),
            fonts: OsFonts {
                checked: "windows".into(),
                present,
            },
            ..Default::default()
        };
        let fonts_reason = |risk: &Risk| risk.reasons.iter().any(|r| r == WINDOWS_FONTS_REASON);

        let risk = score(&s, &observe("Win32", "Windows", false));
        assert_eq!(risk.contradiction_score, 15, "{:?}", risk.reasons);
        assert!(fonts_reason(&risk));
        assert!(
            risk.signals
                .iter()
                .any(|x| x.code == "consistency.os_fonts"),
            "{:?}",
            risk.signals
        );
        // The platform rule already says the OS is not Windows.
        let risk = score(&s, &observe("Linux x86_64", "", false));
        assert_eq!(risk.contradiction_score, 15, "{:?}", risk.reasons);
        assert!(!fonts_reason(&risk));
        // So does the worker's, behind an overridden page.
        let mut overridden = observe("Win32", "Windows", false);
        overridden.worker_platform = Some("Linux x86_64".into());
        let risk = score(&s, &overridden);
        assert_eq!(risk.contradiction_score, 20, "{:?}", risk.reasons);
        assert!(!fonts_reason(&risk));
        // The browser itself, in a shared worker: one finding, more points.
        let mut own = overridden.clone();
        own.shared_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36".into();
        let risk = score(&s, &own);
        assert_eq!(risk.contradiction_score, 45, "{:?}", risk.reasons);
        // Edge on Android asking for desktop sites: no lie, so no override,
        // and it cancels nothing.
        let mut desktop = observe("Win32", "Windows", true);
        desktop.shared_ua = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36".into();
        desktop.media_codecs_worker = "111101".into();
        let mut relayed = s.clone();
        relayed.p0f_label = Some("UNIX_OK");
        relayed.decoys_rendered = true;
        let codes = |risk: &Risk| risk.signals.iter().map(|x| x.code).collect::<Vec<_>>();
        let risk = score(&relayed, &desktop);
        assert_eq!(codes(&risk), ["network.tcp_relay"], "{:?}", risk.reasons);
        // A DevTools client alone is allowed: a developer has one too.
        let mut attached = observe("Win32", "Windows", true);
        attached.devtools_client = true;
        let risk = score(&s, &attached);
        assert_eq!((risk.bot_score, risk.final_action.as_str()), (20, "allow"));
        // In device mode it is one session with the User-Agent it overrides.
        attached.shared_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36".into();
        assert_eq!(score(&s, &attached).bot_score, 45);
        // Edge on Android in desktop mode: Windows UA, ARM platform.
        let risk = score(&s, &observe("Linux armv8l", "Android", false));
        assert!(!fonts_reason(&risk), "{:?}", risk.reasons);
        // sec-ch-ua-platform already contradicts the UA.
        let mut header = s.clone();
        header.ua_ch_platform_mismatch = true;
        let risk = score(&header, &observe("Win32", "Windows", false));
        assert!(!fonts_reason(&risk), "{:?}", risk.reasons);
        // The fonts are there.
        let risk = score(&s, &observe("Win32", "Windows", true));
        assert_eq!(risk.contradiction_score, 0, "{:?}", risk.reasons);
    }

    #[test]
    fn javascript_client_hints_match_the_me_scorer() {
        let mut s = srv();
        s.user_agent = Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
                .into(),
        );
        s.ch_chromium_major = Some(155);
        let list = |entries: &[(&str, &str)]| -> Vec<(String, String)> {
            entries
                .iter()
                .map(|&(name, major)| (name.into(), major.into()))
                .collect()
        };
        let engine = list(&[("Chromium", "155"), ("Not(A:Brand", "24")]);
        let observe = |uach: &str, brands: &[(String, String)]| ClientObserved {
            platform: "Win32".into(),
            uach_platform: "Windows".into(),
            uach: uach.into(),
            uach_brands: brands.to_vec(),
            uach_full: engine.clone(),
            ..Default::default()
        };
        let js_hints = |risk: &Risk| {
            risk.signals
                .iter()
                .filter(|x| x.code == "consistency.client_hints_js")
                .count()
        };
        // Playwright's Windows preset: the platformVersion form.
        let risk = score(&s, &observe("x86:64:10.0:", &engine));
        assert_eq!(risk.contradiction_score, 20, "{:?}", risk.reasons);
        assert_eq!(js_hints(&risk), 1, "{:?}", risk.signals);
        // DevTools' "Chrome — Windows" preset alone: format and brands, one
        // finding, allow.
        let devtools = list(&[
            ("Not A;Brand", "99"),
            ("Chromium", "155"),
            ("Google Chrome", "155"),
        ]);
        let risk = score(&s, &observe("x86:64:10.0:", &devtools));
        assert_eq!((risk.bot_score, risk.final_action.as_str()), (20, "allow"));
        // Windows 11 as Chrome reports it.
        assert_eq!(score(&s, &observe("x86:64:19.0.0:", &engine)).bot_score, 0);
        // The header rule already said it; navigator.userAgent differs.
        let mut header = s.clone();
        header.client_hints = Some((
            15,
            "Chrome User-Agent without client hints (sec-ch-ua): the User-Agent was replaced by automation or an extension"
                .into(),
        ));
        let risk = score(&header, &observe("x86:64:10.0:", &engine));
        assert_eq!(js_hints(&risk), 0, "{:?}", risk.signals);
        // A misshapen GREASE brand contradicts nothing: both count.
        header.client_hints = Some((15, crate::bot_score::GREASE_BRAND_REASON.into()));
        let risk = score(&header, &observe("x86:64:10.0:", &engine));
        assert_eq!(js_hints(&risk), 1, "{:?}", risk.signals);
        assert_eq!(risk.contradiction_score, 20, "{:?}", risk.reasons);
        let other_ua = ClientObserved {
            ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
                .into(),
            ..observe("x86:64:10.0:", &engine)
        };
        assert_eq!(js_hints(&score(&s, &other_ua)), 0);
    }

    #[test]
    fn a_ua_switchers_grease_brand_counts_once_beside_navigator_user_agent() {
        // Random User-Agent's header rule alone (page script off), a Windows
        // Chrome profile on Windows: one rewrite, as in `/me`.
        let mut s = srv();
        s.user_agent = Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
                .into(),
        );
        s.client_hints = Some((15, crate::bot_score::GREASE_BRAND_REASON.into()));
        let cli = ClientObserved {
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
                .into(),
            platform: "Win32".into(),
            uach_platform: "Windows".into(),
            ..Default::default()
        };
        let risk = score(&s, &cli);
        assert_eq!(
            (risk.contradiction_score, risk.protocol_mismatch_score),
            (18, 0),
            "{:?}",
            risk.reasons
        );
        assert!(
            risk.signals
                .iter()
                .any(|x| x.code == "consistency.client_hints"),
            "{:?}",
            risk.signals
        );
        // navigator.userAgent agreeing: the brand keeps its own points.
        let agreeing = ClientObserved {
            ua: s.user_agent.clone().unwrap(),
            ..cli
        };
        assert_eq!(score(&s, &agreeing).protocol_mismatch_score, 15);
    }

    #[test]
    fn a_syn_of_another_os_counts_once_with_the_views_that_name_it() {
        // As in `merge`: a Linux SYN under a Windows Chrome UA and the
        // page's own views naming another OS are one lie, counted at the
        // strongest one's points; each view keeps its modality for the gate.
        const LINUX_CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
        const EDGE: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0";
        let s = ServerObserved {
            user_agent: Some(WINDOWS_CHROME.into()),
            p0f_label: Some("UNIX_OK"),
            fp_exact: true,
            ..srv()
        };
        let linux = ClientObserved {
            platform: "Linux x86_64".into(),
            ..Default::default()
        };
        let r = score(&s, &linux);
        assert_eq!(
            (
                r.bot_score,
                r.contradiction_score,
                r.protocol_mismatch_score
            ),
            (70, 0, 70),
            "{:?}",
            r.reasons
        );
        assert_eq!(r.modalities, [("client", 15), ("net", 70)]);
        // navigator.userAgent naming Linux is the same lie.
        let r = score(
            &s,
            &ClientObserved {
                ua: LINUX_CHROME.into(),
                ..linux.clone()
            },
        );
        assert_eq!((r.bot_score, r.final_action.as_str()), (70, "challenge"));
        assert_eq!(r.modalities, [("client", 33), ("net", 70)]);
        // Another Windows browser's navigator.userAgent is not: it adds.
        let r = score(
            &s,
            &ClientObserved {
                ua: EDGE.into(),
                platform: "Win32".into(),
                ..Default::default()
            },
        );
        assert_eq!((r.bot_score, r.final_action.as_str()), (88, "review_block"));
        // A GREASE brand Chromium cannot write is the header's rewrite: one
        // lie with the SYN too, as without it the brand's own 15.
        let grease = ServerObserved {
            client_hints: Some((15, crate::bot_score::GREASE_BRAND_REASON.into())),
            ..s.clone()
        };
        let r = score(&grease, &ClientObserved::default());
        assert_eq!(
            (r.bot_score, r.protocol_mismatch_score),
            (70, 70),
            "{:?}",
            r.reasons
        );
        let unknown = ServerObserved {
            p0f_label: None,
            ..grease
        };
        assert_eq!(score(&unknown, &ClientObserved::default()).bot_score, 15);
    }

    #[test]
    fn a_headless_or_tool_ua_is_not_expected_to_use_http3_as_on_me() {
        // The UAs `/me` judges (`bot_score::ua_expects_h3`): not a headless
        // one.
        for (ua, expected) in [
            (WINDOWS_CHROME, true),
            (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36",
                false,
            ),
            (
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/143.0.0.0",
                false,
            ),
        ] {
            let s = ServerObserved {
                user_agent: Some(ua.into()),
                h3_seen: false,
                ..srv()
            };
            let r = score(&s, &ClientObserved::default());
            assert_eq!(
                r.reasons
                    .iter()
                    .any(|x| x == crate::bot_score::NO_H3_REASON),
                expected,
                "{ua}"
            );
            assert_eq!(crate::bot_score::ua_expects_h3(Some(ua)), expected, "{ua}");
        }
    }

    const WINDOWS_CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

    /// (score, action, modalities, gated) of a verdict.
    fn gate_of(risk: &Risk) -> (u32, &str, &[(&'static str, u32)], bool) {
        (
            risk.bot_score,
            risk.final_action.as_str(),
            risk.modalities.as_slice(),
            risk.gated,
        )
    }

    #[test]
    fn review_block_needs_two_modalities_as_on_me() {
        // What the page reports alone reaches the band: a driver's globals, a
        // broken permission state, a Mac navigator.platform under Windows
        // client hints and a Windows UA, a Direct3D renderer beside it.
        let mut s = srv();
        s.user_agent = Some(WINDOWS_CHROME.into());
        let page = ClientObserved {
            ua: WINDOWS_CHROME.into(),
            automation: true,
            permission_anomaly: true,
            platform: "MacIntel".into(),
            uach_platform: "Windows".into(),
            gpu: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)".into(),
            ..Default::default()
        };
        let risk = score(&s, &page);
        assert_eq!(action_for(risk.bot_score), "review_block");
        assert_eq!(
            gate_of(&risk),
            (85, "challenge", [("client", 85)].as_slice(), true),
            "{:?}",
            risk.reasons
        );
        // The request itself as the second source: the JSON body sent under
        // another content type.
        s.json_content_type_invalid = true;
        let risk = score(&s, &page);
        assert_eq!(
            gate_of(&risk),
            (
                95,
                "review_block",
                [("client", 85), ("net", 10)].as_slice(),
                false
            ),
            "{:?}",
            risk.reasons
        );

        // What the server saw alone: an invalid QUIC Initial, a fragmented
        // SYN and header hints naming another OS.
        let mut s = srv();
        s.protocol = "h3".into();
        s.quic_initial_valid = Some(false);
        s.syn_fragmented = true;
        s.ua_ch_platform_mismatch = true;
        let risk = score(&s, &ClientObserved::default());
        assert_eq!(
            gate_of(&risk),
            (100, "challenge", [("net", 100)].as_slice(), true),
            "{:?}",
            risk.reasons
        );
        // A lone weak client finding is no second source
        // (`CORROBORATION_FLOOR`)...
        let weak = ClientObserved {
            capabilities: "000".into(),
            ..Default::default()
        };
        let risk = score(&s, &weak);
        assert_eq!(risk.browser_risk, 8, "{:?}", risk.reasons);
        assert_eq!(
            gate_of(&risk),
            (
                100,
                "challenge",
                [("client", 8), ("net", 100)].as_slice(),
                true
            )
        );
        // ...a second one of the same modality adds up to one.
        let two = ClientObserved {
            permission_anomaly: true,
            ..weak
        };
        let risk = score(&s, &two);
        assert_eq!(
            gate_of(&risk),
            (
                100,
                "review_block",
                [("client", 18), ("net", 100)].as_slice(),
                false
            )
        );
    }

    #[test]
    fn navigator_webdriver_reaches_review_block_alone() {
        let driven = ClientObserved {
            webdriver: true,
            automation: true,
            permission_anomaly: true,
            ..Default::default()
        };
        let risk = score(&srv(), &driven);
        assert_eq!(
            gate_of(&risk),
            (80, "review_block", [("client", 80)].as_slice(), false)
        );
        // It lifts the two-source requirement, never the band.
        let fewer = ClientObserved {
            permission_anomaly: false,
            ..driven
        };
        assert_eq!(score(&srv(), &fewer).final_action, "challenge");
    }

    #[test]
    fn a_ua_switchers_rewrite_counts_in_one_modality_for_the_gate() {
        // Random User-Agent's GREASE brand (net) beside a page that contradicts
        // its own OS claims and runs a driver (client).
        let mut s = srv();
        s.user_agent = Some(WINDOWS_CHROME.into());
        s.client_hints = Some((15, crate::bot_score::GREASE_BRAND_REASON.into()));
        let page = ClientObserved {
            ua: WINDOWS_CHROME.into(),
            automation: true,
            permission_anomaly: true,
            platform: "Win32".into(),
            uach_platform: "macOS".into(),
            ..Default::default()
        };
        let brand_only = score(&s, &page);
        assert_eq!(
            gate_of(&brand_only),
            (
                85,
                "review_block",
                [("client", 70), ("net", 15)].as_slice(),
                false
            ),
            "{:?}",
            brand_only.reasons
        );
        // The content script also rewrote navigator.userAgent: one rewrite,
        // whose 18 points the score keeps beside the brand's 0. Counted in the
        // trace's modality it leaves the client alone; in the brand's, the
        // gate is what it was without the trace.
        let traced = ClientObserved {
            ua: WINDOWS_CHROME.replace("Chrome/143", "Chrome/155"),
            ..page
        };
        let risk = score(&s, &traced);
        assert_eq!(
            (risk.contradiction_score, risk.protocol_mismatch_score),
            (53, 0),
            "{:?}",
            risk.reasons
        );
        assert_eq!(
            gate_of(&risk),
            (
                88,
                "review_block",
                [("client", 70), ("net", 15)].as_slice(),
                false
            ),
            "{:?}",
            risk.reasons
        );
        // Without the brand, all of it is the page's: one source.
        let mut header_only = s.clone();
        header_only.client_hints = None;
        let risk = score(&header_only, &traced);
        assert_eq!(
            gate_of(&risk),
            (88, "challenge", [("client", 88)].as_slice(), true)
        );
    }

    #[test]
    fn permission_anomaly_contributes_to_automation_score() {
        let store = TemporalStore::default();
        let cli = ClientObserved {
            permission_anomaly: true,
            ..Default::default()
        };
        let obs = build(&cfg(), &srv(), &cli, &store);
        assert_eq!(obs.risk.automation_score, 10);
    }

    #[test]
    fn protocol_mismatch_h3_escape_and_fire() {
        let store = TemporalStore::default();
        // Browser UA, no h3 handshake recorded yet, but the observation request
        // ITSELF arrived over h3 (h3_seen map lag) → no penalty.
        let mut s = srv();
        s.h3_seen = false;
        s.protocol = "h3".into();
        let obs = build(&cfg(), &s, &ClientObserved::default(), &store);
        assert_eq!(
            obs.risk.protocol_mismatch_score, 0,
            "h3 request must escape"
        );
        // Same browser UA, no h3, request over h2 (e.g. UDP/443 blocked) → fires.
        let mut s2 = srv();
        s2.h3_seen = false;
        s2.protocol = "h2".into();
        let obs2 = build(&cfg(), &s2, &ClientObserved::default(), &store);
        assert_eq!(obs2.risk.protocol_mismatch_score, 0);
        assert_eq!(
            (obs2.risk.anonymity, obs2.risk.anonymity_flags.as_slice()),
            (8, ["no QUIC"].as_slice()),
            "no-h3 over h2 must fire, as anonymity"
        );
        // /me's wording, so both scorers show the same finding.
        assert!(
            obs2.risk
                .reasons
                .iter()
                .any(|r| r == crate::bot_score::NO_H3_REASON),
            "{:?}",
            obs2.risk.reasons
        );
    }

    #[test]
    fn network_rtt_rule_requires_rtt_exact() {
        let store = TemporalStore::default();
        // 5 ms to a DE IP from the vantage is physically impossible → below floor.
        // A FALLBACK RTT (rtt_exact=false, e.g. a NAT neighbour's) must NOT score,
        // so it can't flip confidence to "high" on the wrong client.
        let mut s = srv();
        s.rtt_ms = Some(5.0);
        s.rtt_exact = false;
        let obs = build(&cfg(), &s, &ClientObserved::default(), &store);
        assert_eq!(obs.risk.network_risk, 0, "fallback RTT must not score");
        // This connection's OWN exact RTT does score the geo-floor rule.
        let mut s2 = srv();
        s2.rtt_ms = Some(5.0);
        s2.rtt_exact = true;
        let obs2 = build(&cfg(), &s2, &ClientObserved::default(), &store);
        // The tiers `/me` scores (`geo_rtt::rtt_penalty`).
        let (points, reason) = crate::geo_rtt::rtt_penalty("DE", 5.0);
        assert_eq!((points, obs2.risk.network_risk), (40, 40));
        assert!(obs2.risk.reasons.iter().any(|r| r == reason));
    }

    #[test]
    fn normalization_has_six_groups_and_schema_21() {
        let store = TemporalStore::default();
        let obs = build(&cfg(), &srv(), &ClientObserved::default(), &store);
        assert_eq!(obs.version, 21);
        // all six groups present + hashed
        for h in [
            &obs.device_core.hash,
            &obs.network_fp.hash,
            &obs.protocol_fp.hash,
            &obs.browser_fp.hash,
            &obs.runtime_render_fp.hash,
        ] {
            assert_eq!(h.len(), 12);
        }
        // protocol group carries the HTTP transport fps + SNI/ECH state, plus
        // the passive TLS JA4 (null here: no captured ClientHello).
        assert!(obs.protocol_fp.components.get("http1_fp").is_some());
        assert!(obs.protocol_fp.components.get("ja4").is_some());
        assert!(obs.protocol_fp.components["ja4"].is_null());
    }

    #[test]
    fn tls_marks_are_shown_but_never_hashed() {
        let store = TemporalStore::default();
        let protocol = |marks: Option<u8>| {
            let s = ServerObserved {
                tls_marks: marks,
                ..srv()
            };
            build(&cfg(), &s, &ClientObserved::default(), &store).protocol_fp
        };
        let (none, all) = (protocol(None), protocol(Some(u8::MAX)));
        assert!(none.components["tls_marks"].is_null());
        assert_eq!(all.components["tls_marks"].as_array().unwrap().len(), 8);
        let rsl = protocol(Some(crate::tls_fp::MARK_RECORD_SIZE_LIMIT));
        assert_eq!(
            rsl.components["tls_marks"],
            serde_json::json!(["record_size_limit"])
        );
        assert_eq!(none.hash, all.hash);
    }

    #[test]
    fn disabled_research_signals_are_all_off() {
        let d = DisabledResearchSignals::default();
        let v = serde_json::to_value(&d).unwrap();
        for (_k, val) in v.as_object().unwrap() {
            assert_eq!(
                val,
                &Value::Bool(false),
                "a research signal must stay disabled"
            );
        }
        // FROST is an active, disclosed signal; seven invasive techniques remain disabled.
        assert_eq!(DISABLED_SIGNAL_CATALOGUE.len(), 7);
    }

    #[test]
    fn scoring_flags_automation_and_contradictions() {
        let store = TemporalStore::default();
        let mut cli = ClientObserved {
            webdriver: true,
            platform: "Win32".into(),
            uach_platform: "macOS".into(),
            ..Default::default()
        };
        cli.ua = "Mozilla/5.0 Chrome/143".into();
        let obs = build(&cfg(), &srv(), &cli, &store);
        assert!(obs.risk.automation_score >= 40);
        assert!(obs.risk.contradiction_score >= 20);
        assert!(obs.risk.bot_score >= 60);
        assert_ne!(obs.risk.final_action, "allow");
    }

    #[test]
    fn client_asserted_webauthn_does_not_lower_the_score() {
        // Any client can post these booleans, so they earn no credit.
        let cli = ClientObserved {
            webdriver: true,
            ..Default::default()
        };
        let honest = build(&cfg(), &srv(), &cli, &TemporalStore::default()).risk;
        let forged_cli = ClientObserved {
            webauthn_registered: true,
            webauthn_available: true,
            session_present: true,
            platform_attestation_type: Some("packed".into()),
            ..cli
        };
        let forged = build(&cfg(), &srv(), &forged_cli, &TemporalStore::default());
        assert_eq!(honest.bot_score, 45, "{:?}", honest.reasons);
        assert_eq!(forged.risk.bot_score, honest.bot_score);
        assert_eq!(forged.risk.final_action, honest.final_action);
        assert_eq!(forged.risk.confidence, honest.confidence);
        assert_eq!(forged.risk.reasons, honest.reasons);
        // Still echoed for API compatibility, never verified.
        assert!(forged.auth_continuity.webauthn_registered);
        assert!(!forged.auth_continuity.verified_device_binding);
        assert!(forged.auth_continuity.last_verified_at.is_none());
    }

    #[test]
    fn clean_browser_allows() {
        let store = TemporalStore::default();
        let cli = ClientObserved {
            platform: "MacIntel".into(),
            uach_platform: "macOS".into(),
            capabilities: "101".into(),
            webauthn_available: true,
            ..Default::default()
        };
        let obs = build(&cfg(), &srv(), &cli, &store);
        assert!(obs.risk.bot_score < 30, "score {}", obs.risk.bot_score);
        assert_eq!(obs.risk.final_action, "allow");
    }

    #[test]
    fn sparse_v21_observation_exposes_insufficient_evidence() {
        let mut s = ServerObserved::default();
        s.protocol = "h2".into();
        let obs = build(
            &cfg(),
            &s,
            &ClientObserved::default(),
            &TemporalStore::default(),
        );
        assert!(obs.risk.insufficient_evidence);
        assert_eq!(obs.risk.evidence_confidence, "insufficient");
        assert!(obs.risk.evidence_families.is_empty());
    }

    #[test]
    fn temporal_drift_low_on_repeat() {
        let store = TemporalStore::default();
        let c = cfg();
        let s = srv();
        let cli = ClientObserved {
            platform: "MacIntel".into(),
            ..Default::default()
        };
        let o1 = build(&c, &s, &cli, &store);
        assert_eq!(o1.temporal.prior_observations, 0);
        let o2 = build(&c, &s, &cli, &store);
        assert_eq!(o2.temporal.prior_observations, 1);
        assert_eq!(o2.temporal.closest_prior_match_pct, 100);
        assert_eq!(o2.temporal.drift_score, "low");
    }

    #[test]
    fn the_sweep_keeps_nothing_past_the_window() {
        let store = TemporalStore::default();
        let (c, s) = (cfg(), srv());
        let mac = ClientObserved {
            platform: "MacIntel".into(),
            ..Default::default()
        };
        build(&c, &s, &mac, &store);
        let mac_key = format!(
            "{}:{}",
            s.ip_prefix,
            build(&c, &s, &mac, &store).device_core.hash
        );
        let win_key = format!(
            "{}:{}",
            s.ip_prefix,
            build(&c, &s, &windows_client(), &store).device_core.hash
        );
        let (now, window) = (now_secs(), c.raw_retention_secs);
        // The Mac's first load left the window; the Windows load is at its edge.
        store.by_key.get(&mac_key).unwrap().lock().unwrap()[0].ts = now - window - 1;
        store.by_key.get(&win_key).unwrap().lock().unwrap()[0].ts = now - window;
        store.sweep(now, window);
        assert_eq!(store.by_key.get(&mac_key).unwrap().lock().unwrap().len(), 1);
        assert_eq!(store.by_key.get(&win_key).unwrap().lock().unwrap().len(), 1);
        store.sweep(now + 1, window);
        assert!(!store.by_key.contains_key(&win_key));
        assert!(store.by_key.contains_key(&mac_key));
        // A window on, with no load since, nothing is left.
        store.sweep(now + window + 1, window);
        assert!(store.by_key.is_empty());
    }

    fn windows_client() -> ClientObserved {
        ClientObserved {
            platform: "Win32".into(),
            gpu: "NVIDIA".into(),
            ..Default::default()
        }
    }

    /// `srv()` on a fresh TCP connection whose ClientHello was captured.
    fn with_hello(ja4: &str, ja4_r: &str) -> ServerObserved {
        ServerObserved {
            fp_exact: true,
            rtt_exact: true,
            mss_exact: true,
            ja4: Some(ja4.into()),
            ja4_r: Some(ja4_r.into()),
            alpn: vec!["h2".into(), "http/1.1".into()],
            ..srv()
        }
    }

    #[test]
    fn reused_connection_after_ttl_stays_low() {
        // A pooled h2 connection outlives the 90 s SYN and ClientHello records:
        // its later observation has no TLS print, which is unknown, not drift.
        let store = TemporalStore::default();
        let fresh = with_hello("t13d1516h2_8daaf6152771_cca3cc876f32", "fresh");
        let reused = ServerObserved {
            fp_exact: false,
            rtt_exact: false,
            mss_exact: false,
            rtt_ms: None,
            mss: None,
            mtu: None,
            p0f_sig: None,
            ja4: None,
            ja4_r: None,
            alpn: vec![],
            ..fresh.clone()
        };
        build(&cfg(), &fresh, &windows_client(), &store);
        let o2 = build(&cfg(), &reused, &windows_client(), &store);
        // Only the network group (no SYN values) differs.
        assert_eq!(o2.temporal.closest_prior_match_pct, 90);
        assert_eq!(o2.temporal.drift_score, "low");
        assert!(
            !o2.risk
                .reasons
                .iter()
                .any(|r| r.starts_with("temporal drift")),
            "{:?}",
            o2.risk.reasons
        );
    }

    #[test]
    fn resumed_handshake_keeps_the_protocol_weight() {
        // Full Chrome 155, fresh and PSK-resumed: one more extension, another
        // JA4_c, the same browser.
        let store = TemporalStore::default();
        let fresh = ServerObserved {
            rtt_ms: Some(140.0),
            ..with_hello("t13d1518h2_8daaf6152771_4980c97edce0", "fresh")
        };
        let resumed = ServerObserved {
            rtt_ms: Some(200.0), // another RTT bucket: the network group differs
            ..with_hello("t13d1519h2_8daaf6152771_3d1b1b7bef36", "resumed")
        };
        build(&cfg(), &fresh, &windows_client(), &store);
        let o2 = build(&cfg(), &resumed, &windows_client(), &store);
        assert_eq!(o2.temporal.closest_prior_match_pct, 90);
        assert_eq!(o2.temporal.drift_score, "low");
    }

    #[test]
    fn same_ciphers_other_extensions_is_not_drift() {
        // Chosen trade-off of `tls_stable_key`: the extension set is not compared,
        // so Chrome's ciphers and ALPN with other extensions keep the weight.
        let store = TemporalStore::default();
        let chrome = with_hello("t13d1516h2_8daaf6152771_806a8c22fdea", "chrome");
        let copy = ServerObserved {
            rtt_ms: Some(200.0),
            ..with_hello("t13d1510h2_8daaf6152771_0f2cb44170f4", "copy")
        };
        build(&cfg(), &chrome, &windows_client(), &store);
        let o2 = build(&cfg(), &copy, &windows_client(), &store);
        assert_eq!(o2.temporal.closest_prior_match_pct, 90);
        assert_eq!(o2.temporal.drift_score, "low");
        assert!(
            !o2.risk
                .reasons
                .iter()
                .any(|r| r.starts_with("temporal drift")),
            "{:?}",
            o2.risk.reasons
        );
    }

    #[test]
    fn differing_tls_prints_still_drift() {
        // Chrome's cipher set, then curl's: another TLS stack on the same device.
        let store = TemporalStore::default();
        let chrome = with_hello("t13d1516h2_8daaf6152771_806a8c22fdea", "chrome");
        let curl = ServerObserved {
            rtt_ms: Some(200.0),
            ..with_hello("t13d3013h2_1d37bd780c83_8537cf56674e", "curl")
        };
        build(&cfg(), &chrome, &windows_client(), &store);
        let o2 = build(&cfg(), &curl, &windows_client(), &store);
        assert_eq!(o2.temporal.closest_prior_match_pct, 75);
        assert_eq!(o2.temporal.drift_score, "medium");
        // Reported, not scored.
        assert_eq!(o2.risk.temporal_drift_score, 0);
        assert!(
            !o2.risk
                .reasons
                .iter()
                .any(|r| r.starts_with("temporal drift")),
            "{:?}",
            o2.risk.reasons
        );
    }

    #[test]
    fn tls_stable_key_drops_the_extension_count_and_ja4_c() {
        assert_eq!(
            tls_stable_key("t13d1518h2_8daaf6152771_4980c97edce0").as_deref(),
            Some("t13d15h2_8daaf6152771")
        );
        assert_eq!(
            tls_stable_key("t13d1518h2_8daaf6152771_4980c97edce0"),
            tls_stable_key("t13d1519h2_8daaf6152771_3d1b1b7bef36")
        );
        assert_ne!(
            tls_stable_key("q13d0311h3_55b375c5d22e_653d80c3fe9d"),
            tls_stable_key("t13d0311h3_55b375c5d22e_653d80c3fe9d")
        );
        for malformed in ["", "t13d15", "t13d1518h2", "t13d1é18h2_8daaf6152771"] {
            assert_eq!(tls_stable_key(malformed), None, "{malformed}");
        }
    }

    #[test]
    fn grease_sig_alg_swap_does_not_create_temporal_drift() {
        // Chrome draws a new GREASE signature algorithm per connection; in
        // JA4_c it would change protocol_fp, and one more group move would make
        // "medium" drift.
        let hello = include_str!("../tests/fixtures/chrome155_client_hello.hex").trim();
        let swapped = hello.replacen("000d001a00189a9a", "000d001a00181a1a", 1);
        assert_ne!(swapped, hello);
        let ja4_of = |h: &str| {
            let bytes = hex::decode(h).unwrap();
            crate::tls_fp::ja4(&crate::tls_fp::parse_client_hello(&bytes).unwrap())
        };
        let srv_with = |hello: &str, rtt: f64| {
            let (ja4, ja4_r) = ja4_of(hello);
            let mut s = srv();
            s.ja4 = Some(ja4);
            s.ja4_r = ja4_r;
            s.rtt_ms = Some(rtt);
            s
        };
        let (c, store) = (cfg(), TemporalStore::default());
        let cli = ClientObserved {
            platform: "Win32".into(),
            ..Default::default()
        };
        build(&c, &srv_with(hello, 140.0), &cli, &store);
        // A fresh connection and another RTT bucket: only network_fp moves.
        let o2 = build(&c, &srv_with(&swapped, 200.0), &cli, &store);
        assert_eq!(o2.temporal.closest_prior_match_pct, 90);
        assert_eq!(o2.temporal.drift_score, "low");
        assert!(!o2.risk.reasons.iter().any(|r| r.contains("temporal drift")));
        // Control: another TLS stack plus a network move is still drift.
        let mut s3 = srv();
        s3.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into());
        s3.rtt_ms = Some(260.0);
        let o3 = build(&c, &s3, &cli, &store);
        assert_eq!(o3.temporal.closest_prior_match_pct, 75);
        assert_eq!(o3.temporal.drift_score, "medium");
        // Reported, not scored.
        assert_eq!(o3.risk.temporal_drift_score, 0);
        assert!(!o3.risk.reasons.iter().any(|r| r.contains("temporal drift")));
    }

    #[test]
    fn one_browser_moving_to_http3_reports_drift_without_points() {
        // Chrome loads the page over h2, then reloads over h3 after Alt-Svc:
        // the protocol and network groups move, the device, browser and runtime
        // stay. That drift is not scored.
        let store = TemporalStore::default();
        let cli = ClientObserved {
            platform: "Win32".into(),
            gpu: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)".into(),
            audio: "48000|2".into(),
            touch: "0".into(),
            ..Default::default()
        };
        let mut h2 = srv();
        h2.rtt_ms = Some(141.0);
        h2.rtt_exact = true;
        h2.ja4 = Some("t13d1516h2_8daaf6152771_806a8c22fdea".into());
        h2.alpn = vec!["h2".into(), "http/1.1".into()];
        h2.h3_seen = false;
        let mut h3 = srv();
        h3.protocol = "h3".into();
        h3.rtt_ms = None;
        h3.rtt_exact = false;
        h3.ja4 = Some("q13d0312h3_55b375c5d22e_06cda9e17597".into());
        h3.alpn = vec!["h3".into()];
        h3.h3_seen = true;
        let first = build(&cfg(), &h2, &cli, &store);
        let second = build(&cfg(), &h3, &cli, &store);
        assert_eq!(second.temporal.prior_observations, 1);
        assert_eq!(second.temporal.drift_score, "medium");
        for obs in [&first, &second] {
            assert_eq!(obs.risk.bot_score, 0, "{:?}", obs.risk.reasons);
            assert_eq!(obs.risk.temporal_drift_score, 0);
            assert!(
                !obs.risk
                    .reasons
                    .iter()
                    .any(|r| r.contains("temporal drift"))
            );
        }
    }

    #[test]
    fn json_content_type_reason_matches_me() {
        // One wording in both scorers, so the homepage shows the finding once.
        let mut s = srv();
        s.json_content_type_invalid = true;
        let risk = build(
            &cfg(),
            &s,
            &ClientObserved::default(),
            &TemporalStore::default(),
        )
        .risk;
        assert_eq!(risk.protocol_mismatch_score, 10);
        assert_eq!(risk.bot_score, 10);
        assert!(
            risk.reasons
                .iter()
                .any(|r| r == crate::bot_score::JSON_CONTENT_TYPE_REASON),
            "{:?}",
            risk.reasons
        );
        let signal = risk
            .signals
            .iter()
            .find(|s| s.message == crate::bot_score::JSON_CONTENT_TYPE_REASON)
            .unwrap();
        assert_eq!(signal.code, "protocol.content_type");
    }

    #[test]
    fn fetch_metadata_is_one_finding_as_on_me() {
        let risk = |s: &ServerObserved| {
            build(
                &cfg(),
                s,
                &ClientObserved::default(),
                &TemporalStore::default(),
            )
            .risk
        };
        let fetch_metadata = |r: &Risk| {
            r.signals
                .iter()
                .filter(|s| s.code == "protocol.fetch_metadata")
                .count()
        };
        let mut s = srv();
        s.fetch_metadata_missing = true;
        let r = risk(&s);
        assert_eq!(r.protocol_mismatch_score, 10, "{:?}", r.reasons);
        assert_eq!(fetch_metadata(&r), 1);
        assert!(
            r.reasons
                .iter()
                .any(|m| m == crate::bot_score::FETCH_METADATA_MISSING_REASON)
        );

        let mut s = srv();
        s.fetch_metadata_conflict = Some(crate::bot_score::POST_WITHOUT_ORIGIN_REASON);
        let r = risk(&s);
        assert_eq!(r.protocol_mismatch_score, 10, "{:?}", r.reasons);
        assert_eq!(fetch_metadata(&r), 1);

        // The invalid JSON Content-Type comes first, as on /me.
        let mut s = srv();
        s.fetch_metadata_missing = true;
        s.json_content_type_invalid = true;
        let r = risk(&s);
        assert_eq!(r.protocol_mismatch_score, 10, "{:?}", r.reasons);
        assert_eq!(fetch_metadata(&r), 0);
        assert!(
            r.reasons
                .iter()
                .any(|m| m == crate::bot_score::JSON_CONTENT_TYPE_REASON)
        );

        // The shapes sent instead of the tuple, as on /me.
        for reason in [
            crate::bot_score::FETCH_METADATA_NAVIGATION_POST_REASON,
            crate::bot_score::FETCH_METADATA_OTHER_REASON,
        ] {
            let mut s = srv();
            s.fetch_metadata_missing = true;
            s.fetch_metadata_conflict = Some(reason);
            let r = risk(&s);
            assert_eq!(r.protocol_mismatch_score, 10, "{:?}", r.reasons);
            assert_eq!(fetch_metadata(&r), 1);
            assert!(r.reasons.iter().any(|m| m == reason), "{:?}", r.reasons);
        }

        // /me's gate (`bot_score::fetch_metadata_judged`): Chromium below 80
        // and KaiOS send no full tuple; desktop Firefox is judged at every
        // version.
        for (ua, judged) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36",
                false,
            ),
            (
                "Mozilla/5.0 (Mobile; rv:84.0) Gecko/84.0 Firefox/84.0 KAIOS/3.0",
                false,
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:78.0) Gecko/20100101 Firefox/78.0",
                true,
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0",
                true,
            ),
        ] {
            let mut s = srv();
            s.user_agent = Some(ua.into());
            s.fetch_metadata_missing = true;
            let r = risk(&s);
            assert_eq!(
                fetch_metadata(&r),
                usize::from(judged),
                "{ua}: {:?}",
                r.reasons
            );
            assert_eq!(
                r.protocol_mismatch_score,
                10 * u32::from(judged),
                "{ua}: {:?}",
                r.reasons
            );
        }

        // Safari is outside /me's gate (`ua_expects_h3`).
        let mut s = srv();
        s.user_agent = Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15".into());
        s.fetch_metadata_missing = true;
        assert_eq!(risk(&s).protocol_mismatch_score, 0);

        // The platform contradiction is the request's identity finding.
        let mut s = srv();
        s.ua_ch_platform_mismatch = true;
        s.fetch_metadata_conflict = Some(crate::bot_score::FETCH_USER_OFF_NAVIGATION_REASON);
        let r = risk(&s);
        assert_eq!(r.protocol_mismatch_score, 25, "{:?}", r.reasons);
        assert_eq!(fetch_metadata(&r), 0);
    }

    #[test]
    fn accept_language_is_judged_as_on_me() {
        let risk = |s: &ServerObserved| {
            let cli = ClientObserved {
                languages: "en-US,en".into(),
                ..ClientObserved::default()
            };
            build(&cfg(), s, &cli, &TemporalStore::default()).risk
        };
        let codes = |r: &Risk| {
            r.signals
                .iter()
                .map(|s| s.code)
                .filter(|c| c.starts_with("consistency.accept_language"))
                .collect::<Vec<_>>()
        };
        const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let absent = |ua: &str| ServerObserved {
            user_agent: Some(ua.into()),
            accept_language_absent: true,
            ..srv()
        };
        let r = risk(&absent(CHROME));
        assert_eq!(r.contradiction_score, 12, "{:?}", r.reasons);
        assert_eq!(codes(&r), ["consistency.accept_language_missing"]);

        let german = ServerObserved {
            user_agent: Some(CHROME.into()),
            accept_language: Some("de".into()),
            ..srv()
        };
        let r = risk(&german);
        assert_eq!(r.contradiction_score, 12, "{:?}", r.reasons);
        assert_eq!(codes(&r), ["consistency.accept_language"]);
        let english = ServerObserved {
            accept_language: Some("en".into()),
            ..german
        };
        assert!(codes(&risk(&english)).is_empty());

        // `/me`'s gate, not `claims_browser`.
        for ua in [
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/155.0.7000.0 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:153.0) Gecko/20100101 Firefox/153.0",
        ] {
            let r = risk(&absent(ua));
            assert!(codes(&r).is_empty(), "{ua}: {:?}", r.reasons);
        }
    }

    #[test]
    fn rtt_bucket_tolerance() {
        // ≤100 → ±10 (bucket 20); >100 → ±20 (bucket 40)
        assert_eq!(rtt_bucket(95.0), rtt_bucket(100.0));
        assert_eq!(rtt_bucket(140.0), rtt_bucket(150.0));
    }
}
